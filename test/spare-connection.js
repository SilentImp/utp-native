const tape = require('tape')
const dgram = require('dgram')
const utp = require('../')

// A token is a Buffer whose first 8 bytes are a pointer; the module writes 0
// into it when it frees the struct behind it.
function freed (token) {
  return token.readBigUInt64LE(0) === 0n
}

function closedPort (cb) {
  const s = dgram.createSocket('udp4')
  s.bind(0, '127.0.0.1', function () {
    const port = s.address().port
    s.close(function () { cb(port) })
  })
}

// Each marked test is expected to fail until the spare connection is freed.
const pending = { todo: true, timeout: 20000 }

tape('a closed socket that connected to nothing frees its spare connection', pending, function (t) {
  closedPort(async function (port) {
    const count = 200
    const batch = 50 // opening more at once fails bind with EINVAL
    const spares = []
    const owns = []
    let closes = []
    for (let i = 0; i < count; i++) {
      if (i > 0 && i % batch === 0) {
        await Promise.all(closes)
        closes = []
      }
      const conn = utp.connect(port, '127.0.0.1')
      conn.on('error', function () {})
      spares.push(conn._utp._nextConnection)
      owns.push(conn._handle)
      closes.push(new Promise(function (resolve) { conn._utp.once('close', resolve) }))
      conn.destroy()
    }
    await Promise.all(closes)
    // the control: the module frees the connection's own struct on its own
    t.is(owns.filter(function (o) { return !freed(o) }).length, 0, 'every connection own token is freed')
    t.is(spares.length, count, 'every spare token was read')
    t.is(spares.filter(function (s) { return !freed(s) }).length, 0, 'every spare token is freed')
    t.end()
  })
})

tape('a closed listening socket that accepted nothing frees its spare connection', pending, function (t) {
  const server = utp.createServer()
  server.listen(0, '127.0.0.1', function () {
    const spare = server._nextConnection
    t.notOk(freed(spare), 'the spare token is live while the socket listens')
    server.close(function () {
      t.ok(freed(spare), 'the spare token is freed after close')
      t.end()
    })
  })
})

tape('a closed listening socket that accepted a connection frees its spare connection', pending, function (t) {
  const server = utp.createServer()
  const peer = utp() // bound to 127.0.0.1: the default dual-stack bind does not reach a loopback listener on this Mac
  let client = null
  let accepted = null
  let spare = null
  let closedConnections = 0
  function oneClosed () {
    if (++closedConnections < 2) return
    peer.close()
    server.close(function () {
      t.ok(freed(accepted), 'the accepted connection token is freed after close')
      t.ok(freed(spare), 'the spare token is freed after close')
      t.end()
    })
  }
  server.on('connection', function (conn) {
    accepted = conn._handle
    spare = server._nextConnection // allocated by the accept
    t.notOk(freed(accepted), 'the accepted connection token is live')
    t.notOk(freed(spare), 'the spare token is live')
    conn.on('error', function () {})
    conn.on('close', oneClosed)
    conn.destroy()
    client.destroy()
  })
  server.listen(0, '127.0.0.1', function () {
    peer.bind(0, '127.0.0.1')
    client = peer.connect(server.address().port, '127.0.0.1')
    client.on('error', function () {})
    client.on('close', oneClosed)
  })
})
