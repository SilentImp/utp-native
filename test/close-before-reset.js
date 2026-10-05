const tape = require('tape')
const dgram = require('dgram')
const utp = require('../')

// A peer that answers every uTP SYN with ST_RESET, after a delay. The delay is
// what opens the window: the connection is destroyed first, and the reset
// arrives while the socket waits for libutp's next timeout sweep to reap it.
function resettingPeer (delayMs, onready) {
  const peer = dgram.createSocket('udp4')
  peer.on('message', function (msg, rinfo) {
    if ((msg[0] >> 4) !== 4) return // ST_SYN only
    const reset = Buffer.alloc(20)
    reset[0] = (3 << 4) | 1 // ST_RESET, version 1
    msg.copy(reset, 2, 2, 4) // the connection id the SYN carried
    setTimeout(function () {
      peer.send(reset, rinfo.port, rinfo.address)
    }, delayMs)
  })
  peer.bind(0, '127.0.0.1', function () {
    onready(peer, peer.address().port)
  })
}

// Bounded, so the defect is a failure rather than a run that never ends: a
// lost close is a socket nothing will ever close, and the test would wait on it.
tape('a connection destroyed before the peer resets it still closes', { timeout: 10000 }, function (t) {
  resettingPeer(100, function (peer, port) {
    const count = 10
    let closed = 0
    for (let i = 0; i < count; i++) {
      const socket = utp.connect(port, '127.0.0.1')
      socket.on('error', function () {})
      socket.on('close', function () {
        if (++closed === count) {
          peer.close()
          t.same(utp.openCount().closing, 0, 'nothing is left closing')
          t.end()
        }
      })
      setTimeout(function () {
        socket.destroy()
      }, 20)
    }
  })
})

tape('a reset reaching a live connection is still reported and closes it', { timeout: 10000 }, function (t) {
  resettingPeer(20, function (peer, port) {
    const socket = utp.connect(port, '127.0.0.1')
    let error = null
    socket.on('error', function (err) {
      error = err
    })
    socket.on('close', function () {
      peer.close()
      t.ok(error, 'the reset was reported')
      t.end()
    })
  })
})
