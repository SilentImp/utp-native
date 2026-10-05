// What this module holds open, counted where it opens and where it closes.
//
// A socket or a connection the native side has not finished closing keeps its
// JavaScript object alive through a strong reference, and with it everything
// that object reaches: on 2026-10-04 a torrent worker held 957 sockets that
// way, and through their listeners 595 torrents its client had destroyed. From
// the outside that was only memory growing. These three numbers say it directly.
//
// `closing` is the part that matters: connections the application destroyed
// whose close has not come back. It should return to zero within a sweep or
// two of libutp's timeouts; a figure that only grows is a close that was lost.
module.exports = {
  sockets: 0,
  connections: 0,
  closing: 0
}
