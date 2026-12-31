## A free port of this machine, for a test that has to name it before anything listens there.

import std/[atomics, net]

var given: array[65536, Atomic[bool]] ## those that `freePort` has answered with

proc freePort*(): uint16 =
  ## A loopback port that nothing listens on now, another one with each call. The system
  ## may choose a port again as soon as its socket is closed, so two calls in a row could
  ## get the same one. A port that was given before stays bound here until a new one is
  ## found, so the system has to choose others.
  var taken: seq[Socket]
  defer:
    for s in taken:
      s.close()
  while true:
    let s = newSocket()
    taken.add(s)
    s.bindAddr(Port(0), "127.0.0.1")
    result = uint16(s.getLocalAddr()[1])
    if not given[int(result)].exchange(true):
      return
