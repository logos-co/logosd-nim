## A process that holds a session's lock and ends without giving it back, as
## logosd does when it crashes [G1398]: `lockholder <session> <how> <go>`. It
## waits until the file `go` exists, with eight threads that do nothing.
##
## - `all`: it ends with thousands of files open, among them the lock's, twice.
##   Between the first sign of its end and the last file's close there is time.
## - `first`: its first thread ends, and another goes on for a second before the
##   process ends. Linux then shows the process as a zombie for that second.

import std/[importutils, os, posix]
import logos_core/durable

const
  OpenPipes = 2_000 ## two files each
  GoesOnMs = 1_000

proc pthread_exit(value: pointer) {.importc, header: "<pthread.h>", noreturn.}

proc waits(_: int) {.thread.} =
  while true:
    discard pause()

proc goesOn(_: int) {.thread.} =
  sleep(GoesOnMs)
  exitnow(0)

var limit: RLimit
discard getrlimit(RLIMIT_NOFILE, limit)
limit.rlim_cur = min(limit.rlim_max, 2 * OpenPipes + 256)
discard setrlimit(RLIMIT_NOFILE, limit)

privateAccess(DurableLock)
let lock = acquire(paramStr(1)).expect("the session's lock")
for _ in 1 .. OpenPipes:
  var ends: array[2, cint]
  if pipe(ends) != 0:
    break
discard dup(lock.fd) # so the last file to be closed is the lock's

var idle: array[8, Thread[int]]
for t in idle.mitems:
  createThread(t, waits, 0)
writeFile(paramStr(3) & ".ready", "")
while not fileExists(paramStr(3)):
  sleep(1)
if paramStr(2) == "first":
  var last: Thread[int]
  createThread(last, goesOn, 0)
  pthread_exit(nil)
exitnow(0)
