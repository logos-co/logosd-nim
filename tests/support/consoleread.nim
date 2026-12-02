## The child of test_logosd's console case about `@-` (M3): reads its console as
## logosctl does, with a handler for Ctrl+C that comes even later than Windows
## calls one, and writes what each read gave to the file its argument names, up to
## the cancelled one.

import std/[os, winlean]
import logos_core/transport/io/sock
import ../../logos_daemon/winutil

var cancelEv: uint

proc onCtrl(ctrlType: uint32): WINBOOL {.stdcall.} =
  winlean.sleep(100)
  discard winSetEvent(cancelEv)
  1

cancelEv = winCreateEvent()
doAssert cancelEv != 0 and setConsoleCtrlHandler(onCtrl)
var answers = ""
while true:
  var buf: array[64, byte]
  let got =
    winReadCancelable(getStdHandle(STD_INPUT_HANDLE), addr buf[0], buf.len, cancelEv)
  answers.add(
    if got.isOk:
      $got.get & " "
    else:
      "error " & $got.error
  )
  writeFile(paramStr(1), answers)
  if got.get(-1) < 0:
    break
