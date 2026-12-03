## A pseudo-console for the Windows cases about console events (Ctrl+C typed in
## a window, the window closed): the production console handlers of logosd and
## logosctl run only behind a real console, which a test started over ssh or by
## a CI runner does not have.

import std/winlean
import ../../logos_daemon/winutil

const
  PseudoConsoleAttribute = 0x0002_0016'u
  ExtendedStartupInfoPresent = 0x0008_0000'i32
  Columns = 200'u32
  Rows = 50'u32

type
  StartupInfoEx = object
    info: STARTUPINFO
    attributes: pointer

  ConPty* = object
    console: pointer
    keys: Handle ## what is typed
    screen: Handle ## what the console draws: read, or the console would wait
    reader: Thread[Handle]

  PtyChild* = object
    pid*: int
    process: Handle

proc cCreatePseudoConsole(
  size: uint32, input, output: Handle, flags: DWORD, console: ptr pointer
): int32 {.stdcall, dynlib: "kernel32", importc: "CreatePseudoConsole".}

proc cClosePseudoConsole(
  console: pointer
) {.stdcall, dynlib: "kernel32", importc: "ClosePseudoConsole".}

proc cInitAttributes(
  list: pointer, count, flags: DWORD, size: ptr uint
): WINBOOL {.stdcall, dynlib: "kernel32", importc: "InitializeProcThreadAttributeList".}

proc cUpdateAttribute(
  list: pointer,
  flags: DWORD,
  attribute: uint,
  value: pointer,
  size: uint,
  previous, returned: pointer,
): WINBOOL {.stdcall, dynlib: "kernel32", importc: "UpdateProcThreadAttribute".}

proc cCreateProcessW(
  app, cmd: WideCString,
  procAttrs, threadAttrs: pointer,
  inherit: WINBOOL,
  flags: DWORD,
  env: pointer,
  dir: WideCString,
  startup: ptr StartupInfoEx,
  info: ptr PROCESS_INFORMATION,
): WINBOOL {.stdcall, dynlib: "kernel32", importc: "CreateProcessW".}

proc cSetConsoleCtrlHandler(
  handler: pointer, add: WINBOOL
): WINBOOL {.stdcall, dynlib: "kernel32", importc: "SetConsoleCtrlHandler".}

proc drain(h: Handle) {.thread.} =
  var buf: array[4096, byte]
  var n: int32 = 0
  while readFile(h, addr buf[0], int32(buf.len), addr n, nil) != 0 and n > 0:
    discard

proc open*(p: var ConPty) =
  var keysRead, screenWrite: Handle
  var sa = SECURITY_ATTRIBUTES(nLength: int32(sizeof(SECURITY_ATTRIBUTES)))
  doAssert createPipe(keysRead, p.keys, sa, 0) != 0
  doAssert createPipe(p.screen, screenWrite, sa, 0) != 0
  let r = cCreatePseudoConsole(
    Columns or (Rows shl 16), keysRead, screenWrite, 0, addr p.console
  )
  doAssert r == 0, "CreatePseudoConsole: " & $r
  discard closeHandle(keysRead)
  discard closeHandle(screenWrite)
  createThread(p.reader, drain, p.screen)

proc newFileHandle(path: string): Handle =
  var sa = SECURITY_ATTRIBUTES(nLength: int32(sizeof(SECURITY_ATTRIBUTES)))
  sa.bInheritHandle = 1
  result = createFileW(
    newWideCString(path),
    GENERIC_WRITE,
    FILE_SHARE_READ or FILE_SHARE_WRITE,
    addr sa,
    CREATE_ALWAYS,
    FILE_ATTRIBUTE_NORMAL,
    0,
  )
  doAssert result != INVALID_HANDLE_VALUE, path & ": " & $getLastError()

proc spawn*(
    p: ConPty, args: openArray[string], dir: string, outPath = "", errPath = ""
): PtyChild =
  ## `args` on the console, with stdout and stderr in the files that are given.
  # A process that is started with Ctrl+C ignored, as below sshd, hands that on.
  doAssert cSetConsoleCtrlHandler(nil, 0) != 0
  var size = 0'u
  discard cInitAttributes(nil, 1, 0, addr size)
  var list = newSeq[byte](int(size))
  doAssert cInitAttributes(addr list[0], 1, 0, addr size) != 0
  doAssert cUpdateAttribute(
    addr list[0], 0, PseudoConsoleAttribute, p.console, uint(sizeof(pointer)), nil, nil
  ) != 0
  let outH =
    if outPath.len > 0:
      newFileHandle(outPath)
    else:
      Handle(0)
  let errH =
    if errPath.len > 0:
      newFileHandle(errPath)
    else:
      Handle(0)
  var si: StartupInfoEx
  si.info.cb = int32(sizeof(StartupInfoEx))
  # For each handle that is 0 the console gives its own. Without the flag the
  # child gets this process's, and an invalid handle stays one.
  si.info.dwFlags = STARTF_USESTDHANDLES
  si.info.hStdInput = Handle(0)
  si.info.hStdOutput = outH
  si.info.hStdError = errH
  si.attributes = addr list[0]
  var pi: PROCESS_INFORMATION
  let ok = cCreateProcessW(
    newWideCString(args[0]),
    newWideCString(winQuoteCmdLine(args)),
    nil,
    nil,
    1,
    ExtendedStartupInfoPresent,
    nil,
    newWideCString(dir),
    addr si,
    addr pi,
  )
  let e = getLastError()
  for h in [outH, errH]:
    if h != 0:
      discard closeHandle(h)
  doAssert ok != 0, "CreateProcess " & args[0] & ": Windows error " & $e
  discard closeHandle(pi.hThread)
  PtyChild(pid: int(pi.dwProcessId), process: pi.hProcess)

const
  CtrlC* = "\x03"
  CtrlBreak* = "\x1b[3;70;3;1;8;1_"
    ## The key itself (VK_CANCEL, down, with Ctrl): no character means it. It is the
    ## form that Windows' own terminal sends each key in.

proc typeKeys*(p: ConPty, text: string) =
  ## Keys, as a terminal sends them.
  var n: int32 = 0
  doAssert writeFile(p.keys, unsafeAddr text[0], int32(text.len), addr n, nil) != 0

proc closeConsole*(p: var ConPty) =
  ## The window closed: every process on the console gets CTRL_CLOSE_EVENT.
  if p.console != nil:
    cClosePseudoConsole(p.console)
    p.console = nil
    discard closeHandle(p.keys)
    joinThread(p.reader)
    discard closeHandle(p.screen)

proc waitExit*(c: PtyChild, timeoutMs: int): int =
  ## The exit code, or -1 if the child still runs at the deadline.
  if waitForSingleObject(c.process, int32(timeoutMs)) != WAIT_OBJECT_0:
    return -1
  var code: int32 = 0
  doAssert getExitCodeProcess(c.process, code) != 0
  int(code)

proc finish*(c: var PtyChild) =
  ## Ended if it still runs.
  if c.process != 0:
    discard terminateProcess(c.process, 1)
    discard closeHandle(c.process)
    c.process = 0
