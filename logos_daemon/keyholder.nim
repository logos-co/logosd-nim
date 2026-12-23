## `logos_keyholder`: the key holder of logosd's hardened signing mode,
## `remote.signing = "key-holder"` (Tier 5 step 5-7a-1; DECISIONS G410; owner
## decision B1; 5-7a plan §3.6). docs/REMOTE.md, "Who signs".
##
## logosd starts it with `--session=<dir> --parent=<logosd's pid>` and one end
## of a socket pair as fd 3, and relays every TLS process's sign request to it
## there (`signsvc.HolderRelay`). The holder:
##
## 1. binds its life to logosd's first (`parentwatch`, as the Module Host
##    does), and exits when logosd is gone: fd 3 at its end, or another parent;
## 2. loads the key from `<session>/remote/credential/key.p8` itself
##    (`credential.loadCredentialKey`): logosd never opens that file in this
##    mode;
## 3. answers each `holder_sign` with the same checks logosd's own service
##    runs (`signsvc.signWith`: `checkSignInput` for the role logosd names,
##    then a rate limit of its own, 100 a second with bursts of 200 [IMPL]);
## 4. keeps its own count of signatures and refusals in
##    `<session>/remote/keyholder.count`, carried over from its earlier runs,
##    written every 60 s while it changes and at its exit [IMPL]. On Windows the
##    Job Object ends it at once with a logosd that is killed or crashes, and what
##    it counted since the last write is lost. logosd neither writes nor reads the
##    file; `logosctl remote credential show` prints it.
##
## What the mode gives, and what it does not: docs/REMOTE.md. Any other message
## on fd 3, or one that does not decode, ends the holder (exit 1).
##
## The test hook (`-d:lcnTestHooks` only; DECISIONS G410, D27): with
## `LCN_TEST_HOLDER_LIMIT_FROZEN=1` in its environment, the holder's limit reads
## one time, its start's, for every answer, so a burst over the limit is exact
## however slowly the build serves it [IMPL]. logosd starts the holder with an
## empty environment (`remoteside.spawnKeyHolder`; on Windows `SystemRoot` and an
## empty `PATH`), so only a test that is the holder's parent can select it.

{.push raises: [].}

import std/[atomics, os, strutils]
from std/cmdline import commandLineParams
import results
import logos_sdk_common/base/[entrymarks, parentwatch, testhooks]
import logos_core/remote/carrier
import logos_core/transport/tls/mldsa65
import ./[credential, session, signsvc]

when defined(posix):
  import std/posix
elif defined(windows):
  import std/winlean
  import logos_core/transport/io/sock except OsError
  from logos_core/transport/io/winhandoff import
    disableBackupPrivileges, ignoreConsoleSignals
  import ./winutil

testHooksMarker("keyholder")

const
  ChannelFd* = cint(3) ## the socket pair to logosd (POSIX)
  SessionFlag* = "--session="
  ParentHandleFlag* = "--parent-handle="
  CarrierFlag* = "--carrier="
  PollMs = 1000 ## [IMPL] how often the holder looks at its parent and its count

when defined(lcnTestHooks):
  const FrozenLimitVariable = "LCN_TEST_HOLDER_LIMIT_FROZEN"
    ## The test hook's variable; `1` selects it.

var stopFlag: Atomic[bool]

when defined(posix):
  proc onStop(sig: cint) {.noconv, lcnOwnRuntime: "this program's signal handler".} =
    stopFlag.store(true)

elif defined(windows):
  var winStopEv: Atomic[uint]
  var winParentGone: Atomic[bool]

  proc onWinCtrl(
      ctrlType: uint32
  ): WINBOOL {.stdcall, lcnOwnRuntime: "this program's console control handler".} =
    # Ctrl+C and Ctrl+Break are logosd's (G746): `ignoreConsoleSignals` takes them.
    if ctrlType == WIN_CTRL_CLOSE_EVENT:
      stopFlag.store(true)
      let ev = winStopEv.load
      if ev != 0:
        discard winSetEvent(ev)
      # Windows ends the process when this returns for the window's close, so it
      # does not: the main thread writes the count, and its exit is the process's.
      while true:
        winlean.sleep(WIN_INFINITE)
    0

  proc parentWatchMain(h: uint) {.thread.} =
    discard winWaitHandle(h, WIN_INFINITE)
    winParentGone.store(true)
    let ev = winStopEv.load
    if ev != 0:
      discard winSetEvent(ev)

proc say(msg: string) =
  try:
    stderr.writeLine("logos_keyholder: " & msg)
  except IOError:
    discard

proc ended(msg: string, code = 1) {.noreturn.} =
  if msg.len > 0:
    say(msg)
  quit(code)

proc writeAll(fd: cint, data: openArray[byte]): bool =
  var off = 0
  while off < data.len:
    when defined(posix):
      let n = posix.write(fd, unsafeAddr data[off], data.len - off)
      if n < 0:
        if errno == posix.EINTR:
          continue
        return false
      off += n
    elif defined(windows):
      let n = sockSend(fd, unsafeAddr data[off], csize_t(data.len - off))
      if n > 0:
        off += int(n)
        continue
      if not wouldBlock(n):
        return false
      let w = winWaitSocket(fd, true, 5_000)
      if w.isErr or not w.get[0]:
        return false
  true

proc sessionArg(args: openArray[string]): Opt[Session] =
  for a in args:
    if a.len > SessionFlag.len and a.startsWith(SessionFlag):
      let dir = a[SessionFlag.len .. ^1]
      if dir.isAbsolute:
        return Opt.some(Session(dir: dir))
  Opt.none(Session)

when defined(windows):
  proc uintArg(args: openArray[string], flag: string): Opt[uint] =
    for a in args:
      if a.len > flag.len and a.startsWith(flag):
        try:
          return Opt.some(uint(parseBiggestUInt(a[flag.len .. ^1])))
        except ValueError:
          return Opt.none(uint)
    Opt.none(uint)

proc runKeyHolder*() {.noreturn.} =
  ## The whole program.
  when defined(posix):
    discard signal(SIGPIPE, SIG_IGN)
  let args = commandLineParams()
  let parent = parentArg(args).valueOr:
    ended("no --parent=<pid> argument", 2)
  when defined(posix):
    bindToParent(parent).isOkOr:
      ended(error)
    let chanFd = ChannelFd
    if fcntl(chanFd, F_GETFD) < 0:
      ended("no channel on fd 3", 2)
    discard fcntl(chanFd, F_SETFD, FD_CLOEXEC)
  elif defined(windows):
    disableBackupPrivileges().isOkOr: # [G332] as logosd and a Module Host do
      ended(error)
    ignoreConsoleSignals().isOkOr: # [G746] as a Module Host does
      ended(error)
    let carrierOpt = uintArg(args, CarrierFlag)
    if carrierOpt.isNone:
      ended("no --carrier=<fd> argument", 2)
    let chanFd = cint(carrierOpt.get)
    if fdOpen(chanFd) != 0:
      ended("no open channel on --carrier", 2)
    discard setFlags(chanFd)
    let stopEv = winCreateEvent()
    if stopEv == 0:
      ended("cannot create stop event", 1)
    winStopEv.store(stopEv)
    discard setConsoleCtrlHandler(onWinCtrl, true)
    let parentH = uintArg(args, ParentHandleFlag).get(0)
    var watchThread: Thread[uint]
    if parentH != 0:
      if winGetProcessId(parentH) != uint32(parent):
        ended("logosd is gone", 1)
      if winWaitHandle(parentH, 0) != WIN_WAIT_TIMEOUT:
        ended("logosd is gone", 1)
      try:
        createThread(watchThread, parentWatchMain, parentH)
      except ResourceExhaustedError:
        ended("cannot start parent watcher", 1)
    elif not winProcessAlive(parent):
      ended("logosd is gone", 1)
  let s = sessionArg(args).valueOr:
    ended("no --session=<absolute directory> argument", 2)
  let key = loadCredentialKey(s.credentialDir).valueOr:
    ended(error)
  var count = readHolderCount(s).valueOr:
    ended(error)
  var c = count.get(SignCount())
  var limit = newRateLimit(HolderRate, HolderBurst)
  when defined(lcnTestHooks):
    let frozenNs =
      if getEnv(FrozenLimitVariable) == "1":
        monoNs()
      else:
        -1'i64
  when defined(posix):
    discard signal(SIGTERM, onStop)
    discard signal(SIGINT, onStop)
  var reader = newRchReader()
  var buf = newSeq[byte](64 * 1024)
  var saved = c
  var lastSave = monoNs()

  proc save(force: bool) =
    let now = monoNs()
    if saved != c and (force or now - lastSave >= int64(HolderCountEveryMs) * 1_000_000):
      writeHolderCount(s, c).isOkOr:
        say(error)
      saved = c
      lastSave = now

  proc stop(msg: string, code: int) {.noreturn.} =
    save(true)
    key.free()
    when defined(windows):
      discard fdClose(chanFd)
    ended(msg, code)

  while true:
    if stopFlag.load:
      stop("", 0)
    when defined(posix):
      if int(getppid()) != parent:
        stop("logosd is gone", 1)
      var pfd = TPollfd(fd: chanFd, events: POLLIN)
      let r = poll(addr pfd, 1, PollMs)
      if r < 0:
        if errno == posix.EINTR:
          continue
        stop("cannot wait on the channel", 1)
      let readable = r > 0
    elif defined(windows):
      if winParentGone.load or (parentH == 0 and not winProcessAlive(parent)):
        stop("logosd is gone", 1)
      let polled = winWaitSocket(chanFd, false, PollMs, stopEv)
      if polled.isErr:
        stop("cannot wait on the channel", 1)
      let (readable, _) = polled.get
      if stopFlag.load:
        stop("", 0)
      if winParentGone.load:
        stop("logosd is gone", 1)
    if readable:
      when defined(posix):
        let n = posix.read(chanFd, addr buf[0], buf.len)
        if n < 0:
          if errno == posix.EINTR or errno == posix.EAGAIN:
            continue
          stop("cannot read the channel", 1)
        if n == 0:
          stop("", 0) # logosd closed the channel: an orderly end
      elif defined(windows):
        let n = sockRecv(chanFd, addr buf[0], csize_t(buf.len))
        if n < 0:
          if wouldBlock(n):
            continue
          if cint(-n) == sock.ECONNRESET:
            stop("", 0)
          stop("cannot read the channel", 1)
        if n == 0:
          stop("", 0)
      let frames = reader.feed(buf.toOpenArray(0, int(n) - 1)).valueOr:
        stop("a frame over the channel's limit", 1)
      for body in frames:
        let m = decodeMessage(body).valueOr:
          stop("a frame that is not a channel message: " & error, 1)
        if m.kind != LcnRchMessageKind.lcn_Rch_holder_sign:
          stop("a channel message that is not holder_sign", 1)
        let h = m.arm_lcn_Rch_holder_sign
        let now =
          when defined(lcnTestHooks):
            if frozenNs >= 0:
              frozenNs
            else:
              monoNs()
          else:
            monoNs()
        let res = signWith(key, roleOf(h.role), h.alg, h.input, limit, c, now)
        let f = frameOf(signAnswer(h.id, res)).valueOr:
          stop(error, 1)
        if not writeAll(chanFd, f):
          stop("logosd is gone", 1)
    save(false)

{.pop.}
