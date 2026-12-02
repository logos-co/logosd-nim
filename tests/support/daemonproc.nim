## logosd and logosctl as child processes, for `test_logosd` (Tier 4b step
## 4b-6; plan §4.4). Spawned with `posix_spawn`, never `fork`; stdout and
## stderr go to files in the case's directory, so a chatty child never
## blocks. Every pid is registered: `killAll` (and an exit procedure, if the
## test process dies) ends what is left with SIGKILL.

import std/[exitprocs, monotimes, os, strutils, times]
import logos_core/testing/signals

when defined(posix):
  import std/posix
  var environ {.importc.}: cstringArray
elif defined(windows):
  import std/[envvars, winlean]
  import logos_core/transport/io/[sock, winhandoff]
  import ../../logos_daemon/winutil

type
  Child* = object
    when defined(posix):
      pid*: Pid
    else:
      pid*: int
      procHandle*: uint64
      threadHandle*: uint64
      logosd: bool ## `stopChild` signals it by its test build's event
    outPath*, errPath*: string

  Ran* = object ## A finished one-shot run.
    code*: int
    stdout*, stderr*: string

const MaxTrackedPids = 128

when defined(posix):
  var running: array[MaxTrackedPids, Pid]
  var runningLen: int

  proc killAll*() =
    for i in 0 ..< runningLen:
      let pid = running[i]
      if pid > 0:
        discard signalPid(pid, SIGKILL)
        var status: cint
        discard waitpid(pid, status, 0)
    runningLen = 0

elif defined(windows):
  type TrackedWin = object
    pid: int
    procHandle: uint64
    threadHandle: uint64

  var running: array[MaxTrackedPids, TrackedWin]
  var runningLen: int

  proc closeTracked(t: var TrackedWin) =
    if t.threadHandle != 0'u64:
      discard winCloseHandle(uint(t.threadHandle))
      t.threadHandle = 0'u64
    if t.procHandle != 0'u64:
      discard winCloseHandle(uint(t.procHandle))
      t.procHandle = 0'u64

  proc killAll*() =
    for i in 0 ..< runningLen:
      if running[i].procHandle != 0'u64:
        discard terminateProcess(Handle(running[i].procHandle), 1)
        var code: uint32 = 0
        discard winWaitProcess(uint(running[i].procHandle), 5_000'u32, addr code)
      closeTracked(running[i])
    runningLen = 0

addExitProc(killAll)

when defined(windows):
  proc protectedSelfOnly*(path: string): bool =
    ## The counterpart of mode 0600 or 0700: this user owns `path`, its DACL is
    ## its own (protected, so none of the parent's entries) and names nobody
    ## else, and it is no link.
    var info: WinFileInfo
    winFileInfo(cstring(path), addr info) == 0 and
      (info.is_owner_self != 0 or winOwnerIsCurrentDefault(path)) and
      info.dacl_protected_self_only != 0 and info.is_reparse == 0

proc envWith(overrides: openArray[(string, string)]): seq[string] =
  when defined(posix):
    var i = 0
    while environ[i] != nil:
      let kv = $environ[i]
      var keep = true
      for (k, _) in overrides:
        if kv.startsWith(k & "="):
          keep = false
      if keep:
        result.add(kv)
      inc i
    for (k, v) in overrides:
      result.add(k & "=" & v)
    when defined(asan) and compileOption("mm", "refc"):
      # A refc child under ASan: no stack-use-after-return detection (plan §4).
      var found = false
      for j in 0 ..< result.len:
        if result[j].startsWith("ASAN_OPTIONS="):
          result[j].add(":detect_stack_use_after_return=0")
          found = true
      if not found:
        result.add("ASAN_OPTIONS=detect_stack_use_after_return=0")
  elif defined(windows):
    for (k, v) in envPairs():
      var keep = true
      for (ok, _) in overrides:
        if k.toLowerAscii == ok.toLowerAscii:
          keep = false
          break
      if keep:
        result.add(k & "=" & v)
    for (k, v) in overrides:
      result.add(k & "=" & v)

when defined(windows):
  proc openChildLog(path: string): Handle =
    var sa: SECURITY_ATTRIBUTES
    sa.nLength = int32(sizeof(SECURITY_ATTRIBUTES))
    sa.bInheritHandle = 1
    let h = createFileW(
      newWideCString(path),
      GENERIC_WRITE,
      FILE_SHARE_READ or FILE_SHARE_WRITE,
      addr sa,
      CREATE_ALWAYS,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    doAssert h != INVALID_HANDLE_VALUE,
      "open " & path & ": Windows error " & $getLastError()
    h

proc spawnChild*(
    exe: string,
    args: openArray[string],
    dir, name: string,
    env: openArray[(string, string)] = [],
    channel: cint = -1,
): Child =
  ## Runs `exe args` with stdout and stderr in `dir/name.out` and `.err`, and
  ## `channel`, when given, as its fd 3 (or `--carrier=<fd>` on Windows).
  result.outPath = dir / (name & ".out")
  result.errPath = dir / (name & ".err")
  when defined(posix):
    var fa: Tposix_spawn_file_actions
    doAssert posix_spawn_file_actions_init(fa) == 0
    # dup2 onto itself would keep close-on-exec: a channel already at 3 moves first.
    let src =
      if channel == 3:
        dup(channel)
      else:
        channel
    if src >= 0:
      doAssert posix_spawn_file_actions_adddup2(fa, src, 3) == 0
    doAssert posix_spawn_file_actions_addopen(
      fa, 1, cstring(result.outPath), O_WRONLY or O_CREAT or O_TRUNC, 0o600
    ) == 0
    doAssert posix_spawn_file_actions_addopen(
      fa, 2, cstring(result.errPath), O_WRONLY or O_CREAT or O_TRUNC, 0o600
    ) == 0
    var attr: Tposix_spawnattr
    doAssert posix_spawnattr_init(attr) == 0
    var all = @[exe]
    all.add(@args)
    let argv = allocCStringArray(all)
    let envp = allocCStringArray(envWith(env))
    let r = posix_spawn(result.pid, cstring(exe), fa, attr, argv, envp)
    deallocCStringArray(argv)
    deallocCStringArray(envp)
    discard posix_spawn_file_actions_destroy(fa)
    discard posix_spawnattr_destroy(attr)
    if src >= 0 and src != channel:
      discard posix.close(src)
    doAssert r == 0, "posix_spawn " & exe & ": " & $strerror(r)
    doAssert runningLen < MaxTrackedPids, "too many tracked child processes"
    running[runningLen] = result.pid
    inc runningLen
  elif defined(windows):
    let outH = openChildLog(result.outPath)
    let errH = openChildLog(result.errPath)
    let nullH = winOpenNullRead(inherit = true).expect("NUL")
    defer:
      discard closeHandle(outH)
      discard closeHandle(errH)
      discard closeHandle(nullH)
    var all = @[exe]
    var hasParent = false
    var hasParentHandle = false
    var hasCarrier = false
    var i = 0
    while i < args.len:
      let a = args[i]
      all.add(a)
      if a.startsWith("--parent="):
        hasParent = true
      elif a.startsWith("--parent-handle="):
        hasParentHandle = true
      elif a.startsWith("--carrier="):
        hasCarrier = true
      inc i
    var handles = @[uint64(nullH), uint64(outH), uint64(errH)]
    var parentH: uint64 = 0
    if channel >= 0:
      handles.add(uint64(channel))
      if not hasCarrier:
        all.add("--carrier=" & $channel)
      if hasParent and not hasParentHandle:
        parentH = duplicateRuntimeHandle(inherit = true).expect("parent handle")
        handles.add(parentH)
        all.add("--parent-handle=" & $parentH)
    defer:
      if parentH != 0'u64:
        discard winCloseHandle(uint(parentH))
    let sp = spawnProcessEx(
        exe,
        winQuoteCmdLine(all),
        envWith(env),
        inheritEnv = false,
        handles = handles,
        useStdHandles = true,
        stdinH = uint64(nullH),
        stdoutH = uint64(outH),
        stderrH = uint64(errH),
        extraFlags = WIN_CREATE_NEW_PROCESS_GROUP,
      )
      .expect("spawnProcessEx " & exe)
    result.pid = int(sp.pid)
    result.procHandle = sp.procHandle
    result.threadHandle = sp.threadHandle
    result.logosd = exe.extractFilename.startsWith("logosd")
    doAssert runningLen < MaxTrackedPids, "too many tracked child processes"
    running[runningLen] = TrackedWin(
      pid: result.pid, procHandle: sp.procHandle, threadHandle: sp.threadHandle
    )
    inc runningLen

when defined(posix):
  func exitOf(status: cint): int =
    if WIFEXITED(status):
      int(WEXITSTATUS(status))
    elif WIFSIGNALED(status):
      128 + int(WTERMSIG(status))
    else:
      -1

  proc forget(pid: Pid) =
    for i in 0 ..< runningLen:
      if running[i] == pid:
        dec runningLen
        running[i] = running[runningLen]
        running[runningLen] = 0
        return

elif defined(windows):
  proc forget(pid: int) =
    for i in 0 ..< runningLen:
      if running[i].pid == pid:
        closeTracked(running[i])
        dec runningLen
        running[i] = running[runningLen]
        running[runningLen] = TrackedWin()
        return

  proc reaped(c: Child): bool =
    ## `c` has been waited for, so its handle is closed and its number may be
    ## another's by now: the counterpart of `waitpid`'s ECHILD.
    for i in 0 ..< runningLen:
      if running[i].pid == c.pid and running[i].procHandle == c.procHandle:
        return false
    true

proc waitExit*(c: Child, timeoutMs: int): int =
  ## The exit code, or -1 if the child still runs at the deadline.
  when defined(posix):
    let until = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while true:
      var status: cint
      let r = waitpid(c.pid, status, WNOHANG)
      if r == c.pid:
        forget(c.pid)
        return exitOf(status)
      if r < 0:
        forget(c.pid)
        return -1
      if getMonoTime() >= until:
        return -1
      sleep(10)
  elif defined(windows):
    if c.reaped:
      return -1
    var code: uint32 = 0
    if winWaitProcess(uint(c.procHandle), uint32(max(0, timeoutMs)), addr code) == 0:
      forget(c.pid)
      return int(code)
    -1

proc alive*(c: Child): bool =
  when defined(posix):
    var status: cint
    waitpid(c.pid, status, WNOHANG) == 0
  elif defined(windows):
    if c.reaped:
      return false
    var code: uint32 = 0
    winWaitProcess(uint(c.procHandle), 0'u32, addr code) != 0

proc stopChild*(c: Child, timeoutMs: int): int =
  ## SIGTERM, then SIGKILL after `timeoutMs`: the exit code. On Windows the one
  ## signal is logosd's test event (`winSignalDaemon`; Ctrl+Break would reach its
  ## Module Hosts too) and Ctrl+Break for any other program. One that cannot be
  ## sent fails the case: no second way hides it.
  when defined(posix):
    discard signalPid(c.pid, SIGTERM)
    result = waitExit(c, timeoutMs)
    if result < 0:
      discard signalPid(c.pid, SIGKILL)
      result = waitExit(c, timeoutMs)
  elif defined(windows):
    let until = getMonoTime() + initDuration(milliseconds = timeoutMs)
    var sent = false
    while not sent and c.alive and getMonoTime() < until:
      sent =
        if c.logosd:
          winSignalDaemon(c.pid)
        else:
          winGenerateCtrlBreak(c.pid)
      if not sent:
        sleep(10) # a logosd that has just started has no event yet
    doAssert sent or not c.alive, "the stop signal to " & $c.pid & " cannot be sent"
    result = waitExit(c, timeoutMs)
    if result < 0 and not c.reaped:
      discard terminateProcess(Handle(c.procHandle), 1)
      result = waitExit(c, timeoutMs)

proc killChild*(c: Child) =
  when defined(posix):
    discard signalPid(c.pid, SIGKILL)
    discard waitExit(c, 10_000)
  elif defined(windows):
    if not c.reaped:
      discard terminateProcess(Handle(c.procHandle), 1)
    discard waitExit(c, 10_000)

proc errText*(c: Child): string =
  try:
    readFile(c.errPath)
  except IOError:
    ""

proc outText*(c: Child): string =
  try:
    readFile(c.outPath)
  except IOError:
    ""

var runs = 0

proc runOnce*(
    exe: string,
    args: openArray[string],
    dir: string,
    env: openArray[(string, string)] = [],
    timeoutMs = 60_000,
): Ran =
  ## A one-shot child to its end (killed at the deadline: code -1).
  inc runs
  let c = spawnChild(exe, args, dir, "run" & $runs, env)
  result.code = waitExit(c, timeoutMs)
  if result.code < 0:
    killChild(c)
  result.stdout = c.outText
  result.stderr = c.errText
