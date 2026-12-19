## `logosctl daemon start`'s process part (Tier 5; DECISIONS G88's third
## follow-up, G560; docs/DAEMON.md §13): which logosd, the log, the
## environment, the detached spawn and the early exit. The waits are the
## shell's (`logosctl.nim`), over its socket client; the start list's rule
## is `startwait`'s.
##
## - **Which logosd.** The `logosd` beside logosctl's own program once its
##   links are resolved, as logosd finds its Module Host (G294), resolved in
##   turn and checked as `module_host` is (`checkProgramFile`): a regular
##   executable file of this user or root, writable by its owner only. The
##   flake puts a link to its logosd in logosctl's `bin/`; a relocatable
##   archive puts both in one directory (G145). Never a PATH lookup, never a
##   path compiled in, never one from the environment.
## - **The log.** `<session>/logs/logosd.log`, 0600 in a 0700 `logs/`, made
##   new at each start; the last three earlier ones are kept as
##   `logosd.log.1` (the newest) to `.3`. The shell rotates them holding the
##   session lock, so a start refused because logosd runs never moves that
##   logosd's log.
## - **The environment.** Only what logosd reads: `HOME`, the names the
##   session's daemon-config gives its Module Hosts (`runtime.module_host_env`
##   and any `runtime.host_programs[*].env`, R4; programs without `env` still
##   receive zero forwarded variables when `logosd` spawns them), and the
##   sanitizer settings logosd passes on to its remote program
##   (`sanitizervars`, G442), each when set here. Not `LOGOSCTL_SESSION_DIR`:
##   `--session-dir=` names the session. Nothing else, `PATH` and every
##   test-hook variable included.
## - **The spawn.** `daemonspawn.c`: a session of its own, the session
##   directory as its working directory, the file mask 077, fd 0 from
##   /dev/null, the log on 1 and 2, no other descriptor, every signal at its
##   default and none blocked. logosctl stays its parent until it exits, so an
##   early exit is reaped and its status reported; then logosd is reparented.
## - **The log's tail,** shown after a failed start, is cleaned as logosd
##   cleans its own lines (`logtext.oneLine`) and bounded: Module Hosts write
##   to the same file, and no rule binds what a module prints.

{.push raises: [].}

import std/[os, strutils]
import results
import logos_sdk_common/base/logtext
import ../session
import logos_core/durable
from logos_core/runtime/host_config import checkProgramFile
from logos_core/runtime/sanitizervars import SanitizerVars

when defined(posix):
  import std/posix

  var O_NOFOLLOW {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
  proc cRename(src, dst: cstring): cint {.importc: "rename", header: "<stdio.h>".}
elif defined(windows):
  import std/[monotimes, times, winlean]
  import logos_core/transport/io/sock except OsError
  import logos_core/transport/io/winhandoff
  import ../winutil

export results

const
  LogosdName* = when defined(windows): "logosd.exe" else: "logosd"
    ## [G560] its file beside logosctl's
  TailLines* = 20 ## [IMPL] the lines of the log a failed start prints
  TailBytes = 16 * 1024 ## [IMPL] read from the log's end for them
  TailLineBytes = 400 ## [IMPL] each shown line's bound

when defined(posix):
  {.compile: "daemonspawn.c".}

  const DaemonSpawnHeader = currentSourcePath().parentDir / "daemonspawn.h"

  proc cDaemonSpawn(
    path: cstring, argv, envp: cstringArray, dir: cstring, log: cint, pid: ptr cint
  ): cint {.importc: "lcn_daemon_spawn", header: DaemonSpawnHeader.}
    ## [I147] The one declaration of `daemonspawn.c`'s spawn, compiled
    ## against its header.

  proc realPath(p: string): Result[string, string] =
    var buf: array[4096, char]
    if realpath(cstring(p), cast[cstring](addr buf[0])) == nil:
      return err(p & ": " & $strerror(errno))
    ok($cast[cstring](addr buf[0]))

  proc logosdProgram*(): Result[string, string] =
    ## [G560] logosd's program: `logosd` beside this program, both resolved,
    ## and checked as `module_host` is. An error names the path looked at.
    var own: string
    try:
      own = getAppFilename()
    except OSError as e:
      return err("logosctl's own program cannot be found: " & e.msg)
    let resolved = ?realPath(own).mapErr(
      proc(e: string): string =
        "logosctl's own program cannot be resolved: " & e
    )
    let beside = resolved.parentDir / LogosdName
    let path = realPath(beside).valueOr:
      return err("no logosd beside logosctl: " & error)
    checkProgramFile("logosd (" & path & ")", path).isOkOr:
      return err(error)
    ok(path)

  proc rotate(s: Session): Result[void, string] =
    ## `logosd.log.2` to `.3`, `.1` to `.2`, `logosd.log` to `.1`, each
    ## replacing the next.
    for n in countdown(OldLogs - 1, 0):
      let src =
        if n == 0:
          s.logPath
        else:
          s.oldLogPath(n)
      if entryExists(src) and cRename(cstring(src), cstring(s.oldLogPath(n + 1))) != 0:
        return err("cannot keep the previous log " & src & ": " & $strerror(errno))
    ok()

  proc openLog*(s: Session): Result[cint, string] =
    ## [G560] `logs/` made owner-only, the earlier logs rotated (`rotate`) and
    ## a new `logosd.log` made, 0600, exclusively: never a link followed. Its
    ## descriptor, close-on-exec. The caller holds the session lock.
    ensurePrivateDir(s.logsDir).isOkOr:
      return err("the log directory: " & error)
    ?rotate(s)
    let fd = posix.open(
      cstring(s.logPath),
      O_WRONLY or O_CREAT or O_EXCL or O_APPEND or O_CLOEXEC or O_NOFOLLOW,
      0o600,
    )
    if fd < 0:
      return err("cannot make " & s.logPath & ": " & $strerror(errno))
    ok(fd)

  proc daemonEnv*(hostNames: openArray[string]): seq[string] =
    ## [G560] `NAME=value` for `HOME`, `hostNames` and `SanitizerVars`, each
    ## once and only when set here. Never `LOGOSCTL_SESSION_DIR`, even when the
    ## configuration names it: `--session-dir=` is the session.
    var seen = @[SessionEnv]
    for group in [@["HOME"], @hostNames, @SanitizerVars]:
      for n in group:
        if n in seen or n.len == 0 or '=' in n:
          continue
        seen.add(n)
        if existsEnv(n):
          result.add(n & "=" & getEnv(n))

  proc spawnDaemon*(
      program: string,
      args: openArray[string],
      env: openArray[string],
      dir: string,
      log: cint,
  ): Result[Pid, string] =
    ## [G560] `program args` detached in `dir` (`daemonspawn.c`), with exactly
    ## `env`.
    var all = @[program]
    all.add(@args)
    let argv = allocCStringArray(all)
    let envp = allocCStringArray(env)
    var pid: cint = -1
    let r = cDaemonSpawn(cstring(program), argv, envp, cstring(dir), log, addr pid)
    deallocCStringArray(argv)
    deallocCStringArray(envp)
    if r == -ENOSYS:
      return err("this platform's posix_spawn cannot start a session")
    if r != 0:
      return err("cannot start " & program & ": " & $strerror(-r))
    if pid <= 1:
      return err("cannot start " & program & ": no pid")
    ok(Pid(pid))

  proc reaped*(pid: Pid): Opt[int] =
    ## [G560] logosd's exit status once it has ended: its code, or 128 plus
    ## the signal that ended it. None while it runs.
    var status: cint
    let r = waitpid(pid, status, WNOHANG)
    if r != pid:
      return Opt.none(int)
    if WIFEXITED(status):
      Opt.some(int(WEXITSTATUS(status)))
    elif WIFSIGNALED(status):
      Opt.some(128 + int(WTERMSIG(status)))
    else:
      Opt.none(int)

elif defined(windows):
  type SpawnedDaemon* = object
    pid*: int
    procHandle*: uint64
    threadHandle*: uint64

  proc logosdProgram*(): Result[string, string] =
    ## [G560; M12] `logosd.exe` beside `logosctl.exe`, once links are
    ## resolved, and checked as `module_host` is.
    var own: string
    try:
      own = getAppFilename()
    except OSError as e:
      return err("logosctl's own program cannot be found: " & e.msg)
    let resolved = ?winResolvedPath(own).mapErr(
      proc(e: string): string =
        "logosctl's own program cannot be resolved: " & e
    )
    let beside = resolved.parentDir / LogosdName
    let path = winResolvedPath(beside).valueOr:
      return err("no logosd beside logosctl: " & error)
    checkProgramFile("logosd (" & path & ")", path).isOkOr:
      return err(error)
    ok(path)

  const
    ErrorAccessDenied = 5'i32
    ErrorSharingViolation = 32'i32
    RotateRetryMs = 2_000
      ## [IMPL] as core's `durable` waits (`ReplaceRetryMs`): a file that a
      ## reader, an indexer or a virus scanner has open without delete sharing
      ## cannot be renamed until it closes it.

  proc rotate(s: Session): Result[void, string] =
    let until = getMonoTime() + initDuration(milliseconds = RotateRetryMs)
    for n in countdown(OldLogs - 1, 0):
      let src =
        if n == 0:
          s.logPath
        else:
          s.oldLogPath(n)
      if entryExists(src):
        let dst = s.oldLogPath(n + 1)
        while moveFileExW(
          newWideCString(src),
          newWideCString(dst),
          MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH,
        ) == 0
        :
          let e = getLastError()
          let busy = e in [ErrorAccessDenied, ErrorSharingViolation]
          if not busy or getMonoTime() >= until:
            return err(
              "cannot keep the previous log " & src & ": Windows error " & $e &
                (if busy: " (another program may have it open)" else: "")
            )
          sleep(20)
    ok()

  proc openLog*(s: Session): Result[Handle, string] =
    ensurePrivateDir(s.logsDir).isOkOr:
      return err("the log directory: " & error)
    ?rotate(s)
    winOpenExclWrite(s.logPath, inherit = true, shareDelete = true)

  proc daemonEnv*(hostNames: openArray[string]): seq[string] =
    ## [G560; M12] Preserves `SystemRoot`, `USERPROFILE`, `HOME`, `hostNames`,
    ## and `SanitizerVars`, each once and only when set here.
    var seen = @[SessionEnv]
    for group in [@["SystemRoot", "USERPROFILE", "HOME"], @hostNames, @SanitizerVars]:
      for n in group:
        if n in seen or n.len == 0 or '=' in n:
          continue
        seen.add(n)
        if existsEnv(n):
          result.add(n & "=" & getEnv(n))

  proc spawnDaemon*(
      program: string,
      args: openArray[string],
      env: openArray[string],
      dir: string,
      log: Handle,
  ): Result[SpawnedDaemon, string] =
    let nullH = ?winOpenNullRead(inherit = true)
    defer:
      discard closeHandle(nullH)
    var all = @[program]
    all.add(@args)
    let cmdline = winQuoteCmdLine(all)
    let spawned = spawnProcessEx(
      program,
      cmdline,
      env,
      inheritEnv = false,
      handles = @[uint64(nullH), uint64(log)],
      workdir = dir,
      useStdHandles = true,
      stdinH = uint64(nullH),
      stdoutH = uint64(log),
      stderrH = uint64(log),
      # A console with no window: logosd is off the starter's, and what it starts
      # shares this one, where without any each would open a window of its own.
      extraFlags = WIN_CREATE_NO_WINDOW or WIN_CREATE_NEW_PROCESS_GROUP,
    )
    if spawned.isErr:
      return err("cannot start " & program & ": " & spawned.error)
    let sp = spawned.get
    if sp.pid <= 1'u32:
      var tmp = sp
      closeProcess(tmp)
      return err("cannot start " & program & ": no pid")
    ok(
      SpawnedDaemon(
        pid: int(sp.pid), procHandle: sp.procHandle, threadHandle: sp.threadHandle
      )
    )

  proc reaped*(d: SpawnedDaemon): Opt[int] =
    if d.procHandle == 0'u64:
      return Opt.none(int)
    var code: uint32 = 0
    if winWaitProcess(uint(d.procHandle), 0'u32, addr code) == 0:
      return Opt.some(int(code))
    Opt.none(int)

  proc closeSpawned*(d: var SpawnedDaemon) =
    if d.threadHandle != 0'u64:
      discard winCloseHandle(uint(d.threadHandle))
      d.threadHandle = 0'u64
    if d.procHandle != 0'u64:
      discard winCloseHandle(uint(d.procHandle))
      d.procHandle = 0'u64

func cleanTail*(text: string, lines = TailLines): string =
  ## [G560] The last `lines` lines of `text`, each made one line with no
  ## control character (`oneLine`) and cut to `TailLineBytes`.
  var xs = text.strip(leading = false).splitLines
  if xs.len > lines:
    xs = xs[^lines .. ^1]
  for x in xs.mitems:
    x = capped(oneLine(x), TailLineBytes)
  xs.join("\n")

proc logTail*(path: string, lines = TailLines): string =
  ## [G560] `cleanTail` of the log's last 16 KiB, or "" when it cannot be
  ## read.
  var text: string
  try:
    var f: File
    if not f.open(path, fmRead):
      return ""
    defer:
      f.close()
    let size = f.getFileSize
    if size > TailBytes:
      f.setFilePos(size - TailBytes)
    text = f.readAll
    if size > TailBytes:
      let nl = text.find('\n')
      text =
        if nl >= 0:
          text[nl + 1 .. ^1]
        else:
          "" # cut by the window
  except IOError, OSError:
    return ""
  cleanTail(text, lines)

{.pop.}
