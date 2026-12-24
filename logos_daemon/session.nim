## The session directory of one logosd (Tier 4b step 4b-6; DECISIONS G88,
## G293): where it is, its fixed layout, and its lock. docs/DAEMON.md §2.
##
##   <session>/                 0700  $HOME/.logos-core by default
##     lock                           held by logosd while it runs, and by offline writers;
##                                    it names its holder's pid (G560)
##     daemon-config.cbor       0600  lcn.daemon_config
##     trust.cbor               0600  lcn.package_trust (absent: the compiled-in floor)
##     keys/                    0700  evidence keys and their bindings
##     remote/                  0700  with remote.enabled: trust.cbor (lcn.remote_trust)
##     state/                   0700  trust-mark.cbor, remote-trust-mark.cbor, store/,
##                                    modules/, evidence/
##     work/                    0700  runtime.work_dir; never emptied (restart locks)
##     run/                     0700  recreated at each start: logosctl.sock, ep/
##     logs/                    0700  `logosctl daemon start`'s logosd.log, logosd.log.1 to .3
##
## Every directory is owner-only (`durable.ensurePrivateDir`); a session that
## group or other may access is refused. On Windows each mode is a protected DACL
## for this user alone (DAEMON.md §2).

{.push raises: [].}

import std/[os, strutils]
import results
import logos_core/durable

when defined(posix):
  import std/posix

  import std/importutils
elif defined(windows):
  import std/importutils
  import ./winutil

export results

const
  SessionEnv* = "LOGOSCTL_SESSION_DIR" ## [G88]
  DefaultSessionName* = ".logos-core" ## [G88] under `$HOME`
  DaemonConfigName* = "daemon-config.cbor"
  TrustName* = "trust.cbor"
  TrustMarkName* = "trust-mark.cbor"
  KeysName* = "keys"
  StateName* = "state"
  StoreName* = "store"
  ModulesName* = "modules"
  EvidenceName* = "evidence"
  WorkName* = "work"
  RunName* = "run"
  SocketName* = "logosctl.sock"
  EndpointName* = "ep"
  RemoteName* = "remote" ## [G408] Tier 5 step 5-7a
  RemoteTrustMarkName* = "remote-trust-mark.cbor" ## [G408] under `state/`
  PackagePinsName* = "package-pins.cbor"
    ## [5-8] durable runtime package pins under `state/`
  PackageAutoGrantsName* = "package-auto-grants.cbor"
    ## [5-8] durable auto-grant index for package-backed instances under `state/`
  ModuleInstallConfigName* = "module-install-config.cbor"
    ## [G1190] durable generic per-module install records under `state/`
  HostGroupsName* = "host-groups.cbor"
    ## [G1241] durable runtime host-group admissions, recovery episodes, and quarantine under `state/`
  ViewPairsName* = "view-pairs.cbor" ## [G967 on] the per-app view pairs
  LogsName* = "logs" ## [G560] `logosctl daemon start`'s logs
  LogName* = "logosd.log" ## [G560] under `logs/`, the current start's
  LogosdName* = when defined(windows): "logosd.exe" else: "logosd"
    ## [G560] logosd's file beside logosctl's
  OldLogs* = 3 ## [G560] earlier starts' logs kept: logosd.log.1 (the last) to .3
  MaxHolderBytes = 32 ## [G560] the lock file's holder record, bounded
  HolderPrograms =
    when defined(windows):
      ["logosd.exe", "logosctl.exe", "logosd", "logosctl"]
    else:
      ["logosd", "logosctl"] ## [G560] the programs a record may name
  MaxConfigBytes* = 64 * 1024 * 1024 ## [IMPL] daemon-config.cbor's bound
  SessionBusy* = "another logosd or an offline logosctl command holds this session"

type Session* = object ## A session directory, resolved to an absolute path.
  dir*: string

func configPath*(s: Session): string =
  s.dir / DaemonConfigName

func trustPath*(s: Session): string =
  s.dir / TrustName

func keysDir*(s: Session): string =
  s.dir / KeysName

func stateDir*(s: Session): string =
  s.dir / StateName

func storeDir*(s: Session): string =
  s.dir / StateName / StoreName

func modulesDir*(s: Session): string =
  s.dir / StateName / ModulesName

func evidenceDir*(s: Session): string =
  s.dir / StateName / EvidenceName

func workDir*(s: Session): string =
  s.dir / WorkName

func runDir*(s: Session): string =
  s.dir / RunName

func endpointDir*(s: Session): string =
  s.dir / RunName / EndpointName

func remoteDir*(s: Session): string =
  s.dir / RemoteName

func remoteTrustPath*(s: Session): string =
  ## [G408] `remote/trust.cbor`, the remote trust input.
  s.dir / RemoteName / TrustName

func remoteTrustMarkPath*(s: Session): string =
  s.dir / StateName / RemoteTrustMarkName

func packagePinsPath*(s: Session): string =
  ## [5-8] `state/package-pins.cbor`, durable runtime package pins (0600).
  s.dir / StateName / PackagePinsName

func viewPairsPath*(s: Session): string =
  ## [G967 on] `state/view-pairs.cbor`, the per-app view pairs (0600).
  s.dir / StateName / ViewPairsName

func packageAutoGrantsPath*(s: Session): string =
  ## [5-8] `state/package-auto-grants.cbor`, durable Option 2 auto-grant index (0600).
  s.dir / StateName / PackageAutoGrantsName

func moduleInstallConfigPath*(s: Session): string =
  ## [G1190] `state/module-install-config.cbor`, durable generic install records (0600).
  s.dir / StateName / ModuleInstallConfigName

func hostGroupsPath*(s: Session): string =
  ## [G1241] `state/host-groups.cbor`, durable runtime host-group store (0600).
  s.dir / StateName / HostGroupsName

func logsDir*(s: Session): string =
  ## [G560] `logs/`, made by `logosctl daemon start`.
  s.dir / LogsName

func logPath*(s: Session): string =
  s.dir / LogsName / LogName

func oldLogPath*(s: Session, n = 1): string =
  ## [G560] The log of the `n`th start before the current one, 1 to `OldLogs`.
  s.dir / LogsName / (LogName & "." & $n)

func socketPath*(s: Session, socketDir = ""): string =
  ## The logosctl instance's socket: `run/logosctl.sock`, or in `ctl.socket_dir`.
  (if socketDir.len > 0: socketDir else: s.runDir) / SocketName

proc entryExists*(path: string): bool =
  ## Whether `path` names any directory entry, a socket or a dangling link
  ## included (`fileExists` is true only for regular files).
  when defined(posix):
    var st: Stat
    lstat(cstring(path), st) == 0
  elif defined(windows):
    winEntryExists(path)
  else:
    fileExists(path) or dirExists(path) or symlinkExists(path)

proc resolveSession*(flag = ""): Result[Session, string] =
  ## [G88] `--session-dir`, else `$LOGOSCTL_SESSION_DIR`, else
  ## `$HOME/.logos-core` (Windows: `%USERPROFILE%\.logos-core` when `HOME` is
  ## unset); relative paths are taken from the working directory.
  var dir = flag
  if dir.len == 0:
    dir = getEnv(SessionEnv)
  if dir.len == 0:
    var home = getEnv("HOME")
    when defined(windows):
      if home.len == 0:
        home = getEnv("USERPROFILE")
    if home.len == 0:
      let envHint = when defined(windows): "HOME or USERPROFILE" else: "HOME"
      return
        err("no session directory: set --session-dir, " & SessionEnv & " or " & envHint)
    dir = home / DefaultSessionName
  try:
    when defined(windows):
      if dir.startsWith("\\\\?\\") and not dir.startsWith("\\\\?\\UNC\\"):
        dir = dir[4 .. ^1]
    dir = absolutePath(dir).normalizedPath
  except CatchableError as e:
    return err("the session directory cannot be resolved: " & e.msg)
  ok(Session(dir: dir))

proc privateDirs(s: Session): seq[string] =
  @[s.dir, s.keysDir, s.stateDir, s.storeDir, s.modulesDir, s.evidenceDir, s.workDir]

proc createLayout*(s: Session): Result[void, string] =
  ## [IMPL] Every directory of the layout, 0700, except `run/` (made at start).
  for d in s.privateDirs:
    ensurePrivateDir(d).isOkOr:
      return err("the session directory is not usable: " & error)
  ok()

proc checkSession*(s: Session): Result[void, string] =
  ## [IMPL] The session exists, holds a daemon-config, and every directory of
  ## the layout is owner-only (created when missing, below the root).
  if not dirExists(s.dir):
    return err(s.dir & " is not a session: run logosctl init")
  ensurePrivateDir(s.dir).isOkOr:
    return err("the session directory is not usable: " & error)
  if not fileExists(s.configPath):
    return err(s.dir & " has no " & DaemonConfigName & ": run logosctl init")
  createLayout(s)

type Holder* = object ## [G560] who holds the session lock, as its record says
  pid*: int
  program*: string

proc recordHolder(l: DurableLock) =
  ## [G560] `<pid> <program>` in the lock file, written by the holder once it
  ## has the lock, through the lock's own descriptor: a second open would make
  ## the lock depend on how a filesystem maps `flock` across descriptions. A
  ## record that cannot be written only leaves the holder unnamed.
  when defined(posix):
    privateAccess(DurableLock)
    let text = $getpid() & " " & getAppFilename().extractFilename & "\n"
    if ftruncate(l.fd, 0) == 0:
      discard pwrite(l.fd, unsafeAddr text[0], text.len, 0)
  elif defined(windows):
    privateAccess(DurableLock)
    try:
      var prog = getAppFilename().extractFilename
      if prog.toLowerAscii.endsWith(".exe"):
        prog = prog[0 ..< prog.len - 4]
      # Byte 0 is held by `durable.acquire`'s mandatory `LockFileEx(0, 1)`.
      # Prefix with one byte so `holderOf` reads the unlocked tail from offset 1.
      let text = " " & $getCurrentProcessId() & " " & prog & "\n"
      discard winWriteHandleTruncate(l.handle, text)
    except CatchableError:
      discard

proc lockSession*(s: Session): Result[DurableLock, string] =
  ## The session's lock, held until released: logosd while it runs, an
  ## offline writer while it writes. The holder records its pid (G560).
  let l = acquire(s.dir).mapErr(
      proc(e: string): string =
        if "in use" in e: SessionBusy else: e
    )
  if l.isOk:
    recordHolder(l.get)
  l

func parseHolder*(text: string): Opt[Holder] =
  ## [G560] A holder record, parsed strictly: decimal digits (no leading
  ## zero), one space, `logosd` or `logosctl` (or `.exe` on Windows), an
  ## optional newline. Anything else is none, never shown.
  var t = text
  if t.len > 0 and t[^1] == '\n':
    t.setLen(t.len - 1)
  let sp = t.find(' ')
  if sp < 1 or sp > 10 or t[0] == '0':
    return Opt.none(Holder)
  var pid = 0
  for i in 0 ..< sp:
    if t[i] notin {'0' .. '9'}:
      return Opt.none(Holder)
    pid = pid * 10 + (ord(t[i]) - ord('0'))
  let program = t[sp + 1 .. ^1]
  if pid <= 1 or pid > int(high(int32)) or program notin HolderPrograms:
    return Opt.none(Holder)
  Opt.some(Holder(pid: pid, program: program))

proc holderOf*(s: Session): Opt[Holder] =
  ## [G560] The lock's holder as its record names it, when that process is
  ## alive; none when there is no record, it does not parse, or its process
  ## is gone. A hint, never a handle: read it only when the lock was found
  ## held, and never signal by it. A holder that has just taken the lock may
  ## not have written its record yet, so it may name the previous holder.
  when defined(posix):
    let r = readBounded(s.dir / LockName, MaxHolderBytes)
    if r.isErr or r.get.isNone:
      return Opt.none(Holder)
    let bytes = r.get.get
    var text = newString(bytes.len)
    if bytes.len > 0:
      copyMem(addr text[0], unsafeAddr bytes[0], bytes.len)
    let h = parseHolder(text)
    if h.isNone:
      return Opt.none(Holder)
    if kill(Pid(h.get.pid), 0) != 0 and errno != EPERM:
      return Opt.none(Holder)
    h
  elif defined(windows):
    let r = winReadUnlockedTail(s.dir / LockName, 1'i64, MaxHolderBytes)
    if r.isErr:
      return Opt.none(Holder)
    let h = parseHolder(r.get)
    if h.isNone:
      return Opt.none(Holder)
    if not winProcessAlive(h.get.pid):
      return Opt.none(Holder)
    h
  else:
    Opt.none(Holder)

when defined(macosx):
  type ProcShortInfo {.importc: "struct proc_bsdshortinfo", header: "<libproc.h>".} = object
    pbsi_status {.importc.}: uint32

  var
    ProcPidShortInfo {.importc: "PROC_PIDT_SHORTBSDINFO", header: "<libproc.h>".}: cint
    StatusZombie {.importc: "SZOMB", header: "<sys/proc.h>".}: uint32

  proc cProcPidInfo(
    pid, flavor: cint, arg: uint64, buffer: pointer, buffersize: cint
  ): cint {.importc: "proc_pidinfo", header: "<libproc.h>".}

proc processEnded*(pid: int): bool =
  ## [G1398] Whether process `pid` has ended and closed its files, so that no
  ## lock is its any more. One whose parent has not asked for its status yet (a
  ## zombie) has ended, though a signal to it still succeeds. While the system
  ## takes a process apart there is a moment without an answer: not ended yet.
  when defined(posix):
    errno = 0
    if kill(Pid(pid), 0) != 0:
      return errno == ESRCH
    when defined(linux):
      # `<pid> (<name>) <state> …`: the first thread's state, which is `Z` too
      # while other threads go on and hold the files. The 17th field after it
      # counts the threads.
      try:
        let stat = readFile("/proc/" & $pid & "/stat")
        let fields = stat[stat.rfind(')') + 1 .. ^1].splitWhitespace
        fields.len > 17 and fields[0] in ["Z", "X"] and fields[17] in ["0", "1"]
      except IOError:
        false
    elif defined(macosx):
      # With 1 for `arg` a zombie has its record too. `proc_pidpath` fails with
      # ESRCH earlier, before the files are closed.
      var info: ProcShortInfo
      cProcPidInfo(cint(pid), ProcPidShortInfo, 1, addr info, cint(sizeof(info))) ==
        cint(sizeof(info)) and info.pbsi_status == StatusZombie
    else:
      false
  elif defined(windows):
    not winProcessAlive(pid)
  else:
    false

proc holderText*(h: Opt[Holder]): string =
  ## [G560] "held by logosd, pid 123", or that the holder is not recorded.
  if h.isSome:
    "held by " & h.get.program & ", pid " & $h.get.pid
  else:
    "held by a process that recorded no pid: an offline logosctl command, or a logosd starting or stopping"

proc readSessionFile*(
    path: string, maxBytes = MaxConfigBytes
): Result[Opt[seq[byte]], string] =
  ## [IMPL] A session file, refused when it is not a regular file owned by
  ## this user with mode 0600 (Windows: protected self-only DACL, never a
  ## reparse point). None when the file is absent.
  when defined(posix):
    var st: Stat
    if lstat(cstring(path), st) != 0:
      if errno == ENOENT:
        return ok(Opt.none(seq[byte]))
      return err(path & " cannot be read: " & $strerror(errno))
    if not S_ISREG(st.st_mode):
      return err(path & " is not a regular file")
    if st.st_uid != getuid():
      return err(path & " is owned by another user")
    if (int(st.st_mode) and 0o077) != 0:
      return err(path & " is accessible to group or other")
  elif defined(windows):
    if not ?winCheckSelfOnlyFile(path):
      return ok(Opt.none(seq[byte]))
  readBounded(path, maxBytes)

when defined(posix):
  proc removeTree(path: string): Result[void, string] =
    ## Removes `path` without following any link: a link is unlinked, a real
    ## directory emptied the same way, then removed.
    var st: Stat
    if lstat(cstring(path), st) != 0:
      if errno == ENOENT:
        return ok()
      return err("cannot inspect " & path & ": " & $strerror(errno))
    if not S_ISDIR(st.st_mode):
      if unlink(cstring(path)) != 0 and errno != ENOENT:
        return err("cannot remove " & path & ": " & $strerror(errno))
      return ok()
    var names: seq[string]
    try:
      for kind, p in walkDir(path, relative = true, checkDir = true):
        names.add(p)
    except OSError as e:
      return err("cannot list " & path & ": " & e.msg)
    for n in names:
      ?removeTree(path / n)
    if rmdir(cstring(path)) != 0 and errno != ENOENT:
      return err("cannot remove " & path & ": " & $strerror(errno))
    ok()

proc resetRunDir*(s: Session): Result[void, string] =
  ## [IMPL] `run/` emptied and made again, 0700 (Windows: protected self-only
  ## DACL), while logosd holds the lock and before the Runtime exists
  ## (TRANSPORT l.1101), so a socket left by a killed daemon never blocks a
  ## restart. No link is followed. `work/` is never emptied: it holds the
  ## Module Hosts' restart locks (G275).
  when defined(posix):
    ?removeTree(s.runDir)
  elif defined(windows):
    ?winRemoveTreeNoFollow(s.runDir)
  ensurePrivateDir(s.runDir).isOkOr:
    return err(error)
  ensurePrivateDir(s.endpointDir).isOkOr:
    return err(error)
  ok()

{.pop.}
