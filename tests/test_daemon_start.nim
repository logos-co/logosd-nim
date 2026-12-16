## `logosctl daemon start` (Tier 5; DECISIONS G88's third follow-up, G560;
## docs/DAEMON.md §13): logosd started by logosctl, detached in a session of
## its own, its log in the session. The start, `status` and `daemon stop
## --wait`; a second start refused (1, `session-locked`) with the holder's pid
## and the running daemon's log untouched; an early exit (1 for logosd's 1,
## else 2) and a timeout (2, logosd still running) with the log's cleaned last
## lines; `--wait-ready` with an instance failed (4), one restored after an
## unclean end, one whose intent is stopped; the environment, descriptors,
## working directory, file mask and signal dispositions logosd gets, and a
## variable of `module_host_env` reaching a Module Host; a command
## substitution that returns; the non-production notice; an answer from
## another logosd on the socket not taken as this start's; the logosd beside
## logosctl and its file check (stand-ins); the usage errors, and a directory
## that is no session left as it was.
##
## logosd is not this process's child: logosctl started it and exited. A case
## learns its pid from logosctl's output, ends it with `daemon stop --wait` or
## a signal, and reads its end from its log ("info: stopped") and the
## process table; the teardown ends any left.

when defined(posix) or defined(windows):
  import std/[exitprocs, json, monotimes, os, sequtils, strutils, times]
  when defined(posix):
    import std/posix
  elif defined(windows):
    import logos_core/durable
    import ../logos_daemon/winutil
    from std/osproc import execCmdEx
    from std/winlean import
      Handle, closeHandle, createFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
      FILE_SHARE_READ, FILE_SHARE_WRITE, GENERIC_READ, INVALID_HANDLE_VALUE,
      OPEN_EXISTING
  import unittest2
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/testing/testdirs, logos_sdk/testing/kitbuild
  from logos_sdk_common/iface/accept import acceptContractSet
  import ../logos_daemon/[config, daemon_config_types, session, sessioninit]
  from logos_core/durable import release, writeAtomic
  from ../logos_daemon/cli/daemonstart import cleanTail, TailLines
  import
    ./support/[daemonbuild, daemonproc, procinfo, testbounds],
    logos_core/testing/[modulehostbuild, sanitizerenv, shortdir, signals, slowdown]
  when defined(linux):
    from logos_core/coredumps import CoreDumpsAllowed
    import logos_core/testing/corelimits

  const
    ReadyMs = 120_000 * Slow
      ## [IMPL] Only bounds a wait for what comes, as test_logosd's does.
    StartWait = $(120 * Slow) & "s" ## `daemon start --timeout`: past `ReadyMs`
    StopDeadlineMs = 10_000 * Slow ## the runtime's stop deadlines, as test_logosd's
    StopMs = 3 * StopDeadlineMs ## how long a case waits for logosd to end
    HostsGoneMs = 10_000 * Slow
    ChatterInstance = "chatter-1"
    BrokenInstance = "broken-1" ## an instance whose library fails its digest
    PassedVar = "LCN_DS_PASSED" ## in `module_host_env`: reaches logosd and its hosts
    MarkerVar = "LCN_DS_MARKER" ## in no list: does not
    Escape = "\e]0;title\a\e[31mred\e[0m" ## a terminal title and a colour

  let
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    hostExe = moduleHostProgram()
    sensorLib = buildKitLibrary("sensor_impl.nim", "dstsensor")
    chatterLib = buildKitLibrary("chatter_impl.nim", "dstchatter")
    beaconRoot = @(
      acceptContractSet(readFile(fixtureDir / "beacon_module.cddl"))
      .expect("the beacon_module contract set").primary.root
    )

  var cases = 0
  var adopted: seq[int] ## logosd pids a case learned of: the teardown ends them

  proc endAdopted() =
    for pid in adopted:
      if processLives(pid):
        discard signalPid(pid, SIGKILL)
    adopted = @[]

  addExitProc(endAdopted)

  type Case = object
    dir: string ## the case's directory
    s: Session ## `dir/s`, or a path of the case's own

  proc newCase(session = "s"): Case =
    inc cases
    result.dir = makeShortBase(
      "lds" & $cases, deepest = "/" & session & "/run/logosctl.sock", perCase = true
    )
    result.s = Session(dir: result.dir / session)

  proc ctlAs(exe: string, c: Case, args: varargs[string]): Ran =
    let r = runOnce(
      exe, @["--session-dir", c.s.dir, "--text"] & @args, c.dir, timeoutMs = 2 * ReadyMs
    )
    checkpoint(
      "logosctl " & args.join(" ") & ": " & $r.code & "\n" & r.stdout & r.stderr
    )
    r

  proc ctl(c: Case, args: varargs[string]): Ran =
    ctlAs(ctlExe, c, args)

  proc ctlJsonAs(exe: string, c: Case, args: varargs[string]): (int, JsonNode) =
    let r = runOnce(
      exe, @["--session-dir", c.s.dir, "--json"] & @args, c.dir, timeoutMs = 2 * ReadyMs
    )
    checkpoint(
      "logosctl " & args.join(" ") & ": " & $r.code & "\n" & r.stdout & r.stderr
    )
    try:
      (r.code, parseJson(r.stdout))
    except CatchableError:
      (r.code, newJNull())

  proc ctlJson(c: Case, args: varargs[string]): (int, JsonNode) =
    ctlJsonAs(ctlExe, c, args)

  proc digestOfFile(path: string): seq[byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    @(h.finish())

  proc sensorDecl(): LcnAppDeclaration =
    LcnAppDeclaration(
      module: "sensor_module",
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Direct_dynamic,
        arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(
          artifact: LcnAppArtifact(
            id: "sensor", local_path: sensorLib, hash: digestOfFile(sensorLib)
          )
        ),
      ),
    )

  proc chatterModule(): LcnAppModule =
    LcnAppModule(
      instance: ChatterInstance,
      module: "beacon_module",
      primary_contract: Opt.some(SchemaCommitment(schema_root: beaconRoot)),
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
          artifact: LcnAppArtifact(
            id: "chatter", local_path: chatterLib, hash: digestOfFile(chatterLib)
          )
        ),
      ),
    )

  proc initWith(c: Case, dc: LcnDaemonConfig): Ran =
    var dc = dc
    when Slow > 1:
      dc.runtime.stop_deadline_ms = Opt.some(uint32(StopDeadlineMs))
      dc.runtime.shutdown_grace_ms = Opt.some(uint32(StopDeadlineMs))
    let file = c.dir / "config.cbor"
    writeFile(file, dc.encode.expect("an encoding"))
    c.ctl("init", "--config", "@" & file)

  proc baseConfig(): LcnDaemonConfig =
    result = defaultDaemonConfig("assigned-by-init")
    result.declarations = Opt.some(@[sensorDecl()])
    result.runtime.module_host = Opt.some(hostExe)
    result.runtime.module_host_env = Opt.some(@SanitizerEnv)
    result.withTestBounds() # [G951] the Hello, and the authority's evaluations

  proc withChatter(
      dc: LcnDaemonConfig, more: seq[LcnAppModule] = @[]
  ): LcnDaemonConfig =
    ## `dc` with the hosted chatter instance, and `more`, in its start list.
    result = dc
    let ms = @[chatterModule()] & more
    result.modules = Opt.some(ms)
    var o = result.orchestration.get(LcnDcOrchestration())
    o.start = Opt.some(ms.mapIt(it.instance))
    result.orchestration = Opt.some(o)

  proc editConfig(c: Case, edit: proc(dc: var LcnDaemonConfig)) =
    var (dc, _) = readDaemonConfig(c.s).expect("the daemon-config")
    edit(dc)
    check writeAtomic(c.s.dir, DaemonConfigName, dc.encode.expect("bytes")).isOk

  proc started(j: JsonNode): int =
    ## The pid `daemon start` reported (0 without one), adopted.
    result = j{"result", "pid"}.getInt
    if result > 1:
      adopted.add(result)

  proc pidAfter(text, prefix: string): int =
    ## The number after `prefix` in `text` (0 without one), adopted.
    let at = text.find(prefix)
    if at >= 0:
      var i = at + prefix.len
      while i < text.len and text[i] in Digits:
        result = result * 10 + (ord(text[i]) - ord('0'))
        inc i
    if result > 1:
      adopted.add(result)

  proc gone(pid: int, ms = StopMs): bool =
    ## `pid` no longer runs, polled for up to `ms`.
    let until = getMonoTime() + initDuration(milliseconds = ms)
    while processLives(pid):
      if getMonoTime() >= until:
        return false
      sleep(20)
    true

  proc logOf(c: Case, path = ""): string =
    try:
      readFile(if path.len > 0: path else: c.s.logPath)
    except IOError:
      ""

  proc stoppedClean(c: Case, pid: int): bool =
    ## `daemon stop --wait`, then the process gone and its clean stop in its
    ## log: logosd logs "stopped" only on its way to exit 0.
    let r = c.ctl("daemon", "stop", "--wait")
    if r.code != 0:
      checkpoint("daemon stop: " & $r.code & " " & r.stderr)
      return false
    if not gone(pid):
      checkpoint("logosd " & $pid & " still runs")
      return false
    let line = "logosd[" & $pid & "]: info: stopped"
    if line notin c.logOf:
      checkpoint("no clean stop in the log:\n" & c.logOf)
      return false
    true

  proc hostsGone(ms = HostsGoneMs): bool =
    let until = getMonoTime() + initDuration(milliseconds = ms)
    while hostPids().len > 0:
      if getMonoTime() >= until:
        return false
      sleep(20)
    true

  when defined(posix):
    proc modeOf(path: string): int =
      var st: Stat
      if stat(cstring(path), st) != 0:
        return -1
      int(st.st_mode) and 0o777

    proc inodeOf(path: string): (uint64, int64) =
      var st: Stat
      if stat(cstring(path), st) != 0:
        return (0'u64, -1'i64)
      (uint64(st.st_ino), int64(st.st_size))

    proc standIn(c: Case, script: string, mode = 0o700): string =
      ## A copy of logosctl in `<case>/bin/`, with `script` as the logosd beside
      ## it. The copy's path.
      let bin = c.dir / "bin"
      createDir(bin)
      result = bin / "logosctl"
      copyFileWithPermissions(ctlExe, result)
      writeFile(bin / "logosd", "#!/bin/sh\n" & script & "\n")
      doAssert chmod(cstring(bin / "logosd"), Mode(mode)) == 0

  elif defined(windows):
    proc inodeOf(path: string): (uint64, int64) =
      ## The file's index on its volume, and its size.
      try:
        let info = getFileInfo(path)
        (cast[uint64](info.id.file), int64(info.size))
      except OSError:
        (0'u64, -1'i64)

    proc askToStop(pid: int) =
      ## SIGTERM's counterpart, the test build's named event (DAEMON.md §13): a
      ## logosd still starting may not have it yet.
      let until = getMonoTime() + initDuration(seconds = 10)
      while not winSignalDaemon(pid) and processLives(pid) and getMonoTime() < until:
        sleep(50)

  proc stateIn(j: JsonNode, instance: string): string =
    for m in j{"result", "instances"}.getElems:
      if m{"instance"}.getStr == instance:
        return m{"state"}.getStr

  func msText(ms: int): string =
    if ms >= 1000 and ms mod 1000 == 0:
      $(ms div 1000) & " s"
    else:
      $ms & " ms"

  suite "daemon.start: logosctl daemon start (DAEMON.md §13) [IMPL-DECISION G560] [IMPL-DECISION G88]":
    teardown:
      # A logosd a case left: SIGTERM, then SIGKILL.
      for pid in adopted:
        if processLives(pid):
          when defined(posix):
            discard signalPid(Pid(pid), SIGTERM)
            if not gone(pid):
              discard signalPid(Pid(pid), SIGKILL)
              discard gone(pid, 10_000)
          elif defined(windows):
            askToStop(pid)
            if not gone(pid):
              discard signalPid(pid, SIGKILL)
              discard gone(pid, 10_000)
      adopted = @[]
      killAll()
      if not hostsGone():
        checkpoint("Module Hosts left: " & $hostPids())
        for pid in hostPids():
          when defined(posix):
            discard signalPid(Pid(pid), SIGKILL)
          elif defined(windows):
            discard signalPid(pid, SIGKILL)
        fail()
      endCaseBases(testStatusIMPL == TestStatus.FAILED)

    test "[IMPL-DECISION G560] the holder record parses strictly; a log tail is cleaned and bounded":
      check parseHolder("123 logosd\n") == Opt.some(Holder(pid: 123, program: "logosd"))
      check parseHolder("4567 logosctl") ==
        Opt.some(Holder(pid: 4567, program: "logosctl"))
      for bad in [
        "",
        "\n",
        "logosd",
        "123",
        "123 ",
        " 123 logosd",
        "0123 logosd",
        "1 logosd",
        "123  logosd",
        "123 logosd extra",
        "123 rm",
        "12a logosd",
        "-5 logosd",
        "99999999999 logosd",
        "123 logosd\n\n",
        "123 logosd\r\n",
        "123 " & Escape,
      ]:
        checkpoint(bad.escape)
        check parseHolder(bad).isNone
      let t = cleanTail("first\n" & Escape & " line\n" & "x".repeat(5000) & "\nlast\n")
      check '\e' notin t and '\a' notin t
      check "red" in t and "title" in t
      check t.splitLines.len == 4
      check t.splitLines[^1] == "last"
      check t.splitLines[2].len < 1000
      var many: string
      for i in 1 .. 50:
        many.add("line " & $i & "\n")
      let m = cleanTail(many)
      check m.splitLines.len == TailLines
      check m.splitLines[0] == "line " & $(50 - TailLines + 1)

    test "[IMPL-DECISION G560] start: JSON with logosd's pid, program and log, its own status answered; a session of its own, in the session directory; the lock names it; status works; daemon stop --wait ends it cleanly; a second start in text, the first log kept as logosd.log.1":
      let c = newCase()
      check c.initWith(baseConfig()).code == 0
      let (code, j) = c.ctlJson("daemon", "start", "--timeout", StartWait)
      check code == 0
      check j{"status"}.getStr == "ok"
      check j{"command"}.getStr == "daemon start"
      check j{"deployment"}.getStr == "production"
      let pid = started(j)
      check pid > 1
      when defined(posix):
        check j{"result", "program"}.getStr == expandFilename(dExe)
      elif defined(windows):
        check j{"result", "program"}.getStr.toLowerAscii ==
          (ctlExe.parentDir / "logosd.exe").toLowerAscii
      check j{"result", "session"}.getStr == c.s.dir
      check j{"result", "log"}.getStr == c.s.logPath
      let (dc, _) = readDaemonConfig(c.s).expect("the daemon-config")
      check j{"result", "status", "daemon", "runtime_instance_id"}.getStr ==
        dc.runtime.runtime_instance_id
      check j{"result", "status", "counts", "ready"}.getInt >= 3
      check j{"result"}.hasKey("instances") == false # no --wait-ready
      if pid > 1:
        when defined(posix):
          check getsid(Pid(pid)) == Pid(pid)
          check processCwd(pid) == expandFilename(c.s.dir)
        let h = holderOf(c.s)
        check h.isSome and h.get.pid == pid and h.get.program == "logosd"
        when defined(linux):
          check processStatus(pid, "Umask") == "0077"
      when defined(posix):
        check modeOf(c.s.logsDir) == 0o700
        check modeOf(c.s.logPath) == 0o600
      elif defined(windows):
        check protectedSelfOnly(c.s.logsDir)
        check protectedSelfOnly(c.s.logPath)
      check "ready: runtime " & dc.runtime.runtime_instance_id in c.logOf
      check c.ctl("status").code == 0
      check c.stoppedClean(pid)
      check not fileExists(c.s.oldLogPath(1))
      # Text output; the first start's log moves aside.
      let r = c.ctl("daemon", "start", "--timeout", StartWait)
      check r.code == 0
      let again = pidAfter(r.stdout, "logosd started: pid ")
      check again > 1 and again != pid
      check ("log: " & c.s.logPath) in r.stdout
      check "instances " in r.stdout and "ready " in r.stdout
      check "NON-PRODUCTION" notin r.stdout
      when defined(posix):
        check modeOf(c.s.oldLogPath(1)) == 0o600
      elif defined(windows):
        check protectedSelfOnly(c.s.oldLogPath(1))
      check ("logosd[" & $pid & "]: info: stopped") in c.logOf(c.s.oldLogPath(1))
      check ("logosd[" & $pid & "]") notin c.logOf
      check ("logosd[" & $again & "]: info: ready") in c.logOf
      check c.stoppedClean(again)

    when defined(linux):
      test "[IMPL] [IMPL-DECISION G795] logosd started by logosctl: core limit 1 by default; with runtime.allow_core_dumps on, the limits logosctl was started with, not logosctl's own":
        let inherited = inheritedSettings()
        let c = newCase()
        check c.initWith(baseConfig()).code == 0
        for allowed in [false, true]:
          if allowed:
            c.editConfig(
              proc(dc: var LcnDaemonConfig) =
                dc.runtime.allow_core_dumps = Opt.some(true)
            )
          let (code, j) = c.ctlJson("daemon", "start", "--timeout", StartWait)
          check code == 0
          let pid = started(j)
          if allowed:
            check coreSettings(pid).restored(inherited)
          else:
            check coreSettings(pid) == inherited.offUnder
          check c.logOf.count(CoreDumpsAllowed) == (if allowed: 1 else: 0)
          check c.stoppedClean(pid)

    test "[IMPL-DECISION G560] a second start while logosd runs is refused (1, session-locked) naming its pid, text and JSON, its log untouched; one while another process holds the session names no pid":
      let c = newCase()
      check c.initWith(baseConfig()).code == 0
      let (code, j) = c.ctlJson("daemon", "start", "--timeout", StartWait)
      check code == 0
      let pid = started(j)
      let before = c.logOf
      let (inode, size) = inodeOf(c.s.logPath)
      let r = c.ctl("daemon", "start", "--timeout", StartWait)
      check r.code == 1
      check (
        "session-locked: the session " & c.s.dir & " is held by logosd, pid " & $pid
      ) in r.stderr
      let (jc, jj) = c.ctlJson("daemon", "start", "--timeout", StartWait)
      check jc == 1
      check jj{"status"}.getStr == "error"
      check jj{"code"}.getStr == "session-locked"
      check jj{"result", "holder", "pid"}.getInt == pid
      check jj{"result", "holder", "program"}.getStr == "logosd"
      check not fileExists(c.s.oldLogPath(1))
      let (inode2, size2) = inodeOf(c.s.logPath)
      check inode2 == inode
      check size2 >= size
      check c.logOf.startsWith(before)
      check processLives(pid)
      check c.stoppedClean(pid)
      # This process holds the lock: its record names no program of the two.
      var held = lockSession(c.s).expect("the session lock")
      let w = c.ctl("daemon", "start", "--timeout", StartWait)
      check w.code == 1
      check (
        "is held by a process that recorded no pid: an offline logosctl command, or a " &
        "logosd starting or stopping"
      ) in w.stderr
      check ("pid " & $getCurrentProcessId()) notin w.stderr
      held.release()
      check not fileExists(c.s.oldLogPath(1))

    when defined(windows):
      test "[IMPL-DECISION G560] a program that reads the log: one without delete sharing delays a start, which waits for it and then refuses (1); one with it does not":
        proc reader(path: string, share: int32): Handle =
          result = createFileW(
            newWideCString(path),
            GENERIC_READ,
            share or FILE_SHARE_READ or FILE_SHARE_WRITE,
            nil,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            0,
          )
          doAssert result != INVALID_HANDLE_VALUE

        let c = newCase()
        check c.initWith(baseConfig()).code == 0
        # [G192] Each start ends at once: its Runtime store is gone.
        removeFile(c.s.storeDir / "runtime-state.cbor")
        check c.ctl("daemon", "start", "--timeout", StartWait).code == 1
        check fileExists(c.s.logPath)
        # Held throughout.
        var h = reader(c.s.logPath, 0)
        let (hc, hj) = c.ctlJson("daemon", "start", "--timeout", StartWait)
        check hc == 1
        check "another program may have it open" in hj{"message"}.getStr
        check not fileExists(c.s.oldLogPath(1))
        # Held for a moment, as an indexer does.
        let ch = spawnChild(
          ctlExe,
          [
            "--session-dir", c.s.dir, "--json", "daemon", "start", "--timeout",
            StartWait,
          ],
          c.dir,
          "held",
        )
        sleep(500)
        discard closeHandle(h)
        check waitExit(ch, 2 * ReadyMs) == 1
        check "logosd-ended" in ch.outText
        check fileExists(c.s.oldLogPath(1))
        # Open with delete sharing: renamed under the reader.
        h = reader(c.s.logPath, FILE_SHARE_DELETE)
        let (sc, sj) = c.ctlJson("daemon", "start", "--timeout", StartWait)
        discard closeHandle(h)
        check sc == 1
        check sj{"code"}.getStr == "logosd-ended"
        check fileExists(c.s.oldLogPath(2))

    test "[IMPL-DECISION G560] logosd that ends during its start with 1: exit 1 (logosd-ended) with its exit code and the log's last lines, text and JSON; the session lock free":
      let c = newCase()
      check c.initWith(baseConfig()).code == 0
      # [G192] A session whose Runtime store is gone is refused: exit 1.
      removeFile(c.s.storeDir / "runtime-state.cbor")
      let r = c.ctl("daemon", "start", "--timeout", StartWait)
      check r.code == 1
      check "logosd-ended: logosd ended during its start (exit 1)" in r.stderr
      check (c.s.logPath & " ends:") in r.stderr
      check "the Runtime state store is missing" in r.stderr
      let (jc, jj) = c.ctlJson("daemon", "start", "--timeout", StartWait)
      check jc == 1
      check jj{"code"}.getStr == "logosd-ended"
      check jj{"result", "exit"}.getInt == 1
      check jj{"result", "pid"}.getInt > 1
      check "the Runtime state store is missing" in jj{"result", "log_tail"}.getStr
      check "the Runtime state store is missing" in jj{"message"}.getStr
      # The second start rotated the first's log.
      check "the Runtime state store is missing" in c.logOf(c.s.oldLogPath(1))
      var l = lockSession(c.s).expect("the lock is free")
      l.release()

    test "[IMPL-DECISION G560] logosd that does not answer status within --timeout: exit 2 (start-timeout, phase socket) naming its pid, which still runs, how to end it and the log's last lines; the non-production deployment named":
      let c = newCase()
      check c.initWith(baseConfig()).code == 0
      check c.ctl("trust", "development", "on").code == 0
      # [G300] Each socket command waits ten times the timeout first.
      # The timeout runs from the command's start (logosctl.nim, `deadline`) and
      # is all the time the spawn and logosd's load have before the tail is
      # read. Under ASan/MSan on a busy CI runner that can take more than 9 s;
      # on a busy Linux runner 3 s were not enough for a refc debug build
      # (G951). On Windows a debug build's load takes 2.2 s (winvm.lan,
      # 2 cores), a release build's 0.2 s.
      let timeoutMs =
        when defined(tsan):
          3_000 * Slow # 30 s, as under ASan/MSan
        else:
          10_000 * Slow
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.test_hooks = Opt.some(
            LcnDcTestHooks(ctl_command_delay_ms: Opt.some(uint32(10 * timeoutMs)))
          )
      )
      let began = getMonoTime()
      let (code, j) = c.ctlJson("daemon", "start", "--timeout", $timeoutMs)
      let took = inMilliseconds(getMonoTime() - began)
      check code == 2
      check j{"code"}.getStr == "start-timeout"
      check j{"deployment"}.getStr == "non-production"
      check j{"result", "phase"}.getStr == "socket"
      let pid = started(j)
      check pid > 1
      let message = j{"message"}.getStr
      check (
        "logosd (pid " & $pid & ") did not answer status within " & msText(timeoutMs)
      ) in message
      check "it still runs" in message
      when defined(windows):
        check ("taskkill /F /PID " & $pid) in message
      else:
        check ("kill " & $pid) in message
      check took < 10 * timeoutMs
      check j{"result", "log"}.getStr == c.s.logPath
      check processLives(pid)
      let firstLine = "logosd[" & $pid & "]"
      check firstLine in j{"result", "log_tail"}.getStr
      if firstLine notin j{"result", "log_tail"}.getStr:
        # [G951] How late the first line came: the number the next red needs.
        let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
        while firstLine notin c.logOf() and getMonoTime() < until:
          sleep(50)
        let after = inMilliseconds(getMonoTime() - began)
        if firstLine in c.logOf():
          echo "  logosd's first line came about ", after, " ms after the command began"
        else:
          echo "  logosd's first line had not come ",
            after, " ms after the command began"
      when defined(posix):
        discard signalPid(Pid(pid), SIGTERM)
      elif defined(windows):
        askToStop(pid)
      check gone(pid, 10 * timeoutMs + StopMs)

    test "[IMPL-DECISION G560] --wait-ready: a hosted instance ready, one whose library fails its digest failed (4, instance-failed), logosd still running, text and JSON":
      let c = newCase()
      let broken = c.dir / "libbroken.dylib"
      writeFile(broken, "not a library")
      let dc = baseConfig().withChatter(
          @[
            LcnAppModule(
              instance: BrokenInstance,
              module: "broken_module",
              implementation: LcnAppImplementation(
                kind: LcnAppImplementationKind.Direct_dynamic,
                arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(
                  artifact: LcnAppArtifact(
                    id: "broken", local_path: broken, hash: newSeq[byte](32)
                  )
                ),
              ),
            )
          ]
        )
      check c.initWith(dc).code == 0
      let (code, j) =
        c.ctlJson("daemon", "start", "--wait-ready", "--timeout", StartWait)
      check code == 4
      check j{"code"}.getStr == "instance-failed"
      let pid = started(j)
      check pid > 1
      check processLives(pid)
      check j.stateIn(ChatterInstance) == "ready"
      check j.stateIn(BrokenInstance) == "error"
      let failed = j{"result", "failed"}.getElems
      check failed.len == 1
      if failed.len == 1:
        check failed[0]{"instance"}.getStr == BrokenInstance
        check failed[0]{"failure"}.getStr == "loader-artifact-integrity-failed"
      check (BrokenInstance & " (loader-artifact-integrity-failed) is in error") in
        j{"message"}.getStr
      check c.stoppedClean(pid)
      check hostsGone()
      let r = c.ctl("daemon", "start", "--wait-ready", "--timeout", StartWait)
      check r.code == 4
      check "instance-failed: logosd (pid " in r.stderr
      check "orchestration.start:" in r.stderr
      check "loader-artifact-integrity-failed" in r.stderr
      let again = pidAfter(r.stderr, "logosd (pid ")
      check again > 1
      if again > 1:
        check c.stoppedClean(again)

    test "[IMPL-DECISION G560] --wait-ready after an unclean end waits for the orchestrator's recovery (0); an instance the operator stopped is named, not waited for":
      let c = newCase()
      check c.initWith(baseConfig().withChatter).code == 0
      let (code, j) =
        c.ctlJson("daemon", "start", "--wait-ready", "--timeout", StartWait)
      check code == 0
      let pid = started(j)
      check j.stateIn(ChatterInstance) == "ready"
      # An unclean end: logosd and its Module Host killed.
      when defined(posix):
        discard signalPid(Pid(pid), SIGKILL)
      elif defined(windows):
        discard signalPid(pid, SIGKILL)
      check gone(pid)
      for h in hostPids():
        when defined(posix):
          discard signalPid(Pid(h), SIGKILL)
        elif defined(windows):
          discard signalPid(h, SIGKILL)
      check hostsGone()
      let (code2, j2) =
        c.ctlJson("daemon", "start", "--wait-ready", "--timeout", StartWait)
      check code2 == 0
      let pid2 = started(j2)
      check j2.stateIn(ChatterInstance) == "ready"
      check j2{"result", "stopped"}.getElems.len == 0
      # Stopped by the operator: its stored intent is `stopped`.
      check c.ctl("module", "stop", "beacon_module", "--instance", ChatterInstance).code ==
        0
      check c.stoppedClean(pid2)
      check hostsGone()
      let r = c.ctl("daemon", "start", "--wait-ready", "--timeout", StartWait)
      check r.code == 0
      let pid3 = pidAfter(r.stdout, "logosd started: pid ")
      check ("not waited for, their stored intent is stopped: " & ChatterInstance) in
        r.stdout
      check c.stoppedClean(pid3)

    when defined(posix):
      test "[IMPL-DECISION G560] what logosd gets: HOME, module_host_env's names and the sanitizer settings, nothing else (not LOGOSCTL_SESSION_DIR), the variable reaching its Module Host too; no descriptor of the shell's; SIGHUP, SIGINT and SIGCHLD at their defaults though the shell ignored them, and a Module Host's end seen":
        let want = deliverySettings() # this process's, so logosctl's too
        let c = newCase()
        var dc = baseConfig().withChatter
        dc.runtime.module_host_env = Opt.some(@SanitizerEnv & @[PassedVar])
        check c.initWith(dc).code == 0
        # A pipe's write end on logosctl's fd 3, not close-on-exec there; this
        # process keeps the read end. EOF once logosctl has ended means logosd
        # does not hold it.
        var fds: array[2, cint]
        doAssert pipe(fds) == 0
        for f in fds:
          discard fcntl(f, F_SETFD, FD_CLOEXEC)
        # logosctl inherits SIGHUP (nohup), SIGINT (a background job) and
        # SIGCHLD ignored.
        var olds: seq[(cint, typeof(SIG_IGN))]
        for sig in [SIGHUP, SIGINT, SIGCHLD]:
          olds.add((sig, signal(sig, SIG_IGN)))
        let ch = spawnChild(
          ctlExe,
          ["--json", "daemon", "start", "--wait-ready", "--timeout", StartWait],
          c.dir,
          "start",
          env = [(PassedVar, "1"), (MarkerVar, "1"), (SessionEnv, c.s.dir)],
          channel = fds[1],
        )
        for (sig, old) in olds:
          discard signal(sig, old)
        discard posix.close(fds[1])
        check waitExit(ch, 2 * ReadyMs) == 0
        let j =
          try:
            parseJson(ch.outText)
          except CatchableError:
            checkpoint(ch.outText & ch.errText)
            newJNull()
        let pid = started(j)
        check pid > 1
        check j.stateIn(ChatterInstance) == "ready"
        # The descriptor: EOF, since its only other holder, logosctl, is gone.
        var p = TPollfd(fd: fds[0], events: POLLIN)
        check poll(addr p, 1, 5_000 * Slow) == 1
        var b: char
        check posix.read(fds[0], addr b, 1) == 0
        discard posix.close(fds[0])
        if pid > 1:
          let env = processEnv(pid)
          checkpoint(env.join("\n"))
          let names = env.mapIt(it.split('=', maxsplit = 1)[0])
          for n in names:
            check n in @["HOME", PassedVar] & @SanitizerEnv
          check (PassedVar & "=1") in env
          check SessionEnv notin names
          check MarkerVar notin names
          check "PATH" notin names
          if existsEnv("HOME"):
            check ("HOME=" & getEnv("HOME")) in env
          for (n, v) in want:
            check (n & "=" & v) in env
          # [R4] The variable reaches the Module Host.
          let hosts = hostPids()
          check hosts.len == 1
          for h in hosts:
            let henv = processEnv(h)
            checkpoint("host: " & henv.join("\n"))
            check (PassedVar & "=1") in henv
            check MarkerVar notin henv.mapIt(it.split('=', maxsplit = 1)[0])
          when defined(linux):
            let ign = signalSet(processStatus(pid, "SigIgn"))
            checkpoint("SigIgn " & processStatus(pid, "SigIgn"))
            for sig in [SIGHUP, SIGINT, SIGCHLD]:
              check (int(sig) - 1) notin ign
          # [DAEMON.md §13] SIGHUP is logged, so it reached logosd's sigwait.
          discard signalPid(Pid(pid), SIGHUP)
          var until = getMonoTime() + initDuration(milliseconds = ReadyMs)
          while "SIGHUP: configuration changes apply" notin c.logOf and
              getMonoTime() < until:
            sleep(20)
          check "SIGHUP: configuration changes apply" in c.logOf
          # A Module Host's end is seen: logosd reaps it and says so.
          for h in hosts:
            discard signalPid(Pid(h), SIGKILL)
          let ended = "the Module Host of " & ChatterInstance & " ended unexpectedly"
          until = getMonoTime() + initDuration(milliseconds = ReadyMs)
          while ended notin c.logOf and getMonoTime() < until:
            sleep(20)
          check ended in c.logOf
        check c.stoppedClean(pid)

    test "[IMPL-DECISION G560] a session directory with spaces, in a command substitution that returns; --log-level warn reaches logosd; the non-production notice on the command's own output":
      let c = newCase("my s")
      check " " in c.s.dir
      check c.initWith(baseConfig()).code == 0
      check c.ctl("trust", "development", "on").code == 0
      # `$(...)` returns once logosctl has: logosd holds no descriptor of its.
      when defined(posix):
        let r = runOnce(
          "/bin/sh",
          [
            "-c", "out=$(\"$@\"); s=$?; printf '%s\\n' \"$out\"; exit $s", "sh", ctlExe,
            "--session-dir", c.s.dir, "--text", "daemon", "start", "--log-level",
            "warn", "--timeout", StartWait,
          ],
          c.dir,
          timeoutMs = 2 * ReadyMs,
        )
      elif defined(windows):
        # PowerShell's reads a pipe to its end.
        let r = runOnce(
          getEnv("SystemRoot", "C:\\Windows") /
            "System32\\WindowsPowerShell\\v1.0\\powershell.exe",
          [
            "-NoProfile",
            "-Command",
            "$o = & '" & ctlExe & "' --session-dir '" & c.s.dir &
              "' --text daemon start --log-level warn --timeout " & StartWait &
              "; $s = $LASTEXITCODE; $o; exit $s",
          ],
          c.dir,
          timeoutMs = 2 * ReadyMs,
        )
      checkpoint(r.stdout & r.stderr)
      check r.code == 0
      let pid = pidAfter(r.stdout, "logosd started: pid ")
      check pid > 1
      check r.stdout.startsWith(
        "NON-PRODUCTION deployment: the development switch is on"
      )
      check ("log: " & c.s.dir / "logs" / "logosd.log") in r.stdout
      check c.ctl("status").code == 0
      check c.ctl("daemon", "stop", "--wait").code == 0
      check gone(pid)
      # warn: none of the info lines (the ready line, the stop line).
      check fileExists(c.s.logPath)
      check ": info: " notin c.logOf

    test "[IMPL-DECISION G560] an answer from another logosd on the socket is not this start's: this logosd's own end is reported":
      # Two sessions with one socket directory: the first's logosd answers
      # there; the second's ends at its start (its store is gone) before it
      # reaches the socket.
      let c = newCase()
      let d = c.dir / "sock"
      when defined(posix):
        createDir(d)
        doAssert chmod(cstring(d), Mode(0o700)) == 0
      elif defined(windows):
        doAssert ensurePrivateDir(d).isOk
      var dc = baseConfig()
      dc.ctl = Opt.some(LcnDcCtl(socket_dir: Opt.some(d)))
      check c.initWith(dc).code == 0
      let (code, j) = c.ctlJson("daemon", "start", "--timeout", StartWait)
      check code == 0
      let first = started(j)
      let other = Case(dir: c.dir, s: Session(dir: c.dir / "t"))
      check other.initWith(dc).code == 0
      removeFile(other.s.storeDir / "runtime-state.cbor")
      let (code2, j2) = other.ctlJson("daemon", "start", "--timeout", StartWait)
      check code2 == 1
      check j2{"code"}.getStr == "logosd-ended"
      check j2{"result", "exit"}.getInt == 1
      check j2{"result", "pid"}.getInt notin [0, first]
      check processLives(first)
      check c.ctl("status").code == 0
      check c.stoppedClean(first)

    when defined(posix):
      test "[IMPL-DECISION G560] the logosd beside logosctl (stand-ins): its exit 3 is 2 with the tail cleaned, its exit 1 is 1; three earlier logs kept; a link to logosctl resolves to its directory; none there, or one writable by its group, is refused (1, logosd-unusable); the session directory and the file mask 077":
        let c = newCase()
        check c.initWith(baseConfig()).code == 0
        let printed = Escape.multiReplace(("\e", "\\033"), ("\a", "\\007"))
        let fake = c.standIn(
          "umask > umask.txt; printf 'starting\\n" & printed & " here\\n'; exit 3"
        )
        let (code, j) = ctlJsonAs(fake, c, "daemon", "start", "--timeout", StartWait)
        check code == 2
        check j{"code"}.getStr == "logosd-ended"
        check j{"result", "exit"}.getInt == 3
        let tail = j{"result", "log_tail"}.getStr
        check "red" in tail and "here" in tail
        check '\e' notin tail and '\a' notin tail
        check '\e' in c.logOf # the file keeps what was written
        let r = ctlAs(fake, c, "daemon", "start", "--timeout", StartWait)
        check r.code == 2
        check "logosd-ended: logosd ended during its start (exit 3)" in r.stderr
        check '\e' notin r.stderr
        # The working directory and the file mask.
        check readFile(c.s.dir / "umask.txt").strip == "0077"
        # Three earlier logs: after five starts, the first is gone.
        for i in 3 .. 5:
          check ctlAs(fake, c, "daemon", "start", "--timeout", StartWait).code == 2
        for n in 1 .. OldLogs:
          check fileExists(c.s.oldLogPath(n))
        check not fileExists(c.s.oldLogPath(OldLogs + 1))
        check fileExists(c.s.logPath)
        # Its exit 1 is a refusal.
        writeFile(c.dir / "bin" / "logosd", "#!/bin/sh\necho refused\nexit 1\n")
        let one = ctlAs(fake, c, "daemon", "start", "--timeout", StartWait)
        check one.code == 1
        check "logosd ended during its start (exit 1)" in one.stderr
        # A link to the copy: logosd is looked for beside the copy, not the link.
        let elsewhere = c.dir / "else"
        createDir(elsewhere)
        createSymlink(fake, elsewhere / "logosctl")
        let (lc, lj) = ctlJsonAs(
          elsewhere / "logosctl", c, "daemon", "start", "--timeout", StartWait
        )
        check lc == 1
        check lj{"code"}.getStr == "logosd-ended"
        # Group-writable: refused before anything starts.
        doAssert chmod(cstring(c.dir / "bin" / "logosd"), Mode(0o770)) == 0
        let (gc, gj) = ctlJsonAs(fake, c, "daemon", "start", "--timeout", StartWait)
        check gc == 1
        check gj{"code"}.getStr == "logosd-unusable"
        check "is writable by its group or others" in gj{"message"}.getStr
        # None beside it.
        removeFile(c.dir / "bin" / "logosd")
        let (nc, nj) = ctlJsonAs(fake, c, "daemon", "start", "--timeout", StartWait)
        check nc == 1
        check nj{"code"}.getStr == "logosd-unusable"
        check "no logosd beside logosctl" in nj{"message"}.getStr
    elif defined(windows):
      test "[IMPL-DECISION G560] the logosd beside logosctl: none there, or one others may write, is refused (1, logosd-unusable); a link to logosctl resolves to its directory":
        let c = newCase()
        check c.initWith(baseConfig()).code == 0
        # [G192] The logosd that is used ends at once: its Runtime store is gone.
        removeFile(c.s.storeDir / "runtime-state.cbor")
        let bin = c.dir / "bin"
        doAssert ensurePrivateDir(bin).isOk
        let ctlCopy = bin / extractFilename(ctlExe)
        copyFile(ctlExe, ctlCopy)
        let (nc, nj) = ctlJsonAs(ctlCopy, c, "daemon", "start", "--timeout", StartWait)
        check nc == 1
        check nj{"code"}.getStr == "logosd-unusable"
        check "no logosd beside logosctl" in nj{"message"}.getStr
        let beside = bin / "logosd.exe"
        copyFile(dExe, beside)
        let elsewhere = c.dir / "else"
        createDir(elsewhere)
        createSymlink(ctlCopy, elsewhere / "logosctl.exe")
        for exe in [ctlCopy, elsewhere / "logosctl.exe"]:
          checkpoint(exe)
          let (code, j) = ctlJsonAs(exe, c, "daemon", "start", "--timeout", StartWait)
          checkpoint($j)
          check code == 1
          # The only logosd.exe is the one in `bin`.
          check j{"code"}.getStr == "logosd-ended"
        let (output, rc) =
          execCmdEx("icacls " & quoteShell(beside) & " /grant *S-1-5-11:M")
        doAssert rc == 0, output
        let (wc, wj) = ctlJsonAs(ctlCopy, c, "daemon", "start", "--timeout", StartWait)
        check wc == 1
        check wj{"code"}.getStr == "logosd-unusable"
        check "writable by" in wj{"message"}.getStr

    test "[IMPL-DECISION G560] usage: an argument, a bad --log-level or --timeout (1); a directory that is no session (1, not-a-session) left as it was, and init works there after; --timeout takes a duration everywhere":
      let c = newCase()
      let none = c.ctl("daemon", "start")
      check none.code == 1
      check "is not a session: run logosctl init" in none.stderr
      check not dirExists(c.s.dir)
      # An empty directory stays empty: no lock file, no logs/.
      when defined(posix):
        createDir(c.s.dir)
        doAssert chmod(cstring(c.s.dir), Mode(0o700)) == 0
      elif defined(windows):
        doAssert ensurePrivateDir(c.s.dir).isOk
      let (ec, ej) = c.ctlJson("daemon", "start")
      check ec == 1
      check ej{"code"}.getStr == "not-a-session"
      check toSeq(walkDir(c.s.dir)).len == 0
      check c.initWith(baseConfig()).code == 0
      for args in [
        @["daemon", "start", "now"],
        @["daemon", "start", "--log-level", "loud"],
        @["--timeout", "0", "daemon", "start"],
        @["--timeout", "2x", "daemon", "start"],
        @["--timeout", "2h", "daemon", "start"],
      ]:
        let r = c.ctl(args)
        check r.code == 1
      check not dirExists(c.s.logsDir)
      let (jc, jj) = c.ctlJson("daemon", "start", "--log-level", "loud")
      check jc == 1
      check jj{"status"}.getStr == "error"
      check "--log-level is error, warn or info" in jj{"message"}.getStr
      # No daemon: a socket command bounded by a duration.
      let r = c.ctl("--timeout", "2s", "status")
      check r.code == 2
      check "no daemon" in r.stderr
else:
  import unittest2

  suite "daemon.start: logosctl daemon start (POSIX only)":
    test "[IMPL] logosd and logosctl need unix-stream: no daemon start here":
      skip()
