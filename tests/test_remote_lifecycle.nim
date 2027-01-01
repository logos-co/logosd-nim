## The remote program's listener processes and their end (Tier 5 step 5-7a-2;
## DECISIONS G410, G411; owner decision B3; 5-7a plan §3.1, "Ending with
## logosd"). As processes: logosd with a tls-tcp listener record, whose
## process serves an enrolled peer (a client built on the carrier,
## `logos_core/testing/tls_fixtures`) with logosd's certificate and signer; logosd
## SIGKILLed with a connection open, wedged, or stopped in order; a restart
## lock held; a stopped process (PDEATHSIG on Linux, the lock as the backstop
## on macOS). And `logos_remote` under a harness: fd 3 closed, a parent
## already gone, no descriptors.
##
## The case of a listener enabled through Runtime Control on a worker thread
## that then ends (the spawning thread) needs inbound Runtime Control: it is
## `test_remote_rc`'s.

when defined(posix) or defined(windows):
  import std/[os, strutils]
  when defined(posix):
    import std/posix
    # [DECISIONS I147] hostspawn.c's spawn through hostsup's declaration, the only one: a copy here
    # fell behind G492's `system` parameter, the pid came back unset and the harness signalled pid -1.
    from logos_core/runtime/hostsup import lcnHostSpawn
    var environ {.importc.}: cstringArray
    proc flock(fd: cint, op: cint): cint {.importc, header: "<sys/file.h>".}
  elif defined(windows):
    import logos_core/durable
    import logos_core/testing/modulehostbuild
    import logos_core/transport/io/sock except OsError
    import ../logos_daemon/winutil
    import ./support/conpty
    from ../logos_daemon/signsvc import readHolderCount
    type Pid = int
  from std/times import epochTime
  import unittest2
  import logos_sdk_common/cbor
  import logos_sdk_common/base/parentwatch
  import
    ../logos_daemon/[
      config, credential, daemon_config_types, remoteside, remotetrust, session,
      sessioninit,
    ]
  import logos_core/runtime/host
  from std/unicode import validateUtf8
  from logos_core/runtime/remotesup import cutMessage, ReplyMessageMax
  import
    ./support/[daemonbuild, daemonproc, freeports, rchannel, testbounds],
    logos_core/testing/[remotebuild, shortdir, signals, slowdown, tls_fixtures]
  when defined(linux):
    import logos_core/coredumps
    import logos_core/testing/corelimits
    from logos_core/durable import writeAtomic
    from logos_core/testing/modulehostbuild import hostPids

  const
    ReadyMs = 120_000 * Slow
    StopMs = 60_000 * Slow
    EndMs = 2_000 * Slow ## [plan §3.1] the peer and the process see the end in 2 s
    ExitLost = 70
    ExitUsage = 2

  let
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    rExe = remoteProgram()
    a = newParty(IdA) # the enrolled peer

  # Helpers -----------------------------------------------------------------------------------

  proc textOf(b: openArray[byte]): string =
    result = newString(b.len)
    for i, x in b:
      result[i] = char(x)

  when defined(posix):
    proc boundListener(): (cint, uint16) =
      ## A listening loopback socket, close-on-exec, and its port.
      let fd = socket(posix.AF_INET, posix.SOCK_STREAM, 0)
      doAssert fd.cint >= 0
      discard fcntl(fd.cint, F_SETFD, FD_CLOEXEC)
      var sa: Sockaddr_in
      sa.sin_family = TSa_Family(posix.AF_INET)
      sa.sin_addr.s_addr = htonl(0x7f000001'u32)
      doAssert bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
      doAssert listen(fd, 16) == 0
      var len = SockLen(sizeof(sa))
      doAssert getsockname(fd, cast[ptr SockAddr](addr sa), addr len) == 0
      (fd.cint, ntohs(sa.sin_port))

    proc gone(pid: Pid, ms: int): bool =
      ## `pid` no longer exists within `ms`. A child of this process is reaped.
      requirePid(pid, "wait on")
      let until = epochTime() + float(ms) / 1000
      while true:
        var status: cint
        discard waitpid(pid, status, WNOHANG)
        if pidGone(pid):
          return true
        if epochTime() > until:
          return false
        sleep(10)

  elif defined(windows):
    proc gone(pid: int, ms: int): bool =
      let until = epochTime() + float(ms) / 1000
      while true:
        if not winProcessAlive(pid):
          return true
        if epochTime() > until:
          return false
        sleep(10)

  proc closedWithin(s: TlsStream, ms: int): bool =
    ## The peer sees its connection end within `ms`: the read ends, with no
    ## frame.
    let f = s.readFrame()
    if not waitFor f.withTimeout(milliseconds(ms)):
      f.cancelSoon()
      return false
    let r = f.read()
    r.isErr or r.get.isNone

  # logosd with a listener ---------------------------------------------------------------------

  var cases = 0

  type Case = object
    dir: string
    s: Session
    port: uint16
    rid: string ## logosd's Runtime id
    server: Party ## logosd's credential, as the peer pins it (no key)

  proc ctl(c: Case, args: varargs[string]): Ran =
    runOnce(
      ctlExe,
      @["--session-dir", c.s.dir, "--text"] & @args,
      c.dir,
      timeoutMs = 120_000 * Slow,
    )

  proc enroll(c: Case, revision: uint64, active: bool) =
    let anchor = LcnRemoteAnchor(id: anchorIdOf(a.cert), certificate: a.cert)
    let record =
      if active:
        remotetrust.activeRecord(
          a.id, params.TlsTcpProfile, revision, anchorIdOf(a.cert), @[a.spki]
        ).get
      else:
        revokedRecord(a.id, params.TlsTcpProfile, revision).get
    check writeRemoteTrustFile(
      c.s,
      LcnRemoteTrust(revision: revision, anchors: @[anchor], enrollments: @[record]),
    ).isOk

  proc newCase(holder = false): Case =
    ## A session with remote on, one enabled tls-tcp listener on a free
    ## loopback port, a TLS credential and `a` enrolled.
    inc cases
    result.dir =
      makeShortBase("lrl" & $cases, deepest = "/s/run/logosctl.sock", perCase = true)
    result.s = Session(dir: result.dir / "s")
    result.port = freePort()
    var dc = defaultDaemonConfig("assigned-by-init")
    dc.runtime.remote_program = Opt.some(rExe)
    let address = LcnRtRemoteListenerAddress(
      kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
      arm_lcn_Rt_tls_tcp_runtime_address: LcnRtTlsTcpRuntimeAddress(
        host: "127.0.0.1", port: result.port, profile: params.TlsTcpProfile
      ),
    )
    var remote = LcnDcRemote(
      enabled: true,
      listeners: Opt.some(
        @[
          LcnRcRemoteListenerRecord(
            address: address, enabled: true, runtime_control_enabled: true
          )
        ]
      ),
    )
    if holder:
      remote.signing =
        Opt.some(LcnDcRemoteSigning(kind: LcnDcRemoteSigningKind.Key_holder))
      remote.key_holder = Opt.some(keyholderProgram())
    dc.remote = Opt.some(remote)
    dc.withTestBounds() # [G951] the Hello, and the authority's evaluations
    let path = result.dir / "config.cbor"
    writeFile(path, textOf(dc.encode.expect("an encoding")))
    check result.ctl("init", "--config", "@" & path).code == 0
    check result.ctl("remote", "trust", "init").code == 0
    check result.ctl("remote", "credential", "new").code == 0
    result.enroll(2, active = true)
    let (raw, _) = readDaemonConfig(result.s).expect("the configuration")
    result.rid = raw.runtime.runtime_instance_id
    let cred = currentCredential(result.s).expect("the credential").get
    result.server = Party(id: result.rid, cert: cred.certificate, spki: cred.spki)

  proc start(c: Case, env: openArray[(string, string)] = []): Child =
    spawnChild(dExe, ["--session-dir", c.s.dir], c.dir, "logosd", env)

  proc ready(c: Case, d: Child): bool =
    ## The socket answers `status`, or the daemon ended.
    for _ in 0 ..< ReadyMs div 20:
      if not d.alive:
        return false
      if entryExists(c.s.socketPath) and c.ctl("status").code == 0:
        return true
      sleep(20)
    false

  proc lockPaths(c: Case): seq[string] =
    let dir = remoteLockDir(c.s.workDir)
    if dirExists(dir):
      for kind, path in walkDir(dir):
        if kind == pcFile and path.endsWith(".lock"):
          result.add(path)

  proc listenerPid(c: Case): Pid =
    ## The pid the listener process wrote into its restart lock (or on Windows,
    ## where the lock handle uses `dwShareMode = 0`, the live `logos_remote.exe`
    ## process matching `rExe`).
    when defined(windows):
      let pids = hostPids(rExe)
      if pids.len == 1:
        return Pid(pids[0])
      Pid(-1)
    else:
      let paths = c.lockPaths
      if paths.len != 1:
        return Pid(-1)
      try:
        Pid(parseInt(readFile(paths[0]).strip))
      except IOError, ValueError:
        Pid(-1)

  proc dial(c: Case): Result[TlsStream, string] =
    result = waitFor connect(
      TlsTcpAddress(host: "127.0.0.1", port: c.port),
      clientContext(a),
      pinnedCheck([c.server]),
      keySigner(a.key, tlsClient),
      fastConfig(),
    )
    if result.isErr:
      checkpoint("dial: " & result.error)

  proc refused(c: Case): bool =
    ## The listener refuses the peer: in TLS 1.3 the client's handshake ends
    ## before the server checks its certificate, so the refusal is the
    ## connection's end, at once.
    let s = c.dial()
    if s.isErr:
      return true
    result = s.get.closedWithin(EndMs)
    waitFor s.get.close()

  suite "remote: the listener process and its end [plan §3.1; owner decision B3]":
    teardown:
      # As below (ISSUES.md 194).
      killAll()
      # The case's directories: kept if it failed (`shortdir`).
      endCaseBases(testStatusIMPL == TestStatus.FAILED)

    test "[IMPL-DECISION G411] [IMPL-DECISION G410] logosd starts an enabled listener's process, which serves an enrolled peer with logosd's certificate and signer; SIGKILL of logosd ends it and the peer's connection within 2 s and frees its lock; a restart with the peer revoked refuses its handshake":
      let c = newCase()
      let d = c.start()
      check c.ready(d)
      let pid = c.listenerPid
      when defined(posix):
        check pid > 0 and signalPid(pid, 0) == 0
      elif defined(windows):
        check pid > 0 and winProcessAlive(pid)
      let s = c.dial()
      check s.isOk
      if s.isOk:
        check s.get.peer.runtime == c.rid
      # [B3] logosd killed: the kernel ends the process, and its connections.
      killChild(d)
      if s.isOk:
        check s.get.closedWithin(EndMs)
      check pid.gone(EndMs)
      check checkRemoteLocks(c.s.workDir).isOk
      # A restart with the peer's enrollment revoked: its handshake fails.
      c.enroll(3, active = false)
      let d2 = c.start()
      check c.ready(d2)
      check c.refused()
      check stopChild(d2, StopMs) == 0
      if s.isOk:
        waitFor s.get.close()

    when defined(windows):
      test "[IMPL-DECISION G410] the window of logosd's console closed: the key holder, which is on that console, writes its count before it ends":
        let c = newCase(holder = true)
        var pty: ConPty
        pty.open()
        var d = pty.spawn([dExe, "--session-dir", c.s.dir], c.dir)
        defer:
          d.finish()
          pty.closeConsole()
        let until = epochTime() + float(ReadyMs) / 1000
        while c.ctl("status").code != 0 and d.waitExit(0) < 0 and epochTime() < until:
          sleep(20)
        let s = c.dial()
        check s.isOk # one signature, before the first minute's write
        if s.isOk:
          waitFor s.get.close()
        let closing = epochTime()
        pty.closeConsole()
        let code = d.waitExit(StopMs)
        checkpoint "logosd's exit code " & $code & ", " &
          $int((epochTime() - closing) * 1000) & " ms after the window began to close"
        # [core's G1528] The remote process ends with Windows' code for a closed
        # console, and logosd goes on to its orderly end.
        check code == 0
        check hostPids(keyholderProgram()).len == 0
        let count = readHolderCount(c.s)
        checkpoint "the key holder's count: " & (
          if count.isErr: "cannot be read: " & count.error
          elif count.get.isNone: "never written"
          else: $count.get.get
        )
        check count.isOk and count.get.isSome and count.get.get.signed == 1

    test "[IMPL-DECISION G410] the key-holder mode: logosd starts logos_keyholder and relays the listener's sign requests to it; the holder ends with logosd":
      let c = newCase(holder = true)
      let d = c.start()
      check c.ready(d)
      let s = c.dial()
      check s.isOk
      if s.isOk:
        check s.get.peer.runtime == c.rid
        waitFor s.get.close()
      check stopChild(d, StopMs) == 0
      let log = d.errText
      check "remote signing: the key holder runs as process" in log
      check "signed by key-holder" in log

    when defined(linux):
      test "[IMPL] [IMPL-DECISION G795] runtime.allow_core_dumps on: the listener's process gets the argument, keeps what it inherited and warns; logos_keyholder's core dumps stay off":
        let inherited = inheritedSettings()
        let c = newCase(holder = true)
        var (dc, _) = readDaemonConfig(c.s).expect("the daemon-config")
        dc.runtime.allow_core_dumps = Opt.some(true)
        check writeAtomic(c.s.dir, DaemonConfigName, dc.encode.expect("bytes")).isOk
        let d = c.start()
        check c.ready(d)
        let pid = int(c.listenerPid)
        check commandLine(pid) ==
          @["logos_remote", "listener", "--parent=" & $d.pid, AllowCoreDumpsFlag]
        check coreSettings(pid).restored(inherited)
        let holders = hostPids(keyholderProgram())
        check holders.len == 1
        for holder in holders:
          check coreSettings(holder) == inherited.offUnder
        check stopChild(d, StopMs) == 0
        check d.errText.count("logos_remote: " & CoreDumpsAllowed) == 1

    test "[plan §3.1 item 3] [IMPL-DECISION G411] a restart lock another process holds: logosd refuses to start, naming the lock and the pid written in it":
      let c = newCase()
      let dir = remoteLockDir(c.s.workDir)
      when defined(windows):
        doAssert ensurePrivateDir(dir).isOk
      else:
        createDir(dir)
      let path = dir / "listener-00000000000000000000000000000000.lock"
      writeFile(path, "424242\n")
      when defined(posix):
        let fd = open(cstring(path), O_RDWR or O_CLOEXEC)
        check fd >= 0
        check flock(fd, 2) == 0 # LOCK_EX
      elif defined(windows):
        var lkH: uint = 0
        check winLockExclusiveOpen(cstring(path), 0'i32, addr lkH) == 0
      let d = c.start()
      check waitExit(d, ReadyMs) == 1
      let log = d.errText
      when defined(windows):
        check path in log and "is held" in log
      else:
        check path in log and "by process 424242" in log
      when defined(posix):
        discard close(fd)
      elif defined(windows):
        discard winCloseHandle(lkH)
      let d2 = c.start()
      check c.ready(d2)
      check stopChild(d2, StopMs) == 0

    test "[plan §3.1 item 2] a wedged event loop (a test hook blocks it after listening): SIGKILL of logosd still ends the process within 2 s, by its watcher thread":
      let c = newCase()
      let d = c.start([("LCN_REMOTE_TEST_WEDGE_MS", "600000")])
      check c.ready(d)
      let pid = c.listenerPid
      require pid > 0
      sleep(500) # the wedge holds the loop from 200 ms after listening
      killChild(d)
      check pid.gone(EndMs)

    when defined(posix):
      test "[plan §3.1 items 1 and 3] a stopped process ends with logosd: on Linux by its parent-death signal, and on both systems as a stopped member of an orphaned process group (SIGHUP, then SIGCONT); the next start succeeds":
        let c = newCase()
        let d = c.start()
        check c.ready(d)
        let pid = c.listenerPid
        require pid > 0
        check signalPid(pid, SIGSTOP) == 0
        killChild(d)
        check pid.gone(EndMs)
        check checkRemoteLocks(c.s.workDir).isOk
        let d2 = c.start()
        check c.ready(d2)
        check stopChild(d2, StopMs) == 0

    test "[plan §3.1 item 5] an orderly stop: every process is gone and every lock free before logosd exits, and a restart at once succeeds":
      let c = newCase()
      let d = c.start()
      check c.ready(d)
      let pid = c.listenerPid
      require pid > 0
      check stopChild(d, StopMs) == 0
      when defined(posix):
        check pidGone(pid)
      elif defined(windows):
        check not winProcessAlive(pid)
      check checkRemoteLocks(c.s.workDir).isOk
      let d2 = c.start()
      check c.ready(d2)
      let s = c.dial()
      check s.isOk
      if s.isOk:
        waitFor s.get.close()
      check stopChild(d2, StopMs) == 0

  # logos_remote under a harness ---------------------------------------------------------------

  when defined(posix):
    proc spawnRemote(args: openArray[string], carrier, listener, lock: cint): Pid =
      var strs = @["logos_remote"] & @args
      var argv = allocCStringArray(strs)
      defer:
        deallocCStringArray(argv)
      var pid: cint = -1
      doAssert lcnHostSpawn(
        cstring(rExe), argv, environ, carrier, listener, lock, -1, addr pid
      ) == 0
      requirePid(pid, "wait on") # [I147] never a wait or a signal on pid -1
      Pid(pid)

    proc exitOf(pid: Pid, ms: int): int =
      requirePid(pid, "wait on")
      let until = epochTime() + float(ms) / 1000
      while true:
        var status: cint
        let r = waitpid(pid, status, WNOHANG)
        if r == pid:
          if WIFEXITED(status):
            return int(WEXITSTATUS(status))
          return 128 + int(WTERMSIG(status))
        if epochTime() > until:
          discard signalPid(pid, SIGKILL)
          discard waitpid(pid, status, 0)
          return -1
        sleep(10)

    suite "remote: logos_remote under a harness [plan §3.1]":
      teardown:
        # Leaves daemonproc's list of children empty before the program ends:
        # under orc its exit procedure would free it a second time
        # (build/scratch/upstream/ISSUES.md 194).
        killAll()
        # The case's directories: kept if it failed (`shortdir`).
        endCaseBases(testStatusIMPL == TestStatus.FAILED)

      test "[plan §3.1 item 1] the control channel closed (fd 3): the process exits at once and its peer's connection ends":
        let server = newParty(IdB)
        let (mine, theirs) = socketPair()
        let (lfd, port) = boundListener()
        let work = makeShortBase("lrh", perCase = true)
        let lockFd =
          open(cstring(work / "l.lock"), O_RDWR or O_CREAT or O_CLOEXEC, Mode(0o600))
        let pid = spawnRemote(["listener", ParentFlag & $getpid()], theirs, lfd, lockFd)
        discard close(theirs)
        discard close(lfd)
        discard close(lockFd)
        let e = endOf(mine)
        check waitFor e.send(snapshotMessage(enrolled([a])))
        check waitFor e.send(
          toMessage(
            LcnRchListen(certificate: server.cert, limits: limitsOf(fastConfig()))
          )
        )
        var listening = false
        let pump = proc() {.async: (raises: []).} =
          var p = newProcessSigning(tlsServer)
          var count: SignCount
          while true:
            let m = (await e.receive()).valueOr:
              return
            case m.kind
            of LcnRchMessageKind.lcn_Rch_listening:
              listening = true
            of LcnRchMessageKind.lcn_Rch_sign:
              let q = m.arm_lcn_Rch_sign
              let r = signWith(
                server.key, tlsServer, q.alg, q.input, p.limit, count, monoNs()
              )
              if not await e.send(signAnswer(q.id, r)):
                return
            else:
              discard
        asyncSpawn pump()
        for _ in 0 ..< ReadyMs div 10:
          if listening:
            break
          waitFor sleepAsync(milliseconds(10))
        check listening
        let s = waitFor connect(
          TlsTcpAddress(host: "127.0.0.1", port: port),
          clientContext(a),
          pinnedCheck([server]),
          keySigner(a.key, tlsClient),
          fastConfig(),
        )
        if s.isErr:
          checkpoint(
            "dial: " & s.error & "; the channel read " & $e.got & ", wrote " & $e.sent
          )
        check s.isOk
        check readFile(work / "l.lock").strip == $pid
        waitFor e.close()
        check exitOf(pid, EndMs) == ExitLost
        if s.isOk:
          check s.get.closedWithin(EndMs)
          waitFor s.get.close()
        server.free()

      test "[plan §3.1, the macOS order] a parent already gone when the process starts: it exits at once; started without its descriptors or role, it exits 2":
        let work = makeShortBase("lrg", perCase = true)
        # A pid that existed and ended: a child of this process, reaped.
        let child = spawnChild("/bin/sh", ["-c", "exit 0"], work, "gone")
        check waitExit(child, EndMs) == 0
        let gonePid = child.pid
        let (mine, theirs) = socketPair()
        let (lfd, _) = boundListener()
        let lockFd =
          open(cstring(work / "l.lock"), O_RDWR or O_CREAT or O_CLOEXEC, Mode(0o600))
        let pid = spawnRemote(["listener", ParentFlag & $gonePid], theirs, lfd, lockFd)
        discard close(theirs)
        check exitOf(pid, EndMs) == ExitLost
        # Not as logosd starts it.
        let bare = spawnRemote(["listener"], mine, lfd, lockFd)
        check exitOf(bare, EndMs) == ExitUsage
        let noRole = spawnRemote([ParentFlag & $getpid()], mine, lfd, lockFd)
        check exitOf(noRole, EndMs) == ExitUsage
        discard close(mine)
        discard close(lfd)
        discard close(lockFd)

  suite "remote: the supervisor's answer to a start [IMPL]":
    test "[IMPL] a start's message is cut at 512 bytes back to the last complete code point: 511 ASCII bytes and a 3-byte character keep the 511 bytes, valid UTF-8":
      let euro = "\xE2\x82\xAC" # U+20AC, 3 bytes
      let long = repeat('a', 511) & euro
      check long.len == 514
      let cut = cutMessage(long)
      check cut.len == 511
      check cut == repeat('a', 511)
      check validateUtf8(cut) == -1
      # At the limit and below it, nothing is cut; a character that ends at the
      # limit is kept whole.
      check ReplyMessageMax == 512
      check cutMessage(repeat('a', 512)) == repeat('a', 512)
      check cutMessage("short") == "short"
      let fits = repeat('a', 509) & euro
      check cutMessage(fits) == fits
      check cutMessage(fits & "b").len == 512

  # The fixtures' keys and contexts, which only `free` releases.
  freeContexts()
  a.free()
