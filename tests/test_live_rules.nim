## What a live change needs, and what it says when it fails: the fixes of phase
## 2's review (G1369, G1371 to G1377), on one real logosd with remote transport,
## driven through its owner-only socket.
##
## - Opening an Open Admission listener or export, and turning the switch on,
##   need the operator's rule (docs/DAEMON.md §5, "Open Admission"); closing
##   does not. Every way in is tried: the commands, and Runtime Control's own
##   method sent as it stands.
## - A rule that gives `logosctl` itself more control authority is refused live.
## - A trust record of a new Runtime, or a new key, needs the operator's rule.
## - A change that fails is taken back, and one that cannot be is reported
##   (`logos_daemon/livefaults.nim` makes the steps fail).
##
## Every rule under test is in the configuration before the start: the live
## commands cannot add one, which is the point.

when defined(posix):
  import std/[json, monotimes, net, os, posix, sequtils, strutils, times]
  import unittest2
  import results
  import logos_sdk_common/abi/types
  import logos_sdk_common/base/hex
  import logos_sdk_common/cbor
  import logos_sdk_common/iface/outcome
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/testing/testdirs
  import logos_core/testing/signals
  import logos_core/transport/tls/mldsa65
  from logos_core/authority/scopes import sortSet
  import
    logos_core/testing/[modulehostbuild, remotebuild, sanitizerenv, shortdir, slowdown]
  import
    ../logos_daemon/[
      compose, config, ctlhelpers, ctlwire, daemon_config_types, liveconfig,
      remotetrust, session, sessioninit,
    ]
  import ./support/[clibuild, daemonbuild, daemonproc, testbounds]

  const
    Load = when compileOption("mm", "refc"): 4 else: 1
    ReadyMs = 120_000 * Slow * Load
    StopMs = 60_000 * Slow * Load
    CmdTimeoutMs = 90_000 * Slow * Load
    CtlTimeout = $CmdTimeoutMs & "ms"
    OpenProfile = "logos.remote.open.tls-tcp"
    IdX = "0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a01"
    IdY = "5d2e8c71-3a4b-4e6f-9a1b-2c3d4e5f6a02"
    Provider = "11111111-1111-4111-8111-111111111111"

  let
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    hostExe = moduleHostProgram()
    rExe = remoteProgram()
    cliArt = cliArtifact()

  template must(cond: untyped) =
    ## `cond` once: many of them start or change something.
    if not (cond):
      checkpoint "FAILED must: " & astToStr(cond)
      fail()
      raise newException(ValueError, "must failed: " & astToStr(cond))

  proc freePort(): uint16 =
    let s = newSocket()
    defer:
      s.close()
    s.bindAddr(Port(0), "127.0.0.1")
    uint16(s.getLocalAddr[1])

  func tlsAddr(port: uint16, profile: string): LcnRtRemoteListenerAddress =
    LcnRtRemoteListenerAddress(
      kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
      arm_lcn_Rt_tls_tcp_runtime_address:
        LcnRtTlsTcpRuntimeAddress(host: "127.0.0.1", port: port, profile: profile),
    )

  proc ruleOf(diag: string): LcnApRule =
    LcnApRule.fromCbor(parseDiag(diag).expect("a diagnostic text")).expect("a rule")

  proc ctlRule(
      scope: string, kind = "allow", subject = """{"instances": ["logosctl"]}"""
  ): string =
    let code = if kind == "deny": """, "code": "consumer-denied"""" else: ""
    """{"kind": """" & kind & """", "subject": """ & subject & """, "scopes": [""" &
      scope & "]" & code & "}"

  func rcPattern(methods: string): string =
    """{"kind": "runtime-control", "methods": [""" & methods & "]}"

  let
    ListenerRule = ctlRule(rcPattern("\"set_remote_listener\""))
    ExportRule = ctlRule(rcPattern("\"set_provider_export\""))
    ProvisionRule = ctlRule("""{"kind": "remote-trust", "actions": ["provision"]}""")

  type
    Peer = object
      id: string
      cert, spki: seq[byte]

    Live = object
      root: string
      s: Session
      child: Child
      faults: string
      starts: int
      mutual, open: uint16

  proc newPeer(id: string): Peer =
    let now = getTime().toUnix()
    let key = newMlDsa65Key().get
    defer:
      key.free()
    let cert = key.selfSignedCertificate(
      CertificateOptions(
        commonName: id,
        notBefore: now - 3600,
        notAfter: now + 365 * 86400,
        keyUsage: "critical,digitalSignature",
      )
    ).get
    Peer(id: id, cert: cert, spki: key.spkiDer().get)

  proc anchor(p: Peer): LcnRemoteAnchor =
    LcnRemoteAnchor(id: anchorIdOf(p.cert), certificate: p.cert)

  proc active(p: Peer, revision: uint64, keys: seq[seq[byte]]): Enrollment =
    activeRecord(p.id, TlsTcpProfile, revision, anchorIdOf(p.cert), keys).get

  proc runCtl(l: Live, args: varargs[string]): tuple[code: int, text: string] =
    let r = runOnce(
      ctlExe,
      @["--session-dir", l.s.dir, "--timeout", CtlTimeout, "--json"] & @args,
      l.root,
      timeoutMs = CmdTimeoutMs,
    )
    (r.code, r.stdout & r.stderr)

  proc run(l: Live, args: varargs[string]): JsonNode =
    ## A command that must succeed: its result.
    let r = l.runCtl(args)
    checkpoint args.join(" ") & ": " & r.text
    must r.code == 0
    parseJson(r.text.splitLines[0]){"result"}

  proc refused(l: Live, code: string, args: varargs[string]): string =
    ## A command that must fail with `code`: its text.
    let r = l.runCtl(args)
    checkpoint args.join(" ") & ": " & r.text
    check r.code != 0
    check code in r.text
    r.text

  proc start(l: var Live): bool =
    inc l.starts
    l.child = spawnChild(
      dExe,
      ["--session-dir", l.s.dir],
      l.root,
      "logosd-" & $l.starts,
      env = [("LCN_LIVE_TEST_FAULTS", l.faults)],
    )
    let deadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
    while getMonoTime() < deadline and l.child.alive:
      if l.runCtl("status").code == 0:
        return true
      sleep(100)
    false

  proc stop(l: var Live) =
    if l.child.alive:
      discard l.runCtl("daemon", "stop", "--wait")
      if waitExit(l.child, StopMs) < 0:
        killChild(l.child)

  proc finish(l: var Live) =
    l.stop()
    try:
      removeDir(l.root)
    except OSError:
      discard

  proc config(l: Live): LcnDaemonConfig =
    readDaemonConfig(l.s).expect("the configuration")[0]

  proc configBytes(l: Live): string =
    readFile(l.s.dir / DaemonConfigName)

  proc log(l: Live): string =
    readFile(l.child.errPath) & readFile(l.child.outPath)

  proc arm(l: Live, steps: varargs[string]) =
    writeFile(l.faults, steps.join("\n"))

  proc disarm(l: Live) =
    removeFile(l.faults)

  proc newLive(
      name: string,
      rules: openArray[string],
      anchors: seq[LcnRemoteAnchor] = @[],
      records: seq[Enrollment] = @[],
      listenerControl = false,
      cli = false,
      declares: seq[LcnAppDeclaration] = @[],
  ): Live =
    ## A session with remote transport and two listeners, one of each profile,
    ## both off; `rules` are the operator's.
    result.root = makeShortBase(
      name,
      deepest = "/s/run/ep/12345678/logos_logos_capability_authority.sock",
      perCase = true,
    )
    result.s = Session(dir: result.root / "s")
    result.faults = result.root / "faults"
    result.mutual = freePort()
    result.open = freePort()
    while result.open == result.mutual:
      result.open = freePort()
    var dc = defaultDaemonConfig("assigned-by-init")
    dc.runtime.module_host = Opt.some(hostExe)
    dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
    dc.runtime.remote_program = Opt.some(rExe)
    dc.runtime.stop_deadline_ms = Opt.some(uint32(10_000 * Slow))
    dc.runtime.shutdown_grace_ms = Opt.some(uint32(10_000 * Slow))
    dc.withTestBounds()
    if cli:
      dc.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
    if declares.len > 0:
      dc.declarations = Opt.some(declares)
    dc.remote = Opt.some(
      LcnDcRemote(
        enabled: true,
        listeners: Opt.some(
          @[
            LcnRcRemoteListenerRecord(
              address: tlsAddr(result.mutual, TlsTcpProfile),
              enabled: false,
              runtime_control_enabled: listenerControl,
            ),
            LcnRcRemoteListenerRecord(
              address: tlsAddr(result.open, OpenProfile),
              enabled: false,
              runtime_control_enabled: false,
            ),
          ]
        ),
      )
    )
    var rs: seq[LcnApRule]
    for r in rules:
      rs.add(ruleOf(r))
    sortSet(rs)
    dc.policy.arm_Capability_authority.rules = rs
    let made = initSession(result.s, InitOptions(config: Opt.some(dc), exe: dExe))
    if made.isErr:
      checkpoint made.error
    must made.isOk
    discard result.run("remote", "credential", "new")
    discard result.run("remote", "trust", "init")
    if records.len > 0:
      must writeRemoteTrustFile(
        result.s, LcnRemoteTrust(revision: 2, anchors: anchors, enrollments: records)
      ).isOk

  func hostPort(port: uint16): string =
    "127.0.0.1:" & $port

  proc listener(l: Live, port: uint16): JsonNode =
    for x in l.run("remote", "listener", "ls")["listeners"]:
      if x{"address", "port"}.getInt == int(port):
        return x
    newJNull()

  proc someProvider(l: Live): string =
    ## The provider of a module that runs: an export names one that exists.
    for m in l.run("module", "ls")["modules"]:
      let p = m{"provider", "provider"}.getStr
      if p.len > 0:
        return p

  proc raw(l: Live, m: LcnCtlMethodKind, params: CborValue): LcnCtlOutcome =
    ## One Runtime Control request as it stands, past `logosctl`.
    let fd = connectCtl(l.s.socketPath, CmdTimeoutMs).expect("the owner socket")
    defer:
      closeFd(fd)
    roundTrip(fd, rcMessage(m, encodeCbor(params)), CmdTimeoutMs)
      .expect("a reply").outcome

  proc rcError(o: LcnCtlOutcome): string =
    if o.kind == LcnCtlOutcomeKind.lcn_Ctl_rc_error:
      let e = o.arm_lcn_Ctl_rc_error
      $errorCode(int64(e.code)).get(ecModule) & " " & e.message.get("")
    else:
      $o.kind

  proc listenerParams(port: uint16, profile: string, enabled: bool): CborValue =
    cborMap(
      (
        cbor("listener"),
        toCbor(
          LcnRcRemoteListenerRecord(
            address: tlsAddr(port, profile),
            enabled: enabled,
            runtime_control_enabled: false,
          )
        ),
      )
    )

  proc exportRecord(
      port: uint16, profile: string, enabled: bool
  ): LcnRcProviderExportRecord =
    LcnRcProviderExportRecord(
      listener: tlsAddr(port, profile),
      provider: LcnRtModuleProviderAddress(provider: Provider),
      enabled: enabled,
    )

  suite "live_rules.unit: the listener a change without a flag keeps":
    test "[G1369; RUNTIME l.3237-3242] a listener's record is found on every page of list_remote_listeners, and an answer that fails is no answer":
      const Total = 250
      var asked: seq[string]
      proc page(params: seq[byte], broken: bool): Result[seq[byte], LiveError] =
        ## Pages of 100, as the Runtime's own: the cursor is the first index.
        let v = decodeCbor(params).valueOr:
          return err((ecInvalidParams, error.msg))
        let c = v.lookup("cursor")
        let first =
          if c.isNone:
            0
          else:
            try:
              parseInt(c.get.text)
            except ValueError:
              return err((ecInvalidParams, "an unknown cursor"))
        if broken and first > 0:
          return err((ecInvalidParams, "the cursor expired"))
        var xs: seq[CborValue]
        let last = min(first + 100, Total)
        for i in first ..< last:
          xs.add(
            toCbor(
              LcnRcRemoteListenerRecord(
                address: tlsAddr(uint16(20_000 + i), OpenProfile),
                enabled: false,
                runtime_control_enabled: i mod 2 == 1,
              )
            )
          )
        var entries = @[(cbor("listeners"), cborArray(xs))]
        if last < Total:
          entries.add((cbor("next_cursor"), cbor($last)))
        ok(encodeCbor(cborMap(entries)))

      proc runtime(broken: bool): RcInvoke =
        return proc(name: string, params: seq[byte]): Result[seq[byte], LiveError] =
          {.cast(gcsafe).}:
            asked.add(name)
            page(params, broken)

      for i in [0, 99, 101, 249]:
        let r = listedListener(tlsAddr(uint16(20_000 + i), OpenProfile), runtime(false))
        must r.isOk and r.get.isSome
        check r.get.get.runtime_control_enabled == (i mod 2 == 1)
      check asked.len == 1 + 1 + 2 + 3 and asked.allIt(it == "list_remote_listeners")
      # Another profile at the same place is another listener.
      let other =
        listedListener(tlsAddr(20_101, "logos.remote.tls-tcp"), runtime(false))
      check other.isOk and other.get.isNone
      # The first page is not the whole answer.
      check listedListener(tlsAddr(20_101, OpenProfile), runtime(true)).isErr

  suite "live_rules.e2e: what a live change of exposure, policy and trust needs":
    test "[RDC-D1; G1369] without the operator's rule nothing opens Open Admission, live or stored; mutual listeners, and every way of closing, need none":
      var l = newLive("lr1", [])
      defer:
        l.finish()
      must l.start()
      let before = l.configBytes

      # Each way in, for a listener and for an export.
      for args in [
        @["remote", "listener", "enable", "--address", hostPort(l.open)],
        @[
          "remote",
          "listener",
          "set",
          "--address",
          hostPort(l.open),
          "--enabled",
          "true",
        ],
        @["remote", "listener", "enable", "--address", hostPort(l.open), "--persist"],
        @[
          "remote",
          "export",
          "enable",
          "--listener",
          hostPort(l.open),
          "--provider",
          Provider,
        ],
        @[
          "remote",
          "export",
          "enable",
          "--listener",
          hostPort(l.open),
          "--provider",
          Provider,
          "--persist",
        ],
      ]:
        let text = l.refused("NOT_AUTHORISED", args & @["--profile", OpenProfile])
        check "needs an operator rule" in text
        check "With logosd stopped" in text
      check "\\\"methods\\\": [\\\"set_remote_listener\\\"]" in
        l.refused(
          "NOT_AUTHORISED",
          "remote",
          "listener",
          "enable",
          "--address",
          hostPort(l.open),
          "--profile",
          OpenProfile,
        )
      for (m, params) in [
        (
          LcnCtlMethodKind.Set_remote_listener,
          listenerParams(l.open, OpenProfile, true),
        ),
        (
          LcnCtlMethodKind.Set_provider_export,
          cborMap((cbor("export"), toCbor(exportRecord(l.open, OpenProfile, true)))),
        ),
      ]:
        let e = rcError(l.raw(m, params))
        checkpoint e
        check "needs an operator rule" in e
      # A request whose record cannot be read is not passed on.
      check "NOT_AUTHORISED" notin
        rcError(l.raw(LcnCtlMethodKind.Set_remote_listener, cborMap()))
      check l.raw(LcnCtlMethodKind.Set_remote_listener, cborMap()).kind ==
        LcnCtlOutcomeKind.lcn_Ctl_rc_error
      check l.listener(l.open)["enabled"].getBool == false
      check l.configBytes == before

      # Closing needs no rule, and a mutual listener none at all.
      discard l.run(
        "remote",
        "listener",
        "disable",
        "--address",
        hostPort(l.open),
        "--profile",
        OpenProfile,
      )
      check l.raw(
        LcnCtlMethodKind.Set_remote_listener, listenerParams(l.open, OpenProfile, false)
      ).kind == LcnCtlOutcomeKind.lcn_Ctl_ok
      discard l.run(
        "remote", "listener", "enable", "--address", hostPort(l.mutual), "--persist"
      )
      check l.listener(l.mutual)["enabled"].getBool
      check l.config.remote.get.listeners.get[0].enabled or
        l.config.remote.get.listeners.get[1].enabled
      check l.raw(
        LcnCtlMethodKind.Set_remote_listener,
        listenerParams(l.mutual, TlsTcpProfile, false),
      ).kind == LcnCtlOutcomeKind.lcn_Ctl_ok

      # The log says what changed, and that something was refused.
      let log = l.log
      check "enabled=true runtime_control=false, persisted" in log
      check "NOT_AUTHORISED" in log

    test "[RDC-D1; G1369] a rule that is not the exact one opens nothing":
      let near = [
        ctlRule("""{"kind": "runtime-control"}"""),
        ctlRule(
          rcPattern("\"set_remote_listener\""),
          subject = """{"modules": ["logosctl"]}""",
        ),
        ctlRule(rcPattern("\"set_remote_listener\""), subject = "{}"),
        ctlRule(
          rcPattern("\"set_remote_listener\""),
          subject = """{"instances": ["lcn_call"]}""",
        ),
        ExportRule,
      ]
      var l = newLive("lr2", near)
      defer:
        l.finish()
      must l.start()
      discard l.refused(
        "NOT_AUTHORISED",
        "remote",
        "listener",
        "enable",
        "--address",
        hostPort(l.open),
        "--profile",
        OpenProfile,
      )
      discard l.refused("NOT_AUTHORISED", "remote", "open-admission", "on")
      check l.listener(l.open)["enabled"].getBool == false

    test "[RDC-D1; G1369] an operator's deny rule still wins over the rule":
      var l = newLive(
        "lr3", [ListenerRule, ctlRule(rcPattern("\"set_remote_listener\""), "deny")]
      )
      defer:
        l.finish()
      must l.start()
      let text = l.refused(
        "NOT_AUTHORISED",
        "remote",
        "listener",
        "enable",
        "--address",
        hostPort(l.open),
        "--profile",
        OpenProfile,
      )
      check "needs an operator rule" notin text
      check l.listener(l.open)["enabled"].getBool == false

    test "[RDC-D1, RDC-F2; G1369] with the rule one command opens and stores; the listener keeps its runtime_control_enabled unless a flag says otherwise":
      var l = newLive("lr4", [ListenerRule, ExportRule], listenerControl = true)
      defer:
        l.finish()
      must l.start()
      discard l.run(
        "remote",
        "listener",
        "enable",
        "--address",
        hostPort(l.open),
        "--profile",
        OpenProfile,
        "--persist",
      )
      check l.listener(l.open)["enabled"].getBool
      # Off in the configuration, and no flag: it stays off.
      check l.listener(l.open)["runtime_control_enabled"].getBool == false
      discard l.run(
        "remote",
        "export",
        "enable",
        "--listener",
        hostPort(l.open),
        "--profile",
        OpenProfile,
        "--provider",
        l.someProvider,
        "--persist",
      )
      let r = l.config.remote.get
      check r.exports.get.len == 1 and r.exports.get[0].enabled
      # On in the configuration, and no flag: it stays on, through a disable too.
      discard l.run("remote", "listener", "enable", "--address", hostPort(l.mutual))
      check l.listener(l.mutual)["runtime_control_enabled"].getBool
      discard l.run("remote", "listener", "disable", "--address", hostPort(l.mutual))
      discard l.run("remote", "listener", "enable", "--address", hostPort(l.mutual))
      check l.listener(l.mutual)["runtime_control_enabled"].getBool
      discard l.run(
        "remote", "listener", "set", "--address", hostPort(l.mutual), "--no-rc-enabled"
      )
      check l.listener(l.mutual)["runtime_control_enabled"].getBool == false
      # A listener nobody configured starts without it.
      let fresh = freePort()
      discard l.run("remote", "listener", "enable", "--address", hostPort(fresh))
      check l.listener(fresh)["runtime_control_enabled"].getBool == false

    test "[RUN §9.3.9; G1371] the Open Admission switch: on needs the rule, off is stored and survives a restart, and a switch that does not move is an error":
      var l = newLive("lr5", [])
      defer:
        l.finish()
      must l.start()
      check l.run("remote", "open-admission", "status")["enabled"].getBool
      # N3: the Runtime answers and the switch did not move.
      l.arm("open-admission")
      check "still on" in l.refused("MODULE_ERROR", "remote", "open-admission", "off")
      l.disarm()
      check l.config.remote.get.open_admission_enabled.isNone
      let off = l.run("remote", "open-admission", "off")
      check off["enabled"].getBool == false and off["next_start"].getBool == false
      check l.config.remote.get.open_admission_enabled == Opt.some(false)
      check "needs an operator rule" in
        l.refused("NOT_AUTHORISED", "remote", "open-admission", "on")
      l.stop()
      must l.start()
      let after = l.run("remote", "open-admission", "status")
      check after["enabled"].getBool == false and after["next_start"].getBool == false

    test "[RUN §9.3.9; G1371] with the rule the switch goes on again, and that is stored too":
      var l = newLive("lr6", [ListenerRule])
      defer:
        l.finish()
      must l.start()
      discard l.run("remote", "open-admission", "off")
      # A configuration that cannot be written: off now, and the answer says it
      # is not stored.
      discard l.run("remote", "open-admission", "on")
      check l.config.remote.get.open_admission_enabled.isNone
      l.arm("config-write")
      check "off for this run, but that is not stored" in
        l.refused("MODULE_ERROR", "remote", "open-admission", "off")
      let st = l.run("remote", "open-admission", "status")
      check st["enabled"].getBool == false and st["next_start"].getBool

    test "[G1369, G1373] the rule that a live command refuses is added offline by policy add-rule --file, and counts from the next start":
      var l = newLive("lr10", [])
      defer:
        l.finish()
      let
        rule = @[
          "policy", "add-rule", "--kind", "allow", "--subject-instance", "logosctl",
          "--scope", "runtime-control", "--method", "set_remote_listener",
        ]
        open = @[
          "remote",
          "listener",
          "enable",
          "--address",
          hostPort(l.open),
          "--profile",
          OpenProfile,
        ]
      must l.start()
      check "policy add-rule" in l.refused("NOT_AUTHORISED", open)
      check "policy add-rule" in l.refused("NOT_AUTHORISED", rule)
      l.stop()
      discard l.run(rule & @["--file", l.s.dir / DaemonConfigName])
      must l.start()
      discard l.run(open)
      check l.listener(l.open)["enabled"].getBool

    test "[G1384, G1395] a stored allow of control over another Runtime starts, and the log says that it allows nothing and what to write":
      # No option of logosctl writes such a rule any more, but a session from
      # before may hold one, and a rule given whole may be one.
      var l = newLive(
        "lr15",
        [
          ctlRule(
            """{"kind": "runtime-control", "runtimes": [""" & "\"" & IdX & "\"]}",
            subject = """{"instances": ["wallet"]}""",
          )
        ],
      )
      defer:
        l.finish()
      must l.start()
      let lines =
        l.log.splitLines.filterIt("authority-policy-report: " in it and IdX in it)
      checkpoint l.log
      check lines.len == 1
      if lines.len == 1:
        check "it allows nothing" in lines[0]
        check "\"remote-use\"" in lines[0] and "\"<host>\"" in lines[0]

    test "[G1373] no live policy command gives logosctl more control authority; every other change stays live":
      let kept = ctlRule(rcPattern("\"set_provider_export\""))
      proc started(instance: string): string =
        ## This start, with this permission: neither gives anything alone.
        ctlRule(
          """{"kind": "module-execution", "targets": {"instances": [""" & "\"" & instance &
            "\"" & """]}, "actions": ["start"]}, """ &
            """{"kind": "permission", "permission": "logos-core-nim.host-ambient"}"""
        )

      var l = newLive("lr7", [kept, started("meter-1")])
      defer:
        l.finish()
      must l.start()
      let before = l.configBytes
      let revision = l.run("policy", "revision")["policy_revision"].getInt
      proc file(name: string, rules: openArray[string]): string =
        var items: seq[CborValue]
        for r in rules:
          items.add(parseDiag(r).get)
        result = l.root / (name & ".cbor")
        writeFile(result, encodeCbor(cborArray(items)))

      discard l.refused(
        "NOT_AUTHORISED", "policy", "add-rule", "--kind", "allow", "--subject-instance",
        "logosctl", "--scope", "runtime-control", "--method", "set_remote_listener",
      )
      discard l.refused(
        "NOT_AUTHORISED", "policy", "add-rule", "--kind", "allow", "--subject-module",
        "logosctl", "--scope", "remote-trust", "--remote-runtime", IdX, "--profile",
        TlsTcpProfile, "--action", "provision",
      )
      for (i, r) in [ListenerRule, ProvisionRule].pairs:
        let text = l.refused(
          "NOT_AUTHORISED", "policy", "replace", "@" & file("w" & $i, [kept, r])
        )
        check "With logosd stopped" in text
      discard l.refused(
        "NOT_AUTHORISED",
        "policy",
        "replace",
        "@" & file("other-start", [kept, started("meter-1"), started("meter-2")]),
      )
      check l.configBytes == before
      check l.run("policy", "revision")["policy_revision"].getInt == revision
      # The rule that is there, sent again; a rule about another instance; and
      # one taken away.
      let other = ctlRule(
        rcPattern("\"list_modules\""), subject = """{"instances": ["lcn_call"]}"""
      )
      discard l.run("policy", "replace", "@" & file("same", [kept, other]))
      # `--merge-into-existing` sends a replace, so it is held to the same.
      proc merge(instance, methodName: string): seq[string] =
        @[
          "policy", "add-rule", "--merge-into-existing", "--kind", "allow",
          "--subject-instance", instance, "--scope", "runtime-control", "--method",
          methodName,
        ]

      check "With logosd stopped" in
        l.refused("NOT_AUTHORISED", merge("logosctl", "set_remote_listener"))
      discard l.run(merge("lcn_call", "get_readiness"))
      check l.config.policy.arm_Capability_authority.rules.len == 2
      discard l.run("policy", "replace", "@" & file("less", [other]))
      check l.config.policy.arm_Capability_authority.rules.len == 1
      let log = l.log
      check "policy-replace" in log and "+ {" in log and "- {" in log

    test "[G1393] no live policy command gives any module one of three control methods, and the offline way works":
      const Methods =
        ["set_remote_listener", "set_provider_export", "update_permission_settings"]
      let kept = ctlRule(
        rcPattern("\"set_provider_export\""), subject = """{"instances": ["watch-1"]}"""
      )
      var l = newLive("lr12", [kept])
      defer:
        l.finish()
      must l.start()
      proc adds(name: string, subject: varargs[string]): seq[string] =
        @["policy", "add-rule", "--kind", "allow"] & @subject &
          @["--scope", "runtime-control", "--method", name]

      let before = l.configBytes
      for name in Methods:
        for subject in [
          @["--subject-instance", "lcn_call"],
          @["--subject-module", "meter_module"],
          @["--subject-any"],
        ]:
          let text = l.refused("NOT_AUTHORISED", adds(name, subject))
          check "With logosd stopped" in text
      # An issue rule grants it just as well.
      discard l.refused(
        "NOT_AUTHORISED",
        "policy",
        "add-rule",
        "--kind",
        "issue",
        "--subject-instance",
        "lcn_call",
        "--recipient-any",
        "--ttl",
        "any",
        "--scope",
        "runtime-control",
        "--method",
        Methods[0],
      )
      check l.configBytes == before
      # What the earlier rule gives already, and any other method, stay live.
      discard l.run(adds(Methods[1], "--subject-instance", "watch-1"))
      discard l.run(adds("list_modules", "--subject-instance", "lcn_call"))
      # So does a deny for another Runtime, which only takes away [G1384].
      const Elsewhere = "3f2b8c1e-5d47-4a90-8e61-7c0d9ab45f12"
      discard l.run(
        "policy", "add-rule", "--kind", "deny", "--subject-instance", "lcn_call",
        "--scope", "runtime-control", "--remote-runtime", Elsewhere,
      )
      check l.child.alive and l.starts == 1
      check Elsewhere in $l.run("policy", "show")
      discard
        l.refused("NOT_AUTHORISED", adds(Methods[0], "--subject-runtime", Elsewhere))
      let rule = adds(Methods[0], "--subject-instance", "lcn_call")
      l.stop()
      discard l.run(rule & @["--file", l.s.dir / DaemonConfigName])
      must l.start()

    test "[IMPL-DECISION G1425] a live rule that gives somebody an interface: the log names the deny that does not hold there":
      let (own, iface) = (repeat("11", 32), repeat("22", 32))
      func commitment(rootHex: string): SchemaCommitment =
        SchemaCommitment(schema_root: hex.fromHex(rootHex).expect("hex"))

      # Declared, never started: the notes read the configuration alone.
      let gauge = LcnAppDeclaration(
        module: "gauge_module",
        primary_contract: Opt.some(commitment(own)),
        implements: Opt.some(@[commitment(iface)]),
        implementation: LcnAppImplementation(
          kind: LcnAppImplementationKind.Direct_dynamic,
          arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(artifact: cliArt),
        ),
      )
      let refuses =
        """{"kind": "deny", "subject": {"instances": ["ui"]}, "scopes": [
            {"kind": "provider-access", "contract": """ &
        toDiag(toCbor(commitment(own))) & """, "actions": ["call"]}]}"""
      var l = newLive("lr17", [refuses], declares = @[gauge])
      defer:
        l.finish()
      proc noted(l: Live): seq[string] =
        l.log.splitLines.filterIt("interface-rules: " in it)

      must l.start()
      check l.noted.len == 0
      proc give(who: string): seq[string] =
        @[
          "policy", "add-rule", "--kind", "allow", "--subject-instance", who,
          "--contract", iface, "--action", "call",
        ]

      discard l.run(give("cron"))
      checkpoint l.log
      check l.noted.len == 1
      check l.noted.allIt(
        " denies call on a contract of gauge_module, which does not hold for the " &
          "interface " & iface in it
      )
      # Said once: the next change brings nothing new.
      discard l.run(give("wallet"))
      check l.noted.len == 1
      # The rule is in the file, so the next start says it too.
      l.stop()
      must l.start()
      check l.noted.len == 1

    test "[G1394] a policy replace made from a policy that has changed since is refused":
      var l = newLive("lr13", [])
      defer:
        l.finish()
      must l.start()
      let rule = ctlRule(
        rcPattern("\"list_modules\""), subject = """{"instances": ["lcn_call"]}"""
      )
      let rules = encodeCbor(cborArray([parseDiag(rule).get]))
      proc replaceAt(revision: uint64): LcnCtlOutcome =
        let fd = connectCtl(l.s.socketPath, CmdTimeoutMs).expect("the owner socket")
        defer:
          closeFd(fd)
        roundTrip(
          fd,
          policyReplaceMessage(rules, expectedRevision = Opt.some(revision)),
          CmdTimeoutMs,
        )
          .expect("a reply").outcome

      let
        read = uint64(l.run("policy", "revision")["policy_revision"].getInt)
        before = l.configBytes
      discard l.run(
        "policy", "add-rule", "--kind", "allow", "--subject-instance", "lcn_call",
        "--scope", "runtime-control", "--method", "get_readiness",
      )
      let changed = l.configBytes
      must changed != before
      let late = rcError(replaceAt(read))
      check "NOT_READY" in late and "which this change was made from" in late
      check l.configBytes == changed
      let now = uint64(l.run("policy", "revision")["policy_revision"].getInt)
      check replaceAt(now).kind != LcnCtlOutcomeKind.lcn_Ctl_rc_error
      check l.config.policy.arm_Capability_authority.rules.len == 1

    test "[SPEC CA §3.4; G1372] a live trust change: a new Runtime and a new key need the operator's rule, what is enrolled is renewed and withdrawn without one":
      let
        x = newPeer(IdX)
        x2 = newPeer(IdX)
        y = newPeer(IdY)
      for ruled in [false, true]:
        var l = newLive(
          (if ruled: "lr9" else: "lr8"),
          (if ruled: @[ProvisionRule] else: @[]),
          @[x.anchor],
          @[x.active(1, @[x.spki])],
        )
        defer:
          l.finish()
        must l.start()
        let trustPath = l.s.remoteTrustPath
        proc send(
            revision: uint64, anchors: seq[LcnRemoteAnchor], records: seq[Enrollment]
        ): tuple[code: int, text: string] =
          let f = l.root / "next.cbor"
          let next =
            LcnRemoteTrust(revision: revision, anchors: anchors, enrollments: records)
          writeFile(f, next.encode.get)
          let r = l.runCtl("reload-remote-trust", f)
          checkpoint r.text
          r

        var rev = 2'u64
        # A new Runtime, alone and together with a change that is allowed: the
        # whole input is refused. Then a new key, as an overlap and in the two
        # steps that would swap one Runtime for another.
        for (anchors, records) in [
          (@[x.anchor, y.anchor], @[x.active(1, @[x.spki]), y.active(1, @[y.spki])]),
          (
            @[x.anchor, y.anchor],
            @[revokedRecord(IdX, TlsTcpProfile, 2).get, y.active(1, @[y.spki])],
          ),
          (@[x.anchor], @[x.active(2, @[x.spki, x2.spki])]),
          (@[x2.anchor], @[x2.active(2, @[x2.spki])]),
        ]:
          let file = readFile(trustPath)
          let mark = readFile(l.s.remoteTrustMarkPath)
          let r = send(rev + 1, anchors, records)
          if ruled:
            check r.code == 0
            break
          check r.code != 0 and "NOT_AUTHORISED" in r.text
          check "to provision Runtime" in r.text
          check "\\\"actions\\\": [\\\"provision\\\"]" in r.text
          check "With logosd stopped" in r.text
          check readFile(trustPath) == file
          check readFile(l.s.remoteTrustMarkPath) == mark
        if ruled:
          inc rev
          let log = l.log
          check "provision Runtime " & IdY in log
          check "add anchor" in log
          # With the rule a new key too: the overlap, then the old one goes.
          let ry = y.active(1, @[y.spki])
          check send(
            rev + 1, @[x.anchor, y.anchor], @[x.active(2, @[x.spki, x2.spki]), ry]
          ).code == 0
          check send(rev + 2, @[x2.anchor, y.anchor], @[x2.active(3, @[x2.spki]), ry]).code ==
            0
          continue
        # The anchors alone: a new certificate under the record's anchor changes
        # no record, and the refresh to its key is still a new key.
        var swapped = x.anchor
        swapped.certificate = x2.cert
        check send(rev + 1, @[swapped], @[x.active(1, @[x.spki])]).code == 0
        inc rev
        let second = send(rev + 1, @[swapped], @[x.active(2, @[x2.spki])])
        check second.code != 0 and "to provision Runtime" in second.text
        # A refresh of what is enrolled, and a withdrawal, need no rule.
        check send(rev + 1, @[x.anchor], @[x.active(2, @[x.spki])]).code == 0
        inc rev
        check send(rev + 1, @[x.anchor], @[revokedRecord(IdX, TlsTcpProfile, 3).get]).code ==
          0
        inc rev
        # Bringing it back is a new trust.
        let again = send(rev + 1, @[x.anchor], @[x.active(4, @[x.spki])])
        check again.code != 0 and "to provision Runtime" in again.text
        check "revoke Runtime " & IdX in l.log

    test "[G1375] a change that fails says what could not be taken back":
      var l = newLive("lrf", [])
      defer:
        l.finish()
      must l.start()
      let other = @[
        "policy", "add-rule", "--kind", "allow", "--subject-instance", "lcn_call",
        "--scope", "runtime-control", "--method", "list_modules",
      ]
      let before = l.configBytes
      # Refused and taken back: nothing is left, and the next change works.
      l.arm("policy-replace")
      check "could not be put back" notin l.refused("MODULE_ERROR", other)
      check l.configBytes == before
      # Refused, and the file cannot be put back.
      l.arm("policy-replace", "config-restore")
      let stuck = l.refused("MODULE_ERROR", other)
      check "daemon-config.cbor could not be put back" in stuck
      check "the next start of logosd applies it" in stuck
      check l.configBytes != before
      l.disarm()
      check "still holds a change the Runtime refused" in l.refused("NOT_READY", other)
      writeFile(l.s.dir / DaemonConfigName, before)
      discard l.run(other)

      # A host group: the Runtime's group stays, and a refresh that fails after
      # the delete is an error.
      let create = @[
        "group",
        "create",
        "grp-1",
        "--member",
        "meter_module:" & repeat("ab", 48),
        "--recovery-mode",
        "disabled",
      ]
      l.arm("policy-replace", "group-remove")
      check "could not be removed from the Runtime again" in
        l.refused("MODULE_ERROR", create)
      l.disarm()
      check l.config.host_groups.isNone
      discard l.run(create)
      l.arm("policy-replace")
      let gone = l.refused("MODULE_ERROR", "group", "delete", "grp-1")
      check "is deleted" in gone and "the policy was not refreshed" in gone
      check l.config.host_groups.isNone
      l.disarm()

      # The orchestration: the policy that could not go back.
      l.arm("orchestration", "policy-restore")
      check "the policy could not be put back" in
        l.refused("MODULE_ERROR", "orchestration", "set-restart", "disabled")
      l.disarm()
      discard l.run("orchestration", "set-restart", "disabled")

    test "[G1376] lcn_call's node table is the newest one: two changes at once, and a restart by the orchestrator":
      var l = newLive("lrn", [], cli = true)
      defer:
        l.finish()
      must l.start()
      let cliModule = @["lcn_call", "--instance", "lcn_call"]
      discard l.run(@["module", "start"] & cliModule)
      discard l.run(@["module", "wait"] & cliModule)
      proc knows(name: string): bool =
        ## lcn_call has the node: a call through it fails for another reason.
        let r = l.runCtl("call", "meter_module", "read", "channel=1", "--node", name)
        checkpoint name & ": " & r.text
        check r.code != 0
        "unknown node" notin r.text

      proc add(name: string): seq[string] =
        @[
          "remote",
          "node",
          "add",
          name,
          "--runtime",
          IdX,
          "--address",
          hostPort(freePort()),
        ]

      check not knows("n1")
      # The push of the first change is held after it read its table; the second
      # change comes meanwhile.
      l.arm("push-hold")
      let first = spawnChild(
        ctlExe,
        @["--session-dir", l.s.dir, "--timeout", CtlTimeout, "--json"] & add("n1"),
        l.root,
        "add-n1",
      )
      let deadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while fileExists(l.faults) and getMonoTime() < deadline:
        sleep(20)
      check not fileExists(l.faults)
      check l.run(add("n2"))["live_pushed"].getBool
      check waitExit(first, CmdTimeoutMs) == 0
      check knows("n1") and knows("n2")

      # The orchestrator starts lcn_call again after its process is killed: no
      # command, and no push, is involved.
      discard l.run(
        "orchestration", "set-restart", "backoff", "--initial-delay-ms", "200",
        "--max-delay-ms", "1000", "--max-attempts", "5",
      )
      proc hostPid(): int =
        ## lcn_call's host, the only one here.
        for h in l.run("host-stats")["hosts"]:
          return h["pid"].getInt
        0

      let pid = hostPid()
      must pid > 0
      check signalPid(Pid(pid), SIGKILL) == 0
      while hostPid() in [0, pid] and getMonoTime() < deadline:
        sleep(100)
      discard l.run(@["module", "wait"] & cliModule)
      check hostPid() notin [0, pid]
      check knows("n1") and knows("n2")

      # A table that the Runtime did not take for the next start is said to be so.
      l.arm("nodes-store")
      let r = l.runCtl("remote", "node", "remove", "n2")
      l.arm()
      checkpoint r.text
      check r.code != 0 and "lcn_call's next start" in r.text
      check knows("n1") and not knows("n2")

      # A table edited by hand meanwhile waits for logosd's next start: starting
      # lcn_call again does not bring it in.
      var edited = l.config
      var hand = edited.remote.get.nodes.get[0]
      hand.name = "hand"
      edited.remote.get.nodes.get.add(hand)
      writeFile(l.s.dir / DaemonConfigName, edited.encode.get)
      discard l.run(@["module", "stop"] & cliModule)
      discard l.run(@["module", "start"] & cliModule)
      discard l.run(@["module", "wait"] & cliModule)
      check knows("n1") and not knows("hand")
