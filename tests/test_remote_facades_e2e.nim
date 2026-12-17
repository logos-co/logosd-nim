## End-to-end multi-daemon remote-module facades, NL-07 states, 3-daemon
## continuations, and remote Runtime Control events (Tier 5 step 5-7b, D2).
##
## No core spec tags here (DECISIONS G461). Covers:
## 1. 2-daemon facade lifecycle & calls (`A -> B`):
##    - `logosctl module list` / `module readiness --provider` / `module start|stop --provider`,
##    - `lcn_call` (`call`, `subscribe`, `describe`) through a newly started local
##      facade triggering consumer-attributed refresh (`remote-state-unknown` -> `ready`),
##    - hosted consumer (`sensor_module` in `logos-module-host`) calling through a
##      local facade with zero payload bytes crossing either `logosd` (`hostsup.traceMarkers`).
## 2. NL-07 state transitions & staleness TTL:
##    - short `facade_freshness_ms`: `ready` -> wait > TTL -> `error`/`remote-state-unknown`
##      -> fresh `call` restores `ready` and clears `failure`,
##    - target module stop -> `loaded`/`remote-stopped`; target restart -> `ready`,
##    - target daemon `SIGKILL` -> `error`/`remote-unreachable` (or `remote-state-unknown`),
##    - facade stop -> `unloaded`, no `failure`, no `instance`/`execution`.
## 3. 3-daemon continuations (`A -> B [exported facade] -> C [provider]`):
##    - local facade on A pointing to B's exported facade: hosted consumer on A
##      resolves B's continuation transparently to C and keeps calling C after B's
##      facade is stopped (`TXT-0187`),
##    - `lcn_call --node b` on A receives B's continuation over `connect_remote`
##      (`TXT-0188`) and follows it via `hops.nim` to configured node `c` for both
##      `call` and `subscribe`, refusing with exit 1 when `c` is not in A's `remote.nodes`.
## 4. Remote RC events (`G413` lifted):
##    - `logosctl events module_state_changed --node b` observes start/stop of an
##      exported module on B and never sees an unexported module on B.

when defined(posix) or defined(windows):
  import std/[json, locks, monotimes, net, os, strutils, times]
  import unittest2
  import results
  import logos_sdk_common/base/hex
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/accept
  import logos_sdk_common/testing/specdata
  from logos_core/authority/scopes import sortSet
  from logos_core/durable import release
  import logos_core/runtime/[engine, host]
  from logos_core/runtime/hostsup import traceMarkers, traced
  from logos_core/runtime/remotesrc import setOpenTimeoutForTests, setRefreshCapForTests
  import
    logos_core/testing/
      [kittree, modulehostbuild, remotebuild, sanitizerenv, shortdir, slowdown]
  import
    ../logos_daemon/
      [assemble, config, credential, daemon_config_types, logging, session, sessioninit]
  from ../logos_daemon/render import declaredText
  import ./support/[clibuild, daemonbuild, daemonproc, testbounds]

  const
    Load = when compileOption("mm", "refc"): 4 else: 1
    ReadyMs = 120_000 * Slow * Load
    StopMs = 60_000 * Slow * Load
    Patience = 60 * Slow * Load
    MeterInstance = "meter-1"
    BeaconInstance = "beacon-1"
    ConsumerInstance = "cons-1"
    BoundAnswers = [
      ("NOT_READY", "timed out waiting for remote Runtime Control response"),
      ("TRANSPORT_ERROR", "timed out waiting for remote Hello response"),
      ("NOT_READY", "timed out waiting for remote Hello response"),
    ]
      ## [IMPL; G797, G951] the answers of two bounds core keeps unscaled: a
      ## facade refresh call past G797's 5 s cap (raised by this process's hooks
      ## for its own daemon only), and a Hello past the remote process's 10 s TLS
      ## handshake bound (`defaultTlsConfig`, remote/target_core.nim), which no
      ## daemon or host configuration sets and no hook reaches. A Hello timeout is
      ## TRANSPORT_ERROR on a route's session or `connect_remote`, and NOT_READY on
      ## the Runtime Control connection a facade's refresh opens at each hop
      ## (core remotesrc `connectRefused`). Core keeps other limits unscaled too
      ## (a connection's open, 15 s; the target process's start, 10 s; a
      ## handshake's own "no answer within 10000 ms"); they are not retried until
      ## a run shows one.
    RcTries = when Slow > 1: 3 else: 1
    CallTimeoutMs = 65_000 * Slow * Load
      ## [IMPL] logosctl's `--timeout` for a `call` or `describe`: its 65 s default
      ## (`DefaultTimeoutMs`), scaled as the suite's other bounds are. It bounds
      ## lcn_call's activation and the call together, the call getting what is
      ## left, and a daemon's first call starts its lcn_call. A local TSan run
      ## under load: the three-daemon case's first consumer call answered TIMEOUT
      ## after 166 s, its provider still working; daemon CI 49923899405, MSan:
      ## step 3's second try took 61.5 s.
    FreshMs = uint32(Patience * 1000)
      ## [IMPL] a facade's `facade_freshness_ms` where a case sets none: a refresh
      ## stays fresh for one of the suite's steps (`Patience`), as the suite's other
      ## bounds are scaled, not core's 30 s (`DefaultFacadeFreshnessMs`). Daemon CI
      ## 49923899405, MSan: step 3's readiness, a second logosctl's after the call
      ## that refreshed, came more than 30 s after the refresh and read
      ## `remote-state-unknown`. The staleness case sets its own.

  static:
    doAssert FreshMs <= 3_600_000 # core's `MaxFacadeFreshnessMs`
    doAssert CallTimeoutMs <= 3_600_000 # logosctl's most for `--timeout`
    doAssert CallTimeoutMs < ReadyMs # `ctlJson`'s bound on the process

  let
    e2eTree = coreKitTreeOf(currentSourcePath())
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    rExe = remoteProgram()
    hostExe = moduleHostProgram()
    cliArt = cliArtifact()
    meterLib = buildKitLibraryIn(e2eTree, "meter_impl.nim", "facmeter")
    beaconLib = buildKitLibraryIn(e2eTree, "chatter_impl.nim", "facbeacon")
    consumerLib = buildKitLibraryIn(e2eTree, "facade_consumer_impl.nim", "faccons")
    meterBinding = acceptBinding(
        "meter_module", Opt.some(mirror("IFC/3.9.1.module.cddl"))
      )
      .expect("meter binding")
    meterRoot = @(meterBinding.primary.get.root)
    sensorPrimaryDoc =
      "; -- metadata --\n_module = \"sensor_module\"\n_implements = [\n" &
      "  h'6abd62efd7835d78114f988733977d9d766c9cce56aef7e8b117c45b2955fc22',\n]\n\n" &
      "sensor.control.settings = {\n  kind: \"sensor\",\n  limit: metrics_types.counter,\n}\n\n" &
      "sensor.control.configure_request = {\n  settings: sensor.control.settings,\n}\n\n" &
      "sensor.control.configure_response = {}\n"
    metricsIfaceDoc =
      "; -- metadata --\n_interface = \"metrics_provider\"\n\n" &
      "metrics_provider.snapshot_request = {}\n\n" &
      "metrics_provider.snapshot_response = {\n  count: uint64,\n}\n"
    metricsTypesDoc = "metrics_types.counter = uint64\n"
    sensorBinding = acceptBinding(
        "sensor_module",
        Opt.some(sensorPrimaryDoc),
        @[metricsIfaceDoc],
        @[metricsTypesDoc],
      )
      .expect("sensor binding")
    sensorRoot = @(sensorBinding.primary.get.root)
    metricsRoot = @(sensorBinding.interfaces[0].root)

  proc textOf(b: openArray[byte]): string =
    result = newString(b.len)
    for i, x in b:
      result[i] = char(x)

  proc textBytes(s: string): seq[byte] =
    @(s.toOpenArrayByte(0, s.high))

  proc digestOfFile(path: string): seq[byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    @(h.finish())

  proc freePort(): uint16 =
    let s = newSocket()
    s.bindAddr(Port(0), "127.0.0.1")
    result = uint16(s.getLocalAddr()[1])
    s.close()

  func dcTlsAddr(port: uint16): LcnRcRemoteListenerAddress =
    LcnRcRemoteListenerAddress(
      kind: LcnRcRemoteListenerAddressKind.lcn_Rc_tls_tcp_runtime_address,
      arm_lcn_Rc_tls_tcp_runtime_address:
        LcnRcTlsTcpRuntimeAddress(host: "127.0.0.1", port: port),
    )

  proc hostedMod(
      instance, module: string,
      root: Opt[seq[byte]],
      lib: string,
      stateAssignment = Opt.none(string),
      implements: seq[seq[byte]] = @[],
  ): LcnAppModule =
    var impls: seq[SchemaCommitment]
    for d in implements:
      impls.add(SchemaCommitment(schema_root: d))
    LcnAppModule(
      instance: instance,
      module: module,
      primary_contract: (
        if root.isSome: Opt.some(SchemaCommitment(schema_root: root.get))
        else: Opt.none(SchemaCommitment)
      ),
      implements:
        (if impls.len > 0: Opt.some(impls)
        else: Opt.none(seq[SchemaCommitment])),
      state_assignment: stateAssignment,
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
          artifact:
            LcnAppArtifact(id: instance, local_path: lib, hash: digestOfFile(lib))
        ),
      ),
    )

  proc facadeCfg(
      provider, module: string,
      root: seq[byte],
      targetRt: string,
      targetPort: uint16,
      targetProv = Opt.none(string),
      started = false,
  ): LcnAppRemoteFacade =
    LcnAppRemoteFacade(
      provider: provider,
      module: module,
      primary_contract: SchemaCommitment(schema_root: root),
      target: LcnAppRemoteFacadeTarget(
        runtime_instance_id: targetRt,
        address: dcTlsAddr(targetPort),
        provider: targetProv,
      ),
      started: Opt.some(started),
    )

  proc connectRemoteAllow(instances, runtimes: seq[string]): LcnApRule =
    var iset = instances
    var rset = runtimes
    sortSet(iset)
    sortSet(rset)
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(instances: Opt.some(iset)),
        scopes: @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_runtime_control,
            arm_lcn_Ap_runtime_control: LcnApRuntimeControl(runtimes: Opt.some(rset)),
          )
        ],
      ),
    )

  proc localRcAllow(instances: seq[string], methods: openArray[string]): LcnApRule =
    var iset = instances
    sortSet(iset)
    var ms: seq[LcnApDecl]
    for m in methods:
      ms.add(LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: m))
    sortSet(ms)
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(instances: Opt.some(iset)),
        scopes: @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_runtime_control,
            arm_lcn_Ap_runtime_control: LcnApRuntimeControl(methods: Opt.some(ms)),
          )
        ],
      ),
    )

  proc localProviderAllow(
      instances: seq[string], root: seq[byte], actions: openArray[LcnApActionKind]
  ): LcnApRule =
    var iset = instances
    sortSet(iset)
    var xs: seq[LcnApAction]
    for a in actions:
      xs.add(LcnApAction(kind: a))
    sortSet(xs)
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(instances: Opt.some(iset)),
        scopes: @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_provider_access,
            arm_lcn_Ap_provider_access: LcnApProviderAccess(
              contract: LcnApProviderAccessContractChoice(
                kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                arm_logos_Schema_commitment: SchemaCommitment(schema_root: root),
              ),
              actions: xs,
            ),
          )
        ],
      ),
    )

  proc remoteRcAllow(
      sourceId: string, instances: seq[string], methods: openArray[string]
  ): LcnApRule =
    var iset = instances
    sortSet(iset)
    var ms: seq[LcnApDecl]
    for m in methods:
      ms.add(LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: m))
    sortSet(ms)
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject:
          LcnApSubject(runtimes: Opt.some(@[sourceId]), instances: Opt.some(iset)),
        scopes: @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_runtime_control,
            arm_lcn_Ap_runtime_control: LcnApRuntimeControl(methods: Opt.some(ms)),
          )
        ],
      ),
    )

  proc remoteProviderAllow(
      sourceId: string,
      instances: seq[string],
      root: seq[byte],
      actions: openArray[LcnApActionKind],
  ): LcnApRule =
    var iset = instances
    sortSet(iset)
    var xs: seq[LcnApAction]
    for a in actions:
      xs.add(LcnApAction(kind: a))
    sortSet(xs)
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject:
          LcnApSubject(runtimes: Opt.some(@[sourceId]), instances: Opt.some(iset)),
        scopes: @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_provider_access,
            arm_lcn_Ap_provider_access: LcnApProviderAccess(
              contract: LcnApProviderAccessContractChoice(
                kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                arm_logos_Schema_commitment: SchemaCommitment(schema_root: root),
              ),
              actions: xs,
            ),
          )
        ],
      ),
    )

  proc localPublishAllow(instance: string, root: seq[byte]): LcnApRule =
    localProviderAllow(@[instance], root, [LcnApActionKind.Publish_event])

  proc ctl(s: Session, dir: string, args: varargs[string]): Ran =
    runOnce(
      ctlExe, @["--session-dir", s.dir, "--text"] & @args, dir, timeoutMs = ReadyMs
    )

  proc ctlJson(
      s: Session, dir: string, args: varargs[string]
  ): (int, JsonNode, string) =
    var full = @["--session-dir", s.dir, "--json"]
    if args.len > 0 and args[0] in ["call", "describe"]:
      full.add ["--timeout", $CallTimeoutMs]
    let r = runOnce(ctlExe, full & @args, dir, timeoutMs = ReadyMs)
    let j =
      try:
        parseJson(r.stdout)
      except CatchableError:
        newJNull()
    (r.code, j, r.stdout & r.stderr)

  proc startLogosd(s: Session, dir, name: string): Child =
    spawnChild(dExe, @["--session-dir", s.dir], dir, name)

  proc waitReady(s: Session, dir: string, d: Child): bool =
    let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
    while getMonoTime() < until:
      if not d.alive:
        return false
      if ctl(s, dir, "status", "--timeout", "2s").code == 0:
        return true
      sleep(50)
    false

  proc waitProvidersReady(
      s: Session, dir: string, instances: openArray[string]
  ): Result[seq[(string, string)], string] =
    let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
    while getMonoTime() < until:
      let (code, j, _) = ctlJson(s, dir, "module", "ls")
      if code == 0 and j.kind == JObject:
        let mods = j{"result", "modules"}
        if mods.kind == JArray:
          var found: seq[(string, string)] = @[]
          for inst in instances:
            for m in mods:
              if m{"instance"}.getStr == inst and m{"state"}.getStr == "ready":
                let pid = m{"provider", "provider"}.getStr
                if pid.len > 0:
                  found.add((inst, pid))
                  break
          if found.len == instances.len:
            return ok(found)
      sleep(50)
    err("timed out waiting for providers to become ready")

  proc waitInstanceState(s: Session, dir, inst, want: string): bool =
    let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
    while getMonoTime() < until:
      let (code, j, _) = ctlJson(s, dir, "module", "ls")
      if code == 0 and j.kind == JObject:
        for m in j{"result", "modules"}:
          if m{"instance"}.getStr == inst and m{"state"}.getStr == want:
            return true
      sleep(50)
    false

  proc writeDaemonConfig(s: Session, dir, tag: string, dc: LcnDaemonConfig) =
    let p = dir / (tag & ".cbor")
    writeFile(p, textOf(dc.encode.expect("encode " & tag)))
    let r = ctl(s, dir, "daemon", "config", "set", "@" & p)
    doAssert r.code == 0, "config set " & tag & ": " & r.stdout & r.stderr

  proc initBaseSession(s: Session, dir, tag: string, dc: LcnDaemonConfig): string =
    let p = dir / (tag & ".cbor")
    writeFile(p, textOf(dc.encode.expect("encode " & tag)))
    let initR = ctl(s, dir, "init", "--config", "@" & p)
    doAssert initR.code == 0, "init " & tag & ": " & initR.stdout & initR.stderr
    doAssert ctl(s, dir, "remote", "trust", "init").code == 0
    doAssert ctl(s, dir, "remote", "credential", "new").code == 0
    readDaemonConfig(s).expect("dc " & tag)[0].runtime.runtime_instance_id

  proc baseDc(withCli = false): LcnDaemonConfig =
    var dc = defaultDaemonConfig("assigned-by-init")
    dc.runtime.module_host = Opt.some(hostExe)
    dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
    dc.runtime.remote_program = Opt.some(rExe)
    dc.runtime.stop_deadline_ms = Opt.some(uint32(Patience * 1000))
    dc.runtime.shutdown_grace_ms = Opt.some(uint32(Patience * 1000))
    if withCli:
      dc.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
    dc.remote = Opt.some(LcnDcRemote(enabled: true))
    dc.withTestBounds() # [G951] the local leg's Hello, the facade's and lcn_call's
    dc

  proc driveConsumer(s: Session, dir: string, limit: int): (int, JsonNode, string) =
    ctlJson(
      s,
      dir,
      "call",
      "sensor_module",
      "configure",
      "--instance",
      ConsumerInstance,
      "--request",
      "{\"settings\": {\"kind\": \"sensor\", \"limit\": " & $limit & "}}",
    )

  proc readConsumerSnapshot(s: Session, dir: string): (int, JsonNode, string) =
    ctlJson(
      s,
      dir,
      "call",
      "sensor_module",
      "snapshot",
      "--instance",
      ConsumerInstance,
      "--contract",
      toHex(metricsRoot),
    )

  proc isBoundTimeout(j: JsonNode): bool =
    ## [IMPL; G797, G951] exactly one of `BoundAnswers`, or, through the consumer
    ## fixture, MODULE_ERROR with that answer's code and message in its message
    ## (`providerFailure`: a provider answers neither code), which lcn_call shows
    ## quoted and labelled as a provider's text (`declaredText`)
    let code = j{"code"}.getStr
    let message = j{"message"}.getStr
    for (c, m) in BoundAnswers:
      if (code == c and message == m) or
          (code == "MODULE_ERROR" and message == declaredText(c & ": " & m)):
        return true
    false

  proc isBoundTimeout(raw: string): bool =
    ## `raw` is one JSON answer, and that one
    try:
      isBoundTimeout(parseJson(raw))
    except CatchableError:
      false

  proc triedOnBound(
      what: string, op: proc(): (int, JsonNode, string) {.closure.}
  ): (int, JsonNode, string) =
    ## [IMPL; G797, G951] One call from A that crosses to B (and on, in the
    ## three-daemon case, to C), within bounds core keeps unscaled
    ## (`BoundAnswers`). On a slow runner a sanitizer build can pass them
    ## (daemon CI 49868371978, MSan, step 3's call; CI 49923899405, TSan, the
    ## three-daemon case's `call --node b`). There, and only on exactly those
    ## answers (`isBoundTimeout`), the call is tried again, as
    ## `test_remote_e2e`'s `callNodeB` does for the remote Hello (e8517d2):
    ## `RcTries` in all, within `Patience`, each failed try printed with its time
    ## and answer. A plain build tries once; the last answer is the caller's. A
    ## try that passes quickly right after one that waited a full bound points
    ## at a lost Hello or answer, not a slow one.
    let until = getMonoTime() + initDuration(seconds = Patience)
    var tries = 0
    var took: seq[int64] ## each try's milliseconds
    while true:
      let started = getMonoTime()
      result = op()
      took.add (getMonoTime() - started).inMilliseconds
      inc tries
      if result[0] == 0 or not isBoundTimeout(result[1]) or tries >= RcTries or
          getMonoTime() >= until:
        break
      let failed = "try " & $tries & " (exit " & $result[0] & ", " & $took[^1] & " ms)"
      echo "  ", what, ", ", failed, ": ", result[2]
    let count = $tries & (if tries == 1: " try" else: " tries")
    echo "  ", what, ": ", count, ", ", took.join(" + "), " ms"

  # In-process log capture for the payload-path proof -------------------------------------

  var
    logLock: Lock
    logBuf: ptr UncheckedArray[char]
    logLen: int
  const LogCap = 1 shl 20
  initLock(logLock)
  logBuf = cast[ptr UncheckedArray[char]](allocShared0(LogCap))

  proc captureLog(line: string) {.nimcall, gcsafe, raises: [].} =
    withLock logLock:
      for c in line & "\n":
        if logLen < LogCap:
          logBuf[logLen] = c
          inc logLen

  proc capturedLog(): string =
    withLock logLock:
      result = newString(logLen)
      for i in 0 ..< logLen:
        result[i] = logBuf[i]

  proc notifyTest() {.nimcall, gcsafe, raises: [].} =
    discard

  var caseSeq = 0

  type TwoNode = object
    base: string
    sA, sB: Session
    idA, idB: string
    portB: uint16
    meterProvB: string

  proc buildTwoNode(
      facadeId = "fac-meter",
      facadeStarted = false,
      freshnessMs = Opt.some(FreshMs),
      withConsumer = false,
      withUnexportedBeacon = false,
  ): TwoNode =
    inc caseSeq
    result.base = makeShortBase(
      "rfe" & $caseSeq,
      deepest = "/a/run/ep/12345678/logos_meter_module.sock",
      perCase = true,
    )
    result.sA = Session(dir: result.base / "a")
    result.sB = Session(dir: result.base / "b")
    result.portB = freePort()

    var dcA = baseDc(withCli = true)
    if withConsumer:
      dcA.modules = Opt.some(
        @[
          hostedMod(
            ConsumerInstance,
            "sensor_module",
            Opt.some(sensorRoot),
            consumerLib,
            stateAssignment = Opt.some("cons"),
            implements = @[metricsRoot],
          )
        ]
      )
      var orchA = dcA.orchestration.get(LcnDcOrchestration())
      orchA.start = Opt.some(@[ConsumerInstance])
      dcA.orchestration = Opt.some(orchA)

    var dcB = baseDc()
    var modsB =
      @[hostedMod(MeterInstance, "meter_module", Opt.some(meterRoot), meterLib)]
    var startB = @[MeterInstance]
    if withUnexportedBeacon:
      modsB.add(
        hostedMod(BeaconInstance, "beacon_module", Opt.none(seq[byte]), beaconLib)
      )
      startB.add(BeaconInstance)
    dcB.modules = Opt.some(modsB)
    var orchB = dcB.orchestration.get(LcnDcOrchestration())
    orchB.start = Opt.some(startB)
    dcB.orchestration = Opt.some(orchB)
    dcB.remote = Opt.some(
      LcnDcRemote(
        enabled: true,
        listeners: Opt.some(
          @[
            LcnRcRemoteListenerRecord(
              address: dcTlsAddr(result.portB),
              enabled: true,
              runtime_control_enabled: true,
            )
          ]
        ),
      )
    )

    result.idA = initBaseSession(result.sA, result.base, "init-a", dcA)
    result.idB = initBaseSession(result.sB, result.base, "init-b", dcB)

    if withConsumer:
      let cState = result.sA.modulesDir / "cons"
      createDir(cState)
      writeFile(cState / "target.txt", facadeId)

    # Probe B briefly to learn the Runtime-assigned provider ID of meter-1.
    let probeB = startLogosd(result.sB, result.base, "logosd-b-probe")
    doAssert waitReady(result.sB, result.base, probeB), "probe B ready"
    let provs = waitProvidersReady(result.sB, result.base, @[MeterInstance]).expect(
        "probe B meter"
      )
    result.meterProvB = provs[0][1]
    doAssert stopChild(probeB, StopMs) == 0

    let peerA = currentCredential(result.sA).expect("cred A").get.peerFile
    let peerB = currentCredential(result.sB).expect("cred B").get.peerFile
    doAssert ctl(
      result.sA,
      result.base,
      "remote",
      "trust",
      "import",
      "@" & peerB,
      "--node",
      "b",
      "--address",
      "127.0.0.1:" & $result.portB,
    ).code == 0
    doAssert ctl(result.sB, result.base, "remote", "trust", "import", "@" & peerA).code ==
      0

    # Configure A: facade + local policies (lcn_call + optional hosted consumer).
    var (curA, _) = readDaemonConfig(result.sA).expect("dc A2")
    var remA = curA.remote.get
    remA.facades = Opt.some(
      @[
        facadeCfg(
          facadeId,
          "meter_module",
          meterRoot,
          result.idB,
          result.portB,
          targetProv = Opt.some(result.meterProvB),
          started = facadeStarted,
        )
      ]
    )
    remA.facade_freshness_ms = freshnessMs
    curA.remote = Opt.some(remA)
    let localCallers =
      if withConsumer:
        @[CliInstance, ConsumerInstance]
      else:
        @[CliInstance]
    var rulesA = @[
      connectRemoteAllow(@[CliInstance], @[result.idB]),
      localProviderAllow(
        localCallers,
        meterRoot,
        [
          LcnApActionKind.Discover, LcnApActionKind.Establish_route,
          LcnApActionKind.Renew_route, LcnApActionKind.Call,
          LcnApActionKind.Subscribe_event,
        ],
      ),
    ]
    if withConsumer:
      rulesA.add(localRcAllow(@[ConsumerInstance], ["establish_route"]))
      rulesA.add(
        localProviderAllow(
          @[CliInstance],
          sensorRoot,
          [
            LcnApActionKind.Discover, LcnApActionKind.Establish_route,
            LcnApActionKind.Renew_route, LcnApActionKind.Call,
          ],
        )
      )
      rulesA.add(
        localProviderAllow(
          @[CliInstance],
          metricsRoot,
          [
            LcnApActionKind.Discover, LcnApActionKind.Establish_route,
            LcnApActionKind.Renew_route, LcnApActionKind.Call,
          ],
        )
      )
    sortSet(rulesA)
    curA.policy.arm_Capability_authority.rules = rulesA
    writeDaemonConfig(result.sA, result.base, "set-a", curA)

    # Configure B: export meter-1 + allow A's consumers (lcn_call and cons-1).
    var (curB, _) = readDaemonConfig(result.sB).expect("dc B2")
    var remB = curB.remote.get
    remB.exports = Opt.some(
      @[
        LcnRcProviderExportRecord(
          listener: dcTlsAddr(result.portB),
          provider: LcnRtModuleProviderAddress(provider: result.meterProvB),
          enabled: true,
        )
      ]
    )
    curB.remote = Opt.some(remB)
    var rulesB = @[
      remoteRcAllow(
        result.idA,
        localCallers,
        [
          "get_self", "list_modules", "describe_provider", "establish_route",
          "renew_route", "close_route",
        ],
      ),
      remoteProviderAllow(
        result.idA,
        localCallers,
        meterRoot,
        [
          LcnApActionKind.Discover, LcnApActionKind.Establish_route,
          LcnApActionKind.Renew_route, LcnApActionKind.Call,
          LcnApActionKind.Subscribe_event,
        ],
      ),
      localPublishAllow(MeterInstance, meterRoot),
    ]
    sortSet(rulesB)
    curB.policy.arm_Capability_authority.rules = rulesB
    writeDaemonConfig(result.sB, result.base, "set-b", curB)

  suite "remote.facades.e2e: 2-daemon facades, NL-07 states, 3-daemon continuations, remote RC events":
    teardown:
      killAll()
      endCaseBases(testStatusIMPL == TestStatus.FAILED)

    test "2-daemon facade lifecycle, logosctl/lcn_call call & subscribe, hosted consumer and zero-payload proof":
      # [IMPL; G797] as the remote pair: a facade refresh's calls wait 5 s at most,
      # and the open of a connection 15 s; a sanitized build on a slow host gets
      # those times `Slow`, never more than three and four times. They reach the
      # daemon this process runs (step 6), not a logosd child.
      setRefreshCapForTests(5_000 * min(Slow, 3))
      setOpenTimeoutForTests(15_000 * min(Slow, 4))
      defer:
        setRefreshCapForTests(0)
        setOpenTimeoutForTests(0)
      var p =
        buildTwoNode(facadeId = "fac-meter", facadeStarted = false, withConsumer = true)
      let dB = startLogosd(p.sB, p.base, "logosd-b")
      let dA = startLogosd(p.sA, p.base, "logosd-a")
      check waitReady(p.sB, p.base, dB)
      check waitReady(p.sA, p.base, dA)
      check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk
      check waitProvidersReady(p.sA, p.base, @[ConsumerInstance]).isOk

      # 1. Inspect stopped facade via `logosctl module list` and `module readiness --provider`
      let listTxt = ctl(p.sA, p.base, "module", "list")
      checkpoint listTxt.stdout & listTxt.stderr
      check listTxt.code == 0
      check "remote-transport" in listTxt.stdout
      check "fac-meter" in listTxt.stdout
      check "unloaded" in listTxt.stdout

      let (lsCode, lsJson, lsRaw) = ctlJson(p.sA, p.base, "module", "list")
      checkpoint lsRaw
      check lsCode == 0
      var sawFacade = false
      for m in lsJson{"result", "modules"}:
        if m{"provider", "provider"}.getStr == "fac-meter":
          sawFacade = true
          check m{"mode"}.getStr == "remote-transport"
          check not m.hasKey("instance")
          check not m.hasKey("execution")
          check m{"state"}.getStr == "unloaded"
          check m{"remote", "runtime", "runtime_instance_id"}.getStr == p.idB
      check sawFacade

      # 2. Start facade via `logosctl module start --provider` -> initial remote-state-unknown
      let (stCode, stJson, stRaw) = ctlJson(
        p.sA, p.base, "module", "start", "meter_module", "--provider", "fac-meter"
      )
      checkpoint stRaw
      check stCode == 0
      check stJson{"result", "provider", "provider"}.getStr == "fac-meter"
      check not stJson{"result"}.hasKey("instance")

      let (rd0Code, rd0Json, rd0Raw) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-meter"
      )
      checkpoint rd0Raw
      check rd0Code == 0
      check rd0Json{"result", "state"}.getStr == "error"
      check rd0Json{"result", "failure"}.getStr == "remote-state-unknown"
      check not rd0Json{"result"}.hasKey("instance")
      check not rd0Json{"result"}.hasKey("execution")

      let rdTxt = ctl(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-meter"
      )
      checkpoint rdTxt.stdout & rdTxt.stderr
      check rdTxt.code == 0
      check "remote-transport" in rdTxt.stdout
      check "fac-meter" in rdTxt.stdout
      check "remote-state-unknown" in rdTxt.stdout

      # 3. `logosctl call` through newly started local facade triggers refresh -> ready!
      let (cCode, cJson, cRaw) = triedOnBound(
        "step 3's call",
        proc(): (int, JsonNode, string) =
          ctlJson(
            p.sA, p.base, "call", "meter_module", "read", "channel=7", "--provider",
            "fac-meter",
          ),
      )
      checkpoint cRaw
      check cCode == 0
      check cJson{"status"}.getStr == "ok"
      check cJson{"result", "label"}.getStr == "ch7"
      check cJson{"result", "reading", "value"}.getBiggestInt == 70

      let (rd1Code, rd1Json, rd1Raw) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-meter"
      )
      checkpoint rd1Raw
      check rd1Code == 0
      check rd1Json{"result", "state"}.getStr == "ready"
      check not rd1Json{"result"}.hasKey("failure")

      # 4. `logosctl describe` and `logosctl subscribe` through local facade
      let (descCode, descJson, descRaw) =
        ctlJson(p.sA, p.base, "describe", "meter_module", "--provider", "fac-meter")
      checkpoint descRaw
      check descCode == 0
      check descJson{"result", "mode"}.getStr == "remote-transport"

      # [IMPL; G797, G951] The subscribe opens a route of its own through the
      # facade, and so refreshes it as step 3's call does; a readiness check first
      # would not help, since it does not refresh. A subscriber that ended on
      # exactly one of `BoundAnswers` (`isBoundTimeout`) is spawned again, as
      # `triedOnBound` tries a call: `RcTries` in all, within `Patience`, each such
      # end printed.
      let subFirst = getMonoTime()
      var subExit = -1
      var subOut = ""
      var subTries = 0
      while true:
        inc subTries
        let subChild = spawnChild(
          ctlExe,
          @[
            "--session-dir", p.sA.dir, "--json", "subscribe", "meter_module", "changed",
            "--provider", "fac-meter", "--count", "1",
          ],
          p.base,
          if subTries == 1:
            "sub-fac"
          else:
            "sub-fac-" & $subTries,
        )
        subExit = -1
        let subUntil = getMonoTime() + initDuration(milliseconds = StopMs)
        while subExit < 0 and getMonoTime() < subUntil:
          let (pubCode, _, pubRaw) = ctlJson(
            p.sA, p.base, "call", "meter_module", "read", "channel=15", "--provider",
            "fac-meter",
          )
          checkpoint pubRaw
          check pubCode == 0
          subExit = waitExit(subChild, 250)
        if subExit < 0:
          subExit = waitExit(subChild, StopMs)
        subOut = readFile(subChild.outPath)
        checkpoint subOut & readFile(subChild.errPath)
        if subExit == 0 or not isBoundTimeout(subOut) or subTries >= RcTries or
            getMonoTime() - subFirst >= initDuration(seconds = Patience):
          break
        echo "  step 4's subscribe, try ",
          subTries, " (exit ", subExit, "): ", subOut.strip
      echo "  step 4's subscribe: ", subTries, (if subTries == 1: " try" else: " tries")
      check subExit == 0
      check "\"value\":150" in subOut

      # 5. Hosted consumer on A calls B through local facade
      let (hcCode, _, hcRaw) = triedOnBound(
        "step 5's consumer call",
        proc(): (int, JsonNode, string) =
          driveConsumer(p.sA, p.base, 1),
      )
      checkpoint hcRaw
      check hcCode == 0
      let (hsCode, hsJson, hsRaw) = readConsumerSnapshot(p.sA, p.base)
      checkpoint hsRaw
      check hsCode == 0
      check hsJson{"result", "count"}.getBiggestInt == 70
      check driveConsumer(p.sA, p.base, 4)[0] == 0

      check stopChild(dA, StopMs) == 0
      check stopChild(dB, StopMs) == 0

      # 6. Zero-payload proof: hosted consumer on A calling B via local facade crosses
      #    neither logosd A nor logosd B's host carrier (`hostsup.traceMarkers`).
      setLogSink(captureLog)
      let channel = 0x6C636E31'u32
      let respLabel = "ch" & $channel
      let marks = [encodeCbor(cbor(uint64(channel))), textBytes(respLabel)]

      # Half 1: logosd A in-process + logosd B child
      block sourceSide:
        defer:
          let until = getMonoTime() + initDuration(seconds = Patience)
          while hostPids().len > 0 and getMonoTime() < until:
            sleep(20)
        let dB1 = startLogosd(p.sB, p.base, "logosd-b-p1")
        defer:
          discard stopChild(dB1, StopMs)
        check waitReady(p.sB, p.base, dB1)
        check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk

        var lockA = lockSession(p.sA).expect("lock A")
        var inA = assembleDaemon(
            p.sA, AssembleOptions(version: "e2e", notify: notifyTest)
          )
          .expect("assemble A")
        doAssert startDaemon(inA).isOk
        defer:
          traceMarkers([])
          discard runtimeRequestShutdown(inA.rt)
          discard runtimeWaitForShutdown(inA.rt)
          discard destroyRuntime(inA)
          inA.release()
          lockA.release()

        let untilA = getMonoTime() + initDuration(seconds = Patience)
        while getMonoTime() < untilA:
          if ctl(p.sA, p.base, "status", "--timeout", "2s").code == 0:
            break
          sleep(50)
        check waitProvidersReady(p.sA, p.base, @[ConsumerInstance]).isOk
        check ctl(
          p.sA, p.base, "module", "start", "meter_module", "--provider", "fac-meter"
        ).code == 0
        # [IMPL; G951] A in this process: the hooks raise its refresh cap and
        # open, but no hook reaches the Hello.
        let (h1Code, _, h1Raw) = triedOnBound(
          "step 6's consumer call, A in this process",
          proc(): (int, JsonNode, string) =
            driveConsumer(p.sA, p.base, 1),
        )
        checkpoint h1Raw
        check h1Code == 0

        traceMarkers(marks)
        let (p3Code, _, p3Raw) = driveConsumer(p.sA, p.base, 3)
        checkpoint p3Raw
        check p3Code == 0
        let (s3Code, s3Json, s3Raw) = readConsumerSnapshot(p.sA, p.base)
        checkpoint s3Raw
        check s3Code == 0
        check s3Json{"result", "count"}.getBiggestInt ==
          BiggestInt(uint64(channel) * 10'u64)
        let (framesA, hitsA) = traced()
        checkpoint "facade source logosd A: frames=" & $framesA & " hits=" & $hitsA
        check framesA > 0
        check hitsA == 0
        check respLabel notin capturedLog()
        traceMarkers([])
        check driveConsumer(p.sA, p.base, 4)[0] == 0

      # Half 2: logosd B in-process + logosd A child
      block targetSide:
        var lockB = lockSession(p.sB).expect("lock B")
        var inB = assembleDaemon(
            p.sB, AssembleOptions(version: "e2e", notify: notifyTest)
          )
          .expect("assemble B")
        doAssert startDaemon(inB).isOk
        defer:
          traceMarkers([])
          discard runtimeRequestShutdown(inB.rt)
          discard runtimeWaitForShutdown(inB.rt)
          discard destroyRuntime(inB)
          inB.release()
          lockB.release()
          let until = getMonoTime() + initDuration(seconds = Patience)
          while hostPids().len > 0 and getMonoTime() < until:
            sleep(20)

        let untilB = getMonoTime() + initDuration(seconds = Patience)
        while getMonoTime() < untilB:
          if ctl(p.sB, p.base, "status", "--timeout", "2s").code == 0:
            break
          sleep(50)
        check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk

        let dA2 = startLogosd(p.sA, p.base, "logosd-a-p2")
        defer:
          discard stopChild(dA2, StopMs)
        check waitReady(p.sA, p.base, dA2)
        check waitProvidersReady(p.sA, p.base, @[ConsumerInstance]).isOk
        check ctl(
          p.sA, p.base, "module", "start", "meter_module", "--provider", "fac-meter"
        ).code == 0
        # [IMPL; G797, G951] A asks, a child: the raised bounds are B's, in this
        # process.
        let (h2Code, _, h2Raw) = triedOnBound(
          "step 6's consumer call, B in this process",
          proc(): (int, JsonNode, string) =
            driveConsumer(p.sA, p.base, 1),
        )
        checkpoint h2Raw
        check h2Code == 0

        traceMarkers(marks)
        let (p3Code, _, p3Raw) = driveConsumer(p.sA, p.base, 3)
        checkpoint p3Raw
        check p3Code == 0
        let (framesB, hitsB) = traced()
        checkpoint "facade target logosd B: frames=" & $framesB & " hits=" & $hitsB
        check framesB > 0
        check hitsB == 0
        check respLabel notin capturedLog()
        traceMarkers([])
        check driveConsumer(p.sA, p.base, 4)[0] == 0

    test "NL-07 state transitions, staleness TTL, target stop/restart, target crash and facade stop":
      let ttlMs =
        when defined(msan) or defined(tsan):
          # The readiness after a call is a second logosctl's, and on a sanitizer
          # CI runner one took 15 to 60 s: 30 s went stale between them in the
          # two-daemon case (daemon CI 49923899405, MSan; `FreshMs`).
          90_000'u32
        elif defined(windows) or defined(asan):
          # The readiness after a call is a second logosctl's, and a debug build's
          # load alone takes 2.1 s on Windows: with 3 s the state was stale each
          # time. An ASan build on a CI runner took longer than 9 s.
          uint32(15_000 * Slow)
        else:
          uint32(3_000 * Slow * Load)
      let expireWaitMs = int(ttlMs) + 500 * Slow
      var p = buildTwoNode(
        facadeId = "fac-ttl", facadeStarted = true, freshnessMs = Opt.some(ttlMs)
      )
      let dB = startLogosd(p.sB, p.base, "logosd-b")
      let dA = startLogosd(p.sA, p.base, "logosd-a")
      check waitReady(p.sB, p.base, dB)
      check waitReady(p.sA, p.base, dA)
      check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk

      # 1. Configured started=true starts in error/remote-state-unknown (no background polling)
      let (rd0Code, rd0Json, rd0Raw) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-ttl"
      )
      checkpoint rd0Raw
      check rd0Code == 0
      check rd0Json{"result", "state"}.getStr == "error"
      check rd0Json{"result", "failure"}.getStr == "remote-state-unknown"

      # 2. Call refreshes facade -> ready
      let (c1Code, c1Json, c1Raw) = triedOnBound(
        "the staleness case, step 2's call",
        proc(): (int, JsonNode, string) =
          ctlJson(
            p.sA, p.base, "call", "meter_module", "read", "channel=5", "--provider",
            "fac-ttl",
          ),
      )
      checkpoint c1Raw
      check c1Code == 0
      check c1Json{"result", "reading", "value"}.getBiggestInt == 50
      let (rd1Code, rd1Json, rd1Raw) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-ttl"
      )
      checkpoint rd1Raw
      check rd1Code == 0
      check rd1Json{"result", "state"}.getStr == "ready"
      check not rd1Json{"result"}.hasKey("failure")

      # 3. Wait > facade_freshness_ms -> stale -> error/remote-state-unknown
      sleep(expireWaitMs)
      let (rdStaleCode, rdStaleJson, rdStaleRaw) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-ttl"
      )
      checkpoint rdStaleRaw
      check rdStaleCode == 0
      check rdStaleJson{"result", "state"}.getStr == "error"
      check rdStaleJson{"result", "failure"}.getStr == "remote-state-unknown"

      # 4. Fresh call restores ready and clears failure
      let (c2Code, c2Json, c2Raw) = triedOnBound(
        "the staleness case, step 4's call",
        proc(): (int, JsonNode, string) =
          ctlJson(
            p.sA, p.base, "call", "meter_module", "read", "channel=6", "--provider",
            "fac-ttl",
          ),
      )
      checkpoint c2Raw
      check c2Code == 0
      check c2Json{"result", "reading", "value"}.getBiggestInt == 60
      let (rd2Code, rd2Json, _) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-ttl"
      )
      check rd2Code == 0
      check rd2Json{"result", "state"}.getStr == "ready"
      check not rd2Json{"result"}.hasKey("failure")

      # 5. Stop B's meter-1 -> next attempt classifies loaded + remote-stopped
      let stopM =
        ctl(p.sB, p.base, "module", "stop", "meter_module", "--instance", MeterInstance)
      checkpoint stopM.stdout & stopM.stderr
      check stopM.code == 0
      check waitInstanceState(p.sB, p.base, MeterInstance, "unloaded")
      # Wait > TTL so lcn_call probes fresh state (or route ended when B stopped meter-1)
      sleep(expireWaitMs)
      # [IMPL; G797, G951] This call must fail, as `remote-stopped`: a refresh or
      # Hello timeout would leave `remote-state-unknown` instead, so only those are
      # tried again.
      let (cStopCode, _, cStopRaw) = triedOnBound(
        "the staleness case, step 5's call",
        proc(): (int, JsonNode, string) =
          ctlJson(
            p.sA, p.base, "call", "meter_module", "read", "channel=7", "--provider",
            "fac-ttl",
          ),
      )
      checkpoint cStopRaw
      check cStopCode != 0
      let (rdStoppedCode, rdStoppedJson, rdStoppedRaw) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-ttl"
      )
      checkpoint rdStoppedRaw
      check rdStoppedCode == 0
      check rdStoppedJson{"result", "state"}.getStr == "loaded"
      check rdStoppedJson{"result", "failure"}.getStr == "remote-stopped"

      # 6. Restart B's meter-1 -> fresh call restores ready
      check ctl(
        p.sB, p.base, "module", "start", "meter_module", "--instance", MeterInstance
      ).code == 0
      check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk
      let (c3Code, c3Json, c3Raw) = triedOnBound(
        "the staleness case, step 6's call",
        proc(): (int, JsonNode, string) =
          ctlJson(
            p.sA, p.base, "call", "meter_module", "read", "channel=8", "--provider",
            "fac-ttl",
          ),
      )
      checkpoint c3Raw
      check c3Code == 0
      check c3Json{"result", "reading", "value"}.getBiggestInt == 80
      let (rd3Code, rd3Json, _) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-ttl"
      )
      check rd3Code == 0
      check rd3Json{"result", "state"}.getStr == "ready"
      check not rd3Json{"result"}.hasKey("failure")

      # 7. Crash B (`SIGKILL`) -> next attempt classifies error + remote-unreachable / remote-state-unknown
      killChild(dB)
      sleep(expireWaitMs)
      let (cCrashCode, _, cCrashRaw) = ctlJson(
        p.sA, p.base, "call", "meter_module", "read", "channel=9", "--provider",
        "fac-ttl",
      )
      checkpoint cCrashRaw
      check cCrashCode != 0
      let (rdCrashCode, rdCrashJson, rdCrashRaw) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-ttl"
      )
      checkpoint rdCrashRaw
      check rdCrashCode == 0
      check rdCrashJson{"result", "state"}.getStr == "error"
      check rdCrashJson{"result", "failure"}.getStr in
        ["remote-unreachable", "remote-state-unknown"]

      # 8. Stop facade -> unloaded, no failure, no instance/execution
      let (stopFacCode, stopFacJson, stopFacRaw) =
        ctlJson(p.sA, p.base, "module", "stop", "meter_module", "--provider", "fac-ttl")
      checkpoint stopFacRaw
      check stopFacCode == 0
      check stopFacJson{"result", "state"}.getStr == "unloaded"
      let (rdEndCode, rdEndJson, rdEndRaw) = ctlJson(
        p.sA, p.base, "module", "readiness", "meter_module", "--provider", "fac-ttl"
      )
      checkpoint rdEndRaw
      check rdEndCode == 0
      check rdEndJson{"result", "state"}.getStr == "unloaded"
      check not rdEndJson{"result"}.hasKey("failure")
      check not rdEndJson{"result"}.hasKey("instance")
      check not rdEndJson{"result"}.hasKey("execution")

      check stopChild(dA, StopMs) == 0

    test "3-daemon continuation E2E (A -> B [exported facade] -> C): local facade TXT-0187, lcn_call --node b call/subscribe, and unconfigured node refusal":
      inc caseSeq
      let base = makeShortBase(
        "rfe3-" & $caseSeq,
        deepest = "/a/run/ep/12345678/logos_meter_module.sock",
        perCase = true,
      )
      let sA = Session(dir: base / "a")
      let sB = Session(dir: base / "b")
      let sC = Session(dir: base / "c")
      let portB = freePort()
      let portC = freePort()

      # Initial configs for A (hosted consumer + lcn_call), B (listener), C (meter-1 + listener)
      var dcA = baseDc(withCli = true)
      dcA.modules = Opt.some(
        @[
          hostedMod(
            ConsumerInstance,
            "sensor_module",
            Opt.some(sensorRoot),
            consumerLib,
            stateAssignment = Opt.some("cons"),
            implements = @[metricsRoot],
          )
        ]
      )
      var orchA = dcA.orchestration.get(LcnDcOrchestration())
      orchA.start = Opt.some(@[ConsumerInstance])
      dcA.orchestration = Opt.some(orchA)

      var dcB = baseDc()
      dcB.remote = Opt.some(
        LcnDcRemote(
          enabled: true,
          listeners: Opt.some(
            @[
              LcnRcRemoteListenerRecord(
                address: dcTlsAddr(portB), enabled: true, runtime_control_enabled: true
              )
            ]
          ),
        )
      )

      var dcC = baseDc()
      dcC.modules = Opt.some(
        @[hostedMod(MeterInstance, "meter_module", Opt.some(meterRoot), meterLib)]
      )
      var orchC = dcC.orchestration.get(LcnDcOrchestration())
      orchC.start = Opt.some(@[MeterInstance])
      dcC.orchestration = Opt.some(orchC)
      dcC.remote = Opt.some(
        LcnDcRemote(
          enabled: true,
          listeners: Opt.some(
            @[
              LcnRcRemoteListenerRecord(
                address: dcTlsAddr(portC), enabled: true, runtime_control_enabled: true
              )
            ]
          ),
        )
      )

      let idA = initBaseSession(sA, base, "init-a", dcA)
      let idB = initBaseSession(sB, base, "init-b", dcB)
      let idC = initBaseSession(sC, base, "init-c", dcC)

      let cState = sA.modulesDir / "cons"
      createDir(cState)
      writeFile(cState / "target.txt", "fac-via-b")

      # Probe C to get meter-1's retained provider id
      let probeC = startLogosd(sC, base, "logosd-c-probe")
      doAssert waitReady(sC, base, probeC), "probe C ready"
      let meterProvC =
        waitProvidersReady(sC, base, @[MeterInstance]).expect("probe C meter")[0][1]
      doAssert stopChild(probeC, StopMs) == 0

      let peerA = currentCredential(sA).expect("cred A").get.peerFile
      let peerB = currentCredential(sB).expect("cred B").get.peerFile
      let peerC = currentCredential(sC).expect("cred C").get.peerFile

      # Mutual enrollments: A <-> B, A <-> C, B <-> C
      doAssert ctl(
        sA,
        base,
        "remote",
        "trust",
        "import",
        "@" & peerB,
        "--node",
        "b",
        "--address",
        "127.0.0.1:" & $portB,
      ).code == 0
      doAssert ctl(
        sA,
        base,
        "remote",
        "trust",
        "import",
        "@" & peerC,
        "--node",
        "c",
        "--address",
        "127.0.0.1:" & $portC,
      ).code == 0
      doAssert ctl(sB, base, "remote", "trust", "import", "@" & peerA).code == 0
      doAssert ctl(sB, base, "remote", "trust", "import", "@" & peerC).code == 0
      doAssert ctl(sC, base, "remote", "trust", "import", "@" & peerA).code == 0
      doAssert ctl(sC, base, "remote", "trust", "import", "@" & peerB).code == 0

      # C exports meter-1 and admits A's lcn_call & cons-1
      var (curC, _) = readDaemonConfig(sC).expect("dc C2")
      var remC = curC.remote.get
      remC.exports = Opt.some(
        @[
          LcnRcProviderExportRecord(
            listener: dcTlsAddr(portC),
            provider: LcnRtModuleProviderAddress(provider: meterProvC),
            enabled: true,
          )
        ]
      )
      curC.remote = Opt.some(remC)
      var rulesC = @[
        remoteRcAllow(
          idA,
          @[CliInstance, ConsumerInstance],
          [
            "get_self", "list_modules", "describe_provider", "establish_route",
            "renew_route", "close_route",
          ],
        ),
        remoteProviderAllow(
          idA,
          @[CliInstance, ConsumerInstance],
          meterRoot,
          [
            LcnApActionKind.Discover, LcnApActionKind.Establish_route,
            LcnApActionKind.Renew_route, LcnApActionKind.Call,
            LcnApActionKind.Subscribe_event,
          ],
        ),
        localPublishAllow(MeterInstance, meterRoot),
      ]
      sortSet(rulesC)
      curC.policy.arm_Capability_authority.rules = rulesC
      writeDaemonConfig(sC, base, "set-c", curC)

      # B configures & exports facade `fac-c` pointing to C's meter-1
      var (curB, _) = readDaemonConfig(sB).expect("dc B2")
      var remB = curB.remote.get
      remB.facades = Opt.some(
        @[
          facadeCfg(
            "fac-c",
            "meter_module",
            meterRoot,
            idC,
            portC,
            targetProv = Opt.some(meterProvC),
            started = true,
          )
        ]
      )
      remB.exports = Opt.some(
        @[
          LcnRcProviderExportRecord(
            listener: dcTlsAddr(portB),
            provider: LcnRtModuleProviderAddress(provider: "fac-c"),
            enabled: true,
          )
        ]
      )
      curB.remote = Opt.some(remB)
      var rulesB = @[
        remoteRcAllow(
          idA,
          @[CliInstance, ConsumerInstance],
          [
            "get_self", "list_modules", "describe_provider", "establish_route",
            "renew_route", "close_route",
          ],
        ),
        remoteProviderAllow(
          idA,
          @[CliInstance, ConsumerInstance],
          meterRoot,
          [
            LcnApActionKind.Discover, LcnApActionKind.Establish_route,
            LcnApActionKind.Renew_route, LcnApActionKind.Call,
            LcnApActionKind.Subscribe_event,
          ],
        ),
      ]
      sortSet(rulesB)
      curB.policy.arm_Capability_authority.rules = rulesB
      writeDaemonConfig(sB, base, "set-b", curB)

      # A configures local facade `fac-via-b` pointing to B's exported facade `fac-c`
      var (curA, _) = readDaemonConfig(sA).expect("dc A2")
      var remA = curA.remote.get
      remA.facades = Opt.some(
        @[
          facadeCfg(
            "fac-via-b",
            "meter_module",
            meterRoot,
            idB,
            portB,
            targetProv = Opt.some("fac-c"),
            started = true,
          )
        ]
      )
      curA.remote = Opt.some(remA)
      var rulesA = @[
        connectRemoteAllow(@[CliInstance], @[idB, idC]),
        localRcAllow(@[ConsumerInstance], ["establish_route"]),
        localProviderAllow(
          @[CliInstance, ConsumerInstance],
          meterRoot,
          [
            LcnApActionKind.Discover, LcnApActionKind.Establish_route,
            LcnApActionKind.Renew_route, LcnApActionKind.Call,
            LcnApActionKind.Subscribe_event,
          ],
        ),
        localProviderAllow(
          @[CliInstance],
          sensorRoot,
          [
            LcnApActionKind.Discover, LcnApActionKind.Establish_route,
            LcnApActionKind.Renew_route, LcnApActionKind.Call,
          ],
        ),
        localProviderAllow(
          @[CliInstance],
          metricsRoot,
          [
            LcnApActionKind.Discover, LcnApActionKind.Establish_route,
            LcnApActionKind.Renew_route, LcnApActionKind.Call,
          ],
        ),
      ]
      sortSet(rulesA)
      curA.policy.arm_Capability_authority.rules = rulesA
      writeDaemonConfig(sA, base, "set-a", curA)

      let dC = startLogosd(sC, base, "logosd-c")
      let dB = startLogosd(sB, base, "logosd-b")
      let dA = startLogosd(sA, base, "logosd-a")
      check waitReady(sC, base, dC)
      check waitReady(sB, base, dB)
      check waitReady(sA, base, dA)
      check waitProvidersReady(sC, base, @[MeterInstance]).isOk
      check waitProvidersReady(sA, base, @[ConsumerInstance]).isOk

      # Part 3a: Local facade on A pointing to B's exported facade -> resolves transparently to C!
      let (o1Code, _, o1Raw) = triedOnBound(
        "the three-daemon case's first consumer call",
        proc(): (int, JsonNode, string) =
          driveConsumer(sA, base, 1),
      )
      checkpoint o1Raw
      check o1Code == 0
      let (s1Code, s1Json, s1Raw) = readConsumerSnapshot(sA, base)
      checkpoint s1Raw
      check s1Code == 0
      check s1Json{"result", "count"}.getBiggestInt == 70

      # Stop B's intermediate facade `fac-c` -> A->C route MUST keep working (`TXT-0187`)!
      let stopBFac =
        ctl(sB, base, "module", "stop", "meter_module", "--provider", "fac-c")
      checkpoint stopBFac.stdout & stopBFac.stderr
      check stopBFac.code == 0
      let (o2Code, _, o2Raw) = driveConsumer(sA, base, 2)
      checkpoint o2Raw
      check o2Code == 0
      let (s2Code, s2Json, s2Raw) = readConsumerSnapshot(sA, base)
      checkpoint s2Raw
      check s2Code == 0
      check s2Json{"result", "count"}.getBiggestInt == 110
      check driveConsumer(sA, base, 4)[0] == 0

      # Restart B's facade `fac-c` for Part 3b (`lcn_call --node b`)
      let startBFac =
        ctl(sB, base, "module", "start", "meter_module", "--provider", "fac-c")
      checkpoint startBFac.stdout & startBFac.stderr
      check startBFac.code == 0

      # Part 3b: `lcn_call --node b` receives B's continuation (`TXT-0188`) and follows it to node `c`
      let (rcCallCode, rcCallJson, rcCallRaw) = triedOnBound(
        "the three-daemon case's call --node b",
        proc(): (int, JsonNode, string) =
          ctlJson(sA, base, "call", "meter_module", "read", "channel=9", "--node", "b"),
      )
      checkpoint rcCallRaw
      check rcCallCode == 0
      check rcCallJson{"result", "label"}.getStr == "ch9"
      check rcCallJson{"result", "reading", "value"}.getBiggestInt == 90

      # `lcn_call subscribe --node b` also follows B's continuation to node `c`!
      # [IMPL; G951] Its route is a new one, and so is its session: a subscriber
      # that ended on exactly one of `BoundAnswers` is spawned again, as step 4's.
      let subBFirst = getMonoTime()
      var subBExit = -1
      var subBOut = ""
      var subBTries = 0
      while true:
        inc subBTries
        let subB = spawnChild(
          ctlExe,
          @[
            "--session-dir", sA.dir, "--json", "subscribe", "meter_module", "changed",
            "--node", "b", "--count", "1",
          ],
          base,
          if subBTries == 1:
            "sub-node-b"
          else:
            "sub-node-b-" & $subBTries,
        )
        subBExit = -1
        let subBUntil = getMonoTime() + initDuration(milliseconds = StopMs)
        while subBExit < 0 and getMonoTime() < subBUntil:
          let (trigCode, _, trigRaw) = ctlJson(
            sA, base, "call", "meter_module", "read", "channel=15", "--node", "c"
          )
          checkpoint trigRaw
          check trigCode == 0
          subBExit = waitExit(subB, 250)
        if subBExit < 0:
          subBExit = waitExit(subB, StopMs)
        subBOut = readFile(subB.outPath)
        checkpoint subBOut & readFile(subB.errPath)
        if subBExit == 0 or not isBoundTimeout(subBOut) or subBTries >= RcTries or
            getMonoTime() - subBFirst >= initDuration(seconds = Patience):
          break
        echo "  the three-daemon case's subscribe --node b, try ",
          subBTries, " (exit ", subBExit, "): ", subBOut.strip
      echo "  the three-daemon case's subscribe --node b: ",
        subBTries, (if subBTries == 1: " try" else: " tries")
      check subBExit == 0
      check "\"value\":150" in subBOut

      # Part 3c: Remove node `c` from A's `remote.nodes` -> `--node b` refuses continuation to `c` (exit 1)
      check stopChild(dA, StopMs) == 0
      var (curANoC, _) = readDaemonConfig(sA).expect("dc A no-c")
      var remANoC = curANoC.remote.get
      var onlyB: seq[LcnDcRemoteNode]
      for n in remANoC.nodes.get(@[]):
        if n.name == "b":
          onlyB.add(n)
      remANoC.nodes = Opt.some(onlyB)
      curANoC.remote = Opt.some(remANoC)
      writeDaemonConfig(sA, base, "set-a-noc", curANoC)

      let dA2 = startLogosd(sA, base, "logosd-a-noc")
      check waitReady(sA, base, dA2)
      let (refCode, _, refRaw) = triedOnBound(
        "the three-daemon case's call --node b after A's restart",
        proc(): (int, JsonNode, string) =
          ctlJson(sA, base, "call", "meter_module", "read", "channel=9", "--node", "b"),
      )
      checkpoint refRaw
      check refCode == 1
      check "add that Runtime as a node" in refRaw

      check stopChild(dA2, StopMs) == 0
      check stopChild(dB, StopMs) == 0
      check stopChild(dC, StopMs) == 0

    test "remote RC events E2E (G413 lifted): observes exported module state changes on B and hides unexported modules":
      var p = buildTwoNode(
        facadeId = "fac-ev", facadeStarted = false, withUnexportedBeacon = true
      )
      let dB = startLogosd(p.sB, p.base, "logosd-b")
      let dA = startLogosd(p.sA, p.base, "logosd-a")
      check waitReady(p.sB, p.base, dB)
      check waitReady(p.sA, p.base, dA)
      check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk
      check waitInstanceState(p.sB, p.base, BeaconInstance, "ready")

      # Warm up lcn_call and its `--node b` connection before spawning `events`.
      let (wCode, _, wRaw) = triedOnBound(
        "the events case's describe --node b",
        proc(): (int, JsonNode, string) =
          ctlJson(p.sA, p.base, "describe", "meter_module", "--node", "b"),
      )
      checkpoint wRaw
      check wCode == 0

      let evChild = spawnChild(
        ctlExe,
        @[
          "--session-dir", p.sA.dir, "--json", "events", "module_state_changed",
          "--node", "b", "--count", "2",
        ],
        p.base,
        "remote-rc-events",
      )
      sleep(1_000 * Slow * Load)

      # Stop and restart UNEXPORTED beacon_module on B -> MUST NOT deliver events to A
      check ctl(
        p.sB, p.base, "module", "stop", "beacon_module", "--instance", BeaconInstance
      ).code == 0
      check waitInstanceState(p.sB, p.base, BeaconInstance, "unloaded")
      check ctl(
        p.sB, p.base, "module", "start", "beacon_module", "--instance", BeaconInstance
      ).code == 0
      check waitInstanceState(p.sB, p.base, BeaconInstance, "ready")
      var evExit = waitExit(evChild, 300)
      check evExit < 0
      check readFile(evChild.outPath).len == 0

      # Stop and restart EXPORTED meter_module on B -> delivers module_state_changed events to A!
      let evUntil = getMonoTime() + initDuration(milliseconds = StopMs)
      while evExit < 0 and getMonoTime() < evUntil:
        check ctl(
          p.sB, p.base, "module", "stop", "meter_module", "--instance", MeterInstance
        ).code == 0
        check waitInstanceState(p.sB, p.base, MeterInstance, "unloaded")
        evExit = waitExit(evChild, 250)
        if evExit >= 0:
          break
        check ctl(
          p.sB, p.base, "module", "start", "meter_module", "--instance", MeterInstance
        ).code == 0
        check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk
        evExit = waitExit(evChild, 250)
      if evExit < 0:
        evExit = waitExit(evChild, StopMs)
      let evOut = readFile(evChild.outPath)
      checkpoint evOut & readFile(evChild.errPath)
      check evExit == 0
      check "logos.runtime_control.module_state_changed_event" in evOut
      check "\"module\":\"meter_module\"" in evOut
      check "beacon_module" notin evOut

      check stopChild(dA, StopMs) == 0
      check stopChild(dB, StopMs) == 0
else:
  import unittest2

  suite "remote.facades.e2e":
    test "remote facades e2e skipped on non-POSIX":
      skip()
