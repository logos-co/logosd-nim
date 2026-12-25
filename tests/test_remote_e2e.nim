## End-to-end two-daemon remote routes (Tier 5 step 5-7a-4, D4; DECISIONS G416,
## G418, G572-G575; 5-7a plan §3.12, §3.13, §3.15, §3.16).
##
## Two real `logosd` sessions (A and B) on one host, enrolled both ways through
## `logosctl remote credential new`, `logosctl remote trust init`, and
## `logosctl remote trust import @peer --node NAME --address HOST:PORT` (D3).
## Hosted consumer (`lcn_call` on A) calling hosted providers (`meter_module` and
## `vault_module` on B). No core spec tags here (DECISIONS G461).
##
## Covers:
## - `connect_remote` & outbound RC (`lcn_call --node b` `describe`, `call`,
##   `subscribe`, and `{op: "rc"}` refused on `local`, accepted on `--node b`),
## - `establish_route`, materialize, call, events, route reuse/idle close,
##   and release-before-destroy on clean stop,
## - marked method local refusal on `--node b` (exit 1 naming the method before
##   reading any `@FILE` / pipe),
## - target daemon `SIGKILL` recovery (next command fails `TRANSPORT_ERROR`
##   without replay; after restart, next command lazily reconnects and succeeds),
## - live continuation follow (`hops.nim`): scripted TLS peer `hop` answers
##   `establish_route` with continuations to B (followed at B's configured
##   address, ignoring the bogus continuation address), to A's own Runtime
##   (exit 1), to `hop` itself (cycle, exit 4), and to an unknown Runtime (exit 1),
## - payload-path proof (§3.16): in-process pair of `logosd` A and B with
##   hosted `lcn_call` and hosted `meter_module`, proving 0 request/response/event
##   payload bytes cross either `logosd`'s host carrier (`hostsup.traceMarkers`).

when defined(posix) or defined(windows):
  import std/[atomics, json, locks, monotimes, net, os, strutils, times]
  when defined(posix):
    import std/posix
    import chronos/selectors2
  elif defined(windows):
    import std/winlean
    import ../logos_daemon/winutil
  import chronos
  import unittest2
  import results
  import logos_sdk_common/cbor
  import logos_sdk_common/cbor/encode
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/base/wipe
  import logos_sdk_common/iface/[accept, outcome, provider]
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/testing/specdata
  from logos_core/authority/scopes import sortSet
  from logos_core/durable import DurableLock, ensurePrivateDir, release
  import logos_core/runtime/[engine, host]
  from logos_core/runtime/hostsup import traceMarkers, traced
  import logos_core/transport/[boundary, envelope, hello, limits]
  import logos_core/transport/tls
  import logos_core/transport/tls/stream as tlsstream
  import
    logos_core/testing/
      [kittree, modulehostbuild, remotebuild, sanitizerenv, shortdir, slowdown]
  import logos_sdk/testing/kitbuild
  from logos_core/testing/tls_fixtures import
    Party, newParty, free, fastConfig, keySigner, pinnedCheck, TlsStream
  import
    ../logos_daemon/[
      assemble, config, credential, daemon_config_types, logging, remotetrust, session,
      sessioninit,
    ]
  from ../logos_daemon/compose import cliSocketPath
  import ../logos_daemon/cli/[cli_types, launcher]
  import ./support/[clibuild, daemonbuild, daemonproc, testbounds]

  const
    Load = when compileOption("mm", "refc"): 4 else: 1
    ReadyMs = 120_000 * Slow * Load
    StopMs = 60_000 * Slow * Load
    Patience = 60 * Slow * Load
    Timeout = 30_000 * Slow * Load
    HelloTimedOut = "timed out waiting for remote Hello response"
      ## core's TRANSPORT_ERROR message when a remote Hello does not come in time
    HelloTries = when Slow > 1: 3 else: 1
      ## [IMPL] a `call --node b`'s tries in all (`callNodeB`: step 2's first call and
      ## step 7's call after the restart)
    ValidityMs = 8_000 * Slow * Load
      ## [IMPL] How long B's decision on A's route lasts in the renewal case's
      ## first round, and so the route and its session. Inside one of them the
      ## first call's route must be established and its handle connected, and in
      ## half of one the second call must renew it. With 1,500 ms in every build
      ## the decision ended in between: a TSan run on a loaded host answered
      ## NOT_AUTHORISED, "the Hello exchange failed or timed out". A machine too
      ## slow for it gets another round with twice the time (`renewalRound`): on
      ## a Windows CI runner a first call took 13.5 s.
    LongestValidityMs = 120_000
      ## The last round's. Half of it stays below logosctl's deadline (65 s),
      ## which must outlast what is left of the decision for the second call to
      ## renew it (G348 R5).
    MeterInstance = "meter-1"
    VaultInstance = "vault-1"
    HopId = "3c4d5e6f-7a8b-4c9d-9e0f-1a2b3c4d5e6f"
    UnknownId = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"

  let
    e2eTree = coreKitTreeOf(currentSourcePath())
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    rExe = remoteProgram()
    hostExe = moduleHostProgram()
    cliArt = cliArtifact()
    meterLib = buildKitLibraryIn(e2eTree, "meter_impl.nim", "e2emeter")
    openMeterLib = buildKitLibrary("open_meter_impl.nim", "e2eopenmeter")
    openCallerLib = buildKitLibrary("open_caller_impl.nim", "e2eopencaller")
    vaultLib = buildKitLibraryIn(e2eTree, "vault_impl.nim", "e2evault")
    meterBinding = acceptBinding(
        "meter_module", Opt.some(mirror("IFC/3.9.1.module.cddl"))
      )
      .expect("meter binding")
    meterRoot = @(meterBinding.primary.get.root)
    vaultRoot = @(
      acceptContractSet(readFile(coreKitDir / "vault_module.cddl"))
      .expect("vault contract").primary.root
    )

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

  func dcTlsAddr(
      port: uint16, profile = params.TlsTcpProfile
  ): LcnRtRemoteListenerAddress =
    LcnRtRemoteListenerAddress(
      kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
      arm_lcn_Rt_tls_tcp_runtime_address:
        LcnRtTlsTcpRuntimeAddress(host: "127.0.0.1", port: port, profile: profile),
    )

  proc hostedMod(instance, module: string, root: seq[byte], lib: string): LcnAppModule =
    LcnAppModule(
      instance: instance,
      module: module,
      primary_contract: Opt.some(SchemaCommitment(schema_root: root)),
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
          artifact:
            LcnAppArtifact(id: instance, local_path: lib, hash: digestOfFile(lib))
        ),
      ),
    )

  proc connectRemoteAllow(targets: openArray[(string, uint16)]): LcnApRule =
    ## [SPEC RUNTIME §9.3.8; CA §3.7; Owner A4] Allows `lcn_call` to
    ## `connect_remote` (and continue using remote bindings) toward `targets`
    ## via exact `remote-use` scopes.
    var scopes: seq[LcnApScope]
    for (rid, port) in targets:
      scopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_remote_use,
          arm_lcn_Ap_remote_use: LcnApRemoteUse(
            binding: LcnApRemoteBinding(
              runtime_instance_id: rid,
              address: LcnApRemoteAddress(
                kind: LcnApRemoteAddressKind.Tls_tcp,
                arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
                  host: "127.0.0.1", port: port, profile: params.TlsTcpProfile
                ),
              ),
            )
          ),
        )
      )
    sortSet(scopes)
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(instances: Opt.some(@[CliInstance])), scopes: scopes
      ),
    )

  proc remoteRcAllow(sourceId: string, methods: openArray[string]): LcnApRule =
    var ms: seq[LcnApDecl]
    for m in methods:
      ms.add(LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: m))
    sortSet(ms)
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(
          runtimes: Opt.some(@[sourceId]), instances: Opt.some(@[CliInstance])
        ),
        scopes: @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_runtime_control,
            arm_lcn_Ap_runtime_control: LcnApRuntimeControl(methods: Opt.some(ms)),
          )
        ],
      ),
    )

  proc remoteProviderAllow(
      sourceId: string, root: seq[byte], actions: openArray[LcnApActionKind]
  ): LcnApRule =
    var xs: seq[LcnApAction]
    for a in actions:
      xs.add(LcnApAction(kind: a))
    sortSet(xs)
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(
          runtimes: Opt.some(@[sourceId]), instances: Opt.some(@[CliInstance])
        ),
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
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(instances: Opt.some(@[instance])),
        scopes: @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_provider_access,
            arm_lcn_Ap_provider_access: LcnApProviderAccess(
              contract: LcnApProviderAccessContractChoice(
                kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                arm_logos_Schema_commitment: SchemaCommitment(schema_root: root),
              ),
              actions: @[LcnApAction(kind: LcnApActionKind.Publish_event)],
            ),
          )
        ],
      ),
    )

  proc ctl(s: Session, dir: string, args: varargs[string]): Ran =
    runOnce(
      ctlExe, @["--session-dir", s.dir, "--text"] & @args, dir, timeoutMs = ReadyMs
    )

  proc ctlJson(
      s: Session, dir: string, args: varargs[string]
  ): (int, JsonNode, string) =
    let r = runOnce(
      ctlExe, @["--session-dir", s.dir, "--json"] & @args, dir, timeoutMs = ReadyMs
    )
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
      let r = ctl(s, dir, "status", "--timeout", "2s")
      if r.code == 0:
        return true
      sleep(50)
    false

  proc waitProvidersReady(
      s: Session, dir: string, instances: openArray[string]
  ): Result[seq[(string, string)], string] =
    ## Waits until every instance in `instances` is `ready` in `module ls` and
    ## returns `(instance, providerId)` pairs.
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

  when defined(windows):
    type CliFile = Handle
  else:
    type CliFile = cint

  proc runCliRaw(
      s: Session,
      dir: string,
      msg: LcnCliMessage,
      files: seq[CliFile] = @[],
      closeFiles = true,
  ): (int, string, string) =
    let outPath = dir / ("cli-out-" & $getMonoTime().ticks)
    let errPath = dir / ("cli-err-" & $getMonoTime().ticks)
    when defined(posix):
      let ofd = open(cstring(outPath), O_RDWR or O_CREAT or O_TRUNC, 0o600)
      let efd = open(cstring(errPath), O_RDWR or O_CREAT or O_TRUNC, 0o600)
      doAssert ofd >= 0 and efd >= 0
      var la = Launch(
        cliSocket: s.runDir / "lcn_call.sock",
        ctlSocket: s.runDir / "logosctl.sock",
        message: msg,
        stdoutFd: ofd,
        stderrFd: efd,
        files: files,
        timeoutMs: Timeout,
        cancelFd: -1,
      )
      let r = launch(la)
      discard posix.close(ofd)
      discard posix.close(efd)
      if closeFiles:
        for f in files:
          discard posix.close(f)
    elif defined(windows):
      let ofd = createFileW(
        newWideCString(outPath),
        GENERIC_WRITE,
        FILE_SHARE_READ or FILE_SHARE_WRITE,
        nil,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        0,
      )
      let efd = createFileW(
        newWideCString(errPath),
        GENERIC_WRITE,
        FILE_SHARE_READ or FILE_SHARE_WRITE,
        nil,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        0,
      )
      doAssert ofd != INVALID_HANDLE_VALUE and efd != INVALID_HANDLE_VALUE
      var la = Launch(
        cliSocket: s.runDir / "lcn_call.sock",
        ctlSocket: s.runDir / "logosctl.sock",
        message: msg,
        stdoutHandle: ofd,
        stderrHandle: efd,
        fileHandles: files,
        timeoutMs: Timeout,
        cancelFd: -1,
      )
      let r = launch(la)
      discard closeHandle(ofd)
      discard closeHandle(efd)
      if closeFiles:
        for f in files:
          discard closeHandle(f)
    let o = readFile(outPath)
    let e = readFile(errPath)
    removeFile(outPath)
    removeFile(errPath)
    if r.isOk:
      (r.get, o, e)
    else:
      (r.error.exit, o, r.error.message & "\n" & e)

  # Scripted continuation peer (`hop`) ----------------------------------------------------

  type
    HopMode = enum
      hmToB
      hmToOwn
      hmCycle
      hmUnknown

    HopCfg = object
      server: Party
      client: Party
      targetRuntime: string
      targetProvider: string
      meterRoot: seq[byte]
      meterSurface: seq[byte]
      mode: HopMode

    HopPeerObj = object
      cfgChan: Channel[HopCfg]
      mode: Atomic[int]
      port: uint16
      stopping: Atomic[bool]
      ready: Atomic[bool]
      accepts: Atomic[int]
      thread: Thread[ptr HopPeerObj]
      started: bool

    HopPeer = ptr HopPeerObj

  proc rcBoundaryOf(): Boundary =
    let docs = rcDocuments()
    let set = acceptContractSet(docs[0], docs[1], docs[2], AcceptOptions(system: true))
      .expect("RC contract")
    boundary(set, set.primary.root).expect("RC boundary")

  proc sendHopOk(
      s: TlsStream, rcB: Boundary, reqId: uint64, bare: string, respBytes: seq[byte]
  ): Future[void] {.async.} =
    let val = decodeCbor(respBytes).valueOr:
      return
    let comm = rcB.commitResponse(bare, val).valueOr:
      return
    let msg = encodeCbor(
      toCbor(
        Message(
          kind: mkResponse,
          response: Response(id: reqId, ok: true, resultMap: val, commitment: comm),
        )
      )
    )
    discard await s.writeFrame(msg)

  proc handleHopConn(
      hp: HopPeer, cfg: HopCfg, s: TlsStream, rcB: Boundary
  ): Future[void] {.async.} =
    defer:
      asyncSpawn s.close()
    let f = await s.readFrame()
    if f.isErr or f.get.isNone:
      return
    let (h, _) = readHello(f.get.get.body).valueOr:
      return
    if h.module != "logos_runtime_control":
      return
    let okHello = helloRequest("logos_runtime_control", @[], rcB.selected).valueOr:
      return
    if (await s.writeFrame(okHello)).isErr:
      return
    let hopAddr = LogosNSRuntimeModuleProviderAddress(
      runtime_instance_id: Opt.some(cfg.server.id), provider: "p-hop-facade"
    )
    while not hp.stopping.load:
      let rf = await s.readFrame()
      if rf.isErr or rf.get.isNone:
        return
      let dm = decodeMessage(rf.get.get.body, defaultLimits().payloadDepth).valueOr:
        return
      if dm.kind != mkRequest:
        continue
      let req = dm.request
      case req.methodName
      of "list_modules":
        let rec = LogosNSRuntimeControlModuleRecord(
          module: "meter_module",
          instance: Opt.some("hop-meter"),
          state: LogosNSRuntimeControlState(kind: LogosNSRuntimeControlStateKind.Ready),
          provider: Opt.some(hopAddr),
          primary_contract: Opt.some(SchemaCommitment(schema_root: cfg.meterRoot)),
        )
        let resp = encode(LogosNSRuntimeControlListModulesResponse(modules: @[rec]))
        if resp.isOk:
          await sendHopOk(s, rcB, req.id, "list_modules", resp.get)
      of "describe_provider":
        let resp = encode(
          LogosNSRuntimeControlDescribeProviderResponse(
            provider: hopAddr, surface: cfg.meterSurface
          )
        )
        if resp.isOk:
          await sendHopOk(s, rcB, req.id, "describe_provider", resp.get)
      of "establish_route":
        let m = HopMode(hp.mode.load)
        let (tgtRt, tgtProv) =
          case m
          of hmToB:
            (cfg.targetRuntime, cfg.targetProvider)
          of hmToOwn:
            (cfg.client.id, cfg.targetProvider)
          of hmCycle:
            (cfg.server.id, "p-hop-facade")
          of hmUnknown:
            (UnknownId, cfg.targetProvider)
        # Deliberately pass a bogus port (9) in the continuation's address so
        # `hops.nim` MUST use the configured node address for `b`, never this one!
        let bogusEp = LogosNSRuntimeControlRuntimeEndpoint(
          runtime_instance_id: Opt.some(tgtRt),
          address: LogosNSRuntimeControlRuntimeAddress(
            kind:
              LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
            arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
              host: "127.0.0.1", port: 9, profile: "logos.remote.tls-tcp"
            ),
          ),
        )
        let cont = LogosNSRuntimeControlRouteContinuation(
          provider: hopAddr,
          target: LogosNSRuntimeControlRemoteProviderTarget(
            runtime: bogusEp, provider: Opt.some(tgtProv)
          ),
        )
        let resp = encode(
          LogosNSRuntimeControlEstablishRouteResponse(
            routes: @[], continuations: @[cont]
          )
        )
        if resp.isOk:
          await sendHopOk(s, rcB, req.id, "establish_route", resp.get)
      else:
        let errFrame = encodeCbor(
          toCbor(
            Message(
              kind: mkResponse,
              response: Response(
                id: req.id, ok: false, failure: InvocationFailure(code: ecNotAuthorised)
              ),
            )
          )
        )
        discard await s.writeFrame(errFrame)

  proc runHopServer(hp: HopPeer, cfg: HopCfg) {.async.} =
    let ctx = newTlsContext(tlsServer, cfg.server.cert).valueOr:
      hp.ready.store(true)
      return
    defer:
      ctx.free()
    let reg = newStreamRegistry()
    let signer = keySigner(cfg.server.key, tlsServer)
    let peer = pinnedCheck([cfg.client])
    let rcB = rcBoundaryOf()
    let handler: StreamHandler = proc(
        s: TlsStream
    ): Future[void] {.async: (raises: []), gcsafe.} =
      discard hp.accepts.fetchAdd(1)
      try:
        await handleHopConn(hp, cfg, s, rcB)
      except CatchableError:
        discard
    let srv = tlsstream.serve(
      "127.0.0.1", hp.port, ctx, peer, signer, fastConfig(5_000), handler, reg
    ).valueOr:
      hp.ready.store(true)
      return
    hp.ready.store(true)
    while not hp.stopping.load:
      try:
        await sleepAsync(chronos.milliseconds(25))
      except CatchableError:
        break
    await reg.closeAll()
    await srv.close()

  proc hopThread(hp: HopPeer) {.thread.} =
    let cfg = hp.cfgChan.recv()
    try:
      waitFor runHopServer(hp, cfg)
    except CatchableError:
      discard
    let disp = getThreadDispatcher()
    when defined(posix):
      discard disp.getIoHandler().close2()
    disp.callbacks.clear()
    setThreadDispatcher(nil)

  proc startHopPeer(cfg: HopCfg): HopPeer =
    let hp = createShared(HopPeerObj)
    hp.cfgChan.open()
    hp.mode.store(ord(cfg.mode))
    hp.port = freePort()
    hp.cfgChan.send(cfg)
    try:
      createThread(hp.thread, hopThread, hp)
      hp.started = true
    except ResourceExhaustedError:
      hp.started = false
    while not hp.ready.load:
      sleep(5)
    hp

  proc stopHopPeer(hp: HopPeer) =
    if hp == nil:
      return
    hp.stopping.store(true)
    if hp.started:
      joinThread(hp.thread)
      hp.started = false
    hp.cfgChan.close()
    freeShared(hp)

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

  # Two-session builder -------------------------------------------------------------------

  type Pair = object
    base: string
    sA, sB: Session
    idA, idB: string
    portB: uint16
    meterProv: string
    hop: HopPeer
    hopParty: Party
    hasHop: bool

  var pairSeq = 0

  proc buildPair(withVault = false, withHop = false): Pair =
    inc pairSeq
    result.base = makeShortBase(
      "re2e" & $pairSeq,
      deepest = "/a/run/ep/12345678/logos_meter_module.sock",
      perCase = true,
    )
    result.sA = Session(dir: result.base / "a")
    result.sB = Session(dir: result.base / "b")
    result.portB = freePort()

    # Initial daemon-configs (before peer IDs and retained provider IDs are known).
    var dcA = defaultDaemonConfig("assigned-by-init")
    dcA.runtime.module_host = Opt.some(hostExe)
    dcA.runtime.module_host_env = Opt.some(@SanitizerEnv)
    dcA.runtime.remote_program = Opt.some(rExe)
    dcA.runtime.stop_deadline_ms = Opt.some(uint32(Patience * 1000))
    dcA.runtime.shutdown_grace_ms = Opt.some(uint32(Patience * 1000))
    dcA.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
    dcA.remote = Opt.some(LcnDcRemote(enabled: true))
    dcA.withTestBounds() # [G951] each daemon's Hello and evaluation deadline

    var dcB = defaultDaemonConfig("assigned-by-init")
    dcB.runtime.module_host = Opt.some(hostExe)
    dcB.runtime.module_host_env = Opt.some(@SanitizerEnv)
    dcB.runtime.remote_program = Opt.some(rExe)
    dcB.runtime.stop_deadline_ms = Opt.some(uint32(Patience * 1000))
    dcB.runtime.shutdown_grace_ms = Opt.some(uint32(Patience * 1000))
    var modsB = @[hostedMod(MeterInstance, "meter_module", meterRoot, meterLib)]
    var startB = @[MeterInstance]
    if withVault:
      when ChannelsMove:
        modsB.add(hostedMod(VaultInstance, "vault_module", vaultRoot, vaultLib))
        startB.add(VaultInstance)
    dcB.modules = Opt.some(modsB)
    var orchB = dcB.orchestration.get(LcnDcOrchestration())
    orchB.start = Opt.some(startB)
    dcB.orchestration = Opt.some(orchB)
    dcB.withTestBounds() # [G951] as A's
    let lB = LcnRcRemoteListenerRecord(
      address: dcTlsAddr(result.portB), enabled: true, runtime_control_enabled: true
    )
    dcB.remote = Opt.some(LcnDcRemote(enabled: true, listeners: Opt.some(@[lB])))

    let cfgAPath = result.base / "init-a.cbor"
    let cfgBPath = result.base / "init-b.cbor"
    writeFile(cfgAPath, textOf(dcA.encode.expect("encode A")))
    writeFile(cfgBPath, textOf(dcB.encode.expect("encode B")))

    let initA = ctl(result.sA, result.base, "init", "--config", "@" & cfgAPath)
    doAssert initA.code == 0, "init A: " & initA.stdout & initA.stderr
    let initB = ctl(result.sB, result.base, "init", "--config", "@" & cfgBPath)
    doAssert initB.code == 0, "init B: " & initB.stdout & initB.stderr

    doAssert ctl(result.sA, result.base, "remote", "trust", "init").code == 0
    doAssert ctl(result.sB, result.base, "remote", "trust", "init").code == 0
    doAssert ctl(result.sA, result.base, "remote", "credential", "new").code == 0
    doAssert ctl(result.sB, result.base, "remote", "credential", "new").code == 0

    let (curA0, _) = readDaemonConfig(result.sA).expect("dc A")
    let (curB0, _) = readDaemonConfig(result.sB).expect("dc B")
    result.idA = curA0.runtime.runtime_instance_id
    result.idB = curB0.runtime.runtime_instance_id

    # Boot B once briefly to discover the Runtime-assigned provider IDs (retained
    # in B's store across restarts), then configure `remote.exports` with them.
    let probeB = startLogosd(result.sB, result.base, "logosd-b-probe")
    doAssert waitReady(result.sB, result.base, probeB), "probe B ready"
    let provs =
      waitProvidersReady(result.sB, result.base, startB).expect("probe B providers")
    doAssert stopChild(probeB, StopMs) == 0
    var expsB: seq[LcnRcProviderExportRecord]
    for (inst, pid) in provs:
      if inst == MeterInstance:
        result.meterProv = pid
      expsB.add(
        LcnRcProviderExportRecord(
          listener: dcTlsAddr(result.portB),
          provider: LcnRtModuleProviderAddress(provider: pid),
          enabled: true,
        )
      )

    let peerA = currentCredential(result.sA).expect("cred A").get.peerFile
    let peerB = currentCredential(result.sB).expect("cred B").get.peerFile

    # Enroll both ways; A uses D3 `--node b --address 127.0.0.1:<portB>`!
    let impAB = ctl(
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
    )
    doAssert impAB.code == 0, "import B->A: " & impAB.stdout & impAB.stderr
    let impBA = ctl(result.sB, result.base, "remote", "trust", "import", "@" & peerA)
    doAssert impBA.code == 0, "import A->B: " & impBA.stdout & impBA.stderr

    # Optionally start scripted continuation peer `hop` and enroll it in A!
    var allowedTargets = @[(result.idB, result.portB)]
    if withHop:
      result.hopParty = newParty(HopId)
      result.hasHop = true
      let credA = currentCredential(result.sA).expect("cred A").get
      let clientParty = Party(id: result.idA, cert: credA.certificate, spki: credA.spki)
      result.hop = startHopPeer(
        HopCfg(
          server: result.hopParty,
          client: clientParty,
          targetRuntime: result.idB,
          targetProvider: result.meterProv,
          meterRoot: meterRoot,
          meterSurface: callSurfaceDescriptor(meterBinding).expect("meter surface"),
          mode: hmToB,
        )
      )
      let hopPeerFile = result.base / "hop.cbor"
      let hopAnchor = LcnRemoteAnchor(
        id: anchorIdOf(result.hopParty.cert), certificate: result.hopParty.cert
      )
      let hopRec = remotetrust
        .activeRecord(
          HopId, "logos.remote.tls-tcp", 1, hopAnchor.id, @[result.hopParty.spki]
        )
        .expect("hop record")
      writeFile(
        hopPeerFile,
        textOf(LcnRemotePeer(anchor: hopAnchor, enrollment: hopRec).encode.get),
      )
      let impHop = ctl(
        result.sA,
        result.base,
        "remote",
        "trust",
        "import",
        "@" & hopPeerFile,
        "--node",
        "hop",
        "--address",
        "127.0.0.1:" & $result.hop.port,
      )
      doAssert impHop.code == 0, "import hop->A: " & impHop.stdout & impHop.stderr
      allowedTargets.add((HopId, result.hop.port))

    # Set policy rules on A (G574 connect_remote) and B (exports + forwarded RC + provider access).
    var (curA, _) = readDaemonConfig(result.sA).expect("dc A after import")
    var rulesA = @[connectRemoteAllow(allowedTargets)]
    sortSet(rulesA)
    curA.policy.arm_Capability_authority.rules = rulesA
    let setAPath = result.base / "set-a.cbor"
    writeFile(setAPath, textOf(curA.encode.expect("encode A2")))
    let setA = ctl(result.sA, result.base, "daemon", "config", "set", "@" & setAPath)
    doAssert setA.code == 0, "set A: " & setA.stdout & setA.stderr

    var (curB, _) = readDaemonConfig(result.sB).expect("dc B after import")
    var remB = curB.remote.get
    remB.exports = Opt.some(expsB)
    curB.remote = Opt.some(remB)
    var rulesB = @[
      remoteRcAllow(
        result.idA,
        [
          "get_self", "list_modules", "describe_provider", "establish_route",
          "renew_route", "close_route",
        ],
      ),
      remoteProviderAllow(
        result.idA,
        meterRoot,
        [
          LcnApActionKind.Discover, LcnApActionKind.Establish_route,
          LcnApActionKind.Renew_route, LcnApActionKind.Call,
          LcnApActionKind.Subscribe_event,
        ],
      ),
      localPublishAllow(MeterInstance, meterRoot),
    ]
    if withVault:
      when ChannelsMove:
        rulesB.add(
          remoteProviderAllow(result.idA, vaultRoot, [LcnApActionKind.Discover])
        )
    sortSet(rulesB)
    curB.policy.arm_Capability_authority.rules = rulesB
    let setBPath = result.base / "set-b.cbor"
    writeFile(setBPath, textOf(curB.encode.expect("encode B2")))
    let setB = ctl(result.sB, result.base, "daemon", "config", "set", "@" & setBPath)
    doAssert setB.code == 0, "set B: " & setB.stdout & setB.stderr

  proc cleanupPair(p: var Pair) =
    if p.hop != nil:
      stopHopPeer(p.hop)
      p.hop = nil
    if p.hasHop:
      p.hopParty.free()
      p.hasHop = false

  proc callNodeB(p: Pair, channel: int, what: string): (int, JsonNode, string) =
    ## `call meter_module read channel=<channel> --node b` from A. [IMPL; DECISIONS G951]
    ## A new route session's own Hello waits core's 10 s (G61, remote/target_core.nim),
    ## unscaled; on a slow runner a sanitizer build can pass it (daemon CI 47473516117,
    ## MSan: the instrumented suites ran 3 to 3.5 times their usual time, and the second
    ## call passed). There, and only on exactly that answer, the call is tried again:
    ## `HelloTries` in all, within `Patience`, each failed try printed. A plain build
    ## tries once. Each try's time is printed too: a try that passes quickly right
    ## after one that waited the full 10 s points at a lost Hello, not a slow one.
    let chan = "channel=" & $channel
    let until = getMonoTime() + initDuration(seconds = Patience)
    var tries = 0
    var took: seq[int64] ## each try's milliseconds
    while true:
      let started = getMonoTime()
      result =
        ctlJson(p.sA, p.base, "call", "meter_module", "read", chan, "--node", "b")
      took.add (getMonoTime() - started).inMilliseconds
      inc tries
      if result[0] == 0 or tries >= HelloTries or getMonoTime() >= until or
          result[1]{"message"}.getStr != HelloTimedOut:
        break
      let failed = "try " & $tries & " (exit " & $result[0] & ", " & $took[^1] & " ms)"
      echo "  ", what, ", ", failed, ": ", result[2]
    let count = $tries & (if tries == 1: " try" else: " tries")
    echo "  ", what, ": ", count, ", ", took.join(" + "), " ms"

  type RouteSeen = object
    route, decision: string
    expiresAt: int64 ## wall clock, ms

  proc nowWallMs(): int64 =
    int64(epochTime() * 1000)

  proc routeFromA(p: Pair): RouteSeen =
    ## The route to `meter_module` that A's `lcn_call` made last: of the ready ones
    ## that B's `route ls` shows, the one that ends last; an empty one when none is
    ## ready, or when B does not answer. A first call that was tried again
    ## (`callNodeB`) leaves the route of the failed try until its decision ends.
    let (_, j, raw) = ctlJson(p.sB, p.base, "route", "ls", "--module", "meter_module")
    checkpoint raw
    for r in j{"result", "routes"}.getElems:
      let ends = r{"expires_at"}.getBiggestInt
      if r{"state"}.getStr == "ready" and ends > result.expiresAt:
        result = RouteSeen(
          route: r{"route"}.getStr, decision: $r{"decision_id"}, expiresAt: ends
        )

  proc sessionLines(b: Child, route, what: string): int =
    ## How often B's log says `what` ("admitted" or "ended") of a remote session of
    ## `route`.
    for line in b.errText.splitLines:
      if "remote session rs-" in line and " of route " & route & " " & what in line:
        inc result

  proc lapsed(b: Child, amiss: bool): string =
    ## What to say when an execution authorization of B's own ran out, or "". B renews it
    ## in the last third of its validity, and its Capability Authority answers only
    ## between two writes of its audit log, which wait for the disk. The provider stops
    ## with it, and the routes to that provider end. logosd prints that up to a second
    ## later, when the provider may be back already: after a step that went `amiss`, the
    ## line has 5 s to come.
    const Line = "the execution authorization of "
    let until = nowWallMs() + (if amiss: 5_000 else: 0)
    while true:
      for line in b.errText.splitLines:
        if Line in line and line.endsWith("authority-expired"):
          return "B did not renew it in time: " & line[line.find(Line) .. ^1]
      if nowWallMs() >= until:
        return
      sleep(100)

  proc renewalRound(p: Pair, b: Child, validityMs: int, route: var string): string =
    ## Three calls from A to B, whose decision on `route` lasts `validityMs`: the first
    ## establishes the route, the second renews it before the decision ends, the third
    ## comes after that end.
    ##
    ## [IMPL] Each step counts only when it was done before the decision it relies on
    ## ended. One that was not proves nothing: the round ends there, unchecked, and the
    ## text says which step it was. Such a decision was made after the step's start, so
    ## it ends `validityMs` after that at the earliest. The same holds when B was too slow
    ## to renew an authorization of its own (`lapsed`). In a step that came in time, a
    ## call that fails or a route that is not the first one is a fault, however slow the
    ## machine.
    # 1. The first call succeeds over Mutual Enrollment PQ TLS 1.3.
    let started = nowWallMs()
    let (c1, j1, r1) = p.callNodeB(11, "first call --node b (renewal)")
    let first = p.routeFromA()
    let openMs = nowWallMs() - started
    if (c1 != 0 or first.route.len == 0) and openMs >= validityMs:
      return "the first call and the look at its route took " & $openMs & " ms"
    let lapse1 = b.lapsed(amiss = c1 != 0 or first.route.len == 0)
    if lapse1.len > 0:
      return lapse1
    checkpoint r1
    if c1 != 0:
      checkpoint b.errText # why B refused or ended it
    check c1 == 0
    check j1{"result", "label"}.getStr == "ch11"
    check first.route.len > 0
    route = first.route
    if route.len == 0:
      return # in time, and there is nothing to renew

    # 2. A call in the middle of B's decision renews the route: logosctl's deadline
    #    (65 s) outlasts what is left of the decision (G348 R5). The successor ends half
    #    a validity later, which is the room the third call has.
    sleep(int(max(first.expiresAt - validityMs div 2 - nowWallMs(), 0)))
    let second = nowWallMs()
    let (c2, j2, r2) =
      ctlJson(p.sA, p.base, "call", "meter_module", "read", "channel=12", "--node", "b")
    if nowWallMs() >= first.expiresAt:
      return
        "the second call ended " & $(nowWallMs() - first.expiresAt) &
        " ms after the first decision"
    let renewed = p.routeFromA()
    if renewed.route.len == 0 and nowWallMs() - second >= validityMs:
      return "the look at the renewed route came after its end"
    let lapse2 = b.lapsed(
      amiss =
        c2 != 0 or renewed.route != first.route or renewed.expiresAt <= first.expiresAt
    )
    if lapse2.len > 0:
      return lapse2
    checkpoint r2
    check c2 == 0
    check j2{"result", "label"}.getStr == "ch12"
    check renewed.route == first.route
    check renewed.decision != first.decision
    check renewed.expiresAt > first.expiresAt
    if renewed.expiresAt <= first.expiresAt:
      return # in time, and not renewed

    # 3. Past the end of the first decision, and so of the session as first opened.
    sleep(int(max(first.expiresAt + 200 - nowWallMs(), 0)))
    let third = nowWallMs()
    let (c3, j3, r3) =
      ctlJson(p.sA, p.base, "call", "meter_module", "read", "channel=5", "--node", "b")
    let ended = b.sessionLines(first.route, "ended")
    if nowWallMs() >= renewed.expiresAt:
      return
        "the third call ended " & $(nowWallMs() - renewed.expiresAt) &
        " ms after the second decision"
    let last = p.routeFromA()
    if last.route.len == 0 and nowWallMs() - third >= validityMs:
      return "the look at the route after the third call came after its end"
    let lapse3 = b.lapsed(amiss = c3 != 0 or last.route != first.route or ended != 0)
    if lapse3.len > 0:
      return lapse3
    checkpoint r3
    check c3 == 0
    check j3{"result", "label"}.getStr == "ch5"
    check last.route == first.route
    check ended == 0

  suite "remote.e2e: two logosd sessions, lcn_call --node, rc op, hops, crash recovery, payload path":
    teardown:
      killAll()
      endCaseBases(testStatusIMPL == TestStatus.FAILED)

    test "two logosd sessions: describe, call, subscribe, rc op, marked refusal, continuation follow, crash recovery":
      var p = buildPair(withVault = true, withHop = true)
      defer:
        cleanupPair(p)
      let dB = startLogosd(p.sB, p.base, "logosd-b")
      let dA = startLogosd(p.sA, p.base, "logosd-a")
      check waitReady(p.sB, p.base, dB)
      check waitReady(p.sA, p.base, dA)
      let wantProvs =
        when ChannelsMove:
          @[MeterInstance, VaultInstance]
        else:
          @[MeterInstance]
      check waitProvidersReady(p.sB, p.base, wantProvs).isOk

      # 1. describe --node b
      let (dCode, dJson, dRaw) =
        ctlJson(p.sA, p.base, "describe", "meter_module", "--node", "b")
      checkpoint dRaw
      check dCode == 0
      check dJson{"status"}.getStr == "ok"
      check dJson{"result", "node"}.getStr == "b"
      check dJson{"result", "module"}.getStr == "meter_module"

      # 2. call --node b (establish_route, materialize over target leg, call, reuse)
      # [IMPL; DECISIONS G951] tried again on a slow Hello only (`callNodeB`).
      let (c1Code, c1Json, c1Raw) = p.callNodeB(7, "first call --node b")
      checkpoint c1Raw
      check c1Code == 0
      check c1Json{"result", "label"}.getStr == "ch7"
      # Second call reuses the open remote binding and route.
      let (c2Code, c2Json, c2Raw) = ctlJson(
        p.sA, p.base, "call", "meter_module", "read", "channel=8", "--node", "b"
      )
      checkpoint c2Raw
      check c2Code == 0
      check c2Json{"result", "label"}.getStr == "ch8"

      # 3. subscribe --node b (channel 24 publishes meter.changed_event)
      let subFor = $(15 * Slow) & "s" # [G951] scaled, as the triggers' deadline
      let subChild = spawnChild(
        ctlExe,
        @[
          "--session-dir", p.sA.dir, "--json", "subscribe", "meter_module", "changed",
          "--count", "1", "--for", subFor, "--node", "b",
        ],
        p.base,
        "sub-b",
      )
      sleep(800 * Slow)
      # [DECISIONS G951] A publication before the subscription is active
      # reaches no one, and is still answered OK; the `--json` subscriber says
      # nothing until its event. So the trigger repeats until the subscriber
      # has its one event, as at v0.5.0 (this reverses M12.1): under load node
      # b computed the publication's targets before it recorded the
      # subscription (winvm.lan, 5 of 20 runs; daemon CI run 47365409037).
      let trigDeadline = getMonoTime() + initDuration(milliseconds = 15_000 * Slow)
      var trigCode = -1
      var trigRaw = ""
      var subExit = -1
      var triggers = 0
      while getMonoTime() < trigDeadline:
        let (tc, _, tr) = ctlJson(
          p.sA, p.base, "call", "meter_module", "read", "channel=24", "--node", "b"
        )
        inc triggers
        trigCode = tc
        trigRaw = tr
        if tc != 0:
          break # the first trigger that fails is the one checked
        subExit = waitExit(subChild, 1_000 * Slow)
        if subExit >= 0:
          break
      echo "  ", triggers, " trigger(s) until the subscriber ended (exit ", subExit, ")"
      checkpoint trigRaw
      check trigCode == 0
      if subExit < 0:
        subExit = waitExit(subChild, 15_000 * Slow)
      let subOut = readFile(subChild.outPath)
      checkpoint "sub out: " & subOut & "\nsub err: " & readFile(subChild.errPath)
      check subExit == 0
      check "meter.changed_event" in subOut

      # 4. {op: "rc"} via lcn_call socket: refused on local, accepted on --node b,
      #    connect_remote refused INVALID_PARAMS on remote binding.
      let (rcLocExit, rcLocOut, _) = runCliRaw(
        p.sA,
        p.base,
        LcnCliMessage(
          output: LcnCliOutput(kind: LcnCliOutputKind.Json),
          command: LcnCliCommand(
            kind: LcnCliCommandKind.lcn_Cli_rc_command,
            arm_lcn_Cli_rc_command:
              LcnCliRcCommand(`method`: "get_self", params: encodeCbor(cborMap())),
          ),
        ),
      )
      check rcLocExit == 1 and "remote" in rcLocOut

      let (rcRemExit, rcRemOut, rcRemErr) = runCliRaw(
        p.sA,
        p.base,
        LcnCliMessage(
          target: Opt.some("b"),
          output: LcnCliOutput(kind: LcnCliOutputKind.Json),
          command: LcnCliCommand(
            kind: LcnCliCommandKind.lcn_Cli_rc_command,
            arm_lcn_Cli_rc_command:
              LcnCliRcCommand(`method`: "get_self", params: encodeCbor(cborMap())),
          ),
        ),
      )
      checkpoint rcRemOut & rcRemErr
      check rcRemExit == 0
      let rcRemJson = parseJson(rcRemOut)
      check rcRemJson{"result", "consumer", "runtime_instance_id"}.getStr == p.idA
      check rcRemJson{"result", "consumer", "module_instance_id"}.getStr == CliInstance

      let (rcNestedExit, rcNestedOut, _) = runCliRaw(
        p.sA,
        p.base,
        LcnCliMessage(
          target: Opt.some("b"),
          output: LcnCliOutput(kind: LcnCliOutputKind.Json),
          command: LcnCliCommand(
            kind: LcnCliCommandKind.lcn_Cli_rc_command,
            arm_lcn_Cli_rc_command:
              LcnCliRcCommand(`method`: "connect_remote", params: encodeCbor(cborMap())),
          ),
        ),
      )
      check rcNestedExit == 4
      check "METHOD_NOT_FOUND" in rcNestedOut

      # 5. Marked method local refusal on --node b (before any pipe is read).
      when ChannelsMove:
        let secret = "remote-marked-secret-must-not-be-read"
        let slotPath = p.base / "slot.txt"
        writeFile(slotPath, "1")
        when defined(posix):
          var fds: array[2, cint]
          doAssert pipe(fds) == 0
          doAssert posix.write(fds[1], unsafeAddr secret[0], secret.len) == secret.len
          discard posix.close(fds[1])
          let slotFd = open(cstring(slotPath), O_RDONLY)
          doAssert slotFd >= 0
          let secretFd = fds[0]
        elif defined(windows):
          var rd, wr: Handle
          var sa = SECURITY_ATTRIBUTES(nLength: int32(sizeof(SECURITY_ATTRIBUTES)))
          doAssert createPipe(rd, wr, sa, 0'i32) != 0
          doAssert winWriteAllHandle(wr, unsafeAddr secret[0], secret.len).isOk
          discard closeHandle(wr)
          let slotFd = winOpenReadFile(slotPath).expect("slot")
          let secretFd = rd
        let (mkExit, mkOut, _) = runCliRaw(
          p.sA,
          p.base,
          LcnCliMessage(
            target: Opt.some("b"),
            output: LcnCliOutput(kind: LcnCliOutputKind.Json),
            command: LcnCliCommand(
              kind: LcnCliCommandKind.lcn_Cli_call_command,
              arm_lcn_Cli_call_command: LcnCliCallCommand(
                provider: LcnCliProvider(module: "vault_module"),
                `method`: "store",
                args: Opt.some(
                  @[
                    LcnCliArg(
                      kind: LcnCliArgKind.lcn_Cli_file_arg,
                      arm_lcn_Cli_file_arg: LcnCliFileArg(name: "slot", fd: 2),
                    ),
                    LcnCliArg(
                      kind: LcnCliArgKind.lcn_Cli_file_arg,
                      arm_lcn_Cli_file_arg: LcnCliFileArg(name: "secret", fd: 3),
                    ),
                  ]
                ),
              ),
            ),
          ),
          files = @[slotFd, secretFd],
          closeFiles = false,
        )
        checkpoint mkOut
        check mkExit == 1
        check "store" in mkOut and "remote" in mkOut
        var unread = newSeq[byte](64)
        when defined(posix):
          let n = posix.read(secretFd, addr unread[0], unread.len)
          discard posix.close(secretFd)
          discard posix.close(slotFd)
        elif defined(windows):
          let n = winReadRaw(secretFd, addr unread[0], unread.len).expect("pipe read")
          discard closeHandle(secretFd)
          discard closeHandle(slotFd)
        check n == secret.len

      # 6. Continuation follow (`hops.nim`):
      #    (a) hop -> b (uses b's configured address, ignoring hop's bogus port 9!)
      p.hop.mode.store(ord(hmToB))
      let (hopOkCode, hopOkJson, hopOkRaw) = ctlJson(
        p.sA, p.base, "call", "meter_module", "read", "channel=9", "--node", "hop"
      )
      checkpoint hopOkRaw
      check hopOkCode == 0
      check hopOkJson{"result", "label"}.getStr == "ch9"
      check p.hop.accepts.load >= 1

      #    (b) hop -> A's own Runtime (refused exit 1)
      #    Note: reuse different channel won't bypass cached route if key is on b;
      #    subscribe uses a fresh route key ("subscribe_events"), so each mode hits hop!
      p.hop.mode.store(ord(hmToOwn))
      let (hopOwnCode, hopOwnJson, hopOwnRaw) = ctlJson(
        p.sA, p.base, "subscribe", "meter_module", "changed", "--count", "1", "--node",
        "hop",
      )
      checkpoint hopOwnRaw
      check hopOwnCode == 1
      check "without --node" in hopOwnJson{"message"}.getStr

      #    (c) hop -> hop (cycle, fault exit 4)
      p.hop.mode.store(ord(hmCycle))
      let (hopCycCode, hopCycJson, hopCycRaw) = ctlJson(
        p.sA, p.base, "subscribe", "meter_module", "changed", "--count", "1", "--node",
        "hop",
      )
      checkpoint hopCycRaw
      check hopCycCode == 4
      check "cycle" in hopCycJson{"message"}.getStr

      #    (d) hop -> unknown Runtime (refused exit 1)
      p.hop.mode.store(ord(hmUnknown))
      let (hopUnkCode, hopUnkJson, hopUnkRaw) = ctlJson(
        p.sA, p.base, "subscribe", "meter_module", "changed", "--count", "1", "--node",
        "hop",
      )
      checkpoint hopUnkRaw
      check hopUnkCode == 1
      check UnknownId in hopUnkJson{"message"}.getStr

      # 7. Target daemon B crash & recovery: SIGKILL B -> next call fails
      #    without replay -> restart B -> next call reconnects and succeeds.
      dB.killChild()
      sleep(300 * Slow)
      let (deadCode, deadJson, deadRaw) = runCliRaw(
        p.sA,
        p.base,
        LcnCliMessage(
          target: Opt.some("b"),
          output: LcnCliOutput(kind: LcnCliOutputKind.Json),
          command: LcnCliCommand(
            kind: LcnCliCommandKind.lcn_Cli_rc_command,
            arm_lcn_Cli_rc_command:
              LcnCliRcCommand(`method`: "get_self", params: encodeCbor(cborMap())),
          ),
        ),
      )
      checkpoint deadJson & deadRaw
      check deadCode == 4
      check "TRANSPORT_ERROR" in deadJson

      let dB2 = startLogosd(p.sB, p.base, "logosd-b2")
      check waitReady(p.sB, p.base, dB2)
      check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk
      # [IMPL; DECISIONS G951] The call after the restart opens a new route session, whose
      # Hello waits the same unscaled 10 s as step 2's first call (daemon CI 47917511137
      # and 48144135716, MSan: this call alone failed, on exactly that answer).
      let (recCode, recJson, recRaw) =
        p.callNodeB(11, "call --node b after the restart")
      checkpoint recRaw
      check recCode == 0
      check recJson{"result", "label"}.getStr == "ch11"

      # Clean shutdown of both daemons (release-before-destroy).
      check stopChild(dA, StopMs) == 0
      check stopChild(dB2, StopMs) == 0

    test "payload-path proof: 0 request, response, or event payload frames cross logosd":
      # Test both halves with one in-process logosd at a time (`assembleDaemon`
      # uses one in-process ctl singleton), so `hostsup.traceMarkers` observes
      # every host-carrier frame on logosd A (consumer host `lcn_call`) and then
      # on logosd B (provider host `meter-1`).
      setLogSink(captureLog)
      var p = buildPair(withVault = false, withHop = false)
      defer:
        cleanupPair(p)

      let channel = 0x6C636E31'u32
      let respLabel = "ch" & $channel
      let payloadMarks = [
        encodeCbor(cbor(uint64(channel))),
        textBytes(respLabel),
        encodeCbor(cbor(0x6C636E32'u64)),
        encodeCbor(cbor(0x6C636E33'u64)),
      ]

      # Half 1: logosd A in-process (consumer side) + logosd B child process.
      block sourceSide:
        defer:
          let until = getMonoTime() + initDuration(seconds = Patience)
          while hostPids().len > 0 and getMonoTime() < until:
            sleep(20)
        let dB = startLogosd(p.sB, p.base, "logosd-b-p1")
        defer:
          discard stopChild(dB, StopMs)
        check waitReady(p.sB, p.base, dB)
        check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk

        var lockA = lockSession(p.sA).expect("lock A")
        var dA = assembleDaemon(
            p.sA, AssembleOptions(version: "e2e", notify: notifyTest)
          )
          .expect("assemble A")
        doAssert startDaemon(dA).isOk
        defer:
          traceMarkers([])
          discard runtimeRequestShutdown(dA.rt)
          discard runtimeWaitForShutdown(dA.rt)
          discard destroyRuntime(dA)
          dA.release()
          lockA.release()

        let untilA = getMonoTime() + initDuration(seconds = Patience)
        while getMonoTime() < untilA:
          if ctl(p.sA, p.base, "status", "--timeout", "2s").code == 0:
            break
          sleep(50)

        traceMarkers(payloadMarks)
        let (rCode, rJson, rRaw) = ctlJson(
          p.sA,
          p.base,
          "call",
          "meter_module",
          "read",
          "channel=" & $channel,
          "--node",
          "b",
        )
        checkpoint rRaw
        check rCode == 0
        check rJson{"result", "label"}.getStr == respLabel
        let (eCode, _, eRaw) = ctlJson(
          p.sA, p.base, "call", "meter_module", "read", "channel=24", "--node", "b"
        )
        checkpoint eRaw
        check eCode == 0
        let (framesA, hitsA) = traced()
        checkpoint "source logosd A: traced frames=" & $framesA & " hits=" & $hitsA
        check framesA > 0
        check hitsA == 0
        check respLabel notin capturedLog()
        traceMarkers([])

      # Half 2: logosd B in-process (provider side) + logosd A child process.
      block targetSide:
        var lockB = lockSession(p.sB).expect("lock B")
        var dB = assembleDaemon(
            p.sB, AssembleOptions(version: "e2e", notify: notifyTest)
          )
          .expect("assemble B")
        doAssert startDaemon(dB).isOk
        defer:
          traceMarkers([])
          discard runtimeRequestShutdown(dB.rt)
          discard runtimeWaitForShutdown(dB.rt)
          discard destroyRuntime(dB)
          dB.release()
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

        let dA = startLogosd(p.sA, p.base, "logosd-a-p2")
        defer:
          discard stopChild(dA, StopMs)
        check waitReady(p.sA, p.base, dA)

        # Warm up route, then trace provider-side lane 2 admission frames.
        let (wCode, _, wRaw) = ctlJson(
          p.sA, p.base, "call", "meter_module", "read", "channel=1", "--node", "b"
        )
        checkpoint wRaw
        check wCode == 0

        traceMarkers(payloadMarks)
        let (rCode, rJson, rRaw) = ctlJson(
          p.sA,
          p.base,
          "call",
          "meter_module",
          "read",
          "channel=" & $channel,
          "--node",
          "b",
        )
        checkpoint rRaw
        check rCode == 0
        check rJson{"result", "label"}.getStr == respLabel
        let (eCode, _, eRaw) = ctlJson(
          p.sA, p.base, "call", "meter_module", "read", "channel=24", "--node", "b"
        )
        checkpoint eRaw
        check eCode == 0
        let (framesB, hitsB) = traced()
        checkpoint "target logosd B: traced frames=" & $framesB & " hits=" & $hitsB
        check framesB > 0
        check hitsB == 0
        check respLabel notin capturedLog()

        # Positive control: the method name ("read") DOES cross lane 2 admission on B.
        traceMarkers([textBytes("read")])
        let (pCode, _, pRaw) = ctlJson(
          p.sA, p.base, "call", "meter_module", "read", "channel=5", "--node", "b"
        )
        checkpoint pRaw
        check pCode == 0
        check traced().hits > 0
        traceMarkers([])

    test "[SPEC TRANSPORT §8.4; RUNTIME §9.3.7, §9.3.8; Owner A4; D33] live logosd <-> logosd Mutual Enrollment PQ TLS 1.3 + SessionRenewal + live reload-remote-trust revocation + remote-use denial":
      var p = buildPair(withVault = false, withHop = false)
      defer:
        cleanupPair(p)
      # B's decision lasts `validityMs`. A's `remote_use_scope` decision lasts a third more,
      # so it is B's that ends first. A call before that end renews the route over its live
      # session (SessionRenewal), and a call after it still goes over the same session.
      proc tunePolicy(validityMs: int) =
        var (curA, _) = readDaemonConfig(p.sA).expect("dc A")
        curA.policy.arm_Capability_authority.remote_use_decision_ttl_ms =
          Opt.some(uint64(validityMs * 4 div 3))
        let setA = p.base / "set-a-renew.cbor"
        writeFile(setA, textOf(curA.encode.expect("enc A")))
        check ctl(p.sA, p.base, "daemon", "config", "set", "@" & setA).code == 0

        var (curB, _) = readDaemonConfig(p.sB).expect("dc B")
        curB.policy.arm_Capability_authority.decision_validity_ms =
          Opt.some(uint64(validityMs))
        let setB = p.base / "set-b-renew.cbor"
        writeFile(setB, textOf(curB.encode.expect("enc B")))
        check ctl(p.sB, p.base, "daemon", "config", "set", "@" & setB).code == 0

      # Steps 1 to 3, with two fresh daemons and twice the time after a round for which
      # the machine was too slow.
      var dA, dB: Child
      var route: string
      var validityMs = ValidityMs
      while true:
        tunePolicy(validityMs)
        dB = startLogosd(p.sB, p.base, "logosd-b-renew-" & $validityMs)
        dA = startLogosd(p.sA, p.base, "logosd-a-renew-" & $validityMs)
        check waitReady(p.sB, p.base, dB)
        check waitReady(p.sA, p.base, dA)
        check waitProvidersReady(p.sB, p.base, @[MeterInstance]).isOk
        let late = p.renewalRound(dB, validityMs, route)
        if late.len == 0:
          break
        echo "  renewal case, decisions of ", validityMs, " ms: too slow, ", late
        if validityMs >= LongestValidityMs:
          checkpoint dB.errText
          fail()
          break
        check stopChild(dA, StopMs) == 0
        check stopChild(dB, StopMs) == 0
        validityMs = min(validityMs * 2, LongestValidityMs)

      # 4. Live remote trust update (`reload-remote-trust` -> `runtimeUpdateRemoteTrust`):
      #    revoke A on running B without restarting B; A's next call must fail.
      let curTrustB = readRemoteTrust(p.sB).expect("trust B").get.file
      let revokedTrust =
        curTrustB.withRevocation(p.idA, params.TlsTcpProfile).expect("revoke A")
      var bumped = revokedTrust
      bumped.revision = curTrustB.revision + 1
      let revPath = p.base / "trust-b-revoke.cbor"
      writeFile(revPath, textOf(bumped.encode.expect("enc trust B")))
      let (relCode, relJson, relRaw) =
        ctlJson(p.sB, p.base, "reload-remote-trust", revPath)
      checkpoint relRaw
      check relCode == 0
      check relJson{"result", "revision"}.getBiggestInt == int64(bumped.revision)

      # The revocation ends A's session. It was the route's only one: all three calls went
      # over it, the third past the end it was opened with, so it was renewed while live.
      let until = getMonoTime() + initDuration(seconds = Patience)
      while route.len > 0 and dB.sessionLines(route, "ended") == 0 and
          getMonoTime() < until:
        sleep(20)
      checkpoint dB.errText
      check dB.sessionLines(route, "ended") == 1
      check dB.sessionLines(route, "admitted") == 1
      let (c4, j4, r4) = ctlJson(
        p.sA, p.base, "call", "meter_module", "read", "channel=3", "--node", "b"
      )
      checkpoint r4
      check c4 != 0
      check j4{"code"}.getStr in ["TRANSPORT_ERROR", "NOT_AUTHORISED", "NOT_READY"]

      # 5. Negative control: A without a `remote-use` policy rule for B is refused NOT_AUTHORISED.
      check stopChild(dA, StopMs) == 0
      block dropRemoteUse:
        var (curA, _) = readDaemonConfig(p.sA).expect("dc A drop")
        curA.policy.arm_Capability_authority.rules = @[]
        let pNoRule = p.base / "set-a-norule.cbor"
        writeFile(pNoRule, textOf(curA.encode.expect("enc A norule")))
        check ctl(p.sA, p.base, "daemon", "config", "set", "@" & pNoRule).code == 0
      let dA2 = startLogosd(p.sA, p.base, "logosd-a-norule")
      check waitReady(p.sA, p.base, dA2)
      let (cDeny, jDeny, rDeny) = ctlJson(
        p.sA, p.base, "call", "meter_module", "read", "channel=4", "--node", "b"
      )
      checkpoint rDeny
      check cDeny != 0
      check jDeny{"code"}.getStr == "NOT_AUTHORISED"

    test "[SPEC TRANSPORT §8.4.3; RUNTIME §9.3.9; CA §3.6, §3.7; PLAN-C1..PLAN-C3; D33] live logosd <-> logosd Open Admission (logos.remote.open.tls-tcp) with separate exporter-bound provider connection, LOGOS_CALLER_ADMISSION, and negative controls":
      inc pairSeq
      let base = makeShortBase(
        "reoa" & $pairSeq,
        deepest = "/a/run/ep/12345678/logos_meter_module.sock",
        perCase = true,
      )
      let sA = Session(dir: base / "a")
      let sB = Session(dir: base / "b")
      let ctrlPortB = freePort()
      let invPortB = freePort()

      # Configure target logosd B:
      # - ZERO enrolled source Runtimes (proving Open Admission needs no client enrollment!).
      # - Two separate `logos.remote.open.tls-tcp` listeners: `ctrlPortB` (Control)
      #   and `invPortB` (Invocation), exercising PLAN-C2/PLAN-C3 exporter-bound
      #   separate provider connection!
      # - Three hosted providers on B:
      #   1) `open-meter-1` (opts in via `accepts_admission_reference: true`, admitted)
      #   2) `meter-1` (does NOT opt in, `accepts_admission_reference: false`)
      #   3) `open-meter-2` (opts in, but NO `admission` policy scope granted)
      let ctrlAddrB = dcTlsAddr(ctrlPortB, profile = TlsOpenTcpProfile)
      let invAddrB = dcTlsAddr(invPortB, profile = TlsOpenTcpProfile)
      let openMod1 = hostedMod("open-meter-1", "meter_module", meterRoot, openMeterLib)
      let nonOptMod = hostedMod("meter-1", "meter_module", meterRoot, meterLib)
      let unadmMod = hostedMod("open-meter-2", "meter_module", meterRoot, openMeterLib)
      let startB = @["open-meter-1", "meter-1", "open-meter-2"]

      var dcB = defaultDaemonConfig("assigned-by-init")
      dcB.runtime.module_host = Opt.some(hostExe)
      dcB.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dcB.runtime.remote_program = Opt.some(rExe)
      dcB.runtime.stop_deadline_ms = Opt.some(uint32(Patience * 1000))
      dcB.runtime.shutdown_grace_ms = Opt.some(uint32(Patience * 1000))
      dcB.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
      dcB.modules = Opt.some(@[openMod1, nonOptMod, unadmMod])
      dcB.orchestration = Opt.some(LcnDcOrchestration(start: Opt.some(startB)))
      dcB.remote = Opt.some(
        LcnDcRemote(
          enabled: true,
          listeners: Opt.some(
            @[
              LcnRcRemoteListenerRecord(
                address: ctrlAddrB, enabled: true, runtime_control_enabled: true
              ),
              LcnRcRemoteListenerRecord(
                address: invAddrB, enabled: true, runtime_control_enabled: false
              ),
            ]
          ),
        )
      )
      dcB.withTestBounds()

      let cfgBPath = base / "cfg-b-open.cbor"
      writeFile(cfgBPath, textOf(dcB.encode.expect("encode B open")))
      check ctl(sB, base, "init", "--config", "@" & cfgBPath).code == 0
      check ctl(sB, base, "remote", "trust", "init").code == 0
      # B creates an ML-DSA-65 credential with `--profile open-tls-tcp` for Open Admission!
      check ctl(sB, base, "remote", "credential", "new", "--profile", "open-tls-tcp").code ==
        0
      let (rawB, _) = readDaemonConfig(sB).expect("dc B open")
      let idB = rawB.runtime.runtime_instance_id
      let credB = currentCredential(sB).expect("cred B").get

      # Boot B briefly to discover the Runtime-assigned provider IDs (retained across restarts).
      let probeB = startLogosd(sB, base, "logosd-b-open-probe")
      check waitReady(sB, base, probeB)
      let provs = waitProvidersReady(sB, base, startB).expect("probe B open providers")
      check stopChild(probeB, StopMs) == 0
      var pidOpen1, pidNonOpt, pidOpen2: string
      for (inst, pid) in provs:
        if inst == "open-meter-1":
          pidOpen1 = pid
        elif inst == "meter-1":
          pidNonOpt = pid
        elif inst == "open-meter-2":
          pidOpen2 = pid
      check pidOpen1.len > 0 and pidNonOpt.len > 0 and pidOpen2.len > 0

      # Target B exports all three providers on `invAddrB`, and grants `admission`
      # policy scope ONLY for `pidOpen1` and `pidNonOpt` (NOT `pidOpen2`!).
      let openInvApAddr = LcnApRemoteAddress(
        kind: LcnApRemoteAddressKind.Tls_tcp,
        arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
          host: "127.0.0.1", port: invPortB, profile: TlsOpenTcpProfile
        ),
      )
      let openCtrlApAddr = LcnApRemoteAddress(
        kind: LcnApRemoteAddressKind.Tls_tcp,
        arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
          host: "127.0.0.1", port: ctrlPortB, profile: TlsOpenTcpProfile
        ),
      )
      var admScopes = @[
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_admission,
          arm_lcn_Ap_admission: LcnApAdmission(
            `export`: LcnApExportReference(listener: openInvApAddr, provider: pidOpen1),
            validity_ms: Opt.some(60_000'u64),
          ),
        ),
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_admission,
          arm_lcn_Ap_admission: LcnApAdmission(
            `export`: LcnApExportReference(listener: openInvApAddr, provider: pidNonOpt),
            validity_ms: Opt.some(60_000'u64),
          ),
        ),
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_runtime_control,
          arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
        ),
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_provider_access,
          arm_lcn_Ap_provider_access: LcnApProviderAccess(
            contract: LcnApProviderAccessContractChoice(
              kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
              arm_logos_Schema_commitment: SchemaCommitment(schema_root: meterRoot),
            ),
            actions: @[
              LcnApAction(kind: LcnApActionKind.Call),
              LcnApAction(kind: LcnApActionKind.Discover),
              LcnApAction(kind: LcnApActionKind.Establish_route),
              LcnApAction(kind: LcnApActionKind.Renew_route),
            ],
          ),
        ),
      ]
      sortSet(admScopes)
      var (curB, _) = readDaemonConfig(sB).expect("dc B after probe")
      var remB = curB.remote.get
      remB.exports = Opt.some(
        @[
          LcnRcProviderExportRecord(
            listener: invAddrB,
            provider: LcnRtModuleProviderAddress(provider: pidOpen1),
            enabled: true,
          ),
          LcnRcProviderExportRecord(
            listener: invAddrB,
            provider: LcnRtModuleProviderAddress(provider: pidNonOpt),
            enabled: true,
          ),
          LcnRcProviderExportRecord(
            listener: invAddrB,
            provider: LcnRtModuleProviderAddress(provider: pidOpen2),
            enabled: true,
          ),
        ]
      )
      curB.remote = Opt.some(remB)
      curB.policy.arm_Capability_authority.rules = @[
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_allow,
          arm_lcn_Ap_allow: LcnApAllow(
            subject: LcnApSubject(admission: Opt.some(true)), scopes: admScopes
          ),
        )
      ]
      let setBPath = base / "set-b-open.cbor"
      writeFile(setBPath, textOf(curB.encode.expect("encode B open 2")))
      let setBRes = ctl(sB, base, "daemon", "config", "set", "@" & setBPath)
      checkpoint(setBRes.stdout & setBRes.stderr)
      check setBRes.code == 0

      # Configure source logosd A:
      # - Hosted `open-caller` (`open_caller_impl.nim`) drives live `connectRemote`
      #   (verifying `out_admission_valid_until > 0`) -> `establish_route` ->
      #   separate exporter-bound provider connection on `invPortB` -> `meter.read`.
      # - Import B's `logos.remote.open.tls-tcp` peer with `--admission-listener` and
      #   `--admission-provider`, proving `logosctl remote trust import` + `lcn_call`
      #   Open Admission node wiring + `[SPEC RUNTIME §9.3.9.3]` `list_modules` refusal.
      var callerMod = hostedMod("open-caller", "meter_module", meterRoot, openCallerLib)
      callerMod.state_assignment = Opt.some("open-caller")
      var dcA = defaultDaemonConfig("assigned-by-init")
      dcA.runtime.module_host = Opt.some(hostExe)
      dcA.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dcA.runtime.remote_program = Opt.some(rExe)
      dcA.runtime.stop_deadline_ms = Opt.some(uint32(Patience * 1000))
      dcA.runtime.shutdown_grace_ms = Opt.some(uint32(Patience * 1000))
      dcA.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
      dcA.modules = Opt.some(@[callerMod])
      dcA.orchestration =
        Opt.some(LcnDcOrchestration(start: Opt.some(@["open-caller"])))
      dcA.remote = Opt.some(LcnDcRemote(enabled: true))
      dcA.withTestBounds()
      let cfgAPath = base / "cfg-a-open.cbor"
      writeFile(cfgAPath, textOf(dcA.encode.expect("encode A open")))
      check ctl(sA, base, "init", "--config", "@" & cfgAPath).code == 0
      check ctl(sA, base, "remote", "trust", "init").code == 0
      check ctl(sA, base, "remote", "credential", "new").code == 0
      let impB = ctl(
        sA,
        base,
        "remote",
        "trust",
        "import",
        "@" & credB.peerFile,
        "--node",
        "b-open",
        "--address",
        "127.0.0.1:" & $ctrlPortB,
        "--admission-listener",
        "127.0.0.1:" & $invPortB,
        "--admission-provider",
        pidOpen1,
      )
      checkpoint(impB.stdout & impB.stderr)
      check impB.code == 0

      # Write `targets.txt` in `open-caller`'s state directory:
      #   channel 0 -> pidOpen1  (admitted + accepts_admission_reference: true)
      #   channel 1 -> pidNonOpt (admitted, but accepts_admission_reference: false)
      #   channel 2 -> pidOpen2  (accepts_admission_reference: true, but NO admission policy)
      let callerStateDir = sA.modulesDir / "open-caller"
      check ensurePrivateDir(callerStateDir).isOk
      writeFile(
        callerStateDir / "targets.txt",
        idB & "|" & $ctrlPortB & "|" & $invPortB & "|" & pidOpen1 & "\n" & idB & "|" &
          $ctrlPortB & "|" & $invPortB & "|" & pidNonOpt & "\n" & idB & "|" & $ctrlPortB &
          "|" & $invPortB & "|" & pidOpen2 & "\n",
      )

      # Grant `remote-use` on A for `open-caller` and `lcn_call`, plus local
      # `provider-access` for `lcn_call` -> `open-caller`.
      var (curA, _) = readDaemonConfig(sA).expect("dc A open after import")
      var ruScopes: seq[LcnApScope]
      for prov in [pidOpen1, pidNonOpt, pidOpen2]:
        ruScopes.add(
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_remote_use,
            arm_lcn_Ap_remote_use: LcnApRemoteUse(
              binding: LcnApRemoteBinding(
                runtime_instance_id: idB,
                address: openCtrlApAddr,
                admission: Opt.some(
                  LcnApExportReference(listener: openInvApAddr, provider: prov)
                ),
              )
            ),
          )
        )
      sortSet(ruScopes)
      var cliScopes = ruScopes
      cliScopes.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_provider_access,
          arm_lcn_Ap_provider_access: LcnApProviderAccess(
            contract: LcnApProviderAccessContractChoice(
              kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
              arm_logos_Schema_commitment: SchemaCommitment(schema_root: meterRoot),
            ),
            actions: @[
              LcnApAction(kind: LcnApActionKind.Call),
              LcnApAction(kind: LcnApActionKind.Discover),
              LcnApAction(kind: LcnApActionKind.Establish_route),
              LcnApAction(kind: LcnApActionKind.Renew_route),
            ],
          ),
        )
      )
      sortSet(cliScopes)
      var rulesA = @[
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_allow,
          arm_lcn_Ap_allow: LcnApAllow(
            subject: LcnApSubject(instances: Opt.some(@["open-caller"])),
            scopes: ruScopes,
          ),
        ),
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_allow,
          arm_lcn_Ap_allow: LcnApAllow(
            subject: LcnApSubject(instances: Opt.some(@[CliInstance])),
            scopes: cliScopes,
          ),
        ),
      ]
      sortSet(rulesA)
      curA.policy.arm_Capability_authority.rules = rulesA
      let setAPath = base / "set-a-open.cbor"
      writeFile(setAPath, textOf(curA.encode.expect("enc A open")))
      let setARes = ctl(sA, base, "daemon", "config", "set", "@" & setAPath)
      checkpoint(setARes.stdout & setARes.stderr)
      check setARes.code == 0

      let dB = startLogosd(sB, base, "logosd-b-open")
      let dA = startLogosd(sA, base, "logosd-a-open")
      check waitReady(sB, base, dB)
      check waitReady(sA, base, dA)
      check waitProvidersReady(sB, base, startB).isOk
      check waitProvidersReady(sA, base, @["open-caller"]).isOk

      # 1. Positive E2E: live logosd A <-> logosd B Open Admission (`logos.remote.open.tls-tcp`)
      #    over separate exporter-bound provider connection (`ctrlPortB` + `invPortB`),
      #    verifying `out_admission_valid_until > 0` AND `LOGOS_CALLER_ADMISSION` (`admission:<idB>:<hex>`)!
      let (okCode, okJson, okRaw) = ctlJson(
        sA, base, "call", "meter_module", "read", "channel=0", "--instance",
        "open-caller",
      )
      checkpoint okRaw
      check okCode == 0
      let gotLabel = okJson{"result", "label"}.getStr
      check gotLabel.startsWith("admission:" & idB & ":")
      check okJson{"result", "reading", "value"}.getBiggestInt > 0
      check okJson{"result", "reading", "label"}.getStr == "700"

      # 2. Spec RUNTIME §9.3.9.3 check via `lcn_call --node b-open`: `list_modules`
      #    over an Open Admission Control connection is refused NOT_AUTHORISED.
      let (lmCode, lmJson, lmRaw) =
        ctlJson(sA, base, "describe", "meter_module", "--node", "b-open")
      checkpoint lmRaw
      check lmCode != 0
      check lmJson{"code"}.getStr == "NOT_AUTHORISED"

      # 3. Negative control 4a: non-opting provider (`meter-1`, accepts_admission_reference == false)
      #    must be refused uniformly with NOT_AUTHORISED.
      let (noOptCode, noOptJson, noOptRaw) = ctlJson(
        sA, base, "call", "meter_module", "read", "channel=1", "--instance",
        "open-caller",
      )
      checkpoint noOptRaw
      check noOptCode == 0
      check noOptJson{"result", "label"}.getStr == "err:NOT_AUTHORISED"

      # 4. Negative control 4b: unauthorized admission_scope (`open-meter-2` has no admission rule)
      #    must be refused uniformly with NOT_AUTHORISED.
      let (unadmCode, unadmJson, unadmRaw) = ctlJson(
        sA, base, "call", "meter_module", "read", "channel=2", "--instance",
        "open-caller",
      )
      checkpoint unadmRaw
      check unadmCode == 0
      check unadmJson{"result", "label"}.getStr == "err:NOT_AUTHORISED"
else:
  import unittest2

  suite "remote.e2e":
    test "remote e2e skipped on non-POSIX":
      skip()
