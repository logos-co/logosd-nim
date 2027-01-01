## logosd and logosctl as processes (Tier 4b step 4b-6; DECISIONS G88, G89,
## G296, G297, G299, G300, G302; docs/DAEMON.md): `init`, start, the status,
## shutdown by signal and by command, a restart after kill -9, the
## development switch and its banner, trust continuity, the trust anchor
## commands and their refusals (G397), the offline writers' lock, concurrent
## shells, retirement, the socket path's limits, a Loader loss, a key bound to
## another Runtime, the call-evidence store's commands, a binary with no
## libssl code in it (G409), and the preparations before a stop or a shutdown
## (W3-S.3; G568, G563, G564; RUN-1079).
##
## The children are built for the suite's variant (`daemonbuild.nim`): logosd
## with test hooks, logosctl without. They run with `posix_spawn`, their
## output in files (`daemonproc.nim`). A sanitizer report makes a child exit
## non-zero, so every clean stop checks the exit code and prints the child's
## stderr when it is not 0.

when defined(posix) or defined(windows):
  import std/[json, monotimes, os, sequtils, strutils, times]
  import unittest2
  import logos_core/testing/sanitizerenv
  when defined(linux):
    import logos_core/coredumps
    import logos_core/testing/corelimits
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import
    ../logos_daemon/[
      config, daemon_config_types, evkey, evstore, session, sessioninit, trust_types,
      trustfile,
    ]
  from logos_core/runtime/evidence import newEvidenceContext, accept, verifyEvidence
  from logos_core/authority/scopes import encode, sortSet
  from ../logos_daemon/supervise import heldLocks
  from logos_core/runtime/plumbing import MaxDiagnostics
  from logos_core/transport/io/sock import
    fdClose, sockAccept, sockBind, sockListen, sunPathMax, unixSocket
  from logos_sdk_common/iface/outcome import ErrorCode
  from ../logos_daemon/ctlwire import rcErrorReply, readFrame, writeFrame
  from ../logos_daemon/ctl_types import encode
  from logos_sdk_common/iface/accept import acceptContractSet
  from logos_core/durable import
    LockName, acquire, ensurePrivateDir, release, removeIfPresent, writeAtomic
  import
    ./support/
      [clibuild, daemonbuild, daemonproc, evfixture, procinfo, testbounds, nossl],
    logos_core/testing/[kittree, modulehostbuild, shortdir, signals, slowdown],
    logos_sdk_common/testing/[specdata, testdirs],
    logos_sdk/testing/kitbuild
  from logos_core/testing/childbuild import buildChild

  when defined(posix):
    import std/posix
    const StopSigName = "SIGTERM"
  elif defined(windows):
    import ../logos_daemon/winutil
    from std/osproc import execCmdEx
    const StopSigName = "CTRL_EVENT"

  const
    ReadyMs = 120_000 * Slow
      ## [IMPL] Only bounds a wait for what comes: the socket answering, an
      ## instance's state, the chatter line, an expected exit. With 20 s
      ## times Slow, starts on a host at load 100 outlasted it under refc
      ## and ASan (4b-8's closing check).
    StopDeadlineMs = 10_000 * Slow
      ## `runtime.stop_deadline_ms` and `shutdown_grace_ms` here: the defaults
      ## (10 s), scaled under a sanitizer, where a Module Host's stop on a
      ## loaded CI runner outlasted them (CI on b3af640: exit 3, "cleanup
      ## unresolved"). No case is about these deadlines.
    StopMs = 3 * StopDeadlineMs
      ## how long a case waits for logosd to exit: past both deadlines
    HostsGoneMs = 10_000 * Slow
    ChatterLine = "chatter: beacon_module initialized in process "
      ## `tests/kit/chatter_impl.nim`'s line, which ends with the writer's pid
    ChatterInstance = "chatter-1"
    ChatterHoldVar = "LCN_CHATTER_INIT_HOLD_FILE"
      ## `chatter_impl`'s init waits until this file exists
    ChatterShowEnvVar = "LCN_CHATTER_SHOW_ENV"
      ## [G442] names `chatter_impl` writes as `chatter: env <name>=<value>`
    ChatterEnvLine = "chatter: env "
    ChatterTraceVar = "LCN_CHATTER_SANITIZER_TRACE"
      ## [G442] set: one sanitizer stack trace from `chatter_impl`, the canary
    MeterInstance = "meter-1" ## a hosted provider `lcn_call` is granted
    LedgerInstance = "ledger-1" ## the confined ledger, `lcn_call`'s provider
    LedgerShells = 8 ## concurrent `logosctl call`s: `cli.workers`' default
    ledgerSkips = kitMm == "refc" or (defined(msan) and otherMm == "refc")
      ## [DECISIONS G277] a refc logosd refuses every route to a contract that
      ## marks a payload, as the ledger's `seal` does; [G342] a refc library is
      ## built without the sanitizer, and MemorySanitizer takes what it writes
      ## for uninitialized (I77)

  let
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    sensorLib = buildKitLibrary("sensor_impl.nim", "lgdsensor")
    hostExe = moduleHostProgram()
    chatterLib = buildKitLibrary("chatter_impl.nim", "lgdchatter")
    beaconRoot = @(
      acceptContractSet(readFile(fixtureDir / "beacon_module.cddl"))
      .expect("the beacon_module contract set").primary.root
    ) ## so `chatter-1` provides it: a hosted provider's endpoint is made in `run/ep`
    cliArt = cliArtifact()
    meterLib = buildKitLibrary("meter_impl.nim", "lgdmeter")
    meterRoot = @(
      acceptContractSet(mirror("IFC/3.9.1.module.cddl"))
      .expect("the meter_module contract set").primary.root
    )
    # [DECISIONS G342, G335] The thread-confined ledger built with the other
    # memory manager: refc beside this orc logosd, the node's own pairing.
    # Under refc it is not built, since its cases skip (`ledgerSkips`).
    ledgerLib =
      if ledgerSkips:
        ""
      else:
        buildKitLibrary(
          "ledger_lib.nim", "lgdledger", otherMm, exports = "ledger_module"
        )
    ledgerRoot = @(
      acceptContractSet(readFile(fixtureDir / "ledger_module.cddl"))
      .expect("the ledger_module contract set").primary.root
    )
    # [W3-S.3] Core's stopper kit (`logos_core/testing/kit`), hosted.
    stopperLib = buildKitLibraryIn(coreKitTree(), "stopper_impl.nim", "lgdstopper")
    stopperRoot = @(
      acceptContractSet(readFile(coreKitDir / "stopper_module.cddl"))
      .expect("the stopper_module contract set").primary.root
    )

  var cases = 0
  var children: seq[Child]

  proc digestOfFile(path: string): seq[byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    @(h.finish())

  type Case = object
    dir: string ## the case's directory: the session is `dir/s`
    s: Session

  proc newCase(): Case =
    inc cases
    result.dir =
      makeShortBase("lgd" & $cases, deepest = "/s/run/logosctl.sock", perCase = true)
    result.s = Session(dir: result.dir / "s")

  proc ctl(c: Case, args: varargs[string]): Ran =
    ## Text output; a child's stdout is a file, where JSON is the default (G89).
    runOnce(
      ctlExe,
      @["--session-dir", c.s.dir, "--text"] & @args,
      c.dir,
      timeoutMs = 120_000 * Slow,
    )

  proc ctlJson(c: Case, args: varargs[string]): (int, JsonNode) =
    let r = runOnce(
      ctlExe,
      @["--session-dir", c.s.dir, "--json"] & @args,
      c.dir,
      timeoutMs = 120_000 * Slow,
    )
    try:
      (r.code, parseJson(r.stdout))
    except CatchableError:
      checkpoint("not JSON: " & r.stdout & r.stderr)
      (r.code, newJNull())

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
    ## [E3] An operator provider realized by a Module Host.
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

  proc chatterPids(log: string): seq[int] =
    ## The pids `chatter_impl` reported, one per initialization, in log order.
    for line in log.splitLines:
      let at = line.find(ChatterLine)
      if at >= 0:
        try:
          result.add(parseInt(line[at + ChatterLine.len .. ^1].strip))
        except ValueError:
          discard

  proc hostsGone(ms = HostsGoneMs): bool =
    ## No Module Host of this build is left, polled for up to `ms`.
    let until = getMonoTime() + initDuration(milliseconds = ms)
    while hostPids().len > 0:
      if getMonoTime() >= until:
        return false
      sleep(20)
    true

  proc configFile(c: Case, dc: LcnDaemonConfig): string =
    result = c.dir / "config.cbor"
    writeFile(result, dc.encode.expect("an encoding"))

  proc initWith(c: Case, dc: LcnDaemonConfig, extra: varargs[string]): Ran =
    var dc = dc
    dc.withTestBounds() # [G951] every route's Hello; the authority's evaluations
    when Slow > 1:
      dc.runtime.stop_deadline_ms = Opt.some(uint32(StopDeadlineMs))
      dc.runtime.shutdown_grace_ms = Opt.some(uint32(StopDeadlineMs))
    c.ctl(@["init", "--config", "@" & c.configFile(dc)] & @extra)

  proc initDefault(c: Case): Ran =
    var dc = defaultDaemonConfig("assigned-by-init")
    dc.declarations = Opt.some(@[sensorDecl()])
    c.initWith(dc)

  proc initHosted(c: Case, start: bool, hostEnv: seq[string] = @[]): Ran =
    ## The default configuration with the hosted `chatter-1`, which the
    ## orchestrator starts when `start` is set; `hostEnv` adds to the host's
    ## environment allow-list.
    var dc = defaultDaemonConfig("assigned-by-init")
    dc.declarations = Opt.some(@[sensorDecl()])
    dc.runtime.module_host = Opt.some(hostExe)
    dc.runtime.module_host_env = Opt.some(@SanitizerEnv & hostEnv)
    dc.modules = Opt.some(@[chatterModule()])
    if start:
      var o = dc.orchestration.get(LcnDcOrchestration())
      o.start = Opt.some(@[ChatterInstance])
      dc.orchestration = Opt.some(o)
    c.initWith(dc)

  proc editConfig(c: Case, edit: proc(dc: var LcnDaemonConfig)) =
    var (dc, _) = readDaemonConfig(c.s).expect("the daemon-config")
    edit(dc)
    check writeAtomic(c.s.dir, DaemonConfigName, dc.encode.expect("bytes")).isOk

  proc start(c: Case, name = "logosd", env: openArray[(string, string)] = []): Child =
    result = spawnChild(dExe, ["--session-dir", c.s.dir], c.dir, name, env)
    children.add(result)

  proc socketOf(c: Case): string =
    c.s.socketPath()

  proc ready(c: Case, d: Child): bool =
    ## The socket answers `status`, or the daemon ended.
    let until = ReadyMs div 20
    for _ in 0 ..< until:
      if not d.alive:
        return false
      if entryExists(c.socketOf):
        if c.ctl("status").code == 0:
          return true
      sleep(20)
    false

  proc stopped(d: Child): int =
    result = stopChild(d, StopMs)
    if result != 0:
      checkpoint("logosd stderr:\n" & d.errText)

  proc lockFree(c: Case): bool =
    ## The session lock (an `flock`, `durable.acquire`) is free: probed with
    ## the same call, since `lockf` does not see an `flock`.
    var l = acquire(c.s.dir).valueOr:
      return false
    l.release()
    true

  proc expectReady(c: Case, d: Child) =
    if not c.ready(d):
      checkpoint("logosd stderr:\n" & d.errText)
      fail()

  proc state(c: Case, instance: string): string =
    ## The instance's state in `module ls`; empty when it is not listed.
    let (code, j) = c.ctlJson("module", "ls")
    if code != 0:
      return ""
    for m in j{"result", "modules"}.getElems:
      if m{"instance"}.getStr == instance:
        return m{"state"}.getStr

  proc reaches(c: Case, instance, want: string): bool =
    ## Whether the instance reaches state `want` within `ReadyMs`.
    let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
    var seen = c.state(instance)
    while seen != want and getMonoTime() < until:
      sleep(20)
      seen = c.state(instance)
    if seen != want:
      checkpoint(instance & " is " & seen & ", not " & want)
    seen == want

  proc startChatter(c: Case): Ran =
    c.ctl("module", "start", "beacon_module", "--instance", ChatterInstance)

  proc providerModule(
      instance, module, lib: string, root: seq[byte], hosted = true
  ): LcnAppModule =
    ## An operator provider realized from `lib` by a Module Host, or in
    ## logosd's own process when `hosted` is off (`direct_dynamic`).
    let artifact = LcnAppArtifact(id: module, local_path: lib, hash: digestOfFile(lib))
    LcnAppModule(
      instance: instance,
      module: module,
      primary_contract: Opt.some(SchemaCommitment(schema_root: root)),
      implementation:
        if hosted:
          LcnAppImplementation(
            kind: LcnAppImplementationKind.Process_hosted_dynamic,
            arm_Process_hosted_dynamic:
              LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
          )
        else:
          LcnAppImplementation(
            kind: LcnAppImplementationKind.Direct_dynamic,
            arm_Direct_dynamic:
              LcnAppImplementationARDirectDynamicMap(artifact: artifact),
          ),
    )

  proc initCli(
      c: Case,
      provider = providerModule(MeterInstance, "meter_module", meterLib, meterRoot),
  ): Ran =
    ## [DAEMON.md §7a] The default configuration with the operator module
    ## `provider` (by default the hosted `meter-1`; not started), an operator
    ## rule granting `lcn_call` all of its provider actions, its event
    ## included, the provider's own `publish-event`, and `cli.artifact`
    ## naming the library `support/clibuild` builds.
    var dc = defaultDaemonConfig("assigned-by-init")
    dc.runtime.module_host = Opt.some(hostExe)
    dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
    dc.modules = Opt.some(@[provider])
    let root = provider.primary_contract.get.schema_root
    var actions = @[
      LcnApAction(kind: LcnApActionKind.Discover),
      LcnApAction(kind: LcnApActionKind.Establish_route),
      LcnApAction(kind: LcnApActionKind.Renew_route),
      LcnApAction(kind: LcnApActionKind.Call),
      LcnApAction(kind: LcnApActionKind.Subscribe_event),
    ]
    sortSet(actions)
    dc.policy.arm_Capability_authority.rules = @[
      LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(
          subject: LcnApSubject(instances: Opt.some(@[CliInstance])),
          scopes: @[
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_provider_access,
              arm_lcn_Ap_provider_access: LcnApProviderAccess(
                contract: LcnApProviderAccessContractChoice(
                  kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                  arm_logos_Schema_commitment: SchemaCommitment(schema_root: root),
                ),
                actions: actions,
              ),
            )
          ],
        ),
      ),
      # [SPEC CA l.244-247] The provider's own `publish-event`: a delivery
      # needs it as well as the subscriber's `subscribe-event`.
      LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(
          subject: LcnApSubject(instances: Opt.some(@[provider.instance])),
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
      ),
    ]
    sortSet(dc.policy.arm_Capability_authority.rules)
    dc.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
    c.initWith(dc)

  func hexOf(bytes: openArray[byte]): string =
    for b in bytes:
      result.add(toHex(b, 2).toLowerAscii)

  proc startMeter(c: Case): Ran =
    c.ctl("module", "start", "meter_module", "--instance", MeterInstance)

  proc lcn(c: Case, args: varargs[string]): Ran =
    ## A CLI command with no output flag: stdout is a file, so JSON (G89).
    runOnce(
      ctlExe, @["--session-dir", c.s.dir] & @args, c.dir, timeoutMs = 120_000 * Slow
    )

  proc cliSocket(c: Case): string =
    c.s.dir / "run" / "lcn_call.sock"

  proc chatterLogged(d: Child, count: int): seq[int] =
    ## The chatter pids in `d`'s log once there are `count`, or what there is
    ## after `ReadyMs`.
    let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
    result = chatterPids(d.errText)
    while result.len < count and getMonoTime() < until:
      sleep(20)
      result = chatterPids(d.errText)

  proc ledgerCall(c: Case, args: varargs[string]): (int, JsonNode) =
    ## `logosctl call ledger_module …` with JSON output: its exit code and
    ## the response.
    let r = c.lcn(@["call", "ledger_module"] & @args)
    checkpoint r.stdout & r.stderr
    try:
      (r.code, parseJson(r.stdout){"result"})
    except CatchableError:
      (r.code, newJNull())

  proc settles(c: Case, instance: string): string =
    ## The instance's state once it is no longer `ready` or `stopping`, or
    ## what it is after `ReadyMs`.
    let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
    result = c.state(instance)
    while result in ["ready", "stopping"] and getMonoTime() < until:
      sleep(20)
      result = c.state(instance)

  proc ledgerCase(hosted: bool) =
    ## [DECISIONS G342, G335-G338] The ledger, a thread-confined refc kit
    ## module, realized by orc logosd in its own process or by a Module Host;
    ## `lcn_call` calls it.
    let c = newCase()
    check c.initCli(
      providerModule(LedgerInstance, "ledger_module", ledgerLib, ledgerRoot, hosted)
    ).code == 0
    let d = c.start()
    c.expectReady(d)
    check c.ctl("module", "start", "ledger_module", "--instance", LedgerInstance).code ==
      0
    check c.ctl("module", "wait", "ledger_module", "--instance", LedgerInstance).code ==
      0
    # Its GC'd state is kept in the instance, on its module thread.
    let (a, first) = c.ledgerCall("post", "key=k", "amount=5")
    check a == 0
    check first{"total"}.getBiggestInt == 5
    let thread = first{"thread"}.getBiggestInt
    check thread != 0
    # [IF l.1899-1905, l.1942-1947] Calls that arrive at once, on whatever
    # threads the host calls from, all run on that thread.
    var shells: seq[Child]
    for i in 0 ..< LedgerShells:
      shells.add(
        spawnChild(
          ctlExe,
          [
            "--session-dir", c.s.dir, "call", "ledger_module", "post", "key=k",
            "amount=1",
          ],
          c.dir,
          "post" & $i,
        )
      )
    for sh in shells:
      check waitExit(sh, 120_000 * Slow) == 0
      try:
        check parseJson(sh.outText){"result", "thread"}.getBiggestInt == thread
      except CatchableError:
        checkpoint("not JSON: " & sh.outText & sh.errText)
        fail()
    let (b, after) = c.ledgerCall("post", "key=k", "amount=0")
    check b == 0
    check after{"total"}.getBiggestInt == 5 + LedgerShells
    # [G338] An async handler, through the deferred surface; and a plain one
    # reading its caller.
    let (w, waited) = c.ledgerCall("wait", "channel=1", "millis=20", "value=7")
    check w == 0
    check waited{"value"}.getBiggestInt == 7
    check waited{"thread"}.getBiggestInt == thread
    check waited{"note"}.getStr == CliInstance
    let (p, probed) = c.ledgerCall("probe", "channel=1", "value=0")
    check p == 0
    check probed{"note"}.getStr == CliInstance
    check probed{"thread"}.getBiggestInt == thread
    # Stopped and started again: a new instance, with its own state.
    check c.ctl("module", "stop", "ledger_module", "--instance", LedgerInstance).code ==
      0
    check c.settles(LedgerInstance) in ["loaded", "unloaded"]
    check c.ctl("module", "start", "ledger_module", "--instance", LedgerInstance).code ==
      0
    check c.ctl("module", "wait", "ledger_module", "--instance", LedgerInstance).code ==
      0
    let (r, again) = c.ledgerCall("post", "key=k", "amount=2")
    check r == 0
    check again{"total"}.getBiggestInt == 2
    check d.stopped == 0
    check hostsGone()

  type HeldStop = object
    d: Child
    hold: string

  proc letGo(h: HeldStop) =
    try:
      writeFile(h.hold, "")
    except IOError:
      discard

  proc holdStop(c: Case, replyMs = 0, graceMs = 0): HeldStop =
    ## A logosd whose shutdown lasts until `letGo`: its `chatter-1`, realized in
    ## logosd's own process, does not come back from `_MODULE_init`. `replyMs`:
    ## how long each command waits for its answer. `graceMs`: another
    ## `runtime.shutdown_grace_ms`.
    result.hold = c.dir / "chatter-hold"
    var dc = defaultDaemonConfig("assigned-by-init")
    dc.modules = Opt.some(
      @[
        providerModule(
          ChatterInstance, "beacon_module", chatterLib, beaconRoot, hosted = false
        )
      ]
    )
    check c.initWith(dc).code == 0
    if graceMs > 0:
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.runtime.shutdown_grace_ms = Opt.some(uint32(graceMs))
      )
    if replyMs > 0:
      check c.ctl("trust", "development", "on").code == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.test_hooks =
            Opt.some(LcnDcTestHooks(ctl_command_delay_ms: Opt.some(uint32(replyMs))))
      )
    result.d = c.start(env = [(ChatterHoldVar, result.hold)])
    c.expectReady(result.d)
    children.add(
      spawnChild(
        ctlExe,
        [
          "--session-dir", c.s.dir, "--text", "module", "start", "beacon_module",
          "--instance", ChatterInstance,
        ],
        c.dir,
        "start",
      )
    )
    check result.d.chatterLogged(1) == @[int(result.d.pid)]

  proc endUnreaped(d: Child) =
    ## Ends `d` at once. On POSIX nobody has asked for its status yet, as with a
    ## parent that waits for `daemon stop` first.
    when defined(posix):
      discard signalPid(d.pid, SIGKILL)
    else:
      killChild(d)

  proc spawnStop(c: Case, options: varargs[string]): Child =
    result = spawnChild(
      ctlExe,
      @["--session-dir", c.s.dir, "--text"] & @options & @["daemon", "stop", "--wait"],
      c.dir,
      "stop",
    )
    children.add(result)

  when defined(posix):
    proc sawEndedEarly(c: Case, lockHolder, how: string): int =
      ## How often `processEnded` said that a process has ended which still held
      ## the session's lock, looked at without a pause until both are over.
      let go = c.dir / ("go-" & how & "-" & $children.len)
      let holder = spawnChild(lockHolder, [c.s.dir, how, go], c.dir, "holder")
      children.add(holder)
      let pid = int(holder.pid)
      let until = getMonoTime() + initDuration(milliseconds = StopMs)
      while not fileExists(go & ".ready") and getMonoTime() < until:
        sleep(5)
      check not processEnded(pid) and not c.lockFree
      writeFile(go, "")
      while getMonoTime() < until:
        let ended = processEnded(pid)
        if c.lockFree:
          # Nobody asks for its status before this, so it can only be a zombie.
          while not processEnded(pid) and getMonoTime() < until:
            sleep(1)
          check processEnded(pid)
          return
        if ended:
          inc result
      fail()

  proc socketGone(c: Case): bool =
    let until = getMonoTime() + initDuration(milliseconds = StopMs)
    while entryExists(c.socketOf):
      if getMonoTime() >= until:
        return false
      sleep(20)
    true

  template endCase() =
    ## Each suite's teardown.
    for ch in children:
      if ch.alive:
        discard stopChild(ch, StopMs)
    children = @[]
    killAll()
    # Every case leaves no Module Host behind; a stray one is ended so the
    # next case's count starts at zero.
    if not hostsGone():
      checkpoint("Module Hosts left: " & $hostPids())
      for pid in hostPids():
        discard signalPid(pid, SIGKILL)
      fail()
    # The case's directories, its children's output files with them: kept
    # if it failed (`shortdir`).
    endCaseBases(testStatusIMPL == TestStatus.FAILED)

  const StopperInstance = "stopper-1" ## the stopper kit's slot 1

  proc stopperPrep(
      holdMs = 0, deadlineMs = 10_000 * Slow, undo = true
  ): LcnDcPreparation =
    ## `stopper-1`'s `prepare`, holding `holdMs` (until cancelled), with
    ## `resume` as its undo when `undo` is set.
    LcnDcPreparation(
      instance: Opt.some(StopperInstance),
      `method`: "prepare",
      request:
        if holdMs > 0:
          Opt.some(encodeCbor(cborMap((cbor("hold_ms"), cbor(uint64(holdMs))))))
        else:
          Opt.none(seq[byte]),
      deadline_ms: uint32(deadlineMs),
      undo:
        if undo:
          Opt.some(
            LcnDcPreparationUndo(`method`: "resume", deadline_ms: uint32(10_000 * Slow))
          )
        else:
          Opt.none(LcnDcPreparationUndo),
    )

  proc initStopper(c: Case, prep: seq[LcnDcPreparation], graceMs = 0): Ran =
    ## [G568] The default configuration with the hosted `stopper-1` in
    ## `orchestration.start`, the preparations `prep`, and `prepare_grace_ms`
    ## when `graceMs` is given. The orchestrator's grants come from compose's
    ## S2; `stopper-1` gets `get_self`, which its init calls.
    var dc = defaultDaemonConfig("assigned-by-init")
    dc.runtime.module_host = Opt.some(hostExe)
    dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
    dc.modules = Opt.some(
      @[providerModule(StopperInstance, "stopper_module", stopperLib, stopperRoot)]
    )
    var o = dc.orchestration.get(LcnDcOrchestration())
    o.start = Opt.some(@[StopperInstance])
    o.preparations = Opt.some(prep)
    if graceMs > 0:
      o.prepare_grace_ms = Opt.some(uint32(graceMs))
    dc.orchestration = Opt.some(o)
    dc.policy.arm_Capability_authority.rules.add(
      LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(
          subject: LcnApSubject(instances: Opt.some(@[StopperInstance])),
          scopes: @[
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_runtime_control,
              arm_lcn_Ap_runtime_control: LcnApRuntimeControl(
                methods:
                  Opt.some(@[LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: "get_self")])
              ),
            )
          ],
        ),
      )
    )
    sortSet(dc.policy.arm_Capability_authority.rules)
    c.initWith(dc)

  proc logged(d: Child, line: string): bool =
    ## Whether `line` is in `d`'s log within `ReadyMs`.
    let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
    while line notin d.errText:
      if getMonoTime() >= until or not d.alive:
        return line in d.errText
      sleep(20)
    true

  proc inOrder(log: string, lines: openArray[string]): bool =
    ## Each of `lines` is in `log`, each after the one before.
    var at = 0
    for l in lines:
      let i = log.find(l, at)
      if i < 0:
        checkpoint("not found after offset " & $at & ": " & l)
        checkpoint("log:\n" & log)
        return false
      at = i + l.len
    true

  suite "daemon.logosd: logosd and logosctl as processes (DAEMON.md) [IMPL-DECISION G88] [IMPL-DECISION G89] [IMPL-DECISION G296]":
    teardown:
      endCase()

    test "init: the layout and its modes, a UUIDv4 Runtime id, trust revision 1 with its mark, the evidence key and its binding":
      let c = newCase()
      let r = c.initDefault()
      check r.code == 0
      for d in ["", "keys", "state", "state/store", "state/modules", "work"]:
        when defined(posix):
          var st: Stat
          check stat(cstring(c.s.dir / d), st) == 0
          check (int(st.st_mode) and 0o777) == 0o700
        elif defined(windows):
          check protectedSelfOnly(
            if d == "":
              c.s.dir
            else:
              c.s.dir / d
          )
      let (dc, _) = readDaemonConfig(c.s).expect("the daemon-config")
      let id = dc.runtime.runtime_instance_id
      check id.len == 36 and id[14] == '4' and id[19] in {'8', '9', 'a', 'b'}
      let t = readTrust(c.s).expect("the trust file")
      check t.file.revision == 1 and not t.file.development
      check readMark(c.s).expect("the mark").isSome
      let keys = listEvidenceKeys(c.s.keysDir).expect("keys")
      check keys.len == 1
      when defined(posix):
        var st: Stat
        check stat(cstring(keys[0].keyFile), st) == 0
        check (int(st.st_mode) and 0o777) == 0o600
        check st.st_size == 96
      elif defined(windows):
        check winCheckSelfOnlyFile(keys[0].keyFile).isOk
        check getFileSize(keys[0].keyFile) == 96
      let (code, j) = c.ctlJson("trust", "evidence-keys", "ls")
      check code == 0
      check j["result"]["keys"][0]["runtime_instance_id"].getStr == id
      check j["result"]["keys"][0]["public_key"].getStr.len == 96
      # [G89] stdout is not a terminal: JSON without --json.
      let plain = runOnce(ctlExe, @["--session-dir", c.s.dir, "trust", "show"], c.dir)
      check plain.code == 0
      check plain.stdout.startsWith(
        "{\"deployment\":\"production\",\"command\":\"trust show\""
      )

    test "[BCP-0021] [BCP-0022] [BCP-0023] [BCP-0024] [BCP-0088] start, status --json: production; the system instances ready; init's Runtime id; SIGTERM ends it cleanly":
      let c = newCase()
      check c.initDefault().code == 0
      let d = c.start()
      c.expectReady(d)
      let (code, j) = c.ctlJson("status")
      check code == 0
      check j["deployment"].getStr == "production"
      let (dc, _) = readDaemonConfig(c.s).expect("the daemon-config")
      check j["result"]["daemon"]["runtime_instance_id"].getStr ==
        dc.runtime.runtime_instance_id
      let (lc, ls) = c.ctlJson("module", "ls")
      check lc == 0
      var states: seq[(string, string)]
      for m in ls["result"]["modules"]:
        states.add((m{"instance"}.getStr, m["state"].getStr))
      for i in ["orchestrator", "authority", "logosctl"]:
        check (i, "ready") in states
      # [Rev R20] every instance names a Loader strategy; the Loader its own.
      proc strategy(i: string): string =
        let (sc, sj) = c.ctlJson("module", "summary", i)
        check sc == 0
        sj{"result", "selection", "implementation", "strategy"}.getStr

      for i in ["orchestrator", "authority", "logosctl"]:
        check strategy(i) == "direct_static"
      check strategy("logos_module_loader") == "implementation-specific"
      check "ready: runtime " & dc.runtime.runtime_instance_id in d.errText
      check d.stopped == 0
      check not entryExists(c.socketOf)
      check c.lockFree
      check c.ctl("status").code == 2

    test "[IMPL-DECISION G38] a value file is held to Logos deterministic CBOR when it is read, in either notation":
      let c = newCase()
      for (name, text) in [
        ("null.diag", "null"),
        ("undefined.diag", "undefined"),
        ("tag.diag", "1(2)"),
        ("null.cbor", "\xf6"),
        ("tag.cbor", "\xc1\x02"),
      ]:
        checkpoint name
        writeFile(c.dir / name, text)
        let r = c.ctl("init", "--config", "@" & (c.dir / name))
        check r.code != 0
        check "is not deterministic CBOR" in r.stdout & r.stderr

    test "daemon stop --wait: the daemon exits 0":
      let c = newCase()
      check c.initDefault().code == 0
      let d = c.start()
      c.expectReady(d)
      let r = c.ctl("daemon", "stop", "--wait")
      check r.code == 0
      check waitExit(d, StopMs) == 0

    test "[IMPL-DECISION G1398] daemon stop --wait lasts until logosd has given the session back: an offline command works at once after it":
      let c = newCase()
      var h = c.holdStop()
      defer:
        h.letGo()
      let stop = c.spawnStop()
      check c.socketGone()
      # logosd waits for module code and holds the session: so does the command.
      check waitExit(stop, 500) < 0
      let early = c.ctl("state", "list")
      check early.code == 1
      check SessionBusy in early.stdout & early.stderr
      let (_, answer) = c.ctlJson("state", "list")
      check answer{"code"}.getStr == "session-locked" # [G560]
      h.letGo()
      check waitExit(stop, StopMs) == 0
      check c.ctl("state", "list").code == 0

    test "[IMPL-DECISION G1398] daemon stop --wait whose time runs out: exit 2, the text names the logosd that has not ended, and --timeout bounds the reply and the wait together":
      let c = newCase()
      const
        TimeoutMs = 6_000 * Slow
        ReplyMs = 4_000 * Slow
      var h = c.holdStop(replyMs = ReplyMs)
      defer:
        h.letGo()
      let t0 = getMonoTime()
      let stop = c.spawnStop("--timeout", $TimeoutMs & "ms")
      # logosd answers `ReplyMs` after it was asked, and its socket goes with that. What
      # is left of the time then is what a shared bound leaves the wait. How long
      # `logosctl` takes to start does not count: 4 s of it on a slow machine.
      check c.socketGone()
      let answered = getMonoTime()
      # It did not give up before the reply: `ended` below is its own end.
      check waitExit(stop, 0) < 0
      let code = waitExit(stop, StopMs)
      let ended = getMonoTime()
      let took = (ended - t0).inMilliseconds
      let waited = (ended - answered).inMilliseconds
      let said = stop.outText & stop.errText
      checkpoint(
        said & " after " & $took & " ms, " & $waited & " of them after the reply"
      )
      check code == 2
      check "the daemon did not stop within " & $TimeoutMs & " ms" in said
      check "logosd has not ended (pid " & $h.d.pid & ")" in said
      check took >= TimeoutMs
      # `TimeoutMs - ReplyMs` when the reply's time counts, `TimeoutMs` when it does not.
      check waited < TimeoutMs - ReplyMs div 2
      # Nobody answers any more, so a second one does not go on waiting.
      let again = c.ctl("daemon", "stop", "--wait")
      check again.code == 2
      check "no daemon" in again.stdout & again.stderr

    when kitMm == "orc" and kitSanitizer.len == 0:
      test "[IMPL-DECISION G1398] daemon stop --wait without --timeout sees the end of a shutdown that takes all the time its configuration allows, here longer than 65 s":
        # In these builds only: the time is the same in every one.
        const GraceMs = 30_500
        let c = newCase()
        var h = c.holdStop(graceMs = GraceMs) # and never given back
        defer:
          h.letGo()
        let t0 = getMonoTime()
        let r = c.ctl("daemon", "stop", "--wait")
        let took = (getMonoTime() - t0).inMilliseconds
        checkpoint(r.stdout & r.stderr & " after " & $took & " ms")
        check r.code == 0
        check took >= 2 * GraceMs + DestroyExtraMs
        check waitExit(h.d, StopMs) == 3

    when defined(posix):
      test "[IMPL-DECISION G1398] a process has ended once its files are closed, the session's lock with them: thousands of open files, and a first thread that ends before the others":
        let c = newCase()
        check c.initDefault().code == 0
        let holder =
          buildChild("tests/support/lockholder.nim", "lockholder", "lockholder")
        for _ in 1 .. 5:
          check c.sawEndedEarly(holder, "all") == 0
        check c.sawEndedEarly(holder, "first") == 0

    test "[IMPL-DECISION G1398] daemon stop --wait ends when logosd ends without a word: its lock file and its socket stay, and nobody holds the session":
      let c = newCase()
      var h = c.holdStop()
      let stop = c.spawnStop()
      check c.socketGone()
      check waitExit(stop, 500) < 0
      h.d.endUnreaped()
      check waitExit(stop, StopMs) == 0
      check c.ctl("state", "list").code == 0

    when defined(posix):
      test "[IMPL-DECISION G1398] daemon stop --wait does not wait for the next logosd: the session's lock names another process":
        let c = newCase()
        var h = c.holdStop()
        defer:
          h.letGo()
        let stop = c.spawnStop()
        check c.socketGone()
        check waitExit(stop, 500) < 0
        # What the next logosd writes once it has the lock.
        writeFile(c.s.dir / LockName, $getCurrentProcessId() & " logosd\n")
        check waitExit(stop, StopMs) == 0
        check h.d.alive

      test "[IMPL-DECISION G1398] daemon stop --wait under a manager that starts logosd again at once":
        let c = newCase()
        check c.initDefault().code == 0
        let manager = spawnChild(
          "/bin/sh",
          ["-c", "\"$0\" \"$@\"; exec \"$0\" \"$@\"", dExe, "--session-dir", c.s.dir],
          c.dir,
          "manager",
        )
        children.add(manager)
        c.expectReady(manager)
        let first = holderOf(c.s)
        check first.isSome and first.get.pid != int(manager.pid)
        check c.ctl("daemon", "stop", "--wait").code == 0
        check not processLives(first.get.pid)
        c.expectReady(manager)
        check holderOf(c.s).get(Holder()).pid == int(manager.pid)
        check manager.stopped == 0

    test "[IMPL] kill -9, then a restart: the stale socket does not block, and module create --request-key returns the same instance":
      let c = newCase()
      check c.initDefault().code == 0
      var d = c.start()
      c.expectReady(d)
      let (c1, j1) =
        c.ctlJson("module", "create", "sensor_module", "--request-key", "lcli-k1")
      check c1 == 0
      killChild(d)
      check entryExists(c.socketOf)
      d = c.start("logosd2")
      c.expectReady(d)
      let (c2, j2) =
        c.ctlJson("module", "create", "sensor_module", "--request-key", "lcli-k1")
      check c2 == 0
      check j2["result"]["instance"] == j1["result"]["instance"]
      check j2["request_key"].getStr == "lcli-k1"
      check d.stopped == 0

    test "[BCP-0103] [BCP-0094] [BCP-0095] allow-all needs the switch; on, the banner shows in the log and in online and offline output; test_hooks needs it too":
      let c = newCase()
      check c.initDefault().code == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.policy = LcnDcPolicy(kind: LcnDcPolicyKind.Allow_all)
      )
      var d = c.start()
      check waitExit(d, ReadyMs) == 1
      check "development switch" in d.errText
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.policy = defaultDaemonConfig("x").policy
          dc.test_hooks =
            Opt.some(LcnDcTestHooks(ctl_command_delay_ms: Opt.some(1'u32)))
      )
      d = c.start("logosd2")
      check waitExit(d, ReadyMs) == 1
      check "test_hooks: needs the development switch" in d.errText
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.policy = LcnDcPolicy(kind: LcnDcPolicyKind.Allow_all)
          dc.test_hooks = Opt.none(LcnDcTestHooks)
      )
      check c.ctl("trust", "development", "on").code == 0
      d = c.start("logosd3")
      c.expectReady(d)
      check "NON-PRODUCTION" in d.errText
      let (code, j) = c.ctlJson("status")
      check code == 0
      check j["deployment"].getStr == "non-production"
      check "NON-PRODUCTION" in c.ctl("status").stdout
      let (oc, oj) = c.ctlJson("trust", "show")
      check oc == 0
      check oj["deployment"].getStr == "non-production"
      check "NON-PRODUCTION" in c.ctl("trust", "show").stdout
      check d.stopped == 0

    test "[BCP-0096] with the switch on under capability-authority, module stop logos_module_loader is still NOT_AUTHORISED (exit 4)":
      let c = newCase()
      check c.initDefault().code == 0
      check c.ctl("trust", "development", "on").code == 0
      let d = c.start()
      c.expectReady(d)
      let r = c.ctl("module", "stop", "logos_module_loader")
      check r.code == 4
      check "NOT_AUTHORISED" in r.stderr
      check d.stopped == 0

    test "[RUN-1113] [RUN-1114] module start --if-revision with a stale revision: the code and the current revision, exit 4, and --json carries the error arm":
      # [re-pin P4a] A typed error is a successful call whose response holds
      # the error arm; logosctl exits as for any Runtime Control refusal.
      let c = newCase()
      check c.initDefault().code == 0
      let d = c.start()
      c.expectReady(d)
      let (made, j) = c.ctlJson("module", "create", "sensor_module")
      check made == 0
      let instance = j["result"]["instance"].getStr
      let (listed, ls) = c.ctlJson("module", "ls", "--module", "sensor_module")
      check listed == 0
      # A revision above 2^53 is a JSON string (G89); a persistent engine's
      # revisions start at its epoch shifted left by 32.
      proc uintOf(n: JsonNode): uint64 =
        if n.kind == JString:
          parseBiggestUInt(n.getStr).uint64
        else:
          n.getBiggestInt.uint64

      let rev = uintOf(ls["result"]["modules"][0]["execution"]["revision"])
      let args = @[
        "module",
        "start",
        "sensor_module",
        "--instance",
        instance,
        "--if-revision",
        $(rev + 1),
      ]
      let r = c.ctl(args)
      check r.code == 4
      check ("stale-revision: current revision " & $rev) in r.stderr
      let (code, answer) = c.ctlJson(args)
      check code == 4
      check answer["result"]["error"]["code"].getStr == "stale-revision"
      check uintOf(answer["result"]["error"]["current_revision"]) == rev
      check c.state(instance) == "unloaded"
      check d.stopped == 0

    test "[PKG-0418] [PKG-0419] [PKG-0420] [PKG-0421] trust continuity across starts, with an anchor in the file":
      let c = newCase()
      check c.initDefault().code == 0
      proc put(revision: uint64, development: bool) =
        let anchor = LcnTrustAnchor(
          kid: @[byte 1], public_key: newSeq[byte](48), packages: @["logos.storage"]
        )
        check writeTrustFile(
          c.s,
          LcnPackageTrust(
            revision: revision,
            development: development,
            signing: LcnTrustSigning(anchors: @[anchor]),
          ),
        ).isOk

      proc startsWith(code: int): bool =
        let d = c.start()
        if code == 0:
          result = c.ready(d) and d.stopped == 0
        else:
          result = waitExit(d, ReadyMs) == code
        if not result:
          checkpoint(d.errText)

      put(3, false)
      check startsWith(0)
      check readMark(c.s).expect("a mark").get.revision == 3
      put(2, false)
      check startsWith(1)
      put(3, true) # same revision, other content
      check startsWith(1)
      put(3, false) # identical replay
      check startsWith(0)
      check removeIfPresent(c.s.stateDir / TrustMarkName).isOk
      check startsWith(1)
      check c.ctl("trust", "reestablish", "--revision", "3").code == 0
      check startsWith(0)

    test "[PKG-0418] [TXT-0463] [IMPL-DECISION G397] logosctl trust anchor and development: each change writes revision + 1, one added name included, and logosd starts with it; a change that changes nothing writes nothing and exits 0; a Tier 4b v1 session upgrades by its first change":
      let c = newCase()
      check c.initDefault().code == 0
      # A Tier 4b session: the v1 file and the mark of its bytes.
      let v1 = LcnTrustFile(revision: 1, development: false).encode.expect("v1")
      check writeAtomic(c.s.dir, TrustName, v1).isOk
      check writeMark(c.s, TrustFileState(file: floorTrust(), digest: @(blake3(v1)))).isOk
      let key = repeat("ab", 48)
      proc wrote(args: varargs[string]): JsonNode =
        let (code, j) = c.ctlJson(@["trust"] & @args)
        check code == 0
        if code != 0:
          checkpoint($j)
          return newJObject()
        j["result"]

      var r = wrote("anchor", "add", "--kid", "org", "--key", key, "logos.storage")
      check r{"revision"}.getInt == 2 and r{"changed"}.getBool
      check r{"kid"}.getStr == "6f7267"
      # A hex kid, the key in lcn-pkg keygen's line, a development anchor.
      writeFile(c.dir / "dev.pub", "public key: " & repeat("cd", 48) & "\n")
      r = wrote(
        "anchor",
        "add",
        "--kid",
        "hex:6465",
        "--key",
        "@" & c.dir / "dev.pub",
        "--development",
        "logos.example",
      )
      check r{"revision"}.getInt == 3
      # One added name is a new revision (PM l.420).
      r = wrote("anchor", "add-names", "--kid", "org", "logos.wallet")
      check r{"revision"}.getInt == 4 and r{"changed"}.getBool
      # A change that adds or sets what is already so writes nothing.
      let before = digestOfFile(c.s.trustPath)
      for args in [
        @["anchor", "add-names", "--kid", "org", "logos.wallet"],
        @[
          "anchor", "add", "--kid", "org", "--key", key, "logos.storage", "logos.wallet"
        ],
        @["development", "off"],
      ]:
        checkpoint(args.join(" "))
        r = wrote(args)
        check r{"revision"}.getInt == 4 and not r{"changed"}.getBool
      check digestOfFile(c.s.trustPath) == before
      check "unchanged at trust revision 4: nothing was written" in
        c.ctl("trust", "development", "off").stdout
      # The anchors the file marks development, changed or not.
      check wrote("development", "off"){"development_anchors"}.getInt == 1
      let on = c.ctl("trust", "development", "on")
      check on.code == 0
      check "trust revision 5: development switch on, 1 development anchor enters force" in
        on.stdout
      let again = c.ctl("trust", "development", "on")
      check again.code == 0 and "unchanged at trust revision 5" in again.stdout
      let written = readFile(c.s.trustPath)
      check decodeCbor(written.toOpenArrayByte(0, written.high)).get
        .lookup("format").get.getText == Opt.some(TrustFormat)
      # logosd starts with it, without re-establishment: the mark moves to 5.
      let d = c.start()
      c.expectReady(d)
      check readMark(c.s).expect("the mark").get.revision == 5
      check d.stopped == 0
      let shown = c.ctl("trust", "show")
      check shown.code == 0
      check "NON-PRODUCTION" in shown.stdout
      check "accepted (the revision in use)" in shown.stdout
      check "2 (2 in force)" in shown.stdout
      check "\"logos.storage\" \"logos.wallet\"" in shown.stdout
      let (sc, sj) = c.ctlJson("trust", "show")
      check sc == 0
      check sj["deployment"].getStr == "non-production"
      let anchors = sj["result"]["signing"]["anchors"]
      check anchors.len == 2
      check anchors[0]["kid"].getStr == "6465" and anchors[0]["kid_text"].getStr == "de"
      check anchors[0]["development"].getBool and anchors[0]["in_force"].getBool
      check anchors[1]["kid_text"].getStr == "org"
      check anchors[1]["packages"] == %["logos.storage", "logos.wallet"]
      check anchors[1]["public_key"].getStr == key
      check sj["result"]["provenance"] == newJObject()
      check not sj["result"].hasKey("refusal")
      # Off again: the development anchor leaves force.
      check "1 development anchor leaves force" in
        c.ctl("trust", "development", "off").stdout

    test "[PKG-0435] [PKG-0169] [IMPL-DECISION G398] [IMPL-DECISION G397] logosctl trust refusals exit 1 and write nothing; on a file logosd refuses, trust show prints the reason, every writer says to correct the file and trust reestablish writes no mark":
      let c = newCase()
      check c.initDefault().code == 0
      let key = repeat("ab", 48)
      check c.ctl(
        "trust", "anchor", "add", "--kid", "org", "--key", key, "logos.storage"
      ).code == 0
      let (_, keys) = c.ctlJson("trust", "evidence-keys", "ls")
      let evidence = keys["result"]["keys"][0]["public_key"].getStr
      let before = digestOfFile(c.s.trustPath)
      for (args, says) in [
        (
          @["anchor", "add", "--kid", "org", "--key", repeat("cd", 48), "logos.storage"],
          "is already an anchor",
        ),
        (
          @["anchor", "add", "--kid", "new", "--key", repeat("ab", 47), "x"],
          "96 hex digits",
        ),
        (
          @["anchor", "add", "--kid", "new", "--key", evidence, "x"],
          "is a call-evidence key of this session",
        ),
        (
          @["anchor", "add", "--kid", "new", "--key", key, repeat("n", 129)],
          "1 to 128 bytes",
        ),
        (@["anchor", "add", "--kid", "hex:6", "--key", key, "x"], "--kid hex:"),
        (@["anchor", "add", "--kid", "new", "--key", key], "needs at least one NAME"),
        (@["anchor", "add-names", "--kid", "dev", "x"], "no anchor has kid"),
        (
          @["anchor", "remove-names", "--kid", "org", "logos.storage"],
          "trust anchor remove withdraws the anchor",
        ),
        # A withdrawal of what is not there is refused.
        (@["anchor", "remove", "--kid", "none"], "no anchor has kid 6e6f6e65"),
        (
          @["anchor", "remove-names", "--kid", "org", "logos.chat"],
          "kid 6f7267 authorizes no package named \"logos.chat\"; no name was removed",
        ),
      ]:
        checkpoint(args.join(" "))
        let r = c.ctl(@["trust"] & args)
        check r.code == 1 and says in r.stderr
      check "trust anchor add adds one" notin
        c.ctl("trust", "anchor", "remove", "--kid", "none").stderr
      check digestOfFile(c.s.trustPath) == before
      # A provenance profile selected by hand, at the next revision.
      var f = readTrust(c.s).expect("the file").file
      f.revision = 3
      f.provenance.selected = Opt.some("logos.package-provenance.slsa-v1.2")
      check writeTrustFile(c.s, f).isOk
      let selected = digestOfFile(c.s.trustPath)
      let shown = c.ctl("trust", "show")
      check shown.code == 0
      check "selects \"logos.package-provenance.slsa-v1.2\"" in shown.stdout
      check "supports no provenance profile" in shown.stdout
      # The rules refuse the file before continuity, so continuity is not reached.
      check "not reached: a start refuses the file before continuity" in shown.stdout
      check "accepted at the next start" notin shown.stdout
      let (sc, sj) = c.ctlJson("trust", "show")
      check sc == 0
      check "supports no provenance profile" in sj["result"]["refusal"].getStr
      check not sj["result"].hasKey("refused")
      check sj["result"]["continuity"].getStr.startsWith("not reached")
      check sj["result"]["provenance"]["selected"].getStr ==
        "logos.package-provenance.slsa-v1.2"
      for args in [
        @["development", "on"],
        @["development", "off"],
        @["anchor", "add-names", "--kid", "org", "logos.chat"],
      ]:
        checkpoint(args.join(" "))
        let r = c.ctl(@["trust"] & args)
        check r.code == 1
        check "supports no provenance profile" in r.stderr
        check "correct trust.cbor by hand" in r.stderr
      check digestOfFile(c.s.trustPath) == selected
      let mark = readMark(c.s).expect("the mark").get
      let re = c.ctl("trust", "reestablish", "--revision", "3")
      check re.code == 1 and "no mark was written" in re.stderr
      check readMark(c.s).expect("the mark").get == mark
      # logosd refuses it too, naming the profile, and the mark stays.
      let d = c.start()
      check waitExit(d, ReadyMs) == 1
      check "supports no provenance profile" in d.errText
      check readMark(c.s).expect("the mark").get == mark

    test "[IMPL-DECISION G397] trust show gives a kid's text only when --kid would read it back as that kid: a kid whose text begins hex: is shown in hex only":
      let c = newCase()
      check c.initDefault().code == 0
      let key = repeat("ab", 48)
      # The kid is the six bytes of the text "hex:ab", given in hex.
      check c.ctl(
        "trust", "anchor", "add", "--kid", "hex:6865783a6162", "--key", key,
        "logos.chat",
      ).code == 0
      check c.ctl(
        "trust", "anchor", "add", "--kid", "org", "--key", key, "logos.storage"
      ).code == 0
      let (sc, sj) = c.ctlJson("trust", "show")
      check sc == 0
      let anchors = sj["result"]["signing"]["anchors"]
      check anchors.len == 2
      check anchors[0]["kid"].getStr == "6865783a6162"
      check not anchors[0].hasKey("kid_text")
      check anchors[1]["kid_text"].getStr == "org"
      check "hex:ab" notin c.ctl("trust", "show").stdout
      # Its text passed back to --kid names another kid, the one byte 0xab.
      let r = c.ctl("trust", "anchor", "remove", "--kid", "hex:ab")
      check r.code == 1 and "no anchor has kid ab" in r.stderr

    test "[IMPL-DECISION G192] a session whose state store was lost does not start again under its Runtime id (exit 1; RUNTIME l.2557-2559)":
      let c = newCase()
      check c.initDefault().code == 0
      let d = c.start()
      c.expectReady(d)
      check d.stopped == 0
      # The whole of state/ lost: the trust mark re-established, the store not.
      removeDir(c.s.stateDir)
      check ensurePrivateDir(c.s.stateDir).isOk
      check c.ctl("trust", "reestablish", "--revision", "1").code == 0
      let again = c.start()
      check waitExit(again, ReadyMs) == 1
      check "the Runtime state store is missing" in again.errText
      check "logosctl init" in again.errText
      check not fileExists(c.s.storeDir / "runtime-state.cbor")

    test "[IMPL] logosctl's own output escapes DEL, the C1 controls and, in text, the C0 controls, results and failures, as lcn_call's does; the JSON still reads back to the same text":
      # DEL, CSI "2J" (U+009B, erase the screen), U+0080, U+009F, ESC "[2J" and a newline,
      # planted in a policy source that `daemon config get` prints through `emit`, as every
      # command's result is. `init` refuses such a source, so it is written into the stored
      # daemon-config.
      const Planted = "src\x7F\xC2\x9B2J\xC2\x80\xC2\x9F\x1B[2J\nend"
      const Head = "src\\u007f\\u009b2J\\u0080\\u009f"
        # DEL and C1 as every line writes them
      const InDiag = "src\x7F\xC2\x9B2J\xC2\x80\xC2\x9F\\u001b[2J\\nend"
        # the diag notation's text, which escapes C0 itself, read back from the JSON
      func rawControls(s: string): bool =
        ## DEL, a C1 control, or a C0 control other than the newline.
        for i, ch in s:
          if ch == '\x7F' or (ch < ' ' and ch != '\n') or
              (ch == '\xC2' and i < s.high and s[i + 1] in {'\x80' .. '\x9F'}):
            return true
      let c = newCase()
      check c.initDefault().code == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.policy.arm_Capability_authority.source = Planted
      )
      let j = runOnce(
        ctlExe,
        @["--session-dir", c.s.dir, "--json", "daemon", "config", "get"],
        c.dir,
        timeoutMs = 120_000 * Slow,
      )
      check j.code == 0
      check not rawControls(j.stdout)
      for e in ["\\u007f", "\\u009b", "\\u0080", "\\u009f"]:
        check e in j.stdout
      let diag =
        try:
          parseJson(j.stdout){"result", "config", "diag"}.getStr
        except CatchableError:
          ""
      check InDiag in diag
      let t = c.ctl("daemon", "config", "get")
      check t.code == 0
      check not rawControls(t.stdout)
      check Head & "\\u001b[2J\\nend" in t.stdout
      # A failure line goes through `emitFail`: a session directory named with the same
      # characters, which does not exist, is named in the message.
      let missing = c.dir / Planted
      let fj = runOnce(
        ctlExe,
        @["--session-dir", missing, "--json", "daemon", "config", "get"],
        c.dir,
        timeoutMs = 120_000 * Slow,
      )
      check fj.code != 0
      check not rawControls(fj.stdout)
      check Head in fj.stdout
      let message =
        try:
          parseJson(fj.stdout){"message"}.getStr
        except CatchableError:
          ""
      check Planted in message
      let ft = runOnce(
        ctlExe,
        @["--session-dir", missing, "--text", "daemon", "config", "get"],
        c.dir,
        timeoutMs = 120_000 * Slow,
      )
      check ft.code != 0
      # logosctl's own message (the path is the person's argument) keeps its newline.
      check not rawControls(ft.stderr)
      check Head & "\\u001b[2J\nend" in ft.stderr

    test "[IMPL] a Runtime Control error's message keeps no newline of its own in a text failure line, from the reply and through the launcher; the JSON keeps the text":
      when defined(posix):
        # A stand-in logosd: its socket answers every request with a Runtime Control
        # error whose message holds a newline and a forged logosctl line.
        const Planted = "bad\nlogosctl: forged\x1B[2J"
        const Line = "logosctl: MODULE_ERROR: bad\\u000alogosctl: forged\\u001b[2J"
        let c = newCase()
        check c.initDefault().code == 0
        let path = c.socketOf
        createDir(parentDir(path))
        let lfd = unixSocket()
        check lfd >= 0
        check sockBind(lfd, cstring(path)) == 0
        check sockListen(lfd, 4) == 0
        defer:
          discard fdClose(lfd)
        let reply = rcErrorReply(
          false, uint8(ord(ecModule)), Opt.some(Planted), Opt.none(seq[byte])
        ).encode.get

        proc answered(name: string, args: openArray[string]): (int, string, string) =
          ## logosctl's exit code, stdout and stderr, every request answered with `reply`.
          let child =
            spawnChild(ctlExe, @["--session-dir", c.s.dir] & @args, c.dir, name)
          let until = getMonoTime() + initDuration(milliseconds = 120_000 * Slow)
          var code = -1
          while code == -1 and getMonoTime() < until:
            let fd = sockAccept(lfd)
            if fd >= 0:
              while readFrame(fd, 1_000).isOk and writeFrame(fd, reply, 1_000).isOk:
                discard
              discard fdClose(fd)
            else:
              code = child.waitExit(0)
              if code == -1:
                sleep(5)
          if code == -1:
            child.killChild()
          (code, child.outText, child.errText)

        # From the reply: `outcomeOf`.
        let (rc, _, rcErr) = answered("ctl-rc", ["--text", "host-stats"])
        check rc == 4
        check Line in rcErr
        check "\nlogosctl: forged" notin rcErr
        check '\x1B' notin rcErr
        let (jc, jOut, _) = answered("ctl-rc-json", ["--json", "host-stats"])
        check jc == 4
        let message =
          try:
            parseJson(jOut){"message"}.getStr
          except CatchableError:
            ""
        check message == Planted
        # Through the launcher: `call` asks the socket for lcn_call's record first.
        let (lc, _, lErr) =
          answered("ctl-launch", ["--text", "call", "sensor_module", "read"])
        check lc == 4
        check Line in lErr
        check "\nlogosctl: forged" notin lErr
      else:
        skip()

    test "offline writers are refused while logosd runs (exit 1); read-only offline commands work":
      let c = newCase()
      check c.initDefault().code == 0
      let d = c.start()
      c.expectReady(d)
      let w = c.ctl("trust", "development", "on")
      check w.code == 1
      let held = "another logosd or an offline logosctl command holds this session"
      check held in w.stderr
      check c.ctl("trust", "show").code == 0
      check c.ctl("daemon", "config", "get").code == 0
      check c.ctl("trust", "evidence-keys", "ls").code == 0
      check d.stopped == 0

    test "[BCP-0092] 8 concurrent shells, module create with distinct keys: 8 instances; retire says the state is kept":
      let c = newCase()
      check c.initDefault().code == 0
      let d = c.start()
      c.expectReady(d)
      var shells: seq[Child]
      for i in 0 ..< 8:
        shells.add(
          spawnChild(
            ctlExe,
            ["--session-dir", c.s.dir, "module", "create", "sensor_module"],
            c.dir,
            "sh" & $i,
          )
        )
      for sh in shells:
        check waitExit(sh, 120_000 * Slow) == 0
      let (code, j) = c.ctlJson("module", "ls", "--module", "sensor_module")
      check code == 0
      check j["result"]["modules"].len == 8
      let one = j["result"]["modules"][0]["instance"].getStr
      let r = c.ctl("module", "retire", one)
      check r.code == 0
      check "retired; its state directory is kept" in r.stdout
      check d.stopped == 0

    test "a socket path longer than sun_path: exit 1 naming ctl.socket_dir; a ctl.socket_dir with group access: exit 1":
      let c = newCase()
      check c.initDefault().code == 0
      let long = c.dir / repeat("d", 120)
      when defined(posix):
        createDir(long)
        discard chmod(cstring(long), 0o700)
      elif defined(windows):
        doAssert ensurePrivateDir(long).isOk
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.ctl = Opt.some(LcnDcCtl(socket_dir: Opt.some(long)))
      )
      var d = c.start()
      check waitExit(d, ReadyMs) == 1
      check "ctl.socket_dir" in d.errText
      let open = c.dir / "open"
      when defined(posix):
        createDir(open)
        discard chmod(cstring(open), 0o750)
      elif defined(windows):
        # As 0750: another group may read it (S-1-5-32-545 is BUILTIN\Users).
        doAssert ensurePrivateDir(open).isOk
        let (output, rc) =
          execCmdEx("icacls " & quoteShell(open) & " /grant *S-1-5-32-545:(RX)")
        doAssert rc == 0, output
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.ctl = Opt.some(LcnDcCtl(socket_dir: Opt.some(open)))
      )
      d = c.start("logosd2")
      check waitExit(d, ReadyMs) == 1
      check "ctl.socket_dir" in d.errText

    when defined(windows):
      test "a directory above the control socket that others may change: the start is refused (1), as logosctl refuses the socket (DAEMON.md §2)":
        let base = newCase().dir / "shared"
        doAssert ensurePrivateDir(base).isOk
        let c = Case(dir: base, s: Session(dir: base / "s"))
        check c.initDefault().code == 0
        # What a second drive's root gives everyone who is signed in.
        let (output, rc) =
          execCmdEx("icacls " & quoteShell(base) & " /grant *S-1-5-11:(OI)(CI)M")
        doAssert rc == 0, output
        let d = c.start()
        check waitExit(d, ReadyMs) == 1
        checkpoint d.errText
        check "writable by others" in d.errText

    test "[IMPL-DECISION G58] a session directory that leaves an endpoint no room in sun_path: the start fails (2) naming the endpoint path":
      # [G58 amended 2026-11-21] An endpoint's socket name is shortened down to
      # `logos_.sock`, so only an endpoint directory that leaves no room for
      # `<8 hex>/logos_.sock` is refused: by the Runtime as it opens with local
      # transport (a Module Host here). The logosctl and lcn_call sockets
      # (`run/*.sock`) still fit.
      inc cases
      let dir =
        makeShortBase("lgd" & $cases, deepest = "/" & repeat("s", 90), perCase = true)
      let length = int(sunPathMax()) - 20 # `<session>/run/lcn_call.sock` fits
      let c = Case(dir: dir, s: Session(dir: dir / repeat("s", length - dir.len - 1)))
      check c.s.dir.len == length
      check c.initHosted(start = false).code == 0
      let d = c.start()
      check waitExit(d, ReadyMs) == 2
      checkpoint d.errText
      check (c.s.dir / "run" / "ep" / "00000000" / "logos_.sock") &
        " does not fit sun_path" in d.errText
      check "the base leaves no room for an endpoint" in d.errText

    test "[G302] a Loader loss (test_hooks.loader_failure_after_ms, the switch on): logosd logs the termination and exits 4":
      let c = newCase()
      check c.initDefault().code == 0
      check c.ctl("trust", "development", "on").code == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.test_hooks = Opt.some(
            LcnDcTestHooks(loader_failure_after_ms: Opt.some(uint32(500 * Slow)))
          )
      )
      let d = c.start()
      check waitExit(d, ReadyMs + StopMs) == 4
      let log = d.errText
      check "the Module Loader failed; termination required" in log
      check "exiting with 4" in log
      # [I95 amended 2026-11-16] Drained before the exit: the Runtime's line,
      # the Loader's own words quoted and attributed (BCP l.558).
      check (
        "info: runtime: the Module Loader has failed: reported-by-module: " &
        "\"a failure injected by the test\" (text from logos_module_loader)"
      ) in log
      check c.lockFree

    test "[IMPL] [I95 amended 2026-11-16] the Runtime's diagnostics in logosd's log: text it did not write one line and attributed, and a wrap of its ring counted in one line (DAEMON.md §12; BCP l.558)":
      # test_hooks.diagnostics records count lines once the start's own
      # diagnostics are logged, before the drain's thread first reads: past the
      # ring's size, its next read finds the oldest dropped.
      let c = newCase()
      check c.initDefault().code == 0
      check c.ctl("trust", "development", "on").code == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.test_hooks = Opt.some(
            LcnDcTestHooks(
              diagnostics: Opt.some(
                LcnDcTestDiagnostics(
                  text: "injected\nlogosd[1]: error: a forged line",
                  count: uint32(MaxDiagnostics + 5),
                )
              )
            )
          )
      )
      let d = c.start()
      c.expectReady(d)
      let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while "diagnostics dropped" notin d.errText and getMonoTime() < until:
        sleep(50)
      check d.stopped == 0
      let lines = d.errText.splitLines
      let injected = lines.filterIt(
        (
          "info: runtime: a diagnostic injected by the test: " &
          "\"injected logosd[1]: error: a forged line\" (text from test_hooks)"
        ) in it
      )
      checkpoint($injected.len & " injected lines logged")
      check injected.len == MaxDiagnostics
      check lines.allIt(not it.startsWith("logosd[1]:"))
      let dropped =
        lines.filterIt("warn: runtime: " in it and "diagnostics dropped" in it)
      check dropped.len == 1
      if dropped.len == 1:
        let n = dropped[0].split("warn: runtime: ")[1].split(' ')[0]
        checkpoint(dropped[0])
        check parseInt(n) >= 5

    test "a key whose binding names another Runtime id: start exits 1":
      let c = newCase()
      check c.initDefault().code == 0
      let keys = listEvidenceKeys(c.s.keysDir).expect("keys")
      var (dc, _) = readDaemonConfig(c.s).expect("the daemon-config")
      var b = keys[0].binding
      b.runtime_instance_id = "00000000-0000-4000-8000-000000000000"
      check writeAtomic(c.s.keysDir, bindingFileName(b.kid), b.encode.expect("bytes")).isOk
      dc.call_audit = Opt.some(
        LcnDcCallAudit(
          evidence:
            Opt.some(LcnAppEvidenceKey(kid: b.kid, secret_key_file: keys[0].keyFile))
        )
      )
      check writeAtomic(c.s.dir, DaemonConfigName, dc.encode.expect("bytes")).isOk
      let d = c.start()
      check waitExit(d, ReadyMs) == 1
      check "belongs to Runtime 00000000-0000-4000-8000-000000000000" in d.errText

    test "[IMPL-DECISION G146] a hosted operator module in orchestration.start: ready, its stderr in logosd's log unfiltered; logosd's stop ends its host":
      let c = newCase()
      check c.initHosted(start = true).code == 0
      let d = c.start()
      c.expectReady(d)
      check c.reaches(ChatterInstance, "ready")
      let pids = d.chatterLogged(1)
      check pids.len == 1
      if pids.len == 1:
        check pids[0] != int(d.pid)
        check pids[0] in hostPids()
      check d.stopped == 0
      check hostsGone()
      check heldLocks(c.s.workDir).len == 0
      check c.lockFree

    when defined(linux):
      test "[IMPL] [IMPL-DECISION G795] runtime.allow_core_dumps, from outside: off, logosd and its Module Host have core limit 1 and no memory in a dump, and say nothing; on, they have what they inherited and warn":
        let inherited = inheritedSettings()
        let c = newCase()
        check c.initHosted(start = true).code == 0
        for allowed in [false, true]:
          if allowed:
            c.editConfig(
              proc(dc: var LcnDaemonConfig) =
                dc.runtime.allow_core_dumps = Opt.some(true)
            )
          let d = c.start("logosd-" & $allowed)
          c.expectReady(d)
          check c.reaches(ChatterInstance, "ready")
          let pids = d.chatterLogged(1)
          check pids.len == 1
          for pid in @[int(d.pid)] & pids:
            if allowed:
              check coreSettings(pid).restored(inherited)
            else:
              check coreSettings(pid) == inherited.offUnder
          check d.stopped == 0
          check hostsGone()
          let log = d.errText
          let said = [
            "logosd[" & $d.pid & "]: warn: " & CoreDumpsAllowed,
            "logos-module-host: " & CoreDumpsAllowed,
          ]
          for line in said:
            check log.count(line) == (if allowed: 1 else: 0)

      test "[IMPL] [IMPL-DECISION G795] logosd's two steps: before it reads the configuration, the soft limit and the filter off and the hard limit as inherited; the second step before the evidence key is read":
        let inherited = inheritedSettings()
        # It ends at its first line of output, which a full pipe holds back.
        var held = startChild(dExe, ["--log-level=bogus"], stuck = true)
        check held.pid.becomes(inherited.heldUnder) == inherited.heldUnder
        check held.finish()[1] == 1
        # A key that cannot be used, with the switch on: the warning came first.
        let c = newCase()
        check c.initDefault().code == 0
        c.editConfig(
          proc(dc: var LcnDaemonConfig) =
            dc.runtime.allow_core_dumps = Opt.some(true)
            dc.call_audit = Opt.some(
              LcnDcCallAudit(
                evidence: Opt.some(
                  LcnAppEvidenceKey(
                    kid: @[1'u8, 2], secret_key_file: c.s.keysDir / "missing.key"
                  )
                )
              )
            )
        )
        let d = c.start()
        check waitExit(d, ReadyMs) == 1
        let log = d.errText
        let warned = log.find(CoreDumpsAllowed)
        let refused = log.find("error: ")
        check warned >= 0 and warned < refused

      test "[IMPL] [IMPL-DECISION G795] logosctl and logos_keyholder have no switch: off before their first output, with the argument too":
        let inherited = inheritedSettings()
        for (exe, args) in [
          (ctlExe, @["--session-dir", "/nonexistent", "status"]),
          (keyholderProgram(), newSeq[string]()),
          (keyholderProgram(), @[AllowCoreDumpsFlag]),
        ]:
          checkpoint(exe & " " & args.join(" "))
          var child = startChild(exe, args, stuck = true)
          check child.pid.becomes(inherited.offUnder) == inherited.offUnder
          let (text, code) = child.finish()
          check code in [1, 2]
          check CoreDumpsAllowed notin text

    test "[IMPL-DECISION G442] a daemon's Module Host gets the five sanitizer variables with logosd's values; under a sanitizer, its stack trace lands in the check's report directory (the canary)":
      let want = deliverySettings()
      let c = newCase()
      let ran =
        c.initHosted(start = true, hostEnv = @[ChatterShowEnvVar, ChatterTraceVar])
      check ran.code == 0
      let d = c.start(
        env = [(ChatterShowEnvVar, SanitizerEnv.join(",")), (ChatterTraceVar, "1")]
      )
      c.expectReady(d)
      check c.reaches(ChatterInstance, "ready")
      let pids = d.chatterLogged(1)
      check pids.len == 1
      let shown = want.mapIt(ChatterEnvLine & it[0] & "=" & it[1])
      let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while not shown.allIt(it in d.errText) and getMonoTime() < until:
        sleep(20)
      let log = d.errText
      for line in shown:
        check line in log
      check d.stopped == 0
      # Its host ended: nothing more can land in its file.
      check hostsGone()
      when Sanitized:
        let reports = reportsDir()
        if reports.len == 0:
          checkpoint(
            "no log_path here: this suite was not run by tools/sanitizer/reports.sh"
          )
        elif pids.len == 1:
          check takeCanary(reports, pids[0]) == coMoved

    test "[RUN-0998] [RUN-0925] [RUN-1000] [IMPL-DECISION I96] a hosted operator module replaced by state_transfers move: the next start retires it and gives its directory to the replacement, which the orchestrator starts":
      let c = newCase()
      var dc = defaultDaemonConfig("assigned-by-init")
      dc.runtime.module_host = Opt.some(hostExe)
      dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
      var old = chatterModule()
      old.state_assignment = Opt.some("chatter-1-state")
      dc.modules = Opt.some(@[old])
      dc.orchestration =
        Opt.some(LcnDcOrchestration(start: Opt.some(@[ChatterInstance])))
      check c.initWith(dc).code == 0
      var d = c.start()
      c.expectReady(d)
      check c.reaches(ChatterInstance, "ready")
      check d.stopped == 0
      check hostsGone()
      let fromDir = c.s.modulesDir / "chatter-1-state"
      let toDir = c.s.modulesDir / "chatter-2-state"
      check dirExists(fromDir)
      writeFile(fromDir / "data", "chatter-1's state")
      # The operator's edit, offline: the replacement instead of the old one.
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var m = chatterModule()
          m.instance = "chatter-2"
          m.state_assignment = Opt.some("chatter-2-state")
          dc.modules = Opt.some(@[m])
          dc.orchestration =
            Opt.some(LcnDcOrchestration(start: Opt.some(@["chatter-2"])))
          dc.state_transfers = Opt.some(
            @[
              LcnAppStateTransfer(
                `from`: ChatterInstance,
                to: "chatter-2",
                mode: LcnAppStateTransferModeChoice(
                  kind: LcnAppStateTransferModeChoiceKind.Move
                ),
              )
            ]
          )
      )
      check c.ctl("daemon", "config", "check").code == 0
      d = c.start("logosd2")
      c.expectReady(d)
      check c.reaches("chatter-2", "ready")
      check c.state(ChatterInstance) == ""
      check not dirExists(fromDir)
      check readFile(toDir / "data") == "chatter-1's state"
      # [I95 amended 2026-11-16] The transfer's diagnostic, drained at start.
      check (
        "info: runtime: state transfer: chatter-1 (chatter-1-state) to chatter-2 " &
        "(chatter-2-state), move"
      ) in d.errText
      check d.stopped == 0
      check hostsGone()
      # Applied once: the entry left in place changes nothing at the next start.
      d = c.start("logosd3")
      c.expectReady(d)
      check c.reaches("chatter-2", "ready")
      check readFile(toDir / "data") == "chatter-1's state"
      check d.stopped == 0
      # [G143; I96 part 7c] Offline, the store says where the state went.
      let (code, j) = c.ctlJson("state", "list")
      check code == 0
      var seen = 0
      for e in j{"result", "entries"}.getElems:
        if e{"name"}.getStr == "chatter-2-state":
          check e{"holder"}.getStr == "live" and e{"instance"}.getStr == "chatter-2"
          check e{"origin"}.getStr == "from chatter-1 (chatter-1-state), move"
          inc seen
        if e{"name"}.getStr == "chatter-1-state":
          check e{"holder"}.getStr == "retired" and not e{"present"}.getBool
          check e{"moved"}.getStr == "to chatter-2, move"
          inc seen
      check seen == 2
      when defined(posix):
        # A directory's name is somebody's text: it begins no line of its own.
        createDir(c.s.modulesDir / "left\nchatter-9-state  live chatter-9")
      let text = c.ctl("state", "list")
      check text.code == 0
      check text.stdout.splitLines.filterIt(it.startsWith("chatter-9")).len == 0
      check "chatter-2-state  live chatter-2" in text.stdout
      check "from chatter-1 (chatter-1-state), move" in text.stdout
      # Not a terminal and no `--yes`: nothing is purged.
      let unasked = c.ctl("state", "purge", ChatterInstance)
      check unasked.code == 1 and "add --yes" in unasked.stderr
      # A live instance's state is never purged; the moved one has nothing left.
      let live = c.ctl("state", "purge", "chatter-2", "--yes")
      check live.code == 1 and "retire it first" in live.stderr
      let moved = c.ctl("state", "purge", ChatterInstance, "--yes")
      check moved.code == 0 and "nothing to purge" in moved.stdout
      check dirExists(toDir)

    test "[BCP-0028] [BCP-0036] [BCP-0049] [BCP-0050] a selected profile that fails (run/ep made unwritable): the hosted start fails, no Module Host runs and nothing realizes the module elsewhere; usable again, it starts":
      let c = newCase()
      check c.initHosted(start = false).code == 0
      let d = c.start()
      c.expectReady(d)
      let ep = c.s.endpointDir
      when defined(posix):
        check chmod(cstring(ep), 0o500) == 0
      elif defined(windows):
        let savedEp = ep & ".saved"
        moveDir(ep, savedEp)
        writeFile(ep, "block")
      # The realization fails. The call `start_module` itself succeeds, and its answer
      # has the instance in `error`. The command `module start` ends with 4 for that
      # answer [IMPL-DECISION G1500]. Nothing replaces the endpoint.
      let r = c.startChatter()
      checkpoint("module start: " & $r.code & " " & r.stdout & r.stderr)
      check r.code == 4
      check "NOT_READY: " & ChatterInstance & ": error: the start failed (" in r.stderr
      check c.state(ChatterInstance) == "error"
      check chatterPids(d.errText).len == 0
      check hostPids().len == 0
      when defined(posix):
        check chmod(cstring(ep), 0o700) == 0
      elif defined(windows):
        removeFile(ep)
        moveDir(savedEp, ep)
      var again = c.startChatter()
      if again.code != 0:
        checkpoint("start after the failure: " & again.stderr)
        check c.ctl("module", "recover", ChatterInstance).code == 0
        again = c.startChatter()
      check again.code == 0
      check c.reaches(ChatterInstance, "ready")
      let pids = d.chatterLogged(1)
      check pids.len == 1 and pids[0] != int(d.pid)
      check d.stopped == 0

    test "[Rev R21] kill -9 with a hosted module running, restart at once: the instance starts once the old host's restart lock is free, never beside it":
      let c = newCase()
      check c.initHosted(start = false).code == 0
      var d = c.start()
      c.expectReady(d)
      check c.startChatter().code == 0
      let old = d.chatterLogged(1)
      check old.len == 1
      killChild(d)
      d = c.start("logosd2")
      c.expectReady(d)
      # On Linux the old host is gone already (PDEATHSIG, carrier EOF); on macOS
      # it may outlive the daemon, and while it holds its restart lock the start
      # is refused. Both orders are accepted.
      let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
      var started = false
      var refused = 0
      var last = ""
      while getMonoTime() < until:
        let r = c.startChatter()
        if r.code == 0:
          started = true
          break
        inc refused
        last = r.stderr
        sleep(50)
      checkpoint("refused " & $refused & " times; last: " & last)
      check started
      # The invariant: when the new realization starts, the old host is gone.
      for pid in old:
        check pid notin hostPids()
      let now = d.chatterLogged(1)
      check now.len == 1
      if now.len == 1:
        check now[0] notin old and now[0] != int(d.pid)
      check d.stopped == 0

    test "[Rev R7] [G302] a Loader loss with a hosted module running: logosd exits 4 without hanging, its Module Host gone and every restart lock free":
      # The module is started here once the socket answers, not by the
      # orchestrator, whose start list waits for the authority binding (CI on
      # b3af640). The Loader fails once the case makes the trigger file, after
      # `module start` has answered: a timer from logosd's start fired before
      # the hosted start ended under a sanitizer (CI on 1ca4710).
      let c = newCase()
      let trigger = c.dir / "fail-loader"
      check c.initHosted(start = false).code == 0
      check c.ctl("trust", "development", "on").code == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.test_hooks =
            Opt.some(LcnDcTestHooks(loader_failure_on_file: Opt.some(trigger)))
      )
      let d = c.start()
      c.expectReady(d)
      let begun = getMonoTime()
      let started = c.startChatter()
      checkpoint(
        "module start: " & $started.code & " after " &
          $(getMonoTime() - begun).inMilliseconds & " ms " & started.stderr
      )
      check started.code == 0
      check d.chatterLogged(1).len == 1
      check d.alive # nothing has failed the Loader yet
      writeFile(trigger, "")
      check waitExit(d, StopMs) == 4
      let log = d.errText
      checkpoint(log)
      check chatterPids(log).len == 1
      check "the Module Loader failed; termination required" in log
      check "exiting with 4" in log
      check "Module Host locks still held" notin log
      check "start checks did not end" notin log # [v0.6.1 review M1]
      check hostsGone(2_000 * Slow)
      check heldLocks(c.s.workDir).len == 0
      check c.lockFree

    test "[RUN-0705] SIGTERM while a hosted provider's _MODULE_init still runs: logosd shuts down cleanly (exit 0), the start does not complete and its host is gone":
      # The realization in flight is cancelled and its host ended; the race
      # where the Loader's reply arrives after shutdown began is test_hosted_routes
      # P-5b's.
      let c = newCase()
      # `_MODULE_init` waits for a file this case makes only once it is over, so
      # the realization is in flight at the state query and at SIGTERM however
      # slow the runner (CI run 1, refc: a 1.5 s delay ran out first).
      let hold = c.dir / "chatter-hold"
      defer:
        try:
          writeFile(hold, "") # lets a host this case failed to end return
        except IOError:
          discard
      check c.initHosted(start = false, hostEnv = @[ChatterHoldVar]).code == 0
      let d = c.start(env = [(ChatterHoldVar, hold)])
      c.expectReady(d)
      let sh = spawnChild(
        ctlExe,
        [
          "--session-dir", c.s.dir, "--text", "module", "start", "beacon_module",
          "--instance", ChatterInstance,
        ],
        c.dir,
        "start",
      )
      children.add(sh)
      # The line comes from `_MODULE_init`, which then waits for `hold`: realize
      # is in flight.
      check d.chatterLogged(1).len == 1
      check c.state(ChatterInstance) != "ready"
      check d.stopped == 0
      let log = d.errText
      checkpoint(log)
      check "the Module Loader failed" notin log
      check "stopped" in log
      discard waitExit(sh, StopMs)
      check hostsGone()
      check heldLocks(c.s.workDir).len == 0

    test "[CAP-0415] [CAP-0416] [CAP-0417] [IMPL-DECISION G301] the call-evidence store: one daemon-config change turns it on and logosd opens it; audit evidence ls lists what the store's API wrote, export --seq N writes call evidence that verifies, to a new 0600 file or to a pipe; an existing file and a reaped seq are refused":
      let c = newCase()
      check c.initDefault().code == 0
      let k = listEvidenceKeys(c.s.keysDir).expect("keys")[0]
      let rid = k.binding.runtime_instance_id
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.call_audit = Opt.some(
            LcnDcCallAudit(
              evidence: Opt.some(
                LcnAppEvidenceKey(kid: k.binding.kid, secret_key_file: k.keyFile)
              ),
              store: Opt.some(LcnDcEvidenceStore()),
            )
          )
      )
      let d = c.start()
      c.expectReady(d)
      check stopped(d) == 0
      check "call-evidence store: boot 1, next seq 0" in d.errText
      check segmentNames(c.s.evidenceDir).mapIt(it[0]) == @[0'u64]
      # Records as logosd's store keeps them, written through its API while
      # logosd is stopped (no call here retains one).
      let records = (0 ..< 3).mapIt(meterCallRecordBytes(rid, "d-" & $it, uint64(it)))
      var o = StoreOptions(
        dir: c.s.evidenceDir,
        producer: rid,
        kid: k.binding.kid,
        maxRecords: 1_000,
        maxAgeDays: 30,
        queue: 64,
      )
      var st = openStore(o).expect("the store")
      check st.boot == 2
      for i, r in records:
        st.offer(uint64(i), r)
      closeStore(st)
      let (code, j) = c.ctlJson("audit", "evidence", "ls")
      check code == 0
      let segs = j{"result", "segments"}.getElems
      check segs.len == 1
      if segs.len == 1:
        check segs[0]{"records"}.getInt == 3
        check segs[0]{"end_seq"}.getInt == 3
        check segs[0]{"producer"}.getStr == rid
        check segs[0]{"boot"}.getInt == 2
      var ctx = newEvidenceContext()
      check ctx.accept(k.binding.kid, rid, k.binding.public_key).isOk
      proc verifies(bytes: string, want: seq[byte]): bool =
        let v = verifyEvidence(bytes.toOpenArrayByte(0, bytes.high), ctx)
        if v.isErr:
          checkpoint(v.error)
          return false
        v.get.producer == rid and v.get.proofs.isNone and
          encode(v.get.record).expect("an encoding") == want

      let outFile = c.dir / "seq1.cose"
      let wrote = c.ctl("audit", "evidence", "export", "--seq", "1", "--out", outFile)
      check wrote.code == 0
      check ("written to " & outFile) in wrote.stdout
      when defined(posix):
        var fst: Stat
        check stat(cstring(outFile), fst) == 0
        check (int(fst.st_mode) and 0o777) == 0o600
      elif defined(windows):
        check winCheckSelfOnlyFile(outFile).isOk
      check verifies(readFile(outFile), records[1])
      let again = c.ctl("audit", "evidence", "export", "--seq", "1", "--out", outFile)
      check again.code == 1
      check "exists" in again.stderr
      # stdout is a file here, not a terminal: the container itself.
      let piped = runOnce(
        ctlExe,
        @["--session-dir", c.s.dir, "audit", "evidence", "export", "--seq", "2"],
        c.dir,
        timeoutMs = 120_000 * Slow,
      )
      check piped.code == 0
      check verifies(piped.stdout, records[2])
      # Reaped: an open bounded to one seq drops the older segment.
      o.maxRecords = 1
      closeStore(openStore(o).expect("the store"))
      let reaped =
        c.ctl("audit", "evidence", "export", "--seq", "1", "--out", outFile & ".2")
      check reaped.code == 1
      check "seq 1 is not retained" in reaped.stderr
      check not fileExists(outFile & ".2")

    test "[IMPL-DECISION G343] [IMPL-DECISION G349] call, describe and module wait as processes: the first command starts lcn_call; JSON on a file, diagnostic notation with --text; exits 1, 2 and 5":
      let c = newCase()
      check c.initCli().code == 0
      let d = c.start()
      c.expectReady(d)
      check c.startMeter().code == 0
      let mw = c.ctl("module", "wait", "meter_module", "--instance", MeterInstance)
      checkpoint mw.stderr
      check mw.code == 0
      # [G350] Not started with logosd: a wait for it ends at the timeout (2).
      # The timeout bounds each reply as well, so it leaves a loaded host room
      # for the first one (ASan in CI waited longer than 300 ms).
      let early = c.ctl(
        "--timeout", $(2000 * Slow), "module", "wait", CliModule, "--state", "ready"
      )
      checkpoint early.stderr
      check early.code == 2
      check "last state unloaded" in early.stderr
      check not entryExists(c.cliSocket)
      # [G89] JSON when stdout is not a terminal, as here.
      let a = c.lcn("call", "meter_module", "read", "channel=7")
      checkpoint a.stdout & a.stderr
      check a.code == 0
      check a.stderr == ""
      let j = parseJson(a.stdout)
      check j{"command"}.getStr == "call meter_module.read"
      check j{"status"}.getStr == "ok"
      check j{"result", "label"}.getStr == "ch7"
      check j{"result", "reading", "value"}.getInt == 70
      check c.state(CliInstance) == "ready"
      check entryExists(c.cliSocket)
      check c.ctl("module", "wait", CliModule).code == 0
      let t = c.ctl("call", "meter_module", "read", "channel=8")
      checkpoint t.stdout & t.stderr
      check t.code == 0
      check "\"ch8\"" in t.stdout
      check "\"deployment\"" notin t.stdout
      let desc = c.lcn("describe", "meter_module")
      checkpoint desc.stdout & desc.stderr
      check desc.code == 0
      let r = parseJson(desc.stdout){"result"}
      check r{"instance"}.getStr == MeterInstance
      check r{"selected"}.getStr == hexOf(meterRoot)
      check r{"methods"}.getElems.anyIt(it{"method"}.getStr == "read")
      let dt = c.ctl("describe", "meter_module")
      check dt.code == 0
      check hexOf(meterRoot) & " (selected)" in dt.stdout
      # A value its field does not read (1); the provider's error channel (5).
      let bad = c.ctl("call", "meter_module", "read", "channel=x")
      check bad.code == 1
      check bad.stdout == ""
      check bad.stderr.startsWith("logosctl: ")
      let pe = c.ctl("call", "meter_module", "read", "channel=13")
      checkpoint pe.stderr
      check pe.code == 5
      # [G349 N-2d] A malformed argument is named by its position, never
      # echoed: the launcher cannot tell a marked one.
      let typo = c.ctl("call", "meter_module", "read", "QZXtypo7")
      checkpoint typo.stderr
      check typo.code == 1
      check "QZXtypo7" notin typo.stdout & typo.stderr
      check "argument 1 after the method" in typo.stderr
      check d.stopped == 0
      check hostsGone()

    test "[IMPL-DECISION G349] subscribe as a process: SIGINT ends it (130) and lcn_call serves the next command; a stream open at logosd's stop ends (6), logosd exits 0 and lcn_call's socket is gone":
      let c = newCase()
      check c.initCli().code == 0
      let d = c.start()
      c.expectReady(d)
      check c.startMeter().code == 0
      check c.ctl("module", "wait", "meter_module", "--instance", MeterInstance).code ==
        0
      proc streaming(c: Case, name: string): Child =
        ## `logosctl subscribe meter_module changed`, once its first event is
        ## on stdout: channel 15 publishes one, and a publication before the
        ## subscription is active reaches no one.
        result = spawnChild(
          ctlExe,
          ["--session-dir", c.s.dir, "subscribe", "meter_module", "changed"],
          c.dir,
          name,
        )
        children.add(result)
        let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
        while "meter.changed_event" notin result.outText and result.alive and
            getMonoTime() < until:
          discard c.lcn("call", "meter_module", "read", "channel=15")
          sleep(20)
        checkpoint(name & ": " & result.outText & result.errText)
        check "{\"event\":\"meter.changed_event\",\"data\":{\"value\":150}}" in
          result.outText

      let first = c.streaming("sub1")
      when defined(posix):
        check signalPid(first.pid, SIGINT) == 0
      elif defined(windows):
        check winGenerateCtrlBreak(first.pid)
      let firstExit = waitExit(first, StopMs)
      checkpoint("sub1 exit " & $firstExit & ": " & first.outText & first.errText)
      if firstExit != 130:
        checkpoint("logosd: " & d.errText)
      check firstExit == 130
      check first.errText == ""
      let after = c.lcn("call", "meter_module", "read", "channel=7")
      checkpoint after.stdout & after.stderr
      check after.code == 0
      # [plan §3.7] lcn_call ends the stream as logosd stops (6, not 130):
      # lcn_call stopping, or the meter's route ending first.
      let second = c.streaming("sub2")
      check d.stopped == 0
      let secondExit = waitExit(second, StopMs)
      checkpoint("sub2 exit " & $secondExit)
      check secondExit == 6
      checkpoint second.outText & second.errText
      check "\"status\":\"error\"" in second.outText
      check not entryExists(c.cliSocket)
      check hostsGone()

    test "[IMPL-DECISION G289] [IMPL-DECISION G350] kill -9 with lcn_call ready, then a restart: lcn_call comes back, resumed or recovered, and the next logosctl call succeeds":
      let c = newCase()
      check c.initCli().code == 0
      var d = c.start()
      c.expectReady(d)
      check c.startMeter().code == 0
      check c.ctl("module", "wait", "meter_module", "--instance", MeterInstance).code ==
        0
      # Exit 4 is any Runtime Control failure (G349): the answer names the code,
      # and logosd's log the call's outcome and what came before it.
      let a = c.lcn("call", "meter_module", "read", "channel=7")
      if a.code != 0:
        checkpoint a.stdout & a.stderr
        checkpoint("logosd stderr:\n" & d.errText)
      check a.code == 0
      check c.state(CliInstance) == "ready"
      killChild(d)
      d = c.start("logosd2")
      c.expectReady(d)
      # Both were restored as `error`, `host-terminated` (RUN-1194), with
      # requested intent: the orchestrator's first pass resumes them (G289),
      # and a command that comes first recovers lcn_call itself (DAEMON.md
      # §7a, Activation). Neither is `unloaded`: the intent was kept.
      check c.state(CliInstance) in ["error", "loaded", "ready"]
      check c.ctl("module", "wait", "meter_module", "--instance", MeterInstance).code ==
        0
      let b = c.lcn("call", "meter_module", "read", "channel=9")
      checkpoint b.stdout & b.stderr
      if b.code != 0:
        # A refusal here is decided during recovery, and CI keeps no kept
        # directory: the restarted logosd's log shows the order it took.
        checkpoint("logosd2 stderr:\n" & d.errText)
      check b.code == 0
      if b.code == 0:
        check parseJson(b.stdout){"result", "label"}.getStr == "ch9"
      check c.state(CliInstance) == "ready"
      check d.stopped == 0
      check hostsGone()

    test "[IMPL-DECISION G342] [IMPL-DECISION G335] a thread-confined refc kit module in orc logosd's own process (direct_dynamic): its state on its module thread under concurrent calls, an async handler, its caller, stop and start again":
      if ledgerSkips:
        skip()
      else:
        ledgerCase(hosted = false)

    test "[IMPL-DECISION G342] [IMPL-DECISION G335] the same module realized by a Module Host (hosted_dynamic): the same calls, stop and start again, and no host left after logosd stops":
      if ledgerSkips:
        skip()
      else:
        ledgerCase(hosted = true)

    test "[IMPL-DECISION G409] logosd holds no libssl code: none of the symbols only libssl's objects define is in the binary (plain builds)":
      # Plain builds only. A sanitizer can keep libssl's tables and their code
      # alive: ASan registers each object's globals, and the other sanitizers
      # add constructors to each object. An audit build exports every symbol on
      # Linux (`-rdynamic`), and a prebuilt logosd (`LCN_LOGOSD`) has no nimcache
      # beside it; the flake check `logosd-no-ssl` checks the shipped binary.
      let nimcache = dExe.parentDir / "nimcache"
      if kitSanitizer.len > 0 or kitAudit or not dirExists(nimcache):
        skip()
      else:
        let r = checkNoSsl(nimcache, dExe)
        checkpoint r.problem
        check r.problem == ""

    test "[IMPL-DECISION G409] isBoringObject matches both @p package paths and worktree-symlink @s paths":
      check isBoringObject("@pboringssl@scrypto@ssha.c.o")
      check isBoringObject("@pboringssl_units@scrypto_0.cc.o")
      check isBoringObject(
        "@m..@s..@slogos-core-nim@snimbledeps@spkgs2@sboringssl-0.0.16@sboringssl@scrypto@ssha.c.o"
      )
      check isBoringObject(
        "@m..@snimbledeps@spkgs2@sboringssl-0.0.16@sboringssl_units@scrypto_0.cc.o"
      )
      check not isBoringObject("@mlogos_daemon@sconfig.nim.c.o")
      check not isBoringObject("._@pboringssl@scrypto@ssha.c.o")
      check not isBoringObject("@pboringssl@scrypto@ssha.c")

  when defined(windows):
    import ./support/conpty

    suite "daemon.logosd: the console's events on Windows (DAEMON.md §13)":
      # The other cases stop logosd through a test build's event, which reaches
      # no other process: the console handler itself runs only here.
      teardown:
        endCase()

      proc logText(path: string): string =
        try:
          readFile(path)
        except IOError:
          ""

      proc onConsole(c: Case, pty: ConPty): tuple[child: PtyChild, log: string] =
        ## logosd on the console, serving.
        let log = c.dir / "console.err"
        result = (
          pty.spawn([dExe, "--session-dir", c.s.dir], c.dir, c.dir / "console.out", log),
          log,
        )
        let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
        while "logosctl: serving" notin logText(log) and result.child.waitExit(0) < 0 and
            getMonoTime() < until:
          sleep(20)
        check c.ctl("status").code == 0

      test "Ctrl+C ends logosd cleanly, and every further one until its process ends changes nothing (exit 0)":
        let c = newCase()
        check c.initDefault().code == 0
        var pty: ConPty
        pty.open()
        var (d, log) = c.onConsole(pty)
        defer:
          d.finish()
          pty.closeConsole()
        var code = -1
        let until = getMonoTime() + initDuration(milliseconds = StopMs)
        while code < 0 and getMonoTime() < until:
          pty.typeKeys(CtrlC)
          code = d.waitExit(1)
        checkpoint("exit " & $code & ":\n" & logText(log))
        check code == 0
        check logText(log).inOrder(
          ["CTRL_EVENT: shutting down", "CTRL_EVENT: shutdown in progress", "stopped"]
        )
        # Started again, the session has no unclean end to clear.
        let again = c.start("logosd2")
        c.expectReady(again)
        check again.stopped == 0

      test "Ctrl+C while destroy waits for module code that still runs: it changes nothing, and logosd ends with its own code (3)":
        let c = newCase()
        let hold = c.dir / "chatter-hold"
        defer:
          try:
            writeFile(hold, "")
          except IOError:
            discard
        var dc = defaultDaemonConfig("assigned-by-init")
        dc.runtime.stop_deadline_ms = Opt.some(1_000'u32)
        dc.runtime.shutdown_grace_ms = Opt.some(1_000'u32)
        dc.modules = Opt.some(
          @[
            providerModule(
              ChatterInstance, "beacon_module", chatterLib, beaconRoot, hosted = false
            )
          ]
        )
        check c.initWith(dc).code == 0
        var pty: ConPty
        pty.open()
        putEnv(ChatterHoldVar, hold) # its `_MODULE_init` runs in logosd until `hold`
        var (d, log) = c.onConsole(pty)
        delEnv(ChatterHoldVar)
        defer:
          d.finish()
          pty.closeConsole()
        proc reached(text: string): bool =
          let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
          while text notin logText(log) and getMonoTime() < until and d.waitExit(0) < 0:
            sleep(20)
          text in logText(log)

        children.add(
          spawnChild(
            ctlExe,
            [
              "--session-dir", c.s.dir, "--text", "module", "start", "beacon_module",
              "--instance", ChatterInstance,
            ],
            c.dir,
            "start",
          )
        )
        check reached(ChatterLine)
        pty.typeKeys(CtrlC)
        # What logosd says once the shutdown's wait is over, before it destroys.
        check reached("error: shutdown: ")
        for _ in 0 ..< 5:
          pty.typeKeys(CtrlC)
          sleep(100)
        checkpoint("exit " & $d.waitExit(0) & ":\n" & logText(log))
        check d.waitExit(0) < 0
        writeFile(hold, "")
        let code = d.waitExit(StopMs)
        checkpoint("exit " & $code & ":\n" & logText(log))
        check code == 3

      test "the console's window closed: logosd stops in order within the time Windows leaves it (exit 0)":
        let c = newCase()
        check c.initDefault().code == 0
        var pty: ConPty
        pty.open()
        var (d, log) = c.onConsole(pty)
        defer:
          d.finish()
        pty.closeConsole()
        let code = d.waitExit(StopMs)
        checkpoint("exit " & $code & ":\n" & logText(log))
        check code == 0
        check logText(log).inOrder(["CTRL_EVENT: shutting down", "stopped"])
        check not entryExists(c.socketOf)
        check c.lockFree

      test "[IMPL-DECISION G746] Ctrl+C and Ctrl+Break on the console that logosd and its processes share are logosd's alone: the Module Host answers its preparation, the key holder stays, and the stop in order ends both (exit 0)":
        const HoldMs = 4_000 * Slow
        let holder = keyholderProgram()
        let c = newCase()
        check c.initStopper(@[stopperPrep(holdMs = HoldMs)]).code == 0
        check c.ctl("remote", "trust", "init").code == 0
        check c.ctl("remote", "credential", "new").code == 0
        c.editConfig(
          proc(dc: var LcnDaemonConfig) =
            dc.remote = Opt.some(
              LcnDcRemote(
                enabled: true,
                signing:
                  Opt.some(LcnDcRemoteSigning(kind: LcnDcRemoteSigningKind.Key_holder)),
                key_holder: Opt.some(holder),
              )
            )
        )
        for (name, keys) in [("Ctrl+C", CtrlC), ("Ctrl+Break", CtrlBreak)]:
          checkpoint(name)
          var pty: ConPty
          pty.open()
          # No file: both its outputs are the console, and its processes are on it.
          var d = pty.spawn([dExe, "--session-dir", c.s.dir], c.dir)
          defer:
            d.finish()
            pty.closeConsole()
          let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
          while c.ctl("status").code != 0 and d.waitExit(0) < 0 and getMonoTime() < until:
            sleep(20)
          check c.reaches(StopperInstance, "ready")
          let
            host = hostPids()
            signer = hostPids(holder)
          check host.len == 1 and signer.len == 1
          let t0 = getMonoTime()
          pty.typeKeys(keys)
          sleep(HoldMs div 2)
          check hostPids() == host
          check hostPids(holder) == signer
          check d.waitExit(StopMs) == 0
          # The phase waited for the answer: a host that is gone ends it at once.
          check (getMonoTime() - t0).inMilliseconds >= HoldMs
          check hostsGone()
          check hostPids(holder).len == 0

      test "a console read that Ctrl+C ends is a cancelled one, not the end of what was typed, as Ctrl+Z's is":
        let c = newCase()
        let reader =
          buildChild("tests/support/consoleread.nim", "consoleread", "console")
        var pty: ConPty
        pty.open()
        let outPath = c.dir / "answers"
        var d = pty.spawn([reader, outPath], c.dir)
        defer:
          d.finish()
          pty.closeConsole()
        proc answers(): string =
          try:
            readFile(outPath)
          except IOError:
            ""

        var expected = ""
        for (keys, answer) in [("22\r", "4 "), ("\x1a\r", "0 "), ("22\x03", "-1 ")]:
          pty.typeKeys(keys)
          expected.add(answer)
          let until = getMonoTime() + initDuration(milliseconds = StopMs)
          while answers().len < expected.len and getMonoTime() < until:
            sleep(20)
          check answers() == expected
        check d.waitExit(StopMs) == 0

      test "Ctrl+C while @- reads the console: exit 130, and the call is not made with what was typed so far":
        let c = newCase()
        var meter = providerModule(MeterInstance, "meter_module", meterLib, meterRoot)
        meter.state_assignment = Opt.some("meter-state") # for channel 22's file
        check c.initCli(meter).code == 0
        let d = c.start()
        c.expectReady(d)
        check c.startMeter().code == 0
        check c.ctl("module", "wait", "meter_module", "--instance", MeterInstance).code ==
          0
        check c.lcn("call", "meter_module", "read", "channel=7").code == 0
        var pty: ConPty
        pty.open()
        # Channel 22: the meter writes a line to its `held` file for each call.
        var ctl = pty.spawn(
          [
            ctlExe, "--session-dir", c.s.dir, "call", "meter_module", "read",
            "channel=@-",
          ],
          c.dir,
          c.dir / "typed.out",
          c.dir / "typed.err",
        )
        defer:
          ctl.finish()
          pty.closeConsole()
        # It asks lcn_call, which asks for the file: a debug build's load alone takes
        # 2 s, and a console it cannot read ends it.
        check ctl.waitExit(6_000 * Slow) < 0
        pty.typeKeys("22\r")
        check ctl.waitExit(1_000) < 0 # the console's input has not ended
        pty.typeKeys(CtrlC)
        let code = ctl.waitExit(StopMs)
        checkpoint(logText(c.dir / "typed.out") & logText(c.dir / "typed.err"))
        check code == 130
        for f in walkDirRec(c.s.modulesDir):
          check f.extractFilename != "held"
        check c.lcn("call", "meter_module", "read", "channel=7").code == 0
        check d.stopped == 0
        check hostsGone()

  suite "daemon.logosd: the preparations before a stop or a shutdown (DAEMON.md §7, §13; W3-S.3) [IMPL-DECISION G568] [IMPL-DECISION G563] [IMPL-DECISION G564]":
    teardown:
      endCase()

    test "[IMPL-DECISION G563] SIGTERM with a preparation: stopper-1's prepare is called and logged before the shutdown is requested, and logosd exits 0":
      let c = newCase()
      check c.initStopper(@[stopperPrep(holdMs = 1_000)]).code == 0
      let d = c.start()
      c.expectReady(d)
      check c.reaches(StopperInstance, "ready")
      let t0 = getMonoTime()
      check d.stopped == 0
      check (getMonoTime() - t0).inMilliseconds >= 1_000
      let log = d.errText
      check log.inOrder(
        [
          StopSigName & ": shutting down",
          StopSigName & ": preparing first: 1 entry, at most 30000 ms",
          "orchestrator: lcn_orchestrator: preparation stopper-1 prepare: prepared",
          "shutdown preparation: 1 prepared",
          "stopped",
        ]
      )
      check "orchestrator: lcn_orchestrator: undo" notin log
      check hostsGone()

    test "[IMPL-DECISION G563] a second SIGTERM during the phase: the shutdown is requested at once, the phase's call is cancelled, and logosd exits 0":
      let c = newCase()
      check c.initStopper(
        @[stopperPrep(holdMs = 600_000, deadlineMs = 600_000)], graceMs = 600_000
      ).code == 0
      let d = c.start()
      c.expectReady(d)
      check c.reaches(StopperInstance, "ready")
      when defined(posix):
        check signalPid(d.pid, SIGTERM) == 0
      elif defined(windows):
        check winSignalDaemon(d.pid)
      check d.logged(StopSigName & ": preparing first: 1 entry, at most 600000 ms")
      sleep(300 * Slow) # the call reaches the stopper's hold
      let t0 = getMonoTime()
      when defined(posix):
        check signalPid(d.pid, SIGTERM) == 0
      elif defined(windows):
        check winSignalDaemon(d.pid)
      check waitExit(d, StopMs) == 0
      check (getMonoTime() - t0).inMilliseconds < StopMs
      let log = d.errText
      check log.inOrder(
        [
          StopSigName & ": preparing first",
          StopSigName & ": shutting down now; the preparation is cancelled",
          "stopped",
        ]
      )
      check "orchestrator: lcn_orchestrator: preparation stopper-1 prepare: prepared" notin
        log
      check hostsGone()

    test "[IMPL-DECISION G563] logosctl daemon stop: the ctl instance runs the shutdown's preparation, then sends shutdown_runtime":
      let c = newCase()
      check c.initStopper(@[stopperPrep()]).code == 0
      let d = c.start()
      c.expectReady(d)
      check c.reaches(StopperInstance, "ready")
      check c.ctl("daemon", "stop", "--wait").code == 0
      check waitExit(d, StopMs) == 0
      check d.errText.inOrder(
        [
          "orchestrator: lcn_orchestrator: preparation stopper-1 prepare: prepared",
          "logosctl: shutdown_runtime: preparation: 1 prepared", "stopped",
        ]
      )
      check hostsGone()

    test "[IMPL-DECISION G564] logosctl module stop: prepared first; a refused stop (a stale --if-revision) gets the undo and the instance stays ready; an accepted one gets none":
      let c = newCase()
      check c.initStopper(@[stopperPrep()]).code == 0
      let d = c.start()
      c.expectReady(d)
      check c.reaches(StopperInstance, "ready")
      let refused = c.ctl(
        "module", "stop", "stopper_module", "--instance", StopperInstance,
        "--if-revision", "1",
      )
      check refused.code == 4
      check "stale-revision" in refused.stderr
      check d.logged("orchestrator: lcn_orchestrator: undo stopper-1 resume: prepared")
      check d.errText.inOrder(
        [
          "orchestrator: lcn_orchestrator: preparation stopper-1 prepare: prepared",
          "logosctl: stop_module of stopper-1: preparation: 1 prepared",
          "logosctl: stop_module of stopper-1 was not accepted (refused): undo: 1 prepared",
        ]
      )
      check c.state(StopperInstance) == "ready"
      check c.ctl("module", "stop", "stopper_module", "--instance", StopperInstance).code ==
        0
      check c.settles(StopperInstance) in ["loaded", "unloaded"]
      let log = d.errText
      check log.count("logosctl: stop_module of stopper-1: preparation: 1 prepared") == 2
      check log.count("orchestrator: lcn_orchestrator: undo stopper-1") == 1
      check d.stopped == 0
      check hostsGone()

    test "[RUN-1079] [IMPL-DECISION G563] a preparation that hangs: the phase ends at prepare_grace_ms with timed-out, the shutdown is requested and completes, and logosd exits 0":
      let c = newCase()
      let grace = 5_000 * Slow
      check c.initStopper(
        @[stopperPrep(holdMs = 600_000, deadlineMs = grace)], graceMs = grace
      ).code == 0
      let d = c.start()
      c.expectReady(d)
      check c.reaches(StopperInstance, "ready")
      let t0 = getMonoTime()
      check d.stopped == 0
      check (getMonoTime() - t0).inMilliseconds >= grace
      check d.errText.inOrder(
        [
          StopSigName & ": preparing first: 1 entry, at most " & $grace & " ms",
          "orchestrator: lcn_orchestrator: preparation stopper-1 prepare: timed-out",
          "shutdown preparation: 1 timed-out", "stopped",
        ]
      )
      check hostsGone()

    test "[RUN-1079] [IMPL-DECISION G565] the preparation service unavailable (test_hooks.prepare_unavailable, the switch on): SIGTERM requests the shutdown with no preparation, and logosd exits 0":
      let c = newCase()
      check c.initStopper(@[stopperPrep(holdMs = 600_000, deadlineMs = 600_000)]).code ==
        0
      check c.ctl("trust", "development", "on").code == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.test_hooks = Opt.some(LcnDcTestHooks(prepare_unavailable: Opt.some(true)))
      )
      let d = c.start()
      c.expectReady(d)
      check c.reaches(StopperInstance, "ready")
      let t0 = getMonoTime()
      check d.stopped == 0
      check (getMonoTime() - t0).inMilliseconds < StopMs
      let log = d.errText
      check log.inOrder(
        [
          StopSigName & ": preparing first",
          "shutdown preparation: the preparation service is unavailable", "stopped",
        ]
      )
      check "orchestrator: lcn_orchestrator: preparation" notin log
      check hostsGone()

    test "[IMPL-DECISION G729] permissions set: refused without an operator rule; with one, live clear/re-grant, @FILE, stale revision, system protection, and restart persistence":
      let c = newCase()
      check c.initHosted(start = true).code == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
      )
      # No system rule allows it.
      let d0 = c.start("logosd-0")
      c.expectReady(d0)
      check c.reaches(ChatterInstance, "ready")
      let (noRuleCode, noRule) =
        c.ctlJson("permissions", "set", ChatterInstance, "--clear")
      check noRuleCode == 4
      check noRule{"code"}.getStr == "NOT_AUTHORISED"
      check c.state(ChatterInstance) == "ready"
      check d0.stopped == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var rules = dc.policy.arm_Capability_authority.rules
          rules.add LcnApRule(
            kind: LcnApRuleKind.lcn_Ap_allow,
            arm_lcn_Ap_allow: LcnApAllow(
              subject: LcnApSubject(instances: Opt.some(@[CtlInstance])),
              scopes: @[
                LcnApScope(
                  kind: LcnApScopeKind.lcn_Ap_runtime_control,
                  arm_lcn_Ap_runtime_control: LcnApRuntimeControl(
                    methods: Opt.some(
                      @[
                        LcnApDecl(
                          kind: LcnApDeclKind.Tstr,
                          arm_Tstr: "update_permission_settings",
                        )
                      ]
                    )
                  ),
                )
              ],
            ),
          )
          sortSet(rules)
          dc.policy.arm_Capability_authority.rules = rules
      )
      let d = c.start()
      c.expectReady(d)
      check c.reaches(ChatterInstance, "ready")

      # Initial state: revision 1, host-ambient
      let (g0Code, g0) = c.ctlJson("permissions", "get", ChatterInstance)
      check g0Code == 0
      check g0{"result", "state", "revision"}.getBiggestInt == 1
      check g0{"result", "state", "permissions"}.len == 1
      check g0{"result", "state", "permissions"}[0]{"permission"}.getStr ==
        "logos-core-nim.host-ambient"

      # Usage validation: empty, mutually exclusive, duplicate --permission
      check c.ctl("permissions", "set", ChatterInstance).code == 1
      check c.ctl(
        "permissions", "set", ChatterInstance, "--clear", "--permission",
        "logos-core-nim.host-ambient",
      ).code == 1
      check c.ctl(
        "permissions", "set", ChatterInstance, "--permission",
        "logos-core-nim.host-ambient", "--permission", "logos-core-nim.host-ambient",
      ).code == 1

      # --clear stops the running instance (pending -> applied) and blocks subsequent start
      let (clrCode, clr) = c.ctlJson("permissions", "set", ChatterInstance, "--clear")
      check clrCode == 0
      check clr{"result", "state", "revision"}.getBiggestInt == 2
      check clr{"result", "state", "application"}.getStr in ["pending", "applied"]
      check clr{"result", "state", "permissions"}.len == 0
      check c.reaches(ChatterInstance, "unloaded")
      let (g1Code, g1) = c.ctlJson("permissions", "get", ChatterInstance)
      check g1Code == 0
      check g1{"result", "state", "revision"}.getBiggestInt == 2
      check g1{"result", "state", "application"}.getStr == "applied"
      check g1{"result", "state", "permissions"}.len == 0
      let (stDenyCode, stDeny) =
        c.ctlJson("module", "start", "beacon_module", "--instance", ChatterInstance)
      check stDenyCode == 4
      check stDeny{"code"}.getStr == "NOT_AUTHORISED"

      # Stale revision returns exit 4 with typed stale-revision error
      let (staleCode, stale) = c.ctlJson(
        "permissions", "set", ChatterInstance, "--permission",
        "logos-core-nim.host-ambient", "--revision", "1",
      )
      check staleCode == 4
      check stale{"code"}.getStr == "stale-revision"
      check stale{"result", "error", "current_revision"}.getBiggestInt == 2

      # --permission re-grants host-ambient (auto-fetching revision 2) and allows start
      let grantText = c.ctl(
        "permissions", "set", ChatterInstance, "--permission",
        "logos-core-nim.host-ambient",
      )
      check grantText.code == 0
      check "chatter-1: revision 3 (applied): logos-core-nim.host-ambient" in
        grantText.stdout
      check c.startChatter().code == 0
      check c.reaches(ChatterInstance, "ready")

      # @FILE (.diag empty array to clear, .cbor array to restore)
      let emptyDiag = c.dir / "perms-empty.diag"
      writeFile(emptyDiag, "[]\n")
      let (fClrCode, fClr) =
        c.ctlJson("permissions", "set", ChatterInstance, "@" & emptyDiag)
      check fClrCode == 0
      check fClr{"result", "state", "revision"}.getBiggestInt == 4
      check c.reaches(ChatterInstance, "unloaded")

      let ambientCbor = c.dir / "perms-ambient.cbor"
      let ambientVal = cborArray(
        [
          cborMap(
            (cbor("permission"), cbor("logos-core-nim.host-ambient")),
            (cbor("constraints"), cbor(@[0xA0'u8])),
          )
        ]
      )
      writeFile(ambientCbor, encodeCbor(ambientVal))
      let (fSetCode, fSet) =
        c.ctlJson("permissions", "set", ChatterInstance, "@" & ambientCbor)
      check fSetCode == 0
      check fSet{"result", "state", "revision"}.getBiggestInt == 5
      check fSet{"result", "state", "permissions"}.len == 1
      check c.startChatter().code == 0
      check c.reaches(ChatterInstance, "ready")

      # System instances are protected by S4, S5, S8 (NOT_AUTHORISED, exit 4)
      for sysInst in [
        "logos_module_loader", AuthorityInstance, OrchestratorInstance, CtlInstance,
        CliInstance,
      ]:
        checkpoint sysInst
        let (sysCode, sysJson) = c.ctlJson("permissions", "set", sysInst, "--clear")
        check sysCode == 4
        check sysJson{"code"}.getStr == "NOT_AUTHORISED"

      # Clear again (revision 6) and verify persistence across logosd restart
      let (clr2Code, clr2) = c.ctlJson("permissions", "set", ChatterInstance, "--clear")
      check clr2Code == 0
      check clr2{"result", "state", "revision"}.getBiggestInt == 6
      check c.reaches(ChatterInstance, "unloaded")

      check c.ctl("daemon", "stop", "--wait").code == 0
      check d.stopped == 0
      check hostsGone()

      let d2 = c.start("logosd-2")
      c.expectReady(d2)
      let (gAfterCode, gAfter) = c.ctlJson("permissions", "get", ChatterInstance)
      check gAfterCode == 0
      check gAfter{"result", "state", "revision"}.getBiggestInt == 6
      check gAfter{"result", "state", "application"}.getStr == "applied"
      check gAfter{"result", "state", "permissions"}.len == 0
      let (stAfterCode, stAfter) =
        c.ctlJson("module", "start", "beacon_module", "--instance", ChatterInstance)
      check stAfterCode == 4
      check stAfter{"code"}.getStr == "NOT_AUTHORISED"

      # Re-grant after restart works too
      let (reCode, reJson) = c.ctlJson(
        "permissions", "set", ChatterInstance, "--permission",
        "logos-core-nim.host-ambient",
      )
      check reCode == 0
      check reJson{"result", "state", "revision"}.getBiggestInt == 7
      check c.startChatter().code == 0
      check c.reaches(ChatterInstance, "ready")

      check d2.stopped == 0
      check hostsGone()
else:
  import unittest2

  suite "daemon.logosd: logosd and logosctl as processes (POSIX only)":
    test "[IMPL] logosd and logosctl need unix-stream; on this platform both are stubs that exit 2":
      skip()
