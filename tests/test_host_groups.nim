## End-to-end daemon tests for Phase 4 Step D2 (`logosd-groups`, G1240–G1249,
## provisional D32 shared-module-host overlay):
## - GRP-01 & [BCP-A001]: offline `host_groups`, shared `GroupHost` PID,
##   `shared_host: true`, D2-C1 S2/S3/deny-rule CA invariants, and UI-view
##   isolation (`basecamp_view` and `ui_views.intents` refused offline & online)
## - GRP-02, GRP-03 & GRP-07 (D2-C5): runtime `admit-group-member` + 48-byte
##   SLH-DSA signer & `--expect-commitment` verification, persistence across
##   `logosd` restart, D2-C5 #1 `hasGroupHostProgram` without redundant solo
##   `host_program` + cross-signer refusal, D2-C5 #2 `held-packages`, D2-C5 #3
##   `clear-module-install`/`clear-package-pin` guard, D2-C5 #4 live-instance
##   refusal, and `logosctl group` CLI text + `--json`
## - GRP-04: a module admitted while the group's host runs joins it, and
##   `restart_required` says when it cannot (G1478); atomic rollback on injected
##   `runtimeUpdateHostGroup` failure, live `remove-group-member --stop-removed`
##   (Rule 8 `authority-revoked`), and `logosctl group remove --offline`
## - GRP-05 (D2-C3): `stop-group` graceful non-bootstrap-first /
##   `bootstrap_member`-last ordering trace + `--force` hung-destroy termination
##   via `runtimeForceStopHostGroup` ending cleanly in `unloaded` with confirmed
##   OS reap
## - GRP-06 (D2-C4): `[AMEND BCP §5.4]` shared-failure recovery:
##   `bootstrap-then-serial` canary attribution + persistent quarantine across
##   restart (initial resync pass) + zero collateral penalty + `clear-quarantine`,
##   `disabled` mode suppressing `lcn_orchestrator` via P8, and `bootstrap-only`
##   A member that is only slow to start is waited for, and one whose start
##   passes the Runtime's deadline is quarantined
## - GRP-08: `Q-E` Option 1 clean-start refusal on synthetic pre-overlay v0.6.x
##   CA `meta.cbor` + offline `daemon config set` fail-closed on stale admissions
## - GRP-09: Windows `host_groups` + `require_host_assignment` (`G1127`, `O11`)
##   with `host_channels` (`G1129`), `logos-core-nim.display` (`G1135`), and
##   `sandbox` (`G998`) still refused

when defined(posix) or defined(windows):
  include ./support/pkgselcase
  when defined(posix):
    import std/posix
  elif defined(windows):
    import ../logos_daemon/winutil
  import std/[atomics, importutils, tables]
  import logos_sdk_common/contracts/rc_types
  import logos_core/runtime/host
  from logos_core/runtime/plumbing import engineError
  when defined(lcnTestHooks):
    from logos_core/runtime/engine import forceReleaseForTests
    from logos_core/runtime/authbinding import
      heldExecutionsForTests, holdExecutionsForTests
  import ../logos_daemon/grouprecovery {.all.}
  import
    ../logos_daemon/[
      assemble, ctlmodule, ctlwire, host_groups_types, hostgroups, moduleinstall,
      trustfile,
    ]

  let
    probeLib = buildKitLibraryIn(pkgTree, "group_probe_impl.nim", "lpsgprobe")
    probeBytes = fileBytes(probeLib)
    probeDigest = digestOfFile(probeLib)
    meterDigest = digestOfFile(meterLib)
    watchDigest = digestOfFile(watchLib)
    beaconRoot = @(
      acceptContractSet(readFile(fixtureDir / "beacon_module.cddl"))
      .expect("beacon contract").primary.root
    )
    meterAlt100 = buildModuleLgx(
      "logos.meter.alt", "1.0.0", "meter_module", "meter", meterBytes, meterRoot,
      "org2", orgKey2,
    )
    probe100 = buildModuleLgx(
      "logos.probe", "1.0.0", "beacon_module", "probe", probeBytes, beaconRoot, "org1",
      orgKey1,
    )
    grpObjects =
      baseObjects & @[("meter-alt-1.0.0", meterAlt100), ("probe-1.0.0", probe100)]
    grpCatalog = catalogBytes(
      [
        entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
        entryOf("logos.meter", "2.0.0", locator = "fetch-fake/state/meter-2.0.0"),
        entryOf(
          "logos.meter.alt", "1.0.0", locator = "fetch-fake/state/meter-alt-1.0.0"
        ),
        entryOf("logos.watch", "1.0.0", locator = "fetch-fake/state/watch-1.0.0"),
        entryOf("logos.probe", "1.0.0", locator = "fetch-fake/state/probe-1.0.0"),
      ]
    )

  proc permUpdateRule(): LcnApRule =
    LcnApRule(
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
                    kind: LcnApDeclKind.Tstr, arm_Tstr: "update_permission_settings"
                  )
                ]
              )
            ),
          )
        ],
      ),
    )

  proc memberByDigest(module: string, digest: seq[byte]): LcnAppHostGroupMember =
    LcnAppHostGroupMember(module: module, bootstrap_digest: Opt.some(digest))

  proc memberBySigner(module: string, pub: seq[byte]): LcnAppHostGroupMember =
    LcnAppHostGroupMember(module: module, signer: Opt.some(pub))

  proc makeHostGroup(
      name: string,
      members: seq[LcnAppHostGroupMember],
      program = Opt.some("plain"),
      bootstrapMember = Opt.none(string),
      allowSoloFallback = false,
      allowRuntimeAdmission = false,
      recovery = Opt.none(LcnDcGroupRecovery),
  ): LcnDcHostGroup =
    LcnDcHostGroup(
      name: name,
      program: program,
      bootstrap_member: bootstrapMember,
      members: members,
      allow_solo_fallback: Opt.some(allowSoloFallback),
      allow_runtime_admission: Opt.some(allowRuntimeAdmission),
      recovery: recovery,
    )

  proc grpConfig(
      groups: seq[LcnDcHostGroup],
      extraModules: seq[LcnAppModule] = @[],
      startList: seq[string] = @[],
      restart = Opt.none(LcnDcRestart),
      allowPins = true,
      withHostPrograms = true,
      extraRules: seq[LcnApRule] = @[permUpdateRule()],
  ): LcnDaemonConfig =
    result = baseConfig(
      allowPins = allowPins, catalogDoc = grpCatalog, extraRules = extraRules
    )
    if withHostPrograms:
      result.runtime.host_programs = Opt.some(
        @[
          LcnAppHostProgram(name: "plain", path: hostExe, env: Opt.some(@SanitizerEnv)),
          LcnAppHostProgram(name: "other", path: hostExe, env: Opt.some(@SanitizerEnv)),
        ]
      )
    if extraModules.len > 0:
      var mods = result.modules.get(@[])
      mods.add(extraModules)
      result.modules = Opt.some(mods)
    if startList.len > 0 or restart.isSome:
      var orch = result.orchestration.get(LcnDcOrchestration())
      if startList.len > 0:
        var st = orch.start.get(@[])
        st.add(startList)
        orch.start = Opt.some(st)
      if restart.isSome:
        orch.restart = restart
      result.orchestration = Opt.some(orch)
    result.host_groups = Opt.some(groups)

  proc waitState(c: Case, inst, want: string, timeoutMs = ReadyMs): bool =
    let stop = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < stop:
      if c.stateOf(inst) == want:
        return true
      sleep(50)
    c.stateOf(inst) == want

  proc stop(c: Case, d: Child) =
    discard stopDaemonProc(d)

  proc startFast(c: Case): Child =
    result = c.startDaemonProc()
    c.expectReady(result)

  proc groupInfoOf(c: Case, name: string): JsonNode =
    let (code, j, _) = c.ctlJson("group", "ls", name)
    if code != 0 or j.kind != JObject:
      return nil
    for g in j{"result"}{"groups"}.getElems:
      if g{"name"}.getStr == name:
        return g
    nil

  proc waitGroupAlive(
      c: Case, name: string, wantAlive: bool, timeoutMs = ReadyMs
  ): JsonNode =
    let stop = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < stop:
      let g = c.groupInfoOf(name)
      if g != nil and g{"host_alive"}.getBool == wantAlive:
        return g
      sleep(50)
    c.groupInfoOf(name)

  proc waitQuarantined(
      c: Case, groupName, instName: string, timeoutMs = ReadyMs
  ): JsonNode =
    let stop = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < stop:
      let g = c.groupInfoOf(groupName)
      if g != nil:
        for q in g{"quarantined"}.getElems:
          if q{"instance"}.getStr == instName:
            return g
      sleep(80)
    c.groupInfoOf(groupName)

  proc inspectValueRoot(c: Case, pkg, ver: string): string =
    let (code, j, raw) = c.ctlJson("package", "inspect", pkg, ver)
    checkpoint raw
    check code == 0
    j{"result"}{"inspection"}{"manifest_commitment"}{"value_root"}.getStr

  proc probeStateDir(c: Case, stateName: string): string =
    c.s.modulesDir / stateName

  proc pidGone(pid: int, timeoutMs = 15_000 * Slow): bool =
    let stop = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < stop:
      when defined(posix):
        if kill(Pid(pid), 0) != 0 and errno == ESRCH:
          return true
      elif defined(windows):
        if not winProcessAlive(pid):
          return true
      sleep(25)
    when defined(posix):
      kill(Pid(pid), 0) != 0 and errno == ESRCH
    elif defined(windows):
      not winProcessAlive(pid)

  proc forceKillPid(pid: int) =
    when defined(posix):
      discard kill(Pid(pid), SIGKILL)
    elif defined(windows):
      discard winTerminatePid(pid)

  # The Runtime Control of one coordinator that a test drives itself: the member it
  # asks for has a start that timed out, until `recover_module` starts it again.
  var
    fakeSilent: Atomic[bool] ## it answers nothing, as after a shutdown was asked for
    fakeRecovers: Atomic[int]
    fakeReport: Thread[GroupRecoveryCoordinator]

  proc fakeRc(
      methodName: string, params: seq[byte], deadlineMs: int
  ): RcCallOutcome {.nimcall, gcsafe, raises: [].} =
    result.code = ecModule
    if fakeSilent.load:
      result.code = ecNotReady
    elif methodName == "recover_module":
      let req = LogosNSRuntimeControlRecoverModuleRequest.decode(params).valueOr:
        return
      let answer = LogosNSRuntimeControlRecoverModuleResponse(
        kind: LogosNSRuntimeControlRecoverModuleResponseKind.Map_instance_module_state,
        arm_Map_instance_module_state: LogosNSRuntimeControlRecoverModuleResponseARMapInstanceModuleStateMap(
          instance: req.instance,
          module: req.module,
          state: LogosNSRuntimeControlState(kind: LogosNSRuntimeControlStateKind.Ready),
        ),
      )
      result.response = answer.encode.valueOr:
        return
      fakeRecovers.atomicInc
      result.code = ecOk
    elif methodName == "get_readiness":
      let req = LogosNSRuntimeControlGetReadinessRequest.decode(params).valueOr:
        return
      let again = fakeRecovers.load > 0
      let answer = LogosNSRuntimeControlGetReadinessResponse(
        module: req.module,
        instance: req.instance,
        state: LogosNSRuntimeControlState(
          kind:
            if again:
              LogosNSRuntimeControlStateKind.Ready
            else:
              LogosNSRuntimeControlStateKind.Error
        ),
        failure:
          if again:
            Opt.none(string)
          else:
            Opt.some("startup-timeout"),
        execution: Opt.some(
          LogosNSRuntimeControlExecutionState(
            intent: LogosNSRuntimeControlExecutionStateIntentChoice(
              kind: LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested
            ),
            revision: if again: 6'u64 else: 5'u64,
          )
        ),
      )
      result.response = answer.encode.valueOr:
        return
      result.code = ecOk

  proc reportHostEnd(co: GroupRecoveryCoordinator) {.thread.} =
    sleep(500)
    hostGroupEventCallback(cast[pointer](co), hgeHostEnded, "slow_grp", 1'u64, true)

  suite "logosd host groups (Phase 4 Step D2: G1240-G1249, D2-C1..C6)":
    teardown:
      cleanupAll()
      check hostsGone()

    test "GRP-01 [BCP-A001] [D2-C1]: offline host_groups share one host PID, report shared_host, and refuse basecamp_view & ui_views.intents":
      let c = newCase()
      let bootMod =
        hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot")
      let sibMod =
        hostedEntry("grp_meter", "meter_module", meterLib, meterRoot, "grp_meter")
      let cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "shared_a",
            members = @[
              memberByDigest("beacon_module", probeDigest),
              memberByDigest("meter_module", meterDigest),
            ],
            bootstrapMember = Opt.some("grp_boot"),
          )
        ],
        extraModules = @[bootMod, sibMod],
      )
      check c.initWith(cfg).code == 0
      c.stock(grpCatalog, grpObjects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.watch", "logos.probe")

      # [BCP-A001] Offline config validation refuses `basecamp_view` AND `ui_views.intents` module
      let badViewCfg = grpConfig(
        groups = @[
          makeHostGroup(
            "bad_view", members = @[memberBySigner("basecamp_view", @orgPub1)]
          )
        ]
      )
      let trust = TrustFileState(file: floorTrust())
      let badViewPrep =
        prepareDaemon(c.s, badViewCfg.encode.get, trust, pmCompanion = true)
      check badViewPrep.isErr and "BCP-A001" in badViewPrep.error

      var badIntentsCfg = grpConfig(
        groups = @[
          makeHostGroup(
            "bad_intents", members = @[memberByDigest("beacon_module", probeDigest)]
          )
        ],
        extraModules = @[bootMod],
      )
      badIntentsCfg.ui_views = Opt.some(
        LcnDcUiViews(
          artifact: Opt.some(
            LcnAppArtifact(id: "basecamp_view", local_path: probeLib, hash: probeDigest)
          ),
          intents: Opt.some(
            LcnDcUiViewsIntents(
              instance: "grp_boot",
              contract_root: beaconRoot,
              presenter_methods: @[newSeqWith(32, 0x01'u8)],
            )
          ),
        )
      )
      let badIntentsPrep =
        prepareDaemon(c.s, badIntentsCfg.encode.get, trust, pmCompanion = true)
      check badIntentsPrep.isErr and "BCP-A001" in badIntentsPrep.error

      var d = c.readyWithCatalog()
      let (s1, _, r1) =
        c.ctlJson("module", "start", "beacon_module", "--instance", "grp_boot")
      checkpoint r1
      require s1 == 0
      check c.waitState("grp_boot", "ready")
      let (s2, _, r2) =
        c.ctlJson("module", "start", "meter_module", "--instance", "grp_meter")
      checkpoint r2
      require s2 == 0
      check c.waitState("grp_meter", "ready")

      let g = c.groupInfoOf("shared_a")
      check g != nil
      check g{"host_alive"}.getBool
      let hostPid = g{"host_pid"}.getInt
      check hostPid > 0
      check g{"live_members"}.getElems.len == 2
      check readFile(c.probeStateDir("grp_boot") / "pid.txt").strip == $hostPid
      # Verify text CLI output (GRP-07)
      let txt = c.ctl("group", "ls")
      check txt.code == 0 and "shared_a" in txt.stdout and
        ("pid=" & $hostPid) in txt.stdout

      # Runtime `logosctl group admit` also refuses `basecamp_view` ([BCP-A001])
      let (bc, _, braw) = c.ctlJson(
        "group", "admit", "shared_a", "basecamp_view", "--signer", hexOf(orgPub1)
      )
      checkpoint braw
      check bc != 0
      c.stop(d)

    test "GRP-02, GRP-03 & GRP-07 [D2-C5]: runtime admission, signer & commitment verification, require_host_assignment, held-packages, live-instance refusal, and restart persistence":
      let c = newCase()
      let bootMod =
        hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot")
      let cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "dyn_grp",
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("grp_boot"),
            allowRuntimeAdmission = true,
            recovery = Opt.some(
              LcnDcGroupRecovery(
                mode: LcnDcGroupRecoveryModeChoice(
                  kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial
                ),
                settle_ms: Opt.some(uint32(300 * Slow)),
              )
            ),
          ),
          makeHostGroup(
            "closed_grp",
            members = @[memberByDigest("watch_module", watchDigest)],
            allowRuntimeAdmission = false,
          ),
        ],
        extraModules = @[bootMod],
      )
      check c.initWith(cfg).code == 0
      c.stock(grpCatalog, grpObjects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.watch", "logos.probe")
      c.addAnchor("org2", orgPub2, "logos.meter.alt")

      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.meter.alt", "1.0.0")
      c.installPackage(d, "logos.probe", "1.0.0")

      # Refused before any active pin exists
      let (noPinCode, _, noPinRaw) = c.ctlJson(
        "group", "admit", "dyn_grp", "meter_module", "--signer", hexOf(orgPub1)
      )
      checkpoint noPinRaw
      check noPinCode != 0 and "no active runtime package pin" in noPinRaw

      # Create package-backed instance of meter_module (creates active process pin)
      let (cc, cj, craw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "d2-t2-k1",
      )
      checkpoint craw
      check cc == 0
      let meterInst = cj{"result"}{"instance"}.getStr

      # Refused on closed_grp (`allow_runtime_admission: false`)
      let (clCode, _, clRaw) = c.ctlJson(
        "group", "admit", "closed_grp", "meter_module", "--signer", hexOf(orgPub1)
      )
      checkpoint clRaw
      check clCode != 0

      # [D2-R1] Conflicting solo `host_program` ("other" vs dyn_grp's "plain") MUST be refused
      let (miBad, _, miBadRaw) = c.ctlJson(
        "module", "configure-install", "meter_module", "--host-program", "other"
      )
      checkpoint miBadRaw
      check miBad == 0
      let (conflictCode, _, conflictRaw) = c.ctlJson(
        "group", "admit", "dyn_grp", "meter_module", "--signer", hexOf(orgPub1)
      )
      checkpoint conflictRaw
      check conflictCode != 0 and "conflicting host_program" in conflictRaw
      # Clear conflicting solo install so meter_module has NO solo host_program
      check c.ctlJson("module", "clear-install", "meter_module")[0] == 0

      # Refused on wrong signer (orgPub2 does not match installed orgPub1 package)
      let (wsCode, _, wsRaw) = c.ctlJson(
        "group",
        "admit",
        "dyn_grp",
        "meter_module",
        "--signer",
        hexOf(orgPub2),
        "--instance",
        meterInst,
      )
      checkpoint wsRaw
      check wsCode != 0 and "signer" in wsRaw

      # Refused on wrong `--expect-commitment`
      let wrongRoot = repeat("ff", 32)
      let (wrCode, _, wrRaw) = c.ctlJson(
        "group",
        "admit",
        "dyn_grp",
        "meter_module",
        "--signer",
        hexOf(orgPub1),
        "--expect-commitment",
        wrongRoot,
      )
      checkpoint wrRaw
      check wrCode != 0 and "manifest" in wrRaw

      # D2-C5 #4: admitting a module while any instance of it is running/ready MUST be refused!
      check c.ctlJson(
        "module", "configure-install", "meter_module", "--host-program", "plain"
      )[0] == 0
      let (permCode, _, permRaw) = c.ctlJson(
        "permissions", "set", meterInst, "--permission", "logos-core-nim.host-ambient"
      )
      checkpoint permRaw
      check permCode == 0
      let (stSolo, _, rawSolo) =
        c.ctlJson("module", "start", "meter_module", "--instance", meterInst)
      checkpoint rawSolo
      check stSolo == 0
      check c.waitState(meterInst, "ready")
      let (liveAdCode, _, liveAdRaw) = c.ctlJson(
        "group", "admit", "dyn_grp", "meter_module", "--signer", hexOf(orgPub1)
      )
      checkpoint liveAdRaw
      check liveAdCode != 0 and "stop" in liveAdRaw
      check c.ctlJson("module", "stop", "meter_module", "--instance", meterInst)[0] == 0
      check c.waitState(meterInst, "unloaded")
      # Clear solo install again so runtime admission runs with ZERO solo host_program (`D2-R1`)
      check c.ctlJson("module", "clear-install", "meter_module")[0] == 0

      let meterRootHex = c.inspectValueRoot("logos.meter", "1.0.0")
      # [D2-R1] Runtime admission into a group with `program: "plain"` succeeds WITHOUT solo `host_program`!
      let (adCode, adJ, adRaw) = c.ctlJson(
        "group",
        "admit",
        "dyn_grp",
        "meter_module",
        "--signer",
        hexOf(orgPub1),
        "--expect-commitment",
        meterRootHex,
      )
      checkpoint adRaw
      check adCode == 0
      check not adJ{"result"}{"already_admitted"}.getBool
      check adJ{"result"}{"store_revision"}.getInt >= 1
      check adJ{"result"}{"runtime_group_revision"}.getInt >= 1
      check not adJ{"result"}{"restart_required"}.getBool

      # [D2-R1] Post-admission `configure-module-install` on unloaded member:
      # 1. Conflicting `--host-program other` is refused
      let (postBadCode, _, postBadRaw) = c.ctlJson(
        "module", "configure-install", "meter_module", "--host-program", "other"
      )
      checkpoint postBadRaw
      check postBadCode != 0 and "conflicts with host_program" in postBadRaw
      # 2. Post-admission permission approval WITHOUT solo `--host-program` succeeds via `hasGroupHostProgram`
      let (postPermCode, _, postPermRaw) = c.ctlJson(
        "module", "configure-install", "meter_module", "--instance", meterInst,
        "--permission", "logos-core-nim.host-ambient",
      )
      checkpoint postPermRaw
      check postPermCode == 0
      # 3. Post-admission matching `--host-program plain` succeeds
      let (postOkCode, _, postOkRaw) = c.ctlJson(
        "module", "configure-install", "meter_module", "--host-program", "plain"
      )
      checkpoint postOkRaw
      check postOkCode == 0

      # Idempotent re-admission returns `already_admitted: true`
      let (ad2Code, ad2J, ad2Raw) = c.ctlJson(
        "group",
        "admit",
        "dyn_grp",
        "meter_module",
        "--signer",
        hexOf(orgPub1),
        "--expect-commitment",
        meterRootHex,
      )
      checkpoint ad2Raw
      check ad2Code == 0
      check ad2J{"result"}{"already_admitted"}.getBool

      # D2-C5 #3: `clear-module-install` and `clear-package-pin` are refused while admitted
      let (cmiCode, _, cmiRaw) = c.ctlJson("module", "clear-install", "meter_module")
      checkpoint cmiRaw
      check cmiCode != 0 and "remove meter_module from host group" in cmiRaw
      let (cpinCode, _, cpinRaw) = c.ctlJson("clear-package-pin", "meter_module")
      checkpoint cpinRaw
      check cpinCode != 0 and "remove meter_module from host group" in cpinRaw

      # D2-C5 #2: `held-packages` includes `logos.meter@1.0.0` (package remove refused)
      let (rmPkgCode, _, rmPkgRaw) =
        c.ctlJson("package", "remove", "logos.meter", "1.0.0")
      checkpoint rmPkgRaw
      check rmPkgCode != 0

      # Start both bootstrap and admitted runtime member -> same host PID!
      check c.ctlJson("module", "start", "beacon_module", "--instance", "grp_boot")[0] ==
        0
      check c.waitState("grp_boot", "ready")
      check c.ctlJson("module", "start", "meter_module", "--instance", meterInst)[0] == 0
      check c.waitState(meterInst, "ready")

      let gLive = c.groupInfoOf("dyn_grp")
      check gLive != nil and gLive{"host_alive"}.getBool
      check gLive{"live_members"}.getElems.len == 2
      let firstPid = gLive{"host_pid"}.getInt
      check readFile(c.probeStateDir("grp_boot") / "pid.txt").strip == $firstPid

      # Check file mode 0600 (POSIX) / self-only DACL (Windows) on state/host-groups.cbor
      when defined(posix):
        var stBuf: Stat
        check stat(c.s.hostGroupsPath.cstring, stBuf) == 0
        check (stBuf.st_mode.uint32 and 0o777'u32) == 0o600'u32
      elif defined(windows):
        check winCheckSelfOnlyFile(c.s.hostGroupsPath).get(false)
      c.stop(d)

      # Restart daemon: admission persists, both members come back in one shared host!
      d = c.readyWithCatalog()
      check c.waitState("grp_boot", "ready")
      check c.waitState(meterInst, "ready")
      let gAfter = c.groupInfoOf("dyn_grp")
      check gAfter != nil and gAfter{"host_alive"}.getBool
      check gAfter{"runtime_admissions"}.getElems.len == 1
      check gAfter{"live_members"}.getElems.len == 2
      c.stop(d)

    test "GRP-03b [D2-C5 #1]: group without explicit host_program lets admitted signer pass require_host_assignment while another signer is denied":
      let c = newCase()
      let bootMod =
        hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot")
      # Group has NO `program` (uses default module_host), while `runtime.host_programs`
      # enables `require_host_assignment = true`!
      let cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "default_prog_grp",
            program = Opt.none(string),
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("grp_boot"),
            allowRuntimeAdmission = true,
          )
        ],
        extraModules = @[bootMod],
      )
      check c.initWith(cfg).code == 0
      c.stock(grpCatalog, grpObjects)
      c.addAnchor("org1", orgPub1, "logos.meter")
      c.addAnchor("org2", orgPub2, "logos.meter.alt")

      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.meter.alt", "1.0.0")

      let (c1, j1, r1) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "d2-t3b-k1",
      )
      checkpoint r1
      check c1 == 0
      let inst1 = j1{"result"}{"instance"}.getStr

      # Admit org1's meter_module to a group with `program: none`:
      # first verify `permissions set` fails BEFORE admission because `require_host_assignment = true`
      let (pBefore, _, pBeforeRaw) = c.ctlJson(
        "permissions", "set", inst1, "--permission", "logos-core-nim.host-ambient"
      )
      checkpoint pBeforeRaw
      check pBefore != 0 and "host_program" in pBeforeRaw

      # Admit meter_module into `default_prog_grp` (program=none) while require_host_assignment
      # is enabled and no solo host_program exists -> MUST be refused!
      let (defAdCode, _, defAdRaw) = c.ctlJson(
        "group",
        "admit",
        "default_prog_grp",
        "meter_module",
        "--signer",
        hexOf(orgPub1),
        "--instance",
        inst1,
      )
      checkpoint defAdRaw
      check defAdCode != 0 and "host_program" in defAdRaw
      c.stop(d)

      # [D2-C5 #1; D2-R1] Runtime-admitting org1's meter_module into `plain_grp` (`program: "plain"`)
      # WITHOUT any solo host_program lets `instOrg1` pass both `permissions set` AND post-admission
      # `configure-install --permission ...`, whereas `orgPub2` (`logos.meter.alt`) is still refused!
      let cfg2 = grpConfig(
        groups = @[
          makeHostGroup(
            "plain_grp",
            program = Opt.some("plain"),
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("grp_boot"),
            allowRuntimeAdmission = true,
          )
        ],
        extraModules = @[bootMod],
      )
      let c2 = newCase()
      check c2.initWith(cfg2).code == 0
      c2.stock(grpCatalog, grpObjects)
      c2.addAnchor("org1", orgPub1, "logos.meter")
      c2.addAnchor("org2", orgPub2, "logos.meter.alt")
      var d2 = c2.readyWithCatalog()
      c2.installPackage(d2, "logos.meter", "1.0.0")
      c2.installPackage(d2, "logos.meter.alt", "1.0.0")

      let (ca, ja, ra) = c2.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "d2-t3b-ka",
      )
      checkpoint ra
      check ca == 0
      let instOrg1 = ja{"result"}{"instance"}.getStr
      # Runtime admit WITHOUT solo host_program (`D2-R1`)
      let (radCode, _, radRaw) = c2.ctlJson(
        "group",
        "admit",
        "plain_grp",
        "meter_module",
        "--signer",
        hexOf(orgPub1),
        "--instance",
        instOrg1,
      )
      checkpoint radRaw
      check radCode == 0
      # D2-C5 #1 + D2-R1: org1 passes require_host_assignment via runtime group admission with ZERO solo host_program!
      let (ciPerm, _, ciPermRaw) = c2.ctlJson(
        "module", "configure-install", "meter_module", "--instance", instOrg1,
        "--permission", "logos-core-nim.host-ambient",
      )
      checkpoint ciPermRaw
      check ciPerm == 0
      let (pa, _, pra) = c2.ctlJson(
        "permissions", "set", instOrg1, "--permission", "logos-core-nim.host-ambient"
      )
      checkpoint pra
      check pa == 0

      # Now test a DIFFERENT signer (`org2` / `logos.meter.alt`) in a fresh session with offline
      # `plain_grp` (admitting ONLY `org1`) -> MUST be refused!
      c2.stop(d2)
      let cfg3 = grpConfig(
        groups = @[
          makeHostGroup(
            "plain_grp",
            program = Opt.some("plain"),
            members = @[
              memberByDigest("beacon_module", probeDigest),
              memberBySigner("meter_module", @orgPub1),
            ],
            bootstrapMember = Opt.some("grp_boot"),
          )
        ],
        extraModules = @[bootMod],
      )
      let c3 = newCase()
      check c3.initWith(cfg3).code == 0
      c3.stock(grpCatalog, grpObjects)
      c3.addAnchor("org1", orgPub1, "logos.meter")
      c3.addAnchor("org2", orgPub2, "logos.meter.alt")
      var d3 = c3.readyWithCatalog()
      c3.installPackage(d3, "logos.meter.alt", "1.0.0")
      let (cb, jb, rb) = c3.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter.alt@1.0.0",
        "--request-key", "d2-t3b-kb",
      )
      checkpoint rb
      check cb == 0
      let instOrg2 = jb{"result"}{"instance"}.getStr
      let (pb, _, prb) = c3.ctlJson(
        "permissions", "set", instOrg2, "--permission", "logos-core-nim.host-ambient"
      )
      checkpoint prb
      check pb != 0 and "host_program" in prb
      c3.stop(d3)

    test "GRP-04 [IMPL-DECISION G1478]: a module admitted while the host runs joins it, restart_required when it cannot, live remove-group-member (Rule 8 authority-revoked + stop_removed), and offline remove":
      let c = newCase()
      let bootMod =
        hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot")
      let cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "live_grp",
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("grp_boot"),
            allowRuntimeAdmission = true,
          )
        ],
        extraModules = @[
          bootMod,
          hostedEntry("grp_work", "beacon_module", probeLib, beaconRoot, "grp_work"),
        ],
      )
      check c.initWith(cfg).code == 0
      c.stock(grpCatalog, grpObjects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.watch")

      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.watch", "1.0.0")

      # Start bootstrap so GroupHost is alive
      let (sb, _, rsb) =
        c.ctlJson("module", "start", "beacon_module", "--instance", "grp_boot")
      checkpoint rsb
      check sb == 0
      check c.waitState("grp_boot", "ready")

      # Create meter_module and watch_module pins (stopped)
      let (cm, jm, rm) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "d2-t4-k1",
      )
      checkpoint rm
      check cm == 0
      let meterInst = jm{"result"}{"instance"}.getStr
      let (mi4, _, rmi4) = c.ctlJson(
        "module", "configure-install", "meter_module", "--host-program", "plain"
      )
      checkpoint rmi4
      check mi4 == 0

      let (p4, _, rp4) = c.ctlJson(
        "permissions", "set", meterInst, "--permission", "logos-core-nim.host-ambient"
      )
      checkpoint rp4
      check p4 == 0

      proc hostPid(): int =
        c.waitGroupAlive("live_grp", true){"host_pid"}.getInt

      proc admit(module, instance: string): JsonNode =
        let (code, j, raw) = c.ctlJson(
          "group",
          "admit",
          "live_grp",
          module,
          "--signer",
          hexOf(orgPub1),
          "--instance",
          instance,
        )
        checkpoint raw
        check code == 0
        j{"result"}

      proc start(module, instance: string): tuple[code: int, raw: string] =
        let (code, _, raw) =
          c.ctlJson("module", "start", module, "--instance", instance)
        checkpoint raw
        (code, raw)

      # A module that is let in while the group's host runs joins that host.
      let first = hostPid()
      let one = admit("meter_module", meterInst)
      check not one{"already_admitted"}.getBool and
        not one{"restart_required"}.getBool(true)
      let same = admit("meter_module", meterInst)
      check same{"already_admitted"}.getBool and
        not same{"restart_required"}.getBool(true)
      check start("meter_module", meterInst).code == 0
      check c.waitState(meterInst, "ready")
      check hostPid() == first and c.stateOf("grp_boot") == "ready"

      # The controls that logosd allows are those that every host has.
      let (gc, gj, graw) =
        c.ctlJson("group", "set-controls", "live_grp", "--host-ambient")
      checkpoint graw
      check gc == 0 and not gj{"result"}{"restart_required"}.getBool(true)

      # A new host takes both.
      check c.ctlJson("group", "stop", "live_grp")[0] == 0
      check c.waitState("grp_boot", "unloaded")
      check pidGone(first)
      check start("beacon_module", "grp_boot").code == 0
      check c.waitState("grp_boot", "ready")
      check start("meter_module", meterInst).code == 0
      check c.waitState(meterInst, "ready")

      # Live remove with `--stop-removed` -> Rule 8 revokes membership + stops instance cleanly
      let (rm1, rm1J, rm1Raw) =
        c.ctlJson("group", "remove", "live_grp", "meter_module", "--stop-removed")
      checkpoint rm1Raw
      check rm1 == 0
      check rm1J{"result"}{"removed"}.getBool
      check c.waitState(meterInst, "unloaded")

      # Admit watch_module, stop daemon, then test `logosctl group remove --offline`
      let (cw, jw, rw) = c.ctlJson(
        "module", "create", "watch_module", "--package", "logos.watch@1.0.0",
        "--request-key", "d2-t4-k2",
      )
      checkpoint rw
      check cw == 0
      let watchInst = jw{"result"}{"instance"}.getStr
      check c.ctlJson(
        "module", "configure-install", "watch_module", "--host-program", "plain"
      )[0] == 0
      let two = admit("watch_module", watchInst)
      check not two{"already_admitted"}.getBool and
        not two{"restart_required"}.getBool(true)
      check c.ctlJson("group", "stop", "live_grp")[0] == 0
      check c.waitState("grp_boot", "unloaded")
      c.stop(d)

      let (offCode, offJ, offRaw) =
        c.ctlJson("group", "remove", "live_grp", "watch_module", "--offline")
      checkpoint offRaw
      check offCode == 0
      check offJ{"result"}{"removed"}.getBool
      let storeDoc = readHostGroupsStore(c.s).expect("store reads")
      check storeDoc.admissions.len == 0
      let revBeforeRollback = storeDoc.revision

      # GRP-04b [NC-D2-4]: injected `runtimeUpdateHostGroup` failure rolls back `state/host-groups.cbor` atomically
      when defined(lcnTestHooks):
        var sl = lockSession(c.s).expect("lock session")
        var ad = assembleDaemon(c.s).expect("assemble in-process")
        check startDaemon(ad).isOk
        defer:
          discard runtimeRequestShutdown(ad.rt)
          discard runtimeWaitForShutdown(ad.rt)
          discard destroyRuntime(ad)
          ad.release()
          sl.release()
        let waitSock = getMonoTime() + initDuration(milliseconds = ReadyMs)
        while getMonoTime() < waitSock:
          if c.ctlJson("group", "ls")[0] == 0:
            break
          sleep(50)
        failNextGroupUpdateForTests()
        let (rbCode, _, rbRaw) = c.ctlJson(
          "group",
          "admit",
          "live_grp",
          "meter_module",
          "--signer",
          hexOf(orgPub1),
          "--instance",
          meterInst,
        )
        checkpoint rbRaw
        check rbCode != 0 and "injected runtimeUpdateHostGroup failure" in rbRaw
        let afterRb = readHostGroupsStore(c.s).expect("store reads after rollback")
        check afterRb.admissions.len == 0
        check afterRb.revision == revBeforeRollback

        # A member that runs no more and cannot leave its host (its release waits for the
        # others): the host takes nobody new until it has ended.
        for name in ["grp_boot", "grp_work"]:
          check start("beacon_module", name).code == 0
          check c.waitState(name, "ready")
        let held = hostPid()
        check engineOf(ad.rt).forceReleaseForTests("grp_work").isOk
        let heldBy = getMonoTime() + initDuration(milliseconds = ReadyMs)
        while getMonoTime() < heldBy and
            not runtimeHostGroupStatus(ad.rt, "live_grp").get.members.anyIt(
              it.pendingForce
            )
        :
          sleep(20)
        let three = admit("meter_module", meterInst)
        check not three{"already_admitted"}.getBool and three{"restart_required"}.getBool
        let refused = start("meter_module", meterInst)
        check refused.code != 0 and
          "predates the group's current definition" in refused.raw and
          "grp_work cannot leave it" in refused.raw
        check hostPid() == held and c.stateOf("grp_boot") == "ready"
        check c.ctlJson("group", "stop", "live_grp")[0] == 0
        check pidGone(held)
        let again = admit("meter_module", meterInst)
        check again{"already_admitted"}.getBool and
          not again{"restart_required"}.getBool(true)
        check start("beacon_module", "grp_boot").code == 0
        check start("meter_module", meterInst).code == 0
        check c.waitState(meterInst, "ready")

        # The group deleted, and made again for another program while its host still ends:
        # `grp_boot` hangs at its end. The module is stopped first, since the Runtime
        # would go on with a requested one outside the group.
        check c.ctlJson("module", "stop", "meter_module", "--instance", meterInst)[0] ==
          0
        check c.waitState(meterInst, "unloaded")
        createDir(c.probeStateDir("grp_boot"))
        writeFile(c.probeStateDir("grp_boot") / "hang_destroy", "1\n")
        let old = hostPid()
        check c.ctlJson("group", "delete", "live_grp")[0] == 0
        let (rp, _, rpRaw) = c.ctlJson(
          "module", "configure-install", "meter_module", "--host-program", "other"
        )
        checkpoint rpRaw
        check rp == 0
        let (mk, mkJ, mkRaw) = c.ctlJson(
          "group",
          "create",
          "live_grp",
          "--member",
          "watch_module:" & hexOf(orgPub1),
          "--program",
          "other",
          "--allow-runtime-admission",
        )
        checkpoint mkRaw
        check mk == 0 and mkJ{"result"}{"restart_required"}.getBool
        check admit("meter_module", meterInst){"restart_required"}.getBool
        let other = start("meter_module", meterInst)
        check other.code != 0 and "predates the group's current definition" in other.raw
        check pidGone(old)
        # A refused start stays requested, so the Runtime starts the module by itself now.
        check c.waitState(meterInst, "ready")
        check hostPid() != old
        check c.ctlJson("module", "stop", "meter_module", "--instance", meterInst)[0] ==
          0
        check c.waitState(meterInst, "unloaded")
        check not admit("meter_module", meterInst){"restart_required"}.getBool(true)

    when defined(lcnTestHooks):
      proc held(n: int): bool =
        ## `n` starts wait for their decision.
        let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
        while heldExecutionsForTests() < n and getMonoTime() < until:
          sleep(1)
        heldExecutionsForTests() == n

      test "GRP-04c [IMPL-DECISION G1499]: the group's recovery never ends a start that somebody asked for, in the mode bootstrap-only, and of a quarantined member":
        for quarantined in [false, true]:
          let c = newCase()
          let cfg = grpConfig(
            groups = @[
              makeHostGroup(
                "look_grp",
                members = @[memberByDigest("beacon_module", probeDigest)],
                bootstrapMember = Opt.some("grp_boot"),
                recovery = Opt.some(
                  LcnDcGroupRecovery(
                    mode: LcnDcGroupRecoveryModeChoice(
                      kind:
                        if quarantined:
                          LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial
                        else:
                          LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only
                    ),
                    settle_ms: Opt.some(uint32(300 * Slow)),
                  )
                ),
              )
            ],
            extraModules = @[
              hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot"),
              hostedEntry("grp_work", "beacon_module", probeLib, beaconRoot, "grp_work"),
            ],
          )
          check c.initWith(cfg).code == 0
          var sl = lockSession(c.s).expect("lock session")
          var ad = assembleDaemon(c.s).expect("assemble in-process")
          lookEveryForTests(1)
          check startDaemon(ad).isOk
          defer:
            holdExecutionsForTests(false)
            lookEveryForTests(0)
            discard runtimeRequestShutdown(ad.rt)
            discard runtimeWaitForShutdown(ad.rt)
            discard destroyRuntime(ad)
            ad.release()
            sl.release()
          let served = getMonoTime() + initDuration(milliseconds = ReadyMs)
          while getMonoTime() < served and c.ctlJson("group", "ls")[0] != 0:
            sleep(50)
          check c.ctlJson("module", "start", "beacon_module", "--instance", "grp_boot")[
            0
          ] == 0
          check c.waitState("grp_boot", "ready")
          # The recovery looks at the members that have run in the group.
          let work = @["beacon_module", "--instance", "grp_work"]
          check c.ctlJson(@["module", "start"] & work)[0] == 0
          check c.ctlJson(@["module", "stop"] & work)[0] == 0
          check c.waitState("grp_work", "unloaded")
          if quarantined:
            check updateStoreLocked(
              ad.hostGroupManager,
              proc(d: var LcnHostGroupsStore) =
                d.addQuarantineIn(
                  "look_grp", "grp_work", "beacon_module", 2'u32, 1'u64,
                  "the case says so",
                ),
            ).isOk

          proc heldStart(name: string): Child =
            ## The start is accepted and waits for its decision: `requested` and `unloaded`.
            holdExecutionsForTests(true)
            result = spawnChild(
              ctlExe,
              @[
                "--session-dir", c.s.dir, "--json", "--timeout", CtlTimeout, "module",
                "start",
              ] & work,
              c.dir,
              name,
            )
            check held(1)

          proc looksTwice() =
            ## The second look from here began after what came before.
            let before = looksForTests()
            let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
            while looksForTests() < before + 2 and getMonoTime() < until:
              sleep(1)
            check looksForTests() >= before + 2

          proc getsReady(start: Child) =
            holdExecutionsForTests(false)
            check start.waitExit(CtlRunMs) == 0
            let said = readFile(start.outPath)
            checkpoint said & readFile(start.errPath)
            check parseJson(said){"result"}{"state"}.getStr == "ready"
            # Nor does a stop that was ordered before come later.
            looksTwice()
            check c.stateOf("grp_work") == "ready"

          let start = heldStart("held-start")
          looksTwice()
          getsReady(start)
          if not quarantined:
            # The group's host ends meanwhile. The recovery leaves the members down before
            # it recovers the `bootstrap_member`, whose own decision is then the second.
            check c.ctlJson(@["module", "stop"] & work)[0] == 0
            check c.waitState("grp_work", "unloaded")
            let again = heldStart("held-start-2")
            let pid = c.groupInfoOf("look_grp"){"host_pid"}.getInt
            forceKillPid(pid)
            check pidGone(pid)
            check held(2)
            getsReady(again)
            check c.waitState("grp_boot", "ready")

    test "GRP-05 [D2-C3]: stop-group stops non-bootstrap before bootstrap_member, and --force terminates hung destroy cleanly to unloaded with OS reap":
      let c = newCase()
      let traceFile = c.dir / "stop-order.trace"
      let bootMod =
        hostedEntry("probe_boot", "beacon_module", probeLib, beaconRoot, "probe_boot")
      let workMod =
        hostedEntry("probe_work", "beacon_module", probeLib, beaconRoot, "probe_work")
      let cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "stop_grp",
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("probe_boot"),
            recovery = Opt.some(
              LcnDcGroupRecovery(
                mode: LcnDcGroupRecoveryModeChoice(
                  kind: LcnDcGroupRecoveryModeChoiceKind.Disabled
                )
              )
            ),
          )
        ],
        extraModules = @[bootMod, workMod],
      )
      check c.initWith(cfg).code == 0
      c.stock(grpCatalog, grpObjects)
      createDir(c.probeStateDir("probe_boot"))
      createDir(c.probeStateDir("probe_work"))
      writeFile(c.probeStateDir("probe_boot") / "trace_target", traceFile)
      writeFile(c.probeStateDir("probe_work") / "trace_target", traceFile)

      var d = c.startFast()
      check c.ctlJson("module", "start", "beacon_module", "--instance", "probe_boot")[0] ==
        0
      check c.waitState("probe_boot", "ready")
      check c.ctlJson("module", "start", "beacon_module", "--instance", "probe_work")[0] ==
        0
      check c.waitState("probe_work", "ready")

      let gBefore = c.groupInfoOf("stop_grp")
      check gBefore != nil and gBefore{"host_alive"}.getBool
      let gracefulPid = gBefore{"host_pid"}.getInt

      # Graceful stop-group: non-bootstrap `probe_work` destroys BEFORE `probe_boot`
      let (sgCode, sgJ, sgRaw) = c.ctlJson("group", "stop", "stop_grp")
      checkpoint sgRaw
      check sgCode == 0
      check not sgJ{"result"}{"forced"}.getBool
      check sgJ{"result"}{"host_ended"}.getBool
      check c.waitState("probe_work", "unloaded")
      check c.waitState("probe_boot", "unloaded")
      check pidGone(gracefulPid)

      let traceLines = readFile(traceFile).splitLines()
      var workDestroyIdx = -1
      var bootDestroyIdx = -1
      for i, line in traceLines:
        if line.startsWith("destroy:") and line.endsWith(":probe_work"):
          workDestroyIdx = i
        elif line.startsWith("destroy:") and line.endsWith(":probe_boot"):
          bootDestroyIdx = i
      checkpoint traceLines.join(" | ")
      check workDestroyIdx >= 0 and bootDestroyIdx >= 0
      check workDestroyIdx < bootDestroyIdx

      # Now plant `hang_destroy` in `probe_work` and test `--force` with short `--deadline-ms`
      writeFile(c.probeStateDir("probe_work") / "hang_destroy", "1\n")
      check c.ctlJson("module", "start", "beacon_module", "--instance", "probe_boot")[0] ==
        0
      check c.waitState("probe_boot", "ready")
      check c.ctlJson("module", "start", "beacon_module", "--instance", "probe_work")[0] ==
        0
      check c.waitState("probe_work", "ready")

      let gHung = c.groupInfoOf("stop_grp")
      check gHung != nil and gHung{"host_alive"}.getBool
      let hungPid = gHung{"host_pid"}.getInt

      let (fgCode, fgJ, fgRaw) =
        c.ctlJson("group", "stop", "stop_grp", "--deadline-ms", "1500", "--force")
      checkpoint fgRaw
      check fgCode == 0
      check fgJ{"result"}{"forced"}.getBool
      check fgJ{"result"}{"host_ended"}.getBool
      # D2-C2: forced group stop ends members cleanly in `unloaded` (NOT `error`) with OS reap!
      check c.waitState("probe_work", "unloaded")
      check c.waitState("probe_boot", "unloaded")
      check pidGone(hungPid)
      c.stop(d)

    test "[IMPL-DECISION G1474] stop-group with start_again starts bootstrap_member in a new host, also when its caller is gone":
      let c = newCase()
      let recovery = LcnDcGroupRecovery(
        mode: LcnDcGroupRecoveryModeChoice(
          kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only
        ),
        settle_ms: Opt.some(uint32(300 * Slow)),
        max_group_restarts: Opt.some(3'u32),
        backoff_initial_ms: Opt.some(uint32(500 * Slow)),
        backoff_max_ms: Opt.some(uint32(500 * Slow)),
      )
      let cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "again_grp",
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("probe_boot"),
            recovery = Opt.some(recovery),
          ),
          makeHostGroup(
            "bare_grp",
            members = @[memberByDigest("sensor_module", newSeqWith(32, 7'u8))],
            bootstrapMember = Opt.none(string),
            recovery = Opt.none(LcnDcGroupRecovery),
          ),
          makeHostGroup(
            "held_grp",
            members = @[memberByDigest("watch_module", watchDigest)],
            bootstrapMember = Opt.some("held"),
            recovery = Opt.none(LcnDcGroupRecovery),
          ),
          makeHostGroup(
            "kept_grp",
            members = @[memberByDigest("meter_module", meterDigest)],
            bootstrapMember = Opt.some("kept"),
            recovery = Opt.none(LcnDcGroupRecovery),
          ),
        ],
        extraModules = @[
          hostedEntry("probe_boot", "beacon_module", probeLib, beaconRoot, "probe_boot"),
          hostedEntry("probe_work", "beacon_module", probeLib, beaconRoot, "probe_work"),
          hostedEntry("held", "watch_module", watchLib, watchRoot, "held"),
          hostedEntry("kept", "meter_module", meterLib, meterRoot, "kept"),
        ],
        startList = @["held", "kept"],
        extraRules = @[
          permUpdateRule(),
          LcnApRule(
            kind: LcnApRuleKind.lcn_Ap_deny,
            arm_lcn_Ap_deny: LcnApDeny(
              subject: LcnApSubject(instances: Opt.some(@[CtlInstance])),
              scopes: @[
                LcnApScope(
                  kind: LcnApScopeKind.lcn_Ap_module_execution,
                  arm_lcn_Ap_module_execution: LcnApModuleExecution(
                    targets: LcnApSelector(instances: Opt.some(@["held"])),
                    actions: @[
                      LcnApModuleExecutionActionsLIChoice(
                        kind: LcnApModuleExecutionActionsLIChoiceKind.Start
                      )
                    ],
                  ),
                ),
                LcnApScope(
                  kind: LcnApScopeKind.lcn_Ap_runtime_control,
                  arm_lcn_Ap_runtime_control: LcnApRuntimeControl(
                    methods: Opt.some(
                      @[LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: "start_module")]
                    ),
                    targets:
                      Opt.some(LcnApSelector(modules: Opt.some(@["meter_module"]))),
                  ),
                ),
              ],
            ),
          ),
        ],
      )
      let made = c.initWith(cfg)
      checkpoint made.stdout & made.stderr
      require made.code == 0
      c.stock(grpCatalog, grpObjects)
      for name in ["probe_boot", "probe_work"]:
        createDir(c.probeStateDir(name))
      createDir(c.probeStateDir("held"))
      writeFile(
        c.probeStateDir("held") / "watch.cmd",
        hexOf(meterRoot) & "\n" &
          hexOf(
            encodeCbor(
              schemaResponse(meterSet, meterSet.primary.root).expect("meter schema")
            )
          ) & "\nnoopen\n",
      )

      proc starts(module, instance: string) =
        check c.ctlJson("module", "start", module, "--instance", instance)[0] == 0
        check c.waitState(instance, "ready")

      proc hostPid(): int =
        c.waitGroupAlive("again_grp", true){"host_pid"}.getInt

      proc again(more: varargs[string]): JsonNode =
        let (code, j, raw) =
          c.ctlJson(@["group", "stop", "again_grp", "--start-again"] & @more)
        checkpoint raw
        result = j{"result"}
        check result{"host_ended"}.getBool
        # A member that is not ready is a failure of the command, with the whole answer.
        check code == (if result{"started_again"}.getBool: 0 else: 4)

      proc counted(): int =
        for ep in readHostGroupsStore(c.s).expect("store reads").recovery_episodes.get(
          @[]
        ):
          checkpoint $ep
          if ep.group == "again_grp":
            result += int(ep.bootstrap_crashes) + ep.crash_timestamps_ms.len

      var d = c.startFast()
      # Nothing says what to start again there, so nothing is stopped.
      let refused = c.ctl("group", "stop", "bare_grp", "--start-again")
      checkpoint refused.stdout & refused.stderr
      check refused.code != 0 and "has no bootstrap_member" in refused.stderr and
        "nothing was stopped" in refused.stderr

      starts("beacon_module", "probe_boot")
      starts("beacon_module", "probe_work")
      let first = hostPid()
      let one = again()
      check one{"started_again"}.getBool and one{"not_ready"} == nil and
        one{"stopped"}.len == 2
      check pidGone(first)
      check c.waitState("probe_boot", "ready")
      let second = hostPid()
      check second != first and c.stateOf("probe_work") == "unloaded"
      check counted() == 0
      # The stop with `--force` has the same start, and counts as little.
      starts("beacon_module", "probe_work")
      let hard = again("--force")
      check hard{"forced"}.getBool and hard{"started_again"}.getBool
      check pidGone(second)
      check hostPid() != second and c.stateOf("probe_work") == "unloaded"
      check counted() == 0
      # Without the option there is no word about a start.
      let (_, plain, plainRaw) = c.ctlJson("group", "stop", "again_grp")
      checkpoint plainRaw
      check plain{"result"}{"started_again"} == nil
      check c.waitState("probe_boot", "unloaded")
      sleep(700 * Slow)
      check c.stateOf("probe_boot") == "unloaded"
      # In a group that is stopped already it is a start.
      let fresh = again()
      check fresh{"started_again"}.getBool and fresh{"stopped"}.len == 0
      check c.waitState("probe_boot", "ready")

      # A member of the group that asks for it ends with its host: here its caller is
      # killed while a member that never ends holds the stop up.
      starts("beacon_module", "probe_work")
      writeFile(c.probeStateDir("probe_work") / "hang_destroy", "1\n")
      let third = hostPid()
      proc askAndLeave(deadlineMs: int) =
        let asked = spawnChild(
          ctlExe,
          @[
            "--session-dir",
            c.s.dir,
            "group",
            "stop",
            "again_grp",
            "--start-again",
            "--deadline-ms",
            $deadlineMs,
          ],
          c.dir,
          "asked",
        )
        sleep(700 * Slow)
        check asked.alive and c.stateOf("probe_boot") == "ready"
        killChild(asked)

      askAndLeave(3_000 * Slow)
      check pidGone(third)
      removeFile(c.probeStateDir("probe_work") / "hang_destroy")
      check c.waitState("probe_boot", "ready")
      check hostPid() != third and c.stateOf("probe_work") == "unloaded"
      check counted() == 0

      # A start that fails is said, and is no crash of the old host: the recovery goes on
      # with the member as after any other start of it.
      writeFile(c.probeStateDir("probe_boot") / "fail_on_init", "1\n")
      let failed = again()
      checkpoint $failed
      check not failed{"started_again"}.getBool(true) and
        "probe_boot was started and is not ready: error" in failed{"not_ready"}.getStr
      let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while counted() == 0 and getMonoTime() < until:
        sleep(50)
      check counted() > 0
      removeFile(c.probeStateDir("probe_boot") / "fail_on_init")
      check c.waitState("probe_boot", "ready")

      # The start is asked of the authority as any other one. Who may not ask for it stops
      # nothing.
      let kept = c.ctl("group", "stop", "kept_grp", "--start-again")
      checkpoint kept.stdout & kept.stderr
      check kept.code != 0 and "start_module of kept" in kept.stderr and
        "nothing was stopped" in kept.stderr
      check c.stateOf("kept") == "ready"
      # Whether the member may run for this caller, the authority says at the start alone:
      # the orchestrator started this one.
      let (heldCode, heldJ, heldRaw) =
        c.ctlJson("group", "stop", "held_grp", "--start-again")
      checkpoint heldRaw
      let held = heldJ{"result"}
      check heldCode == 4 and held{"host_ended"}.getBool
      check not held{"started_again"}.getBool(true)
      check "start_module of held" in held{"not_ready"}.getStr
      check c.waitState("held", "unloaded")

      # An end of logosd that is asked for meanwhile wins.
      starts("beacon_module", "probe_work")
      writeFile(c.probeStateDir("probe_work") / "hang_destroy", "1\n")
      let before = d.errText.count("started probe_boot again")
      check before == 4 and "probe_boot is not ready again: " in d.errText
      askAndLeave(3_000 * Slow)
      c.stop(d)
      checkpoint d.errText
      check d.errText.count("started probe_boot again") == before

    test "GRP-06a [D2-C4]: bootstrap-then-serial canary attribution quarantines crashing member persistently across restart with zero collateral penalty and clear-quarantine":
      let c = newCase()
      let bootMod =
        hostedEntry("grp_boot", "meter_module", meterLib, meterRoot, "grp_boot")
      let sibMod =
        hostedEntry("grp_sib", "meter_module", meterLib, meterRoot, "grp_sib")
      let canaryMod =
        hostedEntry("grp_canary", "beacon_module", probeLib, beaconRoot, "grp_canary")
      let rec = LcnDcGroupRecovery(
        mode: LcnDcGroupRecoveryModeChoice(
          kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial
        ),
        settle_ms: Opt.some(uint32(500 * Slow)),
        crash_window_ms: Opt.some(uint32(60_000 * Slow)),
        max_group_restarts: Opt.some(5'u32),
        quarantine_after: Opt.some(2'u32),
        backoff_initial_ms: Opt.some(100'u32),
        backoff_max_ms: Opt.some(400'u32),
      )
      let cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "rec_grp",
            members = @[
              memberByDigest("meter_module", meterDigest),
              memberByDigest("beacon_module", probeDigest),
            ],
            bootstrapMember = Opt.some("grp_boot"),
            recovery = Opt.some(rec),
          )
        ],
        extraModules = @[bootMod, sibMod, canaryMod],
      )
      check c.initWith(cfg).code == 0
      c.stock(grpCatalog, grpObjects)
      createDir(c.probeStateDir("grp_canary"))
      writeFile(c.probeStateDir("grp_canary") / "crash_after_ms", "120\n")

      var d = c.startFast()
      check c.ctlJson("module", "start", "meter_module", "--instance", "grp_boot")[0] ==
        0
      check c.waitState("grp_boot", "ready")
      check c.ctlJson("module", "start", "meter_module", "--instance", "grp_sib")[0] == 0
      check c.waitState("grp_sib", "ready")
      # Starting grp_canary triggers 2 in-settle crashes -> coordinator attributes both to
      # grp_canary, quarantines ONLY grp_canary, and brings grp_boot + grp_sib back to ready!
      discard c.ctlJson("module", "start", "beacon_module", "--instance", "grp_canary")

      let gQ = c.waitQuarantined("rec_grp", "grp_canary", timeoutMs = 45_000 * Slow)
      check gQ != nil
      check gQ{"quarantined"}.getElems.len == 1
      check gQ{"quarantined"}.getElems[0]{"instance"}.getStr == "grp_canary"
      check gQ{"quarantined"}.getElems[0]{"crashes_attributed"}.getInt >= 2
      check not gQ{"exhausted"}.getBool
      # Healthy bootstrap + sibling recovered cleanly with zero collateral quarantine
      check c.waitState("grp_boot", "ready")
      check c.waitState("grp_sib", "ready")
      # [G1499] Its request is withdrawn in the same pass, though the recovery's own start
      # has moved the revision since that pass read it.
      const Withdrawn =
        "logosd withdrew the request to run grp_canary (beacon_module): it is quarantined"
      let told = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while Withdrawn notin readFile(d.errPath) and getMonoTime() < told:
        sleep(50)
      check readFile(d.errPath).count(Withdrawn) == 1
      check c.waitState("grp_canary", "unloaded")

      # Restart daemon: quarantine persists AND D2-C4 #3 initial resync recovers grp_boot + grp_sib
      # while keeping grp_canary quarantined/unloaded!
      c.stop(d)
      d = c.startFast()
      check c.waitState("grp_boot", "ready")
      check c.waitState("grp_sib", "ready")
      let gPersisted = c.groupInfoOf("rec_grp")
      check gPersisted != nil
      check gPersisted{"quarantined"}.getElems.len == 1
      check gPersisted{"quarantined"}.getElems[0]{"instance"}.getStr == "grp_canary"
      check c.stateOf("grp_canary") != "ready"

      # Clear crash sentinel, run `clear-quarantine`, and start grp_canary cleanly
      removeFile(c.probeStateDir("grp_canary") / "crash_after_ms")
      let (cqCode, cqJ, cqRaw) =
        c.ctlJson("group", "clear-quarantine", "rec_grp", "grp_canary")
      checkpoint cqRaw
      check cqCode == 0
      check cqJ{"result"}{"cleared"}.getInt == 1
      check c.ctlJson("module", "start", "beacon_module", "--instance", "grp_canary")[0] ==
        0
      check c.waitState("grp_canary", "ready")
      let gHealthy = c.groupInfoOf("rec_grp")
      check gHealthy != nil and gHealthy{"quarantined"}.getElems.len == 0
      check gHealthy{"live_members"}.getElems.len == 3
      c.stop(d)

    test "GRP-06b [D2-C4]: disabled recovery mode suppresses lcn_orchestrator via P8, and bootstrap-only recovers only bootstrap_member":
      # Subcase 1: recovery.mode == disabled + orchestrator restart enabled -> P8 suppresses restart!
      let c1 = newCase()
      let boot1 =
        hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot")
      let disCfg = grpConfig(
        groups = @[
          makeHostGroup(
            "dis_grp",
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("grp_boot"),
            recovery = Opt.some(
              LcnDcGroupRecovery(
                mode: LcnDcGroupRecoveryModeChoice(
                  kind: LcnDcGroupRecoveryModeChoiceKind.Disabled
                )
              )
            ),
          )
        ],
        extraModules = @[boot1],
        restart = Opt.some(
          LcnDcRestart(
            kind: LcnDcRestartKind.Backoff,
            arm_Backoff: LcnDcRestartARBackoffMap(
              initial_delay_ms: 100'u32,
              max_delay_ms: 500'u32,
              multiplier: 2'u32,
              max_attempts: Opt.some(3'u32),
              stable_ms: 1_000'u32,
            ),
          )
        ),
      )
      check c1.initWith(disCfg).code == 0
      c1.stock(grpCatalog, grpObjects)
      var d1 = c1.startFast()
      check c1.ctlJson("module", "start", "beacon_module", "--instance", "grp_boot")[0] ==
        0
      check c1.waitState("grp_boot", "ready")
      let gDis = c1.groupInfoOf("dis_grp")
      check gDis != nil and gDis{"host_alive"}.getBool
      let killPid1 = gDis{"host_pid"}.getInt
      forceKillPid(killPid1)
      check pidGone(killPid1)
      # Wait 1.5 s (well past orchestrator 100 ms backoff): MUST NOT auto-restart!
      sleep(1500 * Slow)
      let gDisAfter = c1.groupInfoOf("dis_grp")
      check gDisAfter != nil and not gDisAfter{"host_alive"}.getBool
      check c1.stateOf("grp_boot") != "ready"
      c1.stop(d1)

      # Subcase 2: recovery.mode == bootstrap-only -> recovers grp_boot only, leaves grp_sib unloaded!
      let c2 = newCase()
      let boot2 =
        hostedEntry("grp_boot", "meter_module", meterLib, meterRoot, "grp_boot")
      let sib2 =
        hostedEntry("grp_sib", "beacon_module", probeLib, beaconRoot, "grp_sib")
      let boCfg = grpConfig(
        groups = @[
          makeHostGroup(
            "bo_grp",
            members = @[
              memberByDigest("meter_module", meterDigest),
              memberByDigest("beacon_module", probeDigest),
            ],
            bootstrapMember = Opt.some("grp_boot"),
            recovery = Opt.some(
              LcnDcGroupRecovery(
                mode: LcnDcGroupRecoveryModeChoice(
                  kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only
                ),
                settle_ms: Opt.some(uint32(300 * Slow)),
                backoff_initial_ms: Opt.some(100'u32),
                backoff_max_ms: Opt.some(300'u32),
              )
            ),
          )
        ],
        extraModules = @[boot2, sib2],
      )
      check c2.initWith(boCfg).code == 0
      c2.stock(grpCatalog, grpObjects)
      var d2 = c2.startFast()
      check c2.ctlJson("module", "start", "meter_module", "--instance", "grp_boot")[0] ==
        0
      check c2.waitState("grp_boot", "ready")
      check c2.ctlJson("module", "start", "beacon_module", "--instance", "grp_sib")[0] ==
        0
      check c2.waitState("grp_sib", "ready")
      let gBo = c2.groupInfoOf("bo_grp")
      check gBo != nil and gBo{"host_alive"}.getBool
      let killPid2 = gBo{"host_pid"}.getInt
      forceKillPid(killPid2)
      check pidGone(killPid2)
      # Wait for coordinator to recover bootstrap_member into a new host PID
      check c2.waitState("grp_boot", "ready")
      let gBoAfter = c2.waitGroupAlive("bo_grp", true)
      check gBoAfter != nil and gBoAfter{"host_alive"}.getBool
      check gBoAfter{"host_pid"}.getInt != int(killPid2)
      sleep(800 * Slow)
      check c2.stateOf("grp_sib") != "ready"
      # [G1499] It says so.
      check readFile(d2.errPath).count(
        "logosd withdrew the request to run grp_sib (beacon_module): in the mode bootstrap-only"
      ) == 1
      c2.stop(d2)

      # Subcase 3 [D2-R2]: max_group_restarts = 1 exhaustion + clear-quarantine recovers cleanly with zero phantom crash!
      let c3 = newCase()
      let boot3 =
        hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot")
      let exhCfg = grpConfig(
        groups = @[
          makeHostGroup(
            "exh_grp",
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("grp_boot"),
            recovery = Opt.some(
              LcnDcGroupRecovery(
                mode: LcnDcGroupRecoveryModeChoice(
                  kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only
                ),
                settle_ms: Opt.some(uint32(250 * Slow)),
                max_group_restarts: Opt.some(1'u32),
                backoff_initial_ms: Opt.some(100'u32),
                backoff_max_ms: Opt.some(200'u32),
              )
            ),
          )
        ],
        extraModules = @[boot3],
      )
      check c3.initWith(exhCfg).code == 0
      c3.stock(grpCatalog, grpObjects)
      createDir(c3.probeStateDir("grp_boot"))
      writeFile(c3.probeStateDir("grp_boot") / "crash_on_init", "1")
      var d3 = c3.startFast()
      discard c3.ctlJson("module", "start", "beacon_module", "--instance", "grp_boot")
      # Wait until coordinator marks exh_grp exhausted (max_group_restarts = 1)
      let exhDeadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
      var sawExhausted = false
      while getMonoTime() < exhDeadline:
        let g = c3.groupInfoOf("exh_grp")
        if g != nil and g{"exhausted"}.getBool and not g{"host_alive"}.getBool:
          sawExhausted = true
          break
        sleep(100)
      check sawExhausted
      const UsedUp =
        "nothing of it is started again while logosd runs, until `logosctl group clear-quarantine exh_grp`"
      check eventually(
        "the line that says what clears it",
        d3,
        proc(): bool =
          UsedUp in d3.errText,
      )
      check d3.errText.count(UsedUp) == 1
      # Fix the crash trigger and run `clear-quarantine` -> must recover cleanly with zero phantom crash!
      removeFile(c3.probeStateDir("grp_boot") / "crash_on_init")
      let (cq3, cq3J, cq3Raw) = c3.ctlJson("group", "clear-quarantine", "exh_grp")
      checkpoint cq3Raw
      check cq3 == 0
      check cq3J{"result"}{"exhausted_reset"}.getBool
      check c3.waitState("grp_boot", "ready")
      let gExhAfter = c3.waitGroupAlive("exh_grp", true)
      check gExhAfter != nil and gExhAfter{"host_alive"}.getBool
      check not gExhAfter{"exhausted"}.getBool
      # Wait past settle_ms and confirm zero phantom crashes persisted in host-groups.cbor
      sleep(500 * Slow)
      let docExh =
        readHostGroupsStore(c3.s).expect("store reads after clear-quarantine")
      if docExh.recovery_episodes.isSome:
        for ep in docExh.recovery_episodes.get:
          if ep.group == "exh_grp":
            check not ep.exhausted
            check ep.consecutive_crashes == 0'u32
            check ep.crash_timestamps_ms.len == 0
            check ep.bootstrap_crashes == 0'u32
      c3.stop(d3)

      # Subcase 4 [D2-R2]: NonCrashFailureKinds with hostAlive == false causes zero crash growth / zero exhaustion
      let c4 = newCase()
      let boot4 =
        hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot")
      let ncCfg = grpConfig(
        groups = @[
          makeHostGroup(
            "nc_grp",
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("grp_boot"),
            recovery = Opt.some(
              LcnDcGroupRecovery(
                mode: LcnDcGroupRecoveryModeChoice(
                  kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only
                ),
                settle_ms: Opt.some(uint32(200 * Slow)),
                max_group_restarts: Opt.some(1'u32),
                backoff_initial_ms: Opt.some(100'u32),
                backoff_max_ms: Opt.some(200'u32),
              )
            ),
          )
        ],
        extraModules = @[boot4],
      )
      check c4.initWith(ncCfg).code == 0
      c4.stock(grpCatalog, grpObjects)
      var d4 = c4.startFast()
      check c4.ctlJson("module", "start", "beacon_module", "--instance", "grp_boot")[0] ==
        0
      check c4.waitState("grp_boot", "ready")
      # Clearing `host-ambient` enforces a non-crash `authority-revoked` / `authority-denied` stop
      # while retaining `intent == requested` and ending the shared host (`host_alive == false`)!
      let (clrPerm, _, clrPermRaw) =
        c4.ctlJson("permissions", "set", "grp_boot", "--clear")
      checkpoint clrPermRaw
      check clrPerm == 0
      let ncStopDeadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
      var hostDown = false
      while getMonoTime() < ncStopDeadline:
        let g = c4.groupInfoOf("nc_grp")
        if g != nil and not g{"host_alive"}.getBool:
          hostDown = true
          break
        sleep(100)
      check hostDown
      # Wait until Runtime records `authority-denied` on grp_boot (after the initial
      # reconciliation probe) with host_alive == false, then snapshot store revision.
      let failDeadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
      var sawNonCrashFailure = false
      while getMonoTime() < failDeadline:
        if c4.moduleOf("grp_boot"){"failure"}.getStr == "authority-denied":
          sawNonCrashFailure = true
          break
        sleep(100)
      check sawNonCrashFailure
      let docNcBefore = readHostGroupsStore(c4.s).expect("store reads before tick")
      # Wait past SafetyResyncMs (5 s) to verify zero further recovery attempts, zero crash accounting, and zero exhaustion
      sleep(6_000)
      let gNcAfter = c4.groupInfoOf("nc_grp")
      check gNcAfter != nil and not gNcAfter{"host_alive"}.getBool
      check not gNcAfter{"exhausted"}.getBool
      let docNc = readHostGroupsStore(c4.s).expect("store reads after non-crash")
      check docNc.revision == docNcBefore.revision
      if docNc.recovery_episodes.isSome:
        for ep in docNc.recovery_episodes.get:
          if ep.group == "nc_grp":
            check not ep.exhausted
            check ep.crash_timestamps_ms.len == 0
            check ep.consecutive_crashes == 0'u32
            check ep.bootstrap_crashes == 0'u32
      c4.stop(d4)

    proc slowCase(quarantineAfter: uint32, startupMs = Opt.none(uint32)): Case =
      ## `slow_grp`: `grp_boot`, then `grp_slow`, whose sentinels are not set.
      result = newCase()
      var cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "slow_grp",
            members = @[
              memberByDigest("meter_module", meterDigest),
              memberByDigest("beacon_module", probeDigest),
            ],
            bootstrapMember = Opt.some("grp_boot"),
            recovery = Opt.some(
              LcnDcGroupRecovery(
                mode: LcnDcGroupRecoveryModeChoice(
                  kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial
                ),
                settle_ms: Opt.some(uint32(500 * Slow)),
                crash_window_ms: Opt.some(uint32(60_000 * Slow)),
                max_group_restarts: Opt.some(5'u32),
                quarantine_after: Opt.some(quarantineAfter),
                backoff_initial_ms: Opt.some(100'u32),
                backoff_max_ms: Opt.some(400'u32),
              )
            ),
          )
        ],
        extraModules = @[
          hostedEntry("grp_boot", "meter_module", meterLib, meterRoot, "grp_boot"),
          hostedEntry("grp_slow", "beacon_module", probeLib, beaconRoot, "grp_slow"),
        ],
      )
      if startupMs.isSome:
        cfg.runtime.startup_deadline_ms = startupMs
      check result.initWith(cfg).code == 0
      result.stock(grpCatalog, grpObjects)
      createDir(result.probeStateDir("grp_slow"))

    proc startSlowGroup(c: Case) =
      for (m, i) in [("meter_module", "grp_boot"), ("beacon_module", "grp_slow")]:
        check c.ctlJson("module", "start", m, "--instance", i)[0] == 0
        check c.waitState(i, "ready")

    proc killHost(c: Case, group: string) =
      let g = c.groupInfoOf(group)
      check g != nil and g{"host_pid"}.getInt > 0
      let pid = g{"host_pid"}.getInt
      forceKillPid(pid)
      check pidGone(pid)

    proc attributedTo(c: Case, group, instance: string): int =
      ## What the store holds against `instance`; -1: it is quarantined.
      let doc = readHostGroupsStore(c.s).expect("store reads")
      for q in doc.quarantined.get(@[]):
        if q.group == group and q.instance == instance:
          return -1
      for ep in doc.recovery_episodes.get(@[]):
        if ep.group == group:
          for s in ep.suspects:
            if s.instance == instance:
              return int(s.attributed_crashes)

    proc waitSettled(c: Case, group: string): bool =
      ## Whether every member of a recovery wave stayed ready for `settle_ms`: the
      ## crashes in a row are then 0 again.
      let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while getMonoTime() < until:
        for ep in readHostGroupsStore(c.s).expect("store reads").recovery_episodes.get(
          @[]
        ):
          if ep.group == group and ep.consecutive_crashes == 0'u32:
            return true
        sleep(25)
      false

    test "GRP-06c: a member that is only slow to start is waited for, not quarantined, and a stop of the group ends the wait":
      # Longer than the coordinator's own two limits of 30 s were, one after the
      # other; below the Runtime's startup deadline (120 s).
      const SlowInitMs = 65_000
      let c =
        slowCase(quarantineAfter = 1, startupMs = Opt.some(uint32(120_000 * Slow)))
      var d = c.startFast()
      c.startSlowGroup()
      writeFile(c.probeStateDir("grp_slow") / "slow_init_ms", $SlowInitMs & "\n")
      let since = getMonoTime()
      c.killHost("slow_grp")
      check c.waitState("grp_slow", "ready", SlowInitMs + ReadyMs)
      check inMilliseconds(getMonoTime() - since) >= SlowInitMs
      check c.attributedTo("slow_grp", "grp_slow") == 0
      check c.stateOf("grp_boot") == "ready"

      # Slow once more; the operator does not wait for it. The host must not end
      # before the wave has settled: until then its end counts against `grp_slow`.
      check c.waitSettled("slow_grp")
      c.killHost("slow_grp")
      check c.waitState("grp_slow", "loaded")
      let stopped = getMonoTime()
      # A neighbour runs in the host, so the host is ended only when a stop's deadline has
      # passed (G1436): the Runtime's, or the one given here. The Runtime's grows with
      # `Slow` to 100 s under TSan; by it alone the stop would wait the start out.
      let (code, _, raw) =
        c.ctlJson("group", "stop", "slow_grp", "--force", "--deadline-ms", "15000")
      checkpoint raw
      check code == 0
      check c.waitState("grp_slow", "unloaded")
      c.stop(d)
      check inMilliseconds(getMonoTime() - stopped) < SlowInitMs
      check c.attributedTo("slow_grp", "grp_slow") == 0

    test "GRP-06d: a start past the Runtime's startup deadline, and one that fails while the host lives, are the member's failures, each counted once":
      for (sentinel, value) in [("slow_init_ms", "600000"), ("fail_on_init", "")]:
        checkpoint sentinel
        let c =
          slowCase(quarantineAfter = 2, startupMs = Opt.some(uint32(8_000 * Slow)))
        var d = c.startFast()
        c.startSlowGroup()
        let trace = c.s.modulesDir / "slow-trace"
        writeFile(c.probeStateDir("grp_slow") / "trace_target", trace & "\n")
        writeFile(c.probeStateDir("grp_slow") / sentinel, value & "\n")
        c.killHost("slow_grp")
        let g = c.waitQuarantined("slow_grp", "grp_slow")
        check g != nil and g{"quarantined"}.getElems.len == 1
        check g{"quarantined"}.getElems[0]{"crashes_attributed"}.getInt == 2
        check readFile(trace).count("init:") == 2
        for ep in readHostGroupsStore(c.s).expect("store reads").recovery_episodes.get(
          @[]
        ):
          check ep.bootstrap_crashes == 0'u32
        check c.waitState("grp_boot", "ready")
        check c.waitState("grp_slow", "unloaded")
        c.stop(d)

    test "GRP-06e [IMPL-DECISION G1500]: `module start` ends with 4 and prints the whole answer when somebody else's stop ended the start, and when it failed":
      const SlowInitMs = 5_000 * Slow
      let c = slowCase(quarantineAfter = 2)
      var d = c.startFast()
      c.startSlowGroup()
      let stop = @["module", "stop", "beacon_module", "--instance", "grp_slow"]
      check c.ctlJson(stop)[0] == 0
      check c.waitState("grp_slow", "unloaded")
      writeFile(c.probeStateDir("grp_slow") / "slow_init_ms", $SlowInitMs & "\n")
      let start = spawnChild(
        ctlExe,
        @[
          "--session-dir", c.s.dir, "--json", "--timeout", CtlTimeout, "module",
          "start", "beacon_module", "--instance", "grp_slow",
        ],
        c.dir,
        "ended-start",
      )
      check c.waitState("grp_slow", "loaded")
      # Another one meanwhile is told that it starts, and ends with 0.
      let (joinCode, joined, joinRaw) =
        c.ctlJson("module", "start", "beacon_module", "--instance", "grp_slow")
      checkpoint joinRaw
      check joinCode == 0 and joined{"result"}{"state"}.getStr == "loaded"
      check c.ctlJson(stop)[0] == 0
      check start.waitExit(CtlRunMs) == 4
      let said = readFile(start.outPath)
      checkpoint said & readFile(start.errPath)
      let j = parseJson(said)
      check j{"status"}.getStr == "error" and j{"code"}.getStr == "NOT_READY"
      check "a stop ended this start" in j{"message"}.getStr
      check j{"result"}{"state"}.getStr == "stopping"
      check j{"result"}{"instance"}.getStr == "grp_slow"
      check c.waitState("grp_slow", "unloaded", SlowInitMs + ReadyMs)
      # The neighbour did not notice, and an ordinary start ends with 0.
      check c.stateOf("grp_boot") == "ready"
      removeFile(c.probeStateDir("grp_slow") / "slow_init_ms")
      let (code, again, raw) =
        c.ctlJson("module", "start", "beacon_module", "--instance", "grp_slow")
      checkpoint raw
      check code == 0 and again{"result"}{"state"}.getStr == "ready"
      # A stop has done what it was asked for, the second time too.
      for _ in 1 .. 2:
        check c.ctlJson(stop)[0] == 0
        check c.waitState("grp_slow", "unloaded")
      # A start that fails is told apart, with its cause.
      writeFile(c.probeStateDir("grp_slow") / "fail_on_init", "")
      let (failCode, failed, failRaw) =
        c.ctlJson("module", "start", "beacon_module", "--instance", "grp_slow")
      checkpoint failRaw
      check failCode == 4
      check failed{"status"}.getStr == "error" and failed{"code"}.getStr == "NOT_READY"
      check "the start failed (" in failed{"message"}.getStr
      check failed{"result"}{"state"}.getStr == "error"
      c.stop(d)

    test "[G1378] a host that ends while recovery reads its members is the group's crash, not one member's":
      let c = slowCase(quarantineAfter = 1)
      let faults = c.dir / "faults"
      putEnv("LCN_LIVE_TEST_FAULTS", faults)
      var d = c.startFast()
      delEnv("LCN_LIVE_TEST_FAULTS")
      c.startSlowGroup()
      let g = c.groupInfoOf("slow_grp")
      check g != nil and g{"host_pid"}.getInt > 0
      let pid = g{"host_pid"}.getInt
      # The file goes when recovery has found the host alive, before it asks for
      # the members.
      writeFile(faults, "group-hold\n")
      let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while fileExists(faults) and getMonoTime() < until:
        sleep(10)
      check not fileExists(faults)
      forceKillPid(pid)
      check pidGone(pid)
      while getMonoTime() < until and c.attributedTo("slow_grp", "grp_slow") == 0:
        let now = c.groupInfoOf("slow_grp")
        if now != nil and now{"host_alive"}.getBool and now{"host_pid"}.getInt != pid and
            c.stateOf("grp_slow") == "ready":
          break
        sleep(100)
      check c.attributedTo("slow_grp", "grp_slow") == 0
      check c.stateOf("grp_slow") == "ready"
      check c.stateOf("grp_boot") == "ready"
      let doc = readHostGroupsStore(c.s).expect("store reads")
      check doc.quarantined.get(@[]).len == 0
      let eps = doc.recovery_episodes.get(@[])
      check eps.len == 1 and eps[0].crash_timestamps_ms.len == 1
      c.stop(d)

    test "[G1378] a start that timed out waits for the report of its host's end, also when the host reads as gone":
      # Between the end of a host and the Runtime's report of it the host reads as
      # gone and the member as timed out. The Runtime here never started the group,
      # which reads the same; the member's answers and the report are the test's.
      let c = slowCase(quarantineAfter = 1)
      var sl = lockSession(c.s).expect("lock session")
      var ad = assembleDaemon(c.s).expect("assemble in-process")
      check startDaemon(ad).isOk
      defer:
        discard runtimeRequestShutdown(ad.rt)
        discard runtimeWaitForShutdown(ad.rt)
        discard destroyRuntime(ad)
        ad.release()
        sl.release()
      let mgr = currentHostGroupManager()
      let co = newGroupRecoveryCoordinator(mgr, fakeRc)
      defer:
        freeGroupRecoveryCoordinator(co)
      check not runtimeHostGroupStatus(mgr.rtOf, "slow_grp").expect("status").hostAlive
      let cfg = mgr.findGroupConfig("slow_grp").expect("group")
      let modules = {"grp_boot": "meter_module"}.toTable
      var track = GroupRuntimeTrack()
      fakeRecovers.store(0)

      createThread(fakeReport, reportHostEnd, co)
      processGroup(co, cfg, modules, track, false, false, false)
      let recovered = fakeRecovers.load
      let waited = co.hostEndWaits("slow_grp")
      joinThread(fakeReport)
      check recovered == 0
      check waited
      check readHostGroupsStore(c.s)
        .expect("store reads").recovery_episodes
        .get(@[]).len == 0

      # The pass that has the report counts the end once and starts the member.
      processGroup(co, cfg, modules, track, true, false, false)
      check fakeRecovers.load == 1
      let eps =
        readHostGroupsStore(c.s).expect("store reads").recovery_episodes.get(@[])
      check eps.len == 1 and eps[0].crash_timestamps_ms.len == 1 and
        eps[0].bootstrap_crashes == 0'u32

    test "[IMPL-DECISION G1462] a group that is stopped while it settles is not charged, whoever stops it":
      for mode in [
        LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only,
        LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial,
      ]:
        let c = newCase()
        let cfg = grpConfig(
          groups = @[
            makeHostGroup(
              "quit_grp",
              members = @[memberByDigest("meter_module", meterDigest)],
              bootstrapMember = Opt.some("grp_boot"),
              recovery = Opt.some(
                LcnDcGroupRecovery(
                  mode: LcnDcGroupRecoveryModeChoice(kind: mode),
                  settle_ms: Opt.some(uint32(6_000 * Slow)),
                  max_group_restarts: Opt.some(2'u32),
                  quarantine_after: Opt.some(1'u32),
                  backoff_initial_ms: Opt.some(100'u32),
                  backoff_max_ms: Opt.some(200'u32),
                )
              ),
            )
          ],
          extraModules =
            @[hostedEntry("grp_boot", "meter_module", meterLib, meterRoot, "grp_boot")],
        )
        let made = c.initWith(cfg)
        checkpoint made.stdout & made.stderr
        require made.code == 0
        c.stock(grpCatalog, grpObjects)

        proc uncharged(): bool =
          for ep in readHostGroupsStore(c.s).expect("store reads").recovery_episodes.get(
            @[]
          ):
            checkpoint $ep
            if ep.exhausted or ep.bootstrap_crashes > 0 or ep.consecutive_crashes > 0 or
                ep.crash_timestamps_ms.len > 0:
              return false
          true

        proc starts(): bool =
          c.ctlJson("module", "start", "meter_module", "--instance", "grp_boot")[0] == 0

        var d = c.startFast()
        check starts()
        check c.waitState("grp_boot", "ready")
        c.stop(d)
        # From here each start brings the member back by a wave of its own, and is
        # stopped long before `settle_ms`.
        for how in ["signal", "daemon stop", "group stop", "module stop", "signal"]:
          checkpoint $mode & ", " & how
          d = c.startFast()
          check c.waitState("grp_boot", "ready")
          case how
          of "daemon stop":
            check c.ctl("daemon", "stop").code == 0
          of "group stop":
            check c.ctl("group", "stop", "quit_grp").code == 0
          of "module stop":
            check c.ctl("module", "stop", "meter_module", "--instance", "grp_boot").code ==
              0
          else:
            discard
          if how in ["group stop", "module stop"]:
            check c.waitState("grp_boot", "unloaded")
            sleep(500 * Slow)
            check c.stateOf("grp_boot") == "unloaded"
            check uncharged()
            check starts()
            check c.waitState("grp_boot", "ready")
          c.stop(d)
          check uncharged()
          check "clear-quarantine" notin d.errText

    test "[IMPL-DECISION G1499] the log has a line for each withdrawal, also for one that is not on the disk yet, and none for a member that is left alone":
      privateAccess(MemberSnapshot)
      let p = MemberSnapshot(module: "beacon_module", instance: "grp_work")
      const Done =
        "host-group look_grp: logosd withdrew the request to run grp_work (beacon_module): it is quarantined"

      func said(r: Result[bool, EngineError]): tuple[text: string, warn: bool] =
        withdrawalLine("look_grp", p, "it is quarantined", r)

      func refused(code: ErrorCode): Result[bool, EngineError] =
        err(engineError(code, "the cause"))

      check said(Result[bool, EngineError].ok(true)) == (Done, false)
      check said(Result[bool, EngineError].ok(false)).text == ""
      check said(refused(ecModule)) == (
        Done & " (not on the disk yet: the cause)", true
      )
      # The Runtime is shutting down.
      check said(refused(ecNotReady)).text == ""
      check said(refused(ecInvalidParams)) == (
        "host-group look_grp: the request to run grp_work was not withdrawn: the cause",
        true,
      )

    test "[IMPL-DECISION G1462] what a start of logosd keeps of the counts, by their own times":
      const
        Window = 60_000'u32
        Now = 1_000_000'u64
        Inside = Now - 60_000
        Past = Now - 60_001
        Future = Now + 1
      type Stored = LcnHostGroupEpisode
      let
        suspects = @[
          LcnHostGroupSuspect(
            instance: "peer", module: "beacon_module", attributed_crashes: 1
          )
        ]
        fresh = Stored(group: "g", suspects: suspects)

      proc usedUp(
          crashes = 0'u32,
          crashedAt = 0'u64,
          recoveredAt = 0'u64,
          times: seq[uint64] = @[],
      ): Stored =
        result = Stored(
          group: "g",
          suspects: suspects,
          exhausted: true,
          bootstrap_crashes: crashes,
          crash_timestamps_ms: times,
          consecutive_crashes: 1,
        )
        if crashedAt > 0:
          result.bootstrap_crashed_at_ms = Opt.some(crashedAt)
        if recoveredAt > 0:
          result.last_recover_at_ms = Opt.some(recoveredAt)

      template begins(ep: Stored): Stored =
        atStart(ep, Now, Window)

      # The member's own time decides, and in a store of an older logosd, which has
      # none, the time of the last recovery.
      for ep in [
        usedUp(5, crashedAt = Inside, recoveredAt = Past),
        usedUp(5, recoveredAt = Inside),
        usedUp(times = @[Inside]),
      ]:
        check ep.begins == ep
      for ep in [
        usedUp(5, crashedAt = Past, recoveredAt = Now),
        usedUp(5, recoveredAt = Past),
        usedUp(5, crashedAt = Future),
        usedUp(5, recoveredAt = Future),
        usedUp(5),
        usedUp(times = @[Past, Future]),
      ]:
        checkpoint $ep
        var want = fresh
        want.last_recover_at_ms = ep.last_recover_at_ms
        check ep.begins == want
      # Each count by its own times, and used up while one of them has something left.
      let both = usedUp(5, crashedAt = Past, times = @[Past, Inside]).begins
      check both.exhausted and both.bootstrap_crashes == 0 and
        both.crash_timestamps_ms == @[Inside]
      let member = usedUp(5, crashedAt = Inside, times = @[Past, Future]).begins
      check member.exhausted and member.bootstrap_crashes == 5 and
        member.crash_timestamps_ms.len == 0
      # A row that has not reached the limit goes on.
      var row = usedUp(3, crashedAt = Inside)
      row.exhausted = false
      check row.begins == row
      check fresh.begins == fresh

    test "[IMPL-DECISION G1462] a member that settles between its crashes is counted by the window, one that never settles in a row":
      const
        Window = 60_000'u32
        Limit = 5'u32
      # Alone, with its host alive: settled each time, once every 10 s and every 20 s.
      for (every, usedUpAfter) in [(10_000'u64, 5), (20_000'u64, 0)]:
        var ep = LcnHostGroupEpisode(group: "g")
        var ended = 0
        for i in 1 .. 50:
          ep.chargeAlone(1_000_000 + uint64(i) * every, Window, Limit)
          if ep.exhausted:
            ended = i
            break
          ep.credit()
        check ended == usedUpAfter
      # Never settled: the limit, however long each start takes. Alone, the failure that
      # begins the row is its first, so the recovery makes `Limit` - 1 starts after it.
      for alone in [false, true]:
        var ep = LcnHostGroupEpisode(group: "g")
        for i in 1 .. 5:
          check not ep.exhausted
          let now = 1_000_000 + uint64(i) * 10 * Window
          if alone:
            ep.chargeAlone(now, Window, Limit)
          else:
            ep.charge(now, Limit)
        check ep.exhausted and ep.bootstrap_crashes == Limit
        check ep.crash_timestamps_ms.len == (if alone: 1 else: 0)
        ep.credit()
        check ep == LcnHostGroupEpisode(group: "g")

    proc soloCase(
        mode: LcnDcGroupRecoveryModeChoiceKind, settleMs: int, windowMs, limit: uint32
    ): Case =
      ## `solo_grp`: `grp_boot`, whose sentinels are not set, and `grp_peer`.
      result = newCase()
      let cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "solo_grp",
            members = @[
              memberByDigest("beacon_module", probeDigest),
              memberByDigest("meter_module", meterDigest),
            ],
            bootstrapMember = Opt.some("grp_boot"),
            recovery = Opt.some(
              LcnDcGroupRecovery(
                mode: LcnDcGroupRecoveryModeChoice(kind: mode),
                settle_ms: Opt.some(uint32(settleMs * Slow)),
                crash_window_ms: Opt.some(windowMs),
                max_group_restarts: Opt.some(limit),
                quarantine_after: Opt.some(1'u32),
                backoff_initial_ms: Opt.some(100'u32),
                backoff_max_ms: Opt.some(200'u32),
              )
            ),
          )
        ],
        extraModules = @[
          hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot"),
          hostedEntry("grp_peer", "meter_module", meterLib, meterRoot, "grp_peer"),
        ],
      )
      let made = result.initWith(cfg)
      checkpoint made.stdout & made.stderr
      check made.code == 0
      result.stock(grpCatalog, grpObjects)
      let dir = result.probeStateDir("grp_boot")
      createDir(dir)
      writeFile(dir / "trace_target", result.s.modulesDir / "solo-trace")

    proc inits(c: Case): int =
      ## How often `grp_boot` was started.
      let trace = c.s.modulesDir / "solo-trace"
      if fileExists(trace):
        result = readFile(trace).count("init:")

    proc soloStarts(c: Case, inst = "grp_boot"): int =
      let module = if inst == "grp_boot": "beacon_module" else: "meter_module"
      c.ctlJson("module", "start", module, "--instance", inst)[0]

    proc soloEpisode(c: Case): LcnHostGroupEpisode =
      for ep in readHostGroupsStore(c.s).expect("store reads").recovery_episodes.get(
        @[]
      ):
        if ep.group == "solo_grp":
          return ep

    proc becomes(
        c: Case, what: string, holds: proc(ep: LcnHostGroupEpisode): bool
    ): bool =
      let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while getMonoTime() < until:
        if holds(c.soloEpisode):
          return true
        sleep(50)
      checkpoint "waited for " & what & "; the store has " & $c.soloEpisode
      false

    proc isUsedUp(ep: LcnHostGroupEpisode): bool =
      ep.exhausted

    proc isUsedUpAnew(ep: LcnHostGroupEpisode): bool =
      ## Used up by a crash that this logosd saw: the store of the older one, which is
      ## used up from the beginning, has no time of the member.
      ep.exhausted and ep.bootstrap_crashed_at_ms.isSome

    proc isClear(ep: LcnHostGroupEpisode): bool =
      not ep.exhausted and ep.bootstrap_crashes == 0 and ep.consecutive_crashes == 0 and
        ep.crash_timestamps_ms.len == 0 and ep.bootstrap_crashed_at_ms.isNone

    test "[IMPL-DECISION G1462] a group used up in an earlier run: its bootstrap member is started once in each run, and past the window the counts begin anew":
      const
        Limit = 2'u32
        Window = 3_600_000'u32
        OnceMore = "bootstrap_member grp_boot was started once more, as in each run"
        Anew = "its counts begin anew"
        Settled = "grp_boot settled; the group is not used up any more"
        Cure =
          "nothing of it is started again while logosd runs, until `logosctl group clear-quarantine solo_grp`"
      for mode in [
        LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only,
        LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial,
      ]:
        let c = soloCase(mode, 500, Window, Limit)
        let crash = c.probeStateDir("grp_boot") / "crash_on_init"
        var d = c.startFast()
        check c.soloStarts() == 0
        check c.waitState("grp_boot", "ready")
        c.stop(d)

        proc storeOfOlderLogosd(recoveredAt: uint64) =
          ## Used up, as a logosd wrote it that counted stops and no time of the member.
          var doc = readHostGroupsStore(c.s).expect("store reads")
          inc doc.revision
          doc.recovery_episodes = Opt.some(
            @[
              LcnHostGroupEpisode(
                group: "solo_grp",
                bootstrap_crashes: Limit,
                last_recover_at_ms: Opt.some(recoveredAt),
                exhausted: true,
              )
            ]
          )
          check writeHostGroupsStore(c.s, doc).isOk

        for (when0, crashes) in [
          ("inside", true),
          ("inside", false),
          ("past", true),
          ("past", false),
          ("future", true),
        ]:
          checkpoint $mode & ", " & when0 & ", crashes: " & $crashes
          let now = nowMsHostGroups()
          storeOfOlderLogosd(
            case when0
            of "inside":
              now - 1_000
            of "past":
              now - uint64(Window) - 1_000
            else:
              now + uint64(Window)
          )
          if crashes:
            writeFile(crash, "")
          else:
            removeFile(crash)
          let before = c.inits
          d = c.startFast()
          if not crashes:
            check c.waitState("grp_boot", "ready")
            check c.becomes("counts of 0", isClear)
            check c.inits - before == 1
          elif when0 == "inside":
            check c.becomes(
              "the failure of the one start",
              proc(ep: LcnHostGroupEpisode): bool =
                ep.bootstrap_crashes == Limit + 1,
            )
            sleep(6_000) # past the next pass, which comes after 5 s
            check c.inits - before == 1
          else:
            check c.becomes("a group used up anew", isUsedUpAnew)
            sleep(500 * Slow)
            check c.inits - before == int(Limit)
          let ep = c.soloEpisode
          check ep.exhausted == crashes
          check ep.bootstrap_crashed_at_ms.isSome == crashes
          c.stop(d)
          let log = d.errText
          checkpoint log
          check log.count(OnceMore) == ord(when0 == "inside")
          check log.count(Settled) == ord(when0 == "inside" and not crashes)
          check log.count(Anew) == ord(when0 != "inside")
          check log.count(Cure) == ord(crashes)

    test "[IMPL-DECISION G1462] a crash loop slower than the window ends at the limit in one run, and an operator's start that settles clears the group":
      const Limit = 5
      for mode in [
        LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only,
        LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial,
      ]:
        checkpoint $mode
        let c = soloCase(mode, 2_000, 1_000'u32, uint32(Limit))
        let crash = c.probeStateDir("grp_boot") / "crash_after_ms"
        writeFile(crash, "700")
        var d = c.startFast()
        let since = getMonoTime()
        # The operator's start is the first crash, seen by its answer or not. The limit
        # counts what follows it.
        discard c.soloStarts()
        check c.becomes("a group that is used up", isUsedUp)
        check inMilliseconds(getMonoTime() - since) > 3_000
        sleep(500 * Slow)
        check c.inits == 1 + Limit
        check c.soloEpisode.bootstrap_crashes == uint32(Limit)

        removeFile(crash)
        check c.soloStarts() == 0
        check c.waitState("grp_boot", "ready")
        check c.becomes("counts of 0", isClear)
        # And it recovers by itself again.
        let before = c.inits
        c.killHost("solo_grp")
        let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
        while c.inits == before and getMonoTime() < until:
          sleep(50)
        check c.waitState("grp_boot", "ready")
        check c.inits == before + 1
        c.stop(d)

    test "[IMPL-DECISION G1462] a bootstrap member that fails beside its peer: each start counted once up to the limit, and 0 again when one settles":
      const Limit = 3
      let c = soloCase(
        LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial, 500, 60_000'u32, Limit
      )
      let fail = c.probeStateDir("grp_boot") / "fail_on_init"
      var d = c.startFast()
      for inst in ["grp_boot", "grp_peer"]:
        check c.soloStarts(inst) == 0
        check c.waitState(inst, "ready")
      let pid = c.groupInfoOf("solo_grp"){"host_pid"}.getInt
      check c.ctl("module", "stop", "beacon_module", "--instance", "grp_boot").code == 0
      check c.waitState("grp_boot", "unloaded")
      writeFile(fail, "")
      let before = c.inits
      discard c.soloStarts()
      check c.becomes("a group that is used up", isUsedUp)
      sleep(500 * Slow)
      check c.inits - before == Limit
      check c.soloEpisode.bootstrap_crashes == uint32(Limit)
      check c.stateOf("grp_peer") == "ready"

      removeFile(fail)
      check c.soloStarts() == 0
      check c.waitState("grp_boot", "ready")
      check c.becomes("counts of 0", isClear)
      check c.groupInfoOf("solo_grp"){"host_pid"}.getInt == pid
      check c.stateOf("grp_peer") == "ready"
      c.stop(d)

    test "[IMPL-DECISION G1462] a host's end counts when the readiness asked for after it was answered, and not while a shutdown holds the recovery":
      let c = slowCase(quarantineAfter = 1)
      var sl = lockSession(c.s).expect("lock session")
      var ad = assembleDaemon(c.s).expect("assemble in-process")
      check startDaemon(ad).isOk
      defer:
        discard runtimeRequestShutdown(ad.rt)
        discard runtimeWaitForShutdown(ad.rt)
        discard destroyRuntime(ad)
        ad.release()
        sl.release()
      let mgr = currentHostGroupManager()
      let co = newGroupRecoveryCoordinator(mgr, fakeRc)
      defer:
        fakeSilent.store(false)
        freeGroupRecoveryCoordinator(co)
      let cfg = mgr.findGroupConfig("slow_grp").expect("group")
      let modules = {"grp_boot": "meter_module"}.toTable
      var track = GroupRuntimeTrack()
      fakeRecovers.store(1) # the member reads as ready; its host reads as gone

      template settle(): SettleOutcome =
        waitMemberSettle(
          co,
          cfg,
          track,
          co.quiesceState("slow_grp")[1],
          "meter_module",
          "grp_boot",
          1'u64,
          false,
        )

      check settle() == soHostCrashed
      check not co.shutdownIsAskedFor
      holdGroupRecovery(co)
      check settle() == soCancelled and co.shutdownIsAskedFor
      processGroup(co, cfg, modules, track, true, false, false)
      check readHostGroupsStore(c.s)
        .expect("store reads").recovery_episodes
        .get(@[]).len == 0
      # Two shutdowns were asked for: one refused leaves the other.
      holdGroupRecovery(co)
      releaseGroupRecovery(co)
      check settle() == soCancelled
      releaseGroupRecovery(co)
      check settle() == soHostCrashed and not co.shutdownIsAskedFor
      # A stop of the group is seen in the same way.
      quiesceGroup(co, "slow_grp")
      check settle() == soCancelled
      resumeGroup(co, "slow_grp")
      # No hold came before this shutdown: the Runtime answers nothing any more.
      fakeSilent.store(true)
      check settle() == soCancelled
      fakeSilent.store(false)

      # A stop that ends the first pass, or the one after `clear-quarantine`, leaves it to
      # the next one: a failure from before is still not counted.
      track = GroupRuntimeTrack()
      for clean in [false, true]:
        fakeRecovers.store(0) # the member reads as failed
        holdGroupRecovery(co)
        processGroup(co, cfg, modules, track, false, not clean, clean)
        check fakeRecovers.load == 0
        releaseGroupRecovery(co)
        processGroup(co, cfg, modules, track, false, false, false)
        check fakeRecovers.load == 1
        for ep in readHostGroupsStore(c.s).expect("store reads").recovery_episodes.get(
          @[]
        ):
          check ep.consecutive_crashes == 0'u32 and ep.crash_timestamps_ms.len == 0 and
            ep.bootstrap_crashes == 0'u32
        processGroup(co, cfg, modules, track, false, false, false) # it reads as ready

    test "GRP-08 [Q-E Option 1]: clean-start refusal on synthetic pre-overlay v0.6.x CA meta.cbor and offline daemon config set fail-closed on stale admissions":
      let c = newCase()
      let bootMod =
        hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot")
      let cfg = grpConfig(
        groups = @[
          makeHostGroup(
            "cfg_grp",
            members = @[memberByDigest("beacon_module", probeDigest)],
            bootstrapMember = Opt.some("grp_boot"),
            allowRuntimeAdmission = true,
          )
        ],
        extraModules = @[bootMod],
      )
      check c.initWith(cfg).code == 0
      c.stock(grpCatalog, grpObjects)

      # Part 1: Offline `daemon config set` refuses removing `cfg_grp` while a durable admission names it
      var doc = LcnHostGroupsStore(revision: 1'u64)
      doc.admissions.add(
        LcnHostGroupAdmission(
          group: "cfg_grp",
          module: "meter_module",
          signer: @orgPub1,
          requested_by: LcnHostGroupPeer(uid: 0'u32, pid: 1'i32),
          admitted_at_ms: 1'u64,
        )
      )
      writeHostGroupsStore(c.s, doc).expect("write host-groups")

      var (noGrpCfg, _) = readDaemonConfig(c.s).expect("read config")
      noGrpCfg.host_groups = Opt.none(seq[LcnDcHostGroup])
      let cborPath = c.dir / "no-grp.cbor"
      writeFile(cborPath, textOf(noGrpCfg.encode.expect("encode")))
      let setFail = c.ctl("daemon", "config", "set", "@" & cborPath)
      checkpoint setFail.stdout & "\n" & setFail.stderr
      check setFail.code != 0
      check "defines no host_groups" in (setFail.stdout & setFail.stderr)

      # Clearing the stale admission offline unblocks `daemon config set`
      let offRm = c.ctl("group", "remove", "cfg_grp", "meter_module", "--offline")
      check offRm.code == 0
      let setOk = c.ctl("daemon", "config", "set", "@" & cborPath)
      checkpoint setOk.stdout & "\n" & setOk.stderr
      check setOk.code == 0

      # Part 2: Q-E Option 1 — synthetic pre-overlay v0.6.x CA store fails closed cleanly on start
      let c2 = newCase()
      check c2.initWith(noGrpCfg).code == 0
      c2.stock(grpCatalog, grpObjects)
      let caStateDir = c2.s.modulesDir / "authority"
      createDir(caStateDir)
      # Pre-overlay 6cac8335 CA contract schema root (7449f26c...) in meta.cbor
      let oldRoot = hex.fromHex(
        "7449f26ce015f694fffb6e6c2aacf8c107b93c335540d10803de24435ab2fa0c"
      ).get
      let oldMeta = encodeCbor(
        cborMap(
          (cbor("format"), cbor("logos-core-nim.authority-state.v1")),
          (cbor("contract_root"), cbor(oldRoot)),
          (cbor("revision"), cbor(1'u64)),
        )
      )
      writeFile(caStateDir / "meta.cbor", textOf(oldMeta))
      when defined(windows):
        discard winProtectPath(caStateDir, isDir = true)
        discard winProtectPath(caStateDir / "meta.cbor", isDir = false)
      let badStart =
        runOnce(dExe, @["--session-dir", c2.s.dir], c2.dir, timeoutMs = 30_000 * Slow)
      checkpoint badStart.stdout & "\n" & badStart.stderr
      check badStart.code != 0

    when defined(windows):
      test "GRP-09 [G1127; G1129; G1135; G998; O11]: Windows host_groups + explicit plain backend works while unassigned backend, host_channels, display, and sandbox stay refused":
        let c = newCase()
        let bootMod =
          hostedEntry("grp_boot", "beacon_module", probeLib, beaconRoot, "grp_boot")
        let cfg = grpConfig(
          groups = @[
            makeHostGroup(
              "win_ui",
              members = @[memberByDigest("beacon_module", probeDigest)],
              program = Opt.some("plain"),
              bootstrapMember = Opt.some("grp_boot"),
              allowRuntimeAdmission = true,
            )
          ],
          extraModules = @[bootMod],
        )
        check c.initWith(cfg).code == 0
        c.stock(grpCatalog, grpObjects)
        c.addAnchor("org1", orgPub1, "logos.meter", "logos.watch", "logos.probe")

        # G1129: host_channels remains strictly POSIX-only on Windows
        var chanCfg = cfg
        chanCfg.host_channels = Opt.some(
          @[
            LcnAppHostChannel(
              name: "disp", module: "meter_module", target_module: "beacon_module"
            )
          ]
        )
        let chanPrep = prepareDaemon(
          c.s,
          chanCfg.encode.expect("encode"),
          TrustFileState(file: floorTrust()),
          pmCompanion = true,
        )
        check chanPrep.isErr and "POSIX" in chanPrep.error

        # Live Windows 2-module scenario: solo unsandboxed backend ("plain") + grouped member ("win_ui")
        var d = c.readyWithCatalog()
        c.installPackage(d, "logos.meter", "1.0.0")
        c.installPackage(d, "logos.watch", "1.0.0")

        # 1. Backend created as placement: "process"; unassigned start MUST fail (G1127 / NC-P6-5)
        let (mc, mj, mraw) = c.ctlJson(
          "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
          "--request-key", "grp09-meter",
        )
        checkpoint mraw
        check mc == 0
        let meterInst = mj{"result"}{"instance"}.getStr
        let unassignedStart =
          c.ctl("module", "start", "meter_module", "--instance", meterInst)
        checkpoint unassignedStart.stdout & "\n" & unassignedStart.stderr
        check unassignedStart.code != 0

        # G1129: configure-install with host-channel refused on Windows
        let badChan = c.ctl(
          "module", "configure-install", "meter_module", "--instance", meterInst,
          "--host-program", "plain", "--host-channel", "disp:beacon_module",
        )
        check badChan.code != 0 and "POSIX" in (badChan.stdout & badChan.stderr)

        # G1135: logos-core-nim.display refused on Windows (process placement / no display sandbox)
        let badDisp = c.ctl(
          "permissions", "set", meterInst, "--permission", "logos-core-nim.display"
        )
        check badDisp.code != 0

        # Assign explicit "plain" host program + host-ambient to Windows unsandboxed backend (O11)
        let (cfgCode, _, cfgRaw) = c.ctlJson(
          "module", "configure-install", "meter_module", "--instance", meterInst,
          "--host-program", "plain", "--permission", "logos-core-nim.host-ambient",
        )
        checkpoint cfgRaw
        check cfgCode == 0
        check c.ctlJson("module", "start", "meter_module", "--instance", meterInst)[0] ==
          0
        check c.waitState(meterInst, "ready")

        # 2. Second package module admitted to shared Windows host group "win_ui"
        let (wc, wj, wraw) = c.ctlJson(
          "module", "create", "watch_module", "--package", "logos.watch@1.0.0",
          "--request-key", "grp09-watch",
        )
        checkpoint wraw
        check wc == 0
        let watchInst = wj{"result"}{"instance"}.getStr
        let watchStateId = c.moduleOf(watchInst){"state_assignment"}.getStr
        check watchStateId.len > 0
        let watchStateDir = c.s.modulesDir / watchStateId
        check ensurePrivateDir(watchStateDir).isOk
        let meterSchema = encodeCbor(
          schemaResponse(meterSet, meterSet.primary.root).expect("meter schema")
        )
        writeFile(
          watchStateDir / "watch.cmd",
          hexOf(meterRoot) & "\n" & hexOf(meterSchema) & "\nnoopen\n",
        )
        let (admCode, _, admRaw) = c.ctlJson(
          "group",
          "admit",
          "win_ui",
          "watch_module",
          "--instance",
          watchInst,
          "--signer",
          hexOf(orgPub1),
        )
        checkpoint admRaw
        check admCode == 0
        check c.ctlJson(
          "permissions", "set", watchInst, "--permission", "logos-core-nim.host-ambient"
        )[0] == 0
        check c.ctlJson("module", "start", "beacon_module", "--instance", "grp_boot")[0] ==
          0
        check c.waitState("grp_boot", "ready")
        check c.ctlJson("module", "start", "watch_module", "--instance", watchInst)[0] ==
          0
        check c.waitState(watchInst, "ready")

        let gLive = c.groupInfoOf("win_ui")
        check gLive != nil and gLive{"host_alive"}.getBool
        check gLive{"live_members"}.getElems.len == 2

        # Stop group cleanly and clear backend install
        let (sgCode, sgJ, sgRaw) = c.ctlJson("group", "stop", "win_ui")
        checkpoint sgRaw
        check sgCode == 0 and sgJ{"result"}{"host_ended"}.getBool
        check c.ctlJson("module", "stop", "meter_module", "--instance", meterInst)[0] ==
          0
        check c.waitState(meterInst, "unloaded")
        check c.ctlJson("module", "clear-install", "meter_module")[0] == 0
        check c.ctlJson("module", "retire", meterInst)[0] == 0
        check c.ctlJson("clear-package-pin", "meter_module")[0] == 0

        # G998: sandbox placement refused on Windows (unsupported-strategy)
        let (sc, sj, sraw) = c.ctlJson(
          "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
          "--placement", "sandbox", "--request-key", "grp09-meter-sbx",
        )
        checkpoint sraw
        if sc == 0:
          let sbInst = sj{"result"}{"instance"}.getStr
          let sbStart = c.ctl("module", "start", "meter_module", "--instance", sbInst)
          checkpoint sbStart.stdout & "\n" & sbStart.stderr
          check sbStart.code != 0
        else:
          check sc != 0
        c.stop(d)
else:
  import unittest2
  suite "logosd host groups (unsupported platform)":
    test "host_groups requires POSIX or Windows":
      skip()
