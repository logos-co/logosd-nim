## Phase 2 live administration, auto-online mutators & CLI builders
## (RDC-D1, RDC-F2, RDC-F3, RDC-F5, RDC-F6).
##
## Covers:
## - Unit: `ctlhelpers` contract/method/event root resolution (`.cddl`/hex),
##   policy rule builder (all 7 scopes, I148 discover split, CA §3 canonical
##   sets, CA §3.6 finite admission TTL), grant scope builder (all 6
##   non-admission scopes + strict INVALID_PARAMS rejection of admission),
##   inline permission encoder validated against `logos_core/permissions`, and
##   inline module config encoder (`--json`, `--patch-json`, `--set`).
## - E2E 1 (single daemon):
##   - NC-P2-1: `policy replace` attempting to drop S4/S5 or allow `logosctl`
##     to stop `authority` / reconfigure `orchestrator` stays denied by
##     recomposed S4/S5.
##   - NC-P2-2: `policy add-rule` / `remove-rule` on `provider-access` keeps
##     unaffected modules running (0 restarts!) while immediately revoking
##     newly denied routes.
##   - RDC-F6: `grant issue --admission` rejected (`INVALID_PARAMS`); default
##     zero-disclosure on `grant ls` / `audit query` without `inspect` rule;
##     full grant issue/ls/get/revoke & `audit query` with live `inspect` rule.
##   - RDC-F5: live `group create|set-controls|set-recovery|ls|delete`,
##     `orchestration show|set-restart|add-start|remove-start` (preserving S5
##     raw RC denial), `daemon routing|ordering|stop-deadline`, inline
##     `permissions set --host-ambient`, inline `config stage --json|--set`.
##   - NC-P2-3: offline edit of `daemon-config.cbor` while `logosd` runs causes
##     live mutators to fail closed (`conflict`) without clobbering the edit.
## - E2E 2 (Package Manager trust withdrawal, RDC-F3 / NC-P2-4):
##   - Auto-online `logosctl trust anchor remove` stops `package_manager`,
##     invokes `runtimeInvalidatePackageTrust`, updates `trust.cbor` + mark,
##     and restarts `package_manager` without interrupting sibling modules:
##     running signer-gated instance loses authority immediately AND fresh
##     `package handoff` fails `signature-verification-failed`, while
##     `logosctl trust development on` stays rejected online (`session-locked`).
##   - `logosctl catalog reload --file PATH`.
## - E2E 3 (Two-daemon remote live admin, RDC-D1, RDC-F2, RDC-F5, NC-P2-5, NC-P2-6):
##   - `remote listener ls|set|enable|disable [--persist]` and `remote export`
##     under S3 (`RDC-D1`), proving `--persist` + subsequent non-`--persist`
##     disable survives daemon restart (`RDC-F2` / NC-P2-6).
##   - Live `remote open-admission on|off|status`, `remote facade ls|add|remove`,
##     live `remote trust import --node ...` / `remote node add` pushing live to
##     `lcn_call` without restarting `lcn_call` or `logosd` (`RDC-F5`).
##   - NC-P2-5: auto-online `logosctl remote trust enroll revoke` closes peer's
##     PQ TLS connection AND immediately fails CA evaluation for peer's
##     forwarded consumers.

when defined(posix) or defined(windows):
  import
    std/[algorithm, atomics, json, locks, monotimes, net, os, sequtils, strutils, times]
  import unittest2
  import results
  import logos_sdk_common/abi/types
  import logos_sdk_common/base/[entry, hex]
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/accept
  import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/testing/[specdata, testdirs]
  import logos_sdk/codegen/kitrt
  import logos_sdk/kit/remotereg
  import logos_sdk/testing/generated/tuner_module_kit as tunerKit
  import logos_core/crypto/slhdsa
  import logos_core/durable
  import logos_core/package/[lgx, manifest, signing, trustdoc]
  from logos_core/transport/tls/params import TlsTcpProfile
  from logos_core/authority/scopes import rcContract, sortSet
  from logos_core/loader/contract import LoaderInstanceId
  import
    logos_core/testing/[
      kittree, modulehostbuild, pmbuild, pmfixture, remotebuild, sanitizerenv, shortdir,
      slowdown,
    ]
  import logos_sdk/testing/kitbuild
  import
    ../logos_daemon/[
      compose, config, ctlhelpers, daemon_config_types, session, sessioninit, trustfile
    ]
  import ../logos_daemon/cli/[lcn_call_configuration_types, nodes]
  import ./support/[clibuild, daemonbuild, daemonproc, testbounds]

  const
    Load = when compileOption("mm", "refc"): 4 else: 1
    ReadyMs = 120_000 * Slow * Load
    StopMs = 60_000 * Slow * Load
    CmdTimeoutMs = 90_000 * Slow * Load
    CtlTimeout = $CmdTimeoutMs & "ms"

  let
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    hostExe = moduleHostProgram()
    cliArt = cliArtifact()
    meterLib = buildKitLibrary("meter_impl.nim", "liveadminmeter")
    tunerLib = buildKitLibrary("tuner_impl.nim", "liveadmintuner")
    shapesLib = buildKitLibrary("shapes_impl.nim", "liveadminshapes")
    meterBinding = acceptBinding(
        "meter_module", Opt.some(mirror("IFC/3.9.1.module.cddl"))
      )
      .expect("meter binding")
    meterRoot = @(meterBinding.primary.get.root)
    tunerRoot = @(
      acceptContractSet(readFile(fixtureDir / "tuner_module.cddl"))
      .expect("tuner contract").primary.root
    )
    shapesRoot = @(
      acceptContractSet(readFile(fixtureDir / "shapes_module.cddl"))
      .expect("shapes contract").primary.root
    )
    tunerDeclBytes = encode(
        LogosNSModuleConfigurationConfigurationDeclaration(
          schema: LogosNSModuleConfigurationSchemaBinding(
            document: readFile(fixtureDir / "tuner_config.cddl"),
            root: tunerKit.configurationRoot,
            schema_commitment: LogosNSModuleConfigurationSchemaCommitment(
              schema_root: @(tunerKit.configurationRoots.schemaRoot),
              schema_subtree_root: @(tunerKit.configurationRoots.subtreeRoot),
            ),
          )
        )
      )
      .expect("tuner declaration")

  template must(cond: untyped) =
    if not (cond):
      checkpoint "FAILED must: " & astToStr(cond)
      fail()
      raise newException(ValueError, "must failed: " & astToStr(cond))

  proc bytesOf(s: string): seq[byte] =
    @(s.toOpenArrayByte(0, s.high))

  proc fileBytes(path: string): seq[byte] =
    let s = readFile(path)
    result = newSeq[byte](s.len)
    if s.len > 0:
      copyMem(addr result[0], unsafeAddr s[0], s.len)

  proc digestOfFile(path: string): seq[byte] =
    @(blake3(fileBytes(path)))

  proc freePort(): uint16 =
    let s = newSocket()
    defer:
      s.close()
    s.bindAddr(Port(0), "127.0.0.1")
    uint16(s.getLocalAddr[1])

  func dcTlsAddr(port: uint16, profile = TlsTcpProfile): LcnRtRemoteListenerAddress =
    LcnRtRemoteListenerAddress(
      kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
      arm_lcn_Rt_tls_tcp_runtime_address:
        LcnRtTlsTcpRuntimeAddress(host: "127.0.0.1", port: port, profile: profile),
    )

  proc runCtl(
      sDir: string, args: openArray[string], workDir: string, jsonOut = true
  ): tuple[code: int, stdout, stderr: string] =
    var full = @["--session-dir", sDir, "--timeout", CtlTimeout]
    if jsonOut:
      full.add("--json")
    for a in args:
      full.add(a)
    let r = runOnce(ctlExe, full, workDir, timeoutMs = CmdTimeoutMs)
    (r.code, r.stdout, r.stderr)

  proc waitDaemonUp(sDir, workDir: string, child: Child): bool =
    let deadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
    while getMonoTime() < deadline and child.alive:
      let (rc, _, _) = runCtl(sDir, ["status"], workDir)
      if rc == 0:
        return true
      sleep(100)
    false

  proc waitState(sDir, inst, want, workDir: string): bool =
    let deadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
    while getMonoTime() < deadline:
      let (rc, outS, _) = runCtl(sDir, ["module", "ls"], workDir)
      if rc == 0:
        let j = parseJson(outS)
        if j{"result", "modules"}.kind == JArray:
          for m in j{"result", "modules"}:
            if m{"instance"}.getStr == inst and m{"state"}.getStr == want:
              return true
      sleep(50)
    false

  proc hostedEntry(
      instance, module, lib: string,
      root: seq[byte],
      state = "",
      implements: seq[seq[byte]] = @[],
  ): LcnAppModule =
    result = LcnAppModule(
      instance: instance,
      module: module,
      primary_contract: Opt.some(SchemaCommitment(schema_root: root)),
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
          artifact: LcnAppArtifact(id: module, local_path: lib, hash: digestOfFile(lib))
        ),
      ),
    )
    if state.len > 0:
      result.state_assignment = Opt.some(state)
    if implements.len > 0:
      var cs: seq[SchemaCommitment]
      for r in implements:
        cs.add(SchemaCommitment(schema_root: r))
      result.implements = Opt.some(cs)

  proc callerRule(
      root: seq[byte], discoverOnly = false, providers: seq[string] = @[]
  ): LcnApRule =
    var actions = @[LcnApAction(kind: LcnApActionKind.Discover)]
    if not discoverOnly:
      actions.add(LcnApAction(kind: LcnApActionKind.Establish_route))
      actions.add(LcnApAction(kind: LcnApActionKind.Renew_route))
      actions.add(LcnApAction(kind: LcnApActionKind.Call))
    sortSet(actions)
    var pa = LcnApProviderAccess(
      contract: LcnApProviderAccessContractChoice(
        kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
        arm_logos_Schema_commitment: SchemaCommitment(schema_root: root),
      ),
      actions: actions,
    )
    if providers.len > 0:
      pa.providers = Opt.some(LcnApSelector(instances: Opt.some(providers)))
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(instances: Opt.some(@[CliInstance])),
        scopes: @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_provider_access, arm_lcn_Ap_provider_access: pa
          )
        ],
      ),
    )

  proc ctlRule(scope: LcnApScope): LcnApRule =
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(instances: Opt.some(@[CtlInstance])), scopes: @[scope]
      ),
    )

  proc buildModuleLgx(
      pkgName, pkgVersion, modName, artId: string,
      binBytes: seq[byte],
      contractRoot: seq[byte],
      kid: string,
      key: SecretKey,
  ): seq[byte] =
    const Hosts = [
      ("darwin-arm64", "darwin", "aarch64"),
      ("darwin-x86_64", "darwin", "x86_64"),
      ("linux-x86_64", "linux", "x86_64"),
      ("linux-arm64", "linux", "aarch64"),
      ("windows-x86_64", "windows", "x86_64"),
    ]
    let binRel =
      when defined(macosx):
        "lib/lib" & artId & ".dylib"
      elif defined(windows):
        "lib/" & artId & ".dll"
      else:
        "lib/lib" & artId & ".so"
    let modEntries = @[
      (cbor("module"), cbor(modName)),
      (cbor("artifact"), cbor(artId)),
      (cbor("primary_contract"), commitmentCbor(contractRoot)),
      (
        cbor("requested_permissions"),
        cborArray(
          cborMap(
            (cbor("permission"), cbor("host-ambient")),
            (cbor("constraints"), cbor(encodeCbor(cborMap()))),
            (cbor("reason"), cbor("live admin pkg trust test")),
          )
        ),
      ),
    ]
    let artList = @[
      cborMap(
        (cbor("id"), cbor(artId)),
        (cbor("kind"), cbor("module-binary")),
        (cbor("path"), cbor(binRel)),
        (cbor("hash"), cbor(blake3(binBytes))),
      )
    ]
    let vFiles = @[(binRel, binBytes)]
    var variants: seq[CborValue]
    var dirs: seq[(string, seq[(string, seq[byte])])]
    for (vid, osName, archName) in Hosts:
      variants.add(
        cborMap(
          (cbor("id"), cbor(vid)),
          (
            cbor("platform"),
            cborMap((cbor("os"), cbor(osName)), (cbor("architecture"), cbor(archName))),
          ),
          (cbor("artifacts"), CborValue(kind: ckArray, items: artList)),
        )
      )
      dirs.add((vid, vFiles))
    let manifestVal = cborMap(
      (cbor("package"), cbor(pkgName)),
      (cbor("version"), cbor(pkgVersion)),
      (cbor("modules"), cborArray(CborValue(kind: ckMap, entries: modEntries))),
      (cbor("variants"), CborValue(kind: ckArray, items: variants)),
    )
    let m = decodeManifest(encodeCbor(manifestVal)).expect("manifest decodes")
    let cose = signManifest(m, bytesOf(kid), key).expect("signManifest")
    writeLgx(m.encoded, cose, dirs).expect("writeLgx")

  # ---------------------------------------------------------------------------
  # Suite 1: Unit tests for ctlhelpers
  # ---------------------------------------------------------------------------
  suite "live_admin.unit: ctlhelpers builders, permissions & inline config":
    test "contract/method/event root resolution from .cddl and hex":
      let tmp = makeShortBase("la-u1", perCase = true)
      defer:
        try:
          removeDir(tmp)
        except CatchableError:
          discard
      let meterFile = tmp / "meter.cddl"
      writeFile(meterFile, mirror("IFC/3.9.1.module.cddl"))
      let res = resolveContractSpec("@" & meterFile).expect("resolve .cddl")
      check res.root == meterRoot
      let mRoot = resolveMethodRoot("read", Opt.some(res)).expect("resolve read")
      check mRoot.len == 32
      check resolveMethodRoot("nonexistent_method", Opt.some(res)).isErr
      let hexRes = resolveContractSpec(hex.toHex(meterRoot)).expect("resolve hex")
      check hexRes.root == meterRoot

    test "policy rule builder covers all 7 scopes, I148 discover split, and admission finite TTL":
      let tmp = makeShortBase("la-u2", perCase = true)
      defer:
        try:
          removeDir(tmp)
        except CatchableError:
          discard
      let meterFile = tmp / "meter.cddl"
      writeFile(meterFile, mirror("IFC/3.9.1.module.cddl"))
      let cInfo = resolveContractSpec("@" & meterFile).expect("resolve")

      # 1. provider-access with discover + call + provider -> I148 auto-split into 2 scopes!
      let paBytes = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(instances: @[CliInstance]),
          scopeSpec = ScopeBuildSpec(
            scopeKind: "provider-access",
            contract: Opt.some(cInfo),
            actions: @["call", "discover", "establish-route"],
            providers: SelectorSpec(instances: @["meter-1"]),
            methods: @["read"],
          ),
        )
        .expect("provider-access")
      let paRule = LcnApRule.fromCbor(decodeCbor(paBytes).expect("dec")).expect("rule")
      check paRule.arm_lcn_Ap_allow.scopes.len == 2

      # 2. runtime-control
      let rcBytes = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(instances: @[CtlInstance]),
          scopeSpec = ScopeBuildSpec(
            scopeKind: "runtime-control",
            methods: @["update_permission_settings"],
            targets: SelectorSpec(modules: @["meter_module"]),
          ),
        )
        .expect("runtime-control")
      check LcnApRule.fromCbor(decodeCbor(rcBytes).expect("dec")).isOk

      # 3. module-execution
      let meBytes = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(instances: @[CtlInstance]),
          scopeSpec = ScopeBuildSpec(
            scopeKind: "module-execution",
            actions: @["start", "stop"],
            targets: SelectorSpec(modules: @["meter_module"]),
            placements: @["process"],
          ),
        )
        .expect("module-execution")
      check LcnApRule.fromCbor(decodeCbor(meBytes).expect("dec")).isOk

      # 4. remote-trust
      let rtBytes = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(instances: @[CliInstance]),
          scopeSpec = ScopeBuildSpec(
            scopeKind: "remote-trust",
            actions: @["provision", "refresh", "revoke"],
            runtimes: @["00000000-0000-0000-0000-000000000001"],
            profiles: @["logos.remote.tls-tcp"],
          ),
        )
        .expect("remote-trust")
      check LcnApRule.fromCbor(decodeCbor(rtBytes).expect("dec")).isOk

      # 5. remote-use
      let lCbor = makeListenerAddressCbor("127.0.0.1", 9443'u16)
      let ruBytes = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(instances: @[CliInstance]),
          scopeSpec = ScopeBuildSpec(
            scopeKind: "remote-use",
            bindingRuntime: "00000000-0000-0000-0000-000000000001",
            bindingListener: Opt.some(lCbor),
          ),
        )
        .expect("remote-use")
      check LcnApRule.fromCbor(decodeCbor(ruBytes).expect("dec")).isOk

      # 6. admission: MUST require finite validity_ms; accepts finite validity_ms
      let expCbor = cborMap((cbor("listener"), lCbor), (cbor("provider"), cbor("p-1")))
      check buildPolicyRuleCbor(
        kind = "allow",
        subject = SelectorSpec(admission: true),
        scopeSpec =
          ScopeBuildSpec(scopeKind: "admission", admissionExport: Opt.some(expCbor)),
      ).isErr
      let admBytes = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(admission: true),
          scopeSpec = ScopeBuildSpec(
            scopeKind: "admission",
            admissionExport: Opt.some(expCbor),
            validityMs: Opt.some(60_000'u64),
          ),
        )
        .expect("admission with ttl")
      check LcnApRule.fromCbor(decodeCbor(admBytes).expect("dec")).isOk

      # 7. permission
      let pEnc = encodeInlinePermission("fs-read", "/tmp/a").expect("fs-read")
      let permBytes = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(instances: @["m-1"]),
          scopeSpec = ScopeBuildSpec(
            scopeKind: "permission",
            permission: pEnc.permission,
            constraints: Opt.some(pEnc.constraints),
          ),
        )
        .expect("permission")
      check LcnApRule.fromCbor(decodeCbor(permBytes).expect("dec")).isOk

    test "grant scope builder supports all 6 non-admission scopes and rejects admission (INVALID_PARAMS)":
      let cInfo = resolveContractSpec(hex.toHex(meterRoot)).expect("hex")
      let lCbor = makeListenerAddressCbor("127.0.0.1", 9443'u16)
      let expCbor = cborMap((cbor("listener"), lCbor), (cbor("provider"), cbor("p-1")))

      # Admission MUST be rejected with INVALID_PARAMS (SPEC CA §3.6 l.472)
      let badAdm = buildGrantScopesCbor(
        ScopeBuildSpec(
          scopeKind: "admission",
          admissionExport: Opt.some(expCbor),
          validityMs: Opt.some(60_000'u64),
        )
      )
      check badAdm.isErr
      check "INVALID_PARAMS" in badAdm.error

      # All 6 non-admission scopes succeed
      check buildGrantScopesCbor(
        ScopeBuildSpec(
          scopeKind: "provider-access",
          contract: Opt.some(cInfo),
          actions: @["discover", "call"],
          providers: SelectorSpec(instances: @["meter-1"]),
        )
      ).isOk
      # [RDC-P2-N2] `--action discover --provider ID` alone MUST omit `providers` per [I148]
      let discOnlyGrant = buildGrantScopesCbor(
          ScopeBuildSpec(
            scopeKind: "provider-access",
            contract: Opt.some(cInfo),
            actions: @["discover"],
            providers: SelectorSpec(instances: @["meter-1"]),
          )
        )
        .expect("discover-only grant")
      let discOnlyArr = decodeCbor(discOnlyGrant).expect("dec discover-only")
      check discOnlyArr.items.len == 1
      let discOnlyDec = discOnlyArr.items[0]
      check discOnlyDec.lookup("providers").isNone
      check discOnlyDec.lookup("actions").get.items.len == 1
      check discOnlyDec.lookup("actions").get.items[0].text == "discover"
      check buildGrantScopesCbor(
        ScopeBuildSpec(scopeKind: "runtime-control", methods: @["list_modules"])
      ).isOk
      check buildGrantScopesCbor(
        ScopeBuildSpec(
          scopeKind: "module-execution",
          actions: @["start"],
          targets: SelectorSpec(modules: @["meter_module"]),
        )
      ).isOk
      check buildGrantScopesCbor(
        ScopeBuildSpec(
          scopeKind: "remote-trust",
          actions: @["provision", "refresh"],
          runtimes: @["00000000-0000-0000-0000-000000000001"],
          profiles: @["logos.remote.tls-tcp"],
        )
      ).isOk
      check buildGrantScopesCbor(
        ScopeBuildSpec(
          scopeKind: "remote-use",
          bindingRuntime: "00000000-0000-0000-0000-000000000001",
          bindingListener: Opt.some(lCbor),
        )
      ).isOk
      let pEnc = encodeInlinePermission("host-ambient", "").expect("ambient")
      check buildGrantScopesCbor(
        ScopeBuildSpec(
          scopeKind: "permission",
          permission: pEnc.permission,
          constraints: Opt.some(pEnc.constraints),
        )
      ).isOk

    test "inline permissions & inline module config validation against real CDDL schemas":
      check encodeInlinePermission("fs-read", "/tmp/x").isOk
      check encodeInlinePermission("fs-write", "/tmp/y").isOk
      check encodeInlinePermission("net-listen", "scope=loopback,tcp_ports=8080").isOk
      check encodeInlinePermission(
        "net-outbound", "scope=any,protocols=tcp,tcp_ports=443"
      ).isOk
      check encodeInlinePermission("process-spawn", "max_processes=2").isOk
      check encodeInlinePermission(
        "resources", "max_memory_bytes=67108864,max_open_files=256"
      ).isOk
      # max_open_files < 128 rejected by core permissions schema validator
      check encodeInlinePermission("resources", "max_open_files=64").isErr
      check encodeInlinePermission("display", "clipboard,notifications").isOk
      check encodeInlinePermission("host-ambient", "").isOk
      check encodeInlinePermission("fs-read", "").isErr
      check encodeInlinePermission("unknown-perm", "foo=bar").isErr
      # [G1383] Another's permission keeps its name, and has no limits here.
      let foreign = encodeInlinePermission("logos.example.thing", "").expect("a name")
      check foreign.permission == "logos.example.thing"
      check foreign.constraints == encodeCbor(cborMap())
      check encodeInlinePermission("logos.example.thing", "any").isErr
      check encodeInlinePermission("unknown-perm", "").isErr

      let tunerSchema = readFile(fixtureDir / "tuner_config.cddl")
      let c1 = encodeInlineModuleConfig(
          tunerSchema,
          "tuner.config",
          Opt.none(seq[byte]),
          Opt.some("""{"station": "fm1", "volume": 5}"""),
          Opt.none(string),
          @[],
        )
        .expect("json config")
      let c2 = encodeInlineModuleConfig(
          tunerSchema,
          "tuner.config",
          Opt.some(c1),
          Opt.none(string),
          Opt.none(string),
          @["volume=9"],
        )
        .expect("set config")
      check decodeCbor(c2).expect("dec").lookup("volume").get.uint == 9'u64
      # `--unset`: the key goes, before what is set; the schema still decides.
      proc without(
          cur: seq[byte], unset, sets: seq[string]
      ): Result[seq[byte], string] =
        encodeInlineModuleConfig(
          tunerSchema,
          "tuner.config",
          Opt.some(cur),
          Opt.none(string),
          Opt.none(string),
          sets,
          unset,
        )

      check without(c1, @["volume"], @["volume=9"]) == Result[seq[byte], string].ok(c2)
      let dropped = without(c1, @["volume"], @[])
      checkpoint $dropped
      check dropped.isErr and "does not match schema" in dropped.error
      let unknown = without(c1, @["volum"], @[])
      check unknown.isErr and "--unset volum: the value has no such key" in unknown.error
      check without(c1, @["station.name"], @[]).isErr
      for bad in ["", "[]", "[1]", "[", "[\"volume\", 1]"]:
        check without(c1, @[bad], @[]).isErr
      # Invalid schema field fails closed
      check encodeInlineModuleConfig(
        tunerSchema,
        "tuner.config",
        Opt.none(seq[byte]),
        Opt.some("""{"station": "fm1", "volume": "not-an-int"}"""),
        Opt.none(string),
        @[],
      ).isErr

    test "RDC-P2-B1: in-flight acquireNode connectRemote racing live updateNodes releases stale v1 binding and never misroutes v2":
      type
        RemoteTagObj = object
          st: pointer
          tag: uint

        RaceStateObj = object
          lock: Lock
          cond: Cond
          v1Entered: bool
          allowV1Finish: bool
          goneEntered: bool
          allowGoneFinish: bool
          v1Released: Atomic[int]
          v2Released: Atomic[int]
          goneReleased: Atomic[int]
          remoteVtable: LogosRuntimeControlVtable
          tagV1: RemoteTagObj
          tagV2: RemoteTagObj
          tagGone: RemoteTagObj

        RaceState = ptr RaceStateObj

        WorkerArg = object
          tbl: NodeTable
          name: cstring
          ok: bool
          runtimeId: array[64, char]
          stateTag: uint
          errMsg: array[128, char]

      proc stubCall(
          binding: ptr LogosRuntimeControlBinding,
          `method`: cstring,
          paramsCbor: ptr UncheckedArray[uint8],
          paramsCborLen: csize_t,
          outResponseCbor: ptr ptr UncheckedArray[uint8],
          outResponseCborLen: ptr csize_t,
      ): LogosResult {.lcnCallback.} =
        LogosResult(code: 1)

      proc stubReleaseResp(
          binding: ptr LogosRuntimeControlBinding,
          responseCbor: ptr UncheckedArray[uint8],
          responseCborLen: csize_t,
      ) {.lcnCallback.} =
        discard

      proc stubSub(
          binding: ptr LogosRuntimeControlBinding,
          eventName: cstring,
          handler: LogosEventHandler,
          userData: pointer,
          outSubscriptionId: ptr LogosSubscriptionId,
      ): LogosResult {.lcnCallback.} =
        LogosResult(code: 1)

      proc stubUnsub(
          binding: ptr LogosRuntimeControlBinding, subscriptionId: LogosSubscriptionId
      ): LogosResult {.lcnCallback.} =
        LogosResult(code: 1)

      proc stubMat(
          binding: ptr LogosRuntimeControlBinding,
          routeId: cstring,
          expectedContractRoot: ptr ContractRoot,
          schemaCbor: ptr UncheckedArray[uint8],
          schemaCborLen: csize_t,
          outRoute: ptr LogosRouteHandle,
      ): LogosResult {.lcnCallback.} =
        LogosResult(code: 1)

      proc stubPrep(
          binding: ptr LogosRuntimeControlBinding,
          `method`: cstring,
          paramsCbor: ptr UncheckedArray[uint8],
          paramsCborLen: csize_t,
          options: ptr LogosAsyncOptions,
          callbacks: ptr LogosAsyncCallbacks,
          outCall: ptr LogosAsyncCall,
      ): LogosResult {.lcnCallback.} =
        LogosResult(code: 1)

      proc stubObsEnd(
          binding: ptr LogosRuntimeControlBinding,
          handler: LogosSubscriptionEndHandler,
          userData: pointer,
      ): LogosResult {.lcnCallback.} =
        LogosResult(code: 1)

      proc fakeRemoteRelease(binding: ptr LogosRuntimeControlBinding) {.lcnCallback.} =
        if binding != nil and binding.state != nil:
          let rt = cast[ptr RemoteTagObj](binding.state)
          let st = cast[RaceState](rt.st)
          if rt.tag == 1'u:
            discard st.v1Released.fetchAdd(1)
          elif rt.tag == 2'u:
            discard st.v2Released.fetchAdd(1)
          elif rt.tag == 3'u:
            discard st.goneReleased.fetchAdd(1)

      proc fakeConnectRemote(
          binding: ptr LogosRuntimeControlBinding,
          endpointCbor: ptr UncheckedArray[uint8],
          endpointCborLen: csize_t,
          expectedContractRoot: ptr ContractRoot,
          outBinding: ptr LogosRuntimeControlBinding,
          outAdmissionValidUntil: ptr uint64,
      ): LogosResult {.lcnCallback.} =
        let st = cast[RaceState](binding.state)
        var bytes = newSeq[byte](int(endpointCborLen))
        if bytes.len > 0:
          copyMem(addr bytes[0], endpointCbor, bytes.len)
        let dec = decodeCbor(bytes)
        if dec.isErr:
          return LogosResult(code: 1)
        let addrVal = dec.get.lookup("address")
        if addrVal.isNone:
          return LogosResult(code: 1)
        let portVal = addrVal.get.lookup("port")
        if portVal.isNone:
          return LogosResult(code: 1)
        let port = portVal.get.uint
        outAdmissionValidUntil[] = 0'u64
        if port == 1111'u64:
          acquire(st.lock)
          st.v1Entered = true
          broadcast(st.cond)
          while not st.allowV1Finish:
            wait(st.cond, st.lock)
          release(st.lock)
          outBinding.vtable = addr st.remoteVtable
          outBinding.state = addr st.tagV1
          return LogosResult(code: 0)
        elif port == 2222'u64:
          outBinding.vtable = addr st.remoteVtable
          outBinding.state = addr st.tagV2
          return LogosResult(code: 0)
        elif port == 3333'u64:
          acquire(st.lock)
          st.goneEntered = true
          broadcast(st.cond)
          while not st.allowGoneFinish:
            wait(st.cond, st.lock)
          release(st.lock)
          outBinding.vtable = addr st.remoteVtable
          outBinding.state = addr st.tagGone
          return LogosResult(code: 0)
        LogosResult(code: 1)

      proc acquireWorker(arg: ptr WorkerArg) {.thread.} =
        let r = acquireNode(arg.tbl, $arg.name)
        if r.isOk:
          arg.ok = true
          var l = r.get
          let n = min(l.runtimeId.len, arg.runtimeId.len - 1)
          if n > 0:
            copyMem(addr arg.runtimeId[0], unsafeAddr l.runtimeId[0], n)
          arg.stateTag = cast[ptr RemoteTagObj](l.rc.state).tag
          releaseLease(l)
        else:
          arg.ok = false
          let m = r.error.message
          let n = min(m.len, arg.errMsg.len - 1)
          if n > 0:
            copyMem(addr arg.errMsg[0], unsafeAddr m[0], n)

      let st = cast[RaceState](allocShared0(sizeof(RaceStateObj)))
      initLock(st.lock)
      initCond(st.cond)
      st.tagV1 = RemoteTagObj(st: st, tag: 1'u)
      st.tagV2 = RemoteTagObj(st: st, tag: 2'u)
      st.tagGone = RemoteTagObj(st: st, tag: 3'u)
      defer:
        deinitCond(st.cond)
        deinitLock(st.lock)
        deallocShared(st)

      var rcRoot: ContractRoot
      let rcRaw = rcContract().schema_root
      for i in 0 ..< min(rcRoot.len, rcRaw.len):
        rcRoot[i] = rcRaw[i]

      st.remoteVtable = LogosRuntimeControlVtable(
        abiVersion: RuntimeControlVtableAbiVersion,
        structSize: csize_t(sizeof(LogosRuntimeControlVtable)),
        schemaRoot: rcRoot,
        call: stubCall,
        releaseResponse: stubReleaseResp,
        subscribe: stubSub,
        unsubscribe: stubUnsub,
        materializeRoute: stubMat,
        connectRemote: fakeConnectRemote,
        release: fakeRemoteRelease,
        prepareCall: stubPrep,
        observeSubscriptionEnd: stubObsEnd,
      )
      var localVtable = st.remoteVtable
      var localBinding = LogosRuntimeControlBinding(vtable: addr localVtable, state: st)
      let reg = newRegistry()
      defer:
        endRegistry(reg)
      let services = withRemotes(ModuleServices(runtimeControl: addr localBinding), reg)
      let nodeV1 = LcnCallNode(
        name: "peer", runtime_instance_id: "rt-v1", host: "127.0.0.1", port: 1111'u16
      )
      let nodeV2 = LcnCallNode(
        name: "peer", runtime_instance_id: "rt-v2", host: "127.0.0.1", port: 2222'u16
      )
      let nodeGone = LcnCallNode(
        name: "gone", runtime_instance_id: "rt-gone", host: "127.0.0.1", port: 3333'u16
      )
      let tbl = newNodeTable(services, [nodeV1])

      # 1. Replace race: Worker 1 connects to v1 while updateNodes replaces "peer" with v2
      let w1Arg = cast[ptr WorkerArg](allocShared0(sizeof(WorkerArg)))
      defer:
        deallocShared(w1Arg)
      w1Arg.tbl = tbl
      w1Arg.name = "peer"
      var th1: Thread[ptr WorkerArg]
      createThread(th1, acquireWorker, w1Arg)

      acquire(st.lock)
      while not st.v1Entered:
        wait(st.cond, st.lock)
      release(st.lock)

      updateNodes(tbl, [nodeV2, nodeGone])

      acquire(st.lock)
      st.allowV1Finish = true
      broadcast(st.cond)
      release(st.lock)

      joinThread(th1)
      check w1Arg.ok
      check $cast[cstring](addr w1Arg.runtimeId[0]) == "rt-v2"
      check w1Arg.stateTag == 2'u
      check st.v1Released.load == 1
      check st.v2Released.load == 0

      # 2. Remove race: Worker 2 connects to "gone" while updateNodes removes "gone"
      let w2Arg = cast[ptr WorkerArg](allocShared0(sizeof(WorkerArg)))
      defer:
        deallocShared(w2Arg)
      w2Arg.tbl = tbl
      w2Arg.name = "gone"
      var th2: Thread[ptr WorkerArg]
      createThread(th2, acquireWorker, w2Arg)

      acquire(st.lock)
      while not st.goneEntered:
        wait(st.cond, st.lock)
      release(st.lock)

      updateNodes(tbl, [nodeV2])

      acquire(st.lock)
      st.allowGoneFinish = true
      broadcast(st.cond)
      release(st.lock)

      joinThread(th2)
      check not w2Arg.ok
      check "unknown node gone" in $cast[cstring](addr w2Arg.errMsg[0])
      check st.goneReleased.load == 1

      # 3. closeNodeTable releases v2 cleanly (0 leaks left for endRegistry!)
      closeNodeTable(tbl)
      check st.v1Released.load == 1
      check st.v2Released.load == 1
      check st.goneReleased.load == 1

  # ---------------------------------------------------------------------------
  # Suite 2: Single-daemon live admin (NC-P2-1, NC-P2-2, NC-P2-3, RDC-F5, RDC-F6)
  # ---------------------------------------------------------------------------
  suite "live_admin.e2e.core: PolicyReloader, S4/S5 guard, Grants/Audit, Digest conflict, RDC-F5":
    test "NC-P2-1, NC-P2-2, NC-P2-3, RDC-F5, RDC-F6 end-to-end on live logosd":
      let root = makeShortBase(
        "la-e1",
        deepest = "/s/run/ep/12345678/logos_logos_package_manager.sock",
        perCase = true,
      )
      defer:
        try:
          removeDir(root)
        except CatchableError:
          discard
      let meterFile = root / "meter.cddl"
      writeFile(meterFile, mirror("IFC/3.9.1.module.cddl"))

      let s = Session(dir: root / "s")
      var dc = defaultDaemonConfig("assigned-by-init")
      dc.runtime.module_host = Opt.some(hostExe)
      dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dc.runtime.stop_deadline_ms = Opt.some(uint32(10_000 * Slow))
      dc.runtime.shutdown_grace_ms = Opt.some(uint32(10_000 * Slow))
      dc.withTestBounds()
      var tunerMod =
        hostedEntry("tuner-1", "tuner_module", tunerLib, tunerRoot, "tuner-1")
      tunerMod.configuration = Opt.some(tunerDeclBytes)
      dc.modules = Opt.some(
        @[
          hostedEntry("meter-1", "meter_module", meterLib, meterRoot, "meter-1"),
          tunerMod,
        ]
      )
      var orch = dc.orchestration.get(LcnDcOrchestration())
      orch.start = Opt.some(@["meter-1"])
      dc.orchestration = Opt.some(orch)
      dc.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))

      # Initial operator policy: NO provider-access for lcn_call -> meter-1,
      # NO inspect rule (tests zero-disclosure), ONE issue rule + ONE revoke rule.
      var issueActions = @[
        LcnApAction(kind: LcnApActionKind.Call),
        LcnApAction(kind: LcnApActionKind.Discover),
        LcnApAction(kind: LcnApActionKind.Establish_route),
        LcnApAction(kind: LcnApActionKind.Renew_route),
      ]
      sortSet(issueActions)
      let issueRule = LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_issue,
        arm_lcn_Ap_issue: LcnApIssue(
          subject: LcnApSubject(instances: Opt.some(@[CliInstance])),
          targets: LcnApTarget(
            kind: LcnApTargetKind.lcn_Ap_subject,
            arm_lcn_Ap_subject: LcnApSubject(instances: Opt.some(@[CliInstance])),
          ),
          scopes: @[
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_provider_access,
              arm_lcn_Ap_provider_access: LcnApProviderAccess(
                contract: LcnApProviderAccessContractChoice(
                  kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                  arm_logos_Schema_commitment: SchemaCommitment(schema_root: meterRoot),
                ),
                actions: issueActions,
              ),
            )
          ],
          max_validity_ms: Opt.some(300_000'u64),
        ),
      )
      let revokeRule = LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_revoke,
        arm_lcn_Ap_revoke: LcnApRevoke(
          subject: LcnApSubject(instances: Opt.some(@[CliInstance])),
          targets: LcnApTarget(kind: LcnApTargetKind.Issued),
        ),
      )
      # What gives `logosctl` more control authority is there before the start: no
      # live command adds it [G1373].
      let attackRule1 = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(instances: @[CtlInstance]),
          scopeSpec = ScopeBuildSpec(
            scopeKind: "runtime-control",
            methods: @["stop_module", "update_configuration"],
          ),
        )
        .expect("attack1")
      let permissionRule = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(instances: @[CtlInstance]),
          scopeSpec = ScopeBuildSpec(
            scopeKind: "runtime-control",
            methods: @["update_permission_settings"],
            targets: SelectorSpec(modules: @["meter_module"]),
          ),
        )
        .expect("the permission rule")
      var initRules = @[issueRule, revokeRule]
      for r in [attackRule1, permissionRule]:
        initRules.add(LcnApRule.decode(r).expect("a rule"))
      sortSet(initRules)
      dc.policy.arm_Capability_authority.rules = initRules

      let initCfgBytes = encodeCbor(
        cborMap((cbor("station"), cbor("fm0")), (cbor("volume"), cbor(1'u64)))
      )
      let initCfgPath = root / "tuner-init.cbor"
      writeFile(initCfgPath, initCfgBytes)

      let initRes = initSession(
        s,
        InitOptions(
          config: Opt.some(dc), moduleConfigs: @[("tuner-1", initCfgBytes)], exe: dExe
        ),
      )
      if initRes.isErr:
        checkpoint "initSession error: " & initRes.error
      must initRes.isOk

      let dChild = spawnChild(dExe, ["--session-dir", s.dir], root, "logosd-la-e1")
      defer:
        if dChild.alive:
          discard runCtl(s.dir, ["daemon", "stop", "--wait"], root)
          if waitExit(dChild, StopMs) < 0:
            killChild(dChild)

      must waitDaemonUp(s.dir, root, dChild)
      must runCtl(
        s.dir, ["module", "wait", "meter_module", "--instance", "meter-1"], root
      ).code == 0

      # 1. Policy show & revision
      let (psRc, psOut, psErr) = runCtl(s.dir, ["policy", "show"], root)
      checkpoint psOut & psErr
      must psRc == 0
      check parseJson(psOut)["result"]["rules"].len == 4

      let (prRc, prOut, _) = runCtl(s.dir, ["policy", "revision"], root)
      must prRc == 0
      let rev0 = parseJson(prOut)["result"]["policy_revision"].getInt

      # 2. NC-P2-2: initially denied -> live add-rule -> succeeds (value=1) ->
      #    live remove-rule -> immediately denied -> re-add -> value=2 (0 restarts!)
      let (c0Rc, _, _) = runCtl(
        s.dir,
        ["call", "meter_module", "read", "channel=7", "--instance", "meter-1"],
        root,
      )
      check c0Rc != 0

      let (addRc, addOut, addErr) = runCtl(
        s.dir,
        [
          "policy",
          "add-rule",
          "--kind",
          "allow",
          "--subject-instance",
          CliInstance,
          "--scope",
          "provider-access",
          "--contract",
          "@" & meterFile,
          "--action",
          "discover,establish-route,renew-route,call",
          "--provider-instance",
          "meter-1",
          "--method",
          "read",
        ],
        root,
      )
      checkpoint addOut & addErr
      must addRc == 0
      check parseJson(addOut)["result"]["policy_revision"].getInt > rev0

      # Capture meter-1's provider ID before policy edits so we prove 0 restarts!
      proc meterProviderId(): string =
        let (rc, o, _) = runCtl(s.dir, ["module", "ls"], root)
        must rc == 0
        for m in parseJson(o)["result"]["modules"]:
          if m{"instance"}.getStr == "meter-1":
            return m{"provider", "provider"}.getStr
        ""

      let meterPidBefore = meterProviderId()
      must meterPidBefore.len > 0

      let (c1Rc, c1Out, c1Err) = runCtl(
        s.dir,
        ["call", "meter_module", "read", "channel=7", "--instance", "meter-1"],
        root,
      )
      checkpoint c1Out & c1Err
      must c1Rc == 0
      check parseJson(c1Out)["result"]["reading"]["value"].getInt == 70

      let (remRc, remOut, remErr) = runCtl(
        s.dir,
        [
          "policy",
          "remove-rule",
          "--kind",
          "allow",
          "--subject-instance",
          CliInstance,
          "--scope",
          "provider-access",
          "--contract",
          "@" & meterFile,
          "--action",
          "discover,establish-route,renew-route,call",
          "--provider-instance",
          "meter-1",
          "--method",
          "read",
        ],
        root,
      )
      checkpoint remOut & remErr
      must remRc == 0

      # Route MUST be revoked immediately!
      let (c2Rc, _, _) = runCtl(
        s.dir,
        ["call", "meter_module", "read", "channel=7", "--instance", "meter-1"],
        root,
      )
      check c2Rc != 0

      # Re-add rule -> call succeeds and meter-1 provider ID is IDENTICAL (ZERO restarts!)
      must runCtl(
        s.dir,
        [
          "policy",
          "add-rule",
          "--kind",
          "allow",
          "--subject-instance",
          CliInstance,
          "--scope",
          "provider-access",
          "--contract",
          "@" & meterFile,
          "--action",
          "discover,establish-route,renew-route,call",
          "--provider-instance",
          "meter-1",
          "--method",
          "read",
        ],
        root,
      ).code == 0
      let (c3Rc, c3Out, c3Err) = runCtl(
        s.dir,
        ["call", "meter_module", "read", "channel=7", "--instance", "meter-1"],
        root,
      )
      checkpoint c3Out & c3Err
      must c3Rc == 0
      check parseJson(c3Out)["result"]["reading"]["value"].getInt == 70
      check meterProviderId() == meterPidBefore

      # 3. NC-P2-1: operator rules that allow logosctl to stop authority and
      #    reconfigure orchestrator, and a policy replace that keeps them (with
      #    NO system rules in input file), MUST leave S4 and S5 enforced!
      let attackRule2 = buildPolicyRuleCbor(
          kind = "allow",
          subject = SelectorSpec(instances: @[CtlInstance]),
          scopeSpec =
            ScopeBuildSpec(scopeKind: "module-execution", actions: @["start", "stop"]),
        )
        .expect("attack2")
      var repArr: seq[CborValue] = @[decodeCbor(attackRule2).expect("d2")]
      for r in initRules:
        repArr.add(r.toCbor)
      let repFile = root / "replace-policy.cbor"
      writeFile(repFile, encodeCbor(cborArray(repArr)))

      let (diffRc, diffOut, diffErr) =
        runCtl(s.dir, ["policy", "diff", "@" & repFile], root)
      checkpoint diffOut & diffErr
      must diffRc == 0

      let (prpRc, prpOut, prpErr) =
        runCtl(s.dir, ["policy", "replace", "@" & repFile], root)
      checkpoint prpOut & prpErr
      must prpRc == 0

      # S4 STILL denies logosctl stop_module on authority!
      let (stopAuthRc, stopAuthOut, _) = runCtl(
        s.dir,
        ["module", "stop", "logos_capability_authority", "--instance", "authority"],
        root,
      )
      check stopAuthRc == 4
      check "NOT_AUTHORISED" in stopAuthOut or
        "not-authorised" in stopAuthOut.toLowerAscii

      # S5 STILL denies logosctl update_configuration (config stage) on orchestrator!
      let (cfgOrchRc, cfgOrchOut, _) =
        runCtl(s.dir, ["config", "stage", "orchestrator", "@" & initCfgPath], root)
      check cfgOrchRc == 4
      check "NOT_AUTHORISED" in cfgOrchOut or "not-authorised" in cfgOrchOut.toLowerAscii

      # 4. RDC-F6: Grant issue --admission rejected (INVALID_PARAMS), zero-disclosure,
      #    live inspect rule, grant issue/ls/get/revoke, audit query
      let (badAdmRc, badAdmOut, _) = runCtl(
        s.dir,
        [
          "grant", "issue", "--target", CliInstance, "--admission", "--address",
          "127.0.0.1:9443", "--provider", "p-1", "--ttl", "60s",
        ],
        root,
      )
      check badAdmRc != 0
      check "INVALID_PARAMS" in badAdmOut

      # Without inspect rule: grant ls and audit query disclose nothing (zero disclosure)
      let (gl0Rc, gl0Out, _) = runCtl(s.dir, ["grant", "ls"], root)
      if gl0Rc == 0:
        check parseJson(gl0Out)["result"]["grants"].len == 0
      let (aq0Rc, aq0Out, _) = runCtl(s.dir, ["audit", "query", "--limit", "10"], root)
      if aq0Rc == 0:
        check parseJson(aq0Out)["result"]["records"].len == 0

      # Add live inspect rule for lcn_call
      let (inspRc, inspOut, inspErr) = runCtl(
        s.dir,
        [
          "policy", "add-rule", "--kind", "inspect", "--subject-instance", CliInstance,
          "--inspect-grants", "--inspect-audit", "--target-any",
        ],
        root,
      )
      checkpoint inspOut & inspErr
      must inspRc == 0

      # Issue grant using .cddl + method name resolution!
      let (giRc, giOut, giErr) = runCtl(
        s.dir,
        [
          "grant",
          "issue",
          "--target",
          CliInstance,
          "--contract",
          "@" & meterFile,
          "--action",
          "discover,establish-route,renew-route,call",
          "--provider",
          "meter-1",
          "--method",
          "read",
          "--expires-in",
          "300s", # the rule's limit; a slow machine revokes it after a minute
        ],
        root,
      )
      checkpoint giOut & giErr
      must giRc == 0
      let grantId = parseJson(giOut)["result"]["grant"]["grant_id"].getStr
      must grantId.len > 0
      # [G1384] What the grant leaves open is in the answer: nothing but the
      # discovery here, and with less typed the rest, in text too.
      let gNotes = parseJson(giOut)["result"]{"notes"}.getElems
      check gNotes.len == 1 and "at every provider" in gNotes[0].getStr
      let endless = @[
        "--kind",
        "issue",
        "--subject-instance",
        CliInstance,
        "--recipient-instance",
        CliInstance,
        "--ttl",
        "any",
        "--contract",
        "@" & meterFile,
        "--action",
        "call",
      ]
      let (enRc, enOut, enErr) = runCtl(s.dir, @["policy", "add-rule"] & endless, root)
      checkpoint enOut & enErr
      must enRc == 0
      let (wideRc, wideOut, wideErr) = runCtl(
        s.dir,
        [
          "--text",
          "grant",
          "issue",
          "--target",
          CliInstance,
          "--contract",
          "@" & meterFile,
          "--action",
          "call",
        ],
        root,
        jsonOut = false,
      )
      checkpoint wideOut & wideErr
      must wideRc == 0
      check "note: not limited (provider-access: call): every provider, every method" in
        wideOut
      check "note: the grant never expires" in wideOut
      let (enOffRc, enOffOut, enOffErr) =
        runCtl(s.dir, @["policy", "remove-rule"] & endless, root)
      checkpoint enOffOut & enOffErr
      must enOffRc == 0

      # grant ls & grant get show the issued grant
      let (gl1Rc, gl1Out, gl1Err) = runCtl(s.dir, ["grant", "ls"], root)
      checkpoint gl1Out & gl1Err
      must gl1Rc == 0
      check grantId in gl1Out

      let (ggRc, ggOut, ggErr) = runCtl(s.dir, ["grant", "get", grantId], root)
      checkpoint ggOut & ggErr
      must ggRc == 0
      check grantId in ggOut

      # audit query returns records now that inspect rule is active!
      let (aq1Rc, aq1Out, aq1Err) =
        runCtl(s.dir, ["audit", "query", "--limit", "10"], root)
      checkpoint aq1Out & aq1Err
      must aq1Rc == 0
      check parseJson(aq1Out)["result"]["records"].len > 0

      # revoke the grant
      let (grRc, grOut, grErr) = runCtl(s.dir, ["grant", "revoke", grantId], root)
      checkpoint grOut & grErr
      must grRc == 0

      # 5. RDC-F5: Host groups live CRUD, Orchestration live update, Daemon routing/ordering/stop-deadline
      # [G1377] None of it touches a module that runs: `meter-1` stays the process
      # it is.
      proc hostPids(): seq[int] =
        let (rc, o, _) = runCtl(s.dir, ["host-stats"], root)
        must rc == 0
        for h in parseJson(o)["result"]["hosts"]:
          result.add(h{"pid"}.getInt)

      let hostsBefore = hostPids()
      must hostsBefore.len > 0
      template meterUntouched(after: string) =
        checkpoint "after " & after
        check meterProviderId() == meterPidBefore
        check hostsBefore.allIt(it in hostPids())

      meterUntouched("the policy changes")
      let dummySignerHex = repeat("ab", 48)
      let (gcRc, gcOut, gcErr) = runCtl(
        s.dir,
        [
          "group",
          "create",
          "grp-live",
          "--member",
          "meter_module:" & dummySignerHex,
          "--recovery-mode",
          "disabled",
        ],
        root,
      )
      checkpoint gcOut & gcErr
      must gcRc == 0
      meterUntouched("group create")
      let (gscRc, gscOut, gscErr) =
        runCtl(s.dir, ["group", "set-controls", "grp-live", "--host-ambient"], root)
      checkpoint gscOut & gscErr
      must gscRc == 0
      # [G1383] A permission whose name this program does not know goes to logosd
      # as it was typed, and logosd answers; a mistyped short name goes nowhere. One
      # of ours mistyped in full goes to logosd too, which refuses it and keeps none.
      proc settings(): JsonNode =
        let (rc, o, _) = runCtl(s.dir, ["permissions", "get", "meter-1"], root)
        must rc == 0
        parseJson(o)["result"]

      proc grants(): JsonNode =
        let (rc, o, _) = runCtl(s.dir, ["grant", "ls"], root)
        must rc == 0
        parseJson(o)["result"]

      proc policyRevision(): JsonNode =
        let (rc, o, _) = runCtl(s.dir, ["policy", "revision"], root)
        must rc == 0
        parseJson(o)["result"]

      const EmptyNote =
        " was given empty constraints: whoever defines this permission says what they " &
        "allow"
      writeFile(root / "limits.cbor", "\xA1\x61x\x01")
      writeFile(root / "empty.cbor", "\xA0")
      let start = @["--scope", "module-execution", "--action", "start"]
      let kept = (settings(), grants(), policyRevision())
      for (family, code, answer, args) in [
        (
          "permission settings",
          4,
          "the permission settings are not valid",
          @["permissions", "set", "meter-1"],
        ),
        (
          "group controls",
          4,
          "controls may only specify",
          @["group", "set-controls", "grp-live"],
        ),
        (
          "an installed module",
          4,
          "runtime package pins are disabled",
          @["module", "configure-install", "meter_module"],
        ),
        (
          "a grant",
          5,
          "unknown-permission",
          @["grant", "issue", "--target", CliInstance] & start &
            @["--target-module", "meter_module"],
        ),
        (
          "a rule",
          4,
          "the permission NAME is not defined",
          @["policy", "add-rule", "--subject-instance", CliInstance] & start &
            @["--target-instance", "meter-1"],
        ),
      ]:
        for name in ["logos.example.not-known", "logos-core-nim.fs-raed"]:
          let (fRc, fOut, fErr) = runCtl(s.dir, args & @["--permission", name], root)
          checkpoint family & ": exit " & $fRc & ", " & fOut & fErr
          check fRc == code
          check answer.replace("NAME", name) in fOut
          check "logos-core-nim." & name notin fOut
          # What logosctl cannot know it says, in a refusal by logosd too. A
          # grant's answer is `lcn_call`'s, which has it when there is a grant.
          if family != "a grant":
            let notes = parseJson(fOut){"result", "notes"}.getElems
            check notes == @[%(name & EmptyNote)]
            let (lRc, lOut, lErr) = runCtl(
              s.dir, args & @["--permission", name & "=@" & root / "limits.cbor"], root
            )
            checkpoint family & ": exit " & $lRc & ", " & lOut & lErr
            check lRc == code and "notes" notin lOut
        let (tRc, tOut, tErr) =
          runCtl(s.dir, args & @["--permission", "host-ambeint"], root)
        checkpoint family & ": exit " & $tRc & ", " & tOut & tErr
        check tRc == 1
        check "the short names are host-ambient, fs-read" in tOut
      check (settings(), grants(), policyRevision()) == kept
      # An installed module's permission without a limit needs the word too.
      let (anyRc, anyOut, anyErr) = runCtl(
        s.dir,
        ["module", "configure-install", "meter_module", "--permission", "net-outbound"],
        root,
      )
      checkpoint anyOut & anyErr
      check anyRc == 1 and "write its limits, or any" in anyOut
      # From a file or in hex the empty map is meant, so it goes on, with the note.
      for (args, spec, noted) in [
        (@["permissions", "set", "meter-1"], "=@" & root / "empty.cbor", true),
        (@["permissions", "set", "meter-1"], "=any", false),
        (@["module", "configure-install", "meter_module"], "=a0", true),
        (@["module", "configure-install", "meter_module"], "=any", false),
      ]:
        let (eRc, eOut, eErr) =
          runCtl(s.dir, args & @["--permission", "net-outbound" & spec], root)
        checkpoint eOut & eErr
        check eRc == 4
        const Everything =
          "logos-core-nim.net-outbound without a limit allows everything"
        check parseJson(eOut){"result", "notes"}.getElems ==
          (if noted: @[%Everything] else: @[])
      let (ntRc, ntOut, ntErr) = runCtl(
        s.dir,
        ["--text", "permissions", "set", "meter-1", "--permission", "logos.example.x"],
        root,
        jsonOut = false,
      )
      check ntRc == 4 and "\nnote: logos.example.x" & EmptyNote in ntOut & ntErr
      let (gsrRc, gsrOut, gsrErr) = runCtl(
        s.dir,
        [
          "group", "set-recovery", "grp-live", "--mode", "disabled",
          "--max-group-restarts", "3",
        ],
        root,
      )
      checkpoint gsrOut & gsrErr
      must gsrRc == 0
      let (glsRc, glsOut, _) = runCtl(s.dir, ["group", "ls", "grp-live"], root)
      must glsRc == 0
      check "grp-live" in glsOut
      must runCtl(s.dir, ["group", "delete", "grp-live"], root).code == 0
      meterUntouched("group delete")

      let (osRc, osOut, _) = runCtl(s.dir, ["orchestration", "show"], root)
      must osRc == 0
      check "meter-1" in osOut
      let (srRc, srOut, srErr) = runCtl(
        s.dir,
        [
          "orchestration", "set-restart", "backoff", "--initial-delay-ms", "500",
          "--max-delay-ms", "5000", "--max-attempts", "3",
        ],
        root,
      )
      checkpoint srOut & srErr
      must srRc == 0
      meterUntouched("orchestration set-restart")
      # A start that is added starts nothing the operator stopped, and one that
      # is removed stops nothing that runs.
      proc stateOf(instance: string): string =
        let (rc, o, _) = runCtl(s.dir, ["module", "ls"], root)
        must rc == 0
        for m in parseJson(o)["result"]["modules"]:
          if m{"instance"}.getStr == instance:
            return m{"state"}.getStr
        ""

      let tuner = ["tuner_module", "--instance", "tuner-1"]
      must runCtl(s.dir, @["module", "start"] & @tuner, root).code == 0
      must waitState(s.dir, "tuner-1", "ready", root)
      must runCtl(s.dir, @["module", "stop"] & @tuner, root).code == 0
      must waitState(s.dir, "tuner-1", "unloaded", root)
      must runCtl(s.dir, ["orchestration", "add-start", "tuner-1"], root).code == 0
      meterUntouched("orchestration add-start")
      sleep(1_500)
      check stateOf("tuner-1") == "unloaded"
      must runCtl(s.dir, @["module", "start"] & @tuner, root).code == 0
      must waitState(s.dir, "tuner-1", "ready", root)
      let hostsWithTuner = hostPids()
      check hostsWithTuner.len == hostsBefore.len + 1
      must runCtl(s.dir, ["orchestration", "remove-start", "tuner-1"], root).code == 0
      meterUntouched("orchestration remove-start")
      sleep(1_500)
      check stateOf("tuner-1") == "ready" and hostPids() == hostsWithTuner
      # Nor when the orchestrator itself started it, also after the next change.
      must runCtl(s.dir, ["orchestration", "remove-start", "meter-1"], root).code == 0
      meterUntouched("orchestration remove-start of meter-1")
      must runCtl(s.dir, ["orchestration", "add-start", "tuner-1"], root).code == 0
      must runCtl(s.dir, ["orchestration", "remove-start", "tuner-1"], root).code == 0
      sleep(1_500)
      meterUntouched("the changes after it")
      must runCtl(s.dir, ["orchestration", "add-start", "meter-1"], root).code == 0
      meterUntouched("orchestration add-start of meter-1")

      # Routing / Ordering / Stop-deadline
      let (rtClrRc, rtClrOut, rtClrErr) =
        runCtl(s.dir, ["daemon", "routing", "--clear"], root)
      checkpoint rtClrOut & rtClrErr
      must rtClrRc == 0
      let (ord1Rc, ord1Out, ord1Err) =
        runCtl(s.dir, ["daemon", "ordering", "--pair", "meter-1:tuner-1"], root)
      checkpoint ord1Out & ord1Err
      must ord1Rc == 0
      must runCtl(s.dir, ["daemon", "ordering", "--clear"], root).code == 0
      let (sd1Rc, sd1Out, sd1Err) = runCtl(
        s.dir,
        ["daemon", "stop-deadline", "--instance", "meter-1", "--ms", "8000"],
        root,
      )
      checkpoint sd1Out & sd1Err
      must sd1Rc == 0
      must runCtl(
        s.dir, ["daemon", "stop-deadline", "--instance", "meter-1", "--clear"], root
      ).code == 0

      # Inline config stage (--json and --set) on tuner-1
      let (cs1Rc, cs1Out, cs1Err) = runCtl(
        s.dir,
        ["config", "stage", "tuner-1", "--json", """{"station": "fm1", "volume": 7}"""],
        root,
      )
      checkpoint cs1Out & cs1Err
      must cs1Rc == 0
      let (cs2Rc, cs2Out, cs2Err) =
        runCtl(s.dir, ["config", "stage", "tuner-1", "--set", "volume=9"], root)
      checkpoint cs2Out & cs2Err
      must cs2Rc == 0
      # [IMPL-DECISION G1428] The same from a file, over what is staged.
      let patchFile = root / "patch.json"
      writeFile(patchFile, """{"volume": 8}""")
      let (cs3Rc, cs3Out, cs3Err) = runCtl(
        s.dir, ["config", "stage", "tuner-1", "--patch-json", "@" & patchFile], root
      )
      checkpoint cs3Out & cs3Err
      must cs3Rc == 0
      let (getRc, getOut, _) = runCtl(s.dir, ["config", "get", "tuner-1"], root)
      checkpoint getOut
      let both = encodeCbor(
        cborMap((cbor("volume"), cbor(8'u64)), (cbor("station"), cbor("fm1")))
      )
      check getRc == 0 and
        "\"staged\":{\"value\":\"" & toHex(both).toLowerAscii in getOut

      # Inline permissions set (--host-ambient), which the operator's rule allows
      let (psetRc, psetOut, psetErr) =
        runCtl(s.dir, ["permissions", "set", "meter-1", "--host-ambient"], root)
      checkpoint psetOut & psetErr
      must psetRc == 0

      # 6. NC-P2-3: Offline edit of daemon-config.cbor while logosd runs ->
      #    live mutator fails closed (`conflict`) without clobbering offline edit!
      #    [G1375] So does a command that shows what the file holds: it would
      #    show the edit as if it were in force.
      proc show(args: varargs[string]): (int, string) =
        let (rc, o, e) = runCtl(s.dir, args, root)
        checkpoint args.join(" ") & ": " & o & e
        (rc, o & e)

      const Shows = [
        @["policy", "show"],
        @["orchestration", "show"],
        @["remote", "facade", "ls"],
        @["remote", "node", "ls"],
      ]
      for args in Shows:
        check show(args)[0] == 0
      let (diskDc, _) = readDaemonConfig(s).expect("read disk dc")
      var editedDc = diskDc
      editedDc.policy.arm_Capability_authority.source = "offline-sentinel-edit"
      let editedBytes = editedDc.encode.expect("encode edited dc")
      writeAtomic(s.dir, DaemonConfigName, editedBytes).expect("write offline edit")

      let (confRc, confOut, _) = runCtl(
        s.dir,
        [
          "policy", "add-rule", "--kind", "inspect", "--subject-instance", CliInstance,
          "--inspect-policy-changes",
        ],
        root,
      )
      check confRc != 0
      check "conflict" in confOut.toLowerAscii or
        "modified on disk" in confOut.toLowerAscii
      # Verify offline edit was NOT clobbered!
      let (afterDc, _) = readDaemonConfig(s).expect("read after conflict")
      check afterDc.policy.arm_Capability_authority.source == "offline-sentinel-edit"
      for args in Shows:
        let (rc, said) = show(args)
        check rc != 0 and "conflict" in said and "offline-sentinel-edit" notin said
      # What the Runtime says itself is in force.
      check show("policy", "revision")[0] == 0

      # 7. `state show` [core's I245], with logosd stopped, says what the Runtime
      #    said while it ran: the waiting value, who set it, the permission
      #    settings and the provider id.
      proc resultOf(args: varargs[string]): JsonNode =
        let (rc, o, e) = runCtl(s.dir, args, root)
        checkpoint args.join(" ") & ": " & o & e
        must rc == 0
        parseJson(o)["result"]

      let live = resultOf("config", "get", "tuner-1")["state"]
      # Taken away: an empty list at a new revision, which is not "none stored".
      let settingsLive = resultOf("permissions", "set", "meter-1", "--clear")["state"]
      var providerLive = ""
      for m in resultOf("module", "ls")["modules"]:
        if m{"instance"}.getStr == "tuner-1":
          providerLive = m{"provider", "provider"}.getStr
      let (runsRc, runsOut) = show("state", "show")
      check runsRc == 1 and "holds this session" in runsOut
      must runCtl(s.dir, ["daemon", "stop", "--wait"], root).code == 0
      must waitExit(dChild, StopMs) == 0

      let shownAll = resultOf("state", "show")["instances"]
      var ids: seq[string]
      for x in shownAll:
        ids.add(x["instance"].getStr)
        check x["source"].getStr == "host"
        let kept = x["configuration"]
        for record in ["current", "staged"]:
          # Not `kept{record, "value"}`: json's `{}` leaks a key before the last that
          # is null (Nim before 2.2.16).
          if kept.kind == JObject and kept[record].kind == JObject:
            check "value" notin kept[record] or kept[record]["value"].kind == JNull
        if x["instance"].getStr in [OrchestratorInstance, CliInstance]:
          check x{"provided", "status"}.getStr == "made-by-logosd"
      checkpoint $ids
      for id in [
        "authority", CliInstance, CtlInstance, LoaderInstanceId, "meter-1",
        OrchestratorInstance, "tuner-1",
      ]:
        check id in ids
      check ids == sorted(ids)

      let tunerShown = resultOf("state", "show", "tuner-1")["instances"]
      must tunerShown.len == 1
      let conf = tunerShown[0]["configuration"]
      check conf["selected"].getStr == "staged"
      check conf["state_revision"] == live["state_revision"]
      for record in ["current", "staged"]:
        for field in ["value", "value_root", "value_revision", "provenance"]:
          check conf[record][field] == live[record][field]
      check conf["staged"]["provenance"].getStr == "runtime-control-update"
      check conf["current"]["provenance"].getStr == "protected-provisioning"
      check conf["current"]["value"].getStr == toHex(initCfgBytes).toLowerAscii
      # The configuration gives what it gave: the next start keeps what waits.
      check tunerShown[0]["provided"]["status"].getStr == "accepted"
      check tunerShown[0]["provided"]["value_root"] == conf["last_provisioned"]
      check tunerShown[0]["provided"]["value_root"] == conf["current"]["value_root"]
      check providerLive.len > 0
      check tunerShown[0]["providers"][0]["provider"].getStr == providerLive
      check tunerShown[0]["providers"][0]["primary"].getStr ==
        toHex(tunerRoot).toLowerAscii
      let meterShown = resultOf("state", "show", "meter-1")["instances"][0]
      check meterShown["configuration"].kind == JNull
      check meterShown["provided"].kind == JNull
      let settingsShown = meterShown["permission_settings"]
      for field in ["revision", "permissions"]:
        check settingsShown[field] == settingsLive[field]
      check settingsShown["revision"].getInt == 2
      check settingsShown["permissions"].kind == JArray
      check settingsShown["permissions"].len == 0
      check settingsShown["application"].getStr in ["pending", "applied"]
      let (textRc, textOut, _) =
        runCtl(s.dir, ["--text", "state", "show", "tuner-1"], root, jsonOut = false)
      checkpoint textOut
      check textRc == 0 and "waiting: set while logosd ran" in textOut
      check "in force: given by the session's configuration" in textOut
      check "\"fm1\"" in textOut and "may be secret" in textOut
      # A new configuration that no start has taken: its value is not the one
      # that the Runtime accepted last. The file that was held before has that one.
      let before = root / "before.cbor"
      copyFile(s.dir / DaemonConfigName, before)
      discard resultOf(
        "daemon", "config", "module-config", "tuner-1", "--unset", "volume", "--set",
        "volume=7",
      )
      let twoFiles =
        resultOf("state", "show", "tuner-1", "--config", "@" & before)["instances"][0]
      let last = twoFiles["configuration"]["last_provisioned"]
      check twoFiles["provided"]["status"].getStr == "accepted"
      check twoFiles["provided"]["value_root"] != last
      check twoFiles["in_file"]["status"].getStr == "accepted"
      check twoFiles["in_file"]["value_root"] == last
      check twoFiles["configuration"] == conf
      # A value that a start refuses, in the session's configuration as after such a
      # start, or in the file: an answer for its instance, and the others stand.
      let good = readFile(s.dir / DaemonConfigName)
      var (refusedDc, _) = readDaemonConfig(s).expect("read the stopped session's dc")
      for m in refusedDc.modules.get.mitems:
        if m.instance == "tuner-1":
          m.provisioned_configuration = Opt.some(@[0x01'u8])
      let refusedBytes = refusedDc.encode.expect("encode the refused dc")
      let refusedFile = root / "refused.cbor"
      writeAtomic(root, "refused.cbor", refusedBytes).expect("write the refused file")
      let refusedIn = resultOf("state", "show", "--config", "@" & refusedFile)
      writeAtomic(s.dir, DaemonConfigName, refusedBytes).expect("write the refused dc")
      let refusedHeld = resultOf("state", "show", "--config", "@" & before)
      writeFile(s.dir / DaemonConfigName, good)
      for (answer, refused, fine) in [
        (refusedIn, "in_file", "provided"), (refusedHeld, "provided", "in_file")
      ]:
        check answer["instances"].len == ids.len
        for x in answer["instances"]:
          if x["instance"].getStr == "tuner-1":
            check x[refused]["status"].getStr == "refused"
            check x[refused]["value_root"].kind == JNull
            check "instance tuner-1" in x[refused]["refusal"].getStr
            check x[fine]["status"].getStr == "accepted"
            check x["configuration"]["last_provisioned"] == last
          elif x[refused].kind != JNull:
            check x[refused]["refusal"].kind == JNull
      let (fileRc, fileOut) =
        show("state", "show", "--config", "@" & root / "no-such.cbor")
      check fileRc != 0 and "no-such.cbor" in fileOut
      let (noneRc, noneOut) = show("state", "show", "nobody")
      check noneRc == 1 and "\"code\":\"INVALID_PARAMS\"" in noneOut
      check "no instance nobody" in noneOut

  # ---------------------------------------------------------------------------
  # Suite 3: Online Package Trust Withdrawal (RDC-F3 / NC-P2-4)
  # ---------------------------------------------------------------------------
  when defined(posix):
    suite "live_admin.e2e.pkg_trust: Online package trust withdrawal (RDC-F3 / NC-P2-4)":
      test "NC-P2-4: auto-online trust anchor remove revokes running signer-gated authority and blocks handoff, while trust development stays offline-only":
        let root = makeShortBase(
          "la-e2",
          deepest = "/s/run/ep/12345678/logos_logos_package_manager.sock",
          perCase = true,
        )
        defer:
          try:
            removeDir(root)
          except CatchableError:
            discard
        let pmLib = pmLibrary()
        let fakeLib = buildKitLibrary("fetch_fake_impl.nim", "lafetchfake")
        let fakeRoot = @(
          acceptContractSet(
            readFile(fixtureDir / "fetch_fake_module.cddl"),
            [readFile(sdkContractDir / "lcn_storage_fetch.cddl")],
          )
          .expect("fake contract").primary.root
        )

        let (sk1, pk1) = testKey(71)
        let watchLgx = buildModuleLgx(
          "logos.watch",
          "1.0.0",
          "meter_module",
          "meter",
          fileBytes(meterLib),
          meterRoot,
          "pub-1",
          sk1,
        )
        let catV1 = catalogBytes(
          [entryOf("logos.watch", "1.0.0", locator = "fetch-fake/state/watch-1.0.0")]
        )
        let catV2 = catalogBytes(
          [entryOf("logos.watch", "1.0.0", locator = "fetch-fake/state/watch-1.0.0")],
          sequence = 2'u64,
        )
        let catV1Digest = @(blake3(catV1))

        let s = Session(dir: root / "s")
        var dc = defaultDaemonConfig("assigned-by-init")
        dc.runtime.module_host = Opt.some(hostExe)
        dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
        dc.runtime.stop_deadline_ms = Opt.some(uint32(10_000 * Slow))
        dc.runtime.shutdown_grace_ms = Opt.some(uint32(10_000 * Slow))
        dc.withTestBounds()
        dc.modules = Opt.some(
          @[
            hostedEntry(
              "fetch-1",
              "fetch_fake_module",
              fakeLib,
              fakeRoot,
              "fetch-1",
              implements = @[@LcnStorageFetchRoot],
            ),
            hostedEntry(
              "shapes-sibling", "shapes_module", shapesLib, shapesRoot, "shapes-sibling"
            ),
          ]
        )
        var orch = dc.orchestration.get(LcnDcOrchestration())
        orch.start = Opt.some(@["fetch-1", "shapes-sibling"])
        dc.orchestration = Opt.some(orch)
        dc.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
        dc.package_manager = Opt.some(
          LcnDcPackageManager(
            state: "pm",
            artifact: Opt.some(
              LcnAppArtifact(
                id: PmArtifactId, local_path: pmLib, hash: digestOfFile(pmLib)
              )
            ),
            storage:
              @[daemon_config_types.LcnPmBinding(binding: "main", instance: "fetch-1")],
            catalog: daemon_config_types.LcnPmCatalogRef(
              storage: "main",
              `object`: bytesOf("fetch-fake/state/catalog-v1"),
              digest: catV1Digest,
            ),
            allow_runtime_pins: Opt.some(true),
          )
        )
        # Signer-gated operator rule: lcn_call may call meter_module ONLY when
        # the provider's verified package signer is pk1!
        var callActs = @[
          LcnApAction(kind: LcnApActionKind.Call),
          LcnApAction(kind: LcnApActionKind.Establish_route),
          LcnApAction(kind: LcnApActionKind.Renew_route),
        ]
        sortSet(callActs)
        let signerRule = LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_allow,
          arm_lcn_Ap_allow: LcnApAllow(
            subject: LcnApSubject(instances: Opt.some(@[CliInstance])),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_provider_access,
                arm_lcn_Ap_provider_access: LcnApProviderAccess(
                  contract: LcnApProviderAccessContractChoice(
                    kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                    arm_logos_Schema_commitment:
                      SchemaCommitment(schema_root: meterRoot),
                  ),
                  actions: @[LcnApAction(kind: LcnApActionKind.Discover)],
                ),
              ),
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_provider_access,
                arm_lcn_Ap_provider_access: LcnApProviderAccess(
                  contract: LcnApProviderAccessContractChoice(
                    kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                    arm_logos_Schema_commitment:
                      SchemaCommitment(schema_root: meterRoot),
                  ),
                  actions: callActs,
                  providers: Opt.some(LcnApSelector(signers: Opt.some(@[@(pk1)]))),
                ),
              ),
            ],
          ),
        )
        var rules = @[
          callerRule(fakeRoot),
          callerRule(@LcnStorageFetchRoot, discoverOnly = true),
          signerRule,
        ]
        sortSet(rules)
        dc.policy.arm_Capability_authority.rules = rules

        must initSession(s, InitOptions(config: Opt.some(dc), exe: dExe)).isOk

        let fetchDir = s.modulesDir / "fetch-1"
        let fetchObjDir = fetchDir / "objects"
        for d in [s.stateDir, s.modulesDir, fetchDir, fetchObjDir]:
          ensurePrivateDir(d).expect("fetch dirs")
        writeFile(fetchObjDir / "catalog-v1", catV1)
        writeFile(fetchObjDir / "catalog-v2", catV2)
        writeFile(fetchObjDir / "watch-1.0.0", watchLgx)

        let a1 = LcnTrustAnchor(
          kid: bytesOf("pub-1"), public_key: @(pk1), packages: @["logos.watch"]
        )
        var trustV2 = floorTrust().withAnchor(a1).expect("anchor 1")
        trustV2.revision = 2'u64
        let st2 = writeTrustFile(s, trustV2).expect("writeTrustFile")
        writeMark(s, st2).expect("writeMark")

        let faults = root / "faults"
        putEnv("LCN_LIVE_TEST_FAULTS", faults)
        defer:
          delEnv("LCN_LIVE_TEST_FAULTS")
        let dChild = spawnChild(dExe, ["--session-dir", s.dir], root, "logosd-la-e2")
        defer:
          if dChild.alive:
            discard runCtl(s.dir, ["daemon", "stop", "--wait"], root)
            if waitExit(dChild, StopMs) < 0:
              killChild(dChild)

        must waitDaemonUp(s.dir, root, dChild)
        must runCtl(s.dir, ["module", "wait", "logos_package_manager"], root).code == 0
        must runCtl(
          s.dir,
          ["module", "wait", "shapes_module", "--instance", "shapes-sibling"],
          root,
        ).code == 0

        must runCtl(
          s.dir,
          [
            "call", "fetch_fake_module", "set_readiness", "--request",
            """{"readiness": "ready", "held": []}""",
          ],
          root,
        ).code == 0

        let (insRc, insOut, insErr) =
          runCtl(s.dir, ["package", "install", "logos.watch", "1.0.0"], root)
        checkpoint insOut & insErr
        must insRc == 0

        let (crRc, crOut, crErr) = runCtl(
          s.dir,
          ["module", "create", "meter_module", "--package", "logos.watch@1.0.0"],
          root,
        )
        checkpoint crOut & crErr
        must crRc == 0
        let watchInst = parseJson(crOut)["result"]["instance"].getStr
        must watchInst.len > 0

        # Revoke auto-grant so access depends SOLELY on the signer-gated operator rule!
        must runCtl(s.dir, ["revoke-auto-grants", "--instance", watchInst], root).code ==
          0
        must runCtl(
          s.dir, ["module", "start", "meter_module", "--instance", watchInst], root
        ).code == 0
        must runCtl(
          s.dir, ["module", "wait", "meter_module", "--instance", watchInst], root
        ).code == 0

        # Signer-gated call SUCCEEDS while pub-1 is trusted!
        let (okCallRc, okCallOut, okCallErr) = runCtl(
          s.dir,
          ["call", "meter_module", "read", "channel=3", "--instance", watchInst],
          root,
        )
        checkpoint okCallOut & okCallErr
        must okCallRc == 0
        check parseJson(okCallOut)["result"]["reading"]["value"].getInt == 30

        # `logosctl trust development on` stays STRICTLY REJECTED online!
        let (devRc, devOut, devErr) =
          runCtl(s.dir, ["trust", "development", "on"], root)
        checkpoint devOut & devErr
        check devRc != 0
        let devCombined = (devOut & devErr).toLowerAscii
        check "session-locked" in devCombined or "lock" in devCombined or
          "holds" in devCombined or "held" in devCombined or "running" in devCombined

        # [G1374; SPEC PM §4.1 l.407-410] A withdrawal goes file, mark,
        # Runtime, Package Manager, and never back: after a failure at any step
        # package_manager stays stopped, the answer says what is in force, and
        # the same command again goes on from there.
        proc call(): int =
          runCtl(
            s.dir,
            ["call", "meter_module", "read", "channel=3", "--instance", watchInst],
            root,
          ).code

        proc withdraw(fault: string): (int, string) =
          writeFile(faults, fault & "\n")
          let (rc, o, e) =
            runCtl(s.dir, ["trust", "anchor", "remove", "--kid", "pub-1"], root)
          removeFile(faults)
          (rc, o & e)

        proc fileRevision(): uint64 =
          readTrust(s).expect("trust.cbor").file.revision

        block:
          let (rc, said) = withdraw("trust-write")
          checkpoint said
          check rc != 0 and "nothing was changed" in said
          check fileRevision() == 2 and call() == 0
          check waitState(s.dir, PmInstance, "ready", root)
        for (fault, stillTrusted) in [
          ("trust-mark", true), ("trust-runtime", true), ("trust-swap", false)
        ]:
          let (rc, said) = withdraw(fault)
          checkpoint fault & ": " & said
          check rc != 0
          check "revision 3" in said and "left stopped" in said
          check ("the Runtime still has revision 2" in said) == stillTrusted
          check fileRevision() == 3
          check (call() == 0) == stillTrusted
          let (stRc, stOut, stErr) =
            runCtl(s.dir, ["module", "start", "logos_package_manager"], root)
          checkpoint stOut & stErr
          check stRc != 0 and "revision 3" in stOut & stErr
          check waitState(s.dir, PmInstance, "unloaded", root)

        # NC-P2-4: Auto-online `logosctl trust anchor remove --kid pub-1`!
        let (rmRc, rmOut, rmErr) =
          runCtl(s.dir, ["trust", "anchor", "remove", "--kid", "pub-1"], root)
        checkpoint rmOut & rmErr
        must rmRc == 0
        check parseJson(rmOut)["result"]["revision"].getInt == 3

        # 1) Running signer-gated module IMMEDIATELY loses signer-gated authority!
        let (revokedCallRc, _, _) = runCtl(
          s.dir,
          ["call", "meter_module", "read", "channel=3", "--instance", watchInst],
          root,
        )
        check revokedCallRc != 0

        # 2) Fresh `package handoff` FAILS with signature-verification-failed!
        let (hoRc, hoOut, hoErr) = runCtl(
          s.dir, ["package", "handoff", "logos.watch", "1.0.0", "meter_module"], root
        )
        checkpoint hoOut & hoErr
        check hoRc != 0
        check "signature-verification-failed" in (hoOut & hoErr)

        # 3) `logosctl catalog reload --file PATH` sugar works live!
        let catV2Path = fetchObjDir / "catalog-v2"
        proc reloadCatalog(): (int, string) =
          let (rc, o, e) = runCtl(
            s.dir,
            [
              "catalog", "reload", "--file", catV2Path, "--storage", "main", "--object",
              "fetch-fake/state/catalog-v2",
            ],
            root,
          )
          checkpoint o & e
          (rc, o & e)

        proc otherChange(): (int, string) =
          let (rc, o, e) =
            runCtl(s.dir, ["orchestration", "set-restart", "disabled"], root)
          checkpoint o & e
          (rc, o & e)

        # [G1375] The new pin is refused and daemon-config.cbor cannot be put
        # back either: no later live change builds on the file, until it holds the
        # earlier configuration again.
        let configPath = s.dir / DaemonConfigName
        let before = readFile(configPath)
        writeFile(faults, "catalog-swap\nconfig-restore\n")
        let (badRc, bad) = reloadCatalog()
        removeFile(faults)
        check badRc != 0 and "daemon-config.cbor could not be put back" in bad
        let refusedBytes = readFile(configPath)
        proc holds(bytes: string): bool =
          readFile(configPath) == bytes

        check not holds(before)
        for (rc, said) in [otherChange(), reloadCatalog()]:
          check rc != 0 and "conflict" in said
        check holds(refusedBytes)
        writeFile(configPath, before)

        # The same pin once more is taken, and nothing is in conflict after it.
        must reloadCatalog()[0] == 0
        check holds(refusedBytes)
        check otherChange()[0] == 0

  # ---------------------------------------------------------------------------
  # Suite 4: Two-daemon live remote admin (RDC-D1, RDC-F2, RDC-F5, NC-P2-5, NC-P2-6)
  # ---------------------------------------------------------------------------
  when defined(posix):
    suite "live_admin.e2e.remote: Listeners/Exports persist (RDC-D1/F2), Live Nodes/Facades/OpenAdmission, Auto-online Revoke (NC-P2-5/6)":
      test "RDC-D1, RDC-F2 (NC-P2-6), RDC-F5 live remote nodes/facades/open-admission, and NC-P2-5 auto-online remote trust enroll revoke":
        let root = makeShortBase(
          "la-e3",
          deepest = "/b/run/ep/12345678/logos_logos_package_manager.sock",
          perCase = true,
        )
        defer:
          try:
            removeDir(root)
          except CatchableError:
            discard
        let rExe = remoteProgram()
        let portB = freePort()
        let addrB = "127.0.0.1:" & $portB

        let sA = Session(dir: root / "a")
        let sB = Session(dir: root / "b")

        # Initialize B (provider daemon with meter-1 and remote enabled; listener initially disabled)
        var dcB = defaultDaemonConfig("assigned-by-init")
        dcB.runtime.module_host = Opt.some(hostExe)
        dcB.runtime.module_host_env = Opt.some(@SanitizerEnv)
        dcB.runtime.remote_program = Opt.some(rExe)
        dcB.runtime.stop_deadline_ms = Opt.some(uint32(10_000 * Slow))
        dcB.runtime.shutdown_grace_ms = Opt.some(uint32(10_000 * Slow))
        dcB.withTestBounds()
        dcB.modules = Opt.some(
          @[hostedEntry("meter-1", "meter_module", meterLib, meterRoot, "meter-1")]
        )
        # What a live enrollment, and turning Open Admission on again, need
        # [G1369, G1372].
        let provisionRule = ctlRule(
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_remote_trust,
            arm_lcn_Ap_remote_trust: LcnApRemoteTrust(
              actions: @[
                LcnApRemoteTrustActionsLIChoice(
                  kind: LcnApRemoteTrustActionsLIChoiceKind.Provision
                )
              ]
            ),
          )
        )
        let openRule = LcnApRule
          .decode(
            buildPolicyRuleCbor(
              kind = "allow",
              subject = SelectorSpec(instances: @[CtlInstance]),
              scopeSpec = ScopeBuildSpec(
                scopeKind: "runtime-control", methods: @["set_remote_listener"]
              ),
            )
              .expect("the listener rule")
          )
          .expect("a rule")
        var rulesB = @[provisionRule, openRule]
        sortSet(rulesB)
        dcB.policy.arm_Capability_authority.rules = rulesB
        var orchB = dcB.orchestration.get(LcnDcOrchestration())
        orchB.start = Opt.some(@["meter-1"])
        dcB.orchestration = Opt.some(orchB)
        dcB.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
        dcB.remote = Opt.some(
          LcnDcRemote(
            enabled: true,
            listeners: Opt.some(
              @[
                LcnRcRemoteListenerRecord(
                  address: dcTlsAddr(portB),
                  enabled: false,
                  runtime_control_enabled: false,
                )
              ]
            ),
          )
        )
        must initSession(sB, InitOptions(config: Opt.some(dcB), exe: dExe)).isOk
        let (credBRc, credBOut, credBErr) =
          runCtl(sB.dir, ["remote", "credential", "new"], root)
        checkpoint credBOut & credBErr
        must credBRc == 0
        let peerB = parseJson(credBOut)["result"]["peer_file"].getStr
        must runCtl(sB.dir, ["remote", "trust", "init"], root).code == 0

        # Initialize A (consumer daemon with remote enabled, ZERO initial remote.nodes!)
        var dcA = defaultDaemonConfig("assigned-by-init")
        dcA.runtime.module_host = Opt.some(hostExe)
        dcA.runtime.module_host_env = Opt.some(@SanitizerEnv)
        dcA.runtime.remote_program = Opt.some(rExe)
        dcA.runtime.stop_deadline_ms = Opt.some(uint32(10_000 * Slow))
        dcA.runtime.shutdown_grace_ms = Opt.some(uint32(10_000 * Slow))
        dcA.withTestBounds()
        dcA.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
        dcA.remote = Opt.some(LcnDcRemote(enabled: true))
        dcA.policy.arm_Capability_authority.rules = @[provisionRule]
        must initSession(sA, InitOptions(config: Opt.some(dcA), exe: dExe)).isOk
        let (credARc, credAOut, credAErr) =
          runCtl(sA.dir, ["remote", "credential", "new"], root)
        checkpoint credAOut & credAErr
        must credARc == 0
        let peerA = parseJson(credAOut)["result"]["peer_file"].getStr
        must runCtl(sA.dir, ["remote", "trust", "init"], root).code == 0

        let (idA, _) = readDaemonConfig(sA).expect("dcA")
        let (idB, _) = readDaemonConfig(sB).expect("dcB")
        let rtIdA = idA.runtime.runtime_instance_id
        let rtIdB = idB.runtime.runtime_instance_id

        # Start B (first boot)
        var dB = spawnChild(dExe, ["--session-dir", sB.dir], root, "logosd-la-b1")
        defer:
          if dB.alive:
            discard runCtl(sB.dir, ["daemon", "stop", "--wait"], root)
            if waitExit(dB, StopMs) < 0:
              killChild(dB)
        must waitDaemonUp(sB.dir, root, dB)
        must runCtl(
          sB.dir, ["module", "wait", "meter_module", "--instance", "meter-1"], root
        ).code == 0

        # Look up meter-1's provider id on B
        let (mlsRc, mlsOut, _) = runCtl(sB.dir, ["module", "ls"], root)
        must mlsRc == 0
        var meterProvId = ""
        for m in parseJson(mlsOut)["result"]["modules"]:
          if m{"instance"}.getStr == "meter-1":
            meterProvId = m{"provider", "provider"}.getStr
        must meterProvId.len > 0

        # 1. RDC-D1 + RDC-F2 (NC-P2-6):
        must runCtl(sB.dir, ["remote", "listener", "ls"], root).code == 0
        must runCtl(sB.dir, ["remote", "export", "ls"], root).code == 0

        # Enable listener & export WITH --persist
        let (peRc, peOut, peErr) = runCtl(
          sB.dir,
          [
            "remote", "listener", "enable", "--address", addrB, "--rc-enabled",
            "--persist",
          ],
          root,
        )
        checkpoint peOut & peErr
        must peRc == 0

        let (exRc, exOut, exErr) = runCtl(
          sB.dir,
          [
            "remote", "export", "enable", "--listener", addrB, "--provider",
            meterProvId, "--persist",
          ],
          root,
        )
        checkpoint exOut & exErr
        must exRc == 0

        # Emergency non-`--persist` disable! Because --persist synced ExposureSink.digests,
        # this disable records the NEW config digest in state/remote-exposure.cbor!
        let (disRc, disOut, disErr) =
          runCtl(sB.dir, ["remote", "listener", "disable", "--address", addrB], root)
        checkpoint disOut & disErr
        must disRc == 0

        # Restart B and verify listener STAYS DISABLED across restart (RDC-F2 / NC-P2-6)!
        must runCtl(sB.dir, ["daemon", "stop", "--wait"], root).code == 0
        must waitExit(dB, StopMs) >= 0

        dB = spawnChild(dExe, ["--session-dir", sB.dir], root, "logosd-la-b2")
        must waitDaemonUp(sB.dir, root, dB)
        must runCtl(
          sB.dir, ["module", "wait", "meter_module", "--instance", "meter-1"], root
        ).code == 0

        let (lsAfterRc, lsAfterOut, _) =
          runCtl(sB.dir, ["remote", "listener", "ls"], root)
        must lsAfterRc == 0
        let listenersAfter = parseJson(lsAfterOut)["result"]["listeners"]
        must listenersAfter.len == 1
        check listenersAfter[0]["enabled"].getBool == false

        # Re-enable listener on B (live!)
        must runCtl(
          sB.dir,
          ["remote", "listener", "enable", "--address", addrB, "--rc-enabled"],
          root,
        ).code == 0

        # Re-lookup meter-1's provider id after B's restart and ensure export is enabled!
        let (mls2Rc, mls2Out, _) = runCtl(sB.dir, ["module", "ls"], root)
        must mls2Rc == 0
        var meterProvId2 = ""
        for m in parseJson(mls2Out)["result"]["modules"]:
          if m{"instance"}.getStr == "meter-1":
            meterProvId2 = m{"provider", "provider"}.getStr
        must meterProvId2.len > 0
        must runCtl(
          sB.dir,
          [
            "remote", "export", "enable", "--listener", addrB, "--provider",
            meterProvId2,
          ],
          root,
        ).code == 0

        # 2. Live Open Admission toggle on B
        let (oa0Rc, oa0Out, _) =
          runCtl(sB.dir, ["remote", "open-admission", "status"], root)
        must oa0Rc == 0
        check parseJson(oa0Out)["result"]["enabled"].getBool == true
        must runCtl(sB.dir, ["remote", "open-admission", "off"], root).code == 0
        let (oa1Rc, oa1Out, _) =
          runCtl(sB.dir, ["remote", "open-admission", "status"], root)
        must oa1Rc == 0
        check parseJson(oa1Out)["result"]["enabled"].getBool == false
        must runCtl(sB.dir, ["remote", "open-admission", "on"], root).code == 0
        let (oa2Rc, oa2Out, _) =
          runCtl(sB.dir, ["remote", "open-admission", "status"], root)
        must oa2Rc == 0
        check parseJson(oa2Out)["result"]["enabled"].getBool == true
        must runCtl(sB.dir, ["remote", "open-admission", "off"], root).code == 0

        # 3. Start A (with zero initial remote.nodes and empty remote trust!)
        let dA = spawnChild(dExe, ["--session-dir", sA.dir], root, "logosd-la-a")
        defer:
          if dA.alive:
            discard runCtl(sA.dir, ["daemon", "stop", "--wait"], root)
            if waitExit(dA, StopMs) < 0:
              killChild(dA)
        must waitDaemonUp(sA.dir, root, dA)

        # Warm up lcn_call BEFORE adding remote node `b` so we prove live push
        # to a running `lcn_call` instance without restarting lcn_call or logosd!
        must runCtl(
          sA.dir, ["module", "start", CliModule, "--instance", CliInstance], root
        ).code == 0
        must runCtl(
          sA.dir, ["module", "wait", CliModule, "--instance", CliInstance], root
        ).code == 0

        # 4. Auto-online remote trust enrollment on BOTH A and B + live remote node add on A!
        let (impBRc, impBOut, impBErr) =
          runCtl(sB.dir, ["remote", "trust", "import", "@" & peerA], root)
        checkpoint impBOut & impBErr
        must impBRc == 0
        check parseJson(impBOut)["result"]["online"].getBool == true

        let (impARc, impAOut, impAErr) = runCtl(
          sA.dir,
          ["remote", "trust", "import", "@" & peerB, "--node", "b", "--address", addrB],
          root,
        )
        checkpoint impAOut & impAErr
        must impARc == 0
        check parseJson(impAOut)["result"]["online"].getBool == true

        # Add live remote-use and provider-access policy rules on A and B!
        let meterFile = root / "meter.cddl"
        writeFile(meterFile, mirror("IFC/3.9.1.module.cddl"))
        must runCtl(
          sA.dir,
          [
            "policy", "add-rule", "--kind", "allow", "--subject-instance", CliInstance,
            "--scope", "remote-use", "--remote-runtime", rtIdB, "--address", addrB,
          ],
          root,
        ).code == 0
        must runCtl(
          sA.dir,
          [
            "policy",
            "add-rule",
            "--kind",
            "allow",
            "--subject-instance",
            CliInstance,
            "--scope",
            "provider-access",
            "--contract",
            "@" & meterFile,
            "--action",
            "discover,establish-route,renew-route,call",
          ],
          root,
        ).code == 0
        must runCtl(
          sB.dir,
          [
            "policy", "add-rule", "--kind", "allow", "--subject-runtime", rtIdA,
            "--subject-instance", CliInstance, "--scope", "runtime-control", "--method",
            "list_modules,describe_provider,establish_route,renew_route,close_route",
          ],
          root,
        ).code == 0
        must runCtl(
          sB.dir,
          [
            "policy",
            "add-rule",
            "--kind",
            "allow",
            "--subject-runtime",
            rtIdA,
            "--subject-instance",
            CliInstance,
            "--scope",
            "provider-access",
            "--contract",
            "@" & meterFile,
            "--action",
            "discover,establish-route,renew-route,call",
            "--provider-instance",
            "meter-1",
          ],
          root,
        ).code == 0

        # Live facade CRUD on A
        must runCtl(sA.dir, ["remote", "facade", "ls"], root).code == 0
        let (faRc, faOut, faErr) = runCtl(
          sA.dir,
          [
            "remote",
            "facade",
            "add",
            "facade-meter",
            "--module",
            "meter_module",
            "--contract",
            "@" & meterFile,
            "--runtime",
            rtIdB,
            "--address",
            addrB,
            "--remote-provider",
            meterProvId2,
          ],
          root,
        )
        checkpoint faOut & faErr
        must faRc == 0
        must runCtl(sA.dir, ["remote", "facade", "remove", "facade-meter"], root).code ==
          0

        # Call meter_module on B from A using the LIVE-pushed remote node `b`!
        let (rcOk, outOk, errOk) = runCtl(
          sA.dir, ["call", "meter_module", "read", "channel=1", "--node", "b"], root
        )
        checkpoint outOk & errOk
        must rcOk == 0
        check parseJson(outOk)["result"]["reading"]["value"].getInt == 10

        # RDC-P2-B2: Stop lcn_call (which had already received live nodes while
        # running), wait for unloaded, then call `--node b` again so launcher
        # starts a fresh lcn_call process. Live remote.nodes MUST be re-pushed
        # on restart instead of reverting to boot-time nodes!
        let (stopCliRc, stopCliOut, stopCliErr) =
          runCtl(sA.dir, ["module", "stop", "lcn_call", "--instance", "lcn_call"], root)
        checkpoint stopCliOut & stopCliErr
        must stopCliRc == 0
        must waitState(sA.dir, "lcn_call", "unloaded", root)
        let (rcAfterRestart, outAfterRestart, errAfterRestart) = runCtl(
          sA.dir, ["call", "meter_module", "read", "channel=1", "--node", "b"], root
        )
        checkpoint outAfterRestart & errAfterRestart
        must rcAfterRestart == 0
        check parseJson(outAfterRestart)["result"]["reading"]["value"].getInt == 10

        # 5. NC-P2-5: Auto-online `logosctl remote trust enroll revoke <rtIdA>` on B!
        let (revRc, revOut, revErr) =
          runCtl(sB.dir, ["remote", "trust", "enroll", "revoke", rtIdA], root)
        checkpoint revOut & revErr
        must revRc == 0
        check parseJson(revOut)["result"]["online"].getBool == true

        # Next call from A MUST IMMEDIATELY FAIL (PQ TLS closed & CA evaluation fails!)
        let (rcFail, outFail, errFail) = runCtl(
          sA.dir, ["call", "meter_module", "read", "channel=1", "--node", "b"], root
        )
        checkpoint outFail & errFail
        check rcFail != 0

      test "[IMPL-DECISION G1461] a facade added or removed while logosd runs counts for the next package pin":
        let root = makeShortBase(
          "la-e4",
          deepest = "/s/run/ep/12345678/logos_logos_package_manager.sock",
          perCase = true,
        )
        defer:
          try:
            removeDir(root)
          except CatchableError:
            discard
        let pmLib = pmLibrary()
        let fakeLib = buildKitLibrary("fetch_fake_impl.nim", "lafetchfake")
        let fakeRoot = @(
          acceptContractSet(
            readFile(fixtureDir / "fetch_fake_module.cddl"),
            [readFile(sdkContractDir / "lcn_storage_fetch.cddl")],
          )
          .expect("fake contract").primary.root
        )
        # A catalog without the package: what a pin may name is asked before it is read.
        let catalog = catalogBytes(
          [entryOf("logos.watch", "1.0.0", locator = "fetch-fake/state/watch-1.0.0")]
        )
        let s = Session(dir: root / "s")
        var dc = defaultDaemonConfig("assigned-by-init")
        dc.runtime.module_host = Opt.some(hostExe)
        dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
        dc.runtime.remote_program = Opt.some(remoteProgram())
        dc.runtime.stop_deadline_ms = Opt.some(uint32(10_000 * Slow))
        dc.runtime.shutdown_grace_ms = Opt.some(uint32(10_000 * Slow))
        dc.withTestBounds()
        dc.modules = Opt.some(
          @[
            hostedEntry(
              "fetch-1",
              "fetch_fake_module",
              fakeLib,
              fakeRoot,
              "fetch-1",
              implements = @[@LcnStorageFetchRoot],
            )
          ]
        )
        dc.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))
        dc.remote = Opt.some(LcnDcRemote(enabled: true))
        var orch = dc.orchestration.get(LcnDcOrchestration())
        orch.start = Opt.some(@["fetch-1"])
        dc.orchestration = Opt.some(orch)
        dc.package_manager = Opt.some(
          LcnDcPackageManager(
            state: "pm",
            artifact: Opt.some(
              LcnAppArtifact(
                id: PmArtifactId, local_path: pmLib, hash: digestOfFile(pmLib)
              )
            ),
            storage:
              @[daemon_config_types.LcnPmBinding(binding: "main", instance: "fetch-1")],
            catalog: daemon_config_types.LcnPmCatalogRef(
              storage: "main",
              `object`: bytesOf("fetch-fake/state/catalog-v1"),
              digest: @(blake3(catalog)),
            ),
            allow_runtime_pins: Opt.some(true),
          )
        )
        must initSession(s, InitOptions(config: Opt.some(dc), exe: dExe)).isOk
        let objects = s.modulesDir / "fetch-1" / "objects"
        for dir in [s.stateDir, s.modulesDir, s.modulesDir / "fetch-1", objects]:
          ensurePrivateDir(dir).expect("fetch dirs")
        writeFile(objects / "catalog-v1", catalog)
        for args in [@["remote", "credential", "new"], @["remote", "trust", "init"]]:
          let (rc, o, e) = runCtl(s.dir, args, root)
          checkpoint o & e
          must rc == 0
        let d = spawnChild(dExe, ["--session-dir", s.dir], root, "logosd-la-e4")
        defer:
          if d.alive:
            discard runCtl(s.dir, ["daemon", "stop", "--wait"], root)
            if waitExit(d, StopMs) < 0:
              killChild(d)
        must waitDaemonUp(s.dir, root, d)
        must runCtl(s.dir, ["module", "wait", "logos_package_manager"], root).code == 0

        proc pinRefused(): bool =
          ## Whether a pin of `meter_module` is refused for the facade.
          let (rc, o, e) = runCtl(
            s.dir,
            ["module", "create", "meter_module", "--package", "logos.meter@1.0.0"],
            root,
          )
          checkpoint o & e
          check rc != 0
          "module meter_module is already configured in daemon-config" in o & e

        let meterFile = root / "meter.cddl"
        writeFile(meterFile, mirror("IFC/3.9.1.module.cddl"))
        check not pinRefused()
        let (addRc, addOut, addErr) = runCtl(
          s.dir,
          [
            "remote",
            "facade",
            "add",
            "facade-meter",
            "--module",
            "meter_module",
            "--contract",
            "@" & meterFile,
            "--runtime",
            "0f5e6e1c-6f0b-4b7e-9d57-3c1f0a9b2d44",
            "--address",
            "127.0.0.1:7001",
            "--remote-provider",
            "meter-there",
          ],
          root,
        )
        checkpoint addOut & addErr
        must addRc == 0
        check pinRefused()
        must runCtl(s.dir, ["remote", "facade", "remove", "facade-meter"], root).code ==
          0
        check not pinRefused()
