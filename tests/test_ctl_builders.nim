## Unit tests for Phase 3 (`logosd-nim` Track B) offline/standalone `logosctl`
## configuration builders (`logos_daemon/builders.nim` + `ctlhelpers.nim` + `RDC-F7`).
##
## Covers:
## 1. Schema & Root Introspection (`inspectSchemaRoots`, `buildConfigDecl`, `encodeConfigValue`)
## 2. Daemon Config Builder & Editor (`initDaemonConfig`, `mergeDaemonConfigs`,
##    `diffDaemonConfigs`, `editRuntimeConfig`, `addModuleToConfig`,
##    `removeModuleFromConfig`, `addGroupToConfig`, `removeGroupFromConfig`,
##    `editModuleConfig`)
## 3. Offline / Standalone Policy Builder (`policyFileInit`, `policyFileShow`,
##    `policyFileAddRule` + `RDC-F7` `--merge-into-existing`, `policyFileRemoveRule`,
##    direct `.lcnbd` `--method`/`--event` resolution in both policy & grant scopes)
## 4. Permissions Constraint Builder (`encodePermissionConstraint` across all v1/v2/v3 schemas)
## 5. Standalone Trust & Remote Trust Builders (`buildRemoteTrustRecord`,
##    `buildPackageTrustCandidate`, `buildRemoteTrustCandidate`)
## 6. Planted Negative Control verification targets (`NC-P3-1`, `NC-P3-2`, `NC-P3-3`)

import std/[os, strutils, tables, times]
when defined(posix):
  import std/posix
import unittest2
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_sdk_common/codegen/[describe, nimrt]
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/accept
import logos_core/permissions
import logos_core/transport/tls/[mldsa65, x509]
import
  ../logos_daemon/[
    builders, compose, config, ctlhelpers, daemon_config_types, remotetrust, session,
    sessioninit, trustfile,
  ]
import support/ctlfixture
when defined(windows):
  from ../logos_daemon/winutil import winProtectPath
  # `module_host` is this program in some cases: protected, as in test_daemon_facts.
  winProtectPath(getAppFilename()).expect("the suite's program protected")

proc makeTestCert(runtime: string): (seq[byte], seq[byte]) =
  let key = newMlDsa65Key().expect("newMlDsa65Key")
  defer:
    key.free()
  let now = getTime().toUnix()
  let cert = selfSignedCertificate(
      key,
      CertificateOptions(
        commonName: "logos-runtime:" & runtime,
        notBefore: now - 300,
        notAfter: now + 86400 * 30,
        keyUsage: "digitalSignature",
        extendedKeyUsage: "",
      ),
    )
    .expect("selfSignedCertificate")
  let spki = spkiDer(key).expect("spkiDer")
  (cert, spki)

suite "ctl_builders.schema: roots, config-decl, encode-config (NC-P3-1)":
  test "inspectSchemaRoots recomputes primary, implements, extends, method & event roots from .cddl and .lcnbd identically":
    let dir = makeTestFixtureDir()
    defer:
      removeDir(dir)

    let fromCddl = inspectSchemaRoots(
        dir / "primary.cddl",
        ifacePaths = @[dir / "iface.cddl"],
        extPaths = @[dir / "extends.cddl"],
      )
      .expect("inspectSchemaRoots cddl")
    let fromLcnbd =
      inspectSchemaRoots(dir / "acme_mod.lcnbd").expect("inspectSchemaRoots lcnbd")

    check fromCddl.primary.isSome
    check fromLcnbd.primary.isSome
    check fromCddl.primary.get.root == fromLcnbd.primary.get.root
    check fromCddl.implements.len == 1
    check fromLcnbd.implements.len == 1
    check fromCddl.implements[0].root == fromLcnbd.implements[0].root
    check fromCddl.extends.len == 1
    check fromLcnbd.extends.len == 1
    check fromCddl.extends[0].root == fromLcnbd.extends[0].root
    check fromLcnbd.configuration.isSome
    check fromLcnbd.configuration.get.root == "acme_mod.configuration"
    check fromLcnbd.configuration.get.liveReconfiguration

    # Filter by bare and qualified method/event names.
    let filtered = inspectSchemaRoots(
        dir / "acme_mod.lcnbd",
        filterMethods = @["acme_mod.balance", "ping"],
        filterEvents = @["block_added", "acme.iface.pinged"],
      )
      .expect("filtered roots")
    check filtered.methods.len == 2
    check filtered.events.len == 2
    check filtered.methods[0].subtree.len == 32
    check filtered.events[0].subtree.len == 32

    # Unknown method fails closed.
    check inspectSchemaRoots(
      dir / "acme_mod.lcnbd", filterMethods = @["does_not_exist"]
    ).isErr

  test "buildConfigDecl + encodeConfigValue round-trip & NC-P3-1 rejects invalid typed JSON before writing":
    let dir = makeTestFixtureDir()
    defer:
      removeDir(dir)

    let declBuilt = buildConfigDecl(
        dir / "config.cddl",
        "acme_mod.configuration",
        defaultJson = Opt.some("""{"log_level":"info","port":8080}"""),
        live = true,
      )
      .expect("buildConfigDecl")
    let declPath = dir / "config-decl.cbor"
    writeAtomicFile(declPath, declBuilt.bytes).expect("writeAtomicFile decl")
    check declBuilt.schemaRoot.len == 32
    check declBuilt.subtreeRoot.len == 32
    check declBuilt.defaultValueRoot.isSome
    check declBuilt.defaultValueRoot.get.len == 32

    # Decode and verify via generated rc_types codec.
    let decoded = LogosNSModuleConfigurationConfigurationDeclaration
      .decode(declBuilt.bytes)
      .expect("decode decl")
    check decoded.schema.root == "acme_mod.configuration"
    check decoded.schema.live_reconfiguration == Opt.some(true)
    check decoded.default_value.isSome

    # Encode via --decl + --json, then patch via --base + --patch-json + --set.
    let v1 = encodeConfigValue(
        declPath = Opt.some("@" & declPath),
        cddlPath = Opt.none(string),
        rootRule = Opt.none(string),
        basePath = Opt.none(string),
        jsonStr = Opt.some("""{"log_level":"debug","port":9000}"""),
        jsonFile = Opt.none(string),
        patchJsonStr = Opt.none(string),
        setArgs = @[],
      )
      .expect("encodeConfigValue v1")
    let cfgPath = dir / "cfg.cbor"
    writeAtomicFile(cfgPath, v1.bytes).expect("writeAtomicFile cfg")
    check v1.valueRoot.len == 32

    let v2 = encodeConfigValue(
        declPath = Opt.none(string),
        cddlPath = Opt.some(dir / "config.cddl"),
        rootRule = Opt.some("acme_mod.configuration"),
        basePath = Opt.some("@" & cfgPath),
        jsonStr = Opt.none(string),
        jsonFile = Opt.none(string),
        patchJsonStr = Opt.some("""{"files":{"import_roots":["/tmp/in"]}}"""),
        setArgs = @["log_level=warn"],
      )
      .expect("encodeConfigValue patch+set")
    let v2Dec = decodeCbor(v2.bytes).expect("decode v2")
    check v2Dec.lookup("log_level").get.text == "warn"
    check v2Dec.lookup("port").get.getUint64.get == 9000'u64
    check v2Dec.lookup("files").get.lookup("import_roots").get.items[0].text == "/tmp/in"

    # NC-P3-1: Wrong type, unknown key, and missing required field MUST fail closed!
    let wrongType = encodeConfigValue(
      Opt.some(declPath),
      Opt.none(string),
      Opt.none(string),
      Opt.none(string),
      Opt.some("""{"log_level":"info","port":"not-a-number"}"""),
      Opt.none(string),
      Opt.none(string),
      @[],
    )
    check wrongType.isErr

    let unknownKey = encodeConfigValue(
      Opt.some(declPath),
      Opt.none(string),
      Opt.none(string),
      Opt.none(string),
      Opt.some("""{"log_level":"info","port":8080,"bogus_key":123}"""),
      Opt.none(string),
      Opt.none(string),
      @[],
    )
    check unknownKey.isErr

    let missingReq = encodeConfigValue(
      Opt.some(declPath),
      Opt.none(string),
      Opt.none(string),
      Opt.none(string),
      Opt.some("""{"log_level":"info"}"""),
      Opt.none(string),
      Opt.none(string),
      @[],
    )
    check missingReq.isErr

    # Invalid default JSON in config-decl also fails closed.
    check buildConfigDecl(
      dir / "config.cddl",
      "acme_mod.configuration",
      defaultJson = Opt.some("""{"log_level":"invalid-level","port":80}"""),
    ).isErr

suite "ctl_builders.daemon_config: init, set-runtime, add-module, merge, diff, module-config, groups (RDC-F7, NC-P3-1, NC-P3-2)":
  test "full builder workflow + RDC-F7 --implements/--extends + merge parity + module-config validation":
    let dir = makeTestFixtureDir()
    defer:
      removeDir(dir)

    let declBuilt = buildConfigDecl(
        dir / "config.cddl", "acme_mod.configuration", live = true
      )
      .expect("buildConfigDecl")
    let declPath = dir / "config-decl.cbor"
    writeAtomicFile(declPath, declBuilt.bytes).expect("write decl")

    # 1. Init base and overlay configs.
    let (base0, base0Bytes) = initDaemonConfig(
        policySource = "basecamp-test",
        permissionsProfile = Opt.some("v3"),
        startupDeadlineMs = Opt.some(60_000'u32),
      )
      .expect("init base")
    check validateDaemonConfigStandalone(base0Bytes).isOk

    let (overlay0, _) =
      initDaemonConfig(policySource = "node-test").expect("init overlay")

    # 2. Edit runtime: add host_program (using this test binary as an existing executable).
    let selfExe = getAppFilename()
    let hp = parseHostProgramSpec("plain=" & selfExe & ":HOME,TMPDIR").expect(
        "parseHostProgramSpec"
      )
    check hp.name == "plain"
    check hp.path == selfExe
    check hp.env == Opt.some(@["HOME", "TMPDIR"])

    let (base1, base1Bytes) = editRuntimeConfig(
        base0,
        RuntimeEditSpec(
          moduleHost: Opt.some(selfExe),
          addHostPrograms: @[hp],
          startupDeadlineMs: Opt.some(120_000'u32),
        ),
      )
      .expect("editRuntimeConfig base")
    check validateDaemonConfigStandalone(base1Bytes).isOk

    # Refuses runtime_instance_id change on an initialized session.
    check editRuntimeConfig(
      base1,
      RuntimeEditSpec(runtimeId: Opt.some("11111111-1111-4111-8111-111111111111")),
      allowRuntimeIdChange = false,
    ).isErr

    # 3. Add two modules to overlay (`storage` and `acme` with --implements, --extends, --after, --config-decl, --config-json).
    let rootsRep = inspectSchemaRoots(dir / "acme_mod.lcnbd").expect("rootsRep")
    let extRootHex = toHex(rootsRep.extends[0].root).toLowerAscii
    let implRootHex = toHex(rootsRep.implements[0].root).toLowerAscii

    let (ov1, _) = addModuleToConfig(
        overlay0,
        ModuleAddSpec(
          instance: "storage",
          module: "storage_mod",
          libPath: dir / "libstorage_mod.so",
          contractSpec: "@" & (dir / "iface.cddl"),
          configDeclPath: Opt.some(declPath),
          configJson: Opt.some("""{"log_level":"info","port":4000}"""),
          stateAssignment: Opt.some("storage"),
          placement: "process",
          autoStart: true,
          permissions: @[
            LcnAppPermissionSetting(
              permission: HostAmbient, constraints: HostAmbientConstraints
            )
          ],
        ),
      )
      .expect("add storage to overlay")

    let (ov2, ov2Bytes) = addModuleToConfig(
        ov1,
        ModuleAddSpec(
          instance: "acme",
          module: "acme_mod",
          libPath: dir / "libacme_mod.so",
          contractSpec: "@" & (dir / "acme_mod.lcnbd"),
          implementsSpecs: @[implRootHex],
          extendsSpecs: @[extRootHex],
          configDeclPath: Opt.some(declPath),
          configJson: Opt.some("""{"log_level":"info","port":5000}"""),
          stateAssignment: Opt.some("acme"),
          placement: "process",
          autoStart: true,
          afterInstances: @["storage"],
          permissions: @[
            LcnAppPermissionSetting(
              permission: HostAmbient, constraints: HostAmbientConstraints
            )
          ],
        ),
      )
      .expect("add acme to overlay")
    check validateDaemonConfigStandalone(ov2Bytes).isOk

    # Verify in-process BLAKE3 digest & implements/extends on `acme`.
    let acmeMod = ov2.modules.get[1]
    check acmeMod.implementation.arm_Process_hosted_dynamic.artifact.hash ==
      @(
        blake3(
          readFile(dir / "libacme_mod.so").toOpenArrayByte(
            0, readFile(dir / "libacme_mod.so").high
          )
        )
      )
    check acmeMod.implements.isSome and acmeMod.implements.get.len == 1
    check acmeMod.implements.get[0].schema_root == rootsRep.implements[0].root
    check acmeMod.extends.isSome and acmeMod.extends.get.len == 1
    check acmeMod.extends.get[0].schema_root == rootsRep.extends[0].root

    # Add inter-module policy rule AND an excluded lcn_call rule to overlay.
    let ovPath = dir / "overlay.cbor"
    writeAtomicFile(ovPath, ov2Bytes).expect("write overlay")
    let acmeContract =
      resolveContractSpec("@" & (dir / "acme_mod.lcnbd")).expect("resolve acme")
    let ifaceContract =
      resolveContractSpec("@" & (dir / "iface.cddl")).expect("resolve iface")
    let interRule = buildPolicyRuleCbor(
        kind = "allow",
        subject = SelectorSpec(instances: @["acme"]),
        scopeSpec = ScopeBuildSpec(
          scopeKind: "provider-access",
          contract: Opt.some(ifaceContract),
          actions: @["discover", "establish-route", "call"],
          providers: SelectorSpec(instances: @["storage"]),
        ),
      )
      .expect("interRule")
    discard policyFileAddRule(ovPath, interRule).expect("add interRule")

    let lcnCallAllow = buildPolicyRuleCbor(
        kind = "allow",
        subject = SelectorSpec(instances: @["lcn_call"]),
        scopeSpec = ScopeBuildSpec(
          scopeKind: "provider-access",
          contract: Opt.some(acmeContract),
          actions: @["call"],
          providers: SelectorSpec(instances: @["acme"]),
          methods: @["acme_mod.balance"],
        ),
      )
      .expect("lcnCallAllow")
    discard policyFileAddRule(ovPath, lcnCallAllow).expect("add lcnCallAllow")

    let ovReloaded =
      decodeDaemonConfig(readBytesFile(ovPath).expect("read ov")).expect("dec ov")

    # The operator's own rule for lcn_call, which the merge widens [G1391].
    let basePath = dir / "base.cbor"
    writeAtomicFile(basePath, base1Bytes).expect("write base")
    let issuer = buildPolicyRuleCbor(
        kind = "issue",
        subject = SelectorSpec(instances: @["lcn_call"]),
        scopeSpec = ScopeBuildSpec(
          scopeKind: "provider-access",
          contract: Opt.some(ifaceContract),
          actions: @["call"],
          providers: SelectorSpec(instances: @["shell"]),
        ),
      )
      .expect("issuer")
    discard policyFileAddRule(basePath, issuer).expect("add issuer")
    let withIssuer =
      decodeDaemonConfig(readBytesFile(basePath).expect("read base")).expect("dec base")

    # 4. Merge overlay into base with --modules, --host-program, --exclude-policy-subjects, --widen-issuer!
    let (merged, mergedBytes, _) = mergeDaemonConfigs(
        withIssuer,
        ovReloaded,
        MergeConfigSpec(
          modules: @["storage", "acme"],
          hostPrograms: @["plain"],
          moduleHost: Opt.some(selfExe),
          startupDeadlineMs: Opt.some(300_000'u32),
          excludePolicySubjects: @["lcn_call", "logosctl"],
          widenIssuer: Opt.some("lcn_call"),
        ),
      )
      .expect("mergeDaemonConfigs")
    check validateDaemonConfigStandalone(mergedBytes).isOk
    check merged.runtime.startup_deadline_ms == Opt.some(300_000'u32)
    check merged.modules.get.len == 2
    check merged.ordering.isSome and merged.ordering.get.len == 1
    check merged.host_program_assignments.isSome and
      merged.host_program_assignments.get.len == 2
    check merged.orchestration.get.start.get == @["storage", "acme"]

    # Verify excluded lcn_call allow rule was NOT copied, inter-module rule WAS copied,
    # and lcn_call's issue rule was widened with storage + acme primary + acme extends!
    var hasAcmeAllow = false
    var hasLcnCallAllow = false
    var hasLcnCallIssue = false
    var issueScopeCount = 0
    for r in merged.policy.arm_Capability_authority.rules:
      case r.kind
      of LcnApRuleKind.lcn_Ap_allow:
        if r.arm_lcn_Ap_allow.subject.instances == Opt.some(@["acme"]):
          hasAcmeAllow = true
        if r.arm_lcn_Ap_allow.subject.instances == Opt.some(@["lcn_call"]):
          hasLcnCallAllow = true
      of LcnApRuleKind.lcn_Ap_issue:
        if r.arm_lcn_Ap_issue.subject.instances == Opt.some(@["lcn_call"]):
          hasLcnCallIssue = true
          issueScopeCount = r.arm_lcn_Ap_issue.scopes.len
      else:
        discard
    check hasAcmeAllow
    check not hasLcnCallAllow
    check hasLcnCallIssue
    check issueScopeCount >= 6

    # 5. Diff base vs merged and merged vs merged.
    let diffSame = diffDaemonConfigs(mergedBytes, mergedBytes).expect("diff same")
    check diffSame.equal
    check diffSame.entries.len == 0
    let diffChanged = diffDaemonConfigs(base1Bytes, mergedBytes).expect("diff changed")
    check not diffChanged.equal
    check diffChanged.entries.len > 0

    # 6. module-config --patch-json & NC-P3-1 rejection on bad patch!
    let (patched, patchedBytes) = editModuleConfig(
        merged,
        "storage",
        removeFlag = false,
        fileSpec = Opt.none(string),
        jsonStr = Opt.none(string),
        jsonFile = Opt.none(string),
        patchJsonStr = Opt.some(
          """{"files":{"import_roots":["/tmp/f"],"export_roots":["/tmp/f"]}}"""
        ),
        setArgs = @[],
      )
      .expect("patch storage config")
    check validateDaemonConfigStandalone(patchedBytes).isOk
    let stCfg = decodeCbor(patched.modules.get[0].provisioned_configuration.get).expect(
        "dec stCfg"
      )
    check stCfg.lookup("port").get.getUint64.get == 4000'u64
    check stCfg.lookup("files").get.lookup("import_roots").get.items[0].text == "/tmp/f"

    # `--unset` removes one key of a map and leaves its neighbours; `--set` comes
    # after it. A key's parts may be given as JSON.
    proc edited(unset, sets: seq[string]): Result[CborValue, string] =
      let (dc, _) = ?editModuleConfig(
        patched,
        "storage",
        removeFlag = false,
        fileSpec = Opt.none(string),
        jsonStr = Opt.none(string),
        jsonFile = Opt.none(string),
        patchJsonStr = Opt.none(string),
        setArgs = sets,
        unsetArgs = unset,
      )
      ok(decodeCbor(dc.modules.get[0].provisioned_configuration.get).expect("decodes"))

    for key in ["files.import_roots", "[\"files\", \"import_roots\"]"]:
      let left = edited(@[key], @[]).expect("unset " & key)
      check left.lookup("files").get.lookup("import_roots").isNone
      check left.lookup("files").get.lookup("export_roots").isSome
      check left.lookup("port").get.getUint64.get == 4000'u64
    let whole = edited(@["files"], @["files.import_roots=[\"/tmp/g\"]"]).expect("anew")
    check whole.lookup("files").get.lookup("export_roots").isNone
    check whole.lookup("files").get.lookup("import_roots").get.items[0].text == "/tmp/g"
    check edited(@["files.import_root"], @[]).isErr

    # NC-P3-1: invalid patch (unknown key / wrong type) rejected BEFORE writing!
    check editModuleConfig(
      merged,
      "storage",
      removeFlag = false,
      fileSpec = Opt.none(string),
      jsonStr = Opt.none(string),
      jsonFile = Opt.none(string),
      patchJsonStr = Opt.some("""{"unknown_field":true}"""),
      setArgs = @[],
    ).isErr
    check editModuleConfig(
      merged,
      "storage",
      removeFlag = false,
      fileSpec = Opt.none(string),
      jsonStr = Opt.none(string),
      jsonFile = Opt.none(string),
      patchJsonStr = Opt.some("""{"port":"bad"}"""),
      setArgs = @[],
    ).isErr

    # 7. add-group / remove-group & remove-module cleanup.
    var signer48 = newSeq[byte](48)
    signer48[0] = 0xAB'u8
    let grp = LcnDcHostGroup(
      name: "ui",
      program: Opt.some("plain"),
      members: @[LcnAppHostGroupMember(module: "ui_view", signer: Opt.some(signer48))],
    )
    let (withGrp, withGrpBytes) =
      addGroupToConfig(patched, grp).expect("addGroupToConfig")
    check validateDaemonConfigStandalone(withGrpBytes).isOk
    check withGrp.host_groups.get.len == 1
    let (noGrp, noGrpBytes) =
      removeGroupFromConfig(withGrp, "ui").expect("removeGroupFromConfig")
    check validateDaemonConfigStandalone(noGrpBytes).isOk
    check noGrp.host_groups.isNone

    let (noAcme, noAcmeBytes) =
      removeModuleFromConfig(noGrp, "acme").expect("removeModuleFromConfig")
    check validateDaemonConfigStandalone(noAcmeBytes).isOk
    check noAcme.modules.get.len == 1
    check noAcme.ordering.isNone

  test "[G1371] a merge keeps the base's stored Open Admission switch, and diff names it":
    let selfExe = getAppFilename()
    var base = initDaemonConfig(policySource = "base").expect("init base")[0]
    base.remote =
      Opt.some(LcnDcRemote(enabled: true, open_admission_enabled: Opt.some(false)))
    var overlay = initDaemonConfig(policySource = "node").expect("init overlay")[0]
    overlay.remote = Opt.some(LcnDcRemote(enabled: true))
    let (merged, mergedBytes, _) = mergeDaemonConfigs(
        base, overlay, MergeConfigSpec(moduleHost: Opt.some(selfExe))
      )
      .expect("mergeDaemonConfigs")
    check merged.remote.get.open_admission_enabled == Opt.some(false)
    var on = merged
    on.remote.get.open_admission_enabled = Opt.none(bool)
    let d = diffDaemonConfigs(mergedBytes, on.encode.expect("encode")).expect("diff")
    check d.entries.len == 1
    check d.entries[0].path == "remote.open_admission_enabled"
    check d.entries[0].kind == "removed"

  test "NC-P3-2: prepareDaemon / loadPolicy rejects cyclic ordering and invalid policy (discover with providers) before write":
    let dir = makeTestFixtureDir()
    defer:
      removeDir(dir)

    # 1. Cyclic ordering (a -> b and b -> a) rejected by validateDaemonConfigStandalone / mergeDaemonConfigs.
    let (base0, _) =
      initDaemonConfig(moduleHost = Opt.some(getAppFilename())).expect("init")
    let (d1, _) = addModuleToConfig(
        base0,
        ModuleAddSpec(
          instance: "mod_a",
          module: "mod_a",
          libPath: dir / "libacme_mod.so",
          contractSpec: "@" & (dir / "iface.cddl"),
          placement: "process",
        ),
      )
      .expect("add a")
    let (d2, _) = addModuleToConfig(
        d1,
        ModuleAddSpec(
          instance: "mod_b",
          module: "mod_b",
          libPath: dir / "libstorage_mod.so",
          contractSpec: "@" & (dir / "iface.cddl"),
          placement: "process",
          afterInstances: @["mod_a"],
        ),
      )
      .expect("add b")
    var cyclic = d2
    cyclic.ordering = Opt.some(
      @[
        LcnAppOrdering(prerequisite: "mod_a", dependent: "mod_b"),
        LcnAppOrdering(prerequisite: "mod_b", dependent: "mod_a"),
      ]
    )
    let cyclicBytes = cyclic.encode.expect("encode cyclic")
    check validateDaemonConfigStandalone(cyclicBytes).isErr

    # 2. Invalid policy rule (`discover` combined with `providers`!) rejected by policyFileAddRule BEFORE atomic write.
    let polPath = dir / "policy.cbor"
    discard policyFileInit(polPath, "test-source").expect("policyFileInit")
    let beforeBytes = readBytesFile(polPath).expect("read before")
    let ifaceRoot =
      inspectSchemaRoots(dir / "iface.cddl").expect("roots").primary.get.root
    let badDiscoverRule = encodeCbor(
      cborMap(
        (cbor("kind"), cbor("allow")),
        (cbor("subject"), cborMap((cbor("instances"), cborArray([cbor("client")])))),
        (
          cbor("scopes"),
          cborArray(
            [
              cborMap(
                (cbor("kind"), cbor("provider-access")),
                (cbor("contract"), commitmentCbor(ifaceRoot)),
                (cbor("actions"), cborArray([cbor("discover")])),
                (
                  cbor("providers"),
                  cborMap((cbor("instances"), cborArray([cbor("prov")]))),
                ),
              )
            ]
          ),
        ),
      )
    )
    check policyFileAddRule(polPath, badDiscoverRule).isErr
    # Original file on disk MUST remain completely untouched!
    check readBytesFile(polPath).expect("read after") == beforeBytes

    # 3. `loadPolicy`-rejected rule: `deny` with `code: "target-denied"` naming no target!
    let badTargetDeniedRule = encodeCbor(
      cborMap(
        (cbor("kind"), cbor("deny")),
        (cbor("code"), cbor("target-denied")),
        (cbor("subject"), cborMap((cbor("instances"), cborArray([cbor("client")])))),
        (
          cbor("scopes"),
          cborArray(
            [
              cborMap(
                (cbor("kind"), cbor("provider-access")),
                (cbor("contract"), commitmentCbor(ifaceRoot)),
                (cbor("actions"), cborArray([cbor("discover")])),
              )
            ]
          ),
        ),
      )
    )
    check policyFileAddRule(polPath, badTargetDeniedRule).isErr
    check readBytesFile(polPath).expect("read after target-denied") == beforeBytes

suite "ctl_builders.policy: standalone & daemon-config --file, RDC-F7 --merge-into-existing, .lcnbd methods/events, NC-P3-3":
  test "RDC-F7 --merge-into-existing widens issue & allow rules canonically + direct .lcnbd method/event resolution in policy & grant":
    let dir = makeTestFixtureDir()
    defer:
      removeDir(dir)

    let lcnbdSpec = "@" & (dir / "acme_mod.lcnbd")
    let acmeContract = resolveContractSpec(lcnbdSpec).expect("resolve .lcnbd")
    let ifaceContract =
      resolveContractSpec("@" & (dir / "iface.cddl")).expect("resolve iface")
    let rootsRep = inspectSchemaRoots(dir / "acme_mod.lcnbd").expect("rootsRep")

    # Verify direct .lcnbd method & event resolution in BOTH policy rule AND grant scope!
    let methodRootExpected = rootsRep.methods[0].subtree
    var balanceRoot, blockAddedRoot: seq[byte]
    for m in rootsRep.methods:
      if m.name == "acme_mod.balance":
        balanceRoot = m.subtree
    for e in rootsRep.events:
      if e.name in ["acme_mod.block_added", "acme_mod.block_added_event"]:
        blockAddedRoot = e.subtree
    check methodRootExpected.len == 32
    check balanceRoot.len == 32
    check blockAddedRoot.len == 32

    let scopeSpec = ScopeBuildSpec(
      scopeKind: "provider-access",
      contract: Opt.some(acmeContract),
      actions: @["discover", "establish-route", "call", "subscribe-event"],
      providers: SelectorSpec(instances: @["acme"]),
      methods: @["acme_mod.balance"],
      events: @["block_added"],
    )
    let grantBytes = buildGrantScopesCbor(scopeSpec).expect("buildGrantScopesCbor")
    let grantArr = decodeCbor(grantBytes).expect("decode grant")
    check grantArr.items.len == 2 # [I148] discover split from provider-scoped access
    var foundBalanceInGrant = false
    var foundEventInGrant = false
    for sc in grantArr.items:
      let acc = sc.lookup("access")
      if acc.isSome:
        if acc.get.lookup("methods").get.items[0].bytes == balanceRoot:
          foundBalanceInGrant = true
        if acc.get.lookup("subscribe_events").get.items[0].bytes == blockAddedRoot:
          foundEventInGrant = true
    check foundBalanceInGrant
    check foundEventInGrant

    # Now test standalone authority-policy.v1 with --merge-into-existing on `issue` rule!
    let polPath = dir / "auth-policy.cbor"
    discard policyFileInit(polPath, "standalone-test").expect("policyFileInit")

    let issueRule1 = buildPolicyRuleCbor(
        kind = "issue",
        subject = SelectorSpec(instances: @["lcn_call"]),
        scopeSpec = ScopeBuildSpec(
          scopeKind: "provider-access",
          contract: Opt.some(acmeContract),
          actions: @["discover", "call", "establish-route"],
          providers: SelectorSpec(instances: @["acme"]),
        ),
      )
      .expect("issueRule1")
    let info1 = policyFileAddRule(polPath, issueRule1, mergeIntoExisting = true).expect(
        "add issue1"
      )
    check info1.ruleCount == 1

    let extContract = ResolvedContract(
      root: rootsRep.extends[0].root,
      methods: initTable[string, seq[byte]](),
      events: initTable[string, seq[byte]](),
    )
    let issueRule2 = buildPolicyRuleCbor(
        kind = "issue",
        subject = SelectorSpec(instances: @["lcn_call"]),
        scopeSpec = ScopeBuildSpec(
          scopeKind: "provider-access",
          contract: Opt.some(extContract),
          actions: @["discover", "call", "establish-route"],
          providers: SelectorSpec(instances: @["acme"]),
        ),
      )
      .expect("issueRule2")
    let info2 = policyFileAddRule(polPath, issueRule2, mergeIntoExisting = true).expect(
        "merge issue2"
      )
    # Still 1 merged `issue` rule, now with 4 canonically sorted scopes!
    check info2.ruleCount == 1
    let rulesArr = decodeCbor(info2.rulesCbor).expect("dec rules")
    check rulesArr.items.len == 1
    check rulesArr.items[0].lookup("scopes").get.items.len == 4

    # Test --merge-into-existing on `allow` rule as well.
    let allow1 = buildPolicyRuleCbor(
        kind = "allow",
        subject = SelectorSpec(instances: @["wallet"]),
        scopeSpec = scopeSpec,
      )
      .expect("allow1")
    let allow2 = buildPolicyRuleCbor(
        kind = "allow",
        subject = SelectorSpec(instances: @["wallet"]),
        scopeSpec = ScopeBuildSpec(
          scopeKind: "provider-access",
          contract: Opt.some(ifaceContract),
          actions: @["discover", "call"],
          providers: SelectorSpec(instances: @["storage"]),
        ),
      )
      .expect("allow2")
    discard
      policyFileAddRule(polPath, allow1, mergeIntoExisting = true).expect("add allow1")
    let info3 = policyFileAddRule(polPath, allow2, mergeIntoExisting = true).expect(
        "merge allow2"
      )
    check info3.ruleCount == 2 # 1 issue + 1 merged allow

    # NC-P3-3: Deterministic CBOR byte-equality regardless of insertion order + 0600 file mode!
    let polPathB = dir / "auth-policy-b.cbor"
    discard policyFileInit(polPathB, "standalone-test").expect("init B")
    discard policyFileAddRule(polPathB, allow2, mergeIntoExisting = true).expect("B1")
    discard
      policyFileAddRule(polPathB, issueRule2, mergeIntoExisting = true).expect("B2")
    discard policyFileAddRule(polPathB, allow1, mergeIntoExisting = true).expect("B3")
    discard
      policyFileAddRule(polPathB, issueRule1, mergeIntoExisting = true).expect("B4")

    let bytesA = readBytesFile(polPath).expect("read A")
    let bytesB = readBytesFile(polPathB).expect("read B")
    check bytesA == bytesB
    check encodeCbor(decodeCbor(bytesA).expect("dec A")) == bytesA
    check validateStandalonePolicy(bytesA).isOk

    when defined(posix):
      var st: Stat
      check stat(cstring(polPath), st) == 0
      check (st.st_mode and 0o777) == 0o600

    # Remove by rule value and by index.
    let afterRem = policyFileRemoveRule(polPath, Opt.some(0'u32), Opt.none(seq[byte]))
      .expect("remove idx 0")
    check afterRem.ruleCount == 1

    # Also test editing daemon-config.cbor via policyFileAddRule / policyFileShow / policyFileRemoveRule!
    let dcPath = dir / "dc.cbor"
    let (_, dcBytes) = initDaemonConfig().expect("init dc")
    writeAtomicFile(dcPath, dcBytes).expect("write dc")
    let dcInfo =
      policyFileAddRule(dcPath, allow1, mergeIntoExisting = true).expect("add to dc")
    check dcInfo.fileKind == pfkDaemonConfig
    check dcInfo.ruleCount == 1
    let dcShown = policyFileShow(dcPath).expect("show dc")
    check dcShown.ruleCount == 1
    let dcAfterRem = policyFileRemoveRule(dcPath, Opt.none(uint32), Opt.some(allow1))
      .expect("rem from dc")
    check dcAfterRem.ruleCount == 0

  test "[G1384] a runtime-control scope for another Runtime is for a deny rule alone":
    # The Runtime asks for remote use, with the address, before it reaches
    # another one, so an allow of this form allows nothing.
    const
      Far = "11111111-1111-4111-8111-111111111111"
      Farther = "22222222-2222-4222-8222-222222222222"
    let whom = SelectorSpec(instances: @["wallet"])
    proc far(
        runtimes: seq[string], methods: seq[string] = @[], events: seq[string] = @[]
    ): ScopeBuildSpec =
      ScopeBuildSpec(
        scopeKind: "runtime-control",
        runtimes: runtimes,
        methods: methods,
        events: events,
      )

    for spec in [far(@[Far]), far(@[Far, Farther]), far(@[Far], @["list_modules"])]:
      var said: seq[string]
      for kind in ["allow", "issue"]:
        let rule = buildPolicyRuleCbor(kind = kind, subject = whom, scopeSpec = spec)
        check rule.isErr
        said.add(rule.errorOr(""))
      let grant = buildGrantScopesCbor(spec)
      check grant.isErr
      said.add(grant.errorOr(""))
      for text in said:
        checkpoint text
        check "allows nothing" in text
        check "--scope remote-use --remote-runtime" in text and "--address" in text
        # Whoever named this Runtime by its own id reads what to write instead.
        check "For this Runtime, leave --remote-runtime out" in text
    let denied = buildPolicyRuleCbor(
        kind = "deny", subject = whom, scopeSpec = far(@[Farther, Far])
      )
      .expect("a deny")
    check toDiag(decodeCbor(denied).expect("the rule").lookup("scopes").get) ==
      "[{\"kind\": \"runtime-control\", \"runtimes\": [\"" & Far & "\", \"" & Farther &
      "\"]}]"
    for spec in [
      far(@[Far], @["list_modules"]), far(@[Far], events = @["module_state_changed"])
    ]:
      let part = buildPolicyRuleCbor(kind = "deny", subject = whom, scopeSpec = spec)
      check part.isErr and "at every address" in part.errorOr("")
    # A start is another matter: its grant names one Runtime as before.
    check buildGrantScopesCbor(
      ScopeBuildSpec(
        scopeKind: "module-execution",
        actions: @["stop"],
        runtimes: @[Far],
        targets: SelectorSpec(modules: @["acme_mod"]),
      )
    ).isOk

suite "ctl_builders.permissions: v1/v2/v3 constraint encoding":
  test "encodes and validates all 8 permission constraint schemas against profileV3":
    let pAmb = encodePermissionConstraint("host-ambient").expect("host-ambient")
    check pAmb.permission == HostAmbient
    check pAmb.constraints == HostAmbientConstraints

    let pFsR = encodePermissionConstraint(
        "fs-read", paths = @["/var/data", "/etc/hosts"]
      )
      .expect("fs-read")
    check pFsR.permission == FsRead
    check profileV3().validate(pFsR.permission, pFsR.constraints).isOk

    let pFsW =
      encodePermissionConstraint("fs-write", paths = @["/tmp/out"]).expect("fs-write")
    check profileV3().validate(pFsW.permission, pFsW.constraints).isOk

    let pNetL = encodePermissionConstraint(
        "net-listen",
        protocols = @["tcp"],
        scope = Opt.some("loopback"),
        tcpPorts = @["8443", "8080"],
      )
      .expect("net-listen")
    check profileV3().validate(pNetL.permission, pNetL.constraints).isOk

    let pNetO = encodePermissionConstraint(
        "net-outbound",
        protocols = @["udp", "tcp"],
        scope = Opt.some("any"),
        tcpPorts = @["443"],
      )
      .expect("net-outbound")
    check profileV3().validate(pNetO.permission, pNetO.constraints).isOk

    let pSpawn = encodePermissionConstraint(
        "process-spawn", maxProcesses = Opt.some(16'u64)
      )
      .expect("process-spawn")
    check profileV3().validate(pSpawn.permission, pSpawn.constraints).isOk

    let pRes = encodePermissionConstraint(
        "resources",
        maxMemory = Opt.some(268_435_456'u64),
        maxOpenFiles = Opt.some(256'u64),
        maxFileSize = Opt.some(10_485_760'u64),
        maxCpuSeconds = Opt.some(60'u64),
      )
      .expect("resources")
    check profileV3().validate(pRes.permission, pRes.constraints).isOk

    let pDisp = encodePermissionConstraint(
        "display", features = @["notifications", "clipboard"]
      )
      .expect("display")
    check profileV3().validate(pDisp.permission, pDisp.constraints).isOk

    # Reject invalid constraints!
    check encodePermissionConstraint("fs-read", paths = @["relative/path"]).isErr
    check encodePermissionConstraint("resources", maxOpenFiles = Opt.some(10'u64)).isErr
    check encodePermissionConstraint("process-spawn", maxProcesses = Opt.some(5000'u64)).isErr
    check encodePermissionConstraint("display", features = @["invalid-feat"]).isErr

suite "ctl_builders.trust: standalone remote trust record & --build-only candidates":
  test "buildRemoteTrustRecord supports 1 & 2 SPKIs (key rotation overlap), both profiles, and --revoked":
    let dir = makeTestFixtureDir()
    defer:
      removeDir(dir)

    let rtId = "12345678-1234-4234-8234-123456789abc"
    let (cert1, spki1) = makeTestCert(rtId)
    let (cert2, spki2) = makeTestCert(rtId)
    let cert1Path = dir / "cert1.der"
    let cert2Path = dir / "cert2.der"
    writeRawFile(cert1Path, cert1)
    writeRawFile(cert2Path, cert2)
    let anchorHex = toHex(anchorIdOf(cert1)).toLowerAscii

    # 1. Mutual TLS profile with 2 SPKIs (key rotation overlap) from @CERT + HEX!
    let rec2 = buildRemoteTrustRecord(
        runtime = rtId,
        profile = TlsTcpProfile,
        revision = 2'u64,
        anchorSpec = Opt.some(anchorHex),
        spkiSpecs = @["@" & cert1Path, toHex(spki2).toLowerAscii],
        revoked = false,
      )
      .expect("active 2-SPKI record")
    check rec2.record.active
    check keysOf(rec2.record) == @[spki1, spki2]
    check Enrollment.decode(rec2.bytes).isOk

    # 2. Open Admission profile with 1 SPKI from @CERT and anchor from @CERT!
    let recOpen = buildRemoteTrustRecord(
        runtime = rtId,
        profile = TlsOpenTcpProfile,
        revision = 1'u64,
        anchorSpec = Opt.some("@" & cert1Path),
        spkiSpecs = @["@" & cert1Path],
        revoked = false,
      )
      .expect("open-admission record")
    check keyOf(recOpen.record).profile == TlsOpenTcpProfile

    # 3. Revoked record.
    let recRev = buildRemoteTrustRecord(
        runtime = rtId, profile = TlsTcpProfile, revision = 3'u64, revoked = true
      )
      .expect("revoked record")
    check not recRev.record.active
    check revisionOf(recRev.record) == 3'u64

    # Reject bad inputs: non-UUIDv4, duplicate SPKI, revoked + spki.
    check buildRemoteTrustRecord(
      "not-a-uuid", TlsTcpProfile, 1'u64, Opt.some(anchorHex), @["@" & cert1Path]
    ).isErr
    check buildRemoteTrustRecord(
      rtId,
      TlsTcpProfile,
      1'u64,
      Opt.some(anchorHex),
      @["@" & cert1Path, "@" & cert1Path],
    ).isErr
    check buildRemoteTrustRecord(
      rtId, TlsTcpProfile, 1'u64, Opt.none(string), @["@" & cert1Path], revoked = true
    ).isErr

    # 4. Standalone remote trust candidate (--build-only) without any session!
    let baseRt = LcnRemoteTrust(revision: 0)
    let rt1 = baseRt
      .withRemoteAnchor(LcnRemoteAnchor(id: anchorIdOf(cert1), certificate: cert1))
      .expect("withRemoteAnchor")
    let (st1, bytes1) =
      buildRemoteTrustCandidate(baseRt, rt1).expect("buildRemoteTrustCandidate 1")
    check st1.state.file.revision == 1'u64
    let rt2 = st1.state.file.withEnrollment(recOpen.record).expect("withEnrollment")
    let (st2, bytes2) = buildRemoteTrustCandidate(st1.state.file, rt2).expect(
        "buildRemoteTrustCandidate 2"
      )
    check st2.state.file.revision == 2'u64
    check decodeRemoteTrust(bytes1).isOk
    check decodeRemoteTrust(bytes2).isOk

    # 5. Standalone package trust candidate (--build-only) without any session!
    var pk = newSeq[byte](48)
    pk[0] = 0x55'u8
    let basePkg = floorTrust()
    let nextPkg = basePkg
      .withAnchor(
        LcnTrustAnchor(
          kid: @[byte('k'), byte('1')], public_key: pk, packages: @["app-a", "app-b"]
        )
      )
      .expect("withAnchor")
    let (pkgSt, pkgBytes) =
      buildPackageTrustCandidate(basePkg, nextPkg).expect("buildPackageTrustCandidate")
    check pkgSt.file.revision == 2'u64
    check decodeTrust(pkgBytes).isOk
