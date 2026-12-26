## End-to-end daemon tests for Phase 2 Step D1 (`logosd-installs`):
## - `require_host_assignment` (`G1127`), explicit `host_programs`, and
##   defense-in-depth `checkPermissionUpdate` (`D1-1`, `D1-5`, `D1-C6`)
## - Ordered mapping-then-permission (`configure-module-install`) with atomic
##   rollback, `unloaded` guard (`D1-C5`), and reverse `clear-module-install`
##   with multi-instance safety (`D1-4`, `D1-C6`)
## - Server-derived packaged `resource_folder` validation (`D1-3`, `D1-C1`,
##   `D1-C4`), startup-only `config_field` staging (`D1-C5`), `held-packages`
##   protection, and containment/traversal/binary/symlink/hash refusals
## - Generic `permission-profile.v3` (`logos-core-nim.display`), S19 without
##   `ui_views` (`D1-C2`), sandboxed runtime-pinned modules (`D1-C1`), and
##   `host_channels` (`require_display: true`, full-set replacement `D1-C6`)

when defined(posix) or defined(windows):
  include ./support/pkgselcase
  import std/tables
  import logos_sdk_common/base/hex as sdkhex
  import logos_sdk_common/commitment
  import logos_sdk_common/iface/accept
  import logos_core/sandbox
  import logos_core/pm/store
  import ../logos_daemon/[ctlwire, moduleinstall, packagepins]

  when defined(posix):
    import std/posix
  elif defined(windows):
    import std/osproc
    import logos_core/permissions
    import ../logos_daemon/winutil

  const ResConfigSchemaCddl =
    "res.config = {\n  ? resource_folder: tstr .size (1..4096),\n}\n"

  proc buildConfigurableLgx(
      pkgName, pkgVersion, modName, artId: string,
      binBytes: seq[byte],
      primaryRoot: seq[byte],
      kid: string,
      key: SecretKey,
      reqPerms: seq[(string, seq[byte])],
      extra: seq[(string, string, string, seq[byte])] = @[],
      withConfig = false,
      implements: seq[seq[byte]] = @[],
  ): seq[byte] =
    let binRel =
      when defined(macosx):
        "lib/lib" & artId & ".dylib"
      elif defined(windows):
        "lib/" & artId & ".dll"
      else:
        "lib/lib" & artId & ".so"
    var rpItems: seq[CborValue]
    for (pName, pCbor) in reqPerms:
      rpItems.add(
        cborMap(
          (cbor("permission"), cbor(pName)),
          (cbor("constraints"), cbor(pCbor)),
          (cbor("reason"), cbor("install test")),
        )
      )
    var modEntries = @[
      (cbor("module"), cbor(modName)),
      (cbor("artifact"), cbor(artId)),
      (cbor("primary_contract"), commitmentCbor(primaryRoot)),
      (cbor("requested_permissions"), CborValue(kind: ckArray, items: rpItems)),
    ]
    if implements.len > 0:
      var implItems: seq[CborValue]
      for r in implements:
        implItems.add(commitmentCbor(r))
      modEntries.add((cbor("implements"), CborValue(kind: ckArray, items: implItems)))
    var artList = @[
      cborMap(
        (cbor("id"), cbor(artId)),
        (cbor("kind"), cbor("module-binary")),
        (cbor("path"), cbor(binRel)),
        (cbor("hash"), cbor(blake3(binBytes))),
      )
    ]
    var vFiles = @[(binRel, binBytes)]
    var ids = @[artId]
    if withConfig:
      let schemaBytes = bytesOf(ResConfigSchemaCddl)
      let defaultBytes = encodeCbor(cborMap())
      let cfgSet = acceptContractSet(ResConfigSchemaCddl).expect("res config set")
      let cfgModel = cfgSet.primary.model
      let cfgSchemaRoot = @(schemaRoot(cfgModel))
      ids.add("cfg-schema")
      artList.add(
        cborMap(
          (cbor("id"), cbor("cfg-schema")),
          (cbor("kind"), cbor("schema")),
          (cbor("path"), cbor("config/schema.cddl")),
          (cbor("hash"), cbor(blake3(schemaBytes))),
        )
      )
      vFiles.add(("config/schema.cddl", schemaBytes))
      ids.add("cfg-default")
      artList.add(
        cborMap(
          (cbor("id"), cbor("cfg-default")),
          (cbor("kind"), cbor("data")),
          (cbor("path"), cbor("config/default.cbor")),
          (cbor("hash"), cbor(blake3(defaultBytes))),
        )
      )
      vFiles.add(("config/default.cbor", defaultBytes))
      modEntries.add(
        (
          cbor("configuration"),
          cborMap(
            (cbor("schema_artifact"), cbor("cfg-schema")),
            (cbor("root"), cbor("res.config")),
            (cbor("schema_commitment"), commitmentCbor(cfgSchemaRoot)),
            (cbor("default_artifact"), cbor("cfg-default")),
          ),
        )
      )
    for (id, kind, path, bytes) in extra:
      ids.add(id)
      artList.add(
        cborMap(
          (cbor("id"), cbor(id)),
          (cbor("kind"), cbor(kind)),
          (cbor("path"), cbor(path)),
          (cbor("hash"), cbor(blake3(bytes))),
        )
      )
      vFiles.add((path, bytes))
    var order = toSeq(0 ..< ids.len)
    order.sort(
      proc(a, b: int): int =
        cmp(ids[a], ids[b])
    )
    artList = order.mapIt(artList[it])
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

  let
    resProbeLib = buildKitLibraryIn(pkgTree, "res_probe_impl.nim", "lpsresprobe")
    resProbeBytes = fileBytes(resProbeLib)
    pkgConsLib = buildKitLibraryIn(pkgTree, "pkg_consumer_impl.nim", "lpspkgcons")
    pkgConsBytes = fileBytes(pkgConsLib)
    beaconRoot = @(
      acceptContractSet(readFile(fixtureDir / "beacon_module.cddl"))
      .expect("beacon contract").primary.root
    )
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
    emptyMapCbor = encodeCbor(cborMap())
    # Multi-chunk (> 3 x 64 KiB) deterministic resource file to exercise streaming BLAKE3 (P6-C5)
    chunkedAssetBytes = block:
      var b = newSeq[byte](200 * 1024 + 37)
      for i in 0 ..< b.len:
        b[i] = byte((i * 31 + 7) and 0xFF)
      b
    resProbe100 = buildConfigurableLgx(
      "logos.resprobe",
      "1.0.0",
      "beacon_module",
      "resprobe",
      resProbeBytes,
      beaconRoot,
      "org1",
      orgKey1,
      reqPerms = @[
        ("logos-core-nim.display", emptyMapCbor),
        ("logos-core-nim.host-ambient", emptyMapCbor),
      ],
      extra = @[
        ("asset-hello", "resource", "assets/hello.txt", bytesOf("hello-d1\n")),
        ("asset-nested", "resource", "assets/nested/chunked.bin", chunkedAssetBytes),
        ("bad-bin", "module-binary", "bad/native.bin", bytesOf("not-a-resource")),
      ],
      withConfig = true,
    )
    pkgCons100 = buildConfigurableLgx(
      "logos.pkgcons",
      "1.0.0",
      "sensor_module",
      "pkgcons",
      pkgConsBytes,
      sensorRoot,
      "org1",
      orgKey1,
      reqPerms = @[("logos-core-nim.host-ambient", emptyMapCbor)],
      implements = @[metricsRoot],
    )
    pkgConsOther = buildConfigurableLgx( # the same module from another signer
      "logos.pkgcons-other",
      "1.0.0",
      "sensor_module",
      "pkgcons",
      pkgConsBytes,
      sensorRoot,
      "org2",
      orgKey2,
      reqPerms = @[("logos-core-nim.host-ambient", emptyMapCbor)],
      implements = @[metricsRoot],
    )
    d1Objects =
      baseObjects &
      @[
        ("resprobe-1.0.0", resProbe100),
        ("pkgcons-1.0.0", pkgCons100),
        ("pkgcons-other-1.0.0", pkgConsOther),
      ]
    d1Catalog = catalogBytes(
      [
        entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
        entryOf("logos.meter", "2.0.0", locator = "fetch-fake/state/meter-2.0.0"),
        entryOf("logos.resprobe", "1.0.0", locator = "fetch-fake/state/resprobe-1.0.0"),
        entryOf("logos.pkgcons", "1.0.0", locator = "fetch-fake/state/pkgcons-1.0.0"),
        entryOf(
          "logos.pkgcons-other",
          "1.0.0",
          locator = "fetch-fake/state/pkgcons-other-1.0.0",
        ),
      ]
    )

  proc findProbeOut(modulesDir: string): string =
    for kind, path in walkDir(modulesDir):
      if kind == pcDir and fileExists(path / "probe.out"):
        return readFile(path / "probe.out")
    ""

  proc findConsumerStateDir(modulesDir: string): string =
    for kind, path in walkDir(modulesDir):
      if kind == pcDir and fileExists(path / "consumer.ready"):
        return path
    ""

  proc providerIdOf(c: Case, instId: string): string =
    let (code, j, raw) = c.ctlJson("module", "ls")
    doAssert code == 0, raw
    for m in j{"result"}{"modules"}:
      if m{"instance"}.getStr == instId:
        return m{"provider"}{"provider"}.getStr
    ""

  proc driveConsumer(c: Case, instId: string, limit: int): (int, JsonNode, string) =
    c.ctlJson(
      "call",
      "sensor_module",
      "configure",
      "--instance",
      instId,
      "--request",
      "{\"settings\": {\"kind\": \"sensor\", \"limit\": " & $limit & "}}",
    )

  proc readConsumerSnapshot(c: Case, instId: string): (int, JsonNode, string) =
    c.ctlJson(
      "call", "sensor_module", "snapshot", "--instance", instId, "--request", "{}"
    )

  proc permUpdateRule(): LcnApRule =
    ## Operator rule allowing logosctl to call `update_permission_settings`
    ## (S3 leaves `update_permission_settings` to operator policy, G729).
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

  proc d1Config(withHostPrograms = true, profileV3 = false): LcnDaemonConfig =
    result = baseConfig(
      allowPins = true, catalogDoc = d1Catalog, extraRules = @[permUpdateRule()]
    )
    if withHostPrograms:
      result.runtime.host_programs = Opt.some(
        @[LcnAppHostProgram(name: "plain", path: hostExe, env: Opt.some(@SanitizerEnv))]
      )
    if profileV3:
      result.permissions = Opt.some(
        LcnDcPermissions(
          profile: Opt.some(
            LcnDcPermissionsProfileChoice(kind: LcnDcPermissionsProfileChoiceKind.Case2)
          )
        )
      )

  suite "logosd generic installs (Phase 2 Step D1: G1127, G1132, G1133, G1139, D1-C1..C7)":
    teardown:
      cleanupAll()
      check hostsGone()

    test "Test 1: require_host_assignment default-on, checkPermissionUpdate defense-in-depth, explicit plain host, unloaded guard, restart, and offline daemon config set refusal":
      let c = newCase()
      check c.initWith(d1Config(withHostPrograms = true)).code == 0
      c.stock(d1Catalog, d1Objects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.resprobe")

      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")

      let (cc, cj, craw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "d1-t1-k1",
      )
      checkpoint craw
      check cc == 0
      let instId = cj{"result"}{"instance"}.getStr

      # Defense-in-depth (D1-5; D1-C6 #3): raw permissions set with host-ambient
      # MUST be refused while meter_module has no host_program assignment!
      let rawPerm = c.ctl(
        "permissions", "set", instId, "--permission", "logos-core-nim.host-ambient"
      )
      checkpoint rawPerm.stdout & "\n" & rawPerm.stderr
      check rawPerm.code != 0
      check "host_program" in rawPerm.stderr or
        "require_host_assignment" in rawPerm.stderr

      # Starting unassigned process package module MUST fail (G1127)
      let badStart = c.ctl("module", "start", "meter_module", "--instance", instId)
      checkpoint badStart.stdout & "\n" & badStart.stderr
      check badStart.code != 0

      # Configure explicit "plain" host_program + host-ambient in ordered transaction
      let (cfgCode, cfgJ, cfgRaw) = c.ctlJson(
        "module", "configure-install", "meter_module", "--instance", instId,
        "--host-program", "plain", "--permission", "logos-core-nim.host-ambient",
      )
      checkpoint cfgRaw
      check cfgCode == 0
      check cfgJ{"result"}{"host_program"}.getStr == "plain"
      check cfgJ{"result"}{"permissions_applied"}.getBool == true

      # Verify durable file mode 0600 on POSIX / self-only DACL on Windows
      when defined(posix):
        var st: Stat
        check lstat(cstring(c.s.moduleInstallConfigPath), st) == 0
        check (int(st.st_mode) and 0o777) == 0o600
      elif defined(windows):
        check winCheckSelfOnlyFile(c.s.moduleInstallConfigPath).get(false)

      # Start succeeds cleanly now
      let goodStart = c.ctl("module", "start", "meter_module", "--instance", instId)
      checkpoint goodStart.stdout & "\n" & goodStart.stderr
      check goodStart.code == 0
      check c.reaches(d, instId, "ready")

      let (rc1, j1, raw1) =
        c.callJson("meter_module", "read", "channel=5", "--instance", instId)
      checkpoint raw1
      check rc1 == 0
      check j1{"result"}{"reading"}{"value"}.getInt == 50

      # D1-C5: mutating install while running MUST fail with not-ready
      let whileRunning =
        c.ctl("module", "configure-install", "meter_module", "--host-program", "plain")
      checkpoint whileRunning.stdout & "\n" & whileRunning.stderr
      check whileRunning.code != 0
      check "stop" in whileRunning.stderr

      let clearRunning = c.ctl("module", "clear-install", "meter_module")
      checkpoint clearRunning.stdout & "\n" & clearRunning.stderr
      check clearRunning.code != 0
      check "stop" in clearRunning.stderr

      check stopDaemonProc(d) == 0

      # D1-C3: offline `daemon config set` removing `"plain"` from host_programs
      # MUST fail closed while state/module-install-config.cbor still references it!
      var (dcBad, _) = readDaemonConfig(c.s).expect("read config")
      dcBad.runtime.host_programs = Opt.none(seq[LcnAppHostProgram])
      let badCfgPath = c.dir / "bad-removed-host.cbor"
      writeFile(badCfgPath, textOf(dcBad.encode.expect("encode")))
      let setBad = c.ctl("daemon", "config", "set", "@" & badCfgPath)
      checkpoint setBad.stdout & "\n" & setBad.stderr
      check setBad.code != 0
      check "plain" in setBad.stderr

      # Full restart preserves durable host_program assignment and module starts cleanly
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      let start2 = c.ctl("module", "start", "meter_module", "--instance", instId)
      checkpoint start2.stdout & "\n" & start2.stderr
      check start2.code == 0
      check c.reaches(d, instId, "ready")
      check stopDaemonProc(d) == 0

    test "Test 2: ordered transaction rollback, clear-module-install reverse order, and multi-instance refusal (D1-C6)":
      let c = newCase()
      check c.initWith(d1Config(withHostPrograms = true)).code == 0
      c.stock(d1Catalog, d1Objects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.resprobe")

      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")

      let (c1, j1, r1) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "d1-t2-k1",
      )
      checkpoint r1
      check c1 == 0
      let inst1 = j1{"result"}{"instance"}.getStr

      # Non-existent host_program fails before touching permissions
      let badHp = c.ctl(
        "module", "configure-install", "meter_module", "--instance", inst1,
        "--host-program", "nonexistent", "--permission", "logos-core-nim.host-ambient",
      )
      check badHp.code != 0

      # Unrequested permission fails and leaves ZERO durable host_program assignment!
      let badPerm = c.ctl(
        "module", "configure-install", "meter_module", "--instance", inst1,
        "--host-program", "plain", "--permission", "logos-core-nim.host-ambient",
        "--permission", "logos-core-nim.net=a0",
      )
      checkpoint badPerm.stdout & "\n" & badPerm.stderr
      check badPerm.code != 0

      let (ic0, ij0, ir0) = c.ctlJson("module", "install-config")
      checkpoint ir0
      check ic0 == 0
      check ij0{"result"}{"entries"}.len == 0

      # Valid configure succeeds
      let (okCode, _, okRaw) = c.ctlJson(
        "module", "configure-install", "meter_module", "--instance", inst1,
        "--host-program", "plain", "--permission", "logos-core-nim.host-ambient",
      )
      checkpoint okRaw
      check okCode == 0

      # Create second instance of meter_module
      let (c2, j2, r2) =
        c.ctlJson("module", "create", "meter_module", "--request-key", "d1-t2-k2")
      checkpoint r2
      check c2 == 0
      let inst2 = j2{"result"}{"instance"}.getStr

      # D1-C6 #2: clear-install with --instance MUST refuse while another instance exists!
      let badClear =
        c.ctl("module", "clear-install", "meter_module", "--instance", inst1)
      checkpoint badClear.stdout & "\n" & badClear.stderr
      check badClear.code != 0
      check inst2 in badClear.stderr

      # Omitting --instance revokes permissions across all instances and clears install
      let (clCode, clJ, clRaw) = c.ctlJson("module", "clear-install", "meter_module")
      checkpoint clRaw
      check clCode == 0
      check clJ{"result"}{"cleared"}.getBool == true
      check clJ{"result"}{"permissions_revoked"}.getInt == 1

      let (ic1, ij1, _) = c.ctlJson("module", "install-config")
      check ic1 == 0
      check ij1{"result"}{"entries"}.len == 0

      # Permissions on inst1 are now empty, and re-granting host-ambient is refused again
      let (pgCode, pgJ, _) = c.ctlJson("permissions", "get", inst1)
      check pgCode == 0
      check pgJ{"result"}{"state"}{"permissions"}.len == 0
      let reGrant = c.ctl(
        "permissions", "set", inst1, "--permission", "logos-core-nim.host-ambient"
      )
      check reGrant.code != 0
      check stopDaemonProc(d) == 0

    test "Test 3: server-derived resource_folder, startup-only config_field staging, held-packages protection, and traversal/binary/symlink/hash refusals (D1-C4, D1-C5)":
      let c = newCase()
      check c.initWith(d1Config(withHostPrograms = true)).code == 0
      c.stock(d1Catalog, d1Objects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.resprobe")

      var d = c.readyWithCatalog("logos.resprobe", "1.0.0")
      c.installPackage(d, "logos.resprobe", "1.0.0")

      let (cc, cj, craw) = c.ctlJson(
        "module", "create", "beacon_module", "--package", "logos.resprobe@1.0.0",
        "--request-key", "d1-t3-k1",
      )
      checkpoint craw
      check cc == 0
      let instId = cj{"result"}{"instance"}.getStr

      # D1-C4 #1: resource binding without --instance requires expected_manifest_root on pin
      let noInstNoRoot = c.ctl(
        "module", "configure-install", "beacon_module", "--resource-subdir", "assets"
      )
      checkpoint noInstNoRoot.stdout & "\n" & noInstNoRoot.stderr
      check noInstNoRoot.code != 0
      check "expected_manifest_root" in noInstNoRoot.stderr

      # Refuse invalid subdirs: traversal, absolute, dot, file path, prefix trap, binary dir, missing dir
      for badSubdir in [
        ".", "..", "../assets", "/tmp", "assets/../assets", "assets/hello.txt", "asset",
        "bad", "nonexistent",
      ]:
        let r = c.ctl(
          "module", "configure-install", "beacon_module", "--instance", instId,
          "--resource-subdir", badSubdir,
        )
        checkpoint "badSubdir=" & badSubdir & "\n" & r.stdout & "\n" & r.stderr
        check r.code != 0

      # Valid server-derived resource_folder + startup-only config_field staging!
      let (cfgCode, cfgJ, cfgRaw) = c.ctlJson(
        "module", "configure-install", "beacon_module", "--instance", instId,
        "--host-program", "plain", "--resource-subdir", "assets",
        "--resource-config-field", "resource_folder", "--permission",
        "logos-core-nim.host-ambient",
      )
      checkpoint cfgRaw
      check cfgCode == 0
      let derivedPath = cfgJ{"result"}{"resource_folder"}.getStr
      check derivedPath.endsWith("assets")
      check (InstallDir / RecordsDir) in derivedPath or
        ("install/r/") in derivedPath.replace('\\', '/')

      # D1-C4 #3: held-packages includes logos.resprobe@1.0.0 even after clearing the pin!
      let clrPin = c.ctl("clear-package-pin", "beacon_module")
      check clrPin.code == 0
      let (hpCode, hpJ, hpRaw) = c.ctlJson("held-packages")
      checkpoint hpRaw
      check hpCode == 0
      var heldRes = false
      for p in hpJ{"result"}{"packages"}.getElems:
        if p{"package"}.getStr == "logos.resprobe" and p{"version"}.getStr == "1.0.0":
          for m in p{"pins"}.getElems:
            if m.getStr == "beacon_module":
              heldRes = true
      check heldRes

      # Starting beacon_module promotes staged config_field without apply_configuration (D1-C5)
      let st = c.ctl("module", "start", "beacon_module", "--instance", instId)
      checkpoint st.stdout & "\n" & st.stderr
      check st.code == 0
      check c.reaches(d, instId, "ready")

      # Find probe.out in the instance's state directory
      let probeText = findProbeOut(c.s.modulesDir)
      checkpoint "probe.out:\n" & probeText
      check ("config=" & derivedPath) in probeText
      check "read=ok:hello-d1" in probeText

      # Verify hash tamper refusal: re-pin, stop instance, tamper hello.txt, attempt configure-install
      let stp = c.ctl("module", "stop", "beacon_module", "--instance", instId)
      check stp.code == 0
      check c.reaches(d, instId, "unloaded")
      # Re-pin with matching package so configure-install reaches hash verification
      let (pinRes, _, _) = c.ctlJson(
        "module", "create", "beacon_module", "--package", "logos.resprobe@1.0.0",
        "--request-key", "d1-t3-k1",
      )
      check pinRes == 0
      let origHello = readFile(derivedPath / "hello.txt")
      when defined(posix):
        discard chmod(cstring(derivedPath / "hello.txt"), Mode(0o600))
      else:
        setFilePermissions(derivedPath / "hello.txt", {fpUserRead, fpUserWrite})
      writeFile(derivedPath / "hello.txt", "tampered!\n")
      let tamperRes = c.ctl(
        "module", "configure-install", "beacon_module", "--instance", instId,
        "--resource-subdir", "assets",
      )
      checkpoint tamperRes.stdout & "\n" & tamperRes.stderr
      check tamperRes.code != 0
      check "hash" in tamperRes.stderr
      # Restore original bytes
      writeFile(derivedPath / "hello.txt", origHello)
      when defined(posix):
        discard chmod(cstring(derivedPath / "hello.txt"), Mode(0o400))
      else:
        setFilePermissions(derivedPath / "hello.txt", {fpUserRead})

      # Verify hash tamper refusal on chunk 3 (> 128 KiB) of streaming multi-chunk asset (P6-C5)
      let chunkedPath = derivedPath / "nested" / "chunked.bin"
      when defined(posix):
        discard chmod(cstring(chunkedPath), Mode(0o600))
      else:
        setFilePermissions(chunkedPath, {fpUserRead, fpUserWrite})
      var tamperedChunk = chunkedAssetBytes
      tamperedChunk[140_000] = tamperedChunk[140_000] xor 0xFF'u8
      writeFile(chunkedPath, textOf(tamperedChunk))
      let chunkTamperRes = c.ctl(
        "module", "configure-install", "beacon_module", "--instance", instId,
        "--resource-subdir", "assets",
      )
      checkpoint chunkTamperRes.stdout & "\n" & chunkTamperRes.stderr
      check chunkTamperRes.code != 0
      check "hash" in chunkTamperRes.stderr
      writeFile(chunkedPath, textOf(chunkedAssetBytes))
      when defined(posix):
        discard chmod(cstring(chunkedPath), Mode(0o400))
      else:
        setFilePermissions(chunkedPath, {fpUserRead})

      # Symlink / NTFS junction escape tests (top-level & nested intermediate segment; NC-P6-6 / P6-C5)
      when defined(posix):
        let aDir = derivedPath.parentDir
        discard chmod(cstring(aDir), Mode(0o700))
        let linkDir = aDir / "link_escape"
        check symlink(cstring(derivedPath), cstring(linkDir)) == 0
        defer:
          discard unlink(cstring(linkDir))
          discard chmod(cstring(aDir), Mode(0o500))
        let symRes = c.ctl(
          "module", "configure-install", "beacon_module", "--instance", instId,
          "--resource-subdir", "link_escape",
        )
        check symRes.code != 0
      elif defined(windows):
        # P6-C5: verify normalized drive-letter canonical path (zero `\\?\` prefix) and `\\?\` round-trip
        check not derivedPath.startsWith("\\\\?\\")
        check derivedPath.len >= 3 and derivedPath[1] == ':' and derivedPath[2] == '\\'
        check isNormalizedAbsPath(derivedPath)
        let extRoundTrip = winFinalPath("\\\\?\\" & derivedPath)
        check extRoundTrip.isOk and extRoundTrip.get == derivedPath

        # NC-P6-6 (a): nested intermediate NTFS junction pointing outside (even with exact signed bytes!)
        let nestedDir = derivedPath / "nested"
        let outsideNested = c.dir / "outside-nested-target"
        createDir(outsideNested)
        writeFile(outsideNested / "chunked.bin", textOf(chunkedAssetBytes))
        let backupNested = c.dir / "backup-nested"
        moveDir(nestedDir, backupNested)
        let (_, mkNestedCode) = execCmdEx(
          "cmd /c mklink /J " & quoteShell(nestedDir) & " " & quoteShell(outsideNested)
        )
        check mkNestedCode == 0
        defer:
          if dirExists(backupNested):
            discard winRemoveTreeNoFollow(nestedDir)
            moveDir(backupNested, nestedDir)
        let revBeforeJunc =
          readModuleInstallConfig(c.s).expect("read before junction").revision
        let nestedParentJunc = c.ctl(
          "module", "configure-install", "beacon_module", "--instance", instId,
          "--resource-subdir", "assets",
        )
        checkpoint nestedParentJunc.stdout & "\n" & nestedParentJunc.stderr
        check nestedParentJunc.code != 0
        check "reparse" in nestedParentJunc.stderr.toLowerAscii or
          "junction" in nestedParentJunc.stderr.toLowerAscii
        let nestedDirectJunc = c.ctl(
          "module", "configure-install", "beacon_module", "--instance", instId,
          "--resource-subdir", "assets/nested",
        )
        checkpoint nestedDirectJunc.stdout & "\n" & nestedDirectJunc.stderr
        check nestedDirectJunc.code != 0
        check "reparse" in nestedDirectJunc.stderr.toLowerAscii or
          "junction" in nestedDirectJunc.stderr.toLowerAscii
        check readModuleInstallConfig(c.s).expect("read after junction").revision ==
          revBeforeJunc
        # Restore nestedDir before top-level junction test
        check winRemoveTreeNoFollow(nestedDir).isOk
        moveDir(backupNested, nestedDir)

        # NC-P6-6 (b): top-level NTFS junction replacing `assets`
        let outsideTop = c.dir / "outside-top-target"
        createDir(outsideTop / "nested")
        writeFile(outsideTop / "hello.txt", origHello)
        writeFile(outsideTop / "nested" / "chunked.bin", textOf(chunkedAssetBytes))
        let backupTop = c.dir / "backup-top"
        moveDir(derivedPath, backupTop)
        let (_, mkTopCode) = execCmdEx(
          "cmd /c mklink /J " & quoteShell(derivedPath) & " " & quoteShell(outsideTop)
        )
        check mkTopCode == 0
        defer:
          if dirExists(backupTop):
            discard winRemoveTreeNoFollow(derivedPath)
            moveDir(backupTop, derivedPath)
        let topJunc = c.ctl(
          "module", "configure-install", "beacon_module", "--instance", instId,
          "--resource-subdir", "assets",
        )
        checkpoint topJunc.stdout & "\n" & topJunc.stderr
        check topJunc.code != 0
        check "reparse" in topJunc.stderr.toLowerAscii or
          "junction" in topJunc.stderr.toLowerAscii
        check readModuleInstallConfig(c.s).expect("read after top junction").revision ==
          revBeforeJunc
        check winRemoveTreeNoFollow(derivedPath).isOk
        moveDir(backupTop, derivedPath)

      check stopDaemonProc(d) == 0

      # Survives restart!
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      let st2 = c.ctl("module", "start", "beacon_module", "--instance", instId)
      checkpoint st2.stdout & "\n" & st2.stderr
      check st2.code == 0
      check c.reaches(d, instId, "ready")
      check stopDaemonProc(d) == 0

    test "Test 4: generic permission-profile.v3 (logos-core-nim.display), S19 without ui_views, sandboxed runtime-pinned module, read-only resource_folder (G1139), and host_channels replacement (D1-C1, D1-C2, D1-C6)":
      when not defined(linux):
        skip()
      else:
        if not sandboxSupported():
          skip()
        else:
          let c = newCase()
          check c.initWith(d1Config(withHostPrograms = true, profileV3 = true)).code == 0
          c.stock(d1Catalog, d1Objects)
          c.addAnchor("org1", orgPub1, "logos.meter", "logos.resprobe")

          var d = c.readyWithCatalog("logos.resprobe", "1.0.0")
          c.installPackage(d, "logos.resprobe", "1.0.0")

          # Create runtime-pinned SANDBOX module (D1-C1(b))
          let (cc, cj, craw) = c.ctlJson(
            "module", "create", "beacon_module", "--package", "logos.resprobe@1.0.0",
            "--placement", "sandbox", "--request-key", "d1-t4-k1",
          )
          checkpoint craw
          check cc == 0
          let instId = cj{"result"}{"instance"}.getStr

          # D1-C6 #3: checkPermissionUpdate MUST refuse host-ambient on sandbox instance!
          let badAmb = c.ctl(
            "permissions", "set", instId, "--permission", "logos-core-nim.host-ambient"
          )
          checkpoint badAmb.stdout & "\n" & badAmb.stderr
          check badAmb.code != 0
          check "sandbox" in badAmb.stderr

          # Configure resource_folder + host_channel (require_display) + logos-core-nim.display
          let (cfgCode, cfgJ, cfgRaw) = c.ctlJson(
            "module", "configure-install", "beacon_module", "--instance", instId,
            "--resource-subdir", "assets", "--resource-config-field", "resource_folder",
            "--host-channel", "surface:meter_module+display", "--permission",
            "logos-core-nim.display",
          )
          checkpoint cfgRaw
          check cfgCode == 0
          check cfgJ{"result"}{"channels_set"}.getInt == 1
          check cfgJ{"result"}{"permissions_applied"}.getBool == true
          let derivedPath = cfgJ{"result"}{"resource_folder"}.getStr

          # Start sandboxed module holding logos-core-nim.display -> authorized by S19 without ui_views (D1-C2)!
          let st = c.ctl("module", "start", "beacon_module", "--instance", instId)
          checkpoint st.stdout & "\n" & st.stderr
          check st.code == 0
          check c.reaches(d, instId, "ready")

          # Verify inside-sandbox read-only resource folder (G1133 + G1139): read OK, write DENIED!
          let probeText = findProbeOut(c.s.modulesDir)
          checkpoint "sandbox probe.out:\n" & probeText
          check ("config=" & derivedPath) in probeText
          check "read=ok:hello-d1" in probeText
          check "write=err" in probeText

          # Verify module install-config inspection & restart persistence
          let (icCode, icJ, icRaw) =
            c.ctlJson("module", "install-config", "beacon_module")
          checkpoint icRaw
          check icCode == 0
          check icJ{"result"}{"entries"}.len == 1
          check icJ{"result"}{"entries"}[0]{"host_channels"}.len == 1
          check icJ{"result"}{"entries"}[0]{"host_channels"}[0]{"name"}.getStr ==
            "surface"
          check icJ{"result"}{"entries"}[0]{"host_channels"}[0]{"require_display"}.getBool ==
            true

          check stopDaemonProc(d) == 0

          # Restart persists profile v3, resource_folder, and host_channels!
          d = c.startDaemonProc()
          c.expectReady(d)
          check c.reaches(d, PmInstance, "ready")
          let st2 = c.ctl("module", "start", "beacon_module", "--instance", instId)
          checkpoint st2.stdout & "\n" & st2.stderr
          check st2.code == 0
          check c.reaches(d, instId, "ready")

          # Stop and replace host_channels with empty set via --clear-host-channels (D1-C6 #1)
          check c.ctl("module", "stop", "beacon_module", "--instance", instId).code == 0
          check c.reaches(d, instId, "unloaded")
          let (clrChCode, clrChJ, clrChRaw) = c.ctlJson(
            "module", "configure-install", "beacon_module", "--clear-host-channels"
          )
          checkpoint clrChRaw
          check clrChCode == 0
          check clrChJ{"result"}{"channels_set"}.getInt == 0
          let (ic2Code, ic2J, _) =
            c.ctlJson("module", "install-config", "beacon_module")
          check ic2Code == 0
          check ic2J{"result"}{"entries"}[0]{"host_channels"}.len == 0
          check stopDaemonProc(d) == 0

    test "Test 5: Option A2 grant-provider-access live route/call, describe_provider, idempotency, and GPA-C2/GPA-C3 refusals":
      let c = newCase()
      check c.initWith(d1Config(withHostPrograms = false)).code == 0
      c.stock(d1Catalog, d1Objects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.resprobe", "logos.pkgcons")

      var d = c.readyWithCatalog("logos.pkgcons", "1.0.0")
      c.installPackage(d, "logos.pkgcons", "1.0.0")
      c.installPackage(d, "logos.meter", "1.0.0")

      let (cc, cj, craw) = c.ctlJson(
        "module", "create", "sensor_module", "--package", "logos.pkgcons@1.0.0",
        "--request-key", "gpa-t5-cons",
      )
      checkpoint craw
      check cc == 0
      let consInst = cj{"result"}{"instance"}.getStr

      let (p1c, p1j, p1raw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "gpa-t5-p1",
      )
      checkpoint p1raw
      check p1c == 0
      let p1Inst = p1j{"result"}{"instance"}.getStr

      check c.ctl("module", "start", "sensor_module", "--instance", consInst).code == 0
      check c.ctl("module", "start", "meter_module", "--instance", p1Inst).code == 0
      check c.reaches(d, consInst, "ready")
      check c.reaches(d, p1Inst, "ready")

      let consDir = findConsumerStateDir(c.s.modulesDir)
      check consDir.len > 0
      let p1Prov = providerIdOf(c, p1Inst)
      check p1Prov.len > 0
      writeFile(consDir / "target.txt", p1Prov)

      # Before grant: route/call and describe_provider are denied.
      let (preCallCode, _, preCallRaw) = driveConsumer(c, consInst, 1)
      checkpoint preCallRaw
      check preCallCode != 0
      let (preDescCode, _, preDescRaw) = driveConsumer(c, consInst, 2)
      checkpoint preDescRaw
      check preDescCode != 0

      # Issue grant-provider-access (default describe_provider=false)
      let (g1c, g1j, g1raw) = c.ctlJson("module", "grant-provider", consInst, p1Inst)
      checkpoint g1raw
      check g1c == 0
      check g1j{"result"}{"grants"}.len == 1
      let gid1 = g1j{"result"}{"grants"}[0].getStr
      check gid1.len > 0

      # Idempotent replay returns the exact same grant ID without duplicating.
      let (g1rCode, g1rJ, g1rRaw) =
        c.ctlJson("module", "grant-provider", consInst, p1Inst)
      checkpoint g1rRaw
      check g1rCode == 0
      check g1rJ{"result"}{"grants"}.len == 1
      check g1rJ{"result"}{"grants"}[0].getStr == gid1

      # Live route + call succeeds; describe_provider and list_modules remain denied.
      let (callCode, _, callRaw) = driveConsumer(c, consInst, 1)
      checkpoint callRaw
      check callCode == 0
      let (snapCode, snapJ, snapRaw) = readConsumerSnapshot(c, consInst)
      checkpoint snapRaw
      check snapCode == 0
      check snapJ{"result"}{"count"}.getBiggestInt == 70

      let (noDescCode, _, noDescRaw) = driveConsumer(c, consInst, 2)
      checkpoint noDescRaw
      check noDescCode != 0
      let (noListCode, _, noListRaw) = driveConsumer(c, consInst, 3)
      checkpoint noListRaw
      check noListCode != 0

      # Re-grant with --describe-provider: describe_provider now succeeds, list_modules stays denied.
      let (gdc, gdj, gdraw) =
        c.ctlJson("module", "grant-provider", consInst, p1Inst, "--describe-provider")
      checkpoint gdraw
      check gdc == 0
      check gdj{"result"}{"grants"}.len == 1
      let gidDesc = gdj{"result"}{"grants"}[0].getStr
      check gidDesc.len > 0
      check gidDesc != gid1

      let (descOkCode, _, descOkRaw) = driveConsumer(c, consInst, 2)
      checkpoint descOkRaw
      check descOkCode == 0
      let (stillNoList, _, stillNoListRaw) = driveConsumer(c, consInst, 3)
      checkpoint stillNoListRaw
      check stillNoList != 0

      # GPA-C2 refusals: non-package-backed provider & consumer (daemon-config modules), self, unknown.
      let badProvFetch = c.ctl("module", "grant-provider", consInst, FakeInstance)
      checkpoint badProvFetch.stdout & "\n" & badProvFetch.stderr
      check badProvFetch.code != 0
      check "not a package-backed instance" in badProvFetch.stderr
      let badProvPm = c.ctl("module", "grant-provider", consInst, PmInstance)
      checkpoint badProvPm.stdout & "\n" & badProvPm.stderr
      check badProvPm.code != 0
      check "not a package-backed instance" in badProvPm.stderr
      let badProvCtl = c.ctl("module", "grant-provider", consInst, CtlInstance)
      checkpoint badProvCtl.stdout & "\n" & badProvCtl.stderr
      check badProvCtl.code != 0
      check "not a package-backed instance" in badProvCtl.stderr
      let badConsFetch = c.ctl("module", "grant-provider", FakeInstance, p1Inst)
      checkpoint badConsFetch.stdout & "\n" & badConsFetch.stderr
      check badConsFetch.code != 0
      check "not a package-backed instance" in badConsFetch.stderr
      let badSelf = c.ctl("module", "grant-provider", consInst, consInst)
      check badSelf.code != 0
      check "distinct" in badSelf.stderr
      let badMissing = c.ctl("module", "grant-provider", consInst, "no-such-instance")
      check badMissing.code != 0
      check "not a package-backed instance" in badMissing.stderr

      # GPA-C3 refusals: publish-event action, unknown contract filter, empty actions.
      let badPub =
        c.ctl("module", "grant-provider", consInst, p1Inst, "--action", "publish-event")
      check badPub.code != 0
      let zeroDigest = sdkhex.toHex(newSeq[byte](32))
      let badContract =
        c.ctl("module", "grant-provider", consInst, p1Inst, "--contract", zeroDigest)
      checkpoint badContract.stdout & "\n" & badContract.stderr
      check badContract.code != 0

      # Valid contract filter succeeds and returns a grant.
      let (goodFilterCode, goodFilterJ, goodFilterRaw) = c.ctlJson(
        "module",
        "grant-provider",
        consInst,
        p1Inst,
        "--action",
        "discover",
        "--action",
        "call",
        "--contract",
        sdkhex.toHex(meterRoot),
      )
      checkpoint goodFilterRaw
      check goodFilterCode == 0
      check goodFilterJ{"result"}{"grants"}.len == 1

      # GPA-C2 TOCTOU check: mismatched pin expected_manifest_root on provider module fails closed.
      let origPins = readPackagePins(c.s).expect("readPackagePins")
      var badPins = origPins
      for i in 0 ..< badPins.pins.len:
        if badPins.pins[i].module == "meter_module":
          var wrongRoot = newSeq[byte](32)
          for j in 0 ..< 32:
            wrongRoot[j] = 0xAA'u8
          badPins.pins[i].expected_manifest_root = Opt.some(wrongRoot)
      check writePackagePins(c.s, badPins).isOk
      let badPinRoot = c.ctl("module", "grant-provider", consInst, p1Inst)
      checkpoint badPinRoot.stdout & "\n" & badPinRoot.stderr
      check badPinRoot.code != 0
      check "manifest commitment" in badPinRoot.stderr
      check writePackagePins(c.s, origPins).isOk

      check stopDaemonProc(d) == 0

    test "Test 6: GPA-C4 recordAutoGrants preservation and dual consumer/provider uninstall revocation":
      let c = newCase()
      check c.initWith(d1Config(withHostPrograms = false)).code == 0
      c.stock(d1Catalog, d1Objects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.resprobe", "logos.pkgcons")

      var d = c.readyWithCatalog("logos.pkgcons", "1.0.0")
      c.installPackage(d, "logos.pkgcons", "1.0.0")
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.resprobe", "1.0.0")

      let (cc, cj, craw) = c.ctlJson(
        "module", "create", "sensor_module", "--package", "logos.pkgcons@1.0.0",
        "--request-key", "gpa-t6-cons",
      )
      checkpoint craw
      check cc == 0
      let consInst = cj{"result"}{"instance"}.getStr

      let (p1c, p1j, p1raw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "gpa-t6-p1",
      )
      checkpoint p1raw
      check p1c == 0
      let p1Inst = p1j{"result"}{"instance"}.getStr

      let (p2c, p2j, p2raw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "gpa-t6-p2",
      )
      checkpoint p2raw
      check p2c == 0
      let p2Inst = p2j{"result"}{"instance"}.getStr

      let (p3c, p3j, p3raw) = c.ctlJson(
        "module", "create", "beacon_module", "--package", "logos.resprobe@1.0.0",
        "--request-key", "gpa-t6-p3",
      )
      checkpoint p3raw
      check p3c == 0
      let p3Inst = p3j{"result"}{"instance"}.getStr

      check c.ctl("module", "start", "sensor_module", "--instance", consInst).code == 0
      check c.ctl("module", "start", "meter_module", "--instance", p1Inst).code == 0
      check c.ctl("module", "start", "meter_module", "--instance", p2Inst).code == 0
      check c.reaches(d, consInst, "ready")
      check c.reaches(d, p1Inst, "ready")
      check c.reaches(d, p2Inst, "ready")

      let consDir = findConsumerStateDir(c.s.modulesDir)
      check consDir.len > 0
      let p1Prov = providerIdOf(c, p1Inst)
      let p2Prov = providerIdOf(c, p2Inst)
      check p1Prov.len > 0 and p2Prov.len > 0 and p1Prov != p2Prov

      # Capture consumer's initial onInstanceCreated grants.
      let baseDoc = readAutoGrants(c.s).expect("baseDoc")
      let baseConsGrants = baseDoc.getOrDefault(consInst)
      check baseConsGrants.len >= 2

      # Grant consumer -> p1, p2, and p3 (distinct package).
      let (g1c, g1j, g1raw) = c.ctlJson("module", "grant-provider", consInst, p1Inst)
      checkpoint g1raw
      check g1c == 0
      let g1 = g1j{"result"}{"grants"}[0].getStr

      let (g2c, g2j, g2raw) = c.ctlJson("module", "grant-provider", consInst, p2Inst)
      checkpoint g2raw
      check g2c == 0
      let g2 = g2j{"result"}{"grants"}[0].getStr

      let (g3c, g3j, g3raw) = c.ctlJson("module", "grant-provider", consInst, p3Inst)
      checkpoint g3raw
      check g3c == 0
      let g3 = g3j{"result"}{"grants"}[0].getStr

      # GPA-C4: ALL grants (base onInstanceCreated + g1 + g2 + g3) MUST be preserved!
      let afterGrants = readAutoGrants(c.s).expect("afterGrants")
      let consAll = afterGrants.getOrDefault(consInst)
      check consAll.len == baseConsGrants.len + 3
      for bg in baseConsGrants:
        check bg in consAll
      check g1 in consAll
      check g2 in consAll
      check g3 in consAll

      # Both p1 and p2 are callable by consInst.
      writeFile(consDir / "target.txt", p1Prov)
      check driveConsumer(c, consInst, 1)[0] == 0
      writeFile(consDir / "target.txt", p2Prov)
      check driveConsumer(c, consInst, 1)[0] == 0

      # Revoke on provider1 (--instance p1Inst): revokes p1Inst's grants + g1 ONLY;
      # consInst's onInstanceCreated grants, g2, and g3 remain intact!
      let (rp1Code, rp1J, rp1Raw) =
        c.ctlJson("revoke-auto-grants", "--instance", p1Inst)
      checkpoint rp1Raw
      check rp1Code == 0
      check rp1J{"result"}{"revoked_grants"}.getInt >= 3

      let afterP1 = readAutoGrants(c.s).expect("afterP1")
      check not afterP1.hasKey(p1Inst)
      let consAfterP1 = afterP1.getOrDefault(consInst)
      check consAfterP1.len == baseConsGrants.len + 2
      for bg in baseConsGrants:
        check bg in consAfterP1
      check g1 notin consAfterP1
      check g2 in consAfterP1
      check g3 in consAfterP1

      # Live verification: p1 route/call NOW FAILS, while p2 STILL SUCCEEDS!
      writeFile(consDir / "target.txt", p1Prov)
      check driveConsumer(c, consInst, 1)[0] != 0
      writeFile(consDir / "target.txt", p2Prov)
      check driveConsumer(c, consInst, 1)[0] == 0

      # Revoke on provider3 by PACKAGE (--package logos.resprobe): revokes p3Inst + g3.
      let (rp3Code, rp3J, rp3Raw) =
        c.ctlJson("revoke-auto-grants", "--package", "logos.resprobe")
      checkpoint rp3Raw
      check rp3Code == 0
      check rp3J{"result"}{"revoked_grants"}.getInt >= 2
      let afterP3 = readAutoGrants(c.s).expect("afterP3")
      check not afterP3.hasKey(p3Inst)
      let consAfterP3 = afterP3.getOrDefault(consInst)
      check consAfterP3.len == baseConsGrants.len + 1
      for bg in baseConsGrants:
        check bg in consAfterP3
      check g2 in consAfterP3
      check g3 notin consAfterP3

      # Revoke on consumer (--instance consInst): revokes ALL remaining grants (base + g2) cleanly!
      let (rcCode, rcJ, rcRaw) = c.ctlJson("revoke-auto-grants", "--instance", consInst)
      checkpoint rcRaw
      check rcCode == 0
      check rcJ{"result"}{"revoked_grants"}.getInt == baseConsGrants.len + 1

      let afterCons = readAutoGrantsFull(c.s).expect("afterCons")
      check not afterCons.entries.hasKey(consInst)
      check afterCons.providerGrants.len == 0
      check afterCons.entries.hasKey(p2Inst)

      # Live verification: p2 route/call NOW FAILS; second-side uninstall on p2Inst is clean & idempotent!
      writeFile(consDir / "target.txt", p2Prov)
      check driveConsumer(c, consInst, 1)[0] != 0
      let (rp2Code, _, rp2Raw) = c.ctlJson("revoke-auto-grants", "--instance", p2Inst)
      checkpoint rp2Raw
      check rp2Code == 0
      check readAutoGrantsFull(c.s).expect("final").entries.len == 0

      check stopDaemonProc(d) == 0

    test "[IMPL-DECISION G1461] an app that rules allow and deny is removed and installed again; its name from another signer gets the deny alone":
      func control(methods: varargs[string]): LcnApScope =
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_runtime_control,
          arm_lcn_Ap_runtime_control: LcnApRuntimeControl(
            methods: Opt.some(
              @methods.mapIt(LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: it))
            )
          ),
        )

      # As a person allows an app, with its package and signer, and denies one, by
      # the name alone.
      var allowed = callerRule(meterRoot).arm_lcn_Ap_allow
      allowed.subject = LcnApSubject(
        modules: Opt.some(@["sensor_module"]),
        packages: Opt.some(@["logos.pkgcons"]),
        signers: Opt.some(@[@orgPub1]),
      )
      allowed.scopes.add(
        control("close_route", "describe_provider", "establish_route", "renew_route")
      )
      sortSet(allowed.scopes)
      let rules = @[
        LcnApRule(kind: LcnApRuleKind.lcn_Ap_allow, arm_lcn_Ap_allow: allowed),
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_deny,
          arm_lcn_Ap_deny: LcnApDeny(
            subject: LcnApSubject(modules: Opt.some(@["sensor_module"])),
            scopes: @[control("describe_provider")],
          ),
        ),
      ]
      let c = newCase()
      check c.initWith(
        baseConfig(
          allowPins = true,
          catalogDoc = d1Catalog,
          extraRules = @[permUpdateRule()] & rules,
        )
      ).code == 0
      c.stock(d1Catalog, d1Objects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.pkgcons")
      c.addAnchor("org2", orgPub2, "logos.pkgcons-other")
      var d = c.readyWithCatalog("logos.pkgcons", "1.0.0")
      c.installPackage(d, "logos.meter", "1.0.0")

      proc make(module, package: string): string =
        let (code, j, raw) =
          c.ctlJson("module", "create", module, "--package", package & "@1.0.0")
        checkpoint raw
        check code == 0
        result = j{"result"}{"instance"}.getStr
        check c.ctl("module", "start", module, "--instance", result).code == 0
        check c.reaches(d, result, "ready")

      proc app(package: string): string =
        ## The app from `package`, aimed at the meter.
        c.installPackage(d, package, "1.0.0")
        result = make("sensor_module", package)

      let meter = make("meter_module", "logos.meter")

      proc drives(instance: string, what: int): bool =
        let dir = findConsumerStateDir(c.s.modulesDir)
        check dir.len > 0
        if dir.len == 0:
          return false
        writeFile(dir / "target.txt", providerIdOf(c, meter))
        let (code, _, raw) = driveConsumer(c, instance, what)
        checkpoint raw
        code == 0

      proc remove(instance, package: string) =
        check c.ctl("module", "stop", "sensor_module", "--instance", instance).code == 0
        check c.ctl("module", "retire", instance).code == 0
        discard c.ctl("revoke-auto-grants", "--instance", instance)
        check c.ctl("clear-package-pin", "sensor_module").code == 0
        let r = c.ctl("package", "remove", package, "1.0.0", "--even-if-held")
        checkpoint r.stdout & r.stderr
        check r.code == 0
        removeDir(findConsumerStateDir(c.s.modulesDir))

      const (Call, Describe) = (1, 2)
      var one = app("logos.pkgcons")
      for again in [false, true]:
        # No grant: the allow gives the call, and the deny takes what it names.
        checkpoint "again: " & $again
        check one.drives(Call)
        check not one.drives(Describe)
        if not again:
          one.remove("logos.pkgcons")
          one = app("logos.pkgcons")

      # A start takes the stored pins under the same rules.
      check stopDaemonProc(d) == 0
      d = c.readyWithCatalog("logos.pkgcons-other", "1.0.0")
      check c.ctl("module", "start", "sensor_module", "--instance", one).code == 0
      check c.reaches(d, one, "ready")
      check "replayed pin sensor_module -> logos.pkgcons@1.0.0" in d.errText

      # Another signer's package under the name: nothing from the allow. A grant of
      # its own opens the call, and the deny still holds.
      check c.ctl("module", "start", "meter_module", "--instance", meter).code == 0
      check c.reaches(d, meter, "ready")
      one.remove("logos.pkgcons")
      let other = app("logos.pkgcons-other")
      check not other.drives(Call)
      check not other.drives(Describe)
      let (gc, _, graw) =
        c.ctlJson("module", "grant-provider", other, meter, "--describe-provider")
      checkpoint graw
      check gc == 0
      check other.drives(Call)
      check not other.drives(Describe)
      check stopDaemonProc(d) == 0
