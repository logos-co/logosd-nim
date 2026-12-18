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
  import logos_sdk_common/commitment
  import logos_core/sandbox
  import logos_core/pm/store
  import ../logos_daemon/moduleinstall

  when defined(posix):
    import std/posix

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
    beaconRoot = @(
      acceptContractSet(readFile(fixtureDir / "beacon_module.cddl"))
      .expect("beacon contract").primary.root
    )
    emptyMapCbor = encodeCbor(cborMap())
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
        ("bad-bin", "module-binary", "bad/native.bin", bytesOf("not-a-resource")),
      ],
      withConfig = true,
    )
    d1Objects = baseObjects & @[("resprobe-1.0.0", resProbe100)]
    d1Catalog = catalogBytes(
      [
        entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
        entryOf("logos.meter", "2.0.0", locator = "fetch-fake/state/meter-2.0.0"),
        entryOf("logos.resprobe", "1.0.0", locator = "fetch-fake/state/resprobe-1.0.0"),
      ]
    )

  proc findProbeOut(modulesDir: string): string =
    for kind, path in walkDir(modulesDir):
      if kind == pcDir and fileExists(path / "probe.out"):
        return readFile(path / "probe.out")
    ""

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

      # Verify durable file mode 0600 on POSIX
      when defined(posix):
        var st: Stat
        check lstat(cstring(c.s.moduleInstallConfigPath), st) == 0
        check (int(st.st_mode) and 0o777) == 0o600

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

      # Symlink escape test on POSIX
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

      check stopDaemonProc(d) == 0

      # Survives restart!
      d = c.startDaemonProc()
      c.expectReady(d)
      let st2 = c.ctl("module", "start", "beacon_module", "--instance", instId)
      checkpoint st2.stdout & "\n" & st2.stderr
      check st2.code == 0
      check c.reaches(d, instId, "ready")
      check stopDaemonProc(d) == 0

    test "Test 4: generic permission-profile.v3 (logos-core-nim.display), S19 without ui_views, sandboxed runtime-pinned module, read-only resource_folder (G1139), and host_channels replacement (D1-C1, D1-C2, D1-C6)":
      when not defined(posix):
        skip()
      else:
        if not sandboxSupported():
          skip()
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
        check icJ{"result"}{"entries"}[0]{"host_channels"}[0]{"name"}.getStr == "surface"
        check icJ{"result"}{"entries"}[0]{"host_channels"}[0]{"require_display"}.getBool ==
          true

        check stopDaemonProc(d) == 0

        # Restart persists profile v3, resource_folder, and host_channels!
        d = c.startDaemonProc()
        c.expectReady(d)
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
        let (ic2Code, ic2J, _) = c.ctlJson("module", "install-config", "beacon_module")
        check ic2Code == 0
        check ic2J{"result"}{"entries"}[0]{"host_channels"}.len == 0
        check stopDaemonProc(d) == 0
