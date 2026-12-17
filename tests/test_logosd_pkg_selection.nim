## End-to-end daemon tests for Step 5-8: package-backed module selection,
## PM-first ordering, `logosctl module create --package`, durable pin store &
## offline `logosctl pin`, Option 2 auto-grants + async retire revocation,
## signer rotation & `state_transfers` upgrades, and `logosctl grant issue`
## through `lcn_call` (S15).

when defined(posix) or defined(windows):
  import std/[algorithm, json, monotimes, os, sequtils, strutils, tables, times]
  import unittest2
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/[accept, surface]
  from logos_sdk_common/iface/outcome import ErrorCode
  import logos_sdk_common/pins
  import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/base/hex
  import logos_sdk/contracts/generated/lcn_NS_storage_fetch_types
  from logos_core/pm/contractset import pmContractSet
  import logos_sdk_common/testing/[specdata, testdirs]
  import logos_sdk/testing/kitbuild
  import logos_core/crypto/slhdsa
  import logos_core/package/[lgx, manifest, signing]
  import logos_core/durable
  from logos_core/authority/scopes import sortSet
  import
    logos_core/testing/[
      childbuild, modulehostbuild, pmbuild, pmfixture, sanitizerenv, shortdir, slowdown
    ]
  import
    ../logos_daemon/
      [compose, config, daemon_config_types, packagepins, session, sessioninit]
  import ../logos_daemon/ui_views/[pairs, ui_view_types, uiresource, wire]
  import logos_core/transport/io/sock
  import ./support/[clibuild, daemonbuild, daemonproc, testbounds, viewbuild]
  when defined(posix):
    from std/posix import nil

  const
    ReadyMs = 120_000 * Slow
    StopDeadlineMs = 10_000 * Slow
    StopMs = 3 * StopDeadlineMs
    HostsGoneMs = 10_000 * Slow
    CtlRunMs = 120_000 * Slow ## one logosctl run, ended past it
    CtlTimeout = $(100_000 * Slow)
      ## [IMPL] logosctl's --timeout, as test_local_store's: scaled as the waits here are
      ## and under `CtlRunMs`, so a late command ends with logosctl's own answer. Its 65 s
      ## default is the command's whole call deadline (DAEMON.md §7a, §14): the first
      ## install of logos.meter ran past it under ThreadSanitizer (daemon CI 47473516117,
      ## tsan 1/2), and the case's later waits failed with it.
    FakeInstance = "fetch-1"
    FakeState = "fetch-1"
    PmState = "pm"
    CatalogName = "catalog"
    Hosts = [
      ("linux-x86_64", "linux", "x86_64"),
      ("linux-aarch64", "linux", "aarch64"),
      ("darwin-aarch64", "darwin", "aarch64"),
      ("darwin-x86_64", "darwin", "x86_64"),
      ("windows-x86_64", "windows", "x86_64"),
    ]

  func hexOf(bytes: openArray[byte]): string =
    for b in bytes:
      result.add(toHex(b, 2).toLowerAscii)

  proc fileBytes(path: string): seq[byte] =
    let s = readFile(path)
    result = newSeq[byte](s.len)
    if s.len > 0:
      copyMem(addr result[0], unsafeAddr s[0], s.len)

  proc digestOfFile(path: string): seq[byte] =
    let bytes = fileBytes(path)
    @(blake3(bytes))

  proc textOf(bytes: openArray[byte]): string =
    result = newString(bytes.len)
    if bytes.len > 0:
      copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)

  proc bytesOf(s: string): seq[byte] =
    result = newSeq[byte](s.len)
    if s.len > 0:
      copyMem(addr result[0], unsafeAddr s[0], s.len)

  func commitmentCbor(root: seq[byte]): CborValue =
    cborMap(
      (cbor("commitment_model"), cbor(CommitmentModelId)),
      (cbor("schema_root"), cbor(root)),
      (cbor("hash_profile"), cbor(HashProfileId)),
      (cbor("hash_suite"), cbor(HashSuiteId)),
    )

  proc buildModuleLgx(
      pkgName, pkgVersion, modName, artId: string,
      binBytes: seq[byte],
      primaryRoot: seq[byte],
      kid: string,
      key: SecretKey,
      extra: seq[(string, string, string, seq[byte])] = @[],
  ): seq[byte] =
    ## `extra`: more artifacts, each (id, kind, path, bytes).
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
      (cbor("primary_contract"), commitmentCbor(primaryRoot)),
      (
        cbor("requested_permissions"),
        cborArray(
          cborMap(
            (cbor("permission"), cbor("logos-core-nim.host-ambient")),
            (cbor("constraints"), cbor(encodeCbor(cborMap()))),
            (cbor("reason"), cbor("package selection test")),
          )
        ),
      ),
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
    # A manifest lists its artifacts in id order.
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
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    hostExe = moduleHostProgram()
    cliArt = cliArtifact()
    fakeLib = buildKitLibrary("fetch_fake_impl.nim", "lpsfake")
    meterLib = buildKitLibrary("meter_impl.nim", "lpsmeter")
    watchLib = buildKitLibrary("watch_impl.nim", "lpswatch")
    probeLib = buildKitLibrary("daemon_sandbox_probe_impl.nim", "lpsprobe")
    pmLib = pmLibrary()
    fakeRoot = @(
      acceptContractSet(
        readFile(fixtureDir / "fetch_fake_module.cddl"),
        [readFile(sdkContractDir / "lcn_storage_fetch.cddl")],
      )
      .expect("fetch_fake contract").primary.root
    )
    meterSet =
      acceptContractSet(mirror("IFC/3.9.1.module.cddl")).expect("meter contract")
    meterRoot = @(meterSet.primary.root)
    meterSchema =
      encodeCbor(schemaResponse(meterSet, meterSet.primary.root).expect("meter schema"))
    watchRoot = @(
      acceptContractSet(readFile(fixtureDir / "watch_module.cddl"))
      .expect("watch contract").primary.root
    )
    beaconRoot = @(
      acceptContractSet(readFile(fixtureDir / "beacon_module.cddl"))
      .expect("the beacon_module contract set").primary.root
    )
    meterBytes = fileBytes(meterLib)
    watchBytes = fileBytes(watchLib)
    (orgKey1, orgPub1) = testKey(31)
    (orgKey2, orgPub2) = testKey(32)
    meter100 = buildModuleLgx(
      "logos.meter", "1.0.0", "meter_module", "meter", meterBytes, meterRoot, "org1",
      orgKey1,
    )
    meter100Key2 = buildModuleLgx(
      "logos.meter", "1.0.0", "meter_module", "meter", meterBytes, meterRoot, "org2",
      orgKey2,
    )
    meter200 = buildModuleLgx(
      "logos.meter", "2.0.0", "meter_module", "meter", meterBytes, meterRoot, "org1",
      orgKey1,
    )
    other100 = buildModuleLgx(
      "logos.other", "1.0.0", "meter_module", "meter", meterBytes, meterRoot, "org1",
      orgKey1,
    )
    watch100 = buildModuleLgx(
      "logos.watch", "1.0.0", "watch_module", "watch", watchBytes, watchRoot, "org1",
      orgKey1,
    )
    baseObjects = @[
      ("meter-1.0.0", meter100),
      ("meter-2.0.0", meter200),
      ("other-1.0.0", other100),
      ("watch-1.0.0", watch100),
    ]
    baseCatalog = catalogBytes(
      [
        entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
        entryOf("logos.meter", "2.0.0", locator = "fetch-fake/state/meter-2.0.0"),
        entryOf("logos.other", "1.0.0", locator = "fetch-fake/state/other-1.0.0"),
        entryOf("logos.watch", "1.0.0", locator = "fetch-fake/state/watch-1.0.0"),
      ]
    )
    uiMeta = encodeCbor(
      cborMap(
        (cbor("schema"), cbor(UiAppMetaSchema)),
        (cbor("display_name"), cbor("UI Meter")),
        (cbor("backend_module"), cbor("meter_module")),
        (cbor("main_qml"), cbor("Main.qml")),
        (cbor("app_id"), cbor("logos.uimeter")),
      )
    )
    uiMeter100 = buildModuleLgx(
      "logos.uimeter",
      "1.0.0",
      "meter_module",
      "meter",
      meterBytes,
      meterRoot,
      "org1",
      orgKey1,
      extra = @[
        (UiAppMetaId, "data", "ui/basecamp-app.cbor", uiMeta),
        (
          "qml-main",
          "resource",
          "ui/qml/Main.qml",
          bytesOf("import QtQuick\nItem {}\n"),
        ),
      ],
    )
    uiPlug100 = buildModuleLgx(
      "logos.uiplug",
      "1.0.0",
      "watch_module",
      "watch",
      watchBytes,
      watchRoot,
      "org1",
      orgKey1,
      extra = @[
        (
          UiAppMetaId,
          "data",
          "ui/basecamp-app.cbor",
          encodeCbor(
            cborMap(
              (cbor("schema"), cbor(UiAppMetaSchema)),
              (cbor("backend_module"), cbor("watch_module")),
            )
          ),
        ),
        (
          "qml-dir",
          "resource",
          "ui/qml/qmldir",
          bytesOf("module UiPlug\nplugin uiplug\n"),
        ),
      ],
    )
    uiObjects =
      baseObjects & @[("uimeter-1.0.0", uiMeter100), ("uiplug-1.0.0", uiPlug100)]
    # [Fable's view-stub-rule review §1] What the view reaches past a check of
    # `resource` artifacts with ASCII spaces: a `qmldir` spaced with a Unicode
    # space, which Qt splits words on, and a `qmldir` or a library packed as
    # `data`. Each (package, why it is refused, its LGX).
    uiOddPackages = block:
      let meta = encodeCbor(
        cborMap(
          (cbor("schema"), cbor(UiAppMetaSchema)),
          (cbor("backend_module"), cbor("watch_module")),
        )
      )
      var r: seq[(string, string, seq[byte])]
      for (pkg, kind, path, bytes, why) in [
        (
          "logos.uinbsp",
          "resource",
          "ui/qml/qmldir",
          bytesOf("module UiPlug\nplugin\u00A0uiplug\n"),
          "holds a byte outside ASCII",
        ),
        (
          "logos.uiideo",
          "resource",
          "ui/qml/qmldir",
          bytesOf("module UiPlug\n\u3000plugin uiplug\n"),
          "holds a byte outside ASCII",
        ),
        (
          "logos.uidqmldir",
          "data",
          "ui/qml/qmldir",
          bytesOf("module UiPlug\nplugin uiplug\n"),
          "loads a native plugin",
        ),
        ("logos.uidlib", "data", "ui/qml/uiplug.bin", watchBytes, "is native code"),
        # [Fable's review of Q1's item 5 plan] a library packed as data: a fat
        # file whose table has 64-bit offsets and sizes (FAT_MAGIC_64), in both
        # byte orders, under a name that is no library's: a minimal header with
        # one arm64 slice
        (
          "logos.uifat64",
          "data",
          "ui/qml/uiplug.bin",
          @[0xCA'u8, 0xFE, 0xBA, 0xBF, 0, 0, 0, 1, 1, 0, 0, 0x0C, 0, 0, 0, 0] &
            @[0'u8, 0, 0, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, 0x10, 0] &
            @[0'u8, 0, 0, 14, 0, 0, 0, 0],
          "is native code",
        ),
        (
          "logos.uifat64le",
          "data",
          "ui/qml/uiplug.bin",
          @[0xBF'u8, 0xBA, 0xFE, 0xCA, 1, 0, 0, 0, 0x0C, 0, 0, 1, 0, 0, 0, 0] &
            @[0'u8, 0x40, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0] &
            @[14'u8, 0, 0, 0, 0, 0, 0, 0],
          "is native code",
        ),
        # [Fable's review of the qmldir fix §1] an app's own copy of a listed
        # Qt module's folder, with a plugin line
        (
          "logos.uiqtlayouts",
          "resource",
          "ui/qml/QtQuick/Layouts/qmldir",
          bytesOf("module QtQuick.Layouts\nplugin qquicklayoutsplugin\n"),
          "loads a native plugin",
        ),
        # [Fable's review of the view-windows branch §3] a `qmldir` packed as
        # data, its name with U+200C, which HFS+ ignores: it opens there as
        # `qmldir`, past the name check
        (
          "logos.uizwnj",
          "data",
          "ui/qml/qml\u200Cdir",
          bytesOf("module UiPlug\nplugin uiplug\n"),
          "has U+200C in its name",
        ),
        # [Fable's view-stub-rule review §3] compiled QML, which Qt's disk
        # cache would load in place of `Main.qml`
        (
          "logos.uiqmlc",
          "resource",
          "ui/qml/Main.qmlc",
          bytesOf("qv4cdata"),
          "is compiled QML",
        ),
      ]:
        r.add(
          (
            pkg,
            why,
            buildModuleLgx(
              pkg,
              "1.0.0",
              "watch_module",
              "watch",
              watchBytes,
              watchRoot,
              "org1",
              orgKey1,
              extra = @[
                (UiAppMetaId, "data", "ui/basecamp-app.cbor", meta),
                ("ui-file", kind, path, bytes),
              ],
            ),
          )
        )
      r
    uiOddCatalog = block:
      var entries: seq[typeof(entryOf("", ""))]
      for (pkg, _, _) in uiOddPackages:
        entries.add(
          entryOf(pkg, "1.0.0", locator = "fetch-fake/state/" & pkg & "-1.0.0")
        )
      catalogBytes(entries)
    uiCatalog = catalogBytes(
      [
        entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
        entryOf("logos.uimeter", "1.0.0", locator = "fetch-fake/state/uimeter-1.0.0"),
        entryOf("logos.uiplug", "1.0.0", locator = "fetch-fake/state/uiplug-1.0.0"),
      ]
    )
    # [G1050] the same app, name and version, from another publisher
    uiMeter100Key2 = buildModuleLgx(
      "logos.uimeter",
      "1.0.0",
      "meter_module",
      "meter",
      meterBytes,
      meterRoot,
      "org2",
      orgKey2,
      extra = @[
        (UiAppMetaId, "data", "ui/basecamp-app.cbor", uiMeta),
        (
          "qml-main",
          "resource",
          "ui/qml/Main.qml",
          bytesOf("import QtQuick\nItem {}\n"),
        ),
      ],
    )
    uiObjects2 = uiObjects & @[("uimeter2-1.0.0", uiMeter100Key2)]
    uiCatalog2 = catalogBytes(
      [
        entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
        entryOf("logos.uimeter", "1.0.0", locator = "fetch-fake/state/uimeter2-1.0.0"),
        entryOf("logos.uiplug", "1.0.0", locator = "fetch-fake/state/uiplug-1.0.0"),
      ],
      sequence = 2'u64,
    )
    # [G1050; Fable's Stage 2 recheck, addendum 2] the same app, name, version
    # and publisher, with other bytes: another manifest commitment
    uiMeter100Other = buildModuleLgx(
      "logos.uimeter",
      "1.0.0",
      "meter_module",
      "meter",
      meterBytes,
      meterRoot,
      "org1",
      orgKey1,
      extra = @[
        (UiAppMetaId, "data", "ui/basecamp-app.cbor", uiMeta),
        (
          "qml-main",
          "resource",
          "ui/qml/Main.qml",
          bytesOf("import QtQuick\nItem { objectName: \"other\" }\n"),
        ),
      ],
    )
    uiCatalogOther = catalogBytes(
      [
        entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
        entryOf(
          "logos.uimeter", "1.0.0", locator = "fetch-fake/state/uimeter-other-1.0.0"
        ),
        entryOf("logos.uiplug", "1.0.0", locator = "fetch-fake/state/uiplug-1.0.0"),
      ],
      sequence = 3'u64,
    )
    # the first catalog's entries again, at a later sequence
    uiCatalogBack = catalogBytes(
      [
        entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
        entryOf("logos.uimeter", "1.0.0", locator = "fetch-fake/state/uimeter-1.0.0"),
        entryOf("logos.uiplug", "1.0.0", locator = "fetch-fake/state/uiplug-1.0.0"),
      ],
      sequence = 4'u64,
    )
    viewArt = viewArtifact()
    rotatedObjects = @[("meter-1.0.0", meter100Key2), ("meter-2.0.0", meter200)]
    rotatedCatalog = catalogBytes(
      [
        entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
        entryOf("logos.meter", "2.0.0", locator = "fetch-fake/state/meter-2.0.0"),
      ],
      sequence = 2'u64,
    )

  var cases = 0
  var children: seq[Child]

  proc pmArtifactOf(path = pmLib): LcnAppArtifact =
    LcnAppArtifact(
      id: "logos_package_manager", local_path: path, hash: digestOfFile(path)
    )

  type Case = object
    dir: string
    s: Session

  proc newCase(): Case =
    inc cases
    result.dir = makeShortBase(
      "lps" & $cases,
      deepest = "/s/run/ep/12345678/logos_logos_package_manager.sock",
      perCase = true,
    )
    result.s = Session(dir: result.dir / "s")

  proc ctl(c: Case, args: varargs[string]): Ran =
    runOnce(
      ctlExe,
      @["--session-dir", c.s.dir, "--text", "--timeout", CtlTimeout] & @args,
      c.dir,
      timeoutMs = CtlRunMs,
    )

  proc ctlJson(c: Case, args: varargs[string]): (int, JsonNode, string) =
    let r = runOnce(
      ctlExe,
      @["--session-dir", c.s.dir, "--json", "--timeout", CtlTimeout] & @args,
      c.dir,
      timeoutMs = CtlRunMs,
    )
    var j = newJNull()
    try:
      j = parseJson(r.stdout)
    except CatchableError:
      discard
    (r.code, j, r.stdout & "\n" & r.stderr)

  proc callJson(c: Case, args: varargs[string]): (int, JsonNode, string) =
    c.ctlJson(@["call"] & @args)

  proc moduleOf(c: Case, instance: string): JsonNode =
    let (code, j, _) = c.ctlJson("module", "ls")
    if code != 0 or j.kind != JObject:
      return nil
    for m in j{"result"}{"modules"}.getElems:
      if m{"instance"}.getStr == instance:
        return m
    nil

  proc stateOf(c: Case, instance: string): string =
    c.moduleOf(instance){"state"}.getStr

  proc hostedEntry(
      instance, module, lib: string,
      root: seq[byte],
      state: string,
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
      state_assignment: Opt.some(state),
    )
    if implements.len > 0:
      var cs: seq[SchemaCommitment]
      for r in implements:
        cs.add(SchemaCommitment(schema_root: r))
      result.implements = Opt.some(cs)

  proc pkgModuleEntry(
      instance, module, pkgName, pkgVer: string, state = Opt.none(string)
  ): LcnAppModule =
    LcnAppModule(
      instance: instance,
      module: module,
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_package,
        arm_Process_package: LcnAppImplementationARProcessPackageMap(
          package: LcnAppPackagePin(package: pkgName, version: pkgVer)
        ),
      ),
      state_assignment: state,
    )

  proc callerRule(root: seq[byte], discoverOnly = false): LcnApRule =
    var actions = @[LcnApAction(kind: LcnApActionKind.Discover)]
    if not discoverOnly:
      actions.add(LcnApAction(kind: LcnApActionKind.Establish_route))
      actions.add(LcnApAction(kind: LcnApActionKind.Renew_route))
      actions.add(LcnApAction(kind: LcnApActionKind.Call))
    sortSet(actions)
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
    )

  proc baseConfig(
      allowPins = false,
      catalogDoc = baseCatalog,
      extraModules: seq[LcnAppModule] = @[],
      extraStart: seq[string] = @[],
      extraRules: seq[LcnApRule] = @[],
  ): LcnDaemonConfig =
    result = defaultDaemonConfig("assigned-by-init")
    result.runtime.module_host = Opt.some(hostExe)
    result.runtime.module_host_env = Opt.some(@SanitizerEnv)
    result.withTestBounds() # [G951] the views' routes, and lcn_call's
    when Slow > 1:
      result.runtime.stop_deadline_ms = Opt.some(uint32(StopDeadlineMs))
      result.runtime.shutdown_grace_ms = Opt.some(uint32(StopDeadlineMs))
    var mods = @[
      hostedEntry(
        FakeInstance,
        "fetch_fake_module",
        fakeLib,
        fakeRoot,
        FakeState,
        implements = @[@LcnStorageFetchRoot],
      )
    ]
    for m in extraModules:
      mods.add(m)
    result.modules = Opt.some(mods)
    var o = result.orchestration.get(LcnDcOrchestration())
    var starts = @[FakeInstance]
    for s in extraStart:
      starts.add(s)
    o.start = Opt.some(starts)
    result.orchestration = Opt.some(o)
    result.package_manager = Opt.some(
      LcnDcPackageManager(
        state: PmState,
        artifact: Opt.some(pmArtifactOf()),
        storage:
          @[daemon_config_types.LcnPmBinding(binding: "main", instance: FakeInstance)],
        catalog: daemon_config_types.LcnPmCatalogRef(
          storage: "main",
          `object`: bytesOf("fetch-fake/state/" & CatalogName),
          digest: @(blake3(catalogDoc)),
        ),
        allow_runtime_pins: (if allowPins: Opt.some(true) else: Opt.none(bool)),
      )
    )
    var rules =
      @[callerRule(fakeRoot), callerRule(@LcnStorageFetchRoot, discoverOnly = true)]
    for r in extraRules:
      rules.add(r)
    sortSet(rules)
    result.policy.arm_Capability_authority.rules = rules
    result.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))

  proc initWith(c: Case, dc: LcnDaemonConfig): Ran =
    let path = c.dir / "config.cbor"
    writeFile(path, textOf(dc.encode.expect("config encodes")))
    c.ctl("init", "--config", "@" & path)

  proc editConfig(c: Case, edit: proc(dc: var LcnDaemonConfig)) =
    var (dc, _) = readDaemonConfig(c.s).expect("daemon-config")
    edit(dc)
    check writeAtomic(c.s.dir, DaemonConfigName, dc.encode.expect("bytes")).isOk

  proc stock(
      c: Case, catalogDoc = baseCatalog, objs: seq[(string, seq[byte])] = baseObjects
  ) =
    let fake = c.s.modulesDir / FakeState
    for d in [c.s.stateDir, c.s.modulesDir, fake, fake / "objects"]:
      check ensurePrivateDir(d).isOk
    writeFile(fake / "objects" / CatalogName, textOf(catalogDoc))
    for (name, bytes) in objs:
      writeFile(fake / "objects" / name, textOf(bytes))

  proc addAnchor(c: Case, kid: string, pub: openArray[byte], names: varargs[string]) =
    let r =
      c.ctl(@["trust", "anchor", "add", "--kid", kid, "--key", hexOf(pub)] & @names)
    checkpoint r.stdout & "\n" & r.stderr
    check r.code == 0

  proc startDaemonProc(c: Case): Child =
    result =
      spawnChild(dExe, ["--session-dir", c.s.dir], c.dir, "logosd" & $children.len)
    children.add(result)

  proc stopDaemonProc(d: Child): int =
    result = stopChild(d, StopMs)
    if result != 0:
      checkpoint("logosd stderr:\n" & d.errText)

  proc expectReady(c: Case, d: Child) =
    let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
    while getMonoTime() < until and d.alive:
      if entryExists(c.s.socketPath()) and c.ctl("status").code == 0:
        return
      sleep(20)
    checkpoint("logosd stderr:\n" & d.errText)
    fail()

  proc eventually(what: string, d: Child, cond: proc(): bool): bool =
    let until = getMonoTime() + initDuration(milliseconds = ReadyMs)
    while getMonoTime() < until:
      if cond():
        return true
      sleep(50)
    checkpoint("waited for " & what & "; logosd stderr:\n" & d.errText)
    false

  proc reaches(c: Case, d: Child, instance, state: string): bool =
    eventually(
      instance & " -> " & state,
      d,
      proc(): bool =
        c.stateOf(instance) == state,
    )

  proc readyWithCatalog(c: Case, pkgCheck = "logos.meter", verCheck = "1.0.0"): Child =
    result = c.startDaemonProc()
    c.expectReady(result)
    check c.reaches(result, PmInstance, "ready")
    let (rc, j, raw) = c.callJson(
      "fetch_fake_module", "set_readiness", "--request",
      """{"readiness": "ready", "held": []}""",
    )
    checkpoint raw
    check rc == 0 and j{"status"}.getStr == "ok"
    check eventually(
      "catalog acquired",
      result,
      proc(): bool =
        let (code, ij, _) = c.ctlJson("package", "inspect", pkgCheck, verCheck)
        code == 0 and ij{"status"}.getStr == "ok",
    )

  proc installPackage(c: Case, d: Child, pkg, ver: string) =
    ## [IMPL] Each install prints its time, pass or fail, so a slow one shows before it
    ## reaches `CtlTimeout`; one that fails names `d`'s stderr too, where the Package
    ## Manager's side of it is.
    let began = getMonoTime()
    let (code, j, raw) = c.ctlJson("package", "install", pkg, ver)
    echo "  install ",
      pkg, "@", ver, ": ", (getMonoTime() - began).inMilliseconds, " ms, exit ", code
    checkpoint raw
    let ok = code == 0 and j{"status"}.getStr == "ok"
    if not ok:
      checkpoint("logosd stderr:\n" & d.errText)
    check ok

  proc autoGrantsOf(d: Child, instance: string): seq[string] =
    ## The ids of the automatic grants `d` logged for `instance`, in order.
    for line in d.errText.splitLines:
      if "package auto-grant: issued " in line and
          (" to " & instance in line or " for " & instance & " " in line):
        result.add(line.split(" grant ")[^1].split(' ')[0])

  proc revokeRule(target: LcnApSubject): LcnApRule =
    ## An operator rule: lcn_call may revoke the grants whose target is `target`.
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_revoke,
      arm_lcn_Ap_revoke: LcnApRevoke(
        subject: LcnApSubject(instances: Opt.some(@[CliInstance])),
        targets:
          LcnApTarget(kind: LcnApTargetKind.lcn_Ap_subject, arm_lcn_Ap_subject: target),
      ),
    )

  proc hostsGone(): bool =
    let until = getMonoTime() + initDuration(milliseconds = HostsGoneMs)
    while hostPids().len > 0:
      if getMonoTime() >= until:
        return false
      sleep(50)
    true

  proc cleanupAll() =
    for d in children:
      if d.alive:
        discard stopChild(d, StopMs)
    children.setLen(0)

  suite "logosd package-backed selection, runtime pins, Option 2 auto-grants & grant issue [5-8] [PKG-0422]":
    teardown:
      cleanupAll()
      check hostsGone()

    test "configured package-backed startup, PM-first ordering, and restart persistence":
      let c = newCase()
      check c.initWith(baseConfig(extraRules = @[callerRule(meterRoot)])).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter")

      # First start: install logos.meter@1.0.0 into the Package Manager.
      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      check stopDaemonProc(d) == 0

      # Offline: add configured package-backed meter-1 ahead of fetch-1 in start list;
      # compose must order package_manager BEFORE meter-1 (PM-first ordering).
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var ms = dc.modules.get(@[])
          ms.add(
            pkgModuleEntry(
              "meter-1", "meter_module", "logos.meter", "1.0.0", Opt.some("m1")
            )
          )
          dc.modules = Opt.some(ms)
          var o = dc.orchestration.get
          o.start = Opt.some(@["meter-1", FakeInstance])
          dc.orchestration = Opt.some(o)
      )

      # Start 2: package_manager starts first, then meter-1 reaches ready automatically!
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      check c.reaches(d, "meter-1", "ready")
      let (rc1, j1, raw1) =
        c.callJson("meter_module", "read", "channel=3", "--instance", "meter-1")
      checkpoint raw1
      check rc1 == 0
      check j1{"result"}{"label"}.getStr == "ch3"
      check j1{"result"}{"reading"}{"value"}.getInt == 30

      # Execution summary reports verified package & signer.
      let (sc, sj, sraw) = c.ctlJson("module", "summary", "meter-1")
      checkpoint sraw
      check sc == 0
      check sj{"result"}{"selection"}{"package"}{"package"}.getStr == "logos.meter"
      check sj{"result"}{"selection"}{"package"}{"version"}.getStr == "1.0.0"
      check stopDaemonProc(d) == 0

      # Start 3 (restart persistence): meter-1 starts cleanly again across restart.
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, "meter-1", "ready")
      let (rc2, j2, raw2) =
        c.callJson("meter_module", "read", "channel=4", "--instance", "meter-1")
      checkpoint raw2
      check rc2 == 0
      check j2{"result"}{"reading"}{"value"}.getInt == 40
      check stopDaemonProc(d) == 0

    test "[IMPL-DECISION G728] logosctl module create --package end-to-end: Option 2 auto-grants, events, restart; retirement keeps them, and `grant revoke` ends them under an operator rule":
      let c = newCase()
      # NOTE: NO operator rule grants lcn_call meterRoot, and NO operator rule grants
      # meter_module publish-event! Everything works via Option 2 protected auto-grants!
      check c.initWith(baseConfig(allowPins = true)).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter")

      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")

      # Create via `logosctl module create --package` (JSON output verifies selection).
      let (cc, cj, craw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "pkg-e2e-k1",
      )
      checkpoint craw
      check cc == 0
      let instId = cj{"result"}{"instance"}.getStr
      check instId.len > 0
      check cj{"result"}{"verified_selection"}{"package"}.getStr == "logos.meter"
      check cj{"result"}{"verified_selection"}{"version"}.getStr == "1.0.0"
      check cj{"result"}{"verified_selection"}{"signer"}{"public_key"}.getStr ==
        hexOf(orgPub1)
      check cj{"result"}{"verified_selection"}{"signer"}{"fingerprint_blake3"}.getStr ==
        hexOf(blake3(orgPub1))

      # Idempotent text retry prints verified package & signer clearly apart from manifest.
      let retryText =
        c.ctl("module", "create", "meter_module", "--request-key", "pkg-e2e-k1")
      checkpoint retryText.stdout & "\n" & retryText.stderr
      check retryText.code == 0
      check "verified package: logos.meter@1.0.0" in retryText.stdout
      check "verified signer: " in retryText.stdout
      check hexOf(blake3(orgPub1)) in retryText.stdout
      # One grant to the instance and one to lcn_call; the repeat issued none.
      let grants = d.autoGrantsOf(instId)
      checkpoint $grants
      check grants.len == 2

      # Start instance and call via Option 2 auto-grant!
      let st = c.ctl("module", "start", "meter_module", "--instance", instId)
      checkpoint st.stdout & "\n" & st.stderr
      check st.code == 0
      check c.reaches(d, instId, "ready")

      let (rc1, j1, raw1) =
        c.callJson("meter_module", "read", "channel=7", "--instance", instId)
      checkpoint raw1
      check rc1 == 0
      check j1{"result"}{"label"}.getStr == "ch7"
      check j1{"result"}{"reading"}{"value"}.getInt == 70

      # Publish/subscribe event via Option 2 auto-grants (Grant 1 publish-event +
      # Grant 2 subscribe-event)!
      # [IMPL] The subscriber's `--for` is scaled like the test's other waits: an
      # unscaled 20 s ended it, empty and with exit 0, before its subscription was
      # active under TSan (daemon CI 47664561047, 117 publications reached no one).
      let subFor = $(20 * Slow) & "s"
      let subProc = spawnChild(
        ctlExe,
        [
          "--session-dir", c.s.dir, "--json", "subscribe", "meter_module", "changed",
          "--instance", instId, "--count", "1", "--for", subFor,
        ],
        c.dir,
        "sub-meter",
      )
      # A publication before the subscription is active reaches no one, so one
      # follows another until the subscriber has its event, or has ended without it.
      let subUntil = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while true:
        let (pubRc, pubJ, pubRaw) =
          c.callJson("meter_module", "read", "channel=15", "--instance", instId)
        checkpoint pubRaw
        check pubRc == 0
        check pubJ{"result"}{"label"}.getStr == "published"
        if pubRc != 0 or "150" in subProc.outText or not subProc.alive or
            getMonoTime() >= subUntil:
          break
      let subExit = waitExit(subProc, 20_000 * Slow)
      checkpoint "sub stdout:\n" & subProc.outText & "\nsub stderr:\n" & subProc.errText
      check subExit == 0
      check "150" in subProc.outText

      # Restart logosd: pin store & auto-grants survive restart!
      check stopDaemonProc(d) == 0
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      check c.ctl("module", "start", "meter_module", "--instance", instId).code == 0
      check c.reaches(d, instId, "ready")
      let (rc2, j2, raw2) =
        c.callJson("meter_module", "read", "channel=8", "--instance", instId)
      checkpoint raw2
      check rc2 == 0 and j2{"result"}{"reading"}{"value"}.getInt == 80

      # Startup replay of state/package-pins.cbor lets create_module work WITHOUT --package!
      let (cc2, cj2, craw2) =
        c.ctlJson("module", "create", "meter_module", "--request-key", "pkg-e2e-k2")
      checkpoint craw2
      check cc2 == 0
      let inst2 = cj2{"result"}{"instance"}.getStr
      check inst2.len > 0
      check inst2 != instId
      let grants2 = d.autoGrantsOf(inst2)
      check grants2.len == 2

      # [RUNTIME l.3453] Retirement revokes nothing.
      check c.ctl("module", "stop", "meter_module", "--instance", instId).code == 0
      check c.reaches(d, instId, "unloaded")
      let ret = c.ctl("module", "retire", instId)
      checkpoint ret.stdout & "\n" & ret.stderr
      check ret.code == 0
      check c.moduleOf(instId).isNil
      # Without an operator rule `grant revoke` reaches no grant (CA l.1435).
      for g in grants:
        let (nc, nj, nraw) = c.ctlJson("grant", "revoke", g)
        checkpoint nraw
        check nc == 5 and nj{"code"}.getStr == "grant-not-found"
      check stopDaemonProc(d) == 0

      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var rules = dc.policy.arm_Capability_authority.rules
          rules.add revokeRule(LcnApSubject(packages: Opt.some(@["logos.meter"])))
          sortSet(rules)
          dc.policy.arm_Capability_authority.rules = rules
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      proc nowMs(): int64 =
        int64(epochTime() * 1000)

      # The retired instance's own grant was active until now; a second revocation
      # answers the same record.
      let before = nowMs()
      let (vc, vj, vraw) = c.ctlJson("grant", "revoke", grants[0])
      checkpoint vraw
      check vc == 0
      check vj{"result", "grant", "grant_id"}.getStr == grants[0]
      check vj{"result", "grant", "status"}.getStr == "revoked"
      let revokedAt = vj{"result", "grant", "revoked_at"}.getBiggestInt
      check revokedAt >= before and revokedAt <= nowMs()
      let (vc2, vj2, _) = c.ctlJson("grant", "revoke", grants[0])
      check vc2 == 0
      check vj2{"result", "grant", "revoked_at"}.getBiggestInt == revokedAt
      # lcn_call's grant is not one of the package's.
      let (oc, oj, oraw) = c.ctlJson("grant", "revoke", grants[1])
      checkpoint oraw
      check oc == 5 and oj{"code"}.getStr == "grant-not-found"

      # A repeated create brings no revoked grant back.
      check c.ctl("grant", "revoke", grants2[0]).code == 0
      let again =
        c.ctl("module", "create", "meter_module", "--request-key", "pkg-e2e-k2")
      checkpoint again.stdout & "\n" & again.stderr
      check again.code == 0 and inst2 in again.stdout
      check d.autoGrantsOf(inst2).len == 0

      # With an index logosd cannot read, a create and a repeat issue nothing and
      # leave the file alone; with the file back, the repeat issues what is missing.
      let index = c.s.packageAutoGrantsPath
      let whole = readFile(index)
      writeFile(index, whole[0 .. ^2])
      for key in ["pkg-e2e-k3", "pkg-e2e-k3", "pkg-e2e-k2"]:
        let (code, j, raw) =
          c.ctlJson("module", "create", "meter_module", "--request-key", key)
        checkpoint raw
        check code == 0
        let inst = j{"result"}{"instance"}.getStr
        check inst.len > 0
        check d.autoGrantsOf(inst).len == 0
        check "issued nothing for " & inst & ", the index cannot be read" in d.errText
        check readFile(index) == whole[0 .. ^2]
      writeFile(index, whole)
      let (c3, j3, raw3) =
        c.ctlJson("module", "create", "meter_module", "--request-key", "pkg-e2e-k3")
      checkpoint raw3
      check c3 == 0
      check d.autoGrantsOf(j3{"result"}{"instance"}.getStr).len == 2
      check c.ctl("module", "create", "meter_module", "--request-key", "pkg-e2e-k2").code ==
        0
      check d.autoGrantsOf(inst2).len == 0
      check c.ctl("grant", "revoke").code == 1
      check c.ctl("grant", "revoke", "a", "b").code == 1
      check stopDaemonProc(d) == 0

    test "[G1038; Fable's basecamp-ui review, F4] set-package-pin is refused while a live instance of its module runs another version, and while a create of it is in flight":
      let c = newCase()
      check c.initWith(baseConfig(allowPins = true)).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter")
      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.meter", "2.0.0")
      proc pinned(): string =
        let pins = readPackagePins(c.s).get.pins.filterIt(it.module == "meter_module")
        if pins.len == 0:
          ""
        else:
          pins[0].package & "@" & pins[0].version

      proc instances(): int =
        let (lc, lj, lraw) = c.ctlJson("module", "ls", "--module", "meter_module")
        checkpoint lraw
        check lc == 0
        lj{"result"}{"modules"}.getElems.len

      proc create(version, key: string): (int, JsonNode, string) =
        result = c.ctlJson(
          "module",
          "create",
          "meter_module",
          "--package",
          "logos.meter@" & version,
          "--request-key",
          key,
        )
        checkpoint key & ": " & result[2]

      proc retire(instance: string) =
        discard c.ctl("module", "stop", "meter_module", "--instance", instance)
        let r = c.ctl("module", "retire", instance)
        checkpoint r.stdout & r.stderr
        check r.code == 0

      let (c1, j1, _) = create("1.0.0", "g1038-k1")
      require c1 == 0
      let first = j1{"result"}{"instance"}.getStr
      check pinned() == "logos.meter@1.0.0"

      # The planted case: another version while `first` runs 1.0.0, unloaded
      # and then ready. The pin stays, nothing is created.
      for started in [false, true]:
        if started:
          check c.ctl("module", "start", "meter_module", "--instance", first).code == 0
        let (r, _, raw) = create("2.0.0", "g1038-k2-" & $started)
        check r != 0
        check ("instance " & first & " runs logos.meter@1.0.0") in raw
        check "retire it first" in raw
        check pinned() == "logos.meter@1.0.0"
        check instances() == 1

      # The control: the version every instance runs passes, and makes a
      # second instance.
      let (c2, j2, _) = create("1.0.0", "g1038-k3")
      check c2 == 0
      let second = j2{"result"}{"instance"}.getStr
      check instances() == 2

      # Cleared, the pin is set again only to the version the instances run.
      check c.ctl("clear-package-pin", "meter_module").code == 0
      check pinned() == ""
      let (r3, _, raw3) = create("2.0.0", "g1038-k4")
      check r3 != 0 and "runs logos.meter@1.0.0" in raw3
      check pinned() == ""
      let (c4, j4, _) = create("1.0.0", "g1038-k5")
      check c4 == 0
      let third = j4{"result"}{"instance"}.getStr
      check pinned() == "logos.meter@1.0.0"

      # The control: with every instance retired, the other version passes
      # (another version of the same package, checkPinAllowed).
      for i in [first, second, third]:
        retire(i)
      check instances() == 0
      let (c5, j5, _) = create("2.0.0", "g1038-k6")
      check c5 == 0
      check j5{"result"}{"verified_selection"}{"version"}.getStr == "2.0.0"
      check pinned() == "logos.meter@2.0.0"
      check stopDaemonProc(d) == 0

      # In flight: a test build holds each create_module 3 s once it is in
      # flight. A pin of the version every instance runs is refused while a
      # create of the module is held, and passes once it answered.
      d = spawnChild(
        dExe,
        ["--session-dir", c.s.dir],
        c.dir,
        "logosd-hold",
        env = [("LCN_TEST_CTL_CREATE_HOLD_MS", "3000")],
      )
      children.add(d)
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      let held = spawnChild(
        ctlExe,
        [
          "--session-dir", c.s.dir, "--json", "--timeout", CtlTimeout, "module",
          "create", "meter_module", "--package", "logos.meter@2.0.0", "--request-key",
          "g1038-k7",
        ],
        c.dir,
        "ctl-held",
      )
      check eventually(
        "the held create",
        d,
        proc(): bool =
          "a create_module is held" in d.errText,
      )
      let (r6, _, raw6) = create("2.0.0", "g1038-k8")
      check r6 != 0
      check "a create_module of meter_module is in flight" in raw6
      check waitExit(held, CtlRunMs) == 0
      checkpoint held.outText & held.errText
      let (c7, _, _) = create("2.0.0", "g1038-k9")
      check c7 == 0
      check instances() == 3
      check stopDaemonProc(d) == 0

    test "[G967 on; plan §2.6, F4] an install whose manifest commitment differs from the approved one creates no instance":
      let c = newCase()
      check c.initWith(baseConfig(allowPins = true)).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter")
      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.meter", "2.0.0")

      proc valueRoot(ver: string): string =
        let (code, j, raw) = c.ctlJson("package", "inspect", "logos.meter", ver)
        checkpoint raw
        check code == 0
        j{"result"}{"inspection"}{"manifest_commitment"}{"value_root"}.getStr

      let approved = valueRoot("1.0.0")
      let other = valueRoot("2.0.0")
      check approved.len == 64 and other.len == 64 and approved != other

      # Usage: the flag needs --package and 64 hex digits.
      check c.ctl("module", "create", "meter_module", "--expect-commitment", approved).code ==
        1
      check c.ctl(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--expect-commitment", "abcd",
      ).code == 1

      # The approval named another commitment: refused, the instance it made is
      # retired, and no automatic grant is issued.
      let (bc, bj, braw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--expect-commitment", other, "--request-key", "commit-k1",
      )
      checkpoint braw
      check bc != 0
      check "differs from the approved one" in braw
      check "was retired" in braw
      check bj{"result"}{"instance"}.getStr.len == 0
      let (lc, lj, lraw) = c.ctlJson("module", "ls", "--module", "meter_module")
      checkpoint lraw
      check lc == 0 and lj{"result"}{"modules"}.getElems.len == 0
      check "package auto-grant: issued " notin d.errText
      # The same create again, with its request key. The Runtime dropped the
      # key with the retired instance (RUN-1028), so it makes a fresh one,
      # which is checked, refused and retired in turn: the answer names that
      # one and says no retirement failed (Fable's §5.4 finding 5).
      let (rpc, _, rpraw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--expect-commitment", other, "--request-key", "commit-k1",
      )
      checkpoint rpraw
      check rpc != 0
      check "differs from the approved one" in rpraw
      check "was retired" in rpraw
      check "failed" notin rpraw
      let (_, lj2, lraw2) = c.ctlJson("module", "ls", "--module", "meter_module")
      checkpoint lraw2
      check lj2{"result"}{"modules"}.getElems.len == 0
      check "package auto-grant: issued " notin d.errText

      # The commitment the approval named: created, with its two grants.
      let (gc, gj, graw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--expect-commitment", approved, "--request-key", "commit-k2",
      )
      checkpoint graw
      check gc == 0
      let inst = gj{"result"}{"instance"}.getStr
      check inst.len > 0
      check d.autoGrantsOf(inst).len == 2

      # The expected root is kept with the pin: across a restart, a create with
      # no --package is checked the same way.
      check stopDaemonProc(d) == 0
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      let (rc2, rj2, rraw2) =
        c.ctlJson("module", "create", "meter_module", "--request-key", "commit-k3")
      checkpoint rraw2
      check rc2 == 0
      check d.autoGrantsOf(rj2{"result"}{"instance"}.getStr).len == 2
      check stopDaemonProc(d) == 0

    test "[G969] an instance nobody approved is not started through logosctl, and the next start retires it":
      let c = newCase()
      check c.initWith(baseConfig(allowPins = true)).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter")
      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.meter", "2.0.0")
      let (_, oj, _) = c.ctlJson("package", "inspect", "logos.meter", "2.0.0")
      let other = oj{"result"}{"inspection"}{"manifest_commitment"}{"value_root"}.getStr
      check other.len == 64
      # Made with no approved root...
      let (ac, aj, araw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "unapproved-k1",
      )
      checkpoint araw
      check ac == 0
      let first = aj{"result"}{"instance"}.getStr
      check first.len > 0
      # ...then the pin's root names another commitment (Fable's §5.4 finding
      # 4: a later approval replaces the root), and its own create is refused.
      check c.ctl(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--expect-commitment", other, "--request-key", "unapproved-k2",
      ).code != 0
      # logosctl does not start the first instance.
      let (sc, _, sraw) =
        c.ctlJson("module", "start", "meter_module", "--instance", first)
      checkpoint sraw
      check sc != 0
      check "start_module refused" in sraw and "differs from the approved one" in sraw
      check c.stateOf(first) == "unloaded"
      # The next logosd start retires it.
      check stopDaemonProc(d) == 0
      d = c.startDaemonProc()
      c.expectReady(d)
      check eventually(
        "the start check",
        d,
        proc(): bool =
          let (lc, lj, _) = c.ctlJson("module", "ls", "--module", "meter_module")
          lc == 0 and lj{"result"}{"modules"}.getElems.len == 0,
      )
      check ("start check: " & first & " of meter_module retired") in d.errText
      check stopDaemonProc(d) == 0

    test "[G975, G977] module create --package of a UI app pairs a view: refusals, the view's socket, restart, uninstall, the store reader":
      let c = newCase()
      var dc = baseConfig(allowPins = true, catalogDoc = uiCatalog)
      dc.ui_views = Opt.some(LcnDcUiViews(artifact: Opt.some(viewArt)))
      check c.initWith(dc).code == 0
      c.stock(catalogDoc = uiCatalog, objs = uiObjects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.uimeter", "logos.uiplug")
      var d = c.readyWithCatalog(pkgCheck = "logos.uimeter")
      for p in ["logos.meter", "logos.uimeter", "logos.uiplug"]:
        c.installPackage(d, p, "1.0.0")
      proc rootOf(pkg: string): string =
        let (_, j, _) = c.ctlJson("package", "inspect", pkg, "1.0.0")
        j{"result"}{"inspection"}{"manifest_commitment"}{"value_root"}.getStr

      let uiRoot = rootOf("logos.uimeter")
      check uiRoot.len == 64

      # A UI app needs an approved root (Fable's §5.1 condition 5): refused,
      # nothing created.
      let (nc, _, nraw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
        "--request-key", "ui-k0",
      )
      checkpoint nraw
      check nc != 0 and "needs an approved manifest root" in nraw
      let (_, l0, _) = c.ctlJson("module", "ls", "--module", "meter_module")
      check l0{"result"}{"modules"}.getElems.len == 0
      # A client may not create basecamp_view (Fable's §4 question 3).
      let (vc, _, vraw) =
        c.ctlJson("module", "create", "basecamp_view", "--request-key", "ui-v0")
      checkpoint vraw
      check vc != 0 and "logosd's own" in vraw
      # Native code in a UI resource is refused (plan §2.5).
      let (pc, _, praw) = c.ctlJson(
        "module",
        "create",
        "watch_module",
        "--package",
        "logos.uiplug@1.0.0",
        "--expect-commitment",
        rootOf("logos.uiplug"),
        "--request-key",
        "ui-p1",
      )
      checkpoint praw
      check pc != 0 and "loads a native plugin" in praw

      # The pairing.
      let (gc, gj, graw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
        "--expect-commitment", uiRoot, "--request-key", "ui-k1",
      )
      checkpoint graw
      check gc == 0
      let backend = gj{"result"}{"instance"}.getStr
      check backend.len > 0
      let (pc1, pj, praw1) = c.ctlJson("view-pairs")
      checkpoint praw1
      check pc1 == 0
      let pairs = pj{"result"}{"pairs"}.getElems
      check pairs.len == 1
      let pair = pairs[0]
      check pair{"app"}.getStr == "logos.uimeter"
      check pair{"backend"}.getStr == backend
      check pair{"state"}.getStr == "ready"
      check pair{"usable"}.getBool
      let view = pair{"view"}.getStr
      let socket = pair{"socket"}.getStr
      check view.len > 0 and view != ShellInstance
      check socket == viewSocketPath(c.s, pair{"pair"}.getStr)
      check ("issued view grant") in d.errText
      # One package, one app, one pair; a replay keeps its answer.
      let (rc, rj, rraw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
        "--expect-commitment", uiRoot, "--request-key", "ui-k1",
      )
      checkpoint rraw
      check rc == 0 and rj{"result"}{"instance"}.getStr == backend
      let (sc2, _, sraw2) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
        "--expect-commitment", uiRoot, "--request-key", "ui-k2",
      )
      checkpoint sraw2
      check sc2 != 0 and "already has its app's pair" in sraw2

      proc viewAnswers(): bool =
        ## The view starts, binds its socket, and its `ready` names it.
        let (stc, _, straw) =
          c.ctlJson("module", "start", "basecamp_view", "--instance", view)
        checkpoint straw
        if stc != 0 or not c.reaches(d, view, "ready"):
          return false
        let fd = connectView(socket, 30_000 * Slow).valueOr:
          checkpoint error
          return false
        defer:
          discard fdClose(fd)
        writeViewClientMsg(
          fd,
          LcnUvClientMsg(
            kind: LcnUvClientMsgKind.lcn_Uv_hello,
            arm_lcn_Uv_hello: LcnUvHello(
              role: LcnUvHelloRoleChoice(kind: LcnUvHelloRoleChoiceKind.View)
            ),
          ),
          30_000 * Slow,
        ).isOkOr:
          return false
        let f = readViewFrame(fd, 30_000 * Slow).valueOr:
          return false
        let m = decodeServerFrame(f.bytes).valueOr:
          return false
        m.kind == LcnUvServerMsgKind.lcn_Uv_ready and m.arm_lcn_Uv_ready.instance == view and
          m.arm_lcn_Uv_ready.targets.len == 1

      check viewAnswers()

      # A clean restart: the start sets the view's input again.
      check stopDaemonProc(d) == 0
      d = c.startDaemonProc()
      c.expectReady(d)
      check eventually(
        "the pair usable again",
        d,
        proc(): bool =
          let (_, j, _) = c.ctlJson("view-pairs")
          let ps = j{"result"}{"pairs"}.getElems
          ps.len == 1 and ps[0]{"usable"}.getBool,
      )
      check viewAnswers()

      # [IMPL; v0.6.2 CI] The same restart, with the view moved out of
      # `unloaded` between the start check's read of its state and its input
      # set, as the orchestrator's recovery of it can: a test build's check
      # starts the view first, which fails for want of the input. The Runtime
      # refuses the set then; the check stops the view and sets it again. The
      # stop ends the view's run intent, so it stays `unloaded` until
      # `viewAnswers` starts it.
      check stopDaemonProc(d) == 0
      d = spawnChild(
        dExe,
        ["--session-dir", c.s.dir],
        c.dir,
        "logosd-view-race",
        env = [("LCN_TEST_VIEW_INPUT_RACE", "1")],
      )
      children.add(d)
      c.expectReady(d)
      check eventually(
        "the pair usable after its view left unloaded",
        d,
        proc(): bool =
          let (_, j, _) = c.ctlJson("view-pairs")
          let ps = j{"result"}{"pairs"}.getElems
          ps.len == 1 and ps[0]{"usable"}.getBool,
      )
      check "test hook: started " & view & " before its input was set" in d.errText
      check "view pairs: " & view & " was not unloaded as its input was set" in d.errText
      check c.stateOf(view) == "unloaded"
      check viewAnswers()

      # The store reader (Fable's §5.1 tests), on the installed store.
      check stopDaemonProc(d) == 0
      let pmDir = c.s.modulesDir / PmState
      let rootBytes =
        readPackagePins(c.s).get.pins.filterIt(it.module == "meter_module")[0].expected_manifest_root
      check readUiApp(pmDir, "logos.uimeter", "1.0.0", "meter_module", rootBytes).get.isSome
      var uiManifest, meterManifest = ""
      for f in walkDirRec(pmDir / "install" / "r"):
        # [IMPL; v0.6.1 review L4] By path components, so `\` holds on Windows.
        if f.extractFilename == "manifest.cbor" and f.parentDir.extractFilename == "m":
          let b = readFile(f)
          if "logos.uimeter" in b:
            uiManifest = f
          elif "logos.meter" in b:
            meterManifest = f
      check uiManifest.len > 0 and meterManifest.len > 0
      # The uimeter record's own copy: logos.uiplug has a file at the same path.
      let metaPath = uiManifest.parentDir.parentDir / "a" / "ui" / "basecamp-app.cbor"
      check fileExists(metaPath)
      proc writable(path: string): set[FilePermission] =
        result = getFilePermissions(path)
        setFilePermissions(path, result + {fpUserWrite})

      proc refusedWith(path, bytes: string): bool =
        let saved = readFile(path)
        let perms = writable(path)
        writeFile(path, bytes)
        result =
          readUiApp(pmDir, "logos.uimeter", "1.0.0", "meter_module", rootBytes).isErr
        writeFile(path, saved)
        setFilePermissions(path, perms)

      let meta = readFile(metaPath)
      var flipped = meta
      flipped[^1] = char(uint8(flipped[^1]) xor 1)
      check refusedWith(metaPath, flipped) # one changed byte
      check refusedWith(uiManifest, readFile(meterManifest)) # another manifest
      let idx = pmDir / "install" / "index"
      var iv = decodeCbor(bytesOf(readFile(idx))).get
      for e in iv.entries.mitems:
        if e[0].kind == ckText and e[0].text == "format":
          e[1] = cbor(2'u64)
      check refusedWith(idx, textOf(encodeCbor(iv))) # format 2
      let uiDir = metaPath.parentDir
      let dirPerms = writable(uiDir)
      moveFile(metaPath, metaPath & ".kept")
      createSymlink(metaPath & ".kept", metaPath)
      check readUiApp(pmDir, "logos.uimeter", "1.0.0", "meter_module", rootBytes).isErr
        # a link
      removeFile(metaPath)
      moveFile(metaPath & ".kept", metaPath)
      setFilePermissions(uiDir, dirPerms)
      check readUiApp(pmDir, "logos.uimeter", "1.0.0", "meter_module", rootBytes).get.isSome
      # [Fable's review of the qmldir fix §4] A file the view reaches, not the
      # module binary, over the 64 MiB read refuses: `Main.qml` grown in place
      # to one byte past it, sparse, so the test stays cheap.
      let qmlPath = metaPath.parentDir / "qml" / "Main.qml"
      check fileExists(qmlPath)
      block:
        let savedQml = readFile(qmlPath)
        let qmlPerms = writable(qmlPath)
        var big = open(qmlPath, fmReadWriteExisting)
        big.setFilePos(MaxUiResourceBytes)
        big.write('\0')
        big.close()
        check getFileSize(qmlPath) == MaxUiResourceBytes + 1
        let r = readUiApp(pmDir, "logos.uimeter", "1.0.0", "meter_module", rootBytes)
        checkpoint (if r.isErr: r.error else: "read")
        check r.isErr and ("is larger than " & $MaxUiResourceBytes) in r.error
        writeFile(qmlPath, savedQml)
        setFilePermissions(qmlPath, qmlPerms)
      check readUiApp(pmDir, "logos.uimeter", "1.0.0", "meter_module", rootBytes).get.isSome

      # A crash left a `creating` pair: the next start removes it.
      var doc = readViewPairs(c.s).get
      doc.pairs.add(
        LcnViewPair(
          pair: "0badc0de",
          app: "logos.crashed",
          socket: socketOf("0badc0de"),
          commitment: newSeq[byte](32),
          state: stateOf(LcnViewPairStateKind.Creating),
        )
      )
      check writeViewPairs(c.s, doc).isOk
      d = c.startDaemonProc()
      c.expectReady(d)
      check eventually(
        "the creating pair removed",
        d,
        proc(): bool =
          let (_, j, _) = c.ctlJson("view-pairs")
          let ps = j{"result"}{"pairs"}.getElems
          ps.len == 1 and ps[0]{"app"}.getStr == "logos.uimeter",
      )

      # A client may not retire a view, nor basecamp_shell (G968 S18, G975).
      let (xc, _, xraw) = c.ctlJson("module", "retire", view)
      checkpoint xraw
      check xc != 0 and "logosd's own" in xraw
      let (yc, _, yraw) = c.ctlJson("module", "retire", ShellInstance)
      checkpoint yraw
      check yc != 0
      check c.stateOf(view).len > 0 # still there

      # Uninstall: the view and its grant go first, then the backend's own
      # steps, then the pair.
      let (uc, _, uraw) = c.ctlJson("revoke-auto-grants", "--package", "logos.uimeter")
      checkpoint uraw
      check uc == 0
      let (_, ej, _) = c.ctlJson("view-pairs")
      check ej{"result"}{"pairs"}.getElems.len == 0
      let (_, vj, vraw2) = c.ctlJson("module", "ls", "--module", "basecamp_view")
      checkpoint vraw2
      for m in vj{"result"}{"modules"}.getElems:
        check m{"instance"}.getStr != view
      check stopDaemonProc(d) == 0

    test "[G977; Fable's view-stub-rule review §1, §3] a qmldir with a Unicode space or a plugin line in an app's own Qt module folder, a qmldir or a library packed as data, compiled QML, and a name with a character HFS+ ignores refuse the create":
      let c = newCase()
      var dc = baseConfig(allowPins = true, catalogDoc = uiOddCatalog)
      dc.ui_views = Opt.some(LcnDcUiViews(artifact: Opt.some(viewArt)))
      check c.initWith(dc).code == 0
      var objs: seq[(string, seq[byte])]
      var names: seq[string]
      for (pkg, _, lgx) in uiOddPackages:
        objs.add((pkg & "-1.0.0", lgx))
        names.add(pkg)
      c.stock(catalogDoc = uiOddCatalog, objs = objs)
      c.addAnchor("org1", orgPub1, names)
      let d = c.readyWithCatalog(pkgCheck = names[0])
      for (pkg, why, _) in uiOddPackages:
        checkpoint pkg
        c.installPackage(d, pkg, "1.0.0")
        let (_, ij, _) = c.ctlJson("package", "inspect", pkg, "1.0.0")
        let root =
          ij{"result"}{"inspection"}{"manifest_commitment"}{"value_root"}.getStr
        let (rc, cj, raw) = c.ctlJson(
          "module",
          "create",
          "watch_module",
          "--package",
          pkg & "@1.0.0",
          "--expect-commitment",
          root,
          "--request-key",
          "ui-odd-" & pkg,
        )
        checkpoint raw
        check rc != 0 and why in raw
        if rc == 0:
          # It got through: retire it, so the next package is checked on its
          # own and not refused for this one's live instance.
          let escaped = cj{"result"}{"instance"}.getStr
          discard c.ctl("module", "stop", "watch_module", "--instance", escaped)
          discard c.ctl("module", "retire", escaped)
        discard c.ctl("clear-package-pin", "watch_module")
      # Nothing was created or paired.
      let (_, lj, _) = c.ctlJson("module", "ls", "--module", "watch_module")
      check lj{"result"}{"modules"}.getElems.len == 0
      let (_, pj, _) = c.ctlJson("view-pairs")
      check pj{"result"}{"pairs"}.getElems.len == 0
      check stopDaemonProc(d) == 0

    test "[G1050; Fable's ruling on the QML write hole, point 5] the in-process mark names its signer: another publisher's package of the same name is not marked":
      let c = newCase()
      var dc = baseConfig(allowPins = true, catalogDoc = uiCatalog)
      proc markFor(key: openArray[byte]): LcnDcUiViews =
        LcnDcUiViews(
          artifact: Opt.some(viewArt),
          in_process_packages:
            Opt.some(@[LcnDcInProcessPackage(package: "logos.uimeter", signer: @key)]),
        )

      dc.ui_views = Opt.some(markFor(orgPub1))
      check c.initWith(dc).code == 0
      c.stock(catalogDoc = uiCatalog, objs = uiObjects)
      # The trust file lets a second publisher sign the name.
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.uimeter", "logos.uiplug")
      c.addAnchor("org2", orgPub2, "logos.uimeter")
      var d = c.readyWithCatalog(pkgCheck = "logos.uimeter")
      c.installPackage(d, "logos.uimeter", "1.0.0")
      proc marked(): seq[string] =
        let (pc, j, raw) = c.ctlJson("view-pairs")
        checkpoint raw
        check pc == 0
        for x in j{"result"}{"in_process"}.getElems:
          result.add(x.getStr)

      proc pairApp(key: string): string =
        ## The pairing; the backend's instance.
        let (_, ij, _) = c.ctlJson("package", "inspect", "logos.uimeter", "1.0.0")
        let root =
          ij{"result"}{"inspection"}{"manifest_commitment"}{"value_root"}.getStr
        let (gc, gj, graw) = c.ctlJson(
          "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
          "--expect-commitment", root, "--request-key", key,
        )
        checkpoint graw
        check gc == 0
        gj{"result"}{"verified_selection"}{"signer"}{"public_key"}.getStr

      # No pair: nothing is marked.
      check marked().len == 0
      # org1's package under org1's mark: the mark holds.
      check pairApp("mk-1") == hexOf(orgPub1)
      check marked() == @["logos.uimeter"]

      # The app is removed: its pair, its pin, its package.
      let (uc, _, uraw) = c.ctlJson("revoke-auto-grants", "--package", "logos.uimeter")
      checkpoint uraw
      check uc == 0
      discard c.ctl("clear-package-pin", "meter_module")
      let (_, lj, _) = c.ctlJson("module", "ls", "--module", "meter_module")
      for m in lj{"result"}{"modules"}.getElems:
        check c.ctl("module", "retire", m{"instance"}.getStr).code == 0
      let rm = c.ctl("package", "remove", "logos.uimeter", "1.0.0")
      checkpoint rm.stderr
      check rm.code == 0
      check marked().len == 0
      check stopDaemonProc(d) == 0

      # Another publisher's logos.uimeter@1.0.0 is installed and paired.
      c.stock(uiCatalog2, uiObjects2)
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var pm = dc.package_manager.get
          pm.catalog.digest = @(blake3(uiCatalog2))
          dc.package_manager = Opt.some(pm)
      )
      d = c.readyWithCatalog(pkgCheck = "logos.uimeter")
      c.installPackage(d, "logos.uimeter", "1.0.0")
      check pairApp("mk-2") == hexOf(orgPub2)
      # Planted: a mark by name alone would hold here. It names org1's key.
      let (pc2, pj2, praw2) = c.ctlJson("view-pairs")
      checkpoint praw2
      check pc2 == 0
      check pj2{"result"}{"pairs"}.getElems.len == 1
      check pj2{"result"}{"pairs"}[0]{"app"}.getStr == "logos.uimeter"
      check pj2{"result"}{"in_process"}.getElems.len == 0
      check stopDaemonProc(d) == 0

      # Control: the mark names org2's key, and holds.
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.ui_views = Opt.some(markFor(orgPub2))
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      check eventually(
        "the mark of org2's key holds",
        d,
        proc(): bool =
          let (_, j, _) = c.ctlJson("view-pairs")
          let xs = j{"result"}{"in_process"}.getElems
          xs.len == 1 and xs[0].getStr == "logos.uimeter",
      )
      check stopDaemonProc(d) == 0

    test "[G1050; Fable's Stage 2 recheck, addendum 2] the mark holds only while the installed package is the one its backend runs":
      # Planted: the marked app's package is removed under its running
      # backend, then another package of the same name and version is
      # installed, another publisher's and then other bytes under the mark's
      # own key. A mark by the backend's handoff alone, and a pair usable by
      # name and version alone, would hold for both. The control: the package
      # the backend runs, installed again.
      let c = newCase()
      var dc = baseConfig(allowPins = true, catalogDoc = uiCatalog)
      dc.ui_views = Opt.some(
        LcnDcUiViews(
          artifact: Opt.some(viewArt),
          in_process_packages: Opt.some(
            @[LcnDcInProcessPackage(package: "logos.uimeter", signer: @orgPub1)]
          ),
        )
      )
      check c.initWith(dc).code == 0
      c.stock(
        catalogDoc = uiCatalog,
        objs = uiObjects2 & @[("uimeter-other-1.0.0", uiMeter100Other)],
      )
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.uimeter", "logos.uiplug")
      c.addAnchor("org2", orgPub2, "logos.uimeter")
      let d = c.readyWithCatalog(pkgCheck = "logos.uimeter")
      c.installPackage(d, "logos.uimeter", "1.0.0")
      proc viewPairs(): JsonNode =
        let (pc, j, raw) = c.ctlJson("view-pairs")
        checkpoint raw
        check pc == 0
        j{"result"}

      proc marked(): seq[string] =
        for x in viewPairs(){"in_process"}.getElems:
          result.add(x.getStr)

      proc pairNow(): JsonNode =
        let ps = viewPairs(){"pairs"}.getElems
        check ps.len == 1
        if ps.len == 1:
          ps[0]
        else:
          newJObject()

      proc inspected(): (string, string) =
        ## What the catalog gives for logos.uimeter@1.0.0: its signer's key
        ## and its manifest's value root.
        let (_, j, _) = c.ctlJson("package", "inspect", "logos.uimeter", "1.0.0")
        let i = j{"result"}{"inspection"}
        (
          i{"signer"}{"public_key"}.getStr,
          i{"manifest_commitment"}{"value_root"}.getStr,
        )

      let (ownKey, ownRoot) = inspected()
      check ownKey == hexOf(orgPub1)
      let (gc, gj, graw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
        "--expect-commitment", ownRoot, "--request-key", "mi-1",
      )
      checkpoint graw
      check gc == 0
      check eventually(
        "the pair is usable and marked",
        d,
        proc(): bool =
          pairNow(){"usable"}.getBool and marked() == @["logos.uimeter"],
      )

      proc forceRemove() =
        let r = c.ctl("package", "remove", "logos.uimeter", "1.0.0", "--even-if-held")
        checkpoint r.stdout & r.stderr
        check r.code == 0

      proc catalogTo(doc: seq[byte], name: string, key, root: string) =
        ## Reloads the catalog online and waits until it gives `key` and
        ## `root` for logos.uimeter@1.0.0 (an empty `root`: any but ownRoot).
        writeFile(c.s.modulesDir / FakeState / "objects" / name, textOf(doc))
        let r = c.ctl(
          "reload-package-catalog",
          "--storage",
          "main",
          "--object",
          "fetch-fake/state/" & name,
          "--digest",
          hexOf(blake3(doc)),
        )
        checkpoint r.stdout & r.stderr
        check r.code == 0
        check eventually(
          "the catalog " & name & " is read",
          d,
          proc(): bool =
            let (k, v) = inspected()
            k == key and (if root.len > 0: v == root
            else: v.len > 0 and v != ownRoot),
        )

      proc notUsable(why: string) =
        let p = pairNow()
        checkpoint $p
        check not p{"usable"}.getBool
        check why in p{"reason"}.getStr
        check marked().len == 0

      # Removed under the running backend: not usable, and not marked.
      forceRemove()
      notUsable("its backend's package logos.uimeter@1.0.0 is not installed")

      # Planted 1: another publisher's logos.uimeter@1.0.0, the same bytes
      # (the manifest names no signer, so the commitment is the same): the
      # signer differs.
      catalogTo(uiCatalog2, "catalog-2", hexOf(orgPub2), ownRoot)
      c.installPackage(d, "logos.uimeter", "1.0.0")
      notUsable("is not the package its backend runs")

      # Planted 2: the mark's own key, other bytes: the commitment differs.
      forceRemove()
      catalogTo(uiCatalogOther, "catalog-other", hexOf(orgPub1), "")
      c.installPackage(d, "logos.uimeter", "1.0.0")
      notUsable("is not the package its backend runs")

      # Control: the package the backend runs, installed again.
      forceRemove()
      catalogTo(uiCatalogBack, "catalog-back", hexOf(orgPub1), ownRoot)
      c.installPackage(d, "logos.uimeter", "1.0.0")
      check pairNow(){"usable"}.getBool
      check marked() == @["logos.uimeter"]
      check stopDaemonProc(d) == 0

    proc viewReady(c: Case, d: Child, view, socket: string): bool =
      ## The view starts, binds its socket, and its `ready` names it and one
      ## target.
      let (stc, _, straw) =
        c.ctlJson("module", "start", "basecamp_view", "--instance", view)
      checkpoint straw
      if stc != 0 or not c.reaches(d, view, "ready"):
        return false
      let fd = connectView(socket, 30_000 * Slow).valueOr:
        checkpoint error
        return false
      defer:
        discard fdClose(fd)
      writeViewClientMsg(
        fd,
        LcnUvClientMsg(
          kind: LcnUvClientMsgKind.lcn_Uv_hello,
          arm_lcn_Uv_hello:
            LcnUvHello(role: LcnUvHelloRoleChoice(kind: LcnUvHelloRoleChoiceKind.View)),
        ),
        30_000 * Slow,
      ).isOkOr:
        return false
      let f = readViewFrame(fd, 30_000 * Slow).valueOr:
        return false
      let m = decodeServerFrame(f.bytes).valueOr:
        return false
      m.kind == LcnUvServerMsgKind.lcn_Uv_ready and m.arm_lcn_Uv_ready.instance == view and
        m.arm_lcn_Uv_ready.targets.len == 1

    when defined(posix):
      # The relay's wire, as the shell and a view host speak it (G974, G1051).
      proc sendUv(fd: cint, msg: LcnUvClientMsg, fds: openArray[cint] = []): bool =
        writeViewClientMsg(fd, msg, 30_000 * Slow, fds = fds).isOk

      proc recvUv(fd: cint, ms = 30_000 * Slow): Result[LcnUvServerMsg, string] =
        var f = readViewFrame(fd, ms).valueOr:
          return err($error.kind & ": " & error.message)
        closeFds(f.fds)
        decodeServerFrame(f.bytes)

      proc hello(socket: string, shell: bool): (cint, Result[LcnUvServerMsg, string]) =
        let fd = connectView(socket, 30_000 * Slow).expect("connect " & socket)
        let role =
          if shell: LcnUvHelloRoleChoiceKind.Shell else: LcnUvHelloRoleChoiceKind.View
        discard sendUv(
          fd,
          LcnUvClientMsg(
            kind: LcnUvClientMsgKind.lcn_Uv_hello,
            arm_lcn_Uv_hello: LcnUvHello(role: LcnUvHelloRoleChoice(kind: role)),
          ),
        )
        (fd, recvUv(fd))

      proc helloReady(socket: string, shell: bool): cint =
        ## A connection of the role once the last one's end freed it.
        let until = getMonoTime() + initDuration(milliseconds = 30_000 * Slow)
        while true:
          let (fd, a) = hello(socket, shell)
          if a.isOk and a.get.kind == LcnUvServerMsgKind.lcn_Uv_ready:
            return fd
          discard fdClose(fd)
          if getMonoTime() >= until:
            checkpoint "no " & (if shell: "shell" else: "view") & " connection"
            return -1
          sleep(50)

      func fileMsg(req: uint64): LcnUvClientMsg =
        LcnUvClientMsg(
          kind: LcnUvClientMsgKind.lcn_Uv_file, arm_lcn_Uv_file: LcnUvFile(req_id: req)
        )

      func readMsg(req, id, offset: uint64, length: uint32): LcnUvClientMsg =
        LcnUvClientMsg(
          kind: LcnUvClientMsgKind.lcn_Uv_read,
          arm_lcn_Uv_read:
            LcnUvRead(req_id: req, file_id: id, offset: offset, length: length),
        )

      func closeFileMsg(req, id: uint64): LcnUvClientMsg =
        LcnUvClientMsg(
          kind: LcnUvClientMsgKind.lcn_Uv_close_file,
          arm_lcn_Uv_close_file: LcnUvCloseFile(req_id: req, file_id: id),
        )

      proc giveFile(
          sh: cint,
          req: uint64,
          path: string,
          flags: cint,
          write = Opt.none(LcnUvFileWrite),
          mode = 0o600,
      ): Result[LcnUvServerMsg, string] =
        ## The shell's `file`: `path` opened with `flags` (and `mode`, when it
        ## creates the file), its descriptor passed; with `write`, a file to
        ## write (G1051).
        let f = posix.open(cstring(path), flags, posix.Mode(mode))
        if f < 0:
          return err("open " & path & ": " & $posix.strerror(posix.errno))
        defer:
          discard posix.close(f)
        var m = fileMsg(req)
        m.arm_lcn_Uv_file.write = write
        if not sendUv(sh, m, [f]):
          return err("send file")
        recvUv(sh)

      proc readOn(vw: cint, req, id, offset: uint64, length: uint32): LcnUvReadResult =
        if not sendUv(vw, readMsg(req, id, offset, length)):
          return LcnUvReadResult(code: 255)
        let r = recvUv(vw)
        if r.isErr or r.get.kind != LcnUvServerMsgKind.lcn_Uv_read_result:
          checkpoint "read " & $req & ": " & (if r.isErr: r.error
          else: $r.get.kind)
          return LcnUvReadResult(code: 255)
        r.get.arm_lcn_Uv_read_result

      proc refusedWith(r: Result[LcnUvServerMsg, string], why: string): bool =
        if r.isErr or r.get.kind != LcnUvServerMsgKind.lcn_Uv_error:
          checkpoint "not an error frame: " & (if r.isErr: r.error
          else: $r.get.kind)
          return false
        checkpoint r.get.arm_lcn_Uv_error.message
        why in r.get.arm_lcn_Uv_error.message

      func writeMsg(
          req, id: uint64, data: seq[byte], sensitive = false
      ): LcnUvClientMsg =
        LcnUvClientMsg(
          kind: LcnUvClientMsgKind.lcn_Uv_write,
          arm_lcn_Uv_write: LcnUvWrite(
            req_id: req,
            file_id: id,
            data: data,
            sensitive: (if sensitive: Opt.some(true) else: Opt.none(bool)),
          ),
        )

      proc writeResultOf(r: Result[LcnUvServerMsg, string]): LcnUvWriteResult =
        if r.isErr or r.get.kind != LcnUvServerMsgKind.lcn_Uv_write_result:
          checkpoint "not a write_result: " & (if r.isErr: r.error
          else: $r.get.kind)
          return LcnUvWriteResult(code: 255)
        checkpoint "write_result " & $r.get.arm_lcn_Uv_write_result.req_id & ": " &
          $r.get.arm_lcn_Uv_write_result.code & " " &
          r.get.arm_lcn_Uv_write_result.message.get("") & " written " &
          $r.get.arm_lcn_Uv_write_result.written
        r.get.arm_lcn_Uv_write_result

      proc writeOn(
          vw: cint, req, id: uint64, data: seq[byte], sensitive = false
      ): LcnUvWriteResult =
        if not sendUv(vw, writeMsg(req, id, data, sensitive)):
          return LcnUvWriteResult(code: 255)
        writeResultOf(recvUv(vw))

      proc openedId(r: Result[LcnUvServerMsg, string]): uint64 =
        ## The file_id of a file_opened; 0 for anything else.
        if r.isErr or r.get.kind != LcnUvServerMsgKind.lcn_Uv_file_opened:
          checkpoint "not file_opened: " & (
            if r.isErr: r.error
            else:
            $r.get.kind & " " & (
              if r.get.kind == LcnUvServerMsgKind.lcn_Uv_error:
                r.get.arm_lcn_Uv_error.message
              else:
                ""
            )
          )
          return 0
        r.get.arm_lcn_Uv_file_opened.file_id

      proc closedAs(sh: cint, req, id: uint64): Opt[LcnUvFileClosed] =
        ## close_file's file_closed for `id`, if that is the answer.
        if not sendUv(sh, closeFileMsg(req, id)):
          return Opt.none(LcnUvFileClosed)
        let r = recvUv(sh)
        if r.isErr or r.get.kind != LcnUvServerMsgKind.lcn_Uv_file_closed or
            r.get.arm_lcn_Uv_file_closed.file_id != id:
          checkpoint "not file_closed: " & (if r.isErr: r.error else: $r.get.kind)
          return Opt.none(LcnUvFileClosed)
        checkpoint "file_closed " & $id & ": written " &
          $r.get.arm_lcn_Uv_file_closed.written & ", failed " &
          $r.get.arm_lcn_Uv_file_closed.failed
        Opt.some(r.get.arm_lcn_Uv_file_closed)

      proc closedOk(sh: cint, req, id: uint64): bool =
        ## close_file answers file_closed for `id`.
        closedAs(sh, req, id).isSome

      proc closedWith(sh: cint, req, id, written: uint64, failed: bool): bool =
        ## [G1051; Fable's W2] file_closed for a file to write: its length and
        ## whether it failed.
        let fc = closedAs(sh, req, id)
        fc.isSome and fc.get.written == Opt.some(written) and
          fc.get.failed.get(false) == failed

    proc builtinCase(app: string): (Case, Child) =
      ## [G984] A logosd whose `ui_views.builtin_apps` names `app`, its backend
      ## the configured, started `bi-watch`; logos.meter and logos.uimeter
      ## installed.
      let c = newCase()
      var dc = baseConfig(
        allowPins = true,
        catalogDoc = uiCatalog,
        extraModules =
          @[hostedEntry("bi-watch", "watch_module", watchLib, watchRoot, "bi-watch")],
        extraStart = @["bi-watch"],
      )
      dc.ui_views = Opt.some(
        LcnDcUiViews(
          artifact: Opt.some(viewArt),
          builtin_apps: Opt.some(
            @[LcnDcBuiltinApp(app: app, backend: "bi-watch", contract_root: watchRoot)]
          ),
        )
      )
      check c.initWith(dc).code == 0
      c.stock(catalogDoc = uiCatalog, objs = uiObjects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.uimeter", "logos.uiplug")
      let d = c.readyWithCatalog(pkgCheck = "logos.uimeter")
      for p in ["logos.meter", "logos.uimeter"]:
        c.installPackage(d, p, "1.0.0")
      (c, d)

    proc rootOf(c: Case, pkg: string): string =
      let (_, j, _) = c.ctlJson("package", "inspect", pkg, "1.0.0")
      j{"result"}{"inspection"}{"manifest_commitment"}{"value_root"}.getStr

    test "[G984; Fable's ruling, items 2, 6, 9] a built-in app's configured pair: view-pairs, its view, no online removal, and the start sweep keeps it":
      var (c, d) = builtinCase("logos.builtin_watch")
      let bpair = builtinPairOf("logos.builtin_watch")
      let bview = builtinViewOf(bpair)
      let bsocket = viewSocketPath(c.s, bpair)
      proc pairsNow(): seq[JsonNode] =
        let (pc, pj, praw) = c.ctlJson("view-pairs")
        checkpoint praw
        check pc == 0
        pj{"result"}{"pairs"}.getElems

      # Item 6: view-pairs reports it, ready, usable, marked configured.
      let ps0 = pairsNow()
      check ps0.len == 1
      if ps0.len == 1:
        let p = ps0[0]
        check p{"app"}.getStr == "logos.builtin_watch"
        check p{"pair"}.getStr == bpair
        check p{"backend"}.getStr == "bi-watch"
        check p{"view"}.getStr == bview
        check p{"socket"}.getStr == bsocket
        check p{"state"}.getStr == "ready"
        check p{"usable"}.getBool
        check p{"configured"}.getBool
      # Its view starts through logosctl, binds its socket, one target.
      check c.viewReady(d, bview, bsocket)

      # A package's pair beside it; not marked configured.
      let (gc, gj, graw) = c.ctlJson(
        "module",
        "create",
        "meter_module",
        "--package",
        "logos.uimeter@1.0.0",
        "--expect-commitment",
        c.rootOf("logos.uimeter"),
        "--request-key",
        "bi-k1",
      )
      checkpoint graw
      check gc == 0
      let backend = gj{"result"}{"instance"}.getStr
      let ps1 = pairsNow()
      check ps1.len == 2
      var paired = ""
      for p in ps1:
        if p{"app"}.getStr == "logos.uimeter":
          check p{"pair"}.getStr != bpair
          check p{"configured"}.isNil
          check p{"backend"}.getStr == backend
          paired = p{"view"}.getStr
      check paired.len > 0 and paired != bview

      # Item 9: no online command retires, unpins or revokes the built-in app.
      for args in [
        @["module", "retire", bview],
        @["module", "retire", "bi-watch"],
        @["revoke-auto-grants", "--package", "logos.builtin_watch"],
        @["revoke-auto-grants", "--instance", "bi-watch"],
        @["revoke-auto-grants", "--instance", bview],
        @["clear-package-pin", "watch_module"],
      ]:
        let (xc, _, xraw) = c.ctlJson(args)
        checkpoint xraw
        check xc != 0 and "is a deployment module" in xraw
      check c.stateOf(bview).len > 0
      check pairsNow().len == 2

      # The start sweep: with the package's pair gone from the record, its
      # view is a stray basecamp_view and goes; the configured view stays.
      check stopDaemonProc(d) == 0
      var doc = readViewPairs(c.s).get
      doc.pairs = doc.pairs.filterIt(it.app != "logos.uimeter")
      check writeViewPairs(c.s, doc).isOk
      d = c.startDaemonProc()
      c.expectReady(d)
      check eventually(
        "the stray view retired",
        d,
        proc(): bool =
          let (_, vj, _) = c.ctlJson("module", "ls", "--module", "basecamp_view")
          var names: seq[string]
          for m in vj{"result"}{"modules"}.getElems:
            names.add(m{"instance"}.getStr)
          paired notin names and bview in names,
      )
      check pairsNow().len == 1
      check c.viewReady(d, bview, bsocket)
      # The planted control for item 9: the same revoke for the package's app
      # is not refused.
      let (uc, _, uraw) = c.ctlJson("revoke-auto-grants", "--package", "logos.uimeter")
      checkpoint uraw
      check uc == 0
      check stopDaemonProc(d) == 0

    test "[G984; Fable's ruling, item 5] a package named like a built-in app is refused at create, and nothing is created":
      var (c, d) = builtinCase("logos.uimeter")
      let (nc, _, nraw) = c.ctlJson(
        "module",
        "create",
        "meter_module",
        "--package",
        "logos.uimeter@1.0.0",
        "--expect-commitment",
        c.rootOf("logos.uimeter"),
        "--request-key",
        "bi-k1",
      )
      checkpoint nraw
      check nc != 0 and "has the name of a built-in app" in nraw
      let (_, l0, _) = c.ctlJson("module", "ls", "--module", "meter_module")
      check l0{"result"}{"modules"}.getElems.len == 0
      check readPackagePins(c.s).get.pins.filterIt(it.package == "logos.uimeter").len ==
        0
      let (_, pj, _) = c.ctlJson("view-pairs")
      let ps = pj{"result"}{"pairs"}.getElems
      check ps.len == 1 and ps[0]{"configured"}.getBool
      # The planted control: the same module from a package with another name
      # is created.
      let (gc, _, graw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "bi-k2",
      )
      checkpoint graw
      check gc == 0
      let (_, l1, _) = c.ctlJson("module", "ls", "--module", "meter_module")
      check l1{"result"}{"modules"}.getElems.len == 1
      check stopDaemonProc(d) == 0

    test "[G988; Fable's S22 addendum, condition 5] S22 live: a built-in backend that readers lists lists packages and reads the catalog; the writes, fetch_readiness, and a backend or reader with one key only are refused":
      ## Three `beacon_module` probes (`tests/kit/daemon_sandbox_probe_impl.nim`),
      ## each running its `route` commands from its own binding in its init:
      ## bi-probe, a built-in app's backend that readers lists (both keys);
      ## bi-probe2, a built-in backend readers leaves out; rp-other, a reader no
      ## built-in app names. No operator rule names any of them. They are started
      ## once the catalog is acquired. bi-probe's two reads are the planted
      ## control for every refusal: the same commands, from an instance with one
      ## key, are refused.
      let c = newCase()
      let probes = ["bi-probe", "bi-probe2", "rp-other"]
      var mods: seq[LcnAppModule]
      for p in probes:
        mods.add(hostedEntry(p, "beacon_module", probeLib, beaconRoot, p))
      var dc = baseConfig(allowPins = true, catalogDoc = uiCatalog, extraModules = mods)
      dc.ui_views = Opt.some(
        LcnDcUiViews(
          artifact: Opt.some(viewArt),
          builtin_apps: Opt.some(
            @[
              LcnDcBuiltinApp(
                app: "logos.builtin_probe",
                backend: "bi-probe",
                contract_root: beaconRoot,
              ),
              LcnDcBuiltinApp(
                app: "logos.builtin_probe2",
                backend: "bi-probe2",
                contract_root: beaconRoot,
              ),
            ]
          ),
        )
      )
      var pmc = dc.package_manager.get
      pmc.readers = Opt.some(@[CliInstance, ShellInstance, "bi-probe", "rp-other"])
      dc.package_manager = Opt.some(pmc)
      check c.initWith(dc).code == 0
      c.stock(catalogDoc = uiCatalog, objs = uiObjects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.uimeter", "logos.uiplug")
      let d = c.readyWithCatalog(pkgCheck = "logos.uimeter")

      func byteSorted(xs: seq[seq[byte]]): seq[seq[byte]] =
        result = xs
        result.sort(
          proc(a, b: seq[byte]): int =
            for i in 0 ..< min(a.len, b.len):
              if a[i] != b[i]:
                return cmp(a[i], b[i])
            cmp(a.len, b.len)
        )

      let cs = pmContractSet().expect("the pinned Package Manager contract")
      let pmRoot = @(cs.primary.root)
      let pmSchema =
        encodeCbor(schemaResponse(cs, cs.primary.root).expect("the PM schema"))
      let (reads, readEvents) = pmReadAccess().expect("the read roots")
      let pmAccess =
        LogosNSRuntimeControlRouteAccess(
          methods: Opt.some(reads), subscribe_events: Opt.some(readEvents)
        ).encode.get
      proc pmWithWrite(m: string): seq[byte] =
        let (ws, _) = memberRoots(cs, [m], newSeq[string]()).expect(m)
        LogosNSRuntimeControlRouteAccess(methods: Opt.some(byteSorted(reads & ws))).encode.get

      let sfRoot = @LcnStorageFetchRoot
      let sfSchema = @LcnStorageFetchSchema
      let sfAccess =
        LogosNSRuntimeControlRouteAccess(
          methods: Opt.some(
            byteSorted(
              @[@LcnStorageFetchStatObjectRoot, @LcnStorageFetchReadObjectRoot]
            )
          )
        ).encode.get
      let sfReadiness =
        LogosNSRuntimeControlRouteAccess(
          methods: Opt.some(@[@LcnStorageFetchFetchReadinessRoot])
        ).encode.get
      let readReq =
        LcnNSStorageFetchReadObjectRequest(
          `object`: bytesOf("fetch-fake/state/" & CatalogName), offset: 0, length: 16
        ).encode.get
      let empty = @[0xA0'u8]

      proc line(
          label: string,
          root, schema, access: seq[byte],
          meth: string,
          params: seq[byte],
      ): string =
        "route " & label & " " & hexOf(root) & " " & hexOf(schema) & " " & hexOf(access) &
          " " & meth & " " & hexOf(params)

      let reading = @[
        line("pm-list", pmRoot, pmSchema, pmAccess, "list_packages", empty),
        line("sf-read", sfRoot, sfSchema, sfAccess, "read_object", readReq),
      ]
      var writing: seq[string]
      for m in ["install_package", "update_package", "remove_package"]:
        # The write asked in the route's access, then called on a read route.
        writing.add line(m & "-open", pmRoot, pmSchema, pmWithWrite(m), m, empty)
        writing.add line(m & "-call", pmRoot, pmSchema, pmAccess, m, empty)
      writing.add line(
        "sf-readiness", sfRoot, sfSchema, sfReadiness, "fetch_readiness", empty
      )

      proc run(p: string, cmds: seq[string]): Table[string, string] =
        let dir = c.s.modulesDir / p
        createDir(dir)
        writeFile(dir / "sandbox.cmd", cmds.join("\n") & "\n")
        let (sc, _, sraw) =
          c.ctlJson("module", "start", "beacon_module", "--instance", p)
        checkpoint sraw
        check sc == 0
        check eventually(
          p & " wrote its results",
          d,
          proc(): bool =
            fileExists(dir / "sandbox.out"),
        )
        for l in readFile(dir / "sandbox.out").splitLines:
          let parts = l.split(' ', 1)
          if parts.len == 2:
            result[parts[0]] = parts[1]
        checkpoint p & ": " & $result

      # Both keys: the reads answer.
      let got = run("bi-probe", reading & writing)
      let list = got.getOrDefault("pm-list")
      check list.startsWith("call ok ")
      if list.startsWith("call ok "):
        let v =
          decodeCbor(hex.fromHex(list["call ok ".len .. ^1]).get).expect("list cbor")
        var names: seq[string]
        for e in v.lookup("packages").get.items:
          names.add(e.lookup("identity").get.lookup("package").get.getText.get)
        checkpoint $names
        check "logos.uimeter" in names
      let read = got.getOrDefault("sf-read")
      check read.startsWith("call ok ")
      if read.startsWith("call ok "):
        let v =
          decodeCbor(hex.fromHex(read["call ok ".len .. ^1]).get).expect("read cbor")
        check v.lookup("data").get.getBytes.get == uiCatalog[0 ..< 16]
      # The writes, asked in a route or called on a read route, and fetch_readiness.
      for m in ["install_package", "update_package", "remove_package"]:
        check got.getOrDefault(m & "-open").startsWith("open err ")
        check got.getOrDefault(m & "-call").startsWith("call err ")
        check "ecInvalidParams" notin got.getOrDefault(m & "-call")
      check got.getOrDefault("sf-readiness").startsWith("open err ")
      # One key only: nothing on either contract.
      for p in ["bi-probe2", "rp-other"]:
        let r = run(p, reading)
        check r.getOrDefault("pm-list").startsWith("open err ")
        check r.getOrDefault("sf-read").startsWith("open err ")
      check stopDaemonProc(d) == 0

    template must(cond: untyped) =
      if not (cond):
        checkpoint "FAILED must: " & astToStr(cond)
        fail()
        raise newException(ValueError, "must failed: " & astToStr(cond))

    test "[Fable's Stage 2 review, fixes 4, 5, 9 and the smaller points] a UI app's view: files by id and its two roles through the running relay; a second create gets no grant; the start gate; uninstall paths; a pin set before its app was configured":
      let c = newCase()
      var dc = baseConfig(allowPins = true, catalogDoc = uiCatalog)
      dc.ui_views = Opt.some(LcnDcUiViews(artifact: Opt.some(viewArt)))
      check c.initWith(dc).code == 0
      c.stock(catalogDoc = uiCatalog, objs = uiObjects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.uimeter", "logos.uiplug")
      var d = c.readyWithCatalog(pkgCheck = "logos.uimeter")
      for p in ["logos.meter", "logos.uimeter"]:
        c.installPackage(d, p, "1.0.0")
      let uiRoot = c.rootOf("logos.uimeter")
      proc pairsNow(): seq[JsonNode] =
        let (_, j, _) = c.ctlJson("view-pairs")
        j{"result"}{"pairs"}.getElems

      proc viewListed(view: string): bool =
        let (_, j, _) = c.ctlJson("module", "ls", "--module", "basecamp_view")
        for m in j{"result"}{"modules"}.getElems:
          if m{"instance"}.getStr == view:
            return true
        false

      proc grantLines(d: Child): int =
        d.errText.splitLines.countIt("package auto-grant: issued " in it)

      let (gc, gj, graw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
        "--expect-commitment", uiRoot, "--request-key", "s2-k1",
      )
      checkpoint graw
      must gc == 0
      let backend = gj{"result"}{"instance"}.getStr
      must pairsNow().len == 1
      let view = pairsNow()[0]{"view"}.getStr
      let socket = pairsNow()[0]{"socket"}.getStr

      # [fix 4] A second create of the paired app is retired before any
      # automatic grant is issued (control: the backend's own grants).
      check eventually(
        "the backend's automatic grants",
        d,
        proc(): bool =
          autoGrantsOf(d, backend).len > 0,
      )
      let grantsBefore = grantLines(d)
      let (sc, _, sraw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
        "--expect-commitment", uiRoot, "--request-key", "s2-k2",
      )
      checkpoint sraw
      check sc != 0 and "already has its app's pair" in sraw
      let retiredAt = sraw.find(" was retired")
      must retiredAt > 0
      let second = sraw[sraw.rfind("; ", last = retiredAt) + 2 ..< retiredAt]
      checkpoint "the second create's instance: " & second
      check second.startsWith("m-") and second != backend
      sleep(500) # what logosd logged before it answered has been read
      check autoGrantsOf(d, second).len == 0
      check grantLines(d) == grantsBefore

      # [smaller point] The start gate reads the request's module: one naming
      # another module passes it, and the Runtime refuses the start (control:
      # the backend's own module starts it).
      let (wc, _, wraw) =
        c.ctlJson("module", "start", "watch_module", "--instance", backend)
      checkpoint wraw
      check wc != 0 and "does not match" in wraw
      let (mc, _, mraw) =
        c.ctlJson("module", "start", "meter_module", "--instance", backend)
      checkpoint mraw
      check mc == 0

      # [fix 9] Files by id and the view instance's two roles, through the
      # running relay (G974's rules).
      must c.viewReady(d, view, socket)
      when defined(posix):
        # Both roles on the view instance; a second connection of either is
        # refused while the first is open.
        let (sh, shAnswer) = hello(socket, shell = true)
        must shAnswer.isOk and shAnswer.get.kind == LcnUvServerMsgKind.lcn_Uv_ready
        check shAnswer.get.arm_lcn_Uv_ready.role.kind == LcnUvReadyRoleChoiceKind.Shell
        check shAnswer.get.arm_lcn_Uv_ready.instance == view
        # (viewReady's view connection may still be ending.)
        let vw = helloReady(socket, shell = false)
        must vw >= 0
        proc secondRefused(shell: bool): bool =
          ## A second connection of a role, once the spare slot is free: a
          ## view instance admits three connections at once (the two roles,
          ## and one to refuse a second), and the last refusal's ends
          ## asynchronously, answered "busy" meanwhile.
          let until = getMonoTime() + initDuration(milliseconds = 30_000 * Slow)
          while true:
            let (fd2, a2) = hello(socket, shell)
            discard fdClose(fd2)
            if a2.isOk and a2.get.kind == LcnUvServerMsgKind.lcn_Uv_error and
                "is busy or closing" in a2.get.arm_lcn_Uv_error.message and
                getMonoTime() < until:
              sleep(50)
              continue
            return refusedWith(a2, "connection is already open")

        check secondRefused(shell = true)
        check secondRefused(shell = false)

        # A file the shell opened read-only, read by id on the view connection,
        # at an offset; past its end, shorter.
        let picked = c.dir / "picked.txt"
        writeFile(picked, "0123456789abcdef")
        let fo = giveFile(sh, 1, picked, posix.O_RDONLY)
        must fo.isOk and fo.get.kind == LcnUvServerMsgKind.lcn_Uv_file_opened
        let fid = fo.get.arm_lcn_Uv_file_opened.file_id
        check fo.get.arm_lcn_Uv_file_opened.size == 16'u64
        let r1 = readOn(vw, 2, fid, 4, 6)
        check r1.code == 0'u8 and r1.data.get(@[]) == bytesOf("456789")
        let r2 = readOn(vw, 3, fid, 10, 100)
        check r2.code == 0'u8 and r2.data.get(@[]) == bytesOf("abcdef")
        let r3 = readOn(vw, 9, fid, 16, 4) # at the end: nothing
        check r3.code == 0'u8 and r3.data.get(@[]).len == 0
        # The roles: read is the view connection's, file and close_file the
        # shell connection's; each refusal keeps the connection.
        check sendUv(sh, readMsg(4, fid, 0, 4))
        check refusedWith(recvUv(sh), "read is a view connection's")
        check sendUv(vw, fileMsg(5))
        check refusedWith(recvUv(vw), "file is a view instance's shell connection's")
        check sendUv(vw, closeFileMsg(6, fid))
        check refusedWith(
          recvUv(vw), "close_file is a view instance's shell connection's"
        )
        check readOn(vw, 7, fid, 0, 2).code == 0'u8 # still there
        # Not opened read-only, or not a regular file: refused, nothing held.
        check giveFile(sh, 10, picked, posix.O_WRONLY).refusedWith(
          "not opened read-only"
        )
        check giveFile(sh, 11, c.dir, posix.O_RDONLY).refusedWith("not a regular file")
        # close_file: the id reads no more.
        check sendUv(sh, closeFileMsg(12, fid))
        let fc = recvUv(sh)
        check fc.isOk and fc.get.kind == LcnUvServerMsgKind.lcn_Uv_file_closed
        check readOn(vw, 13, fid, 0, 4).code != 0'u8
        # The limit: 64 files held; the 65th refused.
        var ids: seq[uint64]
        for i in 0 ..< 64:
          let x = giveFile(sh, uint64(100 + i), picked, posix.O_RDONLY)
          if x.isOk and x.get.kind == LcnUvServerMsgKind.lcn_Uv_file_opened:
            ids.add(x.get.arm_lcn_Uv_file_opened.file_id)
        check ids.len == 64
        check giveFile(sh, 200, picked, posix.O_RDONLY).refusedWith("files already")
        must ids.len > 0
        check readOn(vw, 201, ids[^1], 0, 1).code == 0'u8 # the control
        # The end of the shell connection closes every file it gave.
        discard fdClose(sh)
        let closedBy = getMonoTime() + initDuration(milliseconds = 30_000 * Slow)
        var gone = false
        var req = 300'u64
        while not gone and getMonoTime() < closedBy:
          inc req
          gone = readOn(vw, req, ids[0], 0, 1).code != 0'u8
          if not gone:
            sleep(50)
        check gone
        # The end of the view connection closes them too, so the next view
        # connection reads none of the last one's ids (the files close before
        # the role is free again).
        let sh2 = helloReady(socket, shell = true)
        must sh2 >= 0
        let fo2 = giveFile(sh2, 400, picked, posix.O_RDONLY)
        must fo2.isOk and fo2.get.kind == LcnUvServerMsgKind.lcn_Uv_file_opened
        let fid2 = fo2.get.arm_lcn_Uv_file_opened.file_id
        check readOn(vw, 401, fid2, 0, 3).code == 0'u8 # the control
        discard fdClose(vw)
        let vw2 = helloReady(socket, shell = false)
        must vw2 >= 0
        check readOn(vw2, 402, fid2, 0, 3).code != 0'u8
        discard fdClose(vw2)
        discard fdClose(sh2)

      # [smaller point] clear-package-pin of another module pinned to the same
      # package leaves the app's pair: only the backend's module removes it.
      # (The create is refused, the UI resource naming meter_module; its pin
      # stays.)
      let (oc, _, oraw) = c.ctlJson(
        "module", "create", "watch_module", "--package", "logos.uimeter@1.0.0",
        "--expect-commitment", uiRoot, "--request-key", "s2-w1",
      )
      checkpoint oraw
      check oc != 0
      let (cc, cj, craw) = c.ctlJson("clear-package-pin", "watch_module")
      checkpoint craw
      check cc == 0 and cj{"result"}{"cleared"}.getBool
      check pairsNow().len == 1
      check pairsNow()[0]{"state"}.getStr == "ready"
      check viewListed(view)

      # [fix 5] An uninstall whose backend step fails leaves the pair
      # `removing`: with run-time pins turned off offline, clear-package-pin of
      # the backend's module is refused, after the view went.
      check stopDaemonProc(d) == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var pm = dc.package_manager.get
          pm.allow_runtime_pins = Opt.none(bool)
          dc.package_manager = Opt.some(pm)
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      check eventually(
        "the pair listed",
        d,
        proc(): bool =
          pairsNow().len == 1,
      )
      check viewListed(view) # the planted control for the removal below
      let (fc5, _, fraw5) = c.ctlJson("clear-package-pin", "meter_module")
      checkpoint fraw5
      check fc5 != 0 and "runtime package pins are disabled" in fraw5
      let left = pairsNow()
      must left.len == 1
      check left[0]{"state"}.getStr == "removing"
      check not left[0]{"usable"}.getBool
      check not viewListed(view) # the view went first
      check readPackagePins(c.s).get.pins.filterIt(it.module == "meter_module").len == 1
      # [smaller point] A replay of the backend's create (its key is kept
      # across the restart) answers that its view is not there, the pair being
      # removed, not a bare success. Without --package: no pin is set.
      let (rc5, _, rraw5) =
        c.ctlJson("module", "create", "meter_module", "--request-key", "s2-k1")
      checkpoint rraw5
      check rc5 != 0 and backend in rraw5 and "its view was not made" in rraw5 and
        "being removed" in rraw5

      # [fix 9] A `removing` pair the record kept: the next start finishes it.
      check stopDaemonProc(d) == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var pm = dc.package_manager.get
          pm.allow_runtime_pins = Opt.some(true)
          dc.package_manager = Opt.some(pm)
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      check eventually(
        "the removing pair finished",
        d,
        proc(): bool =
          pairsNow().len == 0,
      )

      # [fix 9] clear-package-pin with a pair: the backend's module's pin goes,
      # and the pair with it.
      let (nc, nj, nraw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
        "--expect-commitment", uiRoot, "--request-key", "s2-k3",
      )
      checkpoint nraw
      must nc == 0
      let backend3 = nj{"result"}{"instance"}.getStr
      check backend3.len > 0
      must pairsNow().len == 1
      let view3 = pairsNow()[0]{"view"}.getStr
      let (pc, pj, praw) = c.ctlJson("clear-package-pin", "meter_module")
      checkpoint praw
      check pc == 0 and pj{"result"}{"cleared"}.getBool
      check pairsNow().len == 0
      check not viewListed(view3)

      # [G1038] The backend instances outlive the pin (this one, and the one
      # kept above): no pin may name another package for their module until
      # they are retired (the uninstall order's next step).
      let (gc2, _, graw2) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "s2-k4a",
      )
      checkpoint graw2
      check gc2 != 0
      check " runs logos.uimeter@1.0.0" in graw2
      let (lc3, lj3, lraw3) = c.ctlJson("module", "ls", "--module", "meter_module")
      checkpoint lraw3
      check lc3 == 0
      var backends: seq[string]
      for m in lj3{"result"}{"modules"}.getElems:
        backends.add(m{"instance"}.getStr)
      check backend3 in backends
      for i in backends:
        discard c.ctl("module", "stop", "meter_module", "--instance", i)
        let rb = c.ctl("module", "retire", i)
        checkpoint rb.stdout & rb.stderr
        check rb.code == 0

      # [fix 9; G984 item 5] A pin set before its package's name became a
      # built-in app's: the next create through it is refused.
      let (kc, _, kraw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "s2-k4",
      )
      checkpoint kraw
      check kc == 0 # the control: accepted before the configuration names it
      check pairsNow().len == 0 # logos.meter has no UI resource
      check stopDaemonProc(d) == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var ms = dc.modules.get(@[])
          ms.add(
            hostedEntry("bi-watch", "watch_module", watchLib, watchRoot, "bi-watch")
          )
          dc.modules = Opt.some(ms)
          var o = dc.orchestration.get(LcnDcOrchestration())
          var starts = o.start.get(@[])
          starts.add("bi-watch")
          o.start = Opt.some(starts)
          dc.orchestration = Opt.some(o)
          var uv = dc.ui_views.get
          uv.builtin_apps = Opt.some(
            @[
              LcnDcBuiltinApp(
                app: "logos.meter", backend: "bi-watch", contract_root: watchRoot
              )
            ]
          )
          dc.ui_views = Opt.some(uv)
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      let (bc, _, braw) =
        c.ctlJson("module", "create", "meter_module", "--request-key", "s2-k5")
      checkpoint braw
      check bc != 0 and "has the name of a built-in app" in braw
      check stopDaemonProc(d) == 0

    test "[G1051; Fable's QML design addendum, F11] a file to write through the running relay: the descriptor's checks, append only at the relay's position, max_bytes, failures sticky, every close a barrier, EFBIG":
      when defined(posix):
        const
          WriteHoldVar = "LCN_TEST_UV_WRITE_HOLD_FILE"
          FsizeVar = "LCN_TEST_UV_FSIZE_LIMIT"
          FsizeLimit = 2 * 1024 * 1024 ## the view instance's RLIMIT_FSIZE
          MaxWrite = 68719476736'u64 ## `ui_view.cddl`: max_bytes, at most 64 GiB
          Mib = 1024 * 1024
        let c = newCase()
        let hold = c.dir / "write-hold"
        putEnv(WriteHoldVar, hold)
        putEnv(FsizeVar, $FsizeLimit)
        defer:
          delEnv(WriteHoldVar)
          delEnv(FsizeVar)
        var dc = baseConfig(allowPins = true, catalogDoc = uiCatalog)
        dc.runtime.module_host_env = Opt.some(@SanitizerEnv & @[WriteHoldVar, FsizeVar])
        dc.ui_views = Opt.some(LcnDcUiViews(artifact: Opt.some(viewArt)))
        check c.initWith(dc).code == 0
        c.stock(catalogDoc = uiCatalog, objs = uiObjects)
        c.addAnchor("org1", orgPub1, "logos.meter", "logos.uimeter", "logos.uiplug")
        var d = c.readyWithCatalog(pkgCheck = "logos.uimeter")
        for p in ["logos.meter", "logos.uimeter"]:
          c.installPackage(d, p, "1.0.0")
        let (gc, _, graw) = c.ctlJson(
          "module",
          "create",
          "meter_module",
          "--package",
          "logos.uimeter@1.0.0",
          "--expect-commitment",
          c.rootOf("logos.uimeter"),
          "--request-key",
          "wf-k1",
        )
        checkpoint graw
        must gc == 0
        let (_, pj, _) = c.ctlJson("view-pairs")
        let pairs = pj{"result"}{"pairs"}.getElems
        must pairs.len == 1
        let view = pairs[0]{"view"}.getStr
        let socket = pairs[0]{"socket"}.getStr
        must c.viewReady(d, view, socket)
        let sh = helloReady(socket, shell = true)
        must sh >= 0
        let vw = helloReady(socket, shell = false)
        must vw >= 0
        let wnew = posix.O_WRONLY or posix.O_CREAT or posix.O_EXCL
        let asked = Opt.some(LcnUvFileWrite())
        var req = 0'u64
        proc next(): uint64 =
          inc req
          req

        proc fresh(name: string, mode = 0o600): string =
          ## A file the test made, set to `mode` (the umask may take bits off).
          result = c.dir / name
          let fd = posix.open(cstring(result), wnew, posix.Mode(0o600))
          doAssert fd >= 0, result
          discard posix.close(fd)
          doAssert posix.chmod(cstring(result), posix.Mode(mode)) == 0

        # The descriptor's checks; each refusal keeps the connection, and the
        # control is what the shell sends: O_CREAT | O_EXCL, 0600 in the open,
        # write-only.
        let ok1 = giveFile(sh, next(), c.dir / "w-ok", wnew, asked)
        let okId = openedId(ok1)
        check okId > 0
        check ok1.get.arm_lcn_Uv_file_opened.size == 0'u64
        check closedOk(sh, next(), okId)
        check giveFile(sh, next(), fresh("w-ro"), posix.O_RDONLY, asked).refusedWith(
          "not opened write-only"
        )
        check giveFile(sh, next(), fresh("w-rw"), posix.O_RDWR, asked).refusedWith(
          "not opened write-only"
        )
        writeFile(c.dir / "w-full", "x")
        discard posix.chmod(cstring(c.dir / "w-full"), posix.Mode(0o600))
        check giveFile(sh, next(), c.dir / "w-full", posix.O_WRONLY, asked).refusedWith(
          "not empty"
        )
        check giveFile(sh, next(), c.dir, posix.O_RDONLY, asked).refusedWith(
          "not a regular file"
        )
        block:
          var pp: array[2, cint]
          check posix.pipe(pp) == 0
          var m = fileMsg(next())
          m.arm_lcn_Uv_file.write = asked
          check sendUv(sh, m, [pp[1]])
          check recvUv(sh).refusedWith("not a regular file")
          discard posix.close(pp[0])
          discard posix.close(pp[1])
        # [Fable's W1] The mode is the shell's: group or other bits are
        # accepted (a volume without modes shows them on every file).
        for mode in [0o640, 0o604]:
          let r =
            giveFile(sh, next(), fresh("w-mode-" & $mode, mode), posix.O_WRONLY, asked)
          check closedOk(sh, next(), openedId(r))
        let wo = giveFile(sh, next(), fresh("w-0200", 0o200), posix.O_WRONLY, asked)
        check closedOk(sh, next(), openedId(wo)) # the control: owner write-only
        let linked = fresh("w-linked")
        check posix.link(cstring(linked), cstring(linked & "2")) == 0
        check giveFile(sh, next(), linked, posix.O_WRONLY, asked).refusedWith("2 names")
        check posix.unlink(cstring(linked & "2")) == 0
        check closedOk(
          sh, next(), openedId(giveFile(sh, next(), linked, posix.O_WRONLY, asked))
        )
        for most in [0'u64, MaxWrite + 1]:
          check giveFile(
            sh,
            next(),
            fresh("w-max-" & $most),
            posix.O_WRONLY,
            Opt.some(LcnUvFileWrite(max_bytes: Opt.some(most))),
          )
            .refusedWith("max_bytes is 1 to")
        for most in [1'u64, MaxWrite]:
          let r = giveFile(
            sh,
            next(),
            fresh("w-max-ok-" & $most),
            posix.O_WRONLY,
            Opt.some(LcnUvFileWrite(max_bytes: Opt.some(most))),
          )
          check closedOk(sh, next(), openedId(r))

        # Append only, at the relay's own position: the test moves the shared
        # offset through its own descriptor of the same open file between the
        # writes; `written` is the running total on every answer.
        block:
          let path = c.dir / "w-append"
          let own = posix.open(cstring(path), wnew, posix.Mode(0o600))
          must own >= 0
          var m = fileMsg(next())
          m.arm_lcn_Uv_file.write = asked
          check sendUv(sh, m, [own])
          let id = openedId(recvUv(sh))
          must id > 0
          let a = writeOn(vw, next(), id, bytesOf("abc"))
          check a.code == 0'u8 and a.written == Opt.some(3'u64)
          check posix.lseek(own, 1000, posix.SEEK_SET) == 1000
          let b = writeOn(vw, next(), id, bytesOf("def"))
          check b.code == 0'u8 and b.written == Opt.some(6'u64)
          check posix.lseek(own, 0, posix.SEEK_SET) == 0
          let s = writeOn(vw, next(), id, bytesOf("ghi"), sensitive = true)
          check s.code == 0'u8 and s.written == Opt.some(9'u64) # flagged: accepted
          discard posix.close(own)
          check closedWith(sh, next(), id, 9, failed = false)
          check readFile(path) == "abcdefghi"

        # max_bytes: a write past it writes nothing of its frame and fails the
        # file; a later write that would fit is refused too (sticky). The
        # control: writes that reach max_bytes exactly.
        block:
          let most = Opt.some(LcnUvFileWrite(max_bytes: Opt.some(5'u64)))
          let over = openedId(giveFile(sh, next(), c.dir / "w-over", wnew, most))
          must over > 0
          check writeOn(vw, next(), over, bytesOf("abc")).written == Opt.some(3'u64)
          let past = writeOn(vw, next(), over, bytesOf("def"))
          check past.code == uint8(ord(ErrorCode.ecInvalidParams))
          check past.written == Opt.some(3'u64)
          check past.message.get("").contains("max_bytes")
          let after = writeOn(vw, next(), over, bytesOf("d"))
          check after.code != 0'u8 and after.written == Opt.some(3'u64)
          check after.message.get("").contains("failed")
          # [Fable's W2] file_closed says the file failed, and again for a
          # second close_file of the id.
          check closedWith(sh, next(), over, 3, failed = true)
          check closedWith(sh, next(), over, 3, failed = true)
          check readFile(c.dir / "w-over") == "abc"
          let exact = openedId(giveFile(sh, next(), c.dir / "w-exact", wnew, most))
          must exact > 0
          check writeOn(vw, next(), exact, bytesOf("abc")).code == 0'u8
          let full = writeOn(vw, next(), exact, bytesOf("de"))
          check full.code == 0'u8 and full.written == Opt.some(5'u64)
          check closedWith(sh, next(), exact, 5, failed = false) # the control
          check readFile(c.dir / "w-exact") == "abcde"

        # The kinds and the roles: a read file is never written, a write file
        # never read; write is the view connection's. The controls are above.
        block:
          writeFile(c.dir / "r-file", "0123")
          let rid = openedId(giveFile(sh, next(), c.dir / "r-file", posix.O_RDONLY))
          must rid > 0
          let wid = openedId(giveFile(sh, next(), c.dir / "w-kinds", wnew, asked))
          must wid > 0
          let onRead = writeOn(vw, next(), rid, bytesOf("x"))
          check onRead.code == uint8(ord(ErrorCode.ecInvalidParams))
          check onRead.message.get("").contains("a file to read")
          check onRead.written.isNone
          let rr = readOn(vw, next(), wid, 0, 4)
          check rr.code == uint8(ord(ErrorCode.ecInvalidParams))
          check rr.message.get("").contains("a file to write")
          check sendUv(sh, writeMsg(next(), wid, bytesOf("x")))
          check refusedWith(recvUv(sh), "write is a view connection's")
          check readOn(vw, next(), rid, 0, 4).data.get(@[]) == bytesOf("0123")
          # After close_file a write is refused; close_file again answers
          # file_closed; an id never handed out is unknown.
          check writeOn(vw, next(), wid, bytesOf("x")).code == 0'u8
          check closedOk(sh, next(), wid)
          let late = writeOn(vw, next(), wid, bytesOf("y"))
          check late.code == uint8(ord(ErrorCode.ecInvalidParams))
          check closedOk(sh, next(), wid)
          check sendUv(sh, closeFileMsg(next(), 1_000_000'u64))
          check refusedWith(recvUv(sh), "unknown file_id")
          check readFile(c.dir / "w-kinds") == "x"
          check closedOk(sh, next(), rid)

        # Every close is a barrier. A held write (the test build waits while
        # the hold file exists), then close_file: file_closed comes only once
        # the write ended, and then the file holds the write.
        var heldBefore = 0
        proc held(): bool =
          eventually(
            "the write held",
            d,
            proc(): bool =
              d.errText.count("a write is held while " & hold) > heldBefore,
          )

        block:
          let id = openedId(giveFile(sh, next(), c.dir / "w-barrier", wnew, asked))
          must id > 0
          writeFile(hold, "")
          heldBefore = d.errText.count("a write is held while " & hold)
          let wreq = next()
          check sendUv(vw, writeMsg(wreq, id, bytesOf("held bytes")))
          must held()
          check sendUv(sh, closeFileMsg(next(), id))
          check recvUv(sh, 1_000).isErr # nothing yet: the close waits
          check getFileSize(c.dir / "w-barrier") == 0
          removeFile(hold)
          let w = writeResultOf(recvUv(vw))
          check w.code == 0'u8 and w.written == Opt.some(10'u64)
          let fc = recvUv(sh)
          check fc.isOk and fc.get.kind == LcnUvServerMsgKind.lcn_Uv_file_closed
          if fc.isOk and fc.get.kind == LcnUvServerMsgKind.lcn_Uv_file_closed:
            check fc.get.arm_lcn_Uv_file_closed.written == Opt.some(10'u64)
            check fc.get.arm_lcn_Uv_file_closed.failed.isNone
          check readFile(c.dir / "w-barrier") == "held bytes"
          check writeOn(vw, next(), id, bytesOf("z")).code != 0'u8

        # EFBIG: the view instance's files are limited to FsizeLimit; a write
        # past it fails the file (MODULE), and the instance lives on. The
        # controls: the writes under the limit, and a new file afterwards.
        block:
          let id = openedId(giveFile(sh, next(), c.dir / "w-big", wnew, asked))
          must id > 0
          let chunk = newSeq[byte](Mib)
          check writeOn(vw, next(), id, chunk).code == 0'u8
          let two = writeOn(vw, next(), id, chunk)
          check two.code == 0'u8 and two.written == Opt.some(uint64(FsizeLimit))
          let big = writeOn(vw, next(), id, bytesOf("x"))
          check big.code == uint8(ord(ErrorCode.ecModule))
          check big.written == Opt.some(uint64(FsizeLimit))
          check big.message.get("").contains("pwrite")
          check writeOn(vw, next(), id, bytesOf("y")).code != 0'u8 # sticky
          check closedWith(sh, next(), id, uint64(FsizeLimit), failed = true)
          check getFileSize(c.dir / "w-big") == FsizeLimit
          let again = openedId(giveFile(sh, next(), c.dir / "w-after", wnew, asked))
          must again > 0
          check writeOn(vw, next(), again, bytesOf("alive")).code == 0'u8
          check closedOk(sh, next(), again)

        # A held write, then the shell connection ends: its files close once
        # the write ended, so the write lands whole; a new shell connection's
        # close_file of that id answers file_closed.
        block:
          let id = openedId(giveFile(sh, next(), c.dir / "w-end", wnew, asked))
          must id > 0
          writeFile(hold, "")
          heldBefore = d.errText.count("a write is held while " & hold)
          check sendUv(vw, writeMsg(next(), id, bytesOf("last write")))
          must held()
          discard fdClose(sh)
          sleep(300)
          removeFile(hold)
          let w = writeResultOf(recvUv(vw))
          check w.code == 0'u8 and w.written == Opt.some(10'u64)
          check readFile(c.dir / "w-end") == "last write"
          let sh2 = helloReady(socket, shell = true)
          must sh2 >= 0
          # Closed with the connection; its end is kept for this answer.
          check closedWith(sh2, next(), id, 10, failed = false)
          check writeOn(vw, next(), id, bytesOf("z")).code != 0'u8
          discard fdClose(sh2)
        discard fdClose(vw)
        check stopDaemonProc(d) == 0
      else:
        skip()

    test "[G1034; Fable, basecamp-app-upgrade.md, the logosctl refusal] package remove and update refuse a version a pin or an instance names; held-packages lists them; --even-if-held removes it, and view-pairs then marks its app not usable":
      let c = newCase()
      var dc = baseConfig(allowPins = true, catalogDoc = uiCatalog)
      dc.ui_views = Opt.some(LcnDcUiViews(artifact: Opt.some(viewArt)))
      check c.initWith(dc).code == 0
      c.stock(catalogDoc = uiCatalog, objs = uiObjects)
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.uimeter", "logos.uiplug")
      var d = c.readyWithCatalog(pkgCheck = "logos.uimeter")
      for p in ["logos.meter", "logos.uimeter"]:
        c.installPackage(d, p, "1.0.0")
      let uiRoot = c.rootOf("logos.uimeter")
      proc heldNow(): seq[JsonNode] =
        let (hc, hj, hraw) = c.ctlJson("held-packages")
        checkpoint hraw
        check hc == 0
        hj{"result"}{"packages"}.getElems

      proc texts(j: JsonNode): seq[string] =
        for x in j.getElems:
          result.add(x.getStr)

      proc installed(pkg: string): bool =
        let l = c.ctl("package", "list", pkg)
        checkpoint l.stdout & l.stderr
        (pkg & " 1.0.0") in l.stdout.splitLines

      proc pairsNow(): seq[JsonNode] =
        let (_, j, _) = c.ctlJson("view-pairs")
        j{"result"}{"pairs"}.getElems

      # Nothing selects a package yet.
      check heldNow().len == 0
      check "no package is held" in c.ctl("held-packages").stdout

      # A pin and an instance select logos.meter@1.0.0.
      let (pc, pj, praw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "h-k1",
      )
      checkpoint praw
      must pc == 0
      let plain = pj{"result"}{"instance"}.getStr
      let h1 = heldNow()
      must h1.len == 1
      check h1[0]{"package"}.getStr == "logos.meter"
      check h1[0]{"version"}.getStr == "1.0.0"
      check h1[0]{"pins"}.texts == @["meter_module"]
      check h1[0]{"instances"}.texts == @[plain]

      # remove and update refuse it, naming both; it stays installed.
      for action in ["remove", "update"]:
        let r = c.ctl("package", action, "logos.meter", "1.0.0")
        checkpoint action & ": " & r.stdout & r.stderr
        check r.code == 4
        check "held: logos.meter 1.0.0 is held by the pin of meter_module, instance " &
          plain in r.stderr
        check "--even-if-held" in r.stderr
      check installed("logos.meter")
      # The flag is for remove and update alone.
      let wrong = c.ctl("package", "list", "--even-if-held")
      checkpoint wrong.stderr
      check wrong.code == 1 and
        "--even-if-held is for package remove and update" in wrong.stderr

      # [condition 1] With its pin cleared, the instance still holds it.
      check c.ctl("clear-package-pin", "meter_module").code == 0
      let h2 = heldNow()
      must h2.len == 1
      check h2[0]{"pins"}.texts.len == 0
      check h2[0]{"instances"}.texts == @[plain]
      let r2 = c.ctl("package", "remove", "logos.meter", "1.0.0")
      checkpoint r2.stderr
      check r2.code == 4 and "is held by instance " & plain in r2.stderr

      # The control: retired, nothing holds it, and the remove goes through.
      let ret = c.ctl("module", "retire", plain)
      checkpoint ret.stdout & ret.stderr
      check ret.code == 0
      check heldNow().len == 0
      let r3 = c.ctl("package", "remove", "logos.meter", "1.0.0")
      checkpoint r3.stdout & r3.stderr
      check r3.code == 0
      check not installed("logos.meter")

      # [condition 3] A UI app's backend version taken away with
      # --even-if-held: view-pairs marks the app not usable, and says why;
      # installing that version again makes it usable.
      let (gc, gj, graw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.uimeter@1.0.0",
        "--expect-commitment", uiRoot, "--request-key", "h-k2",
      )
      checkpoint graw
      must gc == 0
      let backend = gj{"result"}{"instance"}.getStr
      check eventually(
        "the pair is usable",
        d,
        proc(): bool =
          let ps = pairsNow()
          ps.len == 1 and ps[0]{"usable"}.getBool,
      )
      let h3 = heldNow()
      must h3.len == 1
      check h3[0]{"package"}.getStr == "logos.uimeter"
      check h3[0]{"instances"}.texts == @[backend]
      let forced =
        c.ctl("package", "remove", "logos.uimeter", "1.0.0", "--even-if-held")
      checkpoint forced.stdout & forced.stderr
      check forced.code == 0
      check not installed("logos.uimeter")
      let ps = pairsNow()
      must ps.len == 1
      checkpoint $ps[0]
      check not ps[0]{"usable"}.getBool
      check "its backend's package logos.uimeter@1.0.0 is not installed" in
        ps[0]{"reason"}.getStr
      c.installPackage(d, "logos.uimeter", "1.0.0")
      let ps2 = pairsNow()
      must ps2.len == 1
      check ps2[0]{"usable"}.getBool
      check stopDaemonProc(d) == 0

    test "[G967 on; plan §2.5] permissions set on a package instance: only what its verified manifest requests":
      let c = newCase()
      let permRule = LcnApRule(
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
      check c.initWith(baseConfig(allowPins = true, extraRules = @[permRule])).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter")
      let d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      let (cc, cj, craw) = c.ctlJson(
        "module", "create", "meter_module", "--package", "logos.meter@1.0.0",
        "--request-key", "perm-k1",
      )
      checkpoint craw
      check cc == 0
      let inst = cj{"result"}{"instance"}.getStr
      check inst.len > 0

      # A permission the manifest does not request: refused by logosd, and the
      # settings stay as they were.
      let (g0c, g0, _) = c.ctlJson("permissions", "get", inst)
      check g0c == 0
      let rev0 = g0{"result", "state", "revision"}.getBiggestInt
      let (nc, nj, nraw) = c.ctlJson(
        "permissions", "set", inst, "--permission", "logos.example.not-requested"
      )
      checkpoint nraw
      check nc == 4 and nj{"code"}.getStr == "NOT_AUTHORISED"
      check "does not request logos.example.not-requested" in nraw
      # The requested permission with other constraints: refused too.
      let other = c.dir / "other-constraints.cbor"
      writeFile(other, textOf(encodeCbor(cborMap((cbor("x"), cbor(1'u64))))))
      let (oc, oj, oraw) = c.ctlJson(
        "permissions",
        "set",
        inst,
        "--permission",
        "logos-core-nim.host-ambient=@" & other,
      )
      checkpoint oraw
      check oc == 4 and oj{"code"}.getStr == "NOT_AUTHORISED"
      check "does not request logos-core-nim.host-ambient" in oraw
      let (g1c, g1, _) = c.ctlJson("permissions", "get", inst)
      check g1c == 0 and g1{"result", "state", "revision"}.getBiggestInt == rev0

      # What it requests, as requested, and none: the Runtime applies them.
      let (ac, aj, araw) = c.ctlJson(
        "permissions", "set", inst, "--permission", "logos-core-nim.host-ambient"
      )
      checkpoint araw
      check ac == 0
      # The instance already holds it from its create (the profile's minimum,
      # G110, G253), so the Runtime applies the same set at the same revision.
      check aj{"result", "state", "application"}.getStr == "applied"
      check aj{"result", "state", "revision"}.getBiggestInt >= rev0
      let held = aj{"result", "state", "permissions"}.getElems
      check held.len == 1 and
        held[0]{"permission"}.getStr == "logos-core-nim.host-ambient" and
        held[0]{"constraints"}.getStr == "a0"
      let (zc, _, zraw) = c.ctlJson("permissions", "set", inst, "--clear")
      checkpoint zraw
      check zc == 0
      check "update_permission_settings refused" in d.errText
      check stopDaemonProc(d) == 0

    test "all runtime pin safety refusals and offline logosctl pin list/remove":
      let c = newCase()
      # Start 1: allow_runtime_pins OFF (default).
      let polRule = LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(
          subject: LcnApSubject(modules: Opt.some(@["pol_mod"])),
          scopes: @[
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_provider_access,
              arm_lcn_Ap_provider_access: LcnApProviderAccess(
                contract: LcnApProviderAccessContractChoice(
                  kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                  arm_logos_Schema_commitment: SchemaCommitment(schema_root: meterRoot),
                ),
                actions: @[LcnApAction(kind: LcnApActionKind.Discover)],
              ),
            )
          ],
        ),
      )
      check c.initWith(baseConfig(allowPins = false, extraRules = @[polRule])).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.other")

      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.meter", "2.0.0")
      c.installPackage(d, "logos.other", "1.0.0")

      # Refusal 1: allow_runtime_pins is disabled.
      let rOff =
        c.ctl("module", "create", "meter_module", "--package", "logos.meter@1.0.0")
      checkpoint rOff.stdout & "\n" & rOff.stderr
      check rOff.code != 0
      check "disabled" in (rOff.stdout & rOff.stderr)
      check stopDaemonProc(d) == 0

      # Enable allow_runtime_pins offline and restart.
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var pm = dc.package_manager.get
          pm.allow_runtime_pins = Opt.some(true)
          dc.package_manager = Opt.some(pm)
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")

      # Refusal 2: reserved / logos_* module names.
      let rLogo =
        c.ctl("module", "create", "logos_bad", "--package", "logos.meter@1.0.0")
      check rLogo.code != 0
      check "reserved" in (rLogo.stdout & rLogo.stderr)
      let rCtl = c.ctl("module", "create", "logosctl", "--package", "logos.meter@1.0.0")
      check rCtl.code != 0

      # Refusal 3: configured module (fetch_fake_module is in modules).
      let rConf =
        c.ctl("module", "create", "fetch_fake_module", "--package", "logos.meter@1.0.0")
      check rConf.code != 0
      check "already configured" in (rConf.stdout & rConf.stderr)

      # Refusal 4: policy-named module (R l.1367).
      let rPol = c.ctl("module", "create", "pol_mod", "--package", "logos.meter@1.0.0")
      check rPol.code != 0
      check "policy.rules" in (rPol.stdout & rPol.stderr)

      # Valid pin: logos.meter@1.0.0.
      let (ok1c, ok1j, ok1raw) =
        c.ctlJson("module", "create", "meter_module", "--package", "logos.meter@1.0.0")
      checkpoint ok1raw
      check ok1c == 0
      let inst1 = ok1j{"result"}{"instance"}.getStr

      # Refusal 5: conflicting package for existing module pin (logos.other != logos.meter).
      let rConfPkg =
        c.ctl("module", "create", "meter_module", "--package", "logos.other@1.0.0")
      checkpoint rConfPkg.stdout & "\n" & rConfPkg.stderr
      check rConfPkg.code != 0
      check "already pinned to package logos.meter" in
        (rConfPkg.stdout & rConfPkg.stderr)

      # [G1038] Another version of the same package passes checkPinAllowed, but
      # not while inst1 runs 1.0.0 (the G1038 test has the control).
      let r2 =
        c.ctl("module", "create", "meter_module", "--package", "logos.meter@2.0.0")
      checkpoint r2.stdout & "\n" & r2.stderr
      check r2.code != 0
      check ("instance " & inst1 & " runs logos.meter@1.0.0") in (r2.stdout & r2.stderr)

      # Offline pin commands refuse while logosd holds the session lock!
      let busyList = c.ctl("pin", "list")
      check busyList.code != 0
      let busyRem = c.ctl("pin", "remove", "meter_module")
      check busyRem.code != 0

      # Stop logosd and test offline `logosctl pin list` & `pin remove`!
      check stopDaemonProc(d) == 0
      let (lc, lj, lraw) = c.ctlJson("pin", "list")
      checkpoint lraw
      check lc == 0
      check lj{"result"}{"pins"}.len == 1
      check lj{"result"}{"pins"}[0]{"module"}.getStr == "meter_module"
      check lj{"result"}{"pins"}[0]{"package"}.getStr == "logos.meter"
      check lj{"result"}{"pins"}[0]{"version"}.getStr == "1.0.0"

      let (rmc, rmj, rmraw) = c.ctlJson("pin", "remove", "meter_module")
      checkpoint rmraw
      check rmc == 0
      check rmj{"result"}{"removed"}{"module"}.getStr == "meter_module"

      let (lc2, lj2, _) = c.ctlJson("pin", "list")
      check lc2 == 0 and lj2{"result"}{"pins"}.len == 0

      # Restart: existing instance inst1 is UNTOUCHED (R l.3490), while new create
      # without --package fails because the pin was removed!
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      check c.ctl("module", "start", "meter_module", "--instance", inst1).code == 0
      check c.reaches(d, inst1, "ready")
      let noPin = c.ctl("module", "create", "meter_module")
      check noPin.code != 0
      check stopDaemonProc(d) == 0

    test "signer rotation recovery, removal refusal, and upgrade via replacement instance + state_transfers":
      let c = newCase()
      check c.initWith(baseConfig(extraRules = @[callerRule(meterRoot)])).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter")

      # Install logos.meter@1.0.0 (signed by orgKey1) and configure meter-1.
      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      check stopDaemonProc(d) == 0

      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var ms = dc.modules.get(@[])
          ms.add(
            pkgModuleEntry(
              "meter-1", "meter_module", "logos.meter", "1.0.0", Opt.some("m1")
            )
          )
          dc.modules = Opt.some(ms)
          var o = dc.orchestration.get
          o.start = Opt.some(@[FakeInstance, "meter-1"])
          dc.orchestration = Opt.some(o)
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, "meter-1", "ready")
      # Write a canary file into m1's state directory to verify state_transfers later.
      writeFile(c.s.modulesDir / "m1" / "canary.txt", "from-v1")

      # Remove logos.meter@1.0.0 from PM, stop meter-1, and verify start fails (removal refusal).
      check c.ctl("module", "stop", "meter_module", "--instance", "meter-1").code == 0
      check c.reaches(d, "meter-1", "unloaded")
      # [G1034] meter-1's retained selection holds it: removed on purpose.
      let (remRc, _, remRaw) =
        c.ctlJson("package", "remove", "logos.meter", "1.0.0", "--even-if-held")
      checkpoint remRaw
      check remRc == 0
      let badStart = c.ctl("module", "start", "meter_module", "--instance", "meter-1")
      checkpoint badStart.stdout & "\n" & badStart.stderr
      # Runtime either rejects start or transitions meter-1 to error!
      check eventually(
        "meter-1 fails without installed package",
        d,
        proc(): bool =
          badStart.code != 0 or c.stateOf("meter-1") == "error",
      )
      check stopDaemonProc(d) == 0

      # Signer rotation: add orgKey2 anchor, switch catalog to meter100Key2 (equal
      # manifest commitment, signed by orgKey2) + meter200!
      c.addAnchor("org2", orgPub2, "logos.meter")
      c.stock(rotatedCatalog, rotatedObjects)
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var pm = dc.package_manager.get
          pm.catalog.digest = @(blake3(rotatedCatalog))
          dc.package_manager = Opt.some(pm)
      )
      d = c.readyWithCatalog("logos.meter", "1.0.0")
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.meter", "2.0.0")

      # Recover / start meter-1 under rotated signer orgKey2 -> SUCCEEDS and retains
      # original signer orgPub1!
      discard c.ctl("module", "recover", "meter-1")
      check c.ctl("module", "start", "meter_module", "--instance", "meter-1").code == 0
      check c.reaches(d, "meter-1", "ready")
      let (sc1, sj1, sraw1) = c.ctlJson("module", "summary", "meter-1")
      checkpoint sraw1
      check sc1 == 0
      check sj1{"result"}{"selection"}{"package"}{"version"}.getStr == "1.0.0"
      check stopDaemonProc(d) == 0

      # Upgrade via replacement instance meter-2 (logos.meter@2.0.0) + state_transfers!
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var ms: seq[LcnAppModule]
          for m in dc.modules.get(@[]):
            if m.instance != "meter-1":
              ms.add(m)
          ms.add(
            pkgModuleEntry(
              "meter-2", "meter_module", "logos.meter", "2.0.0", Opt.some("m2")
            )
          )
          dc.modules = Opt.some(ms)
          dc.state_transfers = Opt.some(
            @[
              LcnAppStateTransfer(
                `from`: "meter-1",
                to: "meter-2",
                mode: LcnAppStateTransferModeChoice(
                  kind: LcnAppStateTransferModeChoiceKind.Move
                ),
              )
            ]
          )
          var o = dc.orchestration.get
          o.start = Opt.some(@[FakeInstance, "meter-2"])
          dc.orchestration = Opt.some(o)
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, "meter-2", "ready")
      check fileExists(c.s.modulesDir / "m2" / "canary.txt")
      check readFile(c.s.modulesDir / "m2" / "canary.txt") == "from-v1"
      let (sc2, sj2, sraw2) = c.ctlJson("module", "summary", "meter-2")
      checkpoint sraw2
      check sc2 == 0
      check sj2{"result"}{"selection"}{"package"}{"version"}.getStr == "2.0.0"
      check stopDaemonProc(d) == 0

    test "logosctl grant issue end-to-end (S15, packages selector, cross-module call, bounds & denials)":
      let c = newCase()
      # Offline rules:
      # 1. Watch package may use its own Runtime Control methods (NO provider-access to meter).
      # 2. `issue` rule allows lcn_call to issue provider-access on meterRoot ONLY to
      #    targets in packages ["logos.watch"] with max_validity_ms = 120000!
      # NOTE: NO operator `allow` rule grants lcn_call access to `authority` (S15 alone does!).
      var rcMethods = @[
        LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: "close_route"),
        LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: "describe_provider"),
        LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: "establish_route"),
        LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: "list_modules"),
        LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: "renew_route"),
      ]
      sortSet(rcMethods)
      let watchRcRule = LcnApRule(
        kind: LcnApRuleKind.lcn_Ap_allow,
        arm_lcn_Ap_allow: LcnApAllow(
          subject: LcnApSubject(packages: Opt.some(@["logos.watch"])),
          scopes: @[
            LcnApScope(
              kind: LcnApScopeKind.lcn_Ap_runtime_control,
              arm_lcn_Ap_runtime_control:
                LcnApRuntimeControl(methods: Opt.some(rcMethods)),
            )
          ],
        ),
      )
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
            arm_lcn_Ap_subject: LcnApSubject(packages: Opt.some(@["logos.watch"])),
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
          max_validity_ms: Opt.some(120_000'u64),
        ),
      )
      check c.initWith(
        baseConfig(allowPins = true, extraRules = @[watchRcRule, issueRule])
      ).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.watch")

      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.watch", "1.0.0")

      # Create & start meter_module and watch_module via --package!
      let (mc, mj, mraw) =
        c.ctlJson("module", "create", "meter_module", "--package", "logos.meter@1.0.0")
      checkpoint mraw
      check mc == 0
      let meterInst = mj{"result"}{"instance"}.getStr
      check c.ctl("module", "start", "meter_module", "--instance", meterInst).code == 0
      check c.reaches(d, meterInst, "ready")

      let (wc, wj, wraw) =
        c.ctlJson("module", "create", "watch_module", "--package", "logos.watch@1.0.0")
      checkpoint wraw
      check wc == 0
      let watchInst = wj{"result"}{"instance"}.getStr
      # Find watchInst's state assignment directory and write watch.cmd (meterRoot, meterSchema, noopen).
      let watchModRec = c.moduleOf(watchInst)
      let watchStateId = watchModRec{"state_assignment"}.getStr
      check watchStateId.len > 0
      let watchStateDir = c.s.modulesDir / watchStateId
      check ensurePrivateDir(watchStateDir).isOk
      writeFile(
        watchStateDir / "watch.cmd",
        hexOf(meterRoot) & "\n" & hexOf(meterSchema) & "\nnoopen\n",
      )
      check c.ctl("module", "start", "watch_module", "--instance", watchInst).code == 0
      check c.reaches(d, watchInst, "ready")

      # Before grant: watch cannot open a route to meter (NOT_AUTHORISED).
      let (preRc, preJ, preRaw) = c.callJson(
        "watch_module", "probe", "op=1", "route=0", "slot=0", "channel=0", "value=0",
        "--instance", watchInst,
      )
      checkpoint preRaw
      check preRc == 0
      check preJ{"result"}{"code"}.getInt != 0

      let meterHex = hexOf(meterRoot)
      let wrongHex = hexOf(watchRoot)

      # Out-of-bounds denial 1: wrong target (meterInst is NOT in packages ["logos.watch"]).
      let (d1c, _, d1raw) = c.ctlJson(
        "grant", "issue", "--target", meterInst, "--contract", meterHex, "--action",
        "call", "--expires-in", "60s",
      )
      checkpoint d1raw
      check d1c != 0

      # Out-of-bounds denial 2: wrong contract (watchRoot not allowed by issue rule).
      let (d2c, _, d2raw) = c.ctlJson(
        "grant", "issue", "--target", watchInst, "--contract", wrongHex, "--action",
        "call", "--expires-in", "60s",
      )
      checkpoint d2raw
      check d2c != 0

      # Out-of-bounds denial 3: exceeds max_validity_ms (300s > 120s).
      let (d3c, _, d3raw) = c.ctlJson(
        "grant", "issue", "--target", watchInst, "--contract", meterHex, "--action",
        "call", "--expires-in", "300s",
      )
      checkpoint d3raw
      check d3c != 0

      # Out-of-bounds denial 4: missing --expires-in when max_validity_ms is set.
      let (d4c, _, d4raw) = c.ctlJson(
        "grant", "issue", "--target", watchInst, "--contract", meterHex, "--action",
        "call",
      )
      checkpoint d4raw
      check d4c != 0

      # Valid `logosctl grant issue` within bounds -> SUCCEEDS!
      let (gc, gj, graw) = c.ctlJson(
        "grant", "issue", "--target", watchInst, "--contract", meterHex, "--action",
        "discover", "--action", "establish-route", "--action", "renew-route",
        "--action", "call", "--provider", meterInst, "--expires-in", "60s",
      )
      checkpoint graw
      check gc == 0
      check gj{"status"}.getStr == "ok"
      check gj{"result"}{"grant"}{"grant_id"}.getStr.len > 0

      # Now watch opens route to meter (op=1) and calls meter.read(channel=5) (op=2)!
      let (op1Rc, op1J, op1Raw) = c.callJson(
        "watch_module", "probe", "op=1", "route=0", "slot=0", "channel=0", "value=0",
        "--instance", watchInst,
      )
      checkpoint op1Raw
      check op1Rc == 0
      check op1J{"result"}{"code"}.getInt == 0
      check op1J{"result"}{"value"}.getInt == 1

      let (op2Rc, op2J, op2Raw) = c.callJson(
        "watch_module", "probe", "op=2", "route=0", "slot=0", "channel=5", "value=1",
        "--instance", watchInst,
      )
      checkpoint op2Raw
      check op2Rc == 0
      check op2J{"result"}{"code"}.getInt == 0
      check op2J{"result"}{"value"}.getInt == 50
      check op2J{"result"}{"note"}.getStr == "ch5"

      # Remove the offline `issue` rule, restart, and verify `grant issue` is denied!
      check stopDaemonProc(d) == 0
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var kept: seq[LcnApRule]
          for r in dc.policy.arm_Capability_authority.rules:
            if r.kind != LcnApRuleKind.lcn_Ap_issue:
              kept.add(r)
          dc.policy.arm_Capability_authority.rules = kept
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      let (noRuleRc, _, noRuleRaw) = c.ctlJson(
        "grant", "issue", "--target", watchInst, "--contract", meterHex, "--action",
        "call", "--expires-in", "60s",
      )
      checkpoint noRuleRaw
      check noRuleRc != 0
      check stopDaemonProc(d) == 0

    test "signer-based policy rules (grant issue, provider-access, execution) and equal-commitment signer rotation [PKG-0423] [RUN-0996]":
      let c = newCase()
      let pub1 = @orgPub1
      let pub2 = @orgPub2
      var callActions = @[
        LcnApAction(kind: LcnApActionKind.Call),
        LcnApAction(kind: LcnApActionKind.Discover),
        LcnApAction(kind: LcnApActionKind.Establish_route),
        LcnApAction(kind: LcnApActionKind.Renew_route),
      ]
      sortSet(callActions)

      proc signerCallRule(pub: seq[byte]): LcnApRule =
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
                  actions: @[
                    LcnApAction(kind: LcnApActionKind.Call),
                    LcnApAction(kind: LcnApActionKind.Establish_route),
                    LcnApAction(kind: LcnApActionKind.Renew_route),
                  ],
                  providers: Opt.some(LcnApSelector(signers: Opt.some(@[pub]))),
                ),
              ),
            ],
          ),
        )

      proc signerStopDenyRule(pub: seq[byte]): LcnApRule =
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_deny,
          arm_lcn_Ap_deny: LcnApDeny(
            subject: LcnApSubject(instances: Opt.some(@[CtlInstance])),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_module_execution,
                arm_lcn_Ap_module_execution: LcnApModuleExecution(
                  targets: LcnApSelector(signers: Opt.some(@[pub])),
                  actions: @[
                    LcnApModuleExecutionActionsLIChoice(
                      kind: LcnApModuleExecutionActionsLIChoiceKind.Stop
                    )
                  ],
                ),
              )
            ],
            code:
              Opt.some(LcnApDenyCodeChoice(kind: LcnApDenyCodeChoiceKind.Target_denied)),
          ),
        )

      proc signerIssueRule(pub: seq[byte]): LcnApRule =
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_issue,
          arm_lcn_Ap_issue: LcnApIssue(
            subject: LcnApSubject(instances: Opt.some(@[CliInstance])),
            targets: LcnApTarget(
              kind: LcnApTargetKind.lcn_Ap_subject,
              arm_lcn_Ap_subject: LcnApSubject(signers: Opt.some(@[pub])),
            ),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_provider_access,
                arm_lcn_Ap_provider_access: LcnApProviderAccess(
                  contract: LcnApProviderAccessContractChoice(
                    kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                    arm_logos_Schema_commitment:
                      SchemaCommitment(schema_root: meterRoot),
                  ),
                  actions: callActions,
                ),
              )
            ],
            max_validity_ms: Opt.some(120_000'u64),
          ),
        )

      check c.initWith(
        baseConfig(
          extraRules =
            @[signerCallRule(pub1), signerStopDenyRule(pub1), signerIssueRule(pub1)]
        )
      ).code == 0
      c.stock()
      c.addAnchor("org1", orgPub1, "logos.meter", "logos.watch")

      # Start 1: install logos.meter@1.0.0 and logos.watch@1.0.0 (both signed by orgKey1).
      var d = c.readyWithCatalog()
      c.installPackage(d, "logos.meter", "1.0.0")
      c.installPackage(d, "logos.watch", "1.0.0")
      check stopDaemonProc(d) == 0

      # Configure package-backed meter-1 and watch-1; seed watch.cmd so watch-1 starts cleanly.
      let watchStateDir = c.s.modulesDir / "w1"
      check ensurePrivateDir(watchStateDir).isOk
      writeFile(
        watchStateDir / "watch.cmd",
        hexOf(meterRoot) & "\n" & hexOf(meterSchema) & "\nnoopen\n",
      )
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var ms = dc.modules.get(@[])
          ms.add(
            pkgModuleEntry(
              "meter-1", "meter_module", "logos.meter", "1.0.0", Opt.some("m1")
            )
          )
          ms.add(
            pkgModuleEntry(
              "watch-1", "watch_module", "logos.watch", "1.0.0", Opt.some("w1")
            )
          )
          dc.modules = Opt.some(ms)
          var o = dc.orchestration.get
          o.start = Opt.some(@[FakeInstance, "meter-1", "watch-1"])
          dc.orchestration = Opt.some(o)
      )

      # Start 2: both meter-1 and watch-1 run with verified signer orgPub1.
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      check c.ctl("module", "start", "meter_module", "--instance", "meter-1").code == 0
      check c.reaches(d, "meter-1", "ready")
      check c.reaches(d, "watch-1", "ready")

      let meterHex = hexOf(meterRoot)

      # 1. provider-access rule with providers: { signers: [orgPub1] } ALLOWS meter-1.
      let (rc1, j1, raw1) =
        c.callJson("meter_module", "read", "channel=2", "--instance", "meter-1")
      checkpoint raw1
      check rc1 == 0 and j1{"result"}{"reading"}{"value"}.getInt == 20

      # 2. execution deny rule with targets: { signers: [orgPub1] } DENIES stopping meter-1.
      let stopDeny = c.ctl("module", "stop", "meter_module", "--instance", "meter-1")
      checkpoint stopDeny.stdout & "\n" & stopDeny.stderr
      check stopDeny.code != 0

      # 3. grant issue with targets: { signers: [orgPub1] } SUCCEEDS for orgPub1-signed
      #    watch-1 and is DENIED for non-package fetch-1.
      let (g1c, g1j, g1raw) = c.ctlJson(
        "grant", "issue", "--target", "watch-1", "--contract", meterHex, "--action",
        "call", "--expires-in", "60s",
      )
      checkpoint g1raw
      check g1c == 0 and g1j{"status"}.getStr == "ok"

      let (gNonPkgRc, _, gNonPkgRaw) = c.ctlJson(
        "grant", "issue", "--target", FakeInstance, "--contract", meterHex, "--action",
        "call", "--expires-in", "60s",
      )
      checkpoint gNonPkgRaw
      check gNonPkgRc != 0
      check stopDaemonProc(d) == 0

      # Rotate logos.meter@1.0.0 under equal manifest_commitment from orgKey1 -> orgKey2.
      # Keep meter-1 out of auto-start during Start 3 so we can replace the installed
      # package cleanly and start meter-1 under orgKey2.
      c.addAnchor("org2", orgPub2, "logos.meter")
      c.stock(rotatedCatalog, rotatedObjects)
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var pm = dc.package_manager.get
          pm.catalog.digest = @(blake3(rotatedCatalog))
          dc.package_manager = Opt.some(pm)
          var o = dc.orchestration.get
          o.start = Opt.some(@[FakeInstance, "watch-1"])
          dc.orchestration = Opt.some(o)
      )

      # Start 3: replace logos.meter@1.0.0 with orgKey2-signed equal-commitment package
      # and start meter-1 (updates selection.signer orgPub1 -> orgPub2 with cache drop).
      d = c.readyWithCatalog("logos.meter", "1.0.0")
      check c.reaches(d, "watch-1", "ready")
      # [G1034] meter-1 holds it: replaced on purpose, the same version.
      let (rmRc, _, rmRaw) =
        c.ctlJson("package", "remove", "logos.meter", "1.0.0", "--even-if-held")
      checkpoint rmRaw
      check rmRc == 0
      c.installPackage(d, "logos.meter", "1.0.0")

      let startRot = c.ctl("module", "start", "meter_module", "--instance", "meter-1")
      checkpoint startRot.stdout & "\n" & startRot.stderr
      check startRot.code == 0
      check c.reaches(d, "meter-1", "ready")

      # Under [orgPub1] rules after rotation to orgPub2:
      # - provider-access to meter-1 is DENIED!
      let (rcDeny, _, rawDeny) =
        c.callJson("meter_module", "read", "channel=3", "--instance", "meter-1")
      checkpoint rawDeny
      check rcDeny != 0

      # - grant issue to orgPub2-signed meter-1 is DENIED, while orgPub1-signed watch-1 still SUCCEEDS!
      let (g2DenyRc, _, g2DenyRaw) = c.ctlJson(
        "grant", "issue", "--target", "meter-1", "--contract", meterHex, "--action",
        "call", "--expires-in", "60s",
      )
      checkpoint g2DenyRaw
      check g2DenyRc != 0

      let (gWatchOkRc, gWatchOkJ, gWatchOkRaw) = c.ctlJson(
        "grant", "issue", "--target", "watch-1", "--contract", meterHex, "--action",
        "call", "--expires-in", "60s",
      )
      checkpoint gWatchOkRaw
      check gWatchOkRc == 0 and gWatchOkJ{"status"}.getStr == "ok"

      # - execution deny rule targeting [orgPub1] no longer blocks stopping orgPub2-signed meter-1!
      let stopAllow = c.ctl("module", "stop", "meter_module", "--instance", "meter-1")
      checkpoint stopAllow.stdout & "\n" & stopAllow.stderr
      check stopAllow.code == 0
      check c.reaches(d, "meter-1", "unloaded")
      check stopDaemonProc(d) == 0

      # Start 4: update offline rules from [orgPub1] -> [orgPub2] and verify meter-1 is ALLOWED!
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          var rules = @[
            callerRule(fakeRoot),
            callerRule(@LcnStorageFetchRoot, discoverOnly = true),
            signerCallRule(pub2),
            signerIssueRule(pub2),
          ]
          sortSet(rules)
          dc.policy.arm_Capability_authority.rules = rules
          var o = dc.orchestration.get
          o.start = Opt.some(@[FakeInstance, "meter-1", "watch-1"])
          dc.orchestration = Opt.some(o)
      )
      d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, PmInstance, "ready")
      check c.ctl("module", "start", "meter_module", "--instance", "meter-1").code == 0
      check c.reaches(d, "meter-1", "ready")
      check c.reaches(d, "watch-1", "ready")

      let (rc2, j2, raw2) =
        c.callJson("meter_module", "read", "channel=6", "--instance", "meter-1")
      checkpoint raw2
      check rc2 == 0 and j2{"result"}{"reading"}{"value"}.getInt == 60

      let (g2OkRc, g2OkJ, g2OkRaw) = c.ctlJson(
        "grant", "issue", "--target", "meter-1", "--contract", meterHex, "--action",
        "call", "--expires-in", "60s",
      )
      checkpoint g2OkRaw
      check g2OkRc == 0 and g2OkJ{"status"}.getStr == "ok"

      let (gWatchDenyRc, _, gWatchDenyRaw) = c.ctlJson(
        "grant", "issue", "--target", "watch-1", "--contract", meterHex, "--action",
        "call", "--expires-in", "60s",
      )
      checkpoint gWatchDenyRaw
      check gWatchDenyRc != 0
      check stopDaemonProc(d) == 0
