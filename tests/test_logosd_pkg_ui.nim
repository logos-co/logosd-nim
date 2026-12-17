## End-to-end daemon tests for a UI app installed as a package (Step 5-8;
## `test_logosd_pkg_selection`'s cases until they were two suites, with one
## harness, `support/pkgselcase`): `logosctl module create --package` of a UI
## app and its view pair, the files its view may load, the in-process mark and
## its signer, built-in apps, the view relay and the files it writes through,
## and package remove and update against a pin or an instance.

when defined(posix) or defined(windows):
  include ./support/pkgselcase
  import std/tables
  import ../logos_daemon/ui_views/[pairs, ui_view_types, uiresource, wire]
  import logos_core/transport/io/sock
  import ./support/viewbuild
  when defined(posix):
    from std/posix import nil

  let
    probeLib = buildKitLibrary("daemon_sandbox_probe_impl.nim", "lpsprobe")
    beaconRoot = @(
      acceptContractSet(readFile(fixtureDir / "beacon_module.cddl"))
      .expect("the beacon_module contract set").primary.root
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

  suite "logosd package-backed UI apps: view pairs, built-in apps and the view relay [5-8]":
    teardown:
      cleanupAll()
      check hostsGone()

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
