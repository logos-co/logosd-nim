## End-to-end daemon tests for a UI app installed as a package (Step 5-8): how
## `logosctl module create --package` pairs a view with its backend, and which
## files that view may load. `test_logosd_pkg_ui`'s first two cases until they
## were a suite of their own [IMPL]: with them that suite could not finish
## under MemorySanitizer in the CI job's 240 minutes (run 51734671500), and a
## job's shards cannot cut a suite. They share `support/pkguicase`.

when defined(posix) or defined(windows):
  include ./support/pkgselcase
  include ./support/pkguicase

  let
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

  suite "logosd package-backed UI apps: view pairs and the files a view may load [5-8]":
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
