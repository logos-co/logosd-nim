## Unit and end-to-end tests for Basecamp Migration Phase 0B `logosctl`
## extensions: `revoke-auto-grants`, `clear-package-pin`, `host-stats`,
## additive `reload-package-trust` and `reload-package-catalog` (DECISIONS
## G966, the owner's O-BC1).

import std/[json, monotimes, os, strutils, tables, times]
import unittest2
import results
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/[accept, outcome]
import logos_sdk_common/pins
import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
import logos_sdk_common/testing/[specdata, testdirs]
import logos_core/crypto/slhdsa
import logos_core/durable
import logos_core/package/[lgx, manifest, signing, trustdoc]
from logos_core/authority/scopes import sortSet
import
  ../logos_daemon/[
    compose, config, ctlwire, daemon_config_types, packagepins, pmreload, session,
    sessioninit, trustfile,
  ]

when defined(posix) or defined(windows):
  import
    logos_core/testing/[
      childbuild, modulehostbuild, pmbuild, pmfixture, sanitizerenv, shortdir, slowdown
    ]
  import logos_sdk/testing/kitbuild
  import ./support/[clibuild, daemonbuild, daemonproc, testbounds]

suite "ctl_extensions.unit: additive trust enforcement (G966 / I179)":
  test "checkAdditiveTrust accepts strictly additive updates and rejects withdrawals, modifications, and non-monotonic revisions":
    var key1 = newSeq[byte](48)
    var key2 = newSeq[byte](48)
    var key3 = newSeq[byte](48)
    key1[0] = 0x11'u8
    key2[0] = 0x22'u8
    key3[0] = 0x33'u8
    let a1 = LcnTrustAnchor(
      kid: @[byte('k'), byte('1')],
      public_key: key1,
      packages: @["pkg.alpha", "pkg.beta"],
    )
    let a2 = LcnTrustAnchor(
      kid: @[byte('k'), byte('2')], public_key: key2, packages: @["pkg.gamma"]
    )
    var cur = floorTrust()
    cur.revision = 2'u64
    cur = cur.withAnchor(a1).expect("withAnchor a1")

    # Non-monotonic revision rejected.
    var sameRev = cur
    check checkAdditiveTrust(cur, sameRev).isErr
    var lowerRev = cur
    lowerRev.revision = 1'u64
    check checkAdditiveTrust(cur, lowerRev).isErr

    # Development switch change rejected with I179 notice.
    var devToggle = cur
    devToggle.revision = 3'u64
    devToggle.development = true
    let rDev = checkAdditiveTrust(cur, devToggle)
    check rDev.isErr
    check "I179" in rDev.error

    # Anchor withdrawal rejected with I179 notice.
    var dropAnchor = floorTrust()
    dropAnchor.revision = 3'u64
    let rDrop = checkAdditiveTrust(cur, dropAnchor)
    check rDrop.isErr
    check "I179" in rDrop.error
    check "restart" in rDrop.error

    # Anchor key modification rejected with I179 notice.
    var modKey = floorTrust()
    modKey.revision = 3'u64
    modKey = modKey
      .withAnchor(
        LcnTrustAnchor(
          kid: a1.kid, public_key: key3, packages: @["pkg.alpha", "pkg.beta"]
        )
      )
      .expect("modKey")
    let rMod = checkAdditiveTrust(cur, modKey)
    check rMod.isErr
    check "I179" in rMod.error

    # Package name withdrawal rejected with I179 notice.
    var dropPkg = floorTrust()
    dropPkg.revision = 3'u64
    dropPkg = dropPkg
      .withAnchor(
        LcnTrustAnchor(kid: a1.kid, public_key: key1, packages: @["pkg.alpha"])
      )
      .expect("dropPkg")
    let rPkg = checkAdditiveTrust(cur, dropPkg)
    check rPkg.isErr
    check "I179" in rPkg.error

    # Additive: higher revision + extra package on existing anchor + new anchor -> OK!
    var additive = cur.withNames(a1.kid, ["pkg.delta"]).expect("add name")
    additive = additive.withAnchor(a2).expect("add anchor 2")
    additive.revision = 3'u64
    check checkAdditiveTrust(cur, additive).isOk

    # Fable's replaceProtected review, finding 5: the catalog and provenance
    # selections stay as they are; selecting, changing or dropping one is no
    # addition.
    var catSel = additive
    catSel.catalog.selected = Opt.some("logos.catalog.example")
    let rCat = checkAdditiveTrust(cur, catSel)
    check rCat.isErr
    check "catalog" in rCat.error
    var provCur = cur
    provCur.provenance.selected = Opt.some("logos.provenance.example")
    var provDrop = additive
    provDrop.provenance.selected = Opt.none(string)
    let rProv = checkAdditiveTrust(provCur, provDrop)
    check rProv.isErr
    check "provenance" in rProv.error
    var provKept = additive
    provKept.provenance.selected = Opt.some("logos.provenance.example")
    check checkAdditiveTrust(provCur, provKept).isOk

  test "C3: PmReloader stages without premature disk writes, rolls back cleanly on swap failure, and fails closed on missing daemon-config":
    let tmpRoot = getTempDir() / ("lcn-pmrel-unit-" & $getCurrentProcessId())
    if dirExists(tmpRoot):
      removeDir(tmpRoot)
    defer:
      try:
        removeDir(tmpRoot)
      except CatchableError:
        discard
    let s = Session(dir: tmpRoot / "s")
    createLayout(s).expect("createLayout")
    var key1 = newSeq[byte](48)
    var key2 = newSeq[byte](48)
    for i in 0 ..< 48:
      key1[i] = byte(0x10 + i)
      key2[i] = byte(0x50 + i)
    let a1 = LcnTrustAnchor(kid: @[1'u8], public_key: key1, packages: @["pkg.alpha"])
    let a2 = LcnTrustAnchor(kid: @[2'u8], public_key: key2, packages: @["pkg.beta"])
    var trustV2 = floorTrust().withAnchor(a1).expect("anchor 1")
    trustV2.revision = 2'u64
    let st2 = writeTrustFile(s, trustV2).expect("writeTrustFile v2")
    writeMark(s, st2).expect("writeMark v2")

    let rtId = "00000000-0000-4000-8000-000000000099"
    let catObj1 = @[byte('c'), byte('a'), byte('t'), byte('1')]
    let catObj2 = @[byte('c'), byte('a'), byte('t'), byte('2')]
    let catDig1 = @(blake3(catObj1))
    let catDig2 = @(blake3(catObj2))
    let initialPmInput = encodeCbor(
      cborMap(
        (cbor("format"), cbor("logos-core-nim.pm-input.v1")),
        (cbor("runtime_instance_id"), cbor(rtId)),
        (cbor("trust"), cbor(trustV2.encode.expect("enc v2"))),
        (cbor("resolver_limits"), toCbor(presetResolverLimits())),
        (
          cbor("storage"),
          cborArray(
            cborMap(
              (cbor("binding"), cbor("main")), (cbor("instance"), cbor("fetch-1"))
            )
          ),
        ),
        (
          cbor("catalog"),
          cborMap(
            (cbor("storage"), cbor("main")),
            (cbor("object"), cbor(catObj1)),
            (cbor("digest"), cbor(catDig1)),
          ),
        ),
      )
    )
    let rel = newPmReloader(s, nil, st2, initialPmInput, @[]).expect("newPmReloader")
    defer:
      freePmReloader(rel)

    var trustV3 = trustV2.withAnchor(a2).expect("anchor 2")
    trustV3.revision = 3'u64
    let trustV3Bytes = trustV3.encode.expect("enc v3")

    lockReloader(rel)
    defer:
      unlockReloader(rel)

    # 1. prepareTrustReload MUST NOT touch trust.cbor or advance trust-mark.cbor on disk
    #    (so a failure during stop_module leaves disk untouched and retry unblocked).
    let plan1 = prepareTrustReload(rel, trustV3Bytes).expect("prepareTrustReload")
    check readMark(s).expect("mark after prepare").get.revision == 2'u64
    check readTrust(s).expect("trust after prepare").file.revision == 2'u64

    # 2. persistTrustPlan writes the file only: the mark comes after the swap,
    #    so a failed swap never lowers it (Fable's replaceProtected review,
    #    finding 4). rollbackTrustPlan restores rev 2, and a retry of rev 3 is
    #    not wedged.
    persistTrustPlan(rel, plan1).expect("persistTrustPlan")
    check readMark(s).expect("mark after persist").get.revision == 2'u64
    check readTrust(s).expect("trust after persist").file.revision == 3'u64
    rollbackTrustPlan(rel, plan1).expect("rollbackTrustPlan")
    check readMark(s).expect("mark after rollback").get.revision == 2'u64
    check readTrust(s).expect("trust after rollback").file.revision == 2'u64
    # Retry succeeds cleanly with the exact same rev 3 payload!
    let planRetry = prepareTrustReload(rel, trustV3Bytes).expect("retry after rollback")
    check planRetry.revision == 3'u64

    # 2b. An offline edit waiting for a restart is not overwritten in silence
    #     (finding 6): with trust.cbor on disk other than the trust in force,
    #     the reload is refused and names it; nothing on disk changes.
    var offline = trustV2.withoutAnchor(a1.kid).expect("offline removal")
    offline.revision = 4'u64
    discard writeTrustFile(s, offline).expect("offline edit")
    let pending = prepareTrustReload(rel, trustV3Bytes)
    check pending.isErr
    check "offline edit" in pending.error[1]
    check readTrust(s).expect("trust after refusal").file.revision == 4'u64
    check readMark(s).expect("mark after refusal").get.revision == 2'u64
    discard writeTrustFile(s, trustV2).expect("undo the offline edit")

    # 2c. After a good swap the mark advances (file, swap, mark).
    let planMark = prepareTrustReload(rel, trustV3Bytes).expect("prepare for mark")
    persistTrustPlan(rel, planMark).expect("persist for mark")
    markTrustPlan(rel, planMark).expect("markTrustPlan")
    check readMark(s).expect("mark after mark").get.revision == 3'u64
    check readTrust(s).expect("trust after mark").file.revision == 3'u64

    # 3. prepareCatalogReload MUST fail closed when daemon-config.cbor is missing!
    let missingCfg = prepareCatalogReload(rel, "main", catObj2, catDig2)
    check missingCfg.isErr

    # Write a valid daemon-config.cbor with package_manager, verify prepareCatalogReload
    # does NOT mutate disk, and persistCatalogPlan + rollbackCatalogPlan restores cleanly.
    var dc = defaultDaemonConfig(rtId)
    dc.package_manager = Opt.some(
      LcnDcPackageManager(
        state: "pm",
        storage:
          @[daemon_config_types.LcnPmBinding(binding: "main", instance: "fetch-1")],
        catalog: daemon_config_types.LcnPmCatalogRef(
          storage: "main", `object`: catObj1, digest: catDig1
        ),
      )
    )
    let cfgBytes1 = dc.encode.expect("dc encode")
    writeAtomic(s.dir, DaemonConfigName, cfgBytes1).expect("write daemon-config")

    let catPlan =
      prepareCatalogReload(rel, "main", catObj2, catDig2).expect("prepareCatalogReload")
    # Disk still holds catalog 1 after prepare!
    check readDaemonConfig(s).expect("cfg after prepare")[0].package_manager.get.catalog.digest ==
      catDig1
    persistCatalogPlan(rel, catPlan).expect("persistCatalogPlan")
    check readDaemonConfig(s).expect("cfg after persist")[0].package_manager.get.catalog.digest ==
      catDig2
    rollbackCatalogPlan(rel, catPlan).expect("rollbackCatalogPlan")
    check readDaemonConfig(s).expect("cfg after rollback")[0].package_manager.get.catalog.digest ==
      catDig1

when defined(posix) or defined(windows):
  const
    ReadyMs = 120_000 * Slow
    StopMs = 30_000 * Slow
    CtlRunMs = 120_000 * Slow
    CtlTimeout = $(100_000 * Slow)
    HostOs =
      when defined(macosx):
        "darwin"
      elif defined(windows):
        "windows"
      else:
        "linux"
    HostArch = when defined(arm64): "aarch64" else: "x86_64"
    # Pack only the current host platform variant so sanitizer-instrumented libraries
    # are not duplicated 5x inside each .lgx archive (31.8 MiB under MSan -> ~6.3 MiB).
    Hosts = [(HostOs & "-" & HostArch, HostOs, HostArch)]

  func hexOf(bytes: openArray[byte]): string =
    for b in bytes:
      result.add(toHex(b, 2).toLowerAscii)

  proc fileBytes(path: string): seq[byte] =
    let s = readFile(path)
    result = newSeq[byte](s.len)
    if s.len > 0:
      copyMem(addr result[0], unsafeAddr s[0], s.len)

  proc digestOfFile(path: string): seq[byte] =
    @(blake3(fileBytes(path)))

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
  ): seq[byte] =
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
            (cbor("permission"), cbor("host-ambient")),
            (cbor("constraints"), cbor(encodeCbor(cborMap()))),
            (cbor("reason"), cbor("ctl extensions test")),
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

  proc runCtl(
      ctlExe, sessionDir: string, args: openArray[string], workDir: string
  ): (int, string, string) =
    var full = @["--session-dir", sessionDir, "--json", "--timeout", CtlTimeout]
    for a in args:
      full.add(a)
    let r = runOnce(ctlExe, full, workDir, timeoutMs = CtlRunMs)
    (r.code, r.stdout, r.stderr)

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

  let
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    hostExe = moduleHostProgram()
    cliArt = cliArtifact()
    fakeLib = buildKitLibrary("fetch_fake_impl.nim", "ctlextfake")
    meterLib = buildKitLibrary("meter_impl.nim", "ctlextmeter")
    watchLib = buildKitLibrary("watch_impl.nim", "ctlextwatch")
    shapesLib = buildKitLibrary("shapes_impl.nim", "ctlextshapes")
    pmLib = pmLibrary()
    fakeRoot = @(
      acceptContractSet(
        readFile(fixtureDir / "fetch_fake_module.cddl"),
        [readFile(sdkContractDir / "lcn_storage_fetch.cddl")],
      )
      .expect("fake contract").primary.root
    )
    meterRoot = @(
      acceptContractSet(mirror("IFC/3.9.1.module.cddl"))
      .expect("meter contract").primary.root
    )
    watchRoot = @(
      acceptContractSet(readFile(fixtureDir / "watch_module.cddl"))
      .expect("watch contract").primary.root
    )
    shapesRoot = @(
      acceptContractSet(readFile(fixtureDir / "shapes_module.cddl"))
      .expect("shapes contract").primary.root
    )

  template must(cond: untyped) =
    if not (cond):
      checkpoint "FAILED must: " & astToStr(cond)
      fail()
      raise newException(ValueError, "must failed: " & astToStr(cond))

  suite "ctl_extensions.e2e: host-stats, revoke-auto-grants, clear-package-pin, reload-package-trust, reload-package-catalog":
    test "all five logosctl extensions work live and online PM reloads leave sibling modules uninterrupted":
      let root = makeShortBase(
        "ctlext",
        deepest = "/s/run/ep/12345678/logos_logos_package_manager.sock",
        perCase = true,
      )
      defer:
        try:
          removeDir(root)
        except OSError:
          discard
      let s = Session(dir: root / "s")

      # Two distinct SLH-DSA-SHA2-192s publisher keys:
      # - Key 1 (trusted at startup): signs logos.watch@1.0.0
      # - Key 2 (added online via reload-package-trust): signs logos.shapes@2.0.0
      let (sk1, pk1) = testKey(41)
      let (sk2, pk2) = testKey(42)

      let watchLgx = buildModuleLgx(
        "logos.watch",
        "1.0.0",
        "watch_module",
        "watch",
        fileBytes(watchLib),
        watchRoot,
        "pub-1",
        sk1,
      )
      let shapesLgx = buildModuleLgx(
        "logos.shapes",
        "2.0.0",
        "shapes_module",
        "shapes",
        fileBytes(shapesLib),
        shapesRoot,
        "pub-2",
        sk2,
      )

      let catV1 = catalogBytes(
        [entryOf("logos.watch", "1.0.0", locator = "fetch-fake/state/watch-1.0.0")]
      )
      let catV2 = catalogBytes(
        [
          entryOf("logos.watch", "1.0.0", locator = "fetch-fake/state/watch-1.0.0"),
          entryOf("logos.shapes", "2.0.0", locator = "fetch-fake/state/shapes-2.0.0"),
        ],
        sequence = 2'u64,
      )
      let catV1Digest = @(blake3(catV1))
      let catV2Digest = @(blake3(catV2))

      var dc = defaultDaemonConfig("assigned-by-init")
      dc.runtime.module_host = Opt.some(hostExe)
      dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dc.runtime.stop_deadline_ms = Opt.some(uint32(10_000 * Slow))
      dc.runtime.shutdown_grace_ms = Opt.some(uint32(10_000 * Slow))
      dc.withTestBounds() # [G951] lcn_call's routes to the hosted providers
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
            "meter-sibling", "meter_module", meterLib, meterRoot, "meter-sibling"
          ),
        ]
      )
      var orch = dc.orchestration.get(LcnDcOrchestration())
      orch.start = Opt.some(@["fetch-1", "meter-sibling"])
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
      var rules = @[
        callerRule(fakeRoot),
        callerRule(@LcnStorageFetchRoot, discoverOnly = true),
        callerRule(meterRoot),
      ]
      sortSet(rules)
      dc.policy.arm_Capability_authority.rules = rules

      let initRes = initSession(s, InitOptions(config: Opt.some(dc), exe: dExe))
      if initRes.isErr:
        checkpoint "initSession failed: " & initRes.error
      must initRes.isOk

      # Populate fetch-1's objects dir (fetch_fake_module reads objects from <state>/objects).
      let fetchDir = s.modulesDir / "fetch-1"
      let fetchObjDir = fetchDir / "objects"
      for d in [s.stateDir, s.modulesDir, fetchDir, fetchObjDir]:
        ensurePrivateDir(d).expect("fetch dirs")
      # [IMPL; v0.6.1 review L6] Bytes go to writeFile's openArray[byte]
      # overload, which writes by length. On Windows the string overload writes
      # up to a NUL (fprintf "%s"), and a seq[byte] cast to a string has none,
      # so whatever followed it in memory landed in the file too.
      writeFile(fetchObjDir / "catalog-v1", catV1)
      writeFile(fetchObjDir / "catalog-v2", catV2)
      writeFile(fetchObjDir / "watch-1.0.0", watchLgx)
      writeFile(fetchObjDir / "shapes-2.0.0", shapesLgx)

      # Initial trust file (revision 2): trusts ONLY pub-1 for logos.watch.
      let a1 = LcnTrustAnchor(
        kid: bytesOf("pub-1"), public_key: @(pk1), packages: @["logos.watch"]
      )
      var trustV2 = floorTrust().withAnchor(a1).expect("anchor 1")
      trustV2.revision = 2'u64
      let st2 = writeTrustFile(s, trustV2).expect("writeTrustFile")
      writeMark(s, st2).expect("writeMark")

      let dChild = spawnChild(dExe, ["--session-dir", s.dir], root, "logosd-ctlext")
      defer:
        if dChild.alive:
          discard runCtl(ctlExe, s.dir, ["daemon", "stop", "--wait"], root)
          if waitExit(dChild, StopMs) < 0:
            killChild(dChild)

      # Wait until status succeeds and package_manager + meter-sibling are ready.
      let readyDeadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
      var daemonUp = false
      while getMonoTime() < readyDeadline and dChild.alive:
        let (rc, _, _) = runCtl(ctlExe, s.dir, ["status"], root)
        if rc == 0:
          daemonUp = true
          break
        sleep(100)
      if not daemonUp:
        checkpoint "logosd stderr:\n" & dChild.errText
      must daemonUp
      let (wPm, _, _) =
        runCtl(ctlExe, s.dir, ["module", "wait", "logos_package_manager"], root)
      must wPm == 0
      let (wSib, _, _) = runCtl(
        ctlExe,
        s.dir,
        ["module", "wait", "meter_module", "--instance", "meter-sibling"],
        root,
      )
      must wSib == 0

      # Mark fetch_fake_module ready and wait until package_manager acquires catalog-v1.
      let (frRc, frOut, frErr) = runCtl(
        ctlExe,
        s.dir,
        [
          "call", "fetch_fake_module", "set_readiness", "--request",
          """{"readiness": "ready", "held": []}""",
        ],
        root,
      )
      checkpoint frOut & frErr
      must frRc == 0
      var cat1Ready = false
      let cat1Deadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while getMonoTime() < cat1Deadline and dChild.alive:
        let (clRc, clOut, _) = runCtl(ctlExe, s.dir, ["catalog", "list"], root)
        if clRc == 0 and "logos.watch" in clOut:
          cat1Ready = true
          break
        sleep(100)
      if not cat1Ready:
        checkpoint "logosd stderr:\n" & dChild.errText
      must cat1Ready

      # 1. host-stats: verify live logos-module-host children (fetch-1, meter-sibling, package_manager)
      let (hsRc, hsOut, hsErr) = runCtl(ctlExe, s.dir, ["host-stats"], root)
      checkpoint hsOut & hsErr
      must hsRc == 0
      let hsJson = parseJson(hsOut)["result"]
      check hsJson["daemon_pid"].getInt > 0
      let hostsArr = hsJson["hosts"]
      check hostsArr.len >= 3
      for h in hostsArr:
        check h["pid"].getInt > 0
        check h["rss_bytes"].getBiggestInt > 0
        check h["cpu_time_ms"].getBiggestInt >= 0

      # Record meter-sibling's in-memory read counter (channel 20 increments m.reads).
      let (sib1Rc, sib1Out, sib1Err) = runCtl(
        ctlExe,
        s.dir,
        ["call", "meter_module", "read", "channel=20", "--instance", "meter-sibling"],
        root,
      )
      checkpoint sib1Out & sib1Err
      must sib1Rc == 0
      let readsBefore = parseJson(sib1Out)["result"]["reading"]["value"].getInt
      check readsBefore == 1

      # 2. Install logos.watch@1.0.0, create package-backed instance, then test
      #    revoke-auto-grants & clear-package-pin (G979)
      let (instRc, instOut, instErr) =
        runCtl(ctlExe, s.dir, ["package", "install", "logos.watch", "1.0.0"], root)
      checkpoint instOut & instErr
      must instRc == 0

      let (crRc, crOut, crErr) = runCtl(
        ctlExe,
        s.dir,
        ["module", "create", "watch_module", "--package", "logos.watch@1.0.0"],
        root,
      )
      checkpoint crOut & crErr
      must crRc == 0
      let createdInst = parseJson(crOut)["result"]["instance"].getStr
      check createdInst.len > 0

      # Verify pin and auto-grants were persisted.
      check readPackagePins(s).expect("pins").pins.len == 1
      let autoBefore = readAutoGrants(s).expect("autoBefore")
      check createdInst in autoBefore
      check autoBefore.getOrDefault(createdInst).len >= 1

      # Revoke auto-grants by package (before retiring, so it deterministically exercises
      # runtimeRevokeProtectedGrant without racing async retire revocation), then retire
      # and clear-package-pin.
      let (ragRc, ragOut, ragErr) =
        runCtl(ctlExe, s.dir, ["revoke-auto-grants", "--package", "logos.watch"], root)
      checkpoint ragOut & ragErr
      must ragRc == 0
      let ragRes = parseJson(ragOut)["result"]
      check ragRes["revoked_grants"].getInt >= 1
      check ragRes["instances"].len == 1
      check ragRes["instances"][0].getStr == createdInst
      check readAutoGrants(s).expect("autoAfter").len == 0

      let (retRc, _, _) = runCtl(ctlExe, s.dir, ["module", "retire", createdInst], root)
      must retRc == 0

      let (cpRc, cpOut, cpErr) =
        runCtl(ctlExe, s.dir, ["clear-package-pin", "watch_module"], root)
      checkpoint cpOut & cpErr
      must cpRc == 0
      let cpRes = parseJson(cpOut)["result"]
      check cpRes["module"].getStr == "watch_module"
      check cpRes["cleared"].getBool == true
      check readPackagePins(s).expect("pinsAfter").pins.len == 0

      # 3. reload-package-trust (G966):
      # 3a. Reject non-monotonic revision (revision 2 <= 2)
      let badRevFile = root / "trust-same-rev.cbor"
      # [IMPL; v0.6.1 review L6] Bytes, not a cast string, as the objects above.
      writeFile(badRevFile, trustV2.encode.expect("enc"))
      let (brRc, brOut, _) =
        runCtl(ctlExe, s.dir, ["reload-package-trust", badRevFile], root)
      check brRc != 0
      check "revision" in brOut.toLowerAscii

      # 3b. Reject withdrawal (removing pub-1 anchor) with explicit I179 restart message
      var withdrawn = floorTrust()
      withdrawn.revision = 3'u64
      let wdFile = root / "trust-withdrawn.cbor"
      writeFile(wdFile, withdrawn.encode.expect("enc"))
      let (wdRc, wdOut, _) =
        runCtl(ctlExe, s.dir, ["reload-package-trust", wdFile], root)
      check wdRc != 0
      check "I179" in wdOut
      check "restart" in wdOut.toLowerAscii

      # 3b2. A failed write (Fable's replaceProtected review, finding 3): the
      #      Package Manager is started again with its previous input, the
      #      reply says so, and neither the file nor the mark moved.
      when defined(posix):
        var early = trustV2
          .withAnchor(
            LcnTrustAnchor(
              kid: bytesOf("pub-2"), public_key: @(pk2), packages: @["logos.shapes"]
            )
          )
          .expect("early a2")
        early.revision = 3'u64
        let earlyFile = root / "trust-v3-early.cbor"
        writeFile(earlyFile, early.encode.expect("enc"))
        setFilePermissions(s.dir, {fpUserRead, fpUserExec})
        let (wfRc, wfOut, wfErr) =
          runCtl(ctlExe, s.dir, ["reload-package-trust", earlyFile], root)
        setFilePermissions(s.dir, {fpUserRead, fpUserWrite, fpUserExec})
        checkpoint wfOut & wfErr
        check wfRc != 0
        check "running again with its previous input" in wfOut
        check readTrust(s).expect("trust after failed write").file.revision == 2'u64
        check readMark(s).expect("mark after failed write").get.revision == 2'u64

      # 3c. Accept strictly monotonically additive trust v3 adding pub-2 -> logos.shapes
      let a2 = LcnTrustAnchor(
        kid: bytesOf("pub-2"), public_key: @(pk2), packages: @["logos.shapes"]
      )
      var trustV3 = trustV2.withAnchor(a2).expect("withAnchor a2")
      trustV3.revision = 3'u64
      let addFile = root / "trust-v3.cbor"
      writeFile(addFile, trustV3.encode.expect("enc"))
      let (rtRc, rtOut, rtErr) =
        runCtl(ctlExe, s.dir, ["reload-package-trust", addFile], root)
      checkpoint rtOut & rtErr
      must rtRc == 0
      let rtRes = parseJson(rtOut)["result"]
      check rtRes["previous_revision"].getInt == 2
      check rtRes["revision"].getInt == 3
      check rtRes["anchors"].getInt == 2

      # Verify daemon status reports trust_revision 3 and trust.cbor / trust-mark.cbor updated.
      let (stRc, stOut, _) = runCtl(ctlExe, s.dir, ["status"], root)
      must stRc == 0
      check parseJson(stOut)["result"]["daemon"]["trust_revision"].getInt == 3
      check readMark(s).expect("mark").get.revision == 3'u64

      # Verify sibling module meter-sibling was NOT interrupted or restarted (reads == 2)!
      let (sib2Rc, sib2Out, _) = runCtl(
        ctlExe,
        s.dir,
        ["call", "meter_module", "read", "channel=20", "--instance", "meter-sibling"],
        root,
      )
      must sib2Rc == 0
      check parseJson(sib2Out)["result"]["reading"]["value"].getInt == 2

      # 4. reload-package-catalog (G966): update pinned catalog digest to catalog-v2
      let (rcatRc, rcatOut, rcatErr) = runCtl(
        ctlExe,
        s.dir,
        [
          "reload-package-catalog",
          "--storage",
          "main",
          "--object",
          "fetch-fake/state/catalog-v2",
          "--digest",
          hexOf(catV2Digest),
        ],
        root,
      )
      checkpoint rcatOut & rcatErr
      must rcatRc == 0
      let rcatRes = parseJson(rcatOut)["result"]
      check rcatRes["storage"].getStr == "main"

      # Wait until package_manager acquires catalog-v2, then verify catalog list and
      # logos.shapes@2.0.0 installs using newly added anchor pub-2 without restarting logosd!
      var cat2Ready = false
      let cat2Deadline = getMonoTime() + initDuration(milliseconds = ReadyMs)
      while getMonoTime() < cat2Deadline and dChild.alive:
        let (clRc, clOut, _) = runCtl(ctlExe, s.dir, ["catalog", "list"], root)
        if clRc == 0 and "logos.shapes" in clOut:
          cat2Ready = true
          break
        sleep(100)
      if not cat2Ready:
        checkpoint "logosd stderr:\n" & dChild.errText
      must cat2Ready

      let (catListRc, catListOut, catListErr) =
        runCtl(ctlExe, s.dir, ["catalog", "list"], root)
      checkpoint catListOut & catListErr
      must catListRc == 0
      check "logos.shapes" in catListOut

      let (inst2Rc, inst2Out, inst2Err) =
        runCtl(ctlExe, s.dir, ["package", "install", "logos.shapes", "2.0.0"], root)
      checkpoint inst2Out & inst2Err
      must inst2Rc == 0

      # Verify sibling module meter-sibling is STILL uninterrupted (reads == 3)!
      let (sib3Rc, sib3Out, _) = runCtl(
        ctlExe,
        s.dir,
        ["call", "meter_module", "read", "channel=20", "--instance", "meter-sibling"],
        root,
      )
      must sib3Rc == 0
      check parseJson(sib3Out)["result"]["reading"]["value"].getInt == 3
