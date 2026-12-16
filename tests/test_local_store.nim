## End-to-end tests for `lcn_local_store`: read-only local-directory
## `lcn.storage_fetch` provider integrated with `logosd` and `package_manager`.
##
## Verifies:
## 1. `lcn_local_store` and `package_manager` reach `ready` automatically.
## 2. `logosctl catalog list` shows packages from the local objects directory.
## 3. `logosctl package install <pkg> <ver> --progress` installs a signed `.lgx`.
## 4. `logosctl module create <mod> --package <pkg>@<ver>` starts live without
##    restarting `logosd` and serves calls.
## 5. `STORAGE-FETCH.md` rules and security checks: non-32-byte locators
##    (`invalid-locator`), symlinks and directories (`unavailable`), invalid
##    lengths (`0`, `> 1 MiB` -> `invalid-length`, checked before locator),
##    empty read at EOF (`offset == size`), `out-of-range` past EOF, and
##    startup rejection of relative / non-existent `root` directories.

when defined(posix) or defined(windows):
  import std/[json, monotimes, os, strutils, times]
  when defined(posix):
    import std/posix
  elif defined(windows):
    import std/osproc
  import unittest2
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/accept
  import logos_sdk_common/pins
  import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
  import logos_sdk_common/testing/[specdata, testdirs]
  import logos_sdk/testing/kitbuild
  import logos_core/crypto/slhdsa
  import logos_core/package/[lgx, manifest, signing]
  import
    logos_core/testing/
      [modulehostbuild, pmbuild, pmfixture, sanitizerenv, shortdir, slowdown]
  import ../logos_daemon/[compose, config, daemon_config_types, session, sessioninit]
  import ../logos_daemon/local_store/declaration
  import ./support/[clibuild, daemonbuild, daemonproc, daemontree, hellobound]

  const
    ReadyMs = 120_000 * Slow
    StopDeadlineMs = 10_000 * Slow
    StopMs = 3 * StopDeadlineMs
    HostsGoneMs = 10_000 * Slow
    CtlRunMs = 120_000 * Slow ## one logosctl run, ended past it
    CtlTimeout = $(100_000 * Slow)
      ## [IMPL] logosctl's --timeout, scaled as the waits here are and under
      ## `CtlRunMs`, so a late command ends with logosctl's own answer. Its 65 s
      ## default is the command's whole call deadline (DAEMON.md §7a, §14): the
      ## install of logos.meter, five variants of the meter library (21 MB under
      ## MSan), ran past it on CI's MSan runner.
    StoreInstance = "local_store"
    PmState = "pm"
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
    @(blake3(fileBytes(path)))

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
            (cbor("reason"), cbor("local store e2e test")),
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

  let
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    hostExe = moduleHostProgram()
    cliArt = cliArtifact()
    pmLib = pmLibrary()
    localStoreLib = buildKitLibraryIn(
      KitTree(
        sources: @[daemonSrcDir],
        generated: @[daemonSrcDir / "logos_daemon" / "local_store"],
        build: daemonDir / "build" / "local-store-lib",
      ),
      "lcn_local_store.nim",
      "lcn_local_store",
      exports = "lcn_local_store",
    )
    localStoreRoot = @(
      acceptContractSet(
        LocalStoreDocument, [readFile(sdkContractDir / "lcn_storage_fetch.cddl")]
      )
      .expect("lcn_local_store contract").primary.root
    )
    fetchContractHex = hexOf(LcnStorageFetchRoot)
    meterLib = buildKitLibrary("meter_impl.nim", "lsmeter")
    meterRoot = @(
      acceptContractSet(mirror("IFC/3.9.1.module.cddl"))
      .expect("meter contract").primary.root
    )
    meterBytes = fileBytes(meterLib)
    (devKey, devPub) = testKey(41)
    meterLgx = buildModuleLgx(
      "logos.meter", "1.0.0", "meter_module", "meter", meterBytes, meterRoot, "dev",
      devKey,
    )
    meterDigest = @(blake3(meterLgx))
    catalogDoc = encodeCatalog(
        1'u64,
        [
          CatalogEntry(
            identity: PackageIdentity(package: "logos.meter", version: "1.0.0"),
            source:
              PackageSource(kind: skLgx, storage: "local", objectLocator: meterDigest),
          )
        ],
      )
      .expect("catalog encodes")
    catalogDigest = @(blake3(catalogDoc))

  var cases = 0
  var children: seq[Child]

  proc pmArtifactOf(): LcnAppArtifact =
    LcnAppArtifact(
      id: "logos_package_manager", local_path: pmLib, hash: digestOfFile(pmLib)
    )

  type Case = object
    dir: string
    s: Session
    objectsDir: string

  proc newCase(): Case =
    inc cases
    result.dir = makeShortBase(
      "lls" & $cases,
      deepest = "/s/run/ep/12345678/logos_logos_package_manager.sock",
      perCase = true,
    )
    result.s = Session(dir: result.dir / "s")
    result.objectsDir = result.dir / "objects"
    createDir(result.objectsDir)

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

  proc localStoreModule(rootPath: string): LcnAppModule =
    LcnAppModule(
      instance: StoreInstance,
      module: "lcn_local_store",
      primary_contract: Opt.some(SchemaCommitment(schema_root: localStoreRoot)),
      implements: Opt.some(@[SchemaCommitment(schema_root: @LcnStorageFetchRoot)]),
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
          artifact: LcnAppArtifact(
            id: "lcn_local_store",
            local_path: localStoreLib,
            hash: digestOfFile(localStoreLib),
          )
        ),
      ),
      configuration: Opt.some(localStoreDeclaration().expect("declaration")),
      provisioned_configuration: Opt.some(
        encodeLocalStoreConfig(LcnLocalStoreConfiguration(root: rootPath)).expect(
          "config"
        )
      ),
    )

  proc baseConfig(rootPath: string, withPm = true): LcnDaemonConfig =
    result = defaultDaemonConfig("assigned-by-init")
    result.runtime.module_host = Opt.some(hostExe)
    result.runtime.module_host_env = Opt.some(@SanitizerEnv)
    result.withHelloBound() # [G951] lcn_call's routes to the store and the meter
    when Slow > 1:
      result.runtime.stop_deadline_ms = Opt.some(uint32(StopDeadlineMs))
      result.runtime.shutdown_grace_ms = Opt.some(uint32(StopDeadlineMs))
    result.policy = LcnDcPolicy(kind: LcnDcPolicyKind.Allow_all)
    result.modules = Opt.some(@[localStoreModule(rootPath)])
    var o = result.orchestration.get(LcnDcOrchestration())
    o.start = Opt.some(@[StoreInstance])
    result.orchestration = Opt.some(o)
    if withPm:
      result.package_manager = Opt.some(
        LcnDcPackageManager(
          state: PmState,
          artifact: Opt.some(pmArtifactOf()),
          storage: @[
            daemon_config_types.LcnPmBinding(binding: "local", instance: StoreInstance)
          ],
          catalog: daemon_config_types.LcnPmCatalogRef(
            storage: "local", `object`: catalogDigest, digest: catalogDigest
          ),
          allow_runtime_pins: Opt.some(true),
        )
      )
    result.cli = Opt.some(LcnDcCli(artifact: Opt.some(cliArt)))

  proc initDev(c: Case, dc: LcnDaemonConfig): Ran =
    let path = c.dir / "config.cbor"
    writeFile(path, textOf(dc.encode.expect("config encodes")))
    c.ctl("init", "--development", "--config", "@" & path)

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

  proc callFetch(c: Case, meth, reqDiag: string): (int, JsonNode, string) =
    c.ctlJson(
      "call", "lcn_local_store", meth, "--contract", fetchContractHex, "--request",
      reqDiag,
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

  suite "lcn_local_store: local-directory lcn.storage_fetch provider":
    teardown:
      cleanupAll()
      check hostsGone()

    test "E2E: catalog list, package install --progress, and live module create --package":
      let c = newCase()
      writeFile(c.objectsDir / hexOf(meterDigest), textOf(meterLgx))
      writeFile(c.objectsDir / hexOf(catalogDigest), textOf(catalogDoc))

      let initR = c.initDev(baseConfig(c.objectsDir, withPm = true))
      checkpoint initR.stdout & "\n" & initR.stderr
      check initR.code == 0
      c.addAnchor("dev", devPub, "logos.meter")

      let d = c.startDaemonProc()
      c.expectReady(d)

      # 1. Both lcn_local_store and package_manager reach ready automatically.
      check c.reaches(d, StoreInstance, "ready")
      check c.reaches(d, PmInstance, "ready")

      let (stCode, stJson, stRaw) = c.ctlJson("call", "lcn_local_store", "status")
      checkpoint stRaw
      check stCode == 0
      check stJson{"status"}.getStr == "ok"
      check stJson{"result", "root"}.getStr == c.objectsDir
      check stJson{"result", "objects"}.getBiggestInt == 2

      # 2. logosctl catalog list shows the package from the local directory.
      var catOut = ""
      check eventually(
        "catalog list shows logos.meter",
        d,
        proc(): bool =
          let r = c.ctl("catalog", "list")
          catOut = r.stdout & "\n" & r.stderr
          r.code == 0 and "logos.meter 1.0.0" in r.stdout,
      )
      checkpoint catOut

      # 3. logosctl package install logos.meter 1.0.0 --progress succeeds.
      let instR = c.ctl("package", "install", "logos.meter", "1.0.0", "--progress")
      checkpoint instR.stdout & "\n" & instR.stderr
      check instR.code == 0

      # 4. logosctl module create meter_module --package logos.meter@1.0.0 succeeds live.
      let (crCode, crJson, crRaw) =
        c.ctlJson("module", "create", "meter_module", "--package", "logos.meter@1.0.0")
      checkpoint crRaw
      check crCode == 0
      check crJson{"status"}.getStr == "ok"
      let meterInst = crJson{"result", "instance"}.getStr
      check meterInst.len > 0

      let stStart = c.ctl("module", "start", "meter_module", "--instance", meterInst)
      checkpoint stStart.stdout & "\n" & stStart.stderr
      check stStart.code == 0
      check c.reaches(d, meterInst, "ready")

      let (rdCode, rdJson, rdRaw) =
        c.ctlJson("call", "meter_module", "read", "channel=7")
      checkpoint rdRaw
      check rdCode == 0
      check rdJson{"result", "reading", "value"}.getBiggestInt == 70

      check stopDaemonProc(d) == 0

    test "security and STORAGE-FETCH.md validation rules":
      let c = newCase()
      let sampleBytes = bytesOf("0123456789abcdef")
      let sampleDigest = @(blake3(sampleBytes))
      let sampleHex = hexOf(sampleDigest)
      let samplePath = c.objectsDir / sampleHex
      writeFile(samplePath, textOf(sampleBytes))

      # A symlink (or directory junction on Windows) inside root under a valid
      # 64-hex digest name: must be refused.
      let symDigest = @(blake3(bytesOf("symlink-key")))
      let symHex = hexOf(symDigest)
      when defined(posix):
        doAssert symlink(cstring(samplePath), cstring(c.objectsDir / symHex)) == 0
      elif defined(windows):
        let jTarget = c.dir / "junction-target"
        createDir(jTarget)
        let (mkOut, mkCode) = execCmdEx(
          "cmd /c mklink /J " & quoteShell(c.objectsDir / symHex) & " " &
            quoteShell(jTarget)
        )
        doAssert mkCode == 0, "mklink /J failed: " & mkOut

      # A subdirectory inside root under a valid 64-hex digest name: must be refused.
      let dirDigest = @(blake3(bytesOf("dir-key")))
      let dirHex = hexOf(dirDigest)
      createDir(c.objectsDir / dirHex)

      # A missing 32-byte digest.
      let missingHex = hexOf(blake3(bytesOf("missing-key")))

      let initR = c.initDev(baseConfig(c.objectsDir, withPm = false))
      checkpoint initR.stdout & "\n" & initR.stderr
      check initR.code == 0

      let d = c.startDaemonProc()
      c.expectReady(d)
      check c.reaches(d, StoreInstance, "ready")

      # status only counts regular 64-hex files (1, excluding symlink and subdir).
      let (stCode, stJson, stRaw) = c.ctlJson("call", "lcn_local_store", "status")
      checkpoint stRaw
      check stCode == 0
      check stJson{"result", "objects"}.getBiggestInt == 1

      # fetch_readiness -> ready.
      let (frCode, frJson, frRaw) = c.callFetch("fetch_readiness", "{}")
      checkpoint frRaw
      check frCode == 0
      check frJson{"result", "readiness"}.getStr == "ready"

      # stat_object valid -> size == 16.
      let (sOkCode, sOkJson, sOkRaw) =
        c.callFetch("stat_object", "{\"object\": \"" & sampleHex & "\"}")
      checkpoint sOkRaw
      check sOkCode == 0
      check sOkJson{"result", "size"}.getBiggestInt == 16

      # stat_object non-32-byte locator -> invalid-locator.
      let (sShortCode, sShortJson, sShortRaw) =
        c.callFetch("stat_object", "{\"object\": \"deadbeef\"}")
      checkpoint sShortRaw
      check sShortCode == 0
      check sShortJson{"result", "failure", "code"}.getStr == "invalid-locator"

      let (sLongCode, sLongJson, sLongRaw) =
        c.callFetch("stat_object", "{\"object\": \"" & sampleHex & "00\"}")
      checkpoint sLongRaw
      check sLongCode == 0
      check sLongJson{"result", "failure", "code"}.getStr == "invalid-locator"

      # stat_object missing -> unavailable.
      let (sMissCode, sMissJson, sMissRaw) =
        c.callFetch("stat_object", "{\"object\": \"" & missingHex & "\"}")
      checkpoint sMissRaw
      check sMissCode == 0
      check sMissJson{"result", "failure", "code"}.getStr == "unavailable"

      # stat_object and read_object on symlink -> unavailable.
      let (sSymCode, sSymJson, sSymRaw) =
        c.callFetch("stat_object", "{\"object\": \"" & symHex & "\"}")
      checkpoint sSymRaw
      check sSymCode == 0
      check sSymJson{"result", "failure", "code"}.getStr == "unavailable"

      let (rSymCode, rSymJson, rSymRaw) = c.callFetch(
        "read_object", "{\"object\": \"" & symHex & "\", \"offset\": 0, \"length\": 8}"
      )
      checkpoint rSymRaw
      check rSymCode == 0
      check rSymJson{"result", "failure", "code"}.getStr == "unavailable"

      # stat_object and read_object on directory -> unavailable.
      let (sDirCode, sDirJson, sDirRaw) =
        c.callFetch("stat_object", "{\"object\": \"" & dirHex & "\"}")
      checkpoint sDirRaw
      check sDirCode == 0
      check sDirJson{"result", "failure", "code"}.getStr == "unavailable"

      let (rDirCode, rDirJson, rDirRaw) = c.callFetch(
        "read_object", "{\"object\": \"" & dirHex & "\", \"offset\": 0, \"length\": 8}"
      )
      checkpoint rDirRaw
      check rDirCode == 0
      check rDirJson{"result", "failure", "code"}.getStr == "unavailable"

      # read_object length == 0 checked BEFORE locator -> invalid-length.
      let (rZeroCode, rZeroJson, rZeroRaw) = c.callFetch(
        "read_object", "{\"object\": \"deadbeef\", \"offset\": 0, \"length\": 0}"
      )
      checkpoint rZeroRaw
      check rZeroCode == 0
      check rZeroJson{"result", "failure", "code"}.getStr == "invalid-length"

      # read_object length > 1 MiB -> invalid-length.
      let (rBigCode, rBigJson, rBigRaw) = c.callFetch(
        "read_object",
        "{\"object\": \"" & sampleHex & "\", \"offset\": 0, \"length\": 1048577}",
      )
      checkpoint rBigRaw
      check rBigCode == 0
      check rBigJson{"result", "failure", "code"}.getStr == "invalid-length"

      # read_object valid slice at offset 4, length 6 -> "456789".
      let (rSliceCode, rSliceJson, rSliceRaw) = c.callFetch(
        "read_object",
        "{\"object\": \"" & sampleHex & "\", \"offset\": 4, \"length\": 6}",
      )
      checkpoint rSliceRaw
      check rSliceCode == 0
      check rSliceJson{"result", "data"}.getStr == hexOf(bytesOf("456789"))

      # read_object at exact EOF (offset == size) -> empty data, no failure.
      let (rEofCode, rEofJson, rEofRaw) = c.callFetch(
        "read_object",
        "{\"object\": \"" & sampleHex & "\", \"offset\": 16, \"length\": 4}",
      )
      checkpoint rEofRaw
      check rEofCode == 0
      check rEofJson{"result", "data"}.getStr == ""
      check rEofJson{"result"} != nil and not rEofJson{"result"}.hasKey("failure")

      # read_object past EOF (offset == size + 1) -> out-of-range.
      let (rOorCode, rOorJson, rOorRaw) = c.callFetch(
        "read_object",
        "{\"object\": \"" & sampleHex & "\", \"offset\": 17, \"length\": 4}",
      )
      checkpoint rOorRaw
      check rOorCode == 0
      check rOorJson{"result", "failure", "code"}.getStr == "out-of-range"

      check stopDaemonProc(d) == 0

    test "init refuses relative or non-existent root directory":
      for badRoot in ["relative/objects", ""]:
        let c = newCase()
        let pathToUse =
          if badRoot.len > 0:
            badRoot
          else:
            c.dir / "does-not-exist"
        let initR = c.initDev(baseConfig(pathToUse, withPm = false))
        checkpoint initR.stdout & "\n" & initR.stderr
        check initR.code == 0

        let d = c.startDaemonProc()
        c.expectReady(d)
        check c.reaches(d, StoreInstance, "error")
        check stopDaemonProc(d) == 0
else:
  import unittest2

  suite "lcn_local_store":
    test "local store tests skipped on non-POSIX":
      skip()
