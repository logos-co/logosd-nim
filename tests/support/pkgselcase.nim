## The harness of the package-selection suites, `test_logosd_pkg_selection`
## and `test_logosd_pkg_ui`, included in their `when defined(posix) or
## defined(windows)` block: the programs and kit libraries a case runs, the
## packages both suites install, and a case's logosd, logosctl and
## daemon-config helpers. Each suite builds the packages only it installs.
## [IMPL] One suite until daemon CI run 50062228232, where it ran past the
## Windows job's 90 minutes and the msan job's 240.

import std/[algorithm, json, monotimes, os, sequtils, strutils, times]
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
  logos_core/testing/
    [childbuild, modulehostbuild, pmbuild, pmfixture, sanitizerenv, shortdir, slowdown]
import
  ../../logos_daemon/
    [compose, config, daemon_config_types, packagepins, session, sessioninit]
import ./[clibuild, daemonbuild, daemonproc, testbounds]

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

let pkgTree =
  kitTreeOf(currentSourcePath().parentDir.parentDir / "test_logosd_pkg_selection.nim")
  ## [kitbuild] the tests directory's tree, as an including suite's own:
  ## `buildKitLibrary` would look its sources up beside this file

proc packedLibrary(source, name: string): string =
  ## A kit library that a case packs. [IMPL] Under a sanitizer on Linux its debug info is
  ## compressed, as this repository's config.nims has it for its own libraries: a kit
  ## library built from the installed SDK reads the SDK's config.nims, so the switch goes
  ## through the kit's LCN_KIT_SWITCHES. It is whole; only the deflating of it, once for
  ## each package and in instrumented code, gets shorter.
  const compress = kitSanitizer.len > 0 and defined(linux)
  let given = getEnv("LCN_KIT_SWITCHES")
  if compress:
    putEnv("LCN_KIT_SWITCHES", given & " --passL:-Wl,--compress-debug-sections=zlib")
  result = buildKitLibraryIn(pkgTree, source, name)
  if compress:
    if given.len > 0:
      putEnv("LCN_KIT_SWITCHES", given)
    else:
      delEnv("LCN_KIT_SWITCHES")

let
  dExe = logosdProgram()
  ctlExe = logosctlProgram()
  hostExe = moduleHostProgram()
  cliArt = cliArtifact()
  fakeLib = packedLibrary("fetch_fake_impl.nim", "lpsfake")
  meterLib = packedLibrary("meter_impl.nim", "lpsmeter")
  watchLib = packedLibrary("watch_impl.nim", "lpswatch")
  pmLib = pmLibrary()
  fakeRoot = @(
    acceptContractSet(
      readFile(fixtureDir / "fetch_fake_module.cddl"),
      [readFile(sdkContractDir / "lcn_storage_fetch.cddl")],
    )
    .expect("fetch_fake contract").primary.root
  )
  meterSet = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).expect("meter contract")
  meterRoot = @(meterSet.primary.root)
  watchRoot = @(
    acceptContractSet(readFile(fixtureDir / "watch_module.cddl"))
    .expect("watch contract").primary.root
  )
  meterBytes = fileBytes(meterLib)
  watchBytes = fileBytes(watchLib)
  (orgKey1, orgPub1) = testKey(31)
  (orgKey2, orgPub2) = testKey(32)
  meter100 = buildModuleLgx(
    "logos.meter", "1.0.0", "meter_module", "meter", meterBytes, meterRoot, "org1",
    orgKey1,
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
  let r = c.ctl(@["trust", "anchor", "add", "--kid", kid, "--key", hexOf(pub)] & @names)
  checkpoint r.stdout & "\n" & r.stderr
  check r.code == 0

proc startDaemonProc(c: Case): Child =
  result = spawnChild(dExe, ["--session-dir", c.s.dir], c.dir, "logosd" & $children.len)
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
