## Phase 3 (`logosd-nim` Track B): First-Class Offline/Standalone `logosctl`
## Configuration Builders.
##
## All builders share:
## - Deterministic RFC 8949 CBOR encoding (`logos_sdk_common/cbor`)
## - Live recomputed contract, subtree, and value roots via `logos_sdk_common`
##   (zero hardcoded 64-hex constants)
## - Canonical set sorting (`[SPEC CA §3]`)
## - Fail-closed schema & deployment validation (`checkDaemonConfig` /
##   `prepareDaemon` / `parseHostConfig` -> `loadPolicy` / CDDL schema checks)
##   BEFORE writing anything to disk
## - Atomic `0600` + fsync writes (`writeAtomicFile`, `writeNewFile`)

{.push raises: [].}

import std/[algorithm, json, os, sequtils, sets, strutils, sysrand, tables]
import results
from logos_sdk_common/abi/host import AppConfigFormat
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
from logos_sdk_common/cbor/encode import cmpBytes
import logos_sdk_common/codegen/[describe, nimrt]
import logos_sdk_common/commitment
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/accept
from logos_sdk_common/pins import CommitmentModelId, HashProfileId, HashSuiteId
import logos_core/durable
import logos_core/permissions
from logos_core/runtime/host_config import parseHostConfig
from logos_core/transport/tls/mldsa65 import certificateSpki
import
  ./[
    compose, config, ctlhelpers, daemon_config_types, interfacenotes, remotetrust,
    scopenotes, session, sessioninit, trustfile,
  ]

when defined(posix):
  from std/posix import errno, strerror
elif defined(windows):
  import std/winlean

export results

const
  AuthorityPolicyFormat* = "logos-core-nim.authority-policy.v1"
  DefaultHostProgramEnv* = ["HOME", "SSL_CERT_DIR", "SSL_CERT_FILE", "TMPDIR"]

type
  DeclRootEntry* = object
    name*: string
    bare*: string
    kind*: string ## "method" or "event"
    subtree*: seq[byte]

  ContractDocRoots* = object
    place*: string ## "primary", "interface", "extends"
    namespace*: string
    module*: Opt[string]
    root*: seq[byte]
    methods*: seq[DeclRootEntry]
    events*: seq[DeclRootEntry]

  ConfigSchemaRoots* = object
    root*: string
    schemaRoot*: seq[byte]
    subtreeRoot*: seq[byte]
    liveReconfiguration*: bool

  SchemaRootsReport* = object
    primary*: Opt[ContractDocRoots]
    implements*: seq[ContractDocRoots]
    extends*: seq[ContractDocRoots]
    methods*: seq[DeclRootEntry]
    events*: seq[DeclRootEntry]
    configuration*: Opt[ConfigSchemaRoots]

  ConfigDeclBuild* = object
    bytes*: seq[byte]
    root*: string
    schemaRoot*: seq[byte]
    subtreeRoot*: seq[byte]
    liveReconfiguration*: bool
    defaultValueRoot*: Opt[seq[byte]]

  EncodedConfigValue* = object
    bytes*: seq[byte]
    root*: string
    schemaRoot*: seq[byte]
    subtreeRoot*: seq[byte]
    valueRoot*: seq[byte]

  ConfigDiffEntry* = object
    path*: string
    kind*: string ## "added", "removed", "changed"
    before*: Opt[CborValue]
    after*: Opt[CborValue]

  ConfigDiff* = object
    equal*: bool
    entries*: seq[ConfigDiffEntry]

  ModuleAddSpec* = object
    instance*: string
    module*: string
    libPath*: string
    artifactId*: Opt[string]
    contractSpec*: string
    interfacePaths*: seq[string]
    supportingPaths*: seq[string]
    implementsSpecs*: seq[string]
    extendsSpecs*: seq[string]
    configDeclPath*: Opt[string]
    configJson*: Opt[string]
    configFile*: Opt[string]
    stateAssignment*: Opt[string]
    placement*: string ## "direct", "process", "sandbox"
    hostProgram*: Opt[string]
    autoStart*: bool
    afterInstances*: seq[string]
    permissions*: seq[LcnAppPermissionSetting]

  MergeConfigSpec* = object
    modules*: seq[string] ## empty = all modules from overlay
    hostPrograms*: seq[string]
    moduleHost*: Opt[string]
    startupDeadlineMs*: Opt[uint32]
    excludePolicySubjects*: seq[string]
    autoStart*: bool
    widenIssuer*: Opt[string]

  RuntimeEditSpec* = object
    runtimeId*: Opt[string]
    startupDeadlineMs*: Opt[uint32]
    stopDeadlineMs*: Opt[uint32]
    shutdownGraceMs*: Opt[uint32]
    applyDeadlineMs*: Opt[uint32]
    maxPayloadDepth*: Opt[uint16]
    moduleHost*: Opt[string]
    remoteProgram*: Opt[string]
    allowCoreDumps*: Opt[bool]
    requireHostAssignment*: Opt[bool]
    addHostPrograms*: seq[LcnAppHostProgram]
    removeHostPrograms*: seq[string]

  PolicyFileKind* = enum
    pfkStandalone = "authority-policy.v1"
    pfkDaemonConfig = "daemon-config.v1"

  PolicyFileInfo* = object
    fileKind*: PolicyFileKind
    source*: string
    decisionValidityMs*: Opt[uint64]
    remoteUseDecisionTtlMs*: Opt[uint64]
    rulesCbor*: seq[byte]
    ruleCount*: int
    joined*: Opt[CborValue] ## the rule a merge put the new scopes in, as it is now
    notes*: seq[string]
      ## [G1425] of a daemon-config: the interfaces a change leaves without a rule

  BuiltTrustRecord* = object
    record*: Enrollment
    bytes*: seq[byte]

# Atomic I/O & value reading --------------------------------------------------

proc readBytesFile*(
    path: string, maxBytes = MaxConfigBytes
): Result[seq[byte], string] =
  let b = ?readBounded(path, maxBytes)
  if b.isNone:
    return err(path & ": no such file")
  ok(b.get)

proc readCborOrDiagFile*(spec: string): Result[seq[byte], string] =
  ## Reads `.cbor` or `.diag` (or raw CBOR/diag file), with or without `@` prefix.
  let path =
    if spec.startsWith("@"):
      spec[1 .. ^1]
    else:
      spec
  if path.len == 0:
    return err("empty file path")
  let raw = ?readBytesFile(path)
  if path.endsWith(".diag"):
    var text = newString(raw.len)
    if raw.len > 0:
      copyMem(addr text[0], unsafeAddr raw[0], raw.len)
    let v = parseDiag(text).valueOr:
      return err(path & ": " & error)
    let bytes = encodeCbor(v)
    discard decodeCbor(bytes).valueOr:
      return err(path & " is not deterministic CBOR: " & error.msg)
    return ok(bytes)
  let v = decodeCbor(raw)
  if v.isOk:
    return ok(encodeCbor(v.get))
  if not path.endsWith(".cbor"):
    var text = newString(raw.len)
    if raw.len > 0:
      copyMem(addr text[0], unsafeAddr raw[0], raw.len)
    let diag = parseDiag(text)
    if diag.isOk:
      let bytes = encodeCbor(diag.get)
      discard decodeCbor(bytes).valueOr:
        return err(path & " is not deterministic CBOR: " & error.msg)
      return ok(bytes)
  err(path & " is not deterministic CBOR: " & v.error.msg)

when defined(posix):
  proc cRename(src, dst: cstring): cint {.importc: "rename", header: "<stdio.h>".}

proc replaceFile(src, dst: string): Result[void, string] =
  ## `src` takes the place of `dst`, in one step.
  when defined(posix):
    if cRename(cstring(src), cstring(dst)) != 0:
      return err($strerror(errno))
  elif defined(windows):
    # Refused while a reader, an indexer or a scanner has `dst` open: tried for
    # two seconds, as core's `writeAtomic` does.
    let (wsrc, wdst) = (newWideCString(src), newWideCString(dst))
    const Busy = [5'i32, 32'i32] # access denied, sharing violation
    for i in 1 .. 40:
      if moveFileExW(wsrc, wdst, MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH) !=
          0:
        return ok()
      let e = getLastError()
      if i == 40 or e notin Busy:
        return err("Windows error " & $e)
      sleep(50)
  ok()

proc parentOf(path: string): Result[string, string] =
  ## The directory a file goes to, made when missing.
  let (dir, name) = splitPath(path)
  if name.len == 0:
    return err("output path must name a file: " & path)
  let target = if dir.len == 0: "." else: dir
  if not dirExists(target):
    try:
      createDir(target)
    except CatchableError as e:
      return err("cannot create directory " & target & ": " & e.msg)
  ok(target)

proc writeNewFile*(path: string, bytes: openArray[byte]): Result[void, string] =
  ## [IMPL-DECISION G1390] Writes a file that is not there yet, for this user
  ## alone; a name that is there, a link's included, is refused and kept.
  let dir = ?parentOf(path)
  if entryExists(path):
    return err(path & " exists; it is kept as it is")
  ?createPrivateFile(path, bytes)
  syncDir(dir)

proc writeAtomicFile*(path: string, bytes: openArray[byte]): Result[void, string] =
  ## [IMPL-DECISION G1390] Replaces or makes `path` whole, for this user alone:
  ## 0600 whatever was there. The builders write in directories others may write
  ## too, so the bytes go to a file made here under a name nobody can prepare
  ## (core's `writeAtomic` is for private directories), and a link in place of
  ## the target is refused.
  let dir = ?parentOf(path)
  if symlinkExists(path):
    return err(path & " is a link: name the file itself")
  var salt: array[8, byte]
  if not urandom(salt):
    return err("no random bytes for the temporary file's name")
  let tmp = path & "." & toHex(salt).toLowerAscii & TmpSuffix
  ?createPrivateFile(tmp, bytes)
  let moved = replaceFile(tmp, path)
  if moved.isErr:
    discard removeIfPresent(tmp)
    return err("cannot write " & path & ": " & moved.error)
  syncDir(dir)

proc sessionHolding*(path: string): Opt[Session] =
  ## [IMPL-DECISION G1389] The session whose directory holds `path`, if one does:
  ## the nearest directory above it with a session's `keys` and `state`. A linked
  ## directory counts as the one it names.
  var dir: string
  try:
    dir = absolutePath(path).normalizedPath.parentDir
    if dirExists(dir):
      dir = expandFilename(dir)
  except CatchableError:
    return Opt.none(Session)
  while dir.len > 0:
    let s = Session(dir: dir)
    if dirExists(s.keysDir) and dirExists(s.stateDir):
      return Opt.some(s)
    let up = dir.parentDir
    if up == dir:
      break
    dir = up
  Opt.none(Session)

func syntheticBaseDir(): string =
  when defined(windows): "C:\\lcn-validate" else: "/lcn-validate"

proc checkPolicyRulesInvariants(rules: openArray[LcnApRule]): Result[void, string] =
  ## [I148] Rejects `provider-access` patterns combining `discover` with a
  ## `providers` selector (discovery names no provider; split `discover` into
  ## its own pattern without `providers`).
  for i, r in rules:
    let rv = toCbor(r)
    let scopesOpt = rv.lookup("scopes")
    if scopesOpt.isNone or scopesOpt.get.kind != ckArray:
      continue
    for sc in scopesOpt.get.items:
      if sc.kind != ckMap:
        continue
      let kOpt = sc.lookup("kind")
      if kOpt.isNone or kOpt.get.kind != ckText or kOpt.get.text != "provider-access":
        continue
      let provOpt = sc.lookup("providers")
      if provOpt.isNone or provOpt.get.kind != ckMap or provOpt.get.entries.len == 0:
        continue
      let actsOpt = sc.lookup("actions")
      if actsOpt.isSome and actsOpt.get.kind == ckArray:
        for a in actsOpt.get.items:
          if a.kind == ckText and a.text == "discover":
            return err(
              "policy.rules[" & $i &
                "]: provider-access combines discover with providers ([I148]); split discover into a separate scope without providers"
            )
  ok()

type StandIns = object ## Programs a daemon-config needs and does not say where.
  moduleHost, remoteProgram: bool

proc standIns(dc: LcnDaemonConfig, exe: string): StandIns =
  const Hosted = {
    LcnAppImplementationKind.Process_hosted_dynamic,
    LcnAppImplementationKind.Sandbox_hosted_dynamic,
    LcnAppImplementationKind.Process_package, LcnAppImplementationKind.Sandbox_package,
  }
  if exe.len == 0:
    return
  if dc.runtime.module_host.isNone and defaultModuleHost(exe).isNone:
    for m in dc.modules.get(@[]):
      if m.implementation.kind in Hosted:
        result.moduleHost = true
    for d in dc.declarations.get(@[]):
      if d.implementation.kind in Hosted:
        result.moduleHost = true
  result.remoteProgram =
    dc.remote.isSome and dc.remote.get.enabled and dc.runtime.remote_program.isNone and
    defaultRemoteProgram(exe).isNone

proc validateDaemonConfigStandalone*(
    bytes: openArray[byte], exe = "", sessionOpt = Opt.none(Session)
): Result[Prepared, string] =
  ## Validates `daemon-config.cbor` via `decodeDaemonConfig`, `checkDaemonConfig`,
  ## and `prepareDaemon` (which runs `compose` and `parseHostConfig` -> `loadPolicy`,
  ## ordering acyclicity, module configuration schema validation, and permission checks).
  ## What only a session can answer is `notCheckedStandalone`'s.
  var dc = ?decodeDaemonConfig(bytes)
  if dc.policy.kind == LcnDcPolicyKind.Capability_authority:
    ?checkPolicyRulesInvariants(dc.policy.arm_Capability_authority.rules)
  let s = sessionOpt.get(Session(dir: syntheticBaseDir() / "session"))
  var trust = floorTrust()
  if dc.policy.kind == LcnDcPolicyKind.Allow_all or dc.test_hooks.isSome:
    trust.development = true
  let trustBytes = ?trust.encode
  let trustState =
    TrustFileState(file: trust, digest: @(blake3(trustBytes)), present: false)
  # Ensure checkDaemonConfig succeeds on the exact bytes first.
  discard ?checkDaemonConfig(dc, trustState, hooksBuild = true, checkKey = false)
  # When validating a standalone candidate outside a packaged logosd bin/ dir
  # (where defaultModuleHost(exe) is absent), supply a temporary placeholder
  # module_host/remote_program ONLY on the validation copy if unset. Never
  # override an operator-supplied path (so bad paths still fail checkProgramFile).
  var valBytes = @bytes
  let effExe =
    if exe.len > 0:
      exe
    else:
      programsExe(getAppFilename())
  let missing = standIns(dc, effExe)
  if missing.moduleHost:
    dc.runtime.module_host = Opt.some(effExe)
  if missing.remoteProgram:
    dc.runtime.remote_program = Opt.some(effExe)
  if missing != StandIns():
    valBytes = ?dc.encode
  prepareDaemon(
    s,
    valBytes,
    trustState,
    hooksBuild = true,
    checkKey = false,
    exe = effExe,
    pmCompanion = true,
  )

proc notCheckedStandalone*(dc: LcnDaemonConfig): seq[string] =
  ## [IMPL-DECISION G1392] What `validateDaemonConfigStandalone` took for granted:
  ## a start may still refuse the configuration for it.
  if dc.policy.kind == LcnDcPolicyKind.Allow_all:
    result.add(
      "policy allow-all starts only in a session with the development switch " &
        "(logosctl trust development on)"
    )
  if dc.test_hooks.isSome:
    result.add(
      "test_hooks start only with a logosd built with them, in a session with the " &
        "development switch"
    )
  let missing = standIns(dc, programsExe(getAppFilename()))
  if missing.moduleHost:
    result.add(
      "a module needs a Module Host: runtime.module_host names none, and none lies " &
        "beside this logosctl or its logosd"
    )
  if missing.remoteProgram:
    result.add(
      "remote needs its program: runtime.remote_program names none, and none lies " &
        "beside this logosctl or its logosd"
    )
  if dc.call_audit.isSome and dc.call_audit.get.evidence.isSome:
    result.add("the evidence key in the session's keys directory")
  result.add("the session's trust file, installed modules and host groups")

proc validateStandalonePolicy*(bytes: openArray[byte]): Result[void, string] =
  ## Validates a standalone `logos-core-nim.authority-policy.v1` CBOR document
  ## directly through `parseHostConfig` -> `logos_core/authority/policy.loadPolicy`
  ## under `profileV3` (checking canonical set ordering, non-empty arrays,
  ## `[I148]` discover/providers, contract commitments, admission TTL, and
  ## permission constraint schemas).
  let v = decodeCbor(bytes).valueOr:
    return err("policy is not deterministic CBOR: " & error.msg)
  let pol = LcnAuthorityPolicy.fromCbor(v).valueOr:
    return err("policy does not match lcn.authority_policy: " & error)
  ?checkPolicyRulesInvariants(pol.rules)
  let base = syntheticBaseDir()
  let app = LcnAppConfig(
    runtime: LcnAppRuntime(
      runtime_instance_id: Opt.some("00000000-0000-4000-8000-000000000001"),
      work_dir: base / "work",
      state_root: Opt.some(base / "state"),
      store_dir: Opt.some(base / "store"),
    ),
    policy: LcnAppPolicy(
      kind: LcnAppPolicyKind.Capability_authority,
      arm_Capability_authority:
        LcnAppPolicyARCapabilityAuthorityMap(authority: AuthorityInstance, policy: pol),
    ),
    permissions: Opt.some(
      LcnAppPermissions(
        profile:
          LcnAppPermissionsProfileChoice(kind: LcnAppPermissionsProfileChoiceKind.Case2),
        initial: Opt.some(
          @[
            LcnAppInitialSettings(
              instance: Opt.some(AuthorityInstance),
              module: "logos_capability_authority",
              permissions: @[
                LcnAppPermissionSetting(
                  permission: HostAmbient, constraints: HostAmbientConstraints
                )
              ],
            ),
            LcnAppInitialSettings(
              instance: Opt.some(OrchestratorInstance),
              module: "lcn_orchestrator",
              permissions: @[
                LcnAppPermissionSetting(
                  permission: HostAmbient, constraints: HostAmbientConstraints
                )
              ],
            ),
          ]
        ),
      )
    ),
    modules: @[
      LcnAppModule(
        instance: AuthorityInstance,
        module: "logos_capability_authority",
        state_assignment: Opt.some(AuthorityInstance),
        implementation: LcnAppImplementation(
          kind: LcnAppImplementationKind.Direct_static,
          arm_Direct_static:
            LcnAppImplementationARDirectStaticMap(binding: "logos_capability_authority"),
        ),
      ),
      LcnAppModule(
        instance: OrchestratorInstance,
        module: "lcn_orchestrator",
        state_assignment: Opt.some(OrchestratorInstance),
        implementation: LcnAppImplementation(
          kind: LcnAppImplementationKind.Direct_static,
          arm_Direct_static:
            LcnAppImplementationARDirectStaticMap(binding: "lcn_orchestrator"),
        ),
      ),
    ],
    orchestration: OrchestratorInstance,
  )
  let appBytes = ?app.encode
  discard parseHostConfig(AppConfigFormat, appBytes).valueOr:
    return err(error.message)
  ok()

# Canonical CBOR sorting helpers ----------------------------------------------

proc sortDedupTyped*[T](items: openArray[T]): Result[seq[T], string] =
  var keyed: seq[(seq[byte], T)]
  for x in items:
    let b = encodeCbor(toCbor(x))
    keyed.add((b, x))
  keyed.sort(
    proc(a, b: (seq[byte], T)): int =
      cmpBytes(a[0], b[0])
  )
  var res: seq[T]
  for i, x in keyed:
    if i > 0 and x[0] == keyed[i - 1][0]:
      continue
    res.add(x[1])
  ok(res)

proc canonicalizeRules*(rules: openArray[LcnApRule]): Result[seq[LcnApRule], string] =
  var vals: seq[CborValue]
  for r in rules:
    vals.add(canonicalPolicyCbor(toCbor(r)))
  let sorted = sortDedupCbor(vals)
  var outRules: seq[LcnApRule]
  for v in sorted:
    let r = LcnApRule.fromCbor(v).valueOr:
      return err("canonical policy rule decode failed: " & error)
    outRules.add(r)
  ok(outRules)

func makeSchemaCommitment*(root: openArray[byte]): SchemaCommitment =
  SchemaCommitment(
    commitment_model: CommitmentModelId,
    hash_profile: HashProfileId,
    hash_suite: HashSuiteId,
    schema_root: @root,
  )

# Area 1: Schema & Root Introspection -----------------------------------------

func bareDeclName(name, ns: string): string =
  if ns.len > 0 and name.startsWith(ns & "."):
    name[ns.len + 1 .. ^1]
  else:
    let dot = name.rfind('.')
    if dot >= 0 and dot + 1 < name.len:
      name[dot + 1 .. ^1]
    else:
      name

proc docRootsOf(place: string, c: Contract): ContractDocRoots =
  var doc = ContractDocRoots(
    place: place,
    namespace: c.model.namespace,
    module: c.model.moduleName,
    root: @(c.root),
  )
  for d in c.model.declarations:
    let sub = @(declarationRoot(c.model, d))
    let bare = bareDeclName(d.name, c.model.namespace)
    if d.kind == dkMethod:
      doc.methods.add(
        DeclRootEntry(name: d.name, bare: bare, kind: "method", subtree: sub)
      )
    elif d.kind == dkEvent:
      doc.events.add(
        DeclRootEntry(name: d.name, bare: bare, kind: "event", subtree: sub)
      )
  doc

proc inspectSchemaRoots*(
    path: string,
    ifacePaths: openArray[string] = @[],
    suppPaths: openArray[string] = @[],
    extPaths: openArray[string] = @[],
    filterMethods: openArray[string] = @[],
    filterEvents: openArray[string] = @[],
): Result[SchemaRootsReport, string] =
  ## Recomputes/extracts exact primary, `implements`, and `extends` contract
  ## roots plus every method & event declaration subtree root directly via
  ## `logos_sdk_common` (zero hardcoded constants).
  var report: SchemaRootsReport
  if path.endsWith(".lcnbd"):
    if ifacePaths.len + suppPaths.len + extPaths.len > 0:
      return err(
        "--interface, --supporting and --extends belong to a .cddl file; " & path &
          " carries its own"
      )
    let raw = ?readBytesFile(path)
    let (desc, _) = readDescription(raw).valueOr:
      return err(path & ": " & error)
    if desc.primary.isSome:
      report.primary = Opt.some(docRootsOf("primary", desc.primary.get))
    for ic in desc.interfaces:
      report.implements.add(docRootsOf("interface", ic))
    for ec in desc.extends:
      report.extends.add(docRootsOf("extends", ec))
    if desc.configuration.isSome:
      let cfg = desc.configuration.get
      let decl = cfg.set.primary.model.find(cfg.root)
      if decl.isSome:
        report.configuration = Opt.some(
          ConfigSchemaRoots(
            root: cfg.root,
            schemaRoot: @(cfg.set.primary.root),
            subtreeRoot: @(declarationRoot(cfg.set.primary.model, decl.get)),
            liveReconfiguration: cfg.live,
          )
        )
  else:
    var primarySrc: string
    var ifaces, supp, exts: seq[string]
    try:
      primarySrc = readFile(path)
      for p in ifacePaths:
        ifaces.add(readFile(p))
      for p in suppPaths:
        supp.add(readFile(p))
      for p in extPaths:
        exts.add(readFile(p))
    except IOError as e:
      return err("cannot read CDDL file: " & e.msg)
    if exts.len > 0:
      let tmpSet = acceptContractSet(
        primarySrc, ifaces, supp, AcceptOptions(byOwnName: true)
      ).valueOr:
        return err(path & ": " & error)
      let modName = tmpSet.primary.model.moduleName.get("module")
      let b = acceptBinding(
        modName,
        Opt.some(primarySrc),
        ifaces,
        supp,
        AcceptOptions(byOwnName: true),
        exts,
      ).valueOr:
        return err(path & ": " & error)
      if b.primary.isSome:
        report.primary = Opt.some(docRootsOf("primary", b.primary.get))
      for ic in b.interfaces:
        report.implements.add(docRootsOf("interface", ic))
      for ec in b.extends:
        report.extends.add(docRootsOf("extends", ec))
    else:
      let set = acceptContractSet(
        primarySrc, ifaces, supp, AcceptOptions(byOwnName: true)
      ).valueOr:
        return err(path & ": " & error)
      report.primary = Opt.some(docRootsOf("primary", set.primary))
      for ic in set.interfaces:
        report.implements.add(docRootsOf("interface", ic))

  var allMethods: seq[DeclRootEntry]
  var allEvents: seq[DeclRootEntry]
  var seenMethods, seenEvents = initHashSet[string]()
  proc collectDoc(d: ContractDocRoots) =
    for m in d.methods:
      if not seenMethods.containsOrIncl(m.name):
        allMethods.add(m)
    for e in d.events:
      if not seenEvents.containsOrIncl(e.name):
        allEvents.add(e)

  if report.primary.isSome:
    collectDoc(report.primary.get)
  for d in report.implements:
    collectDoc(d)
  for d in report.extends:
    collectDoc(d)

  if filterMethods.len > 0:
    for want in filterMethods:
      var found = false
      for m in allMethods:
        if m.name == want or m.bare == want:
          report.methods.add(m)
          found = true
          break
      if not found:
        return err("method " & want & " not found in " & path)
  else:
    report.methods = allMethods

  if filterEvents.len > 0:
    for want in filterEvents:
      var found = false
      for e in allEvents:
        let shortNm =
          if e.name.endsWith("_event"):
            e.name[0 ..< e.name.len - 6]
          else:
            e.name
        let shortBare =
          if e.bare.endsWith("_event"):
            e.bare[0 ..< e.bare.len - 6]
          else:
            e.bare
        if want in [e.name, e.bare, shortNm, shortBare]:
          report.events.add(e)
          found = true
          break
      if not found:
        return err("event " & want & " not found in " & path)
  else:
    report.events = allEvents

  ok(report)

proc buildConfigDecl*(
    cddlPath, rootRule: string, defaultJson = Opt.none(string), live = false
): Result[ConfigDeclBuild, string] =
  ## Produces a canonical, validated `logos.module_configuration.configuration_declaration`
  ## CBOR value with recomputed `schema_root`, `schema_subtree_root`, and
  ## optional validated `default_value` (`[SPEC CONFIG §2]`).
  var doc: string
  try:
    doc = readFile(cddlPath)
  except IOError as e:
    return err("cannot read " & cddlPath & ": " & e.msg)
  let set = acceptContractSet(doc, [], [], AcceptOptions()).valueOr:
    return
      err(cddlPath & " is not an accepted supporting configuration schema: " & error)
  if set.primary.model.role != srSupporting:
    return err(
      cddlPath & " must be a supporting schema (role " & $set.primary.model.role & ")"
    )
  let declOpt = set.primary.model.find(rootRule)
  if declOpt.isNone or declOpt.get.kind != dkType:
    return
      err("root rule " & rootRule & " not found as a type declaration in " & cddlPath)
  let sRoot = @(set.primary.root)
  let subRoot = @(declarationRoot(set.primary.model, declOpt.get))
  var defaultBytes = Opt.none(seq[byte])
  var defaultValueRoot = Opt.none(seq[byte])
  if defaultJson.isSome:
    var rawJson = defaultJson.get
    if rawJson.startsWith("@"):
      let p = rawJson[1 .. ^1]
      try:
        rawJson = readFile(p)
      except IOError as e:
        return err("cannot read default JSON " & p & ": " & e.msg)
    let gs = loadSchemaSet(set)
    var j: JsonNode
    try:
      j = parseJson(rawJson)
    except CatchableError as e:
      return err("invalid --default-json: " & e.msg)
    let val = ?jsonToCborGeneric(j)
    gs.check(rootRule, val).isOkOr:
      return
        err("default configuration value does not match " & rootRule & ": " & error)
    let (_, vr) = gs.commitment(rootRule, val).valueOr:
      return err("failed to compute value_root for default configuration: " & error)
    defaultBytes = Opt.some(encodeCbor(val))
    defaultValueRoot = Opt.some(@vr)

  let declObj = LogosNSModuleConfigurationConfigurationDeclaration(
    schema: LogosNSModuleConfigurationSchemaBinding(
      document: doc,
      root: rootRule,
      schema_commitment: LogosNSModuleConfigurationSchemaCommitment(
        commitment_model: CommitmentModelId,
        schema_root: sRoot,
        schema_subtree_root: subRoot,
        hash_profile: HashProfileId,
        hash_suite: HashSuiteId,
      ),
      live_reconfiguration: (if live: Opt.some(true) else: Opt.none(bool)),
    ),
    default_value: defaultBytes,
  )
  let encoded = declObj.encode.valueOr:
    return err("configuration_declaration failed schema encoding: " & error)
  ok(
    ConfigDeclBuild(
      bytes: encoded,
      root: rootRule,
      schemaRoot: sRoot,
      subtreeRoot: subRoot,
      liveReconfiguration: live,
      defaultValueRoot: defaultValueRoot,
    )
  )

proc encodeConfigValue*(
    declPath: Opt[string],
    cddlPath: Opt[string],
    rootRule: Opt[string],
    basePath: Opt[string],
    jsonStr: Opt[string],
    jsonFile: Opt[string],
    patchJsonStr: Opt[string],
    setArgs: openArray[string],
): Result[EncodedConfigValue, string] =
  ## Encodes a typed module configuration value from `--json`, `--json-file`,
  ## `--patch-json`, and/or repeatable `--set KEY=VAL` (optionally over `--base`),
  ## validating directly against the CDDL schema and computing `value_root`.
  var schemaDoc, schemaRoot: string
  if declPath.isSome:
    let rawDecl = ?readCborOrDiagFile(declPath.get)
    let decl = LogosNSModuleConfigurationConfigurationDeclaration.decode(rawDecl).valueOr:
      return err("invalid configuration declaration " & declPath.get & ": " & error)
    schemaDoc = decl.schema.document
    schemaRoot = decl.schema.root
  else:
    if cddlPath.isNone or rootRule.isNone:
      return
        err("specify either --decl @DECL.cbor or both --cddl FILE.cddl and --root RULE")
    try:
      schemaDoc = readFile(cddlPath.get)
    except IOError as e:
      return err("cannot read " & cddlPath.get & ": " & e.msg)
    schemaRoot = rootRule.get

  var effJson = jsonStr
  if jsonFile.isSome:
    if effJson.isSome:
      return err("--json and --json-file exclude each other")
    let p =
      if jsonFile.get.startsWith("@"):
        jsonFile.get[1 .. ^1]
      else:
        jsonFile.get
    try:
      effJson = Opt.some(readFile(p))
    except IOError as e:
      return err("cannot read " & p & ": " & e.msg)

  var curCbor = Opt.none(seq[byte])
  if basePath.isSome:
    curCbor = Opt.some(?readCborOrDiagFile(basePath.get))

  if effJson.isNone and patchJsonStr.isNone and setArgs.len == 0:
    return err("provide --json, --json-file, --patch-json, or --set KEY=VAL")

  let encoded = ?encodeInlineModuleConfig(
    schemaDoc, schemaRoot, curCbor, effJson, patchJsonStr, setArgs
  )
  let set = acceptContractSet(schemaDoc, [], [], AcceptOptions(byOwnName: true)).valueOr:
    return err("configuration schema failed to load: " & error)
  let gs = loadSchemaSet(set)
  let val = decodeCbor(encoded).valueOr:
    return err("encoded configuration failed decode: " & error.msg)
  let (sub, vr) = gs.commitment(schemaRoot, val).valueOr:
    return err("failed to compute value_root: " & error)
  ok(
    EncodedConfigValue(
      bytes: encoded,
      root: schemaRoot,
      schemaRoot: @(set.primary.root),
      subtreeRoot: @sub,
      valueRoot: @vr,
    )
  )

# Area 2: Daemon Config Builder & Editor --------------------------------------

func parsePermissionProfileChoice(
    s: string
): Result[LcnDcPermissionsProfileChoice, string] =
  case s
  of "v1", ProfileV1:
    ok(LcnDcPermissionsProfileChoice(kind: LcnDcPermissionsProfileChoiceKind.Case0))
  of "v2", ProfileV2:
    ok(LcnDcPermissionsProfileChoice(kind: LcnDcPermissionsProfileChoiceKind.Case1))
  of "v3", ProfileV3:
    ok(LcnDcPermissionsProfileChoice(kind: LcnDcPermissionsProfileChoiceKind.Case2))
  else:
    err("unknown permissions profile " & s & " (expected v1, v2, or v3)")

proc initDaemonConfig*(
    runtimeId = Opt.none(string),
    policySource = DefaultPolicySource,
    allowAll = false,
    permissionsProfile = Opt.none(string),
    moduleHost = Opt.none(string),
    startupDeadlineMs = Opt.none(uint32),
    stopDeadlineMs = Opt.none(uint32),
    shutdownGraceMs = Opt.none(uint32),
): Result[(LcnDaemonConfig, seq[byte]), string] =
  let rid =
    if runtimeId.isSome:
      runtimeId.get
    else:
      ?newRuntimeId()
  var dc = defaultDaemonConfig(rid)
  if allowAll:
    dc.policy = LcnDcPolicy(kind: LcnDcPolicyKind.Allow_all)
  else:
    dc.policy.arm_Capability_authority.source = policySource
  if permissionsProfile.isSome:
    let prof = ?parsePermissionProfileChoice(permissionsProfile.get)
    dc.permissions = Opt.some(LcnDcPermissions(profile: Opt.some(prof)))
  dc.runtime.module_host = moduleHost
  dc.runtime.startup_deadline_ms = startupDeadlineMs
  dc.runtime.stop_deadline_ms = stopDeadlineMs
  dc.runtime.shutdown_grace_ms = shutdownGraceMs
  let bytes = ?dc.encode
  discard ?validateDaemonConfigStandalone(bytes)
  ok((dc, bytes))

proc parseHostProgramSpec*(spec: string): Result[LcnAppHostProgram, string] =
  ## Parses `NAME=PATH[:ENV1,ENV2,...]` safely on POSIX and Windows (preserving
  ## Windows drive colons like `C:\...`).
  let eq = spec.find('=')
  if eq <= 0 or eq >= spec.len - 1:
    return err("host program expects NAME=PATH[:ENV,...], got " & spec)
  let name = spec[0 ..< eq].strip()
  let rhs = spec[eq + 1 .. ^1].strip()
  if name.len == 0 or rhs.len == 0:
    return err("host program expects NAME=PATH[:ENV,...], got " & spec)
  var pathStr = rhs
  var envOpt = Opt.none(seq[LcnAppEnvName])
  let lastColon = rhs.rfind(':')
  if lastColon > 1:
    let tail = rhs[lastColon + 1 .. ^1]
    if '/' notin tail and '\\' notin tail and tail.len > 0:
      pathStr = rhs[0 ..< lastColon]
      var envs: seq[string]
      for tok in tail.split(','):
        let t = tok.strip()
        if t.len > 0 and t notin envs:
          envs.add(t)
      envs.sort(system.cmp[string])
      if envs.len > 0:
        envOpt = Opt.some(envs)
  ok(LcnAppHostProgram(name: name, path: pathStr, env: envOpt))

proc editRuntimeConfig*(
    dc: LcnDaemonConfig, spec: RuntimeEditSpec, allowRuntimeIdChange = true
): Result[(LcnDaemonConfig, seq[byte]), string] =
  var next = dc
  if spec.runtimeId.isSome:
    if not allowRuntimeIdChange and spec.runtimeId.get != dc.runtime.runtime_instance_id:
      return err(
        "runtime.runtime_instance_id is fixed for an initialized session (" &
          dc.runtime.runtime_instance_id & "); use --file on a standalone config"
      )
    next.runtime.runtime_instance_id = spec.runtimeId.get
  if spec.startupDeadlineMs.isSome:
    next.runtime.startup_deadline_ms = spec.startupDeadlineMs
  if spec.stopDeadlineMs.isSome:
    next.runtime.stop_deadline_ms = spec.stopDeadlineMs
  if spec.shutdownGraceMs.isSome:
    next.runtime.shutdown_grace_ms = spec.shutdownGraceMs
  if spec.applyDeadlineMs.isSome:
    next.runtime.apply_deadline_ms = spec.applyDeadlineMs
  if spec.maxPayloadDepth.isSome:
    next.runtime.max_payload_depth = spec.maxPayloadDepth
  if spec.moduleHost.isSome:
    next.runtime.module_host = spec.moduleHost
  if spec.remoteProgram.isSome:
    next.runtime.remote_program = spec.remoteProgram
  if spec.allowCoreDumps.isSome:
    next.runtime.allow_core_dumps = spec.allowCoreDumps
  if spec.requireHostAssignment.isSome:
    next.runtime.require_host_assignment = spec.requireHostAssignment
  var progs = next.runtime.host_programs.get(@[])
  for rm in spec.removeHostPrograms:
    var idx = -1
    for i, p in progs:
      if p.name == rm:
        idx = i
        break
    if idx < 0:
      return err("runtime.host_programs has no program named " & rm)
    progs.delete(idx)
  for hp in spec.addHostPrograms:
    var updated = false
    for p in progs.mitems:
      if p.name == hp.name:
        p = hp
        updated = true
        break
    if not updated:
      progs.add(hp)
  if progs.len > 0:
    next.runtime.host_programs = Opt.some(progs)
  elif spec.removeHostPrograms.len > 0:
    next.runtime.host_programs = Opt.none(seq[LcnAppHostProgram])
  let bytes = ?next.encode
  ok((next, bytes))

proc resolveContractRootBytes(
    spec: string,
    ifacePaths: openArray[string] = @[],
    suppPaths: openArray[string] = @[],
): Result[seq[byte], string] =
  let rc = ?resolveContractSpec(spec, ifacePaths, suppPaths)
  if rc.named.len > 0 or rc.root.len != 32:
    return err("contract must resolve to a 32-byte schema_root, got " & spec)
  ok(rc.root)

proc addModuleToConfig*(
    dc: LcnDaemonConfig, spec: ModuleAddSpec
): Result[(LcnDaemonConfig, seq[byte]), string] =
  ## Adds an operator module instance to `dc`, computing the artifact BLAKE3
  ## digest in-process, resolving primary / `--implements` / `--extends` contract
  ## commitments (`[RDC-F7]`), and validating any provisioned configuration
  ## directly against `--config-decl`.
  var next = dc
  var mods = next.modules.get(@[])
  for m in mods:
    if m.instance == spec.instance:
      return
        err("module instance " & spec.instance & " already exists in daemon-config")

  let libRaw = ?readBytesFile(spec.libPath, maxBytes = 512 * 1024 * 1024)
  let libHash = @(blake3(libRaw))
  let artId = spec.artifactId.get(spec.module)
  let artifact = LcnAppArtifact(
    id: artId, local_path: spec.libPath, hash_suite: HashSuiteId, hash: libHash
  )
  let impl =
    case spec.placement
    of "direct":
      LcnAppImplementation(
        kind: LcnAppImplementationKind.Direct_dynamic,
        arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(artifact: artifact),
      )
    of "process", "":
      LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic:
          LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
      )
    of "sandbox":
      LcnAppImplementation(
        kind: LcnAppImplementationKind.Sandbox_hosted_dynamic,
        arm_Sandbox_hosted_dynamic:
          LcnAppImplementationARSandboxHostedDynamicMap(artifact: artifact),
      )
    else:
      return err(
        "unknown placement " & spec.placement & " (expected direct, process, or sandbox)"
      )

  let primaryRoot = ?resolveContractRootBytes(
    spec.contractSpec, spec.interfacePaths, spec.supportingPaths
  )
  var implCommitments: seq[SchemaCommitment]
  for imp in spec.implementsSpecs:
    let r = ?resolveContractRootBytes(imp)
    implCommitments.add(makeSchemaCommitment(r))
  var extCommitments: seq[SchemaCommitment]
  for ext in spec.extendsSpecs:
    let r = ?resolveContractRootBytes(ext)
    extCommitments.add(makeSchemaCommitment(r))

  var cfgDeclBytes = Opt.none(LcnAppConfiguration)
  var cfgDoc, cfgRoot: string
  if spec.configDeclPath.isSome:
    let rawDecl = ?readCborOrDiagFile(spec.configDeclPath.get)
    let decl = LogosNSModuleConfigurationConfigurationDeclaration.decode(rawDecl).valueOr:
      return err("invalid --config-decl: " & error)
    cfgDeclBytes = Opt.some(rawDecl)
    cfgDoc = decl.schema.document
    cfgRoot = decl.schema.root

  var provCfg = Opt.none(seq[byte])
  if spec.configJson.isSome and spec.configFile.isSome:
    return err("--config-json and --config-file exclude each other")
  if spec.configJson.isSome:
    if cfgDeclBytes.isNone:
      return err("--config-json requires --config-decl so the value can be validated")
    let enc = ?encodeInlineModuleConfig(
      cfgDoc, cfgRoot, Opt.none(seq[byte]), spec.configJson, Opt.none(string), @[]
    )
    provCfg = Opt.some(enc)
  elif spec.configFile.isSome:
    let p =
      if spec.configFile.get.startsWith("@"):
        spec.configFile.get[1 .. ^1]
      else:
        spec.configFile.get
    if p.endsWith(".json"):
      if cfgDeclBytes.isNone:
        return
          err("--config-file JSON requires --config-decl so the value can be validated")
      var txt: string
      try:
        txt = readFile(p)
      except IOError as e:
        return err("cannot read " & p & ": " & e.msg)
      let enc = ?encodeInlineModuleConfig(
        cfgDoc, cfgRoot, Opt.none(seq[byte]), Opt.some(txt), Opt.none(string), @[]
      )
      provCfg = Opt.some(enc)
    else:
      let rawCfg = ?readCborOrDiagFile(spec.configFile.get)
      if cfgDeclBytes.isSome:
        let set = acceptContractSet(cfgDoc, [], [], AcceptOptions(byOwnName: true)).valueOr:
          return err("configuration schema failed to load: " & error)
        let gs = loadSchemaSet(set)
        let v = decodeCbor(rawCfg).valueOr:
          return err("--config-file does not decode: " & error.msg)
        gs.check(cfgRoot, v).isOkOr:
          return err("--config-file does not match schema " & cfgRoot & ": " & error)
      provCfg = Opt.some(rawCfg)

  var newMod = LcnAppModule(
    instance: spec.instance,
    module: spec.module,
    implementation: impl,
    primary_contract: Opt.some(makeSchemaCommitment(primaryRoot)),
    configuration: cfgDeclBytes,
    provisioned_configuration: provCfg,
    state_assignment: spec.stateAssignment,
  )
  if implCommitments.len > 0:
    newMod.implements = Opt.some(?sortDedupTyped(implCommitments))
  if extCommitments.len > 0:
    newMod.extends = Opt.some(?sortDedupTyped(extCommitments))
  mods.add(newMod)
  next.modules = Opt.some(mods)

  if spec.autoStart:
    var orch = next.orchestration.get(LcnDcOrchestration())
    var starts = orch.start.get(@[])
    if spec.instance notin starts:
      starts.add(spec.instance)
    orch.start = Opt.some(starts)
    next.orchestration = Opt.some(orch)

  if spec.afterInstances.len > 0:
    var ord = next.ordering.get(@[])
    for pre in spec.afterInstances:
      ord.add(LcnAppOrdering(prerequisite: pre, dependent: spec.instance))
    next.ordering = Opt.some(?sortDedupTyped(ord))

  if spec.hostProgram.isSome:
    var assigns = next.host_program_assignments.get(@[])
    assigns.add(
      LcnAppHostProgramAssignment(
        instance: Opt.some(spec.instance),
        module: spec.module,
        program: spec.hostProgram.get,
      )
    )
    next.host_program_assignments = Opt.some(?sortDedupTyped(assigns))

  if spec.permissions.len > 0:
    var permsSec = next.permissions.get(LcnDcPermissions())
    var initList = permsSec.initial.get(@[])
    var sortedPerms = spec.permissions
    sortedPerms.sort(
      proc(a, b: LcnAppPermissionSetting): int =
        cmp(a.permission, b.permission)
    )
    var updated = false
    for entry in initList.mitems:
      if entry.instance == Opt.some(spec.instance) and entry.module == spec.module:
        entry.permissions = sortedPerms
        updated = true
        break
    if not updated:
      initList.add(
        LcnAppInitialSettings(
          instance: Opt.some(spec.instance),
          module: spec.module,
          permissions: sortedPerms,
        )
      )
    permsSec.initial = Opt.some(?sortDedupTyped(initList))
    next.permissions = Opt.some(permsSec)

  let bytes = ?next.encode
  ok((next, bytes))

proc removeModuleFromConfig*(
    dc: LcnDaemonConfig, instance: string
): Result[(LcnDaemonConfig, seq[byte]), string] =
  var next = dc
  var mods = next.modules.get(@[])
  var found = false
  var keptMods: seq[LcnAppModule]
  for m in mods:
    if m.instance == instance:
      found = true
    else:
      keptMods.add(m)
  if not found:
    return err("no operator module instance " & instance)
  next.modules =
    if keptMods.len > 0:
      Opt.some(keptMods)
    else:
      Opt.none(seq[LcnAppModule])

  if next.orchestration.isSome:
    var orch = next.orchestration.get
    if orch.start.isSome:
      var kept: seq[LcnAppInstanceId]
      for x in orch.start.get:
        if x != instance:
          kept.add(x)
      orch.start =
        if kept.len > 0:
          Opt.some(kept)
        else:
          Opt.none(seq[LcnAppInstanceId])
    if orch.overrides.isSome:
      var kept: seq[LcnDcOverride]
      for x in orch.overrides.get:
        if x.instance != instance:
          kept.add(x)
      orch.overrides =
        if kept.len > 0:
          Opt.some(kept)
        else:
          Opt.none(seq[LcnDcOverride])
    next.orchestration = Opt.some(orch)

  if next.ordering.isSome:
    var kept: seq[LcnAppOrdering]
    for o in next.ordering.get:
      if o.prerequisite != instance and o.dependent != instance:
        kept.add(o)
    next.ordering =
      if kept.len > 0:
        Opt.some(kept)
      else:
        Opt.none(seq[LcnAppOrdering])

  if next.host_program_assignments.isSome:
    var kept: seq[LcnAppHostProgramAssignment]
    for a in next.host_program_assignments.get:
      if a.instance != Opt.some(instance):
        kept.add(a)
    next.host_program_assignments =
      if kept.len > 0:
        Opt.some(kept)
      else:
        Opt.none(seq[LcnAppHostProgramAssignment])

  if next.permissions.isSome and next.permissions.get.initial.isSome:
    var ps = next.permissions.get
    var kept: seq[LcnAppInitialSettings]
    for e in ps.initial.get:
      if e.instance != Opt.some(instance):
        kept.add(e)
    ps.initial =
      if kept.len > 0:
        Opt.some(kept)
      else:
        Opt.none(seq[LcnAppInitialSettings])
    next.permissions = Opt.some(ps)

  let bytes = ?next.encode
  ok((next, bytes))

func namesInstance(v: CborValue, id: string): bool =
  ## Whether `id` is a text in `v`, names of modules and programs left out: they
  ## are often spelled like an instance.
  case v.kind
  of ckText:
    result = v.text == id
  of ckArray:
    for x in v.items:
      if x.namesInstance(id):
        return true
  of ckMap:
    for (k, x) in v.entries:
      if k.kind == ckText and
          k.text in ["kind", "module", "modules", "target_module", "name", "program"]:
        continue
      if x.namesInstance(id):
        return true
  else:
    discard

proc leftOf*(dc: LcnDaemonConfig, instance: string): seq[string] =
  ## [IMPL-DECISION G1392] What still names a module instance after
  ## `removeModuleFromConfig`: a later module with the same id would inherit it.
  if dc.policy.kind == LcnDcPolicyKind.Capability_authority:
    for i, r in dc.policy.arm_Capability_authority.rules:
      let v = canonicalPolicyCbor(toCbor(r))
      if v.namesInstance(instance):
        result.add("policy rule " & $i & ": " & toDiag(v))
  for (k, v) in toCbor(dc).entries:
    if k.text in ["format", "runtime", "policy", "modules", "declarations"]:
      continue
    let parts =
      case v.kind
      of ckArray:
        v.items
      of ckMap:
        v.entries.mapIt(cborMap([it]))
      else:
        @[v]
    for x in parts:
      if x.namesInstance(instance):
        result.add(k.text & ": " & toDiag(x))

proc notListed*(dc: LcnDaemonConfig, instance, contractSpec: string): seq[string] =
  ## [G1392] The interfaces and extended contracts that a `.lcnbd` describes and
  ## the module's entry does not name: `--contract` takes its primary contract.
  if not (contractSpec.startsWith("@") and contractSpec.endsWith(".lcnbd")):
    return
  let raw = readBytesFile(contractSpec[1 .. ^1], maxBytes = 16 * 1024 * 1024).valueOr:
    return
  let (d, _) = readDescription(raw).valueOr:
    return
  var named: HashSet[seq[byte]]
  for m in dc.modules.get(@[]):
    if m.instance == instance:
      if m.primary_contract.isSome:
        named.incl(@(m.primary_contract.get.schema_root))
      for c in m.implements.get(@[]) & m.extends.get(@[]):
        named.incl(@(c.schema_root))
  for (docs, option) in [(d.interfaces, "--implements"), (d.extends, "--extends")]:
    for c in docs:
      if @(c.root) notin named:
        result.add(
          c.model.namespace & " (" & hex.toHex(c.root) & ") is not in the entry: give " &
            option & " HEX if the module declares it"
        )

proc addGroupToConfig*(
    dc: LcnDaemonConfig, grp: LcnDcHostGroup
): Result[(LcnDaemonConfig, seq[byte]), string] =
  var next = dc
  var groups = next.host_groups.get(@[])
  for g in groups:
    if g.name == grp.name:
      return err("host group " & grp.name & " already exists in daemon-config")
  groups.add(grp)
  next.host_groups = Opt.some(groups)
  let bytes = ?next.encode
  ok((next, bytes))

proc removeGroupFromConfig*(
    dc: LcnDaemonConfig, groupName: string
): Result[(LcnDaemonConfig, seq[byte]), string] =
  var next = dc
  var groups = next.host_groups.get(@[])
  var found = false
  var kept: seq[LcnDcHostGroup]
  for g in groups:
    if g.name == groupName:
      found = true
    else:
      kept.add(g)
  if not found:
    return err("no host group " & groupName)
  next.host_groups =
    if kept.len > 0:
      Opt.some(kept)
    else:
      Opt.none(seq[LcnDcHostGroup])
  let bytes = ?next.encode
  ok((next, bytes))

proc editModuleConfig*(
    dc: LcnDaemonConfig,
    instance: string,
    removeFlag: bool,
    fileSpec: Opt[string],
    jsonStr: Opt[string],
    jsonFile: Opt[string],
    patchJsonStr: Opt[string],
    setArgs: openArray[string],
    unsetArgs: openArray[string] = [],
): Result[(LcnDaemonConfig, seq[byte]), string] =
  ## Sets, patches, or removes `provisioned_configuration` for `instance`,
  ## validating directly against the module's embedded `configuration`
  ## declaration BEFORE returning bytes (`NC-P3-1`).
  var next = dc
  var foundIdx = -1
  if next.modules.isSome:
    for i, m in next.modules.get:
      if m.instance == instance:
        foundIdx = i
        break
  if foundIdx < 0:
    return err("no operator instance " & instance)

  if removeFlag:
    next.modules.get[foundIdx].provisioned_configuration = Opt.none(seq[byte])
    let bytes = ?next.encode
    return ok((next, bytes))

  let m = next.modules.get[foundIdx]
  var newCfgBytes: seq[byte]
  if fileSpec.isSome:
    newCfgBytes = ?readCborOrDiagFile(fileSpec.get)
    if m.configuration.isSome:
      let decl = LogosNSModuleConfigurationConfigurationDeclaration.decode(
        m.configuration.get
      ).valueOr:
        return err(
          "module " & instance & " has invalid embedded configuration declaration: " &
            error
        )
      let set = acceptContractSet(
        decl.schema.document, [], [], AcceptOptions(byOwnName: true)
      ).valueOr:
        return err("embedded configuration schema failed to load: " & error)
      let gs = loadSchemaSet(set)
      let v = decodeCbor(newCfgBytes).valueOr:
        return err("configuration value does not decode: " & error.msg)
      gs.check(decl.schema.root, v).isOkOr:
        return
          err("configuration value does not match " & decl.schema.root & ": " & error)
  else:
    if m.configuration.isNone:
      return err(
        "module " & instance &
          " has no embedded configuration declaration; cannot validate typed JSON/patch"
      )
    let decl = LogosNSModuleConfigurationConfigurationDeclaration.decode(
      m.configuration.get
    ).valueOr:
      return err(
        "module " & instance & " has invalid embedded configuration declaration: " &
          error
      )
    var effJson = jsonStr
    if jsonFile.isSome:
      if effJson.isSome:
        return err("--json and --json-file exclude each other")
      let p =
        if jsonFile.get.startsWith("@"):
          jsonFile.get[1 .. ^1]
        else:
          jsonFile.get
      try:
        effJson = Opt.some(readFile(p))
      except IOError as e:
        return err("cannot read " & p & ": " & e.msg)
    newCfgBytes = ?encodeInlineModuleConfig(
      decl.schema.document, decl.schema.root, m.provisioned_configuration, effJson,
      patchJsonStr, setArgs, unsetArgs,
    )

  next.modules.get[foundIdx].provisioned_configuration = Opt.some(newCfgBytes)
  let bytes = ?next.encode
  ok((next, bytes))

# Area 3: Scope-Union Merge & Offline Policy Builder --------------------------

func ruleMergeKey(r: CborValue): Opt[(string, seq[byte], seq[byte], seq[byte])] =
  ## [RDC-F7] Computes the merge key for `allow` (kind, subject, commitment, "")
  ## or `issue` (kind, subject, targets, max_validity_ms).
  if r.kind != ckMap:
    return Opt.none((string, seq[byte], seq[byte], seq[byte]))
  let kOpt = r.lookup("kind")
  if kOpt.isNone or kOpt.get.kind != ckText:
    return Opt.none((string, seq[byte], seq[byte], seq[byte]))
  let kind = kOpt.get.text
  if kind notin ["allow", "issue"]:
    return Opt.none((string, seq[byte], seq[byte], seq[byte]))
  let subj = r.lookup("subject").get(cborMap())
  let subjBytes = encodeCbor(canonicalPolicyCbor(subj))
  if kind == "allow":
    let comm = r.lookup("commitment")
    let commBytes =
      if comm.isSome:
        encodeCbor(canonicalPolicyCbor(comm.get))
      else:
        newSeq[byte]()
    return Opt.some((kind, subjBytes, commBytes, newSeq[byte]()))
  let tgts = r.lookup("targets").get(cborMap())
  let tgtsBytes = encodeCbor(canonicalPolicyCbor(tgts))
  let mv = r.lookup("max_validity_ms")
  let mvBytes =
    if mv.isSome:
      encodeCbor(mv.get)
    else:
      newSeq[byte]()
  Opt.some((kind, subjBytes, tgtsBytes, mvBytes))

func standsAlone(r: CborValue): bool =
  ## [IMPL-DECISION G1386; G207] A start is allowed by one rule that holds it and
  ## every permission it asks for, and a grant likewise by one issue rule. So the
  ## start and permission scopes of two rules together allow what neither does.
  for sc in r.lookup("scopes").get(cborArray(@[])).items:
    let kind = sc.lookup("kind").get(cbor("")).text
    if kind == "module-execution" or kind == "permission":
      return true
  false

type MergedRules* = object
  rules*: seq[CborValue]
  joined*: Opt[CborValue] ## the rule that holds the new scopes too, as it is now

proc mergeRuleIntoExisting*(
    rules: openArray[CborValue], newRule: CborValue
): MergedRules =
  ## [RDC-F7] Merges `newRule`'s scopes into the first existing matching `issue`
  ## or `allow` rule (matching kind + subject + targets/commitment + max_validity_ms),
  ## canonically deduplicating & sorting scopes and rules per `[SPEC CA §3]`. A
  ## rule that `standsAlone` is never joined to another, nor another to it: the
  ## new rule is then added beside them.
  let canonNew = canonicalPolicyCbor(newRule)
  let key = ruleMergeKey(canonNew)
  let joins = key.isSome and not canonNew.standsAlone
  var outRules: seq[CborValue]
  for existing in rules:
    let own = canonicalPolicyCbor(existing)
    if joins and result.joined.isNone and ruleMergeKey(own) == key and
        not own.standsAlone:
      var combined = own.lookup("scopes").get(cborArray(@[])).items
      combined.add(canonNew.lookup("scopes").get(cborArray(@[])).items)
      var entries: seq[CborEntry]
      for (k, v) in own.entries:
        if k.kind == ckText and k.text == "scopes":
          entries.add((k, cborArray(sortDedupCbor(combined))))
        else:
          entries.add((k, v))
      let rule = canonicalPolicyCbor(cborMap(entries))
      result.joined = Opt.some(rule)
      outRules.add(rule)
    else:
      outRules.add(own)
  if result.joined.isNone:
    outRules.add(canonNew)
  result.rules = sortDedupCbor(outRules)

# Merge Daemon Configs (100% parity with merge-node-config.py + RDC-F7) -------

func clientScopesCbor(root: openArray[byte], provider: string): seq[CborValue] =
  @[
    cborMap(
      (cbor("kind"), cbor("provider-access")),
      (cbor("contract"), commitmentCbor(root)),
      (cbor("actions"), cborArray([cbor("discover")])),
    ),
    cborMap(
      (cbor("kind"), cbor("provider-access")),
      (cbor("contract"), commitmentCbor(root)),
      (
        cbor("actions"),
        cborArray(
          sortDedupCbor(
            [
              cbor("call"),
              cbor("establish-route"),
              cbor("renew-route"),
              cbor("subscribe-event"),
            ]
          )
        ),
      ),
      (cbor("providers"), cborMap((cbor("instances"), cborArray([cbor(provider)])))),
    ),
  ]

proc sameCbor[T](a, b: T): bool =
  encodeCbor(toCbor(a)) == encodeCbor(toCbor(b))

proc leftOut(base, overlay: LcnDaemonConfig): seq[string] =
  ## [G1391] The parts of the overlay that a merge does not read and that are not
  ## the base's.
  const taken = {
    "runtime": @["host_programs", "runtime_instance_id"],
    "orchestration": @["start", "overrides"],
    "permissions": @["initial"],
    "policy": @["rules", "kind"],
  }.toTable
  const whole = [
    "format", "modules", "declarations", "ordering", "host_program_assignments",
    "host_channels", "resource_folders",
  ]
  func same(a, b: Opt[CborValue]): bool =
    a.isSome and b.isSome and encodeCbor(a.get) == encodeCbor(b.get)

  let (b, o) = (toCbor(base), toCbor(overlay))
  for (k, v) in o.entries:
    if k.text in whole or same(b.lookup(k.text), Opt.some(v)):
      continue
    if k.text in taken:
      for (k2, v2) in v.entries:
        if k2.text notin taken.getOrDefault(k.text) and
            not same(b.lookup(k.text).get(cborMap()).lookup(k2.text), Opt.some(v2)):
          result.add("not taken: " & k.text & "." & k2.text & " " & toDiag(v2))
    else:
      result.add("not taken: " & k.text & " " & toDiag(v))

proc mergeDaemonConfigs*(
    baseDc, overlayDc: LcnDaemonConfig, spec: MergeConfigSpec
): Result[(LcnDaemonConfig, seq[byte], seq[string]), string] =
  ## Merges `overlayDc` into `baseDc`; the texts say what the result does not take
  ## from the overlay as it stands there [IMPL-DECISION G1391]. It takes
  ## modules, declarations, ordering, permissions.initial, orchestration.start/overrides,
  ## runtime.host_programs, host_program_assignments, host_channels, resource_folders,
  ## and policy.rules (filtering `--exclude-policy-subjects`, optional `--widen-issuer`,
  ## canonical set sorting, and full `checkDaemonConfig`/`prepareDaemon` validation).
  ## An instance id that both files have is refused: it would give one module the
  ## other's permissions and rules.
  var next = baseDc
  var notes: seq[string]

  if spec.startupDeadlineMs.isSome:
    let cur = next.runtime.startup_deadline_ms.get(0'u32)
    if cur < spec.startupDeadlineMs.get:
      next.runtime.startup_deadline_ms = spec.startupDeadlineMs

  if spec.moduleHost.isSome:
    next.runtime.module_host = spec.moduleHost

  # Merge runtime.host_programs (preserving base definitions, adding missing from overlay).
  var progs = next.runtime.host_programs.get(@[])
  var progNames = initHashSet[string]()
  for p in progs:
    progNames.incl(p.name)
  for p in overlayDc.runtime.host_programs.get(@[]):
    if p.name notin progNames:
      progs.add(p)
      progNames.incl(p.name)
    elif not progs.anyIt(sameCbor(it, p)):
      notes.add(
        "host program " & p.name & ": the base's is kept, the overlay's differs"
      )
  if spec.hostPrograms.len > 1:
    return err(
      "--host-program names one host program, the one that the overlay's modules run " &
        "in; `daemon config set-runtime --add-host-program` defines others"
    )
  for hpName in spec.hostPrograms:
    if hpName notin progNames:
      let hostPath =
        if next.runtime.module_host.isSome:
          next.runtime.module_host.get
        elif overlayDc.runtime.module_host.isSome:
          overlayDc.runtime.module_host.get
        else:
          return err(
            "--host-program " & hpName &
              " is not defined in base/overlay host_programs and no --module-host was given"
          )
      var defaultEnv = @DefaultHostProgramEnv
      defaultEnv.sort(system.cmp[string])
      progs.add(
        LcnAppHostProgram(name: hpName, path: hostPath, env: Opt.some(defaultEnv))
      )
      progNames.incl(hpName)
  if progs.len > 0:
    next.runtime.host_programs = Opt.some(progs)

  # Select overlay modules.
  var overlayByInst = initTable[string, LcnAppModule]()
  var overlayOrder: seq[string]
  for m in overlayDc.modules.get(@[]):
    overlayByInst[m.instance] = m
    overlayOrder.add(m.instance)

  var selectedInsts: seq[string]
  if spec.modules.len > 0:
    for inst in spec.modules:
      if inst notin overlayByInst:
        return err("overlay daemon-config has no module instance " & inst)
      if inst notin selectedInsts:
        selectedInsts.add(inst)
  else:
    selectedInsts = overlayOrder

  var selectedSet = initHashSet[string]()
  var selectedModNames = initHashSet[string]()
  for inst in selectedInsts:
    selectedSet.incl(inst)
    selectedModNames.incl(overlayByInst.getOrDefault(inst).module)

  # Merge modules.
  var mods = next.modules.get(@[])
  var allInsts = initHashSet[string]()
  for m in mods:
    allInsts.incl(m.instance)
  var shared: seq[string] # in both files, the overlay's not asked for
  for inst in overlayOrder:
    if inst notin allInsts:
      continue
    if inst in selectedSet:
      return err(
        "both files have a module instance " & inst & ": the base's would get the " &
          "permissions and rules of the overlay's. Rename or remove one, or name the " &
          "overlay's modules to take with --modules"
      )
    shared.add(inst)
  for inst in selectedInsts:
    mods.add(overlayByInst.getOrDefault(inst))
    allInsts.incl(inst)
  if selectedInsts.len < overlayOrder.len:
    var others: seq[string]
    for inst in overlayOrder:
      if inst notin selectedSet:
        others.add(inst)
    notes.add("modules not taken: " & others.join(", "))
  if mods.len > 0:
    next.modules = Opt.some(mods)

  # Merge declarations.
  var decls = next.declarations.get(@[])
  var declNames = initHashSet[string]()
  for d in decls:
    declNames.incl(d.module)
  for d in overlayDc.declarations.get(@[]):
    if d.module notin declNames and
        (spec.modules.len == 0 or d.module in selectedModNames):
      decls.add(d)
      declNames.incl(d.module)
    elif d.module in declNames and not decls.anyIt(sameCbor(it, d)):
      notes.add(
        "declaration " & d.module & ": the base's is kept, the overlay's differs"
      )
  if decls.len > 0:
    next.declarations = Opt.some(decls)

  # Merge orchestration.start & overrides.
  if overlayDc.orchestration.isSome or spec.autoStart:
    var orch = next.orchestration.get(LcnDcOrchestration())
    var starts = orch.start.get(@[])
    if overlayDc.orchestration.isSome:
      for id in overlayDc.orchestration.get.start.get(@[]):
        if id in selectedSet and id notin starts:
          starts.add(id)
    if spec.autoStart:
      for id in selectedInsts:
        if id notin starts:
          starts.add(id)
    if starts.len > 0:
      orch.start = Opt.some(starts)
    if overlayDc.orchestration.isSome and overlayDc.orchestration.get.overrides.isSome:
      var ovs = orch.overrides.get(@[])
      var seenOv = initHashSet[string]()
      for o in ovs:
        seenOv.incl(o.instance)
      for o in overlayDc.orchestration.get.overrides.get:
        if o.instance in selectedSet and o.instance notin seenOv:
          ovs.add(o)
          seenOv.incl(o.instance)
      if ovs.len > 0:
        orch.overrides = Opt.some(ovs)
    next.orchestration = Opt.some(orch)

  # Merge ordering (filtering to instances present in merged config / package_manager).
  let hasPm = next.package_manager.isSome
  var ord = next.ordering.get(@[])
  for o in overlayDc.ordering.get(@[]):
    let preOk = o.prerequisite in allInsts or (hasPm and o.prerequisite == PmInstance)
    let depOk = o.dependent in allInsts or (hasPm and o.dependent == PmInstance)
    if preOk and depOk:
      ord.add(o)
    else:
      notes.add(
        "ordering not taken: " & o.prerequisite & " before " & o.dependent &
          ", one of them is not in the result"
      )
  if ord.len > 0:
    next.ordering = Opt.some(?sortDedupTyped(ord))

  # Merge permissions.initial.
  var initPerms =
    if next.permissions.isSome:
      next.permissions.get.initial.get(@[])
    else:
      @[]
  if overlayDc.permissions.isSome:
    for e in overlayDc.permissions.get.initial.get(@[]):
      let keep =
        if spec.modules.len == 0:
          true
        elif e.instance.isSome:
          e.instance.get in selectedSet
        else:
          e.module in selectedModNames
      if keep:
        initPerms.add(e)
  if initPerms.len > 0:
    var ps = next.permissions.get(LcnDcPermissions())
    ps.initial = Opt.some(?sortDedupTyped(initPerms))
    next.permissions = Opt.some(ps)

  # Merge host_program_assignments.
  var assigns = next.host_program_assignments.get(@[])
  for a in overlayDc.host_program_assignments.get(@[]):
    let keep =
      if spec.modules.len == 0:
        true
      elif a.instance.isSome:
        a.instance.get in selectedSet
      else:
        a.module in selectedModNames
    if keep and a.program in progNames:
      assigns.add(a)
  if spec.hostPrograms.len > 0:
    let assignProg = spec.hostPrograms[0]
    for inst in selectedInsts:
      let m = overlayByInst.getOrDefault(inst)
      assigns.add(
        LcnAppHostProgramAssignment(
          instance: Opt.some(inst), module: m.module, program: assignProg
        )
      )
  if assigns.len > 0:
    next.host_program_assignments = Opt.some(?sortDedupTyped(assigns))

  # Merge host_channels.
  var chans = next.host_channels.get(@[])
  for ch in overlayDc.host_channels.get(@[]):
    let keep =
      if spec.modules.len == 0:
        true
      elif ch.instance.isSome:
        ch.instance.get in selectedSet
      else:
        ch.module in selectedModNames
    if keep:
      chans.add(ch)
  if chans.len > 0:
    next.host_channels = Opt.some(?sortDedupTyped(chans))

  # Merge resource_folders.
  var folders = next.resource_folders.get(@[])
  for rf in overlayDc.resource_folders.get(@[]):
    let keep =
      if spec.modules.len == 0:
        true
      elif rf.instance.isSome:
        rf.instance.get in selectedSet
      else:
        rf.module in selectedModNames
    if keep:
      folders.add(rf)
  if folders.len > 0:
    next.resource_folders = Opt.some(?sortDedupTyped(folders))

  # Merge policy.rules.
  let baseHasRules = next.policy.kind == LcnDcPolicyKind.Capability_authority
  let overlayHasRules = overlayDc.policy.kind == LcnDcPolicyKind.Capability_authority
  if overlayHasRules and not baseHasRules:
    let rules = overlayDc.policy.arm_Capability_authority.rules
    for r in rules:
      if r.kind == LcnApRuleKind.lcn_Ap_deny:
        return err(
          "the base allows everything (allow-all) and has no place for the overlay's " &
            "deny rule: " & toDiag(toCbor(r))
        )
    if rules.len > 0:
      notes.add(
        "the base allows everything (allow-all): the overlay's " & $rules.len &
          " policy rule(s) are not taken"
      )
  if baseHasRules and not overlayHasRules:
    notes.add(
      "the overlay allows everything (allow-all); the result keeps the base's rules, " &
        "so its modules have what these rules give them"
    )
  if spec.widenIssuer.isSome and not (baseHasRules and overlayHasRules):
    return err("--widen-issuer needs policy rules in both files")
  if baseHasRules and overlayHasRules:
    var excludeSet = initHashSet[string]()
    for s in spec.excludePolicySubjects:
      excludeSet.incl(s)
    var ruleVals: seq[CborValue]
    for r in next.policy.arm_Capability_authority.rules:
      ruleVals.add(canonicalPolicyCbor(toCbor(r)))
    for r in overlayDc.policy.arm_Capability_authority.rules:
      var rv = canonicalPolicyCbor(toCbor(r))
      let subject = rv.lookup("subject").get(cborMap())
      let instances = subject.lookup("instances")
      if instances.isSome:
        var kept, dropped: seq[CborValue]
        for x in instances.get.items:
          if x.text in excludeSet:
            dropped.add(x)
          else:
            kept.add(x)
        if kept.len == 0:
          notes.add("rule not taken, its subject is excluded: " & toDiag(rv))
          continue
        if dropped.len > 0:
          # The rule still holds for the others: a deny above all.
          var own, entries: seq[CborEntry]
          for (k, v) in subject.entries:
            own.add(
              (
                k,
                if k.text == "instances":
                  cborArray(kept)
                else:
                  v,
              )
            )
          for (k, v) in rv.entries:
            entries.add(
              (
                k,
                if k.text == "subject":
                  cborMap(own)
                else:
                  v,
              )
            )
          rv = canonicalPolicyCbor(cborMap(entries))
          notes.add("rule taken without the excluded subjects: " & toDiag(rv))
        for x in kept:
          if x.text in shared:
            return err(
              "an overlay rule for " & x.text & " would hold for the base's module of " &
                "that id: leave it out with --exclude-policy-subjects " & x.text
            )
      if spec.modules.len > 0:
        var others = instances.isNone
        if instances.isSome:
          for x in instances.get.items:
            others = others or (x.text notin selectedSet and x.text notin excludeSet)
        if others:
          notes.add("rule taken, for more than the modules named: " & toDiag(rv))
      ruleVals.add(rv)

    # Optional `--widen-issuer INSTANCE` (e.g. `lcn_call`): widen that instance's
    # `issue` rule with client_scopes for all merged modules' primary & `extends`
    # contracts, plus any overlay `allow` scopes for that issuer on those contracts.
    if spec.widenIssuer.isSome and spec.widenIssuer.get.len > 0:
      let issuer = spec.widenIssuer.get
      var extraScopes: seq[CborValue]
      var mergedRoots = initHashSet[seq[byte]]()
      for inst in selectedInsts:
        let m = overlayByInst.getOrDefault(inst)
        if m.primary_contract.isSome:
          let r = m.primary_contract.get.schema_root
          mergedRoots.incl(r)
          extraScopes.add(clientScopesCbor(r, inst))
        for ext in m.extends.get(@[]):
          let r = ext.schema_root
          mergedRoots.incl(r)
          extraScopes.add(clientScopesCbor(r, inst))
      # Also pull any narrowed allow scopes for `issuer` from overlay matching mergedRoots
      for r in overlayDc.policy.arm_Capability_authority.rules:
        let rv = canonicalPolicyCbor(toCbor(r))
        if rv.lookup("kind").get(cbor("")).kind == ckText and
            rv.lookup("kind").get(cbor("")).text == "allow":
          let subjInsts = rv.lookup("subject").get(cborMap()).lookup("instances")
          if subjInsts.isSome and subjInsts.get.kind == ckArray and
              subjInsts.get.items.len == 1 and subjInsts.get.items[0].kind == ckText and
              subjInsts.get.items[0].text == issuer:
            for sc in rv.lookup("scopes").get(cborArray(@[])).items:
              if sc.kind == ckMap and sc.lookup("kind").get(cbor("")).kind == ckText and
                  sc.lookup("kind").get(cbor("")).text == "provider-access":
                let cMap = sc.lookup("contract")
                if cMap.isSome and cMap.get.kind == ckMap:
                  let sr = cMap.get.lookup("schema_root")
                  if sr.isSome and sr.get.kind == ckBytes and sr.get.bytes in mergedRoots:
                    extraScopes.add(sc)
      # The operator's own rule grows by the scopes alone: who may get the grant
      # and for how long stay as they are.
      var at: seq[int]
      let who = encodeCbor(cborMap((cbor("instances"), cborArray([cbor(issuer)]))))
      for i, rv in ruleVals:
        if rv.lookup("kind").get(cbor("")).text == "issue" and
            encodeCbor(rv.lookup("subject").get(cborMap())) == who:
          at.add(i)
      if at.len != 1:
        return err(
          "--widen-issuer " & issuer & " widens the one issue rule for " & issuer &
            ", and there are " & $at.len & ". Write it first: logosctl policy add-rule " &
            "--kind issue --subject-instance " & issuer & " …"
        )
      if ruleVals[at[0]].standsAlone:
        return err(
          "--widen-issuer " & issuer & ": its issue rule holds a start or a " &
            "permission, and such a rule is not widened"
        )
      if extraScopes.len > 0:
        var entries: seq[CborEntry]
        for (k, v) in ruleVals[at[0]].entries:
          if k.text == "scopes":
            entries.add((k, cborArray(sortDedupCbor(v.items & extraScopes))))
          else:
            entries.add((k, v))
        ruleVals[at[0]] = canonicalPolicyCbor(cborMap(entries))
        notes.add("issue rule widened: " & toDiag(ruleVals[at[0]]))

    var mergedRules: seq[LcnApRule]
    for rv in sortDedupCbor(ruleVals):
      let r = LcnApRule.fromCbor(rv).valueOr:
        return err("merged policy rule invalid: " & error)
      mergedRules.add(r)
    next.policy.arm_Capability_authority.rules = mergedRules

  notes.add(leftOut(baseDc, overlayDc))
  let bytes = ?next.encode
  discard ?validateDaemonConfigStandalone(bytes)
  ok((next, bytes, notes))

# Structural Diff -------------------------------------------------------------

proc diffCborRec(path: string, a, b: CborValue, outEntries: var seq[ConfigDiffEntry]) =
  let ea = encodeCbor(a)
  let eb = encodeCbor(b)
  if ea == eb:
    return
  if a.kind == ckMap and b.kind == ckMap:
    var aMap = initTable[string, CborValue]()
    var bMap = initTable[string, CborValue]()
    var allKeys: seq[string]
    var seen = initHashSet[string]()
    for (k, v) in a.entries:
      let ks =
        if k.kind == ckText:
          k.text
        else:
          toDiag(k)
      aMap[ks] = v
      if not seen.containsOrIncl(ks):
        allKeys.add(ks)
    for (k, v) in b.entries:
      let ks =
        if k.kind == ckText:
          k.text
        else:
          toDiag(k)
      bMap[ks] = v
      if not seen.containsOrIncl(ks):
        allKeys.add(ks)
    allKeys.sort(system.cmp[string])
    for k in allKeys:
      let childPath =
        if path.len == 0:
          k
        else:
          path & "." & k
      let inA = k in aMap
      let inB = k in bMap
      if inA and not inB:
        outEntries.add(
          ConfigDiffEntry(
            path: childPath, kind: "removed", before: Opt.some(aMap.getOrDefault(k))
          )
        )
      elif inB and not inA:
        outEntries.add(
          ConfigDiffEntry(
            path: childPath, kind: "added", after: Opt.some(bMap.getOrDefault(k))
          )
        )
      else:
        diffCborRec(childPath, aMap.getOrDefault(k), bMap.getOrDefault(k), outEntries)
  elif a.kind == ckArray and b.kind == ckArray:
    # For arrays of maps carrying a natural key (`instance`, `name`, `module`),
    # diff by key so module/group additions are crisp and readable.
    proc keyField(arr: seq[CborValue]): string =
      if arr.len == 0:
        return ""
      for cand in ["instance", "name", "module"]:
        var okKey = true
        var keys = initHashSet[string]()
        for el in arr:
          if el.kind != ckMap:
            okKey = false
            break
          let fv = el.lookup(cand)
          if fv.isNone or fv.get.kind != ckText or keys.containsOrIncl(fv.get.text):
            okKey = false
            break
        if okKey:
          return cand
      ""

    let kf =
      if a.items.len > 0:
        keyField(a.items)
      else:
        keyField(b.items)
    if kf.len > 0 and (b.items.len == 0 or keyField(b.items) == kf):
      var aBy = initTable[string, CborValue]()
      var bBy = initTable[string, CborValue]()
      var keys: seq[string]
      var seen = initHashSet[string]()
      for el in a.items:
        let k = el.lookup(kf).get.text
        aBy[k] = el
        if not seen.containsOrIncl(k):
          keys.add(k)
      for el in b.items:
        let k = el.lookup(kf).get.text
        bBy[k] = el
        if not seen.containsOrIncl(k):
          keys.add(k)
      keys.sort(system.cmp[string])
      for k in keys:
        let childPath = path & "[" & k & "]"
        if k in aBy and k notin bBy:
          outEntries.add(
            ConfigDiffEntry(
              path: childPath, kind: "removed", before: Opt.some(aBy.getOrDefault(k))
            )
          )
        elif k in bBy and k notin aBy:
          outEntries.add(
            ConfigDiffEntry(
              path: childPath, kind: "added", after: Opt.some(bBy.getOrDefault(k))
            )
          )
        else:
          diffCborRec(childPath, aBy.getOrDefault(k), bBy.getOrDefault(k), outEntries)
    else:
      var aSet, bSet = initHashSet[seq[byte]]()
      for el in a.items:
        aSet.incl(encodeCbor(el))
      for el in b.items:
        bSet.incl(encodeCbor(el))
      var matchedAny = false
      for el in a.items:
        if encodeCbor(el) notin bSet:
          outEntries.add(
            ConfigDiffEntry(path: path, kind: "removed", before: Opt.some(el))
          )
          matchedAny = true
      for el in b.items:
        if encodeCbor(el) notin aSet:
          outEntries.add(
            ConfigDiffEntry(path: path, kind: "added", after: Opt.some(el))
          )
          matchedAny = true
      if not matchedAny:
        outEntries.add(
          ConfigDiffEntry(
            path: path, kind: "changed", before: Opt.some(a), after: Opt.some(b)
          )
        )
  else:
    outEntries.add(
      ConfigDiffEntry(
        path: path, kind: "changed", before: Opt.some(a), after: Opt.some(b)
      )
    )

proc diffDaemonConfigs*(aBytes, bBytes: openArray[byte]): Result[ConfigDiff, string] =
  let va = decodeCbor(aBytes).valueOr:
    return err("first config is not valid CBOR: " & error.msg)
  let vb = decodeCbor(bBytes).valueOr:
    return err("second config is not valid CBOR: " & error.msg)
  var entries: seq[ConfigDiffEntry]
  diffCborRec("", va, vb, entries)
  ok(ConfigDiff(equal: entries.len == 0, entries: entries))

# Area 3: Offline Policy File Operations --------------------------------------

proc detectPolicyFileKind(v: CborValue, path: string): Result[PolicyFileKind, string] =
  if v.kind != ckMap:
    return err(path & " is not a CBOR map")
  let fmt = v.lookup("format")
  if fmt.isNone or fmt.get.kind != ckText:
    return err(path & " has no format field")
  if fmt.get.text == AuthorityPolicyFormat:
    return ok(pfkStandalone)
  if fmt.get.text == DaemonConfigFormat:
    return ok(pfkDaemonConfig)
  err(
    path & ": unsupported format " & fmt.get.text & " (expected " & AuthorityPolicyFormat &
      " or " & DaemonConfigFormat & ")"
  )

proc checkedPolicy(pol: LcnAuthorityPolicy): Result[seq[byte], string] =
  ## The policy's bytes, held to `loadPolicy`'s rules. It wants a rule; a file
  ## without one is checked with one in its place.
  if pol.rules.len > 0:
    let bytes = ?pol.encode
    ?validateStandalonePolicy(bytes)
    return ok(bytes)
  var full = pol
  full.rules = @[
    ?LcnApRule.fromCbor(
      cborMap(
        (cbor("kind"), cbor("inspect")),
        (cbor("subject"), cborMap((cbor("instances"), cborArray([cbor("logosctl")])))),
        (cbor("policy_changes"), cbor(true)),
      )
    )
  ]
  ?validateStandalonePolicy(?full.encode)
  pol.encode

proc policyFileInit*(
    path: string,
    source = DefaultPolicySource,
    decisionValidityMs = Opt.none(uint64),
    remoteUseTtlMs = Opt.none(uint64),
): Result[PolicyFileInfo, string] =
  ## A new policy file without rules; an existing file is refused [G1390].
  let pol = LcnAuthorityPolicy(
    source: source,
    decision_validity_ms: decisionValidityMs,
    remote_use_decision_ttl_ms: remoteUseTtlMs,
    rules: @[],
  )
  ?writeNewFile(path, ?checkedPolicy(pol))
  ok(
    PolicyFileInfo(
      fileKind: pfkStandalone,
      source: source,
      decisionValidityMs: decisionValidityMs,
      remoteUseDecisionTtlMs: remoteUseTtlMs,
      rulesCbor: encodeCbor(cborArray(@[])),
      ruleCount: 0,
    )
  )

proc policyFileShow*(path: string): Result[PolicyFileInfo, string] =
  let raw = ?readCborOrDiagFile(path)
  let v = decodeCbor(raw).valueOr:
    return err(path & ": " & error.msg)
  let fk = ?detectPolicyFileKind(v, path)
  case fk
  of pfkStandalone:
    let pol = LcnAuthorityPolicy.fromCbor(v).valueOr:
      return err(path & " is not a valid authority-policy.v1: " & error)
    var items: seq[CborValue]
    for r in pol.rules:
      items.add(toCbor(r))
    ok(
      PolicyFileInfo(
        fileKind: pfkStandalone,
        source: pol.source,
        decisionValidityMs: pol.decision_validity_ms,
        remoteUseDecisionTtlMs: pol.remote_use_decision_ttl_ms,
        rulesCbor: encodeCbor(cborArray(items)),
        ruleCount: pol.rules.len,
      )
    )
  of pfkDaemonConfig:
    let dc = ?decodeDaemonConfig(raw)
    if dc.policy.kind != LcnDcPolicyKind.Capability_authority:
      return ok(
        PolicyFileInfo(
          fileKind: pfkDaemonConfig,
          source: "allow-all",
          rulesCbor: encodeCbor(cborArray(@[])),
          ruleCount: 0,
        )
      )
    let p = dc.policy.arm_Capability_authority
    var items: seq[CborValue]
    for r in p.rules:
      items.add(toCbor(r))
    ok(
      PolicyFileInfo(
        fileKind: pfkDaemonConfig,
        source: p.source,
        decisionValidityMs: p.decision_validity_ms,
        remoteUseDecisionTtlMs: p.remote_use_decision_ttl_ms,
        rulesCbor: encodeCbor(cborArray(items)),
        ruleCount: p.rules.len,
      )
    )

type RuleEdit = proc(rules: seq[CborValue]): Result[MergedRules, string]

proc editRules(path: string, edit: RuleEdit): Result[PolicyFileInfo, string] =
  ## The rules of a policy file or a daemon-config, changed by `edit`, checked,
  ## then written.
  if path.endsWith(".diag"):
    return err(
      path & " would be overwritten with CBOR, which a .diag file cannot hold: edit " &
        "a .cbor file"
    )
  let raw = ?readCborOrDiagFile(path)
  let v = decodeCbor(raw).valueOr:
    return err(path & ": " & error.msg)
  let kind = ?detectPolicyFileKind(v, path)
  var pol: LcnAuthorityPolicy
  var dc: LcnDaemonConfig
  var before: seq[LcnApRule]
  case kind
  of pfkStandalone:
    pol = LcnAuthorityPolicy.fromCbor(v).valueOr:
      return err(path & " is not a valid authority-policy.v1: " & error)
    before = pol.rules
  of pfkDaemonConfig:
    dc = ?decodeDaemonConfig(raw)
    if dc.policy.kind != LcnDcPolicyKind.Capability_authority:
      return err(path & " uses policy kind allow-all, not capability-authority")
    before = dc.policy.arm_Capability_authority.rules
  var current: seq[CborValue]
  for r in before:
    current.add(canonicalPolicyCbor(toCbor(r)))
  let edited = ?edit(current)
  var rules: seq[LcnApRule]
  for rv in edited.rules:
    rules.add(
      LcnApRule.fromCbor(rv).valueOr do:
        return err("policy rule decode failed: " & error)
    )
  var info = PolicyFileInfo(
    fileKind: kind,
    rulesCbor: encodeCbor(cborArray(edited.rules)),
    ruleCount: rules.len,
    joined: edited.joined,
  )
  case kind
  of pfkStandalone:
    pol.rules = rules
    ?writeAtomicFile(path, ?checkedPolicy(pol))
    info.source = pol.source
    info.decisionValidityMs = pol.decision_validity_ms
    info.remoteUseDecisionTtlMs = pol.remote_use_decision_ttl_ms
  of pfkDaemonConfig:
    let was = dc
    dc.policy.arm_Capability_authority.rules = rules
    info.notes = newInterfaceNotes(was, dc)
    let bytes = ?dc.encode
    discard ?validateDaemonConfigStandalone(bytes)
    ?writeAtomicFile(path, bytes)
    let p = dc.policy.arm_Capability_authority
    info.source = p.source
    info.decisionValidityMs = p.decision_validity_ms
    info.remoteUseDecisionTtlMs = p.remote_use_decision_ttl_ms
  ok(info)

proc policyFileAddRule*(
    path: string, ruleBytes: openArray[byte], mergeIntoExisting = false
): Result[PolicyFileInfo, string] =
  let newRuleVal = decodeCbor(ruleBytes).valueOr:
    return err("rule is not valid CBOR: " & error.msg)
  let rule = canonicalPolicyCbor(newRuleVal)
  discard LcnApRule.fromCbor(rule).valueOr:
    return err("invalid policy rule: " & error)
  editRules(
    path,
    proc(rules: seq[CborValue]): Result[MergedRules, string] =
      if mergeIntoExisting:
        ok(mergeRuleIntoExisting(rules, rule))
      else:
        ok(MergedRules(rules: sortDedupCbor(rules & @[rule]))),
  )

proc policyFileRemoveRule*(
    path: string, idx: Opt[uint32], ruleBytes: Opt[seq[byte]]
): Result[PolicyFileInfo, string] =
  editRules(
    path,
    proc(rules: seq[CborValue]): Result[MergedRules, string] =
      var kept = rules
      if idx.isSome:
        let i = int(idx.get)
        if i < 0 or i >= kept.len:
          return err("rule index " & $i & " out of range (0..<" & $kept.len & ")")
        kept.delete(i)
      elif ruleBytes.isSome:
        let target = decodeCbor(ruleBytes.get).valueOr:
          return err("rule does not decode: " & error.msg)
        let i = kept.find(canonicalPolicyCbor(target))
        if i < 0:
          return err("matching policy rule not found")
        kept.delete(i)
      else:
        return err("policy remove-rule requires --index N or a rule specification")
      ok(MergedRules(rules: sortDedupCbor(kept))),
  )

# Area 4: Permissions Constraint Builder (reuses encodeInlinePermission) ------

proc encodePermissionConstraint*(
    permName: string,
    paths: openArray[string] = @[],
    protocols: openArray[string] = @[],
    tcpPorts: openArray[string] = @[],
    features: openArray[string] = @[],
    scope = Opt.none(string),
    maxProcesses = Opt.none(uint64),
    maxMemory = Opt.none(uint64),
    maxOpenFiles = Opt.none(uint64),
    maxFileSize = Opt.none(uint64),
    maxCpuSeconds = Opt.none(uint64),
    rawSpec = Opt.none(string),
): Result[LogosNSRuntimeControlPermissionSetting, string] =
  ## Encodes and validates any v1/v2/v3 permission constraint directly against
  ## `logos_core/permissions` (`profileV3`), delegating to `encodeInlinePermission`.
  ## [G1383] A limit the permission does not have is refused.
  let fullName = fullPermissionName(permName)
  if fullName notin OwnPermissions:
    return err(
      "unknown permission " & permName &
        " (expected host-ambient, fs-read, fs-write, net-listen, net-outbound, process-spawn, resources, or display)"
    )
  var given: seq[string]
  if paths.len > 0:
    given.add("paths")
  if protocols.len > 0:
    given.add("protocols")
  if tcpPorts.len > 0:
    given.add("tcp-ports")
  if features.len > 0:
    given.add("features")
  if scope.isSome:
    given.add("scope")
  for (name, limit) in [
    ("max-processes", maxProcesses),
    ("max-memory", maxMemory),
    ("max-open-files", maxOpenFiles),
    ("max-file-size", maxFileSize),
    ("max-cpu-seconds", maxCpuSeconds),
  ]:
    if limit.isSome:
      given.add(name)
  if rawSpec.isSome:
    if given.len > 0:
      return err("--spec says the whole; it excludes --" & given[0])
    return encodeInlinePermission(fullName, rawSpec.get)
  let own =
    case fullName
    of FsRead, FsWrite:
      @["paths"]
    of NetListen, NetOutbound:
      @["protocols", "scope", "tcp-ports"]
    of ProcessSpawn:
      @["max-processes"]
    of Resources:
      @["max-memory", "max-open-files", "max-file-size", "max-cpu-seconds"]
    of Display:
      @["features"]
    else:
      @[]
  for name in given:
    if name notin own:
      return err(
        fullName & " has no limit --" & name &
          (if own.len > 0: "; it has --" & own.join(", --") else: "")
      )
  case fullName
  of HostAmbient:
    encodeInlinePermission(fullName, "")
  of FsRead, FsWrite:
    if paths.len == 0:
      return err(fullName & " requires --paths PATH[,PATH...]")
    encodeInlinePermission(fullName, paths.join(","))
  of NetListen, NetOutbound:
    var parts: seq[string]
    if protocols.len > 0:
      parts.add("protocols=" & protocols.join("+"))
    if scope.isSome:
      parts.add("scope=" & scope.get)
    if tcpPorts.len > 0:
      parts.add("tcp_ports=" & tcpPorts.join("+"))
    encodeInlinePermission(fullName, parts.join(";"))
  of ProcessSpawn:
    if maxProcesses.isSome:
      encodeInlinePermission(fullName, "max_processes=" & $maxProcesses.get)
    else:
      encodeInlinePermission(fullName, "")
  of Resources:
    var parts: seq[string]
    if maxMemory.isSome:
      parts.add("max_memory_bytes=" & $maxMemory.get)
    if maxOpenFiles.isSome:
      parts.add("max_open_files=" & $maxOpenFiles.get)
    if maxFileSize.isSome:
      parts.add("max_file_size_bytes=" & $maxFileSize.get)
    if maxCpuSeconds.isSome:
      parts.add("max_cpu_seconds=" & $maxCpuSeconds.get)
    encodeInlinePermission(fullName, parts.join(";"))
  of Display:
    if features.len > 0:
      encodeInlinePermission(fullName, "features=" & features.join("+"))
    else:
      encodeInlinePermission(fullName, "")
  else:
    err("no limits are known for " & fullName) # `OwnPermissions` has no other

# Area 5: Standalone Trust & Remote Trust Builders ----------------------------

proc buildRemoteTrustRecord*(
    runtime, profile: string,
    revision: uint64,
    anchorSpec = Opt.none(string),
    spkiSpecs: openArray[string] = @[],
    revoked = false,
): Result[BuiltTrustRecord, string] =
  ## Builds and validates a standalone `logos.runtime_trust` record (`active` with
  ## 1 or 2 SPKIs for key-rotation overlap, or `revoked`), supporting both
  ## `logos.remote.tls-tcp` and `logos.remote.open.tls-tcp`.
  if not isRuntimeIdV4(runtime):
    return err(
      "--runtime " & runtime.escape &
        " must be a lowercase canonical UUID version 4 (RUNTIME §9.3.7)"
    )
  if revision == 0'u64:
    return err("--revision must be >= 1")
  if revoked:
    if anchorSpec.isSome or spkiSpecs.len > 0:
      return err("--revoked cannot be combined with --anchor or --spki")
    let rec = ?revokedRecord(runtime, profile, revision)
    let bytes = ?rec.encode
    return ok(BuiltTrustRecord(record: rec, bytes: bytes))

  if anchorSpec.isNone:
    return err("active trust record requires --anchor HEX|@CERT")
  if spkiSpecs.len notin 1 .. 2:
    return err("active trust record requires 1 or 2 --spki @CERT|HEX entries")

  var anchorBytes: seq[byte]
  if anchorSpec.get.startsWith("@"):
    let certDer = ?readBytesFile(anchorSpec.get[1 .. ^1], MaxRemoteTrustBytes)
    anchorBytes = anchorIdOf(certDer)
  else:
    anchorBytes = hex.fromHex(anchorSpec.get).valueOr:
      return err("--anchor hex: " & error)
  if anchorBytes.len notin 1 .. 128:
    return err("--anchor must be 1..128 bytes")

  var spkis: seq[seq[byte]]
  for sp in spkiSpecs:
    if sp.startsWith("@"):
      let certDer = ?readBytesFile(sp[1 .. ^1], MaxRemoteTrustBytes)
      let spki = certificateSpki(certDer).valueOr:
        return err("--spki " & sp & ": " & error)
      spkis.add(spki)
    else:
      let b = hex.fromHex(sp).valueOr:
        return err("--spki hex: " & error)
      if b.len == 0:
        return err("--spki cannot be empty")
      spkis.add(b)
  if spkis.len == 2 and spkis[0] == spkis[1]:
    return err("duplicate --spki keys in trust record")

  let rec = ?activeRecord(runtime, profile, revision, anchorBytes, spkis)
  ?checkRemoteTrust(LcnRemoteTrust(revision: 1, enrollments: @[rec]))
  let bytes = ?rec.encode
  ok(BuiltTrustRecord(record: rec, bytes: bytes))

proc buildPackageTrustCandidate*(
    baseFile: LcnPackageTrust,
    nextFile: LcnPackageTrust,
    explicitRevision = Opt.none(uint64),
    evidenceKeys: openArray[seq[byte]] = @[],
): Result[(TrustFileState, seq[byte]), string] =
  var f = nextFile
  if explicitRevision.isSome:
    f.revision = explicitRevision.get
  elif f != baseFile:
    if baseFile.revision == high(uint64):
      return err("the trust file's revision cannot grow")
    f.revision = baseFile.revision + 1
  discard ?validateTrust(f, evidenceKeys)
  let bytes = ?f.encode
  ok((TrustFileState(file: f, digest: @(blake3(bytes)), present: true), bytes))

proc buildRemoteTrustCandidate*(
    baseFile: LcnRemoteTrust,
    nextFile: LcnRemoteTrust,
    explicitRevision = Opt.none(uint64),
): Result[(RemoteStart, seq[byte]), string] =
  var f = nextFile
  if explicitRevision.isSome:
    f.revision = explicitRevision.get
  else:
    let curEnc = ?baseFile.encode
    let nextEnc = ?f.encode
    if nextEnc != curEnc:
      if baseFile.revision == high(uint64):
        return err("the remote trust input's revision cannot grow")
      f.revision = baseFile.revision + 1
  let st = ?validateRemoteTrust(f, Opt.none(LcnRemoteTrustMark))
  let bytes = ?f.encode
  ok((st, bytes))

{.pop.}
