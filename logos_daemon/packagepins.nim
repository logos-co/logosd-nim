## Durable runtime package pins & Option 2 auto-grants (Tier 5 step 5-8;
## RUNTIME l.3483-3490; BCP l.387; CA l.688). docs/DAEMON.md.
##
## - `state/package-pins.cbor` (mode 0600, `package_pins.cddl`): exact package
##   pins recorded before `create_module` (`logosctl module create --package`).
##   Enforces all safety rules online and on startup replay.
## - `state/package-auto-grants.cbor` (mode 0600): durable index mapping each
##   package-backed instance created via `logosctl` to the protected grants
##   issued for it under `capability-authority` (source
##   `"logosd.runtime-package-grants"`), so a repeated `create_module` issues
##   them once. Nothing revokes them: they stay when the instance retires
##   (RUNTIME l.3453; DECISIONS G728), until `logosctl grant revoke`.
## - `PinManager`: shared-heap state (refc-safe) of the two files.

{.push raises: [], gcsafe.}

import std/[algorithm, locks, sequtils, sets, strutils, tables, times]
import results
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/[names, outcome]
from logos_sdk_common/pins import CommitmentModelId, HashProfileId, HashSuiteId
import logos_core/durable
import logos_core/authority/scopes
import logos_core/runtime/[host, records]
from logos_core/permissions import HostAmbient, HostAmbientConstraints
import logos_sdk_common/contracts/rc_types
import ./[config, hostgroups, logging, moduleinstall, package_pins_types, session]
import ./ui_views/uiresource
from logos_core/pm/installed import InstalledRecord

export results, package_pins_types, PaActionKind

const
  PackagePinsFormat* = "logos-core-nim.package-pins.v1"
  AutoGrantsFormat* = "logos-core-nim.package-auto-grants.v1"
  AutoGrantSource* = "logosd.runtime-package-grants"
  MaxPackagePinsBytes* = 4 * 1024 * 1024
  MaxAutoGrantsBytes* = 4 * 1024 * 1024

type
  PinValidationContext* = object
    allowRuntimePins*: bool
    configuredModules*: HashSet[string]
    policyModules*: Table[string, string] ## `nameAloneModules`

  ProviderGrantRecord* = object
    ## [IMPL; SPEC CA §8.1 l.688; GPA-C4] Cross-package protected grant record
    ## persisted in `state/package-auto-grants.cbor` for idempotent replay and
    ## dual-side (consumer or provider) uninstall cleanup.
    consumer*: string
    consumerPackage*: string
    provider*: string
    providerPackage*: string
    scopeHash*: seq[byte]
    grantId*: string

  AutoGrantsDoc* = object
    entries*: Table[string, seq[string]]
    packages*: Table[string, string]
    providerGrants*: seq[ProviderGrantRecord]

  SharedBuf = object
    data: ptr UncheckedArray[byte]
    len: int

  PinManagerObj = object
    lock: Lock
    issueLock: Lock
      ## One automatic issuance at a time; taken before `lock`, never under it
    rt: ptr LogosRuntimeHandle
    sessionDir: cstring
    runtimeId: cstring
    ctxCbor: SharedBuf
    authorityEnabled: bool
    cliComposed: bool
    replayed: bool
    pairsLock: Lock
      ## [G975] One pairing, start sweep or pair removal at a time; taken
      ## before `issueLock` and `lock`, never under them
    statusLock: Lock ## `status` alone; never held across a call
    viewsOn: bool ## daemon-config `ui_views` and a composed Package Manager
    uiViews: bool ## daemon-config `ui_views`, with or without a Package Manager
    pmStateDir: cstring ## the Package Manager's state directory (G977)
    viewIdleMs: int
    inProcess: SharedBuf ## `ui_views.in_process`, a CBOR array of names
    inProcessPkgs: SharedBuf
      ## [G1050] `ui_views.in_process_packages`, checked: a CBOR array of
      ## [package, signer]
    builtins: SharedBuf
      ## [G984] `ui_views.builtin_apps`, checked: a CBOR array of
      ## [app, backend, module, root, pair, view]
    status: SharedBuf
      ## [G975] this run's view of each pair: a CBOR map, pair -> [usable,
      ## reason]; usable once its view's input is set this run

  PinManager* = ptr PinManagerObj

# Shared memory helpers (refc-safe) -------------------------------------------

proc allocText(s: string): cstring =
  let p = cast[ptr UncheckedArray[char]](allocShared0(s.len + 1))
  if s.len > 0:
    copyMem(p, unsafeAddr s[0], s.len)
  cast[cstring](p)

proc freeText(p: var cstring) =
  if p != nil:
    deallocShared(p)
    p = nil

proc allocBuf(b: openArray[byte]): SharedBuf =
  if b.len > 0:
    result.data = cast[ptr UncheckedArray[byte]](allocShared(b.len))
    copyMem(result.data, unsafeAddr b[0], b.len)
    result.len = b.len

proc bytesOf(b: SharedBuf): seq[byte] =
  result = newSeq[byte](b.len)
  if b.len > 0:
    copyMem(addr result[0], b.data, b.len)

proc freeBuf(b: var SharedBuf) =
  if b.data != nil:
    deallocShared(b.data)
  b = SharedBuf()

proc nowMs(): uint64 =
  let t = getTime()
  uint64(toUnix(t) * 1000 + t.nanosecond div 1_000_000)

# Validation context ----------------------------------------------------------

func pinContext*(dc: LcnDaemonConfig): PinValidationContext =
  PinValidationContext(
    allowRuntimePins:
      dc.package_manager.isSome and dc.package_manager.get.allow_runtime_pins.get(false),
    configuredModules: configuredModuleNames(dc),
    policyModules: nameAloneModules(dc),
  )

proc encodeContext(ctx: PinValidationContext): seq[byte] =
  var conf = ctx.configuredModules.toSeq
  conf.sort()
  var pol = ctx.policyModules.keys.toSeq
  pol.sort()
  var cItems, pItems: seq[CborValue]
  for x in conf:
    cItems.add(cbor(x))
  for x in pol:
    pItems.add(cborArray(@[cbor(x), cbor(ctx.policyModules.getOrDefault(x))]))
  encodeCbor(
    cborMap(
      (cbor("allow"), cbor(ctx.allowRuntimePins)),
      (cbor("configured"), CborValue(kind: ckArray, items: cItems)),
      (cbor("policy"), CborValue(kind: ckArray, items: pItems)),
    )
  )

proc decodeContext(bytes: openArray[byte]): Result[PinValidationContext, string] =
  let v = decodeCbor(bytes).valueOr:
    return err("invalid pin context: " & $error)
  let a = v.lookup("allow")
  let c = v.lookup("configured")
  let p = v.lookup("policy")
  if a.isNone or not a.get.isBool or c.isNone or c.get.kind != ckArray or p.isNone or
      p.get.kind != ckArray:
    return err("malformed pin context")
  var ctx = PinValidationContext(allowRuntimePins: a.get.asBool)
  for item in c.get.items:
    if item.kind == ckText:
      ctx.configuredModules.incl(item.text)
  for item in p.get.items:
    if item.kind != ckArray or item.items.len != 2 or item.items[0].kind != ckText or
        item.items[1].kind != ckText:
      return err("malformed pin context")
    ctx.policyModules[item.items[0].text] = item.items[1].text
  ok(ctx)

func nameAloneText(module, place: string): string =
  ## Why `module` is refused, and what makes it possible.
  "module " & module & " is named without a signer in " & place &
    ": the rule would hold for whatever package takes the name. The package can be " &
    "installed when that rule is gone or names its signer too, or as a module that " &
    "daemon-config names"

proc checkPinSafety*(
    ctx: PinValidationContext, module, package, version: string
): Result[void, string] =
  ## Enforces safety rules 1..3 and exact package pin format (without checking
  ## existing pins). Used both online and on startup replay.
  if not ctx.allowRuntimePins:
    return err(
      "runtime package pins are disabled; set package_manager.allow_runtime_pins " &
        "to true offline in daemon-config"
    )
  if module.isReservedModule or module.startsWith(SystemPrefix):
    return err("module " & module & " uses a reserved module name or prefix")
  checkModuleName(module, system = false).isOkOr:
    return err("invalid module name " & module & ": " & error)
  if module in ctx.configuredModules:
    return err(
      "module " & module &
        " is already configured in daemon-config (modules, declarations or remote.facades)"
    )
  if module in ctx.policyModules:
    return err(nameAloneText(module, ctx.policyModules.getOrDefault(module)))
  checkPackagePin(PackagePin(package: package, version: version)).isOkOr:
    return err(error)
  ok()

proc checkPinAllowed*(
    ctx: PinValidationContext,
    existing: openArray[LcnPackagePinEntry],
    module, package, version: string,
): Result[void, string] =
  ## Enforces ALL safety rules (1..4) for recording a new or updated pin.
  ?checkPinSafety(ctx, module, package, version)
  for e in existing:
    if e.module == module and e.package != package:
      return err(
        "module " & module & " is already pinned to package " & e.package &
          "; cannot repin to " & package &
          " (another version of the same package is allowed)"
      )
  ok()

# Durable pin file (`state/package-pins.cbor`) --------------------------------

func pinPlacementText*(p: Opt[LcnPackagePinEntryPlacementChoice]): string =
  ## [G1139; D1-C1] Absent placement defaults to `"process"` for backwards compatibility.
  if p.isSome and p.get.kind == LcnPackagePinEntryPlacementChoiceKind.Sandbox:
    "sandbox"
  else:
    "process"

proc checkPinsDoc(doc: LcnPackagePins): Result[void, string] =
  if doc.format != PackagePinsFormat:
    return err("unexpected package pins format " & doc.format)
  for i, e in doc.pins:
    if e.module.isReservedModule or e.module.startsWith(SystemPrefix):
      return err("pin for reserved module " & e.module)
    checkModuleName(e.module, system = false).isOkOr:
      return err("pin module " & e.module & ": " & error)
    checkPackagePin(PackagePin(package: e.package, version: e.version)).isOkOr:
      return err("pin for " & e.module & ": " & error)
    if i > 0 and cmp(doc.pins[i - 1].module, e.module) >= 0:
      return err("package pins are not strictly ascending by module name")
  ok()

proc readPackagePins*(s: Session): Result[LcnPackagePins, string] =
  ## Reads `state/package-pins.cbor`; empty revision 0 when absent; fails closed
  ## on mode/owner/symlink/CBOR/schema/validation error.
  let raw = ?readSessionFile(s.packagePinsPath, MaxPackagePinsBytes)
  if raw.isNone:
    return ok(LcnPackagePins(format: PackagePinsFormat, revision: 0'u64, pins: @[]))
  let v = decodeCbor(raw.get).valueOr:
    return err("package-pins.cbor is not deterministic CBOR: " & $error)
  let doc = LcnPackagePins.fromCbor(v).valueOr:
    return err("package-pins.cbor does not match lcn.package_pins: " & error)
  ?checkPinsDoc(doc)
  ok(doc)

proc writePackagePins*(s: Session, doc: LcnPackagePins): Result[void, string] =
  ## Refuses a document over `MaxPackagePinsBytes`, so a file that was written
  ## can be read: logosd does not start with one it cannot.
  var sorted = doc
  sorted.format = PackagePinsFormat
  sorted.pins.sort(
    proc(a, b: LcnPackagePinEntry): int =
      cmp(a.module, b.module)
  )
  ?checkPinsDoc(sorted)
  let bytes = sorted.encode.valueOr:
    return err("package-pins.cbor does not encode: " & error)
  if bytes.len > MaxPackagePinsBytes:
    return
      err("package-pins.cbor would be larger than " & $MaxPackagePinsBytes & " bytes")
  ensurePrivateDir(s.stateDir).isOkOr:
    return err("state directory: " & error)
  writeAtomic(s.stateDir, PackagePinsName, bytes)

proc removePackagePin*(
    s: Session, module: string
): Result[Opt[LcnPackagePinEntry], string] =
  ## Offline admin helper (`logosctl pin remove MODULE`): removes `module` from
  ## `state/package-pins.cbor` without touching any existing Runtime instances
  ## (RUNTIME l.3490).
  var doc = ?readPackagePins(s)
  var removed = Opt.none(LcnPackagePinEntry)
  var kept: seq[LcnPackagePinEntry]
  for e in doc.pins:
    if e.module == module:
      removed = Opt.some(e)
    else:
      kept.add(e)
  if removed.isNone:
    return ok(Opt.none(LcnPackagePinEntry))
  doc.pins = kept
  inc doc.revision
  ?writePackagePins(s, doc)
  ok(removed)

# Durable auto-grant index (`state/package-auto-grants.cbor`) -----------------

proc cmpProviderGrant(a, b: ProviderGrantRecord): int =
  result = cmp(a.consumer, b.consumer)
  if result != 0:
    return
  result = cmp(a.provider, b.provider)
  if result != 0:
    return
  let n = min(a.scopeHash.len, b.scopeHash.len)
  for i in 0 ..< n:
    if a.scopeHash[i] != b.scopeHash[i]:
      return cmp(a.scopeHash[i], b.scopeHash[i])
  result = cmp(a.scopeHash.len, b.scopeHash.len)
  if result != 0:
    return
  result = cmp(a.grantId, b.grantId)

proc readAutoGrantsFull*(s: Session): Result[AutoGrantsDoc, string] =
  ## Full durable auto-grant document: per-instance grant lists, optional
  ## package associations, and optional cross-package `provider_grants`.
  var doc = AutoGrantsDoc(
    entries: initTable[string, seq[string]](),
    packages: initTable[string, string](),
    providerGrants: @[],
  )
  let raw = ?readSessionFile(s.packageAutoGrantsPath, MaxAutoGrantsBytes)
  if raw.isNone:
    return ok(doc)
  let v = decodeCbor(raw.get).valueOr:
    return err("package-auto-grants.cbor is not deterministic CBOR: " & $error)
  if v.kind != ckMap:
    return err("package-auto-grants.cbor must be a CBOR map")
  let f = v.lookup("format")
  let e = v.lookup("entries")
  if f.isNone or f.get.kind != ckText or f.get.text != AutoGrantsFormat or e.isNone or
      e.get.kind != ckMap:
    return err("package-auto-grants.cbor has invalid format or entries")
  for entry in e.get.entries:
    if entry.key.kind != ckText or entry.value.kind != ckArray:
      return err("package-auto-grants.cbor has malformed entry")
    var gids: seq[string]
    for item in entry.value.items:
      if item.kind != ckText or item.text.len == 0:
        return err("package-auto-grants.cbor has malformed grant id")
      gids.add(item.text)
    if gids.len > 0:
      doc.entries[entry.key.text] = gids
  let pMap = v.lookup("packages")
  if pMap.isSome:
    if pMap.get.kind != ckMap:
      return err("package-auto-grants.cbor has malformed packages map")
    for entry in pMap.get.entries:
      if entry.key.kind != ckText or entry.value.kind != ckText:
        return err("package-auto-grants.cbor has malformed package entry")
      if entry.value.text.len > 0:
        doc.packages[entry.key.text] = entry.value.text
  let pgArr = v.lookup("provider_grants")
  if pgArr.isSome:
    if pgArr.get.kind != ckArray:
      return err("package-auto-grants.cbor has malformed provider_grants")
    for item in pgArr.get.items:
      if item.kind != ckMap:
        return err("package-auto-grants.cbor has malformed provider_grant entry")
      let c = item.lookup("consumer")
      let cp = item.lookup("consumer_package")
      let p = item.lookup("provider")
      let pp = item.lookup("provider_package")
      let sh = item.lookup("scope_hash")
      let gid = item.lookup("grant_id")
      if c.isNone or c.get.kind != ckText or c.get.text.len == 0 or cp.isNone or
          cp.get.kind != ckText or cp.get.text.len == 0 or p.isNone or
          p.get.kind != ckText or p.get.text.len == 0 or pp.isNone or
          pp.get.kind != ckText or pp.get.text.len == 0 or sh.isNone or
          sh.get.kind != ckBytes or sh.get.bytes.len != 32 or gid.isNone or
          gid.get.kind != ckText or gid.get.text.len == 0:
        return err("package-auto-grants.cbor has invalid provider_grant fields")
      doc.providerGrants.add(
        ProviderGrantRecord(
          consumer: c.get.text,
          consumerPackage: cp.get.text,
          provider: p.get.text,
          providerPackage: pp.get.text,
          scopeHash: sh.get.bytes,
          grantId: gid.get.text,
        )
      )
  ok(doc)

proc readAutoGrantsWithPackages*(
    s: Session
): Result[(Table[string, seq[string]], Table[string, string]), string] =
  ## Each instance's grant ids and optional package association.
  let doc = ?readAutoGrantsFull(s)
  ok((doc.entries, doc.packages))

proc readAutoGrants*(s: Session): Result[Table[string, seq[string]], string] =
  ## Each instance's grant ids; empty when the file is absent; an error for a
  ## file it cannot take whole.
  let doc = ?readAutoGrantsFull(s)
  ok(doc.entries)

proc writeAutoGrantsFull*(s: Session, doc: AutoGrantsDoc): Result[void, string] =
  ## [IMPL-DECISION G728; GPA-C4] Refuses a document over `MaxAutoGrantsBytes`,
  ## so a file that was written can be read: logosd does not start with one it
  ## cannot. Omits optional `packages` and `provider_grants` when empty.
  var keys = doc.entries.keys.toSeq
  keys.sort()
  var mapEntries: seq[CborEntry]
  for k in keys:
    let gids = doc.entries.getOrDefault(k)
    if gids.len == 0:
      continue
    var items: seq[CborValue]
    for g in gids:
      items.add(cbor(g))
    mapEntries.add((cbor(k), CborValue(kind: ckArray, items: items)))
  var topEntries =
    @[(cbor("format"), cbor(AutoGrantsFormat)), (cbor("entries"), cborMap(mapEntries))]
  var pkgEntries: seq[CborEntry]
  for k in keys:
    let pkg = doc.packages.getOrDefault(k)
    if doc.entries.getOrDefault(k).len > 0 and pkg.len > 0:
      pkgEntries.add((cbor(k), cbor(pkg)))
  if pkgEntries.len > 0:
    topEntries.add((cbor("packages"), cborMap(pkgEntries)))
  if doc.providerGrants.len > 0:
    var sortedPg = doc.providerGrants
    sortedPg.sort(cmpProviderGrant)
    var pgItems: seq[CborValue]
    for pg in sortedPg:
      pgItems.add(
        cborMap(
          (cbor("consumer"), cbor(pg.consumer)),
          (cbor("consumer_package"), cbor(pg.consumerPackage)),
          (cbor("provider"), cbor(pg.provider)),
          (cbor("provider_package"), cbor(pg.providerPackage)),
          (cbor("scope_hash"), cbor(pg.scopeHash)),
          (cbor("grant_id"), cbor(pg.grantId)),
        )
      )
    topEntries.add((cbor("provider_grants"), CborValue(kind: ckArray, items: pgItems)))
  let cborDoc = cborMap(topEntries)
  let bytes = encodeCbor(cborDoc)
  if bytes.len > MaxAutoGrantsBytes:
    return err(
      "package-auto-grants.cbor would be larger than " & $MaxAutoGrantsBytes & " bytes"
    )
  ensurePrivateDir(s.stateDir).isOkOr:
    return err("state directory: " & error)
  writeAtomic(s.stateDir, PackageAutoGrantsName, bytes)

proc writeAutoGrants*(
    s: Session,
    entries: Table[string, seq[string]],
    packages: Table[string, string] = initTable[string, string](),
): Result[void, string] =
  writeAutoGrantsFull(
    s, AutoGrantsDoc(entries: entries, packages: packages, providerGrants: @[])
  )

proc recordAutoGrants*(
    s: Session,
    instance: string,
    grantIds: seq[string],
    package = "",
    providerGrant = Opt.none(ProviderGrantRecord),
): Result[void, string] =
  ## [GPA-C4] Appends/merges `grantIds` (deduplicated) into `instance`'s entry
  ## without overwriting prior tracked grants, preserving existing entries and
  ## `provider_grants`. A file that cannot be read stays as it is.
  var doc = ?readAutoGrantsFull(s)
  var merged = doc.entries.getOrDefault(instance)
  for gid in grantIds:
    if gid.len > 0 and gid notin merged:
      merged.add(gid)
  if merged.len > 0:
    doc.entries[instance] = merged
  if package.len > 0:
    doc.packages[instance] = package
  if providerGrant.isSome:
    let pg = providerGrant.get
    var exists = false
    for cur in doc.providerGrants:
      if cur.grantId == pg.grantId:
        exists = true
        break
    if not exists:
      doc.providerGrants.add(pg)
  writeAutoGrantsFull(s, doc)

# Option 2 auto-grant construction --------------------------------------------

func commitmentOf(d: Digest): SchemaCommitment =
  SchemaCommitment(
    commitment_model: CommitmentModelId,
    schema_root: @d,
    hash_profile: HashProfileId,
    hash_suite: HashSuiteId,
  )

func uniqueContracts(h: InstanceHandoffInfo): seq[Digest] =
  var seen = initHashSet[Digest]()
  if h.primaryContract.isSome:
    let d = h.primaryContract.get
    if not seen.containsOrIncl(d):
      result.add(d)
  for d in h.implements:
    if not seen.containsOrIncl(d):
      result.add(d)
  for d in h.extends:
    if not seen.containsOrIncl(d):
      result.add(d)

proc issueAutoGrantsFor(
    rt: ptr LogosRuntimeHandle,
    runtimeId: string,
    cliComposed: bool,
    h: InstanceHandoffInfo,
): seq[string] =
  let contracts = uniqueContracts(h)
  if contracts.len == 0:
    return
  # Grant 1: the new instance may publish events on its declared contracts.
  var pubScopes: seq[Scope]
  for d in contracts:
    pubScopes.add(
      toScope(
        ProviderAccessScope(
          contract: commitmentOf(d),
          actions: @[PaAction(kind: PaActionKind.Publish_event)],
        )
      )
    )
  canonicalOrder(pubScopes)
  let target1 = Address(runtime_instance_id: runtimeId, module_instance_id: h.instance)
  let g1 = runtimeIssueProtectedGrant(rt, AutoGrantSource, target1, pubScopes)
  if g1.isOk:
    result.add(g1.get.grant_id)
    logInfo(
      "package auto-grant: issued publish-event grant " & g1.get.grant_id & " to " &
        h.instance
    )
  else:
    logWarn(
      "package auto-grant: failed to issue publish-event grant to " & h.instance & ": " &
        $g1.error.code & " " & g1.error.detail
    )
  # Grant 2: lcn_call (if composed) may discover these contracts and route/call/
  # subscribe to this specific provider record.
  if cliComposed and h.providerId.len > 0:
    let provAddr =
      ProviderAddress(runtime_instance_id: Opt.some(runtimeId), provider: h.providerId)
    var cliScopes: seq[Scope]
    for d in contracts:
      let c = commitmentOf(d)
      cliScopes.add(
        toScope(
          ProviderAccessScope(
            contract: c, actions: @[PaAction(kind: PaActionKind.Discover)]
          )
        )
      )
      cliScopes.add(
        toScope(
          ProviderAccessScope(
            contract: c,
            actions: @[
              PaAction(kind: PaActionKind.Call),
              PaAction(kind: PaActionKind.Establish_route),
              PaAction(kind: PaActionKind.Renew_route),
              PaAction(kind: PaActionKind.Subscribe_event),
            ],
            providers: Opt.some(@[provAddr]),
          )
        )
      )
    canonicalOrder(cliScopes)
    let target2 =
      Address(runtime_instance_id: runtimeId, module_instance_id: CliInstance)
    let g2 = runtimeIssueProtectedGrant(rt, AutoGrantSource, target2, cliScopes)
    if g2.isOk:
      result.add(g2.get.grant_id)
      logInfo(
        "package auto-grant: issued CLI provider grant " & g2.get.grant_id & " for " &
          h.instance & " (provider " & h.providerId & ")"
      )
    else:
      logWarn(
        "package auto-grant: failed to issue CLI provider grant for " & h.instance & ": " &
          $g2.error.code & " " & g2.error.detail
      )

# PinManager lifecycle & operations -------------------------------------------

proc validatePinStore*(s: Session): Result[void, string] =
  ## Fail-closed validation of `state/package-pins.cbor` and
  ## `state/package-auto-grants.cbor` before a start moves any trust marks.
  discard ?readPackagePins(s)
  discard ?readAutoGrants(s)
  ok()

proc newPinManager*(
    s: Session, rt: ptr LogosRuntimeHandle, dc: LcnDaemonConfig, cliComposed: bool
): Result[PinManager, string] =
  ## Validates durable pin & auto-grant files (fail closed on corruption).
  discard ?readPackagePins(s)
  discard ?readAutoGrants(s)
  let ctxBytes = encodeContext(pinContext(dc))
  let mgr = cast[PinManager](allocShared0(sizeof(PinManagerObj)))
  initLock(mgr.lock)
  initLock(mgr.issueLock)
  initLock(mgr.pairsLock)
  initLock(mgr.statusLock)
  mgr.rt = rt
  mgr.sessionDir = allocText(s.dir)
  mgr.runtimeId = allocText(dc.runtime.runtime_instance_id)
  mgr.ctxCbor = allocBuf(ctxBytes)
  mgr.authorityEnabled = dc.policy.kind == LcnDcPolicyKind.Capability_authority
  mgr.cliComposed = cliComposed
  ok(mgr)

proc freePinManager*(mgr: PinManager) =
  if mgr == nil:
    return
  freeBuf(mgr.ctxCbor)
  freeBuf(mgr.inProcess)
  freeBuf(mgr.inProcessPkgs)
  freeBuf(mgr.builtins)
  freeBuf(mgr.status)
  freeText(mgr.sessionDir)
  freeText(mgr.runtimeId)
  freeText(mgr.pmStateDir)
  deinitLock(mgr.statusLock)
  deinitLock(mgr.pairsLock)
  deinitLock(mgr.issueLock)
  deinitLock(mgr.lock)
  deallocShared(mgr)

proc updateContext*(mgr: PinManager, dc: LcnDaemonConfig) =
  ## [IMPL-DECISION G1461] A live change of the rules or the declarations stands in
  ## the configuration and is in force: the next pin and the next provider grant are
  ## held to it. A pin that is there stays until the next start, as a start decides
  ## about the stored ones.
  if mgr == nil:
    return
  let bytes = encodeContext(pinContext(dc))
  withLock mgr.lock:
    freeBuf(mgr.ctxCbor)
    mgr.ctxCbor = allocBuf(bytes)

proc ensureReplayed*(mgr: PinManager) =
  ## Replays valid durable pins into the running engine via
  ## `runtimeSetPackagePin` (idempotent; enforces all safety rules on replay).
  if mgr == nil:
    return
  withLock mgr.lock:
    if mgr.replayed:
      return
    let s = Session(dir: $mgr.sessionDir)
    let ctxRes = decodeContext(bytesOf(mgr.ctxCbor))
    let docRes = readPackagePins(s)
    if ctxRes.isErr or docRes.isErr:
      if docRes.isErr:
        logWarn("package pins: replay failed to read pins: " & docRes.error)
      mgr.replayed = true
      return
    let ctx = ctxRes.get
    let doc = docRes.get
    if not ctx.allowRuntimePins:
      if doc.pins.len > 0:
        logWarn(
          "package pins: allow_runtime_pins is disabled; skipping replay of " &
            $doc.pins.len & " stored pin(s)"
        )
      mgr.replayed = true
      return
    for p in doc.pins:
      let okSafety = checkPinSafety(ctx, p.module, p.package, p.version)
      if okSafety.isErr:
        logWarn(
          "package pins: skipping stored pin for " & p.module & " (" & p.package & "@" &
            p.version & "): " & okSafety.error
        )
        continue
      let placement = pinPlacementText(p.placement)
      let r = runtimeSetPackagePin(
        mgr.rt, p.module, p.package, p.version, placement, persistentState = true
      )
      if int64(r.code) != 0:
        let msg =
          if r.message != nil:
            $r.message
          else:
            ""
        logWarn(
          "package pins: failed to replay pin for " & p.module & " (" & p.package & "@" &
            p.version & ", " & placement & "): " & msg
        )
      else:
        logInfo(
          "package pins: replayed pin " & p.module & " -> " & p.package & "@" & p.version &
            " (" & placement & ")"
        )
    mgr.replayed = true

proc pinRulesLocked(
    mgr: PinManager,
    module, package, version: string,
    expectedRoot: Opt[seq[byte]],
    placement = "process",
): Result[LcnPackagePins, (ErrorCode, string)] =
  ## The safety rules, under `mgr.lock`: the pins as read when they hold.
  let s = Session(dir: $mgr.sessionDir)
  let ctx = decodeContext(bytesOf(mgr.ctxCbor)).valueOr:
    return err((ecModule, error))
  if not ctx.allowRuntimePins:
    return err(
      (
        ecNotAuthorised,
        "runtime package pins are disabled; set package_manager.allow_runtime_pins " &
          "to true offline in daemon-config",
      )
    )
  if placement notin ["process", "sandbox"]:
    return err((ecInvalidParams, "placement must be \"process\" or \"sandbox\""))
  let doc = readPackagePins(s).valueOr:
    return err((ecModule, error))
  checkPinAllowed(ctx, doc.pins, module, package, version).isOkOr:
    return err((ecInvalidParams, error))
  if expectedRoot.isSome and expectedRoot.get.len != 32:
    return err((ecInvalidParams, "expected_manifest_root must be 32 bytes"))
  ok(doc)

proc checkRuntimePin*(
    mgr: PinManager,
    module, package, version: string,
    expectedRoot = Opt.none(seq[byte]),
    placement = "process",
): Result[void, (ErrorCode, string)] =
  ## [G1038] `setRuntimePin`'s safety rules without the write, so that a
  ## caller's own refusal comes after them (`setRuntimePin` checks them again).
  if mgr == nil:
    return err((ecNotReady, "runtime package pins are not available"))
  mgr.ensureReplayed()
  withLock mgr.lock:
    discard ?pinRulesLocked(mgr, module, package, version, expectedRoot, placement)
  ok()

proc setRuntimePin*(
    mgr: PinManager,
    module, package, version: string,
    uid: uint32,
    pid: int32,
    expectedRoot = Opt.none(seq[byte]),
    placement = "process",
): Result[void, (ErrorCode, string)] =
  ## Enforces all safety rules, atomically writes `state/package-pins.cbor`
  ## (incrementing revision) BEFORE registering the pin in the Runtime engine.
  ## [G967 on] `expectedRoot`: the approved manifest commitment's value root,
  ## kept with the pin and checked at each `create_module` (`checkCreated`).
  ## [G1139; D1-C1] `placement`: `"process"` (default) or `"sandbox"`.
  if mgr == nil:
    return err((ecNotReady, "runtime package pins are not available"))
  mgr.ensureReplayed()
  withLock mgr.lock:
    let s = Session(dir: $mgr.sessionDir)
    let prevDoc =
      ?pinRulesLocked(mgr, module, package, version, expectedRoot, placement)
    var doc = prevDoc
    let placementChoice =
      if placement == "sandbox":
        Opt.some(
          LcnPackagePinEntryPlacementChoice(
            kind: LcnPackagePinEntryPlacementChoiceKind.Sandbox
          )
        )
      else:
        Opt.some(
          LcnPackagePinEntryPlacementChoice(
            kind: LcnPackagePinEntryPlacementChoiceKind.Process
          )
        )
    let entry = LcnPackagePinEntry(
      module: module,
      package: package,
      version: version,
      placement: placementChoice,
      expected_manifest_root: expectedRoot,
      requested_by: LcnPackagePinPeer(uid: uid, pid: pid),
      recorded_at_ms: nowMs(),
    )
    var replaced = false
    for i in 0 ..< doc.pins.len:
      if doc.pins[i].module == module:
        doc.pins[i] = entry
        replaced = true
        break
    if not replaced:
      doc.pins.add(entry)
    inc doc.revision
    writePackagePins(s, doc).isOkOr:
      return err((ecModule, "failed to persist package pin: " & error))
    let r = runtimeSetPackagePin(
      mgr.rt, module, package, version, placement, persistentState = true
    )
    if int64(r.code) != 0:
      discard writePackagePins(s, prevDoc)
      let code = errorCode(int64(r.code)).get(ecModule)
      let msg =
        if r.message != nil:
          $r.message
        else:
          $code
      return err((code, msg))
    logInfo(
      "package pin: module " & module & " -> " & package & "@" & version & " (" &
        placement & ", rev " & $doc.revision & ") from uid " & $uid & " pid " & $pid
    )
  ok()

const NotPackageBacked* = ["unknown module instance", "instance is not package-backed"]
  ## The two handoff errors that leave a request to the Runtime (G969, G970).

proc expectedRootOf(mgr: PinManager, module: string): Result[Opt[seq[byte]], string] =
  ## The approved manifest root `module`'s pin carries, if any.
  var expected = Opt.none(seq[byte])
  withLock mgr.lock:
    let doc = readPackagePins(Session(dir: $mgr.sessionDir)).valueOr:
      return err("the package pins cannot be read: " & error)
    for p in doc.pins:
      if p.module == module:
        expected = p.expected_manifest_root
  ok(expected)

proc rootedModules*(mgr: PinManager): Result[seq[string], string] =
  ## [G969] The modules whose pins carry an approved manifest root.
  if mgr == nil:
    return ok(newSeq[string]())
  var modules: seq[string]
  withLock mgr.lock:
    let doc = readPackagePins(Session(dir: $mgr.sessionDir)).valueOr:
      return err("the package pins cannot be read: " & error)
    for p in doc.pins:
      if p.expected_manifest_root.isSome:
        modules.add(p.module)
  ok(modules)

func checkRoot(h: InstanceHandoffInfo, expected: seq[byte]): Result[void, string] =
  if not h.resolved:
    return err("its handoff is not verified yet")
  let c = h.manifestCommitment
  if c.commitmentModel != CommitmentModelId or c.hashProfile != HashProfileId or
      c.hashSuite != HashSuiteId:
    return err("its manifest commitment uses another model, profile or suite")
  if @(c.valueRoot) != expected:
    return err(
      h.package & "@" & h.version &
        "'s manifest commitment differs from the approved one"
    )
  ok()

proc checkCommitment(
    mgr: PinManager, module, instance: string, unknownOk: bool
): Result[void, string] =
  if mgr == nil:
    return ok()
  let expected = ?mgr.expectedRootOf(module)
  if expected.isNone:
    return ok()
  let h = runtimeInstanceHandoff(mgr.rt, instance).valueOr:
    if unknownOk and error.message in NotPackageBacked:
      return ok()
    return err("its verified handoff cannot be read: " & error.message)
  checkRoot(h, expected.get)

proc checkCreated*(mgr: PinManager, module, instance: string): Result[void, string] =
  ## [G969; plan §2.6, F4] When `module`'s pin carries an expected manifest
  ## root, the instance `create_module` just made must carry that commitment in
  ## its verified handoff, under the pinned commitment model, hash profile and
  ## suite. An error says why it does not; the caller retires the instance and
  ## issues none of its automatic grants, before logosd answers the create. No
  ## pin, or a pin with no expected root: nothing to check.
  checkCommitment(mgr, module, instance, unknownOk = false)

proc checkStartable*(mgr: PinManager, module, instance: string): Result[void, string] =
  ## [G969] The same check before `logosctl` passes a start or a recovery of
  ## `instance` on, and at each logosd start for every instance of a module
  ## with a root: an instance nobody approved is never started through
  ## `logosctl` (a failed retirement, or a crash between a create and its
  ## check, leaves one). An instance the Runtime does not know, or that is not
  ## package-backed, is the Runtime's to answer.
  checkCommitment(mgr, module, instance, unknownOk = true)

proc pinFitsInstance*(
    mgr: PinManager, instance, package, version: string, placement = ""
): Result[void, string] =
  ## [G1038; Fable's basecamp-ui review, F4] Whether a pin naming
  ## `package@version` agrees with what the live `instance` runs: its verified
  ## handoff names that package version (and placement when specified). A handoff
  ## that cannot be read, or is not verified yet, does not agree (fail closed).
  let h = runtimeInstanceHandoff(mgr.rt, instance).valueOr:
    return err(
      "instance " & instance & "'s verified handoff cannot be read: " & error.message
    )
  if not h.resolved:
    return err("instance " & instance & "'s handoff is not verified yet")
  if h.package != package or h.version != version:
    return err("instance " & instance & " runs " & h.package & "@" & h.version)
  if placement.len > 0 and h.placement != placement:
    return err(
      "instance " & instance & " runs with placement " & h.placement & ", not " &
        placement
    )
  ok()

proc instanceKnown*(mgr: PinManager, instance: string): bool =
  ## Whether the Runtime still holds `instance` (a replayed create's answer may
  ## name one an earlier refusal retired).
  if mgr == nil:
    return true
  let h = runtimeInstanceHandoff(mgr.rt, instance)
  h.isOk or h.error.message != NotPackageBacked[0]

proc checkPermissionUpdate*(
    mgr: PinManager,
    params: seq[byte],
    installMgr: ModuleInstallManager = nil,
    groupMgr: HostGroupManager = nil,
): Result[void, string] =
  ## [G970; D1-5; D1-C6; D2-C5 #1] An `update_permission_settings` request that
  ## reaches the Runtime through `logosctl` for a package-backed instance of
  ## this Runtime may set only permissions its verified handoff requests, each
  ## with the requested constraints byte for byte (PKG-0335: the request is kept
  ## as declared), and the profile's minimum `host-ambient` ONLY when the
  ## instance is not in `sandbox` placement AND (when `require_host_assignment`
  ## is active) has an active `host_program` assignment in offline config or
  ## `state/module-install-config.cbor` OR is admitted (by exact 48-byte signer)
  ## to a host group with a configured `program` (read lock-inversion-free from
  ## `installMgr`'s / `groupMgr`'s leaf snapshots).
  if mgr == nil:
    return ok()
  let q = LogosNSRuntimeControlUpdatePermissionSettingsRequest.decode(params).valueOr:
    return ok()
  if q.target.runtime_instance_id != $mgr.runtimeId:
    return ok()
  let instance = q.target.module_instance_id
  let h = runtimeInstanceHandoff(mgr.rt, instance).valueOr:
    if error.message in NotPackageBacked:
      return ok()
    return
      err("the verified handoff of " & instance & " cannot be read: " & error.message)
  if not h.resolved:
    return err(instance & "'s package handoff is not verified yet")
  for p in q.permissions:
    if p.permission == HostAmbient:
      if h.placement == "sandbox":
        return err("sandbox instance " & instance & " may not hold " & HostAmbient)
      if installMgr != nil and installMgr.requiresHostAssignment() and
          not (
            installMgr.hasHostAssignment(h.module, instance) or
            groupMgr.hasGroupHostProgram(h.module, h.signerPublicKey)
          ):
        return err(
          h.module & " has no host_program assignment while require_host_assignment " &
            "is enabled, so " & instance & " may not hold " & HostAmbient
        )
      if p.constraints == HostAmbientConstraints:
        continue
    var requested = false
    for r in h.requestedPermissions:
      if r.permission == p.permission and r.constraints == p.constraints:
        requested = true
        break
    if not requested:
      return err(
        h.package & "@" & h.version & " does not request " & p.permission &
          " with these constraints, so " & instance & " may not hold it"
      )
  ok()

proc onInstanceCreated*(mgr: PinManager, instance: string) =
  ## [5-8 Option 2] Called after `create_module` succeeds on the ctl worker
  ## thread: detects package-backed instances via `runtimeInstanceHandoff`,
  ## issues protected grants (source `"logosd.runtime-package-grants"`), and
  ## records them durably, so that a repeat of the create (its request key)
  ## issues none again, revoked ones included. [IMPL-DECISION G728] Issued
  ## first, recorded second: a crash between the two leaves grants that a
  ## repeat issues once more, never an instance without them. With an index
  ## that cannot be read nothing tells a first create from a repeat, so
  ## nothing is issued and the file stays as it is. Several workers serve
  ## creates, and two may carry one request key: the second waits for the
  ## first's record and issues nothing.
  if mgr == nil or not mgr.authorityEnabled:
    return
  let hRes = runtimeInstanceHandoff(mgr.rt, instance)
  if hRes.isErr or not hRes.get.resolved:
    return
  let s = Session(dir: $mgr.sessionDir)
  withLock mgr.issueLock:
    var alreadyTracked = false
    withLock mgr.lock:
      let cur = readAutoGrants(s).valueOr:
        logWarn(
          "package auto-grant: issued nothing for " & instance & ", the index cannot be " &
            "read: " & error
        )
        return
      alreadyTracked = cur.getOrDefault(instance).len > 0
    if alreadyTracked:
      return
    let grantIds = issueAutoGrantsFor(mgr.rt, $mgr.runtimeId, mgr.cliComposed, hRes.get)
    if grantIds.len == 0:
      return
    withLock mgr.lock:
      recordAutoGrants(s, instance, grantIds, hRes.get.package).isOkOr:
        logWarn(
          "package auto-grant: failed to persist grant tracking for " & instance & ": " &
            error
        )

proc clearRuntimePin*(
    mgr: PinManager, module: string, uid: uint32, pid: int32
): Result[bool, (ErrorCode, string)] =
  ## [G979] Clears a live runtime package pin (`runtimeClearPackagePin`) and
  ## removes `module` from persisted `state/package-pins.cbor`.
  if mgr == nil:
    return err((ecNotReady, "runtime package pins are not available"))
  if module.len == 0 or module.len > 64:
    return err((ecInvalidParams, "invalid module name"))
  mgr.ensureReplayed()
  withLock mgr.lock:
    let s = Session(dir: $mgr.sessionDir)
    let ctx = decodeContext(bytesOf(mgr.ctxCbor)).valueOr:
      return err((ecModule, error))
    if not ctx.allowRuntimePins:
      return err(
        (
          ecNotAuthorised,
          "runtime package pins are disabled; set package_manager.allow_runtime_pins " &
            "to true offline in daemon-config",
        )
      )
    let r = runtimeClearPackagePin(mgr.rt, module)
    if int64(r.code) != 0:
      let code = errorCode(int64(r.code)).get(ecModule)
      let msg =
        if r.message != nil:
          $r.message
        else:
          $code
      return err((code, msg))
    let removed = removePackagePin(s, module).valueOr:
      return err((ecModule, "failed to update package-pins.cbor: " & error))
    logInfo(
      "package pin cleared: module " & module & " (persisted=" & $removed.isSome &
        ") from uid " & $uid & " pid " & $pid
    )
    return ok(removed.isSome)

proc revokeAutoGrants*(
    mgr: PinManager, instance, package: string, uid: uint32, pid: int32
): Result[(uint32, seq[string]), (ErrorCode, string)] =
  ## [G979; CAP-0155; GPA-C4] Iterates persisted `state/package-auto-grants.cbor`
  ## entries and cross-package `provider_grants` matching `instance` and/or
  ## `package` (on either consumer or provider side), calls
  ## `runtimeRevokeProtectedGrant` for each tracked protected grant, and removes
  ## revoked entries from `state/package-auto-grants.cbor` while keeping all
  ## unrelated grants intact.
  if mgr == nil:
    return err((ecNotReady, "package auto-grant manager is not available"))
  if instance.len == 0 and package.len == 0:
    return
      err((ecInvalidParams, "specify instance and/or package to revoke auto-grants"))
  let s = Session(dir: $mgr.sessionDir)
  var revokedCount = 0'u32
  var affectedSet = initHashSet[string]()
  withLock mgr.issueLock:
    var doc: AutoGrantsDoc
    withLock mgr.lock:
      doc = readAutoGrantsFull(s).valueOr:
        return err((ecModule, error))
    if doc.entries.len == 0 and doc.providerGrants.len == 0:
      return ok((0'u32, newSeq[string]()))
    var matched: seq[string]
    var allKeys = doc.entries.keys.toSeq
    allKeys.sort()
    for inst in allKeys:
      var hit = false
      if instance.len > 0 and inst == instance:
        hit = true
      if not hit and package.len > 0:
        if doc.packages.getOrDefault(inst) == package:
          hit = true
        else:
          let hRes = runtimeInstanceHandoff(mgr.rt, inst)
          if hRes.isOk and hRes.get.resolved and hRes.get.package == package:
            hit = true
      if hit:
        matched.add(inst)
    var remaining = doc.entries
    var remainingPkgs = doc.packages
    var cleanedGids = initHashSet[string]()
    var firstErr = ""
    for inst in matched:
      let gids = doc.entries.getOrDefault(inst)
      var keptGids: seq[string]
      var anyRevoked = false
      for gid in gids:
        if gid in cleanedGids:
          anyRevoked = true
          continue
        if not mgr.authorityEnabled:
          inc revokedCount
          cleanedGids.incl(gid)
          anyRevoked = true
          continue
        let rr = runtimeRevokeProtectedGrant(
          mgr.rt, AutoGrantSource, gid, Opt.some("package uninstall cleanup (G979)")
        )
        if rr.isOk:
          inc revokedCount
          cleanedGids.incl(gid)
          anyRevoked = true
        else:
          let codeText = ($rr.error.code).toLowerAscii()
          if "not_found" in codeText or "not-found" in codeText or "already" in codeText or
              "revoked" in codeText:
            # Already absent or revoked: safe to clean from persisted index.
            cleanedGids.incl(gid)
            anyRevoked = true
          else:
            keptGids.add(gid)
            if firstErr.len == 0:
              firstErr = $rr.error.code & ": " & rr.error.detail
      if keptGids.len == 0:
        remaining.del(inst)
        remainingPkgs.del(inst)
        affectedSet.incl(inst)
      else:
        remaining[inst] = keptGids
        if anyRevoked:
          affectedSet.incl(inst)
    var remainingPg: seq[ProviderGrantRecord]
    var changedPg = false
    for pg in doc.providerGrants:
      if pg.grantId in cleanedGids:
        changedPg = true
        if remaining.hasKey(pg.consumer):
          var kept: seq[string]
          for gid in remaining.getOrDefault(pg.consumer):
            if gid != pg.grantId:
              kept.add(gid)
          if kept.len == 0:
            remaining.del(pg.consumer)
            remainingPkgs.del(pg.consumer)
          else:
            remaining[pg.consumer] = kept
        continue
      var hit = false
      if instance.len > 0 and (pg.provider == instance or pg.consumer == instance):
        hit = true
      if not hit and package.len > 0 and
          (pg.providerPackage == package or pg.consumerPackage == package):
        hit = true
      if not hit:
        remainingPg.add(pg)
        continue
      var cleaned = false
      if not mgr.authorityEnabled:
        inc revokedCount
        cleaned = true
      else:
        let rr = runtimeRevokeProtectedGrant(
          mgr.rt,
          AutoGrantSource,
          pg.grantId,
          Opt.some("package uninstall cleanup (G979)"),
        )
        if rr.isOk:
          inc revokedCount
          cleaned = true
        else:
          let codeText = ($rr.error.code).toLowerAscii()
          if "not_found" in codeText or "not-found" in codeText or "already" in codeText or
              "revoked" in codeText:
            cleaned = true
          else:
            if firstErr.len == 0:
              firstErr = $rr.error.code & ": " & rr.error.detail
      if cleaned:
        cleanedGids.incl(pg.grantId)
        changedPg = true
        affectedSet.incl(pg.consumer)
        if remaining.hasKey(pg.consumer):
          var kept: seq[string]
          for gid in remaining.getOrDefault(pg.consumer):
            if gid != pg.grantId:
              kept.add(gid)
          if kept.len == 0:
            remaining.del(pg.consumer)
            remainingPkgs.del(pg.consumer)
          else:
            remaining[pg.consumer] = kept
      else:
        remainingPg.add(pg)
    if matched.len == 0 and not changedPg and firstErr.len == 0:
      return ok((0'u32, newSeq[string]()))
    withLock mgr.lock:
      writeAutoGrantsFull(
        s,
        AutoGrantsDoc(
          entries: remaining, packages: remainingPkgs, providerGrants: remainingPg
        ),
      ).isOkOr:
        return err((ecModule, "failed to persist package-auto-grants.cbor: " & error))
    if firstErr.len > 0:
      return err((ecModule, "partial auto-grant revocation failure: " & firstErr))
    var affectedInstances = affectedSet.toSeq
    affectedInstances.sort()
    logInfo(
      "package auto-grants revoked: " & $revokedCount & " grant(s) across " &
        $affectedInstances.len & " instance(s) from uid " & $uid & " pid " & $pid
    )
    return ok((revokedCount, affectedInstances))

# Cross-package protected provider-access grants (Option A2; GPA-C1..GPA-C4) --

const DefaultProviderGrantActions* = [
  PaActionKind.Discover, PaActionKind.Establish_route, PaActionKind.Renew_route,
  PaActionKind.Call, PaActionKind.Subscribe_event,
]

proc providerGrantScopes*(
    runtimeId: string,
    providerHandoff: InstanceHandoffInfo,
    actions: openArray[PaActionKind],
    describeProvider: bool,
    contractsFilter: Opt[seq[seq[byte]]],
): Result[seq[Scope], (ErrorCode, string)] =
  ## [IMPL; SPEC CA §8.1 l.688; GPA-C3] Least-privilege protected scopes for a
  ## package-backed consumer accessing a package-backed provider. Contract
  ## commitments are derived strictly from `providerHandoff`.
  if providerHandoff.providerId.len == 0:
    return err(
      (
        ecNotReady,
        "provider instance " & providerHandoff.instance &
          " has no registered provider record",
      )
    )
  if actions.len == 0:
    return err((ecInvalidParams, "actions must be non-empty"))
  var wantDiscover = false
  var targetedKinds: HashSet[PaActionKind]
  for a in actions:
    case a
    of PaActionKind.Discover:
      wantDiscover = true
    of PaActionKind.Call, PaActionKind.Establish_route, PaActionKind.Renew_route,
        PaActionKind.Subscribe_event:
      targetedKinds.incl(a)
    of PaActionKind.Publish_event:
      return err(
        (ecInvalidParams, "publish-event is not permitted in grant-provider-access")
      )
  let available = uniqueContracts(providerHandoff)
  if available.len == 0:
    return err(
      (
        ecInvalidParams,
        "provider instance " & providerHandoff.instance & " declares no contracts",
      )
    )
  var selected: seq[Digest]
  if contractsFilter.isSome:
    let reqContracts = contractsFilter.get
    if reqContracts.len == 0:
      return err((ecInvalidParams, "contracts filter must be non-empty when present"))
    var availSet = initHashSet[Digest]()
    for d in available:
      availSet.incl(d)
    var seen = initHashSet[Digest]()
    for raw in reqContracts:
      if raw.len != 32:
        return err((ecInvalidParams, "contract digest must be 32 bytes"))
      var d: Digest
      for i in 0 ..< 32:
        d[i] = raw[i]
      if d notin availSet:
        return err(
          (
            ecInvalidParams,
            "requested contract is not declared by provider " & providerHandoff.instance,
          )
        )
      if not seen.containsOrIncl(d):
        selected.add(d)
  else:
    selected = available
  let provAddr = ProviderAddress(
    runtime_instance_id: Opt.some(runtimeId), provider: providerHandoff.providerId
  )
  var targetedActions: seq[PaAction]
  for k in [
    PaActionKind.Call, PaActionKind.Establish_route, PaActionKind.Renew_route,
    PaActionKind.Subscribe_event,
  ]:
    if k in targetedKinds:
      targetedActions.add(PaAction(kind: k))
  var scopes: seq[Scope]
  for d in selected:
    let c = commitmentOf(d)
    if wantDiscover:
      # [I148] `discover` carries no `providers`.
      scopes.add(
        toScope(
          ProviderAccessScope(
            contract: c, actions: @[PaAction(kind: PaActionKind.Discover)]
          )
        )
      )
    if targetedActions.len > 0:
      scopes.add(
        toScope(
          ProviderAccessScope(
            contract: c, actions: targetedActions, providers: Opt.some(@[provAddr])
          )
        )
      )
  # Untargeted route-lifecycle Runtime Control methods (matching S16, never
  # `list_modules`).
  scopes.add(
    toScope(
      RuntimeControlScope(
        runtime: runtimeId,
        contract: rcContract(),
        methods: Opt.some(
          @[
            rcMethodRoot("close_route"),
            rcMethodRoot("establish_route"),
            rcMethodRoot("renew_route"),
          ]
        ),
      )
    )
  )
  if describeProvider:
    scopes.add(
      toScope(
        RuntimeControlScope(
          runtime: runtimeId,
          contract: rcContract(),
          methods: Opt.some(@[rcMethodRoot("describe_provider")]),
          providers: Opt.some(@[provAddr]),
        )
      )
    )
  canonicalOrder(scopes)
  ok(scopes)

proc checkPackageBackedInstance(
    mgr: PinManager, ctx: PinValidationContext, role, instance: string
): Result[InstanceHandoffInfo, (ErrorCode, string)] =
  ## [GPA-C2] Verifies `instance` is a local, existing, non-reserved,
  ## non-system, non-daemon-config, package-backed instance with a verified
  ## handoff.
  if instance.len == 0 or instance.len > 128:
    return err((ecInvalidParams, "invalid " & role & " instance id"))
  let hRes = runtimeInstanceHandoff(mgr.rt, instance)
  if hRes.isErr:
    return err(
      (
        ecNotAuthorised,
        role & " instance " & instance & " is not a package-backed instance: " &
          hRes.error.message,
      )
    )
  let h = hRes.get
  if not h.resolved:
    return err(
      (
        ecNotReady,
        role & " instance " & instance & "'s package handoff is not verified",
      )
    )
  if h.package.len == 0 or h.module.len == 0:
    return err(
      (
        ecNotAuthorised,
        role & " instance " & instance & " has no verified package metadata",
      )
    )
  if h.module.isReservedModule or h.module.startsWith(SystemPrefix):
    return err(
      (
        ecNotAuthorised,
        role & " module " & h.module & " uses a reserved module name or prefix",
      )
    )
  if h.module in ctx.configuredModules:
    return err(
      (
        ecNotAuthorised,
        role & " module " & h.module &
          " is configured in daemon-config, not a runtime package module",
      )
    )
  # [IMPL-DECISION G1461] The pin's own set: a package that could be pinned can get
  # the grant. What a deny refuses stays refused, since it is decided first.
  if h.module in ctx.policyModules:
    return err(
      (
        ecNotAuthorised,
        role & " " & nameAloneText(h.module, ctx.policyModules.getOrDefault(h.module)),
      )
    )
  ok(h)

proc grantProviderAccess*(
    mgr: PinManager,
    consumer, provider: string,
    actions: Opt[seq[PaActionKind]],
    describeProvider: bool,
    contractsFilter: Opt[seq[seq[byte]]],
    uid: uint32,
    pid: int32,
): Result[seq[string], (ErrorCode, string)] =
  ## [IMPL; SPEC CA §8.1 l.688; GPA-C1..GPA-C4] Issues (or idempotently
  ## returns) a protected grant letting package-backed `consumer` access
  ## package-backed `provider`, recorded for both consumer and provider cleanup.
  if mgr == nil:
    return err((ecNotReady, "package auto-grant manager is not available"))
  if consumer.len == 0 or consumer.len > 128 or provider.len == 0 or provider.len > 128:
    return err((ecInvalidParams, "consumer and provider instance ids are required"))
  if consumer == provider:
    return err((ecInvalidParams, "consumer and provider must be distinct instances"))
  var ctx: PinValidationContext
  withLock mgr.lock:
    ctx = decodeContext(bytesOf(mgr.ctxCbor)).valueOr:
      return err((ecModule, error))
  let effectiveActions =
    if actions.isSome:
      if actions.get.len == 0:
        return err((ecInvalidParams, "actions must be non-empty when present"))
      actions.get
    else:
      @DefaultProviderGrantActions
  let cHandoff = ?checkPackageBackedInstance(mgr, ctx, "consumer", consumer)
  let pHandoff = ?checkPackageBackedInstance(mgr, ctx, "provider", provider)
  # [GPA-C2] TOCTOU pin commitment check on provider module.
  let expectedRoot = mgr.expectedRootOf(pHandoff.module).valueOr:
    return err((ecModule, error))
  if expectedRoot.isSome:
    checkRoot(pHandoff, expectedRoot.get).isOkOr:
      return err((ecNotAuthorised, "provider " & provider & ": " & error))
  let runtimeId = $mgr.runtimeId
  let scopes = ?providerGrantScopes(
    runtimeId, pHandoff, effectiveActions, describeProvider, contractsFilter
  )
  if not mgr.authorityEnabled:
    return ok(newSeq[string]())
  var scopeItems: seq[CborValue]
  for sc in scopes:
    scopeItems.add(toCbor(sc))
  let scopeHash = @(blake3(encodeCbor(CborValue(kind: ckArray, items: scopeItems))))
  let s = Session(dir: $mgr.sessionDir)
  withLock mgr.issueLock:
    var existingGid = ""
    withLock mgr.lock:
      let curDoc = readAutoGrantsFull(s).valueOr:
        return err((ecModule, error))
      let consumerGids = curDoc.entries.getOrDefault(consumer)
      for pg in curDoc.providerGrants:
        if pg.consumer == consumer and pg.provider == provider and
            pg.scopeHash == scopeHash and pg.grantId in consumerGids:
          existingGid = pg.grantId
          break
    if existingGid.len > 0:
      return ok(@[existingGid])
    let target = Address(runtime_instance_id: runtimeId, module_instance_id: consumer)
    let g = runtimeIssueProtectedGrant(mgr.rt, AutoGrantSource, target, scopes)
    if g.isErr:
      return err(
        (
          ecNotAuthorised,
          "provider-access grant failed: " & $g.error.code & " " & g.error.detail,
        )
      )
    let gid = g.get.grant_id
    let pg = ProviderGrantRecord(
      consumer: consumer,
      consumerPackage: cHandoff.package,
      provider: provider,
      providerPackage: pHandoff.package,
      scopeHash: scopeHash,
      grantId: gid,
    )
    var recRes: Result[void, string]
    withLock mgr.lock:
      recRes = recordAutoGrants(s, consumer, @[gid], cHandoff.package, Opt.some(pg))
    if recRes.isErr:
      discard runtimeRevokeProtectedGrant(
        mgr.rt,
        AutoGrantSource,
        gid,
        Opt.some("rollback: failed to persist provider-access grant"),
      )
      return err((ecModule, "failed to persist provider-access grant: " & recRes.error))
    logInfo(
      "package provider-access grant: issued " & gid & " for " & consumer & " -> " &
        provider & " (describe_provider=" & $describeProvider & ") from uid " & $uid &
        " pid " & $pid
    )
    return ok(@[gid])

# UI apps' view pairs (G975, G977) ------------------------------------------------

proc setViews*(
    mgr: PinManager, pmStateDir: string, idleMs: int, inProcess: openArray[string]
) =
  ## [G975] With `ui_views` and a composed Package Manager, before
  ## `runtimeStart`: what the pairing needs.
  if mgr == nil:
    return
  var items: seq[CborValue]
  for x in inProcess:
    items.add(cbor(x))
  withLock mgr.lock:
    freeText(mgr.pmStateDir)
    mgr.pmStateDir = allocText(pmStateDir)
    mgr.viewIdleMs = idleMs
    freeBuf(mgr.inProcess)
    mgr.inProcess = allocBuf(encodeCbor(CborValue(kind: ckArray, items: items)))
    mgr.viewsOn = true

proc setBuiltins*(
    mgr: PinManager,
    apps: openArray[BuiltinApp],
    inProcess: openArray[string],
    inProcessPackages: openArray[InProcessPackage],
) =
  ## [G984] With `ui_views`, before `runtimeStart`: the configured pairs,
  ## `ui_views.in_process` and ([G1050]) `ui_views.in_process_packages`,
  ## whether or not a Package Manager is composed.
  if mgr == nil:
    return
  var names: seq[CborValue]
  for x in inProcess:
    names.add(cbor(x))
  var marks: seq[CborValue]
  for x in inProcessPackages:
    marks.add(CborValue(kind: ckArray, items: @[cbor(x.package), cbor(x.signer)]))
  var items: seq[CborValue]
  for b in apps:
    items.add(
      CborValue(
        kind: ckArray,
        items: @[
          cbor(b.app),
          cbor(b.backend),
          cbor(b.module),
          cbor(b.root),
          cbor(b.pair),
          cbor(b.view),
        ],
      )
    )
  withLock mgr.lock:
    freeBuf(mgr.builtins)
    mgr.builtins = allocBuf(encodeCbor(CborValue(kind: ckArray, items: items)))
    freeBuf(mgr.inProcess)
    mgr.inProcess = allocBuf(encodeCbor(CborValue(kind: ckArray, items: names)))
    freeBuf(mgr.inProcessPkgs)
    mgr.inProcessPkgs = allocBuf(encodeCbor(CborValue(kind: ckArray, items: marks)))
    mgr.uiViews = true

proc builtinsOf*(mgr: PinManager): seq[BuiltinApp] =
  ## [G984] The configured pairs; none without `ui_views`. [Fable's Stage 2
  ## review] The buffer is logosd's own, written by `setBuiltins`: one that
  ## does not read back is a defect, never "no built-in apps", which would
  ## pass every G984 check.
  if mgr == nil:
    return
  withLock mgr.lock:
    if mgr.builtins.len == 0:
      return
    let v = decodeCbor(bytesOf(mgr.builtins))
    if v.isErr or v.get.kind != ckArray:
      raiseAssert "the built-in apps buffer does not decode"
    for x in v.get.items:
      if x.kind != ckArray or x.items.len != 6 or x.items[3].kind != ckBytes:
        raiseAssert "the built-in apps buffer holds an entry of another shape"
      for i in [0, 1, 2, 4, 5]:
        if x.items[i].kind != ckText:
          raiseAssert "the built-in apps buffer holds an entry of another shape"
      result.add(
        BuiltinApp(
          app: x.items[0].text,
          backend: x.items[1].text,
          module: x.items[2].text,
          root: x.items[3].bytes,
          pair: x.items[4].text,
          view: x.items[5].text,
        )
      )

proc viewsOn*(mgr: PinManager): bool =
  if mgr == nil:
    return false
  withLock mgr.lock:
    result = mgr.viewsOn

proc uiViewsOn*(mgr: PinManager): bool =
  ## Daemon-config `ui_views`, whether or not a Package Manager is composed.
  if mgr == nil:
    return false
  withLock mgr.lock:
    result = mgr.uiViews

proc viewIdleMsOf*(mgr: PinManager): int =
  withLock mgr.lock:
    result = mgr.viewIdleMs

proc inProcessOf*(mgr: PinManager): seq[string] =
  withLock mgr.lock:
    let v = decodeCbor(bytesOf(mgr.inProcess))
    if v.isOk and v.get.kind == ckArray:
      for x in v.get.items:
        if x.kind == ckText:
          result.add(x.text)

func markHolds*(h: InstanceHandoffInfo, m: InProcessPackage): bool =
  ## [G1050] An in-process mark holds for a verified handoff of the marked
  ## package under the mark's signer key, in the package signing profile.
  h.resolved and h.package == m.package and h.signerProfile == PackageSigningProfileId and
    h.signerPublicKey == m.signer

proc inProcessPackagesOf*(mgr: PinManager): seq[InProcessPackage] =
  ## [G1050] The package marks; none without `ui_views`. The buffer is logosd's
  ## own, written by `setBuiltins`: one that does not read back is a defect,
  ## never "no marks".
  if mgr == nil:
    return
  withLock mgr.lock:
    if mgr.inProcessPkgs.len == 0:
      return
    let v = decodeCbor(bytesOf(mgr.inProcessPkgs))
    if v.isErr or v.get.kind != ckArray:
      raiseAssert "the in-process packages buffer does not decode"
    for x in v.get.items:
      if x.kind != ckArray or x.items.len != 2 or x.items[0].kind != ckText or
          x.items[1].kind != ckBytes:
        raiseAssert "the in-process packages buffer holds an entry of another shape"
      result.add(InProcessPackage(package: x.items[0].text, signer: x.items[1].bytes))

proc sessionOf*(mgr: PinManager): Session =
  ## Set once, at `newPinManager`.
  Session(dir: $mgr.sessionDir)

proc runtimeIdOf*(mgr: PinManager): string =
  $mgr.runtimeId

proc lockPairs*(mgr: PinManager) =
  ## [G975] One pairing, start sweep or pair removal at a time: taken before
  ## any other lock of the manager, released with `unlockPairs`.
  acquire(mgr.pairsLock)

proc unlockPairs*(mgr: PinManager) =
  release(mgr.pairsLock)

proc pinOf*(mgr: PinManager, module: string): Result[Opt[LcnPackagePinEntry], string] =
  withLock mgr.lock:
    let doc = ?readPackagePins(Session(dir: $mgr.sessionDir))
    for p in doc.pins:
      if p.module == module:
        return ok(Opt.some(p))
  ok(Opt.none(LcnPackagePinEntry))

proc pinsOf*(mgr: PinManager): Result[seq[LcnPackagePinEntry], string] =
  ## [G1034] Every durable pin, whether or not this run replays them.
  withLock mgr.lock:
    let doc = ?readPackagePins(Session(dir: $mgr.sessionDir))
    return ok(doc.pins)

proc installedRecord*(
    mgr: PinManager, package, version: string
): Result[Opt[InstalledRecord], string] =
  ## [G1034] `package@version`'s record in the Package Manager's installed
  ## store (`setViews` named its state directory); none when it is not
  ## installed.
  var dir: string
  withLock mgr.lock:
    dir = $mgr.pmStateDir
  if dir.len == 0:
    return err("no Package Manager state directory in this run")
  installedRecordOf(dir, package, version)

func runsInstalled*(h: InstanceHandoffInfo, r: InstalledRecord): bool =
  ## [G1050; Fable's Stage 2 recheck, addendum 2] Whether the installed record
  ## is the package the backend's verified handoff runs: the same manifest
  ## commitment and the same signer. The same name and version are not
  ## enough: after a forced removal another package of that name and version
  ## can be installed, another publisher's or other bytes under the same key.
  let a = h.manifestCommitment
  let b = r.commitment
  a.commitmentModel == b.commitmentModel and a.hashProfile == b.hashProfile and
    a.hashSuite == b.hashSuite and a.schemaRoot == b.schemaRoot and
    a.schemaSubtreeRoot == b.schemaSubtreeRoot and a.valueRoot == b.valueRoot and
    h.signerProfile == r.signer.profile and h.signerPublicKey == @(r.signer.key)

proc uiAppOf*(
    mgr: PinManager, module: string, pin: LcnPackagePinEntry
): Result[Opt[UiApp], string] =
  ## [G977] The pinned package's UI resource, read verified from the Package
  ## Manager's installed store (`uiresource.nim`); none for a package without
  ## one.
  var dir: string
  withLock mgr.lock:
    dir = $mgr.pmStateDir
  readUiApp(dir, pin.package, pin.version, module, pin.expected_manifest_root)

proc handoffOf*(
    mgr: PinManager, instance: string
): Result[InstanceHandoffInfo, string] =
  let h = runtimeInstanceHandoff(mgr.rt, instance)
  if h.isErr:
    return err(h.error.message)
  ok(h.get)

proc trySetViewInput*(
    mgr: PinManager, view: string, bytes: openArray[byte]
): Result[void, (ErrorCode, string)] =
  ## [G975, G976; Fable's §4 question 2] The view's settings, as its protected
  ## input: only while it is `unloaded` with nothing in flight. Core adds an
  ## entry for an instance created at run time and frees none before logosd
  ## restarts. A refusal keeps the Runtime's code: NOT_READY while the view is
  ## not `unloaded` or has a start, a recovery or a stop in flight.
  runtimeReplaceProtectedInput(mgr.rt, view, bytes).isOkOr:
    return err((error.code, error.message))
  ok()

proc setViewInput*(
    mgr: PinManager, view: string, bytes: openArray[byte]
): Result[void, string] =
  ## `trySetViewInput` with the refusal's message alone.
  mgr.trySetViewInput(view, bytes).isOkOr:
    return err(error[1])
  ok()

proc viewGrantScopes*(
    runtimeId: string, h: InstanceHandoffInfo
): Result[seq[Scope], string] =
  ## [G975; Fable's §2] `discover` on every contract of the backend's surface,
  ## with no providers; `call`, `establish-route`, `renew-route` and
  ## `subscribe-event` on its primary contract, on that provider alone; and
  ## Runtime Control's `describe_provider`, on that provider alone.
  if h.primaryContract.isNone or h.providerId.len == 0:
    return err(h.instance & " has no primary contract and provider to present")
  let provider =
    ProviderAddress(runtime_instance_id: Opt.some(runtimeId), provider: h.providerId)
  var scopes: seq[Scope]
  for d in uniqueContracts(h):
    scopes.add(
      toScope(
        ProviderAccessScope(
          contract: commitmentOf(d), actions: @[PaAction(kind: PaActionKind.Discover)]
        )
      )
    )
  scopes.add(
    toScope(
      ProviderAccessScope(
        contract: commitmentOf(h.primaryContract.get),
        actions: @[
          PaAction(kind: PaActionKind.Call),
          PaAction(kind: PaActionKind.Establish_route),
          PaAction(kind: PaActionKind.Renew_route),
          PaAction(kind: PaActionKind.Subscribe_event),
        ],
        providers: Opt.some(@[provider]),
      )
    )
  )
  scopes.add(
    toScope(
      RuntimeControlScope(
        runtime: runtimeId,
        contract: rcContract(),
        methods: Opt.some(@[rcMethodRoot("describe_provider")]),
        providers: Opt.some(@[provider]),
      )
    )
  )
  canonicalOrder(scopes)
  ok(scopes)

proc grantsOn*(mgr: PinManager): bool =
  ## Under `allow-all` no grant is issued, and none is checked.
  mgr.authorityEnabled

proc issueViewGrant*(
    mgr: PinManager, view: string, backend: InstanceHandoffInfo
): Result[void, string] =
  ## [G975; plan §2.2 step 5] The view's automatic grant on its backend,
  ## recorded in `package-auto-grants.cbor` with the view as grantee and the
  ## backend's package, so the package's uninstall revokes it too.
  if not mgr.authorityEnabled:
    return ok()
  let scopes = ?viewGrantScopes($mgr.runtimeId, backend)
  let target = Address(runtime_instance_id: $mgr.runtimeId, module_instance_id: view)
  withLock mgr.issueLock:
    let g = runtimeIssueProtectedGrant(mgr.rt, AutoGrantSource, target, scopes)
    if g.isErr:
      return err("the view's grant: " & $g.error.code & " " & g.error.detail)
    var recorded: Result[void, string]
    withLock mgr.lock:
      recorded = recordAutoGrants(
        Session(dir: $mgr.sessionDir), view, @[g.get.grant_id], backend.package
      )
    if recorded.isErr:
      discard runtimeRevokeProtectedGrant(mgr.rt, AutoGrantSource, g.get.grant_id)
      return err("the view's grant was not recorded: " & recorded.error)
    logInfo(
      "view pair: issued view grant " & g.get.grant_id & " to " & view & " on " &
        backend.instance
    )
  ok()

proc viewGrantsOf*(mgr: PinManager, view: string): Result[seq[string], string] =
  withLock mgr.lock:
    let cur = ?readAutoGrants(Session(dir: $mgr.sessionDir))
    return ok(cur.getOrDefault(view))

proc revokeGrantsOf*(mgr: PinManager, instance: string): Result[void, string] =
  ## Every recorded automatic grant to `instance`, revoked and dropped.
  let r = revokeAutoGrants(mgr, instance, "", 0, -1)
  if r.isErr:
    return err(r.error[1])
  ok()

proc statusDoc(mgr: PinManager): seq[(string, bool, string)] =
  ## Under `statusLock`.
  let v = decodeCbor(bytesOf(mgr.status))
  if v.isErr or v.get.kind != ckMap:
    return
  for (k, x) in v.get.entries:
    if k.kind == ckText and x.kind == ckArray and x.items.len == 2 and x.items[0].isBool and
        x.items[1].kind == ckText:
      result.add((k.text, x.items[0].asBool, x.items[1].text))

proc setPairStatus*(mgr: PinManager, pair: string, usable: bool, reason = "") =
  ## [G975] This run's view of `pair`; usable once its view's input is set.
  withLock mgr.statusLock:
    var entries: seq[(CborValue, CborValue)]
    for (p, u, r) in mgr.statusDoc:
      if p != pair:
        entries.add((cbor(p), CborValue(kind: ckArray, items: @[cbor(u), cbor(r)])))
    entries.add(
      (cbor(pair), CborValue(kind: ckArray, items: @[cbor(usable), cbor(reason)]))
    )
    freeBuf(mgr.status)
    mgr.status = allocBuf(encodeCbor(CborValue(kind: ckMap, entries: entries)))

proc dropPairStatus*(mgr: PinManager, pair: string) =
  withLock mgr.statusLock:
    var entries: seq[(CborValue, CborValue)]
    for (p, u, r) in mgr.statusDoc:
      if p != pair:
        entries.add((cbor(p), CborValue(kind: ckArray, items: @[cbor(u), cbor(r)])))
    freeBuf(mgr.status)
    mgr.status = allocBuf(encodeCbor(CborValue(kind: ckMap, entries: entries)))

proc pairStatusOf*(mgr: PinManager, pair: string): (bool, string) =
  ## Not usable until this run set its view's input.
  withLock mgr.statusLock:
    for (p, u, r) in mgr.statusDoc:
      if p == pair:
        return (u, r)
  (false, "not checked yet in this run")

{.pop.}
