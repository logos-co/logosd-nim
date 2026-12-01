## Durable runtime package pins & Option 2 auto-grants (Tier 5 step 5-8;
## RUNTIME l.3483-3490; BCP l.387; CA l.688). docs/DAEMON.md.
##
## - `state/package-pins.cbor` (mode 0600, `package_pins.cddl`): exact package
##   pins recorded before `create_module` (`logosctl module create --package`).
##   Enforces all safety rules online and on startup replay.
## - `state/package-auto-grants.cbor` (mode 0600): durable index mapping each
##   package-backed instance created via `logosctl` to the protected grants
##   issued for it under `capability-authority` (source
##   `"logosd.runtime-package-grants"`).
## - `PinManager`: shared-heap state (refc-safe) holding the retire worker
##   thread so `onRetireHook` (which runs on the Runtime thread) never calls
##   into the Runtime or Capability Authority synchronously.

{.push raises: [], gcsafe.}

import std/[algorithm, locks, sequtils, sets, strutils, tables, times]
import results
import logos_sdk_common/base/perthread
import logos_sdk_common/cbor
import logos_sdk_common/iface/[names, outcome]
from logos_sdk_common/pins import CommitmentModelId, HashProfileId, HashSuiteId
import logos_core/durable
import logos_core/authority/scopes
import logos_core/runtime/[host, records]
import ./[config, logging, package_pins_types, session]

export results, package_pins_types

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
    policyModules*: HashSet[string]

  SharedBuf = object
    data: ptr UncheckedArray[byte]
    len: int

  RetireNode = object
    instance: cstring
    next: ptr RetireNode

  PinManagerObj = object
    lock: Lock
    rt: ptr LogosRuntimeHandle
    sessionDir: cstring
    runtimeId: cstring
    ctxCbor: SharedBuf
    authorityEnabled: bool
    cliComposed: bool
    replayed: bool
    retireLock: Lock
    retireCond: Cond
    retireHead, retireTail: ptr RetireNode
    retireStopping: bool
    retireStarted: bool
    retireThread: Thread[PinManager]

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
    policyModules: policyNamedModules(dc),
  )

proc encodeContext(ctx: PinValidationContext): seq[byte] =
  var conf = ctx.configuredModules.toSeq
  conf.sort()
  var pol = ctx.policyModules.toSeq
  pol.sort()
  var cItems, pItems: seq[CborValue]
  for x in conf:
    cItems.add(cbor(x))
  for x in pol:
    pItems.add(cbor(x))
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
    if item.kind == ckText:
      ctx.policyModules.incl(item.text)
  ok(ctx)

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
        " is already configured in daemon-config (modules or declarations)"
    )
  if module in ctx.policyModules:
    return err(
      "module " & module &
        " is named by a modules selector in policy.rules; runtime package pins " &
        "cannot bind policy-named modules"
    )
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
  var sorted = doc
  sorted.format = PackagePinsFormat
  sorted.pins.sort(
    proc(a, b: LcnPackagePinEntry): int =
      cmp(a.module, b.module)
  )
  ?checkPinsDoc(sorted)
  let bytes = sorted.encode.valueOr:
    return err("package-pins.cbor does not encode: " & error)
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

proc readAutoGrants(s: Session): Result[Table[string, seq[string]], string] =
  var res = initTable[string, seq[string]]()
  let raw = ?readSessionFile(s.packageAutoGrantsPath, MaxAutoGrantsBytes)
  if raw.isNone:
    return ok(res)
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
      res[entry.key.text] = gids
  ok(res)

proc writeAutoGrants(
    s: Session, entries: Table[string, seq[string]]
): Result[void, string] =
  var keys = entries.keys.toSeq
  keys.sort()
  var mapEntries: seq[CborEntry]
  for k in keys:
    let gids = entries.getOrDefault(k)
    if gids.len == 0:
      continue
    var items: seq[CborValue]
    for g in gids:
      items.add(cbor(g))
    mapEntries.add((cbor(k), CborValue(kind: ckArray, items: items)))
  let doc = cborMap(
    (cbor("format"), cbor(AutoGrantsFormat)), (cbor("entries"), cborMap(mapEntries))
  )
  let bytes = encodeCbor(doc)
  ensurePrivateDir(s.stateDir).isOkOr:
    return err("state directory: " & error)
  writeAtomic(s.stateDir, PackageAutoGrantsName, bytes)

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

# Background retire/revocation worker -----------------------------------------

proc popRetire(mgr: PinManager): Opt[string] =
  acquire(mgr.retireLock)
  while mgr.retireHead == nil and not mgr.retireStopping:
    wait(mgr.retireCond, mgr.retireLock)
  let node = mgr.retireHead
  if node != nil:
    mgr.retireHead = node.next
    if mgr.retireHead == nil:
      mgr.retireTail = nil
  release(mgr.retireLock)
  if node == nil:
    return Opt.none(string)
  let inst = $node.instance
  deallocShared(node.instance)
  deallocShared(node)
  Opt.some(inst)

proc revokeInstanceGrants(mgr: PinManager, instance: string) =
  let s = Session(dir: $mgr.sessionDir)
  var grantIds: seq[string]
  withLock mgr.lock:
    let cur = readAutoGrants(s)
    if cur.isOk:
      var tbl = cur.get
      if instance in tbl:
        grantIds = tbl.getOrDefault(instance)
        tbl.del(instance)
        let wr = writeAutoGrants(s, tbl)
        if wr.isErr:
          logWarn(
            "package auto-grant: could not update auto-grants store on retire of " &
              instance & ": " & wr.error
          )
  for gid in grantIds:
    let r = runtimeRevokeProtectedGrant(
      mgr.rt, AutoGrantSource, gid, Opt.some("instance retired: " & instance)
    )
    if r.isOk:
      logInfo("package auto-grant: revoked grant " & gid & " on retire of " & instance)
    else:
      logWarn(
        "package auto-grant: revoke of grant " & gid & " on retire of " & instance &
          " returned " & $r.error.code & " " & r.error.detail
      )

proc retireWorkerMain(mgr: PinManager) {.thread.} =
  while true:
    let next = popRetire(mgr)
    if next.isNone:
      break
    revokeInstanceGrants(mgr, next.get)
  releasePerThread()

proc onRetireHook*(data: pointer, instance: string) {.nimcall, gcsafe, raises: [].} =
  ## [5-8] Runtime thread callback (`runtimeSetOnRetire`): NEVER calls into the
  ## Runtime or Capability Authority synchronously; only enqueues `instance`
  ## onto the background revocation worker thread.
  if data == nil:
    return
  let mgr = cast[PinManager](data)
  let node = cast[ptr RetireNode](allocShared0(sizeof(RetireNode)))
  node.instance = allocText(instance)
  withLock mgr.retireLock:
    if mgr.retireStopping:
      deallocShared(node.instance)
      deallocShared(node)
      return
    if mgr.retireTail == nil:
      mgr.retireHead = node
      mgr.retireTail = node
    else:
      mgr.retireTail.next = node
      mgr.retireTail = node
    signal(mgr.retireCond)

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
  ## Validates durable pin & auto-grant files (fail closed on corruption) and
  ## spawns the background retire revocation worker.
  discard ?readPackagePins(s)
  discard ?readAutoGrants(s)
  let ctxBytes = encodeContext(pinContext(dc))
  let mgr = cast[PinManager](allocShared0(sizeof(PinManagerObj)))
  initLock(mgr.lock)
  initLock(mgr.retireLock)
  initCond(mgr.retireCond)
  mgr.rt = rt
  mgr.sessionDir = allocText(s.dir)
  mgr.runtimeId = allocText(dc.runtime.runtime_instance_id)
  mgr.ctxCbor = allocBuf(ctxBytes)
  mgr.authorityEnabled = dc.policy.kind == LcnDcPolicyKind.Capability_authority
  mgr.cliComposed = cliComposed
  try:
    createThread(mgr.retireThread, retireWorkerMain, mgr)
    mgr.retireStarted = true
  except ResourceExhaustedError as e:
    freeBuf(mgr.ctxCbor)
    freeText(mgr.sessionDir)
    freeText(mgr.runtimeId)
    deinitCond(mgr.retireCond)
    deinitLock(mgr.retireLock)
    deinitLock(mgr.lock)
    deallocShared(mgr)
    return err("cannot start retire revocation worker thread: " & e.msg)
  ok(mgr)

proc stopPinManager*(mgr: PinManager) =
  ## Stops and joins the background retire revocation worker (idempotent).
  ## Call BEFORE `runtimeDestroy(rt)`.
  if mgr == nil:
    return
  var started = false
  withLock mgr.retireLock:
    mgr.retireStopping = true
    started = mgr.retireStarted
    mgr.retireStarted = false
    broadcast(mgr.retireCond)
  if started:
    joinThread(mgr.retireThread)

proc freePinManager*(mgr: PinManager) =
  if mgr == nil:
    return
  stopPinManager(mgr)
  withLock mgr.retireLock:
    var p = mgr.retireHead
    mgr.retireHead = nil
    mgr.retireTail = nil
    while p != nil:
      let next = p.next
      deallocShared(p.instance)
      deallocShared(p)
      p = next
  freeBuf(mgr.ctxCbor)
  freeText(mgr.sessionDir)
  freeText(mgr.runtimeId)
  deinitCond(mgr.retireCond)
  deinitLock(mgr.retireLock)
  deinitLock(mgr.lock)
  deallocShared(mgr)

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
      let r = runtimeSetPackagePin(
        mgr.rt, p.module, p.package, p.version, persistentState = true
      )
      if int64(r.code) != 0:
        let msg =
          if r.message != nil:
            $r.message
          else:
            ""
        logWarn(
          "package pins: failed to replay pin for " & p.module & " (" & p.package & "@" &
            p.version & "): " & msg
        )
      else:
        logInfo(
          "package pins: replayed pin " & p.module & " -> " & p.package & "@" & p.version
        )
    mgr.replayed = true

proc setRuntimePin*(
    mgr: PinManager, module, package, version: string, uid: uint32, pid: int32
): Result[void, (ErrorCode, string)] =
  ## Enforces all safety rules, atomically writes `state/package-pins.cbor`
  ## (incrementing revision) BEFORE registering the pin in the Runtime engine.
  if mgr == nil:
    return err((ecNotReady, "runtime package pins are not available"))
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
    var doc = readPackagePins(s).valueOr:
      return err((ecModule, error))
    checkPinAllowed(ctx, doc.pins, module, package, version).isOkOr:
      return err((ecInvalidParams, error))
    let entry = LcnPackagePinEntry(
      module: module,
      package: package,
      version: version,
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
    let r =
      runtimeSetPackagePin(mgr.rt, module, package, version, persistentState = true)
    if int64(r.code) != 0:
      let code = errorCode(int64(r.code)).get(ecModule)
      let msg =
        if r.message != nil:
          $r.message
        else:
          $code
      return err((code, msg))
    logInfo(
      "package pin: module " & module & " -> " & package & "@" & version & " (rev " &
        $doc.revision & ") from uid " & $uid & " pid " & $pid
    )
  ok()

proc onInstanceCreated*(mgr: PinManager, instance: string) =
  ## [5-8 Option 2] Called after `create_module` succeeds on the ctl worker
  ## thread: detects package-backed instances via `runtimeInstanceHandoff`,
  ## issues protected grants (source `"logosd.runtime-package-grants"`), and
  ## records them durably for automatic revocation on retire.
  if mgr == nil or not mgr.authorityEnabled:
    return
  let hRes = runtimeInstanceHandoff(mgr.rt, instance)
  if hRes.isErr or not hRes.get.resolved:
    return
  let s = Session(dir: $mgr.sessionDir)
  var alreadyTracked = false
  withLock mgr.lock:
    let cur = readAutoGrants(s)
    if cur.isOk and instance in cur.get and cur.get.getOrDefault(instance).len > 0:
      alreadyTracked = true
  if alreadyTracked:
    return
  let grantIds = issueAutoGrantsFor(mgr.rt, $mgr.runtimeId, mgr.cliComposed, hRes.get)
  if grantIds.len == 0:
    return
  withLock mgr.lock:
    let cur = readAutoGrants(s)
    var tbl =
      if cur.isOk:
        cur.get
      else:
        initTable[string, seq[string]]()
    tbl[instance] = grantIds
    let wr = writeAutoGrants(s, tbl)
    if wr.isErr:
      logWarn(
        "package auto-grant: failed to persist grant tracking for " & instance & ": " &
          wr.error
      )

{.pop.}
