## Online `package_manager` protected-input reloader ([IMPL-DECISION G966], the
## owner's O-BC1 of 2026-12-06, on core's replaceProtected, G965).
##
## Supports owner-only `reload-package-trust` (monotonically additive trust
## updates only; withdrawals require a full `logosd` restart per [I179]) and
## `reload-package-catalog` (updating the pinned `{ storage, object, digest }`).
## Both validate all inputs and `decodePmInput` before persisting or stopping
## `package_manager`, then run:
##   stop_module("package_manager") -> runtimeReplaceProtectedInput -> start_module("package_manager")
## leaving all other running modules untouched.

{.push raises: [], gcsafe.}

import std/[locks, os]
import results
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/outcome
import logos_core/durable
import logos_core/pm/input
import logos_core/runtime/host
import ./[config, session, trustfile]

export results

type
  SharedBuf = object
    data: ptr UncheckedArray[byte]
    len: int

  PmReloaderObj = object
    lock: Lock
    rt: ptr LogosRuntimeHandle
    sessionDir: cstring
    curTrustBytes: SharedBuf
    curPmInputBytes: SharedBuf
    evidenceKeysCbor: SharedBuf

  PmReloader* = ptr PmReloaderObj

  TrustReloadPlan* = object
    previousRevision*: uint64
    revision*: uint64
    anchors*: uint32
    prevTrustPresent*: bool
    prevTrustBytes*: seq[byte]
    prevMark*: Opt[LcnTrustMark]
    nextTrust*: LcnPackageTrust
    nextState*: TrustFileState ## what the mark records once the swap is done
    trustBytes*: seq[byte]
    pmInputBytes*: seq[byte]

  CatalogReloadPlan* = object
    storage*: string
    `object`*: seq[byte]
    digest*: seq[byte]
    prevConfigBytes*: seq[byte]
    nextConfigBytes*: seq[byte]
    pmInputBytes*: seq[byte]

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

proc encodeEvidenceKeys(keys: openArray[seq[byte]]): seq[byte] =
  var items: seq[CborValue]
  for k in keys:
    items.add(cbor(k))
  encodeCbor(CborValue(kind: ckArray, items: items))

proc decodeEvidenceKeys(bytes: openArray[byte]): seq[seq[byte]] =
  if bytes.len == 0:
    return @[]
  let v = decodeCbor(bytes).valueOr:
    return @[]
  if v.kind != ckArray:
    return @[]
  for item in v.items:
    if item.kind == ckBytes:
      result.add(item.bytes)

proc newPmReloader*(
    s: Session,
    rt: ptr LogosRuntimeHandle,
    trust: TrustFileState,
    pmInputBytes: openArray[byte],
    evidenceKeys: openArray[seq[byte]],
): Result[PmReloader, string] =
  let trustBytes = trust.file.encode.valueOr:
    return err("pm reloader: trust file does not encode: " & error)
  let rel = cast[PmReloader](allocShared0(sizeof(PmReloaderObj)))
  initLock(rel.lock)
  rel.rt = rt
  rel.sessionDir = allocText(s.dir)
  rel.curTrustBytes = allocBuf(trustBytes)
  rel.curPmInputBytes = allocBuf(pmInputBytes)
  rel.evidenceKeysCbor = allocBuf(encodeEvidenceKeys(evidenceKeys))
  ok(rel)

proc freePmReloader*(rel: PmReloader) =
  if rel == nil:
    return
  freeBuf(rel.curTrustBytes)
  freeBuf(rel.curPmInputBytes)
  freeBuf(rel.evidenceKeysCbor)
  freeText(rel.sessionDir)
  deinitLock(rel.lock)
  deallocShared(rel)

proc lockReloader*(rel: PmReloader) =
  acquire(rel.lock)

proc unlockReloader*(rel: PmReloader) =
  release(rel.lock)

proc rtOf*(rel: PmReloader): ptr LogosRuntimeHandle =
  if rel == nil: nil else: rel.rt

proc currentTrustCbor*(rel: PmReloader): Result[seq[byte], (ErrorCode, string)] =
  ## Returns the canonical `trust.cbor` bytes currently in force.
  if rel == nil:
    return err((ecNotReady, "package_manager is not configured in this session"))
  acquire(rel.lock)
  defer:
    release(rel.lock)
  ok(bytesOf(rel.curTrustBytes))

proc replaceMapField(
    cborBytes: openArray[byte], key: string, newVal: CborValue
): Result[seq[byte], string] =
  let v = decodeCbor(cborBytes).valueOr:
    return err("protected input does not decode: " & $error)
  if v.kind != ckMap:
    return err("protected input is not a CBOR map")
  var entries: seq[CborEntry]
  var replaced = false
  for (k, val) in v.entries:
    if k.kind == ckText and k.text == key:
      entries.add((k, newVal))
      replaced = true
    else:
      entries.add((k, val))
  if not replaced:
    entries.add((cbor(key), newVal))
  ok(encodeCbor(cborMap(entries)))

proc prepareTrustReload*(
    rel: PmReloader, newTrustBytes: openArray[byte]
): Result[TrustReloadPlan, (ErrorCode, string)] =
  ## Must be called with `rel.lock` held.
  ## Pure validation and staging (writes nothing to disk): validates
  ## `newTrustBytes`, enforces strictly monotonically additive updates
  ## (`checkAdditiveTrust`), verifies trust-mark continuity, and rebuilds and
  ## validates `pm_input`.
  if rel == nil:
    return err((ecNotReady, "package_manager is not configured in this session"))
  let s = Session(dir: $rel.sessionDir)
  let curTrust = decodeTrust(bytesOf(rel.curTrustBytes)).valueOr:
    return err((ecModule, "current trust state corrupt: " & error))
  let nextTrust = decodeTrust(newTrustBytes).valueOr:
    return err((ecInvalidParams, "invalid trust.cbor: " & error))
  let evKeys = decodeEvidenceKeys(bytesOf(rel.evidenceKeysCbor))
  discard validateTrust(nextTrust, evKeys).valueOr:
    return err((ecInvalidParams, "trust validation failed: " & error))
  checkOnlineTrust(curTrust, nextTrust).isOkOr:
    return err((ecInvalidParams, error))
  let canonicalTrustBytes = nextTrust.encode.valueOr:
    return err((ecModule, "failed to encode trust file: " & error))
  let nextState = TrustFileState(
    file: nextTrust, digest: @(blake3(canonicalTrustBytes)), present: true
  )
  let mark = readMark(s).valueOr:
    return err((ecModule, "failed to read trust mark: " & error))
  let cont = decide(nextState, mark).valueOr:
    return err((ecInvalidParams, error))
  if cont != cAdvance:
    return err((ecInvalidParams, "trust continuity did not advance"))
  # Fable's replaceProtected review, finding 6: an offline edit of trust.cbor
  # that waits for a restart is never overwritten in silence. The file on disk
  # must be the trust in force (or both the floor, with no file).
  let disk = readTrust(s).valueOr:
    return err(
      (
        ecInvalidParams,
        "trust.cbor on disk does not read (" & error &
          "), so an offline edit waits for a restart; restart logosd or undo the edit before reloading online",
      )
    )
  let diskCanonical = disk.file.encode.valueOr:
    return err((ecModule, "failed to encode trust.cbor on disk: " & error))
  if diskCanonical != bytesOf(rel.curTrustBytes):
    return err(
      (
        ecInvalidParams,
        "trust.cbor on disk (revision " & $disk.file.revision &
          ") is not the trust in force (revision " & $curTrust.revision &
          "): an offline edit waits for a restart; restart logosd to apply it, or undo it, before reloading online",
      )
    )
  let prevDiskTrust = readSessionFile(s.dir / TrustName, MaxTrustBytes).valueOr:
    return err((ecModule, "failed to read existing trust.cbor: " & error))
  let newPmInput = replaceMapField(
    bytesOf(rel.curPmInputBytes), "trust", cbor(canonicalTrustBytes)
  ).valueOr:
    return err((ecModule, error))
  discard decodePmInput(newPmInput).valueOr:
    return err((ecInvalidParams, "updated pm_input rejected: " & error))
  ok(
    TrustReloadPlan(
      previousRevision: curTrust.revision,
      revision: nextTrust.revision,
      anchors: uint32(nextTrust.signing.anchors.len),
      prevTrustPresent: prevDiskTrust.isSome,
      prevTrustBytes:
        if prevDiskTrust.isSome:
          prevDiskTrust.get
        else:
          bytesOf(rel.curTrustBytes),
      prevMark: mark,
      nextTrust: nextTrust,
      nextState: nextState,
      trustBytes: canonicalTrustBytes,
      pmInputBytes: newPmInput,
    )
  )

proc rollbackTrustPlan*(rel: PmReloader, plan: TrustReloadPlan): Result[void, string] =
  ## Puts back the previous `trust.cbor` when the swap fails after
  ## `persistTrustPlan`, so a retry is never wedged. The mark was not written
  ## yet (`markTrustPlan` comes after the swap), so it never goes down
  ## (Fable's replaceProtected review, finding 4; PM l.402).
  if rel == nil:
    return ok()
  let s = Session(dir: $rel.sessionDir)
  if plan.prevTrustPresent:
    ?writeAtomic(s.dir, TrustName, plan.prevTrustBytes)
  else:
    try:
      if fileExists(s.dir / TrustName):
        removeFile(s.dir / TrustName)
    except OSError as e:
      return err("failed to remove trust.cbor: " & e.msg)
  ok()

proc persistTrustPlan*(
    rel: PmReloader, plan: TrustReloadPlan
): Result[void, (ErrorCode, string)] =
  ## Must be called with `rel.lock` held AFTER `package_manager` is `unloaded`.
  ## Writes `trust.cbor` only. The order is file, swap, mark: a crash between
  ## the last two leaves a newer file with an older mark, which every start
  ## accepts as an advance (finding 4).
  if rel == nil:
    return err((ecNotReady, "package_manager is not configured in this session"))
  let s = Session(dir: $rel.sessionDir)
  discard writeTrustFile(s, plan.nextTrust).valueOr:
    return err((ecModule, "failed to persist trust.cbor: " & error))
  ok()

proc markTrustPlan*(rel: PmReloader, plan: TrustReloadPlan): Result[void, string] =
  ## After a good swap: advance `trust-mark.cbor` to the new revision.
  if rel == nil:
    return err("package_manager is not configured in this session")
  writeMark(Session(dir: $rel.sessionDir), plan.nextState)

proc prepareCatalogReload*(
    rel: PmReloader,
    storage: string,
    obj, digest: openArray[byte],
    expectedConfigDigest = Opt.none(array[32, byte]),
): Result[CatalogReloadPlan, (ErrorCode, string)] =
  ## Must be called with `rel.lock` held.
  ## Pure validation and staging (fail-closed, writes nothing to disk):
  ## validates `{ storage, object, digest }`, checks optional daemon-config
  ## digest conflict guard, rebuilds and validates `pm_input`, and reads +
  ## validates + encodes the updated `daemon-config.cbor`.
  if rel == nil:
    return err((ecNotReady, "package_manager is not configured in this session"))
  if storage.len == 0 or storage.len > 128:
    return err((ecInvalidParams, "catalog storage binding name is 1 to 128 bytes"))
  if obj.len == 0 or obj.len > 4096:
    return err((ecInvalidParams, "catalog object locator is 1 to 4096 bytes"))
  if digest.len != 32:
    return err((ecInvalidParams, "catalog digest must be 32 bytes (BLAKE3-256)"))
  let catalogVal = cborMap(
    (cbor("storage"), cbor(storage)),
    (cbor("object"), cbor(@obj)),
    (cbor("digest"), cbor(@digest)),
  )
  let newPmInput = replaceMapField(bytesOf(rel.curPmInputBytes), "catalog", catalogVal).valueOr:
    return err((ecModule, error))
  discard decodePmInput(newPmInput).valueOr:
    return err((ecInvalidParams, "updated pm_input rejected: " & error))
  # Fail-closed validation and staging of daemon-config.cbor persistence.
  let s = Session(dir: $rel.sessionDir)
  let (curDc, prevCfgBytes) = readDaemonConfig(s).valueOr:
    return err((ecModule, "failed to read daemon-config.cbor: " & error))
  if expectedConfigDigest.isSome and blake3(prevCfgBytes) != expectedConfigDigest.get:
    return err(
      (
        ecNotReady,
        "conflict: daemon-config.cbor modified on disk since logosd started or last wrote it; restart logosd to apply offline edits",
      )
    )
  if curDc.package_manager.isNone:
    return err((ecNotReady, "daemon-config.cbor has no package_manager section"))
  var nextDc = curDc
  var pm = nextDc.package_manager.get
  pm.catalog = daemon_config_types.LcnPmCatalogRef(
    storage: storage, `object`: @obj, digest: @digest
  )
  nextDc.package_manager = Opt.some(pm)
  let nextCfgBytes = nextDc.encode.valueOr:
    return err((ecModule, "failed to encode updated daemon-config.cbor: " & error))
  ok(
    CatalogReloadPlan(
      storage: storage,
      `object`: @obj,
      digest: @digest,
      prevConfigBytes: prevCfgBytes,
      nextConfigBytes: nextCfgBytes,
      pmInputBytes: newPmInput,
    )
  )

proc persistCatalogPlan*(
    rel: PmReloader, plan: CatalogReloadPlan
): Result[void, (ErrorCode, string)] =
  ## Must be called with `rel.lock` held AFTER `package_manager` is `unloaded`.
  if rel == nil:
    return err((ecNotReady, "package_manager is not configured in this session"))
  let s = Session(dir: $rel.sessionDir)
  writeAtomic(s.dir, DaemonConfigName, plan.nextConfigBytes).isOkOr:
    return err((ecModule, "failed to persist daemon-config.cbor: " & error))
  ok()

proc rollbackCatalogPlan*(
    rel: PmReloader, plan: CatalogReloadPlan
): Result[void, string] =
  ## Puts back `daemon-config.cbor` if `applyProtectedInput` fails.
  if rel == nil:
    return ok()
  let s = Session(dir: $rel.sessionDir)
  writeAtomic(s.dir, DaemonConfigName, plan.prevConfigBytes)

proc applyProtectedInput*(
    rel: PmReloader, newPmInput: openArray[byte]
): Result[void, (ErrorCode, string)] =
  ## Must be called with `rel.lock` held while `package_manager` is `unloaded`.
  let r = runtimeReplaceProtectedInput(rel.rt, PmInstance, newPmInput)
  if r.isErr:
    return err((r.error.code, r.error.message))
  ok()

proc commitTrustReload*(rel: PmReloader, trustBytes, pmInputBytes: openArray[byte]) =
  ## Must be called with `rel.lock` held after `applyProtectedInput` succeeds.
  freeBuf(rel.curTrustBytes)
  rel.curTrustBytes = allocBuf(trustBytes)
  freeBuf(rel.curPmInputBytes)
  rel.curPmInputBytes = allocBuf(pmInputBytes)

proc commitCatalogReload*(rel: PmReloader, pmInputBytes: openArray[byte]) =
  ## Must be called with `rel.lock` held after `applyProtectedInput` succeeds.
  freeBuf(rel.curPmInputBytes)
  rel.curPmInputBytes = allocBuf(pmInputBytes)

{.pop.}
