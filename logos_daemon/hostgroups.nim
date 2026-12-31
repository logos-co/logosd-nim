## Durable runtime host-group admissions, recovery accounting, and quarantine
## management (Phase 4 Step D2; G1241, G1243, G1245, G1246; D2-C4, D2-C5, D2-C6).
##
## - `state/host-groups.cbor` (mode 0600, `host_groups.cddl`,
##   `logos-core-nim.host-groups.v1`): canonically sorted runtime admissions,
##   shared-failure recovery episodes, and quarantine records.
## - `HostGroupManager`: refc/ORC-safe shared-heap state holding `groupLock`
##   (taken AFTER `pinGate` and AFTER `installLock`, BEFORE `PinManager.lock`)
##   and leaf `snapshotLock` (never takes any other lock, never held across I/O
##   or RPC).
## - Zero trusted-native list access (`basecamp-refactor-plan.md` §1.2):
##   admission only updates `state/host-groups.cbor` and core's
##   `SharedGroupRegistry` (`runtimeUpdateHostGroup`).

{.push raises: [], gcsafe.}

import std/[algorithm, locks, os, sequtils, sets, strutils, times]
import results
import logos_sdk_common/cbor
import logos_sdk_common/iface/names
from logos_sdk_common/pins import CommitmentModelId, HashProfileId, HashSuiteId
import logos_core/durable
import logos_core/package/manifest
import logos_core/pm/[installed, store]
from logos_core/permissions import PermissionSetting
from logos_core/runtime/plumbing import
  EngineError, HostGroupLiveStatus, InstanceHandoffInfo
from logos_core/runtime/records import checkPackagePin, PackagePin
import logos_core/runtime/host
import ./[config, host_groups_types, session]

export results, host_groups_types

const
  HostGroupsFormat* = "logos-core-nim.host-groups.v1"
  MaxHostGroupsBytes* = 4 * 1024 * 1024

type
  SharedBuf = object
    data: ptr UncheckedArray[byte]
    len: int

  HostGroupManagerObj = object
    groupLock: Lock
      ## Serializes online admit/remove/quarantine/store writes and `stopping`
      ## latches; taken AFTER `pinGate` and `installLock`, BEFORE `PinManager.lock`.
    snapshotLock: Lock
      ## Leaf lock protecting read-only snapshots (`admittedModsCbor`,
      ## `groupHostProgSignersCbor`, `groupNamesCbor`); NEVER acquires another
      ## lock, NEVER held across I/O or RPC.
    rt: ptr LogosRuntimeHandle
    sessionDir: cstring
    pmStateDir: cstring
    runtimeId: cstring
    intentsModule: cstring
    allowRuntimePins: bool
    defaultStopDeadlineMs: uint32
    configuredModulesCbor: SharedBuf
    groupsConfigCbor: SharedBuf
    stoppingGroupsCbor: SharedBuf
    admittedModsCbor: SharedBuf
    groupHostProgSignersCbor: SharedBuf
    groupNamesCbor: SharedBuf

  HostGroupManager* = ptr HostGroupManagerObj

# Shared memory helpers (refc & ORC safe) --------------------------------------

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

proc encodeTextSet(xs: HashSet[string]): seq[byte] =
  var sorted = xs.toSeq
  sorted.sort()
  var items: seq[CborValue]
  for x in sorted:
    items.add(cbor(x))
  encodeCbor(CborValue(kind: ckArray, items: items))

proc decodeTextSet(bytes: openArray[byte]): HashSet[string] =
  if bytes.len == 0:
    return
  let v = decodeCbor(bytes)
  if v.isErr or v.get.kind != ckArray:
    return
  for item in v.get.items:
    if item.kind == ckText:
      result.incl(item.text)

proc decodeTextList(bytes: openArray[byte]): seq[string] =
  if bytes.len == 0:
    return
  let v = decodeCbor(bytes)
  if v.isErr or v.get.kind != ckArray:
    return
  for item in v.get.items:
    if item.kind == ckText:
      result.add(item.text)

proc encodePairs(xs: openArray[(string, string)]): seq[byte] =
  var items: seq[CborValue]
  for (a, b) in xs:
    items.add(cborArray([cbor(a), cbor(b)]))
  encodeCbor(CborValue(kind: ckArray, items: items))

proc encodeModSigners(xs: openArray[(string, seq[byte])]): seq[byte] =
  var items: seq[CborValue]
  for (m, sk) in xs:
    items.add(cborArray([cbor(m), cbor(sk)]))
  encodeCbor(CborValue(kind: ckArray, items: items))

proc encodeGroupConfigs(gs: openArray[HostGroupSettings]): seq[byte] =
  var arr: seq[CborValue]
  for g in gs:
    var cArr: seq[CborValue]
    for c in g.controls:
      cArr.add(cborArray([cbor(c.permission), cbor(c.constraints)]))
    var mArr: seq[CborValue]
    for m in g.members:
      var kind = 0'u64
      var idBytes: seq[byte]
      if m.signer.isSome:
        kind = 1'u64
        idBytes = m.signer.get
      elif m.bootstrap_digest.isSome:
        kind = 2'u64
        idBytes = m.bootstrap_digest.get
      mArr.add(cborArray([cbor(m.module), cbor(kind), cbor(idBytes)]))
    let hasProg = g.program.isSome
    let progVal = if hasProg: g.program.get else: ""
    let hasBm = g.bootstrapMember.isSome
    let bmVal = if hasBm: g.bootstrapMember.get else: ""
    let r = g.recovery
    let rArr = cborArray(
      [
        cbor(uint64(ord(r.mode))),
        cbor(uint64(r.settleMs)),
        cbor(uint64(r.crashWindowMs)),
        cbor(uint64(r.maxGroupRestarts)),
        cbor(uint64(r.quarantineAfter)),
        cbor(uint64(r.backoffInitialMs)),
        cbor(uint64(r.backoffMaxMs)),
      ]
    )
    arr.add(
      cborArray(
        [
          cbor(g.name),
          cbor(hasProg),
          cbor(progVal),
          cborArray(cArr),
          cbor(hasBm),
          cbor(bmVal),
          cborArray(mArr),
          cbor(g.allowSoloFallback),
          cbor(g.allowRuntimeAdmission),
          rArr,
        ]
      )
    )
  encodeCbor(cborArray(arr))

proc decodeGroupConfigs(bytes: openArray[byte]): seq[HostGroupSettings] =
  if bytes.len == 0:
    return
  let v = decodeCbor(bytes)
  if v.isErr or v.get.kind != ckArray:
    return
  for gNode in v.get.items:
    if gNode.kind != ckArray or gNode.items.len != 10:
      continue
    var g: HostGroupSettings
    g.name = gNode.items[0].getText.get("")
    if gNode.items[1].getBool.get(false):
      g.program = Opt.some(gNode.items[2].getText.get(""))
    if gNode.items[3].kind == ckArray:
      for cn in gNode.items[3].items:
        if cn.kind == ckArray and cn.items.len == 2:
          g.controls.add(
            LcnAppPermissionSetting(
              permission: cn.items[0].getText.get(""),
              constraints: cn.items[1].getBytes.get(@[]),
            )
          )
    if gNode.items[4].getBool.get(false):
      g.bootstrapMember = Opt.some(gNode.items[5].getText.get(""))
    if gNode.items[6].kind == ckArray:
      for mn in gNode.items[6].items:
        if mn.kind == ckArray and mn.items.len == 3:
          var m: LcnAppHostGroupMember
          m.module = mn.items[0].getText.get("")
          let k = mn.items[1].getUint64.get(0'u64)
          let idb = mn.items[2].getBytes.get(@[])
          if k == 1'u64:
            m.signer = Opt.some(idb)
          elif k == 2'u64:
            m.bootstrap_digest = Opt.some(idb)
          g.members.add(m)
    g.allowSoloFallback = gNode.items[7].getBool.get(false)
    g.allowRuntimeAdmission = gNode.items[8].getBool.get(false)
    let rNode = gNode.items[9]
    if rNode.kind == ckArray and rNode.items.len == 7:
      let mOrd = int(rNode.items[0].getUint64.get(0'u64))
      if mOrd >= ord(low(GroupRecoveryMode)) and mOrd <= ord(high(GroupRecoveryMode)):
        g.recovery.mode = GroupRecoveryMode(mOrd)
      g.recovery.settleMs = uint32(rNode.items[1].getUint64.get(DefaultGroupSettleMs))
      g.recovery.crashWindowMs =
        uint32(rNode.items[2].getUint64.get(DefaultGroupCrashWindowMs))
      g.recovery.maxGroupRestarts =
        uint32(rNode.items[3].getUint64.get(DefaultGroupMaxRestarts))
      g.recovery.quarantineAfter =
        uint32(rNode.items[4].getUint64.get(DefaultGroupQuarantineAfter))
      g.recovery.backoffInitialMs =
        uint32(rNode.items[5].getUint64.get(DefaultGroupBackoffInitialMs))
      g.recovery.backoffMaxMs =
        uint32(rNode.items[6].getUint64.get(DefaultGroupBackoffMaxMs))
    result.add(g)

proc nowMsHostGroups*(): uint64 =
  let t = getTime()
  uint64(toUnix(t) * 1000 + t.nanosecond div 1_000_000)

# Canonical ordering & validation helpers --------------------------------------

func cmpBytesLex(a, b: openArray[byte]): int =
  let n = min(a.len, b.len)
  for i in 0 ..< n:
    if a[i] < b[i]:
      return -1
    if a[i] > b[i]:
      return 1
  cmp(a.len, b.len)

func cmpAdmission*(a, b: LcnHostGroupAdmission): int =
  let c1 = cmp(a.group, b.group)
  if c1 != 0:
    return c1
  let c2 = cmp(a.module, b.module)
  if c2 != 0:
    return c2
  cmpBytesLex(a.signer, b.signer)

func cmpEpisode*(a, b: LcnHostGroupEpisode): int =
  cmp(a.group, b.group)

func cmpSuspect*(a, b: LcnHostGroupSuspect): int =
  let c1 = cmp(a.instance, b.instance)
  if c1 != 0:
    return c1
  cmp(a.module, b.module)

func cmpQuarantine*(a, b: LcnHostGroupQuarantine): int =
  let c1 = cmp(a.group, b.group)
  if c1 != 0:
    return c1
  let c2 = cmp(a.instance, b.instance)
  if c2 != 0:
    return c2
  cmp(a.module, b.module)

func checkHostGroupsStore*(doc: LcnHostGroupsStore): Result[void, string] =
  if doc.format != HostGroupsFormat:
    return err("unexpected host-groups store format " & doc.format)
  var seenIdentities = initHashSet[string]()
  for i, a in doc.admissions:
    if not isValidHostGroupName(a.group):
      return err("host-groups admission has invalid group name " & a.group)
    if a.module.isReservedModule or a.module.startsWith(SystemPrefix):
      return err("host-groups admission names reserved module " & a.module)
    checkModuleName(a.module, system = false).isOkOr:
      return err("host-groups admission " & a.module & ": " & error)
    if a.signer.len != PackageSignerKeyLen:
      return err(
        "host-groups admission " & a.module & ": signer must be " & $PackageSignerKeyLen &
          " bytes"
      )
    if a.package.isSome:
      let p = a.package.get
      checkPackagePin(PackagePin(package: p.package, version: p.version)).isOkOr:
        return err("host-groups admission " & a.module & " package: " & error)
    if i > 0 and cmpAdmission(doc.admissions[i - 1], a) >= 0:
      return err("host-groups admissions are not strictly ascending")
    let mk = hostGroupMemberKey(a.module, true, a.signer)
    if seenIdentities.containsOrIncl(mk):
      return
        err("host-groups admission duplicates (" & a.module & ", signer) across groups")
  if doc.recovery_episodes.isSome:
    let eps = doc.recovery_episodes.get
    for i, ep in eps:
      if not isValidHostGroupName(ep.group):
        return err("host-groups recovery episode has invalid group name " & ep.group)
      if i > 0 and cmpEpisode(eps[i - 1], ep) >= 0:
        return err("host-groups recovery_episodes are not strictly ascending")
      for j, s in ep.suspects:
        if s.instance.len == 0 or s.module.len == 0:
          return err("host-groups recovery suspect has empty instance or module")
        if j > 0 and cmpSuspect(ep.suspects[j - 1], s) >= 0:
          return err(
            "host-groups recovery suspects for " & ep.group &
              " are not strictly ascending"
          )
  if doc.quarantined.isSome:
    let qs = doc.quarantined.get
    for i, q in qs:
      if not isValidHostGroupName(q.group):
        return err("host-groups quarantine entry has invalid group name " & q.group)
      if q.instance.len == 0 or q.module.len == 0 or q.reason.len == 0:
        return err("host-groups quarantine entry has empty required field")
      if i > 0 and cmpQuarantine(qs[i - 1], q) >= 0:
        return err("host-groups quarantined list is not strictly ascending")
  ok()

proc readHostGroupsStore*(s: Session): Result[LcnHostGroupsStore, string] =
  ## [G1241] Reads `state/host-groups.cbor` (0600, owner-only, non-symlink);
  ## empty revision 0 when absent; fails closed on any error.
  let raw = ?readSessionFile(s.hostGroupsPath, MaxHostGroupsBytes)
  if raw.isNone:
    return
      ok(LcnHostGroupsStore(format: HostGroupsFormat, revision: 0'u64, admissions: @[]))
  let v = decodeCbor(raw.get).valueOr:
    return err("host-groups.cbor is not deterministic CBOR: " & $error)
  let doc = LcnHostGroupsStore.fromCbor(v).valueOr:
    return err("host-groups.cbor does not match lcn.host_groups_store: " & error)
  ?checkHostGroupsStore(doc)
  ok(doc)

proc writeHostGroupsStore*(s: Session, doc: LcnHostGroupsStore): Result[void, string] =
  ## Atomically writes `state/host-groups.cbor` (mode 0600 + fsync),
  ## canonically sorted.
  var sorted = doc
  sorted.format = HostGroupsFormat
  sorted.admissions.sort(cmpAdmission)
  if sorted.recovery_episodes.isSome:
    var eps = sorted.recovery_episodes.get
    if eps.len == 0:
      sorted.recovery_episodes = Opt.none(seq[LcnHostGroupEpisode])
    else:
      for ep in eps.mitems:
        ep.suspects.sort(cmpSuspect)
      eps.sort(cmpEpisode)
      sorted.recovery_episodes = Opt.some(eps)
  if sorted.quarantined.isSome:
    var qs = sorted.quarantined.get
    if qs.len == 0:
      sorted.quarantined = Opt.none(seq[LcnHostGroupQuarantine])
    else:
      qs.sort(cmpQuarantine)
      sorted.quarantined = Opt.some(qs)
  ?checkHostGroupsStore(sorted)
  let bytes = sorted.encode.valueOr:
    return err("host-groups.cbor does not encode: " & error)
  if bytes.len > MaxHostGroupsBytes:
    return
      err("host-groups.cbor would be larger than " & $MaxHostGroupsBytes & " bytes")
  ensurePrivateDir(s.stateDir).isOkOr:
    return err("state directory: " & error)
  writeAtomic(s.stateDir, HostGroupsName, bytes)

proc validateHostGroupsStore*(s: Session): Result[LcnHostGroupsStore, string] =
  ## Fail-closed validation of `state/host-groups.cbor` at startup and before
  ## offline `daemon config set`.
  readHostGroupsStore(s)

proc removeGroupAdmissionOffline*(
    s: Session, group, module: string, signer = Opt.none(seq[byte])
): Result[(bool, uint64), string] =
  ## Offline helper (`logosctl group remove --offline`): removes matching
  ## durable admissions (and quarantine records) for `(group, module, ?signer)`
  ## from `state/host-groups.cbor`. Caller holds session lock.
  var doc = ?readHostGroupsStore(s)
  var kept: seq[LcnHostGroupAdmission]
  var removed = false
  for a in doc.admissions:
    let matchSigner = signer.isNone or a.signer == signer.get
    if a.group == group and a.module == module and matchSigner:
      removed = true
    else:
      kept.add(a)
  if not removed:
    return ok((false, doc.revision))
  doc.admissions = kept
  if doc.quarantined.isSome:
    var keptQ: seq[LcnHostGroupQuarantine]
    for q in doc.quarantined.get:
      if not (q.group == group and q.module == module):
        keptQ.add(q)
    if keptQ.len > 0:
      doc.quarantined = Opt.some(keptQ)
    else:
      doc.quarantined = Opt.none(seq[LcnHostGroupQuarantine])
  inc doc.revision
  ?writeHostGroupsStore(s, doc)
  ok((true, doc.revision))

# Cryptographic signer & manifest-root verification (G1050; G1243) -------------

func matchesHandoffRecord(h: InstanceHandoffInfo, r: InstalledRecord): bool =
  let a = h.manifestCommitment
  let b = r.commitment
  a.commitmentModel == b.commitmentModel and a.hashProfile == b.hashProfile and
    a.hashSuite == b.hashSuite and a.schemaRoot == b.schemaRoot and
    a.schemaSubtreeRoot == b.schemaSubtreeRoot and a.valueRoot == b.valueRoot and
    h.signerProfile == r.signer.profile and h.signerPublicKey == @(r.signer.key)

proc verifyPackageSignerForAdmission*(
    mgr: HostGroupManager,
    module, package, version: string,
    signer: seq[byte],
    expectedRoot: Opt[seq[byte]],
    handoff: Opt[InstanceHandoffInfo],
): Result[void, string] =
  ## [G1050; G1243] Reads the verified `InstalledRecord` for `(package, version)`
  ## from `<pmStateDir>/install/` and proves exact 48-byte SLH-DSA-SHA2-192s
  ## signer match and manifest-root binding before runtime group admission.
  if mgr == nil:
    return err("host group manager is not available")
  if signer.len != PackageSignerKeyLen:
    return err("signer must be " & $PackageSignerKeyLen & " bytes")
  let pmStateDir = $mgr.pmStateDir
  if pmStateDir.len == 0:
    return err("package_manager is not configured in this session")
  let root = pmStateDir / InstallDir
  let indexBytes = block:
    let d = openDir(root).valueOr:
      return err("the Package Manager's installed store: " & error)
    defer:
      closeFd(d)
    readBelow(d, IndexName, MaxIndexBytes).valueOr:
      return err("the installed index: " & error.detail)
  let index = decodeIndex(indexBytes).valueOr:
    return err("the installed index: " & error)
  var foundEntry = Opt.none(IndexEntry)
  for e in index.records:
    if e.identity.package == package and e.identity.version == version:
      foundEntry = Opt.some(e)
      break
  if foundEntry.isNone:
    return err(package & "@" & version & " is not installed")
  let entry = foundEntry.get
  let (m, recFile) = readRecordFiles(root, entry).valueOr:
    return err(package & "@" & version & ": " & error.detail)
  let record = recFile.record
  var declaresModule = false
  for md in record.modules:
    if md.module == module:
      declaresModule = true
      break
  if not declaresModule:
    return err(package & "@" & version & " does not declare module " & module)
  if @(record.signer.key) != signer:
    return err(
      package & "@" & version & " is not signed by the requested 48-byte signer key"
    )
  let c = m.commitment.valueOr:
    return err(package & "@" & version & "'s manifest commitment: " & error.msg)
  if c.commitmentModel != CommitmentModelId or c.hashProfile != HashProfileId or
      c.hashSuite != HashSuiteId:
    return err(
      package & "@" & version &
        "'s manifest commitment uses another model, profile or suite"
    )
  if handoff.isSome:
    let h = handoff.get
    if not h.resolved:
      return err("instance " & h.instance & "'s handoff is not verified yet")
    if h.module != module:
      return err("instance " & h.instance & " is not an instance of " & module)
    if h.placement != "process":
      return err(
        "instance " & h.instance & " uses placement " & h.placement & ", not \"process\""
      )
    if not matchesHandoffRecord(h, record):
      return err(
        "installed " & package & "@" & version & " does not match instance " & h.instance &
          "'s verified handoff (manifest commitment or signer mismatch)"
      )
    if h.signerPublicKey != signer:
      return err(
        "instance " & h.instance & "'s verified signer does not match requested signer"
      )
    if expectedRoot.isSome and (
      @(record.commitment.valueRoot) != expectedRoot.get or
      @(c.valueRoot) != expectedRoot.get
    ):
      return err(
        package & "@" & version &
          "'s installed manifest commitment differs from expected_manifest_root"
      )
  else:
    if expectedRoot.isNone:
      return err(
        "admit-group-member without --instance requires expected_manifest_root " &
          "(on the command or the active package pin)"
      )
    if @(record.commitment.valueRoot) != expectedRoot.get or
        @(c.valueRoot) != expectedRoot.get:
      return err(
        package & "@" & version &
          "'s installed manifest commitment differs from expected_manifest_root"
      )
  ok()

# HostGroupManager lifecycle & leaf snapshots ----------------------------------

proc computeSnapshotBuffers(
    groups: openArray[HostGroupSettings], doc: LcnHostGroupsStore
): (seq[byte], seq[byte]) =
  var admittedPairs: seq[(string, string)]
  var hostProgSigners: seq[(string, seq[byte])]
  var groupsWithProgram = initHashSet[string]()
  for g in groups:
    if g.program.isSome:
      groupsWithProgram.incl(g.name)
      for m in g.members:
        if m.signer.isSome:
          hostProgSigners.add((m.module, m.signer.get))
  for a in doc.admissions:
    admittedPairs.add((a.module, a.group))
    if a.group in groupsWithProgram:
      hostProgSigners.add((a.module, a.signer))
  (encodePairs(admittedPairs), encodeModSigners(hostProgSigners))

proc newHostGroupManager*(
    s: Session, rt: ptr LogosRuntimeHandle, c: DaemonConfig
): Result[HostGroupManager, string] =
  let doc = ?readHostGroupsStore(s)
  let dc = c.value
  let pmDir =
    if c.pm.isSome:
      s.modulesDir / c.pm.get.state
    else:
      ""
  var intentsMod = ""
  if c.uiViews.isSome and c.uiViews.get.intents.isSome and
      c.uiViews.get.intents.get.module.isSome:
    intentsMod = c.uiViews.get.intents.get.module.get
  let stopMs = max(dc.runtime.stop_deadline_ms.get(10_000'u32), 15_000'u32)
  var groupNameSet = initHashSet[string]()
  for g in c.hostGroups:
    groupNameSet.incl(g.name)
  let (admittedEnc, signersEnc) = computeSnapshotBuffers(c.hostGroups, doc)
  let mgr = cast[HostGroupManager](allocShared0(sizeof(HostGroupManagerObj)))
  initLock(mgr.groupLock)
  initLock(mgr.snapshotLock)
  mgr.rt = rt
  mgr.sessionDir = allocText(s.dir)
  mgr.pmStateDir = allocText(pmDir)
  mgr.runtimeId = allocText(dc.runtime.runtime_instance_id)
  mgr.intentsModule = allocText(intentsMod)
  mgr.allowRuntimePins =
    dc.package_manager.isSome and dc.package_manager.get.allow_runtime_pins.get(false)
  mgr.defaultStopDeadlineMs = stopMs
  mgr.configuredModulesCbor = allocBuf(encodeTextSet(configuredModuleNames(dc)))
  mgr.groupsConfigCbor = allocBuf(encodeGroupConfigs(c.hostGroups))
  mgr.stoppingGroupsCbor = allocBuf(encodeTextSet(initHashSet[string]()))
  mgr.admittedModsCbor = allocBuf(admittedEnc)
  mgr.groupHostProgSignersCbor = allocBuf(signersEnc)
  mgr.groupNamesCbor = allocBuf(encodeTextSet(groupNameSet))
  ok(mgr)

proc freeHostGroupManager*(mgr: HostGroupManager) =
  if mgr == nil:
    return
  freeBuf(mgr.configuredModulesCbor)
  freeBuf(mgr.groupsConfigCbor)
  freeBuf(mgr.stoppingGroupsCbor)
  freeBuf(mgr.admittedModsCbor)
  freeBuf(mgr.groupHostProgSignersCbor)
  freeBuf(mgr.groupNamesCbor)
  freeText(mgr.sessionDir)
  freeText(mgr.pmStateDir)
  freeText(mgr.runtimeId)
  freeText(mgr.intentsModule)
  deinitLock(mgr.snapshotLock)
  deinitLock(mgr.groupLock)
  deallocShared(mgr)

proc lockGroup*(mgr: HostGroupManager) =
  if mgr != nil:
    acquire(mgr.groupLock)

proc unlockGroup*(mgr: HostGroupManager) =
  if mgr != nil:
    release(mgr.groupLock)

proc rtOf*(mgr: HostGroupManager): ptr LogosRuntimeHandle =
  if mgr == nil: nil else: mgr.rt

proc sessionOf*(mgr: HostGroupManager): Session =
  if mgr == nil:
    Session()
  else:
    Session(dir: $mgr.sessionDir)

proc runtimeIdOf*(mgr: HostGroupManager): string =
  if mgr == nil:
    ""
  else:
    $mgr.runtimeId

proc intentsModuleOf*(mgr: HostGroupManager): string =
  if mgr == nil:
    ""
  else:
    $mgr.intentsModule

proc allowRuntimePinsOf*(mgr: HostGroupManager): bool =
  mgr != nil and mgr.allowRuntimePins

proc defaultStopDeadlineMsOf*(mgr: HostGroupManager): uint32 =
  if mgr == nil: 15_000'u32 else: mgr.defaultStopDeadlineMs

proc configuredModulesOf*(mgr: HostGroupManager): HashSet[string] =
  if mgr != nil:
    var raw: seq[byte]
    withLock mgr.snapshotLock:
      raw = bytesOf(mgr.configuredModulesCbor)
    decodeTextSet(raw)
  else:
    initHashSet[string]()

proc groupConfigs*(mgr: HostGroupManager): seq[HostGroupSettings] =
  if mgr != nil:
    var raw: seq[byte]
    withLock mgr.snapshotLock:
      raw = bytesOf(mgr.groupsConfigCbor)
    decodeGroupConfigs(raw)
  else:
    newSeq[HostGroupSettings]()

proc findGroupConfig*(mgr: HostGroupManager, name: string): Opt[HostGroupSettings] =
  for g in mgr.groupConfigs:
    if g.name == name:
      return Opt.some(g)
  Opt.none(HostGroupSettings)

proc refreshSnapshot*(mgr: HostGroupManager, doc: LcnHostGroupsStore) =
  ## Updates leaf snapshots under `snapshotLock`. Caller holds `groupLock`.
  if mgr == nil:
    return
  let groups = mgr.groupConfigs()
  let (admittedEnc, signersEnc) = computeSnapshotBuffers(groups, doc)
  withLock mgr.snapshotLock:
    freeBuf(mgr.admittedModsCbor)
    mgr.admittedModsCbor = allocBuf(admittedEnc)
    freeBuf(mgr.groupHostProgSignersCbor)
    mgr.groupHostProgSignersCbor = allocBuf(signersEnc)

proc updateGroupConfigs*(
    mgr: HostGroupManager, groups: openArray[HostGroupSettings], doc: LcnHostGroupsStore
) =
  ## [RDC-F5] Refreshes configured host groups and all leaf snapshots under
  ## `snapshotLock`. Caller holds `groupLock`.
  if mgr == nil:
    return
  var groupNameSet = initHashSet[string]()
  for g in groups:
    groupNameSet.incl(g.name)
  let groupsEnc = encodeGroupConfigs(groups)
  let namesEnc = encodeTextSet(groupNameSet)
  let (admittedEnc, signersEnc) = computeSnapshotBuffers(groups, doc)
  withLock mgr.snapshotLock:
    freeBuf(mgr.groupsConfigCbor)
    mgr.groupsConfigCbor = allocBuf(groupsEnc)
    freeBuf(mgr.groupNamesCbor)
    mgr.groupNamesCbor = allocBuf(namesEnc)
    freeBuf(mgr.admittedModsCbor)
    mgr.admittedModsCbor = allocBuf(admittedEnc)
    freeBuf(mgr.groupHostProgSignersCbor)
    mgr.groupHostProgSignersCbor = allocBuf(signersEnc)

proc updateConfiguredModules*(mgr: HostGroupManager, mods: HashSet[string]) =
  ## Refreshes `configuredModulesCbor` after live declaration/facade updates.
  if mgr == nil:
    return
  let enc = encodeTextSet(mods)
  withLock mgr.snapshotLock:
    freeBuf(mgr.configuredModulesCbor)
    mgr.configuredModulesCbor = allocBuf(enc)

proc isModuleAdmitted*(mgr: HostGroupManager, module: string): Opt[string] =
  ## Leaf read under `snapshotLock`: returns the host group name if `module`
  ## currently has a durable runtime admission in `state/host-groups.cbor`.
  if mgr == nil:
    return Opt.none(string)
  var raw: seq[byte]
  withLock mgr.snapshotLock:
    raw = bytesOf(mgr.admittedModsCbor)
  if raw.len == 0:
    return Opt.none(string)
  let v = decodeCbor(raw)
  if v.isErr or v.get.kind != ckArray:
    return Opt.none(string)
  for item in v.get.items:
    if item.kind == ckArray and item.items.len == 2:
      if item.items[0].getText.get("") == module:
        return Opt.some(item.items[1].getText.get(""))
  Opt.none(string)

proc hasGroupHostProgram*(
    mgr: HostGroupManager, module: string, signerPublicKey: openArray[byte]
): bool =
  ## [D2-C5 #1] Leaf read under `snapshotLock` (never takes `groupLock`,
  ## `installLock`, or `pinGate`): returns `true` iff `(module, signerPublicKey)`
  ## (exact 48-byte SLH-DSA-SHA2-192s key) is currently admitted (offline or
  ## runtime) to a configured host group that specifies `program`.
  if mgr == nil or signerPublicKey.len != PackageSignerKeyLen:
    return false
  var raw: seq[byte]
  withLock mgr.snapshotLock:
    raw = bytesOf(mgr.groupHostProgSignersCbor)
  if raw.len == 0:
    return false
  let v = decodeCbor(raw)
  if v.isErr or v.get.kind != ckArray:
    return false
  for item in v.get.items:
    if item.kind == ckArray and item.items.len == 2:
      if item.items[0].getText.get("") == module:
        let sk = item.items[1].getBytes.get(@[])
        if sk.len == signerPublicKey.len:
          var eq = true
          for i in 0 ..< sk.len:
            if sk[i] != signerPublicKey[i]:
              eq = false
              break
          if eq:
            return true
  false

proc heldGroupPackages*(
    mgr: HostGroupManager
): Result[seq[(string, LcnHostGroupPackage)], string] =
  ## [D2-C5 #2; G1034] `(module, package)` pairs held by `state/host-groups.cbor`
  ## so `held-packages` prevents premature `package remove`.
  if mgr == nil:
    return ok(newSeq[(string, LcnHostGroupPackage)]())
  let doc = ?readHostGroupsStore(mgr.sessionOf)
  var outPkgs: seq[(string, LcnHostGroupPackage)]
  for a in doc.admissions:
    if a.package.isSome:
      outPkgs.add((a.module, a.package.get))
  ok(outPkgs)

proc configuredGroupNames*(mgr: HostGroupManager): seq[string] =
  ## Leaf read under `snapshotLock`.
  if mgr == nil:
    return
  var raw: seq[byte]
  withLock mgr.snapshotLock:
    raw = bytesOf(mgr.groupNamesCbor)
  decodeTextList(raw)

proc tryBeginStop*(mgr: HostGroupManager, group: string): bool =
  ## Latches `stopping` for `group` under `groupLock`. Returns false if already stopping.
  if mgr == nil:
    return false
  withLock mgr.groupLock:
    var s = decodeTextSet(bytesOf(mgr.stoppingGroupsCbor))
    if group in s:
      return false
    s.incl(group)
    freeBuf(mgr.stoppingGroupsCbor)
    mgr.stoppingGroupsCbor = allocBuf(encodeTextSet(s))
    return true

proc endStop*(mgr: HostGroupManager, group: string) =
  if mgr == nil:
    return
  withLock mgr.groupLock:
    var s = decodeTextSet(bytesOf(mgr.stoppingGroupsCbor))
    s.excl(group)
    freeBuf(mgr.stoppingGroupsCbor)
    mgr.stoppingGroupsCbor = allocBuf(encodeTextSet(s))

proc isStopping*(mgr: HostGroupManager, group: string): bool =
  if mgr == nil:
    return false
  withLock mgr.groupLock:
    let s = decodeTextSet(bytesOf(mgr.stoppingGroupsCbor))
    result = group in s

proc isStoppingUnlocked*(mgr: HostGroupManager, group: string): bool =
  ## Caller already holds `groupLock`.
  if mgr == nil:
    return false
  let s = decodeTextSet(bytesOf(mgr.stoppingGroupsCbor))
  group in s

proc buildMergedHostGroupDef*(
    cfg: HostGroupSettings, doc: LcnHostGroupsStore
): HostGroupDef =
  ## Constructs core's `HostGroupDef` merging offline `cfg.members` + durable
  ## `doc.admissions` for `cfg.name`, ready for `runtimeUpdateHostGroup`.
  var def: HostGroupDef
  def.name = cfg.name
  def.placement = "process"
  if cfg.program.isSome:
    def.program = Opt.some(cfg.program.get)
  for c in cfg.controls:
    def.controls.add(
      PermissionSetting(permission: c.permission, constraints: c.constraints)
    )
  for m in cfg.members:
    var hm: HostGroupMember
    hm.module = m.module
    if m.signer.isSome:
      hm.signer = Opt.some(m.signer.get)
    if m.bootstrap_digest.isSome:
      hm.bootstrapDigest = Opt.some(m.bootstrap_digest.get)
    def.members.add(hm)
  for a in doc.admissions:
    if a.group == cfg.name:
      var hm: HostGroupMember
      hm.module = a.module
      hm.signer = Opt.some(a.signer)
      def.members.add(hm)
  def.allowSoloFallback = cfg.allowSoloFallback
  def

func needsRestart*(status: Result[HostGroupLiveStatus, EngineError]): bool =
  ## [IMPL-DECISION G1478] `restart_required`: the group's running host takes no newly
  ## admitted module, so it has to end first. Any other host takes one at its start (core,
  ## G1477), and without a host there is nothing to restart.
  ## A status that cannot be read says `false` too. Nothing false is done then: the client
  ## starts the module, and core refuses that start in its own words.
  status.isOk and status.get.needsNewHost

proc isManagedGroupInstance*(
    mgr: HostGroupManager, runtimeId, module, instance: string
): bool =
  ## [G1245, G1248; D2-C4 #1 & #2] Exact per-instance predicate for `P8`
  ## `orchestration.setExternalRecoveryPredicate`.
  ## Returns `true` for every instance owned by ANY configured host group —
  ## INCLUDING groups with `recovery.mode == disabled` — using core's
  ## authoritative `runtimeHostGroupStatus.managedInstances` to disambiguate
  ## `allow_solo_fallback` solo instances and distinct-signer instances.
  discard module
  if mgr == nil or runtimeId != mgr.runtimeIdOf:
    return false
  let groups = mgr.configuredGroupNames()
  if groups.len == 0:
    return false
  let rt = mgr.rtOf
  if rt == nil:
    return false
  for gName in groups:
    let stRes = runtimeHostGroupStatus(rt, gName)
    if stRes.isOk:
      if instance in stRes.get.managedInstances:
        return true
  false

{.pop.}
