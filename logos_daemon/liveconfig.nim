## Live daemon-config mutator, BLAKE3 conflict guard, and PolicyReloader
## (Phase 2 Track A; RDC-D1, RDC-F2, RDC-F3, RDC-F5, RDC-F6).
##
## Architecture & Safety Guarantees:
## - Single lock (`mgr.lock`) serializes all live `daemon-config.cbor` writes
##   and live Runtime/Authority updates.
## - Lock hierarchy: `PmReloader.lock` -> `LiveConfigManager.lock` ->
##   `HostGroupManager.groupLock` -> `HostGroupManager.snapshotLock`
##   (`liveconfig.nim` never acquires `PmReloader.lock`).
## - BLAKE3 conflict guard: tracks `lastConfigDigest` of `daemon-config.cbor`
##   loaded at startup or last written by `logosd`. Every live mutator verifies
##   the on-disk BLAKE3 digest matches `lastConfigDigest` BEFORE writing; any
##   offline edit made while `logosd` runs fails closed with `conflict` without
##   clobbering disk.
## - PolicyReloader operates ONLY on operator policy rules (`dc.policy.rules`,
##   `decision_validity_ms`, `remote_use_decision_ttl_ms`) and ALWAYS recomposes
##   mandatory system rules S1-S22 + deny guards (S4, S5, S7, S8, S12, S16, S18,
##   S21) via `prepareDaemon(...)` before persisting atomically (`0600` + fsync)
##   and calling `runtimeReplacePolicy`.
## - A change that opens an Open Admission listener or export needs the
##   operator's rule, and one that gives `logosctl` itself more control
##   authority is refused (`operatorrules.nim`); both read the rules in the
##   configuration logosd last loaded or wrote.
## - A change the Runtime refuses is taken back. What could not be taken back is
##   said in the answer, with what the next start applies (`Undo`).
## - All state in `LiveConfigManagerObj` lives in `allocShared0` manual memory
##   with zero GC-managed fields shared across threads (`--mm:orc` & `--mm:refc`
##   safe).

{.push raises: [], gcsafe.}

import std/[locks, strutils]
import results
from logos_sdk_common/abi/host import AppConfigFormat
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/outcome
import logos_core/durable
import logos_core/orchestration
import logos_core/runtime/[host, host_config, plumbing]
import
  ./[
    compose, config, ctl_types, daemon_config_types, grouprecovery, hostgroups,
    interfacenotes, logging, livefaults, moduleinstall, operatorrules, packagepins,
    pmreload, preparing, remoteexposure, remoteside, remotetrust, session, trustfile,
  ]
import ./cli/[cli_types, lcn_call_configuration_types, wire as cliwire]

export results

type
  LiveError* = (ErrorCode, string)

  RcInvoke* = proc(name: string, params: seq[byte]): Result[seq[byte], LiveError] {.
    gcsafe, raises: []
  .}
    ## One Runtime Control call as the `logosctl` instance; the Capability
    ## Authority decides it.

  LiveConfigManagerObj = object
    lock: Lock
    pushLock: Lock
      ## [G1376] One push to lcn_call at a time, each of the newest node table.
      ## Taken before `lock`, never while holding it.
    rt: ptr LogosRuntimeHandle
    sessionDir: cstring
    exe: cstring
    cliSocket: cstring
    hooksBuild: bool
    lastConfigDigest: array[32, byte]
    refusedDigest: Opt[array[32, byte]]
      ## the configuration file, when a change the Runtime refused stands in it
      ## because taking it back failed
    liveNodesDiverged: bool
    keptStarts: cstring
      ## [G1377] instances that a live change took off the orchestrator's start
      ## list, one a line: its rule names them until logosd restarts
    exposureSink: ExposureSink
    groupMgr: HostGroupManager
    groupRec: GroupRecoveryCoordinator
    remoteRel: RemoteTrustReloader
    pinMgr: PinManager ## its lock is taken under `lock`, never the other way round

  LiveConfigManager* = ptr LiveConfigManagerObj

  PolicyShowInfo* = object
    kind*: string
    source*: Opt[string]
    policyRevision*: Opt[uint64]
    decisionValidityMs*: Opt[uint64]
    remoteUseDecisionTtlMs*: Opt[uint64]
    rulesCbor*: seq[byte]

  PolicyMutateInfo* = object
    previousRevision*: uint64
    policyRevision*: uint64
    rules*: uint32
    changed*: string ## the rules added and removed, for the log

  ExposureInfo* = object ## What `setRemoteListener` and `setRemoteExport` did.
    response*: seq[byte] ## Runtime Control's answer
    persisted*: bool
    changed*: string ## for the log

  OpenAdmissionInfo* = object
    enabled*: bool ## now
    nextStart*: bool ## what the next start sets

  GroupMutateInfo* = object
    group*: string
    runtimeGroupRevision*: uint64
    restartRequired*: bool

proc allocText(s: string): cstring =
  let p = cast[ptr UncheckedArray[char]](allocShared0(s.len + 1))
  if s.len > 0:
    copyMem(p, unsafeAddr s[0], s.len)
  cast[cstring](p)

proc freeText(p: var cstring) =
  if p != nil:
    deallocShared(p)
    p = nil

proc newLiveConfigManager*(
    s: Session,
    rt: ptr LogosRuntimeHandle,
    initialConfigBytes: openArray[byte],
    exe: string,
    cliSocket: string,
    hooksBuild: bool,
    exposureSink: ExposureSink,
    groupMgr: HostGroupManager,
    groupRec: GroupRecoveryCoordinator,
    remoteRel: RemoteTrustReloader,
    pinMgr: PinManager,
): LiveConfigManager =
  let mgr = cast[LiveConfigManager](allocShared0(sizeof(LiveConfigManagerObj)))
  initLock(mgr.lock)
  initLock(mgr.pushLock)
  mgr.rt = rt
  mgr.sessionDir = allocText(s.dir)
  mgr.exe = allocText(exe)
  mgr.cliSocket = allocText(cliSocket)
  mgr.hooksBuild = hooksBuild
  mgr.lastConfigDigest = blake3(initialConfigBytes)
  mgr.exposureSink = exposureSink
  mgr.groupMgr = groupMgr
  mgr.groupRec = groupRec
  mgr.remoteRel = remoteRel
  mgr.pinMgr = pinMgr
  mgr

proc freeLiveConfigManager*(mgr: LiveConfigManager) =
  if mgr == nil:
    return
  freeText(mgr.sessionDir)
  freeText(mgr.exe)
  freeText(mgr.cliSocket)
  freeText(mgr.keptStarts)
  deinitLock(mgr.lock)
  deinitLock(mgr.pushLock)
  deallocShared(mgr)

proc currentConfigDigestUnlocked*(mgr: LiveConfigManager): Opt[array[32, byte]] =
  ## Caller MUST already hold `lockLiveConfig(mgr)`.
  if mgr == nil:
    return Opt.none(array[32, byte])
  Opt.some(mgr.lastConfigDigest)

proc currentConfigDigest*(mgr: LiveConfigManager): Opt[array[32, byte]] =
  if mgr == nil:
    return Opt.none(array[32, byte])
  withLock mgr.lock:
    result = currentConfigDigestUnlocked(mgr)

proc recordExternalConfigWriteUnlocked*(
    mgr: LiveConfigManager, bytes: openArray[byte]
) =
  ## Caller MUST already hold `lockLiveConfig(mgr)`.
  ## Updates the tracked BLAKE3 digest after an external coordinated write
  ## (such as `reload-package-catalog`).
  if mgr == nil:
    return
  mgr.lastConfigDigest = blake3(bytes)
  mgr.refusedDigest = Opt.none(array[32, byte])

proc recordRefusedConfigUnlocked*(mgr: LiveConfigManager, prevBytes: openArray[byte]) =
  ## [G1375] Caller MUST already hold `lockLiveConfig(mgr)`. The change last
  ## recorded was refused and `prevBytes` could not be written back, so
  ## `daemon-config.cbor` holds the refused change: later live changes answer
  ## `conflict` rather than build on it, until the file is put back.
  if mgr == nil:
    return
  mgr.refusedDigest = Opt.some(mgr.lastConfigDigest)
  mgr.lastConfigDigest = blake3(prevBytes)

proc recordExternalConfigWrite*(mgr: LiveConfigManager, bytes: openArray[byte]) =
  if mgr == nil:
    return
  withLock mgr.lock:
    recordExternalConfigWriteUnlocked(mgr, bytes)

proc lockLiveConfig*(mgr: LiveConfigManager) =
  if mgr != nil:
    acquire(mgr.lock)

proc unlockLiveConfig*(mgr: LiveConfigManager) =
  if mgr != nil:
    release(mgr.lock)

# Internal validation & persistence helpers (caller holds `mgr.lock`) ----------

proc readCheckedConfig(
    mgr: LiveConfigManager
): Result[(LcnDaemonConfig, seq[byte]), (ErrorCode, string)] =
  let s = Session(dir: $mgr.sessionDir)
  let (dc, raw) = readDaemonConfig(s).valueOr:
    return err((ecModule, "failed to read daemon-config.cbor: " & error))
  if mgr.refusedDigest.isSome and blake3(raw) == mgr.refusedDigest.get:
    return err(
      (
        ecNotReady,
        "conflict: daemon-config.cbor still holds a change the Runtime refused, " &
          "since putting the file back failed; the next start of logosd applies it. " &
          "Put the earlier configuration back, or restart logosd",
      )
    )
  if blake3(raw) != mgr.lastConfigDigest:
    return err(
      (
        ecNotReady,
        "conflict: daemon-config.cbor modified on disk since logosd started or last wrote it; restart logosd to apply offline edits",
      )
    )
  ok((dc, raw))

proc keptStartList(mgr: LiveConfigManager): seq[string] =
  ## Caller holds `mgr.lock`.
  if mgr.keptStarts != nil:
    for name in ($mgr.keptStarts).split('\n'):
      if name.len > 0:
        result.add(name)

proc keepStarts(mgr: LiveConfigManager, orch: OrchestratorSettings) =
  ## [G1377] Keeps what `orch` starts in the orchestrator's rule: a module that it
  ## started runs on when a live change takes the module off its list. Caller
  ## holds `mgr.lock`.
  var kept = mgr.keptStartList
  let before = kept.len
  let needs = orchestratorNeeds(orch).valueOr:
    return
  for o in needs.origins:
    if o.methodName != "stop_module" and o.instance notin kept:
      kept.add(o.instance)
  if kept.len > before:
    freeText(mgr.keptStarts)
    mgr.keptStarts = allocText(kept.join("\n"))

proc validateCandidate(
    mgr: LiveConfigManager, nextDc: LcnDaemonConfig
): Result[(Prepared, seq[byte], LcnHostGroupsStore, HostConfig), (ErrorCode, string)] =
  let s = Session(dir: $mgr.sessionDir)
  let nextBytes = nextDc.encode.valueOr:
    return err((ecInvalidParams, "updated daemon-config does not encode: " & error))
  let trust = checkedTrust(s).valueOr:
    return err((ecModule, "the trust file: " & error))
  let installDoc = validateModuleInstallStore(s).valueOr:
    return err((ecModule, "the module install config: " & error))
  let groupDoc = validateHostGroupsStore(s).valueOr:
    return err((ecModule, "the host groups store: " & error))
  var remoteSeen = Opt.none(RemoteSeen)
  if nextDc.remote.isSome and nextDc.remote.get.enabled:
    let rtFile = checkedRemoteTrust(s).valueOr:
      return err((ecModule, "the remote trust input: " & error))
    let mark = readRemoteMark(s).valueOr:
      return err((ecModule, "the remote trust mark: " & error))
    let (_, accepted) = decideRemote(rtFile, mark).valueOr:
      return err((ecModule, "the remote trust continuity: " & error))
    let snap = snapshotOf(accepted).valueOr:
      return err((ecModule, "the remote trust snapshot: " & error))
    let exposure = readExposure(s).valueOr:
      return err((ecModule, "the remote exposure file: " & error))
    remoteSeen = Opt.some(RemoteSeen(snapshot: snap, exposure: exposure))
  let prepared = prepareDaemon(
    s,
    nextBytes,
    trust,
    hooksBuild = mgr.hooksBuild,
    checkKey = true,
    exe = $mgr.exe,
    remote = remoteSeen,
    installs = installDoc.entries,
    groupAdmissions = groupDoc.admissions,
    keptStarts = mgr.keptStartList,
  ).valueOr:
    return err((ecInvalidParams, error))
  let hc = parseHostConfig(AppConfigFormat, prepared.composition.bytes).valueOr:
    return
      err((ecInvalidParams, "derived host configuration rejected: " & error.message))
  ok((prepared, nextBytes, groupDoc, hc))

proc persistConfigAtomic(
    mgr: LiveConfigManager, nextBytes: openArray[byte]
): Result[void, (ErrorCode, string)] =
  let s = Session(dir: $mgr.sessionDir)
  if fails(lfConfigWrite):
    return err((ecModule, "failed to persist daemon-config.cbor: test fault"))
  writeAtomic(s.dir, DaemonConfigName, nextBytes).isOkOr:
    return err((ecModule, "failed to persist daemon-config.cbor: " & error))
  mgr.lastConfigDigest = blake3(nextBytes)
  mgr.refusedDigest = Opt.none(array[32, byte])
  ok()

type Undo = object
  ## [G1375] What could not be taken back after a failed change: none of it is
  ## silent.
  left: seq[string]

proc restoreConfig(undo: var Undo, mgr: LiveConfigManager, prevBytes: openArray[byte]) =
  ## Puts `daemon-config.cbor` back. When that fails the file holds the refused
  ## change, later live changes answer `conflict` rather than build on it, and
  ## the next start applies it.
  let s = Session(dir: $mgr.sessionDir)
  let r =
    if fails(lfConfigRestore):
      Result[void, string].err("test fault")
    else:
      writeAtomic(s.dir, DaemonConfigName, prevBytes)
  if r.isOk:
    mgr.lastConfigDigest = blake3(prevBytes)
  else:
    mgr.recordRefusedConfigUnlocked(prevBytes)
    undo.left.add(
      "daemon-config.cbor could not be put back (" & r.error &
        "): it holds the refused change, and the next start of logosd applies it"
    )

proc restoreGroups(undo: var Undo, s: Session, prevDoc: LcnHostGroupsStore) =
  let r =
    if fails(lfGroupsRestore):
      Result[void, string].err("test fault")
    else:
      writeHostGroupsStore(s, prevDoc)
  r.isOkOr:
    undo.left.add(
      "the host-groups store could not be put back (" & error &
        "): it no longer holds the group's admissions, and the next start of logosd " &
        "goes without them"
    )

proc restorePolicy(undo: var Undo, mgr: LiveConfigManager, prev: openArray[byte]) =
  if prev.len == 0:
    return
  let failed =
    if fails(lfPolicyRestore):
      Opt.some("test fault")
    else:
      let r = runtimeReplacePolicy(mgr.rt, prev)
      if r.isErr:
        Opt.some(r.error.message)
      else:
        Opt.none(string)
  if failed.isSome:
    undo.left.add(
      "the policy could not be put back (" & failed.get &
        "): the authority holds the new one until the next policy change or start of " &
        "logosd"
    )

proc removeGroup(undo: var Undo, mgr: LiveConfigManager, group: string) =
  let failed =
    if fails(lfGroupRemove):
      Opt.some("test fault")
    else:
      let r = runtimeRemoveHostGroup(mgr.rt, group)
      if r.isErr:
        Opt.some(r.error.message)
      else:
        Opt.none(string)
  if failed.isSome:
    undo.left.add(
      "host group " & group & " could not be removed from the Runtime again (" &
        failed.get & "): it stays until the next start of logosd"
    )

func after(undo: Undo, cause: (ErrorCode, string)): (ErrorCode, string) =
  ## The answer to a failed change: what could not be taken back comes first,
  ## since a long answer is cut at its end.
  if undo.left.len == 0:
    cause
  else:
    (cause[0], undo.left.join("; ") & ". The change failed: " & cause[1])

proc refusedChange(
    mgr: LiveConfigManager, prevBytes: openArray[byte], cause: (ErrorCode, string)
): (ErrorCode, string) =
  ## The answer to a change the Runtime refused after the file was written.
  var undo: Undo
  undo.restoreConfig(mgr, prevBytes)
  undo.after(cause)

proc replacePolicy(
    mgr: LiveConfigManager, policy: openArray[byte]
): Result[uint64, (ErrorCode, string)] =
  if fails(lfPolicy):
    return err((ecModule, "test fault"))
  let rev = runtimeReplacePolicy(mgr.rt, policy).valueOr:
    return err((error.code, error.message))
  ok(rev)

proc encodeRulesArray(rules: openArray[LcnApRule]): Result[seq[byte], string] =
  var items: seq[CborValue]
  for r in rules:
    items.add(toCbor(r))
  ok(encodeCbor(cborArray(items)))

proc decodeRulesArray(bytes: openArray[byte]): Result[seq[LcnApRule], string] =
  let v = decodeCbor(bytes).valueOr:
    return err("rules_cbor is not deterministic CBOR: " & error.msg)
  if v.kind != ckArray:
    return err("rules_cbor must be a CBOR array of policy rules")
  var rules: seq[LcnApRule]
  for i, item in v.items:
    let r = LcnApRule.fromCbor(item).valueOr:
      return err("rule[" & $i & "]: " & error)
    rules.add(r)
  ok(rules)

# PolicyReloader --------------------------------------------------------------

proc policyShow*(mgr: LiveConfigManager): Result[PolicyShowInfo, (ErrorCode, string)] =
  ## Returns the operator policy rules (never raw composed system rules) and
  ## the live Capability Authority policy revision.
  ##
  ## [G1375] As every command that shows what the configuration holds, it
  ## answers `conflict` when the file is not what logosd last loaded or wrote:
  ## those rules are not in force.
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (dc, _) = ?mgr.readCheckedConfig()
  case dc.policy.kind
  of LcnDcPolicyKind.Allow_all:
    return ok(PolicyShowInfo(kind: "allow-all", rulesCbor: encodeCbor(cborArray(@[]))))
  of LcnDcPolicyKind.Capability_authority:
    let p = dc.policy.arm_Capability_authority
    let rulesBytes = encodeRulesArray(p.rules).valueOr:
      return err((ecModule, error))
    let rev = runtimePolicyRevision(mgr.rt)
    ok(
      PolicyShowInfo(
        kind: "capability-authority",
        source: Opt.some(p.source),
        policyRevision: (if rev.isOk: Opt.some(rev.get) else: Opt.none(uint64)),
        decisionValidityMs: p.decision_validity_ms,
        remoteUseDecisionTtlMs: p.remote_use_decision_ttl_ms,
        rulesCbor: rulesBytes,
      )
    )

proc policyRevision*(mgr: LiveConfigManager): Result[uint64, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  let rev = runtimePolicyRevision(mgr.rt).valueOr:
    return err((error.code, error.message))
  ok(rev)

func operatorRulesOf(dc: LcnDaemonConfig): seq[LcnApRule] =
  ## The operator's own rules, never the system ones; none under allow-all.
  if dc.policy.kind == LcnDcPolicyKind.Capability_authority:
    dc.policy.arm_Capability_authority.rules
  else:
    @[]

proc applyOperatorPolicy(
    mgr: LiveConfigManager,
    prevBytes: openArray[byte],
    prevDc, nextDc: LcnDaemonConfig,
    ruleCount: uint32,
): Result[PolicyMutateInfo, (ErrorCode, string)] =
  ## The one path of every live change of the operator's rules. [G1373] One that
  ## gives `logosctl` itself more control authority, [G1393] or any module one of
  ## `OfflineMethods`, is refused before anything is written: it takes an offline
  ## edit and a start.
  let prevRev = runtimePolicyRevision(mgr.rt).valueOr:
    return err((error.code, error.message))
  let (_, nextBytes, _, hc) = ?mgr.validateCandidate(nextDc)
  if hc.authorityPolicy.len == 0:
    return err((ecNotReady, "capability authority is not configured"))
  let change = policyChange(operatorRulesOf(prevDc), operatorRulesOf(nextDc))
  let refused = change.refusal
  if refused.isSome:
    return err((ecNotAuthorised, refused.get))
  ?mgr.persistConfigAtomic(nextBytes)
  let newRev = mgr.replacePolicy(hc.authorityPolicy).valueOr:
    return err(mgr.refusedChange(prevBytes, error))
  mgr.pinMgr.updateContext(nextDc)
  # [IMPL-DECISION G1425] The answer has no field for them. A rule that gives
  # somebody an interface opens it past a deny on the module's own contract.
  for line in newInterfaceNotes(prevDc, nextDc):
    logWarn("interface-rules: " & line)
  ok(
    PolicyMutateInfo(
      previousRevision: prevRev,
      policyRevision: newRev,
      rules: ruleCount,
      changed: change.summary,
    )
  )

proc policyReplace*(
    mgr: LiveConfigManager,
    rulesCbor: openArray[byte],
    decisionValidityMs: Opt[uint64],
    remoteUseTtlMs: Opt[uint64],
    clearValidity: bool,
    clearRemoteUseTtl: bool,
    expectedRevision = Opt.none(uint64),
): Result[PolicyMutateInfo, (ErrorCode, string)] =
  ## Replaces ONLY operator policy rules + optional TTLs, always recomposing
  ## mandatory system rules S1-S22 + deny guards before persisting and pushing.
  ## [IMPL-DECISION G1394] With `expectedRevision` only the policy the caller read
  ## is replaced, so a change made meanwhile is not lost.
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  if curDc.policy.kind != LcnDcPolicyKind.Capability_authority:
    return err(
      (ecInvalidParams, "policy replace requires policy.kind == capability-authority")
    )
  if expectedRevision.isSome:
    let rev = runtimePolicyRevision(mgr.rt).valueOr:
      return err((error.code, error.message))
    if rev != expectedRevision.get:
      return err(
        (
          ecNotReady,
          "conflict: the policy is at revision " & $rev & ", not at " &
            $expectedRevision.get & ", which this change was made from. Nothing was " &
            "changed; repeat the command",
        )
      )
  let rules = decodeRulesArray(rulesCbor).valueOr:
    return err((ecInvalidParams, error))
  var nextDc = curDc
  var cap = nextDc.policy.arm_Capability_authority
  cap.rules = rules
  if clearValidity:
    cap.decision_validity_ms = Opt.none(uint64)
  elif decisionValidityMs.isSome:
    cap.decision_validity_ms = decisionValidityMs
  if clearRemoteUseTtl:
    cap.remote_use_decision_ttl_ms = Opt.none(uint64)
  elif remoteUseTtlMs.isSome:
    cap.remote_use_decision_ttl_ms = remoteUseTtlMs
  nextDc.policy.arm_Capability_authority = cap
  mgr.applyOperatorPolicy(prevBytes, curDc, nextDc, uint32(cap.rules.len))

proc policyAddRule*(
    mgr: LiveConfigManager, ruleCbor: openArray[byte]
): Result[PolicyMutateInfo, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  if curDc.policy.kind != LcnDcPolicyKind.Capability_authority:
    return err(
      (ecInvalidParams, "policy add-rule requires policy.kind == capability-authority")
    )
  let rv = decodeCbor(ruleCbor).valueOr:
    return err((ecInvalidParams, "rule_cbor is not deterministic CBOR: " & error.msg))
  let newRule = LcnApRule.fromCbor(rv).valueOr:
    return err((ecInvalidParams, "invalid policy rule: " & error))
  let newEncoded = encodeCbor(toCbor(newRule))
  var nextDc = curDc
  var cap = nextDc.policy.arm_Capability_authority
  var exists = false
  for existing in cap.rules:
    if encodeCbor(toCbor(existing)) == newEncoded:
      exists = true
      break
  if not exists:
    cap.rules.add(newRule)
  nextDc.policy.arm_Capability_authority = cap
  mgr.applyOperatorPolicy(prevBytes, curDc, nextDc, uint32(cap.rules.len))

proc policyRemoveRule*(
    mgr: LiveConfigManager, index: Opt[uint32], ruleCbor: Opt[seq[byte]]
): Result[PolicyMutateInfo, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  if index.isSome == ruleCbor.isSome:
    return err(
      (ecInvalidParams, "policy remove-rule requires exactly one of index or rule_cbor")
    )
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  if curDc.policy.kind != LcnDcPolicyKind.Capability_authority:
    return err(
      (
        ecInvalidParams,
        "policy remove-rule requires policy.kind == capability-authority",
      )
    )
  var nextDc = curDc
  var cap = nextDc.policy.arm_Capability_authority
  if index.isSome:
    let idx = int(index.get)
    if idx < 0 or idx >= cap.rules.len:
      return err(
        (
          ecInvalidParams,
          "policy rule index " & $idx & " out of range (0..<" & $cap.rules.len & ")",
        )
      )
    cap.rules.delete(idx)
  else:
    let rv = decodeCbor(ruleCbor.get).valueOr:
      return err((ecInvalidParams, "rule_cbor is not deterministic CBOR: " & error.msg))
    let targetRule = LcnApRule.fromCbor(rv).valueOr:
      return err((ecInvalidParams, "invalid policy rule: " & error))
    let targetEncoded = encodeCbor(toCbor(targetRule))
    var foundIdx = -1
    for i, existing in cap.rules:
      if encodeCbor(toCbor(existing)) == targetEncoded:
        foundIdx = i
        break
    if foundIdx < 0:
      return err((ecInvalidParams, "matching operator policy rule not found"))
    cap.rules.delete(foundIdx)
  nextDc.policy.arm_Capability_authority = cap
  mgr.applyOperatorPolicy(prevBytes, curDc, nextDc, uint32(cap.rules.len))

# Remote listeners and exports (RDC-D1, RDC-F2) --------------------------------

func profileOf(a: LcnRtRemoteListenerAddress): string =
  case a.kind
  of LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address:
    a.arm_lcn_Rt_tls_tcp_runtime_address.profile
  of LcnRtRemoteListenerAddressKind.lcn_Rt_quic_runtime_address:
    a.arm_lcn_Rt_quic_runtime_address.profile

proc isAt(a: LcnRtRemoteListenerAddress, key: seq[byte]): bool =
  let k = listenerKey(a)
  k.isOk and k.get == key

proc decideExposure(
    mgr: LiveConfigManager,
    name: string,
    address: LcnRtRemoteListenerAddress,
    enabled: bool,
    provider = "",
): Result[void, (ErrorCode, string)] =
  ## [G1369] A record that is enabled under an Open Admission profile needs the
  ## operator's rule, whatever the record was before; one that is disabled never
  ## does. The rules are those of the configuration logosd last loaded or wrote.
  ## This decides nothing for the Capability Authority, which still decides the
  ## call that follows. Caller holds `mgr.lock` until that call has returned.
  let profile = address.profileOf
  if not enabled or not isOpenProfile(profile):
    return ok()
  let (dc, _) = ?mgr.readCheckedConfig()
  if operatorRulesOf(dc).opensExposure(name, provider):
    return ok()
  let what =
    if name == ExportMethod:
      "enabling an export under " & profile
    else:
      "enabling a listener under " & profile
  err((ecNotAuthorised, openRefusal(what, name)))

func listenerText(r: LcnRcRemoteListenerRecord): string =
  addressText(r.address) & " enabled=" & $r.enabled & " runtime_control=" &
    $r.runtime_control_enabled

func exportText(r: LcnRcProviderExportRecord): string =
  "of " & r.provider.provider & " on " & addressText(r.listener) & " enabled=" &
    $r.enabled

proc checkExposureCallUnlocked*(
    mgr: LiveConfigManager, name: string, params: openArray[byte]
): Result[string, (ErrorCode, string)] =
  ## `decideExposure` for a `set_remote_listener` or `set_provider_export`
  ## request that a client sends as it stands, and the change for the log.
  ## Caller holds `lockLiveConfig(mgr)` across the call that follows.
  if mgr == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  let v = decodeCbor(params).valueOr:
    return err((ecInvalidParams, "the request is not deterministic CBOR: " & error.msg))
  let field = if name == ExportMethod: "export" else: "listener"
  let x = v.lookup(field)
  if x.isNone:
    return err((ecInvalidParams, "the request has no " & field))
  if name == ExportMethod:
    let r = LcnRcProviderExportRecord.fromCbor(x.get).valueOr:
      return err((ecInvalidParams, "invalid provider export record: " & error))
    ?mgr.decideExposure(name, r.listener, r.enabled, r.provider.provider)
    ok(r.exportText)
  else:
    let r = LcnRcRemoteListenerRecord.fromCbor(x.get).valueOr:
      return err((ecInvalidParams, "invalid remote listener record: " & error))
    ?mgr.decideExposure(name, r.address, r.enabled)
    ok(r.listenerText)

proc listedListener*(
    address: LcnRtRemoteListenerAddress, invoke: RcInvoke
): Result[Opt[LcnRcRemoteListenerRecord], string] =
  ## The Runtime's record of the listener at `address`, through every page of
  ## `list_remote_listeners` (RUNTIME l.3237: 100 records a page); none when the
  ## Runtime has no such listener.
  let key = ?listenerKey(address)
  var cursor = Opt.none(CborValue)
  while true:
    let params =
      if cursor.isSome:
        cborMap((cbor("cursor"), cursor.get))
      else:
        cborMap()
    let listed = invoke("list_remote_listeners", encodeCbor(params)).valueOr:
      return err(error[1])
    let v = decodeCbor(listed).valueOr:
      return err("list_remote_listeners does not decode: " & error.msg)
    let xs = v.lookup("listeners")
    if xs.isNone or xs.get.kind != ckArray:
      return err("list_remote_listeners has no listeners")
    for x in xs.get.items:
      let r = LcnRcRemoteListenerRecord.fromCbor(x).valueOr:
        return err("list_remote_listeners: " & error)
      if r.address.isAt(key):
        return ok(Opt.some(r))
    cursor = v.lookup("next_cursor")
    if cursor.isNone:
      return ok(Opt.none(LcnRcRemoteListenerRecord))

proc keptRuntimeControl(
    mgr: LiveConfigManager, address: LcnRtRemoteListenerAddress, invoke: RcInvoke
): bool =
  ## [G1369] The listener's `runtime_control_enabled` as it is now: the Runtime's
  ## record, or the configuration's when the Runtime does not say; off for a
  ## listener neither has.
  let live = listedListener(address, invoke)
  if live.isOk:
    return live.get.isSome and live.get.get.runtime_control_enabled
  let key = listenerKey(address).valueOr:
    return false
  let (dc, _) = readDaemonConfig(Session(dir: $mgr.sessionDir)).valueOr:
    return false
  if dc.remote.isSome:
    for r in dc.remote.get.listeners.get(@[]):
      if r.address.isAt(key):
        return r.runtime_control_enabled
  false

proc applyExposure(
    mgr: LiveConfigManager,
    name: string,
    params: seq[byte],
    next: Opt[LcnDaemonConfig],
    prevBytes: openArray[byte],
    changed: string,
    invoke: RcInvoke,
): Result[ExposureInfo, (ErrorCode, string)] =
  ## The decided change, through Runtime Control, then with `next` into the
  ## configuration. `next` is validated first, so that after the live change
  ## only a file error can still fail.
  var nextBytes: seq[byte]
  if next.isSome:
    nextBytes = (?mgr.validateCandidate(next.get))[1]
  let response = ?invoke(name, params)
  if next.isSome:
    const Live = "the change is in force for this run, but it is not persisted: "
    let written = mgr.persistConfigAtomic(nextBytes)
    if written.isErr:
      return err(
        (
          written.error[0],
          Live & written.error[1] &
            ". daemon-config.cbor holds the earlier record, and the next start applies it",
        )
      )
    let synced = mgr.exposureSink.syncConfig(next.get.remote.get)
    if synced.isErr:
      return err(
        mgr.refusedChange(
          prevBytes,
          (
            ecModule,
            Live & "the remote exposure state was not updated: " & synced.error,
          ),
        )
      )
  ok(ExposureInfo(response: response, persisted: next.isSome, changed: changed))

proc remoteConfig(
    mgr: LiveConfigManager
): Result[(LcnDaemonConfig, seq[byte]), (ErrorCode, string)] =
  let (dc, raw) = ?mgr.readCheckedConfig()
  if dc.remote.isNone or not dc.remote.get.enabled:
    return err((ecNotReady, "remote transport is not enabled in this session"))
  ok((dc, raw))

proc setRemoteListener*(
    mgr: LiveConfigManager,
    addressCbor: openArray[byte],
    enabled: bool,
    runtimeControl: Opt[bool],
    persist: bool,
    invoke: RcInvoke,
): Result[ExposureInfo, (ErrorCode, string)] =
  ## [RDC-D1, RDC-F2] Sets one remote listener live and, with `persist`, in
  ## `daemon-config.cbor`: decide, apply through Runtime Control, persist.
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  let address = addressOf(addressCbor).valueOr:
    return err((ecInvalidParams, "invalid listener address: " & error))
  let key = listenerKey(address).valueOr:
    return err((ecInvalidParams, "invalid listener address: " & error))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  ?mgr.decideExposure(ListenerMethod, address, enabled)
  let rec = LcnRcRemoteListenerRecord(
    address: address,
    enabled: enabled,
    runtime_control_enabled:
      if runtimeControl.isSome:
        runtimeControl.get
      else:
        mgr.keptRuntimeControl(address, invoke),
  )
  var next = Opt.none(LcnDaemonConfig)
  var prevBytes: seq[byte]
  if persist:
    var (dc, raw) = ?mgr.remoteConfig()
    var rem = dc.remote.get
    var ls = rem.listeners.get(@[])
    var at = -1
    for i, l in ls:
      if l.address.isAt(key):
        at = i
        break
    if at >= 0:
      ls[at] = rec
    else:
      ls.add(rec)
    rem.listeners = Opt.some(ls)
    dc.remote = Opt.some(rem)
    next = Opt.some(dc)
    prevBytes = raw
  mgr.applyExposure(
    ListenerMethod,
    encodeCbor(cborMap((cbor("listener"), toCbor(rec)))),
    next,
    prevBytes,
    rec.listenerText,
    invoke,
  )

proc setRemoteExport*(
    mgr: LiveConfigManager, recordCbor: openArray[byte], persist: bool, invoke: RcInvoke
): Result[ExposureInfo, (ErrorCode, string)] =
  ## [RDC-D1, RDC-F2] As `setRemoteListener`, for one provider export.
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  let rec = LcnRcProviderExportRecord.decode(recordCbor).valueOr:
    return err((ecInvalidParams, "invalid provider export record: " & error))
  let key = listenerKey(rec.listener).valueOr:
    return err((ecInvalidParams, "invalid listener address: " & error))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  ?mgr.decideExposure(ExportMethod, rec.listener, rec.enabled, rec.provider.provider)
  var next = Opt.none(LcnDaemonConfig)
  var prevBytes: seq[byte]
  if persist:
    var (dc, raw) = ?mgr.remoteConfig()
    var rem = dc.remote.get
    var xs = rem.exports.get(@[])
    var at = -1
    for i, x in xs:
      if x.provider.provider == rec.provider.provider and x.listener.isAt(key):
        at = i
        break
    if at >= 0:
      xs[at] = rec
    else:
      xs.add(rec)
    rem.exports = Opt.some(xs)
    dc.remote = Opt.some(rem)
    next = Opt.some(dc)
    prevBytes = raw
  mgr.applyExposure(
    ExportMethod,
    encodeCbor(cborMap((cbor("export"), toCbor(rec)))),
    next,
    prevBytes,
    rec.exportText,
    invoke,
  )

# Open Admission switch -------------------------------------------------------

func startsOpen*(dc: LcnDaemonConfig): bool =
  ## [G1371] The Open Admission switch as a start sets it: on unless stored off.
  dc.remote.isNone or dc.remote.get.open_admission_enabled.get(true)

proc switchOpenAdmission(
    mgr: LiveConfigManager, enabled: bool
): Result[void, (ErrorCode, string)] =
  ## The switch in the Runtime. [G1371] A switch that reads back otherwise did
  ## not take the change, whatever the call answered.
  if not fails(lfOpenAdmission):
    runtimeSetOpenAdmissionEnabled(mgr.rt, enabled).isOkOr:
      return err((error.code, error.message))
  let now = runtimeOpenAdmissionEnabled(mgr.rt)
  if now != enabled:
    return err(
      (
        ecModule,
        "Open Admission is still " & (if now: "on" else: "off") &
          ": the Runtime did not take the change",
      )
    )
  ok()

proc setOpenAdmission*(
    mgr: LiveConfigManager, enabled: bool
): Result[OpenAdmissionInfo, (ErrorCode, string)] =
  ## [G1371] The Runtime-wide switch, live and stored in
  ## `remote.open_admission_enabled`. `on` needs the operator's rule for enabling
  ## an Open Admission listener; `off` needs none and comes first, whatever the
  ## configuration file holds.
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  if enabled:
    let (dc, _) = ?mgr.remoteConfig()
    if not operatorRulesOf(dc).opensExposure(ListenerMethod):
      return
        err((ecNotAuthorised, openRefusal("turning Open Admission on", ListenerMethod)))
  ?mgr.switchOpenAdmission(enabled)
  proc store(): Result[void, (ErrorCode, string)] =
    var (dc, _) = ?mgr.remoteConfig()
    if dc.startsOpen == enabled:
      return ok()
    var rem = dc.remote.get
    rem.open_admission_enabled =
      if enabled:
        Opt.none(bool)
      else:
        Opt.some(false)
    dc.remote = Opt.some(rem)
    let (_, nextBytes, _, _) = ?mgr.validateCandidate(dc)
    mgr.persistConfigAtomic(nextBytes)

  store().isOkOr:
    let word = if enabled: "on" else: "off"
    return err(
      (
        error[0],
        "Open Admission is " & word & " for this run, but that is not stored: " &
          error[1] &
          ". The next start follows daemon-config.cbor (remote.open_admission_enabled)",
      )
    )
  ok(OpenAdmissionInfo(enabled: enabled, nextStart: enabled))

proc openAdmissionStatus*(
    mgr: LiveConfigManager
): Result[OpenAdmissionInfo, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (dc, _) = readDaemonConfig(Session(dir: $mgr.sessionDir)).valueOr:
    return err((ecModule, "failed to read daemon-config.cbor: " & error))
  ok(
    OpenAdmissionInfo(
      enabled: runtimeOpenAdmissionEnabled(mgr.rt), nextStart: dc.startsOpen
    )
  )

# Live remote facades (RDC-F5) ------------------------------------------------

proc facadeList*(mgr: LiveConfigManager): Result[seq[byte], (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (dc, _) = ?mgr.readCheckedConfig()
  var items: seq[CborValue]
  if dc.remote.isSome and dc.remote.get.facades.isSome:
    for f in dc.remote.get.facades.get:
      items.add(toCbor(f))
  ok(encodeCbor(cborArray(items)))

proc facadeAdd*(
    mgr: LiveConfigManager, facadeCbor: openArray[byte]
): Result[(string, uint32), (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  if curDc.remote.isNone or not curDc.remote.get.enabled:
    return err((ecNotReady, "remote transport is not enabled in this session"))
  let v = decodeCbor(facadeCbor).valueOr:
    return err((ecInvalidParams, "facade_cbor is not deterministic CBOR: " & error.msg))
  let fac = LcnAppRemoteFacade.fromCbor(v).valueOr:
    return err((ecInvalidParams, "invalid remote facade: " & error))
  var nextDc = curDc
  var rem = nextDc.remote.get
  var fs = rem.facades.get(@[])
  for existing in fs:
    if existing.provider == fac.provider:
      return
        err((ecInvalidParams, "facade provider " & fac.provider & " already exists"))
  fs.add(fac)
  rem.facades = Opt.some(fs)
  nextDc.remote = Opt.some(rem)
  let (_, nextBytes, _, hc) = ?mgr.validateCandidate(nextDc)
  if hc.remote.isNone:
    return err((ecNotReady, "remote transport is not configured"))
  var found = Opt.none(RemoteFacadeConfig)
  for fc in hc.remote.get.facades:
    if fc.provider == fac.provider:
      found = Opt.some(fc)
      break
  if found.isNone:
    return err((ecModule, "validated facade missing from derived host configuration"))
  ?mgr.persistConfigAtomic(nextBytes)
  runtimeAddFacade(mgr.rt, found.get).isOkOr:
    return err(mgr.refusedChange(prevBytes, (error.code, error.message)))
  if mgr.groupMgr != nil:
    mgr.groupMgr.updateConfiguredModules(configuredModuleNames(nextDc))
  mgr.pinMgr.updateContext(nextDc)
  ok((fac.provider, uint32(fs.len)))

proc facadeRemove*(
    mgr: LiveConfigManager, provider: string
): Result[(string, uint32), (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  if curDc.remote.isNone or not curDc.remote.get.enabled:
    return err((ecNotReady, "remote transport is not enabled in this session"))
  var nextDc = curDc
  var rem = nextDc.remote.get
  var fs = rem.facades.get(@[])
  var foundIdx = -1
  for i, f in fs:
    if f.provider == provider:
      foundIdx = i
      break
  if foundIdx < 0:
    return err((ecInvalidParams, "facade provider " & provider & " not found"))
  fs.delete(foundIdx)
  if fs.len > 0:
    rem.facades = Opt.some(fs)
  else:
    rem.facades = Opt.none(seq[LcnAppRemoteFacade])
  nextDc.remote = Opt.some(rem)
  let (_, nextBytes, _, _) = ?mgr.validateCandidate(nextDc)
  ?mgr.persistConfigAtomic(nextBytes)
  runtimeRemoveFacade(mgr.rt, provider).isOkOr:
    return err(mgr.refusedChange(prevBytes, (error.code, error.message)))
  if mgr.groupMgr != nil:
    mgr.groupMgr.updateConfiguredModules(configuredModuleNames(nextDc))
  mgr.pinMgr.updateContext(nextDc)
  ok((provider, uint32(fs.len)))

# Live lcn_call remote client nodes -------------------------------------------

proc callNodesFromConfig(c: DaemonConfig): seq[LcnCallNode] =
  for n in c.remote.nodes:
    let profChoice =
      if n.profile == "logos.remote.open.tls-tcp":
        Opt.some(LcnCallNodeProfileChoice(kind: LcnCallNodeProfileChoiceKind.Case1))
      else:
        Opt.some(LcnCallNodeProfileChoice(kind: LcnCallNodeProfileChoiceKind.Case0))
    let admOpt =
      if n.admission.isSome:
        let a = n.admission.get
        Opt.some(LcnCallOpenAdmission(host: a.host, port: a.port, provider: a.provider))
      else:
        Opt.none(LcnCallOpenAdmission)
    result.add(
      LcnCallNode(
        name: n.name,
        runtime_instance_id: n.runtimeId,
        host: n.host,
        port: n.port,
        profile: profChoice,
        admission: admOpt,
      )
    )

proc pushNodesToCliSocket(cliSocket: string, nodes: openArray[LcnCallNode]): bool =
  ## Pushes updated `nodes` to a running `lcn_call` instance over its owner-only
  ## socket. Returns true if `lcn_call` was running and accepted the sync; false
  ## if `lcn_call` is currently stopped (it will be synced on next activation).
  if cliSocket.len == 0:
    return false
  let fd = cliwire.connectCtl(cliSocket, 2_000, cliwire.peerOf).valueOr:
    return false
  defer:
    cliwire.closeFd(fd)
  var items: seq[CborValue]
  for n in nodes:
    items.add(toCbor(n))
  let msg = LcnCliMessage(
    output: LcnCliOutput(kind: LcnCliOutputKind.Json),
    fds: @[],
    deadline_ms: Opt.some(5_000'u32),
    command: LcnCliCommand(
      kind: LcnCliCommandKind.lcn_Cli_sync_nodes_command,
      arm_lcn_Cli_sync_nodes_command:
        LcnCliSyncNodesCommand(nodes_cbor: encodeCbor(cborArray(items))),
    ),
  )
  let body = cliwire.encodeWiped(msg).valueOr:
    return false
  if cliwire.writeRequest(fd, body, [], 2_000).isErr:
    return false
  let r1 = cliwire.readReply(fd, 2_000).valueOr:
    return false
  if r1.outcome.kind != LcnCliOutcomeKind.lcn_Cli_accepted:
    return false
  when defined(windows):
    var hdr: array[5, byte]
    let hr = cliwire.winReadExactRaw(fd, addr hdr[0], 5, 2_000)
    if hr.isErr or hdr[0] != cliwire.WinTagReply:
      return false
    let n =
      (uint32(hdr[1]) shl 24) or (uint32(hdr[2]) shl 16) or (uint32(hdr[3]) shl 8) or
      uint32(hdr[4])
    if n > uint32(cliwire.MaxReplyBytes):
      return false
    var rbuf = newSeq[byte](int(n))
    if rbuf.len > 0 and cliwire.winReadExactRaw(fd, addr rbuf[0], rbuf.len, 2_000).isErr:
      return false
    let r2 = LcnCliReply.decode(rbuf).valueOr:
      return false
    r2.outcome.kind == LcnCliOutcomeKind.lcn_Cli_done and
      r2.outcome.arm_lcn_Cli_done.exit == 0'u8
  else:
    let r2 = cliwire.readReply(fd, 2_000).valueOr:
      return false
    r2.outcome.kind == LcnCliOutcomeKind.lcn_Cli_done and
      r2.outcome.arm_lcn_Cli_done.exit == 0'u8

proc currentCallNodes(mgr: LiveConfigManager): Opt[seq[LcnCallNode]] =
  ## The node table of `daemon-config.cbor` as logosd last wrote it; none when the
  ## file holds something else (an edit by hand, a refused change), which waits
  ## for logosd's next start.
  withLock mgr.lock:
    let s = Session(dir: $mgr.sessionDir)
    let (dc, _) = mgr.readCheckedConfig().valueOr:
      return Opt.none(seq[LcnCallNode])
    let trust = checkedTrust(s).valueOr:
      return Opt.none(seq[LcnCallNode])
    let checked = checkDaemonConfig(
      dc, trust, hooksBuild = mgr.hooksBuild, checkKey = false
    ).valueOr:
      return Opt.none(seq[LcnCallNode])
    return Opt.some(callNodesFromConfig(checked))

proc pushCurrentNodes(mgr: LiveConfigManager): bool =
  ## [G1376] Pushes the node table to `lcn_call`: one push at a time, and each
  ## reads the table when its turn comes. So the last push carries the last
  ## change, whichever command's thread is the last one. The push itself runs
  ## without `mgr.lock`, since `lcn_call` may be slow to answer.
  withLock mgr.pushLock:
    let nodes = mgr.currentCallNodes()
    if nodes.isNone:
      return false
    holdOnce(lfPushHold, 3_000)
    return pushNodesToCliSocket($mgr.cliSocket, nodes.get)

proc storeCallNodes(
    mgr: LiveConfigManager, prepared: Prepared
): Result[void, (ErrorCode, string)] =
  ## [G1376] Gives the Runtime `lcn_call`'s new settings, for every later start of
  ## it. The orchestrator starts it again after a failure without logosd, from
  ## the value the Runtime holds, so that value changes with the configuration,
  ## under the same lock. The running `lcn_call` gets the table by the push.
  for m in prepared.composition.appConfig.modules:
    if m.instance == CliInstance and m.provisioned_configuration.isSome:
      let r =
        if fails(lfNodesStore):
          Result[void, EngineError].err(engineError(ecModule, "test fault"))
        else:
          runtimeUpdateProvisionedConfiguration(
            mgr.rt, CliInstance, m.provisioned_configuration.get
          )
      r.isOkOr:
        return err(
          (
            error.code,
            "the configuration holds the new node table, but the Runtime did not take it " &
              "for lcn_call's next start (" & error.message &
              "): if the orchestrator starts lcn_call again, it has the older table until " &
              "logosd restarts",
          )
        )
  ok()

proc syncLiveNodesOnCliStart*(mgr: LiveConfigManager) =
  ## [RDC-P2-B2] Called right after `lcn_call` starts/recovers so any
  ## `remote.nodes` changes persisted during this `logosd` session are pushed
  ## onto the fresh `lcn_call` realization. `liveNodesDiverged` stays true for
  ## the lifetime of the `logosd` session.
  if mgr == nil:
    return
  withLock mgr.lock:
    if not mgr.liveNodesDiverged:
      return
  if not mgr.pushCurrentNodes():
    logWarn(
      "lcn_call: remote.nodes was not pushed after its start: it has the node table " &
        "the Runtime holds for it"
    )

proc remoteNodeList*(mgr: LiveConfigManager): Result[seq[byte], (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (dc, _) = ?mgr.readCheckedConfig()
  var items: seq[CborValue]
  if dc.remote.isSome and dc.remote.get.nodes.isSome:
    for n in dc.remote.get.nodes.get:
      items.add(toCbor(n))
  ok(encodeCbor(cborArray(items)))

proc remoteNodeAdd*(
    mgr: LiveConfigManager, nodeCbor: openArray[byte]
): Result[(string, uint32, bool), (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  var nodeName = ""
  var count = 0'u32
  var stored = Result[void, (ErrorCode, string)].ok()
  block locked:
    acquire(mgr.lock)
    defer:
      release(mgr.lock)
    let (curDc, _) = ?mgr.readCheckedConfig()
    if curDc.remote.isNone or not curDc.remote.get.enabled:
      return err((ecNotReady, "remote transport is not enabled in this session"))
    let v = decodeCbor(nodeCbor).valueOr:
      return err((ecInvalidParams, "node_cbor is not deterministic CBOR: " & error.msg))
    let node = LcnDcRemoteNode.fromCbor(v).valueOr:
      return err((ecInvalidParams, "invalid remote node: " & error))
    var nextDc = curDc
    var rem = nextDc.remote.get
    var ns = rem.nodes.get(@[])
    var replaced = false
    for i in 0 ..< ns.len:
      if ns[i].name == node.name:
        ns[i] = node
        replaced = true
        break
    if not replaced:
      ns.add(node)
    rem.nodes = Opt.some(ns)
    nextDc.remote = Opt.some(rem)
    let (prepared, nextBytes, _, _) = ?mgr.validateCandidate(nextDc)
    ?mgr.persistConfigAtomic(nextBytes)
    stored = mgr.storeCallNodes(prepared)
    mgr.liveNodesDiverged = true
    nodeName = node.name
    count = uint32(ns.len)
  let pushed = mgr.pushCurrentNodes()
  ?stored
  ok((nodeName, count, pushed))

proc remoteNodeRemove*(
    mgr: LiveConfigManager, name: string
): Result[(string, uint32, bool), (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  var count = 0'u32
  var stored = Result[void, (ErrorCode, string)].ok()
  block locked:
    acquire(mgr.lock)
    defer:
      release(mgr.lock)
    let (curDc, _) = ?mgr.readCheckedConfig()
    if curDc.remote.isNone or not curDc.remote.get.enabled:
      return err((ecNotReady, "remote transport is not enabled in this session"))
    var nextDc = curDc
    var rem = nextDc.remote.get
    var ns = rem.nodes.get(@[])
    var foundIdx = -1
    for i, n in ns:
      if n.name == name:
        foundIdx = i
        break
    if foundIdx < 0:
      return err((ecInvalidParams, "remote node " & name & " not found"))
    ns.delete(foundIdx)
    if ns.len > 0:
      rem.nodes = Opt.some(ns)
    else:
      rem.nodes = Opt.none(seq[LcnDcRemoteNode])
    nextDc.remote = Opt.some(rem)
    let (prepared, nextBytes, _, _) = ?mgr.validateCandidate(nextDc)
    ?mgr.persistConfigAtomic(nextBytes)
    stored = mgr.storeCallNodes(prepared)
    mgr.liveNodesDiverged = true
    count = uint32(ns.len)
  let pushed = mgr.pushCurrentNodes()
  ?stored
  ok((name, count, pushed))

# Live Host Groups (RDC-F5) ---------------------------------------------------

proc groupCreate*(
    mgr: LiveConfigManager, groupCbor: openArray[byte]
): Result[GroupMutateInfo, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil or mgr.groupMgr == nil:
    return err((ecNotReady, "host group manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  let v = decodeCbor(groupCbor).valueOr:
    return err((ecInvalidParams, "group_cbor is not deterministic CBOR: " & error.msg))
  let g = LcnDcHostGroup.fromCbor(v).valueOr:
    return err((ecInvalidParams, "invalid host group definition: " & error))
  for m in g.members:
    if m.bootstrap_digest.isSome:
      return err(
        (
          ecInvalidParams,
          "host_groups." & g.name &
            ": bootstrap_digest is offline-only and cannot be set via live group-create",
        )
      )
  var nextDc = curDc
  var gs = nextDc.host_groups.get(@[])
  for existing in gs:
    if existing.name == g.name:
      return err((ecInvalidParams, "host group " & g.name & " already exists"))
  gs.add(g)
  nextDc.host_groups = Opt.some(gs)
  let (prepared, nextBytes, groupDoc, hc) = ?mgr.validateCandidate(nextDc)
  var cfg = Opt.none(HostGroupSettings)
  for hgs in prepared.config.hostGroups:
    if hgs.name == g.name:
      cfg = Opt.some(hgs)
      break
  if cfg.isNone:
    return err((ecModule, "validated host group missing from config"))
  mgr.groupMgr.lockGroup()
  defer:
    mgr.groupMgr.unlockGroup()
  let def = buildMergedHostGroupDef(cfg.get, groupDoc)
  ?mgr.persistConfigAtomic(nextBytes)
  let rev = runtimeUpdateHostGroup(mgr.rt, def).valueOr:
    return err(mgr.refusedChange(prevBytes, (error.code, error.message)))
  if hc.authorityPolicy.len > 0:
    discard mgr.replacePolicy(hc.authorityPolicy).valueOr:
      var undo: Undo
      undo.removeGroup(mgr, g.name)
      undo.restoreConfig(mgr, prevBytes)
      return err(undo.after(error))
  mgr.groupMgr.updateGroupConfigs(prepared.config.hostGroups, groupDoc)
  ok(
    GroupMutateInfo(
      group: g.name,
      runtimeGroupRevision: rev,
      restartRequired: runtimeHostGroupStatus(mgr.rt, g.name).needsRestart,
    )
  )

proc groupDelete*(
    mgr: LiveConfigManager, groupName: string
): Result[GroupMutateInfo, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil or mgr.groupMgr == nil:
    return err((ecNotReady, "host group manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  var nextDc = curDc
  var gs = nextDc.host_groups.get(@[])
  var foundIdx = -1
  for i, existing in gs:
    if existing.name == groupName:
      foundIdx = i
      break
  if foundIdx < 0:
    return err((ecInvalidParams, "host group " & groupName & " not found"))
  mgr.groupMgr.lockGroup()
  defer:
    mgr.groupMgr.unlockGroup()
  if mgr.groupMgr.isStoppingUnlocked(groupName):
    return err((ecNotReady, "host group " & groupName & " has a stop in progress"))
  let s = Session(dir: $mgr.sessionDir)
  let prevDoc = readHostGroupsStore(s).valueOr:
    return err((ecModule, "failed to read host-groups store: " & error))
  var nextDoc = prevDoc
  var keptAdm: seq[LcnHostGroupAdmission]
  var docChanged = false
  for a in prevDoc.admissions:
    if a.group == groupName:
      docChanged = true
    else:
      keptAdm.add(a)
  nextDoc.admissions = keptAdm
  if prevDoc.recovery_episodes.isSome:
    var keptEp: seq[LcnHostGroupEpisode]
    for ep in prevDoc.recovery_episodes.get:
      if ep.group == groupName:
        docChanged = true
      else:
        keptEp.add(ep)
    nextDoc.recovery_episodes =
      if keptEp.len > 0:
        Opt.some(keptEp)
      else:
        Opt.none(seq[LcnHostGroupEpisode])
  if prevDoc.quarantined.isSome:
    var keptQ: seq[LcnHostGroupQuarantine]
    for q in prevDoc.quarantined.get:
      if q.group == groupName:
        docChanged = true
      else:
        keptQ.add(q)
    nextDoc.quarantined =
      if keptQ.len > 0:
        Opt.some(keptQ)
      else:
        Opt.none(seq[LcnHostGroupQuarantine])
  if docChanged:
    inc nextDoc.revision
    writeHostGroupsStore(s, nextDoc).isOkOr:
      return err((ecModule, "failed to update host-groups store: " & error))
  gs.delete(foundIdx)
  nextDc.host_groups =
    if gs.len > 0:
      Opt.some(gs)
    else:
      Opt.none(seq[LcnDcHostGroup])
  let valRes = mgr.validateCandidate(nextDc)
  if valRes.isErr:
    var undo: Undo
    if docChanged:
      undo.restoreGroups(s, prevDoc)
    return err(undo.after(valRes.error))
  let (prepared, nextBytes, _, hc) = valRes.get
  mgr.persistConfigAtomic(nextBytes).isOkOr:
    var undo: Undo
    if docChanged:
      undo.restoreGroups(s, prevDoc)
    return err(undo.after(error))
  let removed =
    if fails(lfGroupRemove):
      Result[uint64, (ErrorCode, string)].err((ecModule, "test fault"))
    else:
      runtimeRemoveHostGroup(mgr.rt, groupName).mapErr(
        func (e: EngineError): (ErrorCode, string) =
          (e.code, e.message)
      )
  let rev = removed.valueOr:
    var undo: Undo
    undo.restoreConfig(mgr, prevBytes)
    if docChanged:
      undo.restoreGroups(s, prevDoc)
    return err(undo.after(error))
  mgr.groupMgr.updateGroupConfigs(prepared.config.hostGroups, nextDoc)
  if hc.authorityPolicy.len > 0:
    # [G1375] The group is gone from the files and the Runtime, and stays gone:
    # only the authority is behind, and the answer says so.
    discard mgr.replacePolicy(hc.authorityPolicy).valueOr:
      return err(
        (
          error[0],
          "host group " & groupName & " is deleted, in the files and in the Runtime, " &
            "but the policy was not refreshed: " & error[1] &
            ". The authority keeps the rules that name the group until the next policy " &
            "change or start of logosd",
        )
      )
  ok(
    GroupMutateInfo(group: groupName, runtimeGroupRevision: rev, restartRequired: false)
  )

proc groupSetControls*(
    mgr: LiveConfigManager, groupName: string, controls: seq[LcnCtlPermissionSetting]
): Result[GroupMutateInfo, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil or mgr.groupMgr == nil:
    return err((ecNotReady, "host group manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  var nextDc = curDc
  var gs = nextDc.host_groups.get(@[])
  var foundIdx = -1
  for i, existing in gs:
    if existing.name == groupName:
      foundIdx = i
      break
  if foundIdx < 0:
    return err((ecInvalidParams, "host group " & groupName & " not found"))
  var appControls: seq[LcnAppPermissionSetting]
  for c in controls:
    appControls.add(
      LcnAppPermissionSetting(permission: c.permission, constraints: c.constraints)
    )
  gs[foundIdx].controls =
    if appControls.len > 0:
      Opt.some(appControls)
    else:
      Opt.none(seq[LcnAppPermissionSetting])
  nextDc.host_groups = Opt.some(gs)
  let (prepared, nextBytes, groupDoc, _) = ?mgr.validateCandidate(nextDc)
  var cfg = Opt.none(HostGroupSettings)
  for hgs in prepared.config.hostGroups:
    if hgs.name == groupName:
      cfg = Opt.some(hgs)
      break
  if cfg.isNone:
    return err((ecModule, "validated host group missing from config"))
  mgr.groupMgr.lockGroup()
  defer:
    mgr.groupMgr.unlockGroup()
  let def = buildMergedHostGroupDef(cfg.get, groupDoc)
  ?mgr.persistConfigAtomic(nextBytes)
  let rev = runtimeUpdateHostGroup(mgr.rt, def).valueOr:
    return err(mgr.refusedChange(prevBytes, (error.code, error.message)))
  mgr.groupMgr.updateGroupConfigs(prepared.config.hostGroups, groupDoc)
  ok(
    GroupMutateInfo(
      group: groupName,
      runtimeGroupRevision: rev,
      restartRequired: runtimeHostGroupStatus(mgr.rt, groupName).needsRestart,
    )
  )

proc groupSetRecovery*(
    mgr: LiveConfigManager, groupName: string, recoveryCbor: openArray[byte]
): Result[GroupMutateInfo, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil or mgr.groupMgr == nil:
    return err((ecNotReady, "host group manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, _) = ?mgr.readCheckedConfig()
  let v = decodeCbor(recoveryCbor).valueOr:
    return
      err((ecInvalidParams, "recovery_cbor is not deterministic CBOR: " & error.msg))
  let rec = LcnDcGroupRecovery.fromCbor(v).valueOr:
    return err((ecInvalidParams, "invalid host group recovery settings: " & error))
  var nextDc = curDc
  var gs = nextDc.host_groups.get(@[])
  var foundIdx = -1
  for i, existing in gs:
    if existing.name == groupName:
      foundIdx = i
      break
  if foundIdx < 0:
    return err((ecInvalidParams, "host group " & groupName & " not found"))
  gs[foundIdx].recovery = Opt.some(rec)
  nextDc.host_groups = Opt.some(gs)
  let (prepared, nextBytes, groupDoc, _) = ?mgr.validateCandidate(nextDc)
  mgr.groupMgr.lockGroup()
  defer:
    mgr.groupMgr.unlockGroup()
  ?mgr.persistConfigAtomic(nextBytes)
  mgr.groupMgr.updateGroupConfigs(prepared.config.hostGroups, groupDoc)
  let st = runtimeHostGroupStatus(mgr.rt, groupName)
  let rev = if st.isOk: st.get.definitionRevision else: 0'u64
  ok(
    GroupMutateInfo(group: groupName, runtimeGroupRevision: rev, restartRequired: false)
  )

# Live Orchestration (RDC-F5) -------------------------------------------------

proc orchestrationShow*(
    mgr: LiveConfigManager
): Result[seq[byte], (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (dc, _) = ?mgr.readCheckedConfig()
  let orch = dc.orchestration.get(LcnDcOrchestration())
  let bytes = orch.encode.valueOr:
    return err((ecModule, "failed to encode orchestration: " & error))
  ok(bytes)

proc orchestrationUpdate*(
    mgr: LiveConfigManager, orchCbor: openArray[byte]
): Result[seq[byte], (ErrorCode, string)] =
  ## [RDC-F5] Updates operator `orchestration` in `daemon-config.cbor`,
  ## recomposes S2 via `runtimeReplacePolicy`, preserves composed
  ## `package_manager` and `auto_start` `basecamp_shell` entries in
  ## `orchestratorValue`, refreshes `preparing.setPrepInput`, and pushes live
  ## via `runtimeUpdateOrchestration` (keeping S5 raw RC denial intact). [G1377]
  ## It starts and stops nothing: the instances the orchestrator started stay in
  ## S2 until logosd restarts (`keepStarts`).
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  let v = decodeCbor(orchCbor).valueOr:
    return err(
      (ecInvalidParams, "orchestration_cbor is not deterministic CBOR: " & error.msg)
    )
  let orch = LcnDcOrchestration.fromCbor(v).valueOr:
    return err((ecInvalidParams, "invalid orchestration settings: " & error))
  var nextDc = curDc
  nextDc.orchestration = Opt.some(orch)
  let (prev, _, _, prevHc) = ?mgr.validateCandidate(curDc)
  mgr.keepStarts(prev.composition.orchestrator)
  let (prepared, nextBytes, _, hc) = ?mgr.validateCandidate(nextDc)
  ?mgr.persistConfigAtomic(nextBytes)
  if hc.authorityPolicy.len > 0:
    discard mgr.replacePolicy(hc.authorityPolicy).valueOr:
      return err(mgr.refusedChange(prevBytes, error))
  let pushed =
    if fails(lfOrchestration):
      Result[void, EngineError].err(engineError(ecModule, "test fault"))
    else:
      runtimeUpdateOrchestration(mgr.rt, prepared.composition.orchestrator)
  pushed.isOkOr:
    var undo: Undo
    undo.restorePolicy(mgr, prevHc.authorityPolicy)
    undo.restoreConfig(mgr, prevBytes)
    return err(undo.after((error.code, error.message)))
  var prepId = prepared.config.value.runtime.runtime_instance_id
  when defined(lcnTestHooks):
    if prepared.config.hooks.prepareUnavailable:
      prepId = "test-hook: no orchestrator"
  setPrepInput(
    PrepInput(
      runtimeId: prepId,
      entries: prepared.config.prep.entries,
      graceMs: prepared.config.prep.graceMs,
    )
  )
  let outBytes = orch.encode.valueOr:
    return err((ecModule, "failed to encode orchestration: " & error))
  ok(outBytes)

# Live Routing, Ordering, Stop Deadlines, Declarations (RDC-F5) ---------------

proc routingSet*(
    mgr: LiveConfigManager, routingCbor: openArray[byte]
): Result[uint32, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  let v = decodeCbor(routingCbor).valueOr:
    return
      err((ecInvalidParams, "routing_cbor is not deterministic CBOR: " & error.msg))
  if v.kind != ckArray:
    return err((ecInvalidParams, "routing_cbor must be a CBOR array"))
  var rules: seq[LcnAppRoutingRule]
  for i, item in v.items:
    let r = LcnAppRoutingRule.fromCbor(item).valueOr:
      return err((ecInvalidParams, "routing[" & $i & "]: " & error))
    rules.add(r)
  var nextDc = curDc
  nextDc.routing =
    if rules.len > 0:
      Opt.some(rules)
    else:
      Opt.none(seq[LcnAppRoutingRule])
  let (_, nextBytes, _, hc) = ?mgr.validateCandidate(nextDc)
  ?mgr.persistConfigAtomic(nextBytes)
  runtimeSetRouting(mgr.rt, hc.routing).isOkOr:
    return err(mgr.refusedChange(prevBytes, (error.code, error.message)))
  ok(uint32(rules.len))

proc orderingSet*(
    mgr: LiveConfigManager, orderingCbor: openArray[byte]
): Result[uint32, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  let v = decodeCbor(orderingCbor).valueOr:
    return
      err((ecInvalidParams, "ordering_cbor is not deterministic CBOR: " & error.msg))
  if v.kind != ckArray:
    return err((ecInvalidParams, "ordering_cbor must be a CBOR array"))
  var pairs: seq[LcnAppOrdering]
  for i, item in v.items:
    let o = LcnAppOrdering.fromCbor(item).valueOr:
      return err((ecInvalidParams, "ordering[" & $i & "]: " & error))
    pairs.add(o)
  var nextDc = curDc
  nextDc.ordering =
    if pairs.len > 0:
      Opt.some(pairs)
    else:
      Opt.none(seq[LcnAppOrdering])
  let (_, nextBytes, _, hc) = ?mgr.validateCandidate(nextDc)
  ?mgr.persistConfigAtomic(nextBytes)
  runtimeSetOrdering(mgr.rt, hc.ordering).isOkOr:
    return err(mgr.refusedChange(prevBytes, (error.code, error.message)))
  ok(uint32(pairs.len))

proc stopDeadlineSet*(
    mgr: LiveConfigManager,
    module: Opt[string],
    instance: Opt[string],
    deadlineMs: Opt[uint64],
): Result[uint32, (ErrorCode, string)] =
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  let modStr = module.get("")
  let instStr = instance.get("")
  if modStr.len > 0 and instStr.len > 0:
    return
      err((ecInvalidParams, "stop-deadline-set: module and instance are exclusive"))
  if deadlineMs.isSome and deadlineMs.get > uint64(high(uint32)):
    return err((ecInvalidParams, "stop-deadline-set: deadline_ms exceeds uint32"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  var nextDc = curDc
  if modStr.len == 0 and instStr.len == 0:
    if deadlineMs.isNone:
      nextDc.runtime.stop_deadline_ms = Opt.none(uint32)
    else:
      nextDc.runtime.stop_deadline_ms = Opt.some(uint32(deadlineMs.get))
  else:
    var ds = nextDc.stop_deadlines.get(@[])
    var kept: seq[LcnAppStopDeadline]
    for d in ds:
      let sameMod = modStr.len > 0 and d.module == Opt.some(modStr)
      let sameInst = instStr.len > 0 and d.instance == Opt.some(instStr)
      if not sameMod and not sameInst:
        kept.add(d)
    if deadlineMs.isSome:
      var entry = LcnAppStopDeadline(deadline_ms: uint32(deadlineMs.get))
      if modStr.len > 0:
        entry.module = Opt.some(modStr)
      else:
        entry.instance = Opt.some(instStr)
      kept.add(entry)
    nextDc.stop_deadlines =
      if kept.len > 0:
        Opt.some(kept)
      else:
        Opt.none(seq[LcnAppStopDeadline])
  let (_, nextBytes, _, _) = ?mgr.validateCandidate(nextDc)
  ?mgr.persistConfigAtomic(nextBytes)
  runtimeSetStopDeadline(
    mgr.rt, module = modStr, instance = instStr, deadlineMs = deadlineMs
  ).isOkOr:
    return err(mgr.refusedChange(prevBytes, (error.code, error.message)))
  ok(uint32(nextDc.stop_deadlines.get(@[]).len))

proc registerDeclaration*(
    mgr: LiveConfigManager, declCbor: openArray[byte]
): Result[uint32, (ErrorCode, string)] =
  ## [SPEC CFG §7 l.256-260; RDC-F5] Registers a new non-package declaration
  ## live and persists it to `daemon-config.cbor`, rejecting mutation of any
  ## existing declaration.
  if mgr == nil or mgr.rt == nil:
    return err((ecNotReady, "daemon live configuration manager is not available"))
  acquire(mgr.lock)
  defer:
    release(mgr.lock)
  let (curDc, prevBytes) = ?mgr.readCheckedConfig()
  let v = decodeCbor(declCbor).valueOr:
    return
      err((ecInvalidParams, "declaration_cbor is not deterministic CBOR: " & error.msg))
  let decl = LcnAppDeclaration.fromCbor(v).valueOr:
    return err((ecInvalidParams, "invalid declaration: " & error))
  for existing in curDc.declarations.get(@[]):
    if existing.module == decl.module:
      return err(
        (
          ecInvalidParams,
          "declaration for module " & decl.module &
            " already exists and cannot be mutated (CFG §7)",
        )
      )
  var nextDc = curDc
  var ds = nextDc.declarations.get(@[])
  ds.add(decl)
  nextDc.declarations = Opt.some(ds)
  let (_, nextBytes, _, hc) = ?mgr.validateCandidate(nextDc)
  var found = Opt.none(ModuleDeclaration)
  for d in hc.declarations:
    if d.record.module == decl.module:
      found = Opt.some(d)
      break
  if found.isNone:
    return
      err((ecModule, "validated declaration missing from derived host configuration"))
  ?mgr.persistConfigAtomic(nextBytes)
  runtimeRegisterDeclaration(mgr.rt, found.get).isOkOr:
    return err(mgr.refusedChange(prevBytes, (error.code, error.message)))
  if mgr.groupMgr != nil:
    mgr.groupMgr.updateConfiguredModules(configuredModuleNames(nextDc))
  mgr.pinMgr.updateContext(nextDc)
  ok(uint32(ds.len))

{.pop.}
