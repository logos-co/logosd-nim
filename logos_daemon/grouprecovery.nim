## Generic shared-failure recovery coordinator for host groups
## ([AMEND BCP §5.4]; Phase 4 Step D2; G1245, G1246, G1248, G1378; D2-C4).
##
## Architecture:
## - Single owner of host-group member recovery (`intent == requested`,
##   `state in {error, unloaded}`): `assembleDaemon` wires
##   `orchestration.setExternalRecoveryPredicate` (`P8`) so `lcn_orchestrator`
##   skips `stepRecover` for every instance managed by ANY configured host
##   group (including `recovery.mode == disabled`), eliminating concurrent
##   recovery races and collateral retry-budget exhaustion.
## - Wakeup: `runtimeSetHostGroupHook` pushes `(kind, groupName, generation,
##   unexpected)` into a bounded shared-heap ring under `eventLock` and rings
##   `Bell`; a 5 s safety resync tick catches any coalesced event.
## - Initial resync: immediately after `runtimeStart` succeeds, runs a resync
##   pass to recover persisted `intent == requested, state == unloaded` group
##   members in `bootstrap_member`-first order (uncounted as a crash retry,
##   RUN-1064).
## - A slow start is not a crash [G1378]. How long a member may take to start is
##   the Runtime's to say (`runtime.startup_deadline_ms`): the coordinator waits
##   for as long as the instance is `loaded`, and counts nothing until the
##   Runtime reports an `error` or the group's host ends. `startup-timeout` does
##   count: when the member's realization is still unanswered then, the Runtime
##   ends the group's host, and every member with it, so a member that never
##   starts must end in quarantine like one that crashes.
##   One failure (one execution revision) counts once, and a start that nobody
##   accepted counts nothing.
## - The end of a host that somebody asked for is no crash [SPEC RUNTIME l.3964;
##   IMPL-DECISION G1462]. `holdGroupRecovery` comes with the first word of a
##   shutdown, before anything is prepared for it, and `quiesceGroup` before
##   `stop-group` stops a member: what is seen after that is neither counted nor
##   recovered. A shutdown that no hold announced is seen by the Runtime Control
##   calls, which the Runtime refuses from then on: a host's end counts only when a
##   member's readiness, asked for after it was seen, was answered. The orchestrator
##   goes on leaving the members alone until the Runtime has ended.
## - Two counts use a group up at `max_group_restarts`, and both outlive logosd [SPEC
##   RUNTIME l.3960; IMPL-DECISION G1462]: the crashes of a group that had settled, within
##   `crash_window_ms`, and the starts of `bootstrap_member` in a row that did not settle.
##   The second has no window within a run, since a member that takes long to fail would
##   be started for ever. What a start of logosd does with the members is a resumption and
##   no retry [SPEC RUNTIME l.3941]: `atStart` drops what is older than the window, and
##   the `bootstrap_member` of a group that is still used up gets one start.
## - One worker serves all groups, one after the other. A group's wait ends with
##   its member's start, so at the Runtime's startup deadline at the latest, or
##   as soon as the group is stopped or logosd stops.
## - Thread safety: `GroupRecoveryCoordinatorObj` lives in `allocShared0`
##   manual memory with zero GC-managed fields shared across threads; the
##   worker calls `releasePerThread()` before exit and NEVER holds `groupLock`
##   or `eventLock` across RC calls or sleeps.

{.push raises: [], gcsafe.}

import std/[algorithm, atomics, locks, monotimes, sets, tables, times]
import results
import logos_sdk_common/base/perthread
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/iface/outcome
import logos_core/runtime/[bell, host]
import ./[config, hostgroups, livefaults, logging, session]

export results

const
  RingSlots = 64
  SafetyResyncMs = 5_000'i64
  PollSliceMs = 25'i64
  RcCallTimeoutMs = 30_000 ## for the Runtime's own answers; none waits for a start
  GroupHoldMs = 5_000 ## the test step `group-hold`
  StartSliceMs = 1_000
    ## One wait for the answer of `recover_module`, which comes when the start
    ## has ended: a cancel is seen between two.
  MaxQuiescedGroups = 64
  NonCrashFailureKinds = [
    "authority-denied", "authority-revoked", "permission-enforcement-failed",
    "configuration-missing", "static-binding-mismatch",
  ]
  StartupTimeout = "startup-timeout"
    ## [RUNTIME §3.4 l.633] A start that took too long. The Runtime ends the host
    ## only when the member's realization is still unanswered then: the member
    ## shows the failure a little before that host is gone.
  HostEndMs = 10_000'i64 ## the longest wait for the report of that end
  UndecidedFailureKinds =
    ["authority-evaluation-failed", "authority-expired", "prerequisite-unavailable"]
    ## Recovered again, but no crash of the member: it did not run, or was
    ## stopped while its authority could not be decided.
  OnlyBootstrap = "in the mode bootstrap-only, only the bootstrap_member is recovered"
  OnlyBootstrapNow = "the group's restarts are used up"
  Quarantined = "it is quarantined"

type
  RcCallOutcome* = object
    code*: ErrorCode
    response*: seq[byte]
    message*: Opt[string]

  RcInvokeFn* = proc(
    methodName: string, params: seq[byte], deadlineMs: int
  ): RcCallOutcome {.nimcall, gcsafe, raises: [].}

  RingEvent = object
    kind: HostGroupEventKind
    nameLen: int
    nameBuf: array[MaxHostGroupNameBytes, char]
    generation: uint64
    unexpected: bool

  QuiesceSlot = object
    used: bool
    nameLen: int
    nameBuf: array[MaxHostGroupNameBytes, char]
    quiesced: bool
    cleanResync: bool
    gen: uint64

  GroupRecoveryCoordinatorObj = object
    eventLock: Lock ## Leaf lock for ring buffer & quiesce table only.
    bell: Bell
    quit: Atomic[bool]
    holds: Atomic[int] ## [G1462] shutdowns asked for and not refused
    started: bool
    worker: Thread[GroupRecoveryCoordinator]
    groupMgr: HostGroupManager
    rcInvoke: RcInvokeFn
    ring: array[RingSlots, RingEvent]
    ringHead: int
    ringCount: int
    overflow: bool
    quiesce: array[MaxQuiescedGroups, QuiesceSlot]

  GroupRecoveryCoordinator* = ptr GroupRecoveryCoordinatorObj

  MemberSnapshot = object
    instance: string
    module: string
    state: LogosNSRuntimeControlStateKind
    intent: LogosNSRuntimeControlExecutionStateIntentChoiceKind
    execRevision: uint64
    failureKind: string

  GroupRuntimeTrack = object
    lastSeenGen: uint64
    crashAccounted: bool
    coPresent: seq[(string, string)] ## (instance, module) last observed settled/ready
    readyWatch: Table[string, tuple[readySinceMs: int64, gen, execRevision: uint64]]
      ## instance -> since when it has been ready in one start; for a quarantined
      ## member and for one whose settled start clears the episode [G1462]
    timedOut: Table[string, uint64]
      ## instance -> the last `startup-timeout` revision whose host's end was
      ## awaited, or had come
    accountedErrors: Table[string, uint64]
      ## [D2-R2] instance -> last crash Error execRevision already accounted or cleared
    nonCrashLogged: Table[string, uint64]
      ## [D2-R2] instance -> last NonCrashFailureKinds execRevision already logged
    usedUpSaid: bool ## [G1462] the log has the line for an `exhausted` group
    firstDue, cleanDue: bool
      ## [G1462] The first look of this run, or the one after `clear-group-quarantine`,
      ## is still to come: a stop may end the pass that was to take it.
    oneStart: bool
      ## [G1462] The group came used up from an earlier run, and its
      ## `bootstrap_member` has not had this run's one start yet.

# Pure backoff & sorting helpers ----------------------------------------------

func computeBackoffMs*(consecutiveCrashes, initialMs, maxMs: uint32): uint64 =
  ## [D2-C4 #4] Safe exponential backoff in uint64 with shift clamped to 0..30
  ## (zero shift-overflow UB even when `max_group_restarts == 100`).
  if initialMs == 0'u32:
    return 0'u64
  let shift = min(max(int(consecutiveCrashes) - 1, 0), 30)
  let factor = 1'u64 shl shift
  let raw = uint64(initialMs) * factor
  min(uint64(maxMs), raw)

proc monoMsNow(): int64 =
  getMonoTime().ticks div 1_000_000

func slotName(buf: array[MaxHostGroupNameBytes, char], n: int): string =
  result = newString(n)
  for i in 0 ..< n:
    result[i] = buf[i]

proc setSlotName(
    buf: var array[MaxHostGroupNameBytes, char], nameLen: var int, name: string
) =
  let n = min(name.len, MaxHostGroupNameBytes)
  for i in 0 ..< n:
    buf[i] = name[i]
  nameLen = n

# Hook callback (called on Runtime thread — strictly non-blocking!) -----------

proc hostGroupEventCallback*(
    userData: pointer,
    kind: HostGroupEventKind,
    groupName: string,
    generation: uint64,
    unexpected: bool,
) {.nimcall, gcsafe, raises: [].} =
  ## [G1248] Registered via `runtimeSetHostGroupHook`. Copies into fixed ring
  ## and rings `Bell`; never calls back into Runtime.
  let c = cast[GroupRecoveryCoordinator](userData)
  if c == nil or c.quit.load:
    return
  withLock c.eventLock:
    if c.ringCount == RingSlots:
      c.overflow = true
    else:
      let idx = (c.ringHead + c.ringCount) mod RingSlots
      c.ring[idx].kind = kind
      setSlotName(c.ring[idx].nameBuf, c.ring[idx].nameLen, groupName)
      c.ring[idx].generation = generation
      c.ring[idx].unexpected = unexpected
      inc c.ringCount
  c.bell.ring()

# Quiesce / cancel controls (called by `stop-group` under RUN-0687) -----------

proc holdGroupRecovery*(c: GroupRecoveryCoordinator) =
  ## [G1462] A shutdown is asked for, or is about to be: from here nothing is
  ## counted and nothing started again. Does not wait for the worker.
  if c == nil:
    return
  discard c.holds.fetchAdd(1)
  c.bell.ring()

proc releaseGroupRecovery*(c: GroupRecoveryCoordinator) =
  ## The shutdown of one `holdGroupRecovery` was refused. What came meanwhile was
  ## kept and is handled now.
  if c == nil:
    return
  discard c.holds.fetchSub(1)
  c.bell.ring()

proc shutdownIsAskedFor*(c: GroupRecoveryCoordinator): bool =
  ## [G1462, G1474] logosd ends, or was asked to and has not refused.
  c != nil and (c.quit.load or c.holds.load > 0)

proc quiesceGroup*(c: GroupRecoveryCoordinator, groupName: string) =
  ## Cancels any active recovery wave or backoff sleep for `groupName` and
  ## prevents new waves until `resumeGroup`.
  if c == nil:
    return
  withLock c.eventLock:
    for i in 0 ..< MaxQuiescedGroups:
      if c.quiesce[i].used and
          slotName(c.quiesce[i].nameBuf, c.quiesce[i].nameLen) == groupName:
        c.quiesce[i].quiesced = true
        inc c.quiesce[i].gen
        c.bell.ring()
        return
    for i in 0 ..< MaxQuiescedGroups:
      if not c.quiesce[i].used:
        c.quiesce[i].used = true
        setSlotName(c.quiesce[i].nameBuf, c.quiesce[i].nameLen, groupName)
        c.quiesce[i].quiesced = true
        c.quiesce[i].gen = 1'u64
        c.bell.ring()
        return

proc resumeGroup*(c: GroupRecoveryCoordinator, groupName: string) =
  if c == nil:
    return
  withLock c.eventLock:
    for i in 0 ..< MaxQuiescedGroups:
      if c.quiesce[i].used and
          slotName(c.quiesce[i].nameBuf, c.quiesce[i].nameLen) == groupName:
        c.quiesce[i].quiesced = false
        c.bell.ring()
        return

proc quiesceState(c: GroupRecoveryCoordinator, groupName: string): (bool, uint64) =
  if c == nil:
    return (false, 0'u64)
  withLock c.eventLock:
    for i in 0 ..< MaxQuiescedGroups:
      if c.quiesce[i].used and
          slotName(c.quiesce[i].nameBuf, c.quiesce[i].nameLen) == groupName:
        return (c.quiesce[i].quiesced, c.quiesce[i].gen)
  (false, 0'u64)

proc isCancelled(
    c: GroupRecoveryCoordinator, groupName: string, startGen: uint64
): bool =
  if c.quit.load or c.holds.load > 0:
    return true
  let (q, g) = c.quiesceState(groupName)
  if q or g != startGen:
    return true
  c.groupMgr.isStopping(groupName)

proc hostEndWaits(c: GroupRecoveryCoordinator, groupName: string): bool =
  ## Whether the Runtime has reported an end of this group's host that no pass has
  ## taken yet. It reports one before any member shows the failure (G1248).
  withLock c.eventLock:
    if c.overflow:
      return true
    for i in 0 ..< c.ringCount:
      let ev = c.ring[(c.ringHead + i) mod RingSlots]
      if ev.kind == hgeHostEnded and slotName(ev.nameBuf, ev.nameLen) == groupName:
        return true
  false

proc awaitHostEnd(c: GroupRecoveryCoordinator, groupName: string, startGen: uint64) =
  ## Waits for that report, a cancel, or `HostEndMs`.
  let deadline = getMonoTime() + initDuration(milliseconds = HostEndMs)
  while getMonoTime() < deadline and not c.hostEndWaits(groupName) and
      not c.isCancelled(groupName, startGen):
    c.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = PollSliceMs)))

# Runtime Control helpers (via ctlmodule's S3 binding) ------------------------

proc rcListModules(c: GroupRecoveryCoordinator): Result[seq[(string, string)], string] =
  ## [D2-R3] Paginates `list_modules` over `next_cursor` until exhausted
  ## (matching `ctlmodule.allInstanceModules`).
  var cursor = Opt.none(LogosNSRuntimeControlCursor)
  var outList: seq[(string, string)]
  while true:
    if c.quit.load:
      return err("coordinator stopping")
    var req: LogosNSRuntimeControlListModulesRequest
    req.limit = Opt.some(uint16(256))
    if cursor.isSome:
      req.cursor = cursor
    let params = req.encode.valueOr:
      return err("list_modules encode: " & error)
    let o = c.rcInvoke("list_modules", params, RcCallTimeoutMs)
    if o.code != ecOk:
      return err(
        "list_modules: " & $o.code & (
          if o.message.isSome: ": " & o.message.get else: ""
        )
      )
    let resp = LogosNSRuntimeControlListModulesResponse.decode(o.response).valueOr:
      return err("list_modules decode: " & error)
    for item in resp.modules:
      if item.instance.isSome:
        outList.add((item.instance.get, item.module))
    if resp.next_cursor.isNone:
      return ok(outList)
    cursor = resp.next_cursor

proc rcGetReadiness(
    c: GroupRecoveryCoordinator, module, instance: string
): Result[MemberSnapshot, string] =
  var req: LogosNSRuntimeControlGetReadinessRequest
  req.module = module
  req.instance = Opt.some(instance)
  let params = req.encode.valueOr:
    return err("get_readiness encode: " & error)
  let o = c.rcInvoke("get_readiness", params, RcCallTimeoutMs)
  if o.code != ecOk:
    return err(
      "get_readiness: " & $o.code & (if o.message.isSome: ": " & o.message.get
      else: "")
    )
  let resp = LogosNSRuntimeControlGetReadinessResponse.decode(o.response).valueOr:
    return err("get_readiness decode: " & error)
  var snap: MemberSnapshot
  snap.instance = resp.instance.get(instance)
  snap.module = resp.module
  snap.state = resp.state.kind
  if resp.execution.isSome:
    snap.intent = resp.execution.get.intent.kind
    snap.execRevision = resp.execution.get.revision
  else:
    snap.intent = LogosNSRuntimeControlExecutionStateIntentChoiceKind.Uninitialized
    snap.execRevision = 0'u64
  if resp.failure.isSome:
    snap.failureKind = resp.failure.get
  ok(snap)

proc isCrash(s: MemberSnapshot): bool =
  ## The member failed by itself or with its host, as the Runtime classified it.
  s.state == LogosNSRuntimeControlStateKind.Error and
    s.failureKind notin NonCrashFailureKinds and
    s.failureKind notin UndecidedFailureKinds

proc rcRecoverModule(
    c: GroupRecoveryCoordinator,
    groupName: string,
    startGen: uint64,
    module, instance: string,
): Result[void, string] =
  ## [RUNTIME §9.3 recover_module] Starts the member again and returns when that
  ## start has ended, however it ended: `get_readiness` says how. Only the
  ## Runtime ends a start that takes too long. An error: nothing was started.
  ## Supplies `expected_execution_revision` from fresh `get_readiness`, and
  ## retries briefly while previous realization teardown (`ecNotReady`) or
  ## `Stale_revision` settles.
  var refusals = 0
  var asked = Opt.none(uint64)
    ## The execution revision of a request whose answer did not come in time. A
    ## later one means that it was accepted.
  while true:
    if c.isCancelled(groupName, startGen):
      return err("cancelled")
    let rd = ?c.rcGetReadiness(module, instance)
    if rd.state == LogosNSRuntimeControlStateKind.Ready:
      return ok()
    if rd.intent != LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested:
      return err("recover_module: execution intent is not requested")
    if rd.state == LogosNSRuntimeControlStateKind.Loaded:
      asked = Opt.some(0'u64)
      c.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = PollSliceMs)))
      continue
    if asked.isSome and rd.execRevision != asked.get:
      return ok()
    asked = Opt.none(uint64)
    var req: LogosNSRuntimeControlRecoverModuleRequest
    req.module = module
    req.instance = instance
    req.expected_execution_revision = rd.execRevision
    let params = req.encode.valueOr:
      return err("recover_module encode: " & error)
    let o = c.rcInvoke("recover_module", params, StartSliceMs)
    if o.code == ecTimeout:
      asked = Opt.some(rd.execRevision)
      continue
    if o.code == ecNotReady and refusals < 59:
      inc refusals
      c.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = 50)))
      continue
    if o.code != ecOk:
      return err(
        "recover_module: " & $o.code &
          (if o.message.isSome: ": " & o.message.get else: "")
      )
    let resp = LogosNSRuntimeControlRecoverModuleResponse.decode(o.response).valueOr:
      return err("recover_module decode: " & error)
    if resp.kind == LogosNSRuntimeControlRecoverModuleResponseKind.Map_error:
      let ek = resp.arm_Map_error.error.code.kind
      if ek == LogosNSRuntimeControlErrorCodeKind.Stale_revision and refusals < 59:
        inc refusals
        c.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = 25)))
        continue
      return err("recover_module error: " & $ek)
    return ok()

func withdrawalLine(
    group: string, p: MemberSnapshot, why: string, r: Result[bool, EngineError]
): tuple[text: string, warn: bool] =
  ## [G1499] What the log says of an answer of `runtimeWithdrawRequest`; empty: nothing.
  ## The line of a withdrawal is its only record of who ordered it and why.
  let done =
    "host-group " & group & ": logosd withdrew the request to run " & p.instance & " (" &
    p.module & "): " & why
  if r.isOk:
    if r.get:
      result = (done, false)
  elif r.error.code == ecModule:
    # The member is stopped, and the next write that succeeds holds it.
    result = (done & " (not on the disk yet: " & r.error.message & ")", true)
  elif r.error.code != ecNotReady: # the Runtime is shutting down
    result = (
      "host-group " & group & ": the request to run " & p.instance &
        " was not withdrawn: " & r.error.message,
      true,
    )

proc withdraw(
    c: GroupRecoveryCoordinator, group: string, p: MemberSnapshot, why: string
) =
  ## [G1499] The member that was read as `p` stays down: its request to run is withdrawn,
  ## so that nothing starts it later by itself. Only while nobody works on it, which the
  ## Runtime judges in one turn. A start that somebody asked for looks the same from here
  ## until it is `loaded`, and is never ended: the next pass reads what became of it.
  let r = runtimeWithdrawRequest(c.groupMgr.rtOf, p.instance, p.execRevision)
  let line = withdrawalLine(group, p, why, r)
  if line.warn:
    logWarn(line.text)
  elif line.text.len > 0:
    logInfo(line.text)

proc withdrawNow(c: GroupRecoveryCoordinator, group, module, instance, why: string) =
  ## [G1499] As `withdraw`, for a member that has changed since the pass read it.
  let rd = c.rcGetReadiness(module, instance).valueOr:
    return # the next pass finds it quarantined
  c.withdraw(group, rd, why)

# Store episode & quarantine mutators (under groupLock briefly) ---------------

proc findEpisodeIdx(doc: LcnHostGroupsStore, group: string): int =
  if doc.recovery_episodes.isSome:
    for i, ep in doc.recovery_episodes.get:
      if ep.group == group:
        return i
  -1

proc getOrCreateEpisode(
    doc: var LcnHostGroupsStore, group: string
): LcnHostGroupEpisode =
  let idx = findEpisodeIdx(doc, group)
  if idx >= 0:
    return doc.recovery_episodes.get[idx]
  LcnHostGroupEpisode(group: group)

proc putEpisode(doc: var LcnHostGroupsStore, ep: LcnHostGroupEpisode) =
  var eps = doc.recovery_episodes.get(@[])
  var found = false
  for i in 0 ..< eps.len:
    if eps[i].group == ep.group:
      eps[i] = ep
      found = true
      break
  if not found:
    eps.add(ep)
  doc.recovery_episodes = Opt.some(eps)

proc findSuspectIdx(ep: LcnHostGroupEpisode, instance: string): int =
  for i, s in ep.suspects:
    if s.instance == instance:
      return i
  -1

proc bumpAttributed(ep: var LcnHostGroupEpisode, instance, module: string): uint32 =
  let idx = findSuspectIdx(ep, instance)
  if idx >= 0:
    inc ep.suspects[idx].attributed_crashes
    return ep.suspects[idx].attributed_crashes
  ep.suspects.add(
    LcnHostGroupSuspect(
      instance: instance,
      module: module,
      attributed_crashes: 1'u32,
      co_present_crashes: 0'u32,
    )
  )
  1'u32

proc bumpCoPresent(ep: var LcnHostGroupEpisode, instance, module: string) =
  let idx = findSuspectIdx(ep, instance)
  if idx >= 0:
    inc ep.suspects[idx].co_present_crashes
  else:
    ep.suspects.add(
      LcnHostGroupSuspect(
        instance: instance,
        module: module,
        attributed_crashes: 0'u32,
        co_present_crashes: 1'u32,
      )
    )

proc suspectCounts(ep: LcnHostGroupEpisode, instance: string): (uint32, uint32) =
  let idx = findSuspectIdx(ep, instance)
  if idx >= 0:
    return (ep.suspects[idx].attributed_crashes, ep.suspects[idx].co_present_crashes)
  (0'u32, 0'u32)

proc isQuarantinedIn(doc: LcnHostGroupsStore, group, instance: string): bool =
  if doc.quarantined.isSome:
    for q in doc.quarantined.get:
      if q.group == group and q.instance == instance:
        return true
  false

proc addQuarantineIn(
    doc: var LcnHostGroupsStore,
    group, instance, module: string,
    crashes: uint32,
    tsMs: uint64,
    reason: string,
) =
  var qs = doc.quarantined.get(@[])
  var found = false
  for i in 0 ..< qs.len:
    if qs[i].group == group and qs[i].instance == instance:
      qs[i].crashes_attributed = crashes
      qs[i].quarantined_at_ms = tsMs
      qs[i].reason = reason
      found = true
      break
  if not found:
    qs.add(
      LcnHostGroupQuarantine(
        group: group,
        instance: instance,
        module: module,
        crashes_attributed: crashes,
        quarantined_at_ms: tsMs,
        reason: reason,
      )
    )
  doc.quarantined = Opt.some(qs)

proc removeQuarantineIn(doc: var LcnHostGroupsStore, group, instance: string): bool =
  if doc.quarantined.isNone:
    return false
  var kept: seq[LcnHostGroupQuarantine]
  for q in doc.quarantined.get:
    if q.group == group and q.instance == instance:
      result = true
    else:
      kept.add(q)
  if kept.len > 0:
    doc.quarantined = Opt.some(kept)
  else:
    doc.quarantined = Opt.none(seq[LcnHostGroupQuarantine])

func inWindow(t, nowMs: uint64, windowMs: uint32): bool =
  ## [G1462] A time after `nowMs` is from before the clock was set back. It counts as
  ## past, or it would hold the group up until the clock is there again.
  t <= nowMs and nowMs - t <= uint64(windowMs)

func pruneWindow(ts: var seq[uint64], nowMs: uint64, windowMs: uint32) =
  var kept: seq[uint64]
  for t in ts:
    if t.inWindow(nowMs, windowMs):
      kept.add(t)
  ts = kept

func atStart*(
    ep: LcnHostGroupEpisode, nowMs: uint64, windowMs: uint32
): LcnHostGroupEpisode =
  ## [IMPL-DECISION G1462] The stored accounting as a start of logosd takes it over:
  ## without what is older than `crash_window_ms`, each count by its own times, and used
  ## up only while one of them has something left. The suspects stay as they are.
  result = ep
  result.crash_timestamps_ms.pruneWindow(nowMs, windowMs)
  # An older logosd wrote no time of these. Each came after a recovery.
  let last = ep.bootstrap_crashed_at_ms.get(ep.last_recover_at_ms.get(0'u64))
  if ep.bootstrap_crashes == 0'u32 or not last.inWindow(nowMs, windowMs):
    result.bootstrap_crashes = 0'u32
    result.bootstrap_crashed_at_ms = Opt.none(uint64)
    if result.crash_timestamps_ms.len == 0:
      result.consecutive_crashes = 0'u32
      result.exhausted = false

func charge(ep: var LcnHostGroupEpisode, nowMs: uint64, limit: uint32) =
  ## [G1462] One more start of the `bootstrap_member` in a row that did not settle. It
  ## is no crash of the group: the window of those has no time of it.
  inc ep.bootstrap_crashes
  ep.bootstrap_crashed_at_ms = Opt.some(nowMs)
  if ep.bootstrap_crashes >= limit:
    ep.exhausted = true

func chargeAlone(ep: var LcnHostGroupEpisode, nowMs: uint64, windowMs, limit: uint32) =
  ## [G1462] The `bootstrap_member` failed while its host lives on. With no failed start
  ## before it, that is the crash of a member that had settled, so it has a time in the
  ## window too: a settled start ends the row, and such crashes would never reach `limit`.
  if ep.bootstrap_crashes == 0'u32:
    ep.crash_timestamps_ms.pruneWindow(nowMs, windowMs)
    ep.crash_timestamps_ms.add(nowMs)
    if uint32(ep.crash_timestamps_ms.len) >= limit:
      ep.exhausted = true
  ep.charge(nowMs, limit)

func credit(ep: var LcnHostGroupEpisode) =
  ## [G1462] A start settled that ends the row, whoever started the member. A group that
  ## was used up begins anew with it.
  ep.bootstrap_crashes = 0'u32
  ep.bootstrap_crashed_at_ms = Opt.none(uint64)
  if ep.exhausted:
    ep.exhausted = false
    ep.crash_timestamps_ms = @[]
    ep.consecutive_crashes = 0'u32

proc readStoreLocked(mgr: HostGroupManager): Result[LcnHostGroupsStore, string] =
  mgr.lockGroup()
  defer:
    mgr.unlockGroup()
  readHostGroupsStore(mgr.sessionOf)

proc updateStoreLocked(
    mgr: HostGroupManager,
    fn: proc(doc: var LcnHostGroupsStore) {.closure, gcsafe, raises: [].},
): Result[LcnHostGroupsStore, string] =
  ## Acquires `groupLock`, reads `state/host-groups.cbor`, applies `fn`,
  ## persists atomically (`0600` + fsync), refreshes snapshot, and releases.
  mgr.lockGroup()
  defer:
    mgr.unlockGroup()
  var doc = ?readHostGroupsStore(mgr.sessionOf)
  fn(doc)
  inc doc.revision
  ?writeHostGroupsStore(mgr.sessionOf, doc)
  mgr.refreshSnapshot(doc)
  ok(doc)

# Interruptible sleep & settle wait -------------------------------------------

proc sleepInterruptible(
    c: GroupRecoveryCoordinator, groupName: string, startGen: uint64, ms: uint64
): bool =
  ## Sleeps `ms` milliseconds, returning `false` early if cancelled/quiesced/quit.
  if ms == 0'u64:
    return not c.isCancelled(groupName, startGen)
  let deadline = getMonoTime() + initDuration(milliseconds = int64(ms))
  while true:
    if c.isCancelled(groupName, startGen):
      return false
    let now = getMonoTime()
    if now >= deadline:
      return true
    let rem = inMilliseconds(deadline - now)
    let slice = min(rem, PollSliceMs)
    if slice > 0:
      c.bell.wait(Opt.some(now + initDuration(milliseconds = slice)))

type SettleOutcome = enum
  soSettled ## member reached `ready` and stayed ready for `settle_ms`
  soHostCrashed ## GroupHost ended or generation changed
  soMemberFailed ## member entered `msError` while host stayed alive
  soNonCrashRefusal ## Case D: policy/config refusal, or a stop by the Runtime
  soCancelled
    ## coordinator quitting, `stop-group` quiesced `group`, the member stopped by
    ## a client, or no answer about its state

proc waitMemberSettle(
    c: GroupRecoveryCoordinator,
    cfg: HostGroupSettings,
    track: var GroupRuntimeTrack,
    startGen: uint64,
    module, instance: string,
    genBefore: uint64,
    expectNewHost: bool,
): SettleOutcome =
  ## After `rcRecoverModule`: waits for `instance` to remain `ready`
  ## continuously for `cfg.recovery.settleMs`. Detects host crashes (`not
  ## hostAlive` or generation drop), single-member failures, and Case D
  ## non-crash refusals. A member still `loaded` is starting, whatever the time.
  let rt = c.groupMgr.rtOf

  proc wasStopped(rd: MemberSnapshot): bool =
    ## [G1462] Asked after a failure was seen, so a stop that caused it is seen too.
    c.isCancelled(cfg.name, startGen) or
      rd.intent != LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested

  template crashed(rd: MemberSnapshot): SettleOutcome =
    if rd.wasStopped: soCancelled else: soHostCrashed

  var lastRead = monoMsNow()
  var readySince = -1'i64
  var seenHostGen = if expectNewHost: 0'u64 else: genBefore
  while true:
    if c.isCancelled(cfg.name, startGen):
      return soCancelled
    let stRes = runtimeHostGroupStatus(rt, cfg.name)
    let rdRes = c.rcGetReadiness(module, instance)
    if stRes.isOk and rdRes.isOk: # [G1462] in this order, and both
      let st = stRes.get
      if seenHostGen == 0'u64 and st.hostAlive and st.hostGeneration != genBefore:
        seenHostGen = st.hostGeneration
      elif seenHostGen != 0'u64:
        if not st.hostAlive or st.hostGeneration != seenHostGen:
          return crashed(rdRes.get)
      elif not expectNewHost and genBefore != 0'u64:
        if not st.hostAlive or st.hostGeneration != genBefore:
          return crashed(rdRes.get)
    if rdRes.isOk:
      let rd = rdRes.get
      let now = monoMsNow()
      lastRead = now
      if rd.state == LogosNSRuntimeControlStateKind.Ready:
        if readySince < 0:
          readySince = now
        if now - readySince >= int64(cfg.recovery.settleMs):
          return soSettled
      elif rd.state == LogosNSRuntimeControlStateKind.Error:
        if not rd.isCrash:
          return soNonCrashRefusal
        if stRes.isOk and stRes.get.hostAlive and
            (seenHostGen == 0'u64 or stRes.get.hostGeneration == seenHostGen):
          if rd.wasStopped:
            return soCancelled
          # Counted by the caller: not once more by the next pass.
          track.accountedErrors[instance] = rd.execRevision
          return soMemberFailed
        return crashed(rd)
      elif rd.state == LogosNSRuntimeControlStateKind.Loaded:
        readySince = -1'i64
      elif rd.intent != LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested:
        return soCancelled
      else:
        return soNonCrashRefusal
    elif monoMsNow() - lastRead >= RcCallTimeoutMs:
      return soCancelled
    let sliceEnd = getMonoTime() + initDuration(milliseconds = PollSliceMs)
    c.bell.wait(Opt.some(sliceEnd))

# Per-group recovery evaluation -----------------------------------------------

proc isNewCrash(track: GroupRuntimeTrack, s: MemberSnapshot): bool =
  ## A failure of `s` that no pass has counted: each counts once.
  s.isCrash and
    track.accountedErrors.getOrDefault(s.instance, uint64.high) != s.execRevision

proc collectGroupSnapshots(
    c: GroupRecoveryCoordinator,
    cfg: HostGroupSettings,
    modByInst: Table[string, string],
): Result[(HostGroupLiveStatus, seq[MemberSnapshot]), string] =
  let rt = c.groupMgr.rtOf
  let st = runtimeHostGroupStatus(rt, cfg.name).valueOr:
    return err("hostGroupStatus(" & cfg.name & "): " & error.message)
  if st.hostAlive:
    holdOnce(lfGroupHold, GroupHoldMs)
  var instSet = initHashSet[string]()
  for id in st.managedInstances:
    instSet.incl(id)
  if cfg.bootstrapMember.isSome and cfg.bootstrapMember.get in modByInst:
    if not cfg.allowSoloFallback:
      instSet.incl(cfg.bootstrapMember.get)
  var insts = instSet.toSeq
  insts.sort()
  var snaps: seq[MemberSnapshot]
  for id in insts:
    if id notin modByInst:
      continue
    let mName = modByInst.getOrDefault(id)
    let rd = c.rcGetReadiness(mName, id)
    if rd.isOk:
      snaps.add(rd.get)
  ok((st, snaps))

proc sayUsedUp(track: var GroupRuntimeTrack, cfg: HostGroupSettings, why: string) =
  ## [G1462] The one line that says why a group stays down and what clears it, once
  ## until it is cleared, in every mode.
  if track.usedUpSaid:
    return
  track.usedUpSaid = true
  logWarn(
    "host-group " & cfg.name & ": " & why & "; nothing of it is started again while " &
      "logosd runs, until `logosctl group clear-quarantine " & cfg.name & "`"
  )

proc sayCleared(
    track: var GroupRuntimeTrack, cfg: HostGroupSettings, instance: string
) =
  track.usedUpSaid = false
  track.oneStart = false
  track.crashAccounted = false
  logInfo(
    "host-group " & cfg.name & ": " & instance &
      " settled; the group is not used up any more, and its counts are 0"
  )

proc settleBootstrap(
    c: GroupRecoveryCoordinator,
    cfg: HostGroupSettings,
    track: var GroupRuntimeTrack,
    startGen: uint64,
    b: MemberSnapshot,
    genBefore: uint64,
    expectNewHost: bool,
): SettleOutcome =
  ## [G1462] How a start of the `bootstrap_member` ended, and what that does to its count:
  ## a failure is one more in a row, a settled start sets it to 0.
  if track.oneStart:
    track.oneStart = false
    logInfo(
      "host-group " & cfg.name & ": its automatic recovery was used up earlier; " &
        "bootstrap_member " & b.instance & " was started once more, as in each run"
    )
  result = c.waitMemberSettle(
    cfg, track, startGen, b.module, b.instance, genBefore, expectNewHost
  )
  var wasUsedUp = false
  var usedUp = false
  let atMs = nowMsHostGroups()
  case result
  of soSettled:
    discard updateStoreLocked(
      c.groupMgr,
      proc(d: var LcnHostGroupsStore) =
        var ep = d.getOrCreateEpisode(cfg.name)
        wasUsedUp = ep.exhausted
        ep.credit()
        if cfg.recovery.mode == grmBootstrapOnly:
          ep.consecutive_crashes = 0'u32
        d.putEpisode(ep),
    )
    if wasUsedUp:
      track.sayCleared(cfg, b.instance)
  of soHostCrashed, soMemberFailed:
    track.crashAccounted = true
    discard updateStoreLocked(
      c.groupMgr,
      proc(d: var LcnHostGroupsStore) =
        var ep = d.getOrCreateEpisode(cfg.name)
        wasUsedUp = ep.exhausted
        ep.charge(atMs, cfg.recovery.maxGroupRestarts)
        usedUp = ep.exhausted
        d.putEpisode(ep),
    )
    if usedUp:
      track.sayUsedUp(
        cfg,
        "bootstrap_member " & b.instance & (
          if wasUsedUp: " did not settle in the one start of this run"
          else: " used up max_group_restarts"
        ),
      )
    else:
      c.bell.ring()
  of soNonCrashRefusal, soCancelled:
    discard

proc processGroup(
    c: GroupRecoveryCoordinator,
    cfg: HostGroupSettings,
    modByInst: Table[string, string],
    track: var GroupRuntimeTrack,
    hostEndedUnexpected: bool,
    initialResync: bool,
    cleanResync: bool,
) =
  track.firstDue = track.firstDue or initialResync
  track.cleanDue = track.cleanDue or cleanResync
  let (_, startGen) = c.quiesceState(cfg.name)
  if c.isCancelled(cfg.name, startGen):
    return
  let snapPair = c.collectGroupSnapshots(cfg, modByInst).valueOr:
    return
  if c.isCancelled(cfg.name, startGen):
    return # [G1462] what was read may be the work of that stop
  let (st, snaps) = snapPair
  let mgr = c.groupMgr
  let rec = cfg.recovery

  var doc = readStoreLocked(mgr).valueOr:
    return
  let atFirst = track.firstDue
  let atClean = track.cleanDue
  track.firstDue = false
  track.cleanDue = false

  # [D2-R2] On explicit operator `clear-group-quarantine` resync, mark all
  # pre-existing Error revisions as accounted and clear pending crashAccounted
  # so recovery begins cleanly without burning a phantom crash slot.
  # [G1462] So at the first look of a run: a member that comes back in `error` failed in
  # an earlier one, and no host of it is still to end.
  if atClean or atFirst:
    track.crashAccounted = false
    for s in snaps:
      if s.state == LogosNSRuntimeControlStateKind.Error:
        track.accountedErrors[s.instance] = s.execRevision
        if atFirst:
          track.timedOut[s.instance] = s.execRevision

  if atFirst:
    let stored = doc.getOrCreateEpisode(cfg.name)
    let atMs = nowMsHostGroups()
    let kept = stored.atStart(atMs, rec.crashWindowMs)
    track.oneStart = kept.exhausted
    if kept != stored:
      let upd = updateStoreLocked(
        mgr,
        proc(d: var LcnHostGroupsStore) =
          d.putEpisode(d.getOrCreateEpisode(cfg.name).atStart(atMs, rec.crashWindowMs)),
      )
      if upd.isOk:
        doc = upd.get
      if stored.exhausted and not kept.exhausted:
        logInfo(
          "host-group " & cfg.name & ": it was used up, and its last crash is longer " &
            "ago than crash_window_ms: its counts begin anew"
        )

  # The members are read after the host, one by one, so an error among them may be
  # the end of the host since then. The next pass, which has that event, counts it
  # as the group's crash; here it would look like a failure of that member alone.
  # A member whose start timed out takes the host with it: started again before the
  # host is gone, it would run without its bootstrap member, which would then be
  # charged with the next failure. So such a failure waits for the report, whatever
  # the status says: a host that has ended reads as gone before the Runtime has
  # told any member. What was read is old after the wait, so the next pass reads
  # again, also when no report came.
  var timedOut = false
  for s in snaps:
    if s.state == LogosNSRuntimeControlStateKind.Error and
        s.failureKind == StartupTimeout and
        track.timedOut.getOrDefault(s.instance, uint64.high) != s.execRevision:
      track.timedOut[s.instance] = s.execRevision
      timedOut = true
  if not hostEndedUnexpected:
    if c.hostEndWaits(cfg.name):
      return
    if timedOut and rec.mode != grmDisabled:
      c.awaitHostEnd(cfg.name, startGen)
      c.bell.ring()
      return

  # A member that stays ready for `settle_ms`, whoever started it, is exonerated (plan
  # §5.3 item 3); the `bootstrap_member`, or any member of a group without one, also
  # clears the episode [G1462].
  if st.hostAlive:
    var readyPeers: seq[(string, string)]
    let nowMono = monoMsNow()
    for s in snaps:
      if s.state == LogosNSRuntimeControlStateKind.Ready:
        if cfg.bootstrapMember.isNone or s.instance != cfg.bootstrapMember.get:
          readyPeers.add((s.instance, s.module))
        let quarantined = doc.isQuarantinedIn(cfg.name, s.instance)
        let ep = doc.getOrCreateEpisode(cfg.name)
        let clears =
          (ep.exhausted or ep.bootstrap_crashes > 0'u32) and
          cfg.bootstrapMember.get(s.instance) == s.instance
        if quarantined or clears:
          let seen = track.readyWatch.getOrDefault(s.instance)
          if s.instance notin track.readyWatch or seen.gen != st.hostGeneration or
              seen.execRevision != s.execRevision:
            track.readyWatch[s.instance] = (nowMono, st.hostGeneration, s.execRevision)
          elif nowMono - seen.readySinceMs >= int64(rec.settleMs):
            let instToClear = s.instance
            let clearRes = updateStoreLocked(
              mgr,
              proc(d: var LcnHostGroupsStore) =
                if quarantined:
                  discard d.removeQuarantineIn(cfg.name, instToClear)
                var ep = d.getOrCreateEpisode(cfg.name)
                if quarantined:
                  let idx = findSuspectIdx(ep, instToClear)
                  if idx >= 0:
                    ep.suspects[idx].attributed_crashes = 0'u32
                if clears:
                  ep.credit()
                d.putEpisode(ep),
            )
            if clearRes.isOk:
              doc = clearRes.get
              track.readyWatch.del(instToClear)
              if quarantined:
                logInfo(
                  "host-group " & cfg.name & ": exonerated manually-started " &
                    instToClear & " after surviving settle_ms"
                )
              if clears and ep.exhausted:
                track.sayCleared(cfg, instToClear)
    if readyPeers.len > 0 or st.hostGeneration != track.lastSeenGen:
      track.lastSeenGen = st.hostGeneration
      if readyPeers.len > 0:
        track.coPresent = readyPeers

  # Disabled mode: zero automatic recovery (`P8` still suppresses orchestrator!)
  if rec.mode == grmDisabled:
    return

  # Identify members needing recovery: intent == requested and state in {error, unloaded}.
  # [D2-R2] Filter Case D (`NonCrashFailureKinds`) upfront so non-crash policy/config
  # refusals never enter recovery or crash accounting in either Case 1 or Case 2.
  var needBootstrap = Opt.none(MemberSnapshot)
  var needPeers: seq[MemberSnapshot]
  var hasNewCrashError = false
  for s in snaps:
    if s.state != LogosNSRuntimeControlStateKind.Error:
      track.accountedErrors.del(s.instance)
    if s.failureKind notin NonCrashFailureKinds:
      track.nonCrashLogged.del(s.instance)
    elif s.state in
        {LogosNSRuntimeControlStateKind.Error, LogosNSRuntimeControlStateKind.Unloaded}:
      if track.nonCrashLogged.getOrDefault(s.instance, uint64.high) != s.execRevision:
        track.nonCrashLogged[s.instance] = s.execRevision
        logWarn(
          "host-group " & cfg.name & ": skipping recovery of " & s.instance &
            " (non-crash refusal: " & s.failureKind & ")"
        )
      continue
    if s.intent == LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested and
        s.state in
        {LogosNSRuntimeControlStateKind.Error, LogosNSRuntimeControlStateKind.Unloaded}:
      if s.state == LogosNSRuntimeControlStateKind.Error:
        if track.isNewCrash(s):
          hasNewCrashError = true
      if cfg.bootstrapMember.isSome and s.instance == cfg.bootstrapMember.get:
        needBootstrap = Opt.some(s)
      else:
        needPeers.add(s)

  if needBootstrap.isNone and needPeers.len == 0:
    return

  # [G1462] A used-up group stays down, but for one start of its `bootstrap_member` in
  # each run of logosd, whatever state it comes back in.
  let usedUp = doc.getOrCreateEpisode(cfg.name).exhausted
  if usedUp:
    if not track.oneStart or needBootstrap.isNone:
      track.sayUsedUp(cfg, "its automatic recovery was used up earlier")
      return
  else:
    track.usedUpSaid = false
    track.oneStart = false

  # Case 1: Host is STILL ALIVE — single-member failure / carrier loss
  if st.hostAlive and not hostEndedUnexpected:
    for p in needPeers:
      if usedUp:
        break
      if c.isCancelled(cfg.name, startGen):
        return
      if p.state == LogosNSRuntimeControlStateKind.Error and
          p.failureKind in NonCrashFailureKinds:
        logWarn(
          "host-group " & cfg.name & ": skipping recovery of " & p.instance &
            " (non-crash refusal: " & p.failureKind & ")"
        )
        continue
      if rec.mode == grmBootstrapOnly:
        c.withdraw(cfg.name, p, OnlyBootstrap)
        continue
      if doc.isQuarantinedIn(cfg.name, p.instance):
        c.withdraw(cfg.name, p, Quarantined)
        continue
      if track.isNewCrash(p):
        track.accountedErrors[p.instance] = p.execRevision
        let tsNow = nowMsHostGroups()
        var shouldQuarantine = false
        var attrCount = 0'u32
        let pInst = p.instance
        let pMod = p.module
        let upd = updateStoreLocked(
          mgr,
          proc(d: var LcnHostGroupsStore) =
            var ep = d.getOrCreateEpisode(cfg.name)
            attrCount = ep.bumpAttributed(pInst, pMod)
            if rec.quarantineAfter > 0'u32 and attrCount >= rec.quarantineAfter:
              shouldQuarantine = true
              d.addQuarantineIn(
                cfg.name,
                pInst,
                pMod,
                attrCount,
                tsNow,
                "attributed " & $attrCount & " member failures in host group",
              )
            ep.last_recover_at_ms = Opt.some(tsNow)
            d.putEpisode(ep),
        )
        if upd.isOk:
          doc = upd.get
        if shouldQuarantine:
          logWarn(
            "host-group " & cfg.name & ": quarantining " & p.instance & " (" & p.module &
              ", attributed_crashes=" & $attrCount & ")"
          )
          c.withdraw(cfg.name, p, Quarantined)
          continue
      discard c.rcRecoverModule(cfg.name, startGen, p.module, p.instance)
    if needBootstrap.isSome:
      let b = needBootstrap.get
      if b.state == LogosNSRuntimeControlStateKind.Error and
          b.failureKind in NonCrashFailureKinds:
        logWarn(
          "host-group " & cfg.name & ": skipping bootstrap recovery of " & b.instance &
            " (non-crash refusal: " & b.failureKind & ")"
        )
      else:
        let tsNow = nowMsHostGroups()
        let crashed = track.isNewCrash(b)
        if crashed:
          track.accountedErrors[b.instance] = b.execRevision
        var exhaustedNow = false
        let upd = updateStoreLocked(
          mgr,
          proc(d: var LcnHostGroupsStore) =
            var ep = d.getOrCreateEpisode(cfg.name)
            if crashed:
              ep.chargeAlone(tsNow, rec.crashWindowMs, rec.maxGroupRestarts)
              exhaustedNow = ep.exhausted
            ep.last_recover_at_ms = Opt.some(tsNow)
            d.putEpisode(ep),
        )
        if upd.isOk:
          doc = upd.get
        if exhaustedNow:
          track.sayUsedUp(
            cfg, "bootstrap_member " & b.instance & " used up max_group_restarts"
          )
        else:
          let rr = c.rcRecoverModule(cfg.name, startGen, b.module, b.instance)
          if usedUp and rr.isOk:
            discard c.settleBootstrap(cfg, track, startGen, b, st.hostGeneration, false)
    return

  # Case 2: Shared Host Crash (`hostAlive == false`) OR Initial/Clean Resync
  # [D2-R2] Count a crash ONLY on a genuine unexpected host end or a new
  # unaccounted crash Error revision (never on the first look or a clean one).
  let isCrash =
    (not atFirst and not atClean) and
    (hostEndedUnexpected or hasNewCrashError or track.crashAccounted)
  let tsNow = nowMsHostGroups()
  var backoffDelayMs = 0'u64
  var degradedToBootstrapOnly = false
  var exhaustedNow = false

  if isCrash and not track.crashAccounted:
    if needBootstrap.isSome and
        needBootstrap.get.state == LogosNSRuntimeControlStateKind.Error:
      track.accountedErrors[needBootstrap.get.instance] = needBootstrap.get.execRevision
    for p in needPeers:
      if p.state == LogosNSRuntimeControlStateKind.Error:
        track.accountedErrors[p.instance] = p.execRevision
    # Check Case C attribution & group circuit breaker before wave
    var coPresentList = track.coPresent
    if coPresentList.len == 0:
      for p in needPeers:
        coPresentList.add((p.instance, p.module))
    let upd = updateStoreLocked(
      mgr,
      proc(d: var LcnHostGroupsStore) =
        var ep = d.getOrCreateEpisode(cfg.name)
        pruneWindow(ep.crash_timestamps_ms, tsNow, rec.crashWindowMs)
        ep.crash_timestamps_ms.add(tsNow)
        inc ep.consecutive_crashes
        if rec.mode == grmBootstrapOnly and coPresentList.len == 1 and
            cfg.bootstrapMember.isSome:
          # [G1246] Single co-present peer with bootstrap_member in bootstrap-only mode
          let (pi, pm) = coPresentList[0]
          let cnt = ep.bumpAttributed(pi, pm)
          if rec.quarantineAfter > 0'u32 and cnt >= rec.quarantineAfter:
            d.addQuarantineIn(
              cfg.name,
              pi,
              pm,
              cnt,
              tsNow,
              "attributed " & $cnt &
                " shared-host crashes while co-present with bootstrap",
            )
        elif coPresentList.len >= 2:
          # Case C: delayed unattributable crash with >= 2 co-present non-bootstrap peers
          for (pi, pm) in coPresentList:
            ep.bumpCoPresent(pi, pm)
        if uint32(ep.crash_timestamps_ms.len) >= rec.maxGroupRestarts:
          if cfg.bootstrapMember.isSome and coPresentList.len > 0:
            # Degrade to bootstrap-only safe mode: isolate co-present cohort and reset
            # window for one clean recovery of bootstrap_member alone.
            degradedToBootstrapOnly = true
            for (pi, pm) in coPresentList:
              let (ac, _) = ep.suspectCounts(pi)
              d.addQuarantineIn(
                cfg.name, pi, pm, ac, tsNow,
                "group restart budget exhausted; isolated cohort",
              )
            ep.crash_timestamps_ms = @[]
            ep.consecutive_crashes = 0'u32
          else:
            ep.exhausted = true
            exhaustedNow = true
        backoffDelayMs = computeBackoffMs(
          ep.consecutive_crashes, rec.backoffInitialMs, rec.backoffMaxMs
        )
        d.putEpisode(ep),
    )
    if upd.isOk:
      doc = upd.get
    if exhaustedNow:
      track.sayUsedUp(cfg, "its crashes used up max_group_restarts")
      return
    if degradedToBootstrapOnly:
      logWarn(
        "host-group " & cfg.name &
          ": group restart budget exhausted; isolating co-present cohort and recovering bootstrap_member alone"
      )
      for p in needPeers:
        c.withdraw(cfg.name, p, OnlyBootstrapNow)
    if backoffDelayMs > 0'u64:
      if not c.sleepInterruptible(cfg.name, startGen, backoffDelayMs):
        return
  elif isCrash and track.crashAccounted:
    if needBootstrap.isSome and
        needBootstrap.get.state == LogosNSRuntimeControlStateKind.Error:
      track.accountedErrors[needBootstrap.get.instance] = needBootstrap.get.execRevision
    for p in needPeers:
      if p.state == LogosNSRuntimeControlStateKind.Error:
        track.accountedErrors[p.instance] = p.execRevision
    track.crashAccounted = false
    let epNow = doc.getOrCreateEpisode(cfg.name)
    if epNow.consecutive_crashes > 0'u32:
      backoffDelayMs = computeBackoffMs(
        epNow.consecutive_crashes, rec.backoffInitialMs, rec.backoffMaxMs
      )
      if backoffDelayMs > 0'u64:
        if not c.sleepInterruptible(cfg.name, startGen, backoffDelayMs):
          return

  # Execute recovery wave according to `rec.mode`
  if rec.mode == grmBootstrapOnly or degradedToBootstrapOnly:
    for p in needPeers:
      if c.isCancelled(cfg.name, startGen):
        return
      c.withdraw(cfg.name, p, OnlyBootstrap)
    if needBootstrap.isSome:
      let b = needBootstrap.get
      let recTs = nowMsHostGroups()
      discard updateStoreLocked(
        mgr,
        proc(d: var LcnHostGroupsStore) =
          var ep = d.getOrCreateEpisode(cfg.name)
          ep.last_recover_at_ms = Opt.some(recTs)
          d.putEpisode(ep),
      )
      let stBefore = runtimeHostGroupStatus(mgr.rtOf, cfg.name)
      let genBefore = if stBefore.isOk: stBefore.get.hostGeneration else: 0'u64
      let rr = c.rcRecoverModule(cfg.name, startGen, b.module, b.instance)
      if rr.isErr:
        logWarn("host-group " & cfg.name & ": bootstrap recover failed: " & rr.error)
        return
      if c.settleBootstrap(cfg, track, startGen, b, genBefore, true) == soSettled:
        track.coPresent = @[]
    return

  # `bootstrap-then-serial` and `bootstrap-then-all`:
  # Step 1: Recover `bootstrap_member` FIRST and wait for `ready` + `settle_ms`!
  var waveGen = st.hostGeneration
  if needBootstrap.isSome:
    let b = needBootstrap.get
    let recTs = nowMsHostGroups()
    discard updateStoreLocked(
      mgr,
      proc(d: var LcnHostGroupsStore) =
        var ep = d.getOrCreateEpisode(cfg.name)
        ep.last_recover_at_ms = Opt.some(recTs)
        d.putEpisode(ep),
    )
    let stBefore = runtimeHostGroupStatus(mgr.rtOf, cfg.name)
    let genBefore = if stBefore.isOk: stBefore.get.hostGeneration else: 0'u64
    let rr = c.rcRecoverModule(cfg.name, startGen, b.module, b.instance)
    if rr.isErr:
      logWarn("host-group " & cfg.name & ": bootstrap recover failed: " & rr.error)
      return
    case c.settleBootstrap(cfg, track, startGen, b, genBefore, true)
    of soSettled:
      let stAfter = runtimeHostGroupStatus(mgr.rtOf, cfg.name)
      if stAfter.isOk:
        waveGen = stAfter.get.hostGeneration
    of soHostCrashed, soMemberFailed:
      # Case A: bootstrap_member crashed ALONE -> attribute strictly to bootstrap!
      return
    of soNonCrashRefusal:
      logWarn(
        "host-group " & cfg.name & ": bootstrap_member " & b.instance &
          " refused (non-crash); aborting recovery wave"
      )
      return
    of soCancelled:
      return

  # Step 2: Non-bootstrap peers
  doc = readStoreLocked(mgr).valueOr:
    return
  let epCur = doc.getOrCreateEpisode(cfg.name)
  var candidates: seq[MemberSnapshot]
  for p in needPeers:
    if doc.isQuarantinedIn(cfg.name, p.instance):
      c.withdraw(cfg.name, p, Quarantined)
    else:
      candidates.add(p)

  if rec.mode == grmBootstrapThenSerial:
    # Sort healthiest FIRST, most suspect LAST: (attributed ASC, co_present ASC, instance ASC)
    candidates.sort(
      proc(a, b: MemberSnapshot): int =
        let (aa, ac) = epCur.suspectCounts(a.instance)
        let (ba, bc) = epCur.suspectCounts(b.instance)
        let c1 = cmp(aa, ba)
        if c1 != 0:
          return c1
        let c2 = cmp(ac, bc)
        if c2 != 0:
          return c2
        cmp(a.instance, b.instance)
    )
    var settledPeers: seq[(string, string)]
    var waveAborted = false
    for p in candidates:
      if c.isCancelled(cfg.name, startGen):
        return
      let recTs = nowMsHostGroups()
      discard updateStoreLocked(
        mgr,
        proc(d: var LcnHostGroupsStore) =
          var ep = d.getOrCreateEpisode(cfg.name)
          ep.last_recover_at_ms = Opt.some(recTs)
          d.putEpisode(ep),
      )
      let stBefore = runtimeHostGroupStatus(mgr.rtOf, cfg.name)
      let genBefore = if stBefore.isOk: stBefore.get.hostGeneration else: waveGen
      let expectNew =
        needBootstrap.isNone and settledPeers.len == 0 and
        (stBefore.isErr or not stBefore.get.hostAlive)
      let rr = c.rcRecoverModule(cfg.name, startGen, p.module, p.instance)
      if rr.isErr:
        # Nothing was started, so nothing is counted: a later pass asks again.
        if c.isCancelled(cfg.name, startGen):
          return
        logWarn(
          "host-group " & cfg.name & ": skipping " & p.instance & " (not started: " &
            rr.error & ")"
        )
        continue
      let outcome = c.waitMemberSettle(
        cfg, track, startGen, p.module, p.instance, genBefore, expectNew
      )
      case outcome
      of soSettled:
        settledPeers.add((p.instance, p.module))
        let stAfter = runtimeHostGroupStatus(mgr.rtOf, cfg.name)
        if stAfter.isOk:
          waveGen = stAfter.get.hostGeneration
      of soNonCrashRefusal:
        logWarn(
          "host-group " & cfg.name & ": skipping " & p.instance &
            " (non-crash refusal; zero penalty)"
        )
      of soHostCrashed, soMemberFailed:
        # Case B: Canary `p` crashed during init or `settle_ms`!
        # Attribute STRICTLY to `p` — ZERO penalty to bootstrap or settled siblings!
        track.crashAccounted = true
        let crashTs = nowMsHostGroups()
        var quarantinedNow = false
        var attrCnt = 0'u32
        let pInst = p.instance
        let pMod = p.module
        let upd = updateStoreLocked(
          mgr,
          proc(d: var LcnHostGroupsStore) =
            var ep = d.getOrCreateEpisode(cfg.name)
            attrCnt = ep.bumpAttributed(pInst, pMod)
            if rec.quarantineAfter > 0'u32 and attrCnt >= rec.quarantineAfter:
              quarantinedNow = true
              d.addQuarantineIn(
                cfg.name,
                pInst,
                pMod,
                attrCnt,
                crashTs,
                "attributed " & $attrCnt &
                  " shared-host crashes during serial canary recovery",
              )
              # Faulty canary isolated: reset crash window & consecutive backoff so
              # healthy bootstrap + siblings immediately recover cleanly!
              ep.crash_timestamps_ms = @[]
              ep.consecutive_crashes = 0'u32
            else:
              pruneWindow(ep.crash_timestamps_ms, crashTs, rec.crashWindowMs)
              ep.crash_timestamps_ms.add(crashTs)
              inc ep.consecutive_crashes
            d.putEpisode(ep),
        )
        if upd.isOk:
          doc = upd.get
        if quarantinedNow:
          logWarn(
            "host-group " & cfg.name & ": quarantining faulty member " & p.instance &
              " (module " & p.module & ", attributed_crashes=" & $attrCnt & ")"
          )
          c.withdrawNow(cfg.name, p.module, p.instance, Quarantined)
        else:
          logWarn(
            "host-group " & cfg.name & ": attributed crash to canary " & p.instance &
              " (attributed_crashes=" & $attrCnt & "/" & $rec.quarantineAfter & ")"
          )
        waveAborted = true
        break
      of soCancelled:
        return
    track.coPresent = settledPeers
    if not waveAborted:
      discard updateStoreLocked(
        mgr,
        proc(d: var LcnHostGroupsStore) =
          var ep = d.getOrCreateEpisode(cfg.name)
          ep.consecutive_crashes = 0'u32
          d.putEpisode(ep),
      )
    else:
      # Immediately wake to start the next wave (with `p` quarantined or sorted last)!
      c.bell.ring()
  elif rec.mode == grmBootstrapThenAll:
    let recTs = nowMsHostGroups()
    discard updateStoreLocked(
      mgr,
      proc(d: var LcnHostGroupsStore) =
        var ep = d.getOrCreateEpisode(cfg.name)
        ep.last_recover_at_ms = Opt.some(recTs)
        d.putEpisode(ep),
    )
    var startedPeers: seq[(string, string)]
    for p in candidates:
      if c.isCancelled(cfg.name, startGen):
        return
      if c.rcRecoverModule(cfg.name, startGen, p.module, p.instance).isOk:
        startedPeers.add((p.instance, p.module))
    track.coPresent = startedPeers
    if startedPeers.len > 0:
      if c.sleepInterruptible(cfg.name, startGen, uint64(rec.settleMs)):
        let stAfter = runtimeHostGroupStatus(mgr.rtOf, cfg.name)
        if stAfter.isOk and stAfter.get.hostAlive:
          discard updateStoreLocked(
            mgr,
            proc(d: var LcnHostGroupsStore) =
              var ep = d.getOrCreateEpisode(cfg.name)
              ep.consecutive_crashes = 0'u32
              d.putEpisode(ep),
          )

# Coordinator worker loop -----------------------------------------------------

when defined(lcnTestHooks):
  var
    lookEvery: Atomic[int]
    looks: Atomic[int]

  proc lookEveryForTests*(ms: int) =
    ## Test hook [G1499]: from the next look on, the recovery looks at its groups each
    ## `ms`, not each `SafetyResyncMs`. 0 turns it off.
    lookEvery.store(ms)

  proc looksForTests*(): int =
    ## The looks at all groups that have ended, in this process.
    looks.load

proc nextLook(): MonoTime =
  ## When the recovery looks again, if nothing wakes it.
  var ms = SafetyResyncMs
  when defined(lcnTestHooks):
    if lookEvery.load > 0:
      ms = lookEvery.load
  getMonoTime() + initDuration(milliseconds = ms)

proc workerMain(c: GroupRecoveryCoordinator) {.thread.} =
  var tracks = initTable[string, GroupRuntimeTrack]()
  # Wait briefly if `logosctl` binding is still finishing startup before initial resync.
  for _ in 0 ..< 100:
    if c.quit.load:
      releasePerThread()
      return
    let probe = c.rcListModules()
    if probe.isOk:
      break
    c.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = 50)))

  while not c.quit.load:
    if c.holds.load > 0: # what comes stays in the ring for a refused shutdown
      c.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = SafetyResyncMs)))
      continue
    var pendingUnexpected = initHashSet[string]()
    var pendingCleanResync = initHashSet[string]()
    withLock c.eventLock:
      c.overflow = false
      while c.ringCount > 0:
        let ev = c.ring[c.ringHead]
        c.ringHead = (c.ringHead + 1) mod RingSlots
        dec c.ringCount
        let gn = slotName(ev.nameBuf, ev.nameLen)
        if ev.kind == hgeHostEnded and ev.unexpected:
          pendingUnexpected.incl(gn)
      for i in 0 ..< MaxQuiescedGroups:
        if c.quiesce[i].used and c.quiesce[i].cleanResync:
          pendingCleanResync.incl(slotName(c.quiesce[i].nameBuf, c.quiesce[i].nameLen))
          c.quiesce[i].cleanResync = false
    let groups = c.groupMgr.groupConfigs()
    if groups.len > 0:
      let modsRes = c.rcListModules()
      if modsRes.isOk:
        var modByInst = initTable[string, string]()
        for (inst, md) in modsRes.get:
          modByInst[inst] = md
        for g in groups:
          if c.quit.load:
            break
          let unexp = g.name in pendingUnexpected
          let isClean = g.name in pendingCleanResync
          let first = g.name notin tracks
          c.processGroup(
            g,
            modByInst,
            tracks.mgetOrPut(g.name, GroupRuntimeTrack()),
            unexp,
            first,
            isClean,
          )
    when defined(lcnTestHooks):
      looks += 1
    if c.quit.load:
      break
    # Check if new events or clean-resync flags arrived during processing before sleeping
    var hasEvents = false
    withLock c.eventLock:
      hasEvents = c.ringCount > 0 or c.overflow
      if not hasEvents:
        for i in 0 ..< MaxQuiescedGroups:
          if c.quiesce[i].used and c.quiesce[i].cleanResync:
            hasEvents = true
            break
    if not hasEvents:
      c.bell.wait(Opt.some(nextLook()))
  releasePerThread()

# Lifecycle -------------------------------------------------------------------

proc newGroupRecoveryCoordinator*(
    mgr: HostGroupManager, rcInvoke: RcInvokeFn
): GroupRecoveryCoordinator =
  result =
    cast[GroupRecoveryCoordinator](allocShared0(sizeof(GroupRecoveryCoordinatorObj)))
  initLock(result.eventLock)
  result.bell = newBell()
  result.groupMgr = mgr
  result.rcInvoke = rcInvoke

proc startGroupRecovery*(c: GroupRecoveryCoordinator): Result[void, string] =
  if c == nil or c.started:
    return ok()
  if c.groupMgr == nil or c.groupMgr.groupConfigs().len == 0:
    return ok()
  try:
    createThread(c.worker, workerMain, c)
    c.started = true
  except ResourceExhaustedError as e:
    return err("cannot start group recovery coordinator thread: " & e.msg)
  ok()

proc stopGroupRecovery*(c: GroupRecoveryCoordinator) =
  ## Signals the coordinator worker to exit and joins it cleanly.
  if c == nil:
    return
  c.quit.store(true)
  c.bell.ring()
  if c.started:
    joinThread(c.worker)
    c.started = false

proc freeGroupRecoveryCoordinator*(c: GroupRecoveryCoordinator) =
  if c == nil:
    return
  stopGroupRecovery(c)
  freeBell(c.bell)
  deinitLock(c.eventLock)
  deallocShared(c)

proc triggerGroupRecoveryResync*(c: GroupRecoveryCoordinator, groupName = "") =
  ## [D2-R2] Wakes the coordinator immediately (e.g. after `clear-group-quarantine`).
  ## When `groupName` is non-empty, marks a clean operator resync slot under
  ## `c.eventLock` so pre-clear errors are not re-counted as new crashes.
  if c == nil or c.quit.load:
    return
  if groupName.len > 0:
    withLock c.eventLock:
      var found = false
      for i in 0 ..< MaxQuiescedGroups:
        if c.quiesce[i].used and
            slotName(c.quiesce[i].nameBuf, c.quiesce[i].nameLen) == groupName:
          c.quiesce[i].cleanResync = true
          found = true
          break
      if not found:
        for i in 0 ..< MaxQuiescedGroups:
          if not c.quiesce[i].used:
            c.quiesce[i].used = true
            setSlotName(c.quiesce[i].nameBuf, c.quiesce[i].nameLen, groupName)
            c.quiesce[i].quiesced = false
            c.quiesce[i].cleanResync = true
            c.quiesce[i].gen = 0'u64
            break
  c.bell.ring()

{.pop.}
