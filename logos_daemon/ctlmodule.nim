## The logosctl module (Tier 4b step 4b-6; DECISIONS G296; D13(a); G83 redo;
## K20; BOOTSTRAP l.389-395). docs/DAEMON.md §7.
##
## A consumer-only `direct_static` module (`logosctl`, binding `logosctl`):
## its instance serves the owner's socket and makes each command's Runtime
## Control call through its own binding (RUNTIME l.173-175, l.1520). Nothing
## from the socket stands for the consumer: no binding, ticket or invocation
## material crosses it, and no method payload or event is relayed.
##
## - **Presentation handoff.** Before `runtimeStart`, logosd calls
##   `setPresentation`: the socket path, the worker count and idle timeout,
##   the deployment designation, the trust revision, the version and the start
##   time, in a process-global under a lock. It creates no participant and
##   changes no Runtime-owned semantics; without it `_MODULE_init` fails, so
##   the binding does nothing in any host but logosd.
## - **Init.** Binds the socket (0600, backlog 64), starts the accept thread
##   and the workers, then sets `serving` as its last step: a connection
##   admitted earlier waits for it, so no command runs before `_MODULE_init`
##   returned (BCP l.393).
## - **Admission** (K20). The peer's uid must be this process's effective
##   uid; another is closed with no byte written and logged, at most one line
##   a second. Uid and pid are kept as provenance in the log lines only.
## - **Workers.** At most `workers` connections are admitted at once; another
##   is answered `busy`. A worker serves one connection's requests in
##   sequence until EOF or `idle_timeout_ms` without a complete request.
## - **Dispatch.** `daemon-info` makes one `get_self` call. `rc` makes exactly
##   one call of the named method with the given bytes, its deadline the
##   command's (at most 60 s), and returns the response bytes verbatim, or the
##   error channel's code, message and detail. The module neither decodes nor
##   checks `params`: the Runtime does, as for any consumer. One exception
##   (G568): with preparations handed over, it reads a `stop_module` request's
##   module and instance to prepare that instance; the bytes it sends are still
##   the command's.
## - **Destroy.** Sets `closing`, unlinks the socket, shuts down each
##   connection waiting for a request, cancels calls in flight, and joins
##   every thread. A `shutdown_runtime` call is not cancelled, and a worker
##   writing an answer finishes it first, so that command gets the Runtime's
##   answer (I97).
## - **Loader-loss exit** (G302). logosd destroys no module; it calls
##   `endStartChecks`, which ends the start's checks and joins their thread,
##   waiting a bounded time (v0.6.1 review M1).
## - **Preparations** (W3-S.3; DECISIONS G568, G563, G564). With entries handed
##   over (`preparing.setPrepInput`), `stop_module` first asks the reference
##   orchestrator to prepare the instance (`prepareForStop`), then sends the
##   stop itself, so the stop's origin stays this instance's; a stop that is not
##   accepted, refused or unanswered, after a `prepared` or `timed-out` outcome,
##   gets `undoPreparation`. `shutdown_runtime` first runs the shutdown's
##   preparation phase (`prepareForShutdown`, bounded by `prepare_grace_ms`), then
##   sends the shutdown; a refused one gets `endPreparation`. The entries are the
##   daemon configuration's, never the command's; each is one line in the log.

{.push raises: [], gcsafe.}

import std/[algorithm, atomics, locks, monotimes, os, sets, strutils, tables, times]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/base/[entry, perthread, testhooks]
import logos_sdk_common/cbor
from logos_sdk_common/iface/names import checkModuleName
import logos_sdk_common/iface/outcome
from logos_sdk/kit/rcclient import checkBinding, `$`
import logos_core/runtime/bell, logos_sdk_common/contracts/rc_types
import logos_core/transport/io/[peercred, sock]
from logos_core/orchestration import
  prepareForStop, prepareForShutdown, undoPreparation, endPreparation
from logos_core/permissions import HostAmbient, HostAmbientConstraints, ProfileV3
from logos_core/runtime/host import
  runtimeSetHostProgram, runtimeSetHostChannel, runtimeRemoveHostChannel,
  runtimeSetResourceFolder, runtimeUpdateHostGroup, runtimeHostGroupStatus,
  runtimeForceStopHostGroup, runtimeInvalidatePackageTrust
from logos_core/runtime/plumbing import
  EngineError, InstanceHandoffInfo, isValidHostChannelName, HostGroupLiveStatus,
  ModuleState
import
  ./[
    config, ctlwire, grouprecovery, hostgroups, hoststats, liveconfig, logging,
    logosctl_kit, moduleinstall, packagepins, pmreload, preparing, remoteside,
  ]
import ./ui_views/[pairs, uiresource, viewsettings]

when defined(posix):
  import std/posix except Stat
elif defined(windows):
  import ./winutil

export results

testHooksMarker("ctlmodule")

const
  Backlog = 64
  MaxDeadlineMs* = 60_000 ## [IMPL] a command's Runtime Control call, at most
  SocketMode = 0o600
  RefusalLogEveryMs = 1_000
  WakeSliceMs = 50

# Shared memory ----------------------------------------------------------------------

type SharedBuf = object ## Bytes in shared memory: any thread may read them.
  data: ptr UncheckedArray[byte]
  len: int

proc shareRaw(p: pointer, len: int): SharedBuf =
  if len > 0:
    result.data = cast[ptr UncheckedArray[byte]](allocShared(len))
    copyMem(result.data, p, len)
    result.len = len

proc share(b: openArray[byte]): SharedBuf =
  if b.len > 0:
    shareRaw(unsafeAddr b[0], b.len)
  else:
    SharedBuf()

proc share(s: string): SharedBuf =
  if s.len > 0:
    shareRaw(unsafeAddr s[0], s.len)
  else:
    SharedBuf()

proc bytesOf(b: SharedBuf): seq[byte] =
  result = newSeq[byte](b.len)
  if b.len > 0:
    copyMem(addr result[0], b.data, b.len)

proc textOf(b: SharedBuf): string =
  result = newString(b.len)
  if b.len > 0:
    copyMem(addr result[0], b.data, b.len)

proc free(b: var SharedBuf) =
  if b.data != nil:
    deallocShared(b.data)
  b = SharedBuf()

# The presentation handoff -----------------------------------------------------------

type Presentation* = object ## [G296] What logosd hands the module before start.
  socketPath*: string
  workers*: int
  idleTimeoutMs*: int
  production*: bool ## the deployment designation (D27's switch off)
  trustRevision*: uint64
  version*: string
  startedAtMs*: uint64

type Handoff = object
  present: bool
  socketPath, version: SharedBuf
  workers, idleTimeoutMs: int
  production: bool
  trustRevision, startedAtMs: uint64

var
  handoffLock: Lock
  handoff: Handoff
  pinManagerRef: Atomic[pointer]
  installManagerRef: Atomic[pointer]
  hostGroupManagerRef: Atomic[pointer]
  groupRecoveryRef: Atomic[pointer]
  pmReloaderRef: Atomic[pointer]
  remoteTrustReloaderRef: Atomic[pointer]
  liveConfigManagerRef: Atomic[pointer]

initLock(handoffLock)

proc setPinManager*(mgr: PinManager) =
  ## [5-8] logosd's pin & auto-grant manager handoff, before `runtimeStart`.
  pinManagerRef.store(cast[pointer](mgr))

proc clearPinManager*() =
  pinManagerRef.store(nil)

proc currentPinManager(): PinManager =
  cast[PinManager](pinManagerRef.load)

proc setModuleInstallManager*(mgr: ModuleInstallManager) =
  ## [D1] logosd's generic module install manager handoff, before `runtimeStart`.
  installManagerRef.store(cast[pointer](mgr))

proc clearModuleInstallManager*() =
  installManagerRef.store(nil)

proc currentModuleInstallManager(): ModuleInstallManager =
  cast[ModuleInstallManager](installManagerRef.load)

proc setHostGroupManager*(mgr: HostGroupManager) =
  ## [D2; G1241] logosd's host group manager handoff, before `runtimeStart`.
  hostGroupManagerRef.store(cast[pointer](mgr))

proc clearHostGroupManager*() =
  hostGroupManagerRef.store(nil)

proc currentHostGroupManager*(): HostGroupManager =
  cast[HostGroupManager](hostGroupManagerRef.load)

proc setGroupRecoveryCoordinator*(coord: GroupRecoveryCoordinator) =
  ## [D2; G1245] logosd's shared-failure recovery coordinator handoff.
  groupRecoveryRef.store(cast[pointer](coord))

proc clearGroupRecoveryCoordinator*() =
  groupRecoveryRef.store(nil)

proc currentGroupRecoveryCoordinator*(): GroupRecoveryCoordinator =
  cast[GroupRecoveryCoordinator](groupRecoveryRef.load)

proc setPmReloader*(rel: PmReloader) =
  ## [IMPL-DECISION G966] logosd's online PM reloader handoff, before `runtimeStart`.
  pmReloaderRef.store(cast[pointer](rel))

proc clearPmReloader*() =
  pmReloaderRef.store(nil)

proc currentPmReloader(): PmReloader =
  cast[PmReloader](pmReloaderRef.load)

proc setLiveConfigManager*(mgr: LiveConfigManager) =
  liveConfigManagerRef.store(cast[pointer](mgr))

proc clearLiveConfigManager*() =
  liveConfigManagerRef.store(nil)

proc currentLiveConfigManager*(): LiveConfigManager =
  cast[LiveConfigManager](liveConfigManagerRef.load)

proc setRemoteTrustReloader*(rel: RemoteTrustReloader) =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7; D33] logosd's online remote trust reloader handoff.
  remoteTrustReloaderRef.store(cast[pointer](rel))

proc clearRemoteTrustReloader*() =
  remoteTrustReloaderRef.store(nil)

proc currentRemoteTrustReloader(): RemoteTrustReloader =
  cast[RemoteTrustReloader](remoteTrustReloaderRef.load)

proc clearPresentation*() =
  withLock handoffLock:
    free(handoff.socketPath)
    free(handoff.version)
    handoff = Handoff()

proc setPresentation*(p: Presentation) =
  ## [G296] logosd's handoff, before `runtimeStart`.
  clearPresentation()
  withLock handoffLock:
    handoff = Handoff(
      present: true,
      socketPath: share(p.socketPath),
      version: share(p.version),
      workers: p.workers,
      idleTimeoutMs: p.idleTimeoutMs,
      production: p.production,
      trustRevision: p.trustRevision,
      startedAtMs: p.startedAtMs,
    )

proc presentation*(): Opt[Presentation] =
  withLock handoffLock:
    if not handoff.present:
      return Opt.none(Presentation)
    return Opt.some(
      Presentation(
        socketPath: textOf(handoff.socketPath),
        version: textOf(handoff.version),
        workers: handoff.workers,
        idleTimeoutMs: handoff.idleTimeoutMs,
        production: handoff.production,
        trustRevision: handoff.trustRevision,
        startedAtMs: handoff.startedAtMs,
      )
    )

# Test hooks -------------------------------------------------------------------------

var credFn: Atomic[pointer] ## a `CredFn`; nil: `peerOf`

when defined(lcnTestHooks):
  var
    commandDelayMs: Atomic[int]
    initHeld: Atomic[bool]
    initWaiting: Atomic[bool]
    closingSeen: Atomic[bool]

  proc closingSeenForTests*(): bool =
    ## [I97] A command's call, still unanswered, has seen the instance closing
    ## and done what it does then.
    closingSeen.load

  proc setCommandDelayForTests*(ms: int) =
    ## [G300] `test_hooks.ctl_command_delay_ms`: each command waits this long
    ## before its call.
    commandDelayMs.store(ms)

  proc holdCreateForTests() =
    ## [G1038] A test build's `create_module` through this socket waits
    ## `LCN_TEST_CTL_CREATE_HOLD_MS` once it is in flight, before its call,
    ## so that a test can send a pin meanwhile.
    let ms =
      try:
        parseInt(getEnv("LCN_TEST_CTL_CREATE_HOLD_MS", "0"))
      except ValueError:
        0
    if ms > 0:
      logInfo("test hook: a create_module is held " & $ms & " ms in flight")
      sleep(ms)

  proc holdInitForTests*(held: bool) =
    ## Holds `_MODULE_init` after its threads started and before `serving`.
    initHeld.store(held)

  proc initWaitingForTests*(): bool =
    initWaiting.load

  proc setCredOfForTests*(f: CredFn) =
    ## The peer credentials the accept thread reads; nil restores `peerOf`.
    credFn.store(cast[pointer](f))

proc credOf(fd: cint): Result[Peer, string] =
  let f = credFn.load
  if f.isNil:
    peerOf(fd)
  else:
    cast[CredFn](f)(fd)

# The server -------------------------------------------------------------------------

type
  Conn = object
    fd: cint
    uid: uint32
    pid: int32 ## -1: unknown

  Server = object
    lock: Lock
    cond: Cond
    rc: ptr LogosRuntimeControlBinding
    listenFd, wakeR, wakeW: cint
    when defined(windows):
      wakeEv: uint
      volSerial: uint64
      fileId: array[16, byte]
    else:
      dev, ino: uint64 ## the bound socket's identity, for the unlink
    path, version: SharedBuf
    production: bool
    trustRevision, startedAtMs: uint64
    idleTimeoutMs, workers: int
    queue: ptr UncheckedArray[Conn]
    qHead, qLen, inService: int
    extCalls: int
      ## [G1245] active external in-process RC calls (e.g. GroupRecoveryCoordinator)
      ## awaited before `freeServer` in `stop(s)`
    reading: ptr UncheckedArray[cint]
      ## per worker: a connection awaiting a request, or -1
    serving, closing: bool
    acceptThread: Thread[ptr Server]
    workerThreads: ptr UncheckedArray[Thread[(ptr Server, int)]]
    started: int ## worker threads started
    acceptStarted: bool
    checksThread: Thread[ptr Server] ## [G969] the start's checks
    checksStarted: bool
    checksEnd: bool
      ## [IMPL; v0.6.1 review M1] the start's checks are to give up:
      ## logosd's Loader-loss exit (`endStartChecks`)
    checksDone: bool ## the start's checks have returned
    lastRefusal: MonoTime
    quiet: int ## refusals not logged since the last line
    pinGate: Lock
      ## [G1038] held by `set-package-pin` from its instance check to its
      ## write, and briefly by a create entering or leaving `creating`
    creating: ptr UncheckedArray[SharedBuf]
      ## [G1038] per slot: the module of a `create_module` in flight through
      ## this socket, or empty; `workers` slots, as a create holds a worker
    creatingLost: int
      ## [G1038] creates in flight with no slot (none expected): while any
      ## is, every pin is refused

  CtlServer* = ref object ## The module instance.
    s: ptr Server

var onChecks {.threadvar.}: bool ## this thread runs the start's checks

proc isClosing(s: ptr Server): bool =
  ## The module is closing; on the start checks' thread, also once logosd's
  ## Loader-loss exit has told them to end (`endStartChecks`), so their waits
  ## and calls end as they do at a destroy.
  withLock s.lock:
    result = s.closing or (onChecks and s.checksEnd)

proc pidText(pid: int32): string =
  if pid >= 0:
    $pid
  else:
    "unknown"

proc logRefusal(s: ptr Server, text: string) =
  ## At most one line a second; the count of those skipped goes in the next.
  var line = ""
  withLock s.lock:
    let now = getMonoTime()
    if inMilliseconds(now - s.lastRefusal) >= RefusalLogEveryMs:
      line = text
      if s.quiet > 0:
        line.add(" (" & $s.quiet & " more not logged)")
      s.quiet = 0
      s.lastRefusal = now
    else:
      inc s.quiet
  if line.len > 0:
    logWarn("logosctl: " & line)

proc send(s: ptr Server, fd: cint, r: LcnCtlReply): Result[void, string] =
  let bytes = ?r.encode
  writeFrame(fd, bytes, s.idleTimeoutMs)

# Runtime Control calls --------------------------------------------------------------

type
  CallSlot = object
    bell: Bell
    lock: Lock
    done: bool
    code: ErrorCode
    response, message, detail: SharedBuf
    hasMessage, hasDetail: bool

  Outcome = object
    code: ErrorCode
    response: seq[byte]
    message: Opt[string]
    detail: Opt[seq[byte]]

proc newSlot(): ptr CallSlot =
  result = cast[ptr CallSlot](allocShared0(sizeof(CallSlot)))
  initLock(result.lock)
  result.bell = newBell()

proc freeSlot(slot: ptr CallSlot) =
  free(slot.response)
  free(slot.message)
  free(slot.detail)
  freeBell(slot.bell)
  deinitLock(slot.lock)
  deallocShared(slot)

proc onComplete(
    userData: pointer,
    status: LogosResult,
    response: ptr UncheckedArray[uint8],
    responseLen: csize_t,
    owner: LogosResponseOwner,
) {.lcnCallback.} =
  ## [SPEC INTERFACE §2.9.1, §2.9.2] Copies the outcome into shared memory
  ## and releases the owner; nothing the collector owns outlives it, so it
  ## may run on any Runtime thread.
  let slot = cast[ptr CallSlot](userData)
  var code = ecOk
  var resp, msg, det: SharedBuf
  var hasM, hasD = false
  let st = checkOutcome(status, completionShape(response, responseLen, owner))
  if st.isErr:
    code = st.error.code
    if st.error.message.isSome:
      msg = share(st.error.message.get)
      hasM = true
    if st.error.detail.isSome:
      det = share(st.error.detail.get)
      hasD = true
  elif response != nil and responseLen > 0:
    resp = shareRaw(response, int(responseLen))
  if ownerValid(owner) and owner.release != nil:
    owner.release(owner.state)
  withLock slot.lock:
    slot.code = code
    slot.response = resp
    slot.message = msg
    slot.detail = det
    slot.hasMessage = hasM
    slot.hasDetail = hasD
    slot.done = true
  slot.bell.ring()

func failed(f: AbiFailure): Outcome =
  Outcome(code: f.code, message: f.message, detail: f.detail)

proc rcCall(
    s: ptr Server,
    bare: string,
    params: seq[byte],
    deadlineMs: int,
    cancelAtClose = true,
): Outcome =
  ## One asynchronous call through the module's own binding, waited for. A
  ## call in flight when the module starts closing is cancelled, unless
  ## `cancelAtClose` is false: its outcome or its deadline then ends the wait.
  let slot = newSlot()
  var call = LogosAsyncCall()
  var options = LogosAsyncOptions(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncOptions)),
    hasTimeout: true,
    timeoutMs: uint64(deadlineMs),
  )
  var callbacks = LogosAsyncCallbacks(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncCallbacks)),
    complete: onComplete,
    userData: slot,
  )
  let p =
    if params.len == 0:
      nil
    else:
      cast[ptr UncheckedArray[uint8]](unsafeAddr params[0])
  let r = s.rc.vtable.prepareCall(
    s.rc, cstring(bare), p, csize_t(params.len), addr options, addr callbacks, addr call
  )
  let shaped = checkOutcome(r, handleShape(call.vtable, call.state))
  if shaped.isErr:
    if int64(r.code) == 0 and call.vtable != nil and call.state != nil and
        checkAsyncCall(addr call).isOk:
      call.vtable.release(addr call)
    freeSlot(slot)
    return failed(shaped.error)
  let checked = checkAsyncCall(addr call)
  if checked.isErr:
    freeSlot(slot)
    return failed(checked.error)
  call.vtable.submit(addr call)
  var cancelled = false
  while true:
    var done = false
    withLock slot.lock:
      done = slot.done
    if done:
      break
    if s.isClosing:
      if cancelAtClose and not cancelled:
        call.vtable.cancel(addr call)
        cancelled = true
      when defined(lcnTestHooks):
        closingSeen.store(true)
    slot.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = WakeSliceMs)))
  call.vtable.release(addr call)
  result = Outcome(code: slot.code, response: bytesOf(slot.response))
  if slot.hasMessage:
    result.message = Opt.some(textOf(slot.message))
  if slot.hasDetail:
    result.detail = Opt.some(bytesOf(slot.detail))
  freeSlot(slot)

proc replyOf(s: ptr Server, o: Outcome): LcnCtlReply =
  if o.code == ecOk:
    okReply(
      s.production,
      if o.response.len > 0:
        Opt.some(o.response)
      else:
        Opt.none(seq[byte]),
    )
  else:
    rcErrorReply(s.production, uint8(ord(o.code)), o.message, o.detail)

func clipped(m: string): string =
  ## A reply's message holds at most 512 bytes (`ctl.cddl`): a longer one would
  ## not encode, and the reply would never be sent. Cut on a UTF-8 boundary.
  const Max = 512
  if m.len <= Max:
    return m
  var n = Max - 3
  while n > 0 and (uint8(m[n]) and 0xC0'u8) == 0x80'u8:
    dec n
  m[0 ..< n] & "..."

func oneLine(text: string): string =
  ## Text a client sent, for one line of the log.
  for c in text:
    result.add(if c < ' ' or c == '\x7f': '?' else: c)

proc rcInvoke(s: ptr Server): RcInvoke =
  ## Runtime Control as this instance, for a change logosd makes in one command.
  result = proc(
      name: string, params: seq[byte]
  ): Result[seq[byte], LiveError] {.gcsafe, raises: [].} =
    let o = rcCall(s, name, params, MaxDeadlineMs)
    if o.code == ecOk:
      ok(o.response)
    else:
      err((o.code, name & ": " & o.message.get($o.code)))

proc liveReply(s: ptr Server, r: Result[seq[byte], LiveError]): (LcnCtlReply, string) =
  if r.isOk:
    return (okReply(s.production, Opt.some(r.get)), "ok")
  let (code, msg) = r.error
  (
    rcErrorReply(
      s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
    ),
    $code,
  )

func encoded(r: Result[seq[byte], string]): Result[seq[byte], LiveError] =
  if r.isOk:
    Result[seq[byte], LiveError].ok(r.get)
  else:
    Result[seq[byte], LiveError].err((ecModule, r.error))

proc exposureReply(
    s: ptr Server, r: Result[ExposureInfo, LiveError]
): (LcnCtlReply, string) =
  if r.isErr:
    return liveReply(s, Result[seq[byte], LiveError].err(r.error))
  let x =
    LcnCtlSetExposureResult(response_cbor: r.get.response, persisted: r.get.persisted)
  liveReply(s, encoded(x.encode))

proc openAdmissionReply(
    s: ptr Server, r: Result[OpenAdmissionInfo, LiveError]
): (LcnCtlReply, string) =
  if r.isErr:
    return liveReply(s, Result[seq[byte], LiveError].err(r.error))
  let x =
    LcnCtlOpenAdmissionStatusResult(enabled: r.get.enabled, next_start: r.get.nextStart)
  liveReply(s, encoded(x.encode))

proc daemonInfo(s: ptr Server): (LcnCtlReply, string) =
  let params = LogosNSRuntimeControlGetSelfRequest().encode.valueOr:
    return (
      rcErrorReply(
        s.production, uint8(ord(ecModule)), Opt.some(error), Opt.none(seq[byte])
      ),
      $ecModule,
    )
  let o = rcCall(s, "get_self", params, MaxDeadlineMs)
  if o.code != ecOk:
    return (replyOf(s, o), $o.code)
  let me = LogosNSRuntimeControlGetSelfResponse.decode(o.response).valueOr:
    let m = "the get_self response does not decode: " & error
    return (
      rcErrorReply(s.production, uint8(ord(ecModule)), Opt.some(m), Opt.none(seq[byte])),
      $ecModule,
    )
  var trustRev = 0'u64
  withLock s.lock:
    trustRev = s.trustRevision
  let info = LcnCtlDaemonInfo(
    version: textOf(s.version),
    runtime_instance_id: me.consumer.runtime_instance_id,
    trust_revision: trustRev,
    started_at_ms: s.startedAtMs,
    socket: textOf(s.path),
  )
  let bytes = info.encode.valueOr:
    return (
      rcErrorReply(
        s.production, uint8(ord(ecModule)), Opt.some(error), Opt.none(seq[byte])
      ),
      $ecModule,
    )
  (okReply(s.production, Opt.some(bytes)), "ok")

proc delay(s: ptr Server) =
  when defined(lcnTestHooks):
    let ms = commandDelayMs.load
    if ms > 0:
      let until = getMonoTime() + initDuration(milliseconds = ms)
      while getMonoTime() < until and not s.isClosing:
        let left = min(WakeSliceMs, int(inMilliseconds(until - getMonoTime())))
        if left > 0:
          sleep(left)

proc stopTarget(s: ptr Server, params: seq[byte]): Opt[(string, string)] =
  ## [IMPL-DECISION G568] The module and instance a `stop_module` request
  ## names, for its preparation: the request's instance, else the module's one
  ## instance from `list_modules`. None when the request does not decode or
  ## names no single instance: the stop then goes out unprepared, and the
  ## Runtime answers it as it would.
  let q = LogosNSRuntimeControlStopModuleRequest.decode(params).valueOr:
    return Opt.none((string, string))
  if q.instance.isSome:
    return Opt.some((q.module, q.instance.get))
  if q.provider.isSome:
    return Opt.none((string, string))
  let list = LogosNSRuntimeControlListModulesRequest(module: Opt.some(q.module)).encode.valueOr:
    return Opt.none((string, string))
  let o = rcCall(s, "list_modules", list, MaxDeadlineMs)
  if o.code != ecOk:
    return Opt.none((string, string))
  let r = LogosNSRuntimeControlListModulesResponse.decode(o.response).valueOr:
    return Opt.none((string, string))
  if r.modules.len != 1 or r.modules[0].instance.isNone:
    return Opt.none((string, string))
  Opt.some((q.module, r.modules[0].instance.get))

proc retireCreated(s: ptr Server, instance: string): Result[void, string] =
  ## [G967 on] Retires an instance this server's `create_module` just made and
  ## nobody started: its execution revision from `list_modules`, its address
  ## from `get_self`'s Runtime.
  let selfReq = LogosNSRuntimeControlGetSelfRequest().encode.valueOr:
    return err(error)
  let me = rcCall(s, "get_self", selfReq, MaxDeadlineMs)
  if me.code != ecOk:
    return err("get_self: " & $me.code)
  let self = LogosNSRuntimeControlGetSelfResponse.decode(me.response).valueOr:
    return err("get_self does not decode: " & error)
  let list = LogosNSRuntimeControlListModulesRequest(instance: Opt.some(instance)).encode.valueOr:
    return err(error)
  let lo = rcCall(s, "list_modules", list, MaxDeadlineMs)
  if lo.code != ecOk:
    return err("list_modules: " & $lo.code)
  let r = LogosNSRuntimeControlListModulesResponse.decode(lo.response).valueOr:
    return err("list_modules does not decode: " & error)
  if r.modules.len != 1 or r.modules[0].execution.isNone:
    return err("list_modules does not name " & instance & " with an execution revision")
  let req = LogosNSRuntimeControlRetireModuleRequest(
    target: LogosNSRuntimeModuleInstanceAddress(
      module_instance_id: instance,
      runtime_instance_id: self.consumer.runtime_instance_id,
    ),
    expected_execution_revision: r.modules[0].execution.get.revision,
  ).encode.valueOr:
    return err(error)
  let ro = rcCall(s, "retire_module", req, MaxDeadlineMs)
  if ro.code != ecOk:
    return err("retire_module: " & $ro.code)
  ok()

proc stopAccepted(o: Outcome): bool =
  ## The Runtime took the stop: an answer carrying the module's state. An
  ## error, an error map or no answer is not (G564: an unknown outcome is
  ## undone too).
  if o.code != ecOk:
    return false
  let r = LogosNSRuntimeControlStopModuleResponse.decode(o.response).valueOr:
    return false
  r.kind == LogosNSRuntimeControlStopModuleResponseKind.Map_module_state

proc instancesOf(
    s: ptr Server, module: string
): Result[seq[(string, LogosNSRuntimeControlStateKind)], string] =
  ## Every instance of `module` with its state, through `list_modules`' pages.
  var cursor = Opt.none(LogosNSRuntimeControlCursor)
  var found: seq[(string, LogosNSRuntimeControlStateKind)]
  while true:
    let req = LogosNSRuntimeControlListModulesRequest(
      module: Opt.some(module), cursor: cursor
    ).encode.valueOr:
      return err(error)
    let o = rcCall(s, "list_modules", req, MaxDeadlineMs)
    if o.code != ecOk:
      return err("list_modules: " & o.message.get($o.code))
    let r = LogosNSRuntimeControlListModulesResponse.decode(o.response).valueOr:
      return err("list_modules does not decode: " & error)
    for m in r.modules:
      if m.module == module and m.instance.isSome:
        found.add((m.instance.get, m.state.kind))
    if r.next_cursor.isNone:
      return ok(found)
    cursor = r.next_cursor

proc allInstances(s: ptr Server): Result[seq[string], string] =
  ## [G1034] Every instance the Runtime lists, through `list_modules`' pages.
  var cursor = Opt.none(LogosNSRuntimeControlCursor)
  var found: seq[string]
  while true:
    let req = LogosNSRuntimeControlListModulesRequest(cursor: cursor).encode.valueOr:
      return err(error)
    let o = rcCall(s, "list_modules", req, MaxDeadlineMs)
    if o.code != ecOk:
      return err("list_modules: " & o.message.get($o.code))
    let r = LogosNSRuntimeControlListModulesResponse.decode(o.response).valueOr:
      return err("list_modules does not decode: " & error)
    for m in r.modules:
      if m.instance.isSome:
        found.add(m.instance.get)
    if r.next_cursor.isNone:
      return ok(found)
    cursor = r.next_cursor

proc stateOf(
    s: ptr Server, module, instance: string
): Result[LogosNSRuntimeControlStateKind, string] =
  for (i, st) in ?instancesOf(s, module):
    if i == instance:
      return ok(st)
  err(instance & " is not an instance of " & module)

proc stopToUnloaded(
    s: ptr Server, module, instance: string, timeoutMs: int
): Result[void, string] =
  ## Stops `instance` unless it is `unloaded`, and waits for `unloaded` at most
  ## `timeoutMs` (a stop completes once its Module Host lets go).
  let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
  var asked = false
  while true:
    let st = ?stateOf(s, module, instance)
    if st == LogosNSRuntimeControlStateKind.Unloaded:
      return ok()
    if not asked and st != LogosNSRuntimeControlStateKind.Stopping:
      let req = LogosNSRuntimeControlStopModuleRequest(
        module: module, instance: Opt.some(instance)
      ).encode.valueOr:
        return err(error)
      let o = rcCall(s, "stop_module", req, MaxDeadlineMs)
      if not stopAccepted(o):
        return err("stop_module: " & o.message.get($o.code))
      asked = true
    if s.isClosing:
      return err("logosd is shutting down")
    if getMonoTime() >= deadline:
      return err(instance & " did not reach unloaded in " & $timeoutMs & " ms")
    sleep(50)

func shutdownRefused(o: Outcome): bool =
  ## The Runtime answered and did not take the shutdown; a timeout, a cancel or
  ## a transport error leaves it unknown, and the orchestrator's own limit ends
  ## the phase then (G563).
  o.code notin {ecOk, ecTimeout, ecCancelled, ecTransport}

# UI apps' view pairs (G975; plan §2.2; Fable's basecamp-stage2-points §4) ------------

const
  ViewStopMs = 30_000
    ## [IMPL; Fable's §4 condition 1] how long a start waits for a view's host
    ## to let go before that pair is left unusable, to be retried at its start
  ViewRequestKeyPrefix = "logosd-view-"

proc createsView(params: seq[byte]): bool =
  ## A `create_module` of `basecamp_view`: logosd's own, never a client's.
  let q = LogosNSRuntimeControlCreateModuleRequest.decode(params).valueOr:
    return false
  q.module == ViewModule

proc builtinRefusal(
    mgr: PinManager, instance = "", package = "", module = ""
): Opt[string] =
  ## [G984; Fable's ruling, item 9] A built-in app is a deployment module: no
  ## online command retires, unpins or revokes it. It changes offline, with
  ## `ui_views.builtin_apps`.
  for b in mgr.builtinsOf:
    if (instance.len > 0 and instance in [b.backend, b.view]) or
        (package.len > 0 and package == b.app) or
        (module.len > 0 and module in [b.module, b.app]):
      return Opt.some(
        "the built-in app " & b.app & " is a deployment module; it changes offline, " &
          "with ui_views.builtin_apps"
      )
  Opt.none(string)

func builtinNameRefusal(package: string): string =
  "the package " & package & " has the name of a built-in app " &
    "(ui_views.builtin_apps); nothing was created"

proc builtinOfApp(mgr: PinManager, app: string): Opt[BuiltinApp] =
  for b in mgr.builtinsOf:
    if b.app == app:
      return Opt.some(b)
  Opt.none(BuiltinApp)

proc retiresBuiltin(mgr: PinManager, params: seq[byte]): Opt[string] =
  ## [G984] A client's `retire_module` of a built-in app's backend or view.
  let q = LogosNSRuntimeControlRetireModuleRequest.decode(params).valueOr:
    return Opt.none(string)
  builtinRefusal(mgr, instance = q.target.module_instance_id)

proc retiresView(s: ptr Server, params: seq[byte]): Result[bool, string] =
  ## [G975] A `retire_module` whose target is a `basecamp_view` instance, by
  ## the Runtime's record of it (never its name). Bytes that do not decode are
  ## the Runtime's to refuse.
  let q = LogosNSRuntimeControlRetireModuleRequest.decode(params).valueOr:
    return ok(false)
  let id = q.target.module_instance_id
  if id == ShellInstance:
    return ok(true)
  let list = LogosNSRuntimeControlListModulesRequest(instance: Opt.some(id)).encode.valueOr:
    return err(error)
  let lo = rcCall(s, "list_modules", list, MaxDeadlineMs)
  if lo.code != ecOk:
    return err("list_modules: " & lo.message.get($lo.code))
  let r = LogosNSRuntimeControlListModulesResponse.decode(lo.response).valueOr:
    return err("list_modules does not decode: " & error)
  for m in r.modules:
    if m.instance == Opt.some(id) and m.module == ViewModule:
      return ok(true)
  ok(false)

proc createView(s: ptr Server, pair: string): Result[string, string] =
  ## logosd's own `create_module` of `basecamp_view`, through the composed
  ## declaration: the Runtime gives the id (RUNTIME l.3492).
  let req = LogosNSRuntimeControlCreateModuleRequest(
    module: ViewModule, request_key: ViewRequestKeyPrefix & pair
  ).encode.valueOr:
    return err(error)
  let o = rcCall(s, "create_module", req, MaxDeadlineMs)
  if o.code != ecOk:
    return err("create_module of " & ViewModule & ": " & o.message.get($o.code))
  let r = LogosNSRuntimeControlCreateModuleResponse.decode(o.response).valueOr:
    return err("create_module's answer does not decode: " & error)
  if r.kind != LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module:
    return err(
      "create_module of " & ViewModule & " was refused: " &
        $r.arm_Map_error.error.code.kind
    )
  ok(r.arm_Map_instance_module.instance)

proc viewSettings(
    s: ptr Server, mgr: PinManager, pair: string, backend: InstanceHandoffInfo
): Result[seq[byte], string] =
  ## [G975, G976] A view's settings, from its pair and its backend's verified
  ## handoff: one target, the backend, by its primary contract root, with the
  ## whole contract (its grant decides what passes). They select; the grant
  ## authorizes (Fable's §4 condition 3).
  if backend.primaryContract.isNone:
    return err(backend.instance & " has no primary contract")
  encodeSettings(
    BasecampViewSettings(
      socket: viewSocketPath(mgr.sessionOf, pair),
      shape:
        BasecampViewSettingsShapeChoice(kind: BasecampViewSettingsShapeChoiceKind.View),
      deployment: BasecampViewSettingsDeploymentChoice(
        kind:
          if s.production:
            BasecampViewSettingsDeploymentChoiceKind.Production
          else:
            BasecampViewSettingsDeploymentChoiceKind.Non_production
      ),
      targets: @[
        BasecampViewTarget(
          name: "backend",
          instance: backend.instance,
          contract_root: @(backend.primaryContract.get),
        )
      ],
      idle_timeout_ms: uint32(mgr.viewIdleMsOf),
    )
  )

proc retireView(s: ptr Server, view: string): Result[void, string] =
  ## Stops (bounded) and retires a view instance; one the Runtime no longer
  ## has is gone already.
  var found = false
  for (i, _) in ?instancesOf(s, ViewModule):
    if i == view:
      found = true
  if not found:
    return ok()
  ?stopToUnloaded(s, ViewModule, view, ViewStopMs)
  retireCreated(s, view)

proc writePair(mgr: PinManager, pair: LcnViewPair): Result[void, string] =
  let sess = mgr.sessionOf
  var doc = ?readViewPairs(sess)
  let i = doc.find(pair.pair)
  if i < 0:
    doc.pairs.add(pair)
  else:
    doc.pairs[i] = pair
  writeViewPairs(sess, doc)

proc dropPair(s: ptr Server, mgr: PinManager, pair: string, view: Opt[string]): string =
  ## Takes away what a pairing made, in the crash table's order: the view,
  ## its grant, then the pair. Returns what failed, "" when nothing did.
  var failed: seq[string]
  if view.isSome:
    retireView(s, view.get).isOkOr:
      failed.add("retiring " & view.get & ": " & error)
    mgr.revokeGrantsOf(view.get).isOkOr:
      failed.add("revoking " & view.get & "'s grant: " & error)
  if failed.len == 0:
    let sess = mgr.sessionOf
    let read = readViewPairs(sess)
    if read.isErr:
      failed.add("view-pairs.cbor: " & read.error)
    else:
      var doc = read.get
      let i = doc.find(pair)
      if i >= 0:
        doc.pairs.delete(i)
        writeViewPairs(sess, doc).isOkOr:
          failed.add("view-pairs.cbor: " & error)
    mgr.dropPairStatus(pair)
  failed.join("; ")

type PairPlan = object
  app: Opt[UiApp]
  pair: string ## the `creating` pair this create wrote; "" when none
  existing: Opt[LcnViewPair] ## the app's pair before this create

proc planPairing(mgr: PinManager, params: seq[byte]): Result[PairPlan, string] =
  ## [G977; plan §2.2 steps 1-2] Under `lockPairs`, before a `create_module`
  ## reaches the Runtime. A pinned package's UI resource is read verified
  ## (nothing written); for a UI app the pair is written `creating`.
  let q = LogosNSRuntimeControlCreateModuleRequest.decode(params).valueOr:
    return ok(PairPlan()) # the Runtime refuses it
  let pin = ?mgr.pinOf(q.module)
  if pin.isNone:
    return ok(PairPlan())
  if mgr.builtinOfApp(pin.get.package).isSome:
    # [G984; Fable's ruling, item 5] a pin set before the app was configured
    return err(builtinNameRefusal(pin.get.package))
  let app = ?mgr.uiAppOf(q.module, pin.get)
  if app.isNone:
    return ok(PairPlan())
  let sess = mgr.sessionOf
  var doc = ?readViewPairs(sess)
  let existing = doc.pairOfApp(app.get.package)
  if existing.isSome:
    return ok(PairPlan(app: app, existing: existing))
  var configured: seq[string]
  for b in mgr.builtinsOf:
    configured.add(b.pair)
  let id = ?newPairId(doc, configured)
  doc.pairs.add(
    LcnViewPair(
      pair: id,
      app: app.get.package,
      socket: socketOf(id),
      commitment: pin.get.expected_manifest_root.get,
      state: stateOf(LcnViewPairStateKind.Creating),
    )
  )
  ?writeViewPairs(sess, doc)
  ok(PairPlan(app: app, pair: id))

proc completePairing(
    s: ptr Server,
    mgr: PinManager,
    plan: PairPlan,
    backend: string,
    view: var Opt[string],
): Result[void, string] =
  ## [plan §2.2 steps 3-6; Fable's §4 condition 4] After the backend's create
  ## and its check: the pair names the backend; the view is created and its
  ## id written; its input set; its grant issued and recorded; the pair
  ## `ready`. A crash anywhere before `ready` leaves a `creating` pair, which
  ## the next start removes with its view.
  let sess = mgr.sessionOf
  let doc = ?readViewPairs(sess)
  let i = doc.find(plan.pair)
  if i < 0:
    return err("the pair " & plan.pair & " is gone from view-pairs.cbor")
  var pair = doc.pairs[i]
  let h = ?mgr.handoffOf(backend)
  # [Fable's Stage 2 review, fix 6] The backend carries the commitment whose UI
  # resource the plan read: a pin set in between (`set-package-pin` does not
  # take the pairs lock) gives another, and no view is made for it.
  if @(h.manifestCommitment.valueRoot) != pair.commitment:
    return err(
      "its backend " & backend & " carries another manifest commitment than the " &
        "one whose UI resource was read; the pin changed during the create"
    )
  pair.backend = Opt.some(backend)
  ?mgr.writePair(pair)
  let settings = ?viewSettings(s, mgr, pair.pair, h)
  ?ensureViewsDir(sess)
  view = Opt.some(?createView(s, pair.pair))
  pair.view = view
  ?mgr.writePair(pair)
  ?mgr.setViewInput(view.get, settings)
  ?mgr.issueViewGrant(view.get, h)
  pair.state = stateOf(LcnViewPairStateKind.Ready)
  ?mgr.writePair(pair)
  mgr.setPairStatus(pair.pair, true)
  logInfo(
    "view pair " & pair.pair & ": " & pair.app & " paired, backend " & backend &
      ", view " & view.get
  )
  ok()

const ViewInputRetryMs = 100
  ## [IMPL; v0.6.2 CI] the pause before a view's input is set again, after the
  ## Runtime refused it because the view was not `unloaded` and idle

when defined(lcnTestHooks):
  var viewRaceDone: Atomic[bool]

  proc raceViewInputForTests(s: ptr Server, view: string): bool =
    ## [IMPL; v0.6.2 CI] With `LCN_TEST_VIEW_INPUT_RACE=1`, a test build's
    ## first view input set comes right after a start of the view, made here,
    ## that fails for want of that input. The view is then `error`, not
    ## `unloaded`, as when the orchestrator's recovery of a view that ran at
    ## the last stop overlaps the check between its state read and its set.
    ## Once per process. Returns true when the hook injected the start.
    if getEnv("LCN_TEST_VIEW_INPUT_RACE") != "1" or viewRaceDone.exchange(true):
      return false
    let req = LogosNSRuntimeControlStartModuleRequest(
      module: ViewModule, instance: Opt.some(view)
    ).encode.valueOr:
      return false
    let o = rcCall(s, "start_module", req, 60_000)
    let st = stateOf(s, ViewModule, view)
    logInfo(
      "test hook: started " & view & " before its input was set: code " & $o.code &
        ", now " & (if st.isOk: $st.get else: st.error)
    )
    true

proc provisionView(
    s: ptr Server, mgr: PinManager, pair: LcnViewPair, waitMs: int
): Result[void, string] =
  ## [G975; Fable's §4 conditions 1 and 4] A `ready` pair checked, then its
  ## view's input set: both instances exist, the view is an instance of
  ## `basecamp_view`, its grant is recorded, the backend's verified handoff
  ## carries the pair's commitment. An `error` view is stopped first; a view
  ## whose host still holds its lock is waited for `waitMs` at most.
  ##
  ## [IMPL; v0.6.2 CI] At a start the reference orchestrator recovers a view
  ## that ran at the last stop on its own, while the start's checks run. The
  ## Runtime refuses the input (NOT_READY) unless the view is `unloaded` with
  ## nothing in flight, so a recovery that begins, or fails, between the state
  ## read and the set makes the set fail, and the recovery, with no input,
  ## fails too. So a refused view is stopped to `unloaded` and its input set
  ## again, within the same `waitMs`. The stop ends the view's run intent
  ## (RUNTIME l.1735), and with it the orchestrator's recovery: the view stays
  ## `unloaded`, its input set, until it is started (Basecamp starts it when its
  ## app opens), as an `error` view stopped here always did.
  let view = pair.view.get
  let backend = pair.backend.get
  var viewState = Opt.none(LogosNSRuntimeControlStateKind)
  for (i, st) in ?instancesOf(s, ViewModule):
    if i == view:
      viewState = Opt.some(st)
  if viewState.isNone:
    return err("its view " & view & " is not an instance of " & ViewModule)
  let h = mgr.handoffOf(backend).valueOr:
    return err("its backend " & backend & ": " & error)
  if @(h.manifestCommitment.valueRoot) != pair.commitment:
    return err("its backend " & backend & " no longer carries the approved commitment")
  if mgr.grantsOn and (?mgr.viewGrantsOf(view)).len == 0:
    return err("its view " & view & " has no recorded grant")
  let settings = ?viewSettings(s, mgr, pair.pair, h)
  ?ensureViewsDir(mgr.sessionOf)
  var deadline = getMonoTime() + initDuration(milliseconds = waitMs)
  var told = false
  while true:
    let left = int((deadline - getMonoTime()).inMilliseconds)
    ?stopToUnloaded(s, ViewModule, view, max(left, 1))
    when defined(lcnTestHooks):
      if raceViewInputForTests(s, view):
        # Reset deadline so the test hook's injected start+init-failure does
        # not eat the real retry stop budget under sanitizers (CI 50285065070).
        deadline = getMonoTime() + initDuration(milliseconds = waitMs)
    let set = mgr.trySetViewInput(view, settings)
    if set.isOk:
      return ok()
    let (code, why) = set.error
    if code != ecNotReady or s.isClosing or getMonoTime() >= deadline:
      return err(why)
    if not told:
      logInfo(
        "view pairs: " & view & " was not unloaded as its input was set (" & why &
          "); it is stopped and its input set again"
      )
      told = true
    sleep(ViewInputRetryMs)

proc sweepPairs(s: ptr Server, mgr: PinManager) =
  ## [G975; plan §2.2; Fable's §4 conditions 1 and 4] At each logosd start,
  ## off the start's path: `creating` pairs are removed with their views,
  ## `removing` ones finished; each `ready` pair is checked and its view's
  ## input set (unusable, with the reason, when that fails); then every
  ## instance of `basecamp_view` other than `basecamp_shell` that no `ready`
  ## pair names is retired. The module is read from the Runtime's record,
  ## never from an id.
  var found = instancesOf(s, ViewModule)
  var tries = 0
  while found.isErr and tries < 600 and not s.isClosing:
    sleep(100)
    inc tries
    found = instancesOf(s, ViewModule)
  if found.isErr:
    logWarn("view pairs: start check: " & found.error)
    return
  mgr.lockPairs()
  defer:
    mgr.unlockPairs()
  let sess = mgr.sessionOf
  let read = readViewPairs(sess)
  if read.isErr:
    logWarn("view pairs: start check: " & read.error & "; no pair is usable")
    return
  for p in read.get.pairs:
    if s.isClosing:
      return
    case p.state.kind
    of LcnViewPairStateKind.Creating, LcnViewPairStateKind.Removing:
      let failed = dropPair(s, mgr, p.pair, p.view)
      if failed.len == 0:
        logInfo(
          "view pairs: start check: removed the " & $p.state.kind & " pair " & p.pair &
            " of " & p.app
        )
      else:
        logWarn(
          "view pairs: start check: the " & $p.state.kind & " pair " & p.pair & " of " &
            p.app & ": " & failed
        )
    of LcnViewPairStateKind.Ready:
      let done = provisionView(s, mgr, p, ViewStopMs)
      if done.isOk:
        mgr.setPairStatus(p.pair, true)
      else:
        mgr.setPairStatus(p.pair, false, done.error)
        logWarn(
          "view pairs: start check: pair " & p.pair & " of " & p.app & " is not usable: " &
            done.error
        )
  let after = readViewPairs(sess).valueOr:
    logWarn("view pairs: start check: " & error)
    return
  var named: seq[string]
  for p in after.pairs:
    if p.state.kind == LcnViewPairStateKind.Ready and p.view.isSome:
      named.add(p.view.get)
  for b in mgr.builtinsOf:
    named.add(b.view) # [G984] a built-in app's view is composed, never swept
  let now = instancesOf(s, ViewModule).valueOr:
    logWarn("view pairs: start check: " & error)
    return
  for (i, _) in now:
    if i == ShellInstance or i in named:
      continue
    let gone = retireView(s, i)
    if gone.isOk:
      discard mgr.revokeGrantsOf(i)
      logWarn(
        "view pairs: start check: retired " & i & ", a " & ViewModule &
          " instance no pair names"
      )
    else:
      logWarn("view pairs: start check: " & i & ", which no pair names: " & gone.error)

proc checkViewStart(
    s: ptr Server, mgr: PinManager, instance: string
): Result[void, string] =
  ## [G975] A view starts through `logosctl` only as a `ready` pair's view,
  ## with its input set in this run; one the start left unusable is checked
  ## and provisioned again here. `basecamp_shell` is composition's.
  if instance == ShellInstance:
    return ok()
  for b in mgr.builtinsOf:
    if b.view == instance:
      # [G984] a built-in app's view: composed, its settings its protected input
      ?ensureViewsDir(mgr.sessionOf)
      return ok()
  if not mgr.viewsOn:
    return err("no pair names " & instance)
  mgr.lockPairs()
  defer:
    mgr.unlockPairs()
  let doc = ?readViewPairs(mgr.sessionOf)
  let pair = doc.pairOfInstance(instance)
  if pair.isNone or pair.get.view != Opt.some(instance) or
      pair.get.state.kind != LcnViewPairStateKind.Ready:
    return err("no ready pair names " & instance & " as its view")
  let (usable, _) = mgr.pairStatusOf(pair.get.pair)
  if usable:
    return ok()
  provisionView(s, mgr, pair.get, ViewStopMs).isOkOr:
    mgr.setPairStatus(pair.get.pair, false, error)
    return err(error)
  mgr.setPairStatus(pair.get.pair, true)
  ok()

proc beginRemoval(
    s: ptr Server, mgr: PinManager, app: string
): Result[Opt[string], string] =
  ## [G975; plan §2.2 uninstall] Under `lockPairs`: `app`'s pair to
  ## `removing`, its view stopped and retired, its grant revoked. The pair
  ## itself goes after the backend's own steps (`endRemoval`); a start that
  ## finds `removing` finishes it.
  let doc = ?readViewPairs(mgr.sessionOf)
  let found = doc.pairOfApp(app)
  if found.isNone:
    return ok(Opt.none(string))
  var pair = found.get
  pair.state = stateOf(LcnViewPairStateKind.Removing)
  ?mgr.writePair(pair)
  mgr.setPairStatus(pair.pair, false, "being removed")
  if pair.view.isSome:
    ?retireView(s, pair.view.get)
    ?mgr.revokeGrantsOf(pair.view.get)
  logInfo("view pair " & pair.pair & " of " & app & ": removing")
  ok(Opt.some(pair.pair))

proc endRemoval(mgr: PinManager, pair: string): Result[void, string] =
  let sess = mgr.sessionOf
  var doc = ?readViewPairs(sess)
  let i = doc.find(pair)
  if i >= 0:
    doc.pairs.delete(i)
    ?writeViewPairs(sess, doc)
  mgr.dropPairStatus(pair)
  logInfo("view pair " & pair & ": removed")
  ok()

type Removal = object
  held: bool ## `lockPairs` is held until `endAppRemoval`
  pair: Opt[string]

proc beginAppRemoval(
    s: ptr Server, mgr: PinManager, app: Opt[string]
): Result[Removal, string] =
  ## [G975; plan §2.2 uninstall] Before an uninstall command's own steps
  ## (`revoke-auto-grants`, `clear-package-pin`): `app`'s pair, if any, to
  ## `removing`, its view retired and its grant revoked. A failure stops the
  ## command before the backend's steps; the next start finishes the removal.
  if app.isNone or not mgr.viewsOn:
    return ok(Removal())
  mgr.lockPairs()
  let pair = beginRemoval(s, mgr, app.get).valueOr:
    mgr.unlockPairs()
    return err("the view pair of " & app.get & " could not be removed: " & error)
  ok(Removal(held: true, pair: pair))

proc endAppRemoval(mgr: PinManager, r: Result[Removal, string], backendOk: bool) =
  ## After the backend's steps: the pair goes, last (plan §2.2). [Fable's
  ## Stage 2 review, fix 5] Only when those steps succeeded (G975): after a
  ## failure the pair stays `removing`, `view-pairs` shows it, and a retry of
  ## the command or the next start finishes it.
  if r.isErr or not r.get.held:
    return
  if r.get.pair.isSome:
    if backendOk:
      endRemoval(mgr, r.get.pair.get).isOkOr:
        logWarn(
          "view pair " & r.get.pair.get & ": " & error & "; the next start removes it"
        )
    else:
      logWarn(
        "view pair " & r.get.pair.get & ": left removing, as the backend's step " &
          "failed; a retry or the next start finishes it"
      )
  mgr.unlockPairs()

proc viewPairsOf(mgr: PinManager): Result[LcnCtlViewPairsResult, (ErrorCode, string)] =
  ## [G975] `view-pairs`: the pair record as this run sees it; [G984] then
  ## the built-in apps' configured pairs, always `ready` and usable.
  let builtins = mgr.builtinsOf
  if not mgr.viewsOn and builtins.len == 0:
    return err(
      (ecNotReady, "no view pairs: ui_views and a composed package_manager are needed")
    )
  let sess = mgr.sessionOf
  var doc = LcnViewPairs()
  if mgr.viewsOn:
    doc = readViewPairs(sess).valueOr:
      return err((ecModule, clipped("view-pairs.cbor: " & error)))
  var res = LcnCtlViewPairsResult(revision: doc.revision, in_process: mgr.inProcessOf)
  let marks = mgr.inProcessPackagesOf
  for b in builtins:
    res.pairs.add(
      LcnCtlViewPair(
        pair: b.pair,
        app: b.app,
        backend: Opt.some(b.backend),
        view: Opt.some(b.view),
        socket: viewSocketPath(sess, b.pair),
        state: LcnCtlViewPairStateChoice(kind: LcnCtlViewPairStateChoiceKind.Ready),
        usable: true,
        configured: Opt.some(true),
      )
    )
  for p in doc.pairs:
    var (usable, reason) = mgr.pairStatusOf(p.pair)
    let ready = p.state.kind == LcnViewPairStateKind.Ready
    var mark = Opt.none(InProcessPackage)
    for m in marks:
      if m.package == p.app:
        mark = Opt.some(m)
    var h = Result[InstanceHandoffInfo, string].err("not read")
    if ready and usable and p.backend.isSome:
      # [G1034; Fable, basecamp-app-upgrade.md, condition 3] A raw
      # remove_package, or `--even-if-held`, can take the backend's version
      # away: its next start would fail, so the app is not usable.
      # [G1050; Fable's Stage 2 recheck, addendum 2] Installed means the
      # package the backend runs: after such a removal, another package of
      # the same name and version (another publisher's, or other bytes) can
      # be installed, and the app's files on disk are then not the ones its
      # backend's handoff verified.
      h = mgr.handoffOf(p.backend.get)
      if h.isErr:
        (usable, reason) = (false, "its backend's handoff cannot be read: " & h.error)
      else:
        let named = h.get.package & "@" & h.get.version
        let rec = mgr.installedRecord(h.get.package, h.get.version)
        if rec.isErr:
          (usable, reason) = (false, rec.error)
        elif rec.get.isNone:
          (usable, reason) = (
            false,
            "its backend's package " & named &
              " is not installed; installing that version again makes the app usable",
          )
        elif not runsInstalled(h.get, rec.get.get):
          (usable, reason) = (
            false,
            "the installed " & named & " is not the package its backend runs " &
              "(another manifest commitment or signer); installing the package " &
              "it runs again makes the app usable",
          )
    if ready and usable and mark.isSome and markHolds(h.get, mark.get):
      # [G1050; Fable's ruling on the QML write hole, point 5] The mark holds
      # while the pair is ready and its backend runs the marked package under
      # the mark's signer key: another publisher's package of the same name
      # is not marked. [Fable's Stage 2 recheck, addendum 2] Only for a usable
      # pair, so only while the installed record is the one the backend runs.
      res.in_process.add(p.app)
    res.pairs.add(
      LcnCtlViewPair(
        pair: p.pair,
        app: p.app,
        backend: p.backend,
        view: p.view,
        socket: viewSocketPath(sess, p.pair),
        state: LcnCtlViewPairStateChoice(
          kind:
            case p.state.kind
            of LcnViewPairStateKind.Creating: LcnCtlViewPairStateChoiceKind.Creating
            of LcnViewPairStateKind.Ready: LcnCtlViewPairStateChoiceKind.Ready
            of LcnViewPairStateKind.Removing: LcnCtlViewPairStateChoiceKind.Removing
        ),
        usable: ready and usable,
        reason: (
          if ready and usable or reason.len == 0: Opt.none(string)
          else: Opt.some(clipped(reason))
        ),
      )
    )
  ok(res)

func cmpHeld(a, b: LcnCtlHeldPackage): int =
  cmp((a.package, a.version), (b.package, b.version))

proc heldPackagesOf(
    s: ptr Server, mgr: PinManager
): Result[LcnCtlHeldPackagesResult, (ErrorCode, string)] =
  ## [G1034; Fable, basecamp-app-upgrade.md, "The logosctl refusal",
  ## condition 1] Each installed version something would start from: the
  ## modules whose durable pins name it, read whether or not this run replays
  ## them, and the Runtime's instances whose retained selection it is, in any
  ## state (each can start again). Never a partial answer.
  if mgr == nil:
    return err((ecNotReady, "no package pins in this run"))
  var res = LcnCtlHeldPackagesResult()
  proc entryOf(res: var LcnCtlHeldPackagesResult, package, version: string): int =
    for i, h in res.packages:
      if h.package == package and h.version == version:
        return i
    res.packages.add(LcnCtlHeldPackage(package: package, version: version))
    res.packages.high

  let pins = mgr.pinsOf.valueOr:
    return err((ecModule, clipped("the package pins cannot be read: " & error)))
  for p in pins:
    let i = res.entryOf(p.package, p.version)
    if p.module notin res.packages[i].pins:
      res.packages[i].pins.add(p.module)
  let insts = allInstances(s).valueOr:
    return err((ecModule, clipped(error)))
  for inst in insts:
    let h = mgr.handoffOf(inst)
    if h.isErr:
      if h.error in NotPackageBacked:
        continue
      return err((ecModule, clipped(inst & "'s handoff cannot be read: " & h.error)))
    if h.get.package.len == 0 or h.get.version.len == 0:
      continue
    let i = res.entryOf(h.get.package, h.get.version)
    if inst notin res.packages[i].instances:
      res.packages[i].instances.add(inst)
  let instMgr = currentModuleInstallManager()
  if instMgr != nil:
    # [D1-C4 #3; G1034] Protect installed packages bound by module-install-config
    # resource_folder entries from premature removal.
    let resPkgs = instMgr.heldResourcePackages().valueOr:
      return
        err((ecModule, clipped("the module install config cannot be read: " & error)))
    for (modName, rp) in resPkgs:
      let i = res.entryOf(rp.package, rp.version)
      if modName notin res.packages[i].pins:
        res.packages[i].pins.add(modName)
  let groupMgr = currentHostGroupManager()
  if groupMgr != nil:
    # [D2-C5 #2; G1034] Protect installed packages admitted in state/host-groups.cbor.
    let grpPkgs = groupMgr.heldGroupPackages().valueOr:
      return err((ecModule, clipped("the host groups store cannot be read: " & error)))
    for (modName, gp) in grpPkgs:
      let i = res.entryOf(gp.package, gp.version)
      if modName notin res.packages[i].pins:
        res.packages[i].pins.add(modName)
  for h in res.packages.mitems:
    h.pins.sort()
    h.instances.sort()
  res.packages.sort(cmpHeld)
  ok(res)

proc appOfModule(mgr: PinManager, module: string): Opt[string] =
  ## The app whose backend's module `module` is, by its pin's package.
  ## [Fable's Stage 2 review] Only the backend's: another module pinned to the
  ## same package leaves the pair alone. The module is the Runtime's record of
  ## the pair's backend; a backend the Runtime no longer has is no app's, and
  ## its pair goes with the package's.
  if not mgr.viewsOn:
    return Opt.none(string)
  let pin = mgr.pinOf(module)
  if pin.isErr or pin.get.isNone:
    return Opt.none(string)
  let app = pin.get.get.package
  let doc = readViewPairs(mgr.sessionOf).valueOr:
    return Opt.some(app)
  let pair = doc.pairOfApp(app)
  if pair.isNone or pair.get.backend.isNone:
    return Opt.some(app)
  let h = mgr.handoffOf(pair.get.backend.get)
  if h.isOk and h.get.module != module:
    return Opt.none(string)
  Opt.some(app)

proc appOfInstance(mgr: PinManager, instance: string): Opt[string] =
  ## The app whose pair names `instance`, as its backend or its view.
  if not mgr.viewsOn:
    return Opt.none(string)
  let doc = readViewPairs(mgr.sessionOf)
  if doc.isOk:
    let p = doc.get.pairOfInstance(instance)
    if p.isSome:
      return Opt.some(p.get.app)
  Opt.none(string)

proc startsPm(kind: LcnCtlMethodKind, params: openArray[byte]): bool =
  ## Whether the request starts or recovers the Package Manager.
  case kind
  of LcnCtlMethodKind.Start_module:
    let q = LogosNSRuntimeControlStartModuleRequest.decode(params).valueOr:
      return false
    q.module == PmModule
  of LcnCtlMethodKind.Recover_module:
    let q = LogosNSRuntimeControlRecoverModuleRequest.decode(params).valueOr:
      return false
    q.module == PmModule
  else:
    false

proc checkStartTarget(
    s: ptr Server, kind: LcnCtlMethodKind, params: seq[byte]
): Result[void, string] =
  ## [G969] A start or a recovery through `logosctl` of an instance whose
  ## module's pin carries an approved root: its verified handoff must carry
  ## that commitment. Bytes that do not decode are the Runtime's to refuse.
  ##
  ## The gate reads the module the request names, not the Runtime's record of
  ## the instance (Fable's Stage 2 review). That is enough: the Runtime refuses
  ## a start or a recovery whose module is not the instance's (core
  ## `engine.nim`, `lookup`: "the module name does not match"), and the schema
  ## allows no empty module name, the one case `lookup` does not compare. So a request that names another
  ## module to pass the gate never reaches the instance (test_ui_views).
  let mgr = currentPinManager()
  if mgr == nil:
    return ok()
  var module: string
  var instance = Opt.none(string)
  if kind == LcnCtlMethodKind.Start_module:
    let q = LogosNSRuntimeControlStartModuleRequest.decode(params).valueOr:
      return ok()
    module = q.module
    instance = q.instance
  else:
    let q = LogosNSRuntimeControlRecoverModuleRequest.decode(params).valueOr:
      return ok()
    module = q.module
    instance = Opt.some(q.instance)
  if module == PmModule:
    # A trust reload that failed after its write: with its earlier input the
    # Package Manager would trust a signer that is being withdrawn. The caller
    # holds the reloader's lock.
    let rel = currentPmReloader()
    if rel != nil:
      let waiting = rel.waitingTrustRevision()
      if waiting.isSome:
        return err(
          "trust.cbor holds revision " & $waiting.get & ", which package_manager does " &
            "not have yet; repeat reload-package-trust with it, or restart logosd"
        )
  if module == ViewModule:
    # [G975] a view starts only as a ready pair's, provisioned in this run
    var views: seq[string]
    if instance.isSome:
      views.add(instance.get)
    else:
      for (i, _) in ?instancesOf(s, ViewModule):
        views.add(i)
    for v in views:
      checkViewStart(s, mgr, v).isOkOr:
        return err(v & ": " & error)
    return ok()
  if module notin ?mgr.rootedModules():
    return ok()
  var targets: seq[string]
  if instance.isSome:
    targets.add(instance.get)
  else:
    for (i, _) in ?instancesOf(s, module):
      targets.add(i)
  for i in targets:
    checkStartable(mgr, module, i).isOkOr:
      return err(i & ": " & error)
  ok()

proc retireUnapproved(s: ptr Server, module, instance: string): Result[void, string] =
  ## [G969] Stops (at most 30 s) and retires an instance nobody approved.
  ?stopToUnloaded(s, module, instance, 30_000)
  retireCreated(s, instance)

proc checkRooted(s: ptr Server, mgr: PinManager) =
  ## [G969; Fable's basecamp-stage2-points §5.4 finding 1] At each logosd
  ## start, every instance of a module whose pin carries an approved root and
  ## whose verified handoff carries another commitment is stopped and retired:
  ## a refused create whose retirement failed, or a crash between a create and
  ## its check, leaves one.
  let modules = mgr.rootedModules().valueOr:
    logWarn("logosctl: start check: " & error)
    return
  for module in modules:
    if s.isClosing:
      return
    var found = instancesOf(s, module)
    var tries = 0
    while found.isErr and tries < 600 and not s.isClosing:
      # the Runtime may still be starting
      sleep(100)
      inc tries
      found = instancesOf(s, module)
    if found.isErr:
      logWarn("logosctl: start check of " & module & ": " & found.error)
      continue
    for (instance, _) in found.get:
      let checked = checkStartable(mgr, module, instance)
      if checked.isOk:
        continue
      let gone = retireUnapproved(s, module, instance)
      if gone.isOk:
        logWarn(
          "logosctl: start check: " & instance & " of " & module & " retired: " &
            checked.error
        )
      else:
        logWarn(
          "logosctl: start check: " & instance & " of " & module & ": " & checked.error &
            "; retiring it failed (" & gone.error & "); logosctl refuses to start it"
        )

proc startChecksMain(s: ptr Server) {.thread.} =
  ## The start's checks, off its path: a stuck host delays only these. The
  ## approved commitments first, then the view pairs, whose check reads the
  ## backends the first may have retired. `checksDone` last, for
  ## `endStartChecks`.
  onChecks = true
  {.cast(gcsafe).}:
    let mgr = currentPinManager()
    if mgr != nil:
      checkRooted(s, mgr)
      if mgr.viewsOn and not s.isClosing:
        sweepPairs(s, mgr)
  withLock s.lock:
    s.checksDone = true

proc pmState(
    s: ptr Server
): Result[LogosNSRuntimeControlStateKind, (ErrorCode, string)] =
  let req = LogosNSRuntimeControlListModulesRequest(
    module: Opt.some(PmModule), instance: Opt.some(PmInstance)
  ).encode.valueOr:
    return err((ecModule, error))
  let o = rcCall(s, "list_modules", req, MaxDeadlineMs)
  if o.code != ecOk:
    return err((o.code, o.message.get($o.code)))
  let resp = LogosNSRuntimeControlListModulesResponse.decode(o.response).valueOr:
    return err((ecModule, "list_modules decode failed: " & error))
  for m in resp.modules:
    if m.instance == Opt.some(PmInstance):
      return ok(m.state.kind)
  err((ecNotReady, "package_manager instance not found"))

proc waitPmState(
    s: ptr Server, want: LogosNSRuntimeControlStateKind, timeoutMs = 30_000
): Result[void, (ErrorCode, string)] =
  let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
  while true:
    let st = ?pmState(s)
    if st == want:
      return ok()
    if want == LogosNSRuntimeControlStateKind.Ready and
        st == LogosNSRuntimeControlStateKind.Error:
      return err((ecModule, "package_manager entered error state after reload"))
    if s.isClosing:
      return err((ecCancelled, "logosd is shutting down"))
    if getMonoTime() >= deadline:
      return err((ecTimeout, "timed out waiting for package_manager to reach " & $want))
    sleep(25)

proc stopPmToUnloaded(s: ptr Server): Result[void, (ErrorCode, string)] =
  ## [IMPL-DECISION G966] Stops `package_manager` (if not already unloaded) and
  ## waits for it to reach `unloaded` while leaving sibling modules untouched.
  let curSt = ?pmState(s)
  if curSt != LogosNSRuntimeControlStateKind.Unloaded:
    if curSt != LogosNSRuntimeControlStateKind.Stopping:
      let stopReq = LogosNSRuntimeControlStopModuleRequest(
        module: PmModule, instance: Opt.some(PmInstance)
      ).encode.valueOr:
        return err((ecModule, error))
      let stopOut = rcCall(s, "stop_module", stopReq, MaxDeadlineMs)
      if stopOut.code != ecOk:
        return
          err((stopOut.code, stopOut.message.get("stop_module package_manager failed")))
    ?waitPmState(s, LogosNSRuntimeControlStateKind.Unloaded)
  ok()

proc startPmToReady(s: ptr Server): Result[void, (ErrorCode, string)] =
  ## [IMPL-DECISION G966] Starts `package_manager` and waits for `ready`.
  let startReq = LogosNSRuntimeControlStartModuleRequest(
    module: PmModule, instance: Opt.some(PmInstance)
  ).encode.valueOr:
    return err((ecModule, error))
  let startOut = rcCall(s, "start_module", startReq, MaxDeadlineMs)
  if startOut.code != ecOk:
    return
      err((startOut.code, startOut.message.get("start_module package_manager failed")))
  ?waitPmState(s, LogosNSRuntimeControlStateKind.Ready)
  ok()

proc failedReload(s: ptr Server, cause: string): string =
  ## [IMPL-DECISION G966] Fable's replaceProtected review, finding 3: after a
  ## failed write or a refused swap the previous input is still in force.
  ## Start the Package Manager again with it, best effort, and say first in
  ## the reply which state it was left in.
  let started = startPmToReady(s)
  # A start by someone else between the stop and the swap is what makes the
  # swap refused: then this start fails, and the instance runs anyway.
  let now = pmState(s)
  let state =
    if started.isOk or (now.isOk and now.get == LogosNSRuntimeControlStateKind.Ready):
      "package_manager is running again with its previous input"
    else:
      "package_manager is left stopped (" & started.error[1] &
        "); `logosctl module start " & PmModule & " --instance " & PmInstance &
        "` starts it with its previous input"
  clipped(state & ". The reload failed: " & cause)

proc enterCreate(s: ptr Server, params: seq[byte]): int =
  ## [G1038] Records a `create_module` through this socket as in flight, by
  ## its module, before it reaches the Runtime; `leaveCreate` takes the slot
  ## back once the Runtime answered. A request that does not decode is not
  ## recorded: the Runtime refuses it too (its own generated type).
  let q = LogosNSRuntimeControlCreateModuleRequest.decode(params).valueOr:
    return -1
  withLock s.pinGate:
    for i in 0 ..< s.workers:
      if s.creating[i].data == nil:
        s.creating[i] = share(q.module)
        return i
    inc s.creatingLost
    return s.workers

proc leaveCreate(s: ptr Server, slot: int) =
  if slot < 0:
    return
  withLock s.pinGate:
    if slot < s.workers:
      free(s.creating[slot])
    else:
      dec s.creatingLost

func ctlPinPlacementText(p: Opt[LcnCtlPinCommandPlacementChoice]): string =
  if p.isSome and p.get.kind == LcnCtlPinCommandPlacementChoiceKind.Sandbox:
    "sandbox"
  else:
    "process"

proc pinRefusal(
    s: ptr Server, mgr: PinManager, pin: LcnCtlPinCommand
): Opt[(ErrorCode, string)] =
  ## [G1038; Fable's basecamp-ui review, F4; basecamp-fixes' Stage 2
  ## proposal] Called under `pinGate`, which a create takes to enter or leave
  ## `creating`: no pin comes to name another package version than a live
  ## instance of its module runs. Refused while a
  ## create of the module through this socket is in flight (what it makes is
  ## not known yet), and while any instance of the module, in any state, does
  ## not agree with the new pin (`pinFitsInstance`): retire it first. A pin
  ## every instance agrees with passes: a second instance of the same
  ## version, or the same pin set again after it was cleared. A create by a
  ## subject an operator rule allows, not through this socket, is not
  ## tracked here (DAEMON.md §7).
  ## [Fable's Stage 2 recheck, addendum 2] `pinGate` is held across a call to
  ## the Runtime, `instancesOf` below: a slow answer holds every create's
  ## entry into and exit from `creating` for that long. Fine at this size.
  if s.creatingLost > 0:
    return Opt.some(
      (
        ecNotReady,
        "a create_module through logosctl is in flight; retry when it answers",
      )
    )
  for i in 0 ..< s.workers:
    if s.creating[i].data != nil and textOf(s.creating[i]) == pin.module:
      return Opt.some(
        (
          ecNotReady,
          "a create_module of " & pin.module & " is in flight; retry when it answers",
        )
      )
  let instances = instancesOf(s, pin.module).valueOr:
    return Opt.some(
      (ecModule, "the instances of " & pin.module & " cannot be listed: " & error)
    )
  let placement = ctlPinPlacementText(pin.placement)
  for (instance, _) in instances:
    pinFitsInstance(mgr, instance, pin.package, pin.version, placement).isOkOr:
      return Opt.some(
        (
          ecInvalidParams,
          "the pin would name another package version or placement than a live " &
            "instance of " & pin.module & " runs (" & error & "); retire it first",
        )
      )
  Opt.none((ErrorCode, string))

proc setPinGuarded(
    s: ptr Server, mgr: PinManager, pin: LcnCtlPinCommand, uid: uint32, pid: int32
): Result[void, (ErrorCode, string)] =
  ## [G1038; D1-C1] `setRuntimePin` behind `pinRefusal`, both under `pinGate`,
  ## after the pin's own safety rules, so that theirs is the refusal a client
  ## reads for a configured module or another package.
  let placement = ctlPinPlacementText(pin.placement)
  if mgr == nil:
    return setRuntimePin(
      mgr, pin.module, pin.package, pin.version, uid, pid, pin.expected_manifest_root,
      placement,
    )
  ?checkRuntimePin(
    mgr, pin.module, pin.package, pin.version, pin.expected_manifest_root, placement
  )
  withLock s.pinGate:
    let refused = pinRefusal(s, mgr, pin)
    if refused.isSome:
      logWarn(
        "logosctl: set-package-pin of " & pin.module & " refused: " & refused.get[1]
      )
      return err((refused.get[0], clipped(refused.get[1])))
    return setRuntimePin(
      mgr, pin.module, pin.package, pin.version, uid, pid, pin.expected_manifest_root,
      placement,
    )

# Generic per-module install operations (D1) ----------------------------------

proc selfRuntimeId(s: ptr Server): Result[string, (ErrorCode, string)] =
  let selfReq = LogosNSRuntimeControlGetSelfRequest().encode.valueOr:
    return err((ecModule, error))
  let me = rcCall(s, "get_self", selfReq, MaxDeadlineMs)
  if me.code != ecOk:
    return err((me.code, me.message.get("get_self failed")))
  let resp = LogosNSRuntimeControlGetSelfResponse.decode(me.response).valueOr:
    return err((ecModule, "get_self does not decode: " & error))
  ok(resp.consumer.runtime_instance_id)

proc rcGetPermissionSettings(
    s: ptr Server, runtimeId, instance: string
): Result[LogosNSRuntimeControlPermissionSettingsState, (ErrorCode, string)] =
  let req = LogosNSRuntimeControlGetPermissionSettingsRequest(
    target: LogosNSRuntimeModuleInstanceAddress(
      module_instance_id: instance, runtime_instance_id: runtimeId
    )
  ).encode.valueOr:
    return err((ecModule, error))
  let o = rcCall(s, "get_permission_settings", req, MaxDeadlineMs)
  if o.code != ecOk:
    return err((o.code, o.message.get("get_permission_settings failed")))
  let resp = LogosNSRuntimeControlGetPermissionSettingsResponse.decode(o.response).valueOr:
    return err((ecModule, "get_permission_settings does not decode: " & error))
  ok(resp.state)

func rcErrorInfo(e: LogosNSRuntimeControlError): (ErrorCode, string) =
  let label =
    case e.code.kind
    of LogosNSRuntimeControlErrorCodeKind.Configuration_rejected:
      "configuration rejected"
    of LogosNSRuntimeControlErrorCodeKind.Declaration_unavailable:
      "declaration unavailable"
    of LogosNSRuntimeControlErrorCodeKind.Stale_revision:
      "stale revision"
  let msg =
    if e.current_revision.isSome:
      label & " (current revision " & $e.current_revision.get & ")"
    else:
      label
  (ecInvalidParams, msg)

proc rcUpdatePermissionSettings(
    s: ptr Server,
    runtimeId, instance: string,
    expectedRevision: uint64,
    perms: seq[LogosNSRuntimeControlPermissionSetting],
): Result[void, (ErrorCode, string)] =
  let req = LogosNSRuntimeControlUpdatePermissionSettingsRequest(
    target: LogosNSRuntimeModuleInstanceAddress(
      module_instance_id: instance, runtime_instance_id: runtimeId
    ),
    expected_revision: expectedRevision,
    permissions: perms,
  ).encode.valueOr:
    return err((ecModule, error))
  let o = rcCall(s, "update_permission_settings", req, MaxDeadlineMs)
  if o.code != ecOk:
    return err((o.code, o.message.get("update_permission_settings failed")))
  let resp = LogosNSRuntimeControlUpdatePermissionSettingsResponse.decode(o.response).valueOr:
    return err((ecModule, "update_permission_settings does not decode: " & error))
  if resp.kind == LogosNSRuntimeControlUpdatePermissionSettingsResponseKind.Map_error:
    return err(rcErrorInfo(resp.arm_Map_error.error))
  ok()

proc rcGetConfiguration(
    s: ptr Server, runtimeId, instance: string
): Result[LogosNSModuleConfigurationConfigurationState, (ErrorCode, string)] =
  let req = LogosNSRuntimeControlGetConfigurationRequest(
    target: LogosNSRuntimeModuleInstanceAddress(
      module_instance_id: instance, runtime_instance_id: runtimeId
    )
  ).encode.valueOr:
    return err((ecModule, error))
  let o = rcCall(s, "get_configuration", req, MaxDeadlineMs)
  if o.code != ecOk:
    return err((o.code, o.message.get("get_configuration failed")))
  let resp = LogosNSRuntimeControlGetConfigurationResponse.decode(o.response).valueOr:
    return err((ecModule, "get_configuration does not decode: " & error))
  ok(resp.state)

proc rcStageConfiguration(
    s: ptr Server,
    runtimeId, instance: string,
    expectedRevision: uint64,
    schemaCommitment: LogosNSModuleConfigurationSchemaCommitment,
    valueBytes: seq[byte],
): Result[void, (ErrorCode, string)] =
  let req = LogosNSRuntimeControlUpdateConfigurationRequest(
    kind: LogosNSRuntimeControlUpdateConfigurationRequestKind.Stage,
    arm_Stage: LogosNSRuntimeControlUpdateConfigurationRequestARStageMap(
      target: LogosNSRuntimeModuleInstanceAddress(
        module_instance_id: instance, runtime_instance_id: runtimeId
      ),
      expected_state_revision: expectedRevision,
      expected_schema_commitment: schemaCommitment,
      value: valueBytes,
    ),
  ).encode.valueOr:
    return err((ecModule, error))
  let o = rcCall(s, "update_configuration", req, MaxDeadlineMs)
  if o.code != ecOk:
    return err((o.code, o.message.get("update_configuration failed")))
  let resp = LogosNSRuntimeControlUpdateConfigurationResponse.decode(o.response).valueOr:
    return err((ecModule, "update_configuration does not decode: " & error))
  if resp.kind == LogosNSRuntimeControlUpdateConfigurationResponseKind.Map_error:
    return err(rcErrorInfo(resp.arm_Map_error.error))
  ok()

proc rcDiscardConfiguration(
    s: ptr Server,
    runtimeId, instance: string,
    expectedRevision: uint64,
    schemaCommitment: LogosNSModuleConfigurationSchemaCommitment,
): Result[void, (ErrorCode, string)] =
  let req = LogosNSRuntimeControlUpdateConfigurationRequest(
    kind: LogosNSRuntimeControlUpdateConfigurationRequestKind.Discard,
    arm_Discard: LogosNSRuntimeControlUpdateConfigurationRequestARDiscardMap(
      target: LogosNSRuntimeModuleInstanceAddress(
        module_instance_id: instance, runtime_instance_id: runtimeId
      ),
      expected_state_revision: expectedRevision,
      expected_schema_commitment: schemaCommitment,
    ),
  ).encode.valueOr:
    return err((ecModule, error))
  let o = rcCall(s, "update_configuration", req, MaxDeadlineMs)
  if o.code != ecOk:
    return err((o.code, o.message.get("update_configuration discard failed")))
  let resp = LogosNSRuntimeControlUpdateConfigurationResponse.decode(o.response).valueOr:
    return err((ecModule, "update_configuration does not decode: " & error))
  if resp.kind == LogosNSRuntimeControlUpdateConfigurationResponseKind.Map_error:
    return err(rcErrorInfo(resp.arm_Map_error.error))
  ok()

proc mergeConfigField(
    state: LogosNSModuleConfigurationConfigurationState, field, val: string
): Result[seq[byte], string] =
  ## [D1-C5] Merges `(field, val)` into `state.staged.value` (else
  ## `state.current.value`, else `{}`) as deterministic CBOR.
  var base: CborValue
  if state.staged.isSome:
    base = decodeCbor(state.staged.get.value).valueOr:
      return err("staged configuration is not deterministic CBOR: " & error.msg)
  elif state.current.isSome:
    base = decodeCbor(state.current.get.value).valueOr:
      return err("current configuration is not deterministic CBOR: " & error.msg)
  else:
    base = cborMap()
  if base.kind != ckMap:
    return err("instance configuration root value is not a CBOR map")
  var entries: seq[CborEntry]
  var replaced = false
  for (k, v) in base.entries:
    if k.kind == ckText and k.text == field:
      entries.add((k, cbor(val)))
      replaced = true
    else:
      entries.add((k, v))
  if not replaced:
    entries.add((cbor(field), cbor(val)))
  ok(encodeCbor(cborMap(entries)))

proc checkCreateNotInFlight(
    s: ptr Server, module: string
): Result[void, (ErrorCode, string)] =
  ## [D1-C7] Called under `s.pinGate`: refuses while a `create_module` of
  ## `module` is in flight through `logosctl`.
  if s.creatingLost > 0:
    return err(
      (
        ecNotReady,
        "a create_module through logosctl is in flight; retry when it answers",
      )
    )
  for i in 0 ..< s.workers:
    if s.creating[i].data != nil and textOf(s.creating[i]) == module:
      return err(
        (
          ecNotReady,
          "a create_module of " & module & " is in flight; retry when it answers",
        )
      )
  ok()

proc findInstallEntry(
    doc: LcnModuleInstallConfig, module: string
): Opt[LcnModuleInstallEntry] =
  for e in doc.entries:
    if e.module == module:
      return Opt.some(e)
  Opt.none(LcnModuleInstallEntry)

proc upsertInstallEntry(doc: var LcnModuleInstallConfig, entry: LcnModuleInstallEntry) =
  for i in 0 ..< doc.entries.len:
    if doc.entries[i].module == entry.module:
      doc.entries[i] = entry
      return
  doc.entries.add(entry)

proc removeInstallEntry(doc: var LcnModuleInstallConfig, module: string): bool =
  var kept: seq[LcnModuleInstallEntry]
  for e in doc.entries:
    if e.module == module:
      result = true
    else:
      kept.add(e)
  doc.entries = kept

proc configureModuleInstall(
    s: ptr Server, cmd: LcnCtlConfigureInstallCommand, uid: uint32, pid: int32
): Result[LcnCtlConfigureInstallResult, (ErrorCode, string)] =
  ## [D1-4; D1-C4..D1-C7] Ordered mapping-then-permission forward transaction:
  ## upfront fail-closed validation -> Step 1 host_program -> Step 2 resource
  ## folder, host_channels, staged config_field -> Step 3 permissions LAST,
  ## with full rollback on any Step 2 or Step 3 failure.
  let instMgr = currentModuleInstallManager()
  let pinMgr = currentPinManager()
  if instMgr == nil or pinMgr == nil:
    return err((ecNotReady, "module install configuration is not available"))
  if not instMgr.allowRuntimePinsOf:
    return err(
      (
        ecNotAuthorised,
        "runtime package pins are disabled; set package_manager.allow_runtime_pins " &
          "to true offline in daemon-config",
      )
    )
  if cmd.module.isReservedModule or cmd.module.startsWith(SystemPrefix):
    return err(
      (
        ecInvalidParams,
        "module " & cmd.module & " uses a reserved module name or prefix",
      )
    )
  checkModuleName(cmd.module, system = false).isOkOr:
    return err((ecInvalidParams, "invalid module name " & cmd.module & ": " & error))
  if cmd.module in instMgr.configuredModulesOf:
    return err(
      (
        ecInvalidParams,
        "module " & cmd.module & " is configured offline in daemon-config",
      )
    )
  if cmd.host_program.isNone and cmd.resource.isNone and cmd.host_channels.isNone and
      cmd.permissions.isNone:
    return err(
      (
        ecInvalidParams,
        "configure-module-install requires at least one of host_program, resource, " &
          "host_channels, or permissions",
      )
    )
  let needsInstance =
    cmd.permissions.isSome or
    (cmd.resource.isSome and cmd.resource.get.config_field.isSome)
  if needsInstance and cmd.instance.isNone:
    return err(
      (ecInvalidParams, "permissions and resource.config_field require an instance id")
    )
  # [D1-C7] Lock hierarchy: pinGate -> installLock -> PinManager.lock.
  withLock s.pinGate:
    ?checkCreateNotInFlight(s, cmd.module)
    instMgr.lockInstall()
    defer:
      instMgr.unlockInstall()
    # [G1243; D2-R1] If the module is already admitted to a host group with an
    # explicit `program`, refuse a conflicting solo `host_program`; otherwise
    # allow post-admission install updates (permissions, resource_folder,
    # host_channels, or matching host_program) on `unloaded` instances.
    let admittedGroup = currentHostGroupManager().isModuleAdmitted(cmd.module)
    if admittedGroup.isSome and cmd.host_program.isSome:
      let gCfg = currentHostGroupManager().findGroupConfig(admittedGroup.get)
      if gCfg.isSome and gCfg.get.program.isSome and
          cmd.host_program.get != gCfg.get.program.get:
        return err(
          (
            ecInvalidParams,
            "module " & cmd.module & " is admitted to host group " & admittedGroup.get &
              " (program \"" & gCfg.get.program.get &
              "\"), which conflicts with host_program \"" & cmd.host_program.get & "\"",
          )
        )
    let sess = instMgr.sessionOf
    let rt = instMgr.rtOf
    let pinOpt = pinMgr.pinOf(cmd.module).valueOr:
      return err((ecModule, "package pins cannot be read: " & error))
    if pinOpt.isNone:
      return err(
        (ecInvalidParams, "module " & cmd.module & " has no active runtime package pin")
      )
    let pin = pinOpt.get
    let prevDoc = readModuleInstallConfig(sess).valueOr:
      return err((ecModule, "module-install-config cannot be read: " & error))
    let prevEntry = findInstallEntry(prevDoc, cmd.module)
    # [D1-C5] Require target instance (and all instances of module on module-wide
    # mutations) to be in `unloaded` state.
    let instances = instancesOf(s, cmd.module).valueOr:
      return
        err((ecModule, "instances of " & cmd.module & " cannot be listed: " & error))
    let mutatesModuleWide =
      cmd.host_program.isSome or cmd.resource.isSome or cmd.host_channels.isSome
    if cmd.instance.isSome:
      let targetInst = cmd.instance.get
      var found = false
      for (instId, st) in instances:
        if instId == targetInst:
          found = true
          if st != LogosNSRuntimeControlStateKind.Unloaded:
            return err(
              (ecNotReady, "stop " & targetInst & " before configuring module install")
            )
      if not found:
        return err(
          (
            ecInvalidParams,
            "instance " & targetInst & " is not an instance of module " & cmd.module,
          )
        )
    if mutatesModuleWide:
      for (instId, st) in instances:
        if st != LogosNSRuntimeControlStateKind.Unloaded:
          return
            err((ecNotReady, "stop " & instId & " before configuring module install"))
    # Validate host_program
    let offAssignMods = instMgr.offlineAssignModsOf
    let offAssignInsts = instMgr.offlineAssignInstsOf
    if cmd.host_program.isSome:
      let prog = cmd.host_program.get
      if prog notin instMgr.definedProgramsOf:
        return err(
          (
            ecInvalidParams,
            "host_program " & prog & " is not defined in runtime.host_programs",
          )
        )
      if cmd.module in offAssignMods:
        return err(
          (
            ecInvalidParams,
            "module " & cmd.module &
              " already has an offline host_program_assignments entry",
          )
        )
    # Validate host_channels (D1-C6 #1)
    var newChannels: seq[LcnModuleInstallChannel]
    if cmd.host_channels.isSome:
      let specs = cmd.host_channels.get
      if specs.len > 0:
        when not defined(posix):
          return
            err((ecInvalidParams, "host_channels is only supported on POSIX platforms"))
      let profName = instMgr.profileNameOf
      let offChanKeys = instMgr.offlineChanKeysOf
      var seenKeys = initHashSet[string]()
      for sp in specs:
        if not isValidHostChannelName(sp.name):
          return err(
            (
              ecInvalidParams,
              "host channel name must be 1..64 bytes matching [a-z0-9._-]",
            )
          )
        if sp.target_module.isReservedModule or sp.target_module.startsWith(
          SystemPrefix
        ):
          return err(
            (
              ecInvalidParams,
              "host channel targets reserved module " & sp.target_module,
            )
          )
        checkModuleName(sp.target_module, system = false).isOkOr:
          return err((ecInvalidParams, "host channel target_module: " & error))
        if sp.target_instance.isSome and sp.target_instance.get.isReservedInstance:
          return err(
            (
              ecInvalidParams,
              "host channel targets reserved instance " & sp.target_instance.get,
            )
          )
        if sp.target_module == cmd.module and sp.target_instance.isNone:
          return err(
            (
              ecInvalidParams,
              "host channel " & sp.name & " cannot connect a module to itself",
            )
          )
        if sp.require_display.get(false) and profName != ProfileV3:
          return err(
            (
              ecInvalidParams,
              "host channel " & sp.name &
                " sets require_display, which requires permissions.profile " & ProfileV3,
            )
          )
        let tInst = if sp.target_instance.isSome: sp.target_instance.get else: ""
        let key = channelKey(sp.name, cmd.module, "", sp.target_module, tInst)
        if seenKeys.containsOrIncl(key):
          return err(
            (
              ecInvalidParams,
              "duplicate host_channels entry for " & sp.name & " -> " & sp.target_module,
            )
          )
        if key in offChanKeys:
          return err(
            (
              ecInvalidParams,
              "host channel " & sp.name &
                " collides with offline daemon-config host_channels",
            )
          )
        var ch: LcnModuleInstallChannel
        ch.name = sp.name
        ch.target_module = sp.target_module
        if sp.target_instance.isSome:
          ch.target_instance = Opt.some(sp.target_instance.get)
        if sp.require_display.isSome:
          ch.require_display = sp.require_display
        newChannels.add(ch)
      newChannels.sort(cmpInstallChannel)
    # Read verified handoff when instance is provided (for resource & permissions)
    var handoffOpt = Opt.none(InstanceHandoffInfo)
    if cmd.instance.isSome:
      let h = pinMgr.handoffOf(cmd.instance.get).valueOr:
        return err(
          (
            ecInvalidParams,
            "verified handoff of " & cmd.instance.get & " cannot be read: " & error,
          )
        )
      if not h.resolved:
        return err((ecNotReady, cmd.instance.get & "'s handoff is not verified yet"))
      if h.module != cmd.module:
        return err(
          (
            ecInvalidParams,
            "instance " & cmd.instance.get & " belongs to module " & h.module & ", not " &
              cmd.module,
          )
        )
      handoffOpt = Opt.some(h)
    # Validate & derive resource folder (D1-C4)
    var derivedRes = Opt.none(DerivedResource)
    if cmd.resource.isSome:
      if cmd.module in instMgr.offlineResModsOf:
        return err(
          (
            ecInvalidParams,
            "module " & cmd.module & " already has an offline resource_folders entry",
          )
        )
      let rb = cmd.resource.get
      if rb.config_field.isSome:
        validateConfigField(rb.config_field.get).isOkOr:
          return err((ecInvalidParams, error))
      let drv = deriveResourceFolder(
        instMgr, cmd.module, pin.package, pin.version, pin.expected_manifest_root,
        handoffOpt, rb.subdir,
      ).valueOr:
        return err((ecInvalidParams, error))
      derivedRes = Opt.some(drv)
    # Validate permissions upfront (D1-4, D1-C6 #3)
    var sortedPerms: seq[LogosNSRuntimeControlPermissionSetting]
    var runtimeId = ""
    var permRevision = 0'u64
    if cmd.permissions.isSome:
      let targetInst = cmd.instance.get
      let h = handoffOpt.get
      let groupMgr = currentHostGroupManager()
      let effectiveHasHostProg =
        cmd.host_program.isSome or
        (prevEntry.isSome and prevEntry.get.host_program.isSome) or
        (cmd.module in offAssignMods) or (targetInst in offAssignInsts) or
        groupMgr.hasGroupHostProgram(h.module, h.signerPublicKey)
      var seenPerms = initHashSet[string]()
      for p in cmd.permissions.get:
        if seenPerms.containsOrIncl(p.permission):
          return err(
            (ecInvalidParams, "duplicate permission " & p.permission & " in request")
          )
        if p.permission == HostAmbient:
          if h.placement == "sandbox":
            return err(
              (
                ecNotAuthorised,
                "sandbox instance " & targetInst & " may not hold " & HostAmbient,
              )
            )
          if instMgr.requiresHostAssignment() and not effectiveHasHostProg:
            return err(
              (
                ecNotAuthorised,
                cmd.module & " has no host_program assignment while " &
                  "require_host_assignment is enabled, so " & targetInst &
                  " may not hold " & HostAmbient,
              )
            )
          if p.constraints != HostAmbientConstraints:
            return
              err((ecInvalidParams, HostAmbient & " requires empty map constraints"))
        else:
          var requested = false
          for r in h.requestedPermissions:
            if r.permission == p.permission and r.constraints == p.constraints:
              requested = true
              break
          if not requested:
            return err(
              (
                ecNotAuthorised,
                h.package & "@" & h.version & " does not request " & p.permission &
                  " with these constraints, so " & targetInst & " may not hold it",
              )
            )
        sortedPerms.add(
          LogosNSRuntimeControlPermissionSetting(
            permission: p.permission, constraints: p.constraints
          )
        )
      sortedPerms.sort(
        proc(a, b: LogosNSRuntimeControlPermissionSetting): int =
          cmp(a.permission, b.permission)
      )
    # Pre-read Runtime Control state for config_field / permissions before any mutation
    var prevCfgState = Opt.none(LogosNSModuleConfigurationConfigurationState)
    var mergedCfgBytes: seq[byte]
    if needsInstance:
      runtimeId = ?selfRuntimeId(s)
    if cmd.resource.isSome and cmd.resource.get.config_field.isSome:
      let st = ?rcGetConfiguration(s, runtimeId, cmd.instance.get)
      mergedCfgBytes = mergeConfigField(
        st, cmd.resource.get.config_field.get, derivedRes.get.canonicalPath
      ).valueOr:
        return err((ecInvalidParams, error))
      prevCfgState = Opt.some(st)
    if cmd.permissions.isSome:
      let pState = ?rcGetPermissionSettings(s, runtimeId, cmd.instance.get)
      permRevision = pState.revision
    # Build previous values for exact rollback
    var prevHostProg = Opt.none(string)
    var prevResFolder = Opt.none(string)
    var prevResPkg = Opt.none(LcnModuleInstallPackage)
    var prevChannels: seq[LcnModuleInstallChannel]
    if prevEntry.isSome:
      let pe = prevEntry.get
      if pe.host_program.isSome:
        prevHostProg = Opt.some(pe.host_program.get)
      if pe.resource_folder.isSome:
        prevResFolder = Opt.some(pe.resource_folder.get)
      if pe.resource_package.isSome:
        prevResPkg = pe.resource_package
      if pe.host_channels.isSome:
        prevChannels = pe.host_channels.get
    let peer = LcnModuleInstallPeer(uid: uid, pid: pid)
    let ts = nowMs()
    var hostProgApplied = false
    var resFolderApplied = false
    var channelsApplied = false
    var configStaged = false

    proc rollbackAll() =
      if configStaged and prevCfgState.isSome and cmd.instance.isSome:
        let curCfg = rcGetConfiguration(s, runtimeId, cmd.instance.get)
        if curCfg.isOk:
          let prevSt = prevCfgState.get
          if prevSt.staged.isSome:
            discard rcStageConfiguration(
              s, runtimeId, cmd.instance.get, curCfg.get.state_revision,
              curCfg.get.schema_commitment, prevSt.staged.get.value,
            )
          else:
            discard rcDiscardConfiguration(
              s, runtimeId, cmd.instance.get, curCfg.get.state_revision,
              curCfg.get.schema_commitment,
            )
      if channelsApplied:
        var removedNames = initHashSet[string]()
        for ch in newChannels:
          if not removedNames.containsOrIncl(ch.name):
            discard runtimeRemoveHostChannel(rt, ch.name, cmd.module)
        for ch in prevChannels:
          if not removedNames.containsOrIncl(ch.name):
            discard runtimeRemoveHostChannel(rt, ch.name, cmd.module)
        for ch in prevChannels:
          var ti = Opt.none(string)
          if ch.target_instance.isSome:
            ti = Opt.some(ch.target_instance.get)
          discard runtimeSetHostChannel(
            rt, ch.name, cmd.module, ch.target_module, ti, ch.require_display.get(false)
          )
      if resFolderApplied:
        discard runtimeSetResourceFolder(rt, cmd.module, prevResFolder)
      if hostProgApplied:
        discard runtimeSetHostProgram(rt, cmd.module, prevHostProg)
      discard writeModuleInstallConfig(sess, prevDoc)
      instMgr.refreshAssignedSnapshot(prevDoc)

    # Step 1: Host program assignment FIRST (durable + Runtime)
    var curDoc = prevDoc
    var curEntry: LcnModuleInstallEntry
    curEntry.module = cmd.module
    if prevHostProg.isSome:
      curEntry.host_program = Opt.some(prevHostProg.get)
    if prevResFolder.isSome:
      curEntry.resource_folder = Opt.some(prevResFolder.get)
    if prevResPkg.isSome:
      curEntry.resource_package = prevResPkg
    if prevChannels.len > 0:
      curEntry.host_channels = Opt.some(prevChannels)
    curEntry.requested_by = peer
    curEntry.updated_at_ms = ts

    if cmd.host_program.isSome:
      curEntry.host_program = Opt.some(cmd.host_program.get)
      upsertInstallEntry(curDoc, curEntry)
      inc curDoc.revision
      writeModuleInstallConfig(sess, curDoc).isOkOr:
        return err((ecModule, "failed to persist host_program: " & error))
      let hpRes = runtimeSetHostProgram(rt, cmd.module, Opt.some(cmd.host_program.get))
      if hpRes.isErr:
        discard writeModuleInstallConfig(sess, prevDoc)
        instMgr.refreshAssignedSnapshot(prevDoc)
        return err((hpRes.error.code, hpRes.error.message))
      hostProgApplied = true
      instMgr.refreshAssignedSnapshot(curDoc)

    # Step 2: Resource folder, host channels, and staged config_field
    if cmd.resource.isSome or cmd.host_channels.isSome:
      if derivedRes.isSome:
        curEntry.resource_folder = Opt.some(derivedRes.get.canonicalPath)
        curEntry.resource_package = Opt.some(derivedRes.get.package)
      if cmd.host_channels.isSome:
        if newChannels.len > 0:
          curEntry.host_channels = Opt.some(newChannels)
        else:
          curEntry.host_channels = Opt.none(seq[LcnModuleInstallChannel])
      curEntry.updated_at_ms = nowMs()
      upsertInstallEntry(curDoc, curEntry)
      inc curDoc.revision
      writeModuleInstallConfig(sess, curDoc).isOkOr:
        rollbackAll()
        return err((ecModule, "failed to persist module install config: " & error))
      if derivedRes.isSome:
        let rfRes = runtimeSetResourceFolder(
          rt, cmd.module, Opt.some(derivedRes.get.canonicalPath)
        )
        if rfRes.isErr:
          rollbackAll()
          return err((rfRes.error.code, rfRes.error.message))
        resFolderApplied = true
      if cmd.host_channels.isSome:
        var oldNames = initHashSet[string]()
        for ch in prevChannels:
          if not oldNames.containsOrIncl(ch.name):
            discard runtimeRemoveHostChannel(rt, ch.name, cmd.module)
        channelsApplied = true
        for ch in newChannels:
          var ti = Opt.none(string)
          if ch.target_instance.isSome:
            ti = Opt.some(ch.target_instance.get)
          let hcRes = runtimeSetHostChannel(
            rt, ch.name, cmd.module, ch.target_module, ti, ch.require_display.get(false)
          )
          if hcRes.isErr:
            rollbackAll()
            return err((hcRes.error.code, hcRes.error.message))
      if cmd.resource.isSome and cmd.resource.get.config_field.isSome:
        let prevSt = prevCfgState.get
        let stageRes = rcStageConfiguration(
          s, runtimeId, cmd.instance.get, prevSt.state_revision,
          prevSt.schema_commitment, mergedCfgBytes,
        )
        if stageRes.isErr:
          rollbackAll()
          return err(stageRes.error)
        configStaged = true

    # Step 3: Permission settings LAST
    if cmd.permissions.isSome:
      let permRes = rcUpdatePermissionSettings(
        s, runtimeId, cmd.instance.get, permRevision, sortedPerms
      )
      if permRes.isErr:
        rollbackAll()
        return err(permRes.error)

    var res: LcnCtlConfigureInstallResult
    res.module = cmd.module
    if curEntry.host_program.isSome:
      res.host_program = Opt.some(curEntry.host_program.get)
    if curEntry.resource_folder.isSome:
      res.resource_folder = Opt.some(curEntry.resource_folder.get)
    res.channels_set = uint32(curEntry.host_channels.get(@[]).len)
    res.permissions_applied = cmd.permissions.isSome
    logInfo(
      "module install: configured " & cmd.module & " (rev " & $curDoc.revision &
        ", channels " & $res.channels_set & ", perms=" & $res.permissions_applied &
        ") from uid " & $uid & " pid " & $pid
    )
    return ok(res)

proc clearModuleInstall(
    s: ptr Server, cmd: LcnCtlClearInstallCommand, uid: uint32, pid: int32
): Result[LcnCtlClearInstallResult, (ErrorCode, string)] =
  ## [D1-4; D1-C5..D1-C7] Strict reverse transaction:
  ## Step 1 permissions revoked FIRST -> Step 2 channels & resource folder
  ## -> Step 3 host_program removed LAST.
  let instMgr = currentModuleInstallManager()
  if instMgr == nil:
    return err((ecNotReady, "module install configuration is not available"))
  if cmd.module.isReservedModule or cmd.module.startsWith(SystemPrefix):
    return err(
      (
        ecInvalidParams,
        "module " & cmd.module & " uses a reserved module name or prefix",
      )
    )
  checkModuleName(cmd.module, system = false).isOkOr:
    return err((ecInvalidParams, "invalid module name " & cmd.module & ": " & error))
  withLock s.pinGate:
    ?checkCreateNotInFlight(s, cmd.module)
    instMgr.lockInstall()
    defer:
      instMgr.unlockInstall()
    # [G1243; D2-C5] LIFO guard: refuse clearing module install while admitted to a host group.
    let admittedGroup = currentHostGroupManager().isModuleAdmitted(cmd.module)
    if admittedGroup.isSome:
      return err(
        (
          ecNotReady,
          "remove " & cmd.module & " from host group " & admittedGroup.get &
            " before clearing module install",
        )
      )
    let sess = instMgr.sessionOf
    let rt = instMgr.rtOf
    var doc = readModuleInstallConfig(sess).valueOr:
      return err((ecModule, "module-install-config cannot be read: " & error))
    let prevEntry = findInstallEntry(doc, cmd.module)
    let instances = instancesOf(s, cmd.module).valueOr:
      return
        err((ecModule, "instances of " & cmd.module & " cannot be listed: " & error))
    # [D1-C6 #2] Multi-instance safety: refuse clearing module-wide install when
    # --instance is given and any other non-retired instance of `module` exists.
    if cmd.instance.isSome:
      let targetInst = cmd.instance.get
      for (instId, _) in instances:
        if instId != targetInst:
          return err(
            (
              ecNotReady,
              "cannot clear module-wide install config for " & cmd.module &
                " while another instance (" & instId &
                ") exists; omit --instance to revoke all or retire other instances first",
            )
          )
    # [D1-C5] Require all instances of `module` to be `unloaded`.
    for (instId, st) in instances:
      if st != LogosNSRuntimeControlStateKind.Unloaded:
        return err((ecNotReady, "stop " & instId & " before clearing module install"))
    # Step 1: Revoke permissions FIRST on every live instance of `module`.
    var revoked = 0'u32
    if instances.len > 0:
      let runtimeId = ?selfRuntimeId(s)
      for (instId, _) in instances:
        if cmd.instance.isSome and instId != cmd.instance.get:
          continue
        let pState = ?rcGetPermissionSettings(s, runtimeId, instId)
        if pState.permissions.len > 0:
          ?rcUpdatePermissionSettings(s, runtimeId, instId, pState.revision, @[])
          inc revoked
    # Step 2: Host channels & resource folder
    var cleared = false
    if prevEntry.isSome:
      let pe = prevEntry.get
      var seenNames = initHashSet[string]()
      for ch in pe.host_channels.get(@[]):
        if not seenNames.containsOrIncl(ch.name):
          discard runtimeRemoveHostChannel(rt, ch.name, cmd.module)
      if pe.resource_folder.isSome:
        discard runtimeSetResourceFolder(rt, cmd.module, Opt.none(string))
      # Step 3: Host program assignment LAST
      cleared = removeInstallEntry(doc, cmd.module)
      inc doc.revision
      writeModuleInstallConfig(sess, doc).isOkOr:
        return
          err((ecModule, "failed to persist cleared module install config: " & error))
      if pe.host_program.isSome:
        let hpRes = runtimeSetHostProgram(rt, cmd.module, Opt.none(string))
        if hpRes.isErr:
          return err((hpRes.error.code, hpRes.error.message))
      instMgr.refreshAssignedSnapshot(doc)
    logInfo(
      "module install: cleared " & cmd.module & " (cleared=" & $cleared & ", revoked=" &
        $revoked & ") from uid " & $uid & " pid " & $pid
    )
    return ok(
      LcnCtlClearInstallResult(
        module: cmd.module, cleared: cleared, permissions_revoked: revoked
      )
    )

proc moduleInstallConfigOf(
    cmd: LcnCtlInstallConfigCommand
): Result[LcnCtlInstallConfigResult, (ErrorCode, string)] =
  let instMgr = currentModuleInstallManager()
  if instMgr == nil:
    return err((ecNotReady, "module install configuration is not available"))
  instMgr.lockInstall()
  defer:
    instMgr.unlockInstall()
  let doc = readModuleInstallConfig(instMgr.sessionOf).valueOr:
    return err((ecModule, "module-install-config cannot be read: " & error))
  var res = LcnCtlInstallConfigResult(revision: doc.revision)
  for e in doc.entries:
    if cmd.module.isSome and e.module != cmd.module.get:
      continue
    var outEntry: LcnCtlInstallConfigEntry
    outEntry.module = e.module
    if e.host_program.isSome:
      outEntry.host_program = Opt.some(e.host_program.get)
    if e.resource_folder.isSome:
      outEntry.resource_folder = Opt.some(e.resource_folder.get)
    for ch in e.host_channels.get(@[]):
      var spec: LcnCtlHostChannelSpec
      spec.name = ch.name
      spec.target_module = ch.target_module
      if ch.target_instance.isSome:
        spec.target_instance = Opt.some(ch.target_instance.get)
      if ch.require_display.isSome:
        spec.require_display = ch.require_display
      outEntry.host_channels.add(spec)
    res.entries.add(outEntry)
  ok(res)

# Generic host-group commands (Phase 4 Step D2; G1243, G1244, G1246; D2-C3, D2-C5, D2-C6)

when defined(lcnTestHooks):
  var failNextGroupUpdate: Atomic[bool]

  proc failNextGroupUpdateForTests*(enable = true) =
    ## Test hook for GRP-04 / NC-D2-4: makes the next `runtimeUpdateHostGroup`
    ## call inside `admitGroupMember` fail so atomic disk+snapshot rollback is tested.
    failNextGroupUpdate.store(enable)

proc allInstanceModules(s: ptr Server): Result[seq[(string, string)], string] =
  ## Every `(instance, module)` known to the Runtime via `list_modules`.
  var cursor = Opt.none(LogosNSRuntimeControlCursor)
  var found: seq[(string, string)]
  while true:
    var req: LogosNSRuntimeControlListModulesRequest
    if cursor.isSome:
      req.cursor = cursor
    let params = req.encode.valueOr:
      return err(error)
    let o = rcCall(s, "list_modules", params, MaxDeadlineMs, cancelAtClose = false)
    if o.code != ecOk:
      return err("list_modules: " & o.message.get($o.code))
    let r = LogosNSRuntimeControlListModulesResponse.decode(o.response).valueOr:
      return err("list_modules does not decode: " & error)
    for m in r.modules:
      if m.instance.isSome:
        found.add((m.instance.get, m.module))
    if r.next_cursor.isNone:
      return ok(found)
    cursor = r.next_cursor

proc admitGroupMember(
    s: ptr Server, cmd: LcnCtlAdmitGroupMemberCommand, uid: uint32, pid: int32
): Result[LcnCtlAdmitGroupMemberResult, (ErrorCode, string)] =
  ## [G1243; D2-C5, D2-C6] Cryptographically verified runtime host-group
  ## admission with strict lock hierarchy (`pinGate -> installLock -> groupLock
  ## -> PinManager.lock`), live-instance refusal, D1 host_program consistency,
  ## and atomic rollback on Runtime refusal. Zero trusted-native list access.
  when not (defined(posix) or defined(windows)):
    return err(
      (ecInvalidParams, "host_groups is only supported on POSIX and Windows platforms")
    )
  let groupMgr = currentHostGroupManager()
  let instMgr = currentModuleInstallManager()
  let pinMgr = currentPinManager()
  if groupMgr == nil or instMgr == nil or pinMgr == nil:
    return err((ecNotReady, "host group management is not available"))
  if not groupMgr.allowRuntimePinsOf:
    return err(
      (
        ecNotAuthorised,
        "runtime package pins are disabled; set package_manager.allow_runtime_pins " &
          "to true offline in daemon-config",
      )
    )
  let cfgOpt = groupMgr.findGroupConfig(cmd.group)
  if cfgOpt.isNone:
    return err((ecInvalidParams, "unknown host group: " & cmd.group))
  let cfg = cfgOpt.get
  if not cfg.allowRuntimeAdmission:
    return err(
      (
        ecNotAuthorised,
        "host group " & cmd.group &
          " does not enable allow_runtime_admission in daemon-config",
      )
    )
  if cmd.module.isReservedModule or cmd.module.startsWith(SystemPrefix):
    return err(
      (
        ecInvalidParams,
        "module " & cmd.module &
          " uses a reserved module name or prefix and cannot join a host group (BCP-A001)",
      )
    )
  checkModuleName(cmd.module, system = false).isOkOr:
    return err((ecInvalidParams, "invalid module name " & cmd.module & ": " & error))
  # [D2-C6; BCP-A001] Approval presentation module cannot join a host group.
  let intentsMod = groupMgr.intentsModuleOf
  if intentsMod.len > 0 and cmd.module == intentsMod:
    return err(
      (
        ecInvalidParams,
        "approval presentation module " & cmd.module &
          " cannot be admitted to a host group (BCP-A001)",
      )
    )
  if cmd.module in groupMgr.configuredModulesOf:
    return err(
      (
        ecInvalidParams,
        "module " & cmd.module &
          " is configured offline in daemon-config; admit it offline in host_groups",
      )
    )
  if cmd.signer.len != PackageSignerKeyLen:
    return err(
      (
        ecInvalidParams,
        "signer must be a " & $PackageSignerKeyLen & "-byte SLH-DSA-SHA2-192s public key",
      )
    )
  # [D2-C5 #3] Strict lock hierarchy: pinGate -> installLock -> groupLock -> PinManager.lock.
  withLock s.pinGate:
    ?checkCreateNotInFlight(s, cmd.module)
    instMgr.lockInstall()
    defer:
      instMgr.unlockInstall()
    groupMgr.lockGroup()
    defer:
      groupMgr.unlockGroup()
    if groupMgr.isStoppingUnlocked(cmd.group):
      return err((ecNotReady, "stop-group is currently in flight for " & cmd.group))
    let sess = groupMgr.sessionOf
    let rt = groupMgr.rtOf
    # 1. Active runtime package pin in `process` placement (refuse `sandbox`).
    let pinOpt = pinMgr.pinOf(cmd.module).valueOr:
      return err((ecModule, "package pins cannot be read: " & error))
    if pinOpt.isNone:
      return err(
        (ecInvalidParams, "module " & cmd.module & " has no active runtime package pin")
      )
    let pin = pinOpt.get
    if pinPlacementText(pin.placement) != "process":
      return err(
        (
          ecInvalidParams,
          "module " & cmd.module & " is pinned with placement \"" &
            pinPlacementText(pin.placement) &
            "\"; host groups require placement \"process\"",
        )
      )
    # 2. [D2-C5 #4] Refuse admission while any instance of `cmd.module` is live/transitioning.
    let instances = instancesOf(s, cmd.module).valueOr:
      return
        err((ecModule, "instances of " & cmd.module & " cannot be listed: " & error))
    for (instId, st) in instances:
      if st in {
        LogosNSRuntimeControlStateKind.Loaded, LogosNSRuntimeControlStateKind.Ready,
        LogosNSRuntimeControlStateKind.Stopping,
      }:
        return err(
          (
            ecNotReady,
            "stop " & instId & " before admitting " & cmd.module & " to host group " &
              cmd.group,
          )
        )
    # 3. D1 host-program consistency check.
    let instDoc = readModuleInstallConfig(sess).valueOr:
      return err((ecModule, "module-install-config cannot be read: " & error))
    let instEntry = findInstallEntry(instDoc, cmd.module)
    var effHostProg = Opt.none(string)
    if instEntry.isSome and instEntry.get.host_program.isSome:
      effHostProg = Opt.some(instEntry.get.host_program.get)
    else:
      let offProg = instMgr.offlineAssignProgramOf(cmd.module)
      if offProg.isSome:
        effHostProg = Opt.some(offProg.get)
    if cfg.program.isSome:
      if effHostProg.isSome and effHostProg.get != cfg.program.get:
        return err(
          (
            ecInvalidParams,
            "module " & cmd.module & " has conflicting host_program \"" & effHostProg.get &
              "\" (host group " & cmd.group & " uses \"" & cfg.program.get & "\")",
          )
        )
    elif instMgr.requiresHostAssignment() and effHostProg.isNone:
      return err(
        (
          ecNotAuthorised,
          "module " & cmd.module &
            " has no host_program assignment while require_host_assignment is enabled",
        )
      )
    # 4. Cryptographic 48-byte signer & manifest-root binding (G1050).
    var handoffOpt = Opt.none(InstanceHandoffInfo)
    if cmd.instance.isSome:
      let targetInst = cmd.instance.get
      let h = pinMgr.handoffOf(targetInst).valueOr:
        return err(
          (
            ecInvalidParams,
            "verified handoff of " & targetInst & " cannot be read: " & error,
          )
        )
      if not h.resolved:
        return err((ecNotReady, targetInst & "'s handoff is not verified yet"))
      if h.module != cmd.module:
        return err(
          (
            ecInvalidParams,
            "instance " & targetInst & " belongs to module " & h.module & ", not " &
              cmd.module,
          )
        )
      handoffOpt = Opt.some(h)
    var expectedRoot = Opt.none(seq[byte])
    if pin.expected_manifest_root.isSome and cmd.expected_manifest_root.isSome:
      if pin.expected_manifest_root.get != cmd.expected_manifest_root.get:
        return err(
          (
            ecInvalidParams,
            "expected_manifest_root differs from the active package pin's approved commitment",
          )
        )
      expectedRoot = Opt.some(cmd.expected_manifest_root.get)
    elif cmd.expected_manifest_root.isSome:
      expectedRoot = Opt.some(cmd.expected_manifest_root.get)
    elif pin.expected_manifest_root.isSome:
      expectedRoot = Opt.some(pin.expected_manifest_root.get)
    verifyPackageSignerForAdmission(
      groupMgr, cmd.module, pin.package, pin.version, cmd.signer, expectedRoot,
      handoffOpt,
    ).isOkOr:
      return err((ecNotAuthorised, error))
    # 5. Cross-group collision & idempotency check.
    let prevDoc = readHostGroupsStore(sess).valueOr:
      return err((ecModule, "host-groups store cannot be read: " & error))
    for og in groupMgr.groupConfigs:
      for m in og.members:
        if m.module == cmd.module and m.signer.isSome and m.signer.get == cmd.signer:
          if og.name == cmd.group:
            let stNow = runtimeHostGroupStatus(rt, cmd.group)
            let defRev = if stNow.isOk: stNow.get.definitionRevision else: 0'u64
            let restartReq = stNow.isOk and stNow.get.hostAlive
            return ok(
              LcnCtlAdmitGroupMemberResult(
                group: cmd.group,
                module: cmd.module,
                signer: cmd.signer,
                already_admitted: true,
                store_revision: prevDoc.revision,
                runtime_group_revision: defRev,
                restart_required: restartReq,
              )
            )
          return err(
            (
              ecInvalidParams,
              "module " & cmd.module &
                " with this signer is already admitted offline by host group " & og.name,
            )
          )
    for a in prevDoc.admissions:
      if a.module == cmd.module and a.signer == cmd.signer:
        if a.group == cmd.group:
          let stNow = runtimeHostGroupStatus(rt, cmd.group)
          let defRev = if stNow.isOk: stNow.get.definitionRevision else: 0'u64
          let restartReq = stNow.isOk and stNow.get.hostAlive
          return ok(
            LcnCtlAdmitGroupMemberResult(
              group: cmd.group,
              module: cmd.module,
              signer: cmd.signer,
              already_admitted: true,
              store_revision: prevDoc.revision,
              runtime_group_revision: defRev,
              restart_required: restartReq,
            )
          )
        return err(
          (
            ecInvalidParams,
            "module " & cmd.module &
              " with this signer is already admitted by host group " & a.group,
          )
        )
    # 6. Persist atomically (0600 + fsync), push to Runtime, and roll back on error.
    var curDoc = prevDoc
    var adm: LcnHostGroupAdmission
    adm.group = cmd.group
    adm.module = cmd.module
    adm.signer = cmd.signer
    adm.package =
      Opt.some(LcnHostGroupPackage(package: pin.package, version: pin.version))
    adm.requested_by = LcnHostGroupPeer(uid: uid, pid: pid)
    adm.admitted_at_ms = nowMsHostGroups()
    curDoc.admissions.add(adm)
    inc curDoc.revision
    writeHostGroupsStore(sess, curDoc).isOkOr:
      return err((ecModule, "failed to persist host-groups store: " & error))
    let mergedDef = buildMergedHostGroupDef(cfg, curDoc)
    let updRes =
      when defined(lcnTestHooks):
        if failNextGroupUpdate.exchange(false):
          Result[uint64, EngineError].err(
            EngineError(
              code: ecModule,
              message: "injected runtimeUpdateHostGroup failure (test hook)",
            )
          )
        else:
          runtimeUpdateHostGroup(rt, mergedDef)
      else:
        runtimeUpdateHostGroup(rt, mergedDef)
    if updRes.isErr:
      discard writeHostGroupsStore(sess, prevDoc)
      groupMgr.refreshSnapshot(prevDoc)
      return err((updRes.error.code, updRes.error.message))
    groupMgr.refreshSnapshot(curDoc)
    let stNow = runtimeHostGroupStatus(rt, cmd.group)
    let restartReq = stNow.isOk and stNow.get.hostAlive
    logInfo(
      "host-group: admitted " & cmd.module & " to " & cmd.group & " (store rev " &
        $curDoc.revision & ", runtime rev " & $updRes.get & ", restart_required=" &
        $restartReq & ") from uid " & $uid & " pid " & $pid
    )
    return ok(
      LcnCtlAdmitGroupMemberResult(
        group: cmd.group,
        module: cmd.module,
        signer: cmd.signer,
        already_admitted: false,
        store_revision: curDoc.revision,
        runtime_group_revision: updRes.get,
        restart_required: restartReq,
      )
    )

proc removeGroupMember(
    s: ptr Server, cmd: LcnCtlRemoveGroupMemberCommand, uid: uint32, pid: int32
): Result[LcnCtlRemoveGroupMemberResult, (ErrorCode, string)] =
  ## [G1243; D2-C5 #3 & #4] Removes runtime admission(s) from
  ## `state/host-groups.cbor` and calls `runtimeUpdateHostGroup` (exercising
  ## Rule 8 `authority-revoked` enforcement stop on live removed members).
  ## When `stop_removed: true`, also sends `stop_module` to clear retained intent.
  when not (defined(posix) or defined(windows)):
    return err(
      (ecInvalidParams, "host_groups is only supported on POSIX and Windows platforms")
    )
  let groupMgr = currentHostGroupManager()
  let instMgr = currentModuleInstallManager()
  if groupMgr == nil or instMgr == nil:
    return err((ecNotReady, "host group management is not available"))
  let cfgOpt = groupMgr.findGroupConfig(cmd.group)
  if cfgOpt.isNone:
    return err((ecInvalidParams, "unknown host group: " & cmd.group))
  let cfg = cfgOpt.get
  if cmd.signer.isSome and cmd.signer.get.len != PackageSignerKeyLen:
    return err((ecInvalidParams, "signer must be " & $PackageSignerKeyLen & " bytes"))
  var toStopInstances: seq[string]
  var storeRev = 0'u64
  var rtRev = 0'u64
  var removed = false
  # [D2-C5 #3] Lock hierarchy: pinGate -> installLock -> groupLock.
  withLock s.pinGate:
    instMgr.lockInstall()
    defer:
      instMgr.unlockInstall()
    groupMgr.lockGroup()
    defer:
      groupMgr.unlockGroup()
    if groupMgr.isStoppingUnlocked(cmd.group):
      return err((ecNotReady, "stop-group is currently in flight for " & cmd.group))
    let sess = groupMgr.sessionOf
    let rt = groupMgr.rtOf
    let prevDoc = readHostGroupsStore(sess).valueOr:
      return err((ecModule, "host-groups store cannot be read: " & error))
    var curDoc = prevDoc
    var keptAdm: seq[LcnHostGroupAdmission]
    for a in prevDoc.admissions:
      let matchSigner = cmd.signer.isNone or a.signer == cmd.signer.get
      if a.group == cmd.group and a.module == cmd.module and matchSigner:
        removed = true
      else:
        keptAdm.add(a)
    if not removed:
      for m in cfg.members:
        if m.module == cmd.module:
          return err(
            (
              ecInvalidParams,
              "module " & cmd.module & " is an offline member of host group " & cmd.group &
                "; edit daemon-config offline to remove it",
            )
          )
      let stNow = runtimeHostGroupStatus(rt, cmd.group)
      let defRev = if stNow.isOk: stNow.get.definitionRevision else: 0'u64
      return ok(
        LcnCtlRemoveGroupMemberResult(
          group: cmd.group,
          module: cmd.module,
          removed: false,
          store_revision: prevDoc.revision,
          runtime_group_revision: defRev,
          stopped_instances: @[],
        )
      )
    # Record currently managed instances of `cmd.module` in `cmd.group` before update
    if cmd.stop_removed.get(false):
      let stBefore = runtimeHostGroupStatus(rt, cmd.group)
      let instsRes = instancesOf(s, cmd.module)
      if stBefore.isOk and instsRes.isOk:
        var managed = initHashSet[string]()
        for id in stBefore.get.managedInstances:
          managed.incl(id)
        for (instId, _) in instsRes.get:
          if instId in managed:
            toStopInstances.add(instId)
    curDoc.admissions = keptAdm
    if curDoc.quarantined.isSome:
      var keptQ: seq[LcnHostGroupQuarantine]
      for q in curDoc.quarantined.get:
        if not (q.group == cmd.group and q.module == cmd.module):
          keptQ.add(q)
      if keptQ.len > 0:
        curDoc.quarantined = Opt.some(keptQ)
      else:
        curDoc.quarantined = Opt.none(seq[LcnHostGroupQuarantine])
    inc curDoc.revision
    writeHostGroupsStore(sess, curDoc).isOkOr:
      return err((ecModule, "failed to persist host-groups store: " & error))
    let updRes = runtimeUpdateHostGroup(rt, buildMergedHostGroupDef(cfg, curDoc))
    if updRes.isErr:
      discard writeHostGroupsStore(sess, prevDoc)
      groupMgr.refreshSnapshot(prevDoc)
      return err((updRes.error.code, updRes.error.message))
    groupMgr.refreshSnapshot(curDoc)
    storeRev = curDoc.revision
    rtRev = updRes.get
  # Optional stop_removed executed OUTSIDE locks with cancelAtClose = false.
  var stoppedIds: seq[string]
  if cmd.stop_removed.get(false) and toStopInstances.len > 0:
    toStopInstances.sort()
    for instId in toStopInstances:
      var req: LogosNSRuntimeControlStopModuleRequest
      req.module = cmd.module
      req.instance = Opt.some(instId)
      let params = req.encode
      if params.isOk:
        let o =
          rcCall(s, "stop_module", params.get, MaxDeadlineMs, cancelAtClose = false)
        if stopAccepted(o):
          stoppedIds.add(instId)
  logInfo(
    "host-group: removed " & cmd.module & " from " & cmd.group & " (store rev " &
      $storeRev & ", runtime rev " & $rtRev & ", stopped=" & $stoppedIds.len &
      ") from uid " & $uid & " pid " & $pid
  )
  ok(
    LcnCtlRemoveGroupMemberResult(
      group: cmd.group,
      module: cmd.module,
      removed: true,
      store_revision: storeRev,
      runtime_group_revision: rtRev,
      stopped_instances: stoppedIds,
    )
  )

proc stopGroup(
    s: ptr Server, cmd: LcnCtlStopGroupCommand, uid: uint32, pid: int32
): Result[LcnCtlStopGroupResult, (ErrorCode, string)] =
  ## [G1244; D2-C3] Generic host-group teardown:
  ## 1. Quiesces GroupRecoveryCoordinator (`RUN-0687`) and serializes per group.
  ## 2. Disconnect-resilient: ALL `rcCall`s pass `cancelAtClose = false` (`D2-C3`).
  ## 3. Graceful Pass 1: non-bootstrap members sorted ascending first (`prepareForStop`
  ##    + `undoPreparation` if `report.undoable and not stopAccepted(o)` without
  ##    `--force` per `D2-C3`).
  ## 4. Graceful Pass 2: `bootstrap_member` last, awaiting `hostAlive == false`.
  ## 5. Escalation / `--force`: ensures `stop_module` issued on all remaining
  ##    members, invokes `runtimeForceStopHostGroup` (`D2-C2`), and awaits
  ##    confirmed OS process-group exit (`hostAlive == false`).
  ## 6. [G1474] With `start_again`: starts `bootstrap_member`, as `module start` does,
  ##    once the host has ended and it is no member of the group any more. A group in which there
  ##    is nothing to start is refused before anything is stopped, and so is a caller that
  ##    may not ask for the start, where the member is loaded or ready. Any other refusal
  ##    shows at the start alone. These two calls, unlike those of `D2-C3`, end when logosd
  ##    closes: an end of logosd that is asked for meanwhile wins.
  ##    Recovery and other stops of the group wait until the Runtime has answered the
  ##    start, which it does once the member is ready or has failed, or until
  ##    `MaxDeadlineMs` have passed. So the old host's end counts nothing, and with a member
  ##    that failed the recovery goes on as with any other start of it.
  when not (defined(posix) or defined(windows)):
    return err(
      (ecInvalidParams, "host_groups is only supported on POSIX and Windows platforms")
    )
  let groupMgr = currentHostGroupManager()
  if groupMgr == nil:
    return err((ecNotReady, "host group management is not available"))
  let cfgOpt = groupMgr.findGroupConfig(cmd.group)
  if cfgOpt.isNone:
    return err((ecInvalidParams, "unknown host group: " & cmd.group))
  let cfg = cfgOpt.get
  let defaultMs = groupMgr.defaultStopDeadlineMsOf()
  var deadlineMs = defaultMs
  if cmd.deadline_ms.isSome:
    let d = cmd.deadline_ms.get
    if d < 100'u32 or d > 600_000'u32:
      return err((ecInvalidParams, "stop-group deadline_ms must be 100 to 600000"))
    deadlineMs = d
  let forceRequested = cmd.force.get(false)
  if not groupMgr.tryBeginStop(cmd.group):
    return err((ecNotReady, "stop-group already in flight for " & cmd.group))
  defer:
    groupMgr.endStop(cmd.group)
  let recCoord = currentGroupRecoveryCoordinator()
  quiesceGroup(recCoord, cmd.group)
  defer:
    resumeGroup(recCoord, cmd.group)

  let rt = groupMgr.rtOf
  let stInit = runtimeHostGroupStatus(rt, cmd.group).valueOr:
    return err((error.code, error.message))
  let allPairs = allInstanceModules(s).valueOr:
    return err((ecModule, error))
  var modByInst = initTable[string, string]()
  for (inst, md) in allPairs:
    modByInst[inst] = md
  let startAgain = cmd.start_again.get(false)
  if startAgain:
    if cfg.bootstrapMember.isNone:
      return err(
        (
          ecInvalidParams,
          "nothing was stopped: host group " & cmd.group & " has no bootstrap_member, " &
            "so nothing of it can be started again",
        )
      )
    if cfg.bootstrapMember.get notin modByInst:
      return err(
        (
          ecInvalidParams,
          "nothing was stopped: the bootstrap_member " & cfg.bootstrapMember.get &
            " of host group " & cmd.group &
            " is no instance, so it cannot be started again",
        )
      )

    for m in stInit.members:
      if m.instance != cfg.bootstrapMember.get or m.state notin {msLoaded, msReady}:
        continue
      # The Runtime starts nothing where the member runs, but it asks the authority
      # whether it may be asked to.
      let req = LogosNSRuntimeControlStartModuleRequest(
        module: m.module, instance: Opt.some(m.instance)
      ).encode.valueOr:
        return err((ecModule, error))
      let o = rcCall(s, "start_module", req, MaxDeadlineMs)
      if o.code != ecOk:
        return err(
          (
            o.code,
            "nothing was stopped: start_module of " & m.instance & ": " &
              o.message.get($o.code),
          )
        )

  var nonBootstrap: seq[(string, string)]
  var bootstrapTarget = Opt.none((string, string))
  var seenTargets = initHashSet[string]()
  for m in stInit.members:
    if seenTargets.containsOrIncl(m.instance):
      continue
    if cfg.bootstrapMember.isSome and m.instance == cfg.bootstrapMember.get:
      bootstrapTarget = Opt.some((m.instance, m.module))
    else:
      nonBootstrap.add((m.instance, m.module))
  # Include any managed instance that still holds `requested` intent (e.g. `msError`)
  for instId in stInit.managedInstances:
    if instId in seenTargets or instId notin modByInst:
      continue
    let md = modByInst.getOrDefault(instId)
    var gReq: LogosNSRuntimeControlGetReadinessRequest
    gReq.module = md
    gReq.instance = Opt.some(instId)
    let gParams = gReq.encode
    if gParams.isOk:
      let go =
        rcCall(s, "get_readiness", gParams.get, MaxDeadlineMs, cancelAtClose = false)
      if go.code == ecOk:
        let gr = LogosNSRuntimeControlGetReadinessResponse.decode(go.response)
        if gr.isOk and (
          gr.get.state.kind != LogosNSRuntimeControlStateKind.Unloaded or (
            gr.get.execution.isSome and
            gr.get.execution.get.intent.kind ==
            LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested
          )
        ):
          seenTargets.incl(instId)
          if cfg.bootstrapMember.isSome and instId == cfg.bootstrapMember.get:
            bootstrapTarget = Opt.some((instId, md))
          else:
            nonBootstrap.add((instId, md))
  nonBootstrap.sort(
    proc(a, b: (string, string)): int =
      cmp(a[0], b[0])
  )

  let overallDeadline = getMonoTime() + initDuration(milliseconds = int64(deadlineMs))
  let prep = preparing()
  var stoppedList: seq[string]
  var forced = false

  proc remainingMs(): int =
    max(1, int(inMilliseconds(overallDeadline - getMonoTime())))

  proc stopOne(
      module, instance: string, allowForce: bool
  ): Result[bool, (ErrorCode, string)] =
    var report = PreparationReport()
    if prep.isSome:
      report = prepareForStop(prep.get.runtimeId, module, instance, prep.get.entries)
      logInfo(
        "logosctl: stop-group " & cmd.group & " member " & instance & ": preparation: " &
          report.summary
      )
    var sReq: LogosNSRuntimeControlStopModuleRequest
    sReq.module = module
    sReq.instance = Opt.some(instance)
    let sParams = sReq.encode.valueOr:
      return err((ecModule, error))
    let callBound = clamp(remainingMs(), 1_000, MaxDeadlineMs)
    let o = rcCall(s, "stop_module", sParams, callBound, cancelAtClose = false)
    if not stopAccepted(o):
      if prep.isSome and report.undoable and not allowForce:
        # [D2-C3; G564] Undo preparation on non-forced stop refusal/failure.
        let u = undoPreparation(prep.get.runtimeId, module, instance)
        logInfo(
          "logosctl: stop-group " & cmd.group & " member " & instance &
            " stop not accepted: undo: " & u.summary
        )
      if not allowForce:
        let errCode = if o.code == ecOk: ecModule else: o.code
        return err(
          (errCode, "stop_module of " & instance & " failed: " & o.message.get($o.code))
        )
      return ok(false)
    if instance notin stoppedList:
      stoppedList.add(instance)
    ok(true)

  # Pass 1: Non-bootstrap members FIRST
  for (inst, md) in nonBootstrap:
    discard ?stopOne(md, inst, forceRequested)
  if nonBootstrap.len > 0:
    while getMonoTime() < overallDeadline:
      let stCur = runtimeHostGroupStatus(rt, cmd.group)
      if stCur.isErr:
        break
      var anyLive = false
      for m in stCur.get.members:
        if cfg.bootstrapMember.isSome and m.instance == cfg.bootstrapMember.get:
          continue
        if m.realizationLive or m.state != msUnloaded:
          anyLive = true
          break
      if not anyLive:
        break
      sleep(25)

  # Pass 2: `bootstrap_member` LAST
  if bootstrapTarget.isSome:
    let (bInst, bMod) = bootstrapTarget.get
    discard ?stopOne(bMod, bInst, forceRequested)
    while getMonoTime() < overallDeadline:
      let stCur = runtimeHostGroupStatus(rt, cmd.group)
      if stCur.isErr or (not stCur.get.hostAlive and stCur.get.members.len == 0):
        break
      sleep(25)

  # Escalation / `--force` path when `forceRequested` or graceful deadline expired while live
  let stPost = runtimeHostGroupStatus(rt, cmd.group)
  let stillLive = stPost.isOk and (stPost.get.hostAlive or stPost.get.members.len > 0)
  if forceRequested or stillLive:
    if stPost.isOk:
      for m in stPost.get.members:
        var sReq: LogosNSRuntimeControlStopModuleRequest
        sReq.module = m.module
        sReq.instance = Opt.some(m.instance)
        let sParams = sReq.encode
        if sParams.isOk:
          let o = rcCall(s, "stop_module", sParams.get, 5_000, cancelAtClose = false)
          if stopAccepted(o) and m.instance notin stoppedList:
            stoppedList.add(m.instance)
    let fRes = runtimeForceStopHostGroup(rt, cmd.group).valueOr:
      return err((error.code, error.message))
    if fRes or forceRequested:
      forced = true
    let forceWaitUntil =
      getMonoTime() + initDuration(milliseconds = int64(defaultMs) + 5_000)
    while getMonoTime() < forceWaitUntil:
      let stCheck = runtimeHostGroupStatus(rt, cmd.group)
      if stCheck.isErr or (not stCheck.get.hostAlive and stCheck.get.members.len == 0):
        break
      sleep(25)

  let stFinal = runtimeHostGroupStatus(rt, cmd.group)
  let hostEnded = stFinal.isOk and not stFinal.get.hostAlive
  logInfo(
    "host-group: stop-group " & cmd.group & " stopped=" & $stoppedList.len & " forced=" &
      $forced & " host_ended=" & $hostEnded & " from uid " & $uid & " pid " & $pid
  )
  var res = LcnCtlStopGroupResult(
    group: cmd.group, stopped: stoppedList, forced: forced, host_ended: hostEnded
  )
  if startAgain:
    let instance = cfg.bootstrapMember.get

    proc startIt(): Result[void, string] =
      if not hostEnded:
        return err("the host of the group has not ended")
      # The other members are nothing to this start: one whose cleanup failed stays in
      # the list for as long as this logosd runs.
      for m in stFinal.get.members:
        if m.instance == instance:
          return err(
            "the host of the group has ended, and " & instance &
              " still counts as its member: " & $m.state
          )
      if s.isClosing or recCoord.shutdownIsAskedFor:
        return err("logosd is asked to end")
      let req = LogosNSRuntimeControlStartModuleRequest(
        module: modByInst.getOrDefault(instance), instance: Opt.some(instance)
      ).encode.valueOr:
        return err(error)
      let o = rcCall(s, "start_module", req, MaxDeadlineMs)
      if o.code != ecOk:
        return err("start_module of " & instance & ": " & o.message.get($o.code))
      let r = LogosNSRuntimeControlStartModuleResponse.decode(o.response).valueOr:
        return err("start_module of " & instance & ": " & error)
      # [G173] The answer comes with the member ready, or with its failure.
      if r.kind != LogosNSRuntimeControlStartModuleResponseKind.Map_module_state:
        return err("start_module of " & instance & " was refused")
      let state = r.arm_Map_module_state.state.kind
      if state != LogosNSRuntimeControlStateKind.Ready:
        return err(instance & " was started and is not ready: " & toLowerAscii($state))
      ok()

    let started = startIt()
    res.started_again = Opt.some(started.isOk)
    if started.isOk:
      logInfo("host-group: stop-group " & cmd.group & " started " & instance & " again")
    else:
      res.not_ready = Opt.some(clipped(started.error))
      logWarn(
        "host-group: stop-group " & cmd.group & ": " & instance & " is not ready again: " &
          oneLine(started.error)
      )
  ok(res)

proc hostGroupsInfo(
    cmd: LcnCtlHostGroupsCommand
): Result[LcnCtlHostGroupsResult, (ErrorCode, string)] =
  ## [G1243] Returns configured host groups, durable admissions, live host/member
  ## state, and quarantine entries.
  when not (defined(posix) or defined(windows)):
    return err(
      (ecInvalidParams, "host_groups is only supported on POSIX and Windows platforms")
    )
  let groupMgr = currentHostGroupManager()
  if groupMgr == nil:
    return err((ecNotReady, "host group management is not available"))
  let configs = groupMgr.groupConfigs()
  if cmd.group.isSome:
    var found = false
    for g in configs:
      if g.name == cmd.group.get:
        found = true
        break
    if not found:
      return err((ecInvalidParams, "unknown host group: " & cmd.group.get))
  var doc: LcnHostGroupsStore
  groupMgr.lockGroup()
  let docRes = readHostGroupsStore(groupMgr.sessionOf)
  groupMgr.unlockGroup()
  doc = docRes.valueOr:
    return err((ecModule, "host-groups store cannot be read: " & error))
  let rt = groupMgr.rtOf
  var res = LcnCtlHostGroupsResult(store_revision: doc.revision)
  for g in configs:
    if cmd.group.isSome and g.name != cmd.group.get:
      continue
    let stRes = runtimeHostGroupStatus(rt, g.name)
    var info: LcnCtlHostGroupInfo
    info.name = g.name
    if g.program.isSome:
      info.program = Opt.some(g.program.get)
    if g.bootstrapMember.isSome:
      info.bootstrap_member = Opt.some(g.bootstrapMember.get)
    info.allow_solo_fallback = g.allowSoloFallback
    info.allow_runtime_admission = g.allowRuntimeAdmission
    info.recovery_mode = LcnCtlHostGroupInfoRecoveryModeChoice(
      kind:
        case g.recovery.mode
        of grmBootstrapOnly:
          LcnCtlHostGroupInfoRecoveryModeChoiceKind.Bootstrap_only
        of grmBootstrapThenSerial:
          LcnCtlHostGroupInfoRecoveryModeChoiceKind.Bootstrap_then_serial
        of grmBootstrapThenAll:
          LcnCtlHostGroupInfoRecoveryModeChoiceKind.Bootstrap_then_all
        of grmDisabled:
          LcnCtlHostGroupInfoRecoveryModeChoiceKind.Disabled
    )
    if stRes.isOk:
      let st = stRes.get
      info.definition_revision = st.definitionRevision
      info.host_alive = st.hostAlive
      info.host_generation = st.hostGeneration
      if st.hostAlive and st.hostPid > 0:
        info.host_pid = Opt.some(uint32(st.hostPid))
      for m in st.members:
        info.live_members.add(
          LcnCtlHostGroupLiveMember(
            instance: m.instance,
            module: m.module,
            state: $m.state,
            realization_live: m.realizationLive,
            pending_force: m.pendingForce,
          )
        )
    if doc.recovery_episodes.isSome:
      for ep in doc.recovery_episodes.get:
        if ep.group == g.name:
          info.exhausted = ep.exhausted
          break
    info.offline_members = uint32(g.members.len)
    for a in doc.admissions:
      if a.group == g.name:
        var ai: LcnCtlHostGroupAdmissionInfo
        ai.module = a.module
        ai.signer = a.signer
        if a.package.isSome:
          ai.package = Opt.some(a.package.get.package)
          ai.version = Opt.some(a.package.get.version)
        info.runtime_admissions.add(ai)
    if doc.quarantined.isSome:
      for q in doc.quarantined.get:
        if q.group == g.name:
          info.quarantined.add(
            LcnCtlHostGroupQuarantineInfo(
              instance: q.instance,
              module: q.module,
              crashes_attributed: q.crashes_attributed,
              quarantined_at_ms: q.quarantined_at_ms,
              reason: q.reason,
            )
          )
    res.groups.add(info)
  ok(res)

proc clearGroupQuarantine(
    cmd: LcnCtlClearGroupQuarantineCommand, uid: uint32, pid: int32
): Result[LcnCtlClearGroupQuarantineResult, (ErrorCode, string)] =
  ## [G1246] Clears quarantine records for `cmd.group` (optionally one
  ## `cmd.instance`), zeroes their `attributed_crashes`, and resets
  ## `episode.exhausted = false` + `crash_timestamps_ms = @[]`.
  when not (defined(posix) or defined(windows)):
    return err(
      (ecInvalidParams, "host_groups is only supported on POSIX and Windows platforms")
    )
  let groupMgr = currentHostGroupManager()
  if groupMgr == nil:
    return err((ecNotReady, "host group management is not available"))
  if groupMgr.findGroupConfig(cmd.group).isNone:
    return err((ecInvalidParams, "unknown host group: " & cmd.group))
  var cleared = 0'u32
  var exhaustedReset = false
  groupMgr.lockGroup()
  let saveRes = block:
    defer:
      groupMgr.unlockGroup()
    let sess = groupMgr.sessionOf
    var doc = readHostGroupsStore(sess).valueOr:
      return err((ecModule, "host-groups store cannot be read: " & error))
    var changed = false
    if doc.quarantined.isSome:
      var keptQ: seq[LcnHostGroupQuarantine]
      for q in doc.quarantined.get:
        let matchInst = cmd.instance.isNone or q.instance == cmd.instance.get
        if q.group == cmd.group and matchInst:
          inc cleared
          changed = true
        else:
          keptQ.add(q)
      if keptQ.len > 0:
        doc.quarantined = Opt.some(keptQ)
      else:
        doc.quarantined = Opt.none(seq[LcnHostGroupQuarantine])
    if doc.recovery_episodes.isSome:
      var eps = doc.recovery_episodes.get
      for i in 0 ..< eps.len:
        if eps[i].group == cmd.group:
          if eps[i].exhausted:
            exhaustedReset = true
            changed = true
          if eps[i].crash_timestamps_ms.len > 0 or eps[i].consecutive_crashes > 0'u32 or
              eps[i].bootstrap_crashes > 0'u32:
            changed = true
          eps[i].exhausted = false
          eps[i].crash_timestamps_ms = @[]
          eps[i].consecutive_crashes = 0'u32
          eps[i].bootstrap_crashes = 0'u32
          eps[i].bootstrap_crashed_at_ms = Opt.none(uint64)
          for j in 0 ..< eps[i].suspects.len:
            if cmd.instance.isNone or eps[i].suspects[j].instance == cmd.instance.get:
              if eps[i].suspects[j].attributed_crashes > 0'u32:
                changed = true
              eps[i].suspects[j].attributed_crashes = 0'u32
              if cmd.instance.isNone:
                eps[i].suspects[j].co_present_crashes = 0'u32
      doc.recovery_episodes = Opt.some(eps)
    if changed:
      inc doc.revision
      writeHostGroupsStore(sess, doc)
    else:
      Result[void, string].ok()
  if saveRes.isErr:
    return err((ecModule, "failed to persist host-groups store: " & saveRes.error))
  triggerGroupRecoveryResync(currentGroupRecoveryCoordinator(), cmd.group)
  logInfo(
    "host-group: clear-group-quarantine " & cmd.group & " cleared=" & $cleared &
      " exhausted_reset=" & $exhaustedReset & " from uid " & $uid & " pid " & $pid
  )
  ok(
    LcnCtlClearGroupQuarantineResult(
      group: cmd.group, cleared: cleared, exhausted_reset: exhaustedReset
    )
  )

proc dispatch(s: ptr Server, m: LcnCtlMessage, c: Conn): LcnCtlReply =
  ## [G296; BCP l.397] One command, one call; the request bytes are the
  ## shell's, the call the module's own. [G568] A stop or a shutdown is
  ## prepared first when the deployment configured preparations.
  delay(s)
  var what, outcome: string
  var changed = "" ## [IMPL] what a live change of exposure, policy or trust changed
  case m.command.kind
  of LcnCtlCommandKind.lcn_Ctl_info_command:
    what = "daemon-info"
    (result, outcome) = daemonInfo(s)
  of LcnCtlCommandKind.lcn_Ctl_pin_command:
    let pin = m.command.arm_lcn_Ctl_pin_command
    what = "set-package-pin"
    let mgr = currentPinManager()
    let pr =
      if mgr.builtinOfApp(pin.package).isSome:
        # [G984; Fable's ruling, item 5] nothing installs under a built-in
        # app's name: no pin, so `module create --package` creates nothing
        Result[void, (ErrorCode, string)].err(
          (ecNotAuthorised, builtinNameRefusal(pin.package))
        )
      else:
        setPinGuarded(s, mgr, pin, c.uid, c.pid)
    if pr.isOk:
      result = okReply(s.production, Opt.none(seq[byte]))
      outcome = "ok"
    else:
      let (code, msg) = pr.error
      result =
        rcErrorReply(s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte]))
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_clear_pin_command:
    let cp = m.command.arm_lcn_Ctl_clear_pin_command
    what = "clear-package-pin"
    let mgr = currentPinManager()
    var cr: Result[bool, (ErrorCode, string)]
    let refused = builtinRefusal(mgr, module = cp.module)
    if refused.isSome:
      cr = Result[bool, (ErrorCode, string)].err((ecNotAuthorised, refused.get))
    else:
      let removal = beginAppRemoval(s, mgr, mgr.appOfModule(cp.module))
      if removal.isErr:
        cr = Result[bool, (ErrorCode, string)].err((ecModule, removal.error))
      else:
        withLock s.pinGate:
          let admittedGroup = currentHostGroupManager().isModuleAdmitted(cp.module)
          if admittedGroup.isSome:
            cr = Result[bool, (ErrorCode, string)].err(
              (
                ecNotReady,
                "remove " & cp.module & " from host group " & admittedGroup.get &
                  " before clearing package pin",
              )
            )
          else:
            cr = clearRuntimePin(mgr, cp.module, c.uid, c.pid)
      endAppRemoval(mgr, removal, cr.isOk)
    if cr.isOk:
      let res = LcnCtlClearPinResult(module: cp.module, cleared: cr.get).encode
      if res.isOk:
        result = okReply(s.production, Opt.some(res.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(res.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = cr.error
      result =
        rcErrorReply(s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte]))
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_revoke_auto_grants_command:
    let rg = m.command.arm_lcn_Ctl_revoke_auto_grants_command
    what = "revoke-auto-grants"
    let mgr = currentPinManager()
    let app =
      if rg.package.isSome:
        rg.package
      elif rg.instance.isSome:
        mgr.appOfInstance(rg.instance.get)
      else:
        Opt.none(string)
    var rr: Result[(uint32, seq[string]), (ErrorCode, string)]
    let refused =
      builtinRefusal(mgr, instance = rg.instance.get(""), package = rg.package.get(""))
    if refused.isSome:
      rr = Result[(uint32, seq[string]), (ErrorCode, string)].err(
        (ecNotAuthorised, refused.get)
      )
    else:
      let removal = beginAppRemoval(s, mgr, app)
      rr =
        if removal.isErr:
          Result[(uint32, seq[string]), (ErrorCode, string)].err(
            (ecModule, removal.error)
          )
        else:
          revokeAutoGrants(mgr, rg.instance.get(""), rg.package.get(""), c.uid, c.pid)
      endAppRemoval(mgr, removal, rr.isOk)
    if rr.isOk:
      let (count, insts) = rr.get
      let res =
        LcnCtlRevokeAutoGrantsResult(revoked_grants: count, instances: insts).encode
      if res.isOk:
        result = okReply(s.production, Opt.some(res.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(res.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = rr.error
      result =
        rcErrorReply(s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte]))
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_view_pairs_command:
    what = "view-pairs"
    let vp = viewPairsOf(currentPinManager())
    let enc =
      if vp.isOk:
        vp.get.encode.mapErr(
          proc(e: string): (ErrorCode, string) =
            (ecModule, e)
        )
      else:
        Result[seq[byte], (ErrorCode, string)].err(vp.error)
    if enc.isOk:
      result = okReply(s.production, Opt.some(enc.get))
      outcome = "ok"
    else:
      let (code, msg) = enc.error
      result =
        rcErrorReply(s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte]))
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_held_packages_command:
    what = "held-packages"
    let hp = heldPackagesOf(s, currentPinManager())
    let enc =
      if hp.isOk:
        hp.get.encode.mapErr(
          proc(e: string): (ErrorCode, string) =
            (ecModule, e)
        )
      else:
        Result[seq[byte], (ErrorCode, string)].err(hp.error)
    if enc.isOk:
      result = okReply(s.production, Opt.some(enc.get))
      outcome = "ok"
    else:
      let (code, msg) = enc.error
      result =
        rcErrorReply(s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte]))
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_host_stats_command:
    what = "host-stats"
    let stats = collectHostStats()
    let enc = stats.encode
    if enc.isOk:
      result = okReply(s.production, Opt.some(enc.get))
      outcome = "ok"
    else:
      result = rcErrorReply(
        s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
      )
      outcome = $ecModule
  of LcnCtlCommandKind.lcn_Ctl_reload_trust_command:
    let rtCmd = m.command.arm_lcn_Ctl_reload_trust_command
    what = "reload-package-trust"
    let rel = currentPmReloader()
    if rel == nil:
      result = rcErrorReply(
        s.production,
        uint8(ord(ecNotReady)),
        Opt.some("package_manager is not configured in this session"),
        Opt.none(seq[byte]),
      )
      outcome = $ecNotReady
    else:
      lockReloader(rel)
      defer:
        unlockReloader(rel)
      let plan = prepareTrustReload(rel, rtCmd.trust_cbor)
      if plan.isErr:
        let (code, msg) = plan.error
        result = rcErrorReply(
          s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte])
        )
        outcome = $code
      else:
        let p = plan.get
        # 1. [RDC-F3] Unload package_manager BEFORE calling
        #    runtimeInvalidatePackageTrust or persisting disk state so no
        #    concurrent handoff can race.
        let stopped = stopPmToUnloaded(s)
        if stopped.isErr:
          let (code, msg) = stopped.error
          result = rcErrorReply(
            s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte])
          )
          outcome = $code
        else:
          # 2. [SPEC PM §4.1] The files, the Runtime, the protected input, in
          #    that order, and never back.
          let applied = applyTrustPlan(rel, p)
          if applied.isErr:
            let f = applied.error
            if f.written:
              changed = p.changed
            let message =
              if f.written:
                clipped(f.message)
              else:
                failedReload(s, f.message)
            result = rcErrorReply(
              s.production, uint8(ord(f.code)), Opt.some(message), Opt.none(seq[byte])
            )
            outcome = $f.code
          else:
            changed = p.changed
            withLock s.lock:
              s.trustRevision = p.revision
            let started = startPmToReady(s)
            if started.isErr:
              let (code, msg) = started.error
              result = rcErrorReply(
                s.production,
                uint8(ord(code)),
                Opt.some(
                  clipped(
                    "trust revision " & $p.revision &
                      " is in force, but package_manager " & "did not start: " & msg
                  )
                ),
                Opt.none(seq[byte]),
              )
              outcome = $code
            else:
              let enc =
                LcnCtlReloadTrustResult(
                  previous_revision: p.previousRevision,
                  revision: p.revision,
                  anchors: p.anchors,
                ).encode
              if enc.isOk:
                result = okReply(s.production, Opt.some(enc.get))
                outcome = "ok"
              else:
                result = rcErrorReply(
                  s.production,
                  uint8(ord(ecModule)),
                  Opt.some(enc.error),
                  Opt.none(seq[byte]),
                )
                outcome = $ecModule
  of LcnCtlCommandKind.lcn_Ctl_reload_catalog_command:
    let rcCmd = m.command.arm_lcn_Ctl_reload_catalog_command
    what = "reload-package-catalog"
    let rel = currentPmReloader()
    if rel == nil:
      result = rcErrorReply(
        s.production,
        uint8(ord(ecNotReady)),
        Opt.some("package_manager is not configured in this session"),
        Opt.none(seq[byte]),
      )
      outcome = $ecNotReady
    else:
      lockReloader(rel)
      defer:
        unlockReloader(rel)
      let liveMgr = currentLiveConfigManager()
      # [RDC-P2-B3] Lock order: PmReloader.lock -> LiveConfigManager.lock.
      lockLiveConfig(liveMgr)
      defer:
        unlockLiveConfig(liveMgr)
      let plan = prepareCatalogReload(
        rel,
        rcCmd.storage,
        rcCmd.`object`,
        rcCmd.digest,
        currentConfigDigestUnlocked(liveMgr),
      )
      if plan.isErr:
        let (code, msg) = plan.error
        result = rcErrorReply(
          s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte])
        )
        outcome = $code
      else:
        let p = plan.get
        # 1. Unload package_manager before persisting daemon-config.cbor.
        let stopped = stopPmToUnloaded(s)
        if stopped.isErr:
          let (code, msg) = stopped.error
          result = rcErrorReply(
            s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte])
          )
          outcome = $code
        else:
          # 2. Persist updated daemon-config.cbor only after unloaded.
          let persisted = persistCatalogPlan(rel, p)
          if persisted.isErr:
            let (code, msg) = persisted.error
            result = rcErrorReply(
              s.production,
              uint8(ord(code)),
              Opt.some(failedReload(s, msg)),
              Opt.none(seq[byte]),
            )
            outcome = $code
          else:
            recordExternalConfigWriteUnlocked(liveMgr, p.nextConfigBytes)
            # 3. Swap protected input; roll back daemon-config.cbor if swap fails.
            let applied = applyProtectedInput(rel, p.pmInputBytes)
            if applied.isErr:
              var note = ""
              if rollbackCatalogPlan(rel, p).isOk:
                recordExternalConfigWriteUnlocked(liveMgr, p.prevConfigBytes)
              else:
                recordRefusedConfigUnlocked(liveMgr, p.prevConfigBytes)
                note =
                  "; daemon-config.cbor could not be put back: it names the new catalog pin, which the next start applies"
              let (code, msg) = applied.error
              result = rcErrorReply(
                s.production,
                uint8(ord(code)),
                Opt.some(failedReload(s, msg & note)),
                Opt.none(seq[byte]),
              )
              outcome = $code
            else:
              # 4. Commit in-memory state immediately before restarting package_manager.
              commitCatalogReload(rel, p.pmInputBytes)
              let started = startPmToReady(s)
              if started.isErr:
                let (code, msg) = started.error
                result = rcErrorReply(
                  s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte])
                )
                outcome = $code
              else:
                let enc =
                  LcnCtlReloadCatalogResult(
                    storage: rcCmd.storage,
                    `object`: rcCmd.`object`,
                    digest: rcCmd.digest,
                  ).encode
                if enc.isOk:
                  result = okReply(s.production, Opt.some(enc.get))
                  outcome = "ok"
                else:
                  result = rcErrorReply(
                    s.production,
                    uint8(ord(ecModule)),
                    Opt.some(enc.error),
                    Opt.none(seq[byte]),
                  )
                  outcome = $ecModule
  of LcnCtlCommandKind.lcn_Ctl_reload_remote_trust_command:
    let rrtCmd = m.command.arm_lcn_Ctl_reload_remote_trust_command
    what = "reload-remote-trust"
    let rel = currentRemoteTrustReloader()
    if rel == nil:
      result = rcErrorReply(
        s.production,
        uint8(ord(ecNotReady)),
        Opt.some("remote transport is not enabled in this session"),
        Opt.none(seq[byte]),
      )
      outcome = $ecNotReady
    else:
      let reloaded = reloadRemoteTrust(rel, rrtCmd.trust_cbor)
      if reloaded.isErr:
        let (code, msg) = reloaded.error
        result = rcErrorReply(
          s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
        )
        outcome = $code
      else:
        let r = reloaded.get
        changed = r.changed
        logInfo(
          "logosctl: reload-remote-trust: revision " & $r.prevRevision & " -> " &
            $r.revision & " (" & $r.anchors & " anchor(s), " & $r.records &
            " record key(s))"
        )
        let enc =
          LcnCtlReloadRemoteTrustResult(
            previous_revision: r.prevRevision,
            revision: r.revision,
            anchors: r.anchors,
            records: r.records,
          ).encode
        if enc.isOk:
          result = okReply(s.production, Opt.some(enc.get))
          outcome = "ok"
        else:
          result = rcErrorReply(
            s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
          )
          outcome = $ecModule
  of LcnCtlCommandKind.lcn_Ctl_configure_install_command:
    let cfgCmd = m.command.arm_lcn_Ctl_configure_install_command
    what = "configure-module-install"
    let cr = configureModuleInstall(s, cfgCmd, c.uid, c.pid)
    if cr.isOk:
      let enc = cr.get.encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = cr.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_clear_install_command:
    let clrCmd = m.command.arm_lcn_Ctl_clear_install_command
    what = "clear-module-install"
    let cr = clearModuleInstall(s, clrCmd, c.uid, c.pid)
    if cr.isOk:
      let enc = cr.get.encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = cr.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_install_config_command:
    let icCmd = m.command.arm_lcn_Ctl_install_config_command
    what = "module-install-config"
    let ir = moduleInstallConfigOf(icCmd)
    if ir.isOk:
      let enc = ir.get.encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = ir.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_grant_provider_access_command:
    let gp = m.command.arm_lcn_Ctl_grant_provider_access_command
    what = "grant-provider-access"
    var acts = Opt.none(seq[PaActionKind])
    if gp.actions.isSome:
      var mapped: seq[PaActionKind]
      for a in gp.actions.get:
        case a.kind
        of LcnCtlGrantProviderActionKind.Discover:
          mapped.add(PaActionKind.Discover)
        of LcnCtlGrantProviderActionKind.Establish_route:
          mapped.add(PaActionKind.Establish_route)
        of LcnCtlGrantProviderActionKind.Renew_route:
          mapped.add(PaActionKind.Renew_route)
        of LcnCtlGrantProviderActionKind.Call:
          mapped.add(PaActionKind.Call)
        of LcnCtlGrantProviderActionKind.Subscribe_event:
          mapped.add(PaActionKind.Subscribe_event)
      acts = Opt.some(mapped)
    let gr = grantProviderAccess(
      currentPinManager(),
      gp.consumer,
      gp.provider,
      acts,
      gp.describe_provider.get(false),
      gp.contracts,
      c.uid,
      c.pid,
    )
    if gr.isOk:
      let res =
        LcnCtlGrantProviderAccessResult(
          consumer: gp.consumer, provider: gp.provider, grants: gr.get
        ).encode
      if res.isOk:
        result = okReply(s.production, Opt.some(res.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(res.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = gr.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_admit_group_member_command:
    let agCmd = m.command.arm_lcn_Ctl_admit_group_member_command
    what = "admit-group-member"
    let ar = admitGroupMember(s, agCmd, c.uid, c.pid)
    if ar.isOk:
      let enc = ar.get.encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = ar.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_remove_group_member_command:
    let rgCmd = m.command.arm_lcn_Ctl_remove_group_member_command
    what = "remove-group-member"
    let rr = removeGroupMember(s, rgCmd, c.uid, c.pid)
    if rr.isOk:
      let enc = rr.get.encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = rr.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_stop_group_command:
    let sgCmd = m.command.arm_lcn_Ctl_stop_group_command
    what = "stop-group"
    let sr = stopGroup(s, sgCmd, c.uid, c.pid)
    if sr.isOk:
      let enc = sr.get.encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = sr.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_host_groups_command:
    let hgCmd = m.command.arm_lcn_Ctl_host_groups_command
    what = "host-groups"
    let hr = hostGroupsInfo(hgCmd)
    if hr.isOk:
      let enc = hr.get.encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = hr.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_clear_group_quarantine_command:
    let cqCmd = m.command.arm_lcn_Ctl_clear_group_quarantine_command
    what = "clear-group-quarantine"
    let qr = clearGroupQuarantine(cqCmd, c.uid, c.pid)
    if qr.isOk:
      let enc = qr.get.encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = qr.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_policy_show_command:
    what = "policy-show"
    let r = policyShow(currentLiveConfigManager())
    if r.isOk:
      let info = r.get
      let kindChoice =
        if info.kind == "allow-all":
          LcnCtlPolicyShowResultKindChoice(
            kind: LcnCtlPolicyShowResultKindChoiceKind.Allow_all
          )
        else:
          LcnCtlPolicyShowResultKindChoice(
            kind: LcnCtlPolicyShowResultKindChoiceKind.Capability_authority
          )
      let enc =
        LcnCtlPolicyShowResult(
          kind: kindChoice,
          source: info.source,
          policy_revision: info.policyRevision,
          decision_validity_ms: info.decisionValidityMs,
          remote_use_decision_ttl_ms: info.remoteUseDecisionTtlMs,
          rules_cbor: info.rulesCbor,
        ).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_policy_revision_command:
    what = "policy-revision"
    let r = policyRevision(currentLiveConfigManager())
    if r.isOk:
      let enc = LcnCtlPolicyRevisionResult(policy_revision: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_policy_replace_command:
    let pc = m.command.arm_lcn_Ctl_policy_replace_command
    what = "policy-replace"
    let r = policyReplace(
      currentLiveConfigManager(),
      pc.rules_cbor,
      pc.decision_validity_ms,
      pc.remote_use_decision_ttl_ms,
      pc.clear_decision_validity.get(false),
      pc.clear_remote_use_ttl.get(false),
      pc.expected_revision,
    )
    if r.isOk:
      let info = r.get
      changed = info.changed
      let enc =
        LcnCtlPolicyMutateResult(
          previous_revision: info.previousRevision,
          policy_revision: info.policyRevision,
          rules: info.rules,
        ).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_policy_add_rule_command:
    let pc = m.command.arm_lcn_Ctl_policy_add_rule_command
    what = "policy-add-rule"
    let r = policyAddRule(currentLiveConfigManager(), pc.rule_cbor)
    if r.isOk:
      let info = r.get
      changed = info.changed
      let enc =
        LcnCtlPolicyMutateResult(
          previous_revision: info.previousRevision,
          policy_revision: info.policyRevision,
          rules: info.rules,
        ).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_policy_remove_rule_command:
    let pc = m.command.arm_lcn_Ctl_policy_remove_rule_command
    what = "policy-remove-rule"
    let r = policyRemoveRule(currentLiveConfigManager(), pc.index, pc.rule_cbor)
    if r.isOk:
      let info = r.get
      changed = info.changed
      let enc =
        LcnCtlPolicyMutateResult(
          previous_revision: info.previousRevision,
          policy_revision: info.policyRevision,
          rules: info.rules,
        ).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_set_listener_command:
    let lc = m.command.arm_lcn_Ctl_set_listener_command
    what = "set-listener"
    let r = setRemoteListener(
      currentLiveConfigManager(),
      lc.address_cbor,
      lc.enabled,
      lc.runtime_control_enabled,
      lc.persist,
      rcInvoke(s),
    )
    if r.isOk:
      changed = r.get.changed & (if r.get.persisted: ", persisted" else: "")
    (result, outcome) = exposureReply(s, r)
  of LcnCtlCommandKind.lcn_Ctl_set_export_command:
    let ec = m.command.arm_lcn_Ctl_set_export_command
    what = "set-export"
    let r = setRemoteExport(
      currentLiveConfigManager(), ec.record_cbor, ec.persist, rcInvoke(s)
    )
    if r.isOk:
      changed = r.get.changed & (if r.get.persisted: ", persisted" else: "")
    (result, outcome) = exposureReply(s, r)
  of LcnCtlCommandKind.lcn_Ctl_set_open_admission_command:
    let oa = m.command.arm_lcn_Ctl_set_open_admission_command
    what = "set-open-admission"
    changed = if oa.enabled: "on" else: "off"
    (result, outcome) =
      openAdmissionReply(s, setOpenAdmission(currentLiveConfigManager(), oa.enabled))
  of LcnCtlCommandKind.lcn_Ctl_open_admission_status_command:
    what = "open-admission-status"
    (result, outcome) =
      openAdmissionReply(s, openAdmissionStatus(currentLiveConfigManager()))
  of LcnCtlCommandKind.lcn_Ctl_remote_trust_show_command:
    what = "remote-trust-show"
    let r = currentRemoteTrustCbor(currentRemoteTrustReloader())
    if r.isOk:
      let enc = LcnCtlTrustShowResult(trust_cbor: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_package_trust_show_command:
    what = "package-trust-show"
    let r = currentTrustCbor(currentPmReloader())
    if r.isOk:
      let enc = LcnCtlTrustShowResult(trust_cbor: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_facade_ls_command:
    what = "facade-ls"
    let r = facadeList(currentLiveConfigManager())
    if r.isOk:
      let enc = LcnCtlFacadeLsResult(facades_cbor: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_facade_add_command:
    let fc = m.command.arm_lcn_Ctl_facade_add_command
    what = "facade-add"
    let r = facadeAdd(currentLiveConfigManager(), fc.facade_cbor)
    if r.isOk:
      let (prov, cnt) = r.get
      let enc = LcnCtlFacadeMutateResult(provider: prov, count: cnt).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_facade_remove_command:
    let fc = m.command.arm_lcn_Ctl_facade_remove_command
    what = "facade-remove"
    let r = facadeRemove(currentLiveConfigManager(), fc.provider)
    if r.isOk:
      let (prov, cnt) = r.get
      let enc = LcnCtlFacadeMutateResult(provider: prov, count: cnt).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_remote_node_ls_command:
    what = "remote-node-ls"
    let r = remoteNodeList(currentLiveConfigManager())
    if r.isOk:
      let enc = LcnCtlRemoteNodeLsResult(nodes_cbor: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_remote_node_add_command:
    let nc = m.command.arm_lcn_Ctl_remote_node_add_command
    what = "remote-node-add"
    let r = remoteNodeAdd(currentLiveConfigManager(), nc.node_cbor)
    if r.isOk:
      let (nm, cnt, pushed) = r.get
      let enc =
        LcnCtlRemoteNodeMutateResult(name: nm, count: cnt, live_pushed: pushed).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_remote_node_remove_command:
    let nc = m.command.arm_lcn_Ctl_remote_node_remove_command
    what = "remote-node-remove"
    let r = remoteNodeRemove(currentLiveConfigManager(), nc.name)
    if r.isOk:
      let (nm, cnt, pushed) = r.get
      let enc =
        LcnCtlRemoteNodeMutateResult(name: nm, count: cnt, live_pushed: pushed).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_group_create_command:
    let gc = m.command.arm_lcn_Ctl_group_create_command
    what = "group-create"
    let r = groupCreate(currentLiveConfigManager(), gc.group_cbor)
    if r.isOk:
      let info = r.get
      let enc =
        LcnCtlGroupMutateResult(
          group: info.group,
          runtime_group_revision: info.runtimeGroupRevision,
          restart_required: info.restartRequired,
        ).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_group_delete_command:
    let gc = m.command.arm_lcn_Ctl_group_delete_command
    what = "group-delete"
    let r = groupDelete(currentLiveConfigManager(), gc.group)
    if r.isOk:
      let info = r.get
      let enc =
        LcnCtlGroupMutateResult(
          group: info.group,
          runtime_group_revision: info.runtimeGroupRevision,
          restart_required: info.restartRequired,
        ).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_group_set_controls_command:
    let gc = m.command.arm_lcn_Ctl_group_set_controls_command
    what = "group-set-controls"
    let r = groupSetControls(currentLiveConfigManager(), gc.group, gc.controls)
    if r.isOk:
      let info = r.get
      let enc =
        LcnCtlGroupMutateResult(
          group: info.group,
          runtime_group_revision: info.runtimeGroupRevision,
          restart_required: info.restartRequired,
        ).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_group_set_recovery_command:
    let gc = m.command.arm_lcn_Ctl_group_set_recovery_command
    what = "group-set-recovery"
    let r = groupSetRecovery(currentLiveConfigManager(), gc.group, gc.recovery_cbor)
    if r.isOk:
      let info = r.get
      let enc =
        LcnCtlGroupMutateResult(
          group: info.group,
          runtime_group_revision: info.runtimeGroupRevision,
          restart_required: info.restartRequired,
        ).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_orchestration_show_command:
    what = "orchestration-show"
    let r = orchestrationShow(currentLiveConfigManager())
    if r.isOk:
      let enc = LcnCtlOrchestrationResult(orchestration_cbor: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_orchestration_update_command:
    let oc = m.command.arm_lcn_Ctl_orchestration_update_command
    what = "orchestration-update"
    let r = orchestrationUpdate(currentLiveConfigManager(), oc.orchestration_cbor)
    if r.isOk:
      let enc = LcnCtlOrchestrationResult(orchestration_cbor: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_routing_set_command:
    let rc = m.command.arm_lcn_Ctl_routing_set_command
    what = "routing-set"
    let r = routingSet(currentLiveConfigManager(), rc.routing_cbor)
    if r.isOk:
      let enc = LcnCtlCountResult(count: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_ordering_set_command:
    let oc = m.command.arm_lcn_Ctl_ordering_set_command
    what = "ordering-set"
    let r = orderingSet(currentLiveConfigManager(), oc.ordering_cbor)
    if r.isOk:
      let enc = LcnCtlCountResult(count: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_stop_deadline_set_command:
    let sc = m.command.arm_lcn_Ctl_stop_deadline_set_command
    what = "stop-deadline-set"
    let r = stopDeadlineSet(
      currentLiveConfigManager(), sc.module, sc.instance, sc.deadline_ms
    )
    if r.isOk:
      let enc = LcnCtlCountResult(count: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_register_declaration_command:
    let dc = m.command.arm_lcn_Ctl_register_declaration_command
    what = "register-declaration"
    let r = registerDeclaration(currentLiveConfigManager(), dc.declaration_cbor)
    if r.isOk:
      let enc = LcnCtlCountResult(count: r.get).encode
      if enc.isOk:
        result = okReply(s.production, Opt.some(enc.get))
        outcome = "ok"
      else:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), Opt.some(enc.error), Opt.none(seq[byte])
        )
        outcome = $ecModule
    else:
      let (code, msg) = r.error
      result = rcErrorReply(
        s.production, uint8(ord(code)), Opt.some(clipped(msg)), Opt.none(seq[byte])
      )
      outcome = $code
  of LcnCtlCommandKind.lcn_Ctl_rc_command:
    let rc = m.command.arm_lcn_Ctl_rc_command
    let kind = rc.`method`.kind
    what = methodName(kind)
    # [G967 on; plan §2.5; D1-5; D1-C6] A package instance's permission settings
    # are limited to what its verified manifest requests, and host-ambient is
    # refused for sandbox instances or unassigned hosts under
    # require_host_assignment.
    let permChecked =
      if kind == LcnCtlMethodKind.Update_permission_settings:
        checkPermissionUpdate(
          currentPinManager(),
          rc.params,
          currentModuleInstallManager(),
          currentHostGroupManager(),
        )
      else:
        Result[void, string].ok()
    # [SPEC PM §4.1] A start of the Package Manager and a trust reload take
    # turns: one that was allowed before the reload must not start it between
    # the reload's steps, with the earlier input.
    let pmRel = currentPmReloader()
    let startingPm = pmRel != nil and startsPm(kind, rc.params)
    if startingPm:
      lockReloader(pmRel)
    defer:
      if startingPm:
        unlockReloader(pmRel)
    # [G969] An instance nobody approved is never started through logosctl.
    let startChecked =
      if kind in {LcnCtlMethodKind.Start_module, LcnCtlMethodKind.Recover_module}:
        checkStartTarget(s, kind, rc.params)
      else:
        Result[void, string].ok()
    # [G975; Fable's §4 question 3] basecamp_view instances are logosd's own:
    # a client neither creates nor retires one (a lookup that fails refuses).
    let clientView = kind == LcnCtlMethodKind.Create_module and createsView(rc.params)
    let builtinRetire =
      if kind == LcnCtlMethodKind.Retire_module:
        retiresBuiltin(currentPinManager(), rc.params)
      else:
        Opt.none(string)
    let clientRetire =
      if builtinRetire.isSome:
        builtinRetire
      elif kind == LcnCtlMethodKind.Retire_module and currentPinManager().uiViewsOn:
        # [Fable's Stage 2 review] Keyed on `ui_views`, not on a composed
        # Package Manager: basecamp_shell is there without one.
        let v = retiresView(s, rc.params)
        if v.isErr:
          Opt.some("its target could not be looked up: " & v.error)
        elif v.get:
          Opt.some(
            ViewModule & " instances are logosd's own; `logosctl revoke-auto-grants " &
              "--package` removes an app's view"
          )
        else:
          Opt.none(string)
      else:
        Opt.none(string)
    # [G977; plan §2.2 steps 1-2] A UI app's create is checked, and its pair
    # written `creating`, before the create reaches the Runtime; one pairing
    # at a time, until its pair is `ready` or gone.
    let pinMgr = currentPinManager()
    let pairing =
      kind == LcnCtlMethodKind.Create_module and not clientView and pinMgr.viewsOn
    if pairing:
      pinMgr.lockPairs()
    let planned =
      if pairing:
        planPairing(pinMgr, rc.params)
      else:
        Result[PairPlan, string].ok(PairPlan())
    # [RDC-D1; G1369] A listener or export sent as it stands needs the
    # operator's rule as `set-listener` and `set-export` do. The lock keeps the
    # rules it was decided by until the call has returned.
    let exposing =
      kind in
      {LcnCtlMethodKind.Set_remote_listener, LcnCtlMethodKind.Set_provider_export}
    let liveMgr = currentLiveConfigManager()
    if exposing:
      lockLiveConfig(liveMgr)
    defer:
      if exposing:
        unlockLiveConfig(liveMgr)
    let exposed =
      if exposing:
        checkExposureCallUnlocked(liveMgr, what, rc.params)
      else:
        Result[string, LiveError].ok("")
    if exposed.isOk:
      changed = exposed.get
    if exposed.isErr:
      logWarn("logosctl: " & what & " refused: " & oneLine(exposed.error[1]))
      (result, outcome) = liveReply(s, Result[seq[byte], LiveError].err(exposed.error))
    elif permChecked.isErr:
      let msg = clipped("update_permission_settings refused: " & permChecked.error)
      logWarn("logosctl: " & msg)
      result = rcErrorReply(
        s.production, uint8(ord(ecNotAuthorised)), Opt.some(msg), Opt.none(seq[byte])
      )
      outcome = $ecNotAuthorised
    elif startChecked.isErr:
      let msg = clipped(what & " refused: " & startChecked.error)
      logWarn("logosctl: " & msg)
      result = rcErrorReply(
        s.production, uint8(ord(ecInvalidParams)), Opt.some(msg), Opt.none(seq[byte])
      )
      outcome = $ecInvalidParams
    elif clientRetire.isSome:
      let msg = clipped("retire_module refused: " & clientRetire.get)
      logWarn("logosctl: " & msg)
      result = rcErrorReply(
        s.production, uint8(ord(ecNotAuthorised)), Opt.some(msg), Opt.none(seq[byte])
      )
      outcome = $ecNotAuthorised
    elif clientView:
      let msg =
        "create_module refused: " & ViewModule & " instances are logosd's own; " &
        "module create --package of a UI app makes its view"
      logWarn("logosctl: " & msg)
      result = rcErrorReply(
        s.production, uint8(ord(ecNotAuthorised)), Opt.some(msg), Opt.none(seq[byte])
      )
      outcome = $ecNotAuthorised
    elif planned.isErr:
      let msg = clipped("create_module refused: " & planned.error)
      logWarn("logosctl: " & msg)
      result = rcErrorReply(
        s.production, uint8(ord(ecInvalidParams)), Opt.some(msg), Opt.none(seq[byte])
      )
      outcome = $ecInvalidParams
    else:
      let deadline =
        clamp(int(rc.deadline_ms.get(uint32(MaxDeadlineMs))), 1, MaxDeadlineMs)
      if kind == LcnCtlMethodKind.Create_module:
        ensureReplayed(currentPinManager())
      if kind == LcnCtlMethodKind.Shutdown_runtime: # [G1462]
        holdGroupRecovery(currentGroupRecoveryCoordinator())
      let prep = preparing()
      var target = Opt.none((string, string))
      var report = PreparationReport()
      if prep.isSome and kind == LcnCtlMethodKind.Stop_module:
        target = stopTarget(s, rc.params)
        if target.isSome:
          let (module, instance) = target.get
          report =
            prepareForStop(prep.get.runtimeId, module, instance, prep.get.entries)
          logInfo(
            "logosctl: stop_module of " & instance & ": preparation: " & report.summary
          )
      elif prep.isSome and kind == LcnCtlMethodKind.Shutdown_runtime:
        report =
          prepareForShutdown(prep.get.runtimeId, prep.get.entries, prep.get.graceMs)
        logInfo("logosctl: shutdown_runtime: preparation: " & report.summary)
      # [IMPL; I97] The Runtime answers `shutdown_runtime` and then begins the
      # shutdown that closes this instance: that closing must not overtake the
      # answer on its way here (DAEMON.md §7).
      # [G1038] A create is in flight, for `set-package-pin`'s guard, until
      # the Runtime answers: its instance is listed from then on.
      let inFlight =
        if kind == LcnCtlMethodKind.Create_module:
          enterCreate(s, rc.params)
        else:
          -1
      when defined(lcnTestHooks):
        if inFlight >= 0:
          holdCreateForTests()
      let o =
        try:
          rcCall(
            s,
            what,
            rc.params,
            deadline,
            cancelAtClose = kind != LcnCtlMethodKind.Shutdown_runtime,
          )
        finally:
          leaveCreate(s, inFlight)
      if kind == LcnCtlMethodKind.Shutdown_runtime:
        if shutdownRefused(o):
          releaseGroupRecovery(currentGroupRecoveryCoordinator())
        elif o.code != ecOk:
          logWarn(
            "logosctl: shutdown_runtime has no answer (" & $o.code &
              "): the shutdown may still come, so no member of a host group is started " &
              "again until logosd is"
          )
      var refusedCreate = Opt.none(string)
      var pairFailed = Opt.none(string)
      if kind == LcnCtlMethodKind.Create_module and o.code == ecOk:
        let made = LogosNSRuntimeControlCreateModuleResponse.decode(o.response)
        if made.isOk and
            made.get.kind ==
            LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module:
          let x = made.get.arm_Map_instance_module
          # [G969; plan §2.6, F4] An approved commitment binds the create: on a
          # mismatch the instance is retired before logosd answers the create,
          # and gets no automatic grant.
          let checked = checkCreated(currentPinManager(), x.module, x.instance)
          if checked.isErr and not instanceKnown(currentPinManager(), x.instance):
            # A replayed create whose answer names an instance an earlier
            # refusal retired. This Runtime drops a retired instance's create
            # keys (RUN-1028), so a replay makes a fresh instance, refused and
            # retired as the first; this answer is for a Runtime that kept the
            # key.
            refusedCreate = Opt.some(
              clipped(
                "create_module refused: an earlier create with this request key " &
                  "made " & x.instance & ", which was refused and retired; use a " &
                  "new request key"
              )
            )
          elif checked.isErr:
            let retired = retireCreated(s, x.instance)
            let tail =
              if retired.isOk:
                "; " & x.instance & " was retired"
              else:
                "; retiring " & x.instance & " failed (" & retired.error & ")"
            logWarn(
              "logosctl: create_module of " & x.module & " refused: " & checked.error &
                tail
            )
            refusedCreate =
              Opt.some(clipped("create_module refused: " & checked.error & tail))
          else:
            let plan = planned.get
            if plan.existing.isSome and plan.existing.get.backend != Opt.some(
              x.instance
            ):
              # [plan §2.2] One package, one app, one pair. [Fable's Stage 2
              # review, fix 4] Checked before any automatic grant is issued:
              # the instance is retired with none recorded for it.
              let retired = retireCreated(s, x.instance)
              let tail =
                if retired.isOk:
                  "; " & x.instance & " was retired"
                else:
                  "; retiring " & x.instance & " failed (" & retired.error & ")"
              refusedCreate = Opt.some(
                clipped(
                  "create_module refused: " & plan.app.get.package &
                    " already has its app's pair " & plan.existing.get.pair &
                    "; remove it first" & tail
                )
              )
            else:
              onInstanceCreated(currentPinManager(), x.instance)
              if plan.existing.isSome and
                  plan.existing.get.state.kind != LcnViewPairStateKind.Ready:
                # [Fable's Stage 2 review] A replay whose pair a failed pairing
                # (its undo failed too) or an unfinished removal left: the
                # answer says the view is not there.
                pairFailed = Opt.some(
                  clipped(
                    "create_module: " & x.instance & " was created and kept, but " &
                      "its view was not made: its app's pair " & plan.existing.get.pair &
                      " is " & (
                      if plan.existing.get.state.kind == LcnViewPairStateKind.Creating:
                        "left from a failed pairing; the next start removes it"
                      else:
                        "being removed; remove the app again, or the next start does"
                    )
                  )
                )
            if refusedCreate.isNone and plan.pair.len > 0:
              var view = Opt.none(string)
              let paired = completePairing(s, pinMgr, plan, x.instance, view)
              if paired.isErr:
                let undone = dropPair(s, pinMgr, plan.pair, view)
                let tail =
                  if undone.len == 0:
                    "; its view, grant and pair were undone"
                  else:
                    "; undoing them failed (" & undone & "), the next start finishes it"
                logWarn(
                  "logosctl: create_module of " & x.module & ": " & x.instance &
                    " is kept, but its view was not made: " & paired.error & tail
                )
                pairFailed = Opt.some(
                  clipped(
                    "create_module: " & x.instance & " was created and kept, but " &
                      "its view was not made: " & paired.error & tail
                  )
                )
      if pairing and planned.isOk and planned.get.pair.len > 0:
        # [plan §2.2 step 2] A create that made nothing, or was refused, leaves
        # no `creating` pair behind.
        let p = readViewPairs(pinMgr.sessionOf)
        if p.isOk:
          let i = p.get.find(planned.get.pair)
          if i >= 0 and p.get.pairs[i].state.kind == LcnViewPairStateKind.Creating:
            let undone = dropPair(s, pinMgr, planned.get.pair, p.get.pairs[i].view)
            if undone.len > 0:
              logWarn("logosctl: the creating pair " & planned.get.pair & ": " & undone)
      if target.isSome and report.undoable and not stopAccepted(o):
        # [IMPL-DECISION G564] Refused or unanswered after a preparation.
        let (module, instance) = target.get
        let u = undoPreparation(prep.get.runtimeId, module, instance)
        let why =
          if o.code == ecOk:
            "refused"
          else:
            $o.code
        logInfo(
          "logosctl: stop_module of " & instance & " was not accepted (" & why &
            "): undo: " & u.summary
        )
      elif prep.isSome and kind == LcnCtlMethodKind.Shutdown_runtime and report.available and
          shutdownRefused(o):
        # [IMPL-DECISION G563] No shutdown follows this phase.
        let e = endPreparation(prep.get.runtimeId, prep.get.graceMs)
        logInfo(
          "logosctl: shutdown_runtime was refused (" & $o.code &
            "): the preparation ends: " & e.summary
        )
      if refusedCreate.isSome:
        result = rcErrorReply(
          s.production, uint8(ord(ecInvalidParams)), refusedCreate, Opt.none(seq[byte])
        )
        outcome = $ecInvalidParams
      elif pairFailed.isSome:
        result = rcErrorReply(
          s.production, uint8(ord(ecModule)), pairFailed, Opt.none(seq[byte])
        )
        outcome = $ecModule
      else:
        if o.code == ecOk and
            kind in {LcnCtlMethodKind.Start_module, LcnCtlMethodKind.Recover_module}:
          let pv = decodeCbor(rc.params)
          if pv.isOk and pv.get.kind == ckMap:
            let mv = pv.get.lookup("module")
            let iv = pv.get.lookup("instance")
            let isCli =
              (mv.isSome and mv.get.kind == ckText and mv.get.text == CliModule) or
              (iv.isSome and iv.get.kind == ckText and iv.get.text == CliInstance)
            if isCli:
              syncLiveNodesOnCliStart(currentLiveConfigManager())
        result = replyOf(s, o)
        outcome = $o.code
    if pairing:
      pinMgr.unlockPairs()
  logInfo(
    "logosctl: " & what & " from uid " & $c.uid & " pid " & pidText(c.pid) & ": " &
      outcome & (if changed.len > 0: " (" & oneLine(changed) & ")"
    else: "")
  )

proc serve(s: ptr Server, worker: int, c: Conn) =
  var first = true
  while true:
    var closing = false
    withLock s.lock:
      closing = s.closing
      if not closing:
        s.reading[worker] = c.fd
    if closing:
      discard
        s.send(c.fd, refusedReply(s.production, LcnCtlRefusedReasonChoiceKind.Closing))
      return
    let frame = readFrame(c.fd, s.idleTimeoutMs)
    withLock s.lock:
      s.reading[worker] = -1
    if frame.isErr:
      if frame.error.kind == feTooLarge:
        logWarn(
          "logosctl: refused a frame from uid " & $c.uid & ": " & frame.error.message
        )
        discard s.send(
          c.fd,
          refusedReply(
            s.production, LcnCtlRefusedReasonChoiceKind.Too_large, frame.error.message
          ),
        )
      return
    if first:
      # [BCP l.393] No command before `_MODULE_init` returned.
      withLock s.lock:
        while not s.serving and not s.closing:
          wait(s.cond, s.lock)
      first = false
    let m = decodeMessage(frame.get).valueOr:
      logWarn(
        "logosctl: refused a frame from uid " & $c.uid & " pid " & pidText(c.pid) & ": " &
          reasonOf(error.reason)
      )
      discard s.send(c.fd, refusedReply(s.production, error.reason, error.message))
      return
    let reply = dispatch(s, m, c)
    if s.send(c.fd, reply).isErr:
      return

proc workerMain(arg: (ptr Server, int)) {.thread.} =
  let (s, worker) = arg
  while true:
    var c = Conn(fd: -1)
    withLock s.lock:
      while s.qLen == 0 and not s.closing:
        wait(s.cond, s.lock)
      if s.qLen > 0:
        c = s.queue[s.qHead]
        s.qHead = (s.qHead + 1) mod s.workers
        dec s.qLen
        inc s.inService
    if c.fd < 0:
      break
    serve(s, worker, c)
    withLock s.lock:
      dec s.inService
    when defined(windows):
      winGracefulClose(c.fd)
    else:
      discard fdClose(c.fd)
  releasePerThread()

proc admit(s: ptr Server, fd: cint) =
  ## [K20; BCP l.390, l.394] The owner's identity, or closed with nothing written.
  let peer = credOf(fd)
  if peer.isErr or not peer.get.isSameOwner:
    let who =
      if peer.isErr:
        "a connection whose credentials are unreadable (" & peer.error & ")"
      else:
        "a connection from " & peer.get.userText & " pid " &
          pidText(peer.get.pid.get(-1))
    discard fdClose(fd)
    s.logRefusal("refused " & who)
    return
  var verdict = 0 # 0 admitted, 1 busy, 2 closing
  withLock s.lock:
    if s.closing:
      verdict = 2
    elif s.qLen + s.inService >= s.workers:
      verdict = 1
    else:
      s.queue[(s.qHead + s.qLen) mod s.workers] =
        Conn(fd: fd, uid: peer.get.uid, pid: peer.get.pid.get(-1))
      inc s.qLen
      signal(s.cond)
  if verdict == 0:
    return
  let reason =
    if verdict == 1:
      LcnCtlRefusedReasonChoiceKind.Busy
    else:
      LcnCtlRefusedReasonChoiceKind.Closing
  discard s.send(fd, refusedReply(s.production, reason))
  when defined(windows):
    winGracefulClose(fd)
  else:
    discard fdClose(fd)

proc acceptMain(s: ptr Server) {.thread.} =
  when defined(posix):
    while true:
      var fds =
        [TPollfd(fd: s.listenFd, events: POLLIN), TPollfd(fd: s.wakeR, events: POLLIN)]
      let n = poll(addr fds[0], 2, -1)
      if n < 0:
        if errno == EINTR:
          continue
        logError("logosctl: poll: " & $strerror(errno))
        break
      if fds[1].revents != 0 or s.isClosing:
        break
      let fd = sockAccept(s.listenFd)
      if fd < 0:
        if not wouldBlock(fd):
          s.logRefusal("accept: " & $strerror(cint(-fd)))
        continue
      admit(s, fd)
  elif defined(windows):
    let acceptEv = winCreateEvent()
    if acceptEv == 0:
      logError("logosctl: CreateEvent failed")
    else:
      defer:
        discard winEventSelect(s.listenFd, 0'u, 0'i32)
        discard winCloseHandle(acceptEv)
      if winEventSelect(s.listenFd, acceptEv, WIN_FD_ACCEPT or WIN_FD_CLOSE) < 0:
        logError("logosctl: WSAEventSelect(FD_ACCEPT) failed")
      else:
        while not s.isClosing:
          while not s.isClosing:
            let fd = sockAccept(s.listenFd)
            if fd < 0:
              if not wouldBlock(fd):
                s.logRefusal("accept: " & errText(cint(-fd)))
              break
            admit(s, fd)
          if s.isClosing:
            break
          let idx = winWaitTwoHandles(s.wakeEv, acceptEv, WIN_INFINITE)
          if idx == 0 or idx < 0:
            break
          discard winEnumEvents(s.listenFd, acceptEv, nil, nil, nil, nil, nil)
  releasePerThread()

# Init and destroy -------------------------------------------------------------------

proc fail(message: string): Result[CtlServer, InvocationFailure] =
  logError("logosctl: cannot start: " & message)
  err(failure(ecModule, message))

when defined(windows):
  type BoundSocket = tuple[fd: cint, volSerial: uint64, fileId: array[16, byte]]
else:
  type BoundSocket = tuple[fd: cint, dev: uint64, ino: uint64]

proc bindSocket(path: string): Result[BoundSocket, string] =
  ## [IMPL] The socket at `path`, 0600 (Windows: protected self-only DACL),
  ## listening. Anything already there is refused, never followed or removed:
  ## `run/` was emptied at start.
  when defined(posix):
    if not fitsSunPath(path):
      return err(path & " does not fit sun_path (" & $(sunPathMax() - 1) & " bytes)")
    var st: StatInfo
    if lstatPath(cstring(path), addr st) == 0:
      return err(path & " already exists")
    let fd = unixSocket()
    if fd < 0:
      return err("socket: " & $strerror(cint(-fd)))
    let b = sockBind(fd, cstring(path))
    if b < 0:
      discard fdClose(fd)
      return err(path & ": bind: " & $strerror(cint(-b)))
    if chmod(cstring(path), Mode(SocketMode)) != 0:
      let e = $strerror(errno)
      discard unlink(cstring(path))
      discard fdClose(fd)
      return err(path & ": chmod: " & e)
    if lstatPath(cstring(path), addr st) != 0 or not st.isSocket:
      discard fdClose(fd)
      return err(path & " is not the socket just bound")
    let l = sockListen(fd, Backlog)
    if l < 0:
      discard unlink(cstring(path))
      discard fdClose(fd)
      return err(path & ": listen: " & $strerror(cint(-l)))
    ok((fd, st.dev, st.ino))
  elif defined(windows):
    if not unixStreamSupported():
      return err("unix-stream is not supported on this Windows build")
    if not fitsSunPath(path):
      return err(path & " does not fit sun_path (" & $(sunPathMax() - 1) & " bytes)")
    if winEntryExists(path):
      return err(path & " already exists")
    let fd = unixSocket()
    if fd < 0:
      return err("socket: " & errText(cint(-fd)))
    let b = sockBind(fd, cstring(path))
    if b < 0:
      discard fdClose(fd)
      return err(path & ": bind: " & errText(cint(-b)))
    var errBuf: array[256, char]
    if winProtectPath(cstring(path), 0'i32, addr errBuf[0], cint(errBuf.len)) < 0:
      let e = $cast[cstring](addr errBuf[0])
      discard winDeleteFile(cstring(path))
      discard fdClose(fd)
      return err(path & ": protect: " & e)
    var info: WinFileInfo
    if winFileInfo(cstring(path), addr info) < 0 or info.is_af_unix == 0 or
        info.is_owner_self == 0:
      discard winDeleteFile(cstring(path))
      discard fdClose(fd)
      return err(path & " is not the socket just bound")
    let l = sockListen(fd, Backlog)
    if l < 0:
      discard winDeleteFile(cstring(path))
      discard fdClose(fd)
      return err(path & ": listen: " & errText(cint(-l)))
    ok((fd, info.vol_serial, info.file_id))
  else:
    err("logosctl's socket is not supported on this platform")

proc unlinkOwn(s: ptr Server) =
  ## Removes the socket if it is still the one bound.
  when defined(posix):
    let path = textOf(s.path)
    var st: StatInfo
    if lstatPath(cstring(path), addr st) == 0 and st.isSocket and st.dev == s.dev and
        st.ino == s.ino:
      discard unlink(cstring(path))
  elif defined(windows):
    let path = textOf(s.path)
    var info: WinFileInfo
    if winFileInfo(cstring(path), addr info) == 0 and info.is_af_unix != 0 and
        info.vol_serial == s.volSerial and info.file_id == s.fileId:
      discard winDeleteFile(cstring(path))

proc freeServer(s: ptr Server) =
  free(s.path)
  free(s.version)
  if s.queue != nil:
    deallocShared(s.queue)
  if s.reading != nil:
    deallocShared(s.reading)
  if s.workerThreads != nil:
    deallocShared(s.workerThreads)
  if s.creating != nil:
    for i in 0 ..< s.workers:
      free(s.creating[i])
    deallocShared(s.creating)
  deinitLock(s.pinGate)
  deinitCond(s.cond)
  deinitLock(s.lock)
  deallocShared(s)

proc stop(s: ptr Server) =
  ## Ends every thread the server started; see the module's doc.
  withLock s.lock:
    s.closing = true
    for i in 0 ..< s.workers:
      if s.reading[i] >= 0:
        when defined(posix):
          discard shutdown(SocketHandle(s.reading[i]), SHUT_RDWR)
        elif defined(windows):
          discard shutdownBoth(s.reading[i])
    broadcast(s.cond)
  unlinkOwn(s)
  when defined(posix):
    var one = [byte(1)]
    discard write(s.wakeW, addr one[0], 1)
  elif defined(windows):
    if s.wakeEv != 0:
      discard winSetEvent(s.wakeEv)
  if s.acceptStarted:
    joinThread(s.acceptThread)
  for i in 0 ..< s.started:
    joinThread(s.workerThreads[i])
  if s.checksStarted:
    joinThread(s.checksThread)
  withLock s.lock:
    while s.extCalls > 0:
      wait(s.cond, s.lock)
    while s.qLen > 0:
      discard fdClose(s.queue[s.qHead].fd)
      s.qHead = (s.qHead + 1) mod s.workers
      dec s.qLen
  discard fdClose(s.listenFd)
  when defined(posix):
    discard fdClose(s.wakeR)
    discard fdClose(s.wakeW)
  elif defined(windows):
    if s.wakeEv != 0:
      discard winCloseHandle(s.wakeEv)
      s.wakeEv = 0

const
  ChecksEndMs* = 5_000
    ## [IMPL; v0.6.1 review M1] how long logosd's Loader-loss exit waits for
    ## the start's checks to return
  ChecksPollMs = 10

var
  liveLock: Lock
  liveServer: ptr Server ## the instance's, from its init to its destroy

initLock(liveLock)

proc ctlRcInvoke*(
    methodName: string, params: seq[byte], deadlineMs: int
): RcCallOutcome {.nimcall, gcsafe, raises: [].} =
  ## [G1245] Thread-safe in-process Runtime Control invocation through
  ## `logosctl`'s own S3 binding (used by `GroupRecoveryCoordinator`).
  ## Ref-counted via `s.extCalls` so `destroyModule` never frees `s` mid-call.
  var s: ptr Server = nil
  withLock liveLock:
    if liveServer != nil:
      withLock liveServer.lock:
        if not liveServer.closing:
          inc liveServer.extCalls
          s = liveServer
  if s == nil:
    return RcCallOutcome(code: ecNotReady, message: Opt.some("logosctl is not serving"))
  let o = rcCall(s, methodName, params, deadlineMs, cancelAtClose = true)
  withLock s.lock:
    dec s.extCalls
    broadcast(s.cond)
  result.code = o.code
  result.response = o.response
  if o.message.isSome:
    result.message = Opt.some(o.message.get)

proc endStartChecks*(waitMs = ChecksEndMs): bool =
  ## [IMPL; v0.6.1 review M1; G302] logosd's exit after a Loader loss destroys
  ## no module, so `stop` never joins the start's checks: a thread of theirs
  ## that had returned was left unjoined, a leak ThreadSanitizer reports at
  ## the exit. This tells the checks to end, as a destroy does, and joins
  ## their thread once it has returned, waiting at most `waitMs`.
  ##
  ## Told, the checks see it within one wait slice (100 ms at most) and cancel
  ## a call in flight. What they cannot cut short: a cancelled call's answer,
  ## which the Runtime's thread gives (still running, as logosd destroys
  ## nothing; the call's deadline, 60 s, bounds it otherwise), and the view
  ## pairs' lock (`lockPairs`), which a worker holds across its own calls. So
  ## `waitMs` bounds the exit. False when their thread has not returned by
  ## then: it ends with the process, as the accept thread and the workers do.
  ## True when there are none to end.
  withLock liveLock:
    let s = liveServer
    if s == nil or not s.checksStarted:
      return true
    withLock s.lock:
      s.checksEnd = true
    let until = getMonoTime() + initDuration(milliseconds = waitMs)
    while true:
      var done = false
      withLock s.lock:
        done = s.checksDone
      if done:
        break
      if getMonoTime() >= until:
        return false
      sleep(ChecksPollMs)
    joinThread(s.checksThread)
    s.checksStarted = false # `stop` does not join it again
  true

proc initModule(
    _: type CtlServer, init: ModuleInit
): Result[CtlServer, InvocationFailure] =
  when defined(lcnTestHooks):
    closingSeen.store(false)
  let p = presentation().valueOr:
    return fail("no presentation: the logosctl module runs only under logosd")
  checkBinding(init.services.runtimeControl).isOkOr:
    return fail("the Runtime Control binding: " & $error)
  if p.workers < 1:
    return fail("no workers")
  let bound = bindSocket(p.socketPath).valueOr:
    return fail(error)
  let fd = bound.fd
  when defined(posix):
    var pipeFds: array[2, cint]
    if pipe(pipeFds) != 0:
      let e = $strerror(errno)
      discard unlink(cstring(p.socketPath))
      discard fdClose(fd)
      return fail("pipe: " & e)
    for f in pipeFds:
      discard fcntl(f, F_SETFD, FD_CLOEXEC)
  elif defined(windows):
    let wakeEv = winCreateEvent()
    if wakeEv == 0:
      discard winDeleteFile(cstring(p.socketPath))
      discard fdClose(fd)
      return fail("cannot create wake event")
  let s = cast[ptr Server](allocShared0(sizeof(Server)))
  initLock(s.lock)
  initCond(s.cond)
  initLock(s.pinGate)
  s.rc = init.services.runtimeControl
  s.listenFd = fd
  when defined(posix):
    s.dev = bound.dev
    s.ino = bound.ino
    s.wakeR = pipeFds[0]
    s.wakeW = pipeFds[1]
  elif defined(windows):
    s.volSerial = bound.volSerial
    s.fileId = bound.fileId
    s.wakeEv = wakeEv
    s.wakeR = -1
    s.wakeW = -1
  s.path = share(p.socketPath)
  s.version = share(p.version)
  s.production = p.production
  s.trustRevision = p.trustRevision
  s.startedAtMs = p.startedAtMs
  s.idleTimeoutMs = p.idleTimeoutMs
  s.workers = p.workers
  s.queue = cast[ptr UncheckedArray[Conn]](allocShared0(sizeof(Conn) * p.workers))
  s.reading = cast[ptr UncheckedArray[cint]](allocShared0(sizeof(cint) * p.workers))
  for i in 0 ..< p.workers:
    s.reading[i] = -1
  s.creating =
    cast[ptr UncheckedArray[SharedBuf]](allocShared0(sizeof(SharedBuf) * p.workers))
  s.workerThreads = cast[ptr UncheckedArray[Thread[(ptr Server, int)]]](allocShared0(
    sizeof(Thread[(ptr Server, int)]) * p.workers
  ))
  s.lastRefusal = getMonoTime() - initDuration(seconds = 2)
  try:
    createThread(s.acceptThread, acceptMain, s)
    s.acceptStarted = true
    for i in 0 ..< p.workers:
      createThread(s.workerThreads[i], workerMain, (s, i))
      inc s.started
  except ResourceExhaustedError as e:
    stop(s)
    freeServer(s)
    return fail("cannot start a thread: " & e.msg)
  when defined(lcnTestHooks):
    while initHeld.load:
      initWaiting.store(true)
      sleep(5)
    initWaiting.store(false)
  try:
    createThread(s.checksThread, startChecksMain, s)
    s.checksStarted = true
  except ResourceExhaustedError as e:
    logWarn("logosctl: the start's checks did not run: " & e.msg)
  withLock liveLock:
    liveServer = s
  withLock s.lock:
    s.serving = true # [BCP l.393] init's last step
    broadcast(s.cond)
  logInfo("logosctl: serving " & p.socketPath)
  ok(CtlServer(s: s))

proc destroyModule(m: CtlServer) =
  if m.s != nil:
    withLock liveLock:
      if liveServer == m.s:
        liveServer = nil
    stop(m.s)
    freeServer(m.s)
    m.s = nil

exportLogosctl(CtlServer)

proc ctlStaticSymbols*(): seq[(string, pointer)] =
  ## The `logosctl` binding's symbols, for `runtimeRegisterBinding`.
  logosctlStaticSymbols()

{.pop.}
