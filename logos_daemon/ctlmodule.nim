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

import std/[atomics, locks, monotimes, os, times]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/base/[entry, perthread, testhooks]
import logos_sdk_common/iface/outcome
from logos_sdk/kit/rcclient import checkBinding, `$`
import logos_core/runtime/bell, logos_sdk_common/contracts/rc_types
import logos_core/transport/io/[peercred, sock]
from logos_core/orchestration import
  prepareForStop, prepareForShutdown, undoPreparation, endPreparation
import
  ./[
    config, ctlwire, hoststats, logging, logosctl_kit, packagepins, pmreload, preparing
  ]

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
  pmReloaderRef: Atomic[pointer]

initLock(handoffLock)

proc setPinManager*(mgr: PinManager) =
  ## [5-8] logosd's pin & auto-grant manager handoff, before `runtimeStart`.
  pinManagerRef.store(cast[pointer](mgr))

proc clearPinManager*() =
  pinManagerRef.store(nil)

proc currentPinManager(): PinManager =
  cast[PinManager](pinManagerRef.load)

proc setPmReloader*(rel: PmReloader) =
  ## [IMPL-DECISION G966] logosd's online PM reloader handoff, before `runtimeStart`.
  pmReloaderRef.store(cast[pointer](rel))

proc clearPmReloader*() =
  pmReloaderRef.store(nil)

proc currentPmReloader(): PmReloader =
  cast[PmReloader](pmReloaderRef.load)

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
    reading: ptr UncheckedArray[cint]
      ## per worker: a connection awaiting a request, or -1
    serving, closing: bool
    acceptThread: Thread[ptr Server]
    workerThreads: ptr UncheckedArray[Thread[(ptr Server, int)]]
    started: int ## worker threads started
    acceptStarted: bool
    checksThread: Thread[ptr Server] ## [G969] the start's checks
    checksStarted: bool
    lastRefusal: MonoTime
    quiet: int ## refusals not logged since the last line

  CtlServer* = ref object ## The module instance.
    s: ptr Server

proc isClosing(s: ptr Server): bool =
  withLock s.lock:
    result = s.closing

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

proc checkStartTarget(
    s: ptr Server, kind: LcnCtlMethodKind, params: seq[byte]
): Result[void, string] =
  ## [G969] A start or a recovery through `logosctl` of an instance whose
  ## module's pin carries an approved root: its verified handoff must carry
  ## that commitment. Bytes that do not decode are the Runtime's to refuse.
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

proc startChecksMain(s: ptr Server) {.thread.} =
  ## [G969; Fable's basecamp-stage2-points §5.4 finding 1] At each logosd
  ## start, every instance of a module whose pin carries an approved root and
  ## whose verified handoff carries another commitment is stopped and retired:
  ## a refused create whose retirement failed, or a crash between a create and
  ## its check, leaves one. Off the start's path: a stuck host delays only this.
  {.cast(gcsafe).}:
    let mgr = currentPinManager()
    if mgr == nil:
      return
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
            "logosctl: start check: " & instance & " of " & module & ": " &
              checked.error & "; retiring it failed (" & gone.error &
              "); logosctl refuses to start it"
          )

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

proc dispatch(s: ptr Server, m: LcnCtlMessage, c: Conn): LcnCtlReply =
  ## [G296; BCP l.397] One command, one call; the request bytes are the
  ## shell's, the call the module's own. [G568] A stop or a shutdown is
  ## prepared first when the deployment configured preparations.
  delay(s)
  var what, outcome: string
  case m.command.kind
  of LcnCtlCommandKind.lcn_Ctl_info_command:
    what = "daemon-info"
    (result, outcome) = daemonInfo(s)
  of LcnCtlCommandKind.lcn_Ctl_pin_command:
    let pin = m.command.arm_lcn_Ctl_pin_command
    what = "set-package-pin"
    let mgr = currentPinManager()
    let pr = setRuntimePin(
      mgr, pin.module, pin.package, pin.version, c.uid, c.pid,
      pin.expected_manifest_root,
    )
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
    let cr = clearRuntimePin(currentPinManager(), cp.module, c.uid, c.pid)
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
    let rr = revokeAutoGrants(
      currentPinManager(), rg.instance.get(""), rg.package.get(""), c.uid, c.pid
    )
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
        # 1. Unload package_manager before persisting any disk state.
        let stopped = stopPmToUnloaded(s)
        if stopped.isErr:
          let (code, msg) = stopped.error
          result = rcErrorReply(
            s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte])
          )
          outcome = $code
        else:
          # 2. Persist trust.cbor only after unloaded; the mark comes after the
          #    swap (Fable's replaceProtected review, finding 4).
          let persisted = persistTrustPlan(rel, p)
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
            # 3. Swap protected input; put the previous trust.cbor back if the swap fails.
            let applied = applyProtectedInput(rel, p.pmInputBytes)
            if applied.isErr:
              var note = ""
              rollbackTrustPlan(rel, p).isOkOr:
                note =
                  "; trust.cbor could not be put back (" & error &
                  "): the file on disk is revision " & $p.revision &
                  ", which the next start applies, and online reloads are refused until then"
              let (code, msg) = applied.error
              result = rcErrorReply(
                s.production,
                uint8(ord(code)),
                Opt.some(failedReload(s, msg & note)),
                Opt.none(seq[byte]),
              )
              outcome = $code
            else:
              # 4. Commit in-memory state immediately after protected input swap succeeds,
              #    before restarting package_manager so a start error never wedges retries.
              commitTrustReload(rel, p.trustBytes, p.pmInputBytes)
              withLock s.lock:
                s.trustRevision = p.revision
              # 5. Advance the mark. A failure leaves a newer file with an older
              #    mark, which the next start accepts as an advance.
              markTrustPlan(rel, p).isOkOr:
                logInfo(
                  "logosctl: reload-package-trust: revision " & $p.revision &
                    " is in force, but trust-mark.cbor was not advanced (" & error &
                    "); the next start advances it"
                )
              let started = startPmToReady(s)
              if started.isErr:
                let (code, msg) = started.error
                result = rcErrorReply(
                  s.production, uint8(ord(code)), Opt.some(msg), Opt.none(seq[byte])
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
      let plan = prepareCatalogReload(rel, rcCmd.storage, rcCmd.`object`, rcCmd.digest)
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
            # 3. Swap protected input; roll back daemon-config.cbor if swap fails.
            let applied = applyProtectedInput(rel, p.pmInputBytes)
            if applied.isErr:
              var note = ""
              rollbackCatalogPlan(rel, p).isOkOr:
                note =
                  "; daemon-config.cbor could not be put back (" & error &
                  "): it names the new catalog pin, which the next start applies"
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
  of LcnCtlCommandKind.lcn_Ctl_rc_command:
    let rc = m.command.arm_lcn_Ctl_rc_command
    let kind = rc.`method`.kind
    what = methodName(kind)
    # [G967 on; plan §2.5] A package instance's permission settings are limited
    # to what its verified manifest requests.
    let permChecked =
      if kind == LcnCtlMethodKind.Update_permission_settings:
        checkPermissionUpdate(currentPinManager(), rc.params)
      else:
        Result[void, string].ok()
    # [G969] An instance nobody approved is never started through logosctl.
    let startChecked =
      if kind in {LcnCtlMethodKind.Start_module, LcnCtlMethodKind.Recover_module}:
        checkStartTarget(s, kind, rc.params)
      else:
        Result[void, string].ok()
    if permChecked.isErr:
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
    else:
      let deadline =
        clamp(int(rc.deadline_ms.get(uint32(MaxDeadlineMs))), 1, MaxDeadlineMs)
      if kind == LcnCtlMethodKind.Create_module:
        ensureReplayed(currentPinManager())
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
      let o = rcCall(
        s,
        what,
        rc.params,
        deadline,
        cancelAtClose = kind != LcnCtlMethodKind.Shutdown_runtime,
      )
      var refusedCreate = Opt.none(string)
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
            # A create replayed with its request key names the instance an
            # earlier refusal retired.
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
            onInstanceCreated(currentPinManager(), x.instance)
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
      else:
        result = replyOf(s, o)
        outcome = $o.code
  logInfo(
    "logosctl: " & what & " from uid " & $c.uid & " pid " & pidText(c.pid) & ": " &
      outcome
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
  withLock s.lock:
    s.serving = true # [BCP l.393] init's last step
    broadcast(s.cond)
  logInfo("logosctl: serving " & p.socketPath)
  ok(CtlServer(s: s))

proc destroyModule(m: CtlServer) =
  if m.s != nil:
    stop(m.s)
    freeServer(m.s)
    m.s = nil

exportLogosctl(CtlServer)

proc ctlStaticSymbols*(): seq[(string, pointer)] =
  ## The `logosctl` binding's symbols, for `runtimeRegisterBinding`.
  logosctlStaticSymbols()

{.pop.}
