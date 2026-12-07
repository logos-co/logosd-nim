## The basecamp_bridge / basecamp_inspector module (Basecamp Migration Phase 0B;
## §1A.2; BC-C1, BC-C2, BC-C10; BOOTSTRAP l.389-395).
##
## A consumer-only `hosted_dynamic(placement: "process")` module compiled with
## `--mm:orc` ([G277] marked-contract requirement). It binds `<session>/run/basecamp.sock`
## (or `basecamp-inspector.sock` in inspector mode), verifies owner UID / Windows
## SID before reading a byte, and multiplexes app sessions, async calls, call
## cancellations, invocation-scoped progress events, route subscriptions, and
## shell-only admin operations over `logos-core-nim.ui-bridge.v1`.
##
## Security invariants:
## - [BC-C1] `LogosRouteHandle`, `route_id`, and one-time 256-bit route tickets
##   never cross `basecamp.sock`; only opaque uint64 handles do.
## - [BC-C2] In `"bridge"` mode, `open_session` strictly enforces 1:1
##   `app_id -> <app>_backend` routing, forbids reserved/system targets, forbids
##   rebinding an `app_id` to another module, and separates app-view connections
##   from shell `admin_op` connections. In `"inspector"` mode
##   (`basecamp_inspector`), shell Module Inspector traffic runs under its own
##   dedicated Runtime principal.
## - [BC-C10] Raw inbound frame buffers are wiped after CBOR decode; `params_cbor`
##   is wiped immediately after `prepare_call`; response buffers are wiped in
##   shared memory (`freeWiped`); and when `sensitive: true` or the contract
##   method is marked `_sensitive`, outbound payload and wire frame buffers are
##   zero-wiped immediately after transmission.

{.push raises: [], gcsafe.}

import std/[atomics, locks, monotimes, sets, strutils, sysrand, tables, times]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/base/[entry, hex, perthread, testhooks, wipe]
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, names, outcome, provider, surface]
import logos_sdk/codegen/kitrt
from logos_sdk/kit/rcclient import checkBinding, `$`
import logos_core/runtime/bell
import logos_core/transport/io/[peercred, sock]
import ../logging
from ../ctlwire import isSameOwner, userText, peerOf
import ./[basecamp_bridge_configuration_types, basecamp_bridge_kit, wire]

when defined(posix):
  import std/posix except Stat
elif defined(windows):
  import ../winutil

export results

testHooksMarker("basecamp_bridge")

const
  Backlog = 64
  SocketMode = 0o600
  RefusalLogEveryMs = 1_000
  MaxConnections* = 64
  MaxSessionsPerConn* = 128
  MaxOutQueue = 2048
  MaxOutQueueBytes = 32 * 1024 * 1024
  MaxSubQueued = 1024 ## [G339] bounded per-subscription delivery cap
  DefaultCallTimeoutMs = 30_000'u64
  MaxCallTimeoutMs = 300_000'u64
  RcCallTimeoutMs = 60_000
  MaxListPages = 64
  RequestKeyPrefix = "ub-"

  BridgeReservedModules* = [
    "logos_module_loader", "logos_capability_authority", "logosctl", "lcn_call",
    "lcn_orchestrator", "logos_package_manager", "basecamp_bridge", "basecamp_inspector",
  ]

  AllowedAdminRcMethods* = [
    "get_self", "list_modules", "list_routes", "get_readiness", "get_execution_summary",
    "get_permission_settings", "describe_provider",
  ]

  AllowedAdminCaMethods* = ["issue_grant", "revoke_grant", "list_grants"]

# Shared memory helpers --------------------------------------------------------------

type SharedBuf = object
  data: ptr UncheckedArray[byte]
  len: int

proc shareRaw(p: pointer, len: int): SharedBuf =
  if len > 0 and p != nil:
    result.data = cast[ptr UncheckedArray[byte]](allocShared(len))
    copyMem(result.data, p, len)
    result.len = len

proc share(s: string): SharedBuf =
  if s.len > 0:
    shareRaw(unsafeAddr s[0], s.len)
  else:
    SharedBuf()

proc share(b: openArray[byte]): SharedBuf =
  if b.len > 0:
    shareRaw(unsafeAddr b[0], b.len)
  else:
    SharedBuf()

proc textOf(b: SharedBuf): string =
  result = newString(b.len)
  if b.len > 0:
    copyMem(addr result[0], b.data, b.len)

proc bytesOf(b: SharedBuf): seq[byte] =
  result = newSeq[byte](b.len)
  if b.len > 0:
    copyMem(addr result[0], b.data, b.len)

proc free(b: var SharedBuf) =
  freeWiped(b.data, b.len)
  b = SharedBuf()

func ptrOf(b: openArray[byte]): ptr UncheckedArray[uint8] =
  if b.len == 0:
    nil
  else:
    cast[ptr UncheckedArray[uint8]](unsafeAddr b[0])

# BC-C2 target binding validation ----------------------------------------------------

func isValidAppId*(appId: string): bool =
  if appId.len == 0 or appId.len > 128:
    return false
  for c in appId:
    if c notin {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '_', '-', '.'}:
      return false
  true

func expectedBackendForApp*(appId: string): string =
  ## Canonical `<app>_backend` derivation for [BC-C2].
  let norm = appId.toLowerAscii().replace('-', '_').replace('.', '_')
  if norm.endsWith("_backend"):
    norm
  else:
    norm & "_backend"

func validateAppTarget*(
    inspectorMode: bool,
    appId, targetModule: string,
    allowedTargets: openArray[BasecampBridgeAppTarget] = [],
): Result[void, string] =
  ## [BC-C2] Enforces strict 1:1 `app_id -> target_module` binding in `"bridge"`
  ## mode and validates target names in `"inspector"` mode.
  if not isValidAppId(appId):
    return err("invalid app_id")
  if targetModule.len == 0 or targetModule.len > 64:
    return err("invalid target_module")
  if targetModule.startsWith("logos_") or targetModule in BridgeReservedModules:
    if not inspectorMode:
      return err(
        "target_module " & targetModule &
          " is reserved and cannot be opened as an app session"
      )
  checkModuleName(targetModule, system = targetModule.startsWith("logos_")).isOkOr:
    return err("invalid target_module " & targetModule & ": " & error)
  if inspectorMode:
    return ok()
  for entry in allowedTargets:
    if entry.app_id == appId:
      if entry.target_module == targetModule:
        return ok()
      return err(
        "app_id " & appId & " is restricted to target_module " & entry.target_module &
          ", not " & targetModule
      )
  let expected = expectedBackendForApp(appId)
  if targetModule != expected:
    return err(
      "app_id " & appId & " may only open its 1:1 backend " & expected & ", not " &
        targetModule
    )
  ok()

# Test hooks -------------------------------------------------------------------------

var credFn: Atomic[pointer]

when defined(lcnTestHooks):
  proc setCredOfForTests*(f: CredFn) =
    credFn.store(cast[pointer](f))

proc credOf(fd: cint): Result[Peer, string] =
  let f = credFn.load
  if f.isNil:
    peerOf(fd)
  else:
    cast[CredFn](f)(fd)

# Async RC call helper (synchronous wait on connection worker thread) ----------------

type
  RcSlot = object
    bell: Bell
    lock: Lock
    done: bool
    code: ErrorCode
    response, message, detail: SharedBuf
    hasMessage, hasDetail: bool

  RcOutcome = object
    code: ErrorCode
    response: seq[byte]
    message: Opt[string]
    detail: Opt[seq[byte]]

proc onRcComplete(
    userData: pointer,
    status: LogosResult,
    response: ptr UncheckedArray[uint8],
    responseLen: csize_t,
    owner: LogosResponseOwner,
) {.lcnCallback.} =
  let slot = cast[ptr RcSlot](userData)
  var code = ecOk
  var resp, msg, det: SharedBuf
  var hasM, hasD = false
  var st = checkOutcome(status, completionShape(response, responseLen, owner))
  if st.isErr:
    code = st.error.code
    if st.error.message.isSome and st.error.message.get.len > 0:
      msg = share(st.error.message.get)
      hasM = true
    if st.error.detail.isSome and st.error.detail.get.len > 0:
      det = share(st.error.detail.get)
      hasD = true
    wipe(st.eResultPrivate)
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

proc rcCallSync(
    rc: ptr LogosRuntimeControlBinding,
    bare: string,
    params: openArray[byte],
    timeoutMs: int,
    closing: ptr Atomic[bool],
): RcOutcome =
  let slot = cast[ptr RcSlot](allocShared0(sizeof(RcSlot)))
  initLock(slot.lock)
  slot.bell = newBell()
  defer:
    free(slot.response)
    free(slot.message)
    free(slot.detail)
    freeBell(slot.bell)
    deinitLock(slot.lock)
    deallocShared(slot)

  var call = LogosAsyncCall()
  var options = LogosAsyncOptions(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncOptions)),
    hasTimeout: true,
    timeoutMs: uint64(max(timeoutMs, 1)),
  )
  var callbacks = LogosAsyncCallbacks(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncCallbacks)),
    complete: onRcComplete,
    userData: slot,
  )
  let r = rc.vtable.prepareCall(
    rc,
    cstring(bare),
    ptrOf(params),
    csize_t(params.len),
    addr options,
    addr callbacks,
    addr call,
  )
  let shaped = checkOutcome(r, handleShape(call.vtable, call.state))
  if shaped.isErr:
    if int64(r.code) == 0 and call.vtable != nil and call.state != nil and
        checkAsyncCall(addr call).isOk:
      call.vtable.release(addr call)
    return RcOutcome(
      code: shaped.error.code,
      message: shaped.error.message,
      detail: shaped.error.detail,
    )
  let checked = checkAsyncCall(addr call)
  if checked.isErr:
    return RcOutcome(
      code: checked.error.code,
      message: checked.error.message,
      detail: checked.error.detail,
    )
  call.vtable.submit(addr call)
  var cancelled = false
  while true:
    var done = false
    withLock slot.lock:
      done = slot.done
    if done:
      break
    if closing != nil and closing[].load and not cancelled:
      call.vtable.cancel(addr call)
      cancelled = true
    slot.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = 50)))
  call.vtable.release(addr call)
  result = RcOutcome(code: slot.code, response: bytesOf(slot.response))
  if slot.hasMessage:
    result.message = Opt.some(textOf(slot.message))
  if slot.hasDetail:
    result.detail = Opt.some(bytesOf(slot.detail))

proc routeCallSync(
    route: ptr LogosRouteHandle,
    bare: string,
    params: openArray[byte],
    timeoutMs: int,
    closing: ptr Atomic[bool],
): RcOutcome =
  let slot = cast[ptr RcSlot](allocShared0(sizeof(RcSlot)))
  initLock(slot.lock)
  slot.bell = newBell()
  defer:
    free(slot.response)
    free(slot.message)
    free(slot.detail)
    freeBell(slot.bell)
    deinitLock(slot.lock)
    deallocShared(slot)

  var call = LogosAsyncCall()
  var options = LogosAsyncOptions(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncOptions)),
    hasTimeout: true,
    timeoutMs: uint64(max(timeoutMs, 1)),
  )
  var callbacks = LogosAsyncCallbacks(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncCallbacks)),
    complete: onRcComplete,
    userData: slot,
  )
  let r = route.vtable.prepareCall(
    route,
    cstring(bare),
    ptrOf(params),
    csize_t(params.len),
    addr options,
    addr callbacks,
    addr call,
  )
  let shaped = checkOutcome(r, handleShape(call.vtable, call.state))
  if shaped.isErr:
    if int64(r.code) == 0 and call.vtable != nil and call.state != nil and
        checkAsyncCall(addr call).isOk:
      call.vtable.release(addr call)
    return RcOutcome(
      code: shaped.error.code,
      message: shaped.error.message,
      detail: shaped.error.detail,
    )
  let checked = checkAsyncCall(addr call)
  if checked.isErr:
    return RcOutcome(
      code: checked.error.code,
      message: checked.error.message,
      detail: checked.error.detail,
    )
  call.vtable.submit(addr call)
  var cancelled = false
  while true:
    var done = false
    withLock slot.lock:
      done = slot.done
    if done:
      break
    if closing != nil and closing[].load and not cancelled:
      call.vtable.cancel(addr call)
      cancelled = true
    slot.bell.wait(Opt.some(getMonoTime() + initDuration(milliseconds = 50)))
  call.vtable.release(addr call)
  result = RcOutcome(code: slot.code, response: bytesOf(slot.response))
  if slot.hasMessage:
    result.message = Opt.some(textOf(slot.message))
  if slot.hasDetail:
    result.detail = Opt.some(bytesOf(slot.detail))

proc makeRequestKey(): Result[string, string] =
  var b: array[16, byte]
  if not urandom(b):
    return err("no OS randomness for request key")
  ok(RequestKeyPrefix & toHex(b))

# Outbound queue (shared-heap, lock-free-callback-safe) ------------------------------

type
  OutKind = enum
    okCallComplete
    okScopedEvent
    okEventPush
    okSubEnded
    okSessionEnded

  OutNode = object
    kind: OutKind
    id: uint64 ## req_id / sub_id / session_id
    handleSubId: LogosSubscriptionId ## raw binding sub id (for okSubEnded lookup)
    code: uint8
    sensitive: bool
    eventName: SharedBuf
    payload: SharedBuf
    message: SharedBuf
    detail: SharedBuf
    hasPayload, hasMessage, hasDetail: bool
    next: ptr OutNode

  ConnRole = enum
    crNone
    crApp
    crAdmin

  OutHubObj = object
    lock: Lock
    head, tail: ptr OutNode
    count, bytes: int
    closed: bool
    when defined(posix):
      wakeR, wakeW: cint
    elif defined(windows):
      wakeEv: uint

  OutHub = ptr OutHubObj

  CallCbCtx = object
    hub: OutHub
    reqId: uint64
    sensitive: bool

  SubCbCtx = object
    hub: OutHub
    subId: uint64
    scoped: bool
    reqId: uint64
    eventName: SharedBuf
    queued: Atomic[int]
    overflowed: Atomic[bool]

  RouteCbCtx = object
    hub: OutHub
    sessionId: uint64

proc freeOutNode(n: ptr OutNode) =
  if n == nil:
    return
  free(n.eventName)
  free(n.payload)
  free(n.message)
  free(n.detail)
  deallocShared(n)

proc pokeHub(h: OutHub) =
  when defined(posix):
    if h.wakeW >= 0:
      var one = 1'u8
      discard posix.write(h.wakeW, addr one, 1)
  elif defined(windows):
    if h.wakeEv != 0:
      discard winSetEvent(h.wakeEv)

proc pushOut(h: OutHub, node: ptr OutNode): bool =
  let sz = node.payload.len + node.message.len + node.detail.len + node.eventName.len
  var accepted = false
  withLock h.lock:
    if not h.closed and (
      node.kind in {okCallComplete, okSessionEnded, okSubEnded} or
      (h.count < MaxOutQueue and h.bytes + sz <= MaxOutQueueBytes)
    ):
      node.next = nil
      if h.tail == nil:
        h.head = node
        h.tail = node
      else:
        h.tail.next = node
        h.tail = node
      inc h.count
      h.bytes += sz
      accepted = true
  if accepted:
    pokeHub(h)
  else:
    freeOutNode(node)
  accepted

proc popOut(h: OutHub): ptr OutNode =
  withLock h.lock:
    result = h.head
    if result != nil:
      h.head = result.next
      if h.head == nil:
        h.tail = nil
      dec h.count
      let sz =
        result.payload.len + result.message.len + result.detail.len +
        result.eventName.len
      h.bytes = max(0, h.bytes - sz)
      result.next = nil

proc newOutHub(): Result[OutHub, string] =
  let h = cast[OutHub](allocShared0(sizeof(OutHubObj)))
  initLock(h.lock)
  when defined(posix):
    var fds: array[2, cint]
    if pipe(fds) != 0:
      deinitLock(h.lock)
      deallocShared(h)
      return err("pipe: " & $strerror(errno))
    for f in fds:
      discard fcntl(f, F_SETFD, FD_CLOEXEC)
      discard fcntl(f, F_SETFL, fcntl(f, F_GETFL) or O_NONBLOCK)
    h.wakeR = fds[0]
    h.wakeW = fds[1]
  elif defined(windows):
    h.wakeEv = winCreateEvent()
    if h.wakeEv == 0:
      deinitLock(h.lock)
      deallocShared(h)
      return err("CreateEvent failed")
  ok(h)

proc closeAndFreeOutHub(h: OutHub) =
  if h == nil:
    return
  withLock h.lock:
    h.closed = true
    var cur = h.head
    while cur != nil:
      let nxt = cur.next
      freeOutNode(cur)
      cur = nxt
    h.head = nil
    h.tail = nil
    h.count = 0
    h.bytes = 0
  when defined(posix):
    if h.wakeR >= 0:
      discard posix.close(h.wakeR)
    if h.wakeW >= 0:
      discard posix.close(h.wakeW)
  elif defined(windows):
    if h.wakeEv != 0:
      discard winCloseHandle(h.wakeEv)
  deinitLock(h.lock)
  deallocShared(h)

# C ABI callbacks (all {.lcnCallback.}, never take handle locks) ---------------------

proc onCallComplete(
    userData: pointer,
    status: LogosResult,
    response: ptr UncheckedArray[uint8],
    responseLen: csize_t,
    owner: LogosResponseOwner,
) {.lcnCallback.} =
  let ctx = cast[ptr CallCbCtx](userData)
  let node = cast[ptr OutNode](allocShared0(sizeof(OutNode)))
  node.kind = okCallComplete
  node.id = ctx.reqId
  node.sensitive = ctx.sensitive
  var st = checkOutcome(status, completionShape(response, responseLen, owner))
  if st.isErr:
    node.code = uint8(ord(st.error.code))
    if st.error.message.isSome and st.error.message.get.len > 0:
      node.message = share(st.error.message.get)
      node.hasMessage = true
    if st.error.detail.isSome and st.error.detail.get.len > 0:
      node.detail = share(st.error.detail.get)
      node.hasDetail = true
    wipe(st.eResultPrivate)
  else:
    node.code = 0'u8
    if response != nil and responseLen > 0:
      node.payload = shareRaw(response, int(responseLen))
      node.hasPayload = true
  if ownerValid(owner) and owner.release != nil:
    owner.release(owner.state)
  discard pushOut(ctx.hub, node)

proc onRouteEvent(
    eventName: cstring,
    cborData: ptr UncheckedArray[uint8],
    cborDataLen: csize_t,
    userData: pointer,
) {.lcnCallback.} =
  let ctx = cast[ptr SubCbCtx](userData)
  if ctx.overflowed.load:
    return
  let q = ctx.queued.fetchAdd(1) + 1
  if q > MaxSubQueued:
    discard ctx.queued.fetchSub(1)
    if not ctx.overflowed.exchange(true) and not ctx.scoped:
      let endNode = cast[ptr OutNode](allocShared0(sizeof(OutNode)))
      endNode.kind = okSubEnded
      endNode.id = ctx.subId
      endNode.code = uint8(ord(ecModule))
      endNode.message = share("subscription queue exceeded 1024 events")
      endNode.hasMessage = true
      discard pushOut(ctx.hub, endNode)
    return
  let node = cast[ptr OutNode](allocShared0(sizeof(OutNode)))
  if ctx.scoped:
    node.kind = okScopedEvent
    node.id = ctx.reqId
    if eventName != nil:
      node.eventName = share($eventName)
    else:
      node.eventName = share(textOf(ctx.eventName))
  else:
    node.kind = okEventPush
    node.id = ctx.subId
  if cborData != nil and cborDataLen > 0:
    node.payload = shareRaw(cborData, int(cborDataLen))
    node.hasPayload = true
  discard pushOut(ctx.hub, node)

proc onRouteEnd(reason: CErrorCode, userData: pointer) {.lcnCallback.} =
  let ctx = cast[ptr RouteCbCtx](userData)
  let node = cast[ptr OutNode](allocShared0(sizeof(OutNode)))
  node.kind = okSessionEnded
  node.id = ctx.sessionId
  node.code = uint8(ord(errorCode(int64(reason)).get(ecNotReady)))
  node.message = share("route terminated")
  node.hasMessage = true
  discard pushOut(ctx.hub, node)

proc onRouteSubEnd(
    sub: LogosSubscriptionId, reason: CErrorCode, userData: pointer
) {.lcnCallback.} =
  let ctx = cast[ptr RouteCbCtx](userData)
  let node = cast[ptr OutNode](allocShared0(sizeof(OutNode)))
  node.kind = okSubEnded
  node.id = ctx.sessionId # worker resolves sub_id via (sessionId, handleSubId)
  node.handleSubId = sub
  node.code = uint8(ord(errorCode(int64(reason)).get(ecNotReady)))
  node.message = share("subscription ended by binding")
  node.hasMessage = true
  discard pushOut(ctx.hub, node)

# Server and per-connection state ----------------------------------------------------

type
  ConnInfo = object
    fd: cint
    uid: uint32
    pid: int32

  Server = object
    lock: Lock
    cond: Cond
    rc: ptr LogosRuntimeControlBinding
    listenFd, wakeR, wakeW: cint
    when defined(windows):
      stopEv: uint
      volSerial: uint64
      fileId: array[16, byte]
    else:
      dev, ino: uint64
    path: SharedBuf
    inspectorMode: bool
    allowAdminOps: bool
    production: bool
    idleTimeoutMs: int
    maxConnections: int
    maxSessionsPerConn: int
    allowedTargetsCbor: SharedBuf
    queue: ptr UncheckedArray[ConnInfo]
    qHead, qLen, inService: int
    active: ptr UncheckedArray[cint]
    serving, closing: bool
    stopping: Atomic[bool]
    acceptThread: Thread[ptr Server]
    workerThreads: ptr UncheckedArray[Thread[(ptr Server, int)]]
    started: int
    acceptStarted: bool
    lastRefusal: MonoTime
    quiet: int

  BridgeServer* = ref object
    s: ptr Server

  SubRecord = object
    subId: uint64
    sessionId: uint64
    bindingSubId: LogosSubscriptionId
    ctx: ptr SubCbCtx
    active: bool

  ScopedSubRecord = object
    bindingSubId: LogosSubscriptionId
    ctx: ptr SubCbCtx

  CallRecord = object
    reqId: uint64
    sessionId: uint64
    call: LogosAsyncCall
    cbCtx: ptr CallCbCtx
    sensitive: bool
    cancelled: bool
    scopedSubs: seq[ScopedSubRecord]

  SessionRecord = object
    sessionId: uint64
    appId: string
    targetModule: string
    routeId: string
    handle: LogosRouteHandle
    routeCbCtx: ptr RouteCbCtx
    surface: CallSurface
    allowedMethods: HashSet[string] ## empty = unrestricted on contract
    allowedEvents: HashSet[string] ## empty = unrestricted on contract
    ended: bool
    retiredSubs: seq[ptr SubCbCtx]

  ConnState = object
    server: ptr Server
    fd: cint
    uid: uint32
    pid: int32
    hub: OutHub
    role: ConnRole
    nextSessionId: uint64
    nextSubId: uint64
    appBindings: Table[string, string] ## app_id -> target_module (BC-C2)
    sessions: Table[uint64, SessionRecord]
    calls: Table[uint64, CallRecord]
    subs: Table[uint64, SubRecord]

proc isClosing(s: ptr Server): bool =
  withLock s.lock:
    result = s.closing

proc pidText(pid: int32): string =
  if pid >= 0:
    $pid
  else:
    "unknown"

proc logRefusal(s: ptr Server, text: string) =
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
    logWarn("basecamp_bridge: " & line)

proc decodedAllowedTargets(s: ptr Server): seq[BasecampBridgeAppTarget] =
  if s.allowedTargetsCbor.len == 0:
    return @[]
  let raw = bytesOf(s.allowedTargetsCbor)
  let v = decodeCbor(raw).valueOr:
    return @[]
  if v.kind != ckArray:
    return @[]
  for item in v.items:
    let parsed = BasecampBridgeAppTarget.fromCbor(item)
    if parsed.isOk:
      result.add(parsed.get)

# Runtime Control / provider resolution helpers --------------------------------------

proc findProvider(
    s: ptr Server, module: string, instance: Opt[string], providerId: Opt[string]
): Result[LogosNSRuntimeControlModuleRecord, (ErrorCode, string)] =
  if instance.isSome and providerId.isSome:
    return err(
      (ecInvalidParams, "target_instance and target_provider are mutually exclusive")
    )
  var found: seq[LogosNSRuntimeControlModuleRecord]
  var cursor = Opt.none(string)
  for _ in 0 ..< MaxListPages:
    let reqBytes = LogosNSRuntimeControlListModulesRequest(
      module: Opt.some(module), instance: instance, cursor: cursor
    ).encode.valueOr:
      return err((ecModule, error))
    let o = rcCallSync(s.rc, "list_modules", reqBytes, RcCallTimeoutMs, addr s.stopping)
    if o.code != ecOk:
      return err((o.code, o.message.get($o.code)))
    let resp = LogosNSRuntimeControlListModulesResponse.decode(o.response).valueOr:
      return err((ecModule, "list_modules response decode failed: " & error))
    for m in resp.modules:
      if m.module != module:
        continue
      if instance.isSome and m.instance != instance:
        continue
      if providerId.isSome:
        if m.provider.isNone or m.provider.get.provider != providerId.get:
          continue
      found.add(m)
    if resp.next_cursor.isNone:
      break
    cursor = resp.next_cursor
  if found.len == 0:
    return err((ecNotReady, "no provider found for module " & module))
  if found.len > 1:
    return err(
      (
        ecInvalidParams,
        "multiple providers for module " & module & "; specify target_instance",
      )
    )
  if found[0].provider.isNone:
    return err((ecNotReady, "module " & module & " has no provider record"))
  ok(found[0])

proc describeProviderSchema(
    s: ptr Server,
    providerAddr: LogosNSRuntimeModuleProviderAddress,
    moduleName: string,
    expectedRoot: Digest,
): Result[(ContractSet, seq[byte]), (ErrorCode, string)] =
  let reqBytes = LogosNSRuntimeControlDescribeProviderRequest(provider: providerAddr).encode.valueOr:
    return err((ecModule, error))
  let o =
    rcCallSync(s.rc, "describe_provider", reqBytes, RcCallTimeoutMs, addr s.stopping)
  if o.code != ecOk:
    return err((o.code, o.message.get($o.code)))
  let descResp = LogosNSRuntimeControlDescribeProviderResponse.decode(o.response).valueOr:
    return err((ecModule, "describe_provider response invalid: " & error))
  let binding = acceptCallSurfaceDescriptor(
    descResp.surface, moduleName, AcceptOptions(system: moduleName.startsWith("logos_"))
  ).valueOr:
    return err((ecModule, "describe_provider surface invalid: " & error))
  let sr = schemaResponse(binding, expectedRoot).valueOr:
    return err((ecInvalidParams, moduleName & ": " & error))
  let srBytes = encodeCbor(sr)
  let cset = acceptSchemaResponse(
    srBytes, expectedRoot, AcceptOptions(system: moduleName.startsWith("logos_"))
  ).valueOr:
    return err((ecModule, "projected schema invalid: " & error))
  ok((cset, srBytes))

proc memberDeclRoot(cset: ContractSet, doc: int, name: string): Result[Digest, string] =
  if doc < 0 or doc >= cset.documents.len:
    return err(name & ": invalid document index")
  let model = cset.documents[doc].model
  let d = model.find(name).valueOr:
    return err(name & " is not declared in contract")
  ok(declarationRoot(model, d))

proc closeRouteById(s: ptr Server, routeId: string) =
  if routeId.len == 0:
    return
  let req = LogosNSRuntimeControlCloseRouteRequest(route: routeId).encode
  if req.isOk:
    discard rcCallSync(s.rc, "close_route", req.get, 5_000, addr s.stopping)

# Connection operations --------------------------------------------------------------

proc sendMsg(
    cs: var ConnState, msg: sink LcnUbServerMsg, sensitive = false
): Result[void, string] =
  writeBridgeServerMsg(cs.fd, move(msg), cs.server.idleTimeoutMs, sensitive)

proc freeSubCtx(ctx: ptr SubCbCtx) =
  if ctx != nil:
    free(ctx.eventName)
    deallocShared(ctx)

proc cleanupScopedSubs(session: var SessionRecord, subs: var seq[ScopedSubRecord]) =
  for sc in subs:
    let r = session.handle.vtable.unsubscribe(addr session.handle, sc.bindingSubId)
    if int64(r.code) == 0:
      freeSubCtx(sc.ctx)
    else:
      session.retiredSubs.add(sc.ctx)
  subs.setLen(0)

proc closeSessionInternal(cs: var ConnState, sessionId: uint64) =
  if sessionId notin cs.sessions:
    return
  # Cancel any in-flight calls on this session and wait for their completions so
  # every LogosAsyncCall is released before the route handle is released (IF l.3927).
  var pendingIds: seq[uint64]
  for rid, cr in cs.calls.mpairs:
    if cr.sessionId == sessionId:
      pendingIds.add(rid)
      if not cr.cancelled:
        cr.call.vtable.cancel(addr cr.call)
        cr.cancelled = true
  let deadline = getMonoTime() + initDuration(milliseconds = 5_000)
  while pendingIds.len > 0 and getMonoTime() < deadline:
    var node = popOut(cs.hub)
    if node == nil:
      when defined(posix):
        var p = TPollfd(fd: cs.hub.wakeR, events: POLLIN)
        discard poll(addr p, 1, 20)
        var drainBuf: array[64, byte]
        discard posix.read(cs.hub.wakeR, addr drainBuf[0], drainBuf.len)
      elif defined(windows):
        discard winWaitHandle(cs.hub.wakeEv, 20)
      continue
    if node.kind == okCallComplete and node.id in cs.calls:
      var cr = cs.calls.getOrDefault(node.id)
      if cr.sessionId == sessionId:
        cr.call.vtable.release(addr cr.call)
        cs.sessions.withValue(sessionId, sessPtr):
          cleanupScopedSubs(sessPtr[], cr.scopedSubs)
        if cr.cbCtx != nil:
          deallocShared(cr.cbCtx)
        cs.calls.del(node.id)
        var nextPending: seq[uint64]
        for pid in pendingIds:
          if pid != node.id:
            nextPending.add(pid)
        pendingIds = nextPending
        freeOutNode(node)
        continue
    # Re-drop non-matching notifications on teardown or forward if not closing.
    freeOutNode(node)

  # Unsubscribe all user subscriptions belonging to this session.
  var subIds: seq[uint64]
  for sid, sr in cs.subs.pairs:
    if sr.sessionId == sessionId:
      subIds.add(sid)
  for sid in subIds:
    var sr = cs.subs.getOrDefault(sid)
    cs.subs.del(sid)
    cs.sessions.withValue(sessionId, sessPtr):
      if sr.active:
        let r =
          sessPtr[].handle.vtable.unsubscribe(addr sessPtr[].handle, sr.bindingSubId)
        if int64(r.code) == 0:
          freeSubCtx(sr.ctx)
        else:
          sessPtr[].retiredSubs.add(sr.ctx)
      else:
        sessPtr[].retiredSubs.add(sr.ctx)

  var sess = cs.sessions.getOrDefault(sessionId)
  cs.sessions.del(sessionId)
  sess.handle.vtable.release(addr sess.handle)
  for retired in sess.retiredSubs:
    freeSubCtx(retired)
  if sess.routeCbCtx != nil:
    deallocShared(sess.routeCbCtx)
  closeRouteById(cs.server, sess.routeId)

proc drainOutQueue(cs: var ConnState): bool =
  ## Drains pending callback events to the client socket. Returns false on I/O failure.
  when defined(posix):
    var drainBuf: array[64, byte]
    while posix.read(cs.hub.wakeR, addr drainBuf[0], drainBuf.len) > 0:
      discard
  while true:
    let node = popOut(cs.hub)
    if node == nil:
      return true
    var sendRes = Result[void, string].ok()
    case node.kind
    of okCallComplete:
      let reqId = node.id
      var sens = node.sensitive
      if reqId in cs.calls:
        var cr = cs.calls.getOrDefault(reqId)
        sens = sens or cr.sensitive
        cr.call.vtable.release(addr cr.call)
        cs.sessions.withValue(cr.sessionId, sessPtr):
          cleanupScopedSubs(sessPtr[], cr.scopedSubs)
        if cr.cbCtx != nil:
          deallocShared(cr.cbCtx)
        cs.calls.del(reqId)
      var payloadOpt =
        if node.hasPayload:
          Opt.some(bytesOf(node.payload))
        else:
          Opt.none(seq[byte])
      var msgOpt =
        if node.hasMessage:
          Opt.some(textOf(node.message))
        else:
          Opt.none(string)
      var detOpt =
        if node.hasDetail:
          Opt.some(bytesOf(node.detail))
        else:
          Opt.none(seq[byte])
      let sensOpt =
        if sens:
          Opt.some(true)
        else:
          Opt.none(bool)
      # [BC-C10] Move payload/message/detail into ubCallComplete -> writeBridgeServerMsg
      # without intermediate copies; writeBridgeServerMsg wipes frame.msg, CborValue,
      # and wire bytes when `sensitive` is true.
      sendRes = cs.sendMsg(
        ubCallComplete(
          reqId, node.code, move(payloadOpt), move(msgOpt), move(detOpt), sensOpt
        ),
        sensitive = sens,
      )
    of okScopedEvent:
      let evName = textOf(node.eventName)
      let payload = bytesOf(node.payload)
      if node.id in cs.calls:
        sendRes = cs.sendMsg(ubScopedEvent(node.id, evName, payload))
    of okEventPush:
      let subId = node.id
      if subId in cs.subs:
        let sr = cs.subs.getOrDefault(subId)
        if sr.ctx != nil:
          discard sr.ctx.queued.fetchSub(1)
        let payload = bytesOf(node.payload)
        sendRes = cs.sendMsg(ubEventPush(subId, payload))
    of okSubEnded:
      var targetSubId = 0'u64
      if node.handleSubId != 0'u64:
        # Binding-ended subscription: node.id holds sessionId.
        for sid, sr in cs.subs.pairs:
          if sr.sessionId == node.id and sr.bindingSubId == node.handleSubId:
            targetSubId = sid
            break
      else:
        targetSubId = node.id
      if targetSubId != 0'u64 and targetSubId in cs.subs:
        var sr = cs.subs.getOrDefault(targetSubId)
        sr.active = false
        cs.subs[targetSubId] = sr
        let msgOpt =
          if node.hasMessage:
            Opt.some(textOf(node.message))
          else:
            Opt.none(string)
        sendRes = cs.sendMsg(ubSubEnded(targetSubId, node.code, msgOpt))
    of okSessionEnded:
      let sessId = node.id
      cs.sessions.withValue(sessId, sessPtr):
        sessPtr[].ended = true
        let msgOpt =
          if node.hasMessage:
            Opt.some(textOf(node.message))
          else:
            Opt.none(string)
        sendRes = cs.sendMsg(ubSessionEnded(sessId, node.code, msgOpt))
    freeOutNode(node)
    if sendRes.isErr:
      return false

proc handleOpenSession(cs: var ConnState, req: LcnUbOpenSession): Result[void, string] =
  let s = cs.server
  if not s.inspectorMode and cs.role == crAdmin:
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(ecNotAuthorised)),
        "admin connection cannot open app sessions on basecamp_bridge",
      )
    )
  if cs.sessions.len >= s.maxSessionsPerConn:
    return cs.sendMsg(
      ubError(
        req.req_id, uint8(ord(ecModule)), "maximum sessions per connection reached"
      )
    )
  let targets = s.decodedAllowedTargets()
  validateAppTarget(s.inspectorMode, req.app_id, req.target_module, targets).isOkOr:
    return cs.sendMsg(ubError(req.req_id, uint8(ord(ecNotAuthorised)), error))
  if not s.inspectorMode:
    let existing = cs.appBindings.getOrDefault(req.app_id)
    if existing.len > 0 and existing != req.target_module:
      return cs.sendMsg(
        ubError(
          req.req_id,
          uint8(ord(ecNotAuthorised)),
          "app_id " & req.app_id & " is already bound to " & existing,
        )
      )
  if req.expected_contract_root.len != 32:
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(ecInvalidParams)),
        "expected_contract_root must be 32 bytes",
      )
    )
  var expectedRoot: Digest
  for i in 0 ..< 32:
    expectedRoot[i] = req.expected_contract_root[i]

  let recRes =
    findProvider(s, req.target_module, req.target_instance, req.target_provider)
  if recRes.isErr:
    return cs.sendMsg(ubError(req.req_id, uint8(ord(recRes.error[0])), recRes.error[1]))
  let rec = recRes.get

  var cset: ContractSet
  var schemaBytes: seq[byte]
  if req.schema_cbor.isSome:
    schemaBytes = req.schema_cbor.get
    cset = acceptSchemaResponse(
      schemaBytes,
      expectedRoot,
      AcceptOptions(system: req.target_module.startsWith("logos_")),
    ).valueOr:
      return cs.sendMsg(
        ubError(
          req.req_id, uint8(ord(ecInvalidParams)), "invalid schema_cbor: " & error
        )
      )
  else:
    let desc =
      describeProviderSchema(s, rec.provider.get, req.target_module, expectedRoot)
    if desc.isErr:
      return cs.sendMsg(ubError(req.req_id, uint8(ord(desc.error[0])), desc.error[1]))
    (cset, schemaBytes) = desc.get

  let surf = callSurface(cset)
  var access = LogosNSRuntimeControlRouteAccess()
  var allowedMethods = initHashSet[string]()
  var allowedEvents = initHashSet[string]()
  if req.allowed_methods.isSome:
    if req.allowed_methods.get.len == 0:
      return cs.sendMsg(
        ubError(
          req.req_id, uint8(ord(ecInvalidParams)), "allowed_methods must not be empty"
        )
      )
    var roots: seq[seq[byte]]
    for mName in req.allowed_methods.get:
      var matched = false
      for sm in surf.methods:
        if sm.bare == mName or sm.name == mName:
          let mr = memberDeclRoot(cset, sm.doc, sm.name).valueOr:
            return cs.sendMsg(ubError(req.req_id, uint8(ord(ecInvalidParams)), error))
          roots.add(@mr)
          allowedMethods.incl(sm.bare)
          matched = true
          break
      if not matched:
        return cs.sendMsg(
          ubError(
            req.req_id,
            uint8(ord(ecInvalidParams)),
            "allowed_methods names unknown method " & mName,
          )
        )
    access.methods = Opt.some(roots)
  if req.allowed_events.isSome:
    if req.allowed_events.get.len == 0:
      return cs.sendMsg(
        ubError(
          req.req_id, uint8(ord(ecInvalidParams)), "allowed_events must not be empty"
        )
      )
    var roots: seq[seq[byte]]
    for eName in req.allowed_events.get:
      var matched = false
      for se in surf.events:
        if se.id == eName:
          let er = memberDeclRoot(cset, se.doc, se.id).valueOr:
            return cs.sendMsg(ubError(req.req_id, uint8(ord(ecInvalidParams)), error))
          roots.add(@er)
          allowedEvents.incl(se.id)
          matched = true
          break
      if not matched:
        return cs.sendMsg(
          ubError(
            req.req_id,
            uint8(ord(ecInvalidParams)),
            "allowed_events names unknown event " & eName,
          )
        )
    access.subscribe_events = Opt.some(roots)

  let reqKey = makeRequestKey().valueOr:
    return cs.sendMsg(ubError(req.req_id, uint8(ord(ecModule)), error))
  let estReq = LogosNSRuntimeControlEstablishRouteRequest(
    request_key: reqKey,
    contract: SchemaCommitment(schema_root: @expectedRoot),
    cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
      kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
    ),
    provider: rec.provider,
    access: access,
  ).encode.valueOr:
    return cs.sendMsg(ubError(req.req_id, uint8(ord(ecModule)), error))
  let estOut =
    rcCallSync(s.rc, "establish_route", estReq, RcCallTimeoutMs, addr s.stopping)
  if estOut.code != ecOk:
    return cs.sendMsg(
      ubError(req.req_id, uint8(ord(estOut.code)), estOut.message.get($estOut.code))
    )
  let estResp = LogosNSRuntimeControlEstablishRouteResponse.decode(estOut.response).valueOr:
    return cs.sendMsg(
      ubError(
        req.req_id, uint8(ord(ecModule)), "establish_route response invalid: " & error
      )
    )
  if estResp.routes.len == 0:
    return cs.sendMsg(
      ubError(req.req_id, uint8(ord(ecNotReady)), "establish_route returned no route")
    )
  let routeId = estResp.routes[0].route

  var rootArr: ContractRoot
  for i in 0 ..< 32:
    rootArr[i] = expectedRoot[i]
  var handle = LogosRouteHandle()
  let mr = s.rc.vtable.materializeRoute(
    s.rc,
    cstring(routeId),
    addr rootArr,
    ptrOf(schemaBytes),
    csize_t(schemaBytes.len),
    addr handle,
  )
  let shaped = checkOutcome(mr, handleShape(handle.vtable, handle.state))
  if shaped.isErr:
    if int64(mr.code) == 0 and handle.vtable != nil and checkRoute(addr handle).isOk:
      handle.vtable.release(addr handle)
    closeRouteById(s, routeId)
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(shaped.error.code)),
        shaped.error.message.get(shaped.error.reason),
      )
    )
  let checked = checkRoute(addr handle)
  if checked.isErr:
    closeRouteById(s, routeId)
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(checked.error.code)),
        checked.error.message.get(checked.error.reason),
      )
    )

  inc cs.nextSessionId
  let sessionId = cs.nextSessionId
  let cbCtx = cast[ptr RouteCbCtx](allocShared0(sizeof(RouteCbCtx)))
  cbCtx.hub = cs.hub
  cbCtx.sessionId = sessionId
  let oe = handle.vtable.observeEnd(addr handle, onRouteEnd, cbCtx)
  let alreadyEnded = int64(oe.code) != 0
  discard handle.vtable.observeSubscriptionEnd(addr handle, onRouteSubEnd, cbCtx)

  if not s.inspectorMode:
    cs.role = crApp
    cs.appBindings[req.app_id] = req.target_module
  cs.sessions[sessionId] = SessionRecord(
    sessionId: sessionId,
    appId: req.app_id,
    targetModule: req.target_module,
    routeId: routeId,
    handle: handle,
    routeCbCtx: cbCtx,
    surface: surf,
    allowedMethods: allowedMethods,
    allowedEvents: allowedEvents,
    ended: alreadyEnded,
  )
  ?cs.sendMsg(ubSessionOpened(req.req_id, sessionId))
  if alreadyEnded:
    ?cs.sendMsg(
      ubSessionEnded(
        sessionId,
        uint8(ord(errorCode(int64(oe.code)).get(ecNotReady))),
        Opt.some("route already ended"),
      )
    )
  ok()

proc handleCloseSession(
    cs: var ConnState, req: LcnUbCloseSession
): Result[void, string] =
  if req.session_id notin cs.sessions:
    return
      cs.sendMsg(ubError(req.req_id, uint8(ord(ecInvalidParams)), "unknown session_id"))
  closeSessionInternal(cs, req.session_id)
  cs.sendMsg(ubSessionClosed(req.req_id, req.session_id))

proc handleCallSubmit(
    cs: var ConnState, req: var LcnUbCallSubmit
): Result[void, string] =
  # [BC-C10] Ensure params_cbor is wiped in place even on early refusal paths.
  defer:
    wipe(req.params_cbor)
  defer:
    # [BC-C10] Always wipe request payload buffer before returning.
    wipe(req.params_cbor)
  if req.req_id in cs.calls:
    return cs.sendMsg(
      ubError(req.req_id, uint8(ord(ecInvalidParams)), "duplicate in-flight req_id")
    )
  if req.session_id notin cs.sessions:
    return
      cs.sendMsg(ubError(req.req_id, uint8(ord(ecInvalidParams)), "unknown session_id"))
  var sessCopy = cs.sessions.getOrDefault(req.session_id)
  if sessCopy.ended:
    return cs.sendMsg(
      ubCallComplete(
        req.req_id,
        uint8(ord(ecNotReady)),
        message = Opt.some("session route has ended"),
      )
    )

  var bareMethod = ""
  var markedSensitive = false
  for sm in sessCopy.surface.methods:
    if sm.bare == req.`method` or sm.name == req.`method`:
      bareMethod = sm.bare
      markedSensitive = sm.sensitiveRequest or sm.sensitiveResponse
      break
  if bareMethod.len == 0:
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(ecInvalidParams)),
        "method " & req.`method` & " is not in session contract",
      )
    )
  if sessCopy.allowedMethods.len > 0 and bareMethod notin sessCopy.allowedMethods:
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(ecNotAuthorised)),
        "method " & bareMethod & " is outside session allowed_methods",
      )
    )

  let sensitive = req.sensitive.get(false) or markedSensitive
  var scopedSubs: seq[ScopedSubRecord]
  if req.scoped_events.isSome:
    for evName in req.scoped_events.get:
      var evValid = false
      for se in sessCopy.surface.events:
        if se.id == evName:
          evValid = true
          break
      if not evValid:
        cs.sessions.withValue(req.session_id, sessPtr):
          cleanupScopedSubs(sessPtr[], scopedSubs)
        return cs.sendMsg(
          ubError(
            req.req_id,
            uint8(ord(ecInvalidParams)),
            "scoped event " & evName & " is not in session contract",
          )
        )
      let subCtx = cast[ptr SubCbCtx](allocShared0(sizeof(SubCbCtx)))
      subCtx.hub = cs.hub
      subCtx.scoped = true
      subCtx.reqId = req.req_id
      subCtx.eventName = share(evName)
      var rawSubId: LogosSubscriptionId = 0
      var sr = LogosResult()
      cs.sessions.withValue(req.session_id, sessPtr):
        sr = sessPtr[].handle.vtable.subscribe(
          addr sessPtr[].handle, cstring(evName), onRouteEvent, subCtx, addr rawSubId
        )
      if int64(sr.code) != 0:
        freeSubCtx(subCtx)
        cs.sessions.withValue(req.session_id, sessPtr):
          cleanupScopedSubs(sessPtr[], scopedSubs)
        let code = errorCode(int64(sr.code)).get(ecModule)
        let msg =
          if sr.message != nil:
            $sr.message
          else:
            $code
        return cs.sendMsg(ubError(req.req_id, uint8(ord(code)), msg))
      scopedSubs.add(ScopedSubRecord(bindingSubId: rawSubId, ctx: subCtx))

  let timeoutMs =
    clamp(req.timeout_ms.get(DefaultCallTimeoutMs), 1'u64, MaxCallTimeoutMs)
  let cbCtx = cast[ptr CallCbCtx](allocShared0(sizeof(CallCbCtx)))
  cbCtx.hub = cs.hub
  cbCtx.reqId = req.req_id
  cbCtx.sensitive = sensitive

  var call = LogosAsyncCall()
  var options = LogosAsyncOptions(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncOptions)),
    hasTimeout: true,
    timeoutMs: timeoutMs,
  )
  var callbacks = LogosAsyncCallbacks(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncCallbacks)),
    complete: onCallComplete,
    userData: cbCtx,
  )
  var pr = LogosResult()
  cs.sessions.withValue(req.session_id, sessPtr):
    pr = sessPtr[].handle.vtable.prepareCall(
      addr sessPtr[].handle,
      cstring(bareMethod),
      ptrOf(req.params_cbor),
      csize_t(req.params_cbor.len),
      addr options,
      addr callbacks,
      addr call,
    )
  # [BC-C10] Wipe request params right after prepare_call copies them.
  wipe(req.params_cbor)
  let shaped = checkOutcome(pr, handleShape(call.vtable, call.state))
  if shaped.isErr:
    if int64(pr.code) == 0 and call.vtable != nil and call.state != nil and
        checkAsyncCall(addr call).isOk:
      call.vtable.release(addr call)
    deallocShared(cbCtx)
    cs.sessions.withValue(req.session_id, sessPtr):
      cleanupScopedSubs(sessPtr[], scopedSubs)
    return cs.sendMsg(
      ubCallComplete(
        req.req_id,
        uint8(ord(shaped.error.code)),
        message = shaped.error.message,
        detail = shaped.error.detail,
        sensitive = (if sensitive: Opt.some(true) else: Opt.none(bool)),
      )
    )
  let checked = checkAsyncCall(addr call)
  if checked.isErr:
    deallocShared(cbCtx)
    cs.sessions.withValue(req.session_id, sessPtr):
      cleanupScopedSubs(sessPtr[], scopedSubs)
    return cs.sendMsg(
      ubCallComplete(
        req.req_id,
        uint8(ord(checked.error.code)),
        message = checked.error.message,
        detail = checked.error.detail,
        sensitive = (if sensitive: Opt.some(true) else: Opt.none(bool)),
      )
    )
  cs.calls[req.req_id] = CallRecord(
    reqId: req.req_id,
    sessionId: req.session_id,
    call: call,
    cbCtx: cbCtx,
    sensitive: sensitive,
    scopedSubs: scopedSubs,
  )
  cs.calls.withValue(req.req_id, callPtr):
    callPtr[].call.vtable.submit(addr callPtr[].call)
  ok()

proc handleCallCancel(cs: var ConnState, req: LcnUbCallCancel): Result[void, string] =
  if req.target_req_id notin cs.calls:
    return cs.sendMsg(
      ubError(req.req_id, uint8(ord(ecInvalidParams)), "unknown target_req_id")
    )
  cs.calls.withValue(req.target_req_id, callPtr):
    if not callPtr[].cancelled:
      callPtr[].cancelled = true
      callPtr[].call.vtable.cancel(addr callPtr[].call)
  ok()

proc handleSubscribe(cs: var ConnState, req: LcnUbSubscribe): Result[void, string] =
  if req.session_id notin cs.sessions:
    return
      cs.sendMsg(ubError(req.req_id, uint8(ord(ecInvalidParams)), "unknown session_id"))
  let sessCopy = cs.sessions.getOrDefault(req.session_id)
  if sessCopy.ended:
    return
      cs.sendMsg(ubError(req.req_id, uint8(ord(ecNotReady)), "session route has ended"))
  var evValid = false
  for se in sessCopy.surface.events:
    if se.id == req.event_name:
      evValid = true
      break
  if not evValid:
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(ecInvalidParams)),
        "event " & req.event_name & " is not in session contract",
      )
    )
  if sessCopy.allowedEvents.len > 0 and req.event_name notin sessCopy.allowedEvents:
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(ecNotAuthorised)),
        "event " & req.event_name & " is outside session allowed_events",
      )
    )
  inc cs.nextSubId
  let subId = cs.nextSubId
  let subCtx = cast[ptr SubCbCtx](allocShared0(sizeof(SubCbCtx)))
  subCtx.hub = cs.hub
  subCtx.subId = subId
  subCtx.scoped = false
  subCtx.eventName = share(req.event_name)
  var rawSubId: LogosSubscriptionId = 0
  var sr = LogosResult()
  cs.sessions.withValue(req.session_id, sessPtr):
    sr = sessPtr[].handle.vtable.subscribe(
      addr sessPtr[].handle,
      cstring(req.event_name),
      onRouteEvent,
      subCtx,
      addr rawSubId,
    )
  if int64(sr.code) != 0:
    freeSubCtx(subCtx)
    let code = errorCode(int64(sr.code)).get(ecModule)
    let msg =
      if sr.message != nil:
        $sr.message
      else:
        $code
    return cs.sendMsg(ubError(req.req_id, uint8(ord(code)), msg))
  cs.subs[subId] = SubRecord(
    subId: subId,
    sessionId: req.session_id,
    bindingSubId: rawSubId,
    ctx: subCtx,
    active: true,
  )
  cs.sendMsg(ubSubOpened(req.req_id, subId))

proc handleUnsubscribe(cs: var ConnState, req: LcnUbUnsubscribe): Result[void, string] =
  if req.sub_id notin cs.subs:
    return
      cs.sendMsg(ubError(req.req_id, uint8(ord(ecInvalidParams)), "unknown sub_id"))
  let sr = cs.subs.getOrDefault(req.sub_id)
  cs.subs.del(req.sub_id)
  cs.sessions.withValue(sr.sessionId, sessPtr):
    if sr.active:
      let r =
        sessPtr[].handle.vtable.unsubscribe(addr sessPtr[].handle, sr.bindingSubId)
      if int64(r.code) == 0:
        freeSubCtx(sr.ctx)
      else:
        sessPtr[].retiredSubs.add(sr.ctx)
    else:
      sessPtr[].retiredSubs.add(sr.ctx)
  cs.sendMsg(ubSubEnded(req.sub_id, 0'u8))

proc handleAdminOp(cs: var ConnState, req: LcnUbAdminOp): Result[void, string] =
  let s = cs.server
  if not s.allowAdminOps:
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(ecNotAuthorised)),
        "admin_op is disabled on this ui_bridge instance",
      )
    )
  if not s.inspectorMode and cs.role == crApp:
    return cs.sendMsg(
      ubError(
        req.req_id,
        uint8(ord(ecNotAuthorised)),
        "app-view connection cannot invoke shell admin_op",
      )
    )
  if not s.inspectorMode:
    cs.role = crAdmin

  let timeoutMs =
    int(clamp(req.timeout_ms.get(uint64(RcCallTimeoutMs)), 1'u64, MaxCallTimeoutMs))

  case req.target.kind
  of LcnUbAdminOpTargetChoiceKind.Runtime_control:
    if req.`method` notin AllowedAdminRcMethods:
      return cs.sendMsg(
        ubError(
          req.req_id,
          uint8(ord(ecNotAuthorised)),
          "runtime_control method " & req.`method` & " is not permitted via admin_op",
        )
      )
    let params =
      if req.params_cbor.len == 0:
        @[0xA0'u8] # empty CBOR map
      else:
        req.params_cbor
    let o = rcCallSync(s.rc, req.`method`, params, timeoutMs, addr s.stopping)
    let payloadOpt =
      if o.code == ecOk and o.response.len > 0:
        Opt.some(o.response)
      else:
        Opt.none(seq[byte])
    return cs.sendMsg(
      ubAdminResult(req.req_id, uint8(ord(o.code)), payloadOpt, o.message, o.detail)
    )
  of LcnUbAdminOpTargetChoiceKind.Capability_authority:
    if req.`method` notin AllowedAdminCaMethods:
      return cs.sendMsg(
        ubError(
          req.req_id,
          uint8(ord(ecNotAuthorised)),
          "capability_authority method " & req.`method` &
            " is not permitted via admin_op",
        )
      )
    let recRes = findProvider(
      s, "logos_capability_authority", Opt.some("authority"), Opt.none(string)
    )
    if recRes.isErr:
      return cs.sendMsg(
        ubAdminResult(
          req.req_id, uint8(ord(recRes.error[0])), message = Opt.some(recRes.error[1])
        )
      )
    let rec = recRes.get
    if rec.primary_contract.isNone or rec.primary_contract.get.schema_root.len != 32:
      return cs.sendMsg(
        ubAdminResult(
          req.req_id,
          uint8(ord(ecModule)),
          message = Opt.some("capability_authority primary contract missing"),
        )
      )
    var caRoot: Digest
    for i in 0 ..< 32:
      caRoot[i] = rec.primary_contract.get.schema_root[i]
    let descRes =
      describeProviderSchema(s, rec.provider.get, "logos_capability_authority", caRoot)
    if descRes.isErr:
      return cs.sendMsg(
        ubAdminResult(
          req.req_id, uint8(ord(descRes.error[0])), message = Opt.some(descRes.error[1])
        )
      )
    let (caSet, caSchemaBytes) = descRes.get
    let caSurf = callSurface(caSet)
    var methodRoot: Digest
    var foundMethod = false
    for sm in caSurf.methods:
      if sm.bare == req.`method` or sm.name == req.`method`:
        methodRoot = memberDeclRoot(caSet, sm.doc, sm.name).valueOr:
          return cs.sendMsg(
            ubAdminResult(req.req_id, uint8(ord(ecModule)), message = Opt.some(error))
          )
        foundMethod = true
        break
    if not foundMethod:
      return cs.sendMsg(
        ubAdminResult(
          req.req_id,
          uint8(ord(ecInvalidParams)),
          message = Opt.some("unknown capability_authority method " & req.`method`),
        )
      )
    let reqKey = makeRequestKey().valueOr:
      return cs.sendMsg(
        ubAdminResult(req.req_id, uint8(ord(ecModule)), message = Opt.some(error))
      )
    let estReq = LogosNSRuntimeControlEstablishRouteRequest(
      request_key: reqKey,
      contract: SchemaCommitment(schema_root: @caRoot),
      cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
        kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
      ),
      provider: rec.provider,
      access: LogosNSRuntimeControlRouteAccess(methods: Opt.some(@[@methodRoot])),
    ).encode.valueOr:
      return cs.sendMsg(
        ubAdminResult(req.req_id, uint8(ord(ecModule)), message = Opt.some(error))
      )
    let estOut = rcCallSync(s.rc, "establish_route", estReq, timeoutMs, addr s.stopping)
    if estOut.code != ecOk:
      return cs.sendMsg(
        ubAdminResult(
          req.req_id,
          uint8(ord(estOut.code)),
          message = estOut.message,
          detail = estOut.detail,
        )
      )
    let estResp = LogosNSRuntimeControlEstablishRouteResponse.decode(estOut.response).valueOr:
      return cs.sendMsg(
        ubAdminResult(req.req_id, uint8(ord(ecModule)), message = Opt.some(error))
      )
    if estResp.routes.len == 0:
      return cs.sendMsg(
        ubAdminResult(
          req.req_id,
          uint8(ord(ecNotReady)),
          message = Opt.some("no route established to capability_authority"),
        )
      )
    let routeId = estResp.routes[0].route
    defer:
      closeRouteById(s, routeId)
    var rootArr: ContractRoot
    for i in 0 ..< 32:
      rootArr[i] = caRoot[i]
    var handle = LogosRouteHandle()
    let mr = s.rc.vtable.materializeRoute(
      s.rc,
      cstring(routeId),
      addr rootArr,
      ptrOf(caSchemaBytes),
      csize_t(caSchemaBytes.len),
      addr handle,
    )
    let shaped = checkOutcome(mr, handleShape(handle.vtable, handle.state))
    if shaped.isErr:
      if int64(mr.code) == 0 and handle.vtable != nil and checkRoute(addr handle).isOk:
        handle.vtable.release(addr handle)
      return cs.sendMsg(
        ubAdminResult(
          req.req_id,
          uint8(ord(shaped.error.code)),
          message = shaped.error.message,
          detail = shaped.error.detail,
        )
      )
    let checked = checkRoute(addr handle)
    if checked.isErr:
      return cs.sendMsg(
        ubAdminResult(
          req.req_id,
          uint8(ord(checked.error.code)),
          message = checked.error.message,
          detail = checked.error.detail,
        )
      )
    defer:
      handle.vtable.release(addr handle)
    let params =
      if req.params_cbor.len == 0:
        @[0xA0'u8]
      else:
        req.params_cbor
    let callOut =
      routeCallSync(addr handle, req.`method`, params, timeoutMs, addr s.stopping)
    let payloadOpt =
      if callOut.code == ecOk and callOut.response.len > 0:
        Opt.some(callOut.response)
      else:
        Opt.none(seq[byte])
    return cs.sendMsg(
      ubAdminResult(
        req.req_id,
        uint8(ord(callOut.code)),
        payloadOpt,
        callOut.message,
        callOut.detail,
      )
    )

proc dispatchMsg(
    cs: var ConnState, msg: var LcnUiBridgeClientMsg
): Result[void, string] =
  case msg.kind
  of LcnUiBridgeClientMsgKind.lcn_Ub_open_session:
    handleOpenSession(cs, msg.arm_lcn_Ub_open_session)
  of LcnUiBridgeClientMsgKind.lcn_Ub_close_session:
    handleCloseSession(cs, msg.arm_lcn_Ub_close_session)
  of LcnUiBridgeClientMsgKind.lcn_Ub_call_submit:
    handleCallSubmit(cs, msg.arm_lcn_Ub_call_submit)
  of LcnUiBridgeClientMsgKind.lcn_Ub_call_cancel:
    handleCallCancel(cs, msg.arm_lcn_Ub_call_cancel)
  of LcnUiBridgeClientMsgKind.lcn_Ub_subscribe:
    handleSubscribe(cs, msg.arm_lcn_Ub_subscribe)
  of LcnUiBridgeClientMsgKind.lcn_Ub_unsubscribe:
    handleUnsubscribe(cs, msg.arm_lcn_Ub_unsubscribe)
  of LcnUiBridgeClientMsgKind.lcn_Ub_admin_op:
    handleAdminOp(cs, msg.arm_lcn_Ub_admin_op)

proc serveConn(s: ptr Server, c: ConnInfo) =
  # [BCP l.393] No command before `_MODULE_init` returned.
  withLock s.lock:
    while not s.serving and not s.closing:
      wait(s.cond, s.lock)
  if s.isClosing:
    return
  let hub = newOutHub().valueOr:
    logError("basecamp_bridge: " & error)
    return
  var cs = ConnState(
    server: s,
    fd: c.fd,
    uid: c.uid,
    pid: c.pid,
    hub: hub,
    role: crNone,
    sessions: initTable[uint64, SessionRecord](),
    calls: initTable[uint64, CallRecord](),
    subs: initTable[uint64, SubRecord](),
    appBindings: initTable[string, string](),
  )
  defer:
    var sessIds: seq[uint64]
    for sid in cs.sessions.keys:
      sessIds.add(sid)
    for sid in sessIds:
      closeSessionInternal(cs, sid)
    closeAndFreeOutHub(hub)

  when defined(posix):
    while not s.isClosing:
      if not drainOutQueue(cs):
        break
      var fds =
        [TPollfd(fd: c.fd, events: POLLIN), TPollfd(fd: hub.wakeR, events: POLLIN)]
      let n = poll(addr fds[0], 2, 100)
      if n < 0:
        if errno == EINTR:
          continue
        break
      if n == 0:
        continue
      if (fds[1].revents and POLLIN) != 0:
        if not drainOutQueue(cs):
          break
      if (fds[0].revents and (POLLIN or POLLHUP or POLLERR)) != 0:
        var frame = readBridgeFrame(c.fd, s.idleTimeoutMs)
        if frame.isErr:
          if frame.error.kind notin {feEof, feTimeout}:
            discard cs.sendMsg(
              ubError(0'u64, uint8(ord(ecInvalidParams)), frame.error.message)
            )
          break
        var decoded = decodeClientFrame(frame.value)
        # [BC-C10] Wipe raw wire frame immediately after decoding.
        wipe(frame.value)
        if decoded.isErr:
          discard cs.sendMsg(ubError(0'u64, uint8(ord(ecInvalidParams)), decoded.error))
          break
        let disp = dispatchMsg(cs, decoded.value)
        wipeClientMsg(decoded.value)
        if disp.isErr:
          break
  elif defined(windows):
    let sockEv = winCreateEvent()
    if sockEv == 0:
      return
    defer:
      discard winEventSelect(c.fd, 0'u, 0'i32)
      discard winCloseHandle(sockEv)
    if winEventSelect(c.fd, sockEv, WIN_FD_READ or WIN_FD_CLOSE) < 0:
      return
    while not s.isClosing:
      if not drainOutQueue(cs):
        break
      let idx = winWaitTwoHandles(hub.wakeEv, sockEv, 100)
      if idx < 0:
        break
      if idx == 0:
        if not drainOutQueue(cs):
          break
        continue
      discard winEnumEvents(c.fd, sockEv, nil, nil, nil, nil, nil)
      var frame = readBridgeFrame(c.fd, s.idleTimeoutMs)
      if frame.isErr:
        if frame.error.kind notin {feEof, feTimeout}:
          discard
            cs.sendMsg(ubError(0'u64, uint8(ord(ecInvalidParams)), frame.error.message))
        break
      var decoded = decodeClientFrame(frame.value)
      wipe(frame.value)
      if decoded.isErr:
        discard cs.sendMsg(ubError(0'u64, uint8(ord(ecInvalidParams)), decoded.error))
        break
      let disp = dispatchMsg(cs, decoded.value)
      wipeClientMsg(decoded.value)
      if disp.isErr:
        break

proc workerMain(arg: (ptr Server, int)) {.thread.} =
  let (s, worker) = arg
  while true:
    var c = ConnInfo(fd: -1)
    withLock s.lock:
      while s.qLen == 0 and not s.closing:
        wait(s.cond, s.lock)
      if s.qLen > 0 and not s.closing:
        c = s.queue[s.qHead]
        s.qHead = (s.qHead + 1) mod s.maxConnections
        dec s.qLen
        inc s.inService
        s.active[worker] = c.fd
    if c.fd < 0:
      break
    serveConn(s, c)
    withLock s.lock:
      dec s.inService
      s.active[worker] = -1
    when defined(windows):
      winGracefulClose(c.fd)
    else:
      discard fdClose(c.fd)
  releasePerThread()

proc admit(s: ptr Server, fd: cint) =
  let peer = credOf(fd)
  if peer.isErr or not isSameOwner(peer.get):
    let who =
      if peer.isErr:
        "a connection whose credentials are unreadable (" & peer.error & ")"
      else:
        "a connection from " & peer.get.userText & " pid " &
          pidText(peer.get.pid.get(-1))
    discard fdClose(fd)
    s.logRefusal("refused " & who)
    return
  var admitted = false
  withLock s.lock:
    if not s.closing and s.qLen + s.inService < s.maxConnections:
      s.queue[(s.qHead + s.qLen) mod s.maxConnections] =
        ConnInfo(fd: fd, uid: peer.get.uid, pid: peer.get.pid.get(-1))
      inc s.qLen
      signal(s.cond)
      admitted = true
  if not admitted:
    discard writeBridgeServerMsg(
      fd,
      ubError(0'u64, uint8(ord(ecNotReady)), "basecamp_bridge busy or closing"),
      1_000,
    )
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
        logError("basecamp_bridge: poll: " & $strerror(errno))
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
      logError("basecamp_bridge: CreateEvent failed")
    else:
      defer:
        discard winEventSelect(s.listenFd, 0'u, 0'i32)
        discard winCloseHandle(acceptEv)
      if winEventSelect(s.listenFd, acceptEv, WIN_FD_ACCEPT or WIN_FD_CLOSE) < 0:
        logError("basecamp_bridge: WSAEventSelect(FD_ACCEPT) failed")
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
          let idx = winWaitTwoHandles(s.stopEv, acceptEv, WIN_INFINITE)
          if idx == 0 or idx < 0:
            break
          discard winEnumEvents(s.listenFd, acceptEv, nil, nil, nil, nil, nil)
  releasePerThread()

# Init and destroy -------------------------------------------------------------------

proc fail(message: string): Result[BridgeServer, InvocationFailure] =
  logError("basecamp_bridge: cannot start: " & message)
  err(failure(ecModule, message))

when defined(windows):
  type BoundSocket = tuple[fd: cint, volSerial: uint64, fileId: array[16, byte]]
else:
  type BoundSocket = tuple[fd: cint, dev: uint64, ino: uint64]

proc bindSocket(path: string): Result[BoundSocket, string] =
  when defined(posix):
    if not fitsSunPath(path):
      return err(path & " does not fit sun_path (" & $(sunPathMax() - 1) & " bytes)")
    var st: StatInfo
    if lstatPath(cstring(path), addr st) == 0:
      if not st.isSocket or st.uid != effectiveUid():
        return err(path & " exists and is not a socket of this user")
      if unlink(cstring(path)) != 0:
        return err(path & ": unlink: " & $strerror(errno))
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
    var stale: WinFileInfo
    if winFileInfo(cstring(path), addr stale) == 0:
      if stale.is_af_unix == 0 or stale.is_owner_self == 0:
        return err(path & " exists and is not a socket of this user")
      if winDeleteFile(cstring(path)) < 0:
        return err(path & ": cannot remove stale socket")
    elif winEntryExists(path):
      return err(path & " exists and is not a socket of this user")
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
    err("basecamp_bridge socket is not supported on this platform")

proc unlinkOwn(s: ptr Server) =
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
  free(s.allowedTargetsCbor)
  if s.queue != nil:
    deallocShared(s.queue)
  if s.active != nil:
    deallocShared(s.active)
  if s.workerThreads != nil:
    deallocShared(s.workerThreads)
  deinitCond(s.cond)
  deinitLock(s.lock)
  deallocShared(s)

proc stop(s: ptr Server) =
  s.stopping.store(true)
  withLock s.lock:
    s.closing = true
    for i in 0 ..< s.maxConnections:
      if s.active[i] >= 0:
        when defined(posix):
          discard shutdown(SocketHandle(s.active[i]), SHUT_RDWR)
        elif defined(windows):
          discard shutdownBoth(s.active[i])
    broadcast(s.cond)
  unlinkOwn(s)
  when defined(posix):
    var one = [byte(1)]
    discard write(s.wakeW, addr one[0], 1)
  elif defined(windows):
    discard winSetEvent(s.stopEv)
  if s.acceptStarted:
    joinThread(s.acceptThread)
  for i in 0 ..< s.started:
    joinThread(s.workerThreads[i])
  withLock s.lock:
    while s.qLen > 0:
      let fd = s.queue[s.qHead].fd
      when defined(windows):
        winGracefulClose(fd)
      else:
        discard fdClose(fd)
      s.qHead = (s.qHead + 1) mod s.maxConnections
      dec s.qLen
  discard fdClose(s.listenFd)
  when defined(posix):
    discard fdClose(s.wakeR)
    discard fdClose(s.wakeW)
  elif defined(windows):
    discard winCloseHandle(s.stopEv)
    s.stopEv = 0

proc initModule(
    _: type BridgeServer, init: ModuleInit, config: BasecampBridgeSettings
): Result[BridgeServer, InvocationFailure] =
  checkBinding(init.services.runtimeControl).isOkOr:
    return fail("the Runtime Control binding: " & $error)
  let maxConn = int(config.max_connections)
  let maxSess = int(config.max_sessions_per_conn)
  if maxConn < 1 or maxConn > MaxConnections:
    return fail("max_connections is 1 to " & $MaxConnections)
  if maxSess < 1 or maxSess > MaxSessionsPerConn:
    return fail("max_sessions_per_conn is 1 to " & $MaxSessionsPerConn)
  if config.idle_timeout_ms == 0:
    return fail("idle_timeout_ms must be >= 1")
  let bound = bindSocket(config.socket).valueOr:
    return fail(error)
  let fd = bound.fd
  var pipeFds: array[2, cint]
  when defined(posix):
    if pipe(pipeFds) != 0:
      let e = $strerror(errno)
      discard unlink(cstring(config.socket))
      discard fdClose(fd)
      return fail("pipe: " & e)
    for f in pipeFds:
      discard fcntl(f, F_SETFD, FD_CLOEXEC)
  elif defined(windows):
    let stopEv = winCreateManualEvent()
    if stopEv == 0:
      discard winDeleteFile(cstring(config.socket))
      discard fdClose(fd)
      return fail("CreateEvent failed")
  let s = cast[ptr Server](allocShared0(sizeof(Server)))
  initLock(s.lock)
  initCond(s.cond)
  s.rc = init.services.runtimeControl
  s.listenFd = fd
  when defined(windows):
    s.volSerial = bound.volSerial
    s.fileId = bound.fileId
    s.stopEv = stopEv
    s.wakeR = -1
    s.wakeW = -1
  else:
    s.dev = bound.dev
    s.ino = bound.ino
    s.wakeR = pipeFds[0]
    s.wakeW = pipeFds[1]
  s.path = share(config.socket)
  s.inspectorMode = config.mode.kind == BasecampBridgeSettingsModeChoiceKind.Inspector
  s.allowAdminOps = config.allow_admin_ops
  s.production =
    config.deployment.kind == BasecampBridgeSettingsDeploymentChoiceKind.Production
  s.idleTimeoutMs = int(config.idle_timeout_ms)
  s.maxConnections = maxConn
  s.maxSessionsPerConn = maxSess
  if config.allowed_targets.isSome and config.allowed_targets.get.len > 0:
    var items: seq[CborValue]
    for at in config.allowed_targets.get:
      items.add(toCbor(at))
    s.allowedTargetsCbor = share(encodeCbor(CborValue(kind: ckArray, items: items)))
  s.queue = cast[ptr UncheckedArray[ConnInfo]](allocShared0(sizeof(ConnInfo) * maxConn))
  s.active = cast[ptr UncheckedArray[cint]](allocShared0(sizeof(cint) * maxConn))
  for i in 0 ..< maxConn:
    s.active[i] = -1
  s.workerThreads = cast[ptr UncheckedArray[Thread[(ptr Server, int)]]](allocShared0(
    sizeof(Thread[(ptr Server, int)]) * maxConn
  ))
  s.lastRefusal = getMonoTime() - initDuration(seconds = 2)
  try:
    createThread(s.acceptThread, acceptMain, s)
    s.acceptStarted = true
    for i in 0 ..< maxConn:
      createThread(s.workerThreads[i], workerMain, (s, i))
      inc s.started
  except ResourceExhaustedError as e:
    stop(s)
    freeServer(s)
    return fail("cannot start a thread: " & e.msg)
  withLock s.lock:
    s.serving = true # [BCP l.393] init's last step
    broadcast(s.cond)
  logInfo("basecamp_bridge: serving " & config.socket)
  ok(BridgeServer(s: s))

proc destroyModule(m: BridgeServer) =
  if m.s != nil:
    stop(m.s)
    freeServer(m.s)
    m.s = nil

exportBasecampBridge(BridgeServer)

{.pop.}
