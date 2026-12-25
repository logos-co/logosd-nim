## The basecamp_view module (DECISIONS G967 on; tier5-plans/basecamp-per-app-plan.md
## §2.1-§2.4): Logos Basecamp's presentation relay. logosd runs it as each UI app's
## view instance (its id the Runtime's, named by the pair record) and as the
## shell's instance (`basecamp_shell`).
##
## A consumer-only `hosted_dynamic` module, placement `process`, compiled `--mm:orc`
## ([G277]). It binds its owner-only socket in initialization and serves it only once
## initialization has returned (BCP l.393). It admits a peer by its owner (uid, or SID
## on Windows) before reading a byte. The wire is `logos-core-nim.ui-view.v1`
## (`ui_view.cddl`).
##
## - **Fixed targets.** The instance calls only the targets its settings name: a view
##   instance its app's backend, basecamp_shell the Package Manager and the intents
##   module. No frame names an app, a module or an instance; a shell frame names a
##   target by its index. Per-app separation is therefore the Capability Authority's
##   decision on this instance's own grants.
## - **Roles.** `hello` fixes a connection's role. A view instance serves one `view`
##   connection (calls, subscriptions, `read`) and one `shell` connection (`file`,
##   `close_file`). basecamp_shell serves one `shell` connection (calls,
##   subscriptions). A second connection of a role is refused and logged.
## - **Routes.** On a target's first call or subscription the instance opens a route
##   by the target's contract root alone, with the access its settings name. It checks
##   that the route reached the target's instance, describes the provider the route
##   names, and materializes the route; it needs no `list_modules`. It renews ahead of
##   expiry ([G348]'s margin). A renewed route's old handle is released once its last
##   call or subscription ends. A route that ends is reported (`route_ended`), and the
##   next call opens a new one. Route handles and tickets never cross the socket.
## - **Files.** The shell's connection on a view instance passes the descriptor of a
##   file the user picked (`file`, SCM_RIGHTS); the view connection reads it by id
##   (`read`), or, for a new file the shell made to save to, appends to it (`write`,
##   G1051). Every id ends with either connection, and every close of a file to
##   write waits for a write in progress on it.
## - **Marked methods (G1052).** A call to a method marked sensitive must come
##   flagged; one that does not is refused before any call is made. The marks come
##   from the surface the target's provider describes as its route opens, so the
##   route opens first: while the route cannot open, such a call is answered with
##   that failure, and nothing is sent (Fable's v0.6.2 review §4, option (a)).
## - **Wiping.** A frame is wiped after decoding, a call's parameters right after
##   `prepare_call`, and a sensitive call's answer after it is sent (G967).
##
## Threads: one accept thread, and one worker per connection slot. Only the worker of
## the connection that makes calls touches routes and their handles, so a handle's
## operations are serialized (IF l.1935); the file table is shared, under the
## server's lock, and a close waits on `fileCond` for a write in progress. No
## callback takes a lock a worker holds while calling the binding.

{.push raises: [], gcsafe.}

import std/[algorithm, atomics, locks, monotimes, strutils, sysrand, tables, times]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/base/[entry, hex, perthread, testhooks, utf8clip, wipe]
import logos_sdk_common/cbor
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, outcome, provider, surface]
import logos_sdk/codegen/kitrt
from logos_sdk/kit/rcclient import checkBinding, `$`
import logos_core/runtime/bell
import logos_core/transport/io/[peercred, sock]
import ../[contractview, logging]
from ../ctlwire import isSameOwner, userText, peerOf
from logos_core/runtime/protinput import readProtectedInput
import ./[basecamp_view_kit, files, viewsettings, wire]

when defined(posix):
  import std/posix except Stat
elif defined(windows):
  import ../winutil

export results

testHooksMarker("basecamp_view")

const
  Backlog = 16
  SocketMode = 0o600
  RefusalLogEveryMs = 1_000
  MaxOutQueue = 2048
  MaxOutQueueBytes = 32 * 1024 * 1024
  MaxOutQueueHardBytes = 2 * MaxOutQueueBytes
    ## [IMPL; Fable's Stage 2 review] what ends and completions may add past it
  MaxSubQueued = 1024 ## [G339] what one subscription may have queued
  MaxSubs = 256
    ## [IMPL] subscriptions on one connection, a call's scoped events counted
    ## with them (Fable's Stage 2 review, fix 2)
  MaxScopedEvents = 16
    ## [IMPL; Fable's Stage 2 review, fix 2] the scoped events one call names,
    ## none twice (`ui_view.cddl`; the CDDL profile has no count bounds)
  MaxWireMessage = 512 ## `ui_view.cddl`: a frame's message, in bytes
  MaxWireDetail = 4096 ## `ui_view.cddl`: a completion's detail, in bytes
  MaxCalls = 1024 ## [IMPL] calls in flight on one connection
  MaxTargets* = 16 ## [IMPL] a shell instance's targets
  MaxFiles* = 64 ## [IMPL] files a view instance holds (`ui_view.cddl`)
  MaxWriteBytes* = 64'u64 * 1024 * 1024 * 1024
    ## [G1051; IMPL] the most a file to write takes, and its `max_bytes` when absent
  DefaultCallTimeoutMs = 30_000'u64
  MaxCallTimeoutMs = 300_000'u64
  RcCallTimeoutMs = 60_000
  CloseWaitMs = 5_000
  RenewMarginMs = 5_000'i64 ## [G348]
  RequestKeyPrefix = "uv-"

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

proc wallMs(): int64 =
  let t = getTime()
  t.toUnix * 1000 + int64(t.nanosecond div 1_000_000)

func code8(c: ErrorCode): uint8 =
  uint8(ord(c))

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

# Runtime Control calls (synchronous, on a worker thread) ----------------------------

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

proc makeRequestKey(): Result[string, string] =
  ## [G339] A fresh 128-bit key for every establishment and renewal.
  var b: array[16, byte]
  if not urandom(b):
    return err("no OS randomness for a request key")
  ok(RequestKeyPrefix & toHex(b))

# Outbound queue (shared heap; callbacks only push) ----------------------------------

type
  OutKind = enum
    okCallComplete
    okScopedEvent
    okEventPush
    okSubEnded
    okRouteEnded

  OutNode = object
    kind: OutKind
    id: uint64 ## req_id or sub_id
    handleNo: uint64 ## the handle a route or binding-ended subscription end came from
    handleSubId: LogosSubscriptionId ## the binding's id of an ended subscription
    target: int
    code: uint8
    sensitive: bool
    eventName: SharedBuf
    payload: SharedBuf
    message: SharedBuf
    detail: SharedBuf
    hasPayload, hasMessage, hasDetail: bool
    sub: pointer
      ## a scoped event's `SubCbCtx`, compared with the call's live ones and
      ## never read through (it may be freed by the time the node is sent)
    next: ptr OutNode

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
    target: int
    handleNo: uint64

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
  ## Ends and completions are always queued; events only within the bounds.
  ## [IMPL; Fable's Stage 2 review] A completion that would take the queue
  ## past `MaxOutQueueHardBytes` is queued without its payload, as a
  ## `transport` failure: a view that stops reading holds at most that much.
  var sz = node.payload.len + node.message.len + node.detail.len + node.eventName.len
  var accepted = false
  withLock h.lock:
    if not h.closed and node.kind == okCallComplete and node.hasPayload and
        h.bytes + sz > MaxOutQueueHardBytes:
      free(node.payload)
      node.hasPayload = false
      free(node.message)
      free(node.detail)
      node.hasDetail = false
      node.code = code8(ecTransport)
      node.message = share("the response was dropped: the connection is not being read")
      node.hasMessage = true
      sz = node.message.len
    if not h.closed and (
      node.kind in {okCallComplete, okRouteEnded, okSubEnded} or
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

func wireText*(s: string, max = MaxWireMessage): string =
  ## [Fable's Stage 2 review, fix 7] A target's or the binding's text as the
  ## wire takes it: valid UTF-8, at most `max` bytes cut on a boundary. A
  ## message that failed the schema would end the connection.
  if not isValidUtf8(s.toOpenArrayByte(0, s.high)):
    return "(the message was not valid UTF-8)"
  clipUtf8(s, max)

# The binding's callbacks (all {.lcnCallback.}; they only push) ----------------------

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
    node.code = code8(st.error.code)
    if st.error.message.isSome and st.error.message.get.len > 0:
      node.message = share(wireText(st.error.message.get))
      node.hasMessage = true
    # A detail past the wire's bound is dropped, not cut: a cut CBOR value
    # means nothing (fix 7).
    if st.error.detail.isSome and st.error.detail.get.len > 0 and
        st.error.detail.get.len <= MaxWireDetail:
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
    # [Fable's Stage 2 review, fix 3] A scoped event past the bound is dropped
    # while 1024 of its call's wait unsent; the wire has no notice for it, and
    # the next one is queued once the view reads. A subscription ends.
    if not ctx.scoped and not ctx.overflowed.exchange(true):
      let endNode = cast[ptr OutNode](allocShared0(sizeof(OutNode)))
      endNode.kind = okSubEnded
      endNode.id = ctx.subId
      endNode.code = code8(ecModule)
      endNode.message = share("subscription queue exceeded 1024 events")
      endNode.hasMessage = true
      discard pushOut(ctx.hub, endNode)
    return
  let node = cast[ptr OutNode](allocShared0(sizeof(OutNode)))
  if ctx.scoped:
    node.kind = okScopedEvent
    node.id = ctx.reqId
    node.sub = ctx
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
  if not pushOut(ctx.hub, node):
    # [fix 3] a refused event is not queued: its count is taken back
    discard ctx.queued.fetchSub(1)

proc onRouteEnd(reason: CErrorCode, userData: pointer) {.lcnCallback.} =
  let ctx = cast[ptr RouteCbCtx](userData)
  let node = cast[ptr OutNode](allocShared0(sizeof(OutNode)))
  node.kind = okRouteEnded
  node.target = ctx.target
  node.handleNo = ctx.handleNo
  node.code = code8(errorCode(int64(reason)).get(ecNotReady))
  discard pushOut(ctx.hub, node)

proc onRouteSubEnd(
    sub: LogosSubscriptionId, reason: CErrorCode, userData: pointer
) {.lcnCallback.} =
  let ctx = cast[ptr RouteCbCtx](userData)
  let node = cast[ptr OutNode](allocShared0(sizeof(OutNode)))
  node.kind = okSubEnded
  node.handleNo = ctx.handleNo
  node.handleSubId = sub
  node.code = code8(errorCode(int64(reason)).get(ecNotReady))
  node.message = share("the subscription was ended by the binding")
  node.hasMessage = true
  discard pushOut(ctx.hub, node)

# Server and connection state --------------------------------------------------------

type
  ConnInfo = object
    fd: cint
    uid: uint32
    pid: int32

  ClosedWrite = object
    ## [G1051; Fable's W2] what a closed file to write ended as, for a later
    ## `close_file` of its id
    id: uint64
    written: uint64
    failed: bool

  FileSlot = object
    used: bool
    id: uint64
    fd: cint
    write: bool ## [G1051] a file to append to; otherwise one to read
    maxBytes: uint64 ## a file to write: the most it takes
    pos: uint64 ## a file to write: its length as the instance wrote it
    failed: bool ## a file to write: a write failed; no later one lands
    busy: bool ## a file to write: a write is in progress, outside the lock
    closing: bool ## a close waits for the write in progress; no new one starts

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
    viewShape: bool ## an app's view instance; false: basecamp_shell
    idleTimeoutMs: int
    targetsCbor: SharedBuf ## the settings' targets, decoded by each worker
    slots: int ## connections admitted at once: the roles, and one to refuse a second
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
    viewOpen, shellOpen: bool ## a connection of the role is being served
    files: array[MaxFiles, FileSlot]
    fileCond: Cond ## [G1051] signalled when a write in progress ends
    closedWrites: array[MaxFiles, ClosedWrite]
      ## [G1051; Fable's W2] the last files to write closed, in a ring
    closedNext: int
    nextFileId: uint64 ## never reused within the instance's life (G974)
    selfId: SharedBuf ## the instance's own id, from get_self at the first hello

  ViewServer* = ref object
    s: ptr Server

  Role = enum
    roNone
    roView
    roShell

  Handle = ref object ## One materialized route handle.
    no: uint64
    h: LogosRouteHandle
    cbCtx: ptr RouteCbCtx
    inflight: int ## calls and active subscriptions on it
    ended, retired, released: bool
    retiredSubs: seq[ptr SubCbCtx] ## freed once the handle is released

  Target = object
    name, instance: string
    root: Digest
    access: LogosNSRuntimeControlRouteAccess
    schema: seq[byte] ## the provider's projected schema response, at the last describe
    surface: CallSurface
    routeId: string
    current: Handle ## nil: no open route
    old: seq[Handle] ## renewed or ended, released once their inflight is 0
    establishedMs, expiresMs: int64 ## wall-clock ms; expiresMs 0: no expiry

  ScopedSubRecord = object
    bindingSubId: LogosSubscriptionId
    ctx: ptr SubCbCtx

  CallRecord = object
    reqId: uint64
    target: int
    handle: Handle
    call: LogosAsyncCall
    cbCtx: ptr CallCbCtx
    sensitive: bool
    cancelled: bool
    scopedSubs: seq[ScopedSubRecord]

  SubRecord = object
    subId: uint64
    target: int
    handle: Handle
    bindingSubId: LogosSubscriptionId
    ctx: ptr SubCbCtx
    active: bool

  ConnState = object
    server: ptr Server
    fd: cint
    uid: uint32
    pid: int32
    hub: OutHub
    role: Role
    targets: seq[Target]
    nextSubId, nextHandleNo: uint64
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
    logWarn("basecamp_view: " & line)

proc decodedTargets(s: ptr Server): seq[Target] =
  let raw = bytesOf(s.targetsCbor)
  let v = decodeCbor(raw).valueOr:
    return @[]
  if v.kind != ckArray:
    return @[]
  for item in v.items:
    let t = BasecampViewTarget.fromCbor(item).valueOr:
      return @[]
    var root: Digest
    for i in 0 ..< root.len:
      root[i] = t.contract_root[i]
    result.add(
      Target(
        name: t.name,
        instance: t.instance,
        root: root,
        access: LogosNSRuntimeControlRouteAccess(
          methods: t.methods, subscribe_events: t.subscribe_events
        ),
      )
    )

# Files (a view instance's) ----------------------------------------------------------

proc keepClosed(s: ptr Server, f: FileSlot) =
  ## [G1051; Fable's W2] Under the lock: what a file to write ended as.
  if f.write:
    s.closedWrites[s.closedNext mod MaxFiles] =
      ClosedWrite(id: f.id, written: f.pos, failed: f.failed)
    inc s.closedNext

proc closeAllFiles(s: ptr Server) =
  ## [G974] Every file id ends with either connection of a view instance.
  ## [G1051] Each close is a barrier: no write lands after it.
  var fds: seq[cint]
  withLock s.lock:
    for f in s.files.mitems:
      if f.used:
        f.closing = true
    var busy = true
    while busy:
      busy = false
      for f in s.files:
        if f.used and f.busy:
          busy = true
      if busy:
        wait(s.fileCond, s.lock)
    for f in s.files.mitems:
      if f.used:
        fds.add(f.fd)
        keepClosed(s, f)
        f = FileSlot(fd: -1)
    # A close_file of one of these ids waits for this close to end.
    broadcast(s.fileCond)
  for fd in fds:
    closeFd(fd)

proc addFile(
    s: ptr Server, fd: cint, write: Opt[uint64]
): Result[(uint64, uint64), (ErrorCode, string)] =
  ## Takes `fd`: on any error it is closed. `write`: a file to append to, with
  ## the most it takes (G1051); none: a file to read.
  when defined(posix):
    var size = 0'u64
    if write.isSome:
      writableFileCheck(fd).isOkOr:
        closeFd(fd)
        return err((ecInvalidParams, "the descriptor is " & error))
    else:
      size = readableFileSize(fd).valueOr:
        closeFd(fd)
        return err((ecInvalidParams, "the descriptor is " & error))
    var id = 0'u64
    var why = ""
    withLock s.lock:
      if not s.viewOpen:
        why = "no view connection is open"
      else:
        for f in s.files.mitems:
          if not f.used:
            inc s.nextFileId
            id = s.nextFileId
            f = FileSlot(
              used: true,
              id: id,
              fd: fd,
              write: write.isSome,
              maxBytes: write.get(0'u64),
            )
            break
        if id == 0:
          why = "the instance holds " & $MaxFiles & " files already"
    if id == 0:
      closeFd(fd)
      return err((ecNotReady, why))
    ok((id, size))
  else:
    closeFd(fd)
    err((ecInvalidParams, "files are passed on POSIX only"))

type CloseResult = object
  known: bool ## handed out: open now, or closed before (ids are never reused)
  written: Opt[uint64] ## [G1051; Fable's W2] a file to write: its final length
  failed: bool ## a file to write: a write on it failed

proc closeFile(s: ptr Server, id: uint64): CloseResult =
  ## [G1051] Waits for a write in progress on the file, so none lands after.
  ## A file to write's end (closed now or before) is in the answer.
  var fd = cint(-1)
  withLock s.lock:
    var i = -1
    for j, f in s.files:
      if f.used and f.id == id:
        i = j
        break
    if i >= 0 and s.files[i].closing:
      # Another close of it (the end of a connection, the instance's stop)
      # waits for a write in progress: so does this answer.
      while s.files[i].used and s.files[i].id == id:
        wait(s.fileCond, s.lock)
    elif i >= 0:
      s.files[i].closing = true
      while s.files[i].used and s.files[i].id == id and s.files[i].busy:
        wait(s.fileCond, s.lock)
      if s.files[i].used and s.files[i].id == id:
        fd = s.files[i].fd
        keepClosed(s, s.files[i])
        s.files[i] = FileSlot(fd: -1)
        broadcast(s.fileCond)
    result.known = id >= 1 and id <= s.nextFileId
    for w in s.closedWrites:
      if w.id == id and id != 0:
        result.written = Opt.some(w.written)
        result.failed = w.failed
  if fd >= 0:
    closeFd(fd)

proc readFileAt(
    s: ptr Server, id: uint64, offset: uint64, length: int
): Result[seq[byte], (ErrorCode, string)] =
  ## Reads through a duplicate taken under the lock, so a concurrent
  ## `close_file` never leaves a reused descriptor number behind.
  when defined(posix):
    var dup = cint(-1)
    var known = false
    var toWrite = false
    withLock s.lock:
      for f in s.files:
        if f.used and f.id == id and not f.closing:
          known = true
          toWrite = f.write
          if not toWrite:
            dup = dupFd(f.fd)
          break
    if not known:
      return err((ecInvalidParams, "unknown file_id"))
    if toWrite:
      return err((ecInvalidParams, "file_id is a file to write, never read"))
    if dup < 0:
      return err((ecModule, "dup: " & errText(cint(-dup))))
    defer:
      closeFd(dup)
    let data = readAt(dup, offset, length).valueOr:
      return err((ecModule, error))
    ok(data)
  else:
    err((ecInvalidParams, "unknown file_id"))

when defined(lcnTestHooks):
  import std/os

  proc holdWriteForTests() =
    ## [G1051] A test build's write waits, once it is in progress, while the
    ## file `LCN_TEST_UV_WRITE_HOLD_FILE` names exists (a minute at most), so
    ## a test can close the file meanwhile. Inert unless the Module Host was
    ## given the name (`module_host_env`).
    let hold = getEnv("LCN_TEST_UV_WRITE_HOLD_FILE")
    if hold.len == 0:
      return
    let until = getMonoTime() + initDuration(seconds = 60)
    var told = false
    while fileExists(hold) and getMonoTime() < until:
      if not told:
        logInfo("test hook: a write is held while " & hold & " exists")
        told = true
      sleep(20)

when defined(lcnTestHooks) and defined(posix):
  var RlimitFsize {.importc: "RLIMIT_FSIZE", header: "<sys/resource.h>".}: cint

  proc limitFileSizeForTests() =
    ## [G1051] A test build's view instance limits the files it writes to
    ## `LCN_TEST_UV_FSIZE_LIMIT` bytes (RLIMIT_FSIZE), so a test reaches
    ## EFBIG. Inert unless the Module Host was given the name.
    let given = getEnv("LCN_TEST_UV_FSIZE_LIMIT")
    if given.len == 0:
      return
    try:
      let n = parseBiggestUInt(given)
      var lim = RLimit(rlim_cur: int(n), rlim_max: int(n))
      if setrlimit(RlimitFsize, lim) == 0:
        logInfo(
          "test hook: files this instance writes are limited to " & given & " bytes"
        )
      else:
        logError("test hook: setrlimit: " & $strerror(errno))
    except ValueError:
      logError("test hook: LCN_TEST_UV_FSIZE_LIMIT is no number: " & given)

type WriteOutcome = object
  code: ErrorCode
  ok: bool
  written: Opt[uint64] ## [G1051] on every answer for a known file to write
  message: string

proc writeFileAt(s: ptr Server, id: uint64, data: openArray[byte]): WriteOutcome =
  ## [G1051] Appends `data` at the file's own position. Outside the lock, with
  ## the slot marked busy: a close waits for it.
  when defined(posix):
    var fd = cint(-1)
    var at = 0'u64
    withLock s.lock:
      var i = -1
      for j, f in s.files:
        if f.used and f.id == id and not f.closing:
          i = j
          break
      if i < 0:
        return WriteOutcome(code: ecInvalidParams, message: "unknown file_id")
      template f(): untyped =
        s.files[i]

      if not f.write:
        return WriteOutcome(
          code: ecInvalidParams, message: "file_id is a file to read, never written"
        )
      if f.failed:
        return WriteOutcome(
          code: ecInvalidParams,
          written: Opt.some(f.pos),
          message: "an earlier write on this file failed; no later one lands",
        )
      if uint64(data.len) > f.maxBytes - f.pos:
        f.failed = true
        return WriteOutcome(
          code: ecInvalidParams,
          written: Opt.some(f.pos),
          message:
            "the write would pass max_bytes (" & $f.maxBytes &
            "); nothing of it was written, and the file failed",
        )
      f.busy = true
      fd = f.fd
      at = f.pos
    when defined(lcnTestHooks):
      holdWriteForTests()
    let (done, why) = appendAt(fd, at, data)
    let pos = at + uint64(done)
    withLock s.lock:
      for f in s.files.mitems:
        if f.used and f.id == id:
          f.pos = pos
          f.busy = false
          if why.len > 0:
            f.failed = true
          break
      broadcast(s.fileCond)
    if why.len > 0:
      WriteOutcome(
        code: ecModule, written: Opt.some(pos), message: why & "; the file failed"
      )
    else:
      WriteOutcome(ok: true, written: Opt.some(pos))
  else:
    WriteOutcome(code: ecInvalidParams, message: "unknown file_id")

# Routes -----------------------------------------------------------------------------

proc closeRouteById(s: ptr Server, routeId: string) =
  if routeId.len == 0:
    return
  let req = LogosNSRuntimeControlCloseRouteRequest(route: routeId).encode
  if req.isOk:
    discard rcCallSync(s.rc, "close_route", req.get, 5_000, addr s.stopping)

proc freeSubCtx(ctx: ptr SubCbCtx) =
  if ctx != nil:
    free(ctx.eventName)
    deallocShared(ctx)

proc releaseHandle(h: Handle) =
  ## [SPEC INTERFACE l.3927] Called once no call or subscription uses `h`.
  if h.released:
    return
  h.released = true
  h.h.vtable.release(addr h.h)
  for ctx in h.retiredSubs:
    freeSubCtx(ctx)
  h.retiredSubs.setLen(0)
  if h.cbCtx != nil:
    deallocShared(h.cbCtx)
    h.cbCtx = nil

proc settle(t: var Target, h: Handle) =
  ## Releases a handle no longer current once nothing uses it.
  if h.isNil or h.released or h == t.current or h.inflight > 0:
    return
  releaseHandle(h)
  var keep: seq[Handle]
  for x in t.old:
    if x != h:
      keep.add(x)
  t.old = keep

proc retire(t: var Target) =
  ## The current handle leaves use; released once its last call ends.
  if t.current.isNil:
    return
  let h = t.current
  h.retired = true
  t.current = nil
  t.old.add(h)
  settle(t, h)

proc describeTarget(
    cs: var ConnState,
    ti: int,
    module: string,
    provider: LogosNSRuntimeModuleProviderAddress,
): Result[void, (ErrorCode, string)] =
  ## [SPEC RUNTIME §2.4] The provider's surface, projected to the target's root:
  ## what the route carries, so no method or event of an interface (G1425).
  let s = cs.server
  let reqBytes = LogosNSRuntimeControlDescribeProviderRequest(provider: provider).encode.valueOr:
    return err((ecModule, error))
  let o =
    rcCallSync(s.rc, "describe_provider", reqBytes, RcCallTimeoutMs, addr s.stopping)
  if o.code != ecOk:
    return err((o.code, o.message.get($o.code)))
  let desc = LogosNSRuntimeControlDescribeProviderResponse.decode(o.response).valueOr:
    return err((ecModule, "describe_provider's answer: " & error))
  let opts = AcceptOptions(system: module.startsWith("logos_"))
  let binding = acceptCallSurfaceDescriptor(desc.surface, module, opts).valueOr:
    return err((ecModule, "describe_provider's surface: " & error))
  let sr = schemaResponse(binding, cs.targets[ti].root).valueOr:
    return err((ecNotReady, cs.targets[ti].name & ": " & error))
  let bytes = encodeCbor(sr)
  let cset = acceptSchemaResponse(bytes, opts).valueOr:
    return err((ecModule, "the projected schema: " & error))
  cs.targets[ti].schema = bytes
  cs.targets[ti].surface = ownSurface(cset)
  ok()

proc materialize(
    cs: var ConnState, ti: int, routeId: string
): Result[Handle, (ErrorCode, string)] =
  ## [SPEC INTERFACE l.3901-3908] A handle for `routeId`, with its two end
  ## registrations (IF l.1477).
  let s = cs.server
  var root: ContractRoot
  for i in 0 ..< root.len:
    root[i] = cs.targets[ti].root[i]
  inc cs.nextHandleNo
  let h = Handle(no: cs.nextHandleNo)
  let schema = cs.targets[ti].schema
  let mr = s.rc.vtable.materializeRoute(
    s.rc, cstring(routeId), addr root, ptrOf(schema), csize_t(schema.len), addr h.h
  )
  let shaped = checkOutcome(mr, handleShape(h.h.vtable, h.h.state))
  if shaped.isErr:
    if int64(mr.code) == 0 and h.h.vtable != nil and checkRoute(addr h.h).isOk:
      h.h.vtable.release(addr h.h)
    return err((shaped.error.code, shaped.error.message.get(shaped.error.reason)))
  let checked = checkRoute(addr h.h)
  if checked.isErr:
    return err((checked.error.code, checked.error.message.get(checked.error.reason)))
  h.cbCtx = cast[ptr RouteCbCtx](allocShared0(sizeof(RouteCbCtx)))
  h.cbCtx.hub = cs.hub
  h.cbCtx.target = ti
  h.cbCtx.handleNo = h.no
  let oe = h.h.vtable.observeEnd(addr h.h, onRouteEnd, h.cbCtx)
  h.ended = int64(oe.code) != 0
  discard h.h.vtable.observeSubscriptionEnd(addr h.h, onRouteSubEnd, h.cbCtx)
  ok(h)

func expiresOf(r: LogosNSRuntimeControlRouteRecord): int64 =
  if r.expires_at.isSome:
    int64(r.expires_at.get)
  else:
    0

func notReadyText(r: LogosNSRuntimeControlRouteRecord): string =
  if r.failure.isSome:
    r.failure.get.code &
      (if r.failure.get.message.isSome: ": " & r.failure.get.message.get
      else: "")
  else:
    "the route is " & $r.state.kind

proc openRoute(cs: var ConnState, ti: int): Result[void, (ErrorCode, string)] =
  ## [SPEC RUNTIME §9.3] A route by the target's root alone: the Capability
  ## Authority's decisions leave only the providers this instance's grants name.
  let s = cs.server
  if cs.targets[ti].routeId.len > 0:
    closeRouteById(s, cs.targets[ti].routeId)
    cs.targets[ti].routeId = ""
  let key = makeRequestKey().valueOr:
    return err((ecModule, error))
  let req = LogosNSRuntimeControlEstablishRouteRequest(
    request_key: key,
    contract: SchemaCommitment(schema_root: @(cs.targets[ti].root)),
    cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
      kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
    ),
    access: cs.targets[ti].access,
  ).encode.valueOr:
    return err((ecModule, error))
  let o = rcCallSync(s.rc, "establish_route", req, RcCallTimeoutMs, addr s.stopping)
  if o.code != ecOk:
    return err((o.code, o.message.get($o.code)))
  let resp = LogosNSRuntimeControlEstablishRouteResponse.decode(o.response).valueOr:
    return err((ecModule, "establish_route's answer: " & error))
  if resp.routes.len != 1:
    for r in resp.routes:
      closeRouteById(s, r.route)
    return err(
      (ecNotReady, cs.targets[ti].name & " has no provider this instance may reach")
    )
  let rec = resp.routes[0]
  if rec.state.kind != LogosNSRuntimeControlRouteStateKind.Ready:
    closeRouteById(s, rec.route)
    return err((ecNotReady, notReadyText(rec)))
  if rec.instance != Opt.some(cs.targets[ti].instance):
    # The settings name the instance; any other provider of the root is refused.
    closeRouteById(s, rec.route)
    logWarn(
      "basecamp_view: a route for " & cs.targets[ti].name &
        " reached another instance than " & cs.targets[ti].instance & "; closed"
    )
    return err((ecNotAuthorised, "not authorised"))
  let d = describeTarget(cs, ti, rec.module, rec.target_provider)
  if d.isErr:
    closeRouteById(s, rec.route)
    return err(d.error)
  let h = materialize(cs, ti, rec.route)
  if h.isErr:
    closeRouteById(s, rec.route)
    return err(h.error)
  cs.targets[ti].routeId = rec.route
  cs.targets[ti].current = h.get
  cs.targets[ti].establishedMs = wallMs()
  cs.targets[ti].expiresMs = expiresOf(rec)
  ok()

func needsRenewal(t: Target, now: int64, deadlineMs: int64): bool =
  ## [G348] Less than a tenth of the validity or 5 s left, or less than the
  ## call's deadline: a renewal does not extend a session (R l.3337-3338).
  if t.expiresMs <= 0:
    return false
  let validity = max(t.expiresMs - t.establishedMs, 0)
  let left = t.expiresMs - now
  left < max(validity div 10, RenewMarginMs) or left < deadlineMs

proc renew(cs: var ConnState, ti: int) =
  ## [SPEC RUNTIME l.3337-3338] A renewal and a new handle; on any failure the
  ## current handle stays in use until it ends.
  let s = cs.server
  let key = makeRequestKey().valueOr:
    return
  let req = LogosNSRuntimeControlRenewRouteRequest(
    request_key: key, route: cs.targets[ti].routeId
  ).encode.valueOr:
    return
  let o = rcCallSync(s.rc, "renew_route", req, RcCallTimeoutMs, addr s.stopping)
  if o.code != ecOk:
    return
  let resp = LogosNSRuntimeControlRenewRouteResponse.decode(o.response).valueOr:
    return
  if resp.route.state.kind != LogosNSRuntimeControlRouteStateKind.Ready:
    return
  let fresh = materialize(cs, ti, cs.targets[ti].routeId).valueOr:
    return
  retire(cs.targets[ti])
  cs.targets[ti].current = fresh
  cs.targets[ti].establishedMs = wallMs()
  cs.targets[ti].expiresMs = expiresOf(resp.route)

proc routeFor(
    cs: var ConnState, ti: int, deadlineMs: int64
): Result[Handle, (ErrorCode, string)] =
  ## The target's current handle: opened, renewed, or reopened after an end.
  if not cs.targets[ti].current.isNil and cs.targets[ti].current.ended:
    retire(cs.targets[ti])
  if cs.targets[ti].current.isNil:
    ?openRoute(cs, ti)
  elif needsRenewal(cs.targets[ti], wallMs(), deadlineMs):
    renew(cs, ti)
  ok(cs.targets[ti].current)

# Connection operations --------------------------------------------------------------

proc sendMsg(
    cs: var ConnState, msg: sink LcnUvServerMsg, sensitive = false
): Result[void, string] =
  # [IMPL] [v0.6.1 review L3] `msg` is always a wire.nim builder's result, which keeps
  # this `move` of a variant clear of upstream draft 6 (see writeViewServerMsg).
  writeViewServerMsg(cs.fd, move(msg), cs.server.idleTimeoutMs, sensitive)

proc refuse(
    cs: var ConnState, reqId: uint64, code: ErrorCode, message: string
): Result[void, string] =
  cs.sendMsg(uvError(reqId, code8(code), wireText(message)))

func scopedSubCount(cs: ConnState): int =
  ## [fix 2] The scoped events the connection's calls hold.
  for cr in cs.calls.values:
    result += cr.scopedSubs.len

func targetOpt(cs: ConnState, ti: int): Opt[uint8] =
  ## A shell frame names its target by index; a view instance's never does.
  if cs.server.viewShape:
    Opt.none(uint8)
  else:
    Opt.some(uint8(ti))

proc targetIndex(cs: ConnState, target: Opt[uint8]): Result[int, string] =
  if cs.server.viewShape:
    if target.isSome:
      return err("a view instance's frames name no target")
    ok(0)
  else:
    if target.isNone:
      return err("a frame on basecamp_shell names its target")
    if int(target.get) >= cs.targets.len:
      return err("no target " & $target.get)
    ok(int(target.get))

func callerRole(cs: ConnState): Role =
  ## The role that makes calls: `view` on a view instance, `shell` on basecamp_shell.
  if cs.server.viewShape: roView else: roShell

proc unsubscribeOn(
    cs: var ConnState, h: Handle, bindingSubId: LogosSubscriptionId, ctx: ptr SubCbCtx
) =
  ## Ends one of the handle's subscriptions; its context is freed now, or with
  ## the handle when the binding refused.
  if h.released:
    freeSubCtx(ctx)
    return
  let r = h.h.vtable.unsubscribe(addr h.h, bindingSubId)
  if int64(r.code) == 0:
    freeSubCtx(ctx)
  else:
    h.retiredSubs.add(ctx)

proc cleanupScopedSubs(cs: var ConnState, h: Handle, subs: var seq[ScopedSubRecord]) =
  for sc in subs:
    cs.unsubscribeOn(h, sc.bindingSubId, sc.ctx)
  subs.setLen(0)

proc finishCall(cs: var ConnState, reqId: uint64): bool =
  ## Releases a completed call and what it held; whether it was sensitive.
  if reqId notin cs.calls:
    return false
  var cr = cs.calls.getOrDefault(reqId)
  cs.calls.del(reqId)
  cr.call.vtable.release(addr cr.call)
  cs.cleanupScopedSubs(cr.handle, cr.scopedSubs)
  if cr.cbCtx != nil:
    deallocShared(cr.cbCtx)
  dec cr.handle.inflight
  settle(cs.targets[cr.target], cr.handle)
  cr.sensitive

proc endSub(cs: var ConnState, subId: uint64) =
  ## A subscription the binding or its route ended: no longer active.
  cs.subs.withValue(subId, sr):
    if sr.active:
      sr.active = false
      dec sr.handle.inflight
      settle(cs.targets[sr.target], sr.handle)

proc drainOutQueue(cs: var ConnState): bool =
  ## Sends what the callbacks queued. False on an I/O failure.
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
      let sens = cs.finishCall(node.id) or node.sensitive
      var payload =
        if node.hasPayload:
          Opt.some(bytesOf(node.payload))
        else:
          Opt.none(seq[byte])
      var msg =
        if node.hasMessage:
          Opt.some(textOf(node.message))
        else:
          Opt.none(string)
      var det =
        if node.hasDetail:
          Opt.some(bytesOf(node.detail))
        else:
          Opt.none(seq[byte])
      sendRes = cs.sendMsg(
        uvCallComplete(
          node.id,
          node.code,
          move(payload),
          move(msg),
          move(det),
          (if sens: Opt.some(true) else: Opt.none(bool)),
        ),
        sensitive = sens,
      )
    of okScopedEvent:
      var live = false
      cs.calls.withValue(node.id, cr):
        live = true
        # [fix 3] One off its subscription's count, as a plain event's below;
        # the context is compared with the call's live ones, never read first.
        for sc in cr.scopedSubs:
          if pointer(sc.ctx) == node.sub:
            discard sc.ctx.queued.fetchSub(1)
      if live:
        sendRes = cs.sendMsg(
          uvScopedEvent(node.id, textOf(node.eventName), bytesOf(node.payload))
        )
    of okEventPush:
      cs.subs.withValue(node.id, sr):
        if sr.ctx != nil:
          discard sr.ctx.queued.fetchSub(1)
        if sr.active:
          sendRes = cs.sendMsg(uvEventPush(node.id, bytesOf(node.payload)))
    of okSubEnded:
      var subId = 0'u64
      if node.handleNo != 0:
        for id, sr in cs.subs.pairs:
          if sr.handle.no == node.handleNo and sr.bindingSubId == node.handleSubId:
            subId = id
            break
      else:
        subId = node.id
      if subId != 0 and subId in cs.subs and cs.subs.getOrDefault(subId).active:
        cs.endSub(subId)
        let msg =
          if node.hasMessage:
            Opt.some(textOf(node.message))
          else:
            Opt.none(string)
        sendRes = cs.sendMsg(uvSubEnded(subId, node.code, msg))
    of okRouteEnded:
      let ti = node.target
      if ti >= 0 and ti < cs.targets.len:
        var h: Handle = nil
        if not cs.targets[ti].current.isNil and
            cs.targets[ti].current.no == node.handleNo:
          h = cs.targets[ti].current
        else:
          for x in cs.targets[ti].old:
            if x.no == node.handleNo:
              h = x
        if not h.isNil and not h.ended:
          h.ended = true
          # Its subscriptions ended with it (`route_ended` says so).
          var ended: seq[uint64]
          for id, sr in cs.subs.pairs:
            if sr.handle == h and sr.active:
              ended.add(id)
          for id in ended:
            cs.endSub(id)
          if h == cs.targets[ti].current:
            retire(cs.targets[ti])
            sendRes = cs.sendMsg(
              uvRouteEnded(cs.targetOpt(ti), node.code, Opt.some("the route ended"))
            )
          else:
            settle(cs.targets[ti], h)
    freeOutNode(node)
    if sendRes.isErr:
      return false

proc handleCall(cs: var ConnState, req: var LcnUvCall): Result[void, string] =
  defer:
    wipe(req.params_cbor)
  if cs.role != cs.callerRole:
    return cs.refuse(req.req_id, ecNotAuthorised, "this connection makes no calls")
  let ti = cs.targetIndex(req.target).valueOr:
    return cs.refuse(req.req_id, ecInvalidParams, error)
  if req.req_id in cs.calls:
    return
      cs.refuse(req.req_id, ecInvalidParams, "a call with this req_id is in flight")
  if cs.calls.len >= MaxCalls:
    return cs.refuse(req.req_id, ecNotReady, "too many calls in flight")
  let timeoutMs =
    clamp(req.timeout_ms.get(DefaultCallTimeoutMs), 1'u64, MaxCallTimeoutMs)
  let h = cs.routeFor(ti, int64(timeoutMs)).valueOr:
    return cs.sendMsg(
      uvCallComplete(req.req_id, code8(error[0]), message = Opt.some(error[1]))
    )
  var bare = ""
  var marked = false
  for sm in cs.targets[ti].surface.methods:
    if sm.bare == req.`method` or sm.name == req.`method`:
      bare = sm.bare
      marked = sm.sensitiveRequest or sm.sensitiveResponse
      break
  if bare.len == 0:
    return cs.refuse(
      req.req_id,
      ecInvalidParams,
      "method " & req.`method` & " is not in " & cs.targets[ti].name & "'s contract",
    )
  # [G1052; Fable's QML design addendum, F14] A call to a marked method must
  # come flagged: one that does not is refused, and nothing is called.
  if marked and not req.sensitive.get(false):
    return cs.refuse(
      req.req_id,
      ecInvalidParams,
      "method " & req.`method` & " is marked sensitive; its call must come flagged",
    )
  let sensitive = req.sensitive.get(false)
  var scopedSubs: seq[ScopedSubRecord]
  if req.scoped_events.isSome:
    # [Fable's Stage 2 review, fix 2] At most 16 names, none twice, counted
    # with the connection's subscriptions.
    let names = req.scoped_events.get
    if names.len > MaxScopedEvents:
      return cs.refuse(
        req.req_id,
        ecInvalidParams,
        "a call names at most " & $MaxScopedEvents & " scoped events",
      )
    for i in 1 ..< names.len:
      if names[i] in names[0 ..< i]:
        return cs.refuse(
          req.req_id,
          ecInvalidParams,
          "the scoped event " & names[i] & " is named twice",
        )
    if cs.subs.len + cs.scopedSubCount + names.len > MaxSubs:
      return cs.refuse(req.req_id, ecNotReady, "too many subscriptions")
    for evName in req.scoped_events.get:
      if cs.targets[ti].surface.findEvent(evName).isNone:
        cs.cleanupScopedSubs(h, scopedSubs)
        return cs.refuse(
          req.req_id, ecInvalidParams, "event " & evName & " is not in the contract"
        )
      let ctx = cast[ptr SubCbCtx](allocShared0(sizeof(SubCbCtx)))
      ctx.hub = cs.hub
      ctx.scoped = true
      ctx.reqId = req.req_id
      ctx.eventName = share(evName)
      var raw: LogosSubscriptionId = 0
      let sr =
        h.h.vtable.subscribe(addr h.h, cstring(evName), onRouteEvent, ctx, addr raw)
      if int64(sr.code) != 0:
        freeSubCtx(ctx)
        cs.cleanupScopedSubs(h, scopedSubs)
        let code = errorCode(int64(sr.code)).get(ecModule)
        return
          cs.refuse(req.req_id, code, (if sr.message != nil: $sr.message
            else: $code))
      scopedSubs.add(ScopedSubRecord(bindingSubId: raw, ctx: ctx))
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
  let pr = h.h.vtable.prepareCall(
    addr h.h,
    cstring(bare),
    ptrOf(req.params_cbor),
    csize_t(req.params_cbor.len),
    addr options,
    addr callbacks,
    addr call,
  )
  # [G967] The parameters are copied: wiped now.
  wipe(req.params_cbor)
  let shaped = checkOutcome(pr, handleShape(call.vtable, call.state))
  var refusal = Opt.none(AbiFailure)
  if shaped.isErr:
    if int64(pr.code) == 0 and call.vtable != nil and call.state != nil and
        checkAsyncCall(addr call).isOk:
      call.vtable.release(addr call)
    refusal = Opt.some(shaped.error)
  else:
    let checked = checkAsyncCall(addr call)
    if checked.isErr:
      refusal = Opt.some(checked.error)
  if refusal.isSome:
    deallocShared(cbCtx)
    cs.cleanupScopedSubs(h, scopedSubs)
    return cs.sendMsg(
      uvCallComplete(
        req.req_id,
        code8(refusal.get.code),
        message = refusal.get.message,
        detail = refusal.get.detail,
        sensitive = (if sensitive: Opt.some(true) else: Opt.none(bool)),
      )
    )
  inc h.inflight
  cs.calls[req.req_id] = CallRecord(
    reqId: req.req_id,
    target: ti,
    handle: h,
    call: call,
    cbCtx: cbCtx,
    sensitive: sensitive,
    scopedSubs: scopedSubs,
  )
  cs.calls.withValue(req.req_id, cr):
    cr.call.vtable.submit(addr cr.call)
  ok()

proc handleCancel(cs: var ConnState, req: LcnUvCancel): Result[void, string] =
  if cs.role != cs.callerRole:
    return cs.refuse(req.req_id, ecNotAuthorised, "this connection makes no calls")
  if req.target_req_id notin cs.calls:
    return cs.refuse(req.req_id, ecInvalidParams, "unknown target_req_id")
  cs.calls.withValue(req.target_req_id, cr):
    if not cr.cancelled:
      cr.cancelled = true
      cr.call.vtable.cancel(addr cr.call)
  ok()

proc handleSubscribe(cs: var ConnState, req: LcnUvSubscribe): Result[void, string] =
  if cs.role != cs.callerRole:
    return cs.refuse(req.req_id, ecNotAuthorised, "this connection makes no calls")
  let ti = cs.targetIndex(req.target).valueOr:
    return cs.refuse(req.req_id, ecInvalidParams, error)
  if cs.subs.len + cs.scopedSubCount >= MaxSubs:
    return cs.refuse(req.req_id, ecNotReady, "too many subscriptions")
  let h = cs.routeFor(ti, 0).valueOr:
    return cs.refuse(req.req_id, error[0], error[1])
  if cs.targets[ti].surface.findEvent(req.event_name).isNone:
    return cs.refuse(
      req.req_id, ecInvalidParams, "event " & req.event_name & " is not in the contract"
    )
  inc cs.nextSubId
  let subId = cs.nextSubId
  let ctx = cast[ptr SubCbCtx](allocShared0(sizeof(SubCbCtx)))
  ctx.hub = cs.hub
  ctx.subId = subId
  ctx.eventName = share(req.event_name)
  var raw: LogosSubscriptionId = 0
  let sr =
    h.h.vtable.subscribe(addr h.h, cstring(req.event_name), onRouteEvent, ctx, addr raw)
  if int64(sr.code) != 0:
    freeSubCtx(ctx)
    let code = errorCode(int64(sr.code)).get(ecModule)
    return cs.refuse(req.req_id, code, (if sr.message != nil: $sr.message
      else: $code))
  inc h.inflight
  cs.subs[subId] = SubRecord(
    subId: subId, target: ti, handle: h, bindingSubId: raw, ctx: ctx, active: true
  )
  cs.sendMsg(uvSubOpened(req.req_id, subId))

proc handleUnsubscribe(cs: var ConnState, req: LcnUvUnsubscribe): Result[void, string] =
  if cs.role != cs.callerRole:
    return cs.refuse(req.req_id, ecNotAuthorised, "this connection makes no calls")
  if req.sub_id notin cs.subs:
    return cs.refuse(req.req_id, ecInvalidParams, "unknown sub_id")
  let sr = cs.subs.getOrDefault(req.sub_id)
  cs.subs.del(req.sub_id)
  if sr.active:
    cs.unsubscribeOn(sr.handle, sr.bindingSubId, sr.ctx)
    dec sr.handle.inflight
    settle(cs.targets[sr.target], sr.handle)
  else:
    freeSubCtx(sr.ctx)
  cs.sendMsg(uvSubEnded(req.sub_id, 0'u8))

proc handleRead(cs: var ConnState, req: LcnUvRead): Result[void, string] =
  if not cs.server.viewShape or cs.role != roView:
    return cs.refuse(req.req_id, ecNotAuthorised, "read is a view connection's")
  if req.length == 0 or int(req.length) > MaxReadBytes:
    return cs.sendMsg(
      uvReadResult(
        req.req_id,
        code8(ecInvalidParams),
        message = Opt.some("length is 1 to " & $MaxReadBytes),
      )
    )
  var data = readFileAt(cs.server, req.file_id, req.offset, int(req.length)).valueOr:
    return cs.sendMsg(
      uvReadResult(req.req_id, code8(error[0]), message = Opt.some(error[1]))
    )
  cs.sendMsg(uvReadResult(req.req_id, 0'u8, Opt.some(move(data))))

proc handleFile(
    cs: var ConnState, req: LcnUvFile, fds: var seq[cint]
): Result[void, string] =
  if not cs.server.viewShape or cs.role != roShell:
    closeFds(fds)
    return cs.refuse(
      req.req_id, ecNotAuthorised, "file is a view instance's shell connection's"
    )
  if fds.len != 1:
    closeFds(fds)
    return cs.refuse(req.req_id, ecInvalidParams, "a file frame carries one descriptor")
  let fd = fds[0]
  fds.setLen(0)
  var write = Opt.none(uint64)
  if req.write.isSome:
    # [G1051; Fable's F11 condition 4] 1 to 64 GiB, absent the most.
    let most = req.write.get.max_bytes.get(MaxWriteBytes)
    if most == 0 or most > MaxWriteBytes:
      closeFd(fd)
      return
        cs.refuse(req.req_id, ecInvalidParams, "max_bytes is 1 to " & $MaxWriteBytes)
    write = Opt.some(most)
  let (id, size) = addFile(cs.server, fd, write).valueOr:
    return cs.refuse(req.req_id, error[0], error[1])
  cs.sendMsg(uvFileOpened(req.req_id, id, size))

proc handleWrite(cs: var ConnState, req: LcnUvWrite): Result[void, string] =
  ## [G1051] Appends to a file to write; `wipeClientMsg` wipes a flagged
  ## write's data after it.
  if not cs.server.viewShape or cs.role != roView:
    return cs.refuse(req.req_id, ecNotAuthorised, "write is a view connection's")
  if req.data.len == 0 or req.data.len > MaxReadBytes:
    return cs.sendMsg(
      uvWriteResult(
        req.req_id,
        code8(ecInvalidParams),
        message = Opt.some("data is 1 to " & $MaxReadBytes & " bytes"),
      )
    )
  let w = writeFileAt(cs.server, req.file_id, req.data)
  cs.sendMsg(
    uvWriteResult(
      req.req_id,
      (if w.ok: 0'u8 else: code8(w.code)),
      w.written,
      (if w.ok: Opt.none(string) else: Opt.some(w.message)),
    )
  )

proc handleCloseFile(cs: var ConnState, req: LcnUvCloseFile): Result[void, string] =
  if not cs.server.viewShape or cs.role != roShell:
    return cs.refuse(
      req.req_id, ecNotAuthorised, "close_file is a view instance's shell connection's"
    )
  # [G1051] An id closed before answers file_closed too, so the shell is never
  # left unsure; only an id never handed out is unknown. [Fable's W2] For a
  # file to write, the answer says its length and whether it failed.
  let r = closeFile(cs.server, req.file_id)
  if not r.known:
    return cs.refuse(req.req_id, ecInvalidParams, "unknown file_id")
  cs.sendMsg(uvFileClosed(req.req_id, req.file_id, r.written, r.failed))

proc selfIdOf(s: ptr Server): Result[string, string] =
  ## [G975] The instance's own id, from get_self (asked once, then kept).
  withLock s.lock:
    if s.selfId.len > 0:
      return ok(textOf(s.selfId))
  let reqBytes = LogosNSRuntimeControlGetSelfRequest().encode.valueOr:
    return err(error)
  let o = rcCallSync(s.rc, "get_self", reqBytes, RcCallTimeoutMs, addr s.stopping)
  if o.code != ecOk:
    return err("get_self: " & o.message.get($o.code))
  let me = LogosNSRuntimeControlGetSelfResponse.decode(o.response).valueOr:
    return err("get_self's answer: " & error)
  let id = me.consumer.module_instance_id
  withLock s.lock:
    if s.selfId.len == 0:
      s.selfId = share(id)
  ok(id)

proc handleHello(cs: var ConnState, req: LcnUvHello): Result[void, string] =
  ## Fixes the role; a second connection of a role is refused and logged.
  let s = cs.server
  let view = req.role.kind == LcnUvHelloRoleChoiceKind.View
  if view and not s.viewShape:
    s.logRefusal("refused a view connection on basecamp_shell")
    discard
      cs.refuse(0, ecInvalidParams, "basecamp_shell serves a shell connection only")
    return err("refused")
  var taken = false
  withLock s.lock:
    if view:
      taken = s.viewOpen
      if not taken:
        s.viewOpen = true
    else:
      taken = s.shellOpen
      if not taken:
        s.shellOpen = true
  if taken:
    let role = if view: "view" else: "shell"
    s.logRefusal(
      "refused a second " & role & " connection (pid " & pidText(cs.pid) & ")"
    )
    discard cs.refuse(0, ecNotReady, "a " & role & " connection is already open")
    return err("refused")
  cs.role = if view: roView else: roShell
  let me = selfIdOf(s).valueOr:
    discard cs.refuse(0, ecNotReady, "this instance cannot name itself: " & error)
    return err("refused")
  var infos: seq[LcnUvTargetInfo]
  for t in cs.targets:
    infos.add(LcnUvTargetInfo(name: t.name, contract_root: @(t.root)))
  cs.sendMsg(uvReady(view, me, infos))

proc dispatch(
    cs: var ConnState, msg: var LcnUvClientMsg, fds: var seq[cint]
): Result[void, string] =
  if msg.kind != LcnUvClientMsgKind.lcn_Uv_file and fds.len > 0:
    closeFds(fds)
    discard
      cs.refuse(0, ecInvalidParams, "a descriptor came with a frame other than file")
    return err("refused")
  case msg.kind
  of LcnUvClientMsgKind.lcn_Uv_hello:
    discard cs.refuse(0, ecInvalidParams, "hello comes once, first")
    err("refused")
  of LcnUvClientMsgKind.lcn_Uv_call:
    handleCall(cs, msg.arm_lcn_Uv_call)
  of LcnUvClientMsgKind.lcn_Uv_cancel:
    handleCancel(cs, msg.arm_lcn_Uv_cancel)
  of LcnUvClientMsgKind.lcn_Uv_subscribe:
    handleSubscribe(cs, msg.arm_lcn_Uv_subscribe)
  of LcnUvClientMsgKind.lcn_Uv_unsubscribe:
    handleUnsubscribe(cs, msg.arm_lcn_Uv_unsubscribe)
  of LcnUvClientMsgKind.lcn_Uv_read:
    handleRead(cs, msg.arm_lcn_Uv_read)
  of LcnUvClientMsgKind.lcn_Uv_write:
    handleWrite(cs, msg.arm_lcn_Uv_write)
  of LcnUvClientMsgKind.lcn_Uv_file:
    handleFile(cs, msg.arm_lcn_Uv_file, fds)
  of LcnUvClientMsgKind.lcn_Uv_close_file:
    handleCloseFile(cs, msg.arm_lcn_Uv_close_file)

proc teardown(cs: var ConnState) =
  ## Cancels the connection's calls and waits for them, ends its
  ## subscriptions, releases every handle and closes every route.
  for _, cr in cs.calls.mpairs:
    if not cr.cancelled:
      cr.cancelled = true
      cr.call.vtable.cancel(addr cr.call)
  var subIds: seq[uint64]
  for id in cs.subs.keys:
    subIds.add(id)
  for id in subIds:
    let sr = cs.subs.getOrDefault(id)
    cs.subs.del(id)
    if sr.active:
      cs.unsubscribeOn(sr.handle, sr.bindingSubId, sr.ctx)
      dec sr.handle.inflight
    else:
      freeSubCtx(sr.ctx)
  let deadline = getMonoTime() + initDuration(milliseconds = CloseWaitMs)
  while cs.calls.len > 0 and getMonoTime() < deadline:
    let node = popOut(cs.hub)
    if node == nil:
      when defined(posix):
        var p = TPollfd(fd: cs.hub.wakeR, events: POLLIN)
        discard poll(addr p, 1, 20)
        var drainBuf: array[64, byte]
        discard posix.read(cs.hub.wakeR, addr drainBuf[0], drainBuf.len)
      elif defined(windows):
        discard winWaitHandle(cs.hub.wakeEv, 20)
      continue
    if node.kind == okCallComplete:
      discard cs.finishCall(node.id)
    freeOutNode(node)
  for t in cs.targets.mitems:
    var all = t.old
    if not t.current.isNil:
      all.add(t.current)
    t.current = nil
    t.old.setLen(0)
    for h in all:
      releaseHandle(h)
    closeRouteById(cs.server, t.routeId)
    t.routeId = ""

proc readAndDispatch(cs: var ConnState): bool =
  ## One frame: decoded, wiped, dispatched. False ends the connection. Only a
  ## view instance's shell connection accepts descriptors (G974 rule 4).
  let acceptFds = cs.server.viewShape and cs.role == roShell
  var f = readViewFrame(cs.fd, cs.server.idleTimeoutMs, acceptFds = acceptFds).valueOr:
    if error.kind notin {feEof, feTimeout}:
      discard cs.refuse(0, ecInvalidParams, error.message)
    return false
  var m = decodeClientFrame(f.bytes).valueOr:
    wipe(f.bytes)
    closeFds(f.fds)
    discard cs.refuse(0, ecInvalidParams, error)
    return false
  wipe(f.bytes)
  let r = dispatch(cs, m, f.fds)
  wipeClientMsg(m)
  closeFds(f.fds)
  r.isOk

proc serveConn(s: ptr Server, c: ConnInfo) =
  ## [BCP l.393] Nothing is served before `_MODULE_init` returned.
  withLock s.lock:
    while not s.serving and not s.closing:
      wait(s.cond, s.lock)
  if s.isClosing:
    return
  let hub = newOutHub().valueOr:
    logError("basecamp_view: " & error)
    return
  var cs = ConnState(
    server: s,
    fd: c.fd,
    uid: c.uid,
    pid: c.pid,
    hub: hub,
    targets: decodedTargets(s),
    calls: initTable[uint64, CallRecord](),
    subs: initTable[uint64, SubRecord](),
  )
  var leakHub = false
  defer:
    if cs.role != roNone:
      teardown(cs)
      leakHub = cs.calls.len > 0
      if leakHub:
        # A call that never completed may still call back into the hub.
        logError(
          "basecamp_view: " & $cs.calls.len & " calls did not end; their state is kept"
        )
      # [Fable's Stage 2 review] The files close before the flag clears: a new
      # view connection accepted in between never reads the last one's ids.
      if s.viewShape:
        closeAllFiles(s)
      withLock s.lock:
        if cs.role == roView:
          s.viewOpen = false
        elif cs.role == roShell:
          s.shellOpen = false
    if not leakHub:
      closeAndFreeOutHub(hub)
  # The first frame is hello.
  block hello:
    var first = readViewFrame(c.fd, s.idleTimeoutMs, acceptFds = false).valueOr:
      if error.kind notin {feEof, feTimeout}:
        discard cs.refuse(0, ecInvalidParams, error.message)
      return
    if first.fds.len > 0:
      wipe(first.bytes)
      closeFds(first.fds)
      discard cs.refuse(0, ecInvalidParams, "a descriptor came with hello")
      return
    var msg = decodeClientFrame(first.bytes).valueOr:
      wipe(first.bytes)
      discard cs.refuse(0, ecInvalidParams, error)
      return
    wipe(first.bytes)
    if msg.kind != LcnUvClientMsgKind.lcn_Uv_hello:
      wipeClientMsg(msg)
      discard cs.refuse(0, ecInvalidParams, "the first frame is hello")
      return
    if handleHello(cs, msg.arm_lcn_Uv_hello).isErr:
      return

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
        if not readAndDispatch(cs):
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
      # [IMPL; v0.6.1 review H2; Fable's v0.6.2 review §1.1] Every pass looks at
      # the socket, as POSIX's loop does on every pass `poll` wakes: after an idle
      # tick (only a wait that failed ends the connection), after a hub wake (so
      # events a provider pushes faster than the loop turns cannot hold back a
      # `cancel` or an `unsubscribe`), and after the socket's own event. The loop
      # then does not rely on Winsock's FD_CLOSE alone to learn that the peer
      # closed.
      let idx = winWaitTwoHandles(hub.wakeEv, sockEv, 100)
      if idx == WIN_WAIT_TWO_FAILED:
        break
      if idx == 0 and not drainOutQueue(cs):
        break
      discard winEnumEvents(c.fd, sockEv, nil, nil, nil, nil, nil)
      # [IMPL; v0.6.1 review H2] The event alone does not mean a frame waits: a
      # recv that leaves bytes behind posts FD_READ again, so it can still be set
      # after readViewFrame took the whole frame. Only a socket with bytes or its
      # end to read is read, as POSIX reads on POLLIN; otherwise the relay would
      # sit in a read while a completion waits in the hub. Clearing the event
      # before this check loses nothing: bytes that come after the clear set it
      # again, and the next wait returns at once. The check is a plain `select`
      # (no wake event), so it keeps the socket's WSAEventSelect association.
      let readable = winWaitSocket(c.fd, false, 0).valueOr:
        break
      if readable[0] and not readAndDispatch(cs):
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
        s.qHead = (s.qHead + 1) mod s.slots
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
    if not s.closing and s.qLen + s.inService < s.slots:
      s.queue[(s.qHead + s.qLen) mod s.slots] =
        ConnInfo(fd: fd, uid: peer.get.uid, pid: peer.get.pid.get(-1))
      inc s.qLen
      signal(s.cond)
      admitted = true
  if not admitted:
    s.logRefusal("refused a connection: every slot is in use")
    discard writeViewServerMsg(
      fd, uvError(0'u64, code8(ecNotReady), "basecamp_view is busy or closing"), 1_000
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
        logError("basecamp_view: poll: " & $strerror(errno))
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
      logError("basecamp_view: CreateEvent failed")
    else:
      defer:
        discard winEventSelect(s.listenFd, 0'u, 0'i32)
        discard winCloseHandle(acceptEv)
      if winEventSelect(s.listenFd, acceptEv, WIN_FD_ACCEPT or WIN_FD_CLOSE) < 0:
        logError("basecamp_view: WSAEventSelect(FD_ACCEPT) failed")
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

proc fail(message: string): Result[ViewServer, InvocationFailure] =
  logError("basecamp_view: cannot start: " & message)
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
    err("the basecamp_view socket is not supported on this platform")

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
  free(s.targetsCbor)
  free(s.selfId)
  if s.queue != nil:
    deallocShared(s.queue)
  if s.active != nil:
    deallocShared(s.active)
  if s.workerThreads != nil:
    deallocShared(s.workerThreads)
  deinitCond(s.fileCond)
  deinitCond(s.cond)
  deinitLock(s.lock)
  deallocShared(s)

proc stop(s: ptr Server) =
  s.stopping.store(true)
  withLock s.lock:
    s.closing = true
    for i in 0 ..< s.slots:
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
      s.qHead = (s.qHead + 1) mod s.slots
      dec s.qLen
  closeAllFiles(s)
  discard fdClose(s.listenFd)
  when defined(posix):
    discard fdClose(s.wakeR)
    discard fdClose(s.wakeW)
  elif defined(windows):
    discard winCloseHandle(s.stopEv)
    s.stopEv = 0

proc checkSettings*(config: BasecampViewSettings): Result[void, string] =
  ## What the instance refuses to start with, whoever provisioned it.
  let view = config.shape.kind == BasecampViewSettingsShapeChoiceKind.View
  if view and config.targets.len != 1:
    return err("a view instance has exactly one target")
  if not view and (config.targets.len < 1 or config.targets.len > MaxTargets):
    return err("basecamp_shell has 1 to " & $MaxTargets & " targets")
  if config.idle_timeout_ms < 100 or config.idle_timeout_ms > 600_000:
    return err("idle_timeout_ms is 100 to 600000")
  for i, t in config.targets:
    if t.contract_root.len != 32:
      return err("target " & t.name & ": contract_root is 32 bytes")
    for j in 0 ..< i:
      if config.targets[j].name == t.name:
        return err("two targets are called " & t.name)
    for roots in [t.methods, t.subscribe_events]:
      if roots.isSome:
        for r in roots.get:
          if r.len != 32:
            return err("target " & t.name & ": a declaration root is 32 bytes")
  ok()

func byBytes(a, b: seq[byte]): int =
  ## Bytewise, shorter first on a common prefix.
  for i in 0 ..< min(a.len, b.len):
    if a[i] != b[i]:
      return (if a[i] < b[i]: -1 else: 1)
  cmp(a.len, b.len)

proc sortedAccess(t: BasecampViewTarget): BasecampViewTarget =
  ## [SPEC RUNTIME route_access] Roots in ascending order, whatever the order given.
  result = t
  if result.methods.isSome:
    var xs = result.methods.get
    xs.sort(byBytes)
    result.methods = Opt.some(xs)
  if result.subscribe_events.isSome:
    var xs = result.subscribe_events.get
    xs.sort(byBytes)
    result.subscribe_events = Opt.some(xs)

proc settingsOf*(stateDir: Opt[string]): Result[BasecampViewSettings, string] =
  ## [G976; Fable's basecamp-stage2-points §4 condition 2] The instance's
  ## settings are its protected realization input, which only the embedding
  ## host sets (G400): no state directory, no input or an input that does not
  ## decode fails the initialization, and nothing is bound. A leftover file
  ## cannot stand in: the Loader removes it before an attempt without input.
  if stateDir.isNone:
    return err("no state directory, so no protected input: logosd composes none")
  let raw = readProtectedInput(stateDir.get, MaxViewSettingsBytes).valueOr:
    return err("the protected input: " & error)
  if raw.isNone:
    return err("no protected input: logosd has not provisioned this instance")
  let config = ?decodeSettings(raw.get)
  ?checkSettings(config)
  ok(config)

proc initModule(
    _: type ViewServer, init: ModuleInit
): Result[ViewServer, InvocationFailure] =
  checkBinding(init.services.runtimeControl).isOkOr:
    return fail("the Runtime Control binding: " & $error)
  let config = settingsOf(init.stateDir).valueOr:
    return fail(error)
  let view = config.shape.kind == BasecampViewSettingsShapeChoiceKind.View
  when defined(posix):
    if view:
      # [G1051; IMPL] A write past RLIMIT_FSIZE answers EFBIG instead of ending
      # the process. The instance is alone in its Module Host (placement
      # `process`), so the disposition is its own.
      discard signal(SIGXFSZ, SIG_IGN)
      when defined(lcnTestHooks):
        limitFileSizeForTests()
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
  initCond(s.fileCond)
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
  s.viewShape = view
  s.idleTimeoutMs = int(config.idle_timeout_ms)
  # The roles, and one more slot, so a second connection of a role gets its refusal.
  s.slots = if view: 3 else: 2
  var items: seq[CborValue]
  for t in config.targets:
    items.add(toCbor(sortedAccess(t)))
  s.targetsCbor = share(encodeCbor(CborValue(kind: ckArray, items: items)))
  for f in s.files.mitems:
    f = FileSlot(fd: -1)
  s.queue = cast[ptr UncheckedArray[ConnInfo]](allocShared0(sizeof(ConnInfo) * s.slots))
  s.active = cast[ptr UncheckedArray[cint]](allocShared0(sizeof(cint) * s.slots))
  for i in 0 ..< s.slots:
    s.active[i] = -1
  s.workerThreads = cast[ptr UncheckedArray[Thread[(ptr Server, int)]]](allocShared0(
    sizeof(Thread[(ptr Server, int)]) * s.slots
  ))
  s.lastRefusal = getMonoTime() - initDuration(seconds = 2)
  try:
    createThread(s.acceptThread, acceptMain, s)
    s.acceptStarted = true
    for i in 0 ..< s.slots:
      createThread(s.workerThreads[i], workerMain, (s, i))
      inc s.started
  except ResourceExhaustedError as e:
    stop(s)
    freeServer(s)
    return fail("cannot start a thread: " & e.msg)
  withLock s.lock:
    s.serving = true # [BCP l.393] initialization's last step
    broadcast(s.cond)
  logInfo(
    "basecamp_view: serving " & config.socket & " (" &
      (if view: "view instance" else: "basecamp_shell") & ", " & (
      if config.deployment.kind == BasecampViewSettingsDeploymentChoiceKind.Production:
        "production"
      else:
        "non-production"
    ) & ")"
  )
  ok(ViewServer(s: s))

proc destroyModule(m: ViewServer) =
  if m.s != nil:
    stop(m.s)
    freeServer(m.s)
    m.s = nil

exportBasecampView(ViewServer)

{.pop.}
