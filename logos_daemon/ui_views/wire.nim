## `logos-core-nim.ui-view.v1`'s wire (DECISIONS G967 on;
## tier5-plans/basecamp-per-app-plan.md §2.3): the frames between Logos Basecamp and
## one `basecamp_view` instance, an app's view instance or `basecamp_shell`.
##
## A frame is a 4-byte big-endian length (at most 16 MiB) and one Logos
## deterministic-CBOR value (`ui_view.cddl`). On POSIX the instance reads every
## byte with recvmsg. Where descriptors are accepted (a view instance's shell
## connection) one sent with a frame is always received, never left in the
## socket: the caller keeps the one a `file` frame carries and closes any other.
## Elsewhere (hello, the view connection, basecamp_shell) it reads with no
## ancillary buffer, so the kernel discards a descriptor, and the frame is
## refused (G974). When a call or its answer is sensitive, the frame, the CBOR value and
## the payload buffers are wiped after use.

{.push raises: [], gcsafe.}

import std/[monotimes, times]
import results
import logos_sdk_common/base/wipe
import logos_sdk_common/cbor
import logos_sdk_common/iface/outcome
import logos_core/transport/io/sock
from ../ctlwire import
  FrameError, FrameErrorKind, Peer, CredFn, peerOf, isSameOwner, userText, connectCtl,
  closeFd
import ./ui_view_types

export results, ui_view_types, FrameError, FrameErrorKind, Peer, CredFn, closeFd

when defined(posix):
  import std/posix except Stat
  import ../cli/fdpass
elif defined(windows):
  import ../winutil

const
  UiViewProtocol* = "logos-core-nim.ui-view.v1"
  MaxUiViewFrameBytes* = 16 * 1024 * 1024 ## 16 MiB (TRN's largest frame)
  MaxReadBytes* = 1024 * 1024
    ## `read`'s largest length, and `write`'s largest data (`ui_view.cddl`)
  MaxFrameFds* = 1 ## a `file` frame's one descriptor; any more are refused
  HeaderBytes = 4

type ViewFrame* = object
  ## One frame as read: its bytes and the descriptors that came with it (POSIX).
  bytes*: seq[byte]
  fds*: seq[cint]

func frameError(kind: FrameErrorKind, message: string): FrameError =
  FrameError(kind: kind, message: message)

proc closeFds*(fds: var seq[cint]) =
  for f in fds:
    closeFd(f)
  fds.setLen(0)

proc remaining(deadline: MonoTime): int =
  max(0, int(inMilliseconds(deadline - getMonoTime())))

when defined(posix):
  proc waitFd(fd: cint, events: cshort, deadline: MonoTime): Result[bool, string] =
    while true:
      var p = TPollfd(fd: fd, events: events)
      let n = poll(addr p, 1, cint(remaining(deadline)))
      if n > 0:
        return ok(true)
      if n == 0:
        return ok(false)
      if errno != EINTR:
        return err("poll: " & $strerror(errno))

elif defined(windows):
  proc waitFd(fd: cint, writeMode: bool, deadline: MonoTime): Result[bool, string] =
    let (ready, _) = ?winWaitSocket(fd, writeMode, remaining(deadline))
    ok(ready)

when defined(posix):
  proc recvNoFds(fd: cint, p: pointer, n: int, discarded: var bool): int =
    ## recvmsg with no ancillary buffer: the kernel discards any descriptor
    ## and marks the message MSG_CTRUNC. Returns as `sockRecv` does.
    var iov = IOVec(iov_base: p, iov_len: csize_t(n))
    var m: Tmsghdr
    m.msg_iov = addr iov
    m.msg_iovlen = 1
    while true:
      let r = recvmsg(SocketHandle(fd), addr m, 0)
      if r >= 0:
        if (m.msg_flags and MSG_CTRUNC) != 0:
          discarded = true
        return int(r)
      if errno != EINTR:
        return -int(errno)

proc readExact(
    fd: cint,
    buf: var openArray[byte],
    fds: var seq[cint],
    deadline: MonoTime,
    started: bool,
    acceptFds: bool,
): Result[void, FrameError] =
  ## Fills `buf`; on POSIX collects the descriptors that arrive with it when
  ## `acceptFds`, and otherwise refuses a frame that carried one.
  when defined(posix) or defined(windows):
    var got = 0
    while got < buf.len:
      when defined(posix):
        if not acceptFds:
          var discarded = false
          let r = recvNoFds(fd, addr buf[got], buf.len - got, discarded)
          if discarded:
            return
              err(frameError(feTooLarge, "a descriptor came where none is accepted"))
          if r > 0:
            got += r
            continue
          if r == 0:
            if got == 0 and not started:
              return err(frameError(feEof, "the peer closed the connection"))
            return
              err(frameError(fePartial, "the peer closed the connection mid-frame"))
          if not wouldBlock(r):
            return err(frameError(feIo, "recv: " & errText(cint(-r))))
          let ready = waitFd(fd, POLLIN, deadline).valueOr:
            return err(frameError(feIo, error))
          if not ready:
            if got == 0 and not started:
              return err(frameError(feTimeout, "no frame before timeout"))
            return err(frameError(fePartial, "partial frame at timeout"))
          continue
        var arrived: array[MaxFrameFds, cint]
        var n = cint(0)
        var dropped = cint(0)
        let room = cint(MaxFrameFds - fds.len)
        let r = recvFds(
          fd,
          addr buf[got],
          csize_t(buf.len - got),
          addr arrived[0],
          room,
          addr n,
          addr dropped,
        )
        for i in 0 ..< int(n):
          fds.add(arrived[i])
        if dropped > 0:
          return err(
            frameError(feTooLarge, "more than one descriptor on a frame, or cut off")
          )
      else:
        let r = sockRecv(fd, addr buf[got], csize_t(buf.len - got))
      if r > 0:
        got += int(r)
        continue
      let isEof =
        when defined(windows):
          r == 0 or (r < 0 and cint(-r) == sock.ECONNRESET)
        else:
          r == 0
      if isEof:
        if got == 0 and not started:
          return err(frameError(feEof, "the peer closed the connection"))
        return err(frameError(fePartial, "the peer closed the connection mid-frame"))
      if not wouldBlock(r):
        return err(frameError(feIo, "recv: " & errText(cint(-r))))
      let ready = (
        when defined(posix):
          waitFd(fd, POLLIN, deadline)
        else:
          waitFd(fd, false, deadline)
      ).valueOr:
        return err(frameError(feIo, error))
      if not ready:
        if got == 0 and not started:
          return err(frameError(feTimeout, "no frame before timeout"))
        return err(frameError(fePartial, "partial frame at timeout"))
    ok()
  else:
    err(frameError(feIo, "unix-stream sockets are not supported on this platform"))

proc readViewFrame*(
    fd: cint, timeoutMs: int, maxBytes = MaxUiViewFrameBytes, acceptFds = false
): Result[ViewFrame, FrameError] =
  ## One frame within `timeoutMs`; descriptors only with `acceptFds`. On an
  ## error every descriptor that arrived is closed and the bytes read are wiped.
  let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
  var fds: seq[cint]
  var header: array[HeaderBytes, byte]
  let h = readExact(fd, header, fds, deadline, false, acceptFds)
  if h.isErr:
    closeFds(fds)
    return err(h.error)
  let length =
    (int(header[0]) shl 24) or (int(header[1]) shl 16) or (int(header[2]) shl 8) or
    int(header[3])
  if length > maxBytes:
    closeFds(fds)
    return err(
      frameError(
        feTooLarge,
        "a ui-view frame of " & $length & " bytes exceeds " & $maxBytes & " bytes",
      )
    )
  var body = newSeq[byte](length)
  if length > 0:
    let r = readExact(fd, body, fds, deadline, true, acceptFds)
    if r.isErr:
      wipe(body)
      closeFds(fds)
      return err(r.error)
  ok(ViewFrame(bytes: move(body), fds: move(fds)))

proc writeAll(
    fd: cint, data: openArray[byte], fds: openArray[cint], deadline: MonoTime
): Result[void, string] =
  ## Sends `data`, with `fds` on its first byte (POSIX).
  when defined(posix) or defined(windows):
    when defined(windows):
      if fds.len > 0:
        return err("descriptors cannot be passed on Windows")
    var sent = 0
    while sent < data.len:
      let n =
        when defined(posix):
          if sent == 0 and fds.len > 0:
            sendFds(
              fd,
              unsafeAddr data[0],
              csize_t(data.len),
              unsafeAddr fds[0],
              cint(fds.len),
            )
          else:
            sockSend(fd, unsafeAddr data[sent], csize_t(data.len - sent))
        else:
          sockSend(fd, unsafeAddr data[sent], csize_t(data.len - sent))
      if n >= 0:
        sent += int(n)
        continue
      if not wouldBlock(n):
        return err("send: " & errText(cint(-n)))
      let ready = (
        when defined(posix):
          waitFd(fd, POLLOUT, deadline)
        else:
          waitFd(fd, true, deadline)
      ).valueOr:
        return err(error)
      if not ready:
        return err("send: the peer did not read before the deadline")
    ok()
  else:
    err("unix-stream sockets are not supported on this platform")

proc writeViewFrame*(
    fd: cint, value: openArray[byte], timeoutMs: int, fds: openArray[cint] = []
): Result[void, string] =
  ## One frame, header and value in one buffer so `fds` ride on its first byte.
  if value.len > MaxUiViewFrameBytes:
    return err(
      "a ui-view frame of " & $value.len & " bytes exceeds " & $MaxUiViewFrameBytes &
        " bytes"
    )
  if fds.len > MaxFrameFds:
    return err("a frame carries at most one descriptor")
  let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
  let n = uint32(value.len)
  var frame = newSeqOfCap[byte](HeaderBytes + value.len)
  defer:
    wipe(frame)
  frame.add([byte(n shr 24), byte(n shr 16), byte(n shr 8), byte(n)])
  frame.add(value)
  writeAll(fd, frame, fds, deadline)

proc wipeServerMsg*(msg: var LcnUvServerMsg) =
  ## Zero-wipes the payload, message and detail buffers in place.
  case msg.kind
  of LcnUvServerMsgKind.lcn_Uv_call_complete:
    wipe(msg.arm_lcn_Uv_call_complete.payload_cbor)
    wipe(msg.arm_lcn_Uv_call_complete.detail)
    wipe(msg.arm_lcn_Uv_call_complete.message)
  of LcnUvServerMsgKind.lcn_Uv_scoped_event_msg:
    wipe(msg.arm_lcn_Uv_scoped_event_msg.payload_cbor)
  of LcnUvServerMsgKind.lcn_Uv_event_push:
    wipe(msg.arm_lcn_Uv_event_push.payload_cbor)
  of LcnUvServerMsgKind.lcn_Uv_read_result:
    wipe(msg.arm_lcn_Uv_read_result.data)
  else:
    discard

proc wipeClientMsg*(msg: var LcnUvClientMsg) =
  ## Zero-wipes a call's parameters in place, and a flagged write's data
  ## (G1051; Q7).
  case msg.kind
  of LcnUvClientMsgKind.lcn_Uv_call:
    wipe(msg.arm_lcn_Uv_call.params_cbor)
  of LcnUvClientMsgKind.lcn_Uv_write:
    if msg.arm_lcn_Uv_write.sensitive.get(false):
      wipe(msg.arm_lcn_Uv_write.data)
  else:
    discard

proc writeViewServerMsg*(
    fd: cint, msg: sink LcnUvServerMsg, timeoutMs: int, sensitive = false
): Result[void, string] =
  ## `msg` must come from one of the builders below (uvReady ... uvError). With
  ## `sensitive`, the message itself is wiped, since it is moved into the frame.
  # [IMPL] [v0.6.1 review L3] `move` of a variant runs Nim 2.2.14's `=wasMoved` hook,
  # which resets call_complete, the first kind, whatever kind `msg` holds, and so reads
  # the discriminators of call_complete's Opt fields (upstream draft 6,
  # upstream-drafts/ISSUES.md). Those bytes are zero here for two reasons together
  # [Fable's v0.6.2 review §1.3]: the hook has already reset the active branch's own
  # fields by then (each field, then the kind, then the new branch; Nim 2.2.14's
  # liftdestructors), and the builder's zero-fill covers the rest of the union. Every
  # server message is a builder's result, and Nim 2.2.14 zero-fills a builder's
  # `result` before it writes the active branch (`nimZeroMem` in the generated C). A
  # constructor temporary passed straight here is not zero-filled, and is what
  # writeViewClientMsg hit (UBSan "not a valid value for type '_Bool'", MSan). Taking
  # `msg` by value instead, as writeViewClientMsg does, would copy every payload and
  # leave a marked answer's original unwiped in the caller's temporary.
  var frame = LcnUvServerFrame(msg: move(msg))
  defer:
    if sensitive:
      wipeServerMsg(frame.msg)
  var v = toCbor(frame)
  defer:
    if sensitive:
      wipe(v)
  var bytes = ?uiViewSchema().encodeChecked("lcn.uv_server_frame", v)
  defer:
    if sensitive:
      wipe(bytes)
  writeViewFrame(fd, bytes, timeoutMs)

proc writeViewClientMsg*(
    fd: cint,
    msg: LcnUvClientMsg,
    timeoutMs: int,
    sensitive = false,
    fds: openArray[cint] = [],
): Result[void, string] =
  ## The client's side (tests, and the reference for Basecamp's): `fds` is a
  ## `file` frame's descriptor. With `sensitive`, only the frame's copy of `msg`
  ## and its encodings are wiped, not the caller's `msg`: a caller that holds marked
  ## text wipes its own copy.
  # [IMPL] [v0.6.1 review L3] `msg` by value, not `sink` with `move` (5468976): callers
  # pass constructor temporaries, whose union bytes outside the active branch are not
  # initialized, and Nim 2.2.14's `=wasMoved` hook of the variant reads them through the
  # first kind's Opt discriminators (upstream draft 6, upstream-drafts/ISSUES.md; UBSan
  # and MSan in the Stage 2 merge's CI).
  var frame = LcnUvClientFrame(msg: msg)
  defer:
    if sensitive:
      wipeClientMsg(frame.msg)
  var v = toCbor(frame)
  defer:
    if sensitive:
      wipe(v)
  var bytes = ?uiViewSchema().encodeChecked("lcn.uv_client_frame", v)
  defer:
    if sensitive:
      wipe(bytes)
  writeViewFrame(fd, bytes, timeoutMs, fds)

proc decodeFrame(bytes: openArray[byte], what: string): Result[CborValue, string] =
  var v = decodeCbor(bytes).valueOr:
    return err("not deterministic CBOR: " & $error)
  if v.kind != ckMap:
    wipe(v)
    return err("a ui-view " & what & " frame is not a CBOR map")
  let proto = v.lookup("protocol")
  if proto.isNone or proto.get.kind != ckText or proto.get.text != UiViewProtocol:
    wipe(v)
    return err("expected protocol " & UiViewProtocol)
  ok(v)

proc decodeClientFrame*(bytes: openArray[byte]): Result[LcnUvClientMsg, string] =
  var v = ?decodeFrame(bytes, "client")
  defer:
    wipe(v)
  let frame = LcnUvClientFrame.fromCbor(v).valueOr:
    return err("invalid ui-view client message: " & error)
  ok(frame.msg)

proc decodeServerFrame*(bytes: openArray[byte]): Result[LcnUvServerMsg, string] =
  var v = ?decodeFrame(bytes, "server")
  defer:
    wipe(v)
  let frame = LcnUvServerFrame.fromCbor(v).valueOr:
    return err("invalid ui-view server message: " & error)
  ok(frame.msg)

proc connectView*(
    path: string, timeoutMs: int, credOf: CredFn = peerOf
): Result[cint, string] =
  ## Connects to an instance's socket and checks that its listener is this user
  ## before sending a byte.
  connectCtl(path, timeoutMs, credOf)

# Builders ---------------------------------------------------------------------------
#
# Every server message is made by one of these: writeViewServerMsg's `move` relies on
# their zero-filled results for the union bytes the active branch leaves alone (upstream
# draft 6; see writeViewServerMsg).

func uvReady*(
    view: bool, instance: string, targets: seq[LcnUvTargetInfo]
): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_ready,
    arm_lcn_Uv_ready: LcnUvReady(
      role: LcnUvReadyRoleChoice(
        kind:
          (if view: LcnUvReadyRoleChoiceKind.View else: LcnUvReadyRoleChoiceKind.Shell)
      ),
      instance: instance,
      targets: targets,
    ),
  )

func uvCallComplete*(
    reqId: uint64,
    code: uint8,
    payload: sink Opt[seq[byte]] = Opt.none(seq[byte]),
    message: sink Opt[string] = Opt.none(string),
    detail: sink Opt[seq[byte]] = Opt.none(seq[byte]),
    sensitive = Opt.none(bool),
): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_call_complete,
    arm_lcn_Uv_call_complete: LcnUvCallComplete(
      req_id: reqId,
      code: code,
      payload_cbor: move(payload),
      message: move(message),
      detail: move(detail),
      sensitive: sensitive,
    ),
  )

func uvScopedEvent*(
    reqId: uint64, eventName: string, payload: seq[byte]
): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_scoped_event_msg,
    arm_lcn_Uv_scoped_event_msg:
      LcnUvScopedEventMsg(req_id: reqId, event_name: eventName, payload_cbor: payload),
  )

func uvSubOpened*(reqId, subId: uint64): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_sub_opened,
    arm_lcn_Uv_sub_opened: LcnUvSubOpened(req_id: reqId, sub_id: subId),
  )

func uvEventPush*(subId: uint64, payload: seq[byte]): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_event_push,
    arm_lcn_Uv_event_push: LcnUvEventPush(sub_id: subId, payload_cbor: payload),
  )

func uvSubEnded*(
    subId: uint64, code: uint8, message = Opt.none(string)
): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_sub_ended,
    arm_lcn_Uv_sub_ended: LcnUvSubEnded(sub_id: subId, code: code, message: message),
  )

func uvRouteEnded*(
    target: Opt[uint8], code: uint8, message = Opt.none(string)
): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_route_ended,
    arm_lcn_Uv_route_ended:
      LcnUvRouteEnded(target: target, code: code, message: message),
  )

func uvReadResult*(
    reqId: uint64,
    code: uint8,
    data: sink Opt[seq[byte]] = Opt.none(seq[byte]),
    message = Opt.none(string),
): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_read_result,
    arm_lcn_Uv_read_result:
      LcnUvReadResult(req_id: reqId, code: code, data: move(data), message: message),
  )

func uvWriteResult*(
    reqId: uint64, code: uint8, written = Opt.none(uint64), message = Opt.none(string)
): LcnUvServerMsg =
  ## [G1051] `written`: on every answer for a known file to write.
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_write_result,
    arm_lcn_Uv_write_result:
      LcnUvWriteResult(req_id: reqId, code: code, written: written, message: message),
  )

func uvFileClosed*(
    reqId, fileId: uint64, written = Opt.none(uint64), failed = false
): LcnUvServerMsg =
  ## [G1051; Fable's W2] `written` and `failed`: a file to write's end.
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_file_closed,
    arm_lcn_Uv_file_closed: LcnUvFileClosed(
      req_id: reqId,
      file_id: fileId,
      written: written,
      failed: (if failed: Opt.some(true) else: Opt.none(bool)),
    ),
  )

func uvFileOpened*(reqId, fileId, size: uint64): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_file_opened,
    arm_lcn_Uv_file_opened: LcnUvFileOpened(req_id: reqId, file_id: fileId, size: size),
  )

func uvError*(reqId: uint64, code: uint8, message: string): LcnUvServerMsg =
  LcnUvServerMsg(
    kind: LcnUvServerMsgKind.lcn_Uv_error,
    arm_lcn_Uv_error: LcnUvError(req_id: reqId, code: code, message: message),
  )

{.pop.}
