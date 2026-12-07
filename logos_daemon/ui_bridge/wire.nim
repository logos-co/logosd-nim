## `logos-core-nim.ui-bridge.v1` wire framing and helpers (Basecamp Migration
## Phase 0B; §1A.2; BC-C1, BC-C10).
##
## Frames are a 4-byte big-endian length (<= 16 MiB = 16,777,216 bytes) followed
## by one Logos deterministic-CBOR value. When `wipeBuf` is true, frame buffers
## are explicitly zero-wiped immediately after transmission (`BC-C10`).

{.push raises: [], gcsafe.}

import std/[monotimes, times]
import results
import logos_sdk_common/base/wipe
import logos_sdk_common/cbor
import logos_sdk_common/iface/outcome
import logos_core/transport/io/[peercred, sock]
from ../ctlwire import
  FrameError, FrameErrorKind, Peer, CredFn, peerOf, isSameOwner, userText, connectCtl
import ./ui_bridge_types

export results, ui_bridge_types, FrameError, FrameErrorKind, Peer, CredFn

when defined(posix):
  import std/posix except Stat
elif defined(windows):
  import ../winutil

const
  UiBridgeProtocol* = "logos-core-nim.ui-bridge.v1"
  MaxUiBridgeFrameBytes* = 16 * 1024 * 1024 ## 16 MiB (TRN max frame size)
  HeaderBytes = 4

func frameError(kind: FrameErrorKind, message: string): FrameError =
  FrameError(kind: kind, message: message)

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

proc readExact(
    fd: cint, buf: var openArray[byte], deadline: MonoTime, started: bool
): Result[void, FrameError] =
  when defined(posix) or defined(windows):
    var got = 0
    while got < buf.len:
      let n = sockRecv(fd, addr buf[got], csize_t(buf.len - got))
      if n > 0:
        got += int(n)
        continue
      let isEof =
        when defined(windows):
          n == 0 or (n < 0 and cint(-n) == sock.ECONNRESET)
        else:
          n == 0
      if isEof:
        if got == 0 and not started:
          return err(frameError(feEof, "the peer closed the connection"))
        return err(frameError(fePartial, "the peer closed the connection mid-frame"))
      if not wouldBlock(n):
        return err(frameError(feIo, "recv: " & errText(cint(-n))))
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

proc readBridgeFrame*(
    fd: cint, timeoutMs: int, maxBytes = MaxUiBridgeFrameBytes
): Result[seq[byte], FrameError] =
  let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
  var header: array[HeaderBytes, byte]
  ?readExact(fd, header, deadline, false)
  let length =
    (int(header[0]) shl 24) or (int(header[1]) shl 16) or (int(header[2]) shl 8) or
    int(header[3])
  if length > maxBytes:
    return err(
      frameError(
        feTooLarge,
        "a ui-bridge frame of " & $length & " bytes exceeds " & $maxBytes & " bytes",
      )
    )
  var body = newSeq[byte](length)
  if length > 0:
    let r = readExact(fd, body, deadline, true)
    if r.isErr:
      wipe(body)
      return err(r.error)
  ok(body)

proc writeAll(
    fd: cint, data: openArray[byte], deadline: MonoTime
): Result[void, string] =
  when defined(posix) or defined(windows):
    var sent = 0
    while sent < data.len:
      let n = sockSend(fd, unsafeAddr data[sent], csize_t(data.len - sent))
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
        return err("send: peer did not read before deadline")
    ok()
  else:
    err("unix-stream sockets are not supported on this platform")

proc writeBridgeFrame*(
    fd: cint, value: openArray[byte], timeoutMs: int
): Result[void, string] =
  if value.len > MaxUiBridgeFrameBytes:
    return err(
      "a ui-bridge frame of " & $value.len & " bytes exceeds " & $MaxUiBridgeFrameBytes &
        " bytes"
    )
  let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
  let n = uint32(value.len)
  let header = [byte(n shr 24), byte(n shr 16), byte(n shr 8), byte(n)]
  ?writeAll(fd, header, deadline)
  writeAll(fd, value, deadline)

proc wipeServerMsg*(msg: var LcnUbServerMsg) =
  ## [BC-C10] Zero-wipes sensitive payload/detail/message buffers in place.
  case msg.kind
  of LcnUbServerMsgKind.lcn_Ub_call_complete:
    wipe(msg.arm_lcn_Ub_call_complete.payload_cbor)
    wipe(msg.arm_lcn_Ub_call_complete.detail)
    wipe(msg.arm_lcn_Ub_call_complete.message)
  of LcnUbServerMsgKind.lcn_Ub_admin_result:
    wipe(msg.arm_lcn_Ub_admin_result.payload_cbor)
    wipe(msg.arm_lcn_Ub_admin_result.detail)
  of LcnUbServerMsgKind.lcn_Ub_scoped_event_msg:
    wipe(msg.arm_lcn_Ub_scoped_event_msg.payload_cbor)
  of LcnUbServerMsgKind.lcn_Ub_event_push:
    wipe(msg.arm_lcn_Ub_event_push.payload_cbor)
  else:
    discard

proc wipeClientMsg*(msg: var LcnUiBridgeClientMsg) =
  ## [BC-C10] Zero-wipes sensitive request payload buffers in place.
  case msg.kind
  of LcnUiBridgeClientMsgKind.lcn_Ub_call_submit:
    wipe(msg.arm_lcn_Ub_call_submit.params_cbor)
  of LcnUiBridgeClientMsgKind.lcn_Ub_admin_op:
    wipe(msg.arm_lcn_Ub_admin_op.params_cbor)
  else:
    discard

proc writeBridgeServerMsg*(
    fd: cint, msg: sink LcnUbServerMsg, timeoutMs: int, sensitive = false
): Result[void, string] =
  var frame = LcnUbServerFrame(msg: move(msg))
  defer:
    if sensitive:
      wipeServerMsg(frame.msg)
  var v = toCbor(frame)
  defer:
    if sensitive:
      wipe(v)
  var bytes = ?uiBridgeSchema().encodeChecked("lcn.ub_server_frame", v)
  defer:
    if sensitive:
      wipe(bytes)
  writeBridgeFrame(fd, bytes, timeoutMs)

proc writeBridgeClientMsg*(
    fd: cint, msg: sink LcnUiBridgeClientMsg, timeoutMs: int, sensitive = false
): Result[void, string] =
  var frame = LcnUbClientFrame(msg: move(msg))
  defer:
    if sensitive:
      wipeClientMsg(frame.msg)
  var v = toCbor(frame)
  defer:
    if sensitive:
      wipe(v)
  var bytes = ?uiBridgeSchema().encodeChecked("lcn.ub_client_frame", v)
  defer:
    if sensitive:
      wipe(bytes)
  writeBridgeFrame(fd, bytes, timeoutMs)

proc decodeClientFrame*(bytes: openArray[byte]): Result[LcnUiBridgeClientMsg, string] =
  var v = decodeCbor(bytes).valueOr:
    return err("not deterministic CBOR: " & $error)
  defer:
    wipe(v)
  if v.kind != ckMap:
    return err("ui-bridge frame is not a CBOR map")
  let proto = v.lookup("protocol")
  if proto.isNone or proto.get.kind != ckText or proto.get.text != UiBridgeProtocol:
    return err("expected protocol " & UiBridgeProtocol)
  let frame = LcnUbClientFrame.fromCbor(v).valueOr:
    return err("invalid ui-bridge client message: " & error)
  ok(frame.msg)

proc decodeServerFrame*(bytes: openArray[byte]): Result[LcnUbServerMsg, string] =
  var v = decodeCbor(bytes).valueOr:
    return err("not deterministic CBOR: " & $error)
  defer:
    wipe(v)
  if v.kind != ckMap:
    return err("ui-bridge frame is not a CBOR map")
  let proto = v.lookup("protocol")
  if proto.isNone or proto.get.kind != ckText or proto.get.text != UiBridgeProtocol:
    return err("expected protocol " & UiBridgeProtocol)
  let frame = LcnUbServerFrame.fromCbor(v).valueOr:
    return err("invalid ui-bridge server message: " & error)
  ok(frame.msg)

proc connectBridge*(
    path: string, timeoutMs: int, credOf: CredFn = peerOf
): Result[cint, string] =
  ## Connects to `basecamp.sock` / `basecamp-inspector.sock` and verifies peer
  ## owner UID / Windows SID before sending any byte (BC-C1).
  connectCtl(path, timeoutMs, credOf)

# Convenience builders ---------------------------------------------------------------

func ubSessionOpened*(reqId, sessionId: uint64): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_session_opened,
    arm_lcn_Ub_session_opened: LcnUbSessionOpened(req_id: reqId, session_id: sessionId),
  )

func ubSessionClosed*(reqId, sessionId: uint64): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_session_closed,
    arm_lcn_Ub_session_closed: LcnUbSessionClosed(req_id: reqId, session_id: sessionId),
  )

func ubCallComplete*(
    reqId: uint64,
    code: uint8,
    payload: sink Opt[seq[byte]] = Opt.none(seq[byte]),
    message: sink Opt[string] = Opt.none(string),
    detail: sink Opt[seq[byte]] = Opt.none(seq[byte]),
    sensitive = Opt.none(bool),
): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_call_complete,
    arm_lcn_Ub_call_complete: LcnUbCallComplete(
      req_id: reqId,
      code: code,
      payload_cbor: move(payload),
      message: move(message),
      detail: move(detail),
      sensitive: sensitive,
    ),
  )

func ubScopedEvent*(
    reqId: uint64, eventName: string, payload: seq[byte]
): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_scoped_event_msg,
    arm_lcn_Ub_scoped_event_msg:
      LcnUbScopedEventMsg(req_id: reqId, event_name: eventName, payload_cbor: payload),
  )

func ubSubOpened*(reqId, subId: uint64): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_sub_opened,
    arm_lcn_Ub_sub_opened: LcnUbSubOpened(req_id: reqId, sub_id: subId),
  )

func ubEventPush*(subId: uint64, payload: seq[byte]): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_event_push,
    arm_lcn_Ub_event_push: LcnUbEventPush(sub_id: subId, payload_cbor: payload),
  )

func ubSubEnded*(
    subId: uint64, code: uint8, message = Opt.none(string)
): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_sub_ended,
    arm_lcn_Ub_sub_ended: LcnUbSubEnded(sub_id: subId, code: code, message: message),
  )

func ubSessionEnded*(
    sessionId: uint64, code: uint8, message = Opt.none(string)
): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_session_ended,
    arm_lcn_Ub_session_ended:
      LcnUbSessionEnded(session_id: sessionId, code: code, message: message),
  )

func ubAdminResult*(
    reqId: uint64,
    code: uint8,
    payload = Opt.none(seq[byte]),
    message = Opt.none(string),
    detail = Opt.none(seq[byte]),
): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_admin_result,
    arm_lcn_Ub_admin_result: LcnUbAdminResult(
      req_id: reqId, code: code, payload_cbor: payload, message: message, detail: detail
    ),
  )

func ubError*(reqId: uint64, code: uint8, message: string): LcnUbServerMsg =
  LcnUbServerMsg(
    kind: LcnUbServerMsgKind.lcn_Ub_error,
    arm_lcn_Ub_error: LcnUbError(req_id: reqId, code: code, message: message),
  )

{.pop.}
