## `logos-core-nim.cli.v1`'s wire (Tier 5 step N-2; DECISIONS G344;
## BOOTSTRAP l.389-395): the launcher's request frame with its descriptors,
## the replies, their bounds and checks, and the exit statuses both sides
## share. docs/DAEMON.md §7a.
##
## Frames are ctl.v1's (`logos_daemon/ctlwire.nim`): a 4-byte big-endian length and
## one deterministic-CBOR value. The request frame carries the launcher's
## descriptors as SCM_RIGHTS on its first byte; lcn_call reads every byte of
## it with recvmsg, so a descriptor is never left behind in the socket, and
## closes every descriptor it received when it refuses the frame.

{.push raises: [], gcsafe.}

import std/[monotimes, times]
import results
import logos_sdk_common/cbor
import logos_sdk_common/base/[utf8clip, wipe]
from logos_sdk_common/codegen/nimrt import encodeChecked
import logos_core/transport/io/sock
import ../ctlwire
import ./[cli_types, fdpass]

export results, cli_types
export
  readFrame, writeFrame, connectCtl, closeFd, FrameError, FrameErrorKind, CredFn, Peer,
  peerOf

when defined(posix):
  import std/posix except Stat
elif defined(windows):
  import std/locks
  import ../winutil

const
  CliProtocol* = "logos-core-nim.cli.v1"
  MaxRequestBytes* = 1_179_648
    ## [IMPL] 1 MiB of argument text and 128 KiB for the rest of the request
  MaxReplyBytes* = 4096 ## [IMPL] a reply is a status and at most 512 bytes of text
  MaxFds* = 16 ## [G344] stdout, stderr and at most 14 `@FILE` arguments
  MaxArgs* = 256
  MaxEventNames* = 16
  LocalNode* = "local" ## [G347] this Runtime, through lcn_call's own binding
  HeaderBytes = 4

  # Windows framed cli.v1 tags (post-`accepted`, strictly Windows-only; POSIX keeps SCM_RIGHTS).
  WinTagStdout* = 0x01'u8
  WinTagStderr* = 0x02'u8
  WinTagReply* = 0x03'u8
  WinTagPullFile* = 0x04'u8
  WinTagFileChunk* = 0x05'u8
  WinTagFileEnd* = 0x06'u8
  WinTagFileErr* = 0x07'u8
  WinTagOutClosed* = 0x08'u8
  WinTagOutAck* = 0x09'u8
  WinStdoutWindow* = 2
  WinFrameChunk* = 65_536

  # [G349] The launcher's exit statuses.
  ExitOk* = 0 ## done
  ExitRefused* = 1 ## refused before anything was called
  ExitUnreachable* = 2 ## no daemon, lcn_call unreachable or busy, or the outcome unknown
  ExitRc* = 4 ## a Runtime Control failure
  ExitProvider* = 5 ## the provider's error channel answered the call
  ExitStreamEnded* = 6 ## lcn_call ended the stream
  ExitInterrupted* = 130 ## the launcher cancelled

type
  Request* = object ## A request frame as lcn_call read it.
    bytes*: seq[byte]
    fds*: seq[cint] ## the descriptors, in arrival order; the caller closes them

  RequestError* = object
    kind*: FrameErrorKind
    message*: string

func requestError(kind: FrameErrorKind, message: string): RequestError =
  RequestError(kind: kind, message: message)

func `$`*(e: RequestError): string =
  e.message

proc remaining(deadline: MonoTime): int =
  max(0, int(inMilliseconds(deadline - getMonoTime())))

proc closeAll*(fds: var seq[cint]) =
  ## Closes every descriptor in `fds` and empties it.
  for fd in fds:
    if fd >= 0:
      discard fdClose(fd)
  fds.setLen(0)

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

  proc recvSome(
      fd: cint,
      buf: var openArray[byte],
      got: var int,
      fds: var seq[cint],
      deadline: MonoTime,
      started: bool,
  ): Result[void, RequestError] =
    ## Fills `buf` from `got`, collecting the descriptors that arrive.
    while got < buf.len:
      var arrived: array[MaxFds, cint]
      var n = cint(0)
      var dropped = cint(0)
      let room = cint(MaxFds - fds.len)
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
          requestError(
            feTooLarge, "more than " & $MaxFds & " descriptors, or cut off: refused"
          )
        )
      if r > 0:
        got += int(r)
        continue
      if r == 0:
        if got == 0 and not started:
          return err(requestError(feEof, "the peer closed the connection"))
        return err(requestError(fePartial, "the peer closed the connection mid-frame"))
      if not wouldBlock(r):
        return err(requestError(feIo, "recvmsg: " & $strerror(cint(-r))))
      let ready = waitFd(fd, POLLIN, deadline).valueOr:
        return err(requestError(feIo, error))
      if not ready:
        if got == 0 and not started:
          return err(requestError(feTimeout, "no request before the idle timeout"))
        return err(requestError(fePartial, "a partial frame at the timeout"))
    ok()

when defined(windows):
  proc winReadExactRaw*(
    fd: cint,
    dst: pointer,
    n: int,
    timeoutMs: int,
    wakeEv: uint = 0,
    stopEv: uint = 0,
    started = false,
  ): Result[int, FrameError]

proc readRequest*(
    fd: cint, timeoutMs: int, maxBytes = MaxRequestBytes, stopEv: uint = 0
): Result[Request, RequestError] =
  ## [G344] The request frame and its descriptors, within `timeoutMs`. On any
  ## error every descriptor that arrived is already closed. `stopEv`: the
  ## server's stop on Windows, where no `SHUT_RD` ends the read.
  when defined(posix):
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    var fds: seq[cint] = @[]
    var header: array[HeaderBytes, byte]
    var got = 0
    let h = recvSome(fd, header, got, fds, deadline, false)
    if h.isErr:
      closeAll(fds)
      return err(h.error)
    let len =
      (int(header[0]) shl 24) or (int(header[1]) shl 16) or (int(header[2]) shl 8) or
      int(header[3])
    if len > maxBytes:
      closeAll(fds)
      return err(
        requestError(
          feTooLarge, "a frame of " & $len & " bytes exceeds " & $maxBytes & " bytes"
        )
      )
    var body = newSeq[byte](len)
    got = 0
    if len > 0:
      let b = recvSome(fd, body, got, fds, deadline, true)
      if b.isErr:
        wipe(body) # [N-2d] a partial frame may hold an argument's value
        closeAll(fds)
        return err(b.error)
    ok(Request(bytes: move body, fds: fds))
  elif defined(windows):
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    var header: array[HeaderBytes, byte]
    discard winReadExactRaw(fd, addr header[0], HeaderBytes, timeoutMs, stopEv = stopEv).valueOr:
      return err(requestError(error.kind, error.message))
    let len =
      (int(header[0]) shl 24) or (int(header[1]) shl 16) or (int(header[2]) shl 8) or
      int(header[3])
    if len > maxBytes:
      return err(
        requestError(
          feTooLarge, "a frame of " & $len & " bytes exceeds " & $maxBytes & " bytes"
        )
      )
    var body = newSeq[byte](len)
    if len > 0:
      discard winReadExactRaw(
        fd, addr body[0], len, remaining(deadline), stopEv = stopEv, started = true
      ).valueOr:
        wipe(body) # [N-2d] a partial frame may hold an argument's value
        return err(requestError(error.kind, error.message))
    ok(Request(bytes: move body, fds: @[]))
  else:
    err(requestError(feIo, "unix-stream sockets are not supported on this platform"))

proc writeRequest*(
    fd: cint, value: openArray[byte], fds: openArray[cint], timeoutMs: int
): Result[void, string] =
  ## [G344] The launcher's side: one frame with `fds` on its first byte (POSIX),
  ## or plain length-prefixed request frame on Windows (where post-`accepted`
  ## I/O is framed over the authenticated socket).
  when defined(posix):
    if value.len > MaxRequestBytes:
      return err(
        "a request of " & $value.len & " bytes exceeds " & $MaxRequestBytes & " bytes"
      )
    if fds.len > MaxFds:
      return err("more than " & $MaxFds & " descriptors")
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    let n = uint32(value.len)
    # [N-2d] The frame holds the arguments: it is wiped on every return.
    var frame = newSeqOfCap[byte](HeaderBytes + value.len)
    defer:
      wipe(frame)
    frame.add([byte(n shr 24), byte(n shr 16), byte(n shr 8), byte(n)])
    frame.add(value)
    var local = newSeq[cint](fds.len)
    for i, f in fds:
      local[i] = f
    var sent = 0
    while sent < frame.len:
      let r =
        if sent == 0:
          sendFds(
            fd,
            addr frame[0],
            csize_t(frame.len),
            (if local.len > 0: addr local[0] else: nil),
            cint(local.len),
          )
        else:
          sockSend(fd, addr frame[sent], csize_t(frame.len - sent))
      if r >= 0:
        sent += int(r)
        continue
      if not wouldBlock(r):
        return err("send: " & $strerror(cint(-r)))
      let ready = ?waitFd(fd, POLLOUT, deadline)
      if not ready:
        return err("send: lcn_call did not read before the deadline")
    ok()
  elif defined(windows):
    if value.len > MaxRequestBytes:
      return err(
        "a request of " & $value.len & " bytes exceeds " & $MaxRequestBytes & " bytes"
      )
    if fds.len > MaxFds:
      return err("more than " & $MaxFds & " descriptors")
    writeFrame(fd, value, timeoutMs)
  else:
    err("unix-stream sockets are not supported on this platform")

when defined(windows):
  const StopGraceMs* = 1_000
    ## [IMPL] What lcn_call's stop leaves a launcher to take a frame that is
    ## being sent, or to acknowledge output it already has.

  type WinCliConn* = object
    ## Windows post-`accepted` framed connection state on `lcn_call`.
    fd*: cint
    stopEv*: uint
      ## the server's stop, a manual-reset event (0: none): every wait for this
      ## launcher ends at it, as `SHUT_RD` ends them on POSIX. The socket stays
      ## whole, so the answer is still sent.
    writeLock*: Lock
    cancelled*: bool
    outClosed*: bool
    abandoned*: bool ## stdout given up on: what is in flight is not waited for
    cut: bool ## a frame was sent in part: nothing more can be
    inflightStdout*: int

  var served {.threadvar.}: ptr WinCliConn

  proc initWinCliConn*(c: var WinCliConn, fd: cint, stopEv: uint = 0) =
    c.fd = fd
    c.stopEv = stopEv
    initLock(c.writeLock)
    c.cancelled = false
    c.outClosed = false
    c.inflightStdout = 0

  proc deinitWinCliConn*(c: var WinCliConn) =
    deinitLock(c.writeLock)

  proc serveConn*(c: ptr WinCliConn) =
    ## The connection this thread's command answers, until nil.
    served = c

  proc connOf*(fd: cint): ptr WinCliConn =
    ## The served connection whose socket `fd` is, or nil. A readable socket is
    ## no cancel by itself here, as it is on POSIX: the launcher's OutAck and
    ## OutClosed come on it too, so whoever watches a `cancelFd` asks
    ## `winCheckPeerSignal` what came.
    if served != nil and fd >= 0 and served.fd == fd: served else: nil

  proc stopEvOf*(c: ptr WinCliConn): uint =
    if c == nil: 0'u else: c.stopEv

  proc winSendAllRaw*(
      fd: cint,
      data: pointer,
      n: int,
      timeoutMs: int,
      abortEv: uint = 0,
      stopEv: uint = 0,
      begun: ptr bool = nil,
  ): Result[void, int] =
    ## Sends `n` bytes on `fd`. Errors: 1=cancelled/closed, 2=aborted, 3=stalled, 4=io.
    ## `begun` is set once a byte is sent; `stopEv` leaves `StopGraceMs`.
    var hasDeadline = timeoutMs >= 0
    var stopping = false
    var deadline =
      if hasDeadline:
        getMonoTime() + initDuration(milliseconds = timeoutMs)
      else:
        MonoTime()
    var sent = 0
    while sent < n:
      if abortEv != 0 and winWaitHandle(abortEv, 0) == WIN_WAIT_OBJECT_0:
        return err(2)
      let p = cast[pointer](cast[uint](data) + uint(sent))
      let r = sockSend(fd, p, csize_t(n - sent))
      if r > 0:
        sent += int(r)
        if begun != nil:
          begun[] = true
        continue
      if not wouldBlock(r):
        if r == 0 or cint(-r) == sock.ECONNRESET:
          return err(1)
        return err(4)
      if not stopping and winIsSet(stopEv):
        stopping = true
        let grace = getMonoTime() + initDuration(milliseconds = StopGraceMs)
        deadline =
          if hasDeadline:
            min(deadline, grace)
          else:
            grace
        hasDeadline = true
      let waitMs =
        if hasDeadline:
          let left = int(inMilliseconds(deadline - getMonoTime()))
          if left <= 0:
            return err(if stopping: 1 else: 3)
          left
        else:
          -1
      let polled =
        winWaitSocket(fd, true, waitMs, abortEv, if stopping: 0'u else: stopEv)
      if polled.isErr:
        return err(4)
      let (_, aborted) = polled.get
      if aborted:
        return err(2)
    ok()

  proc winSendTagged*(
      fd: cint,
      tag: uint8,
      data: pointer,
      n: int,
      timeoutMs: int,
      abortEv: uint = 0,
      stopEv: uint = 0,
      begun: ptr bool = nil,
  ): Result[void, int] =
    let u = uint32(n)
    var hdr = [tag, byte(u shr 24), byte(u shr 16), byte(u shr 8), byte(u)]
    ?winSendAllRaw(fd, addr hdr[0], 5, timeoutMs, abortEv, stopEv, begun)
    if n > 0:
      ?winSendAllRaw(fd, data, n, timeoutMs, abortEv, stopEv, begun)
    ok()

  proc winCheckPeerSignal*(c: ptr WinCliConn)

  proc winWaitStdoutCredit(
      c: ptr WinCliConn, timeoutMs: int, abortEv: uint
  ): Result[void, int] =
    ## Waits until `c.inflightStdout < WinStdoutWindow` (credit acked by launcher).
    ## Errors: 1=cancelled, 2=aborted, 3=stalled, 4=io, 5=outClosed.
    let hasDeadline = timeoutMs >= 0
    let deadline =
      if hasDeadline:
        getMonoTime() + initDuration(milliseconds = timeoutMs)
      else:
        MonoTime()
    while c.inflightStdout >= WinStdoutWindow:
      winCheckPeerSignal(c)
      if c.cancelled:
        return err(1)
      if c.outClosed:
        return err(5)
      if c.inflightStdout < WinStdoutWindow:
        break
      if abortEv != 0 and winWaitHandle(abortEv, 0) == WIN_WAIT_OBJECT_0:
        return err(2)
      if winIsSet(c.stopEv):
        return err(1)
      let waitMs =
        if hasDeadline:
          let left = int(inMilliseconds(deadline - getMonoTime()))
          if left <= 0:
            return err(3)
          left
        else:
          -1
      let polled = winWaitSocket(c.fd, false, waitMs, abortEv, c.stopEv)
      if polled.isErr:
        return err(4)
      let (_, aborted) = polled.get
      if aborted:
        return err(2)
    ok()

  proc winFlushStdout*(c: ptr WinCliConn): Result[void, int] =
    ## Until the launcher acknowledged every stdout chunk: each is then written
    ## to its stdout, as on POSIX once `put` returns. No limit, as there: it ends
    ## early when the launcher cancels (1) or its reader closed (5), and within
    ## `StopGraceMs` of lcn_call's stop (1).
    var until = Opt.none(MonoTime)
    while c.inflightStdout > 0 and not c.abandoned and not c.cut:
      winCheckPeerSignal(c)
      if c.cancelled:
        return err(1)
      if c.outClosed:
        return err(5)
      if c.inflightStdout == 0:
        break
      if until.isNone and winIsSet(c.stopEv):
        until = Opt.some(getMonoTime() + initDuration(milliseconds = StopGraceMs))
      if until.isSome and remaining(until.get) == 0:
        return err(1)
      let polled =
        if until.isSome:
          winWaitSocket(c.fd, false, remaining(until.get))
        else:
          winWaitSocket(c.fd, false, -1, 0'u, c.stopEv)
      if polled.isErr:
        return err(4)
    ok()

  proc winSendConnTagged*(
      c: ptr WinCliConn,
      tag: uint8,
      data: pointer,
      n: int,
      timeoutMs: int,
      abortEv: uint = 0,
  ): Result[void, int] =
    withLock c.writeLock:
      if c.cut:
        return err(1)
      var begun = false
      if tag == WinTagStdout:
        let cr = winWaitStdoutCredit(c, timeoutMs, abortEv)
        if cr.isErr:
          return cr
        result = winSendTagged(c.fd, tag, data, n, timeoutMs, 0'u, c.stopEv, addr begun)
        if result.isOk:
          inc c.inflightStdout
      else:
        result =
          winSendTagged(c.fd, tag, data, n, timeoutMs, abortEv, c.stopEv, addr begun)
      if result.isErr and begun:
        c.cut = true

  proc winReadExactRaw*(
      fd: cint,
      dst: pointer,
      n: int,
      timeoutMs: int,
      wakeEv: uint = 0,
      stopEv: uint = 0,
      started = false,
  ): Result[int, FrameError] =
    ## Reads `n` bytes from `fd`. Returns `ok(1)` when filled, `ok(2)` if `wakeEv`
    ## fired before any byte was read. `started` says a frame already began, so a
    ## close or a timeout is partial. `stopEv` ends the wait for more of them, as
    ## `SHUT_RD` does: what came before it is still read.
    let hasDeadline = timeoutMs >= 0
    let deadline =
      if hasDeadline:
        getMonoTime() + initDuration(milliseconds = timeoutMs)
      else:
        MonoTime()
    var got = 0
    template ended(k: FrameErrorKind, whole, partial: string) =
      if got == 0 and not started:
        return err(FrameError(kind: k, message: whole))
      return err(FrameError(kind: fePartial, message: partial))

    while got < n:
      let p = cast[pointer](cast[uint](dst) + uint(got))
      let r = sockRecv(fd, p, csize_t(n - got))
      if r > 0:
        got += int(r)
        continue
      if r == 0 or (r < 0 and cint(-r) == sock.ECONNRESET):
        ended(
          feEof, "the peer closed the connection",
          "the peer closed the connection mid-frame",
        )
      if not wouldBlock(r):
        return err(FrameError(kind: feIo, message: "recv: " & errText(cint(-r))))
      if winIsSet(stopEv):
        ended(feEof, "lcn_call is stopping", "lcn_call is stopping")
      let waitMs =
        if hasDeadline:
          let left = int(inMilliseconds(deadline - getMonoTime()))
          if left <= 0:
            ended(
              feTimeout, "no request before the idle timeout",
              "a partial frame at the timeout",
            )
          left
        else:
          -1
      let polled = winWaitSocket(fd, false, waitMs, if got == 0: wakeEv else: 0, stopEv)
      if polled.isErr:
        return err(FrameError(kind: feIo, message: polled.error))
      if polled.get[1] and got == 0:
        return ok(2)
    ok(1)

  proc winCheckPeerSignal*(c: ptr WinCliConn) =
    ## Non-blocking drain of launcher control signals on `c.fd` after `accepted`:
    ## `WinTagOutClosed` marks `c.outClosed`; EOF/error marks `c.cancelled`.
    if c == nil or c.cancelled:
      return
    while true:
      var hdr: array[5, byte]
      let r = sockRecv(c.fd, addr hdr[0], 5)
      if r < 0 and wouldBlock(r):
        return
      if r <= 0:
        c.cancelled = true
        return
      var got = int(r)
      if got < 5:
        let rest = winReadExactRaw(c.fd, addr hdr[got], 5 - got, 1_000)
        if rest.isErr:
          c.cancelled = true
          return
      if hdr[0] == WinTagOutClosed:
        c.outClosed = true
      elif hdr[0] == WinTagOutAck:
        if c.inflightStdout > 0:
          dec c.inflightStdout
      else:
        c.cancelled = true
        return

# Requests ---------------------------------------------------------------------------

func validNodeName*(name: string): bool =
  ## [G347] `[a-z][a-z0-9_-]{0,62}`.
  if name.len < 1 or name.len > 63 or name[0] notin {'a' .. 'z'}:
    return false
  for c in name:
    if c notin {'a' .. 'z', '0' .. '9', '_', '-'}:
      return false
  true

func roleText*(r: LcnCliFdRoleKind): string =
  case r
  of LcnCliFdRoleKind.Stdout: "stdout"
  of LcnCliFdRoleKind.Stderr: "stderr"
  of LcnCliFdRoleKind.File: "file"

func role*(k: LcnCliFdRoleKind): LcnCliFdRole =
  LcnCliFdRole(kind: k)

func targetOf*(m: LcnCliMessage): string =
  ## [G347] The named node, or the default (`local` in N-2).
  m.target.get(LocalNode)

func isJson*(m: LcnCliMessage): bool =
  m.output.kind == LcnCliOutputKind.Json

func opName*(c: LcnCliCommand): string =
  case c.kind
  of LcnCliCommandKind.lcn_Cli_call_command:
    "call"
  of LcnCliCommandKind.lcn_Cli_describe_command:
    "describe"
  of LcnCliCommandKind.lcn_Cli_subscribe_command:
    "subscribe"
  of LcnCliCommandKind.lcn_Cli_events_command:
    "events"
  of LcnCliCommandKind.lcn_Cli_rc_command:
    "rc"
  of LcnCliCommandKind.lcn_Cli_package_command:
    "package"
  of LcnCliCommandKind.lcn_Cli_catalog_command:
    "catalog"
  of LcnCliCommandKind.lcn_Cli_grant_command,
      LcnCliCommandKind.lcn_Cli_grant_scopes_command,
      LcnCliCommandKind.lcn_Cli_grant_revoke_command,
      LcnCliCommandKind.lcn_Cli_grant_list_command,
      LcnCliCommandKind.lcn_Cli_grant_get_command:
    "grant"
  of LcnCliCommandKind.lcn_Cli_audit_query_command:
    "audit"
  of LcnCliCommandKind.lcn_Cli_sync_nodes_command:
    "sync-nodes"

func checkMessage*(m: LcnCliMessage, received: int): Result[void, string] =
  ## [G344] The bounds cli.cddl gives in comments (G10 has no occurrence
  ## bounds), the descriptor roles against what arrived, and the file
  ## arguments' indexes. The target name is checked when the command runs.
  if m.command.kind == LcnCliCommandKind.lcn_Cli_sync_nodes_command:
    if m.fds.len != received:
      return
        err("fds names " & $m.fds.len & " descriptors and " & $received & " arrived")
    if m.fds.len != 0 and m.fds.len != 2:
      return err("sync-nodes takes 0 or 2 descriptors")
    if m.fds.len == 2 and (
      m.fds[0].kind != LcnCliFdRoleKind.Stdout or
      m.fds[1].kind != LcnCliFdRoleKind.Stderr
    ):
      return err("the first two descriptors must be stdout and stderr")
    return ok()
  if m.fds.len < 2 or m.fds.len > MaxFds:
    return err("fds names " & $m.fds.len & " descriptors, not 2 to " & $MaxFds)
  if m.fds.len != received:
    return err("fds names " & $m.fds.len & " descriptors and " & $received & " arrived")
  if m.fds[0].kind != LcnCliFdRoleKind.Stdout or m.fds[1].kind != LcnCliFdRoleKind.Stderr:
    return err("the first two descriptors must be stdout and stderr")
  for i in 2 ..< m.fds.len:
    if m.fds[i].kind != LcnCliFdRoleKind.File:
      return err("descriptor " & $i & " must be a file")
  # [N-2d] Aliases, not `let` copies: a call command holds argument values.
  template c(): untyped =
    m.command

  case c.kind
  of LcnCliCommandKind.lcn_Cli_call_command:
    template call(): untyped =
      c.arm_lcn_Cli_call_command

    if call.provider.instance.isSome and call.provider.provider.isSome:
      return err("provider selector: instance and provider are exclusive")
    if call.args.isSome and call.json.isSome:
      return err("args and json are exclusive")
    var used: seq[bool] = newSeq[bool](m.fds.len)
    if call.args.isSome:
      if call.args.get.len > MaxArgs:
        return err("more than " & $MaxArgs & " arguments")
      for a in call.args.get:
        if a.kind == LcnCliArgKind.lcn_Cli_file_arg:
          let i = int(a.arm_lcn_Cli_file_arg.fd)
          if i < 2 or i >= m.fds.len:
            return err(
              "argument " & a.arm_lcn_Cli_file_arg.name & " names no file descriptor"
            )
          if used[i]:
            return err("descriptor " & $i & " is named twice")
          used[i] = true
    for i in 2 ..< m.fds.len:
      if not used[i]:
        return err("descriptor " & $i & " is no argument's")
  of LcnCliCommandKind.lcn_Cli_events_command:
    let e = c.arm_lcn_Cli_events_command
    if e.names.isSome and (e.names.get.len < 1 or e.names.get.len > MaxEventNames):
      return err("names lists 1 to " & $MaxEventNames & " events")
    if m.fds.len != 2:
      return err("events takes no file")
  of LcnCliCommandKind.lcn_Cli_describe_command:
    let d = c.arm_lcn_Cli_describe_command
    if d.provider.instance.isSome and d.provider.provider.isSome:
      return err("provider selector: instance and provider are exclusive")
    if m.fds.len != 2:
      return err(c.opName & " takes no file")
  of LcnCliCommandKind.lcn_Cli_subscribe_command:
    let s = c.arm_lcn_Cli_subscribe_command
    if s.provider.instance.isSome and s.provider.provider.isSome:
      return err("provider selector: instance and provider are exclusive")
    if m.fds.len != 2:
      return err(c.opName & " takes no file")
  of LcnCliCommandKind.lcn_Cli_rc_command, LcnCliCommandKind.lcn_Cli_package_command,
      LcnCliCommandKind.lcn_Cli_catalog_command,
      LcnCliCommandKind.lcn_Cli_grant_command,
      LcnCliCommandKind.lcn_Cli_grant_scopes_command,
      LcnCliCommandKind.lcn_Cli_grant_revoke_command,
      LcnCliCommandKind.lcn_Cli_grant_list_command,
      LcnCliCommandKind.lcn_Cli_grant_get_command,
      LcnCliCommandKind.lcn_Cli_audit_query_command,
      LcnCliCommandKind.lcn_Cli_sync_nodes_command:
    if m.fds.len != 2:
      return err(c.opName & " takes no file")
  ok()

proc decodeMessage*(bytes: openArray[byte]): Result[LcnCliMessage, string] =
  ## [G344] Deterministic CBOR naming this protocol, of cli.cddl's shape.
  ## [N-2d] The decoded tree is wiped on every return: it may hold an
  ## argument's value. No error text quotes one: the CBOR decoder's are fixed,
  ## and cli.cddl has no map with free keys, so a path names fields and
  ## indices only.
  let v = decodeCbor(bytes).valueOr:
    return err(error.msg)
  defer:
    wipe(v)
  if v.kind != ckMap:
    return err("not a CBOR map")
  let p = v.lookup("protocol")
  if p.isNone or p.get.kind != ckText or p.get.text != CliProtocol:
    return err("not a " & CliProtocol & " message")
  # The marked scope has the validator wipe its own temporaries too.
  markedScope(true):
    result = LcnCliMessage.fromCbor(v)

proc encodeWiped*(m: LcnCliMessage): Result[seq[byte], string] =
  ## [N-2d] `encode`, with its value tree wiped after it and the validator's
  ## temporaries wiped too: the message may hold an argument's value, and the
  ## launcher has no schema to tell which.
  let tree = toCbor(m)
  markedScope(true):
    result = cliSchema().encodeChecked("lcn.cli_message", tree)
  wipe(tree)

# Replies ----------------------------------------------------------------------------

func acceptedReply*(): LcnCliReply =
  LcnCliReply(
    outcome: LcnCliOutcome(
      kind: LcnCliOutcomeKind.lcn_Cli_accepted, arm_lcn_Cli_accepted: LcnCliAccepted()
    )
  )

func doneReply*(exit: int): LcnCliReply =
  LcnCliReply(
    outcome: LcnCliOutcome(
      kind: LcnCliOutcomeKind.lcn_Cli_done,
      arm_lcn_Cli_done: LcnCliDone(exit: uint8(exit and 0xFF)),
    )
  )

func clip(s: string, n: int): string =
  ## At most `n` bytes, never splitting a UTF-8 sequence.
  clipUtf8(s, n)

func refusedReply*(reason: LcnCliRefusedReasonChoiceKind, message = ""): LcnCliReply =
  LcnCliReply(
    outcome: LcnCliOutcome(
      kind: LcnCliOutcomeKind.lcn_Cli_refused,
      arm_lcn_Cli_refused: LcnCliRefused(
        reason: LcnCliRefusedReasonChoice(kind: reason),
        message:
          (if message.len > 0: Opt.some(clip(message, 512))
          else: Opt.none(string)),
      ),
    )
  )

func reasonText*(r: LcnCliRefusedReasonChoiceKind): string =
  case r
  of LcnCliRefusedReasonChoiceKind.Busy: "busy"
  of LcnCliRefusedReasonChoiceKind.Closing: "closing"
  of LcnCliRefusedReasonChoiceKind.Protocol: "protocol"
  of LcnCliRefusedReasonChoiceKind.Too_large: "too-large"

proc writeReply*(fd: cint, r: LcnCliReply, timeoutMs: int): Result[void, string] =
  writeFrame(fd, ?r.encode, timeoutMs)

proc readReply*(fd: cint, timeoutMs: int): Result[LcnCliReply, FrameError] =
  ## One reply, within `timeoutMs`.
  let bytes = ?readFrame(fd, timeoutMs, MaxReplyBytes)
  let r = LcnCliReply.decode(bytes).valueOr:
    return err(FrameError(kind: feIo, message: "the reply does not decode: " & error))
  ok(r)

{.pop.}
