## The CLI's pieces that need no Runtime (Tier 5 step N-2a; DECISIONS G344,
## G347, G349; D26 (a); docs/DAEMON.md §7a): the launcher socket's
## frames with descriptors, the request checks, the typing of arguments from a
## request rule, the `--request` reader, and the output written to the
## launcher's descriptors; N-2b's pure rules: the continuation rule
## (`hops`), the launcher's activation decisions, the failure classifier and
## retry rule, and the projection of an extended contract view.
## `test_lcn_call` runs the module itself.

when defined(posix) or defined(windows):
  import std/[algorithm, atomics, json, monotimes, os, sequtils, strutils, tempfiles]
  from std/times import inMilliseconds, initDuration
  import unittest2
  import logos_sdk_common/cbor
  import logos_sdk_common/hash
  import logos_sdk_common/base/hex
  import logos_sdk_common/iface/[accept, outcome, surface]
  import logos_sdk_common/contracts/rc_types
  import ../logos_daemon/[contractview, render]
  import logos_core/transport/io/sock
  import ../logos_daemon/cli/[args, fdpass, markedout, present, wire]
  from ../logos_daemon/cli/commands import
    Stop, classify, retryable, contractViews, projectView, PmGate, enter, leave,
    listAll, packageStop, readerStop, opaque, PmRefusal, ListStarts, PmPageCalls,
    PmWatches
  from ../logos_daemon/cli/rpc import CallResult, Failure
  from ../logos_daemon/cli/launcher import
    Act, ActKind, Answer, nextAct, answerOf, Launch, LaunchFailure, launch
  import ../logos_daemon/cli/hops
  import logos_core/testing/[shortdir, slowdown]
  import ./support/daemontree
  when defined(posix):
    import std/posix except Stat

    discard signal(SIGPIPE, SIG_IGN) # as the Module Host does

    proc pair(): array[2, cint] =
      var p: array[2, cint]
      doAssert socketPair(addr p) == 0
      doAssert setNonblock(p[0]) == 0
      doAssert setNonblock(p[1]) == 0
      p

    proc mkpipe(): array[2, cint] =
      var p: array[0 .. 1, cint]
      doAssert pipe(p) == 0
      [p[0], p[1]]

    proc closeFds(fds: varargs[cint]) =
      for fd in fds:
        if fd >= 0:
          discard posix.close(fd)

    proc readAvailable(fd: cint, waitMs = 1000): string =
      ## What `fd` has within `waitMs`; "" at EOF or when nothing came.
      var p = TPollfd(fd: fd, events: POLLIN)
      if poll(addr p, 1, cint(waitMs)) <= 0:
        return ""
      var buf: array[65536, char]
      let n = posix.read(fd, addr buf[0], buf.len)
      if n <= 0:
        return ""
      result = newString(n)
      for i in 0 ..< n:
        result[i] = buf[i]

    proc atEof(fd: cint, waitMs = 2000): bool =
      ## True when `fd` reports EOF within `waitMs`.
      var p = TPollfd(fd: fd, events: POLLIN)
      if poll(addr p, 1, cint(waitMs)) <= 0:
        return false
      var c: char
      posix.read(fd, addr c, 1) == 0

    proc cloexec(fd: cint): bool =
      (fcntl(fd, F_GETFD) and FD_CLOEXEC) != 0

  elif defined(windows):
    import logos_core/durable
    import logos_core/transport/io/winhandoff
    import ../logos_daemon/winutil
    from ../logos_daemon/cli/commands import readAllWin

    proc pair(): array[2, cint] =
      ## A connected AF_UNIX pair, as an accepted launcher connection is.
      let dir = getTempDir() / ("lcn-cli-" & $getCurrentProcessId())
      doAssert ensurePrivateDir(dir).isOk
      createCarrierPair(dir).expect("a carrier pair")

    proc closeFds(fds: varargs[cint]) =
      for fd in fds:
        if fd >= 0:
          discard fdClose(fd)

    type Frame = tuple[tag: uint8, data: string]

    proc frame(fd: cint, waitMs = 2000): Frame =
      ## The next tagged frame on `fd`; tag 0 when none came or the peer closed.
      var hdr: array[5, byte]
      if winReadExactRaw(fd, addr hdr[0], 5, waitMs).isErr:
        return (0'u8, "")
      var data = newString(
        (int(hdr[1]) shl 24) or (int(hdr[2]) shl 16) or (int(hdr[3]) shl 8) or
          int(hdr[4])
      )
      if data.len > 0 and winReadExactRaw(fd, addr data[0], data.len, waitMs).isErr:
        return (0'u8, "")
      (hdr[0], data)

    proc sendFrame(fd: cint, tag: uint8, data = "") =
      let p =
        if data.len > 0:
          unsafeAddr data[0]
        else:
          nil
      doAssert winSendTagged(fd, tag, p, data.len, 2000).isOk

    var twoLengths: array[2, int]

    proc readTwo(fd: cint) {.thread.} =
      for n in twoLengths.mitems:
        n = fd.frame.data.len

    proc endPeer(fd: cint) {.thread.} =
      sleep(200)
      discard fdClose(fd)

  func provider(module: string): LcnCliProvider =
    LcnCliProvider(module: module)

  func callMessage(fds: seq[LcnCliFdRoleKind], args: seq[LcnCliArg]): LcnCliMessage =
    var roles: seq[LcnCliFdRole] = @[]
    for k in fds:
      roles.add(role(k))
    LcnCliMessage(
      output: LcnCliOutput(kind: LcnCliOutputKind.Json),
      fds: roles,
      command: LcnCliCommand(
        kind: LcnCliCommandKind.lcn_Cli_call_command,
        arm_lcn_Cli_call_command: LcnCliCallCommand(
          provider: provider("shapes"),
          `method`: "ping",
          args: (if args.len > 0: Opt.some(args)
          else: Opt.none(seq[LcnCliArg])),
        ),
      ),
    )

  func fileArg(name: string, fd: int): LcnCliArg =
    LcnCliArg(
      kind: LcnCliArgKind.lcn_Cli_file_arg,
      arm_lcn_Cli_file_arg: LcnCliFileArg(name: name, fd: uint8(fd)),
    )

  func textArg(name, value: string): LcnCliArg =
    LcnCliArg(
      kind: LcnCliArgKind.lcn_Cli_text_arg,
      arm_lcn_Cli_text_arg: LcnCliTextArg(name: name, value: value),
    )

  const
    StdRoles = @[LcnCliFdRoleKind.Stdout, LcnCliFdRoleKind.Stderr]
    WithFile =
      @[LcnCliFdRoleKind.Stdout, LcnCliFdRoleKind.Stderr, LcnCliFdRoleKind.File]

  when defined(posix):
    suite "cli.wire: the launcher's frame and its descriptors (G344) [IMPL]":
      test "the descriptors arrive close-on-exec with the frame and reach the same file":
        let s = pair()
        let a = mkpipe()
        let b = mkpipe()
        check writeRequest(s[0], [1'u8, 2, 3], [a[1], b[1]], 2000).isOk
        let r = readRequest(s[1], 2000)
        check r.isOk
        if r.isOk:
          var got = r.get
          check got.bytes == @[1'u8, 2, 3]
          check got.fds.len == 2
          for fd in got.fds:
            check cloexec(fd)
          check posix.write(got.fds[0], cstring("x"), 1) == 1
          check posix.write(got.fds[1], cstring("y"), 1) == 1
          check readAvailable(a[0]) == "x"
          check readAvailable(b[0]) == "y"
          closeAll(got.fds)
          check got.fds.len == 0
        closeFds(s[0], s[1], a[0], a[1], b[0], b[1])

      test "a frame without descriptors reads as one":
        let s = pair()
        check writeRequest(s[0], [9'u8], [], 2000).isOk
        let r = readRequest(s[1], 2000)
        check r.isOk and r.get.fds.len == 0 and r.get.bytes == @[9'u8]
        closeFds(s[0], s[1])

      test "a refused frame closes every descriptor that arrived":
        let s = pair()
        let a = mkpipe()
        check writeRequest(s[0], newSeq[byte](64), [a[1]], 2000).isOk
        let r = readRequest(s[1], 2000, maxBytes = 8)
        check r.isErr and r.error.kind == feTooLarge
        discard posix.close(a[1])
        check atEof(a[0]) # no copy of the write end is left open
        closeFds(s[0], s[1], a[0])

      test "more than 16 descriptors are refused and none is left open":
        let s = pair()
        let a = mkpipe()
        var ten: array[10, cint]
        for i in 0 ..< 10:
          ten[i] = a[1]
        let header = [0'u8, 0, 0, 2]
        check sendFds(s[0], unsafeAddr header[0], 4, addr ten[0], 10) == 4
        let body = [7'u8, 7]
        check sendFds(s[0], unsafeAddr body[0], 2, addr ten[0], 10) == 2
        let r = readRequest(s[1], 2000)
        check r.isErr and r.error.kind == feTooLarge
        discard posix.close(a[1])
        check atEof(a[0])
        closeFds(s[0], s[1], a[0])

      test "the sender refuses more than 16 descriptors":
        let s = pair()
        let fds = newSeq[cint](17)
        check writeRequest(s[0], [1'u8], fds, 2000).isErr
        closeFds(s[0], s[1])

      test "EOF, an idle connection and a partial frame":
        block:
          let s = pair()
          discard shutdownWrite(s[0])
          let r = readRequest(s[1], 2000)
          check r.isErr and r.error.kind == feEof
          closeFds(s[0], s[1])
        block:
          let s = pair()
          let r = readRequest(s[1], 50)
          check r.isErr and r.error.kind == feTimeout
          closeFds(s[0], s[1])
        block:
          let s = pair()
          let a = mkpipe()
          let partial = [0'u8, 0, 0, 9, 1]
          check sendFds(s[0], unsafeAddr partial[0], 5, unsafeAddr a[1], 1) == 5
          discard shutdownWrite(s[0])
          let r = readRequest(s[1], 2000)
          check r.isErr and r.error.kind == fePartial
          discard posix.close(a[1])
          check atEof(a[0])
          closeFds(s[0], s[1], a[0])

  suite "cli.wire: the replies (G344) [IMPL]":
    test "replies round-trip, and a refusal's message is clipped on a character":
      let s = pair()
      check writeReply(s[0], acceptedReply(), 2000).isOk
      check writeReply(s[0], doneReply(ExitProvider), 2000).isOk
      let long = repeat("é", 400) # 800 bytes
      check writeReply(
        s[0], refusedReply(LcnCliRefusedReasonChoiceKind.Busy, long), 2000
      ).isOk
      let r1 = readReply(s[1], 2000)
      check r1.isOk and r1.get.outcome.kind == LcnCliOutcomeKind.lcn_Cli_accepted
      let r2 = readReply(s[1], 2000)
      check r2.isOk and r2.get.outcome.kind == LcnCliOutcomeKind.lcn_Cli_done
      check r2.get.outcome.arm_lcn_Cli_done.exit == uint8(ExitProvider)
      let r3 = readReply(s[1], 2000)
      check r3.isOk
      if r3.isOk:
        let m = r3.get.outcome.arm_lcn_Cli_refused.message.get
        check m.len <= 512 and m.len == 512
        check isValidUtf8(m)
      closeFds(s[0], s[1])

  when defined(windows):
    suite "cli.wire on Windows: the request frame (G344) [IMPL]":
      test "a frame whole and in parts, one too large, EOF, an idle connection, a partial frame":
        block:
          let s = pair()
          check writeRequest(s[0], [1'u8, 2, 3], [], 2000).isOk
          let r = readRequest(s[1], 2000)
          check r.isOk and r.get.bytes == @[1'u8, 2, 3] and r.get.fds.len == 0
          let parts = [0'u8, 0, 0, 2, 7, 8]
          check sockSend(s[0], unsafeAddr parts[0], 3) == 3
          check readRequest(s[1], 50).error.kind == fePartial
          closeFds(s[0], s[1])
        block:
          let s = pair()
          check writeRequest(s[0], newSeq[byte](64), [], 2000).isOk
          let r = readRequest(s[1], 2000, maxBytes = 8)
          check r.isErr and r.error.kind == feTooLarge
          closeFds(s[0], s[1])
        block:
          let s = pair()
          check readRequest(s[1], 50).error.kind == feTimeout
          discard fdClose(s[0])
          check readRequest(s[1], 2000).error.kind == feEof
          closeFds(s[1])
        block:
          let s = pair()
          let partial = [0'u8, 0, 0, 9, 1]
          check sockSend(s[0], unsafeAddr partial[0], 5) == 5
          discard fdClose(s[0])
          check readRequest(s[1], 2000).error.kind == fePartial
          closeFds(s[1])

      test "the server's stop ends the wait for a request, not the answer to it":
        let s = pair()
        let stop = winCreateManualEvent()
        check stop != 0
        # A request that is there is read though the stop is set.
        check writeRequest(s[0], [5'u8], [], 2000).isOk
        discard winSetEvent(stop)
        check readRequest(s[1], 60_000, stopEv = stop).get.bytes == @[5'u8]
        let t0 = getMonoTime()
        check readRequest(s[1], 60_000, stopEv = stop).error.kind == feEof
        check inMilliseconds(getMonoTime() - t0) < 30_000
        check writeReply(
          s[1], refusedReply(LcnCliRefusedReasonChoiceKind.Closing), 2000
        ).isOk
        check readReply(s[0], 2000).get.outcome.kind == LcnCliOutcomeKind.lcn_Cli_refused
        discard winCloseHandle(stop)
        closeFds(s[0], s[1])

    suite "cli.wire on Windows: the frames after accepted (DAEMON.md §7a) [IMPL]":
      setup:
        let s = pair()
        let stop = winCreateManualEvent()
        doAssert stop != 0
        var conn: WinCliConn
        initWinCliConn(conn, s[0], stop)
        var output = winSinkOf(addr conn, WinTagStdout)
        output.waitMs = 200
        var errors = winSinkOf(addr conn, WinTagStderr)
        errors.waitMs = 200

      teardown:
        serveConn(nil)
        deinitWinCliConn(conn)
        discard winCloseHandle(stop)
        closeFds(s[0], s[1])

      test "two chunks of stdout go unacknowledged, a third waits for an acknowledgement; stderr needs none":
        for i in 1 .. WinStdoutWindow:
          check output.put("o" & $i).isOk
        check conn.inflightStdout == WinStdoutWindow
        let third = output.put("o3")
        check third.isErr and third.error == seStalled
        check errors.put("e").isOk
        check s[1].frame == (WinTagStdout, "o1")
        check s[1].frame == (WinTagStdout, "o2")
        check s[1].frame == (WinTagStderr, "e")
        s[1].sendFrame(WinTagOutAck)
        check output.put("o3").isOk # the refused put sent no part of it
        check s[1].frame == (WinTagStdout, "o3")
        # A write longer than a frame is cut into frames.
        s[1].sendFrame(WinTagOutAck)
        s[1].sendFrame(WinTagOutAck)
        output.waitMs = -1
        var peer: Thread[cint]
        createThread(peer, readTwo, s[1])
        check output.put(repeat('x', WinFrameChunk) & "y").isOk
        joinThread(peer)
        check twoLengths == [WinFrameChunk, 1]

      test "settle waits for the last acknowledgement, and ends at the reader's close, the launcher's end and the stop":
        check output.put("a").isOk
        s[1].sendFrame(WinTagOutAck)
        check output.settle.isOk
        check conn.inflightStdout == 0
        check output.put("b").isOk
        s[1].sendFrame(WinTagOutClosed)
        check output.settle.error == seClosed
        let closed = output.put("c")
        check closed.isErr and closed.error == seClosed
        check errors.put("still").isOk # only stdout's reader is gone
        conn.outClosed = false
        discard winSetEvent(stop)
        let t0 = getMonoTime()
        check output.settle.error == seCancelled
        let took = inMilliseconds(getMonoTime() - t0)
        check took >= StopGraceMs - 50 and took < 30_000

      test "an acknowledgement is no cancel; the launcher's end and an unknown frame are":
        # [ruling 4] `enter` waits for a place until the deadline or the cancel.
        serveConn(addr conn)
        var slot: Atomic[int]
        check enter(slot, 1, s[0], Opt.none(MonoTime)).isOk
        check output.put("a").isOk
        s[1].sendFrame(WinTagOutAck)
        let late = enter(
          slot, 1, s[0], Opt.some(getMonoTime() + initDuration(milliseconds = 300))
        )
        check late.isErr and late.error.exit == ExitUnreachable
        check conn.inflightStdout == 0 and not conn.cancelled
        s[1].sendFrame(0x7F'u8)
        let gone = enter(
          slot, 1, s[0], Opt.some(getMonoTime() + initDuration(milliseconds = 30_000))
        )
        check gone.isErr and gone.error.exit == ExitInterrupted
        check conn.cancelled

      test "the launcher's end stops a write that waits for it":
        for i in 1 .. WinStdoutWindow:
          check output.put("o").isOk
        output.waitMs = -1
        var peer: Thread[cint]
        createThread(peer, endPeer, s[1])
        let r = output.put("never")
        joinThread(peer) # its end is closed: teardown closes -1
        check r.isErr and r.error == seCancelled

      test "a frame sent in part is the last one":
        # Nobody reads, so the sends come to stall, at a frame's header or in the
        # frame, which depends on its length and the socket's buffer.
        var cuts = 0
        for n in 1 .. 6:
          let p = pair()
          var c: WinCliConn
          initWinCliConn(c, p[0])
          var data = newString(n)
          var r = Result[void, int].ok()
          while r.isOk:
            r = winSendConnTagged(addr c, WinTagStderr, addr data[0], n, 50)
          check r.error == 3
          let again = winSendConnTagged(addr c, WinTagStderr, addr data[0], n, 50)
          check again.isErr
          if again.isErr and again.error == 1:
            inc cuts
          deinitWinCliConn(c)
          closeFds(p[0], p[1])
        check cuts > 0

      test "a file is pulled in chunks up to its limit; its error, a longer one and a launcher that ends":
        template answered(body: untyped): untyped =
          ## `readAllWin` of descriptor 2, with the launcher's frames already sent.
          body
          var data {.inject.}: seq[byte]
          let r {.inject.} = readAllWin(addr conn, 2, "f=@FILE", 8, data)

        block:
          answered:
            s[1].sendFrame(WinTagFileChunk, "abc")
            s[1].sendFrame(WinTagFileChunk, "")
            s[1].sendFrame(WinTagFileChunk, "defgh")
            s[1].sendFrame(WinTagFileEnd)
          check r.isOk and data == @[byte 97, 98, 99, 100, 101, 102, 103, 104]
          check s[1].frame == (WinTagPullFile, "\x02\x00\x00\x00\x08")
        block:
          answered:
            s[1].sendFrame(WinTagFileChunk, "abc")
            s[1].sendFrame(WinTagFileChunk, "defghi")
            s[1].sendFrame(WinTagFileEnd)
          check r.isErr and r.error.exit == ExitRefused and data.len == 0
          check "longer than its field's 7 bytes" in r.error.message
        block:
          answered:
            s[1].sendFrame(WinTagFileErr, "cannot be read")
          check r.isErr and r.error.exit == ExitRefused
          check r.error.message == "f=@FILE: cannot be read"
        block:
          answered:
            let cut = [WinTagFileChunk, 0'u8, 0, 0, 9, 1]
            check sockSend(s[1], unsafeAddr cut[0], 6) == 6
            discard shutdownWrite(s[1])
          check r.isErr and r.error.exit == ExitInterrupted and data.len == 0

    suite "cli.present on Windows: output framed to the launcher (G89, G349) [IMPL]":
      proc shown(
          json: bool, deployment: string, body: proc(p: Presenter)
      ): tuple[output, errors: string] =
        let s = pair()
        var conn: WinCliConn
        initWinCliConn(conn, s[0])
        body(
          Presenter(
            json: json,
            deployment: deployment,
            command: "call shapes ping",
            output: winSinkOf(addr conn, WinTagStdout),
            errors: winSinkOf(addr conn, WinTagStderr),
          )
        )
        deinitWinCliConn(conn)
        discard fdClose(s[0])
        while true:
          let f = s[1].frame
          case f.tag
          of WinTagStdout:
            result.output.add(f.data)
          of WinTagStderr:
            result.errors.add(f.data)
          else:
            break
        closeFds(s[1])

      test "JSON: one envelope with the result as G89 renders it":
        let r = shown(true, "non-production") do(p: Presenter):
          check p.doneValue(cborMap((cbor("b"), cbor(@[1'u8, 2])))).isOk
        check r.output.endsWith("\n")
        let j = parseJson(r.output)
        check j["deployment"].getStr == "non-production"
        check j["command"].getStr == "call shapes ping"
        check j["status"].getStr == "ok"
        check j["result"]["b"].getStr == "0102"
        check r.errors == ""

      test "text: the banner first, failures on stderr, declared text labelled and escaped":
        let ok = shown(false, "non-production") do(p: Presenter):
          check p.doneValue(cbor("ok")).isOk
        check ok.output == Banner & "\n\"ok\"\n"
        let bad = shown(false, "non-production") do(p: Presenter):
          check p.failed("MODULE_ERROR", "bad\x1B[2Jthing\xC2\x9B", declared = true).isOk
        check bad.errors.startsWith(Banner & "\nlogosctl: MODULE_ERROR: ")
        check "(declared)" in bad.errors
        check '\x1B' notin bad.errors
        check "\xC2\x9B" notin bad.errors

      test "production: no banner":
        let r = shown(false, "production") do(p: Presenter):
          check p.doneValue(cbor(1'u64)).isOk
        check r.output == "1\n"
  suite "cli.request: the request's checks (G344, G347) [IMPL]":
    test "a request of the protocol decodes; another protocol or a non-map does not":
      let m = callMessage(StdRoles, @[])
      let bytes = m.encode.get
      let d = decodeMessage(bytes)
      check d.isOk and d.get.command.opName == "call"
      check d.get.targetOf == LocalNode
      check decodeMessage(encodeCbor(cbor(5'u64))).isErr
      var other = decodeCbor(bytes).get
      for e in other.entries.mitems:
        if e[0].text == "protocol":
          e[1] = cbor("logos-core-nim.ctl.v1")
      check decodeMessage(encodeCbor(other)).isErr

    test "the descriptor roles must match what arrived":
      check checkMessage(callMessage(StdRoles, @[]), 2).isOk
      check checkMessage(callMessage(StdRoles, @[]), 3).isErr
      check checkMessage(
        callMessage(@[LcnCliFdRoleKind.Stderr, LcnCliFdRoleKind.Stdout], @[]), 2
      ).isErr
      check checkMessage(callMessage(@[LcnCliFdRoleKind.Stdout], @[]), 1).isErr

    test "each file is exactly one argument's":
      check checkMessage(callMessage(WithFile, @[fileArg("t", 2)]), 3).isOk
      check checkMessage(callMessage(WithFile, @[]), 3).isErr # an unnamed file
      check checkMessage(callMessage(WithFile, @[fileArg("t", 1)]), 3).isErr # stderr
      check checkMessage(callMessage(WithFile, @[fileArg("t", 3)]), 3).isErr
      check checkMessage(callMessage(WithFile, @[fileArg("t", 2), fileArg("u", 2)]), 3).isErr

    test "args and json exclude each other":
      var m = callMessage(StdRoles, @[textArg("a", "1")])
      m.command.arm_lcn_Cli_call_command.json = Opt.some("{}")
      check checkMessage(m, 2).isErr

    test "provider selector accepts provider id and refuses instance + provider together":
      var m = callMessage(StdRoles, @[])
      m.command.arm_lcn_Cli_call_command.provider.provider = Opt.some("fac-meter")
      check checkMessage(m, 2).isOk
      let dec = decodeMessage(m.encode.get)
      check dec.isOk
      check dec.get.command.arm_lcn_Cli_call_command.provider.provider ==
        Opt.some("fac-meter")
      m.command.arm_lcn_Cli_call_command.provider.instance = Opt.some("m1")
      check checkMessage(m, 2).isErr
      var d = callMessage(StdRoles, @[])
      d.command = LcnCliCommand(
        kind: LcnCliCommandKind.lcn_Cli_describe_command,
        arm_lcn_Cli_describe_command: LcnCliDescribeCommand(
          provider: LcnCliProvider(
            module: "m", instance: Opt.some("i"), provider: Opt.some("p")
          )
        ),
      )
      check checkMessage(d, 2).isErr
      var s = callMessage(StdRoles, @[])
      s.command = LcnCliCommand(
        kind: LcnCliCommandKind.lcn_Cli_subscribe_command,
        arm_lcn_Cli_subscribe_command: LcnCliSubscribeCommand(
          provider: LcnCliProvider(
            module: "m", instance: Opt.some("i"), provider: Opt.some("p")
          ),
          event: "ev",
        ),
      )
      check checkMessage(s, 2).isErr

    test "render.moduleTable and readinessText format remote-transport facades cleanly":
      let facRec = LogosNSRuntimeControlModuleRecord(
        module: "meter_module",
        provider: Opt.some(
          LogosNSRuntimeModuleProviderAddress(
            runtime_instance_id: Opt.some("11111111-1111-4111-8111-111111111111"),
            provider: "fac-meter",
          )
        ),
        mode: LogosNSRuntimeControlMode(
          kind: LogosNSRuntimeControlModeKind.Remote_transport
        ),
        remote: Opt.some(
          LogosNSRuntimeControlRemoteProviderTarget(
            runtime: LogosNSRuntimeControlRuntimeEndpoint(
              runtime_instance_id: Opt.some("22222222-2222-4222-8222-222222222222"),
              address: LogosNSRuntimeControlRuntimeAddress(
                kind:
                  LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
                arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
                  host: "127.0.0.1", port: 9443, profile: "logos.remote.tls-tcp"
                ),
              ),
            ),
            provider: Opt.some("p-remote"),
          )
        ),
        state: LogosNSRuntimeControlState(kind: LogosNSRuntimeControlStateKind.Error),
        failure: Opt.some("remote-state-unknown"),
      )
      let tbl = moduleTable([facRec])
      check "MODE" in tbl and "PROVIDER" in tbl and "REMOTE" in tbl
      check "remote-transport" in tbl
      check "fac-meter" in tbl
      check "22222222-2222-4222-8222-222222222222@127.0.0.1:9443/p-remote" in tbl
      check "remote-state-unknown" in tbl
      let rd = LogosNSRuntimeControlGetReadinessResponse(
        module: "meter_module",
        provider: facRec.provider,
        state: LogosNSRuntimeControlState(kind: LogosNSRuntimeControlStateKind.Error),
        failure: Opt.some("remote-state-unknown"),
        reason: Opt.some("not yet established"),
      )
      let rdTxt = readinessText(rd, rd.encode.get)
      check "remote-transport" in rdTxt
      check "fac-meter" in rdTxt
      check "remote-state-unknown" in rdTxt
      check "(declared)" in rdTxt
      check "instance" notin rdTxt
      check "execution" notin rdTxt

    test "the target is optional and kept as named; the rc op is reserved, with no file":
      var m = callMessage(StdRoles, @[])
      check decodeMessage(m.encode.get).get.target.isNone
      m.target = Opt.some("edge-1")
      check decodeMessage(m.encode.get).get.targetOf == "edge-1"
      var rc = callMessage(StdRoles, @[])
      rc.command = LcnCliCommand(
        kind: LcnCliCommandKind.lcn_Cli_rc_command,
        arm_lcn_Cli_rc_command: LcnCliRcCommand(`method`: "list_modules", params: @[]),
      )
      let d = decodeMessage(rc.encode.get)
      check d.isOk and d.get.command.opName == "rc"
      check checkMessage(rc, 2).isOk
      rc.fds.add(role(LcnCliFdRoleKind.File))
      check checkMessage(rc, 3).isErr

    test "node names":
      check validNodeName("local")
      check validNodeName("node-2_b")
      check not validNodeName("")
      check not validNodeName("2nd")
      check not validNodeName("Local")
      check not validNodeName("a.b")
      check validNodeName("a" & repeat("b", 62))
      check not validNodeName("a" & repeat("b", 63))

  const ArgsDoc = """
; -- metadata --
_module = "cliargs_module"

cliargs.mode = "fast" / "slow"
cliargs.either = uint32 / tstr
cliargs.raw = tstr / bstr
cliargs.point = { x: uint8, ? y: uint8 }

cliargs.go_request = {
  n: uint32,
  t: tstr .size (1..8),
  ? i: int8,
  ? big: uint64,
  ? neg: int64,
  ? b: bstr,
  ? flag: bool,
  ? mode: cliargs.mode,
  ? either: cliargs.either,
  ? raw: cliargs.raw,
  ? lit: 7,
  ? point: cliargs.point,
  ? list: [* uint16],
  ? pair: [uint8, tstr],
}
cliargs.go_response = {}

cliargs.multi_request = { kind: "a", a: uint8 } / { kind: "b", b: tstr }
cliargs.multi_response = {}
"""

  proc shapeOf(name: string): RequestShape =
    let set = acceptContractSet(ArgsDoc).get
    requestShape(set, set.callSurface.findMethod(name).get).get

  proc text(name, value: string): ArgInput =
    ArgInput(name: name, isFile: false, text: value)

  proc file(name: string, data: seq[byte]): ArgInput =
    ArgInput(name: name, isFile: true, data: data)

  proc base(): seq[ArgInput] =
    @[text("n", "5"), text("t", "hi")]

  proc typed(extra: varargs[ArgInput]): Result[CborValue, string] =
    shapeOf("go").fromArgs(base() & @extra)

  proc field(v: CborValue, key: string): CborValue =
    v.lookup(key).get

  suite "cli.args: key=value and key=@FILE typed from the request rule (D26 (a), G349)":
    test "scalars: integers in decimal, booleans, text, hex byte strings":
      let v = typed(
        text("i", "-128"),
        text("big", "18446744073709551615"),
        text("neg", "-9223372036854775808"),
        text("b", "00Ff"),
        text("flag", "true"),
      )
      check v.isOk
      if v.isOk:
        check v.get.field("n") == cbor(5'u64)
        check v.get.field("t") == cbor("hi")
        check v.get.field("i") == cbor(-128'i64)
        check v.get.field("big") == cbor(high(uint64))
        check v.get.field("neg") == cbor(low(int64))
        check v.get.field("b") == cbor(@[0'u8, 0xFF])
        check v.get.field("flag") == cbor(true)
        check shapeOf("go").checkRequest(v.get).isOk

    test "an empty hex text is the empty byte string":
      let v = typed(text("b", ""))
      check v.isOk and v.get.field("b") == cbor(newSeq[byte]())

    test "integers outside their kind, and floats, are refused":
      for (k, x) in [
        ("n", "-1"),
        ("n", "4294967296"),
        ("n", "1.5"),
        ("n", "1e3"),
        ("n", ""),
        ("i", "128"),
        ("i", "-129"),
        ("neg", "-9223372036854775809"),
        ("big", "18446744073709551616"),
        ("n", "+5"),
      ]:
        checkpoint k & "=" & x
        let args =
          @[text("t", "hi"), text(k, x)] & (if k == "n": @[]
          else: @[text("n", "1")])
        check shapeOf("go").fromArgs(args).isErr

    test "text sizes, booleans and hex are checked":
      check typed(text("flag", "yes")).isErr
      check typed(text("b", "0g")).isErr
      check typed(text("b", "abc")).isErr
      check shapeOf("go").fromArgs(@[text("n", "1"), text("t", "123456789")]).isErr
      check shapeOf("go").fromArgs(@[text("n", "1"), text("t", "")]).isErr

    test "a choice reads its one matching alternative":
      let v = typed(text("mode", "slow"), text("either", "abc"), text("raw", "xyz"))
      check v.isOk
      if v.isOk:
        check v.get.field("mode") == cbor("slow")
        check v.get.field("either") == cbor("abc")
        check v.get.field("raw") == cbor("xyz")
      let bad = typed(text("mode", "medium"))
      check bad.isErr and "matches none" in bad.error

    test "a text two alternatives read differently is refused as ambiguous":
      let e = typed(text("either", "5"))
      check e.isErr and "ambiguous" in e.error
      let r = typed(text("raw", "abcd"))
      check r.isErr and "ambiguous" in r.error

    test "a literal field":
      check typed(text("lit", "7")).isOk
      check typed(text("lit", "8")).isErr

    test "structured fields, unknown or repeated keys and missing fields are refused with the field list":
      let p = typed(text("point", "1"))
      check p.isErr and "--request" in p.error
      let u = typed(text("zzz", "1"))
      check u.isErr and "no field" in u.error and
        "point?: cliargs.point (map) (--request)" in u.error
      let d = typed(text("n", "6"))
      check d.isErr and "twice" in d.error
      let m = shapeOf("go").fromArgs(@[text("n", "1")])
      check m.isErr and "needs t" in m.error

    test "a request rule that is a choice takes --request only":
      let r = shapeOf("multi").fromArgs(@[text("kind", "a")])
      check r.isErr and "--request" in r.error

    test "@FILE: text must be UTF-8, byte strings are raw, other kinds read the file's text":
      let ok1 =
        shapeOf("go").fromArgs(@[text("n", "1"), file("t", @[0x68'u8, 0xC3, 0xA9])])
      check ok1.isOk and ok1.get.field("t") == cbor("hé")
      check shapeOf("go").fromArgs(@[text("n", "1"), file("t", @[0xFF'u8])]).isErr
      let raw = typed(file("b", @[0'u8, 1, 2]))
      check raw.isOk and raw.get.field("b") == cbor(@[0'u8, 1, 2])
      # [G349 N-2d] Other kinds: the file's text less one trailing "\n", read as
      # key=value reads it; a text field keeps its newline.
      let n1 = shapeOf("go").fromArgs(@[file("n", @[0x31'u8, 0x0A]), text("t", "x")])
      check n1.isOk and n1.get.field("n") == cbor(1'u64)
      let n2 = shapeOf("go").fromArgs(@[file("n", @[0x31'u8]), text("t", "x")])
      check n2.isOk and n2.get.field("n") == cbor(1'u64)
      check shapeOf("go")
        .fromArgs(@[file("n", @[0x31'u8, 0x0A, 0x0A]), text("t", "x")]).isErr
      check shapeOf("go")
        .fromArgs(@[file("n", @[0x31'u8, 0x0D, 0x0A]), text("t", "x")]).isErr
      let t1 = shapeOf("go").fromArgs(@[text("n", "1"), file("t", @[0x68'u8, 0x0A])])
      check t1.isOk and t1.get.field("t") == cbor("h\n")
      let flag =
        typed(file("flag", @[byte('t'), byte('r'), byte('u'), byte('e'), 0x0A]))
      check flag.isOk and flag.get.field("flag") == cbor(true)
      let lit = typed(file("lit", @[byte('7'), 0x0A]))
      check lit.isOk and lit.get.field("lit") == cbor(7'u64)
      let mode =
        typed(file("mode", @[byte('s'), byte('l'), byte('o'), byte('w'), 0x0A]))
      check mode.isOk and mode.get.field("mode") == cbor("slow")
      # In a choice each alternative reads by its own rule: "12\n" is 12 for
      # uint32 and "12\n" for tstr, two values, so it is ambiguous.
      let amb = typed(file("either", @[byte('1'), byte('2'), 0x0A]))
      check amb.isErr and "ambiguous" in amb.error
      # tstr / bstr: UTF-8 bytes read both ways; other bytes only as bstr
      check typed(file("raw", @[0x61'u8])).isErr
      let only = typed(file("raw", @[0xFF'u8]))
      check only.isOk and only.get.field("raw") == cbor(@[0xFF'u8])

  suite "cli.marked: a marked request's arguments (G349 N-2d; IF §1.4.1) [IMPL]":
    test "no message quotes the input or an argument's name that is not a field":
      let bad = shapeOf("go").fromArgs(
          @[file("n", @[byte('Q'), byte('Z'), byte('X')]), file("t", @[0x68'u8])],
          marked = true,
        )
      check bad.isErr and "QZX" notin bad.error and
        "n: the file does not read as uint32" in bad.error
      let plain = shapeOf("go").fromArgs(
          @[file("n", @[byte('Q'), byte('Z'), byte('X')]), file("t", @[0x68'u8])]
        )
      check plain.isErr and "QZX" in plain.error
      let unknown =
        shapeOf("go").fromArgs(@[file("SECRETNAME", @[0x31'u8])], marked = true)
      check unknown.isErr and "SECRETNAME" notin unknown.error and
        "no field of an argument given" in unknown.error and
        "point?: cliargs.point (map) (structured)" in unknown.error
      let choice = shapeOf("go").fromArgs(
          @[
            file("n", @[0x31'u8]),
            file("t", @[0x68'u8]),
            file("mode", @[byte('Q'), byte('Z')]),
          ],
          marked = true,
        )
      check choice.isErr and "QZ" notin choice.error

    test "a size mismatch states the length only":
      let long = shapeOf("go").fromArgs(
          @[file("n", @[0x31'u8]), file("t", newSeq[byte](9))], marked = true
        )
      check long.isErr and "tstr of 9 bytes, not 1 to 8" in long.error

    test "the names are checked before any file is read":
      let sh = shapeOf("go")
      check sh.checkMarkedNames(["n", "t", "b"]).isOk
      let u = sh.checkMarkedNames(["n", "SECRETNAME"])
      check u.isErr and "SECRETNAME" notin u.error
      let d = sh.checkMarkedNames(["n", "n"])
      check d.isErr and "twice" in d.error
      let p = sh.checkMarkedNames(["point"])
      check p.isErr and "structured" in p.error and "--request" notin p.error
      let multi = shapeOf("multi").checkMarkedNames(["kind"])
      check multi.isErr and "not one map" in multi.error

    test "a file is read up to one byte past its field's .size bound":
      let sh = shapeOf("go")
      check sh.fileLimit("t", 1 shl 24) == 9
      check sh.fileLimit("n", 1 shl 24) == 1 shl 24
      check sh.fileLimit("b", 1 shl 24) == 1 shl 24
      check sh.fileLimit("nope", 1 shl 24) == 1 shl 24

    test "the request check names no path":
      let sh = shapeOf("go")
      let wrong = cborMap((cbor("n"), cbor("x")), (cbor("t"), cbor("hi")))
      let plain = sh.checkRequest(wrong)
      check plain.isErr and "at [" in plain.error
      let marked = sh.checkRequest(wrong, marked = true)
      check marked.isErr and "at [" notin marked.error

    test "the inputs are wiped":
      var inputs = @[file("b", @[1'u8, 2, 3]), text("t", "secret")]
      wipeInputs(inputs)
      check inputs.len == 0

  suite "cli.markedout: a marked response's line equals the usual one (G89; G349 N-2d) [IMPL]":
    proc usualJson(v: CborValue): string =
      terminalSafe(
        $envelope("non-production", "call vault_module.fetch", true).withResult(
          jsonOf(v)
        )
      ) & "\n"

    proc usualText(v: CborValue): string =
      terminalSafe(toDiag(v)) & "\n"

    proc values(): seq[CborValue] =
      result = @[
        cbor(0'u64),
        cbor(9_007_199_254_740_992'u64),
        cbor(9_007_199_254_740_993'u64),
        cbor(high(uint64)),
        cborNint(0),
        cborNint(9_007_199_254_740_991'u64),
        cborNint(9_007_199_254_740_992'u64),
        cborNint(high(uint64)),
        cbor(newSeq[byte]()),
        cbor(@[0'u8, 0xAB, 0xFF]),
        cbor(""),
        cbor("plain"),
        cbor("q\"b\\s/\n\r\t\b\f\v\x00\x07\x0E\x1F end"),
        cbor("del\x7F c1\xC2\x80\xC2\x9F not\xC2\xA0 lone\xC2"),
        cbor("é ü 漢"),
        CborValue(kind: ckText, text: "\xFF\xFE", validUtf8: false),
        cborArray(),
        cborArray(cbor(1'u64), cbor("a"), cborArray(cbor(true))),
        cborMap(),
        cborMap((cbor("secret"), cbor(@[1'u8, 2])), (cbor("note"), cbor("n"))),
        cborMap((cbor(1'u64), cbor("int")), (cbor("1"), cbor("text"))),
        cborMap(
          (cbor("1"), cbor("text")),
          (cbor(1'u64), cbor("int")),
          (cbor("x"), cbor(2'u64)),
        ),
        cborMap((cborArray(cbor("k\x7F")), cbor(1'u64)), (cbor(@[9'u8]), cbor(2'u64))),
        CborValue(kind: ckTag, tag: 24, content: cbor(@[1'u8])),
        CborValue(kind: ckTag, tag: high(uint64), content: cbor("t")),
        CborValue(kind: ckSimple, simple: SimpleFalse),
        CborValue(kind: ckSimple, simple: SimpleTrue),
        CborValue(kind: ckSimple, simple: SimpleNull),
        CborValue(kind: ckSimple, simple: SimpleUndefined),
        CborValue(kind: ckSimple, simple: 16),
      ]

    test "JSON: the envelope, byte for byte":
      for v in values():
        check markedJsonLine("non-production", "call vault_module.fetch", v) ==
          usualJson(v)

    test "text: diagnostic notation, byte for byte":
      for v in values():
        check markedTextLine(v) == usualText(v)

  suite "cli.json: --request as G89 writes values (D26 (a), G349)":
    test "the whole request, as key=value would give it":
      let j =
        shapeOf("go").fromJson("""{"n": 5, "t": "hi", "b": "00ff", "flag": false}""")
      check j.isOk
      let a = typed(text("b", "00ff"), text("flag", "false"))
      check j.isOk and a.isOk and encodeCbor(j.get) == encodeCbor(a.get)

    test "G89's output reads back as the same value":
      let v = typed(
        text("big", "18446744073709551615"),
        text("neg", "-9223372036854775808"),
        text("b", "0102"),
        text("i", "-3"),
      ).get
      let back = shapeOf("go").fromJson($jsonOf(v))
      check back.isOk and encodeCbor(back.get) == encodeCbor(v)

    test "integers within ±2^53 are numbers, beyond it decimal text":
      check shapeOf("go").fromJson("""{"n": 1, "t": "x", "big": "5"}""").isErr
      check shapeOf("go").fromJson("""{"n": "1", "t": "x"}""").isErr
      check shapeOf("go")
        .fromJson("""{"n": 1, "t": "x", "big": 18446744073709551615}""").isOk

    test "structured fields, lists and tuples":
      let v = shapeOf("go").fromJson(
          """{"n": 1, "t": "x", "point": {"x": 1}, "list": [1, 2], "pair": [3, "z"]}"""
        )
      check v.isOk
      if v.isOk:
        check v.get.field("point") == cborMap((cbor("x"), cbor(1'u64)))
        check v.get.field("list") == cborArray(cbor(1'u64), cbor(2'u64))
      check shapeOf("go")
        .fromJson("""{"n": 1, "t": "x", "point": {"x": 1, "z": 2}}""").isErr
      check shapeOf("go").fromJson("""{"n": 1, "t": "x", "point": {}}""").isErr
      check shapeOf("go").fromJson("""{"n": 1, "t": "x", "list": [1, 70000]}""").isErr
      check shapeOf("go").fromJson("""{"n": 1, "t": "x", "pair": [3]}""").isErr

    test "choices: one reading is taken, two different ones are refused":
      let e = shapeOf("go").fromJson("""{"n": 1, "t": "x", "either": 5}""")
      check e.isOk and e.get.field("either") == cbor(5'u64)
      let s = shapeOf("go").fromJson("""{"n": 1, "t": "x", "either": "5"}""")
      check s.isOk and s.get.field("either") == cbor("5")
      let amb = shapeOf("go").fromJson("""{"n": 1, "t": "x", "raw": "abcd"}""")
      check amb.isErr and "ambiguous" in amb.error
      check shapeOf("multi").fromJson("""{"kind": "a", "a": 1}""").isOk
      check shapeOf("multi").fromJson("""{"kind": "b", "b": "q"}""").isOk
      check shapeOf("multi").fromJson("""{"kind": "c"}""").isErr

    test "floats, null, duplicate keys and malformed text are refused":
      let f = shapeOf("go").fromJson("""{"n": 1.0, "t": "x"}""")
      check f.isErr and "float" in f.error
      check shapeOf("go").fromJson("""{"n": 1, "t": null}""").isErr
      let d = shapeOf("go").fromJson("""{"n": 1, "t": "x", "n": 2}""")
      check d.isErr and "twice" in d.error
      for bad in [
        "",
        "{",
        """{"n": 1, "t": "x"} x""",
        """{"n": 1,}""",
        """{n: 1}""",
        """{"n": 01, "t": "x"}""",
        """{"n": 1, "t": "\ud800"}""",
        """{"n": 1, "t": "a""" & "\x01" & """"}""",
        "\xFF",
      ]:
        checkpoint bad
        check shapeOf("go").fromJson(bad).isErr

    test "escapes, surrogate pairs and depth":
      let v = shapeOf("go").fromJson("""{"n": 1, "t": "é😀"}""")
      check v.isOk and v.get.field("t") == cbor("é\u{1F600}")
      let deep = repeat("[", 300) & repeat("]", 300)
      let r = shapeOf("go").fromJson("""{"n": 1, "t": "x", "list": """ & deep & "}")
      check r.isErr

  suite "cli.present: output to the launcher's descriptors (G89, G349) [IMPL]":
    test "DEL and C1 controls are escaped; other text is unchanged":
      check terminalSafe("a\x7Fb\xC2\x9Bc") == "a\\u007fb\\u009bc"
      check terminalSafe("é\xC2\xA0x") == "é\xC2\xA0x"
      check terminalSafe("") == ""

    test "an envelope's line, escaped, reads back as the same JSON (logosctl's own lines too)":
      var all = "\x7F"
      for b in 0x80 .. 0x9F:
        all.add("\xC2" & char(b))
      let env = envelope("production", "daemon config get", false, "MODULE_ERROR", all)
        .withResult(%*{"t": "a" & all & "é\xC2\xA0z"})
      let line = terminalSafe($env)
      check '\x7F' notin line
      for b in 0x80 .. 0x9F:
        check ("\xC2" & char(b)) notin line
      check parseJson(line) == env

    test "a text line escapes the C0 controls but the newline, and a message logosctl did not write its newlines too":
      check textSafe("a\x1B[2J\tb\r\nc\x7F\xC2\x9B") ==
        "a\\u001b[2J\\u0009b\\u000d\nc\\u007f\\u009b"
      check textSafe("a\nb", newlines = false) == "a\\u000ab"
      check textSafe("é\xC2\xA0 x") == "é\xC2\xA0 x"
      check textSafe(textSafe("\x1B\n\x7F")) == textSafe("\x1B\n\x7F")
      const Planted = "bad\x1B[2J\nlogosctl: forged\xC2\x9B"
      let external = ctlFailureLine("MODULE_ERROR", Planted, external = true)
      check external ==
        "logosctl: MODULE_ERROR: bad\\u001b[2J\\u000alogosctl: forged\\u009b"
      for c in external:
        check c >= ' ' and c != '\x7F'
      let own = ctlFailureLine("", "usage: x\n" & Planted, external = false)
      check own == "logosctl: usage: x\nbad\\u001b[2J\nlogosctl: forged\\u009b"

    when defined(posix):
      test "a pipe receives everything":
        let p = mkpipe()
        let s = sinkOf(p[1], -1)
        check s.put("hello").isOk
        check readAvailable(p[0]) == "hello"
        closeFds(p[0], p[1])

      test "the launcher's cancel stops a write":
        let p = mkpipe()
        let c = pair()
        discard posix.close(c[0])
        let s = sinkOf(p[1], c[1])
        let r = s.put("never")
        check r.isErr and r.error == seCancelled
        check readAvailable(p[0], 100) == ""
        closeFds(p[0], p[1], c[1])

      test "a closed reader ends the write":
        let p = mkpipe()
        discard posix.close(p[0])
        let r = sinkOf(p[1], -1).put("x")
        check r.isErr and r.error == seClosed
        closeFds(p[1])

      test "a regular file takes a large write at once":
        let dir = createTempDir("lcn-cli", "")
        let path = dir / "out"
        let fd = posix.open(cstring(path), O_WRONLY or O_CREAT or O_TRUNC, 0o600)
        check fd >= 0
        let big = repeat('z', 200_000)
        check sinkOf(fd, -1).put(big).isOk
        discard posix.close(fd)
        check readFile(path) == big
        removeDir(dir)

      test "JSON: one envelope with the result as G89 renders it":
        let p = mkpipe()
        let e = mkpipe()
        let pr = Presenter(
          json: true,
          deployment: "non-production",
          command: "call shapes ping",
          output: sinkOf(p[1], -1),
          errors: sinkOf(e[1], -1),
        )
        check pr.doneValue(cborMap((cbor("b"), cbor(@[1'u8, 2])))).isOk
        let line = readAvailable(p[0])
        check line.endsWith("\n")
        let j = parseJson(line)
        check j["deployment"].getStr == "non-production"
        check j["command"].getStr == "call shapes ping"
        check j["status"].getStr == "ok"
        check j["result"]["b"].getStr == "0102"
        check readAvailable(e[0], 50) == ""
        closeFds(p[0], p[1], e[0], e[1])

      test "text: the banner first, failures on stderr, declared text labelled and escaped":
        let p = mkpipe()
        let e = mkpipe()
        let pr = Presenter(
          json: false,
          deployment: "non-production",
          command: "call shapes ping",
          output: sinkOf(p[1], -1),
          errors: sinkOf(e[1], -1),
        )
        check pr.doneValue(cbor("ok")).isOk
        check readAvailable(p[0]) == Banner & "\n\"ok\"\n"
        check pr.failed("MODULE_ERROR", "bad\x1B[2Jthing\xC2\x9B", declared = true).isOk
        let err = readAvailable(e[0])
        check err.startsWith(Banner & "\nlogosctl: MODULE_ERROR: ")
        check "(declared)" in err
        check '\x1B' notin err
        check "\xC2\x9B" notin err
        closeFds(p[0], p[1], e[0], e[1])

      test "production: no banner":
        let p = mkpipe()
        let pr = Presenter(
          json: false,
          deployment: "production",
          command: "c",
          output: sinkOf(p[1], -1),
          errors: sinkOf(p[1], -1),
        )
        check pr.doneValue(cbor(1'u64)).isOk
        check readAvailable(p[0]) == "1\n"
        closeFds(p[0], p[1])

  # N-2b's pure rules -------------------------------------------------------------

  proc continuation(
      runtime: Opt[string], provider: Opt[string], facade = "facade"
  ): LogosNSRuntimeControlRouteContinuation =
    LogosNSRuntimeControlRouteContinuation(
      provider: LogosNSRuntimeModuleProviderAddress(
        provider: facade, runtime_instance_id: Opt.some("rt-facade")
      ),
      target: LogosNSRuntimeControlRemoteProviderTarget(
        provider: provider,
        runtime: LogosNSRuntimeControlRuntimeEndpoint(runtime_instance_id: runtime),
      ),
    )

  suite "cli.hops: the continuation rule (G347; R l.3052-3058) [IMPL]":
    let nodes = @[
      ConfiguredNode(name: "east", runtimeId: "rt-east"),
      ConfiguredNode(name: "west", runtimeId: "rt-west"),
    ]
    let first = @[HopStep(runtimeId: "rt-east", provider: "p0")]

    test "a configured node is followed through its binding, selecting the target's provider":
      let h = nextHop(
        nodes, "rt-own", first, continuation(Opt.some("rt-west"), Opt.some("p1"))
      )
      check h.isOk
      check h.get.node == "west" # the configured node, never the continuation's address
      check h.get.provider == "p1" # the target's provider, not the facade's
      check h.get.step == HopStep(runtimeId: "rt-west", provider: "p1")

    test "a target that matches no configured node is refused, naming it (1)":
      let h = nextHop(
        nodes, "rt-own", first, continuation(Opt.some("rt-far"), Opt.some("p1"))
      )
      check h.isErr and h.error.exit == ExitRefused
      check "rt-far" in h.error.message and "p1" in h.error.message

    test "a target on lcn_call's own Runtime is refused (1; IF l.3875)":
      let h = nextHop(
        nodes, "rt-own", first, continuation(Opt.some("rt-own"), Opt.some("p1"))
      )
      check h.isErr and h.error.exit == ExitRefused
      check "without --node" in h.error.message

    test "a target without its Runtime id or provider is a fault (4; R l.3054)":
      for c in [
        continuation(Opt.none(string), Opt.some("p1")),
        continuation(Opt.some("rt-west"), Opt.none(string)),
      ]:
        let h = nextHop(nodes, "rt-own", first, c)
        check h.isErr and h.error.exit == ExitRc and h.error.code == $ecModule

    test "a repeated (Runtime id, provider) pair is a cycle (4), the facade not in the key":
      let back = nextHop(
        nodes, "rt-own", first, continuation(Opt.some("rt-east"), Opt.some("p0"))
      )
      check back.isErr and back.error.exit == ExitRc
      # The same target behind another facade is still the same pair.
      let again = nextHop(
        nodes,
        "rt-own",
        first,
        continuation(Opt.some("rt-east"), Opt.some("p0"), facade = "other"),
      )
      check again.isErr and again.error.exit == ExitRc
      # Another provider on the same Runtime is not a cycle.
      check nextHop(
        nodes, "rt-own", first, continuation(Opt.some("rt-east"), Opt.some("p2"))
      ).isOk

    test "the fifth target is refused (4)":
      var path: seq[HopStep] = @[]
      for i in 0 ..< MaxHops:
        path.add(HopStep(runtimeId: "rt-" & $i, provider: "p" & $i))
      let h = nextHop(
        nodes, "rt-own", path, continuation(Opt.some("rt-west"), Opt.some("p9"))
      )
      check h.isErr and h.error.exit == ExitRc
      check nextHop(
        nodes,
        "rt-own",
        path[0 ..< MaxHops - 1],
        continuation(Opt.some("rt-west"), Opt.some("p9")),
      ).isOk

  proc rec(
      state: LogosNSRuntimeControlStateKind,
      intent = Opt.none(LogosNSRuntimeControlExecutionStateIntentChoiceKind),
      revision = 7'u64,
  ): LogosNSRuntimeControlModuleRecord =
    result = LogosNSRuntimeControlModuleRecord(
      module: "lcn_call",
      instance: Opt.some("lcn_call"),
      state: LogosNSRuntimeControlState(kind: state),
    )
    if intent.isSome:
      result.execution = Opt.some(
        LogosNSRuntimeControlExecutionState(
          intent: LogosNSRuntimeControlExecutionStateIntentChoice(kind: intent.get),
          revision: revision,
        )
      )

  suite "cli.activation: the launcher's decisions (G344; R l.578, l.1819, l.3403, l.3512, l.3634) [IMPL]":
    type S = LogosNSRuntimeControlStateKind
    type I = LogosNSRuntimeControlExecutionStateIntentChoiceKind

    test "unloaded starts, whatever was done before":
      check nextAct(rec(S.Unloaded), Opt.none(uint64)).kind == akStart
      check nextAct(rec(S.Unloaded, Opt.some(I.Stopped)), Opt.some(3'u64)).kind ==
        akStart

    test "error with requested intent recovers at the record's revision":
      let a = nextAct(rec(S.Error, Opt.some(I.Requested), 9), Opt.none(uint64))
      check a.kind == akRecover and a.revision == 9

    test "error with any other intent starts (recovery would be refused)":
      for i in [I.Stopped, I.Uninitialized]:
        check nextAct(rec(S.Error, Opt.some(i)), Opt.none(uint64)).kind == akStart
      check nextAct(rec(S.Error), Opt.none(uint64)).kind == akStart

    test "loaded, stopping and ready wait":
      for st in [S.Loaded, S.Stopping, S.Ready]:
        check nextAct(rec(st, Opt.some(I.Requested)), Opt.none(uint64)).kind == akWait

    test "error at another revision after our accepted request is our failed attempt (4)":
      check nextAct(rec(S.Error, Opt.some(I.Requested), 8), Opt.some(7'u64)).kind ==
        akFailed
      # The same revision: our request has not taken effect; act again.
      check nextAct(rec(S.Error, Opt.some(I.Requested), 7), Opt.some(7'u64)).kind ==
        akRecover

    test "NOT_READY and stale-revision read again; anything else is a fault":
      check answerOf($ecNotReady) == anReread
      check answerOf($ecNotAuthorised) == anFault
      check answerOf(
        LogosNSRuntimeControlError(
          code: LogosNSRuntimeControlErrorCode(
            kind: LogosNSRuntimeControlErrorCodeKind.Stale_revision
          )
        )
      ) == anReread
      for k in [
        LogosNSRuntimeControlErrorCodeKind.Configuration_rejected,
        LogosNSRuntimeControlErrorCodeKind.Declaration_unavailable,
      ]:
        check answerOf(
          LogosNSRuntimeControlError(code: LogosNSRuntimeControlErrorCode(kind: k))
        ) == anFault

  # A stand-in for lcn_call's socket: the first `busyFor` connections are
  # refused busy once their request is read; a later one has no answer until
  # the launcher closes it.
  type Fake = object
    listener: cint
    busyFor: int
    holdMs: int ## how long an unanswered connection is held: past the timeout
    ready: Atomic[bool]
    seen: Atomic[int]
    stop: Atomic[bool]

  proc fakeMain(f: ptr Fake) {.thread.} =
    # A thread's first encode loads its schema (`perThread`): under MSan that
    # took longer than a case's whole timeout (CI run 44978149107). lcn_call's
    # workers pay it once in a long life; this thread pays it before `ready`,
    # outside the launch the case times.
    discard cliSchema()
    f.ready.store(true)
    while not f.stop.load:
      when defined(posix):
        var p = TPollfd(fd: f.listener, events: POLLIN)
        if poll(addr p, 1, 20) <= 0:
          continue
      elif defined(windows):
        let polled = winWaitSocket(f.listener, false, 20)
        if polled.isErr or not polled.get[0]:
          continue
      let c = sockAccept(f.listener)
      if c < 0:
        continue
      let n = f.seen.fetchAdd(1)
      var req = readRequest(c, 2_000 * Slow)
      if req.isOk:
        closeAll(req.value.fds)
      if n < f.busyFor:
        discard
          writeReply(c, refusedReply(LcnCliRefusedReasonChoiceKind.Busy), 1_000 * Slow)
      else:
        when defined(posix):
          discard atEof(c, f.holdMs)
        elif defined(windows):
          discard winWaitSocket(c, false, f.holdMs)
      discard fdClose(c)

  proc launchAgainst(busyFor, timeoutMs: int): (Result[int, LaunchFailure], int) =
    ## The launcher against a `Fake` that refuses `busyFor` connections,
    ## started once the fake is ready; also how many connections it made.
    let dir = makeShortBase("lcnb", "/c.sock") # exFAT TMPDIRs hold no sockets
    defer:
      removeDir(dir)
    when defined(windows):
      doAssert ensurePrivateDir(dir).isOk
    var f = Fake(listener: unixSocket(), busyFor: busyFor, holdMs: 2 * timeoutMs)
    doAssert f.listener >= 0
    doAssert sockBind(f.listener, cstring(dir / "c.sock")) == 0
    when defined(windows):
      var errBuf: array[256, char]
      doAssert winProtectPath(
        cstring(dir / "c.sock"), 0'i32, addr errBuf[0], cint(errBuf.len)
      ) == 0
    doAssert sockListen(f.listener, 4) == 0
    var t: Thread[ptr Fake]
    createThread(t, fakeMain, addr f)
    for _ in 0 ..< 10_000 * Slow:
      if f.ready.load:
        break
      sleep(1)
    doAssert f.ready.load, "the fake lcn_call did not start"
    when defined(posix):
      let o = mkpipe()
      let e = mkpipe()
      let la = Launch(
        cliSocket: dir / "c.sock",
        ctlSocket: dir / "none.sock",
        message: callMessage(StdRoles, @[]),
        stdoutFd: o[1],
        stderrFd: e[1],
        timeoutMs: timeoutMs,
        cancelFd: -1,
      )
    elif defined(windows):
      let la = Launch(
        cliSocket: dir / "c.sock",
        ctlSocket: dir / "none.sock",
        message: callMessage(StdRoles, @[]),
        timeoutMs: timeoutMs,
        cancelFd: -1,
      )
    let r = launch(la)
    f.stop.store(true)
    joinThread(t)
    discard fdClose(f.listener)
    when defined(posix):
      closeFds(o[0], o[1], e[0], e[1])
    (r, f.seen.load)

  suite "cli.launch: busy is retried until the timeout (G344; plan §3.3) [IMPL]":
    # Each timeout only has to outlast the fake's answers, so it is scaled; the
    # cases are about the launcher's message at it, not its length.
    test "busy throughout is refused busy until the timeout (2)":
      let (r, _) = launchAgainst(busyFor = high(int), timeoutMs = 300 * Slow)
      check r.isErr
      if r.isErr:
        check r.error.exit == ExitUnreachable
        check r.error.message == "lcn_call refused (busy) until the timeout"

    test "a retry the timeout ends before lcn_call answers is still busy until the timeout":
      # The first attempt is refused busy; the retry gets no answer in what is
      # left. CI's loaded refc run (44960968929) ended L-8 so: the launcher
      # said "did not take the command", though busy was the last answer.
      let (r, seen) = launchAgainst(busyFor = 1, timeoutMs = 400 * Slow)
      check seen == 2
      check r.isErr
      if r.isErr:
        check r.error.exit == ExitUnreachable
        check r.error.message == "lcn_call refused (busy) until the timeout"

    test "no answer at all is no reply within the timeout (2)":
      let (r, seen) = launchAgainst(busyFor = 0, timeoutMs = 300 * Slow)
      check seen == 1
      check r.isErr
      if r.isErr:
        check r.error.exit == ExitUnreachable
        check r.error.message ==
          "lcn_call did not take the command: no reply within " & $(300 * Slow) & " ms"

  func failed(code: ErrorCode, prepared = true, cancelled = false): CallResult =
    CallResult(
      ok: false,
      failure: Failure(code: code, message: "m"),
      prepared: prepared,
      cancelled: cancelled,
    )

  suite "cli.classify: a call's failure, total over the codes (G348, G349; R l.1259-1272; IF l.3308-3311) [IMPL]":
    test "prepare_call NOT_READY, NOT_AUTHORISED or TRANSPORT_ERROR is retried; nothing else from it":
      for c in [ecNotReady, ecNotAuthorised, ecTransport]:
        check failed(c, prepared = false).retryable
      for c in [ecInvalidParams, ecModule, ecTimeout, ecCancelled]:
        check not failed(c, prepared = false).retryable

    test "a completion is retried only for NOT_READY and NOT_AUTHORISED":
      for c in ErrorCode:
        if c == ecOk:
          continue
        check failed(c).retryable == (c in {ecNotReady, ecNotAuthorised})
      check not failed(ecNotReady, cancelled = true).retryable

    test "every code has an exit":
      for c in ErrorCode:
        if c == ecOk:
          continue
        let s = classify(failed(c))
        let want =
          case c
          of ecTransport, ecTimeout, ecCancelled: ExitUnreachable
          of ecMethodNotFound, ecInvalidParams, ecModule: ExitProvider
          else: ExitRc
        check s.exit == want
        check s.code == $c

    test "outcome unknown is said for TRANSPORT_ERROR, TIMEOUT and a CANCELLED not asked for":
      for c in [ecTransport, ecTimeout, ecCancelled]:
        check "outcome is unknown" in classify(failed(c)).message

    test "a TRANSPORT_ERROR from prepare_call is unreachable, not unknown":
      let s = classify(failed(ecTransport, prepared = false))
      check s.exit == ExitUnreachable and "could not reach" in s.message

    test "a cancel the launcher asked for is 130 and silent":
      let s = classify(failed(ecCancelled, cancelled = true))
      check s.exit == ExitInterrupted and s.silent

    test "the provider's codes are labelled declared":
      check classify(failed(ecModule)).declared
      check not classify(failed(ecNotReady)).declared

    test "[PKG-0573] an operation cancelled, timed out or cut off is the outcome unknown (exit 2), never a rollback: the provider may have run it; a cancel the launcher asked for is 130":
      # `operate` answers from its call alone, through `pmAnswer` and so `classify`: a
      # progress stream that ends only stops the progress lines (test_logosd_pm).
      for c in [ecTransport, ecTimeout, ecCancelled]:
        let s = classify(failed(c))
        check s.exit == ExitUnreachable
        check "the outcome is unknown: the provider may have run the call" in s.message
        check "roll" notin s.message and "not installed" notin s.message
        check not s.declared
      let asked = classify(failed(ecCancelled, cancelled = true))
      check asked.exit == ExitInterrupted and asked.silent

  # An extended contract view (R l.90-91), built in process as
  # sdk/tests/test_call_surface.nim does: no fixture carries `extends`.
  const
    unitsDoc = "units.count = uint64\n"
    tagsDoc = "tags.label = tstr\n"
    alphaDoc =
      "_interface = \"alpha\"\n\nalpha.get_request = {}\nalpha.get_response = {\n  n: units.count,\n}\n"

  proc rootOf(doc: string, supp: openArray[string] = []): Digest =
    let r = acceptContractSet(doc, [], supp)
    if r.isErr:
      checkpoint r.error
    r.get.primary.root

  proc implementing(roots: varargs[Digest]): string =
    var rs = @roots
    rs.sort(
      proc(a, b: Digest): int =
        cmpBytes(a, b)
    )
    "_implements = [" & rs.mapIt("h'" & toHex(it) & "'").join(", ") & "]\n"

  suite "cli.views: --contract takes every exact contract view (R l.90-91; IF l.3905) [IMPL]":
    let alphaRoot = rootOf(alphaDoc, [unitsDoc])
    let oldDoc =
      "_module = \"demo_module\"\n" & implementing(alphaRoot) &
      "\ndemo.ping_request = {}\ndemo.ping_response = {\n  label: tags.label,\n}\n"
    let nextDoc = oldDoc & "demo.pong_request = {}\ndemo.pong_response = {}\n"
    let oldRoot =
      acceptContractSet(oldDoc, [alphaDoc], [unitsDoc, tagsDoc]).get.primary.root
    let b = acceptBinding(
      "demo_module",
      Opt.some(nextDoc),
      [alphaDoc],
      [unitsDoc, tagsDoc],
      AcceptOptions(),
      [oldDoc],
    )

    test "the extended view is a contract view and projects":
      check b.isOk
      let views = b.get.contractViews
      check oldRoot in views and alphaRoot in views and b.get.primary.get.root in views
      let p = projectView(b.get, "demo_module", oldRoot)
      check p.isOk
      let (set, _) = p.get
      check set.primary.root == oldRoot
      let names = callSurface(set).methods.mapIt(it.bare)
      check "ping" in names and "pong" notin names

    test "[IMPL-DECISION G1425] a contract's own surface has no name of an interface it implements":
      for (root, want) in [
        (b.get.primary.get.root, @["ping", "pong"]),
        (oldRoot, @["ping"]),
        (alphaRoot, @["get"]),
      ]:
        let (set, _) = projectView(b.get, "demo_module", root).expect("a view")
        check ownSurface(set).methods.mapIt(it.bare) == want

    test "a root that is no view of the provider does not project":
      var other = oldRoot
      other[0] = other[0] xor 0xff
      check projectView(b.get, "demo_module", other).isErr

  # The Package Manager through lcn_call (Tier 5 step 5-6b-3): the pure rules.
  proc page(items: openArray[int], next = ""): CborValue =
    ## A list page: `items` as numbers, and `next_cursor` unless empty.
    var entries: seq[CborEntry] = @[
      (cbor("packages"), CborValue(kind: ckArray, items: items.mapIt(cbor(uint64(it)))))
    ]
    if next.len > 0:
      entries.add((cbor("next_cursor"), cbor(next)))
    CborValue(kind: ckMap, entries: entries)

  proc errorArm(code: string, message = ""): CborValue =
    var e: seq[CborEntry] = @[(cbor("code"), cbor(code))]
    if message.len > 0:
      e.add((cbor("message"), cbor(message)))
    cborMap((cbor("error"), CborValue(kind: ckMap, entries: e)))

  proc numbers(xs: seq[CborValue]): seq[uint64] =
    xs.mapIt(it.getUint64.get)

  type Waiter = object
    gate: ptr PmGate
    entered: Atomic[bool]
    tookMs: Atomic[int]

  proc waiterMain(w: ptr Waiter) {.thread.} =
    let t0 = getMonoTime()
    let r =
      enter(w.gate[].pages, PmPageCalls, -1, Opt.some(t0 + initDuration(seconds = 30)))
    w.tookMs.store(int(inMilliseconds(getMonoTime() - t0)))
    w.entered.store(r.isOk)

  suite "cli.package: the Package Manager's lists, bounds and refusals through lcn_call (G503; PM §15) [IMPL]":
    test "[IMPL-DECISION G503] a listing reads every page in order, its cursor as given":
      var seen: seq[string] = @[]
      proc fetch(cursor: Opt[string]): Result[CborValue, Stop] =
        seen.add(cursor.get("-"))
        if cursor.isNone:
          return ok(page([1, 2], "c1"))
        if cursor.get == "c1":
          return ok(page([3], "c2"))
        ok(page([]))

      let r = listAll(fetch, "the installed packages")
      check r.isOk
      check r.get.numbers == @[1'u64, 2, 3]
      check seen == @["-", "c1", "c2"]

    test "[IMPL-DECISION G503] [IMPL-DECISION G499] a listing that meets a commit between pages starts over and succeeds":
      var tries = 0
      var seen: seq[string] = @[]
      proc fetch(cursor: Opt[string]): Result[CborValue, Stop] =
        seen.add(cursor.get("-"))
        if cursor.isNone:
          inc tries
          return ok(page([tries], "c" & $tries))
        if tries == 1:
          return ok(errorArm("invalid-request"))
        ok(page([10]))

      let r = listAll(fetch, "the installed packages")
      check r.isOk
      # The first listing's page is dropped with it: only the second listing's items.
      check r.get.numbers == @[2'u64, 10]
      check seen == @["-", "c1", "-", "c2"]

    test "[IMPL-DECISION G503] one that keeps meeting commits fails after starting over 3 times, with its message":
      var firsts = 0
      proc fetch(cursor: Opt[string]): Result[CborValue, Stop] =
        if cursor.isNone:
          inc firsts
          return ok(page([1], "c"))
        ok(errorArm("invalid-request", "the cursor is not valid"))

      let r = listAll(fetch, "the installed packages")
      check r.isErr
      check firsts == 1 + ListStarts
      if r.isErr:
        check r.error.exit == ExitProvider
        check r.error.code == "invalid-request"
        check r.error.message ==
          "the installed packages kept changing while lcn_call read them: it started over 3 times; run the command again"
        check not r.error.declared

    test "[IMPL-DECISION G503] an invalid-request without a cursor, and any other error arm, end the listing as answered":
      for (c0, k0) in [("invalid-request", false), ("package-not-installed", true)]:
        let (code, cursor) = (c0, k0) # copies: the closure below captures them
        var calls = 0
        proc fetch(c: Opt[string]): Result[CborValue, Stop] =
          inc calls
          if cursor and c.isNone:
            return ok(page([1], "c"))
          ok(errorArm(code, "said"))

        let r = listAll(fetch, "the catalog's packages")
        check r.isErr
        check calls == (if cursor: 2 else: 1)
        if r.isErr:
          check r.error.exit == ExitProvider
          check r.error.code == code
          check r.error.message == "said"
          check r.error.declared

    test "[IMPL-DECISION G503] a failed page call ends the listing with its failure":
      proc fetch(c: Opt[string]): Result[CborValue, Stop] =
        err(Stop(exit: ExitUnreachable, code: "TIMEOUT", message: "late"))

      let r = listAll(fetch, "the installed packages")
      check r.isErr and r.error.code == "TIMEOUT"

    test "[IMPL-DECISION G503] the error arm is exit 5 with the Package Manager's code and declared text; another arm is none":
      let s = packageStop(errorArm("package-not-installed", "no such package"))
      check s.isSome
      check s.get.exit == ExitProvider and s.get.code == "package-not-installed"
      check s.get.message == "no such package" and s.get.declared
      check packageStop(cborMap((cbor("installed"), cborMap()))).isNone

    test "[IMPL-DECISION G503] an opaque MODULE_ERROR names the three causes and the log; any other failure is kept":
      let bare = classify(failed(ecModule))
      check not bare.opaque # "m": a message
      var o = bare
      o.message = ""
      check o.opaque
      let r = readerStop(o)
      check r.message == PmRefusal
      check r.exit == ExitProvider and r.code == $ecModule and not r.declared
      check "query bound" in PmRefusal and "log" in PmRefusal
      let denied =
        packageStop(cborMap((cbor("error"), cborMap((cbor("code"), cbor("denied"))))))
      check denied.isSome and denied.get.code == "denied" and denied.get.message == "" and
        not denied.get.declared
      check readerStop(bare).message == "m"
      let auth = classify(failed(ecNotAuthorised))
      check readerStop(auth).message == auth.message

    test "[IMPL-DECISION G503] lcn_call's page calls: with 2 in flight a third waits for one to end and is never sent early":
      check PmPageCalls == 2 and PmWatches == 4
      let g = cast[ptr PmGate](allocShared0(sizeof(PmGate)))
      defer:
        deallocShared(g)
      for _ in 0 ..< PmPageCalls:
        check enter(g[].pages, PmPageCalls, -1, Opt.none(MonoTime)).isOk
      # A third past its deadline: exit 2, nothing sent.
      let t0 = getMonoTime()
      let late = enter(
        g[].pages, PmPageCalls, -1, Opt.some(t0 + initDuration(milliseconds = 60))
      )
      check late.isErr
      if late.isErr:
        check late.error.exit == ExitUnreachable
        check "nothing was sent" in late.error.message
      check g[].pages.load == PmPageCalls
      # A third that waits: it enters once one ends, not before.
      var w = cast[ptr Waiter](allocShared0(sizeof(Waiter)))
      defer:
        deallocShared(w)
      w.gate = g
      var t: Thread[ptr Waiter]
      createThread(t, waiterMain, w)
      sleep(150)
      check not w.entered.load
      leave(g[].pages)
      joinThread(t)
      check w.entered.load
      check w.tookMs.load >= 100
      check g[].pages.load == PmPageCalls
      # The watches have their own count.
      for _ in 0 ..< PmWatches:
        check enter(g[].watches, PmWatches, -1, Opt.none(MonoTime)).isOk
      check enter(g[].watches, PmWatches, -1, Opt.some(getMonoTime())).isErr
      check g[].pages.load == PmPageCalls

    test "[IMPL-DECISION G503] a wait at the bound ends at the launcher's cancel (130, nothing written)":
      var g: PmGate
      for _ in 0 ..< PmWatches:
        check enter(g.watches, PmWatches, -1, Opt.none(MonoTime)).isOk
      when defined(posix):
        let p = mkpipe()
        defer:
          closeFds(p[0], p[1])
        var one = 1'u8
        check posix.write(p[1], addr one, 1) == 1
        let r = enter(g.watches, PmWatches, p[0], Opt.none(MonoTime))
      elif defined(windows):
        let dir = makeShortBase("lcng", "/g.sock")
        defer:
          removeDir(dir)
        doAssert ensurePrivateDir(dir).isOk
        let p = createCarrierPair(dir).expect("carrier pair")
        defer:
          discard fdClose(p[0])
          discard fdClose(p[1])
        discard shutdownWrite(p[1])
        let r = enter(g.watches, PmWatches, p[0], Opt.none(MonoTime))
      check r.isErr
      if r.isErr:
        check r.error.exit == ExitInterrupted and r.error.silent
      check g.watches.load == PmWatches

  suite "daemon.g38: the generic data model in the daemon's sources (G38) [IMPL]":
    test "[IMPL-DECISION G38] of the daemon's sources, only the diagnostic display asks for the generic data model":
      # Core's and the SDK's are test_transport's case. The end of a
      # `/`-separated path; `walkDirRec` gives `\` on Windows. It must match a
      # file, or a skipped file would go unseen.
      let allowed = ["/render.nim"]
      var scanned, skipped = 0
      for f in daemonSources():
        if not f.endsWith(".nim"):
          continue
        inc scanned
        if allowed.anyIt(f.replace('\\', '/').endsWith(it)):
          inc skipped
          continue
        checkpoint f
        check "allowExtended" notin readFile(f)
      check scanned > 40
      check skipped == allowed.len
