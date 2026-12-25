## lcn_call, the CLI module, in a logosd in this process (Tier 5 steps N-2b
## and N-2c; DECISIONS G343-G350; docs/DAEMON.md §7a; plan §5, L-1 to L-13; L-14: G1425).
##
## A session is made with `logosctl init`'s library function: the meter,
## shapes, vault (orc and arc only, G277) and bulk kit modules hosted as
## operator providers, operator rules granting `lcn_call` the first three (and
## `discover` alone on bulk), and `cli.artifact` naming the library
## `support/clibuild` builds. A case that changes the session (`Shape`) makes
## its own and starts only the providers it uses; the cases of the default
## shape share one session, its `lcn_call` and its routes (`share`), since
## under a sanitizer a boot, a shutdown and `lcn_call`'s start cost most of a
## case, and none of those cases is about them. Each case prints its cost.
## The harness runs `assembleDaemon` and `startDaemon` as logosd's `main` does, and runs
## each command with the launcher's library function (`launch`), as `logosctl
## call` does, from the test's threads, with regular files for stdout and
## stderr; a stream (`subscribe`, `events`) runs from a thread of its own,
## with a pipe for the launcher's cancel. `lcn_call` runs in a Module Host of its own, so the test cannot
## reach its globals: what it did is read from exit codes, its output, the
## Runtime's records (through the logosctl instance), and the meter's `held`
## file (channels 22 and 23 hold a call until the file `open` is in the
## meter's state directory; `meter_impl.nim`). Waits that only bound a test
## scale with `Slow`.
##
## logosctl's argument parsing and the binaries are `test_logosd`'s; the
## module's pure parts (arguments, the wire, hops, activation decisions, the
## classifier) are `test_cli`'s.

when defined(posix) or defined(windows):
  const LivePrefix = "lcc" ## the short directories' prefix
  include ./support/lcncall_live
  from ../logos_daemon/cli/wire import ExitRc

  const FetchEvent = "lcn.storage_fetch.fetch_readiness_changed_event"

  proc restarted(l: Live): bool =
    ## The execution intent an explicit stop made `stopped` is `requested`
    ## again: the instance was started after the stop (RUNTIME §9.3.17).
    let r = l.rc(
      LcnCtlMethodKind.Get_execution_summary,
      LogosNSRuntimeControlGetExecutionSummaryRequest(target: l.target(CliInstance)),
    )
    LogosNSRuntimeControlGetExecutionSummaryResponse
      .decode(r.okBytes)
      .expect("a summary").execution.intent.kind ==
      LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested

  proc stopTaken(l: var Live, what: string, rcPhase = false): bool =
    ## [IMPL; DECISIONS G951] Stops `lcn_call` while a stream's command waits
    ## on its stalled reader; false when the stop came before `lcn_call` took
    ## the command, or, with `rcPhase`, before it reached its output. With the
    ## pipe full nothing says when it is taken. A stop that comes first finds
    ## the command not taken (still queued, the socket gone, or `take` refusing
    ## it `closing`), so the launcher starts `lcn_call` again and the command
    ## waits on its reader in that instance, which no stop ends (CI run
    ## 47365409037, MSan: the case then failed after two `Patience` waits).
    ## That start makes the intent `requested` again,
    ## which shows it; the stream is then cancelled, as logosctl's SIGINT
    ## would, and `lcn_call` stopped again. On POSIX a stop that cuts the
    ## request's read ends the stream with "lcn_call did not take the command"
    ## (exit 2): not taken either (on Windows that read answers `closing`, the
    ## restart's way). `rcPhase` is for a text command whose Runtime Control
    ## phase comes before its output (the describe's, never a stream's): a
    ## stop during that phase makes the Runtime refuse `lcn_call`, no longer
    ## Loaded or Ready, with NOT_READY (RUNTIME §3.4), so the command ends with
    ## exit 4 and `NOT_READY` on its stderr, a file, without waiting on its
    ## reader (daemon CI 47473516117, ARM ASan). Only that end, exit and
    ## stderr both, counts as not taken. The exit is read where `endStream`
    ## still finds it. Any other end, another exit 2 or 4 included, is the
    ## caller's to check. Each false path still checks that the stop completes.
    l.stop("lcn_call", CliInstance)
    discard within(streamEnded() or l.restarted(), sleep(10))
    if streamEnded():
      let errors = streamErrors()
      if rcPhase and watch.exit.load == ExitRc and "logosctl: NOT_READY: " in errors:
        echo "  premise failed: the stop came in ",
          what, "'s Runtime Control phase (exit 4): ", errors.strip
        discard endStream()
      elif not watch.notTaken.load:
        return true
      else:
        echo "  premise failed: the stop cut ", what, "'s request (exit 2)"
        discard endStream()
    elif l.restarted():
      echo "  premise failed: lcn_call started again after its stop; ",
        what, " was not taken before it"
      interrupt()
      discard endStream()
      l.stop("lcn_call", CliInstance)
    else:
      return true # the caller's `endStream` names the stream that did not end
    check l.reaches(CliInstance, LogosNSRuntimeControlStateKind.Unloaded)
    false

  import logos_core/testing/signals
  when defined(windows):
    from logos_core/transport/io/sock import sockSend

  # How long this host takes for the stack [IMPL] ------------------------------------------

  var stackMeasured = -1'i64 ## `stackCostMs`'s, once per process; -1: not yet

  proc stackCostMs(l: var Live): int64 =
    ## [IMPL] What this host takes, in ms, for `lcn_call`'s first command (its
    ## start and a route's establishment) and then six commands at once on
    ## that route, measured once per process in a session of its own, which
    ## `l` holds and is finished. L-10 and L-11 need commands to fit inside a
    ## decision's validity, and a sanitizer's slowdown of this stack on a
    ## loaded runner is far past `Slow`: in big CI run 1 (ubuntu-latest)
    ## L-10's twelve commands took 170 s under MemorySanitizer, 67-122 s under
    ## AddressSanitizer and 2 s under orc-release, against `Slow` = 3. So their
    ## validity follows this measure, never below the fixed one.
    if stackMeasured < 0:
      l = boot(newSession(Shape(providers: @[MeterInstance])))
      let began = getMonoTime()
      check l.run(meterRead(7)).exit == 0
      var threads: array[6, Thread[(ptr Live, int)]]
      for i in 0 ..< threads.len:
        concurrent[i].store(-1)
        createThread(threads[i], reader, (addr l, i))
      joinThreads(threads)
      for i in 0 ..< threads.len:
        check concurrent[i].load == 0
      stackMeasured = msSince(began)
      finish(l)
      stderr.writeLine(
        "lcn_call stack: " & $stackMeasured &
          " ms for its start, a route and seven commands"
      )
    stackMeasured

  # Cases ---------------------------------------------------------------------------------

  suite "cli.lcn_call: the CLI module in logosd (DAEMON.md §7a) [IMPL-DECISION G343] [IMPL-DECISION G344] [IMPL-DECISION G348] [IMPL-DECISION G349]":
    setup:
      var l {.inject.} = Live()
      live = addr l
      costBegin()

    teardown:
      if live != nil:
        if holding and live[].up:
          try:
            writeFile(live[].meterDir / "open", "")
          except IOError:
            discard
        joinHeld()
        if watching:
          interrupt()
          discard endStream()
        release(live[], testStatusIMPL == TestStatus.FAILED)
      live = nil
      stderr.writeLine(costLine(testName))
      # The case's session directories, and a shared one it ended: kept if it
      # failed (`shortdir`).
      endCaseBases(testStatusIMPL == TestStatus.FAILED)

    test "[BCP-0086] [BCP-0088] L-1: the first command starts lcn_call, later ones reuse it and its route; a restarted Runtime resumes it; after module stop the next command starts it again":
      let s = newSession(Shape(providers: @[MeterInstance]))
      l = boot(s)
      check l.state(CliInstance) == LogosNSRuntimeControlStateKind.Unloaded
      check not fileExists(l.cli)
      let a = l.run(meterRead(7))
      checkpoint a.said
      check a.exit == 0
      let e = a.env
      check e{"status"}.getStr == "ok"
      check e{"result", "label"}.getStr == "ch7"
      check e{"result", "reading", "value"}.getInt == 70
      check l.state(CliInstance) == LogosNSRuntimeControlStateKind.Ready
      let first = l.cliRoutes
      check first.len == 1
      check l.run(meterRead(8)).exit == 0
      let second = l.cliRoutes
      check second.len == 1
      if first.len == 1 and second.len == 1:
        check second[0].route == first[0].route
      # [G350] Stopped by the operator, it is started again by the next command.
      l.stop("lcn_call", CliInstance)
      check l.reaches(CliInstance, LogosNSRuntimeControlStateKind.Unloaded)
      let b = l.run(meterRead(9))
      checkpoint b.said
      check b.exit == 0
      check l.state(CliInstance) == LogosNSRuntimeControlStateKind.Ready
      # [plan R1] The orchestrator resumes it after a restart: its retained
      # intent is `requested`.
      finish(l)
      l = boot(s)
      check l.reaches(CliInstance, LogosNSRuntimeControlStateKind.Ready)
      check l.run(meterRead(10)).exit == 0

    test "L-2: key=value typed from the request rule, --request, JSON and text output":
      l = share()
      let a = l.run(meterRead(9))
      checkpoint a.said
      check a.exit == 0
      check a.env{"result", "label"}.getStr == "ch9"
      check a.errors == ""
      let t = l.run(meterRead(9), text = true)
      checkpoint t.said
      check t.exit == 0
      check "\"ch9\"" in t.output
      check t.errors == ""
      check "\"deployment\"" notin t.output # diagnostic notation, no envelope
      # [D26 (a)] The whole request as one JSON object; `reflect` answers with
      # it, which G89 renders as it was written.
      let r = l.run(callOf("shapes_module", "reflect", request = ReflectRequest))
      checkpoint r.said
      check r.exit == 0
      check r.env{"result"} == parseJson(ReflectRequest)
      # A value its field does not read is refused before any call (1).
      let bad = l.run(callOf("meter_module", "read", [("channel", "x")]))
      checkpoint bad.said
      check bad.exit == 1
      check bad.env{"status"}.getStr == "error"
      let badText =
        l.run(callOf("meter_module", "read", [("channel", "x")]), text = true)
      check badText.exit == 1
      check badText.output == ""
      check badText.errors.startsWith("logosctl: ")

    test "L-3: refusals (1), a Runtime Control failure (4) and the provider's error channel (5)":
      l = share()
      for (cmd, what) in [
        (callOf("nosuch_module", "read", [("channel", "1")]), "an unknown module"),
        (callOf("meter_module", "nosuch"), "an unknown method"),
      ]:
        checkpoint what
        let r = l.run(cmd)
        checkpoint r.said
        check r.exit == 1
      let node = l.run(meterRead(1), target = "elsewhere")
      checkpoint node.said
      check node.exit == 1
      check "elsewhere" in node.env{"message"}.getStr
      # `{op: "rc"}` is refused on `local` (only for configured remote nodes).
      let rcLocal = l.run(
        LcnCliCommand(
          kind: LcnCliCommandKind.lcn_Cli_rc_command,
          arm_lcn_Cli_rc_command: LcnCliRcCommand(`method`: "get_self", params: @[]),
        )
      )
      checkpoint rcLocal.said
      check rcLocal.exit == 1
      check "remote" in rcLocal.env{"message"}.getStr
      # `discover` alone on bulk: describe works, the route is not authorised.
      check l.run(describeOf("bulk_module")).exit == 0
      let na = l.run(callOf("bulk_module", "send", [("size", "1")]))
      checkpoint na.said
      check na.exit == 4
      check na.env{"code"}.getStr == "NOT_AUTHORISED"
      check l.cliRoutes.allIt(it.module != "bulk_module")
      # Channel 13 fails with a message: the provider's error channel.
      let pe = l.run(meterRead(13))
      checkpoint pe.said
      check pe.exit == 5
      check pe.env{"status"}.getStr == "error"
      let peText = l.run(meterRead(13), text = true)
      check peText.exit == 5
      check "(declared)" in peText.errors

    test "L-3: output to a pipe whose reader is slow arrives whole, with the command's exit code, for a failure as for a result; the reader's close is 0, the interrupt 130":
      # A pipe no reader drains, full before the command starts: whoever writes
      # (lcn_call on POSIX, the launcher on Windows) waits, for as long as it
      # takes, and the exit code comes after the last byte.
      l = share()
      check l.run(meterRead(7)).exit == 0 # lcn_call is up
      let plain = l.run(describeOf("meter_module"))
      check plain.exit == 0
      for (cmd, pauseMs, want) in [
        (meterRead(13), 1_500, 5), # the provider's error channel, JSON on stdout
        (callOf("meter_module", "nosuch"), 300, 1),
        (describeOf("meter_module"), 6_000, 0),
      ]:
        checkpoint "exit " & $want
        let filler = l.stream(cmd, stalled = true, filled = true)
        sleep(pauseMs)
        check not streamEnded() # its output is still to be written
        var got = ""
        check within(streamEnded(), got.add(readStalled()))
        got.add(readStalled())
        check endStream() == want
        check got.len > filler
        try:
          let e = parseJson(got[min(filler, got.len) .. ^1].strip)
          check e{"status"}.getStr == (if want == 0: "ok" else: "error")
          if want == 0:
            check e == plain.env
        except CatchableError as e:
          checkpoint("not one envelope: " & e.msg)
          fail()
      # A reader that goes away is the end it asked for (`| head`).
      discard l.stream(describeOf("meter_module"), stalled = true, filled = true)
      sleep(300)
      check not streamEnded()
      closeStalled()
      check endStream() == 0
      # The user's interrupt ends the wait; what is not written is dropped.
      discard l.stream(describeOf("meter_module"), stalled = true, filled = true)
      sleep(300)
      check not streamEnded()
      interrupt()
      check endStream() == 130
      check l.run(meterRead(7)).exit == 0 # its worker serves the next command

    test "[IFC-0942] L-4: describe prints the provider's contracts, roots and methods":
      l = share()
      for (module, instance, root, meth) in [
        ("meter_module", MeterInstance, meterRoot, "read"),
        ("shapes_module", ShapesInstance, shapesRoot, "reflect"),
      ]:
        checkpoint module
        let d = l.run(describeOf(module))
        checkpoint d.said
        check d.exit == 0
        let r = d.env{"result"}
        check r{"module"}.getStr == module
        check r{"instance"}.getStr == instance
        check r{"selected"}.getStr == hexOf(root)
        check r{"record", "primary"}.getStr == hexOf(root)
        let cs = r{"contracts"}.getElems
        check cs.len == 1
        if cs.len == 1:
          check cs[0]{"role"}.getStr == "primary"
          check cs[0]{"root"}.getStr == hexOf(root)
        check r{"methods"}.getElems.anyIt(
          it{"method"}.getStr == meth and not it{"marked"}.getBool
        )
      let t = l.run(describeOf("meter_module"), text = true)
      checkpoint t.said
      check t.exit == 0
      check hexOf(meterRoot) & " (selected)" in t.output
      check "  read " in t.output

    test "L-5: a marked request comes from files only, refused before any route otherwise; a marked response is printed (G349 N-2d)":
      when ChannelsMove:
        l = share()
        let d = l.run(describeOf("vault_module"))
        check d.exit == 0
        check d.env{"result", "methods"}.getElems.anyIt(
          it{"method"}.getStr == "store" and it{"marked"}.getBool
        )
        # Inline, all or part: refused before any file is read or route made.
        let s =
          l.run(callOf("vault_module", "store", [("slot", "1"), ("secret", "00")]))
        checkpoint s.said
        check s.exit == 1
        check "store" in s.env{"message"}.getStr
        check "NAME=@FILE" in s.env{"message"}.getStr
        check "00" notin s.env{"message"}.getStr
        let mixed = l.run(
          callWith(
            "vault_module",
            "store",
            @[
              LcnCliArg(
                kind: LcnCliArgKind.lcn_Cli_text_arg,
                arm_lcn_Cli_text_arg: LcnCliTextArg(name: "slot", value: "1"),
              ),
              fileArg("secret", 2),
            ],
          ),
          files = @[l.inFile("\xAA\xBB")],
        )
        checkpoint mixed.said
        check mixed.exit == 1
        check l.cliRoutes.filterIt(it.module == "vault_module").len == 0
        let p = l.run(callOf("vault_module", "peek", [("slot", "1")]))
        checkpoint p.said
        check p.exit == 0
        check p.env{"result", "stored"}.getBool == false
        check l.cliRoutes.filterIt(it.module == "vault_module").len == 1
        # Every field from a file: `slot` as its text, less one newline.
        let stored = l.run(
          callWith("vault_module", "store", @[fileArg("slot", 2), fileArg("secret", 3)]),
          files = @[l.inFile("1\n"), l.inFile("\xAA\xBB\x00\x01")],
        )
        checkpoint stored.said
        check stored.exit == 0
        check stored.env{"result", "stored"}.getBool
        let fetched = l.run(
          callWith("vault_module", "fetch", @[fileArg("slot", 2)]),
          files = @[l.inFile("1")],
        )
        checkpoint fetched.said
        check fetched.exit == 0
        check fetched.env{"result", "secret"}.getStr == "aabb0001"
        check fetched.errors == ""
        let shown = l.run(callOf("vault_module", "fetch", [("slot", "1")]), text = true)
        checkpoint shown.said
        check shown.exit == 0
        check "h'aabb0001'" in shown.output
        # A file past the field's bound is refused, its length named only.
        let long = l.run(
          callWith("vault_module", "store", @[fileArg("slot", 2), fileArg("secret", 3)]),
          files = @[l.inFile("2"), l.inFile(repeat("\xCC", 300))],
        )
        checkpoint long.said
        check long.exit == 1
        check "longer than its field's 256 bytes" in long.env{"message"}.getStr
      else:
        # [DECISIONS G277] A refc build starts no marked provider, and lcn_call
        # refuses a marked method before reading any input.
        skip()

    test "[BCP-0089] L-6: the route is lcn_call's, to the hosted provider; the launcher gets an exit status and the output, no route":
      l = share()
      let a = l.run(meterRead(7))
      check a.exit == 0
      let rs = l.cliRoutes.filterIt(it.module == "meter_module")
      check rs.len == 1
      if rs.len == 1:
        let r = rs[0]
        check r.consumer.kind ==
          LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Module_instance_address
        check r.consumer.arm_logos_NS_runtime_Module_instance_address.module_instance_id ==
          CliInstance
        check r.module == "meter_module"
        check r.instance == Opt.some(MeterInstance)
        check r.invocation.isNone
      var keys: seq[string]
      for k, _ in a.env.pairs:
        keys.add(k)
      check keys.sorted == @["command", "deployment", "result", "status"]

    test "[BCP-0087] L-7: activation cannot select: an instance or artifact field, or an unknown op, is refused protocol":
      l = share()
      check l.run(meterRead(7)).exit == 0 # lcn_call is up
      let good =
        LcnCliMessage(
          command: meterRead(7),
          output: LcnCliOutput(kind: LcnCliOutputKind.Json),
          fds: @[
            LcnCliFdRole(kind: LcnCliFdRoleKind.Stdout),
            LcnCliFdRole(kind: LcnCliFdRoleKind.Stderr),
          ],
        ).toCbor
      var bad: seq[(string, CborValue)]
      for (field, value) in [("instance", cbor(MeterInstance)), ("artifact", cbor("x"))]:
        var v = good
        v.entries.add((cbor(field), value))
        bad.add((field, v))
      var unknownOp = good
      for e in unknownOp.entries.mitems:
        if e.key == cbor("command"):
          e.value = cborMap(
            (cbor("op"), cbor("frobnicate")),
            (cbor("provider"), cborMap((cbor("module"), cbor("meter_module")))),
          )
      bad.add(("an unknown op", unknownOp))
      for (what, v) in bad:
        checkpoint what
        let (_, ofd) = outFile(l.outDir)
        let (_, efd) = outFile(l.outDir)
        let fd = connectCtl(l.cli, Timeout).expect("a connection")
        when defined(windows):
          check writeRequest(fd, encodeCbor(v), [cint(-1), cint(-1)], Timeout).isOk
        else:
          check writeRequest(fd, encodeCbor(v), [ofd, efd], Timeout).isOk
        let reply = readReply(fd, Timeout)
        check reply.isOk
        if reply.isOk:
          check reply.get.outcome.kind == LcnCliOutcomeKind.lcn_Cli_refused
          if reply.get.outcome.kind == LcnCliOutcomeKind.lcn_Cli_refused:
            check reply.get.outcome.arm_lcn_Cli_refused.reason.kind ==
              LcnCliRefusedReasonChoiceKind.Protocol
        closeFd(fd)
        when defined(windows):
          discard closeHandle(ofd)
          discard closeHandle(efd)
        else:
          discard posix.close(ofd)
          discard posix.close(efd)
      check l.run(meterRead(7)).exit == 0 # still serving

    when defined(posix): # on Windows a reply after `accepted` is framed otherwise
      test "[G1376] sync-nodes takes a table whose names are distinct, and refuses one that names a node twice":
        l = share()
        check l.run(meterRead(7)).exit == 0
        func node(name: string, port: uint16): CborValue =
          cborMap(
            (cbor("name"), cbor(name)),
            (cbor("runtime_instance_id"), cbor("0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a01")),
            (cbor("host"), cbor("127.0.0.1")),
            (cbor("port"), cbor(uint64(port))),
          )

        proc sync(nodes: varargs[CborValue]): int =
          ## The exit status of the push.
          let m = LcnCliMessage(
            output: LcnCliOutput(kind: LcnCliOutputKind.Json),
            command: LcnCliCommand(
              kind: LcnCliCommandKind.lcn_Cli_sync_nodes_command,
              arm_lcn_Cli_sync_nodes_command:
                LcnCliSyncNodesCommand(nodes_cbor: encodeCbor(cborArray(@nodes))),
            ),
          )
          let fd = connectCtl(l.cli, Timeout).expect("a connection")
          defer:
            closeFd(fd)
          check writeRequest(fd, m.encode.expect("an encoding"), [], Timeout).isOk
          let first = readReply(fd, Timeout).expect("a reply")
          check first.outcome.kind == LcnCliOutcomeKind.lcn_Cli_accepted
          let last = readReply(fd, Timeout).expect("an end")
          check last.outcome.kind == LcnCliOutcomeKind.lcn_Cli_done
          int(last.outcome.arm_lcn_Cli_done.exit)

        check sync(node("n1", 1), node("n2", 2)) == 0
        check sync(node("n1", 1), node("n1", 2)) == 1
        check sync() == 0

    test "L-9: lcn_call's host killed: the next command recovers it and succeeds":
      l = share()
      # Not started, so the next command's host is the one new process.
      if l.state(CliInstance) != LogosNSRuntimeControlStateKind.Unloaded:
        l.stop("lcn_call", CliInstance)
        check l.reaches(CliInstance, LogosNSRuntimeControlStateKind.Unloaded)
      let before = hostPids()
      check l.run(meterRead(7)).exit == 0
      let mine = hostPids().filterIt(it notin before)
      check mine.len == 1
      if mine.len == 1:
        check signalPid(mine[0], SIGKILL) == 0
        check l.reaches(CliInstance, LogosNSRuntimeControlStateKind.Error)
        let r = l.run(meterRead(7))
        checkpoint r.said
        check r.exit == 0
        check l.state(CliInstance) == LogosNSRuntimeControlStateKind.Ready
        check mine[0] notin hostPids()

    test "L-12: events follows a module start; an event outside the events rule is NOT_AUTHORISED (4); an unknown one is refused (1) [IMPL-DECISION G346] [IMPL-DECISION G349]":
      l = share(last = true)
      # The default set, the events rule's three. Until the subscriptions are
      # active a start is not seen, so shapes is stopped and started until an
      # event about shapes came. In the shared session an earlier case's
      # changes (L-9's recovered host) can come first, any number of them, so
      # the stream has no count: the case cancels it once shapes' event is in,
      # within `Patience`.
      let states = [
        "logos.runtime_control.module_state_changed_event",
        "logos.runtime_control.execution_state_changed_event",
      ]
      template aboutShapes(e: JsonNode): bool =
        e{"event"}.getStr in states and e{"data", "instance"}.getStr == ShapesInstance

      l.stream(eventsOf())
      let came = within(
        streamLines().anyIt(aboutShapes(it)), l.restart("shapes_module", ShapesInstance)
      )
      if not came:
        checkpoint(
          "no module or execution state event about " & ShapesInstance & " within " &
            $Patience & " s; the events that came: " &
            streamLines().mapIt($it).join("; ")
        )
      check came
      interrupt()
      check endStream() == 130
      let seen = streamLines()
      checkpoint saidStream()
      check streamErrors() == ""
      for e in seen:
        check e{"event"}.getStr in
          @states & @["logos.runtime_control.inventory_changed_event"]
      check seen.anyIt(aboutShapes(it))
      check l.reaches(ShapesInstance, LogosNSRuntimeControlStateKind.Ready)
      # [G345 S7] route_state_changed is outside the events rule.
      let denied = l.run(eventsOf(["route_state_changed"], count = 1))
      checkpoint denied.said
      check denied.exit == 4
      check denied.env{"code"}.getStr == "NOT_AUTHORISED"
      let unknown = l.run(eventsOf(["module_flashed"]))
      checkpoint unknown.said
      check unknown.exit == 1
      check "module_state_changed" in unknown.env{"message"}.getStr

    test "L-8: with workers = 1 a second command is refused busy until its timeout; a listener of another uid is refused; without discover, describe is a Runtime Control failure (4)":
      l = boot(
        newSession(
          Shape(
            workers: 1, bulkDiscover: false, providers: @[MeterInstance, BulkInstance]
          )
        )
      )
      l.hold(22)
      # The timeout bounds lcn_call's first answer; any `busy` within it is the
      # failure, even one a retry's wait ends (the launcher's order of events).
      let busy = l.run(meterRead(7), timeoutMs = 1_500 * Slow * Load)
      checkpoint busy.said
      check busy.exit == 2
      check "busy" in busy.failure
      writeFile(l.meterDir / "open", "")
      joinHeld()
      check heldExit.load == 0
      check l.heldLines == 1
      check l.run(meterRead(7)).exit == 0
      # [K20] The launcher checks the listener's uid before it sends anything.
      let other = l.run(meterRead(7), credOf = otherUid)
      checkpoint other.said
      check other.exit == 2
      check other.output == "" and other.errors == ""
      let nd = l.run(describeOf("bulk_module"))
      checkpoint nd.said
      check nd.exit == 4
      check nd.env{"code"}.getStr == "NOT_AUTHORISED"

    test "L-10: calls past a short decision validity, concurrent calls on one route, an idle close, and a call after the provider restarted":
      # [IMPL] A decision takes up to about 1.5 s on a loaded host (refc, or a
      # load of 100), and its validity runs from it. A refc build takes `Load`
      # times as long for a decision and a renewal. On a slower host the
      # validity is four times `stackCostMs`, which measures this case's first
      # command and its six at once: after them three quarters of the decision
      # are left, `idle` is twice their cost, and the renewal window (a tenth)
      # is two fifths of it. MemorySanitizer on a CI runner took 28 s for the
      # first command and 19 s for the six, past a validity of 24 s and an
      # idle of 12 s, so the six were given a new route.
      let validity = max(8_000 * Slow * Load, int(4 * stackCostMs(l)))
      # Unused for half the validity, the route closes; `callsUntil` keeps it
      # in use until the case lets it close.
      let idle = validity div 2
      l = boot(
        newSession(
          Shape(validityMs: validity, routeIdleMs: idle, providers: @[MeterInstance])
        )
      )
      # The first command starts lcn_call and establishes the route.
      check l.run(meterRead(7)).exit == 0
      let made = nowWallMs()
      let first = l.cliRoutes
      check first.len == 1 and first[0].expires_at.isSome
      if first.len == 1 and first[0].expires_at.isSome:
        # Six workers call on the one route at once.
        let together = getMonoTime()
        var threads: array[6, Thread[(ptr Live, int)]]
        for i in 0 ..< threads.len:
          concurrent[i].store(-1)
          createThread(threads[i], reader, (addr l, i))
        joinThreads(threads)
        # `callsUntil` leaves room for the longest command that reuses the
        # route: none of these six took longer than all six together. Not the
        # first command's time: lcn_call's start and the establishment took
        # about 29 s under TSan in CI, more than two thirds of `idle`, so
        # `callsUntil`'s last gap could outlast `idle`, and the route closed
        # idle before the renewal (CI run 44991040073).
        var cost = msSince(together)
        for i in 0 ..< threads.len:
          check concurrent[i].load == 0
        check l.cliRoutes.mapIt(it.route) == @[first[0].route]
        # [G348] A command that leases the route with less than 5 s of its
        # decision left (or a tenth of the validity, if that is more) renews it
        # onto a new handle, before the decision ends. lcn_call counts the
        # validity from when the route reached it, before `made`, so its
        # window is at least `window`. This command starts just inside it,
        # which leaves the renewal all the time the rule gives: 4.75 s, or
        # about 7 s under TSan, where a renewal took 3 s.
        let ends = int64(first[0].expires_at.get)
        let window = max(RenewMarginMs, (ends - made) div 10)
        l.callsUntil(ends - window + 250, idle, cost)
        let renewing = l.run(meterRead(7))
        checkpoint renewing.said
        check renewing.exit == 0
        let renewed = l.cliRoutes
        check renewed.len == 1
        if renewed.len == 1:
          check renewed[0].route == first[0].route
          check renewed[0].decision_id != first[0].decision_id
        # Past the first decision's end the calls go on, on the same route.
        l.callsUntil(ends + 500, idle, cost)
        let past = l.run(meterRead(7))
        checkpoint past.said
        check past.exit == 0
        check l.cliRoutes.mapIt(it.route) == @[first[0].route]
        # [G348 R5] A command whose deadline outlasts what is left of the
        # decision renews the route first, since a renewal does not extend a
        # session. The idle close below then has the whole validity to come
        # before the decision ends. A deadline past a whole validity outlasts
        # what is left of any decision made before the command, on any host:
        # `Timeout` did not once the validity followed `stackCostMs` (CI run
        # 45810006495, MemorySanitizer: a validity of 249 s, about 220 s left
        # and a deadline of 90 s, so no renewal was due). The launcher sends
        # what is left of its timeout when that is less, so the timeout is the
        # same.
        let longMs = max(Timeout, validity + 1_000)
        let long = l.run(meterRead(7), timeoutMs = longMs, deadlineMs = longMs)
        checkpoint long.said
        check long.exit == 0
        let fresh = l.cliRoutes
        check fresh.len == 1 and fresh[0].expires_at.isSome
        if fresh.len == 1 and renewed.len == 1:
          check fresh[0].route == first[0].route
          check fresh[0].decision_id != renewed[0].decision_id
        # [G348, G350] Unused for `route_idle_ms`, lcn_call closes it, before
        # its decision ends.
        let closing =
          getMonoTime() + initDuration(milliseconds = idle + Patience * 1000)
        while l.cliRoutes.len > 0 and getMonoTime() < closing:
          sleep(50)
        check l.cliRoutes.len == 0
        if fresh.len == 1 and fresh[0].expires_at.isSome:
          check nowWallMs() < int64(fresh[0].expires_at.get)
        check l.state(CliInstance) == LogosNSRuntimeControlStateKind.Ready
        check l.run(meterRead(7)).exit == 0
        let again = l.cliRoutes
        check again.len == 1
        if again.len == 1 and first.len == 1:
          check again[0].route != first[0].route
        # [G348; plan §3.5 step 8] After the provider restarted, the ended handle
        # is not used (rule 1) or a NOT_READY completion is retried once (rule 2).
        l.stop("meter_module", MeterInstance)
        check l.reaches(MeterInstance, LogosNSRuntimeControlStateKind.Unloaded)
        l.start("meter_module", MeterInstance)
        check l.reaches(MeterInstance, LogosNSRuntimeControlStateKind.Ready)
        let after = l.run(meterRead(7))
        checkpoint after.said
        check after.exit == 0

    test "L-11: subscribe: --count and --for, the event's three name forms, text output, the launcher's EOF (130), a stalled reader (6), the provider stopping (6), lcn_call stopping (6) [IMPL-DECISION G349]":
      l = boot(
        newSession(
          Shape(
            bulkStream: true, providers: @[MeterInstance, ShapesInstance, BulkInstance]
          )
        )
      )
      # [G349] `--count 3`: three lines, then 0. Until the subscription is
      # active a publication reaches no one, so the meter publishes until
      # the stream has its three.
      l.stream(subscribeOf("meter_module", "changed", count = 3))
      check within(streamEnded(), l.publish())
      check endStream() == 0
      let three = streamLines()
      checkpoint saidStream()
      check three.len == 3
      for x in three:
        check x{"event"}.getStr == "meter.changed_event"
        check x{"data"} == %*{"value": 150}
      # `--for`: no event in 300 ms; 0, and nothing written.
      l.stream(subscribeOf("meter_module", "meter.changed_event", forMs = 300))
      check endStream() == 0
      check streamOutput() == ""
      check streamErrors() == ""
      # An event the provider does not declare is refused before any route (1).
      let unknown = l.run(subscribeOf("meter_module", "flashed"))
      checkpoint unknown.said
      check unknown.exit == 1
      check "changed" in unknown.env{"message"}.getStr
      # Text; the launcher's EOF ends the stream (130), and lcn_call serves
      # the next command.
      l.stream(subscribeOf("meter_module", "changed_event"), text = true)
      check within(
        "meter.changed_event {\"value\": 150}" in streamOutput(), l.publish()
      )
      interrupt()
      check endStream() == 130
      check streamErrors() == ""
      check l.run(meterRead(7)).exit == 0
      # [plan §3.7] A stalled reader: stdout is a pipe nothing reads, so the
      # queue fills (16 MiB) with 2 MiB events and the stream ends (6); the
      # failure's envelope goes to stderr, since stdout waits for the same
      # reader.
      l.stream(subscribeOf("bulk_module", "carried"), stalled = true)
      check within(streamEnded(), l.sendBulk(2 * 1024 * 1024))
      check endStream() == 6
      checkpoint saidStream()
      try:
        let e = parseJson(streamErrors().strip)
        check e{"status"}.getStr == "error"
        check e{"message"}.getStr == "the terminal did not keep up; the stream ended"
      except CatchableError as e:
        checkpoint("stderr is not one envelope: " & e.msg)
        fail()
      check l.run(meterRead(7)).exit == 0
      # The provider stops: the route ends, and the stream with it (6), after
      # the lines it had.
      l.stream(subscribeOf("meter_module", "changed"))
      check within(streamLines().eventsIn.len >= 1, l.publish())
      l.stop("meter_module", MeterInstance)
      check within(streamEnded(), sleep(10))
      check endStream() == 6
      let stopped = streamLines()
      checkpoint saidStream()
      check stopped.eventsIn.len >= 1
      if stopped.len > 0:
        check stopped[^1]{"status"}.getStr == "error"
        check "the route ended" in stopped[^1]{"message"}.getStr
      # The route ends as the stop begins; a start is refused until it is done.
      check l.reaches(MeterInstance, LogosNSRuntimeControlStateKind.Unloaded)
      l.start("meter_module", MeterInstance)
      check l.reaches(MeterInstance, LogosNSRuntimeControlStateKind.Ready)
      # lcn_call stopping ends its streams (6), never as a cancel (130). The
      # Runtime may end lcn_call's routes as the stop begins, before
      # `_MODULE_destroy`: a subscription's stream then ends with its route.
      l.stream(subscribeOf("meter_module", "changed"), text = true)
      check within(
        "meter.changed_event {\"value\": 150}" in streamOutput(), l.publish()
      )
      l.stop("lcn_call", CliInstance)
      check endStream() == 6
      checkpoint saidStream()
      check "lcn_call is stopping; the stream ended" in streamErrors() or
        "the route ended" in streamErrors()
      check l.reaches(CliInstance, LogosNSRuntimeControlStateKind.Unloaded)
      # `events` has no route: lcn_call's own stop ends it.
      l.stream(eventsOf(), text = true)
      check within(streamOutput().len > 0, l.restart("shapes_module", ShapesInstance))
      l.stop("lcn_call", CliInstance)
      check endStream() == 6
      checkpoint saidStream()
      check "lcn_call is stopping; the stream ended" in streamErrors()
      check l.reaches(CliInstance, LogosNSRuntimeControlStateKind.Unloaded)

    test "L-11: lcn_call stopping ends what waits for a launcher: a command whose reader is stalled (130), a stalled stream (6), and on Windows a request still being sent is refused closing":
      l = boot(newSession(Shape(providers: @[MeterInstance, ShapesInstance])))
      check l.run(meterRead(7)).exit == 0
      # [IMPL; DECISIONS G951] The stop must find the describe waiting on its
      # reader, past its Runtime Control phase. That phase's time is measured
      # with a plain describe, and the stop waits three times it, never less
      # than the fixed wait (daemon CI 47473516117, ARM ASan: the stop came
      # 1.5 s after the describe began, still in that phase). The describe is
      # text, so a failure goes to its stderr, a file, where `stopTaken` reads
      # it; its output waits on the stalled pipe as JSON's would.
      let began = getMonoTime()
      check l.run(describeOf("meter_module"), text = true).exit == 0
      let describeMs = msSince(began)
      let settleMs = max(int64(500 * Slow * Load), 3 * describeMs)
      echo "  a plain describe took ",
        describeMs, " ms; the stop comes ", settleMs, " ms into the stalled one"
      discard
        l.stream(describeOf("meter_module"), text = true, stalled = true, filled = true)
      sleep(int(settleMs))
      check not streamEnded()
      var taken = l.stopTaken("the describe", rcPhase = true)
      if taken:
        check endStream() == 130
        check l.reaches(CliInstance, LogosNSRuntimeControlStateKind.Unloaded)
        # Several events, so the stream's writes wait and not only its queue.
        discard l.stream(eventsOf(), text = true, stalled = true, filled = true)
        for _ in 0 ..< 3:
          l.restart("shapes_module", ShapesInstance)
        check not streamEnded()
        taken = l.stopTaken("the events stream")
      if taken:
        check endStream() == 6
        checkpoint saidStream()
        check "lcn_call is stopping; the stream ended" in streamErrors()
        check l.reaches(CliInstance, LogosNSRuntimeControlStateKind.Unloaded)
      else:
        when Slow > 1:
          # `skip` would relabel a failed check before it SKIPPED.
          if testStatusIMPL != TestStatus.FAILED:
            skip()
        else:
          fail()
      when defined(windows):
        # On POSIX `SHUT_RD` cuts such a frame, which is a protocol refusal.
        check l.run(meterRead(7)).exit == 0
        let fd = connectCtl(l.s.cliSocketPath(""), Timeout).expect("lcn_call's socket")
        var begun = [0'u8, 0, 16, 0] # a frame of 4096 bytes, none of them sent
        check sockSend(fd, addr begun[0], csize_t(begun.len)) == clong(begun.len)
        sleep(500)
        l.stop("lcn_call", CliInstance)
        let reply = readReply(fd, Timeout)
        closeFd(fd)
        check reply.isOk
        if reply.isOk:
          check reply.get.outcome.kind == LcnCliOutcomeKind.lcn_Cli_refused
          check reply.get.outcome.arm_lcn_Cli_refused.reason.kind ==
            LcnCliRefusedReasonChoiceKind.Closing

    test "[TRN-0392] [RUN-1095] L-11: a revoked grant ends a stream through the subscription-end observer (6) [IMPL-DECISION G349]":
      l = boot(newSession(Shape(meterGrant: true, providers: @[MeterInstance])))
      # Without `subscribe-event` the subscription is refused (4): nothing
      # was subscribed, nothing is written but the failure.
      let refused = l.run(subscribeOf("meter_module", "changed", count = 1))
      checkpoint refused.said
      check refused.exit == 4
      check refused.env{"code"}.getStr == "NOT_AUTHORISED"
      # lcn_call issues itself the grant through the authority's issue_grant
      # (an issue rule, SPEC CA l.696-792), with `logosctl call`.
      let me = l.addressOf(CliInstance)
      let issued = l.run(
        callOf(
          AuthorityModule,
          "issue_grant",
          request = $(
            %*{
              "consumer": me,
              "target": me,
              "scopes": [
                {
                  "kind": "provider-access",
                  "contract": commitmentOf(meterRoot),
                  "actions": ["subscribe-event"],
                }
              ],
            }
          ),
        )
      )
      checkpoint issued.said
      check issued.exit == 0
      let grantId = issued.env{"result", "grant", "grant_id"}.getStr
      check grantId.len > 0
      l.stream(subscribeOf("meter_module", "changed"))
      check within(streamLines().eventsIn.len >= 1, l.publish())
      # [SPEC CA l.931-944] The revocation drops the decisions it allowed: the
      # next delivery is denied, the provider's side ends the subscription,
      # and lcn_call's observer ends the stream with NOT_AUTHORISED. The
      # route was established under the meter's rule and stays.
      let revoked = l.run(
        callOf(
          AuthorityModule,
          "revoke_grant",
          request = $(%*{"consumer": me, "grant_id": grantId}),
        )
      )
      checkpoint revoked.said
      check revoked.exit == 0
      check revoked.env{"result", "grant", "status"}.getStr == "revoked"
      check within(streamEnded(), l.publish())
      check endStream() == 6
      let lines = streamLines()
      checkpoint saidStream()
      check lines.eventsIn.len >= 1
      if lines.len > 0:
        check lines[^1]{"code"}.getStr == "NOT_AUTHORISED"
        check lines[^1]{"message"}.getStr ==
          "the subscription ended: authority to receive the event ended"
      check l.run(meterRead(7)).exit == 0

    test "L-11: a stream lasts one route session: under a short decision_validity_ms it ends with its route's session (6) [IMPL-DECISION G349]":
      # [P5; R l.3337-3338] A renewal does not extend a session; nothing
      # renews the stream's route, so it ends at the decision's valid_until.
      # [IMPL] The stream starts `lcn_call` and its route, and an event must
      # reach it before the decision ends: on a slower host the validity is
      # four times `stackCostMs` (MemorySanitizer on a CI runner ended a 24 s
      # session before the first event).
      let validity = max(8_000 * Slow, int(4 * stackCostMs(l)))
      l = boot(newSession(Shape(validityMs: validity, providers: @[MeterInstance])))
      l.stream(subscribeOf("meter_module", "changed"), text = true)
      check within("meter.changed_event" in streamOutput(), l.publish())
      # The decision was made before the event came: the stream ends within
      # `validity` of now, and the bound past it.
      let ending =
        getMonoTime() + initDuration(milliseconds = validity + Patience * 1000)
      while not streamEnded() and getMonoTime() < ending:
        sleep(10)
      check streamEnded()
      check endStream() == 6
      checkpoint saidStream()
      check "the route's session ended; run the command again" in streamErrors()
      check l.run(meterRead(7)).exit == 0

    test "L-13: a route ended while its call is in flight: exit 2, the outcome unknown, no retry; the provider saw one call":
      l = boot(
        newSession(Shape(stopDeadlineMs: StopDeadlineMs, providers: @[MeterInstance]))
      )
      check l.run(meterRead(7)).exit == 0
      # Channel 23 waits for `open` alone: the stop ends at its deadline, and
      # the provider's host with it, while the call is admitted and running.
      l.hold(23)
      l.stop("meter_module", MeterInstance)
      joinHeld()
      check heldExit.load == 2
      check heldUnknown.load
      check l.heldLines == 1
      check l.reaches(MeterInstance, LogosNSRuntimeControlStateKind.Unloaded)

    proc on(cmd: LcnCliCommand, root: openArray[byte]): LcnCliCommand =
      ## `cmd` with `--contract`.
      result = cmd
      let contract = Opt.some(@root)
      case cmd.kind
      of LcnCliCommandKind.lcn_Cli_call_command:
        result.arm_lcn_Cli_call_command.provider.contract = contract
      of LcnCliCommandKind.lcn_Cli_describe_command:
        result.arm_lcn_Cli_describe_command.provider.contract = contract
      of LcnCliCommandKind.lcn_Cli_subscribe_command:
        result.arm_lcn_Cli_subscribe_command.provider.contract = contract
      else:
        doAssert false

    func ready(state: string): LcnCliCommand =
      callOf(
        "fetch_fake_module",
        "set_readiness",
        request = "{\"readiness\": \"" & state & "\", \"held\": []}",
      )

    func stat(size: int): LcnCliCommand =
      callOf(
        "fetch_fake_module",
        "stat_object",
        request =
          "{\"object\": \"" & toHex("fetch-fake/" & $size & "/seed").toLowerAscii & "\"}",
      )

    test "L-14: a method or an event selects the contract that defines it; --contract keeps to the one it names [IMPL-DECISION G1425]":
      let noted = logText().count("interface-rules: ")
      l = boot(newSession(Shape(fetch: fBoth, providers: @[FetchInstance])))
      check logText().count("interface-rules: ") == noted
      let iface = @LcnStorageFetchRoot
      proc contracts(l: Live): seq[string] =
        ## Those of `lcn_call`'s routes, sorted.
        l.cliRoutes.mapIt(hexOf(it.expected_contract.get.schema_root)).sorted

      # Without `--contract` the list has both contracts' names, each with its own.
      let d = l.run(describeOf("fetch_fake_module"))
      checkpoint d.said
      check d.exit == 0
      check d.env{"result", "selected"}.getStr == hexOf(fetchRoot)
      proc names(d: Ran, field, name, root: string): bool =
        d.env{"result", field}.getElems.anyIt(
          it{name}.getStr in ["set_readiness", "stat_object", FetchEvent] and
            it{"contract"}.getStr == root
        )

      check d.names("methods", "method", hexOf(fetchRoot))
      check d.names("methods", "method", hexOf(iface))
      check d.names("events", "event", hexOf(iface))
      let text = l.run(describeOf("fetch_fake_module"), text = true)
      checkpoint text.said
      for line in text.output.splitLines:
        if "stat_object" in line or "  event " in line:
          check line.endsWith("  [interface lcn.storage_fetch]")
        elif "set_readiness" in line:
          check "[interface" notin line
      # With it, that contract's alone.
      let own = l.run(describeOf("fetch_fake_module").on(fetchRoot))
      checkpoint own.said
      check own.names("methods", "method", hexOf(fetchRoot))
      check not own.names("methods", "method", hexOf(iface))
      check own.env{"result", "events"}.getElems.len == 0

      check l.cliRoutes.len == 0
      check l.run(ready("ready")).exit == 0
      check l.contracts == @[hexOf(fetchRoot)]
      let s = l.run(stat(7))
      checkpoint s.said
      check s.exit == 0
      check s.env{"result", "size"}.getInt == 7
      check l.contracts == @[hexOf(fetchRoot), hexOf(iface)].sorted
      check l.run(stat(8).on(iface)).exit == 0
      check l.cliRoutes.len == 2 # the same route

      # A name of the other contract is refused before any call, and says where it is.
      for (cmd, there) in [
        (
          stat(7).on(fetchRoot),
          "the interface lcn.storage_fetch (" & hexOf(iface) & ")",
        ),
        (
          subscribeOf("fetch_fake_module", FetchEvent).on(fetchRoot),
          "the interface lcn.storage_fetch (" & hexOf(iface) & ")",
        ),
        (
          ready("ready").on(iface),
          "the primary contract fetch_fake (" & hexOf(fetchRoot) & ")",
        ),
      ]:
        let r = l.run(cmd)
        checkpoint r.said
        check r.exit == 1
        check " belongs to " & there in r.env{"message"}.getStr
      let no = l.run(callOf("fetch_fake_module", "nosuch"))
      checkpoint no.said
      check no.exit == 1
      check "set_readiness" in no.env{"message"}.getStr
      check "stat_object" in no.env{"message"}.getStr
      check l.cliRoutes.len == 2

      # The event too, by its short name.
      l.stream(subscribeOf("fetch_fake_module", "fetch_readiness_changed", count = 1))
      var state = "offline"
      proc turn(l: Live) =
        ## The provider publishes at each change of its readiness.
        state = (if state == "ready": "offline" else: "ready")
        discard l.run(ready(state))

      check within(streamEnded(), l.turn())
      check endStream() == 0
      checkpoint saidStream()
      check streamLines().len == 1
      check streamLines()[0]{"event"}.getStr == FetchEvent

    test "L-14: a rule on the module's own contract alone: its methods answer, an interface's is NOT_AUTHORISED and says which contract it needs (4) [IMPL-DECISION G1425]":
      l = boot(newSession(Shape(fetch: fOwn, providers: @[FetchInstance])))
      # The start says it, with what it leaves out.
      let noted = logText().splitLines.filterIt("interface-rules: " in it)
      check noted.len == 1
      check noted.allIt(
        " allows call, subscribe-event on a contract of fetch_fake_module, which does " &
          "not cover the interface " & hexOf(LcnStorageFetchRoot) in it
      )
      check l.run(ready("ready")).exit == 0
      for cmd in [stat(7), subscribeOf("fetch_fake_module", FetchEvent, count = 1)]:
        let r = l.run(cmd)
        checkpoint r.said
        check r.exit == 4
        check r.env{"code"}.getStr == "NOT_AUTHORISED"
        check "the route was to the interface lcn.storage_fetch, " &
          hexOf(LcnStorageFetchRoot) in r.env{"message"}.getStr
      # Named by `--contract`, nothing chose for the user.
      let named = l.run(stat(7).on(LcnStorageFetchRoot))
      checkpoint named.said
      check named.exit == 4
      check "the route was to" notin named.env{"message"}.getStr
      check l.cliRoutes.allIt(it.expected_contract.get.schema_root == fetchRoot)
else:
  import unittest2

  suite "cli.lcn_call: the CLI module in logosd (POSIX only)":
    test "[IMPL] logosd is a stub on this platform (DECISIONS G107); there is no lcn_call to run":
      skip()
