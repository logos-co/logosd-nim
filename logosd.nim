## logosd: the host of one Runtime, outside the participant model (Tier 4b
## step 4b-6; DECISIONS G88, G146, G302; BOOTSTRAP l.102-106).
## docs/DAEMON.md.
##
##   logosd [--session-dir DIR] [--log-level error|warn|info] [--version]
##
## This file is the process part of the start sequence: the session (1), its
## lock (2), the signal mask and thread (3), the wait (12) and the exit.
## Steps 4 to 10 are `logos_daemon/assemble.nim`'s.
##
## | Exit | Meaning |
## |---|---|
## | 0 | clean shutdown |
## | 1 | usage, session, configuration, trust or evidence-key binding refused |
## | 2 | `create`, register or `start` failed |
## | 3 | the shutdown or `destroy` reported an error |
## | 4 | the Module Loader failed after start: termination required (E1) |

{.push raises: [].}

# [IMPL-DECISION G409] The link drops what nothing reaches. logosd signs with
# the Runtime's TLS key through `transport/tls/mldsa65.nim`, which calls BoringSSL's
# libcrypto only, but the binding compiles libssl's sources into every program
# that imports it. Dead stripping leaves logosd with no libssl code (checked on
# the binary: test_logosd and the flake check `logosd-no-ssl`), while its link
# line still names libssl's objects. Nothing resolves symbols from logosd: it is
# linked without -rdynamic or -export_dynamic.
when defined(macosx):
  {.passl: "-Wl,-dead_strip".}
elif defined(linux):
  {.passl: "-Wl,--gc-sections".}
elif defined(windows):
  # MinGW-w64 GNU ld's default PE linker script marks .pdata/.xdata KEEP, which
  # would pin every .text$* function in libssl's C++ objects unless unwind tables
  # are omitted alongside -ffunction-sections -fdata-sections (G409).
  {.
    passc:
      "-ffunction-sections -fdata-sections -fno-exceptions -fno-asynchronous-unwind-tables -fno-unwind-tables"
  .}
  {.passl: "-Wl,--gc-sections".}

import std/[os, parseopt]
import results
import logos_core/coredumps
import logos_core/utf8codepage
import ./logos_daemon/version

proc say(text: string) =
  try:
    stderr.writeLine(text)
  except IOError:
    discard

when defined(posix) or defined(windows):
  import std/locks
  when defined(posix):
    import std/posix
  elif defined(windows):
    import std/[atomics, winlean]
    import logos_sdk_common/base/entrymarks
    from logos_core/transport/io/sock import winCreateEvent, winSetEvent, winDeleteFile
    from logos_core/transport/io/winhandoff import disableBackupPrivileges
    import ./logos_daemon/winutil
  import logos_sdk_common/abi/host as abihost
  import logos_core/durable
  import logos_core/runtime/host
  from logos_core/orchestration import prepareForShutdown, cancelPreparation
  import ./logos_daemon/[assemble, evstore, logging, preparing, session]
  from ./logos_daemon/ctlmodule import
    currentGroupRecoveryCoordinator, endStartChecks, ChecksEndMs
  from ./logos_daemon/grouprecovery import holdGroupRecovery

  const Usage =
    "usage: logosd [--session-dir DIR] [--log-level error|warn|info] [--version]"

  type SigState = object
    ## What the signal thread acts on, under `lock`: each of its Host API
    ## calls holds it, and `destroying` ends them before the first destroy
    ## (RUNTIME l.3849).
    lock: Lock
    rt: ptr LogosRuntimeHandle
    supervisor: Supervisor
    terms: int
    destroying: bool
    stopping: bool
    preparing: bool ## the first signal's helper thread was started
    requested: bool ## the first signal's shutdown was requested

  var sig: SigState
  initLock(sig.lock)
  var prepThread: Thread[void]

  proc requestOnce() =
    ## Under `sig.lock`: the first signal's shutdown request, once, while the
    ## Runtime is still logosd's to end.
    if not sig.requested and sig.rt != nil:
      sig.requested = true
      discard runtimeRequestShutdown(sig.rt)

  proc prepMain() {.thread.} =
    ## [IMPL-DECISION G568, G563] The first SIGTERM or SIGINT's preparation
    ## phase, off the signal thread so that a second signal is still read; then
    ## the shutdown request, whatever the outcomes. P7 bounds the wait by
    ## `prepare_grace_ms` and 1 s of handoff, and answers `available: false`
    ## at once when the orchestrator is not there (RUN-1079).
    # Wait for `startPreparing` to release `sig.lock` after logging
    # "preparing first", so the phase's own lines always follow it. A second
    # signal may have come first: nothing is prepared then.
    var overtaken = false
    withLock sig.lock:
      overtaken = sig.requested
    let p = preparing()
    if p.isSome and not overtaken:
      let r = prepareForShutdown(p.get.runtimeId, p.get.entries, p.get.graceMs)
      logInfo("shutdown preparation: " & r.summary)
    withLock sig.lock:
      if not sig.destroying:
        requestOnce()

  proc startFailed() =
    ## `startDaemon`'s hook before its own shutdown request and destroy: the
    ## signal paths make no Host API call from here (a signal is still
    ## counted, for "stopped during start").
    withLock sig.lock:
      sig.rt = nil
      sig.supervisor = nil

  proc startPreparing(name: string): bool =
    ## Under `sig.lock`. False when nothing is to be prepared or the helper
    ## thread cannot start (Fable review §5.3): the shutdown is then requested
    ## at once. [G1462] Either way no group's host is started again from here.
    holdGroupRecovery(currentGroupRecoveryCoordinator())
    let p = preparing()
    if p.isNone:
      return false
    try:
      createThread(prepThread, prepMain)
    except ResourceExhaustedError as e:
      logError("cannot start the preparation thread: " & e.msg)
      return false
    sig.preparing = true
    let n = p.get.entries.len
    logInfo(
      name & ": preparing first: " & $n & (if n == 1: " entry" else: " entries") &
        ", at most " & $p.get.graceMs & " ms"
    )
    true

  when defined(posix):
    proc daemonSignals(): Sigset =
      discard sigemptyset(result)
      for s in [SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2]:
        discard sigaddset(result, s)

    proc sigMain(_: int) {.thread.} =
      var set = daemonSignals()
      while true:
        var s: cint = 0
        if sigwait(set, s) != 0:
          continue
        withLock sig.lock:
          if s == SIGUSR2:
            if sig.stopping:
              break
            continue
          if sig.destroying:
            logInfo("signal " & $s & " ignored: the daemon is ending")
            continue
          if s == SIGTERM or s == SIGINT:
            inc sig.terms
            let name = if s == SIGTERM: "SIGTERM" else: "SIGINT"
            if sig.terms == 1:
              logInfo(name & ": shutting down")
              # [G563] The deployment's own stop prepares first; a signal
              # before the Runtime existed is answered at step 10 instead.
              if sig.rt != nil and not startPreparing(name):
                requestOnce()
            elif sig.preparing and not sig.requested:
              # [G563] The operator's way out of a slow phase: the shutdown
              # first, then the phase's calls cancelled, waiting on nothing.
              logInfo(name & ": shutting down now; the preparation is cancelled")
              requestOnce()
              let p = prepInput()
              if p.isSome:
                cancelPreparation(p.get.runtimeId)
            else:
              logInfo(name & ": shutdown in progress")
          elif s == SIGHUP:
            logInfo("SIGHUP: configuration changes apply at the next start")
          elif s == SIGUSR1:
            if sig.supervisor != nil and sig.rt != nil:
              discard onLoaderLoss(sig.supervisor, sig.rt)

  elif defined(windows):
    var
      winSigEvent: Atomic[uint]
      winCtrlPending: Atomic[int]
      winLoaderFlag: Atomic[bool]

    const WinPrepareOnCloseMs = 2_000'i32
      ## [IMPL] Of the 5 s Windows gives a process whose console closes: the
      ## preparation phase's part; what is left is for the shutdown and destroy.

    proc winCtrlSignal() =
      discard winCtrlPending.fetchAdd(1)
      discard winSetEvent(winSigEvent.load)

    proc onWinCtrl(
        ctrlType: uint32
    ): WINBOOL {.stdcall, lcnOwnRuntime: "logosd console control handler".} =
      ## Registered until the process ends: while it is destroying, an event is
      ## taken and changes nothing, as a signal then is on POSIX.
      case ctrlType
      of WIN_CTRL_C_EVENT, WIN_CTRL_BREAK_EVENT:
        winCtrlSignal()
      of WIN_CTRL_CLOSE_EVENT, WIN_CTRL_LOGOFF_EVENT, WIN_CTRL_SHUTDOWN_EVENT:
        # Windows ends the process when this handler returns, or at its own
        # limit. So it does not return: the stop runs meanwhile, with a second
        # signal for a preparation that is still going, and the main thread's
        # exit ends the process, with logosd's own exit code.
        winCtrlSignal()
        winlean.sleep(WinPrepareOnCloseMs)
        winCtrlSignal()
        while true:
          winlean.sleep(WIN_INFINITE)
      else:
        return 0
      1

    proc notifyWinLoaderLoss() {.nimcall, gcsafe, raises: [].} =
      winLoaderFlag.store(true)
      let ev = winSigEvent.load
      if ev != 0:
        discard winSetEvent(ev)

    when defined(lcnTestHooks):
      var winTestCtrlEv: Atomic[uint]

    proc sigMain(_: int) {.thread.} =
      let ev = winSigEvent.load
      when defined(lcnTestHooks):
        let testEv = winTestCtrlEv.load
      while true:
        var extraCtrl = 0
        when defined(lcnTestHooks):
          if testEv != 0:
            let idx = winWaitTwoHandles(ev, testEv, WIN_INFINITE)
            if idx == 1:
              inc extraCtrl
          else:
            discard winWaitHandle(ev, WIN_INFINITE)
        else:
          discard winWaitHandle(ev, WIN_INFINITE)
        let pending = winCtrlPending.exchange(0) + extraCtrl
        let lost = winLoaderFlag.exchange(false)
        withLock sig.lock:
          if sig.stopping:
            break
          if lost and not sig.destroying:
            if sig.supervisor != nil and sig.rt != nil:
              discard onLoaderLoss(sig.supervisor, sig.rt)
        for _ in 0 ..< pending:
          withLock sig.lock: # each alone, as `sigwait` gives them
            if sig.destroying:
              logInfo("console control signal ignored: the daemon is ending")
              continue
            inc sig.terms
            let name = "CTRL_EVENT"
            if sig.terms == 1:
              logInfo(name & ": shutting down")
              if sig.rt != nil and not startPreparing(name):
                requestOnce()
            elif sig.preparing and not sig.requested:
              logInfo(name & ": shutting down now; the preparation is cancelled")
              requestOnce()
              let p = prepInput()
              if p.isSome:
                cancelPreparation(p.get.runtimeId)
            else:
              logInfo(name & ": shutdown in progress")

  when defined(lcnTestHooks):
    import std/[atomics, monotimes, times]

    var timerStop: Atomic[bool]

    proc timerMain(arg: (ptr LogosRuntimeHandle, int, cstring)) {.thread.} =
      ## [G300] `test_hooks.loader_failure_after_ms` (`ms` >= 0) and
      ## `loader_failure_on_file` (`file` not nil), in a test build only:
      ## whichever comes first.
      let (rt, ms, file) = arg
      let until = getMonoTime() + initDuration(milliseconds = max(ms, 0))
      while true:
        if timerStop.load:
          return
        if ms >= 0 and getMonoTime() >= until:
          break
        when defined(posix):
          if file != nil and access(file, F_OK) == 0:
            break
        elif defined(windows):
          if file != nil and winEntryExists($file):
            break
        sleep(5)
      withLock sig.lock:
        if sig.destroying:
          return
        logWarn("test hook: the Module Loader reports its failure now")
        failLoaderForTests(rt).isOkOr:
          logError("test hook: " & error)

  proc settle(allow: bool) {.nimcall, gcsafe, raises: [].} =
    ## [G795] The second step; `main` took the first.
    settleCoreDumps(allow).isOkOr:
      logWarn(error)
    when defined(posix):
      if allow:
        logWarn(CoreDumpsAllowed)

  proc run(sessionFlag: string): int =
    # [IMPL] The first line before any work, so that a start that takes longer
    # than `daemon start --timeout` leaves no empty log.
    logInfo("logosd " & lcnVersion & " starting")
    when defined(windows):
      # [G332] No access list of the session may be passed over with them.
      disableBackupPrivileges().isOkOr:
        logError(error)
        return ExitRefused
    # 1. The session.
    let s = resolveSession(sessionFlag).valueOr:
      logError(error)
      return ExitRefused
    checkSession(s).isOkOr:
      logError(error)
      return ExitRefused
    # 2. Its lock.
    var lock = lockSession(s).valueOr:
      logError(error)
      return ExitRefused
    # 3. Signals / console control handler.
    when defined(posix):
      var set = daemonSignals()
      var old: Sigset
      discard pthread_sigmask(SIG_BLOCK, set, old)
      discard signal(SIGPIPE, SIG_IGN)
    elif defined(windows):
      let ev = winCreateEvent()
      if ev == 0:
        logError("cannot create signal event")
        lock.release()
        return ExitRefused
      winSigEvent.store(ev)
      when defined(lcnTestHooks):
        let tev =
          winCreateNamedEvent("Local\\lcn_logosd_ctrl_" & $getCurrentProcessId())
        winTestCtrlEv.store(tev)
      discard setConsoleCtrlHandler(onWinCtrl, true)
    var sigThread: Thread[int]
    try:
      createThread(sigThread, sigMain, 0)
    except ResourceExhaustedError as e:
      logError("cannot start the signal thread: " & e.msg)
      lock.release()
      return ExitRefused
    proc stopSignals() =
      ## After `destroying` is set: the signal thread, then a preparation
      ## thread still waiting, which returns at once (P7's cancel) and finds
      ## nothing more to request.
      withLock sig.lock:
        sig.stopping = true
      when defined(posix):
        discard kill(getpid(), SIGUSR2)
      elif defined(windows):
        let ev = winSigEvent.load
        if ev != 0:
          discard winSetEvent(ev)
      # On Windows the console handler and its event stay until the process
      # ends, as the signals stay blocked on POSIX.
      joinThread(sigThread)
      if sig.preparing:
        let p = prepInput()
        if p.isSome:
          cancelPreparation(p.get.runtimeId)
        joinThread(prepThread)

    # 4-9.
    var opts =
      AssembleOptions(exe: getAppFilename(), version: lcnVersion, coreDumps: settle)
    when defined(windows):
      opts.notify = notifyWinLoaderLoss
    var d = assembleDaemon(s, opts).valueOr:
      logError(error.message)
      stopSignals()
      lock.release()
      return error.exit
    var early = false
    withLock sig.lock:
      sig.rt = d.rt
      sig.supervisor = d.supervisor
      early = sig.terms > 0
    if early:
      holdGroupRecovery(d.groupRecovery)
      discard runtimeRequestShutdown(d.rt)
    # 10, 11.
    let started = startDaemon(d, startFailed)
    if started.isErr:
      withLock sig.lock:
        sig.destroying = true
        early = sig.terms > 0
      stopSignals()
      d.release()
      lock.release()
      if early:
        logInfo("stopped during start")
        return ExitClean
      logError(started.error.message)
      return started.error.exit
    when defined(lcnTestHooks):
      let injected = d.prepared.config.hooks.diagnostics
      if injected.isSome:
        # Between the start's read and the thread's first: the ring wraps
        # when `count` exceeds it.
        diagnoseForTests(d.rt, injected.get.text, int(injected.get.count)).isOkOr:
          logError("test hook: " & error)
    # [I95 amended 2026-11-16] The Runtime's diagnostics while it runs.
    var draining: DrainThread
    draining.startDraining(d.diagnostics, d.rt).isOkOr:
      logError(error)
    when defined(lcnTestHooks):
      var timer: Thread[(ptr LogosRuntimeHandle, int, cstring)]
      var timing = false
      var file: cstring = nil # on the shared heap: the timer's thread reads it
      let after = d.prepared.config.hooks.loaderFailureAfterMs
      let on = d.prepared.config.hooks.loaderFailureOnFile
      if on.isSome:
        file = cast[cstring](allocShared0(on.get.len + 1))
        copyMem(file, on.get.cstring, on.get.len)
      if after.isSome or on.isSome:
        let ms =
          if after.isSome:
            int(after.get)
          else:
            -1
        try:
          createThread(timer, timerMain, (d.rt, ms, file))
          timing = true
        except ResourceExhaustedError as e:
          logError("cannot start the test hook timer: " & e.msg)
    # 12.
    let waited = runtimeWaitForShutdown(d.rt)
    when defined(lcnTestHooks):
      timerStop.store(true)
      if timing:
        joinThread(timer)
      if file != nil:
        deallocShared(file)
    # What shutdown or the Loader's failure recorded, before any exit.
    draining.stopDraining(d.diagnostics)
    d.diagnostics.drainNow(d.rt)
    if d.supervisor.loaderLost.isSome:
      # [G302; RUNTIME l.3685-3688, l.3850] No destroy: hosts confirmed gone
      # by their restart locks, then the process ends.
      withLock sig.lock:
        sig.destroying = true
      # [IMPL; v0.6.1 review M1] No destroy joins the logosctl instance's
      # start checks: they end here, the wait bounded.
      if not endStartChecks():
        logWarn(
          "the logosctl instance's start checks did not end within " & $ChecksEndMs &
            " ms; they end with the process"
        )
      stop(d.store) # [G301] what was offered is written before the exit
      let held = confirmHostsGone(s.workDir)
      logError(
        "exiting with " & $ExitLoaderLost &
          ": the Module Loader failed and this process must end" & (
          if held.len > 0: " (" & $held.len & " Module Host locks still held)"
          else: ""
        )
      )
      # The session lock is not released: the orphaned in-process code still
      # runs until the process is gone, and the kernel drops the `flock` then
      # (RUNTIME l.3688, l.2568). Released earlier, an offline writer or a
      # second logosd could hold the session beside it.
      when defined(posix):
        exitnow(cint(ExitLoaderLost))
      elif defined(windows):
        terminateCurrentProcess(ExitLoaderLost)
    withLock sig.lock:
      sig.destroying = true # [R16] before the first destroy attempt
    stopSignals()
    var code = ExitClean
    if int64(waited.code) != 0:
      logError(
        "shutdown: " & (if waited.message != nil: $waited.message
        else: $waited.code)
      )
      code = ExitShutdownError
    destroyRuntime(d).isOkOr:
      logError(error)
      code = ExitShutdownError
    d.release()
    if entryExists(d.socketPath):
      when defined(windows):
        discard winDeleteFile(cstring(d.socketPath))
      else:
        discard tryRemoveFile(d.socketPath)
    lock.release()
    if code == ExitClean:
      logInfo("stopped")
    code

proc main(): int =
  # [G795] Off before anything else. The hard limit stays until the
  # configuration says whether core dumps are allowed (`settle`).
  holdCoreDumps().isOkOr:
    say("logosd: " & error)
  var sessionFlag = ""
  var level = "info"
  var p = initOptParser(
    commandLineParams(), shortNoVal = {'h'}, longNoVal = @["version", "help"]
  )
  while true:
    p.next()
    case p.kind
    of cmdEnd:
      break
    of cmdLongOption, cmdShortOption:
      case p.key
      of "session-dir":
        sessionFlag = p.val
      of "log-level":
        level = p.val
      of "version":
        echo "logosd " & lcnVersion
        return 0
      of "help", "h":
        when defined(posix) or defined(windows):
          echo Usage
        return 0
      else:
        say("logosd: unknown option --" & p.key)
        return 1
    of cmdArgument:
      say("logosd: unexpected argument " & p.key)
      return 1
  when defined(posix) or defined(windows):
    let l = parseLevel(level).valueOr:
      say("logosd: " & error)
      return ExitRefused
    setLogLevel(l)
    run(sessionFlag)
  else:
    discard sessionFlag
    discard level
    say(
      "logosd: not supported on this platform (the logosctl socket needs unix-stream)"
    )
    2

when isMainModule:
  quit(main())

{.pop.}
