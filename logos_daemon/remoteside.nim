## logosd's side of the remote processes (Tier 5 step 5-7a-2; DECISIONS G410,
## G411; 5-7a plan §3.1, §3.6). docs/REMOTE.md.
##
## - **Restart locks at start** (plan §3.1 item 3): before it reads the remote
##   trust input, logosd takes every restart lock under `<work_dir>/remote/`,
##   without waiting, retried for 2 s [IMPL]. A lock it cannot take means a
##   remote process of an earlier run is alive: logosd refuses to start and
##   names the lock and the pid that process wrote into it. So no TLS process
##   outlives the run that gave it its snapshot (owner decision B3).
## - **The remote hooks** (`host.runtimeSetRemoteHooks`): the certificate the
##   listener processes serve with, and the signer that answers their sign
##   requests on the remote supervisor's one sign thread:
##   - `logosd` (the default): logosd's signing service (`signsvc`), with
##     logosd's limit for each process;
##   - `key-holder`: logosd starts `logos_keyholder` (`spawnKeyHolder`) and
##     relays each request to it, after logosd's own checks and limit
##     (`signsvc.HolderRelay`), waiting at most 5 s for the answer [IMPL]; the
##     holder ending answers `unavailable` from then on;
##   - `process-copy` (tests only): the key itself, handed to each process.
## - **Its log**: each remote process's end and restart, as a log line.
##
## On Windows the locks are files opened for one process alone, and the holder's
## channel is a carrier pair in `work/` (DAEMON.md §6b, §10).

{.push raises: [].}

import std/[locks, strutils, tables]
import results
import logos_sdk_common/iface/outcome
import
  ./[
    config, credential, daemon_config_types, operatorrules, remoteexposure, remotetrust,
    session, signsvc,
  ]
import logos_core/runtime/host

when defined(posix):
  import std/[monotimes, os, posix, times]
  import logos_sdk_common/base/parentwatch
  import logos_core/transport/tls/mldsa65
  import ./logging

  # [DECISIONS I147] `runtime/hostspawn.c`'s spawn, through hostsup's declaration, the only one,
  # and its guarded group signal.
  from logos_core/runtime/hostsup import
    lcnHostSpawn, spawnErrorText, signalGroup, GroupSignal

  proc flock(fd: cint, op: cint): cint {.importc, header: "<sys/file.h>".}

  var ONoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
elif defined(windows):
  import std/[monotimes, os, times]
  import logos_sdk_common/base/parentwatch
  import logos_core/transport/io/sock except OsError
  import logos_core/transport/io/winhandoff
  import logos_core/transport/tls/mldsa65
  import ./[logging, winutil]

const
  LockRetryMs = 2_000 ## [IMPL; plan §3.1 item 3]
  HolderAnswerMs = 5_000 ## [IMPL] how long a relayed request waits for the holder

type
  RemoteSideObj = object
    ## What the hooks read. Only the remote supervisor's sign thread uses it
    ## while the Runtime runs; logosd frees it once the Runtime is destroyed.
    ## `limits`, `relay` and `reader` are the sign thread's: made and grown
    ## there, and emptied there by `signEndHook` before it exits, since under
    ## refc no thread frees memory another thread's heap made.
    signing: RemoteSigning
    service: pointer ## rsLogosd: the Daemon's SignService, borrowed
    limits: Table[uint64, ProcessSigning]
    relay: HolderRelay
    holderFd: cint ## rsKeyHolder: logosd's end of the holder's channel; -1: gone
    holderPid: cint
    when defined(windows):
      holderProc: WinSpawnedProcess
      holderJob: WinJob
    asked: uint64
    reader: FrameReader
    readerMade: bool ## `reader` made, on the sign thread
    exposure: ExposureSink ## [G412; Q4] the engine's write of durable disables

  RemoteSide* = ptr RemoteSideObj

  RemoteTrustReloaderObj = object
    lock: Lock
    rt: ptr LogosRuntimeHandle
    sessionDir: cstring

  RemoteTrustReloader* = ptr RemoteTrustReloaderObj

proc allocRemoteText(s: string): cstring =
  let p = cast[ptr UncheckedArray[char]](allocShared0(s.len + 1))
  if s.len > 0:
    copyMem(p, unsafeAddr s[0], s.len)
  cast[cstring](p)

proc newRemoteTrustReloader*(
    s: Session, rt: ptr LogosRuntimeHandle
): RemoteTrustReloader =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7; D33] Online remote trust reloader
  ## driving `host.runtimeUpdateRemoteTrust`.
  let rel = cast[RemoteTrustReloader](allocShared0(sizeof(RemoteTrustReloaderObj)))
  initLock(rel.lock)
  rel.rt = rt
  rel.sessionDir = allocRemoteText(s.dir)
  rel

proc freeRemoteTrustReloader*(rel: RemoteTrustReloader) =
  if rel == nil:
    return
  if rel.sessionDir != nil:
    deallocShared(rel.sessionDir)
  deinitLock(rel.lock)
  deallocShared(rel)

proc exposureSink*(side: RemoteSide): ExposureSink =
  ## [RDC-F2] Exposes the live run's `ExposureSink` so `--persist` remote
  ## listener/export mutations synchronize `digests` and `remote-exposure.cbor`.
  if side == nil: nil else: side.exposure

proc currentRemoteTrustCbor*(
    rel: RemoteTrustReloader
): Result[seq[byte], (ErrorCode, string)] =
  ## Returns the current canonical `remote/trust.cbor` bytes under `rel.lock`.
  if rel == nil or rel.rt == nil:
    return err((ecNotReady, "remote transport is not enabled in this session"))
  acquire(rel.lock)
  defer:
    release(rel.lock)
  let s = Session(dir: $rel.sessionDir)
  let t = checkedRemoteTrust(s).valueOr:
    return err((ecModule, error))
  let bytes = t.file.encode.valueOr:
    return err((ecModule, "remote trust does not encode: " & error))
  ok(bytes)

proc reloadRemoteTrust*(
    rel: RemoteTrustReloader, trustCbor: openArray[byte]
): Result[
    tuple[prevRevision, revision: uint64, anchors, records: uint32, changed: string],
    (ErrorCode, string),
] =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7; D33] Validates `trustCbor`
  ## (`logos-core-nim.remote-trust.v2`) against the live session's continuity
  ## mark, commits the new trust file and mark durably before use, and pushes
  ## the updated snapshot to running listeners/targets via
  ## `runtimeUpdateRemoteTrust`. [SPEC CA §3.4] The authority allows each
  ## change of a record first, as `logosctl`'s: one denial refuses the whole
  ## input, before anything is written.
  if rel == nil or rel.rt == nil:
    return err((ecNotReady, "remote transport is not enabled in this session"))
  acquire(rel.lock)
  defer:
    release(rel.lock)
  let s = Session(dir: $rel.sessionDir)
  let t = decodeRemoteTrust(trustCbor).valueOr:
    return err((ecInvalidParams, error))
  checkRemoteTrust(t.file).isOkOr:
    return err((ecInvalidParams, error))
  let mark = readRemoteMark(s).valueOr:
    return err((ecModule, error))
  let (advance, accepted) = decideRemote(t, mark).valueOr:
    return err((ecInvalidParams, error))
  let prevRev = if mark.isSome: mark.get.revision else: 0'u64
  let snap = snapshotOf(accepted).valueOr:
    return err((ecInvalidParams, error))
  let snapBytes = snapshotMessage(snap).encode.valueOr:
    return err((ecModule, "remote trust snapshot does not encode: " & error))
  var changes: seq[string]
  if advance:
    # `decideRemote` gave no state without a mark, nor with a damaged one.
    let held = markKeys(mark.get).valueOr:
      return err((ecModule, error))
    let asks = trustQuestions(t.file, held).valueOr:
      return err((ecInvalidParams, error))
    for q in asks:
      # One question at a time, so that a refusal names the change it is about.
      let action =
        case q.ask
        of taProvision: rtaProvision
        of taRefresh: rtaRefresh
        of taRevoke: rtaRevoke
      runtimeAuthorizeRemoteTrust(
        rel.rt,
        CtlInstance,
        [
          RemoteTrustChange(
            runtimeId: q.key.runtime, profile: q.key.profile, action: action
          )
        ],
      ).isOkOr:
        if error.code == ecNotAuthorised:
          return err((error.code, trustRefusal($q, $q.ask)))
        return err(
          (
            error.code,
            "nothing was changed: " & $q & " could not be decided: " & error.message,
          )
        )
      changes.add($q)
    changes.add(anchorChanges(t.file, mark.get))
    discard writeRemoteTrustFile(s, t.file).valueOr:
      return
        err((ecModule, "nothing was changed: cannot write remote/trust.cbor: " & error))
    writeRemoteMark(s, accepted, t.digest).isOkOr:
      return err(
        (
          ecModule,
          "cannot commit remote-trust-mark.cbor: " & error &
            ". The Runtime keeps the earlier trust; remote/trust.cbor holds revision " &
            $accepted.revision & ", which the next start of logosd takes",
        )
      )
  runtimeUpdateRemoteTrust(rel.rt, snapBytes).isOkOr:
    return err(
      (
        error.code,
        "remote/trust.cbor holds revision " & $accepted.revision &
          ", but a part of the Runtime did not take it: " & error.message &
          ". The other parts have it. `logosctl reload-remote-trust` with the same file, " &
          "or the next start of logosd, applies it everywhere",
      )
    )
  ok(
    (
      prevRevision: prevRev,
      revision: accepted.revision,
      anchors: uint32(accepted.anchors.len),
      records: uint32(accepted.keys.len),
      changed: changes.join("; "),
    )
  )

when defined(posix) or defined(windows):
  # Restart locks ----------------------------------------------------------------------------

  proc lockHolderPid(path: string): string =
    try:
      readFile(path).strip
    except IOError, OSError:
      ""

  proc checkRemoteLocks*(workDir: string): Result[void, string] =
    ## [plan §3.1 item 3] Every restart lock under `<work_dir>/remote/` free,
    ## or why not, naming the lock and its process.
    let dir = remoteLockDir(workDir)
    if not dirExists(dir):
      return ok()
    var paths: seq[string]
    try:
      for kind, path in walkDir(dir):
        if kind == pcFile and path.endsWith(".lock"):
          paths.add(path)
    except OSError:
      return err("cannot read " & dir)
    for path in paths:
      let until = getMonoTime() + initDuration(milliseconds = LockRetryMs)
      var taken = false
      when defined(posix):
        let fd = posix.open(cstring(path), O_RDWR or O_CLOEXEC or ONoFollow)
        if fd < 0:
          continue # gone in between
        while true:
          if flock(fd, 2 or 4) == 0: # LOCK_EX | LOCK_NB
            taken = true
            break
          if getMonoTime() >= until:
            break
          sleep(100)
        discard posix.close(fd) # which frees the lock
      elif defined(windows):
        while true:
          # `winLockProbe` returns 1 when free, 0 when held, an error below 0.
          let pr = winLockProbe(cstring(path))
          if pr < 0:
            return err(
              "the remote restart lock " & path & " cannot be checked: " & errText(pr)
            )
          if pr != 0:
            taken = true
            break
          if getMonoTime() >= until:
            break
          sleep(100)
      if not taken:
        let pid = lockHolderPid(path)
        return err(
          "the remote restart lock " & path & " is held" &
            (if pid.len > 0: " by process " & pid else: "") &
            ", a remote process of an earlier run: logosd starts once it has ended"
        )
    ok()

  # The key holder ----------------------------------------------------------------------------

  when defined(posix):
    proc spawnKeyHolder(
        program: string, s: Session
    ): Result[tuple[fd: cint, pid: cint], string] =
      ## [G410] `logos_keyholder --session=<dir> --parent=<pid>`, its fd 3 one
      ## end of a socket pair whose other end logosd keeps.
      var pair: array[2, cint]
      if socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0:
        return err("no socket pair: " & $strerror(errno))
      for fd in pair:
        discard fcntl(fd, F_SETFD, FD_CLOEXEC)
      let session = "--session=" & s.dir
      let parent = ParentFlag & $getpid()
      var argv = [cstring("logos_keyholder"), cstring(session), cstring(parent), nil]
      var envp = [cstring(nil)]
      var pid: cint = -1
      let r = lcnHostSpawn(
        cstring(program),
        cast[cstringArray](addr argv[0]),
        cast[cstringArray](addr envp[0]),
        pair[1],
        -1,
        -1,
        -1, # no system endpoint (G492)
        addr pid,
      )
      discard posix.close(pair[1])
      if r != 0:
        discard posix.close(pair[0])
        return err("cannot start " & program & ": " & spawnErrorText(r))
      ok((pair[0], pid))

  elif defined(windows):
    proc spawnKeyHolder(
        program: string, s: Session
    ): Result[tuple[fd: cint, pid: cint, child: WinSpawnedProcess, job: WinJob], string] =
      ## [G410; M12] `logos_keyholder.exe --session=<dir> --parent=<pid>
      ## --parent-handle=<h> --carrier=<fd>`, inside a kill-on-close Job Object.
      let pair = ?createCarrierPair(s.workDir)
      var job = createKillOnCloseJob().valueOr:
        discard fdClose(pair[0])
        discard fdClose(pair[1])
        return err(error)
      let parentH = duplicateRuntimeHandle(0, 0, inherit = true).valueOr:
        closeJob(job)
        discard fdClose(pair[0])
        discard fdClose(pair[1])
        return err(error)
      if winSetInherit(uint(pair[1]), 1'i32) < 0:
        discard winCloseHandle(uint(parentH))
        closeJob(job)
        discard fdClose(pair[0])
        discard fdClose(pair[1])
        return err("cannot mark key holder carrier inheritable")
      let cmdline = winQuoteCmdLine(
        [
          program,
          "--session=" & s.dir,
          ParentFlag & $getCurrentProcessId(),
          "--parent-handle=" & $parentH,
          "--carrier=" & $pair[1],
        ]
      )
      # SystemRoot for Winsock. `PATH` empty: core's spawn would add the user's
      # (for a hosted module's libraries), and the holder, which has the TLS key,
      # needs none of it: it is linked with its libgcc.
      var env = @["PATH="]
      if existsEnv("SystemRoot"):
        env.add("SystemRoot=" & getEnv("SystemRoot"))
      let spawned = spawnProcessEx(
        program,
        cmdline,
        env,
        inheritEnv = false,
        handles = @[parentH, uint64(pair[1])],
        job = job,
        useStdHandles = true,
        extraFlags = childConsoleFlags(), # [G746] its stderr is logosd's, as on POSIX
      )
      discard winCloseHandle(uint(parentH))
      discard fdClose(pair[1])
      if spawned.isErr:
        closeJob(job)
        discard fdClose(pair[0])
        return err("cannot start " & program & ": " & spawned.error)
      ok((pair[0], cint(spawned.get.pid), spawned.get, job))

  proc holderGone(side: RemoteSide) =
    if side.holderFd >= 0:
      when defined(posix):
        discard posix.close(side.holderFd)
      elif defined(windows):
        discard fdClose(side.holderFd)
      side.holderFd = -1
      {.cast(gcsafe).}:
        logWarn("remote signing: the key holder is gone; signing is unavailable")

  proc holderAsk(side: RemoteSide, process: uint64, req: LcnRchMessage): SignResult =
    ## One relayed request and its answer, synchronously: an answer to an
    ## earlier request that timed out is dropped.
    if side.holderFd < 0:
      return unavailable()
    let f = frameOf(req).valueOr:
      return unavailable()
    let until = getMonoTime() + initDuration(milliseconds = HolderAnswerMs)
    var off = 0
    while off < f.len:
      when defined(posix):
        let n = posix.write(side.holderFd, unsafeAddr f[off], f.len - off)
        if n < 0:
          if errno == EINTR:
            continue
          side.holderGone()
          return unavailable()
        off += n
      elif defined(windows):
        let n = sockSend(side.holderFd, unsafeAddr f[off], csize_t(f.len - off))
        if n > 0:
          off += int(n)
          continue
        if not wouldBlock(n):
          side.holderGone()
          return unavailable()
        let left = int((until - getMonoTime()).inMilliseconds)
        if left <= 0:
          side.relay.forget(process)
          return unavailable()
        let w = winWaitSocket(side.holderFd, true, left)
        if w.isErr:
          side.holderGone()
          return unavailable()
    var buf: array[4096, byte]
    while true:
      let left = int((until - getMonoTime()).inMilliseconds)
      if left <= 0:
        side.relay.forget(process)
        return unavailable()
      when defined(posix):
        var pfd = TPollfd(fd: side.holderFd, events: POLLIN)
        let p = poll(addr pfd, 1, cint(left))
        if p < 0 and errno == EINTR:
          continue
        if p == 0:
          continue # the deadline, checked above
        if p < 0:
          side.holderGone()
          return unavailable()
        let n = posix.read(side.holderFd, addr buf[0], buf.len)
        if n < 0 and errno == EINTR:
          continue
        if n <= 0:
          side.holderGone()
          return unavailable()
      elif defined(windows):
        let w = winWaitSocket(side.holderFd, false, left)
        if w.isErr:
          side.holderGone()
          return unavailable()
        if not w.get[0]:
          continue
        let n = sockRecv(side.holderFd, addr buf[0], csize_t(buf.len))
        if n < 0 and wouldBlock(n):
          continue
        if n <= 0:
          side.holderGone()
          return unavailable()
      let frames = side.reader.feed(buf.toOpenArray(0, int(n) - 1)).valueOr:
        side.holderGone()
        return unavailable()
      for body in frames:
        let m = decodeMessage(body).valueOr:
          side.holderGone()
          return unavailable()
        let back = side.relay.returned(m).valueOr:
          {.cast(gcsafe).}:
            logWarn("remote signing: " & error)
          side.holderGone()
          return unavailable()
        if back[0] == process and back[1].answerId == side.asked:
          return answerOf(back[1])

  # The hooks ---------------------------------------------------------------------------------

  proc signHook(
      data: pointer, process: uint64, role: TlsRole, alg: uint16, input: seq[byte]
  ): SignResult {.nimcall, gcsafe, raises: [].} =
    let side = cast[RemoteSide](data)
    {.cast(gcsafe).}:
      if not side.readerMade:
        side.reader = newRchReader()
        side.readerMade = true
      var p = side.limits.getOrDefault(process, newProcessSigning(role))
      inc side.asked
      let m = LcnRchSign(id: side.asked, alg: alg, input: input)
      case side.signing
      of rsLogosd:
        let svc {.cursor.} = cast[SignService](side.service)
        result = answerOf(svc.answer(p, m))
      of rsKeyHolder:
        let req = side.relay.relay(process, p, m)
        result =
          if req.isErr:
            answerOf(req.error)
          else:
            side.holderAsk(process, req.get)
      of rsProcessCopy:
        result = refused()
      side.limits[process] = p

  proc signEndHook(data: pointer) {.nimcall, gcsafe, raises: [].} =
    ## On the sign thread, as it ends: what `signHook` made there.
    let side = cast[RemoteSide](data)
    reset(side.limits)
    reset(side.relay)
    reset(side.reader)
    side.readerMade = false

  proc noteHook(data: pointer, text: string) {.nimcall, gcsafe, raises: [].} =
    {.cast(gcsafe).}:
      logInfo(text)

  proc newRemoteSide*(
      s: Session,
      settings: RemoteSettings,
      dc: LcnDcRemote,
      cred: CredentialInfo,
      service: SignService,
  ): Result[(RemoteSide, RemoteHooks), string] =
    ## The remote side for this start, and the hooks for the Runtime. With
    ## `rsLogosd`, `service` is the Daemon's, which outlives the Runtime. `dc`
    ## is the configuration's `remote`, whose entries' digests the durable
    ## disables carry (Q4).
    let sink = ?newExposureSink(s, dc)
    var hooks = RemoteHooks(
      certificate: cred.certificate,
      note: noteHook,
      persist: sink.persist,
      persistData: sink,
    )
    var holderFd = cint(-1)
    var holderPid = cint(-1)
    when defined(windows):
      var holderProc = WinSpawnedProcess()
      var holderJob = WinJob()
    case settings.signing
    of rsLogosd:
      if service == nil:
        closeExposureSink(sink)
        return err("no signing service")
    of rsKeyHolder:
      let holder = spawnKeyHolder(settings.keyHolder, s).valueOr:
        closeExposureSink(sink)
        return err(error)
      holderFd = holder.fd
      holderPid = holder.pid
      when defined(windows):
        holderProc = holder.child
        holderJob = holder.job
      logInfo("remote signing: the key holder runs as process " & $holderPid)
    of rsProcessCopy:
      when defined(logosTestSigning):
        let key = loadCredentialKey(cred.dir).valueOr:
          closeExposureSink(sink)
          return err(error)
        defer:
          key.free()
        hooks.testKey = toPkcs8(key).valueOr:
          closeExposureSink(sink)
          return err(error)
      else:
        closeExposureSink(sink)
        return err("remote.signing \"process-copy\" needs a logosd built for tests")
    let side = createShared(RemoteSideObj)
    side.signing = settings.signing
    side.service = cast[pointer](service)
    side.holderFd = holderFd
    side.holderPid = holderPid
    when defined(windows):
      side.holderProc = holderProc
      side.holderJob = holderJob
    side.exposure = sink
    if settings.signing != rsProcessCopy:
      hooks.sign = signHook
      hooks.signEnd = signEndHook
      hooks.signData = side
    ok((side, hooks))

  proc closeRemoteSide*(side: RemoteSide) =
    ## Once the Runtime is destroyed (no sign thread runs): the holder's
    ## channel closed, which ends it, and the holder reaped, killed after 2 s.
    if side == nil:
      return
    if side.holderFd >= 0:
      when defined(posix):
        discard posix.close(side.holderFd)
      elif defined(windows):
        discard fdClose(side.holderFd)
      side.holderFd = -1
    when defined(posix):
      if side.holderPid > 0:
        var status: cint
        let until = getMonoTime() + initDuration(seconds = 2)
        while waitpid(Pid(side.holderPid), status, WNOHANG) == 0:
          if getMonoTime() >= until:
            # [I147] A pid of 1 or less is never signalled: -1 would reach every
            # process the user owns.
            if signalGroup(side.holderPid, SIGKILL) == GroupSignal.gsRefused:
              logWarn(
                "remote signing: refused to signal the process group of pid " &
                  $side.holderPid & " (the key holder)"
              )
            discard waitpid(Pid(side.holderPid), status, 0)
            break
          sleep(20)
        side.holderPid = -1
    elif defined(windows):
      if side.holderProc.procHandle != 0'u64:
        let waited = waitProcess(side.holderProc, 2_000'u32)
        if waited.isErr:
          discard terminateJob(side.holderJob, 1'u32)
          discard waitProcess(side.holderProc, 2_000'u32)
        closeProcess(side.holderProc)
      closeJob(side.holderJob)
      side.holderPid = -1
    closeExposureSink(side.exposure)
    reset(side[])
    freeShared(side)

else:
  proc checkRemoteLocks*(workDir: string): Result[void, string] =
    ok()

  proc newRemoteSide*(
      s: Session,
      settings: RemoteSettings,
      dc: LcnDcRemote,
      cred: CredentialInfo,
      service: SignService,
  ): Result[(RemoteSide, RemoteHooks), string] =
    err("the remote profiles are not supported on this platform")

  proc closeRemoteSide*(side: RemoteSide) =
    discard

{.pop.}
