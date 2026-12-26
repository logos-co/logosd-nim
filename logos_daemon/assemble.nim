## logosd's start, steps 4 to 10 (Tier 4b step 4b-6; DECISIONS G294, G302;
## C28): what `logosd.nim`'s `main`, `test_ctl_module` and 4b-8's
## deployment suite call in-process. `logosd.nim` holds the process part:
## the session, its lock, the signal mask and thread, the wait, the exit.
## docs/DAEMON.md §4.
##
## `assembleDaemon` runs steps 4 to 9: the daemon-config and its five checks,
## the trust file's rules and decision (G396), the evidence key's binding
## (check 4), `run/` and the socket path, then `runtimeCreate` with the
## derived app-config, the two static bindings, the termination hook, the
## call-evidence store as the call record sink (G301), the presentation
## handoff, the orchestrator's diagnostics and the selected test hooks.
## Nothing has started when it returns. `startDaemon` is step 10;
## `finishDaemon` the destroy after the wait.

{.push raises: [].}

import std/[monotimes, os, times]
import results
import logos_sdk_common/abi/host as abihost
import logos_sdk_common/abi/types
import logos_sdk_common/iface/outcome
import logos_core/orchestration
import logos_core/runtime/host
from logos_core/runtime/store import SnapshotName
from logos_core/transport/io/sock import fitsSunPath, sunPathMax
from logos_core/durable import ensurePrivateDir
import
  ./[
    compose, credential, ctlmodule, diagdrain, evstore, grouprecovery, hostgroups,
    liveconfig, logging, moduleinstall, packagepins, pmreload, preparing,
    remoteexposure, remoteside, remotetrust, session, signsvc, supervise, trustfile,
  ]

when defined(posix):
  import std/posix
elif defined(windows):
  from logos_core/transport/io/sock import
    WinFileInfo, winFileInfo, winDeleteFile, errText
  from ./ctlwire import checkSocketParents

when defined(lcnTestHooks):
  from logos_core/runtime/plumbing import DefaultShutdownGrace, LoaderFaults
  from logos_core/runtime/engine import setLoaderFaultsForTests, diagnoseForTests
else:
  from logos_core/runtime/plumbing import DefaultShutdownGrace

export results, compose, diagdrain, supervise

const
  ExitClean* = 0
  ExitRefused* = 1 ## usage, session, configuration, trust or key binding
  ExitStartFailed* = 2 ## create, register or start
  ExitShutdownError* = 3 ## the shutdown or destroy reported an error
  ExitLoaderLost* = 4 ## [G302] the Module Loader failed after start

type
  StartError* = object
    exit*: int
    message*: string

  AssembleOptions* = object
    exe*: string ## logosd's executable, for the default `module_host`
    version*: string
    hooksBuild*: bool = HooksBuild
    notify*: NotifyFn ## the supervisor's notification; nil: SIGUSR1
    coreDumps*: proc(allow: bool) {.nimcall, gcsafe, raises: [].}
      ## [G795] called once, with `runtime.allow_core_dumps`, when the
      ## configuration is read and before any key is. It acts on the process, so
      ## only logosd's own program gives one; nil: nothing

  Daemon* = object ## An assembled logosd: a created Runtime, not started.
    session*: Session
    prepared*: Prepared
    trust*: TrustFileState
    signing*: TrustInput
      ## [G396] the package-signing trust input the start accepted, for the
      ## Package Manager (step 5-3b); nothing reads it before then
    rt*: ptr LogosRuntimeHandle
    supervisor*: Supervisor
    store*: EvidenceStore ## [G301] nil: no `call_audit.store`
    socketPath*: string
    startedAtMs*: uint64
    graceMs*: int
    diagnostics*: Drain ## [I95 amended 2026-11-16] the Runtime's, into the log
    remote*: Opt[RemoteStart]
      ## [G408] with `remote.enabled`: the remote trust state the start
      ## accepted; the remote processes take its snapshot at spawn (5-7a-2)
    signer*: SignService
      ## [G410] with `remote.enabled` and `remote.signing` "logosd": the
      ## signing service, holding the TLS key; nil otherwise
    remoteSide*: RemoteSide
      ## [G410; G411] with `remote.enabled`: what answers the remote
      ## processes' sign requests (the key holder, in that mode) and takes
      ## their log lines; freed once the Runtime is destroyed
    pinManager*: PinManager
      ## [5-8] durable runtime package pins and Option 2 auto-grants
    installManager*: ModuleInstallManager
      ## [D1] durable generic per-module install records & resource validation
    hostGroupManager*: HostGroupManager
      ## [D2; G1241] durable runtime host-group admissions, recovery & quarantine
    groupRecovery*: GroupRecoveryCoordinator
      ## [D2; G1245] single-owner host-group shared-failure recovery coordinator
    pmReloader*: PmReloader
      ## [IMPL-DECISION G966] online package_manager trust & catalog reloader
    remoteTrustReloader*: RemoteTrustReloader
      ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7; D33] online remote trust reloader
    liveConfigManager*: LiveConfigManager
      ## [Phase 2] live daemon-config conflict guard, PolicyReloader, & live mutators

func startError(exit: int, message: string): StartError =
  StartError(exit: exit, message: message)

func production*(d: Daemon): bool =
  not d.trust.file.development

func designation*(d: Daemon): string =
  if d.production: "production" else: "NON-PRODUCTION"

proc text(r: LogosResult): string =
  let code = errorCode(int64(r.code)).get(ecModule)
  result = $code
  if r.message != nil and r.message[0] != '\0':
    result.add(": " & $r.message)

proc ok(r: LogosResult): bool =
  int64(r.code) == 0

proc orchestratorSink(line: string) {.nimcall, gcsafe, raises: [].} =
  logInfo("orchestrator: " & line)

proc externalGroupRecoveryPredicate(
    runtimeId, module, instance: string
): bool {.nimcall, gcsafe, raises: [].} =
  ## [G1245, G1248; D2-C4] `P8` predicate handed to `lcn_orchestrator`: returns
  ## true for every instance belonging to ANY configured host group (including
  ## `recovery.mode == disabled`) so `lcn_orchestrator` never races
  ## `GroupRecoveryCoordinator`.
  isManagedGroupInstance(currentHostGroupManager(), runtimeId, module, instance)

proc storeLog(line: string) {.nimcall, gcsafe, raises: [].} =
  logWarn(line)

proc startEvidenceKeys(
    s: Session, c: DaemonConfig, seen: TrustFileState
): Result[seq[seq[byte]], string] =
  ## [G397] The session's evidence keys, the configured one included, when
  ## the trust file names an anchor.
  if c.value.call_audit.isSome and c.value.call_audit.get.evidence.isSome:
    let e = c.value.call_audit.get.evidence.get
    return startEvidenceKeys(s, seen, e.secret_key_file, e.kid)
  startEvidenceKeys(s, seen)

proc openEvidenceStore(s: Session, c: DaemonConfig): Result[EvidenceStore, string] =
  ## [G301] The store `call_audit.store` configures (check 4 made sure the
  ## evidence key is configured too); nil when there is none.
  if c.store.isNone:
    return ok(EvidenceStore(nil))
  let st = c.store.get
  openStore(
    StoreOptions(
      dir: s.evidenceDir,
      producer: c.value.runtime.runtime_instance_id,
      kid: c.value.call_audit.get.evidence.get.kid,
      maxRecords: st.maxRecords,
      maxAgeDays: st.maxAgeDays,
      queue: st.queue,
      log: storeLog,
    )
  )

proc register(
    rt: ptr LogosRuntimeHandle, id: string, table: openArray[(string, pointer)]
): LogosResult =
  var names = newSeq[string](table.len)
  var symbols = newSeq[LogosRuntimeNativeSymbol](table.len)
  for i in 0 ..< table.len:
    names[i] = table[i][0]
  for i in 0 ..< table.len:
    symbols[i] = LogosRuntimeNativeSymbol(
      name: cstring(names[i]), address: cast[LogosRuntimeSymbolAddress](table[i][1])
    )
  var b = LogosRuntimeNativeBinding(
    abiVersion: RuntimeHostAbiVersion,
    structSize: csize_t(sizeof(LogosRuntimeNativeBinding)),
    binding: cstring(id),
    symbols: cast[ptr UncheckedArray[LogosRuntimeNativeSymbol]](addr symbols[0]),
    symbolCount: csize_t(symbols.len),
  )
  runtimeRegisterBinding(rt, addr b)

proc removeStaleSocket(path: string): Result[void, string] =
  ## [IMPL] A socket a killed logosd left in a moved `ctl.socket_dir` (`run/`
  ## is emptied anyway). Only a socket of this user is removed; anything else
  ## at the path refuses the start.
  when defined(posix):
    var st: Stat
    if lstat(cstring(path), st) != 0:
      return ok()
    if not S_ISSOCK(st.st_mode) or st.st_uid != getuid():
      return err(path & " exists and is not a socket of this user")
    if unlink(cstring(path)) != 0:
      return err(path & ": " & $strerror(errno))
  elif defined(windows):
    var info: WinFileInfo
    if winFileInfo(cstring(path), addr info) < 0:
      return ok()
    if info.is_af_unix == 0 or info.is_owner_self == 0:
      return err(path & " exists and is not a socket of this user")
    let dr = winDeleteFile(cstring(path))
    if dr < 0:
      return err(path & ": " & errText(dr))
  ok()

proc prepareRunDir(s: Session, socketDir: string): Result[string, string] =
  ## Step 7: `run/` recreated without following links; the socket's
  ## directory owner-only; its path within `sun_path`.
  ?resetRunDir(s)
  if socketDir.len > 0:
    ensurePrivateDir(socketDir).isOkOr:
      return err("ctl.socket_dir: " & error)
  let path = s.socketPath(socketDir)
  if not fitsSunPath(path):
    let what = if socketDir.len > 0: "ctl.socket_dir" else: "the session directory"
    return err(
      "the socket path " & path & " is longer than sun_path (" & $(sunPathMax() - 1) &
        " bytes): choose a shorter " & what & " (ctl.socket_dir)"
    )
  when defined(windows):
    ?checkSocketParents(path)
  if socketDir.len > 0:
    ?removeStaleSocket(path)
  ok(path)

proc assembleDaemon*(
    s: Session, opts: AssembleOptions = AssembleOptions()
): Result[Daemon, StartError] =
  ## Steps 4 to 9. The caller holds the session lock.
  let (raw, bytes) = readDaemonConfig(s).valueOr:
    return err(startError(ExitRefused, error))
  if opts.coreDumps != nil:
    opts.coreDumps(raw.runtime.allow_core_dumps.get(false))
  # [RUNTIME l.2557-2559; I95] `init` made the store; logosd never makes one.
  # A new store under this session's fixed Runtime id would give the old
  # instances' addresses to unrelated ones.
  if not entryExists(s.storeDir / SnapshotName):
    return err(
      startError(
        ExitRefused,
        "the Runtime state store is missing (" & s.storeDir / SnapshotName &
          "): this session's Runtime id cannot name a new one; restore state/ " &
          "from a backup, or make a new session with logosctl init",
      )
    )
  # [G396] Both reads of the trust file apply its rules.
  let seen = checkedTrust(s).valueOr:
    return err(startError(ExitRefused, "the trust file: " & error))
  # [G407; G408] Only with `remote.enabled` does logosd read the remote trust
  # input and its mark; both reads apply the input's rules.
  let remoteOn = raw.remote.isSome and raw.remote.get.enabled
  var seenRemote = Opt.none(seq[byte])
  if remoteOn:
    # [plan §3.1 item 3] No remote process of an earlier run still serves.
    checkRemoteLocks(s.workDir).isOkOr:
      return err(startError(ExitRefused, error))
    let t = checkedRemoteTrust(s).valueOr:
      return err(startError(ExitRefused, "the remote trust input: " & error))
    seenRemote = Opt.some(t.digest)
  # [G299; G408] The remote input's second read, continuity and enrollment
  # rules and snapshot, before either mark moves; it writes nothing. Its
  # snapshot goes through the derived host configuration to the remote
  # processes (5-7a-2).
  var remote = Opt.none(RemoteStart)
  var exposure: seq[LcnRemoteExposureEntry]
  if remoteOn:
    let st = confirmRemoteTrust(s, seenRemote).valueOr:
      return err(startError(ExitRefused, "the remote trust input: " & error))
    remote = Opt.some(st)
    # [G412; Q4] The disables Runtime Control made durable.
    exposure = readExposure(s).valueOr:
      return err(startError(ExitRefused, "the remote exposure file: " & error))
  # [D1-C3] Validate durable module-install-config.cbor before compose() so
  # removed host_programs or collisions fail closed before any mark advances.
  let installDoc = validateModuleInstallStore(s).valueOr:
    return err(startError(ExitRefused, "the module install config: " & error))
  # [G1241] Validate durable state/host-groups.cbor before compose() so
  # removed host_groups or disabled allow_runtime_admission fail closed.
  let groupDoc = validateHostGroupsStore(s).valueOr:
    return err(startError(ExitRefused, "the host groups store: " & error))
  let prepared = prepareDaemon(
    s,
    bytes,
    seen,
    hooksBuild = opts.hooksBuild,
    checkKey = true,
    exe = opts.exe,
    remote =
      if remote.isSome:
        Opt.some(RemoteSeen(snapshot: remote.get.snapshot, exposure: exposure))
      else:
        Opt.none(RemoteSeen),
    installs = installDoc.entries,
    groupAdmissions = groupDoc.admissions,
  ).valueOr:
    return err(startError(ExitRefused, error))
  validatePinStore(s).isOkOr:
    return err(startError(ExitRefused, "the package pins store: " & error))
  let evidenceKeys = startEvidenceKeys(s, prepared.config, seen).valueOr:
    return err(startError(ExitRefused, "the evidence keys: " & error))
  # [G409; G410] The TLS credential: a pending rotation taken up, then the key
  # loaded by the signing service. In key-holder mode logosd checks the
  # certificate and never opens the key, which the holder loads.
  var signer: SignService = nil
  var remoteCred = Opt.none(CredentialInfo)
  if remoteOn:
    let moved = takeUpCredential(s).valueOr:
      return err(startError(ExitRefused, "the TLS credential: " & error))
    if moved:
      logInfo("remote credential: the rotation is taken up")
    let present = currentCredential(s).valueOr:
      return err(startError(ExitRefused, "the TLS credential: " & error))
    if present.isNone:
      return err(
        startError(
          ExitRefused,
          "remote.enabled needs a TLS credential: logosctl remote credential new makes one",
        )
      )
    let cred = present.get
    remoteCred = Opt.some(cred)
    if prepared.config.remote.signing == rsLogosd:
      signer = newSignService(cred.dir).valueOr:
        return err(startError(ExitRefused, "the TLS credential: " & error))
    logInfo(
      "remote credential: certificate sha-256 " & anchorName(cred.certificateSha256) &
        ", enrollment revision " & $cred.revisionOf & ", signed by " &
        $prepared.config.remote.signing
    )
  # [G299] The mark moves before the revision is used, never created here,
  # and nothing is refused after it moved (a change since the first read
  # included).
  let accepted = establishTrust(s, evidenceKeys, Opt.some(seen.digest)).valueOr:
    return err(startError(ExitRefused, "the trust file: " & error))
  let trust = accepted.state
  if trust.file.development:
    logWarn(
      "NON-PRODUCTION: the development switch is on (trust revision " &
        $trust.file.revision & "); this deployment is not a production one"
    )
  if remote.isSome:
    # [RUNTIME l.2674] The remote mark, durably, before the state is used.
    commitRemoteMark(s, remote.get).isOkOr:
      return err(startError(ExitRefused, "the remote trust mark: " & error))
    let r = remote.get
    logInfo(
      "remote trust: revision " & $r.accepted.revision & ", " & $r.accepted.anchors.len &
        " anchors, " & $r.accepted.keys.len & " enrollment keys" &
        (if r.advance: " (a higher revision: the mark moved)" else: "")
    )
    for e in r.events:
      # [G417] Each enrollment key whose accepted state the mark's move changed.
      logInfo("remote enrollment " & e)
    # [G412; Q4] A retained disable whose configuration entry changed or is
    # gone no longer applies: the file is rewritten without it.
    let retained = prepared.composition.retained
    for e in retained.kept:
      logInfo("remote exposure: kept disabled: " & e.entryText)
    if retained.dropped.len > 0:
      writeExposure(s, retained.kept).isOkOr:
        return err(startError(ExitRefused, "the remote exposure file: " & error))
      for e in retained.dropped:
        logInfo(
          "remote exposure: dropped, its configuration entry changed or is gone: " &
            e.entryText
        )
    for line in r.conflicts & r.report:
      logWarn("remote-trust-report: " & line)
    for n in prepared.config.remote.nodes:
      var activelyTrusted = false
      for ks in r.accepted.keys:
        if ks.key.runtime == n.runtimeId and ks.key.profile == n.profile and
            ks.records.len == 1 and ks.records[0].active:
          activelyTrusted = true
          break
      if not activelyTrusted:
        logWarn(
          "remote.nodes: node " & n.name & " names Runtime " & n.runtimeId & " (" &
            n.profile & ") which has no active trust record"
        )
  for line in prepared.policyReport:
    # [G415] A Runtime the policy names without an active enrollment.
    logWarn("authority-policy-report: " & line)
  for line in prepared.interfaceNotes:
    logWarn("interface-rules: " & line)
  let c = prepared.config
  let path = prepareRunDir(s, c.ctl.socketDir).valueOr:
    return err(startError(ExitRefused, error))
  let cliArt = cliArtifact(c, opts.exe)
  if cliArt.isSome:
    # [G344] lcn_call's socket: its directory owner-only, its path within
    # `sun_path`; lcn_call binds it when the first launcher starts it.
    if c.cli.socketDir.len > 0:
      ensurePrivateDir(c.cli.socketDir).isOkOr:
        return err(startError(ExitRefused, "cli.socket_dir: " & error))
    let cliPath = cliSocketPath(s, c)
    if not fitsSunPath(cliPath):
      return err(
        startError(
          ExitRefused,
          "the CLI socket path " & cliPath & " is longer than sun_path (" &
            $(sunPathMax() - 1) & " bytes): choose a shorter cli.socket_dir",
        )
      )
    when defined(windows):
      checkSocketParents(cliPath).isOkOr:
        return err(startError(ExitRefused, "the CLI socket: " & error))
    logInfo(
      "lcn_call: the CLI module is " & cliArt.get.local_path &
        (if c.cli.artifact.isSome: " (cli.artifact)" else: " (installed with logosd)")
    )
  else:
    logInfo("lcn_call: no CLI module (no cli.artifact and no compiled library hash)")
  if c.uiViews.isSome:
    # [G967 on] basecamp_shell's socket; the view instances' come with pairing.
    let uv = c.uiViews.get
    if uv.socketDir.len > 0:
      ensurePrivateDir(uv.socketDir).isOkOr:
        return err(startError(ExitRefused, "ui_views.socket_dir: " & error))
    let shellPath = shellSocketPath(s, c)
    if not fitsSunPath(shellPath):
      return err(
        startError(
          ExitRefused,
          "the basecamp_shell socket path " & shellPath & " is longer than sun_path (" &
            $(sunPathMax() - 1) & " bytes): choose a shorter ui_views.socket_dir",
        )
      )
    when defined(windows):
      checkSocketParents(shellPath).isOkOr:
        return err(startError(ExitRefused, "the basecamp_shell socket: " & error))
    let viewArt = viewArtifact(c, opts.exe)
    if viewArt.isSome:
      logInfo(
        "basecamp_view: library is " & viewArt.get.local_path & (
          if uv.artifact.isSome: " (ui_views.artifact)" else: " (installed with logosd)"
        )
      )
  if c.pm.isSome:
    # [G399; ruling C3] Which resolver limits this start composed, and where
    # they came from: the operator's log only (PM l.1514).
    logInfo(pmStartLine(c.pm.get))
    # [IMPL-DECISION G505] Which library vouched for the instance's hash, as for
    # lcn_call: the Runtime's adoption line names only the digests.
    let pmArt = pmArtifact(c, opts.exe)
    if pmArt.isSome:
      logInfo(
        "package_manager: the Package Manager library is " & pmArt.get.local_path & (
          if c.pm.get.artifact.isSome: " (package_manager.artifact)"
          else: " (installed with logosd)"
        )
      )
  # Step 9.
  let comp = prepared.composition
  var cfg = LogosRuntimeConfig(
    abiVersion: RuntimeHostAbiVersion,
    structSize: csize_t(sizeof(LogosRuntimeConfig)),
    configurationFormat: AppConfigFormat,
    configuration: cast[ptr UncheckedArray[uint8]](unsafeAddr comp.bytes[0]),
    configurationLen: csize_t(comp.bytes.len),
  )
  var rt: ptr LogosRuntimeHandle = nil
  let created = runtimeCreate(addr cfg, addr rt)
  if not created.ok:
    return err(startError(ExitStartFailed, "create: " & created.text))
  template undo(message: string) =
    discard runtimeDestroy(rt)
    return err(startError(ExitStartFailed, message))

  for (id, table) in [
    (OrchestratorBinding, orchestratorStaticSymbols()), (CtlBinding, ctlStaticSymbols())
  ]:
    let r = register(rt, id, table)
    if not r.ok:
      undo("register " & id & ": " & r.text)
  let sv =
    if opts.notify.isNil:
      newSupervisor()
    else:
      newSupervisor(opts.notify)
  let hooked = runtimeSetTerminationHook(rt, terminationHook, sv)
  if not hooked.ok:
    freeSupervisor(sv)
    undo("the termination hook: " & hooked.text)
  let store = openEvidenceStore(s, c).valueOr:
    freeSupervisor(sv)
    discard runtimeDestroy(rt)
    return err(startError(ExitRefused, "the call-evidence store: " & error))
  if store != nil:
    let sunk = runtimeSetCallRecordSink(rt, evidenceSink, store)
    if not sunk.ok:
      closeStore(store)
      freeSupervisor(sv)
      undo("the call record sink: " & sunk.text)
    logInfo(
      "call-evidence store: boot " & $store.boot & ", next seq " & $store.base & " in " &
        s.evidenceDir
    )
  # [G410; G411] The remote hooks: the certificate the listener processes
  # serve with and the signer they ask; the key holder starts here.
  var side: RemoteSide = nil
  if remoteCred.isSome:
    let made = newRemoteSide(s, c.remote, c.value.remote.get, remoteCred.get, signer)
    var failure = ""
    if made.isErr:
      failure = "the remote side: " & made.error
    else:
      side = made.get[0]
      let set = runtimeSetRemoteHooks(rt, made.get[1])
      if not set.ok:
        failure = "the remote hooks: " & set.text
    if failure.len > 0:
      discard runtimeDestroy(rt)
      closeRemoteSide(side)
      closeStore(store)
      freeSupervisor(sv)
      if signer != nil:
        signer.close()
      return err(startError(ExitStartFailed, failure))
  # [5-8] Durable runtime package pins and Option 2 auto-grants.
  let pinMgr = newPinManager(s, rt, c.value, cliArt.isSome).valueOr:
    discard runtimeDestroy(rt)
    closeRemoteSide(side)
    closeStore(store)
    freeSupervisor(sv)
    if signer != nil:
      signer.close()
    return err(startError(ExitRefused, "the package pins store: " & error))
  if c.uiViews.isSome and c.pm.isSome:
    # [G975, G977] the pairing reads the Package Manager's installed store
    pinMgr.setViews(
      s.modulesDir / c.pm.get.state,
      c.uiViews.get.idleTimeoutMs,
      c.uiViews.get.inProcess,
    )
  if c.uiViews.isSome:
    # [G984] the configured pairs: the start gate, the sweep, view-pairs and
    # the refusals read them
    pinMgr.setBuiltins(
      c.uiViews.get.builtinApps, c.uiViews.get.inProcess,
      c.uiViews.get.inProcessPackages,
    )
  setPinManager(pinMgr)
  let installMgr = newModuleInstallManager(s, rt, c).valueOr:
    clearPinManager()
    freePinManager(pinMgr)
    discard runtimeDestroy(rt)
    closeRemoteSide(side)
    closeStore(store)
    freeSupervisor(sv)
    if signer != nil:
      signer.close()
    return err(startError(ExitRefused, "the module install manager: " & error))
  setModuleInstallManager(installMgr)
  let groupMgr = newHostGroupManager(s, rt, c).valueOr:
    clearModuleInstallManager()
    freeModuleInstallManager(installMgr)
    clearPinManager()
    freePinManager(pinMgr)
    discard runtimeDestroy(rt)
    closeRemoteSide(side)
    closeStore(store)
    freeSupervisor(sv)
    if signer != nil:
      signer.close()
    return err(startError(ExitRefused, "the host group manager: " & error))
  setHostGroupManager(groupMgr)
  let groupRec = newGroupRecoveryCoordinator(groupMgr, ctlRcInvoke)
  setGroupRecoveryCoordinator(groupRec)
  let hgHookRes = runtimeSetHostGroupHook(rt, hostGroupEventCallback, groupRec)
  if hgHookRes.isErr:
    clearGroupRecoveryCoordinator()
    freeGroupRecoveryCoordinator(groupRec)
    clearHostGroupManager()
    freeHostGroupManager(groupMgr)
    clearModuleInstallManager()
    freeModuleInstallManager(installMgr)
    clearPinManager()
    freePinManager(pinMgr)
    discard runtimeDestroy(rt)
    closeRemoteSide(side)
    closeStore(store)
    freeSupervisor(sv)
    if signer != nil:
      signer.close()
    return err(
      startError(ExitStartFailed, "the host group hook: " & hgHookRes.error.message)
    )
  setExternalRecoveryPredicate(
    c.value.runtime.runtime_instance_id, externalGroupRecoveryPredicate
  )
  var pmRel: PmReloader = nil
  if c.pm.isSome and comp.appConfig.protected_inputs.isSome:
    var pmProtectedBytes: seq[byte]
    for pi in comp.appConfig.protected_inputs.get:
      if pi.instance == PmInstance:
        pmProtectedBytes = pi.input
        break
    if pmProtectedBytes.len > 0:
      pmRel = newPmReloader(s, rt, trust, pmProtectedBytes, evidenceKeys).valueOr:
        setExternalRecoveryPredicate(c.value.runtime.runtime_instance_id, nil)
        discard runtimeSetHostGroupHook(rt, nil, nil)
        clearGroupRecoveryCoordinator()
        freeGroupRecoveryCoordinator(groupRec)
        clearHostGroupManager()
        freeHostGroupManager(groupMgr)
        clearModuleInstallManager()
        freeModuleInstallManager(installMgr)
        clearPinManager()
        freePinManager(pinMgr)
        discard runtimeDestroy(rt)
        closeRemoteSide(side)
        closeStore(store)
        freeSupervisor(sv)
        if signer != nil:
          signer.close()
        return err(startError(ExitRefused, "the pm reloader: " & error))
      setPmReloader(pmRel)
  var remoteRel: RemoteTrustReloader = nil
  if remoteOn:
    remoteRel = newRemoteTrustReloader(s, rt)
    setRemoteTrustReloader(remoteRel)
  let cliSockPath =
    if cliArt.isSome:
      cliSocketPath(s, c)
    else:
      ""
  let liveCfgMgr = newLiveConfigManager(
    s,
    rt,
    bytes,
    opts.exe,
    cliSockPath,
    opts.hooksBuild,
    exposureSink(side),
    groupMgr,
    groupRec,
    remoteRel,
    pinMgr,
  )
  setLiveConfigManager(liveCfgMgr)
  let started = uint64(toUnix(getTime()) * 1000 + getTime().nanosecond div 1_000_000)
  setPresentation(
    Presentation(
      socketPath: path,
      workers: c.ctl.workers,
      idleTimeoutMs: c.ctl.idleTimeoutMs,
      production: not trust.file.development,
      trustRevision: trust.file.revision,
      version: opts.version,
      startedAtMs: started,
    )
  )
  # [IMPL-DECISION G568, G562] The preparations' protected input: the checked
  # entries of this start's daemon configuration, read by the ctl instance and
  # the first signal's thread (`preparing.nim`).
  var prepId = c.value.runtime.runtime_instance_id
  when defined(lcnTestHooks):
    if c.hooks.prepareUnavailable:
      prepId = "test-hook: no orchestrator" # [G300] never a Runtime's id
  setPrepInput(
    PrepInput(runtimeId: prepId, entries: c.prep.entries, graceMs: c.prep.graceMs)
  )
  setOrchestratorDiagnostics(orchestratorSink)
  when defined(lcnTestHooks):
    setCommandDelayForTests(int(c.hooks.ctlCommandDelayMs.get(0)))
  let grace = c.value.runtime.shutdown_grace_ms
  ok(
    Daemon(
      session: s,
      prepared: prepared,
      trust: trust,
      signing: accepted.signing,
      rt: rt,
      supervisor: sv,
      store: store,
      socketPath: path,
      startedAtMs: started,
      remote: remote,
      signer: signer,
      remoteSide: side,
      pinManager: pinMgr,
      installManager: installMgr,
      hostGroupManager: groupMgr,
      groupRecovery: groupRec,
      pmReloader: pmRel,
      remoteTrustReloader: remoteRel,
      liveConfigManager: liveCfgMgr,
      graceMs:
        if grace.isSome:
          int(grace.get)
        else:
          int(DefaultShutdownGrace.inMilliseconds),
    )
  )

proc destroyRuntime*(d: var Daemon): Result[void, string] =
  ## [RUN-0761] Destroy, retried with backoff while module code is still
  ## running, for at most the grace plus `DestroyExtraMs`.
  if d.rt == nil:
    return ok()
  # [G1245] Stop and join GroupRecoveryCoordinator and clear P8 / host-group
  # hook before `runtimeDestroy` and `freeHostGroupManager`.
  stopGroupRecovery(d.groupRecovery)
  setExternalRecoveryPredicate(d.prepared.config.value.runtime.runtime_instance_id, nil)
  discard runtimeSetHostGroupHook(d.rt, nil, nil)
  let until = getMonoTime() + initDuration(milliseconds = d.graceMs + DestroyExtraMs)
  var pause = 1
  var r = runtimeDestroy(d.rt)
  while not r.ok and errorCode(int64(r.code)).get(ecModule) == ecNotReady and
      getMonoTime() < until:
    sleep(pause)
    pause = min(pause * 2, 100)
    r = runtimeDestroy(d.rt)
  if not r.ok:
    return err("destroy: " & r.text)
  d.rt = nil
  ok()

proc release*(d: var Daemon) =
  ## What the daemon holds besides the Runtime: the handoff, the supervisor
  ## and the call-evidence store. After a successful destroy, or at a
  ## Loader-loss exit. With the Runtime not destroyed, its sink may still be
  ## called: the store is only stopped (written out), not freed, and the
  ## remote side and the signing service are kept, for its sign thread.
  clearPresentation()
  clearPrepInput()
  stopGroupRecovery(d.groupRecovery)
  setExternalRecoveryPredicate(d.prepared.config.value.runtime.runtime_instance_id, nil)
  clearGroupRecoveryCoordinator()
  clearHostGroupManager()
  clearModuleInstallManager()
  clearPinManager()
  clearPmReloader()
  clearRemoteTrustReloader()
  clearLiveConfigManager()
  setOrchestratorDiagnostics(nil)
  if d.rt == nil:
    freeLiveConfigManager(d.liveConfigManager)
    d.liveConfigManager = nil
    freeRemoteTrustReloader(d.remoteTrustReloader)
    d.remoteTrustReloader = nil
    freePmReloader(d.pmReloader)
    d.pmReloader = nil
    freeGroupRecoveryCoordinator(d.groupRecovery)
    d.groupRecovery = nil
    freeHostGroupManager(d.hostGroupManager)
    d.hostGroupManager = nil
    freeModuleInstallManager(d.installManager)
    d.installManager = nil
    freePinManager(d.pinManager)
    d.pinManager = nil
    closeRemoteSide(d.remoteSide)
    d.remoteSide = nil
    if d.signer != nil:
      d.signer.close()
      d.signer = nil
    freeSupervisor(d.supervisor)
    d.supervisor = nil
    closeStore(d.store)
    d.store = nil
  else:
    stop(d.store)

proc setStoredOpenAdmission(d: Daemon): string =
  ## [G1371] `remote.open_admission_enabled` off, before any listener opens: a
  ## start that cannot set it fails, and opens none. The reason, or nothing.
  let c = d.prepared.config.remote
  if not c.enabled or c.openAdmission:
    return ""
  let r = runtimeSetOpenAdmissionEnabled(d.rt, false)
  if r.isErr:
    "start: remote.open_admission_enabled is off and could not be set: " &
      r.error.message
  elif runtimeOpenAdmissionEnabled(d.rt):
    "start: remote.open_admission_enabled is off, but the Runtime has it on"
  else:
    ""

proc startDaemon*(
    d: var Daemon, startFailed: proc() {.nimcall, gcsafe, raises: [].} = nil
): Result[void, StartError] =
  ## Step 10: `runtimeStart`, which returns once orchestration is `ready`
  ## (RUNTIME l.3838, l.3939). A failed start runs the host sequence before it
  ## reports: request shutdown, wait, destroy (RUNTIME l.3854, l.3837).
  ## `startFailed` runs first: logosd's signal paths stop calling the Host API
  ## there, since this sequence ends the Runtime (a first signal's preparation
  ## may still be waiting, W3-S.3).
  var message = d.setStoredOpenAdmission()
  if message.len == 0:
    let r = runtimeStart(d.rt)
    if not r.ok:
      message = "start: " & r.text
  if message.len == 0:
    ensureReplayed(d.pinManager)
    # [G1245; D2-C4 #3] Start GroupRecoveryCoordinator immediately after
    # `runtimeStart` so its initial resync recovers persisted group members.
    startGroupRecovery(d.groupRecovery).isOkOr:
      logWarn("group recovery coordinator failed to start: " & error)
    logInfo(
      "ready: runtime " & d.prepared.config.value.runtime.runtime_instance_id &
        ", socket " & d.socketPath & ", trust revision " & $d.trust.file.revision & ", " &
        d.designation
    )
    # [I95 amended 2026-11-16] What bootstrap recorded, a state transfer's
    # line among it.
    d.diagnostics.drainNow(d.rt)
    return ok()
  if startFailed != nil:
    startFailed()
  # [IMPL-DECISION G563] Direct, with no preparation: the deployment never
  # came up (stepW3-S-plan §3.3's table).
  discard runtimeRequestShutdown(d.rt)
  discard runtimeWaitForShutdown(d.rt)
  d.diagnostics.drainNow(d.rt) # why the start failed, as the Runtime saw it
  discard destroyRuntime(d)
  err(startError(ExitStartFailed, message))

when defined(lcnTestHooks):
  proc failLoaderForTests*(rt: ptr LogosRuntimeHandle): Result[void, string] =
    ## [G300] `test_hooks.loader_failure_after_ms`'s action: the Module Loader
    ## reports its own failure now.
    let e = engineOf(rt)
    if e == nil:
      return err("no engine")
    e.setLoaderFaultsForTests(LoaderFaults(reportFailure: true)).isOkOr:
      return err(error.message)
    ok()

  proc diagnoseForTests*(
      rt: ptr LogosRuntimeHandle, text: string, count: int
  ): Result[void, string] =
    ## [I95 amended 2026-11-16] `test_hooks.diagnostics`'s action: `count`
    ## diagnostics holding `text`, as the Runtime records text it did not
    ## write, attributed to `test_hooks`.
    let e = engineOf(rt)
    if e == nil:
      return err("no engine")
    e.diagnoseForTests(text, "test_hooks", count)
    ok()

{.pop.}
