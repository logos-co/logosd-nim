## `logos-core-nim.daemon-config.v1`: logosd's protected deployment input
## (Tier 4b step 4b-6; DECISIONS G293; U1). Its schema is `daemon_config.cddl`
## (generated codecs in `daemon_config_types.nim`); `docs/DAEMON.md` §3
## documents it (BCP l.364).
##
## The checks here are the first four of DAEMON.md §3, in order; each failure
## names the field. The fifth, the derived host configuration passing the
## library's own checks, is `compose.prepareDaemon`. Nothing here starts a
## thread or runs module code; check 4 reads the evidence key file.

{.push raises: [].}

import std/[os, sets, strutils, tables]
from std/times import inMilliseconds
import results
import logos_sdk_common/cbor
import logos_sdk_common/base/hex
import logos_sdk_common/crypto/blake3
import logos_core/loader/contract
from logos_core/pm/input import
  decodePmInput, PmInputFormat, PmInput, ResolverLimits, names, depth, candidates,
  attempts
from logos_core/runtime/authscopes import AuthorityModule
from logos_core/orchestration/settings import OrchestratorModule
from logos_core/orchestration/prepare import
  DefaultPrepareGraceMs, HandoffMs, Preparation, PreparationUndo, entryName,
  validatePreparations, validatePrepareGrace
from logos_core/runtime/host_config import checkProgramFile, PackageManagerModule
from logos_core/runtime/plumbing import DefaultShutdownGrace, isValidHostChannelName
from logos_core/permissions import
  HostAmbient, HostAmbientConstraints, ProfileV3, isNormalizedAbsPath
from logos_sdk_common/iface/names import checkModuleName
from ./cli/callsettings import LcnCallArtifactId
from ./ui_views/viewsettings import BasecampViewArtifactId
import ./[daemon_config_types, evkey, session, trustfile]
# [IMPL-DECISION G399, G443] logosd's preset of the resolver limits: core's constants, beside the
# maxima, since core's suites measure it (stepW2-X-plan §4 X0.3).
from logos_core/package/resolver import
  PresetAssignmentAttempts, PresetCandidatesPerName, PresetDependencyDepth,
  PresetPartialClosureNames

export
  PresetAssignmentAttempts, PresetCandidatesPerName, PresetDependencyDepth,
  PresetPartialClosureNames

export results, daemon_config_types

const
  DaemonConfigFormat* = "logos-core-nim.daemon-config.v1"
  HooksBuild* = defined(lcnTestHooks)
    ## [G300] This build holds test hooks; a packaged logosd never does.
  TestSigningBuild* = defined(logosTestSigning)
    ## [G410] This build accepts `remote.signing` "process-copy"; a packaged
    ## logosd never does.
  OrchestratorInstance* = "orchestrator" ## [G294] the system instances' fixed ids
  AuthorityInstance* = "authority"
  CtlInstance* = "logosctl"
  CtlModule* = "logosctl" ## [G53] the logosctl module's name and binding
  CtlBinding* = "logosctl"
  CliInstance* = "lcn_call" ## [G343] the CLI module's instance id and name
  CliModule* = "lcn_call"
  ShellInstance* = "basecamp_shell"
    ## [G967 on] the shell's own consumer instance of basecamp_view (`ui_views`)
  ViewModule* = "basecamp_view" ## [G967 on] Basecamp's presentation relay
  PmInstance* = "package_manager"
    ## [G491] the Package Manager's reserved instance id, which logosd composes
  PmModule* = PackageManagerModule ## [SPEC RUNTIME l.293; PM App A]
  ReservedInstances* = [
    OrchestratorInstance, AuthorityInstance, CtlInstance, CliInstance, ShellInstance,
    LoaderInstanceId, PmInstance,
  ]
  ReservedModules* = [
    LoaderModuleName, AuthorityModule, CtlModule, CliModule, ViewModule,
    OrchestratorModule, PmModule,
  ]
  SystemPrefix* = "logos_"
    ## [G490] the reserved module-name prefix: only logosd composes such a module
  CtlMethods* = [
    "get_self", "list_modules", "list_routes", "get_readiness", "get_execution_summary",
    "get_permission_settings", "get_configuration_schema", "get_configuration_summary",
    "get_configuration", "update_configuration", "apply_configuration", "create_module",
    "start_module", "stop_module", "recover_module", "retire_module",
    "shutdown_runtime", "list_remote_listeners", "list_provider_exports",
    "set_remote_listener", "set_provider_export",
  ]
    ## [D13(a); decision 9; G296; RDC-D1] what S3 lets the logosctl instance call:
    ## every method of its socket but `update_permission_settings`, which an
    ## operator rule must allow (G729)
  DefaultWorkers* = 4
  MaxWorkers* = 32
  DestroyExtraMs* = 5_000
    ## [IMPL] `assemble.destroyRuntime` retries for the grace plus this
  DefaultIdleTimeoutMs* = 30_000
  MinIdleTimeoutMs* = 100
  MaxIdleTimeoutMs* = 600_000
  DefaultCliWorkers* = 8 ## [G344] `cli`
  MaxCliStreams* = 64
  DefaultCliStreams* = 8
  MaxViewsPackages* = 256
    ## [IMPL] `ui_views.system_packages`, `ui_views.in_process`, and
    ## `ui_views.in_process_packages`, each
  PackageSignerKeyLen* = 48 ## [G1050] PKG's `package_signer.public_key`
  MaxIntentsRoots* = 64 ## [IMPL] `ui_views.intents`'s presenter roots
  MaxBuiltinApps* = 16 ## [IMPL] `ui_views.builtin_apps`
  BuiltinPairDomain* = "logos-core-nim.builtin-view-pair.v1"
    ## [G984] the domain of a built-in app's pair id
  DefaultRouteIdleMs* = 600_000 ## [G348] ten minutes
  MinRouteIdleMs* = 1_000
  MaxRouteIdleMs* = 86_400_000
  DefaultStoreRecords* = 1_000_000 ## [G143; G301]
  MaxStoreRecords* = 100_000_000
  DefaultStoreAgeDays* = 30
  MaxStoreAgeDays* = 3650
  DefaultStoreQueue* = 4096 ## [U6]
  MinStoreQueue* = 16
  MaxStoreQueue* = 1_048_576
  DefaultFacadeFreshnessMs* = 30_000'u32 ## [5-7b; G355] reflected facade state TTL
  MinFacadeFreshnessMs* = 100'u32
  MaxFacadeFreshnessMs* = 3_600_000'u32
  DefaultMaxContinuationHops* = 4'u8 ## [5-7b; G356] continuation resolution bound
  MinContinuationHops* = 1'u8
  MaxContinuationHops* = 16'u8
  # [AMEND BCP §5.4; G1240, G1245, G1246] Generic host-group recovery defaults & bounds
  DefaultGroupSettleMs* = 5_000'u32
  MinGroupSettleMs* = 100'u32
  MaxGroupSettleMs* = 300_000'u32
  DefaultGroupCrashWindowMs* = 60_000'u32
  MinGroupCrashWindowMs* = 1_000'u32
  MaxGroupCrashWindowMs* = 3_600_000'u32
  DefaultGroupMaxRestarts* = 5'u32
  MinGroupMaxRestarts* = 1'u32
  MaxGroupMaxRestarts* = 100'u32
  DefaultGroupQuarantineAfter* = 2'u32
  MaxGroupQuarantineAfter* = 50'u32
  DefaultGroupBackoffInitialMs* = 500'u32
  MaxGroupBackoffInitialMs* = 60_000'u32
  DefaultGroupBackoffMaxMs* = 30_000'u32
  MinGroupBackoffMaxMs* = 100'u32
  MaxGroupBackoffMaxMs* = 600_000'u32
  MaxHostGroupNameBytes* = 128
  BootstrapDigestLen* = 32

type
  CtlSettings* = object ## [G296] the logosctl instance's socket
    socketDir*: string ## empty: `run/`
    workers*: int
    idleTimeoutMs*: int

  CliSettings* = object ## [G343, G344] the lcn_call instance
    artifact*: Opt[LcnAppArtifact] ## none: the library installed with logosd
    socketDir*: string ## empty: `run/`
    workers*, streams*, idleTimeoutMs*, routeIdleMs*: int

  IntentsTarget* = object ## [G967 on] `ui_views.intents`
    instance*: string
    root*: seq[byte]
    methods*, events*: seq[seq[byte]] ## the presenter's declaration roots
    requester*: seq[seq[byte]]
      ## the requester methods basecamp_shell may call too (`requester_methods`)
    module*: Opt[string]
      ## [G985] its `modules` entry's module, when it is one: S21 names it

  BuiltinApp* = object ## [G984] one `ui_views.builtin_apps` entry, checked
    app*, backend*: string
    module*: string ## the backend's module, from its `modules` entry
    root*: seq[byte] ## the backend's primary contract root, the view's one target
    pair*: string ## logosd's, from the app's name: stable across starts
    view*: string ## logosd's id of the app's view instance

  InProcessPackage* = object
    ## [G1050] one `ui_views.in_process_packages` entry: the mark holds while
    ## the package's backend runs under this signer's key.
    package*: string
    signer*: seq[byte] ## the package signer's public key, 48 bytes

  UiViewsSettings* = object ## [G967 on] the `ui_views` section, checked
    artifact*: Opt[LcnAppArtifact] ## none: the library installed with logosd
    socketDir*: string ## empty: `run/`
    idleTimeoutMs*: int
    autoStart*: bool
    systemPackages*, inProcess*: seq[string]
    inProcessPackages*: seq[InProcessPackage] ## [G1050]
    intents*: Opt[IntentsTarget]
    builtinApps*: seq[BuiltinApp] ## [G984]

  StoreSettings* = object ## [G301] the call-evidence store
    maxRecords*: int
    maxAgeDays*: int
    queue*: int

  RemoteSigning* = enum ## [G410] what signs the remote TLS handshakes
    rsLogosd = "logosd" ## logosd itself (the default)
    rsKeyHolder = "key-holder" ## `logos_keyholder`, relayed through logosd
    rsProcessCopy = "process-copy"
      ## each TLS process with its own copy: test builds only

  RemoteNodeAdmission* = object
    ## [D33] Open Admission export reference for a remote node
    host*: string
    port*: uint16
    provider*: string

  RemoteNode* = object ## [G418; D33] One configured remote node in `remote.nodes`
    name*: string
    runtimeId*: string
    host*: string
    port*: uint16
    profile*: string = "logos.remote.tls-tcp"
    admission*: Opt[RemoteNodeAdmission]

  RemoteSettings* = object ## [G407, G410, G418, G355] `remote`
    enabled*: bool
    signing*: RemoteSigning
    keyHolder*: string ## `rsKeyHolder`: the program's absolute path
    nodes*: seq[RemoteNode]
    facades*: seq[LcnAppRemoteFacade]
    facadeFreshnessMs*: uint32
    maxContinuationHops*: uint8
    openAdmission*: bool ## [G1371] the Open Admission switch as a start sets it

  HookSelection* = object ## [G300] what `test_hooks` selects, in a hook build
    ctlCommandDelayMs*: Opt[uint32]
    loaderFailureAfterMs*: Opt[uint32]
    loaderFailureOnFile*: Opt[string] ## once this file exists
    diagnostics*: Opt[LcnDcTestDiagnostics] ## [I95 amended 2026-11-16]
    prepareUnavailable*: bool
      ## [IMPL-DECISION G568] the preparation requests name no registered
      ## orchestrator (RUN-1079's unavailable case)

  LimitsOrigin* = enum
    ## [G399; ruling C3] Where the resolver limits a start composed came from.
    loOperator = "package_manager.resolver_limits"
    loPreset = "logosd's preset"

  PmSettings* = object
    ## [IMPL-DECISION G399, G491] The checked `package_manager` section: the
    ## reserved instance, its state assignment and artifact, its `lcn.pm_input`
    ## exactly as compose hands it over (the trust bytes are the v2 encoding of
    ## the trust state the start checked), and what the system rules and the
    ## start's log line need.
    instance*: string ## always `PmInstance`
    state*: string ## `package_manager.state`, the instance's state assignment
    artifact*: Opt[LcnAppArtifact]
      ## `package_manager.artifact`; none: the companion library installed with
      ## logosd (`compose.pmArtifact`)
    placement*: string ## `"process"` (default) or `"sandbox"` (opt-in)
    input*: seq[byte] ## deterministic CBOR, passed by the Package Manager's own decoder
    providers*: seq[string] ## each binding's provider instance, in binding order
    resolverLimits*: ResolverLimits
    limitsOrigin*: LimitsOrigin
    allowRuntimePins*: bool
      ## [5-8] offline opt-in for runtime package pins (`package_manager.allow_runtime_pins`)
    catalogProvider*: string
      ## [G988] the provider instance of the catalog's binding
      ## (`package_manager.catalog.storage`): S22's one storage provider
    readers*: seq[string]
      ## [G988] `package_manager.readers` as written; empty when absent (the
      ## defaults are never a built-in app's backend, so S22 reads this list)

  PrepSettings* = object
    ## [IMPL-DECISION G568] The checked preparations (DECISIONS G562): P7's
    ## entries, the protected input logosd passes with each preparation request
    ## it makes, and the bound of a shutdown's preparation phase (G563).
    entries*: seq[Preparation]
    graceMs*: int64

  GroupRecoveryMode* = enum
    ## [AMEND BCP §5.4; G1245] Shared-failure recovery mode for one host group.
    grmBootstrapOnly = "bootstrap-only"
    grmBootstrapThenSerial = "bootstrap-then-serial"
    grmBootstrapThenAll = "bootstrap-then-all"
    grmDisabled = "disabled"

  GroupRecoverySettings* = object
    ## [AMEND BCP §5.4; G1245, G1246] Checked shared-failure recovery settings.
    mode*: GroupRecoveryMode
    settleMs*: uint32
    crashWindowMs*: uint32
    maxGroupRestarts*: uint32
    quarantineAfter*: uint32
    backoffInitialMs*: uint32
    backoffMaxMs*: uint32

  HostGroupSettings* = object
    ## [AMEND LOADER §6.1, RUNTIME §5.3, BCP §5.4; G1240] Checked host-group config.
    name*: string
    program*: Opt[string]
    controls*: seq[LcnAppPermissionSetting]
    bootstrapMember*: Opt[string]
    members*: seq[LcnAppHostGroupMember]
    allowSoloFallback*: bool
    allowRuntimeAdmission*: bool
    recovery*: GroupRecoverySettings

  DaemonConfig* = object ## A decoded daemon-config that passed checks 1 to 4.
    value*: LcnDaemonConfig
    prep*: PrepSettings ## [G568] `orchestration.preparations`, `prepare_grace_ms`
    ctl*: CtlSettings
    cli*: CliSettings
    uiViews*: Opt[UiViewsSettings] ## [G967 on] the `ui_views` section, checked
    pm*: Opt[PmSettings] ## [G399] the `package_manager` section, checked
    production*: bool ## the trust file's development switch is off
    store*: Opt[StoreSettings]
    hooks*: HookSelection
    remote*: RemoteSettings
    hostGroups*: seq[HostGroupSettings] ## [G1240] checked `host_groups` entries

func isReservedInstance*(id: string): bool =
  ## [G975] No prefix: a view instance's id is the Runtime's (RUNTIME l.3492),
  ## and which app it serves comes from the pair record alone.
  id in ReservedInstances

func isReservedModule*(name: string): bool =
  name in ReservedModules

func effectiveRequireHostAssignment*(dc: LcnDaemonConfig): bool =
  ## [G1127; G1191] Defaults to true whenever `runtime.host_programs` is
  ## configured; an explicit `runtime.require_host_assignment` overrides it.
  if dc.runtime.require_host_assignment.isSome:
    return dc.runtime.require_host_assignment.get
  dc.runtime.host_programs.isSome and dc.runtime.host_programs.get.len > 0

func longestExitMs*(dc: LcnDaemonConfig): int64 =
  ## [G563, G568, G1398] The longest that logosd's own exit takes from the first
  ## signal or `daemon stop` on (DAEMON.md §13): the preparation phase with its
  ## handoff, when anything prepares; the grace; the destroy retries. The Module
  ## Hosts' exit comes on top.
  let grace = dc.runtime.shutdown_grace_ms
  result = 2 * int64(grace.get(uint32(DefaultShutdownGrace.inMilliseconds)))
  result += DestroyExtraMs
  let o = dc.orchestration.get(LcnDcOrchestration())
  if o.preparations.get(@[]).len > 0:
    result += int64(o.prepare_grace_ms.get(uint32(DefaultPrepareGraceMs))) + HandoffMs

func builtinPairOf*(app: string): string =
  ## [G984] A built-in app's pair id: the first 4 bytes of BLAKE3 over the
  ## domain, a zero byte and the app's name, as 8 lowercase hex digits.
  var b: seq[byte]
  for ch in BuiltinPairDomain:
    b.add(byte(ch))
  b.add(0'u8)
  for ch in app:
    b.add(byte(ch))
  let d = blake3(b)
  toHex(d[0 ..< 4])

func builtinViewOf*(pair: string): string =
  ## [G984] A built-in app's view instance: logosd's id, no app name in it.
  ViewModule & "_" & pair

proc decodeDaemonConfig*(bytes: openArray[byte]): Result[LcnDaemonConfig, string] =
  ## Check 1: one deterministic-CBOR value, nothing after it, matching the
  ## schema, within 64 MiB.
  if bytes.len > MaxConfigBytes:
    return err("the daemon configuration is larger than 64 MiB")
  let v = decodeCbor(bytes).valueOr:
    return err("the daemon configuration is not deterministic CBOR: " & $error)
  # [G491] Name the replaced field before the schema's generic answer.
  let pm = v.lookup("package_manager")
  if pm.isSome and pm.get.lookup("instance").isSome:
    return err(
      "package_manager.instance is no longer a field: logosd composes the Package " &
        "Manager itself as the instance " & PmInstance &
        "; give package_manager.state (its state assignment) and, to override the " &
        "companion library, package_manager.artifact"
    )
  let dc = LcnDaemonConfig.fromCbor(v).valueOr:
    return err("the daemon configuration does not match lcn.daemon_config: " & error)
  ok(dc)

proc readDaemonConfig*(s: Session): Result[(LcnDaemonConfig, seq[byte]), string] =
  ## `daemon-config.cbor`, decoded (check 1), with its bytes.
  let bytes = ?readSessionFile(s.configPath)
  if bytes.isNone:
    return err(s.dir & " has no " & DaemonConfigName & ": run logosctl init")
  let dc = ?decodeDaemonConfig(bytes.get)
  ok((dc, bytes.get))

func isStatic(i: LcnAppImplementation): bool =
  i.kind == LcnAppImplementationKind.Direct_static

func isPackageBacked*(i: LcnAppImplementation): bool =
  ## [5-8; Track B] Package-backed hosted_dynamic selection (`strategy: "package"`).
  i.kind in
    {LcnAppImplementationKind.Process_package, LcnAppImplementationKind.Sandbox_package}

func isSandbox*(i: LcnAppImplementation): bool =
  ## [Track B] Whether an implementation runs with `placement: "sandbox"`.
  i.kind in {
    LcnAppImplementationKind.Sandbox_hosted_dynamic,
    LcnAppImplementationKind.Sandbox_package,
  }

func hasPackageBacked*(dc: LcnDaemonConfig): bool =
  ## [5-8] Whether any configured module or declaration uses package selection.
  for m in dc.modules.get(@[]):
    if m.implementation.isPackageBacked:
      return true
  for d in dc.declarations.get(@[]):
    if d.implementation.isPackageBacked:
      return true
  false

func hasProcessPackageBacked*(dc: LcnDaemonConfig): bool =
  ## [5-8; Track B] Whether any configured module or declaration uses
  ## `placement: "process"` package selection.
  for m in dc.modules.get(@[]):
    if m.implementation.kind == LcnAppImplementationKind.Process_package:
      return true
  for d in dc.declarations.get(@[]):
    if d.implementation.kind == LcnAppImplementationKind.Process_package:
      return true
  false

func configuredModuleNames*(dc: LcnDaemonConfig): HashSet[string] =
  ## [5-8; 5-7b] Every module name configured in `modules`, `declarations`, or
  ## `remote.facades`.
  for m in dc.modules.get(@[]):
    result.incl(m.module)
  for d in dc.declarations.get(@[]):
    result.incl(d.module)
  if dc.remote.isSome:
    for f in dc.remote.get.facades.get(@[]):
      result.incl(f.module)

func nameAloneModules*(dc: LcnDaemonConfig): Table[string, string] =
  ## [5-8; RUNTIME l.1381; IMPL-DECISION G1461] The modules that a rule of
  ## `policy.rules` could give something to, or somebody something over, by their
  ## name alone, each with the first such place, `policy.rules[N] (allow, subject)`.
  ## Whatever package takes the name would have it. A `deny` only takes away, and
  ## a selector with `signers` holds for a package of those signers only: neither
  ## counts. `packages` without `signers` does: a package's name proves no publisher.
  var found: Table[string, string]
  var rule = ""

  template named(sel: untyped, what: string) =
    let s = sel
    if s.signers.get(@[]).len == 0:
      for m in s.modules.get(@[]):
        if m notin found:
          found[m] = rule & what & ")"

  template named(target: LcnApTarget, what: string) =
    let t = target
    if t.kind == LcnApTargetKind.lcn_Ap_subject:
      named(t.arm_lcn_Ap_subject, what)

  template named(scopes: seq[LcnApScope]) =
    for sc in scopes:
      case sc.kind
      of LcnApScopeKind.lcn_Ap_provider_access:
        if sc.arm_lcn_Ap_provider_access.providers.isSome:
          named(
            sc.arm_lcn_Ap_provider_access.providers.get, "provider-access providers"
          )
      of LcnApScopeKind.lcn_Ap_runtime_control:
        if sc.arm_lcn_Ap_runtime_control.targets.isSome:
          named(sc.arm_lcn_Ap_runtime_control.targets.get, "runtime-control targets")
      of LcnApScopeKind.lcn_Ap_module_execution:
        named(sc.arm_lcn_Ap_module_execution.targets, "module-execution targets")
      of LcnApScopeKind.lcn_Ap_permission, LcnApScopeKind.lcn_Ap_remote_trust,
          LcnApScopeKind.lcn_Ap_remote_use, LcnApScopeKind.lcn_Ap_admission:
        discard

  if dc.policy.kind == LcnDcPolicyKind.Capability_authority:
    for i, r in dc.policy.arm_Capability_authority.rules:
      rule = "policy.rules[" & $i & "] ("
      case r.kind
      of LcnApRuleKind.lcn_Ap_allow:
        rule.add("allow, ")
        named(r.arm_lcn_Ap_allow.subject, "subject")
        named(r.arm_lcn_Ap_allow.scopes)
      of LcnApRuleKind.lcn_Ap_deny:
        discard
      of LcnApRuleKind.lcn_Ap_issue:
        rule.add("issue, ")
        named(r.arm_lcn_Ap_issue.subject, "subject")
        named(r.arm_lcn_Ap_issue.targets, "targets")
        named(r.arm_lcn_Ap_issue.scopes)
      of LcnApRuleKind.lcn_Ap_revoke:
        rule.add("revoke, ")
        named(r.arm_lcn_Ap_revoke.subject, "subject")
        named(r.arm_lcn_Ap_revoke.targets, "targets")
      of LcnApRuleKind.lcn_Ap_inspect:
        rule.add("inspect, ")
        named(r.arm_lcn_Ap_inspect.subject, "subject")
        if r.arm_lcn_Ap_inspect.grants.isSome:
          named(r.arm_lcn_Ap_inspect.grants.get, "grants")
        if r.arm_lcn_Ap_inspect.audit.isSome:
          named(r.arm_lcn_Ap_inspect.audit.get, "audit")
  found

proc checkNames(dc: LcnDaemonConfig): Result[void, string] =
  ## Check 2: reserved names and strategies.
  let pm = dc.package_manager.isSome
  var operator = initHashSet[string]()
  for m in dc.modules.get(@[]):
    let what = "modules: instance " & m.instance
    if m.instance.isReservedInstance:
      return err(what & " uses a reserved instance id")
    if m.module.isReservedModule:
      return err(what & " uses the reserved module name " & m.module)
    if m.module.startsWith(SystemPrefix):
      # [G490] Only logosd's own composition writes a `logos_` module.
      return err(what & " uses the reserved module-name prefix " & SystemPrefix)
    if m.implementation.isStatic:
      # [G293] logosd registers no operator binding.
      return err(
        what & " is direct_static; logosd hosts operator modules as direct_dynamic, " &
          "hosted_dynamic or package"
      )
    if m.implementation.isPackageBacked and not pm:
      return
        err(what & " uses package selection, which requires a package_manager section")
    operator.incl(m.instance)
  for d in dc.declarations.get(@[]):
    let what = "declarations: module " & d.module
    if d.module.isReservedModule:
      return err(what & " uses a reserved module name")
    if d.module.startsWith(SystemPrefix):
      # [G490]
      return err(what & " uses the reserved module-name prefix " & SystemPrefix)
    if d.implementation.isStatic:
      return err(
        what & " is direct_static; logosd hosts operator modules as direct_dynamic, " &
          "hosted_dynamic or package"
      )
    if d.implementation.isPackageBacked and not pm:
      return
        err(what & " uses package selection, which requires a package_manager section")
  # [G491] The composed Package Manager may be ordered against: an operator
  # module can then be started after it.
  for o in dc.ordering.get(@[]):
    for id in [o.prerequisite, o.dependent]:
      if id notin operator and not (pm and id == PmInstance):
        return err("ordering: " & id & " is not an operator instance in modules")
  var sources = initHashSet[string]()
  for t in dc.state_transfers.get(@[]):
    # [I96; G306] A transfer is between operator instances: logosd's own
    # (and the Loader) keep their state where they are.
    for id in [t.`from`, t.to]:
      if id.isReservedInstance:
        return err(
          "state_transfers: " & t.`from` & " to " & t.to & " names the system instance " &
            id
        )
    sources.incl(t.`from`)
  if dc.orchestration.isSome:
    let o = dc.orchestration.get
    var seen = initHashSet[string]()
    for id in o.start.get(@[]):
      if id in sources:
        # [I96] The transfer retires its source at this start.
        return err(
          "orchestration.start: " & id & " is a state_transfers source, retired at start"
        )
      if pm and id == PmInstance:
        # [G491] logosd starts it itself, after the operator's list.
        return err(
          "orchestration.start: " & PmInstance &
            " is started by logosd itself; it is not listed here"
        )
      if id notin operator:
        return
          err("orchestration.start: " & id & " is not an operator instance in modules")
      if seen.containsOrIncl(id):
        return err("orchestration.start lists " & id & " twice")
    for v in o.overrides.get(@[]):
      if v.instance notin operator and v.instance notin [CtlInstance, AuthorityInstance] and
          not (pm and v.instance == PmInstance):
        return err(
          "orchestration.overrides: " & v.instance &
            " is neither an operator instance nor logosctl, authority or package_manager"
        )
  if dc.permissions.isSome and dc.permissions.get.initial.isSome:
    for e in dc.permissions.get.initial.get:
      if e.module.isReservedModule or e.instance.get("").isReservedInstance:
        return err(
          "permissions.initial: an entry names a system instance or module " &
            "(logosd provisions those itself)"
        )
  var definedPrograms = initHashSet[string]()
  if dc.runtime.host_programs.isSome:
    let progs = dc.runtime.host_programs.get
    if progs.len == 0:
      return err("runtime.host_programs is present but empty")
    for p in progs:
      let what = "runtime.host_programs " & p.name
      if definedPrograms.containsOrIncl(p.name):
        return err("runtime.host_programs names " & p.name & " twice")
      ?checkProgramFile(what, p.path)
      if p.env.isSome:
        if p.env.get.len == 0:
          return err(what & ": env is present but empty")
        var envSeen = initHashSet[string]()
        for n in p.env.get:
          if '=' in n or envSeen.containsOrIncl(n):
            return err(what & ": env names " & n & " badly or twice")
      when not (defined(macosx) and not defined(ios)):
        if p.disclaim_responsibility.get(false):
          return err(what & ": disclaim_responsibility is macOS only")
  if dc.host_program_assignments.isSome:
    let assigns = dc.host_program_assignments.get
    if assigns.len == 0:
      return err("host_program_assignments is present but empty")
    for e in assigns:
      if e.module.isReservedModule or e.module.startsWith(SystemPrefix):
        return err(
          "host_program_assignments: module " & e.module &
            " uses a reserved module name or prefix"
        )
      if e.instance.isSome and e.instance.get.isReservedInstance:
        return err(
          "host_program_assignments: instance " & e.instance.get &
            " uses a reserved instance id"
        )
      if e.program notin definedPrograms:
        return err(
          "host_program_assignments names program " & e.program &
            ", which runtime.host_programs does not define"
        )
  if dc.host_channels.isSome:
    let chans = dc.host_channels.get
    if chans.len == 0:
      return err("host_channels is present but empty")
    when not defined(posix):
      return err("host_channels is only supported on POSIX platforms")
    else:
      let isV3 =
        dc.permissions.isSome and dc.permissions.get.profile.isSome and
        dc.permissions.get.profile.get.kind == LcnDcPermissionsProfileChoiceKind.Case2
      for e in chans:
        if not isValidHostChannelName(e.name):
          return
            err("host_channels entry name must be 1..64 bytes matching [a-z0-9._-]")
        if e.module.isReservedModule or e.module.startsWith(SystemPrefix):
          return err(
            "host_channels: module " & e.module &
              " uses a reserved module name or prefix"
          )
        if e.target_module.isReservedModule or e.target_module.startsWith(SystemPrefix):
          return err(
            "host_channels: target_module " & e.target_module &
              " uses a reserved module name or prefix"
          )
        if e.instance.isSome and e.instance.get.isReservedInstance:
          return err(
            "host_channels: instance " & e.instance.get & " uses a reserved instance id"
          )
        if e.target_instance.isSome and e.target_instance.get.isReservedInstance:
          return err(
            "host_channels: target_instance " & e.target_instance.get &
              " uses a reserved instance id"
          )
        let sameInst =
          (e.instance.isNone and e.target_instance.isNone) or (
            e.instance.isSome and e.target_instance.isSome and
            e.instance.get == e.target_instance.get
          )
        if e.module == e.target_module and sameInst:
          return
            err("host_channels entry " & e.name & " cannot connect a module to itself")
        if e.require_display.get(false) and not isV3:
          return err(
            "host_channels entry " & e.name &
              " sets require_display, which requires permissions.profile " & ProfileV3
          )
  if dc.resource_folders.isSome:
    let folders = dc.resource_folders.get
    if folders.len == 0:
      return err("resource_folders is present but empty")
    for e in folders:
      if e.module.isReservedModule or e.module.startsWith(SystemPrefix):
        return err(
          "resource_folders: module " & e.module &
            " uses a reserved module name or prefix"
        )
      if e.instance.isSome and e.instance.get.isReservedInstance:
        return err(
          "resource_folders: instance " & e.instance.get & " uses a reserved instance id"
        )
      if not isNormalizedAbsPath(e.path) or e.path == "/":
        return err(
          "resource_folders for " & e.module &
            ": path must be a normalized absolute non-root path"
        )
  ok()

func toPreparation*(p: LcnDcPreparation): Preparation =
  ## [IMPL-DECISION G568] The daemon's rule as P7's type (DECISIONS G562): an
  ## absent field is the empty value core reads as "none".
  result = Preparation(
    module: p.module.get(""),
    instance: p.instance.get(""),
    methodName: p.`method`,
    request: p.request.get(@[]),
    deadlineMs: int64(p.deadline_ms),
  )
  if p.contract.isSome:
    result.contract = p.contract.get.schema_root
  if p.undo.isSome:
    let u = p.undo.get
    result.undo = Opt.some(
      PreparationUndo(
        methodName: u.`method`,
        request: u.request.get(@[]),
        deadlineMs: int64(u.deadline_ms),
      )
    )

proc preparationContract*(dc: LcnDaemonConfig, e: Preparation): Opt[seq[byte]] =
  ## [IMPL-DECISION G568] The contract root the orchestrator's grant names for
  ## an entry (`compose.systemRules`): the entry's own; else, for an instance,
  ## its `primary_contract` in `modules`; else the first `primary_contract` its
  ## module has in `modules` or `declarations`. None: the module's primary
  ## contract is not known before it runs.
  if e.contract.len > 0:
    return Opt.some(e.contract)
  var module = e.module
  for m in dc.modules.get(@[]):
    if e.instance.len > 0 and m.instance == e.instance:
      if m.primary_contract.isSome:
        return Opt.some(m.primary_contract.get.schema_root)
      module = m.module
  if module.len == 0:
    return Opt.none(seq[byte])
  for m in dc.modules.get(@[]):
    if m.module == module and m.primary_contract.isSome:
      return Opt.some(m.primary_contract.get.schema_root)
  for d in dc.declarations.get(@[]):
    if d.module == module and d.primary_contract.isSome:
      return Opt.some(d.primary_contract.get.schema_root)
  Opt.none(seq[byte])

proc preparationExtraContracts*(
    dc: LcnDaemonConfig, e: Preparation, primaryRoot: seq[byte]
): seq[seq[byte]] =
  ## Additional contract roots (`implements` and `extends`) declared by the
  ## prepared module/instance, deduplicated against `primaryRoot`. `describe_provider`
  ## requires `discover` on every contract a provider declares (e.g. `storage_module`
  ## implementing `lcn.storage_fetch`), so S2 grants `discover` on these too.
  proc collect(
      dst: var seq[seq[byte]], impls, exts: Opt[seq[SchemaCommitment]], skip: seq[byte]
  ) =
    for list in [impls, exts]:
      for c in list.get(@[]):
        if c.schema_root != skip and c.schema_root notin dst:
          dst.add(c.schema_root)

  var module = e.module
  for m in dc.modules.get(@[]):
    if e.instance.len > 0 and m.instance == e.instance:
      collect(result, m.implements, m.extends, primaryRoot)
      return
  if module.len == 0:
    return
  for m in dc.modules.get(@[]):
    if m.module == module:
      collect(result, m.implements, m.extends, primaryRoot)
  for d in dc.declarations.get(@[]):
    if d.module == module:
      collect(result, d.implements, d.extends, primaryRoot)

proc checkPreparations(dc: LcnDaemonConfig): Result[PrepSettings, string] =
  ## [IMPL-DECISION G568] `stop_deadlines`' system names (the host checks the
  ## rest when the composed configuration is parsed), and
  ## `orchestration.preparations` and `prepare_grace_ms`: core's
  ## `validatePreparations`, the one check P7 applies again (DECISIONS G562), so
  ## a bad entry shows at `daemon config check`, then logosd's own rules.
  for d in dc.stop_deadlines.get(@[]):
    let module = d.module.get("")
    if d.instance.get("").isReservedInstance or module.isReservedModule or
        module.startsWith(SystemPrefix):
      return err(
        "stop_deadlines: an entry names a system instance or module " &
          "(logosd's own take runtime.stop_deadline_ms)"
      )
  var s = PrepSettings(graceMs: DefaultPrepareGraceMs)
  if dc.orchestration.isNone:
    return ok(s)
  let o = dc.orchestration.get
  if o.prepare_grace_ms.isSome:
    s.graceMs = int64(o.prepare_grace_ms.get)
    validatePrepareGrace(s.graceMs).isOkOr:
      return err("orchestration.prepare_grace_ms: " & error)
  for p in o.preparations.get(@[]):
    s.entries.add(toPreparation(p))
  validatePreparations(s.entries).isOkOr:
    return err("orchestration.preparations: " & error)
  var operator = initHashSet[string]()
  for m in dc.modules.get(@[]):
    operator.incl(m.instance)
  let authority = dc.policy.kind == LcnDcPolicyKind.Capability_authority
  for e in s.entries:
    if e.instance.isReservedInstance or e.module.isReservedModule or
        e.module.startsWith(SystemPrefix):
      return err(
        "orchestration.preparations: " & e.entryName &
          " is logosd's own; only operator modules are prepared"
      )
    if e.instance.len > 0 and e.instance notin operator:
      return err(
        "orchestration.preparations: " & e.instance &
          " is not an operator instance in modules"
      )
    if authority and preparationContract(dc, e).isNone:
      return err(
        "orchestration.preparations: the preparation of " & e.entryName &
          " names no contract, and its module has no primary_contract in modules " &
          "or declarations: logosd's grant to the orchestrator names the contract"
      )
  ok(s)

func presetResolverLimits*(): LcnPmResolverLimits =
  ## [G399] logosd's preset, as `lcn.pm_resolver_limits`.
  LcnPmResolverLimits(
    partial_closure_names: PresetPartialClosureNames,
    dependency_depth: PresetDependencyDepth,
    candidates_per_name: PresetCandidatesPerName,
    assignment_attempts: PresetAssignmentAttempts,
  )

func isHosted(m: LcnAppModule): bool =
  m.implementation.kind in {
    LcnAppImplementationKind.Process_hosted_dynamic,
    LcnAppImplementationKind.Sandbox_hosted_dynamic,
  }

proc pmInputBytes(
    p: LcnDcPackageManager, trust: TrustFileState, limits: LcnPmResolverLimits
): Result[seq[byte], string] =
  ## [G399] The instance's `lcn.pm_input`: the section's bindings, catalog and
  ## bounds, the resolver limits it names or the preset, and the trust state's
  ## deterministic v2 bytes.
  let trustBytes = trust.file.encode.valueOr:
    return err("the trust file does not encode: " & error)
  var entries: seq[CborEntry] = @[
    (cbor("format"), cbor(PmInputFormat)),
    (cbor("trust"), cbor(trustBytes)),
    (cbor("resolver_limits"), toCbor(limits)),
  ]
  for (k, v) in toCbor(p).entries:
    let name = k.getText.get("")
    if name in ["storage", "catalog", "limits"]:
      entries.add((k, v))
  ok(encodeCbor(cborMap(entries)))

proc checkPackageManager(
    dc: LcnDaemonConfig, trust: TrustFileState
): Result[Opt[PmSettings], string] =
  ## [IMPL-DECISION G399, G491] Check 2's `package_manager` part: logosd composes
  ## the instance itself (`PmInstance`, hosted, C1), so the section names its state
  ## assignment and, optionally, its artifact; its bindings' providers are operator
  ## entries, all `hosted_dynamic`, so no archive enters logosd's process (C1); then
  ## the composed `lcn.pm_input` passes the Package Manager's own decoder, which
  ## checks the bindings, the catalog, the bounds, the resolver limits and the trust
  ## bytes again (ruling C4). Each refusal names the field and quotes no bytes.
  if dc.package_manager.isNone:
    return ok(Opt.none(PmSettings))
  let p = dc.package_manager.get
  var byId = initTable[string, LcnAppModule]()
  for m in dc.modules.get(@[]):
    byId[m.instance] = m
  if p.artifact.isSome and not isAbsolute(p.artifact.get.local_path):
    return err("package_manager.artifact.local_path must be an absolute path")
  if p.artifact.isSome and p.artifact.get.id != PmModule:
    # [IMPL-DECISION G505] An override is the same library at another place or
    # build: the Runtime adopts a new hash for the composed instance, never a
    # new id.
    return err(
      "package_manager.artifact.id must be " & PmModule & ", the companion library's id"
    )
  if p.storage.len == 0:
    return err("package_manager.storage holds no binding")
  var names = initHashSet[string]()
  var providers: seq[string]
  var catalogProvider = ""
  for b in p.storage:
    let w = "package_manager.storage: binding " & b.binding
    if names.containsOrIncl(b.binding):
      return err(w & " is named twice")
    if b.instance == PmInstance:
      # [G491] The reserved id is never an operator entry, so the next check
      # would refuse it too; this one says why.
      return err(w & " names the Package Manager's own instance")
    if b.instance notin byId:
      return err(w & ": " & b.instance & " is not an entry of modules")
    if not byId.getOrDefault(b.instance).isHosted:
      return err(w & ": " & b.instance & " is not hosted_dynamic")
    providers.add(b.instance)
    if b.binding == p.catalog.storage:
      catalogProvider = b.instance
  if p.catalog.storage notin names:
    return
      err("package_manager.catalog.storage: " & p.catalog.storage & " is not a binding")
  let origin = (if p.resolver_limits.isSome: loOperator else: loPreset)
  let limits = p.resolver_limits.get(presetResolverLimits())
  let bytes = ?pmInputBytes(p, trust, limits)
  let checked = decodePmInput(bytes).valueOr:
    return err("package_manager: " & error)
  let placement =
    if p.placement.isSome and
        p.placement.get.kind == LcnDcPackageManagerPlacementChoiceKind.Sandbox:
      "sandbox"
    else:
      "process"
  ok(
    Opt.some(
      PmSettings(
        instance: PmInstance,
        state: p.state,
        artifact: p.artifact,
        placement: placement,
        input: bytes,
        providers: providers,
        resolverLimits: checked.resolverLimits,
        limitsOrigin: origin,
        allowRuntimePins: p.allow_runtime_pins.get(false),
        catalogProvider: catalogProvider,
        readers: p.readers.get(@[]),
      )
    )
  )

func pmStartLine*(s: PmSettings): string =
  ## [G399; ruling C3] The start's log line: the resolver limits it composed
  ## and where they came from. For the operator's log only: protected policy
  ## input never reaches an error a caller sees (PM l.1514).
  let l = s.resolverLimits
  "package_manager: " & s.instance & " gets resolver limits partial_closure_names " &
    $l.names & ", dependency_depth " & $l.depth & ", candidates_per_name " &
    $l.candidates & ", assignment_attempts " & $l.attempts & " (" & $s.limitsOrigin & ")"

proc checkGates(
    dc: LcnDaemonConfig, trust: TrustFileState, hooksBuild: bool
): Result[HookSelection, string] =
  ## Check 3: what the development switch gates (decision 11; D27; G300).
  let development = trust.file.development
  if dc.policy.kind == LcnDcPolicyKind.Allow_all and not development:
    return err(
      "policy: allow-all needs the development switch (logosctl trust development on)"
    )
  var hooks = HookSelection()
  if dc.test_hooks.isSome:
    if not hooksBuild:
      return err("test_hooks: this logosd has no test hooks")
    if not development:
      return err("test_hooks: needs the development switch")
    hooks.ctlCommandDelayMs = dc.test_hooks.get.ctl_command_delay_ms
    hooks.loaderFailureAfterMs = dc.test_hooks.get.loader_failure_after_ms
    hooks.loaderFailureOnFile = dc.test_hooks.get.loader_failure_on_file
    hooks.diagnostics = dc.test_hooks.get.diagnostics
    hooks.prepareUnavailable = dc.test_hooks.get.prepare_unavailable.get(false)
  ok(hooks)

proc checkCtl(dc: LcnDaemonConfig): Result[CtlSettings, string] =
  var c = CtlSettings(workers: DefaultWorkers, idleTimeoutMs: DefaultIdleTimeoutMs)
  if dc.ctl.isNone:
    return ok(c)
  let x = dc.ctl.get
  if x.socket_dir.isSome:
    if not isAbsolute(x.socket_dir.get):
      return err("ctl.socket_dir must be an absolute path")
    c.socketDir = x.socket_dir.get
  if x.workers.isSome:
    let w = int(x.workers.get)
    if w < 1 or w > MaxWorkers:
      return err("ctl.workers must be 1 to 32")
    c.workers = w
  if x.idle_timeout_ms.isSome:
    let t = int(x.idle_timeout_ms.get)
    if t < MinIdleTimeoutMs or t > MaxIdleTimeoutMs:
      return err("ctl.idle_timeout_ms must be 100 to 600000")
    c.idleTimeoutMs = t
  ok(c)

proc checkCli(dc: LcnDaemonConfig): Result[CliSettings, string] =
  ## [G344] The lcn_call instance's settings, with their defaults.
  var c = CliSettings(
    workers: DefaultCliWorkers,
    streams: DefaultCliStreams,
    idleTimeoutMs: DefaultIdleTimeoutMs,
    routeIdleMs: DefaultRouteIdleMs,
  )
  if dc.cli.isNone:
    return ok(c)
  let x = dc.cli.get
  if x.artifact.isSome:
    if not isAbsolute(x.artifact.get.local_path):
      return err("cli.artifact.local_path must be an absolute path")
    if x.artifact.get.id != LcnCallArtifactId:
      # [IMPL-DECISION G505] As for `package_manager.artifact`: a new hash is
      # adopted, a new id never.
      return err(
        "cli.artifact.id must be " & LcnCallArtifactId & ", the companion library's id"
      )
    c.artifact = x.artifact
  if x.socket_dir.isSome:
    if not isAbsolute(x.socket_dir.get):
      return err("cli.socket_dir must be an absolute path")
    c.socketDir = x.socket_dir.get
  if x.workers.isSome:
    c.workers = int(x.workers.get)
    if c.workers < 1 or c.workers > MaxWorkers:
      return err("cli.workers must be 1 to 32")
  if x.streams.isSome:
    c.streams = int(x.streams.get)
    if c.streams < 1 or c.streams > MaxCliStreams:
      return err("cli.streams must be 1 to 64")
  if x.idle_timeout_ms.isSome:
    c.idleTimeoutMs = int(x.idle_timeout_ms.get)
    if c.idleTimeoutMs < MinIdleTimeoutMs or c.idleTimeoutMs > MaxIdleTimeoutMs:
      return err("cli.idle_timeout_ms must be 100 to 600000")
  if x.route_idle_ms.isSome:
    c.routeIdleMs = int(x.route_idle_ms.get)
    if c.routeIdleMs < MinRouteIdleMs or c.routeIdleMs > MaxRouteIdleMs:
      return err("cli.route_idle_ms must be 1000 to 86400000")
  ok(c)

proc checkPackageNames(
    names: Opt[seq[string]], what: string
): Result[seq[string], string] =
  var seen = initHashSet[string]()
  for n in names.get(@[]):
    if seen.containsOrIncl(n):
      return err(what & " names " & n & " twice")
  if seen.len > MaxViewsPackages:
    return err(what & " names more than " & $MaxViewsPackages & " packages")
  ok(names.get(@[]))

proc checkInProcess(x: LcnDcUiViews, c: var UiViewsSettings): Result[void, string] =
  ## [G1050; Fable's ruling on the QML write hole, point 5] A view in the
  ## shell's process is not confined: it can do what the person can, such as
  ## read and write their files, start programs and reach the network. A
  ## built-in app is marked by its name, which no package may take (G984). A
  ## package is marked with its signer's key, so another publisher's package of
  ## the same name is never marked.
  var builtin = initHashSet[string]()
  for b in c.builtinApps:
    builtin.incl(b.app)
  for n in c.inProcess:
    if n notin builtin:
      return err(
        "ui_views.in_process names " & n &
          ", which is no built-in app; a package is marked in " &
          "ui_views.in_process_packages, with its signer's key"
      )
  let xs = x.in_process_packages.get(@[])
  if xs.len > MaxViewsPackages:
    return err(
      "ui_views.in_process_packages names more than " & $MaxViewsPackages & " packages"
    )
  var seen = initHashSet[string]()
  for e in xs:
    if seen.containsOrIncl(e.package):
      return err("ui_views.in_process_packages names " & e.package & " twice")
    if e.package in builtin:
      return err(
        "ui_views.in_process_packages names " & e.package &
          ", a built-in app's name; ui_views.in_process marks a built-in app"
      )
    if e.signer.len != PackageSignerKeyLen:
      return err(
        "ui_views.in_process_packages: " & e.package & "'s signer is not a " &
          $PackageSignerKeyLen & "-byte public key"
      )
    c.inProcessPackages.add(InProcessPackage(package: e.package, signer: e.signer))
  ok()

proc checkRoots(xs: seq[seq[byte]], what: string): Result[void, string] =
  if xs.len > MaxIntentsRoots:
    return err(what & " holds more than " & $MaxIntentsRoots & " roots")
  var seen = initHashSet[seq[byte]]()
  for x in xs:
    if x.len != 32:
      return err(what & " holds a root that is not 32 bytes")
    if seen.containsOrIncl(x):
      return err(what & " holds a root twice")
  ok()

proc checkBuiltinApps(
    dc: LcnDaemonConfig, xs: seq[LcnDcBuiltinApp], c: var UiViewsSettings
): Result[void, string] =
  ## [G984; Fable's basecamp-builtin-backends ruling, item 2] Each built-in
  ## app's backend is a hosted_dynamic `modules` entry, not package-backed and
  ## not reserved; each app and each backend appears once; its view's id is
  ## logosd's and no `modules` entry takes it.
  if xs.len > MaxBuiltinApps:
    return err("ui_views.builtin_apps names more than " & $MaxBuiltinApps & " apps")
  var apps, backends, pairs = initHashSet[string]()
  for b in xs:
    let what = "ui_views.builtin_apps: " & b.app
    if apps.containsOrIncl(b.app):
      return err("ui_views.builtin_apps names the app " & b.app & " twice")
    if backends.containsOrIncl(b.backend):
      return err("ui_views.builtin_apps names the backend " & b.backend & " twice")
    if b.backend.isReservedInstance:
      return err(what & ": its backend " & b.backend & " is a reserved instance id")
    # [Fable's Stage 2 review] S20 gives a built-in app's view its backend's
    # whole contract: never the intents module's, whose presenter methods are
    # basecamp_shell's alone.
    if c.intents.isSome and b.backend == c.intents.get.instance:
      return
        err(what & ": its backend " & b.backend & " is ui_views.intents's instance")
    if b.contract_root.len != 32:
      return err(what & ": contract_root must be 32 bytes")
    var entry = Opt.none(LcnAppModule)
    for m in dc.modules.get(@[]):
      if m.instance == b.backend:
        entry = Opt.some(m)
    if entry.isNone:
      return err(what & ": its backend " & b.backend & " is not a modules entry")
    case entry.get.implementation.kind
    of LcnAppImplementationKind.Process_hosted_dynamic,
        LcnAppImplementationKind.Sandbox_hosted_dynamic:
      discard
    of LcnAppImplementationKind.Process_package,
        LcnAppImplementationKind.Sandbox_package:
      return err(
        what & ": its backend " & b.backend &
          " is package-backed; a built-in app's backend is a deployment module"
      )
    else:
      return err(what & ": its backend " & b.backend & " is not hosted_dynamic")
    # [G1038; Fable's basecamp-ui review, question 4] Absent or different: the
    # Runtime's record of the backend expects only what its entry states, so
    # with no primary_contract there S20's route by contract_root has no
    # candidate.
    if entry.get.primary_contract.isNone:
      return err(
        what & ": its backend's modules entry states no primary_contract; " &
          "contract_root is not its backend's primary contract"
      )
    if entry.get.primary_contract.get.schema_root != b.contract_root:
      return err(what & ": contract_root is not its backend's primary contract")
    let pair = builtinPairOf(b.app)
    if pairs.containsOrIncl(pair):
      return err(what & ": its pair id is another built-in app's; rename one")
    let view = builtinViewOf(pair)
    for m in dc.modules.get(@[]):
      if m.instance == view:
        return err(what & ": the modules entry " & view & " takes its view's id")
    c.builtinApps.add(
      BuiltinApp(
        app: b.app,
        backend: b.backend,
        module: entry.get.module,
        root: b.contract_root,
        pair: pair,
        view: view,
      )
    )
  ok()

proc checkUiViews(dc: LcnDaemonConfig): Result[Opt[UiViewsSettings], string] =
  ## [G967 on] The optional `ui_views` section.
  if dc.ui_views.isNone:
    return ok(Opt.none(UiViewsSettings))
  let x = dc.ui_views.get
  var c = UiViewsSettings(
    idleTimeoutMs: DefaultIdleTimeoutMs, autoStart: x.auto_start.get(false)
  )
  if x.artifact.isSome:
    if not isAbsolute(x.artifact.get.local_path):
      return err("ui_views.artifact.local_path must be an absolute path")
    if x.artifact.get.id != BasecampViewArtifactId:
      return err(
        "ui_views.artifact.id must be " & BasecampViewArtifactId &
          ", the companion library's id"
      )
    c.artifact = x.artifact
  if x.socket_dir.isSome:
    if not isAbsolute(x.socket_dir.get):
      return err("ui_views.socket_dir must be an absolute path")
    c.socketDir = x.socket_dir.get
  if x.idle_timeout_ms.isSome:
    c.idleTimeoutMs = int(x.idle_timeout_ms.get)
    if c.idleTimeoutMs < MinIdleTimeoutMs or c.idleTimeoutMs > MaxIdleTimeoutMs:
      return err("ui_views.idle_timeout_ms must be 100 to 600000")
  c.systemPackages = ?checkPackageNames(x.system_packages, "ui_views.system_packages")
  c.inProcess = ?checkPackageNames(x.in_process, "ui_views.in_process")
  if x.intents.isSome:
    let i = x.intents.get
    if i.instance.isReservedInstance:
      return
        err("ui_views.intents.instance " & i.instance & " is a reserved instance id")
    if i.contract_root.len != 32:
      return err("ui_views.intents.contract_root must be 32 bytes")
    if i.presenter_methods.len == 0:
      return err("ui_views.intents.presenter_methods names no method")
    ?checkRoots(i.presenter_methods, "ui_views.intents.presenter_methods")
    ?checkRoots(i.presenter_events.get(@[]), "ui_views.intents.presenter_events")
    # [Fable's ruling on the shell's own intents, (D)] Present, it names at least
    # one method, and none the presenter list already holds.
    if i.requester_methods.isSome:
      if i.requester_methods.get.len == 0:
        return err("ui_views.intents.requester_methods names no method")
      ?checkRoots(i.requester_methods.get, "ui_views.intents.requester_methods")
      for r in i.requester_methods.get:
        if r in i.presenter_methods:
          return err(
            "ui_views.intents.requester_methods names a root presenter_methods holds"
          )
    var module = Opt.none(string)
    var states = false
    for m in dc.modules.get(@[]):
      if m.instance == i.instance:
        module = Opt.some(m.module)
        if m.primary_contract.isSome and
            m.primary_contract.get.schema_root == i.contract_root:
          states = true
        for c in m.implements.get(@[]):
          if c.schema_root == i.contract_root:
            states = true
    # [Fable's Stage 2 review, fix 8] The instance is a `modules` entry: S21,
    # which keeps its configuration the deployment's, exists only then (G985,
    # condition 1). Managed mode writes the entry.
    if module.isNone:
      return err(
        "ui_views.intents.instance " & i.instance & " is not a modules entry; " &
          "its presenter and requesters are configured there"
      )
    # [IMPL; basecamp-ui's finding] The entry states contract_root, as its
    # primary contract or one it implements: the Runtime's record of the
    # instance expects only what the entry states, so a route by that root
    # would have no candidate and the shell's first call would fail.
    if not states:
      return err(
        "ui_views.intents.contract_root is not a contract the modules entry " &
          i.instance & " states (its primary_contract or implements)"
      )
    c.intents = Opt.some(
      IntentsTarget(
        instance: i.instance,
        root: i.contract_root,
        methods: i.presenter_methods,
        events: i.presenter_events.get(@[]),
        requester: i.requester_methods.get(@[]),
        module: module,
      )
    )
  ?checkBuiltinApps(dc, x.builtin_apps.get(@[]), c)
  ?checkInProcess(x, c)
  ok(Opt.some(c))

proc checkAudit(
    dc: LcnDaemonConfig, checkKey: bool
): Result[Opt[StoreSettings], string] =
  ## Check 4: the evidence store needs the key; the key, its kid and the
  ## Runtime id match the binding (batch E 19).
  if dc.call_audit.isNone:
    return ok(Opt.none(StoreSettings))
  let a = dc.call_audit.get
  if a.evidence.isSome and checkKey:
    let e = a.evidence.get
    checkEvidenceKey(e.secret_key_file, e.kid, dc.runtime.runtime_instance_id).isOkOr:
      return err("call_audit.evidence: " & error)
  if a.store.isNone:
    return ok(Opt.none(StoreSettings))
  if a.evidence.isNone:
    return err("call_audit.store needs call_audit.evidence")
  let s = a.store.get
  var r = StoreSettings(
    maxRecords: DefaultStoreRecords,
    maxAgeDays: DefaultStoreAgeDays,
    queue: DefaultStoreQueue,
  )
  if s.max_records.isSome:
    r.maxRecords = int(s.max_records.get)
    if r.maxRecords < 1 or r.maxRecords > MaxStoreRecords:
      return err("call_audit.store.max_records must be 1 to 100000000")
  if s.max_age_days.isSome:
    r.maxAgeDays = int(s.max_age_days.get)
    if r.maxAgeDays < 1 or r.maxAgeDays > MaxStoreAgeDays:
      return err("call_audit.store.max_age_days must be 1 to 3650")
  if s.queue.isSome:
    r.queue = int(s.queue.get)
    if r.queue < MinStoreQueue or r.queue > MaxStoreQueue:
      return err("call_audit.store.queue must be 16 to 1048576")
  ok(Opt.some(r))

func isUuidV4*(s: string): bool =
  ## [SPEC RUNTIME l.2592-2593] A lowercase canonical UUID version 4 (RFC
  ## 9562): 8-4-4-4-12 lowercase hex digits, version 4, variant `10`.
  if s.len != 36:
    return false
  for i, c in s:
    if i in [8, 13, 18, 23]:
      if c != '-':
        return false
    elif c notin {'0' .. '9', 'a' .. 'f'}:
      return false
  s[14] == '4' and s[19] in {'8', '9', 'a', 'b'}

func isRemoteNodeName*(s: string): bool =
  ## [G418; 5-7a plan §3.15] Lowercase letters, digits and `-`, 1..63 bytes,
  ## starting with a lowercase letter (and never the built-in `local`).
  if s.len == 0 or s.len > 63 or s == "local" or s[0] notin {'a' .. 'z'}:
    return false
  for c in s:
    if c notin {'a' .. 'z', '0' .. '9', '-'}:
      return false
  true

proc parseHostPort*(s: string): Result[(string, uint16), string] =
  ## [G418] Parses `HOST:PORT` or `[IPV6]:PORT` with port in 1..65535.
  if s.len == 0:
    return err("empty address")
  var host, portText: string
  if s[0] == '[':
    let closeIdx = s.find(']')
    if closeIdx < 2 or closeIdx + 2 > s.len or s[closeIdx + 1] != ':':
      return err("expected [HOST]:PORT")
    host = s[1 ..< closeIdx]
    portText = s[closeIdx + 2 .. ^1]
  else:
    let colon = s.rfind(':')
    if colon <= 0 or colon == s.high:
      return err("expected HOST:PORT")
    if s.find(':') != colon:
      return err("IPv6 addresses must be bracketed as [HOST]:PORT")
    host = s[0 ..< colon]
    portText = s[colon + 1 .. ^1]
  if host.len == 0 or host.len > 255:
    return err("host must be 1..255 bytes")
  for c in host:
    if c <= ' ' or c == '\x7F':
      return err("host contains whitespace or control characters")
  if portText.len == 0 or portText.len > 5:
    return err("port must be 1..65535")
  var port = 0
  for c in portText:
    if c notin {'0' .. '9'}:
      return err("port must be digits (1..65535)")
    port = port * 10 + (ord(c) - ord('0'))
  if port < 1 or port > 65535:
    return err("port must be 1..65535")
  ok((host, uint16(port)))

proc withRemoteNode*(
    dc: LcnDaemonConfig,
    name, runtimeId, host: string,
    port: uint16,
    profile = "logos.remote.tls-tcp",
    admission = Opt.none(RemoteNodeAdmission),
): Result[LcnDaemonConfig, string] =
  ## [G418; 5-7a plan §3.15; D33] Returns `dc` with `remote.nodes` extended by
  ## `(name, runtimeId, host, port, profile, admission)`. Refuses when
  ## `remote.enabled` is off, `name` is invalid/reserved/duplicate, or
  ## `runtimeId` is invalid/own id.
  if name == "local":
    return err("remote.nodes: node name \"local\" is reserved")
  if not isRemoteNodeName(name):
    return err(
      "remote.nodes: node name \"" & name &
        "\" must be lowercase letters, digits and '-' (starting with a letter)"
    )
  if not isUuidV4(runtimeId):
    return err(
      "remote.nodes: node \"" & name &
        "\" runtime_instance_id must be a lowercase UUID version 4"
    )
  if runtimeId == dc.runtime.runtime_instance_id:
    return err("remote.nodes: node \"" & name & "\" names this Runtime")
  if dc.remote.isNone or not dc.remote.get.enabled:
    return err("daemon-config has remote disabled; enable remote.enabled first")
  var next = dc
  var rem = next.remote.get
  var list = rem.nodes.get(@[])
  for existing in list:
    if existing.name == name:
      return err("remote.nodes already has a node named \"" & name & "\"")
  var admOpt = Opt.none(LcnDcExportReference)
  if admission.isSome:
    let a = admission.get
    admOpt = Opt.some(
      LcnDcExportReference(
        listener: LcnRtRemoteListenerAddress(
          kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
          arm_lcn_Rt_tls_tcp_runtime_address:
            LcnRtTlsTcpRuntimeAddress(host: a.host, port: a.port, profile: profile),
        ),
        provider: a.provider,
      )
    )
  list.add(
    LcnDcRemoteNode(
      name: name,
      endpoint: LcnDcRemoteEndpoint(
        runtime_instance_id: Opt.some(runtimeId),
        address: LcnRtRemoteListenerAddress(
          kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
          arm_lcn_Rt_tls_tcp_runtime_address:
            LcnRtTlsTcpRuntimeAddress(host: host, port: port, profile: profile),
        ),
        admission: admOpt,
      ),
    )
  )
  rem.nodes = Opt.some(list)
  next.remote = Opt.some(rem)
  ok(next)

proc checkRemote*(
    dc: LcnDaemonConfig, testSigningBuild = TestSigningBuild
): Result[RemoteSettings, string] =
  ## [IMPL-DECISION G407, G410, G412, G415, G418, G355] `remote`: who signs,
  ## and with `enabled` the Runtime id the remote profiles require, a policy
  ## other than `allow-all`, the deployment's listener, export and facade
  ## records, `facade_freshness_ms`, `max_continuation_hops`, and `nodes`.
  ## `testSigningBuild` is this build's: a test passes `false` to check a
  ## packaged logosd's refusal.
  var r = RemoteSettings(
    signing: rsLogosd,
    facadeFreshnessMs: DefaultFacadeFreshnessMs,
    maxContinuationHops: DefaultMaxContinuationHops,
    openAdmission: true,
  )
  if dc.remote.isNone:
    return ok(r)
  let x = dc.remote.get
  r.enabled = x.enabled
  if x.signing.isSome:
    r.signing =
      case x.signing.get.kind
      of LcnDcRemoteSigningKind.Logosd: rsLogosd
      of LcnDcRemoteSigningKind.Key_holder: rsKeyHolder
      of LcnDcRemoteSigningKind.Process_copy: rsProcessCopy
  if r.signing == rsProcessCopy and not testSigningBuild:
    return err(
      "remote.signing \"process-copy\" is accepted only by a logosd built for tests"
    )
  if x.key_holder.isSome:
    if r.signing != rsKeyHolder:
      return err("remote.key_holder needs remote.signing \"key-holder\"")
    ?checkProgramFile("remote.key_holder", x.key_holder.get)
    r.keyHolder = x.key_holder.get
  elif r.signing == rsKeyHolder:
    return err("remote.signing \"key-holder\" needs remote.key_holder")
  if r.enabled and not isUuidV4(dc.runtime.runtime_instance_id):
    return err(
      "runtime.runtime_instance_id must be a lowercase UUID version 4 with remote.enabled"
    )
  if r.enabled and dc.policy.kind == LcnDcPolicyKind.Allow_all:
    # [G415; owner O1 = (i), 2026-11-21] allow-all would admit every
    # forwarded consumer.
    return err("policy: allow-all is refused with remote.enabled")
  if not r.enabled and (x.listeners.isSome or x.exports.isSome):
    # [G412] The records are validated as Runtime Control validates them by
    # the derived host configuration's checks (check 5).
    return err("remote.listeners and remote.exports need remote.enabled")
  if not r.enabled and x.nodes.isSome:
    return err("remote.nodes needs remote.enabled")
  if not r.enabled and (
    x.facades.isSome or x.facade_freshness_ms.isSome or x.max_continuation_hops.isSome
  ):
    return err(
      "remote.facades, remote.facade_freshness_ms and remote.max_continuation_hops need remote.enabled"
    )
  if not r.enabled and x.open_admission_enabled.isSome:
    return err("remote.open_admission_enabled needs remote.enabled")
  r.openAdmission = x.open_admission_enabled.get(true)
  if x.facade_freshness_ms.isSome:
    let ms = x.facade_freshness_ms.get
    if ms < MinFacadeFreshnessMs or ms > MaxFacadeFreshnessMs:
      return err(
        "remote.facade_freshness_ms must be " & $MinFacadeFreshnessMs & " to " &
          $MaxFacadeFreshnessMs & " milliseconds"
      )
    r.facadeFreshnessMs = ms
  if x.max_continuation_hops.isSome:
    let hops = x.max_continuation_hops.get
    if hops < MinContinuationHops or hops > MaxContinuationHops:
      return err(
        "remote.max_continuation_hops must be " & $MinContinuationHops & " to " &
          $MaxContinuationHops
      )
    r.maxContinuationHops = hops
  if x.facades.isSome:
    let facades = x.facades.get
    if facades.len == 0:
      return err("remote.facades is present but empty")
    var operatorInstances = initHashSet[string]()
    for m in dc.modules.get(@[]):
      operatorInstances.incl(m.instance)
    var seenProviders = initHashSet[string]()
    for f in facades:
      let what = "remote.facades (" & f.provider & ")"
      if f.provider.isReservedInstance:
        return err(what & ": provider id uses a reserved instance id")
      if f.provider.startsWith(SystemPrefix):
        return err(what & ": provider id uses the reserved prefix " & SystemPrefix)
      if f.provider in operatorInstances:
        return err(what & ": provider id collides with an operator instance in modules")
      if seenProviders.containsOrIncl(f.provider):
        return err(what & ": duplicate facade provider id")
      if f.module.isReservedModule:
        return err(what & ": uses the reserved module name " & f.module)
      if f.module.startsWith(SystemPrefix):
        return err(what & ": uses the reserved module-name prefix " & SystemPrefix)
      if not isUuidV4(f.target.runtime_instance_id):
        return
          err(what & ": target.runtime_instance_id must be a lowercase UUID version 4")
      if f.target.runtime_instance_id == dc.runtime.runtime_instance_id:
        return err(what & ": target.runtime_instance_id names this Runtime")
      if f.target.module.isSome:
        let tm = f.target.module.get
        if tm.isReservedModule:
          return err(what & ": target.module uses the reserved module name " & tm)
        if tm.startsWith(SystemPrefix):
          return err(
            what & ": target.module uses the reserved module-name prefix " & SystemPrefix
          )
    r.facades = facades
  if x.nodes.isSome:
    var seen: HashSet[string]
    for n in x.nodes.get:
      if n.name == "local":
        return err("remote.nodes: node name \"local\" is reserved")
      if not isRemoteNodeName(n.name):
        return err(
          "remote.nodes: node name \"" & n.name &
            "\" must be lowercase letters, digits and '-' (starting with a letter)"
        )
      if n.name in seen:
        return err("remote.nodes: duplicate node name \"" & n.name & "\"")
      seen.incl(n.name)
      if n.endpoint.runtime_instance_id.isNone:
        return err(
          "remote.nodes: node \"" & n.name & "\" needs endpoint.runtime_instance_id"
        )
      let rid = n.endpoint.runtime_instance_id.get
      if not isUuidV4(rid):
        return err(
          "remote.nodes: node \"" & n.name &
            "\" runtime_instance_id must be a lowercase UUID version 4"
        )
      if rid == dc.runtime.runtime_instance_id:
        return err("remote.nodes: node \"" & n.name & "\" names this Runtime")
      if n.endpoint.address.kind !=
          LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address:
        return err("remote.nodes: node \"" & n.name & "\" must use a tls-tcp address")
      let a = n.endpoint.address.arm_lcn_Rt_tls_tcp_runtime_address
      if a.host.len == 0 or a.port == 0:
        return
          err("remote.nodes: node \"" & n.name & "\" needs a non-empty host and port")
      if a.profile notin ["logos.remote.tls-tcp", "logos.remote.open.tls-tcp"]:
        return err(
          "remote.nodes: node \"" & n.name &
            "\" profile must be logos.remote.tls-tcp or logos.remote.open.tls-tcp"
        )
      var adm = Opt.none(RemoteNodeAdmission)
      if a.profile == "logos.remote.tls-tcp":
        if n.endpoint.admission.isSome:
          return err(
            "remote.nodes: node \"" & n.name &
              "\" must not set admission with profile logos.remote.tls-tcp"
          )
      else:
        if n.endpoint.admission.isNone:
          return err(
            "remote.nodes: node \"" & n.name &
              "\" needs endpoint.admission with profile logos.remote.open.tls-tcp"
          )
        let refEx = n.endpoint.admission.get
        if refEx.listener.kind !=
            LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address:
          return err(
            "remote.nodes: node \"" & n.name &
              "\" admission.listener must use a tls-tcp address"
          )
        let al = refEx.listener.arm_lcn_Rt_tls_tcp_runtime_address
        if al.host.len == 0 or al.port == 0:
          return err(
            "remote.nodes: node \"" & n.name &
              "\" admission.listener needs a non-empty host and port"
          )
        if al.profile != "logos.remote.open.tls-tcp":
          return err(
            "remote.nodes: node \"" & n.name &
              "\" admission.listener profile must be logos.remote.open.tls-tcp"
          )
        if refEx.provider.len == 0:
          return err(
            "remote.nodes: node \"" & n.name & "\" admission.provider must be non-empty"
          )
        adm = Opt.some(
          RemoteNodeAdmission(
            host: al.host, port: uint16(al.port), provider: refEx.provider
          )
        )
      r.nodes.add(
        RemoteNode(
          name: n.name,
          runtimeId: rid,
          host: a.host,
          port: uint16(a.port),
          profile: a.profile,
          admission: adm,
        )
      )
  ok(r)

func daemonHostEnvNames*(dc: LcnDaemonConfig): seq[string] =
  ## [G560; D1/D2] The deduplicated union of environment variable names `logosd`
  ## must inherit from `logosctl daemon start`: `runtime.module_host_env` plus
  ## every configured `runtime.host_programs[*].env`. Programs that omit `env`
  ## still receive zero forwarded variables when `logosd` spawns them.
  result = dc.runtime.module_host_env.get(@[])
  if dc.runtime.host_programs.isSome:
    for hp in dc.runtime.host_programs.get:
      if hp.env.isSome:
        for name in hp.env.get:
          if name notin result:
            result.add(name)

func isValidHostGroupName*(name: string): bool =
  ## [G1240] 1..128 bytes, no NUL or ASCII control characters.
  if name.len == 0 or name.len > MaxHostGroupNameBytes:
    return false
  for ch in name:
    if ord(ch) < 0x20 or ord(ch) == 0x7F:
      return false
  true

func hostGroupMemberKey*(
    module: string, isSigner: bool, idBytes: openArray[byte]
): string =
  result = module
  result.add(if isSigner: "\0S:" else: "\0B:")
  for b in idBytes:
    result.add(char(b))

proc checkHostGroups(
    dc: LcnDaemonConfig, uiViews: Opt[UiViewsSettings]
): Result[seq[HostGroupSettings], string] =
  ## [AMEND LOADER §6.1, RUNTIME §5.3, BCP §5.4; G1240, G1245, G1246, G1311-G1314; D2-C1, D2-C6]
  ## Validates generic `host_groups` configuration (POSIX and Windows).
  if dc.host_groups.isNone:
    return ok(newSeq[HostGroupSettings]())
  when not (defined(posix) or defined(windows)):
    return err("host_groups is only supported on POSIX and Windows platforms")
  let rawGroups = dc.host_groups.get
  if rawGroups.len == 0:
    return err("host_groups is present but empty")
  var definedPrograms = initHashSet[string]()
  if dc.runtime.host_programs.isSome:
    for p in dc.runtime.host_programs.get:
      definedPrograms.incl(p.name)
  var modulesById = initTable[string, LcnAppModule]()
  for m in dc.modules.get(@[]):
    modulesById[m.instance] = m
  var offlineAssignByMod = initTable[string, string]()
  var offlineAssignByInst = initTable[string, string]()
  if dc.host_program_assignments.isSome:
    for a in dc.host_program_assignments.get:
      if a.instance.isSome:
        offlineAssignByInst[a.instance.get] = a.program
      else:
        offlineAssignByMod[a.module] = a.program
  var intentsMod = Opt.none(string)
  if uiViews.isSome and uiViews.get.intents.isSome and
      uiViews.get.intents.get.module.isSome:
    intentsMod = Opt.some(uiViews.get.intents.get.module.get)
  let allowPins =
    dc.package_manager.isSome and dc.package_manager.get.allow_runtime_pins.get(false)

  var seenNames = initHashSet[string]()
  var seenMemberOwners = initTable[string, string]()
  var seenBootstraps = initHashSet[string]()
  var groupedInstances = initHashSet[string]()
  var outGroups: seq[HostGroupSettings]

  for g in rawGroups:
    if not isValidHostGroupName(g.name):
      return err(
        "host_groups entry name must be 1..128 bytes with no ASCII control characters"
      )
    let what = "host_groups " & g.name
    if seenNames.containsOrIncl(g.name):
      return err("host_groups names " & g.name & " twice")
    if g.placement != "process":
      return err(what & ": placement must be \"process\"")
    if g.program.isSome:
      let prog = g.program.get
      if prog notin definedPrograms:
        return
          err(what & ": program " & prog & " is not defined in runtime.host_programs")
    # [D2-C1] Assert controls only uses logos-core-nim.host-ambient ({}), matching
    # ProfileV1-ProfileV3's sole process-active runtime-admission permission so
    # ambientScope() on S2/S3 is provably sufficient.
    var normControls: seq[LcnAppPermissionSetting]
    if g.controls.isSome:
      let ctrls = g.controls.get
      if ctrls.len == 0:
        return err(what & ": controls is present but empty")
      var prev = ""
      for i, c in ctrls:
        if i > 0 and c.permission <= prev:
          return err(what & ": controls must be strictly ascending by permission name")
        prev = c.permission
        if c.permission != HostAmbient or c.constraints != @HostAmbientConstraints:
          return err(
            what & ": controls may only specify " & HostAmbient &
              " with empty map constraints"
          )
        normControls.add(c)
    if g.members.len == 0:
      return err(what & ": members must be non-empty")
    var groupDigestMatches = initHashSet[string]()
    var groupSignerMods = initHashSet[string]()
    var memberList: seq[LcnAppHostGroupMember]
    for m in g.members:
      if m.module.isReservedModule or m.module.startsWith(SystemPrefix):
        return err(
          what & ": member module " & m.module &
            " uses a reserved module name or prefix (BCP-A001)"
        )
      checkModuleName(m.module, system = false).isOkOr:
        return err(what & ": invalid member module " & m.module & ": " & error)
      # [D2-C6; BCP-A001] Approval presentation SHOULD NOT be a member of a host group.
      if intentsMod.isSome and m.module == intentsMod.get:
        return err(
          what & ": approval presentation module " & m.module &
            " cannot be admitted to a host group (BCP-A001)"
        )
      if m.signer.isSome == m.bootstrap_digest.isSome:
        return err(
          what & ": member " & m.module &
            " must specify exactly one of signer or bootstrap_digest"
        )
      var mk: string
      if m.signer.isSome:
        let sk = m.signer.get
        if sk.len != PackageSignerKeyLen:
          return err(
            what & ": member " & m.module & " signer must be " & $PackageSignerKeyLen &
              " bytes"
          )
        mk = hostGroupMemberKey(m.module, true, sk)
        groupSignerMods.incl(m.module)
      else:
        let bd = m.bootstrap_digest.get
        if bd.len != BootstrapDigestLen:
          return err(
            what & ": member " & m.module & " bootstrap_digest must be " &
              $BootstrapDigestLen & " bytes"
          )
        mk = hostGroupMemberKey(m.module, false, bd)
        groupDigestMatches.incl(mk)
      if mk in seenMemberOwners:
        let prevG = seenMemberOwners.getOrDefault(mk)
        if prevG == g.name:
          return err(what & ": duplicate member entry for " & m.module)
        return err(
          what & ": member " & m.module & " is already admitted by host_groups " & prevG
        )
      seenMemberOwners[mk] = g.name
      if g.program.isSome and m.module in offlineAssignByMod and
          offlineAssignByMod.getOrDefault(m.module) != g.program.get:
        return err(
          what & ": member " & m.module & " has offline host_program_assignments \"" &
            offlineAssignByMod.getOrDefault(m.module) &
            "\", conflicting with group program \"" & g.program.get & "\""
        )
      var nm: LcnAppHostGroupMember
      nm.module = m.module
      if m.signer.isSome:
        nm.signer = Opt.some(m.signer.get)
      if m.bootstrap_digest.isSome:
        nm.bootstrap_digest = Opt.some(m.bootstrap_digest.get)
      memberList.add(nm)

    # Check bootstrap_member
    if g.bootstrap_member.isSome:
      let bm = g.bootstrap_member.get
      if bm.isReservedInstance:
        return err(what & ": bootstrap_member " & bm & " uses a reserved instance id")
      if seenBootstraps.containsOrIncl(bm):
        return
          err(what & ": bootstrap_member " & bm & " is named by another host group")
      if bm notin modulesById:
        return err(
          what & ": bootstrap_member " & bm & " is not an operator instance in modules"
        )
      let me = modulesById.getOrDefault(bm)
      case me.implementation.kind
      of LcnAppImplementationKind.Process_hosted_dynamic:
        let dk = hostGroupMemberKey(
          me.module, false, me.implementation.arm_Process_hosted_dynamic.artifact.hash
        )
        if dk notin groupDigestMatches:
          return err(
            what & ": bootstrap_member " & bm & " (" & me.module &
              ") artifact hash is not admitted by a bootstrap_digest entry in members"
          )
      of LcnAppImplementationKind.Process_package:
        if me.module notin groupSignerMods:
          return err(
            what & ": package-backed bootstrap_member " & bm & " (" & me.module &
              ") is not admitted by a signer entry in members"
          )
      else:
        return err(
          what & ": bootstrap_member " & bm &
            " must use hosted_dynamic or package in placement \"process\""
        )
      groupedInstances.incl(bm)

    # Identify all configured modules entries belonging to this group and check
    # host_program_assignments consistency.
    for me in dc.modules.get(@[]):
      var belongs = false
      if g.bootstrap_member.isSome and me.instance == g.bootstrap_member.get:
        belongs = true
      elif me.implementation.kind == LcnAppImplementationKind.Process_hosted_dynamic:
        let dk = hostGroupMemberKey(
          me.module, false, me.implementation.arm_Process_hosted_dynamic.artifact.hash
        )
        if dk in groupDigestMatches:
          belongs = true
      elif me.implementation.kind == LcnAppImplementationKind.Process_package:
        if me.module in groupSignerMods:
          belongs = true
      if belongs:
        groupedInstances.incl(me.instance)
        if g.program.isSome and me.instance in offlineAssignByInst and
            offlineAssignByInst.getOrDefault(me.instance) != g.program.get:
          return err(
            what & ": instance " & me.instance &
              " has offline host_program_assignments \"" &
              offlineAssignByInst.getOrDefault(me.instance) &
              "\", conflicting with group program \"" & g.program.get & "\""
          )

    let allowRuntime = g.allow_runtime_admission.get(false)
    if allowRuntime and not allowPins:
      return err(
        what &
          ": allow_runtime_admission requires package_manager.allow_runtime_pins: true"
      )

    # Recovery settings validation & defaults [AMEND BCP §5.4; G1245, G1246]
    var rec: GroupRecoverySettings
    if g.recovery.isSome:
      let r = g.recovery.get
      rec.mode =
        case r.mode.kind
        of LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only:
          grmBootstrapOnly
        of LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial:
          grmBootstrapThenSerial
        of LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_all:
          grmBootstrapThenAll
        of LcnDcGroupRecoveryModeChoiceKind.Disabled:
          grmDisabled
      rec.settleMs = r.settle_ms.get(DefaultGroupSettleMs)
      rec.crashWindowMs = r.crash_window_ms.get(DefaultGroupCrashWindowMs)
      rec.maxGroupRestarts = r.max_group_restarts.get(DefaultGroupMaxRestarts)
      rec.quarantineAfter = r.quarantine_after.get(DefaultGroupQuarantineAfter)
      rec.backoffInitialMs = r.backoff_initial_ms.get(DefaultGroupBackoffInitialMs)
      let defaultMax = max(DefaultGroupBackoffMaxMs, rec.backoffInitialMs)
      rec.backoffMaxMs = r.backoff_max_ms.get(defaultMax)
    else:
      rec.mode =
        if g.bootstrap_member.isSome: grmBootstrapOnly else: grmBootstrapThenSerial
      rec.settleMs = DefaultGroupSettleMs
      rec.crashWindowMs = DefaultGroupCrashWindowMs
      rec.maxGroupRestarts = DefaultGroupMaxRestarts
      rec.quarantineAfter = DefaultGroupQuarantineAfter
      rec.backoffInitialMs = DefaultGroupBackoffInitialMs
      rec.backoffMaxMs = DefaultGroupBackoffMaxMs

    if rec.mode == grmBootstrapOnly and g.bootstrap_member.isNone:
      return err(what & ": recovery.mode \"bootstrap-only\" requires bootstrap_member")
    if rec.settleMs < MinGroupSettleMs or rec.settleMs > MaxGroupSettleMs:
      return err(what & ": recovery.settle_ms must be 100 to 300000")
    if rec.crashWindowMs < MinGroupCrashWindowMs or
        rec.crashWindowMs > MaxGroupCrashWindowMs:
      return err(what & ": recovery.crash_window_ms must be 1000 to 3600000")
    if rec.maxGroupRestarts < MinGroupMaxRestarts or
        rec.maxGroupRestarts > MaxGroupMaxRestarts:
      return err(what & ": recovery.max_group_restarts must be 1 to 100")
    if rec.quarantineAfter > MaxGroupQuarantineAfter:
      return err(what & ": recovery.quarantine_after must be 0 to 50")
    if rec.backoffInitialMs > MaxGroupBackoffInitialMs:
      return err(what & ": recovery.backoff_initial_ms must be 0 to 60000")
    let minBackoffMax = max(MinGroupBackoffMaxMs, rec.backoffInitialMs)
    if rec.backoffMaxMs < minBackoffMax or rec.backoffMaxMs > MaxGroupBackoffMaxMs:
      return
        err(what & ": recovery.backoff_max_ms must be " & $minBackoffMax & " to 600000")
    if rec.mode == grmBootstrapThenSerial and rec.quarantineAfter > 0'u32 and
        rec.maxGroupRestarts < rec.quarantineAfter + 1'u32:
      return err(
        what & ": recovery.max_group_restarts (" & $rec.maxGroupRestarts &
          ") must be >= quarantine_after + 1 (" & $(rec.quarantineAfter + 1'u32) &
          ") in bootstrap-then-serial mode"
      )

    var hs: HostGroupSettings
    hs.name = g.name
    if g.program.isSome:
      hs.program = Opt.some(g.program.get)
    hs.controls = normControls
    if g.bootstrap_member.isSome:
      hs.bootstrapMember = Opt.some(g.bootstrap_member.get)
    hs.members = memberList
    hs.allowSoloFallback = g.allow_solo_fallback.get(false)
    hs.allowRuntimeAdmission = allowRuntime
    hs.recovery = rec
    outGroups.add(hs)

  # Refuse orchestration.overrides entries naming host-group instances
  if dc.orchestration.isSome and dc.orchestration.get.overrides.isSome:
    for ov in dc.orchestration.get.overrides.get:
      if ov.instance in groupedInstances:
        return err(
          "orchestration.overrides: " & ov.instance &
            " belongs to a configured host group; use host_groups[].recovery instead of orchestration.overrides"
        )

  ok(outGroups)

proc checkDaemonConfig*(
    dc: LcnDaemonConfig, trust: TrustFileState, hooksBuild = HooksBuild, checkKey = true
): Result[DaemonConfig, string] =
  ## Checks 2 to 4 of DAEMON.md §3 on a decoded value. `hooksBuild` is this
  ## build's: a test passes `false` to check a packaged logosd's refusal.
  ## `checkKey` false skips reading the key file, for a value checked before
  ## its key exists (`logosctl init`).
  ?checkNames(dc)
  let pm = ?checkPackageManager(dc, trust)
  let hooks = ?checkGates(dc, trust, hooksBuild)
  let ctl = ?checkCtl(dc)
  let cli = ?checkCli(dc)
  let uiViews = ?checkUiViews(dc)
  let store = ?checkAudit(dc, checkKey)
  let remote = ?checkRemote(dc)
  let prep = ?checkPreparations(dc)
  let hostGroups = ?checkHostGroups(dc, uiViews)
  ok(
    DaemonConfig(
      value: dc,
      prep: prep,
      ctl: ctl,
      cli: cli,
      uiViews: uiViews,
      pm: pm,
      production: not trust.file.development,
      store: store,
      hooks: hooks,
      remote: remote,
      hostGroups: hostGroups,
    )
  )

{.pop.}
