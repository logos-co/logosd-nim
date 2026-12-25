## logosd's composition and bootstrap (Tier 4b step 4b-6; DECISIONS G294,
## G295; BCP l.292-296, l.365). docs/DAEMON.md §4 and §5.
##
## `compose` is a pure function from a checked daemon-config to the one
## `logos-core-nim.app-config.v1` value logosd hands to `logos_runtime_create`.
## The Module Loader is not in it: the engine establishes
## `logos_module_loader` itself before the open answers (G246), and every
## instance below is realized by it (BCP-0021 to BCP-0024).
##
## | Instance       | Module                       | Implementation                     | State |
## |----------------|------------------------------|------------------------------------|-------|
## | `orchestrator` | `lcn_orchestrator`           | `direct_static` `lcn_orchestrator` | `orchestrator` |
## | `authority`    | `logos_capability_authority` | the library's static binding       | `authority` (capability-authority only) |
## | `logosctl`     | `logosctl`                   | `direct_static` `logosctl`         | none |
## | `lcn_call`     | `lcn_call`                   | `hosted_dynamic` (process), the companion library | none |
## | `package_manager` | `logos_package_manager`   | `hosted_dynamic` (process), the companion library | `package_manager.state` |
## | operator ones  | daemon-config `modules`      | `direct_dynamic` or `hosted_dynamic` | as configured |
##
## `lcn_call`, the CLI module (Tier 5 step N-2; G343), is composed when its
## artifact is known: daemon-config `cli.artifact`, else the library installed
## with logosd at `<d>/../lib/logos-core/`, whose BLAKE3-256 is compiled in
## (`-d:lcnCallArtifactHash=<hex>`). It is not in the start list: the first
## launcher starts it (DAEMON.md §7a).
##
## `package_manager`, the Package Manager (Tier 5 step 5-6a-1; G491, C1), is
## composed with a `package_manager` section: from `package_manager.artifact`,
## else the companion `liblogos_package_manager` installed with logosd, whose
## BLAKE3-256 is compiled in (`-d:pmArtifactHash=<hex>`); with neither the start
## is refused. logosctl's checks (`init`, `daemon config check` and `set`) cannot
## know which logosd will start: they compose a stand-in at the companion
## library's place (`pmCompanion`), as they assume test hooks (G300), and the
## start decides. Its state assignment is `package_manager.state`, its permissions
## host-ambient, and the host configuration's `package_manager` mark names it
## (G490). logosd adds it to the orchestrator's start list after the operator's,
## so rule S2 covers its start.
##
## Under `capability-authority` logosd merges its system rules S1-S12 with the
## operator's into one `lcn.authority_policy`. They are derived from the
## reserved ids, not configurable, and listed in DAEMON.md §5; S6-S8 only
## when `lcn_call` is composed, S9-S12 only with a `package_manager` section.
##
## `prepareDaemon` runs DAEMON.md §3's five checks: the first four
## (`config.nim`) and the derived configuration through the library's own
## (`parseHostConfig`), plus the orchestrator's value through `validateSettings`.

{.push raises: [].}

import std/[algorithm, os, sequtils, sets, strutils, tables]
import results
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/iface/[accept, names, surface]
from logos_sdk_common/cbor/encode import cmpBytes
import logos_core/loader/contract
from logos_sdk_common/base/hex import fromHex
from logos_sdk_common/abi/host import AppConfigFormat
from logos_core/runtime/authscopes import AuthorityModule
from logos_core/authority/scopes import rcContractInfo
from logos_core/runtime/host_config import checkProgramFile, parseHostConfig
from logos_core/runtime/plumbing import isValidHostChannelName
from logos_core/permissions import
  EnforcementPoint, HostAmbient, ProfileV1, ProfileV2, ProfileV3, profileV2, profileV3
from logos_core/transport/tls/trustsnap import TrustSnapshot, newTrustSnapshot
import logos_core/remote/carrier
from logos_sdk_common/pins import CommitmentModelId, HashProfileId, HashSuiteId
import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
import logos_core/orchestration/[settings, needs]
import ./cli/callsettings
import ./ui_views/viewsettings
from ./ui_views/pairs import viewSocketPath
from logos_core/pm/contractset import pmContractSet
import
  ./[
    config, host_groups_types, interfacenotes, module_install_types, remoteexposure,
    session, trustfile,
  ]

when defined(posix):
  import std/posix
elif defined(windows):
  import ./winutil

export results, config

const
  PolicyFormat* = "logos-core-nim.authority-policy.v1"
  PermissionProfileId* = ProfileV1
  PermissionProfileV2Id* = ProfileV2
  PermissionProfileV3Id* = ProfileV3
  DefaultPolicySource* = "logosd-default" ## [G295] `logosctl init`'s policy source
  AmbientConstraints* = [0xA0'u8] ## host-ambient's constraints: the empty map
  OrchestratorState* = "orchestrator"
  AuthorityState* = "authority"
  ShellState* = "basecamp_shell" ## [G976] basecamp_shell's, for its protected input
  ModuleHostName* =
    when defined(windows): "logos-module-host.exe" else: "logos-module-host" ## [G264]
  LibexecHost* = ".." / "libexec" / "logos-core" / ModuleHostName
  RemoteProgramName* = when defined(windows): "logos_remote.exe" else: "logos_remote"
    ## [G411]
  LibexecRemote* = ".." / "libexec" / "logos-core" / RemoteProgramName
  LibDir* = ".." / "lib" / "logos-core" ## [G343] the companion library's directory
  CliLibrary* = DynlibFormat.replace("$1", CliModule) ## `liblcn_call.so` or `.dylib`
  ViewLibrary* = DynlibFormat.replace("$1", ViewModule)
    ## [G967 on] `libbasecamp_view.so` or `.dylib`
  PmLibrary* = DynlibFormat.replace("$1", PmModule)
    ## [G491] `liblogos_package_manager.so` or `.dylib`
  PmArtifactId* = PmModule ## [G491] the composed artifact's id
  RcEventPrefix = "logos.runtime_control."
  lcnCallArtifactHash* {.strdefine.} = ""
    ## [G343 Q3 (a)] BLAKE3-256 of the companion `liblcn_call`, in hex, compiled
    ## into a packaged logosd; empty: only `cli.artifact` composes lcn_call
  basecampViewArtifactHash* {.strdefine.} = ""
    ## [G967 on] BLAKE3-256 of the companion `libbasecamp_view`, in hex, compiled
    ## into a packaged logosd; empty: only `ui_views.artifact` composes basecamp_shell
  CliMethods* = [
    "get_self", "list_modules", "describe_provider", "establish_route", "renew_route",
    "close_route",
  ] ## [G345] S6: what the lcn_call instance may call
  ViewRcMethods* = ["get_self", "establish_route", "renew_route", "close_route"]
    ## [G967 on, G975] what every basecamp_view instance calls on Runtime
    ## Control: its own id and routes to its targets by their roots; no
    ## `list_modules`. `describe_provider`: basecamp_shell by its own rule, a
    ## view only on its backend, through its grant (Fable's §2)
  PmReadMethods* = [
    "inspect_package", "list_installed_packages", "list_packages",
    "watch_installed_packages",
  ] ## [G967 on; plan §2.4, §2.6] the Package Manager methods basecamp_shell reads
  PmReadEvents* = ["installed_packages_changed_event"]
    ## [G967 on] the Package Manager event basecamp_shell follows
  CliEvents* = ["module_state_changed", "execution_state_changed", "inventory_changed"]
    ## [G346] the events rule: the events `logosctl events` follows by default

const pmArtifactHash* {.strdefine.} = ""
  ## [G491] BLAKE3-256 of the companion `liblogos_package_manager`, in hex,
  ## compiled into a packaged logosd; empty: only `package_manager.artifact`
  ## composes the Package Manager

const PmCompanion* = pmArtifactHash.len > 0
  ## [G491] This build composes the Package Manager from its companion library
  ## when `package_manager.artifact` is absent; a test logosd and logosctl never do

const ViewCompanion* = basecampViewArtifactHash.len > 0

static:
  doAssert lcnCallArtifactHash.len in [0, 64],
    "lcnCallArtifactHash is 64 hex digits (BLAKE3-256)"
  doAssert basecampViewArtifactHash.len in [0, 64],
    "basecampViewArtifactHash is 64 hex digits (BLAKE3-256)"
  doAssert pmArtifactHash.len in [0, 64], "pmArtifactHash is 64 hex digits (BLAKE3-256)"

type
  Composition* = object ## What logosd hands to the Runtime.
    appConfig*: LcnAppConfig ## the derived `lcn.app_config`
    bytes*: seq[byte] ## its deterministic CBOR
    orchestrator*: OrchestratorSettings ## the orchestration instance's value
    retained*: Retained
      ## [G412; Q4] the durable disables applied to the records, and those
      ## dropped, which the start removes from the file

  RemoteSeen* = object
    ## [G408, G412] What this start read of the remote inputs, for compose:
    ## the trust snapshot the remote processes take, and the durable disables
    ## (`state/remote-exposure.cbor`, Q4).
    snapshot*: TrustSnapshot
    exposure*: seq[LcnRemoteExposureEntry]

  Prepared* = object ## A daemon-config that passed DAEMON.md §3's five checks.
    config*: DaemonConfig
    composition*: Composition
    policyReport*: seq[string]
      ## [G415] the authority policy's load report, which logosd logs
    interfaceNotes*: seq[string]
      ## [G1425] the operator's rules that do not cover a module's interfaces

# CBOR helpers for the policy -------------------------------------------------------

func t(s: string): CborValue =
  cbor(s)

func texts(xs: openArray[string]): CborValue =
  var a = newCborArray(xs.len)
  for i, x in xs:
    a.items[i] = cbor(x)
  a

func subjectOf(field: string, xs: openArray[string]): CborValue =
  cborMap((t(field), texts(xs)))

func canonical(v: CborValue): CborValue =
  ## Every array of a policy is a set (AUTHORITY-POLICY.md): ascending by its
  ## items' deterministic-CBOR bytes, without duplicates.
  case v.kind
  of ckArray:
    var items: seq[(seq[byte], CborValue)]
    for x in v.items:
      let c = canonical(x)
      items.add((encodeCbor(c), c))
    items.sort(
      proc(a, b: (seq[byte], CborValue)): int =
        cmpBytes(a[0], b[0])
    )
    var a = newCborArray(0)
    for i, x in items:
      if i > 0 and x[0] == items[i - 1][0]:
        continue
      a.items.add(x[1])
    a
  of ckMap:
    var entries: seq[CborEntry]
    for e in v.entries:
      entries.add((e.key, canonical(e.value)))
    cborMap(entries)
  else:
    v

func rule(kind: string, subject: CborValue, scopes: varargs[CborValue]): CborValue =
  cborMap(
    (t("kind"), t(kind)), (t("subject"), subject), (t("scopes"), cborArray(scopes))
  )

func denyRule(code: string, subject: CborValue, scopes: varargs[CborValue]): CborValue =
  ## [G295; G377] A deny rule states its code: `consumer-denied` when it
  ## denies the consumer an action, `target-denied` when every pattern names
  ## the target it protects (CA l.783-784).
  cborMap(
    (t("kind"), t("deny")),
    (t("subject"), subject),
    (t("scopes"), cborArray(scopes)),
    (t("code"), t(code)),
  )

func rcScope(
    methods: openArray[string], events: Opt[seq[string]], targets = Opt.none(CborValue)
): CborValue =
  var entries: seq[CborEntry] =
    @[(t("kind"), t("runtime-control")), (t("methods"), texts(methods))]
  if events.isSome:
    entries.add((t("events"), texts(events.get)))
  if targets.isSome:
    entries.add((t("targets"), targets.get))
  cborMap(entries)

func execScope(targets: CborValue, actions: openArray[string]): CborValue =
  cborMap(
    (t("kind"), t("module-execution")),
    (t("targets"), targets),
    (t("actions"), texts(actions)),
  )

func groupExecScope(
    targets: CborValue, actions: openArray[string], groups: openArray[string]
): CborValue =
  ## [AMEND CA §3, §3.3; G1242; D2-C1] Hosted process execution scope covering
  ## configured host groups (`modes: ["local-transport"]`, `placements: ["process"]`,
  ## `host_groups: <sorted>`).
  cborMap(
    (t("kind"), t("module-execution")),
    (t("targets"), targets),
    (t("actions"), texts(actions)),
    (t("modes"), texts(["local-transport"])),
    (t("placements"), texts(["process"])),
    (t("host_groups"), texts(groups)),
  )

func sandboxStartScope(): CborValue =
  ## [G973] A start of any local instance, by a Module Host, into `sandbox`.
  cborMap(
    (t("kind"), t("module-execution")),
    (t("targets"), cborMap()),
    (t("actions"), texts(["start"])),
    (t("modes"), texts(["local-transport"])),
    (t("placements"), texts(["sandbox"])),
  )

proc sandboxPermissionNames*(profileName: string = ProfileV2): seq[string] =
  ## [G973; G1134; D1-C2] The active profile's OS-enforced permissions, read
  ## from the profile when the policy is written so S19 always matches
  ## `permissions.profile` (`ProfileV1` yields `@[]`, `ProfileV2` yields v2's
  ## OS-enforced permissions, `ProfileV3` yields v3's including
  ## `logos-core-nim.display`).
  if profileName == ProfileV2:
    for d in profileV2().definitions:
      if d.enforcement == EnforcementPoint.epOperatingSystem:
        result.add(d.name)
  elif profileName == ProfileV3:
    for d in profileV3().definitions:
      if d.enforcement == EnforcementPoint.epOperatingSystem:
        result.add(d.name)

func ambientScope(): CborValue =
  ## [G207; G110] host-ambient, with any conforming constraints.
  cborMap((t("kind"), t("permission")), (t("permission"), t(HostAmbient)))

func bareEvent(name: string): string =
  ## A Runtime Control event's name as a policy names it: without the
  ## namespace and the `_event` suffix (AUTHORITY-POLICY.md, "Names and roots").
  var n = name
  if n.startsWith(RcEventPrefix):
    n = n[RcEventPrefix.len .. ^1]
  if n.endsWith("_event"):
    n = n[0 ..< n.len - "_event".len]
  n

# The system rules -------------------------------------------------------------------

func storageFetchContract(): CborValue =
  ## [G402] `lcn.storage_fetch`'s schema commitment, as a policy names it.
  cborMap(
    (t("commitment_model"), t(CommitmentModelId)),
    (t("schema_root"), cbor(@LcnStorageFetchRoot)),
    (t("hash_profile"), t(HashProfileId)),
    (t("hash_suite"), t(HashSuiteId)),
  )

func commitmentValue(root: openArray[byte]): CborValue =
  ## A schema root as `logos.schema_commitment`, as a policy names a contract.
  cborMap(
    (t("commitment_model"), t(CommitmentModelId)),
    (t("schema_root"), cbor(@root)),
    (t("hash_profile"), t(HashProfileId)),
    (t("hash_suite"), t(HashSuiteId)),
  )

type PrepGrant* = object
  ## [IMPL-DECISION G568] One preparation entry's grant to the orchestrator
  ## (P5's `preparationNeeds`, DECISIONS G562): its contract root, any extra
  ## `implements`/`extends` contract roots needed for `describe_provider`, and
  ## the module or instance whose providers it reaches.
  root*: seq[byte]
  extraRoots*: seq[seq[byte]]
  module*, instance*: string ## exactly one, as the entry names it

proc preparationGrants*(c: DaemonConfig): seq[PrepGrant] =
  ## [IMPL-DECISION G568] The grants P5's preparations need, each with the
  ## contract `config.preparationContract` resolves. An entry with none is
  ## refused under capability-authority by `checkDaemonConfig`, and needs no
  ## grant under allow-all, so it is left out.
  let needs = preparationNeeds(c.prep.entries) # one per entry, in order
  for i, n in needs:
    let root = preparationContract(c.value, c.prep.entries[i])
    if root.isSome:
      let extras = preparationExtraContracts(c.value, c.prep.entries[i], root.get)
      result.add(
        PrepGrant(
          root: root.get, extraRoots: extras, module: n.module, instance: n.instance
        )
      )

func byteOrder(a, b: seq[byte]): int =
  cmpBytes(a, b)

proc memberRoots*(
    cs: ContractSet, methods, events: openArray[string]
): Result[(seq[seq[byte]], seq[seq[byte]]), string] =
  ## [SPEC COMMITMENT §9.2] The declaration roots a route's access, and a rule's,
  ## name for these methods (bare names) and events (`<namespace>.<event>`
  ## suffixes), each list in ascending order.
  let surf = callSurface(cs)
  var ms, es: seq[seq[byte]]
  for m in methods:
    let sm = surf.findMethod(m).valueOr:
      return err("the contract declares no method " & m)
    let model = cs.documents[sm.doc].model
    let d = model.find(sm.name).valueOr:
      return err(sm.name & " is not declared")
    ms.add(@(declarationRoot(model, d)))
  for e in events:
    var found = false
    for se in surf.events:
      if se.id == e or se.id.endsWith("." & e):
        let model = cs.documents[se.doc].model
        let d = model.find(se.id).valueOr:
          return err(se.id & " is not declared")
        es.add(@(declarationRoot(model, d)))
        found = true
        break
    if not found:
      return err("the contract declares no event " & e)
  ms.sort(byteOrder)
  es.sort(byteOrder)
  ok((ms, es))

proc pmReadAccess*(): Result[(seq[seq[byte]], seq[seq[byte]]), string] =
  ## [G967 on] basecamp_shell's access to the composed Package Manager.
  let cs = pmContractSet().valueOr:
    return err("package_manager: the pinned Package Manager contract: " & error)
  memberRoots(cs, PmReadMethods, PmReadEvents)

proc pmContract(): Result[CborValue, string] =
  ## [G503] The composed Package Manager's primary contract, as a policy names it.
  let cs = pmContractSet().valueOr:
    return err("package_manager: the pinned Package Manager contract: " & error)
  ok(
    cborMap(
      (t("commitment_model"), t(CommitmentModelId)),
      (t("schema_root"), cbor(@(cs.primary.root))),
      (t("hash_profile"), t(HashProfileId)),
      (t("hash_suite"), t(HashSuiteId)),
    )
  )

func roots(xs: openArray[array[32, byte]]): CborValue =
  ## Declaration roots as a policy set: strictly ascending (AUTHORITY-POLICY.md).
  var sorted = xs.mapIt(@it)
  sorted.sort(
    proc(a, b: seq[byte]): int =
      cmpBytes(a, b)
  )
  var a = newCborArray(0)
  for x in sorted:
    a.items.add(cbor(x))
  a

func byteRoots(xs: openArray[seq[byte]]): CborValue =
  ## Declaration roots as a policy set: strictly ascending.
  var sorted = @xs
  sorted.sort(byteOrder)
  var a = newCborArray(0)
  for x in sorted:
    a.items.add(cbor(x))
  a

proc systemRules*(
    orch: OrchestratorSettings,
    cli = false,
    pm = Opt.none(PmSettings),
    prep: openArray[PrepGrant] = [],
    views = Opt.none(UiViewsSettings),
    sandboxStarts = false,
    profileName: string = ProfileV2,
    hostGroupNames: openArray[string] = [],
    remote = false,
    keptStarts: openArray[string] = [],
): Result[seq[CborValue], string] =
  ## [G295] S1 to S5 (DAEMON.md §5), and S6 to S8 when the lcn_call instance
  ## is composed (`cli`; G345, G346). Every start rule holds its execution scope and
  ## the host-ambient permission scope together (G207); an absent `modes`
  ## covers direct and hosted starts alike.
  ## [G402] S9 to S11 with a `package_manager` section (`pm`); [G491] S12 too;
  ## [G503] S13 too, and S14 when lcn_call is composed as well.
  ## [G568] S2 also holds P5's preparations (`prep`).
  ## [G967 on] S16 to S18 with a `ui_views` section (`views`); [G984] S20 for
  ## its built-in apps, [G985] S21 with `ui_views.intents`, and [G988] S22 for a
  ## built-in app's backend `package_manager.readers` lists (with `pm`).
  ## [G973] S19 with `views` under profile v2 (`sandboxStarts`): its names are
  ## v2's, and under v1 they would not load.
  ## The composed Package Manager's start is S2's: `orchestratorValue` puts it in
  ## the orchestrator's start list, so its needs include it.
  ## [G1377] `keptStarts`: instances a live change took off the orchestrator's
  ## start list. Its rule names them until logosd restarts, since a module that
  ## runs under a rule ends when no rule allows its start any more (CA
  ## l.945-955). The orchestrator starts only what its own settings list.
  let n = ?orchestratorNeeds(orch)
  var rules: seq[CborValue]
  # S1: the authority publishes its change notices.
  rules.add rule(
    "allow",
    subjectOf("modules", [AuthorityModule]),
    cborMap(
      (t("kind"), t("provider-access")),
      (t("contract"), t("capability-authority")),
      (t("actions"), texts(["publish-event"])),
      (t("access"), cborMap((t("publish_events"), texts(["observed_change"])))),
    ),
  )
  # S2: the orchestration module's calls and events (P5), and the executions
  # it originates, each with host-ambient.
  var methods = n.everyInstance
  var starts, stops: seq[string]
  for o in n.origins:
    if o.methodName == "stop_module":
      stops.add(o.instance)
    else:
      starts.add(o.instance)
  for x in keptStarts:
    if x notin starts:
      starts.add(x)
  methods.add("start_module")
  if stops.len > 0:
    methods.add("stop_module")
  if prep.len > 0:
    # [IMPL-DECISION G568] A preparation's route: P5's Runtime Control methods.
    methods.add(PreparationRcMethods)
  var events: seq[string]
  for e in n.events:
    events.add(bareEvent(e))
  # A method request carries no event list, so a pattern that lists events
  # never covers it (CA l.129; `policy.listCovers`); an absent `events` covers
  # every subscription too, so the events the module does not subscribe to
  # are denied (an event request names no method: methods [] , events [e]).
  var unsubscribed: seq[string]
  for name in rcContractInfo().events.keys:
    if name notin events:
      unsubscribed.add(name)
  let orchSubject = subjectOf("instances", [OrchestratorInstance])
  rules.add rule("allow", orchSubject, rcScope(methods, Opt.none(seq[string])))
  if unsubscribed.len > 0:
    rules.add denyRule(
      "consumer-denied", orchSubject, rcScope(newSeq[string](), Opt.some(unsubscribed))
    )
  if starts.len > 0:
    # [AMEND CA §3, §3.3; G1242; D2-C1] Include `host_groups` allow scope when
    # host_groups are configured so `lcn_orchestrator` can start grouped members.
    var startScopes =
      @[execScope(subjectOf("instances", starts), ["start"]), ambientScope()]
    if hostGroupNames.len > 0:
      startScopes.add(
        groupExecScope(subjectOf("instances", starts), ["start"], hostGroupNames)
      )
    rules.add rule("allow", orchSubject, startScopes)
  if stops.len > 0:
    # [AMEND CA §3, §3.3; G1242; D2-C1] Include `host_groups` on S2 `stops`
    # so `lcn_orchestrator` can stop grouped members (`C3-C2`).
    var stopScopes = @[execScope(subjectOf("instances", stops), ["stop"])]
    if hostGroupNames.len > 0:
      stopScopes.add(
        groupExecScope(subjectOf("instances", stops), ["stop"], hostGroupNames)
      )
    rules.add rule("allow", orchSubject, stopScopes)
  # S2 [IMPL-DECISION G568]: P5's preparations (DECISIONS G562), one rule per
  # entry. A discovery names a contract and no provider, so `discover` is a
  # pattern of its own that names none (I148); `establish-route` and `call` reach
  # the entry's module or instance only.
  for g in prep:
    let contract = commitmentValue(g.root)
    let providers =
      if g.instance.len > 0:
        subjectOf("instances", [g.instance])
      else:
        subjectOf("modules", [g.module])
    var patterns = @[
      cborMap(
        (t("kind"), t("provider-access")),
        (t("contract"), contract),
        (t("actions"), texts(["discover"])),
      ),
      cborMap(
        (t("kind"), t("provider-access")),
        (t("contract"), contract),
        (t("actions"), texts(["call", "establish-route"])),
        (t("providers"), providers),
      ),
    ]
    for er in g.extraRoots:
      patterns.add(
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), commitmentValue(er)),
          (t("actions"), texts(["discover"])),
        )
      )
    rules.add rule("allow", orchSubject, patterns)
  # S3: logosctl's Runtime Control (decision 9; G82, without `evaluate`), no
  # event subscription (denied, as for S2), and the executions it originates,
  # with host-ambient.
  let ctlSubject = subjectOf("instances", [CtlInstance])
  rules.add rule("allow", ctlSubject, rcScope(CtlMethods, Opt.none(seq[string])))
  rules.add denyRule(
    "consumer-denied", ctlSubject, rcScope(newSeq[string](), Opt.none(seq[string]))
  )
  # [AMEND CA §3, §3.3; G1242; D2-C1] S3 carries `host_groups` on its allow rule
  # when host_groups are configured; all deny rules (S4, S5, S7, S16) omit
  # `host_groups` so they unconditionally deny both solo and grouped execution.
  var ctlExecScopes = @[execScope(cborMap(), ["start", "stop"]), ambientScope()]
  if hostGroupNames.len > 0:
    ctlExecScopes.add(groupExecScope(cborMap(), ["start", "stop"], hostGroupNames))
  rules.add rule("allow", ctlSubject, ctlExecScopes)
  if remote:
    # [SPEC CA §3.4; G1372] A live change of the remote trust file may renew
    # and withdraw what is enrolled. A Runtime, or a key, that is new needs the
    # operator's own `provision` rule, or an offline change.
    rules.add rule(
      "allow",
      ctlSubject,
      cborMap(
        (t("kind"), t("remote-trust")), (t("actions"), texts(["refresh", "revoke"]))
      ),
    )
  # S4: the shell cannot stop, restart, retire or reconfigure the bootstrap
  # services or its own instance; the Loader stays a denied target (P6-47).
  # A lifecycle request names its target's module, and the CA contains a
  # request naming modules only in a modules-only `targets` subject
  # (`policy.patternContains`), so the Runtime Control denies name the
  # reserved modules; check 2 keeps every instance of them a system one.
  let system =
    subjectOf("instances", [LoaderInstanceId, AuthorityInstance, CtlInstance])
  let systemModules =
    subjectOf("modules", [LoaderModuleName, AuthorityModule, CtlModule])
  rules.add denyRule(
    "target-denied",
    ctlSubject,
    rcScope(
      [
        "start_module", "stop_module", "recover_module", "retire_module",
        "update_configuration", "apply_configuration", "update_permission_settings",
      ],
      Opt.none(seq[string]),
      Opt.some(systemModules),
    ),
    execScope(system, ["start", "stop"]),
  )
  # S5: orchestration is restored only by recover_module (R l.3670), and
  # configured only by daemon-config.
  let orchTarget = subjectOf("instances", [OrchestratorInstance])
  rules.add denyRule(
    "target-denied",
    ctlSubject,
    rcScope(
      [
        "start_module", "stop_module", "retire_module", "update_configuration",
        "apply_configuration", "update_permission_settings",
      ],
      Opt.none(seq[string]),
      Opt.some(subjectOf("modules", [OrchestratorModule])),
    ),
    execScope(orchTarget, ["stop"]),
  )
  if cli:
    # S6: lcn_call's Runtime Control, as a consumer: discovery and routes. A
    # method list with no event list covers every subscription too (as in S2).
    let cliSubject = subjectOf("instances", [CliInstance])
    rules.add rule("allow", cliSubject, rcScope(CliMethods, Opt.none(seq[string])))
    # S7: of the events, only those `events` follows by default (an event
    # request names no method: methods [], events [e]); and no execution.
    var otherEvents: seq[string]
    for name in rcContractInfo().events.keys:
      if name notin CliEvents:
        otherEvents.add(name)
    otherEvents.sort() # the listing in DAEMON.md §5 does not follow a table's order
    if otherEvents.len > 0:
      rules.add denyRule(
        "consumer-denied", cliSubject, rcScope(newSeq[string](), Opt.some(otherEvents))
      )
    rules.add denyRule(
      "consumer-denied", cliSubject, execScope(cborMap(), ["start", "stop"])
    )
    # S8: the shell cannot reconfigure, change permissions of, or retire
    # lcn_call; it may start, stop and recover it (the activation, DAEMON.md §7a).
    rules.add denyRule(
      "target-denied",
      ctlSubject,
      rcScope(
        [
          "retire_module", "update_configuration", "apply_configuration",
          "update_permission_settings",
        ],
        Opt.none(seq[string]),
        Opt.some(subjectOf("modules", [CliModule])),
      ),
    )
    # S15 [5-8 Option 2; G728; RDC-F6]: lcn_call discovers the Capability
    # Authority, holds a route to it, and calls `get_grant`, `issue_grant`,
    # `list_grants`, `query_audit`, and `revoke_grant`. The operator's `issue`,
    # `revoke`, and `inspect` policy rules decide all five (CA §4, §7, l.806):
    # without one, none does or shows anything.
    rules.add rule(
      "allow",
      cliSubject,
      cborMap(
        (t("kind"), t("provider-access")),
        (t("contract"), t("capability-authority")),
        (t("actions"), texts(["discover"])),
      ),
      cborMap(
        (t("kind"), t("provider-access")),
        (t("contract"), t("capability-authority")),
        (t("actions"), texts(["call", "establish-route", "renew-route"])),
        (t("providers"), subjectOf("instances", [AuthorityInstance])),
        (
          t("access"),
          cborMap(
            (
              t("methods"),
              texts(
                [
                  "get_grant", "issue_grant", "list_grants", "query_audit",
                  "revoke_grant",
                ]
              ),
            )
          ),
        ),
      ),
    )
  if pm.isSome:
    # [G402] The Package Manager's routes to its Storage providers, which are
    # ordinary module routes: logosd issues each and decides its Hello.
    let pmSubject = subjectOf("instances", [pm.get.instance])
    # A subject's list is a set: each provider once, ascending.
    var named = pm.get.providers.toHashSet.toSeq
    named.sort()
    let providers = subjectOf("instances", named)
    # S9 (the first three): the Runtime Control methods that hold a route,
    # and `list_modules` (a route names a provider record, not an instance),
    # no Runtime Control event (as S3), and the route and the three calls.
    # The Runtime Control rule names no `targets`: `establish_route` and a
    # list decide with no target, `renew_route` and `close_route` name a route,
    # and this authority never narrows an allow (AUTHORITY-POLICY.md; CA l.124
    # permits it, nothing requires it), so a targeted rule would allow none of
    # them. The provider-access rule names the providers.
    rules.add rule(
      "allow",
      pmSubject,
      rcScope(
        ["close_route", "establish_route", "list_modules", "renew_route"],
        Opt.none(seq[string]),
      ),
    )
    rules.add denyRule(
      "consumer-denied", pmSubject, rcScope(newSeq[string](), Opt.none(seq[string]))
    )
    rules.add rule(
      "allow",
      pmSubject,
      cborMap(
        (t("kind"), t("provider-access")),
        (t("contract"), storageFetchContract()),
        (t("actions"), texts(["call", "establish-route", "renew-route"])),
        (t("providers"), providers),
        (
          t("access"),
          cborMap(
            (
              t("methods"),
              roots(
                [
                  LcnStorageFetchStatObjectRoot, LcnStorageFetchReadObjectRoot,
                  LcnStorageFetchFetchReadinessRoot,
                ]
              ),
            )
          ),
        ),
      ),
    )
    # S10: its subscription to fetch_readiness_changed on those routes.
    rules.add rule(
      "allow",
      pmSubject,
      cborMap(
        (t("kind"), t("provider-access")),
        (t("contract"), storageFetchContract()),
        (t("actions"), texts(["subscribe-event"])),
        (t("providers"), providers),
        (
          t("access"),
          cborMap((t("subscribe_events"), roots([LcnStorageFetchReadinessChangedRoot]))),
        ),
      ),
    )
    # S11: the providers publish that event (STORAGE-FETCH §8).
    rules.add rule(
      "allow",
      providers,
      cborMap(
        (t("kind"), t("provider-access")),
        (t("contract"), storageFetchContract()),
        (t("actions"), texts(["publish-event"])),
        (
          t("access"),
          cborMap((t("publish_events"), roots([LcnStorageFetchReadinessChangedRoot]))),
        ),
      ),
    )
    # S12 [G491]: as S8 for lcn_call, the shell may start, stop and recover the
    # composed Package Manager, and cannot retire, reconfigure or change its
    # permissions.
    rules.add denyRule(
      "target-denied",
      ctlSubject,
      rcScope(
        [
          "retire_module", "update_configuration", "apply_configuration",
          "update_permission_settings",
        ],
        Opt.none(seq[string]),
        Opt.some(subjectOf("modules", [PmModule])),
      ),
    )
    # S13 [G503]: the Package Manager publishes its two events,
    # installed_packages_changed and operation_progress (PM §15.1, §15.2), each
    # to the readers its own scope names.
    let contract = ?pmContract()
    rules.add rule(
      "allow",
      pmSubject,
      cborMap(
        (t("kind"), t("provider-access")),
        (t("contract"), contract),
        (t("actions"), texts(["publish-event"])),
      ),
    )
    if cli:
      # S14 [G503]: lcn_call discovers the composed Package Manager, holds routes
      # to it, calls its eight methods, mutations included (the owner's Q14 (a),
      # 2026-11-23), and subscribes to its two events. Whether a list or a watch
      # is answered is the Package Manager's own check (`readers`, G498). A
      # discovery names a contract and no provider (`engine.describeProvider`), so
      # a pattern with `providers` never covers it: the rule's first pattern allows
      # it on the contract, the second the rest at the Package Manager only; each
      # requested scope needs one of them (G207).
      rules.add rule(
        "allow",
        subjectOf("instances", [CliInstance]),
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), contract),
          (t("actions"), texts(["discover"])),
        ),
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), contract),
          (
            t("actions"),
            texts(["call", "establish-route", "renew-route", "subscribe-event"]),
          ),
          (t("providers"), pmSubject),
        ),
      )
  if views.isSome:
    # S16 [G967, G975]: every basecamp_view instance's Runtime Control
    # (basecamp_shell and each view, module-wide: one of Fable's two module-wide
    # rules): its own id (`get_self`, for `ready`), routes by root to its
    # targets and their descriptions (no `list_modules`). A module-wide
    # `establish_route` opens nothing by itself: each target's access is a
    # grant naming the instance (S17, the view's grant). basecamp_shell: no
    # Runtime Control event, no execution.
    let shellSubject = subjectOf("instances", [ShellInstance])
    rules.add rule(
      "allow",
      subjectOf("modules", [ViewModule]),
      rcScope(ViewRcMethods, Opt.none(seq[string])),
    )
    rules.add rule(
      "allow", shellSubject, rcScope(["describe_provider"], Opt.none(seq[string]))
    )
    rules.add denyRule(
      "consumer-denied", shellSubject, rcScope(newSeq[string](), Opt.none(seq[string]))
    )
    rules.add denyRule(
      "consumer-denied", shellSubject, execScope(cborMap(), ["start", "stop"])
    )
    # S17 [G967 on; plan §2.4]: its targets. The composed Package Manager's read
    # methods and its installed_packages_changed event; the intents module's
    # presenter methods and events, which no other consumer is granted, and the
    # requester methods `requester_methods` names (the shell's own intents;
    # Fable's ruling (D)). A
    # pattern listing subscribe_events never covers a call (`listCovers`), so the
    # calls and the subscriptions are two patterns, as S9 and S10.
    if pm.isSome:
      let pmSubject = subjectOf("instances", [pm.get.instance])
      let contract = ?pmContract()
      let (methods, events) = ?pmReadAccess()
      rules.add rule(
        "allow",
        shellSubject,
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), contract),
          (t("actions"), texts(["discover"])),
        ),
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), contract),
          (t("actions"), texts(["call", "establish-route", "renew-route"])),
          (t("providers"), pmSubject),
          (t("access"), cborMap((t("methods"), byteRoots(methods)))),
        ),
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), contract),
          (t("actions"), texts(["subscribe-event"])),
          (t("providers"), pmSubject),
          (t("access"), cborMap((t("subscribe_events"), byteRoots(events)))),
        ),
      )
    if views.get.intents.isSome:
      let i = views.get.intents.get
      var root: array[32, byte]
      for k in 0 ..< 32:
        root[k] = i.root[k]
      let contract = commitmentValue(root)
      let providers = subjectOf("instances", [i.instance])
      var patterns = @[
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), contract),
          (t("actions"), texts(["discover"])),
        ),
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), contract),
          (t("actions"), texts(["call", "establish-route", "renew-route"])),
          (t("providers"), providers),
          (t("access"), cborMap((t("methods"), byteRoots(i.methods & i.requester)))),
        ),
      ]
      if i.events.len > 0:
        patterns.add(
          cborMap(
            (t("kind"), t("provider-access")),
            (t("contract"), contract),
            (t("actions"), texts(["subscribe-event"])),
            (t("providers"), providers),
            (t("access"), cborMap((t("subscribe_events"), byteRoots(i.events)))),
          )
        )
      rules.add rule("allow", shellSubject, patterns)
    # S20 [G984; Fable's basecamp-builtin-backends ruling, item 3]: a built-in
    # app's view, which logosd composes, holds what a paired view's grant holds
    # (G975): `discover` on its backend's primary contract, with no provider;
    # `call`, `establish-route`, `renew-route` and `subscribe-event` on it, on
    # that backend alone; and Runtime Control's `describe_provider` on that
    # backend. S16 covers its other Runtime Control methods.
    for b in views.get.builtinApps:
      var root: array[32, byte]
      for k in 0 ..< 32:
        root[k] = b.root[k]
      let contract = commitmentValue(root)
      let backend = subjectOf("instances", [b.backend])
      rules.add rule(
        "allow",
        subjectOf("instances", [b.view]),
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), contract),
          (t("actions"), texts(["discover"])),
        ),
        cborMap(
          (t("kind"), t("provider-access")),
          (t("contract"), contract),
          (
            t("actions"),
            texts(["call", "establish-route", "renew-route", "subscribe-event"]),
          ),
          (t("providers"), backend),
        ),
        rcScope(["describe_provider"], Opt.none(seq[string]), Opt.some(backend)),
      )
    # S22 [G988; Fable's built-in-backends ruling (b), its rule table; planning
    # 2026-12-09]: a built-in app's backend that `package_manager.readers` lists
    # reads the composed Package Manager and the catalog's one storage provider,
    # and nothing else of either. Basecamp holds no description of those two
    # providers, so logosd composes their rules from the pinned contract data
    # (managed mode writes the intents ones from intents_module's `.lcnbd`).
    # - Runtime Control: the three methods a route needs. No `list_modules`
    #   and no `describe_provider`: a `single` route request enumerates no
    #   candidates and needs no `discover` decision (RUNTIME l.1423); the
    #   Runtime takes the first candidate the authority allows, and the rules
    #   below name one provider each. A module-wide `establish_route` opens nothing
    #   by itself (as S16).
    # - The Package Manager: basecamp_shell's reads (S17), the watch included,
    #   since `installed_packages_changed` arrives only through a watch's own
    #   call, never broadcast (PM l.1744-1745). No operation, no
    #   handoff, no `operation_progress`: under (b) the shell executes.
    # - Storage fetch: `stat_object` and `read_object`, at the catalog binding's
    #   provider alone; no `fetch_readiness`, no other binding.
    if pm.isSome:
      let pmSubject = subjectOf("instances", [pm.get.instance])
      let contract = ?pmContract()
      let (methods, events) = ?pmReadAccess()
      let catalog = subjectOf("instances", [pm.get.catalogProvider])
      for b in views.get.builtinApps:
        if b.backend notin pm.get.readers:
          continue
        let backend = subjectOf("instances", [b.backend])
        rules.add rule(
          "allow",
          backend,
          rcScope(
            ["close_route", "establish_route", "renew_route"], Opt.none(seq[string])
          ),
        )
        rules.add rule(
          "allow",
          backend,
          cborMap(
            (t("kind"), t("provider-access")),
            (t("contract"), contract),
            (t("actions"), texts(["call", "establish-route", "renew-route"])),
            (t("providers"), pmSubject),
            (t("access"), cborMap((t("methods"), byteRoots(methods)))),
          ),
          cborMap(
            (t("kind"), t("provider-access")),
            (t("contract"), contract),
            (t("actions"), texts(["subscribe-event"])),
            (t("providers"), pmSubject),
            (t("access"), cborMap((t("subscribe_events"), byteRoots(events)))),
          ),
        )
        rules.add rule(
          "allow",
          backend,
          cborMap(
            (t("kind"), t("provider-access")),
            (t("contract"), storageFetchContract()),
            (t("actions"), texts(["call", "establish-route", "renew-route"])),
            (t("providers"), catalog),
            (
              t("access"),
              cborMap(
                (
                  t("methods"),
                  roots([LcnStorageFetchStatObjectRoot, LcnStorageFetchReadObjectRoot]),
                )
              ),
            ),
          ),
        )
    # S18 [G967 on; plan §2.2; G975]: as S8, the shell can start, stop and
    # recover any basecamp_view instance, and cannot reconfigure or change the
    # permissions of one: its settings come from protected state only. The
    # retirement of a basecamp_view instance is logosd's own (the sweep, an
    # undone pairing, uninstall) and goes out as this same instance, so policy
    # cannot tell it from a client's (and a runtime-control deny names modules
    # alone): the socket refuses a client's `retire_module` of any
    # basecamp_view instance, basecamp_shell included, as it does a client's
    # `create_module` of one (Fable's stage-2 points §4, question 3).
    rules.add denyRule(
      "target-denied",
      ctlSubject,
      rcScope(
        ["update_configuration", "apply_configuration", "update_permission_settings"],
        Opt.none(seq[string]),
        Opt.some(subjectOf("modules", [ViewModule])),
      ),
    )
    # S21 [G985; Fable's built-in-backends ruling, intents settings, condition
    # 1]: as S12 and S18, no online command changes the presenter and the
    # confirmation requesters `intents_module`'s configuration binds. A
    # runtime-control deny names modules, so S21 names the module of the
    # `modules` entry `ui_views.intents` names; one that is not an entry has
    # no configuration logosd provisions.
    if views.get.intents.isSome and views.get.intents.get.module.isSome:
      rules.add denyRule(
        "target-denied",
        ctlSubject,
        rcScope(
          ["update_configuration", "apply_configuration", "update_permission_settings"],
          Opt.none(seq[string]),
          Opt.some(subjectOf("modules", [views.get.intents.get.module.get])),
        ),
      )
  # S19 [G973; D1-C2]: S3's counterpart for `sandbox`, independent of `ui_views`.
  # The logosctl instance may start any local instance into `sandbox` with any
  # of the active profile's OS-enforced permissions (or `[]` under v1): what an
  # instance holds is its settings', which the owner's approval sets within its
  # manifest's requests (G970). `start` only, `sandbox` only, never `host-ambient`.
  if sandboxStarts:
    var sandboxPatterns = @[sandboxStartScope()]
    for name in sandboxPermissionNames(profileName):
      sandboxPatterns.add(
        cborMap((t("kind"), t("permission")), (t("permission"), t(name)))
      )
    rules.add rule("allow", ctlSubject, sandboxPatterns)
  ok(rules)

proc mergedPolicy*(
    p: LcnDcPolicyARCapabilityAuthorityMap,
    orch: OrchestratorSettings,
    cli = false,
    pm = Opt.none(PmSettings),
    prep: openArray[PrepGrant] = [],
    views = Opt.none(UiViewsSettings),
    sandboxStarts = false,
    profileName: string = ProfileV2,
    hostGroupNames: openArray[string] = [],
    remote = false,
    keptStarts: openArray[string] = [],
): Result[LcnAuthorityPolicy, string] =
  ## [G295] The operator's rules and options with the system rules, as one
  ## `lcn.authority_policy`, every array canonical.
  var rules = ?systemRules(
    orch,
    cli,
    pm,
    prep,
    views,
    sandboxStarts,
    profileName,
    hostGroupNames,
    remote = remote,
    keptStarts = keptStarts,
  )
  for r in p.rules:
    rules.add(toCbor(r))
  var entries: seq[CborEntry] = @[
    (t("format"), t(PolicyFormat)),
    (t("source"), t(p.source)),
    (t("rules"), cborArray(rules)),
  ]
  if p.decision_validity_ms.isSome:
    entries.add((t("decision_validity_ms"), cbor(p.decision_validity_ms.get)))
  if p.remote_use_decision_ttl_ms.isSome:
    entries.add(
      (t("remote_use_decision_ttl_ms"), cbor(p.remote_use_decision_ttl_ms.get))
    )
  if p.audit.isSome:
    entries.add((t("audit"), toCbor(p.audit.get)))
  let v = canonical(cborMap(entries))
  LcnAuthorityPolicy.fromCbor(v).mapErr(
    proc(e: string): string =
      "policy: the merged policy does not match lcn.authority_policy: " & e
  )

# The orchestration module's value ---------------------------------------------------

func effectiveOrdering*(dc: LcnDaemonConfig): Opt[seq[LcnAppOrdering]] =
  ## [5-8] The operator's ordering plus `(package_manager, m.instance)` for every
  ## configured package-backed module `m` (deduplicated; cycles are refused by
  ## `validateSettings` and `parseHostConfig`).
  var pairs = dc.ordering.get(@[])
  var seen = initHashSet[(string, string)]()
  for o in pairs:
    seen.incl((o.prerequisite, o.dependent))
  if dc.package_manager.isSome:
    for m in dc.modules.get(@[]):
      if m.implementation.isPackageBacked:
        let edge = (PmInstance, m.instance)
        if not seen.containsOrIncl(edge):
          pairs.add(LcnAppOrdering(prerequisite: PmInstance, dependent: m.instance))
  if pairs.len > 0:
    Opt.some(pairs)
  else:
    Opt.none(seq[LcnAppOrdering])

proc orchestratorValue*(dc: LcnDaemonConfig): Result[OrchestratorSettings, string] =
  ## [decision 8; G294; 5-8] The authority (under capability-authority), logosctl
  ## and the operator's start list as `defaults` (with `package_manager` ahead of
  ## configured package-backed entries); the effective ordering (G287); the
  ## restart policy.
  var s = OrchestratorSettings()
  if dc.policy.kind == LcnDcPolicyKind.Capability_authority:
    s.authority = Opt.some(
      LcnOrchestratorTarget(module: AuthorityModule, instance: AuthorityInstance)
    )
  var defaults = @[LcnOrchestratorDefault(module: CtlModule, instance: CtlInstance)]
  var pkgDefaults: seq[LcnOrchestratorDefault]
  if dc.orchestration.isSome:
    for id in dc.orchestration.get.start.get(@[]):
      var module = ""
      var pkgBacked = false
      for m in dc.modules.get(@[]):
        if m.instance == id:
          module = m.module
          pkgBacked = m.implementation.isPackageBacked
      let entry = LcnOrchestratorDefault(module: module, instance: id)
      if pkgBacked:
        pkgDefaults.add(entry)
      else:
        defaults.add(entry)
  if dc.package_manager.isSome:
    # [G491; 5-8] The composed Package Manager starts with no operator entry,
    # after non-package-backed entries and before configured package-backed
    # entries; S2 derives its start's authorization from this value.
    defaults.add(LcnOrchestratorDefault(module: PmModule, instance: PmInstance))
  for entry in pkgDefaults:
    defaults.add(entry)
  if dc.ui_views.isSome and dc.ui_views.get.auto_start.get(false):
    # [G967 on] basecamp_shell, when the operator asks; else the shell starts it.
    defaults.add(LcnOrchestratorDefault(module: ViewModule, instance: ShellInstance))
  s.defaults = Opt.some(defaults)
  let ord = effectiveOrdering(dc)
  if ord.isSome:
    var pairs: seq[LcnOrchestratorOrder]
    for o in ord.get:
      pairs.add(
        LcnOrchestratorOrder(prerequisite: o.prerequisite, dependent: o.dependent)
      )
    s.ordering = Opt.some(pairs)
  if dc.orchestration.isSome:
    let o = dc.orchestration.get
    if o.restart.isSome:
      s.restart = Opt.some(
        ?LcnOrchestratorRestart.fromCbor(toCbor(o.restart.get)).mapErr(
          proc(e: string): string =
            "orchestration.restart: " & e
        )
      )
    if o.overrides.isSome:
      var xs: seq[LcnOrchestratorOverride]
      for v in o.overrides.get:
        xs.add(
          ?LcnOrchestratorOverride.fromCbor(toCbor(v)).mapErr(
            proc(e: string): string =
              "orchestration.overrides: " & e
          )
        )
      s.overrides = Opt.some(xs)
    s.resync_ms = o.resync_ms
  validateSettings(s).isOkOr:
    return err("orchestration: " & error)
  ok(s)

# Permissions ------------------------------------------------------------------------

func permissionProfileChoice*(dc: LcnDaemonConfig): LcnAppPermissionsProfileChoice =
  ## [G294; decision 3; Track B; G1134] The selected permission profile: `v1`
  ## when absent, or the configured profile (`v1`, `v2`, or `v3`).
  if dc.permissions.isSome and dc.permissions.get.profile.isSome:
    case dc.permissions.get.profile.get.kind
    of LcnDcPermissionsProfileChoiceKind.Case0:
      LcnAppPermissionsProfileChoice(kind: LcnAppPermissionsProfileChoiceKind.Case0)
    of LcnDcPermissionsProfileChoiceKind.Case1:
      LcnAppPermissionsProfileChoice(kind: LcnAppPermissionsProfileChoiceKind.Case1)
    of LcnDcPermissionsProfileChoiceKind.Case2:
      LcnAppPermissionsProfileChoice(kind: LcnAppPermissionsProfileChoiceKind.Case2)
  else:
    LcnAppPermissionsProfileChoice(kind: LcnAppPermissionsProfileChoiceKind.Case0)

func permissionProfileName*(p: LcnAppPermissionsProfileChoice): string =
  case p.kind
  of LcnAppPermissionsProfileChoiceKind.Case0: ProfileV1
  of LcnAppPermissionsProfileChoiceKind.Case1: ProfileV2
  of LcnAppPermissionsProfileChoiceKind.Case2: ProfileV3

func ambient(): LcnAppPermissionSetting =
  LcnAppPermissionSetting(permission: HostAmbient, constraints: @AmbientConstraints)

func permissionsOf(dc: LcnDaemonConfig, cli: bool, shell = false): LcnAppPermissions =
  ## [G491] The composed Package Manager gets host-ambient for `process`
  ## placement, or empty default-deny `[]` when opted into `sandbox`.
  ## [G294; decision 3; G110, G284; Track B] The reference profile (`v1`) unless
  ## one is named (`v1` or `v2`); the operator's entries; system instances'
  ## settings; and for each operator module without an explicit module entry,
  ## `host-ambient` for `direct_*`/`process` placements and `[]` (default-deny)
  ## for `sandbox` placements (handling mixed-placement modules per instance).
  var initial: seq[LcnAppInitialSettings]
  var namedModules = initHashSet[string]()
  var namedInstances = initHashSet[(string, string)]()
  if dc.permissions.isSome and dc.permissions.get.initial.isSome:
    for e in dc.permissions.get.initial.get:
      initial.add(e)
      if e.instance.isNone:
        namedModules.incl(e.module)
      else:
        namedInstances.incl((e.module, e.instance.get))
  initial.add(
    LcnAppInitialSettings(
      module: OrchestratorModule,
      instance: Opt.some(OrchestratorInstance),
      permissions: @[ambient()],
    )
  )
  initial.add(
    LcnAppInitialSettings(
      module: CtlModule, instance: Opt.some(CtlInstance), permissions: @[ambient()]
    )
  )
  if cli:
    initial.add(
      LcnAppInitialSettings(
        module: CliModule, instance: Opt.some(CliInstance), permissions: @[ambient()]
      )
    )
  if shell:
    # [G967 on] basecamp_shell runs in `process`, as lcn_call; [G975] so does
    # each app's view instance, created at run time (module-wide).
    initial.add(
      LcnAppInitialSettings(
        module: ViewModule, instance: Opt.some(ShellInstance), permissions: @[ambient()]
      )
    )
    initial.add(LcnAppInitialSettings(module: ViewModule, permissions: @[ambient()]))
  if dc.package_manager.isSome:
    let pmSandbox =
      dc.package_manager.get.placement.isSome and
      dc.package_manager.get.placement.get.kind ==
      LcnDcPackageManagerPlacementChoiceKind.Sandbox
    initial.add(
      LcnAppInitialSettings(
        module: PmModule,
        instance: Opt.some(PmInstance),
        permissions: (if pmSandbox: @[] else: @[ambient()]),
      )
    )
  if dc.policy.kind == LcnDcPolicyKind.Capability_authority:
    initial.add(
      LcnAppInitialSettings(
        module: AuthorityModule,
        instance: Opt.some(AuthorityInstance),
        permissions: @[ambient()],
      )
    )
  var declSandbox = initTable[string, bool]()
  var hasNonSandbox = initHashSet[string]()
  var modules: seq[string]
  for m in dc.modules.get(@[]):
    modules.add(m.module)
    if not m.implementation.isSandbox:
      hasNonSandbox.incl(m.module)
  for d in dc.declarations.get(@[]):
    modules.add(d.module)
    declSandbox[d.module] = d.implementation.isSandbox
  for mName in modules:
    if not namedModules.containsOrIncl(mName):
      let modDefaultSandbox =
        if mName in declSandbox:
          declSandbox.getOrDefault(mName)
        else:
          mName notin hasNonSandbox
      initial.add(
        LcnAppInitialSettings(
          module: mName, permissions: (if modDefaultSandbox: @[]
          else: @[ambient()])
        )
      )
      for m in dc.modules.get(@[]):
        if m.module == mName and m.implementation.isSandbox != modDefaultSandbox and
            (m.module, m.instance) notin namedInstances:
          initial.add(
            LcnAppInitialSettings(
              module: m.module,
              instance: Opt.some(m.instance),
              permissions: (if m.implementation.isSandbox: @[]
              else: @[ambient()]),
            )
          )
  let allowPins =
    dc.package_manager.isSome and dc.package_manager.get.allow_runtime_pins.get(false)
  let reqHostAssign = effectiveRequireHostAssignment(dc)
  let defaultPkgPerms =
    if reqHostAssign:
      # [G1127; G1191] Default-deny empty initial permissions when
      # require_host_assignment is active so package-backed instances never
      # start with implicit host-ambient before explicit host assignment.
      Opt.none(seq[LcnAppPermissionSetting])
    elif allowPins or hasProcessPackageBacked(dc):
      Opt.some(@[ambient()])
    else:
      Opt.none(seq[LcnAppPermissionSetting])
  LcnAppPermissions(
    profile: permissionProfileChoice(dc),
    initial: Opt.some(initial),
    default_package_permissions: defaultPkgPerms,
  )

# The host program -------------------------------------------------------------------

proc realPath(p: string): string =
  when defined(posix):
    var buf: array[4096, char]
    if realpath(cstring(p), cast[cstring](addr buf[0])) != nil:
      return $cast[cstring](addr buf[0])
  elif defined(windows):
    let fin = winFinalPath(p)
    if fin.isOk:
      return fin.get
  p

proc defaultModuleHost*(exe: string): Opt[string] =
  ## [G294; C17] `<d>/../libexec/logos-core/logos-module-host`, else
  ## `<d>/logos-module-host`, where `<d>` is the directory of logosd's own
  ## executable after its links are resolved, so a Nix profile's link resolves
  ## into the store path. None when neither exists.
  if exe.len == 0:
    return Opt.none(string)
  let d = realPath(exe).parentDir
  for candidate in [d / LibexecHost, d / ModuleHostName]:
    let p = candidate.normalizedPath
    if fileExists(p):
      return Opt.some(realPath(p))
  Opt.none(string)

proc defaultRemoteProgram*(exe: string): Opt[string] =
  ## [G411] `logos_remote`, found as `defaultModuleHost` finds the Module Host.
  if exe.len == 0:
    return Opt.none(string)
  let d = realPath(exe).parentDir
  for candidate in [d / LibexecRemote, d / RemoteProgramName]:
    let p = candidate.normalizedPath
    if fileExists(p):
      return Opt.some(realPath(p))
  Opt.none(string)

proc programsExe*(own: string): string =
  ## [IMPL-DECISION G1396] The program beside which `logosctl`, `own`, looks
  ## offline for what logosd finds beside itself (`defaultModuleHost`,
  ## `defaultRemoteProgram`, `companionLibrary`): the `logosd` beside it, links
  ## resolved, which `daemon start` runs (G560), else itself. The Nix package of
  ## logosctl holds only a link to logosd, and the programs lie in logosd's.
  ##
  ## Each place counts only with a Module Host that a start would take
  ## (`checkProgramFile`): a build sandbox shows every file of the Nix store as
  ## another user's, and there `init` goes on as long as nothing needs one. A
  ## logosd that is not there is no place, whatever lies in its directory.
  if own.len == 0:
    return own
  let logosd = realPath(own).parentDir / LogosdName
  if fileExists(logosd):
    let host = defaultModuleHost(logosd)
    if host.isSome and checkProgramFile("module_host", host.get).isOk:
      return realPath(logosd)
  own

proc companionLibrary*(exe: string, library = CliLibrary): Opt[string] =
  ## [G343] `<d>/../lib/logos-core/liblcn_call.{so,dylib}`, `<d>` as for the
  ## Module Host; none when `exe` is empty. [G491] `library` names another
  ## companion library there (`PmLibrary`).
  if exe.len == 0:
    return Opt.none(string)
  Opt.some((realPath(exe).parentDir / LibDir / library).normalizedPath)

proc cliArtifact*(c: DaemonConfig, exe: string): Opt[LcnAppArtifact] =
  ## [G343] `cli.artifact`, else the companion library with the compiled hash;
  ## none: this logosd composes no lcn_call.
  if c.cli.artifact.isSome:
    return c.cli.artifact
  when lcnCallArtifactHash.len == 0:
    Opt.none(LcnAppArtifact)
  else:
    let path = companionLibrary(exe).valueOr:
      return Opt.none(LcnAppArtifact)
    let hash = hex.fromHex(lcnCallArtifactHash).valueOr:
      return Opt.none(LcnAppArtifact)
    Opt.some(LcnAppArtifact(id: LcnCallArtifactId, local_path: path, hash: hash))

proc viewArtifact*(c: DaemonConfig, exe: string): Opt[LcnAppArtifact] =
  ## [G967 on] `ui_views.artifact`, else the companion `libbasecamp_view` with
  ## the compiled hash.
  if c.uiViews.isNone:
    return Opt.none(LcnAppArtifact)
  if c.uiViews.get.artifact.isSome:
    return c.uiViews.get.artifact
  when basecampViewArtifactHash.len == 0:
    Opt.none(LcnAppArtifact)
  else:
    let path = companionLibrary(exe, ViewLibrary).valueOr:
      return Opt.none(LcnAppArtifact)
    let hash = hex.fromHex(basecampViewArtifactHash).valueOr:
      return Opt.none(LcnAppArtifact)
    Opt.some(LcnAppArtifact(id: BasecampViewArtifactId, local_path: path, hash: hash))

proc standInViewArtifact(exe: string): LcnAppArtifact =
  let fallback =
    when defined(windows):
      "C:\\lib\\logos-core\\" & ViewLibrary
    else:
      "/" & "lib" / "logos-core" / ViewLibrary
  let path = companionLibrary(exe, ViewLibrary).get(fallback)
  LcnAppArtifact(id: BasecampViewArtifactId, local_path: path, hash: newSeq[byte](32))

proc pmArtifact*(c: DaemonConfig, exe: string): Opt[LcnAppArtifact] =
  ## [G491] `package_manager.artifact`, else the companion library with the
  ## compiled hash; none: this logosd cannot compose the Package Manager.
  if c.pm.isNone:
    return Opt.none(LcnAppArtifact)
  if c.pm.get.artifact.isSome:
    return c.pm.get.artifact
  when pmArtifactHash.len == 0:
    Opt.none(LcnAppArtifact)
  else:
    let path = companionLibrary(exe, PmLibrary).valueOr:
      return Opt.none(LcnAppArtifact)
    let hash = hex.fromHex(pmArtifactHash).valueOr:
      return Opt.none(LcnAppArtifact)
    Opt.some(LcnAppArtifact(id: PmArtifactId, local_path: path, hash: hash))

proc standInPmArtifact(exe: string): LcnAppArtifact =
  ## [G491] What logosctl's checks compose for the companion library: its place
  ## beside `exe` (an absolute path whatever `exe` is) and an all-zero digest. It
  ## is only checked, never started.
  let fallback =
    when defined(windows):
      "C:\\lib\\logos-core\\" & PmLibrary
    else:
      "/" & "lib" / "logos-core" / PmLibrary
  let path = companionLibrary(exe, PmLibrary).get(fallback)
  LcnAppArtifact(id: PmArtifactId, local_path: path, hash: newSeq[byte](32))

func pmRecord(
    pm: PmSettings, artifact: LcnAppArtifact, root: openArray[byte]
): LcnAppModule =
  ## [G491; Track B] The Package Manager instance: hosted in its own process
  ## (`process` by default, or opt-in `sandbox`), its primary contract PM App A
  ## (`root`, so that the Runtime gives it a provider record, RUNTIME
  ## l.2799-2806), its state assignment `package_manager.state`, no
  ## configuration (its input is protected, G400), no `requires` or
  ## `requested_permissions`.
  let impl =
    if pm.placement == "sandbox":
      LcnAppImplementation(
        kind: LcnAppImplementationKind.Sandbox_hosted_dynamic,
        arm_Sandbox_hosted_dynamic:
          LcnAppImplementationARSandboxHostedDynamicMap(artifact: artifact),
      )
    else:
      LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic:
          LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
      )
  LcnAppModule(
    instance: PmInstance,
    module: PmModule,
    implementation: impl,
    primary_contract: Opt.some(SchemaCommitment(schema_root: @root)),
    state_assignment: Opt.some(pm.state),
  )

func cliSocketPath*(s: Session, socketDir: string): string =
  ## [G344] `run/lcn_call.sock`, or in `cli.socket_dir`; logosctl's launcher
  ## reads the same rule.
  (if socketDir.len > 0: socketDir else: s.runDir) / CliSocketName

func cliSocketPath*(s: Session, c: DaemonConfig): string =
  cliSocketPath(s, c.cli.socketDir)

func shellSocketPath*(s: Session, socketDir: string): string =
  ## [G967 on] basecamp_shell's socket.
  (if socketDir.len > 0: socketDir else: s.runDir) / ShellSocketName

func shellSocketPath*(s: Session, c: DaemonConfig): string =
  if c.uiViews.isSome:
    shellSocketPath(s, c.uiViews.get.socketDir)
  else:
    shellSocketPath(s, "")

func viewsDir*(s: Session): string =
  ## [G967 on; plan §2.2] The view instances' sockets, `v<pair>.sock`.
  s.runDir / ViewsDirName

func deploymentOf(c: DaemonConfig): BasecampViewSettingsDeploymentChoice =
  BasecampViewSettingsDeploymentChoice(
    kind:
      if c.production:
        BasecampViewSettingsDeploymentChoiceKind.Production
      else:
        BasecampViewSettingsDeploymentChoiceKind.Non_production
  )

proc shellTargets*(c: DaemonConfig): Result[seq[BasecampViewTarget], string] =
  ## [G967 on; plan §2.4] basecamp_shell's targets, in the index order the wire
  ## uses: the composed Package Manager, then the intents module; each route's
  ## access is what S17 grants.
  var targets: seq[BasecampViewTarget]
  if c.pm.isSome:
    let cs = pmContractSet().valueOr:
      return err("package_manager: the pinned Package Manager contract: " & error)
    let (methods, events) = ?pmReadAccess()
    targets.add(
      BasecampViewTarget(
        name: "package_manager",
        instance: c.pm.get.instance,
        contract_root: @(cs.primary.root),
        methods: Opt.some(methods),
        subscribe_events: Opt.some(events),
      )
    )
  if c.uiViews.get.intents.isSome:
    let i = c.uiViews.get.intents.get
    var ms = i.methods & i.requester
    ms.sort(byteOrder)
    var es = i.events
    es.sort(byteOrder)
    targets.add(
      BasecampViewTarget(
        name: "intents",
        instance: i.instance,
        contract_root: i.root,
        methods: Opt.some(ms),
        subscribe_events: (if es.len > 0: Opt.some(es)
        else: Opt.none(seq[seq[byte]])),
      )
    )
  if targets.len == 0:
    return err(
      "ui_views: basecamp_shell would have no target: compose package_manager or " &
        "name ui_views.intents"
    )
  ok(targets)

proc shellSettings*(s: Session, c: DaemonConfig): Result[seq[byte], string] =
  ## [G967 on, G976] basecamp_shell's settings: its protected input.
  let targets = ?shellTargets(c)
  encodeSettings(
    BasecampViewSettings(
      socket: shellSocketPath(s, c),
      shape:
        BasecampViewSettingsShapeChoice(kind: BasecampViewSettingsShapeChoiceKind.Shell),
      deployment: deploymentOf(c),
      targets: targets,
      idle_timeout_ms: uint32(c.uiViews.get.idleTimeoutMs),
    )
  )

func shellRecord(artifact: LcnAppArtifact): LcnAppModule =
  ## [G967 on, G976] basecamp_shell: hosted, in `process`; its settings are its
  ## protected input, so it has a state assignment and no configuration.
  LcnAppModule(
    instance: ShellInstance,
    module: ViewModule,
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Process_hosted_dynamic,
      arm_Process_hosted_dynamic:
        LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
    ),
    state_assignment: Opt.some(ShellState),
  )

func builtinViewRecord(artifact: LcnAppArtifact, b: BuiltinApp): LcnAppModule =
  ## [G984] A built-in app's view instance: composed like basecamp_shell, in
  ## `process`, its settings its protected input (G976), under its own state
  ## assignment.
  LcnAppModule(
    instance: b.view,
    module: ViewModule,
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Process_hosted_dynamic,
      arm_Process_hosted_dynamic:
        LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
    ),
    state_assignment: Opt.some(b.view),
  )

proc builtinViewSettings*(
    s: Session, c: DaemonConfig, b: BuiltinApp
): Result[seq[byte], string] =
  ## [G984] A built-in app's view settings: a paired view's (G975), from
  ## protected configuration instead of a verified handoff. One target, the
  ## backend, by `contract_root`, with the whole contract (S20 decides what
  ## passes); its socket `<session>/run/views/v<pair>.sock`.
  encodeSettings(
    BasecampViewSettings(
      socket: viewSocketPath(s, b.pair),
      shape:
        BasecampViewSettingsShapeChoice(kind: BasecampViewSettingsShapeChoiceKind.View),
      deployment: deploymentOf(c),
      targets: @[
        BasecampViewTarget(name: "backend", instance: b.backend, contract_root: b.root)
      ],
      idle_timeout_ms: uint32(c.uiViews.get.idleTimeoutMs),
    )
  )

func viewDeclaration(artifact: LcnAppArtifact): LcnAppDeclaration =
  ## [G975, G976] An app's view instance: what logosd's own `create_module` of
  ## `basecamp_view` makes (the pairing, `ctlmodule.nim`). The artifact is
  ## basecamp_shell's, whose digest logosd composes; `persistent_state` gives
  ## each instance the state directory its protected input needs (G400).
  LcnAppDeclaration(
    module: ViewModule,
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Process_hosted_dynamic,
      arm_Process_hosted_dynamic:
        LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
    ),
    persistent_state: Opt.some(true),
  )

proc cliRecord(
    s: Session, c: DaemonConfig, artifact: LcnAppArtifact
): Result[LcnAppModule, string] =
  ## [G343, G418] The lcn_call instance: hosted, its settings provisioned.
  var cliNodes: seq[LcnCallNode]
  for n in c.remote.nodes:
    let profChoice =
      if n.profile == "logos.remote.open.tls-tcp":
        Opt.some(LcnCallNodeProfileChoice(kind: LcnCallNodeProfileChoiceKind.Case1))
      else:
        Opt.some(LcnCallNodeProfileChoice(kind: LcnCallNodeProfileChoiceKind.Case0))
    let admOpt =
      if n.admission.isSome:
        let a = n.admission.get
        Opt.some(LcnCallOpenAdmission(host: a.host, port: a.port, provider: a.provider))
      else:
        Opt.none(LcnCallOpenAdmission)
    cliNodes.add(
      LcnCallNode(
        name: n.name,
        runtime_instance_id: n.runtimeId,
        host: n.host,
        port: n.port,
        profile: profChoice,
        admission: admOpt,
      )
    )
  let settings = LcnCallSettings(
    socket: cliSocketPath(s, c),
    deployment: LcnCallSettingsDeploymentChoice(
      kind:
        if c.production:
          LcnCallSettingsDeploymentChoiceKind.Production
        else:
          LcnCallSettingsDeploymentChoiceKind.Non_production
    ),
    workers: uint8(c.cli.workers),
    streams: uint8(c.cli.streams),
    idle_timeout_ms: uint32(c.cli.idleTimeoutMs),
    route_idle_ms: uint32(c.cli.routeIdleMs),
    nodes: (if cliNodes.len > 0: Opt.some(cliNodes)
    else: Opt.none(seq[LcnCallNode])),
  )
  let declaration = ?lcnCallDeclaration()
  let provisioned = ?encodeSettings(settings)
  ok(
    LcnAppModule(
      instance: CliInstance,
      module: CliModule,
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic:
          LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
      ),
      configuration: Opt.some(declaration),
      provisioned_configuration: Opt.some(provisioned),
    )
  )

proc pmInputOf(
    c: DaemonConfig,
    cliComposed, shellComposed: bool,
    modules: openArray[LcnAppModule],
    cliCompanion = false,
): Result[seq[byte], string] =
  ## [IMPL-DECISION G399, G498; G967] The composed `lcn.pm_input`: the checked
  ## section's, with its readers (C4) and the Runtime their calls come from.
  ## Without `package_manager.readers` the default readers are every composed
  ## daemon consumer (`lcn_call`, `basecamp_shell` [G967 on]), and
  ## none when none is composed; a listed reader is an instance this start runs,
  ## never the Package Manager itself. [G491] `cliCompanion`: logosctl's check,
  ## which cannot know whether the logosd that starts composes `lcn_call`; a
  ## listed `lcn_call` is then the start's to decide, as the companion
  ## libraries are (G491).
  let dc = c.value
  let given = dc.package_manager.get.readers
  var readers: seq[string]
  if given.isSome:
    var running = initHashSet[string]()
    for m in modules:
      running.incl(m.instance)
    var seen = initHashSet[string]()
    for r in given.get:
      if seen.containsOrIncl(r):
        return err("package_manager.readers names " & r & " twice")
      if r == PmInstance:
        return err("package_manager.readers names the Package Manager's own instance")
      if r notin running and not (r == CliInstance and cliCompanion):
        return err(
          "package_manager.readers names " & r &
            ", which is not an instance this start runs"
        )
      readers.add(r)
  else:
    if cliComposed:
      readers.add(CliInstance)
    if shellComposed:
      readers.add(ShellInstance)
  let v = decodeCbor(c.pm.get.input).valueOr:
    return err("package_manager: the composed input does not decode: " & $error)
  var entries = v.entries
  if readers.len > 0:
    var items: seq[CborValue]
    for r in readers:
      items.add(cbor(r))
    entries.add((cbor("readers"), CborValue(kind: ckArray, items: items)))
  entries.add((cbor("runtime_instance_id"), cbor(dc.runtime.runtime_instance_id)))
  ok(encodeCbor(cborMap(entries)))

proc protectedInputsOf(
    c: DaemonConfig,
    cliComposed, shellComposed: bool,
    modules: openArray[LcnAppModule],
    shellInput: Opt[seq[byte]],
    builtinInputs: openArray[(string, seq[byte])] = [],
    cliCompanion = false,
): Result[Opt[seq[LcnAppProtectedInput]], string] =
  ## [IMPL-DECISION G399, G400] With `package_manager`, its instance's
  ## `lcn.pm_input`; [G976] with `ui_views`, basecamp_shell's settings. An app's
  ## view instance gets its own at run time (`runtimeReplaceProtectedInput`).
  var inputs: seq[LcnAppProtectedInput]
  if c.pm.isSome:
    let input = ?pmInputOf(c, cliComposed, shellComposed, modules, cliCompanion)
    inputs.add(LcnAppProtectedInput(instance: c.pm.get.instance, input: input))
  if shellInput.isSome:
    inputs.add(LcnAppProtectedInput(instance: ShellInstance, input: shellInput.get))
  for (instance, input) in builtinInputs:
    # [G984] each built-in app's view
    inputs.add(LcnAppProtectedInput(instance: instance, input: input))
  if inputs.len == 0:
    return ok(Opt.none(seq[LcnAppProtectedInput]))
  ok(Opt.some(inputs))

# Composition ------------------------------------------------------------------------

func staticModule(instance, module, binding: string): LcnAppModule =
  LcnAppModule(
    instance: instance,
    module: module,
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Direct_static,
      arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: binding),
    ),
  )

proc remoteValue*(
    c: DaemonConfig, seen: Opt[RemoteSeen]
): Result[(Opt[LcnAppRemote], Retained), string] =
  ## [G408, G412] The host configuration's `remote`, with `remote.enabled`:
  ## this start's trust snapshot, as the remote processes take it, and the
  ## deployment's records with the retained disables whose configuration
  ## entry is unchanged applied (Q4). Without what the start read (a check
  ## before it, `logosctl daemon config check`) the snapshot is an empty one
  ## and nothing is retained, so the records are still checked.
  if not c.remote.enabled:
    return ok((Opt.none(LcnAppRemote), Retained()))
  let t =
    if seen.isSome:
      seen.get.snapshot
    else:
      ?newTrustSnapshot(0, [], [])
  var x = c.value.remote.get
  var retained = Retained()
  if seen.isSome:
    retained = ?applyRetained(x, seen.get.exposure)
  let snapshot = ?snapshotMessage(t).encode
  ok(
    (
      Opt.some(
        LcnAppRemote(
          snapshot: Opt.some(snapshot),
          listeners: x.listeners,
          exports: x.exports,
          facades: x.facades,
          facade_freshness_ms: x.facade_freshness_ms,
          max_continuation_hops: x.max_continuation_hops,
        )
      ),
      retained,
    )
  )

proc compose*(
    s: Session,
    c: DaemonConfig,
    exe = "",
    remote = Opt.none(RemoteSeen),
    pmCompanion = PmCompanion,
    viewCompanion = ViewCompanion,
    cliCompanion = false,
    installs: openArray[LcnModuleInstallEntry] = [],
    groupAdmissions: openArray[LcnHostGroupAdmission] = [],
    keptStarts: openArray[string] = [],
): Result[Composition, string] =
  ## [G294] The derived host configuration. `exe` is logosd's executable, for
  ## the default `module_host` and `remote_program`; empty: none. `remote` is
  ## what this start read of the remote inputs (G408), with `remote.enabled`.
  ## `pmCompanion` (G491): the logosd that will start has the companion Package
  ## Manager library; true from logosctl, which composes a stand-in for it.
  ## `cliCompanion` [G491]: true from logosctl's check, where a `lcn_call` the
  ## start may compose is not refused as a reader (`pmInputOf`).
  ## `keptStarts` as for `systemRules`: empty at a start.
  let dc = c.value
  let orch = ?orchestratorValue(dc)
  var orchRecord =
    staticModule(OrchestratorInstance, OrchestratorModule, OrchestratorBinding)
  orchRecord.state_assignment = Opt.some(OrchestratorState)
  orchRecord.configuration = Opt.some(?orchestratorDeclaration())
  orchRecord.provisioned_configuration = Opt.some(?encodeSettings(orch))
  var modules = @[orchRecord, staticModule(CtlInstance, CtlModule, CtlBinding)]
  let cliArt = cliArtifact(c, exe)
  if cliArt.isSome:
    modules.add(?cliRecord(s, c, cliArt.get))
  var shellComposed = false
  var shellInput = Opt.none(seq[byte])
  var builtinInputs: seq[(string, seq[byte])]
  var declarations = dc.declarations
  if c.uiViews.isSome:
    var art = viewArtifact(c, exe)
    if art.isNone and viewCompanion:
      art = Opt.some(standInViewArtifact(exe))
    if art.isNone:
      return err(
        "ui_views: this logosd has no basecamp_view library; give ui_views.artifact"
      )
    modules.add(shellRecord(art.get))
    shellInput = Opt.some(?shellSettings(s, c))
    for b in c.uiViews.get.builtinApps:
      modules.add(builtinViewRecord(art.get, b))
      let settings = ?builtinViewSettings(s, c, b)
      builtinInputs.add((b.view, settings))
    var decls = declarations.get(@[])
    decls.add(viewDeclaration(art.get))
    declarations = Opt.some(decls)
    shellComposed = true
  let profName = permissionProfileName(permissionProfileChoice(dc))
  let allowPins = c.pm.isSome and dc.package_manager.get.allow_runtime_pins.get(false)
  let enableSandboxStarts =
    (c.uiViews.isSome and profName in [ProfileV2, ProfileV3]) or allowPins
  # [D1-C3; G1241] Merge offline host_program_assignments, resource_folders,
  # host_channels, and host_groups with durable stores before composing policy
  # so S2/S3 receive the authoritative configured `hostGroupNames` (`D2-C1`).
  let r = dc.runtime
  var definedProgs = initHashSet[string]()
  if r.host_programs.isSome:
    for p in r.host_programs.get:
      definedProgs.incl(p.name)
  let offlineMods = configuredModuleNames(dc)
  var offlineAssignMods = initHashSet[string]()
  var assignedProgByMod = initTable[string, string]()
  var mergedAssignments: seq[LcnAppHostProgramAssignment]
  if dc.host_program_assignments.isSome:
    for e in dc.host_program_assignments.get:
      if e.instance.isNone:
        offlineAssignMods.incl(e.module)
        assignedProgByMod[e.module] = e.program
      mergedAssignments.add(e)
  var offlineResMods = initHashSet[string]()
  var mergedResFolders: seq[LcnAppResourceFolder]
  if dc.resource_folders.isSome:
    for e in dc.resource_folders.get:
      if e.instance.isNone:
        offlineResMods.incl(e.module)
      mergedResFolders.add(e)
  var seenChanKeys = initHashSet[string]()
  var mergedChannels: seq[LcnAppHostChannel]
  if dc.host_channels.isSome:
    for e in dc.host_channels.get:
      let inst = if e.instance.isSome: e.instance.get else: ""
      let tInst = if e.target_instance.isSome: e.target_instance.get else: ""
      seenChanKeys.incl(
        e.name & "\0" & e.module & "\0" & inst & "\0" & e.target_module & "\0" & tInst
      )
      mergedChannels.add(e)
  var seenInstallMods = initHashSet[string]()
  for entry in installs:
    if entry.module.isReservedModule or entry.module.startsWith(SystemPrefix):
      return err("module-install-config entry names reserved module " & entry.module)
    if seenInstallMods.containsOrIncl(entry.module):
      return err("module-install-config names module " & entry.module & " twice")
    if entry.module in offlineMods:
      return err(
        "module-install-config entry for " & entry.module &
          " collides with an offline configured module or declaration"
      )
    if entry.host_program.isSome:
      let prog = entry.host_program.get
      if prog notin definedProgs:
        return err(
          "module-install-config entry for " & entry.module & " references host_program " &
            prog & ", which runtime.host_programs does not define"
        )
      if entry.module in offlineAssignMods:
        return err(
          "module-install-config entry for " & entry.module &
            " collides with daemon-config host_program_assignments"
        )
      assignedProgByMod[entry.module] = prog
      var a: LcnAppHostProgramAssignment
      a.module = entry.module
      a.program = prog
      mergedAssignments.add(a)
    if entry.resource_folder.isSome:
      if entry.module in offlineResMods:
        return err(
          "module-install-config entry for " & entry.module &
            " collides with daemon-config resource_folders"
        )
      var rf: LcnAppResourceFolder
      rf.module = entry.module
      rf.path = entry.resource_folder.get
      mergedResFolders.add(rf)
    if entry.host_channels.isSome:
      let chans = entry.host_channels.get
      if chans.len > 0:
        when not defined(posix):
          return err(
            "module-install-config entry for " & entry.module &
              " defines host_channels, which is only supported on POSIX platforms"
          )
      for ch in chans:
        if not isValidHostChannelName(ch.name):
          return err(
            "module-install-config entry for " & entry.module &
              ": invalid host channel name " & ch.name
          )
        if ch.target_module.isReservedModule or ch.target_module.startsWith(
          SystemPrefix
        ):
          return err(
            "module-install-config entry for " & entry.module &
              ": channel targets reserved module " & ch.target_module
          )
        if ch.target_instance.isSome and ch.target_instance.get.isReservedInstance:
          return err(
            "module-install-config entry for " & entry.module &
              ": channel targets reserved instance " & ch.target_instance.get
          )
        let reqDisp = ch.require_display.get(false)
        if reqDisp and profName != ProfileV3:
          return err(
            "module-install-config entry for " & entry.module & " channel " & ch.name &
              " sets require_display, which requires permissions.profile " & ProfileV3
          )
        let tInst = if ch.target_instance.isSome: ch.target_instance.get else: ""
        let key =
          ch.name & "\0" & entry.module & "\0" & "" & "\0" & ch.target_module & "\0" &
          tInst
        if seenChanKeys.containsOrIncl(key):
          return err(
            "module-install-config entry for " & entry.module & " repeats channel " &
              ch.name
          )
        var hc: LcnAppHostChannel
        hc.name = ch.name
        hc.module = entry.module
        hc.target_module = ch.target_module
        if ch.target_instance.isSome:
          hc.target_instance = Opt.some(ch.target_instance.get)
        if ch.require_display.isSome:
          hc.require_display = ch.require_display
        mergedChannels.add(hc)

  # [G1241; D2-C1; D2-C6] Merge offline `host_groups` with durable
  # `state/host-groups.cbor` admissions, failing closed on stale groups,
  # disabled `allow_runtime_admission`, collisions, or host_program mismatches.
  var mergedHostGroups: seq[LcnAppHostGroup]
  var hostGroupNames: seq[string]
  var intentsMod = Opt.none(string)
  if c.uiViews.isSome and c.uiViews.get.intents.isSome and
      c.uiViews.get.intents.get.module.isSome:
    intentsMod = Opt.some(c.uiViews.get.intents.get.module.get)
  if c.hostGroups.len == 0:
    if groupAdmissions.len > 0:
      return err(
        "host-groups.cbor holds runtime admissions for " & groupAdmissions[0].group &
          ", but daemon-config defines no host_groups; remove admissions offline first"
      )
  else:
    var groupIdxByName = initTable[string, int]()
    var seenGroupMemberOwners = initTable[string, string]()
    var membersByGroup = newSeq[seq[LcnAppHostGroupMember]](c.hostGroups.len)
    for i, g in c.hostGroups:
      groupIdxByName[g.name] = i
      hostGroupNames.add(g.name)
      for m in g.members:
        let mk =
          if m.signer.isSome:
            hostGroupMemberKey(m.module, true, m.signer.get)
          else:
            hostGroupMemberKey(m.module, false, m.bootstrap_digest.get)
        seenGroupMemberOwners[mk] = g.name
        var nm: LcnAppHostGroupMember
        nm.module = m.module
        if m.signer.isSome:
          nm.signer = Opt.some(m.signer.get)
        if m.bootstrap_digest.isSome:
          nm.bootstrap_digest = Opt.some(m.bootstrap_digest.get)
        membersByGroup[i].add(nm)
    for a in groupAdmissions:
      if a.group notin groupIdxByName:
        return err(
          "host-groups.cbor admits " & a.module & " to host group " & a.group &
            ", which is not defined in daemon-config; remove admissions offline first"
        )
      let gIdx = groupIdxByName.getOrDefault(a.group)
      let g = c.hostGroups[gIdx]
      if not g.allowRuntimeAdmission:
        return err(
          "host-groups.cbor admits " & a.module & " to host group " & a.group &
            ", which does not enable allow_runtime_admission; remove admissions offline first"
        )
      if a.module.isReservedModule or a.module.startsWith(SystemPrefix):
        return err("host-groups.cbor admission names reserved module " & a.module)
      checkModuleName(a.module, system = false).isOkOr:
        return err("host-groups.cbor admission " & a.module & ": " & error)
      if intentsMod.isSome and a.module == intentsMod.get:
        return err(
          "host-groups.cbor admits approval presentation module " & a.module &
            " (BCP-A001)"
        )
      if a.module in offlineMods:
        return err(
          "host-groups.cbor admission for " & a.module &
            " collides with an offline configured module or declaration"
        )
      if a.signer.len != PackageSignerKeyLen:
        return err(
          "host-groups.cbor admission for " & a.module & ": signer must be " &
            $PackageSignerKeyLen & " bytes"
        )
      let mk = hostGroupMemberKey(a.module, true, a.signer)
      if mk in seenGroupMemberOwners:
        return err(
          "host-groups.cbor admission for " & a.module & " in " & a.group &
            " collides with existing admission in " &
            seenGroupMemberOwners.getOrDefault(mk)
        )
      seenGroupMemberOwners[mk] = a.group
      if g.program.isSome and a.module in assignedProgByMod and
          assignedProgByMod.getOrDefault(a.module) != g.program.get:
        return err(
          "host-groups.cbor admits " & a.module & " to group " & a.group & " (program \"" &
            g.program.get & "\"), conflicting with host_program \"" &
            assignedProgByMod.getOrDefault(a.module) & "\""
        )
      var nm: LcnAppHostGroupMember
      nm.module = a.module
      nm.signer = Opt.some(a.signer)
      membersByGroup[gIdx].add(nm)
    hostGroupNames.sort()
    for i, g in c.hostGroups:
      var hg: LcnAppHostGroup
      hg.name = g.name
      hg.placement = "process"
      if g.program.isSome:
        hg.program = Opt.some(g.program.get)
      if g.controls.len > 0:
        hg.controls = Opt.some(g.controls)
      hg.members = membersByGroup[i]
      if g.allowSoloFallback:
        hg.allow_solo_fallback = Opt.some(true)
      mergedHostGroups.add(hg)

  var policy = LcnAppPolicy(kind: LcnAppPolicyKind.Allow_all)
  if dc.policy.kind == LcnDcPolicyKind.Capability_authority:
    let p = dc.policy.arm_Capability_authority
    var ca = staticModule(AuthorityInstance, AuthorityModule, AuthorityModule)
    ca.state_assignment = Opt.some(AuthorityState)
    modules.add(ca)
    let merged = ?mergedPolicy(
      p,
      orch,
      cliArt.isSome,
      c.pm,
      preparationGrants(c),
      c.uiViews,
      sandboxStarts = enableSandboxStarts,
      profileName = profName,
      hostGroupNames = hostGroupNames,
      remote = c.remote.enabled,
      keptStarts = keptStarts,
    )
    policy = LcnAppPolicy(
      kind: LcnAppPolicyKind.Capability_authority,
      arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
        authority: AuthorityInstance,
        policy: merged,
        evaluation_deadline_ms: p.evaluation_deadline_ms,
        recovery: p.recovery,
      ),
    )
  for m in dc.modules.get(@[]):
    modules.add(m)
  var pmMark = Opt.none(string)
  if c.pm.isSome:
    # [G491] With neither `package_manager.artifact` nor a companion library hash,
    # logosd cannot compose the section. logosctl, built without the hash, checks
    # with a stand-in at the companion's place: the start decides.
    var art = pmArtifact(c, exe)
    if art.isNone and pmCompanion:
      art = Opt.some(standInPmArtifact(exe))
    if art.isNone:
      return err(
        "package_manager: this logosd has no Package Manager library; give " &
          "package_manager.artifact"
      )
    let contract = pmContractSet().valueOr:
      return err("package_manager: the pinned Package Manager contract: " & error)
    modules.add(pmRecord(c.pm.get, art.get, contract.primary.root))
    pmMark = Opt.some(PmInstance)
  # [IMPL-DECISION G505] logosd's own composed instances, never an operator's,
  # may take a new library hash at a start (a logosd upgrade, an override):
  # each keeps its state and grants. Their ids are checked (`checkCli`,
  # `checkPackageManager`), and every other fact still has to be equal.
  var adoption: seq[string]
  if cliArt.isSome:
    adoption.add(CliInstance)
  if shellComposed:
    adoption.add(ShellInstance)
    for b in c.uiViews.get.builtinApps:
      adoption.add(b.view) # [G984] composed like basecamp_shell
  if pmMark.isSome:
    adoption.add(PmInstance)
  var moduleHost = dc.runtime.module_host
  if moduleHost.isNone:
    moduleHost = defaultModuleHost(exe)
  var remoteProgram = r.remote_program
  if c.remote.enabled and remoteProgram.isNone:
    remoteProgram = defaultRemoteProgram(exe)
  let protectedInputs = ?protectedInputsOf(
    c,
    cliArt.isSome,
    shellComposed,
    modules,
    shellInput,
    builtinInputs,
    cliCompanion = cliCompanion and cliArt.isNone,
  )
  let reqHostAssign = effectiveRequireHostAssignment(dc)
  var app = LcnAppConfig(
    runtime: LcnAppRuntime(
      work_dir: s.workDir,
      state_root: Opt.some(s.modulesDir),
      store_dir: Opt.some(s.storeDir),
      runtime_instance_id: Opt.some(r.runtime_instance_id),
      startup_deadline_ms: r.startup_deadline_ms,
      stop_deadline_ms: r.stop_deadline_ms,
      shutdown_grace_ms: r.shutdown_grace_ms,
      apply_deadline_ms: r.apply_deadline_ms,
      max_payload_depth: r.max_payload_depth,
      endpoint_dir: Opt.some(s.endpointDir),
      module_host: moduleHost,
      module_host_env: r.module_host_env,
      remote_program: remoteProgram,
      allow_core_dumps: r.allow_core_dumps,
      host_programs: r.host_programs,
      require_host_assignment: (if reqHostAssign: Opt.some(true)
      else: Opt.none(bool)),
    ),
    policy: policy,
    orchestration: OrchestratorInstance,
    modules: modules,
    protected_inputs: protectedInputs,
    ordering: effectiveOrdering(dc),
    # [IMPL-DECISION G568] As the operator wrote them; the host checks them
    # (DECISIONS G561), and `checkDaemonConfig` refused system names.
    stop_deadlines: dc.stop_deadlines,
    declarations: declarations,
    routing: dc.routing,
    transport: dc.transport,
    permissions: Opt.some(permissionsOf(dc, cliArt.isSome, shellComposed)),
    # [I96; G306; decision 9] The operator's transfers as they are: protected
    # offline input, applied once at the next start (DAEMON.md §11).
    state_transfers: dc.state_transfers,
    package_manager: pmMark,
    artifact_adoption:
      (if adoption.len > 0: Opt.some(adoption)
      else: Opt.none(seq[string])),
    host_program_assignments: (
      if mergedAssignments.len > 0: Opt.some(mergedAssignments)
      else: Opt.none(seq[LcnAppHostProgramAssignment])
    ),
    host_channels: (
      if mergedChannels.len > 0: Opt.some(mergedChannels)
      else: Opt.none(seq[LcnAppHostChannel])
    ),
    resource_folders: (
      if mergedResFolders.len > 0: Opt.some(mergedResFolders)
      else: Opt.none(seq[LcnAppResourceFolder])
    ),
    host_groups: (
      if mergedHostGroups.len > 0: Opt.some(mergedHostGroups)
      else: Opt.none(seq[LcnAppHostGroup])
    ),
  )
  if dc.call_audit.isSome:
    let a = dc.call_audit.get
    if a.call_records.isSome or a.evidence.isSome:
      app.call_audit =
        Opt.some(LcnAppCallAudit(call_records: a.call_records, evidence: a.evidence))
    else:
      app.call_audit = Opt.some(LcnAppCallAudit())
  let (remoteApp, retained) = ?remoteValue(c, remote)
  app.remote = remoteApp
  let bytes = ?app.encode
  ok(Composition(appConfig: app, bytes: bytes, orchestrator: orch, retained: retained))

proc prepareDaemon*(
    s: Session,
    bytes: openArray[byte],
    trust: TrustFileState,
    hooksBuild = HooksBuild,
    checkKey = true,
    exe = "",
    remote = Opt.none(RemoteSeen),
    pmCompanion = PmCompanion,
    installs: openArray[LcnModuleInstallEntry] = [],
    groupAdmissions: openArray[LcnHostGroupAdmission] = [],
    keptStarts: openArray[string] = [],
): Result[Prepared, string] =
  ## DAEMON.md §3's checks 1 to 5 on daemon-config bytes, before anything
  ## starts; `logosctl daemon config check` runs the same. `remote` is what
  ## the start read of the remote inputs (G408), passed on to the remote
  ## processes. `pmCompanion` as for `compose`. `installs`: validated durable
  ## `state/module-install-config.cbor` entries merged before `parseHostConfig`.
  ## `groupAdmissions`: validated durable `state/host-groups.cbor` admissions.
  ## `keptStarts`: for a live change only (`systemRules`).
  let dc = ?decodeDaemonConfig(bytes)
  let c = ?checkDaemonConfig(dc, trust, hooksBuild, checkKey)
  let viewComp = if pmCompanion and not PmCompanion: true else: ViewCompanion
  # [G491] logosctl's check (`pmCompanion` without the compiled hash) leaves a
  # `lcn_call` reader to the start, as it does the companion libraries.
  let comp = ?compose(
    s,
    c,
    exe,
    remote,
    pmCompanion,
    viewCompanion = viewComp,
    cliCompanion = pmCompanion and not PmCompanion,
    installs = installs,
    groupAdmissions = groupAdmissions,
    keptStarts = keptStarts,
  )
  let hc = parseHostConfig(AppConfigFormat, comp.bytes).valueOr:
    return err("the derived host configuration is refused: " & error.message)
  ok(
    Prepared(
      config: c,
      composition: comp,
      policyReport: hc.policyReport,
      interfaceNotes: interfaceNotes(dc),
    )
  )

{.pop.}
