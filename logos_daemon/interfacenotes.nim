## [IMPL-DECISION G1425] What an operator's rule on a module's own contract leaves
## out: the interfaces that the module implements. A route carries what its selected
## contract defines and nothing more, so an interface needs a route of its own and
## the rules for it. A missing one shows late: a caller gets a refusal, which the
## Runtime explains in its log in some cases only, and an event that its provider
## may not publish reaches nobody. A deny rule there does not stop the interface
## either. `daemon config check`, `daemon config set` and logosd's start name such
## rules before that; a command that changes a rule names what the change leaves so.
##
## Only roots are known here: neither the names nor whether an interface has events.

{.push raises: [].}

import std/[sequtils, strutils, tables]
import results
import logos_sdk_common/cbor
import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
import ./daemon_config_types

type
  Implementing = object ## A module with interfaces, by one of its own contracts.
    module: string
    interfaces: seq[seq[byte]]

  Who = object ## A rule's subject, or an issue rule's targets.
    bytes: seq[byte]
    local: bool ## whether it matches instances of this Runtime

  Asked = object ## One provider-access scope of the operator's rules.
    rule: int
    kind: LcnApRuleKind
    subject: Who
    targets: Who ## of an issue rule
    root: seq[byte]
    actions: seq[string]
    open: seq[string] ## of `actions`, those that name no method or event

  Note = object
    rule: int
    bytes: seq[byte] ## the rule itself, since its place changes with others
    text: string

const
  Everybody = [0xA0'u8] ## `{}`: every instance of this Runtime (G47)
  Call = "call"
  Subscribe = "subscribe-event"
  Publish = "publish-event"
  Route = "establish-route"
  Discover = "discover"

func hexOf(root: openArray[byte]): string =
  for b in root:
    result.add(toHex(int(b), 2).toLowerAscii)

func nameOf(a: LcnApActionKind): string =
  ## The action as a rule writes it.
  ($a).toLowerAscii.replace('_', '-')

func shown(root: seq[byte]): string =
  if root == @LcnStorageFetchRoot:
    hexOf(root) & " (lcn.storage_fetch)"
  else:
    hexOf(root)

proc implementing(dc: LcnDaemonConfig): Table[seq[byte], Implementing] =
  ## By the root of a module's current contract and of each earlier one: neither
  ## carries an interface.
  proc add(
      into: var Table[seq[byte], Implementing],
      module: string,
      primary: Opt[SchemaCommitment],
      implements, extends: Opt[seq[SchemaCommitment]],
  ) =
    if primary.isNone or implements.get(@[]).len == 0:
      return
    var own = @[primary.get.schema_root]
    for e in extends.get(@[]):
      own.add(e.schema_root)
    for root in own:
      var x = into.getOrDefault(root, Implementing(module: module))
      for i in implements.get:
        if i.schema_root notin x.interfaces:
          x.interfaces.add(i.schema_root)
      into[root] = x

  for m in dc.modules.get(@[]):
    result.add(m.module, m.primary_contract, m.implements, m.extends)
  for d in dc.declarations.get(@[]):
    result.add(d.module, d.primary_contract, d.implements, d.extends)

proc whoOf(s: LcnApSubject): Who =
  Who(
    bytes: encodeCbor(s.toCbor), local: s.runtimes.isNone and not s.admission.get(false)
  )

func covers(w, other: Who): bool =
  ## Whether a rule for `w` is one for `other` too: the same words, or everybody.
  w.bytes == other.bytes or (w.bytes == Everybody and other.local)

proc asked(rules: openArray[LcnApRule]): seq[Asked] =
  ## The scopes that allow a contract, or its grant, to somebody, or deny it.
  for i, r in rules:
    var subject, targets: Who
    var scopes: seq[LcnApScope]
    case r.kind
    of LcnApRuleKind.lcn_Ap_allow:
      subject = whoOf(r.arm_lcn_Ap_allow.subject)
      scopes = r.arm_lcn_Ap_allow.scopes
    of LcnApRuleKind.lcn_Ap_deny:
      subject = whoOf(r.arm_lcn_Ap_deny.subject)
      scopes = r.arm_lcn_Ap_deny.scopes
    of LcnApRuleKind.lcn_Ap_issue:
      let x = r.arm_lcn_Ap_issue
      subject = whoOf(x.subject)
      targets =
        if x.targets.kind == LcnApTargetKind.lcn_Ap_subject:
          whoOf(x.targets.arm_lcn_Ap_subject)
        else:
          Who(bytes: encodeCbor(x.targets.toCbor), local: true)
      scopes = x.scopes
    else:
      continue
    for s in scopes:
      if s.kind != LcnApScopeKind.lcn_Ap_provider_access:
        continue
      let p = s.arm_lcn_Ap_provider_access
      if p.contract.kind != LcnApProviderAccessContractChoiceKind.logos_Schema_commitment:
        continue
      var a = Asked(
        rule: i,
        kind: r.kind,
        subject: subject,
        targets: targets,
        root: p.contract.arm_logos_Schema_commitment.schema_root,
      )
      let access = p.access.get(LcnApAccess())
      for x in p.actions:
        let open =
          case x.kind
          of LcnApActionKind.Call:
            access.methods.isNone
          of LcnApActionKind.Publish_event:
            access.publish_events.isNone
          of LcnApActionKind.Subscribe_event:
            access.subscribe_events.isNone
          of LcnApActionKind.Establish_route:
            # In an allow it opens nothing alone; a deny of it ends every use.
            r.kind == LcnApRuleKind.lcn_Ap_deny and access.methods.isNone and
              access.publish_events.isNone and access.subscribe_events.isNone
          else:
            false
        a.actions.add(nameOf(x.kind))
        if open:
          a.open.add(nameOf(x.kind))
      result.add(a)

func has(
    all: openArray[Asked],
    a: Asked,
    kind: LcnApRuleKind,
    root: seq[byte],
    action: string,
): bool =
  ## Whether a rule of `kind` names `action` on `root` for whom `a` is.
  for x in all:
    if x.kind == kind and x.subject.covers(a.subject) and x.targets.covers(a.targets) and
        x.root == root and action in x.actions:
      return true

func denied(all: openArray[Asked], a: Asked, root: seq[byte]): bool =
  for x in [Call, Subscribe, Route]:
    if all.has(a, LcnApRuleKind.lcn_Ap_deny, root, x):
      return true

func answered(all: openArray[Asked], a: Asked, root: seq[byte]): bool =
  ## Whether the operator has written a rule for the interface `root` too, for whom
  ## `a` is: to use it, or against that. One that calls or subscribes there and has
  ## the route counts whole. An interface without an event has no subscribe-event,
  ## and that cannot be seen here.
  if a.kind == LcnApRuleKind.lcn_Ap_deny:
    return all.denied(a, root)
  let used = all.has(a, a.kind, root, Call) or all.has(a, a.kind, root, Subscribe)
  let routed = all.has(a, a.kind, root, Route) or not all.has(a, a.kind, a.root, Route)
  (used and routed) or (a.kind == LcnApRuleKind.lcn_Ap_allow and all.denied(a, root))

func subscribed(all: openArray[Asked], root: seq[byte]): bool =
  ## Whether a rule lets somebody subscribe to the contract's events.
  for x in all:
    if x.kind != LcnApRuleKind.lcn_Ap_deny and x.root == root and Subscribe in x.actions:
      return true

func givenByLogosd(dc: LcnDaemonConfig, root: seq[byte], what: string): bool =
  ## Whether somebody may have the interface `root` without a rule of the operator's:
  ## to publish its events, or to use it.
  ## With the Package Manager logosd writes rules of its own on `lcn.storage_fetch`,
  ## and grants of its own on whatever a package's instance provides (DAEMON.md §5
  ## S9 to S11 and S22, §7), so then it cannot be excluded for any interface.
  if dc.package_manager.isSome:
    return true
  if dc.ui_views.isSome:
    # S17 and S20: the contracts are the operator's to name, an interface too.
    let v = dc.ui_views.get
    if v.intents.isSome and v.intents.get.contract_root == root:
      return true
    for app in v.builtin_apps.get(@[]):
      if app.contract_root == root:
        return true
  if dc.orchestration.isSome and what != Publish:
    # S2: the orchestrator calls the contract that a preparation states.
    for e in dc.orchestration.get.preparations.get(@[]):
      if e.contract.isSome and e.contract.get.schema_root == root:
        return true

func given(
    dc: LcnDaemonConfig, all: openArray[Asked], root: seq[byte], what: string
): bool =
  ## Whether anybody may have the interface `root`: to publish its events, or to use
  ## it. A deny on the module's own contract leaves nothing out as long as nobody
  ## does. One action of a use is enough, and so is a scope that lists names: in
  ## doubt the interface is given, since a deny left unsaid is worse than a note.
  if dc.givenByLogosd(root, what):
    return true
  for x in all:
    if x.kind == LcnApRuleKind.lcn_Ap_deny or x.root != root:
      continue
    for action in x.actions:
      if (action == Publish) == (what == Publish) and action != Discover:
        return true

func uncovered(
    dc: LcnDaemonConfig,
    all: openArray[Asked],
    a: Asked,
    root: seq[byte],
    action: string,
): bool =
  ## Whether `action`, open on the module's own contract, has no rule for the
  ## interface `root` beside it, and the operator should know.
  if a.kind == LcnApRuleKind.lcn_Ap_deny and not dc.given(all, root, action):
    return false
  if action != Publish:
    return not all.answered(a, root)
  (a.kind == LcnApRuleKind.lcn_Ap_deny or all.subscribed(root)) and
    not all.has(a, a.kind, root, Publish)

proc notesOf(dc: LcnDaemonConfig): seq[Note] =
  if dc.policy.kind != LcnDcPolicyKind.Capability_authority:
    return
  let rules = dc.policy.arm_Capability_authority.rules
  let modules = implementing(dc)
  let all = asked(rules)
  for a in all:
    if a.root notin modules:
      continue
    let m = modules.getOrDefault(a.root)
    var actions: seq[string]
    var missing: seq[string]
    for i in m.interfaces:
      var here = false
      for x in a.open:
        if dc.uncovered(all, a, i, x):
          here = true
          if x notin actions:
            actions.add(x)
      if here:
        missing.add(shown(i))
    if missing.len == 0:
      continue
    let (does, reach, needs) =
      case a.kind
      of LcnApRuleKind.lcn_Ap_deny:
        ("denies ", "hold for", "a deny")
      of LcnApRuleKind.lcn_Ap_issue:
        ("lets grants be issued for ", "cover", "a scope")
      else:
        ("allows ", "cover", "a scope")
    let note = Note(
      rule: a.rule,
      bytes: encodeCbor(rules[a.rule].toCbor),
      text:
        does & actions.join(", ") & " on a contract of " & m.module & ", which does not " &
        reach & " the interface" & (if missing.len > 1: "s" else: "") & " " &
        missing.join(", ") & ": an interface needs " & needs & " of its own",
    )
    if note notin result:
      result.add(note)

func line(n: Note): string =
  "policy.rules[" & $n.rule & "] " & n.text

proc interfaceNotes*(dc: LcnDaemonConfig): seq[string] =
  ## One line for each scope on a contract of a module with interfaces that names no
  ## method or event and leaves out one of them: an allow or issue rule whose subject
  ## has no rule for that interface, and a deny rule whose subject has no deny there,
  ## once somebody may have the interface.
  ## A scope that lists names was written for those names. And one line for a module
  ## that publishes the events of its own contract alone, while a rule lets somebody
  ## subscribe to those of an interface it implements.
  for n in notesOf(dc):
    result.add(n.line)

proc newInterfaceNotes*(was, dc: LcnDaemonConfig): seq[string] =
  ## Of `interfaceNotes`, what the change of `was` to `dc` brought.
  let before = notesOf(was).mapIt((it.bytes, it.text))
  for n in notesOf(dc):
    if (n.bytes, n.text) notin before:
      result.add(n.line)

{.pop.}
