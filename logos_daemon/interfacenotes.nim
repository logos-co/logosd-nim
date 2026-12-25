## [IMPL-DECISION G1425] What an operator's rule on a module's own contract leaves
## out: the interfaces that the module implements. A route carries what its selected
## contract defines and nothing more, so an interface needs a route of its own and
## the rules for it. A missing one shows late: a caller gets a refusal, which the
## Runtime explains in its log in some cases only, and an event that its provider
## may not publish reaches nobody. `daemon config check`, `daemon config set` and
## logosd's start name such rules before that.

{.push raises: [].}

import std/[strutils, tables]
import results
import logos_sdk_common/cbor
import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
import ./daemon_config_types

type
  Implementing = object ## A module with interfaces, by one of its own contracts.
    module: string
    interfaces: seq[seq[byte]]

  Asked = object ## One provider-access scope of the operator's rules.
    rule: int
    kind: LcnApRuleKind
    who: seq[byte] ## the rule's subject and, of an issue rule, its targets
    root: seq[byte]
    actions: seq[string]
    open: seq[string] ## of `actions`, those that name no method or event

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

proc asked(rules: openArray[LcnApRule]): seq[Asked] =
  ## The scopes that allow a contract, or its grant, to somebody.
  for i, r in rules:
    var who: seq[byte]
    var scopes: seq[LcnApScope]
    case r.kind
    of LcnApRuleKind.lcn_Ap_allow:
      who = encodeCbor(r.arm_lcn_Ap_allow.subject.toCbor)
      scopes = r.arm_lcn_Ap_allow.scopes
    of LcnApRuleKind.lcn_Ap_issue:
      let x = r.arm_lcn_Ap_issue
      who = encodeCbor(cborArray(x.subject.toCbor, x.targets.toCbor))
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
        who: who,
        root: p.contract.arm_logos_Schema_commitment.schema_root,
      )
      let access = p.access.get(LcnApAccess())
      for x in p.actions:
        let open =
          case x.kind
          of LcnApActionKind.Call: access.methods.isNone
          of LcnApActionKind.Publish_event: access.publish_events.isNone
          of LcnApActionKind.Subscribe_event: access.subscribe_events.isNone
          else: false
        a.actions.add(nameOf(x.kind))
        if open:
          a.open.add(nameOf(x.kind))
      result.add(a)

func gives(all: openArray[Asked], a: Asked, root: seq[byte], action: string): bool =
  ## Whether the same subject has a scope for `action` on `root` too.
  for x in all:
    if x.kind == a.kind and x.who == a.who and x.root == root and action in x.actions:
      return true

proc interfaceNotes*(dc: LcnDaemonConfig): seq[string] =
  ## One line for each scope that gives a contract of a module with interfaces and
  ## names no method or event, while its subject has no scope for the same on one of
  ## the interfaces; a scope that lists names was written for those names. And one
  ## line for a module that publishes the events of its own contract alone, while a
  ## rule lets somebody subscribe to those of an interface it implements.
  if dc.policy.kind != LcnDcPolicyKind.Capability_authority:
    return
  let modules = implementing(dc)
  let all = asked(dc.policy.arm_Capability_authority.rules)
  for a in all:
    if a.root notin modules:
      continue
    let m = modules.getOrDefault(a.root)
    var actions: seq[string]
    var missing: seq[string]
    for i in m.interfaces:
      var here = false
      for x in a.open:
        if x == nameOf(LcnApActionKind.Publish_event):
          var wanted = false
          for y in all:
            if y.root == i and nameOf(LcnApActionKind.Subscribe_event) in y.actions:
              wanted = true
          if not wanted:
            continue
        if not all.gives(a, i, x):
          here = true
          if x notin actions:
            actions.add(x)
      if here:
        missing.add(shown(i))
    if missing.len == 0:
      continue
    let line =
      "policy.rules[" & $a.rule & "] " & (
        if a.kind == LcnApRuleKind.lcn_Ap_issue: "lets grants be issued for "
        else: "allows "
      ) & actions.join(", ") & " on a contract of " & m.module &
      ", which does not cover the interface" & (if missing.len > 1: "s" else: "") & " " &
      missing.join(", ") & ": an interface needs a scope of its own"
    if line notin result:
      result.add(line)

{.pop.}
