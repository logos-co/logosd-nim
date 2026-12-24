## What logosd itself reads in the operator's policy rules (`policy.rules` of
## daemon-config.cbor): the rule that lets `logosctl` open an Open Admission
## listener or export, and what a live policy change changed. The Capability
## Authority decides every call; nothing here replaces that decision.
## docs/DAEMON.md, "Open Admission" and "Live policy changes".
##
## Both of them read rules, never requests. Whatever is not of the exact shape,
## or not shown to be equal or narrower, counts against the caller.

{.push raises: [], gcsafe.}

import std/[strutils, tables]
import results
import logos_sdk_common/cbor
from logos_core/authority/scopes import rcContractInfo
import ./[config, ctlhelpers, daemon_config_types]

export results

const
  OpenProfilePrefix* = "logos.remote.open."
    ## Every Open Admission profile's name starts with it (RUNTIME §9.3.9).
  ListenerMethod* = "set_remote_listener"
  ExportMethod* = "set_provider_export"
  OfflineWay* =
    "With logosd stopped, edit policy.rules (logosctl daemon config get, set), then " &
    "start logosd again"
  MaxRuleText = 160 ## [IMPL] a rule's text in a refusal and in a log line

type PolicyChange* = object ## What a change of the operator's rules changed.
  added*, removed*: seq[string] ## the rules, as diagnostic text
  widens*: Opt[string]
    ## the first change that gives `logosctl` itself more power, if one does

func isOpenProfile*(profile: string): bool =
  profile.startsWith(OpenProfilePrefix)

proc bytesOf(r: LcnApRule): seq[byte] =
  encodeCbor(canonicalPolicyCbor(toCbor(r)))

proc ruleText(r: LcnApRule): string =
  result = toDiag(canonicalPolicyCbor(toCbor(r)))
  if result.len > MaxRuleText:
    result.setLen(MaxRuleText)
    while result.len > 0 and (uint8(result[^1]) and 0xC0'u8) == 0x80'u8:
      result.setLen(result.len - 1)
    result.add("...")

proc rootOf(d: LcnApDecl): seq[byte] =
  ## A Runtime Control method's root, by name or as it stands; empty when the
  ## name is none of its methods.
  case d.kind
  of LcnApDeclKind.Bstr:
    d.arm_Bstr
  of LcnApDeclKind.Tstr:
    {.cast(gcsafe).}:
      rcContractInfo().methods.getOrDefault(d.arm_Tstr)

proc rootsOf(xs: Opt[seq[LcnApDecl]]): Opt[seq[seq[byte]]] =
  if xs.isNone:
    return Opt.none(seq[seq[byte]])
  var roots: seq[seq[byte]]
  for d in xs.get:
    roots.add(rootOf(d))
  Opt.some(roots)

proc methodRoot(name: string): seq[byte] =
  rootOf(LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: name))

# The rule for an Open Admission listener or export ---------------------------------------

func exactlyCtl(s: LcnApSubject): bool =
  ## The `logosctl` instance by its id, and nothing else.
  s.instances == Opt.some(@[CtlInstance]) and s.modules.isNone and s.signers.isNone and
    s.packages.isNone and s.runtimes.isNone and s.admission.isNone

proc opens(a: LcnApAllow, p: LcnApScope, name, provider: string): bool =
  ## Whether the pattern `p` of the allow rule `a` is the operator's rule for
  ## the method `name`, and for an export of `provider`.
  if not a.subject.exactlyCtl or a.commitment.isSome or
      p.kind != LcnApScopeKind.lcn_Ap_runtime_control:
    return false
  let rc = p.arm_lcn_Ap_runtime_control
  let want = methodRoot(name)
  if rc.runtimes.isSome or rc.methods.isNone or want.len == 0 or
      want notin rootsOf(rc.methods).get:
    return false
  if rc.targets.isNone:
    return true
  # A listener's scope has nothing to select on (CA l.343-349).
  let t = rc.targets.get
  name == ExportMethod and t.instances.isSome and provider in t.instances.get and
    t.modules.isNone and t.signers.isNone and t.packages.isNone

proc opensExposure*(rules: openArray[LcnApRule], name: string, provider = ""): bool =
  ## [owner, 2026-12-23 "Require a rule"] Whether the operator's own rules hold
  ## the one that lets `logosctl` enable an Open Admission listener (`name` is
  ## `ListenerMethod`) or the export of `provider` (`ExportMethod`): an allow
  ## rule whose subject is exactly the `logosctl` instance, with no commitment
  ## requirement and a runtime-control pattern whose `methods` list names the
  ## method. An export's pattern may select its provider by `targets.instances`.
  ## Nothing else counts: no rule without a `methods` list, no subject by
  ## module, no empty subject.
  for r in rules:
    if r.kind == LcnApRuleKind.lcn_Ap_allow:
      for p in r.arm_lcn_Ap_allow.scopes:
        if r.arm_lcn_Ap_allow.opens(p, name, provider):
          return true
  false

func openRuleText*(name: string): string =
  ## The rule to add, as it stands in `policy.rules`.
  "{\"kind\": \"allow\", \"subject\": {\"instances\": [\"" & CtlInstance &
    "\"]}, \"scopes\": [{\"kind\": \"runtime-control\", \"methods\": [\"" & name &
    "\"]}]}"

func openRefusal*(what, name: string): string =
  what & " needs an operator rule that names " & name & ": " & openRuleText(name) & ". " &
    OfflineWay

func trustRuleText*(action: string): string =
  ## The operator rule that allows `action` on every Runtime's trust record.
  "{\"kind\": \"allow\", \"subject\": {\"instances\": [\"" & CtlInstance &
    "\"]}, \"scopes\": [{\"kind\": \"remote-trust\", \"actions\": [\"" & action &
    "\"]}]}"

func trustRefusal*(change, action: string): string =
  "the policy does not allow " & CtlInstance & " to " & change & ". Nothing was " &
    "changed. Do it with logosd stopped, or add the rule " & trustRuleText(action) & ". " &
    OfflineWay

# What a live policy change changed ---------------------------------------------------------

func within[T](inner, outer: Opt[seq[T]]): bool =
  ## Whether `outer` admits everything `inner` does; an absent list admits all.
  if outer.isNone:
    return true
  if inner.isNone:
    return false
  for x in inner.get:
    if x notin outer.get:
      return false
  true

func factsWithin[A, B](inner: A, outer: B): bool =
  within(inner.instances, outer.instances) and within(inner.modules, outer.modules) and
    within(inner.signers, outer.signers) and within(inner.packages, outer.packages)

func subjectWithin(inner, outer: LcnApSubject): bool =
  inner.admission.get(false) == outer.admission.get(false) and
    inner.runtimes.isSome == outer.runtimes.isSome and
    within(inner.runtimes, outer.runtimes) and factsWithin(inner, outer)

func targetWithin(inner, outer: LcnApTarget): bool =
  if inner.kind != outer.kind:
    return false
  inner.kind != LcnApTargetKind.lcn_Ap_subject or
    subjectWithin(inner.arm_lcn_Ap_subject, outer.arm_lcn_Ap_subject)

func matchesCtl(s: LcnApSubject): bool =
  ## Whether the subject matches the `logosctl` instance: by its id, its module
  ## or naming neither. It carries no signer and no package, and is never a
  ## consumer of another Runtime or of Open Admission.
  not s.admission.get(false) and s.runtimes.isNone and s.signers.isNone and
    s.packages.isNone and (s.instances.isNone or CtlInstance in s.instances.get) and
    (s.modules.isNone or CtlModule in s.modules.get)

func matchesCtl(t: LcnApTarget, issuer: LcnApSubject): bool =
  ## Whether a grant under an issue rule could be `logosctl`'s own.
  case t.kind
  of LcnApTargetKind.lcn_Ap_subject:
    t.arm_lcn_Ap_subject.matchesCtl
  of LcnApTargetKind.Self:
    issuer.matchesCtl
  of LcnApTargetKind.Issued:
    true # not valid in an issue rule

func guards(p: LcnApScope): bool =
  p.kind in {
    LcnApScopeKind.lcn_Ap_runtime_control, LcnApScopeKind.lcn_Ap_remote_trust,
    LcnApScopeKind.lcn_Ap_permission,
  }

proc declsOf(xs: Opt[seq[LcnApDecl]]): Opt[seq[seq[byte]]] =
  if xs.isNone:
    return Opt.none(seq[seq[byte]])
  var r: seq[seq[byte]]
  for d in xs.get:
    r.add(encodeCbor(toCbor(d)))
  Opt.some(r)

func targetsWithin(inner, outer: Opt[LcnApSelector]): bool =
  if outer.isNone:
    true
  elif inner.isNone:
    false
  else:
    factsWithin(inner.get, outer.get)

proc controlWithin(inner, outer: LcnApRuntimeControl): bool =
  ## An allowed runtime-control pattern within another.
  if inner.runtimes.isSome != outer.runtimes.isSome or
      not within(inner.runtimes, outer.runtimes):
    return false
  if outer.methods.isNone and outer.events.get(@[]).len > 0:
    # It allows events only (core `patternContains`).
    return
      inner.methods.isNone and inner.events.get(@[]).len > 0 and
      within(declsOf(inner.events), declsOf(outer.events)) and
      targetsWithin(inner.targets, outer.targets)
  within(rootsOf(inner.methods), rootsOf(outer.methods)) and
    within(declsOf(inner.events), declsOf(outer.events)) and
    targetsWithin(inner.targets, outer.targets)

proc patternWithin(inner, outer: LcnApScope): bool =
  ## Whether what the guarded pattern `inner` allows, `outer` allows too.
  if inner.kind != outer.kind:
    return false
  case inner.kind
  of LcnApScopeKind.lcn_Ap_runtime_control:
    controlWithin(inner.arm_lcn_Ap_runtime_control, outer.arm_lcn_Ap_runtime_control)
  of LcnApScopeKind.lcn_Ap_permission:
    let
      i = inner.arm_lcn_Ap_permission
      o = outer.arm_lcn_Ap_permission
    i.permission == o.permission and
      (o.constraints.isNone or i.constraints == o.constraints)
  else:
    # remote-trust: the actions a subset, every other field equal.
    var
      i = toCbor(inner)
      o = toCbor(outer)
    let
      ia = i.lookup("actions")
      oa = o.lookup("actions")
    if ia.isNone or oa.isNone or ia.get.kind != ckArray or oa.get.kind != ckArray:
      return false
    var allowed: seq[seq[byte]]
    for x in oa.get.items:
      allowed.add(encodeCbor(x))
    for x in ia.get.items:
      if encodeCbor(x) notin allowed:
        return false
    for e in o.entries:
      let name = e.key
      if name.kind == ckText and name.text notin ["kind", "actions"]:
        let mine = i.lookup(name.text)
        if mine.isNone or encodeCbor(mine.get) != encodeCbor(e.value):
          return false
    true

proc atoms(p: LcnApScope): seq[LcnApScope] =
  ## The pattern, one per method it lists, so that rules may be split or joined
  ## without counting as wider.
  if p.kind == LcnApScopeKind.lcn_Ap_runtime_control:
    let rc = p.arm_lcn_Ap_runtime_control
    if rc.methods.get(@[]).len > 1:
      for m in rc.methods.get:
        var one = rc
        one.methods = Opt.some(@[m])
        result.add(
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_runtime_control, arm_lcn_Ap_runtime_control: one
          )
        )
      return
  @[p]

proc unlocked(a: LcnApAllow, p: LcnApScope): seq[string] =
  ## The methods for which `p` is the operator's rule above. A rule that gives
  ## `logosctl` nothing new at the authority can still be that rule.
  for name in [ListenerMethod, ExportMethod]:
    var provider = ""
    if p.kind == LcnApScopeKind.lcn_Ap_runtime_control and
        p.arm_lcn_Ap_runtime_control.targets.isSome:
      let xs = p.arm_lcn_Ap_runtime_control.targets.get.instances.get(@[])
      if xs.len > 0:
        provider = xs[0]
    if a.opens(p, name, provider):
      result.add(name)

proc allowed(r: LcnApAllow, p: LcnApScope, before: openArray[LcnApRule]): bool =
  ## Whether `logosctl` had, under one of the rules `before`, all that the
  ## pattern `p` of the allow rule `r` gives it.
  let opened = r.unlocked(p)
  for b in before:
    if b.kind != LcnApRuleKind.lcn_Ap_allow:
      continue
    let q = b.arm_lcn_Ap_allow
    if not q.subject.matchesCtl or (
      q.commitment.isSome and q.commitment != r.commitment
    ):
      continue
    for old in q.scopes:
      if not patternWithin(p, old):
        continue
      let had = q.unlocked(old)
      var all = true
      for name in opened:
        all = all and name in had
      if all:
        return true
  false

proc issuable(r: LcnApIssue, p: LcnApScope, before: openArray[LcnApRule]): bool =
  for b in before:
    if b.kind != LcnApRuleKind.lcn_Ap_issue:
      continue
    let q = b.arm_lcn_Ap_issue
    if not subjectWithin(r.subject, q.subject) or not targetWithin(r.targets, q.targets) or
    (
      q.max_validity_ms.isSome and
      (r.max_validity_ms.isNone or r.max_validity_ms.get > q.max_validity_ms.get)
    ):
      continue
    for old in q.scopes:
      if patternWithin(p, old):
        return true
  false

proc denyWithin(inner, outer: LcnApScope): bool =
  ## Whether everything the denied pattern `inner` refuses, `outer` refuses
  ## too. Shown for equal patterns and, for Runtime Control, for a longer list
  ## of methods, fewer targets named, or no method and no event named.
  if encodeCbor(canonicalPolicyCbor(toCbor(inner))) ==
      encodeCbor(canonicalPolicyCbor(toCbor(outer))):
    return true
  if inner.kind != LcnApScopeKind.lcn_Ap_runtime_control or outer.kind != inner.kind:
    return false
  let
    i = inner.arm_lcn_Ap_runtime_control
    o = outer.arm_lcn_Ap_runtime_control
  if i.runtimes.isSome or o.runtimes.isSome or not targetsWithin(i.targets, o.targets):
    return false
  if o.methods.isNone and o.events.isNone:
    return true
  # A deny that lists methods and no event refuses no event (G161), so the
  # events must be the same and a method listed on both sides.
  i.methods.get(@[]).len > 0 and declsOf(i.events) == declsOf(o.events) and
    within(rootsOf(i.methods), rootsOf(o.methods))

proc stillDenied(p: LcnApScope, after: openArray[LcnApRule]): bool =
  for a in after:
    if a.kind == LcnApRuleKind.lcn_Ap_deny and a.arm_lcn_Ap_deny.subject.matchesCtl:
      for q in a.arm_lcn_Ap_deny.scopes:
        if denyWithin(p, q):
          return true
  false

proc widening(r: LcnApRule, before: openArray[LcnApRule]): bool =
  ## Whether the rule `r`, which `before` does not hold, gives `logosctl`
  ## control authority that no rule of `before` is shown to give it.
  case r.kind
  of LcnApRuleKind.lcn_Ap_allow:
    let a = r.arm_lcn_Ap_allow
    if a.subject.matchesCtl:
      for p in a.scopes:
        if p.guards:
          for one in atoms(p):
            if not a.allowed(one, before):
              return true
  of LcnApRuleKind.lcn_Ap_issue:
    let i = r.arm_lcn_Ap_issue
    if i.subject.matchesCtl or i.targets.matchesCtl(i.subject):
      for p in i.scopes:
        if p.guards:
          for one in atoms(p):
            if not i.issuable(one, before):
              return true
  else:
    discard
  false

proc loosening(r: LcnApRule, after: openArray[LcnApRule]): bool =
  ## Whether `after`, which does not hold the deny rule `r`, may let `logosctl`
  ## do what `r` refused it.
  if r.kind == LcnApRuleKind.lcn_Ap_deny and r.arm_lcn_Ap_deny.subject.matchesCtl:
    for p in r.arm_lcn_Ap_deny.scopes:
      if not stillDenied(p, after):
        return true
  false

proc policyChange*(before, after: openArray[LcnApRule]): PolicyChange =
  ## [owner, 2026-12-23 "Yes, restart needed"] What the change from the
  ## operator's rules `before` to `after` adds and removes, and whether it
  ## gives the `logosctl` instance more control authority: an allow or an issue
  ## rule that can apply to it and holds a runtime-control, remote-trust or
  ## permission pattern not shown to be equal to or narrower than what it had,
  ## or the loss of a deny rule that covered it. Such a change is made offline.
  var had, has: seq[seq[byte]]
  for r in before:
    had.add(bytesOf(r))
  for r in after:
    has.add(bytesOf(r))
  for i, r in after:
    if has[i] notin had and has[i] notin has[0 ..< i]:
      result.added.add(ruleText(r))
      if result.widens.isNone and r.widening(before):
        result.widens = Opt.some("adding " & ruleText(r))
  for i, r in before:
    if had[i] notin has and had[i] notin had[0 ..< i]:
      result.removed.add(ruleText(r))
      if result.widens.isNone and r.loosening(after):
        result.widens = Opt.some("removing " & ruleText(r))

func wideningRefusal*(change: string): string =
  "this change gives " & CtlInstance &
    " itself more control authority, which no live command may: " & change & ". " &
    OfflineWay & ". Nothing was changed"

func summary*(c: PolicyChange): string =
  ## For the log: what changed, at most eight rules of each.
  const Most = 8
  var parts: seq[string]
  proc some(xs: seq[string], sign: string) =
    for i, x in xs:
      if i == Most:
        parts.add(sign & " " & $(xs.len - Most) & " more")
        break
      parts.add(sign & " " & x)

  some(c.added, "+")
  some(c.removed, "-")
  if parts.len == 0:
    "no rule changed"
  else:
    parts.join("; ")

{.pop.}
