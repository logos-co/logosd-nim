## What logosd itself reads in the operator's policy rules (`policy.rules` of
## daemon-config.cbor): the rule that lets `logosctl` open an Open Admission
## listener or export, and what a live policy change changed. The Capability
## Authority decides every call; nothing here replaces that decision.
## docs/DAEMON.md §5, "Open Admission", "Rules for `logosctl` itself" and "Rules
## for any module"; G1369, G1373, G1393.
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
  SettingsMethod* = "update_permission_settings"
  OfflineMethods* = [ListenerMethod, ExportMethod, SettingsMethod]
    ## [IMPL-DECISION G1393] The Runtime Control methods no live rule gives a
    ## module: they open this Runtime to others or change a module's permissions.
  OfflineWay* =
    "With logosd stopped, edit policy.rules in the session's daemon-config.cbor " &
    "(logosctl policy add-rule|remove-rule --file, or daemon config get, set), then " &
    "start logosd again"
  MaxRuleText = 160 ## [IMPL] a rule's text in a refusal and in a log line

type PolicyChange* = object ## What a change of the operator's rules changed.
  added*, removed*: seq[string] ## the rules, as diagnostic text
  widens*: Opt[string]
    ## the first change that gives `logosctl` itself more power, if one does
  opens*: Opt[string]
    ## the first change that gives any module one of `OfflineMethods`, if one does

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
  # A pattern that lists events, none too, covers no request that names a method
  # (core's `listCovers`).
  if rc.runtimes.isSome or rc.events.isSome or rc.methods.isNone or want.len == 0 or
      want notin rootsOf(rc.methods).get:
    return false
  if rc.targets.isNone:
    return true
  # A listener's scope has nothing to select on (CA l.343-349).
  let t = rc.targets.get
  name == ExportMethod and t.instances.isSome and provider in t.instances.get and
    t.modules.isNone and t.signers.isNone and t.packages.isNone

proc opensExposure*(rules: openArray[LcnApRule], name: string, provider = ""): bool =
  ## [G1369] Whether the operator's own rules hold the one that lets `logosctl`
  ## enable an Open Admission listener (`name` is `ListenerMethod`) or the export
  ## of `provider` (`ExportMethod`): an allow rule whose subject is exactly the
  ## `logosctl` instance, with no commitment requirement and a runtime-control
  ## pattern whose `methods` list names the method. An export's pattern may
  ## select its provider by `targets.instances`. Nothing else counts: no rule
  ## without a `methods` list, no subject by module, no empty subject.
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

func modulesOnly(s: LcnApSelector): bool =
  s.modules.isSome and s.instances.isNone and s.signers.isNone and s.packages.isNone

func targetsWithin(inner, outer: Opt[LcnApSelector]): bool =
  if outer.isNone:
    true
  elif inner.isNone:
    false
  else:
    # A request that names a module (`create_module`) is covered by a target of
    # modules alone, never by one with another fact or with none (core's
    # `covers`).
    (not inner.get.modulesOnly or outer.get.modulesOnly) and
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

proc sameIn(p: LcnApScope, scopes: openArray[LcnApScope]): bool =
  let mine = encodeCbor(canonicalPolicyCbor(toCbor(p)))
  for q in scopes:
    if encodeCbor(canonicalPolicyCbor(toCbor(q))) == mine:
      return true
  false

iterator guarded(scopes: openArray[LcnApScope]): LcnApScope =
  for p in scopes:
    if p.guards:
      for one in atoms(p):
        yield one

func withPermission(scopes: openArray[LcnApScope]): bool =
  for p in scopes:
    if p.kind == LcnApScopeKind.lcn_Ap_permission:
      return true
  false

proc startsIn(inner, outer: openArray[LcnApScope]): bool =
  ## Whether every module-execution pattern of `inner` stands in `outer`.
  for p in inner:
    if p.kind == LcnApScopeKind.lcn_Ap_module_execution and not p.sameIn(outer):
      return false
  true

func mayStand(q, r: LcnApAllow): bool =
  ## Whether the earlier allow rule `q` counts for `logosctl` where `r` does.
  q.subject.matchesCtl and (q.commitment.isNone or q.commitment == r.commitment)

proc holds(q: LcnApAllow, r: LcnApAllow, p: LcnApScope): bool =
  ## Whether `logosctl` had, under one pattern of the earlier rule `q`, all that
  ## the pattern `p` of the allow rule `r` gives it.
  let opened = r.unlocked(p)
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

func mayStand(q, r: LcnApIssue): bool =
  ## Whether the earlier issue rule `q` permits a grant where `r` does.
  subjectWithin(r.subject, q.subject) and targetWithin(r.targets, q.targets) and (
    q.max_validity_ms.isNone or
    (r.max_validity_ms.isSome and r.max_validity_ms.get <= q.max_validity_ms.get)
  )

proc holds(q: LcnApIssue, r: LcnApIssue, p: LcnApScope): bool =
  for old in q.scopes:
    if patternWithin(p, old):
      return true
  false

func arm(r: LcnApRule, T: type LcnApAllow): Opt[LcnApAllow] =
  if r.kind == LcnApRuleKind.lcn_Ap_allow:
    Opt.some(r.arm_lcn_Ap_allow)
  else:
    Opt.none(LcnApAllow)

func arm(r: LcnApRule, T: type LcnApIssue): Opt[LcnApIssue] =
  if r.kind == LcnApRuleKind.lcn_Ap_issue:
    Opt.some(r.arm_lcn_Ap_issue)
  else:
    Opt.none(LcnApIssue)

proc covered[R: LcnApAllow or LcnApIssue](r: R, before: openArray[LcnApRule]): bool =
  ## Whether the rules `before` are shown to give all that the guarded patterns
  ## of the rule `r` give.
  ##
  ## The authority allows a request, and permits a grant, only when one rule holds
  ## every scope of it. A start asks for its execution scope and its permission
  ## scopes together, so a permission pattern gives "this start, with this
  ## permission": a rule that holds one is compared as a whole with one earlier
  ## rule. Every other guarded pattern is the only scope of its request and is
  ## compared by itself.
  if r.scopes.withPermission:
    for b in before:
      let q = b.arm(R)
      if q.isNone or not q.get.mayStand(r) or not startsIn(r.scopes, q.get.scopes):
        continue
      var all = true
      for p in guarded(r.scopes):
        all = all and q.get.holds(r, p)
      if all:
        return true
    return false
  for p in guarded(r.scopes):
    var one = false
    for b in before:
      let q = b.arm(R)
      one = one or (q.isSome and q.get.mayStand(r) and q.get.holds(r, p))
    if not one:
      return false
  true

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
    a.subject.matchesCtl and not a.covered(before)
  of LcnApRuleKind.lcn_Ap_issue:
    let i = r.arm_lcn_Ap_issue
    (i.subject.matchesCtl or i.targets.matchesCtl(i.subject)) and not i.covered(before)
  else:
    false

proc loosening(r: LcnApRule, after: openArray[LcnApRule]): bool =
  ## Whether `after`, which does not hold the deny rule `r`, may let `logosctl`
  ## do what `r` refused it.
  if r.kind == LcnApRuleKind.lcn_Ap_deny and r.arm_lcn_Ap_deny.subject.matchesCtl:
    for p in r.arm_lcn_Ap_deny.scopes:
      if not stillDenied(p, after):
        return true
  false

# The methods no live rule gives any module -------------------------------------------------

proc offlineOnly(p: LcnApScope): seq[LcnApScope] =
  ## [G1393] What the pattern `p` covers of `OfflineMethods`, one pattern for each.
  ## A pattern without a `methods` list covers all three. One that lists events,
  ## none too, covers no request that names a method (core's `listCovers`). One
  ## with `runtimes` never covers this Runtime (G574), and at the others an allow
  ## gives nothing and a deny refuses their remote use (G1384, G1395).
  if p.kind != LcnApScopeKind.lcn_Ap_runtime_control:
    return
  let rc = p.arm_lcn_Ap_runtime_control
  if rc.events.isSome or rc.runtimes.isSome:
    return
  for name in OfflineMethods:
    if rc.methods.isNone or methodRoot(name) in rootsOf(rc.methods).get:
      var one = rc
      one.methods = Opt.some(@[LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: name)])
      result.add(
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_runtime_control, arm_lcn_Ap_runtime_control: one
        )
      )

func gaveTo(q, r: LcnApAllow): bool =
  ## Whether the earlier rule `q` holds for every subject of `r`, not for some.
  subjectWithin(r.subject, q.subject) and
    (q.commitment.isNone or q.commitment == r.commitment)

func gaveTo(q, r: LcnApIssue): bool =
  q.mayStand(r)

proc opensMore[R: LcnApAllow or LcnApIssue](r: R, before: openArray[LcnApRule]): bool =
  ## Whether `r` gives one of `OfflineMethods` that no rule of `before` is shown
  ## to give the same subjects.
  for p in r.scopes:
    for one in offlineOnly(p):
      var had = false
      for b in before:
        let q = b.arm(R)
        if q.isSome and q.get.gaveTo(r):
          for old in q.get.scopes:
            had = had or patternWithin(one, old)
      if not had:
        return true
  false

proc opensMore(r: LcnApRule, before: openArray[LcnApRule]): bool =
  case r.kind
  of LcnApRuleKind.lcn_Ap_allow:
    r.arm_lcn_Ap_allow.opensMore(before)
  of LcnApRuleKind.lcn_Ap_issue:
    r.arm_lcn_Ap_issue.opensMore(before)
  else:
    false

proc refusedStill(
    p: LcnApScope, subject: LcnApSubject, after: openArray[LcnApRule]
): bool =
  ## Whether a deny rule of `after` refuses `p` to every subject of `subject`.
  for a in after:
    if a.kind == LcnApRuleKind.lcn_Ap_deny and
        subjectWithin(subject, a.arm_lcn_Ap_deny.subject):
      for q in a.arm_lcn_Ap_deny.scopes:
        if denyWithin(p, q):
          return true
  false

proc refusesLess(r: LcnApRule, after: openArray[LcnApRule]): bool =
  ## Whether `after`, which does not hold the deny rule `r`, may allow one of
  ## `OfflineMethods` to a subject that `r` refused it.
  if r.kind == LcnApRuleKind.lcn_Ap_deny:
    let d = r.arm_lcn_Ap_deny
    for p in d.scopes:
      if not p.refusedStill(d.subject, after):
        for one in offlineOnly(p):
          if not one.refusedStill(d.subject, after):
            return true
  false

proc policyChange*(before, after: openArray[LcnApRule]): PolicyChange =
  ## [G1373] What the change from the operator's rules `before` to `after` adds
  ## and removes, and whether it gives the `logosctl` instance more control
  ## authority: an allow or an issue rule that can apply to it and holds a
  ## runtime-control, remote-trust or permission pattern not shown to be equal to
  ## or narrower than what it had (a permission together with the starts beside
  ## it), or the loss of a deny rule that covered it. [G1393] And whether it gives
  ## any module one of `OfflineMethods`, by an allow, an issue or a lost deny rule.
  ## Such a change is made offline.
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
      if result.opens.isNone and r.opensMore(before):
        result.opens = Opt.some("adding " & ruleText(r))
  for i, r in before:
    if had[i] notin has and had[i] notin had[0 ..< i]:
      result.removed.add(ruleText(r))
      if result.widens.isNone and r.loosening(after):
        result.widens = Opt.some("removing " & ruleText(r))
      if result.opens.isNone and r.refusesLess(after):
        result.opens = Opt.some("removing " & ruleText(r))

func refusal*(c: PolicyChange): Opt[string] =
  ## Why no live command makes this change, if none may.
  let (what, change) =
    if c.widens.isSome:
      ("gives " & CtlInstance & " itself more control authority", c.widens.get)
    elif c.opens.isSome:
      ("can give a module " & OfflineMethods.join(", "), c.opens.get)
    else:
      return Opt.none(string)
  Opt.some(
    "this change " & what & ", which no live command may: " & change & ". " & OfflineWay &
      ". Nothing was changed"
  )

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
