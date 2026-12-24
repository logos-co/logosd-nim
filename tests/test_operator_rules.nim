## What logosd reads in the operator's own policy rules
## (`logos_daemon/operatorrules.nim`; docs/DAEMON.md, "Open Admission" and
## "Rules for `logosctl` itself"; G1369, G1373): the rule an Open Admission
## listener or export needs, each near miss refused, and the live policy
## changes that would give `logosctl` more control authority.

import std/strutils
import unittest2
import logos_sdk_common/cbor
import ../logos_daemon/[daemon_config_types, operatorrules]

const
  Ctl = """{"instances": ["logosctl"]}"""
  Other = """{"instances": ["lcn_call"]}"""
  Listener = """{"kind": "runtime-control", "methods": ["set_remote_listener"]}"""
  Export = """{"kind": "runtime-control", "methods": ["set_provider_export"]}"""
  Id = "0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a01"

proc allow(subject: string, scopes: varargs[string]): string =
  """{"kind": "allow", "subject": """ & subject & """, "scopes": [""" & scopes.join(
    ", "
  ) & "]}"

proc deny(subject: string, scopes: varargs[string]): string =
  allow(subject, scopes).replace("\"allow\"", "\"deny\"")

proc issue(subject, targets: string, scopes: varargs[string]): string =
  """{"kind": "issue", "subject": """ & subject & """, "targets": """ & targets &
    """, "scopes": [""" & scopes.join(", ") & "]}"

proc rc(methods: string): string =
  """{"kind": "runtime-control", "methods": [""" & methods & "]}"

proc rules(texts: varargs[string]): seq[LcnApRule] =
  for t in texts:
    let v = parseDiag(t).expect("diagnostic text: " & t)
    result.add(LcnApRule.fromCbor(v).expect("a rule: " & t))

suite "operator rules: the rule for an Open Admission listener or export":
  test "the exact rule counts, for the method it names":
    let r = rules(allow(Ctl, Listener))
    check r.opensExposure(ListenerMethod)
    check not r.opensExposure(ExportMethod, "p-1")
    let x = rules(allow(Ctl, Export))
    check x.opensExposure(ExportMethod, "p-1")
    check not x.opensExposure(ListenerMethod)

  test "a list that names it among others, and one of several rules, count":
    check rules(allow(Ctl, rc("\"get_self\", \"set_remote_listener\""))).opensExposure(
      ListenerMethod
    )
    check rules(allow(Other, rc("\"get_self\"")), allow(Ctl, Listener)).opensExposure(
      ListenerMethod
    )
    check rules(
      allow(Ctl, """{"kind": "permission", "permission": "host-ambient"}""", Listener)
    )
      .opensExposure(ListenerMethod)

  test "the rule the refusal shows is the rule that counts":
    for name in [ListenerMethod, ExportMethod]:
      check rules(openRuleText(name)).opensExposure(name, "p-1")
      check openRuleText(name) in openRefusal("enabling it", name)
      check OfflineWay in openRefusal("enabling it", name)
      check openRefusal("enabling an Open Admission listener", name).len <= 512

  test "near miss: no rule at all":
    check not rules().opensExposure(ListenerMethod)
    check not rules().opensExposure(ExportMethod, "p-1")

  test "near miss: a rule with no method list":
    check not rules(allow(Ctl, """{"kind": "runtime-control"}""")).opensExposure(
      ListenerMethod
    )

  test "near miss: a list that does not name the method":
    check not rules(allow(Ctl, rc("\"get_self\""))).opensExposure(ListenerMethod)
    check not rules(allow(Ctl, rc(""))).opensExposure(ListenerMethod)

  test "near miss: a pattern that lists events too, which allows no method":
    for events in ["", "\"route_state_changed\""]:
      check not rules(
        allow(
          Ctl,
          """{"kind": "runtime-control", "methods": ["set_remote_listener"], "events": [""" &
            events & "]}",
        )
      )
        .opensExposure(ListenerMethod)

  test "near miss: a subject by module, and an instance beside a module":
    check not rules(allow("""{"modules": ["logosctl"]}""", Listener)).opensExposure(
      ListenerMethod
    )
    check not rules(
      allow("""{"instances": ["logosctl"], "modules": ["logosctl"]}""", Listener)
    )
      .opensExposure(ListenerMethod)

  test "near miss: an empty subject":
    check not rules(allow("{}", Listener)).opensExposure(ListenerMethod)

  test "near miss: a rule for another instance, or for logosctl and another":
    check not rules(allow(Other, Listener)).opensExposure(ListenerMethod)
    check not rules(allow("""{"instances": ["lcn_call", "logosctl"]}""", Listener))
      .opensExposure(ListenerMethod)

  test "near miss: a rule for another Runtime's logosctl, or that Runtime's control":
    check not rules(
      allow("{\"instances\": [\"logosctl\"], \"runtimes\": [\"" & Id & "\"]}", Listener)
    )
      .opensExposure(ListenerMethod)
    check not rules(
      allow(
        Ctl,
        "{\"kind\": \"runtime-control\", \"methods\": [\"set_remote_listener\"], " &
          "\"runtimes\": [\"" & Id & "\"]}",
      )
    )
      .opensExposure(ListenerMethod)

  test "near miss: a deny rule, an issue rule, a commitment requirement":
    check not rules(deny(Ctl, Listener)).opensExposure(ListenerMethod)
    check not rules(issue(Ctl, Ctl, Listener)).opensExposure(ListenerMethod)
    check not rules(
      """{"kind": "allow", "subject": {"instances": ["logosctl"]}, "scopes": [""" &
        Listener & """], "commitment": {"request": "retain-root"}}"""
    )
      .opensExposure(ListenerMethod)

  test "an export's rule may select its provider, a listener's may select nothing":
    let one = rules(
      allow(
        Ctl,
        """{"kind": "runtime-control", "methods": ["set_provider_export"], "targets": {"instances": ["p-1"]}}""",
      )
    )
    check one.opensExposure(ExportMethod, "p-1")
    check not one.opensExposure(ExportMethod, "p-2")
    check not rules(
      allow(
        Ctl,
        """{"kind": "runtime-control", "methods": ["set_provider_export"], "targets": {"modules": ["meter_module"]}}""",
      )
    )
      .opensExposure(ExportMethod, "p-1")
    check not rules(
      allow(
        Ctl,
        """{"kind": "runtime-control", "methods": ["set_remote_listener"], "targets": {"instances": ["p-1"]}}""",
      )
    )
      .opensExposure(ListenerMethod, "p-1")

  test "the profiles of Open Admission":
    check isOpenProfile("logos.remote.open.tls-tcp")
    check isOpenProfile("logos.remote.open.quic")
    check not isOpenProfile("logos.remote.tls-tcp")
    check not isOpenProfile("logos.remote.opentls")

suite "operator rules: a live change that gives logosctl more control authority":
  const
    Trust =
      """{"kind": "remote-trust", "remote_runtime": "0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a01", "profile": "logos.remote.tls-tcp", "actions": ["provision"]}"""
    Permission = """{"kind": "permission", "permission": "host-ambient"}"""
    Use =
      """{"kind": "module-execution", "targets": {}, "actions": ["start", "stop"]}"""

  test "adding an allow or an issue rule, for each subject form and each pattern":
    for subject in [
      Ctl, """{"modules": ["logosctl"]}""", "{}",
      """{"instances": ["lcn_call", "logosctl"]}""",
      """{"instances": ["logosctl"], "modules": ["logosctl"]}""",
    ]:
      for scope in [Listener, Trust, Permission]:
        checkpoint subject & " " & scope
        check policyChange(rules(), rules(allow(subject, scope))).widens.isSome
        check policyChange(rules(), rules(issue(subject, Other, scope))).widens.isSome

  test "an issue rule of another instance that could give logosctl a grant":
    for targets in [Ctl, "{}", """{"modules": ["logosctl"]}"""]:
      check policyChange(rules(), rules(issue(Other, targets, Listener))).widens.isSome
    check policyChange(rules(), rules(issue(Other, "\"self\"", Listener))).widens.isNone
    check policyChange(rules(), rules(issue(Other, Other, Listener))).widens.isNone

  test "rules that cannot apply to logosctl stay live":
    for subject in [
      Other,
      """{"modules": ["meter_module"]}""",
      """{"instances": ["logosctl"], "modules": ["meter_module"]}""",
      """{"packages": ["logos.meter"]}""",
      """{"admission": true}""",
      "{\"instances\": [\"logosctl\"], \"runtimes\": [\"" & Id & "\"]}",
    ]:
      for scope in [Listener, Trust, Permission]:
        checkpoint subject & " " & scope
        check policyChange(rules(), rules(allow(subject, scope))).widens.isNone

  test "other patterns stay live, for logosctl too":
    let c = policyChange(rules(), rules(allow(Ctl, Use)))
    check c.widens.isNone
    check c.added.len == 1
    check c.removed.len == 0

  test "a rule sent again, in another order too, changes nothing":
    let had = rules(allow(Ctl, rc("\"get_self\", \"set_remote_listener\"")))
    let c =
      policyChange(had, rules(allow(Ctl, rc("\"set_remote_listener\", \"get_self\""))))
    check c.widens.isNone
    check c.added.len == 0
    check c.removed.len == 0
    check c.summary == "no rule changed"

  test "a replace that keeps an unlocking rule and changes another stays live":
    let had = rules(allow(Ctl, Listener), allow(Other, Use))
    check policyChange(had, rules(allow(Ctl, Listener), allow(Other, Permission))).widens.isNone

  test "removing or narrowing an unlocking rule stays live":
    let had = rules(allow(Ctl, rc("\"get_self\", \"set_remote_listener\"")))
    check policyChange(had, rules()).widens.isNone
    check policyChange(had, rules(allow(Ctl, Listener))).widens.isNone
    check policyChange(had, rules(allow(Ctl, rc("\"get_self\"")))).widens.isNone
    check policyChange(had, rules(allow(Ctl, Listener), allow(Ctl, rc("\"get_self\"")))).widens.isNone

  test "a longer method list, and no list where there was one, widen":
    let had = rules(allow(Ctl, Listener))
    check policyChange(
      had, rules(allow(Ctl, rc("\"get_self\", \"set_remote_listener\"")))
    ).widens.isSome
    check policyChange(had, rules(allow(Ctl, """{"kind": "runtime-control"}"""))).widens.isSome

  test "fewer named targets, other events, another Runtime: wider":
    const Targeted =
      """{"kind": "runtime-control", "methods": ["update_permission_settings"], "targets": {"modules": ["meter_module"]}}"""
    let had = rules(allow(Ctl, Targeted))
    check policyChange(had, rules(allow(Ctl, rc("\"update_permission_settings\"")))).widens.isSome
    check policyChange(
      had,
      rules(
        allow(
          Ctl,
          """{"kind": "runtime-control", "methods": ["update_permission_settings"], "targets": {"modules": ["meter_module", "watch_module"]}}""",
        )
      ),
    ).widens.isSome
    let events = rules(
      allow(Ctl, """{"kind": "runtime-control", "events": ["route_state_changed"]}""")
    )
    check policyChange(
      events,
      rules(
        allow(
          Ctl,
          """{"kind": "runtime-control", "methods": ["get_self"], "events": ["route_state_changed"]}""",
        )
      ),
    ).widens.isSome
    check policyChange(
      rules(allow(Ctl, Listener)),
      rules(
        allow(Ctl, "{\"kind\": \"runtime-control\", \"runtimes\": [\"" & Id & "\"]}")
      ),
    ).widens.isSome

  test "a trust action more, another peer, another permission: wider":
    let had = rules(allow(Ctl, Trust))
    check policyChange(
      had,
      rules(allow(Ctl, Trust.replace("[\"provision\"]", "[\"revoke\", \"provision\"]"))),
    ).widens.isSome
    check policyChange(had, rules(allow(Ctl, Trust.replace("0b6f3c3e", "1b6f3c3e")))).widens.isSome
    check policyChange(
      rules(allow(Ctl, Trust.replace("[\"provision\"]", "[\"revoke\", \"provision\"]"))),
      had,
    ).widens.isNone
    check policyChange(
      rules(allow(Ctl, Permission)),
      rules(allow(Ctl, Permission.replace("host-ambient", "network"))),
    ).widens.isSome
    check policyChange(
      rules(
        allow(
          Ctl, """{"kind": "permission", "permission": "x", "constraints": h'a0'}"""
        )
      ),
      rules(allow(Ctl, """{"kind": "permission", "permission": "x"}""")),
    ).widens.isSome
    check policyChange(
      rules(allow(Ctl, """{"kind": "permission", "permission": "x"}""")),
      rules(
        allow(
          Ctl, """{"kind": "permission", "permission": "x", "constraints": h'a0'}"""
        )
      ),
    ).widens.isNone

  # [G1373] The authority allows a request only when one rule holds every scope
  # of it. A start asks for its execution scope and its permission scopes
  # together, so a permission pattern gives nothing by itself: it gives "this
  # start, with this permission".
  proc start(targets: string): string =
    """{"kind": "module-execution", "targets": """ & targets &
      """, "actions": ["start"]}"""

  proc named(permission: string): string =
    Permission.replace("host-ambient", permission)

  const
    A = """{"instances": ["a"]}"""
    B = """{"instances": ["b"]}"""

  test "a permission the rules have, beside another start, widens":
    let had = rules(allow(Ctl, start(A), Permission))
    for scopes in [
      @[start(B), Permission],
      @[start("{}"), Permission],
      @[start(A), start(B), Permission],
      @[start(A).replace("[\"start\"]", "[\"start\", \"stop\"]"), Permission],
    ]:
      checkpoint scopes.join(" ")
      check policyChange(had, rules(allow(Ctl, scopes))).widens.isSome
      # The earlier rule still there beside it does not cover it either.
      check policyChange(
        had, rules(allow(Ctl, start(A), Permission), allow(Ctl, scopes))
      ).widens.isSome

  test "the same start and permission again, or less of them, stays live":
    let had = rules(allow(Ctl, start(A), start(B), named("p"), named("q"), Listener))
    for scopes in [
      @[start(B), start(A), named("q"), named("p"), Listener],
      @[start(A), named("p"), named("q")],
      @[start(B), named("p")],
      @[start(A)],
      @[named("p")],
      @[Listener],
    ]:
      checkpoint scopes.join(" ")
      check policyChange(had, rules(allow(Ctl, scopes))).widens.isNone
    # Its subject is another one that matches logosctl.
    check policyChange(
      rules(allow("{}", start(A), Permission)), rules(allow(Ctl, start(A), Permission))
    ).widens.isNone

  test "a permission moved between two rules widens":
    let had = rules(allow(Ctl, start(A), named("p")), allow(Ctl, start(B), named("q")))
    check policyChange(
      had, rules(allow(Ctl, start(A), named("q")), allow(Ctl, start(B), named("p")))
    ).widens.isSome
    # Two rules made one: the start of `a` with `q` was in neither.
    check policyChange(
      had, rules(allow(Ctl, start(A), start(B), named("p"), named("q")))
    ).widens.isSome
    # The start of `a` with both was in neither.
    check policyChange(
      rules(allow(Ctl, start(A), named("p")), allow(Ctl, start(A), named("q"))),
      rules(allow(Ctl, start(A), named("p"), named("q"))),
    ).widens.isSome
    # One rule made two stays live.
    check policyChange(
      rules(allow(Ctl, start(A), start(B), named("p"), named("q"))),
      rules(allow(Ctl, start(A), named("q")), allow(Ctl, start(B), named("p"))),
    ).widens.isNone

  test "a permission beside its start needs the commitment it had":
    let bound = rules(
      allow(Ctl, start(A), Permission).replace(
        "\"scopes\"", "\"commitment\": {\"request\": \"retain-root\"}, \"scopes\""
      )
    )
    check policyChange(bound, rules(allow(Ctl, start(A), Permission))).widens.isSome
    check policyChange(rules(allow(Ctl, start(A), Permission)), bound).widens.isNone

  test "an issue rule's permission is judged with the start beside it too":
    let had = rules(
      issue(Ctl, Other, start(A), named("p")), issue(Ctl, Other, start(B), named("q"))
    )
    check policyChange(had, rules(issue(Ctl, Other, start(B), named("p")))).widens.isSome
    check policyChange(had, rules(issue(Ctl, Other, start(A), start(B), named("p")))).widens.isSome
    check policyChange(had, rules(issue(Ctl, Other, start(A), named("p"), named("q")))).widens.isSome
    check policyChange(
      had,
      rules(
        issue(Ctl, Other, named("q"), start(B)),
        issue(Ctl, Other, start(A), named("p")),
        issue(Ctl, Other, start(A)),
      ),
    ).widens.isNone

  test "an earlier rule with an empty target names no module":
    # In the authority `targets: {}` covers no request that names a module, and
    # a target that names modules alone does.
    proc lifecycle(targets: string): string =
      """{"kind": "runtime-control", "methods": ["create_module"], "targets": """ &
        targets & "}"

    const Meter = """{"modules": ["meter_module"]}"""
    for old in ["{}", """{"instances": ["a"], "modules": ["meter_module"]}"""]:
      checkpoint old
      check policyChange(
        rules(allow(Ctl, lifecycle(old))), rules(allow(Ctl, lifecycle(Meter)))
      ).widens.isSome
    check policyChange(
      rules(allow(Ctl, lifecycle("{}"))), rules(allow(Ctl, lifecycle(A)))
    ).widens.isNone
    check policyChange(
      rules(allow(Ctl, lifecycle("""{"modules": ["meter_module", "watch_module"]}"""))),
      rules(allow(Ctl, lifecycle(Meter))),
    ).widens.isNone
    check policyChange(
      rules(allow(Ctl, rc("\"create_module\""))), rules(allow(Ctl, lifecycle(Meter)))
    ).widens.isNone

  test "a dropped commitment requirement widens, an added one does not":
    let bare = rules(allow(Ctl, Listener))
    let bound = rules(
      """{"kind": "allow", "subject": {"instances": ["logosctl"]}, "scopes": [""" &
        Listener & """], "commitment": {"request": "retain-root"}}"""
    )
    check policyChange(bound, bare).widens.isSome
    check policyChange(bare, bound).widens.isNone

  test "a longer grant validity widens":
    let short = rules(
      issue(Ctl, Other, Listener).replace(
        "\"scopes\"", "\"max_validity_ms\": 5000, \"scopes\""
      )
    )
    let long = rules(
      issue(Ctl, Other, Listener).replace(
        "\"scopes\"", "\"max_validity_ms\": 6000, \"scopes\""
      )
    )
    let none = rules(issue(Ctl, Other, Listener))
    check policyChange(short, long).widens.isSome
    check policyChange(short, none).widens.isSome
    check policyChange(long, short).widens.isNone
    check policyChange(none, short).widens.isNone

  test "the exact rule beside a broader one still counts as wider":
    # The authority gains nothing from it; logosd reads it as the operator's
    # rule for Open Admission, so a broader rule cannot stand for it.
    for broad in [
      allow(Ctl, """{"kind": "runtime-control"}"""),
      allow("{}", Listener),
      allow("""{"modules": ["logosctl"]}""", Listener),
    ]:
      checkpoint broad
      check policyChange(rules(broad), rules(broad, allow(Ctl, Listener))).widens.isSome
    check policyChange(
      rules(allow(Ctl, """{"kind": "runtime-control"}""")),
      rules(
        allow(Ctl, """{"kind": "runtime-control"}"""), allow(Ctl, rc("\"get_self\""))
      ),
    ).widens.isNone

  test "removing or narrowing a deny rule that covers logosctl":
    for subject in [Ctl, "{}", """{"modules": ["logosctl"]}"""]:
      let had = rules(deny(subject, rc("\"get_self\", \"set_remote_listener\"")))
      checkpoint subject
      check policyChange(had, rules()).widens.isSome
      check policyChange(had, rules(deny(subject, Listener))).widens.isSome
      check policyChange(
        had, rules(deny(Other, rc("\"get_self\", \"set_remote_listener\"")))
      ).widens.isSome
    check policyChange(rules(deny(Other, Listener)), rules()).widens.isNone

  test "a deny rule kept, widened or added stays live":
    let had = rules(deny(Ctl, Listener))
    check policyChange(had, rules(deny("{}", Listener))).widens.isNone
    check policyChange(
      had, rules(deny(Ctl, rc("\"get_self\", \"set_remote_listener\"")))
    ).widens.isNone
    check policyChange(had, rules(deny(Ctl, """{"kind": "runtime-control"}"""))).widens.isNone
    check policyChange(rules(), had).widens.isNone

  test "a deny that names a method refuses no event, so it cannot stand for one that does":
    const Events = """{"kind": "runtime-control", "events": ["route_state_changed"]}"""
    check policyChange(rules(deny(Ctl, Events)), rules(deny(Ctl, rc("\"get_self\"")))).widens.isSome
    check policyChange(rules(deny(Ctl, rc(""))), rules(deny(Ctl, rc("\"get_self\"")))).widens.isSome

  test "the log's summary says what was added and removed":
    let c = policyChange(rules(allow(Other, Use)), rules(allow(Other, Permission)))
    check "+ " in c.summary and "host-ambient" in c.summary
    check "- " in c.summary and "module-execution" in c.summary
    var many: seq[string]
    for i in 0 ..< 12:
      many.add(allow("{\"instances\": [\"m-" & $i & "\"]}", Use))
    let m = policyChange(rules(), rules(many))
    check m.added.len == 12
    check "+ 4 more" in m.summary
