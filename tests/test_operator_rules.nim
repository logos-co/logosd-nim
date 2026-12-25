## What logosd reads in the operator's own policy rules
## (`logos_daemon/operatorrules.nim`; docs/DAEMON.md, "Open Admission" and
## "Rules for `logosctl` itself"; G1369, G1373): the rule an Open Admission
## listener or export needs, each near miss refused, the live policy changes
## that would give `logosctl` more control authority, and those that would give
## any module one of three control methods (G1393). And the rules on a module's own
## contract that do not cover its interfaces (`logos_daemon/interfacenotes.nim`; G1425).

import std/[json, sequtils, strutils]
import unittest2
import logos_sdk_common/cbor
import logos_sdk_common/base/hex
import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
import ../logos_daemon/[daemon_config_types, interfacenotes, operatorrules]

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
      for scope in [rc("\"get_self\""), Trust, Permission]:
        checkpoint subject & " " & scope
        check policyChange(rules(), rules(allow(subject, scope))).refusal.isNone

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

suite "operator rules: a live change that gives any module one of three control methods (G1393)":
  const
    Named = """{"instances": ["watch-1"]}"""
    Meter = """{"modules": ["meter_module"]}"""
    Signed = """{"packages": ["logos.meter"]}"""
    All = """{"kind": "runtime-control"}"""
    Methods =
      ["set_remote_listener", "set_provider_export", "update_permission_settings"]

  proc one(name: string): string =
    rc("\"" & name & "\"")

  proc live(before, after: seq[LcnApRule]): bool =
    policyChange(before, after).refusal.isNone

  test "each of the three methods, for an instance, a module, a package and everyone":
    for subject in [Named, Meter, Signed, """{"admission": true}""", "{}"]:
      for name in Methods:
        checkpoint subject & " " & name
        for scope in [
          one(name),
          rc("\"get_self\", \"" & name & "\""),
          """{"kind": "runtime-control", "methods": ["""" & name &
            """"], "targets": {"modules": ["meter_module"]}}""",
        ]:
          check not live(rules(), rules(allow(subject, scope)))
          check not live(rules(), rules(issue(Other, subject, scope)))
      # No `methods` list is every method.
      check not live(rules(), rules(allow(subject, All)))
      check not live(rules(), rules(issue(subject, "\"self\"", All)))

  test "the refusal names the methods, the rule and the offline way, and is short":
    let c = policyChange(rules(), rules(allow(Named, one("set_provider_export"))))
    check c.widens.isNone
    let text = c.refusal.get
    for name in Methods:
      check name in text
    check "watch-1" in text
    check OfflineWay in text
    check text.len <= 640

  test "a rule of other methods, of events or of another kind stays live":
    for subject in [Named, Meter, "{}"]:
      for scope in [
        """{"kind": "module-execution", "targets": {}, "actions": ["start"]}"""
      ]:
        check live(rules(), rules(allow(subject, scope)))
    for scope in [
      rc("\"get_self\", \"stop_module\""),
      """{"kind": "runtime-control", "events": ["module_state_changed"]}""",
      """{"kind": "runtime-control", "methods": [], "events": ["module_state_changed"]}""",
      """{"kind": "permission", "permission": "host-ambient"}""",
    ]:
      checkpoint scope
      check live(rules(), rules(allow(Named, scope)))
      check live(rules(), rules(issue(Other, Named, scope)))
    check live(rules(), rules(deny(Named, All)))

  test "an equal or narrower rule under an earlier wider one stays live":
    let had = rules(allow(Meter, All))
    for name in Methods:
      check live(had, rules(allow(Meter, one(name))))
      check live(
        had,
        rules(
          allow("""{"instances": ["m-1"], "modules": ["meter_module"]}""", one(name))
        ),
      )
      check live(rules(allow("{}", one(name))), rules(allow(Named, one(name))))
    check live(
      rules(allow(Meter, rc(Methods.mapIt("\"" & it & "\"").join(", ")))),
      rules(allow(Meter, All)),
    )
    # The three given one by one are the three.
    check live(
      rules(
        allow(Named, one(Methods[0])),
        allow(Named, one(Methods[1])),
        allow(Named, one(Methods[2])),
      ),
      rules(allow(Named, rc(Methods.mapIt("\"" & it & "\"").join(", ")))),
    )
    check live(
      rules(issue(Other, "{}", one(Methods[0]))),
      rules(issue(Other, Named, one(Methods[0]))),
    )

  test "an earlier rule for another subject, or for some of the new one's, does not help":
    for name in Methods:
      for (had, now) in [
        (Named, """{"instances": ["watch-2"]}"""),
        (Named, """{"instances": ["watch-1", "watch-2"]}"""),
        (Named, Meter), # one of its instances may be watch-1
        (Named, "{}"),
        (Meter, "{}"),
        ("""{"instances": ["m-1"], "modules": ["meter_module"]}""", Meter),
        ("{}", """{"admission": true}"""),
        ("{}", "{\"instances\": [\"watch-1\"], \"runtimes\": [\"" & Id & "\"]}"),
      ]:
        checkpoint had & " " & now
        check not live(rules(allow(had, one(name))), rules(allow(now, one(name))))

  test "an earlier rule for less does not help":
    const Targeted =
      """{"kind": "runtime-control", "methods": ["update_permission_settings"], "targets": {"modules": ["meter_module"]}}"""
    check not live(
      rules(allow(Named, Targeted)),
      rules(allow(Named, one("update_permission_settings"))),
    )
    check not live(
      rules(allow(Named, one(Methods[0]))), rules(allow(Named, one(Methods[1])))
    )
    check not live(rules(allow(Named, one(Methods[0]))), rules(allow(Named, All)))
    # An issue rule permits a grant, an allow rule a call: neither is the other.
    check not live(
      rules(issue(Named, "\"self\"", one(Methods[0]))),
      rules(allow(Named, one(Methods[0]))),
    )
    check not live(
      rules(
        allow(Named, one(Methods[0])).replace(
          "\"scopes\"", "\"commitment\": {\"request\": \"retain-root\"}, \"scopes\""
        )
      ),
      rules(allow(Named, one(Methods[0]))),
    )
    # A pattern of another Runtime's control is not this one's.
    check not live(
      rules(
        allow(Named, "{\"kind\": \"runtime-control\", \"runtimes\": [\"" & Id & "\"]}")
      ),
      rules(allow(Named, one(Methods[0]))),
    )

  test "control of another Runtime opens nothing here, and stays live":
    # A pattern with `runtimes` covers those Runtimes and never this one (G574).
    # An allow of this form gives nothing: the Runtime asks for remote use.
    const Remote = "{\"kind\": \"runtime-control\", \"runtimes\": [\"" & Id & "\"]}"
    for subject in [Named, Meter, Signed]:
      check live(rules(), rules(allow(subject, Remote)))
      check live(rules(), rules(issue(Other, subject, Remote)))
      check live(rules(deny(subject, Remote)), rules())
      check live(rules(), rules(deny(subject, Remote)))
      # It takes nothing over from a deny rule for this Runtime.
      check not live(rules(deny(subject, All)), rules(deny(subject, Remote)))
    # logosctl's own check asks for it as before (G1373).
    check not live(rules(), rules(allow(Ctl, Remote)))
    check not live(rules(), rules(allow("{}", Remote)))

  test "a consumer of another Runtime is a subject like any other":
    for subject in [
      "{\"runtimes\": [\"" & Id & "\"]}",
      "{\"instances\": [\"watch-1\"], \"runtimes\": [\"" & Id & "\"]}",
    ]:
      for name in Methods:
        checkpoint subject & " " & name
        check not live(rules(), rules(allow(subject, one(name))))
        check not live(rules(), rules(issue(Other, subject, one(name))))
        check not live(rules(deny(subject, one(name))), rules())
      check not live(rules(), rules(allow(subject, All)))
      check live(rules(), rules(allow(subject, rc("\"get_self\""))))

  test "what an issue rule may grant counts, to any target and for how long":
    let had = rules(
      issue(Other, Named, one(Methods[0])).replace(
        "\"scopes\"", "\"max_validity_ms\": 5000, \"scopes\""
      )
    )
    check not live(had, rules(issue(Other, "{}", one(Methods[0]))))
    check not live(had, rules(issue(Other, Named, one(Methods[0]))))
    check not live(had, rules(issue(Meter, Named, one(Methods[0]))))
    check live(
      had,
      rules(
        issue(Other, Named, one(Methods[0])).replace(
          "\"scopes\"", "\"max_validity_ms\": 4000, \"scopes\""
        )
      ),
    )

  test "a deny rule that refused one of the three, taken away or narrowed":
    for subject in [Named, Meter, "{}"]:
      for name in Methods:
        checkpoint subject & " " & name
        let had = rules(deny(subject, rc("\"get_self\", \"" & name & "\"")))
        check not live(had, rules())
        check not live(had, rules(deny(subject, rc("\"get_self\""))))
        check not live(had, rules(deny("""{"instances": ["none-1"]}""", one(name))))
        # For everyone, `logosctl` is among them, and its own check counts each
        # method the rule refused (G1373).
        check live(had, rules(deny(subject, one(name)))) == (subject != "{}")
        check live(had, rules(deny("{}", All)))
      check not live(rules(deny(subject, All)), rules())
    check live(rules(deny(Named, rc("\"get_self\""))), rules())
    check live(
      rules(
        deny(
          Named, """{"kind": "runtime-control", "events": ["module_state_changed"]}"""
        )
      ),
      rules(),
    )
    # A deny for everyone made one for a module.
    check not live(
      rules(deny("{}", one(Methods[0]))), rules(deny(Meter, one(Methods[0])))
    )

  test "logosctl's own check is as strict as it was":
    let c = policyChange(rules(), rules(allow(Ctl, rc("\"get_self\""))))
    check c.widens.isSome
    check c.opens.isNone
    check "logosctl itself" in c.refusal.get

suite "operator rules: a rule on a module's own contract does not cover its interfaces [IMPL-DECISION G1425]":
  const
    Own = 1'u8
    Earlier = 2'u8
    Metrics = 3'u8
    Links = 4'u8
    Call = "call"
    Subscribe = "subscribe-event"
    Publish = "publish-event"
    Discover = "discover"
    Route = "establish-route"
    Used = [Call, Route, "renew-route", Subscribe]
    Called = [Call, Route, "renew-route"]
    Ui = """{"instances": ["ui"]}"""
    Cron = """{"instances": ["cron"]}"""
    Cli = """{"instances": ["lcn_call"]}"""
    Storage = """{"instances": ["s-1"]}"""
    Any = "{}"
    Named = """, "access": {"methods": [h'""" & repeat("09", 32) & """']}"""

  func root(b: byte): SchemaCommitment =
    SchemaCommitment(schema_root: newSeqWith(32, b))

  func text(b: byte): string =
    toHex(newSeqWith(32, b)).toLowerAscii

  proc scope(contract: byte, actions: openArray[string], access = ""): string =
    """{"kind": "provider-access", "contract": """ & toDiag(root(contract).toCbor) &
      """, "actions": """ & $(%actions) & access & "}"

  func module(interfaces: varargs[byte]): LcnAppModule =
    LcnAppModule(
      instance: "s-1",
      module: "storage",
      primary_contract: Opt.some(root(Own)),
      extends: Opt.some(@[root(Earlier)]),
      implements: Opt.some(interfaces.mapIt(root(it))),
    )

  proc policy(texts: openArray[string]): LcnDcPolicy =
    LcnDcPolicy(
      kind: LcnDcPolicyKind.Capability_authority,
      arm_Capability_authority: LcnDcPolicyARCapabilityAuthorityMap(rules: rules(texts)),
    )

  proc notes(m: LcnAppModule, texts: varargs[string]): seq[string] =
    interfaceNotes(LcnDaemonConfig(modules: Opt.some(@[m]), policy: policy(texts)))

  func said(rule: int, what: string, interfaces: varargs[byte]): string =
    "policy.rules[" & $rule & "] " & what &
      " on a contract of storage, which does not cover the interface" &
      (if interfaces.len > 1: "s " else: " ") & interfaces.mapIt(text(it)).join(", ") &
      ": an interface needs a scope of its own"

  func saidOfDeny(rule: int, what: string, interfaces: varargs[byte]): string =
    said(rule, what, interfaces).multiReplace(
      {"does not cover": "does not hold for", "needs a scope": "needs a deny"}
    )

  test "what a rule leaves open on the module's own contract is said once for each interface without it":
    let m = module(Metrics, Links)
    check m.notes(allow(Ui, scope(Own, [Discover, Call, Subscribe]))) ==
      @[said(0, "allows call, subscribe-event", Metrics, Links)]
    # An earlier contract carries no interface either.
    check m.notes(allow(Ui, scope(Earlier, [Call]))) ==
      @[said(0, "allows call", Metrics, Links)]
    # One of the two has its scope: in the same rule, or in another of the subject.
    for texts in [
      @[allow(Ui, scope(Own, [Call]), scope(Links, [Call]))],
      @[allow(Ui, scope(Own, [Call])), allow(Ui, scope(Links, [Call]))],
    ]:
      check m.notes(texts) == @[said(0, "allows call", Metrics)]
    # `discover` there is not the call, and another's rule is not this one's.
    check m.notes(
      allow(Ui, scope(Own, [Call]), scope(Metrics, [Discover]), scope(Links, [Call])),
      allow(Cron, scope(Metrics, [Call])),
    ) == @[said(0, "allows call", Metrics)]
    check m.notes(
      allow(Ui, scope(Own, [Call]), scope(Metrics, [Call]), scope(Links, [Call]))
    ).len == 0
    # The interface's name, where logosd knows it.
    var known = module(Metrics)
    known.implements = Opt.some(@[SchemaCommitment(schema_root: @LcnStorageFetchRoot)])
    check (toHex(LcnStorageFetchRoot).toLowerAscii & " (lcn.storage_fetch): ") in
      known.notes(allow(Ui, scope(Own, [Call])))[0]

  test "a route with calls or subscriptions on the interface was written for it, so nothing more is asked":
    # What lcn-node writes for `lcn_call`: `lcn.metrics_source` has no event, so its
    # scope has no subscribe-event.
    let m = module(Metrics)
    check m.notes(
      allow(
        Cli,
        scope(Own, [Discover]),
        scope(Own, Used),
        scope(Metrics, [Discover]),
        scope(Metrics, Called),
      )
    ).len == 0
    check m.notes(allow(Ui, scope(Own, Used)), allow(Ui, scope(Metrics, Called))).len ==
      0
    check m.notes(allow(Ui, scope(Own, Used), scope(Metrics, [Route, Subscribe]))).len ==
      0
    # Less is no use of the interface: its route is missing, or what the route is for.
    for some in [@[Discover], @[Route], @[Call], @[Subscribe, Discover]]:
      check m.notes(allow(Ui, scope(Own, Used), scope(Metrics, some))) ==
        @[said(0, "allows call, subscribe-event", Metrics)]
    # A deny on the interface is an answer too.
    check m.notes(allow(Ui, scope(Own, Used)), deny(Ui, scope(Metrics, [Call]))).len == 0

  test "a rule for everybody covers a subject of this Runtime, and no other":
    let m = module(Metrics)
    check m.notes(allow(Ui, scope(Own, Used)), allow(Any, scope(Metrics, Called))).len ==
      0
    check m.notes(allow(Any, scope(Own, Used)), allow(Ui, scope(Metrics, Called))) ==
      @[said(0, "allows call, subscribe-event", Metrics)]
    for remote in [
      """{"runtimes": ["""" & Id & """"], "instances": ["ui"]}""",
      """{"admission": true}""",
    ]:
      check m.notes(allow(remote, scope(Own, Used)), allow(Any, scope(Metrics, Called))) ==
        @[said(0, "allows call, subscribe-event", Metrics)]
    # An issue rule has two of them: who issues, and who gets the grant.
    check m.notes(
      issue(Cli, Ui, scope(Own, Used)), issue(Any, Any, scope(Metrics, Called))
    ).len == 0
    check m.notes(
      issue(Cli, Any, scope(Own, Used)), issue(Any, Ui, scope(Metrics, Called))
    ) == @[said(0, "lets grants be issued for call, subscribe-event", Metrics)]

  test "a deny on the module's own contract is named until its subject has one on the interface":
    let m = module(Metrics, Links)
    # Somebody has both interfaces, so the deny leaves something out.
    let theirs = allow(Cron, scope(Metrics, Called), scope(Links, Called))
    check m.notes(deny(Ui, scope(Own, [Call])), theirs) ==
      @[saidOfDeny(0, "denies call", Metrics, Links)]
    check m.notes(deny(Ui, scope(Earlier, [Route])), theirs) ==
      @[saidOfDeny(0, "denies establish-route", Metrics, Links)]
    # An allow there is no deny, and another's deny is not this one's.
    check m.notes(
      deny(Ui, scope(Own, [Call]), scope(Links, [Call])),
      allow(Ui, scope(Metrics, Called)),
      deny(Cron, scope(Metrics, [Call])),
    ) == @[saidOfDeny(0, "denies call", Metrics)]
    for some in [@[Call], @[Route], @[Subscribe]]:
      check m.notes(
        deny(Ui, scope(Own, [Call, Subscribe]), scope(Links, some)),
        deny(Any, scope(Metrics, some)),
        theirs,
      ).len == 0
    check m.notes(deny(Ui, scope(Own, [Call]), scope(Links, [Discover, Call])), theirs) ==
      @[saidOfDeny(0, "denies call", Metrics)]
    # A provider's own events: action by action, as in an allow rule.
    check module(Metrics).notes(
      deny(Storage, scope(Own, [Publish]), scope(Metrics, [Call])),
      allow(Any, scope(Metrics, [Publish])),
    ) == @[saidOfDeny(0, "denies publish-event", Metrics)]

  test "a deny is complete as long as nobody may have the interface, and in doubt it is named":
    let m = module(Metrics)
    let own = deny(Ui, scope(Own, [Call, Route]))
    let named = @[saidOfDeny(0, "denies call, establish-route", Metrics)]
    const Authority =
      """{"kind": "provider-access", "contract": """ &
      """"capability-authority", "actions": ["call"]}"""
    for nobody in [
      allow(Cron, scope(Links, Used)),
      allow(Cron, scope(Metrics, [Discover])),
      allow(Storage, scope(Metrics, [Publish])),
      deny(Cron, scope(Metrics, Used)),
      # Of the scopes that name no root, none reaches a module's interface.
      allow(Any, Authority),
      allow(Any, """{"kind": "runtime-control"}"""),
    ]:
      check m.notes(own, nobody).len == 0
    # The module's own contract gives nothing of the interface: only the allow
    # rule has a note.
    let onOwn = m.notes(own, allow(Cron, scope(Own, [Call])))
    check onOwn.len == 1 and onOwn.allIt(it.startsWith("policy.rules[1] allows call"))
    for somebody in [
      allow(Cron, scope(Metrics, [Call])),
      allow(Cron, scope(Metrics, [Subscribe])),
      # Neither of these is a use by itself.
      allow(Cron, scope(Metrics, [Route])),
      allow(Cron, scope(Metrics, [Call], Named)),
      # Subjects that name no instance.
      allow(Any, scope(Metrics, Called)),
      allow("""{"admission": true}""", scope(Metrics, Called)),
      allow("""{"runtimes": ["""" & Id & """"]}""", scope(Metrics, Called)),
      issue(Cli, Any, scope(Metrics, Called)),
    ]:
      check m.notes(own, somebody) == named
    # To publish is not to use, and the other way round.
    let publishes = deny(Storage, scope(Own, [Publish]))
    check m.notes(publishes, allow(Cron, scope(Metrics, Used))).len == 0
    check m.notes(publishes, allow(Storage, scope(Metrics, [Publish]))) ==
      @[saidOfDeny(0, "denies publish-event", Metrics)]

  test "what logosd gives by itself counts for a deny too":
    let quiet = LcnDaemonConfig(
      modules: Opt.some(@[module(Metrics)]),
      policy: policy([deny(Ui, scope(Own, [Call]))]),
    )
    let named = @[saidOfDeny(0, "denies call", Metrics)]
    check interfaceNotes(quiet).len == 0
    # Its rules on lcn.storage_fetch, and its grants on what a package provides.
    var dc = quiet
    dc.package_manager = Opt.some(LcnDcPackageManager())
    check interfaceNotes(dc) == named
    check newInterfaceNotes(quiet, dc) == named
    # The shell's contract, and a built-in app's.
    proc intents(b: byte): LcnDcUiViews =
      LcnDcUiViews(
        intents: Opt.some(LcnDcUiViewsIntents(contract_root: root(b).schema_root))
      )

    proc app(b: byte): LcnDcUiViews =
      LcnDcUiViews(
        builtin_apps: Opt.some(@[LcnDcBuiltinApp(contract_root: root(b).schema_root)])
      )

    for views in [intents, app]:
      dc = quiet
      dc.ui_views = Opt.some(views(Metrics))
      check interfaceNotes(dc) == named
      dc.ui_views = Opt.some(views(Own))
      check interfaceNotes(dc).len == 0
    # The contract that the orchestrator calls before a stop, when its entry states
    # one. Nobody publishes by that.
    proc prepared(contract: Opt[SchemaCommitment]): Opt[LcnDcOrchestration] =
      Opt.some(
        LcnDcOrchestration(
          preparations: Opt.some(
            @[
              LcnDcPreparation(
                instance: Opt.some(quiet.modules.get[0].instance),
                `method`: "stop",
                deadline_ms: 1000,
                contract: contract,
              )
            ]
          )
        )
      )

    dc = quiet
    dc.orchestration = prepared(Opt.some(root(Metrics)))
    check interfaceNotes(dc) == named
    check newInterfaceNotes(quiet, dc) == named
    for contract in [Opt.some(root(Own)), Opt.none(SchemaCommitment)]:
      dc.orchestration = prepared(contract)
      check interfaceNotes(dc).len == 0
    dc.orchestration = prepared(Opt.some(root(Metrics)))
    dc.policy = policy([deny(Storage, scope(Own, [Publish]))])
    check interfaceNotes(dc).len == 0

  test "nothing is said of a rule that names its methods, discover alone, or a module without an interface":
    let m = module(Metrics)
    check m.notes(allow(Ui, scope(Own, [Call], Named))).len == 0
    # The list is for the calls; the events stay open.
    check m.notes(allow(Ui, scope(Own, [Call, Subscribe], Named))) ==
      @[said(0, "allows subscribe-event", Metrics)]
    # Nor of a deny that names them: it may be complete, and no name is known here.
    let theirs = allow(Cron, scope(Metrics, Called))
    check m.notes(deny(Ui, scope(Own, [Call, Route], Named)), theirs).len == 0
    check m.notes(allow(Ui, scope(Own, [Discover]))).len == 0
    check m.notes(deny(Ui, scope(Own, [Discover])), theirs).len == 0
    check module().notes(allow(Ui, scope(Own, [Call]))).len == 0
    check m.notes(allow(Ui, scope(7, [Call]))).len == 0

  test "an issue rule is held against issue rules, and a declared module counts as a configured one":
    let m = module(Metrics)
    check m.notes(
      allow(Cli, scope(Metrics, [Call])), issue(Cli, Any, scope(Own, [Call]))
    ) == @[said(1, "lets grants be issued for call", Metrics)]
    check m.notes(issue(Cli, Any, scope(Own, [Call]), scope(Metrics, [Call]))).len == 0
    var dc = LcnDaemonConfig(policy: policy([allow(Ui, scope(Own, [Call]))]))
    dc.declarations = Opt.some(
      @[
        LcnAppDeclaration(
          module: "storage",
          primary_contract: Opt.some(root(Own)),
          implements: Opt.some(@[root(Metrics)]),
        )
      ]
    )
    check interfaceNotes(dc) == @[said(0, "allows call", Metrics)]
    dc.policy = LcnDcPolicy(kind: LcnDcPolicyKind.Allow_all)
    check interfaceNotes(dc).len == 0

  test "a provider's own publish-event is asked for on an interface that a rule lets somebody subscribe to":
    # Without it no event of the interface is delivered, and nothing reports it.
    let m = module(Metrics)
    let publishes = allow(Storage, scope(Own, [Publish]))
    check m.notes(publishes).len == 0
    check m.notes(publishes, allow(Ui, scope(Metrics, [Call]))).len == 0
    check m.notes(publishes, deny(Ui, scope(Metrics, [Subscribe]))).len == 0
    let subscribed = allow(Ui, scope(Metrics, [Subscribe]))
    check m.notes(publishes, subscribed) == @[said(0, "allows publish-event", Metrics)]
    check m.notes(publishes, subscribed, allow(Storage, scope(Metrics, [Publish]))).len ==
      0
