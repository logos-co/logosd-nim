## `logosctl` writes exactly what was typed, or refuses (G1382 to G1392): the
## program itself, called with the argument lists that wrote something wider
## before, and the bytes of each rule it writes.
##
## 1. The option table (`logos_daemon/ctloptions.nim`): each command refuses what
##    it does not read, and `logosctl.nim` reads no name the table lacks.
## 2. The rules of `policy add-rule`: subjects, targets, extended contracts,
##    Runtime Control, starts with their permissions, merges.
## 3. Permission limits: "no limit" is the word `any`.
## 4. Files: a session's lock, existing files, links and temporary files.
## 5. `daemon config`: numbers, merges, what a check leaves open, and where it
##    looks for the Module Host (G1396).

import std/[json, os, sequtils, sets, strutils, tables]
when defined(posix):
  import std/posix
import unittest2
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_sdk_common/codegen/describe
import logos_sdk_common/iface/accept
import logos_core/durable
import
  ../logos_daemon/
    [builders, config, ctlhelpers, ctloptions, daemon_config_types, scopenotes, session]
import support/[ctlfixture, daemonbuild, daemonproc]
when defined(windows):
  from ../logos_daemon/winutil import winProtectPath
  # `module_host` is this program in some cases: protected, as in test_daemon_facts.
  winProtectPath(getAppFilename()).expect("the suite's program protected")

const LogosctlSource = staticRead("../logosctl.nim")

type World = object
  dir: string ## the contract files, and what the case writes

proc open(): World =
  World(dir: makeTestFixtureDir())

proc close(w: World) =
  removeDir(w.dir)

proc `/`(w: World, name: string): string =
  w.dir / name

proc run(w: World, args: varargs[string]): Ran =
  ## The program, with a session directory that is not there: no argument list
  ## here may make it. A bare file name of the case, `@` before it or not, is
  ## given with its directory.
  var full = @["--session-dir", w / "session"]
  for a in args:
    let at = if a.startsWith("@"): "@" else: ""
    let name = a[at.len .. ^1]
    if name.len > 0 and DirSep notin name and fileExists(w / name):
      full.add(at & w / name)
    else:
      full.add(a)
  runOnce(logosctlAlone(), full, w.dir, timeoutMs = 120_000)

proc said(r: Ran): string =
  r.stdout & r.stderr

proc ok(w: World, args: varargs[string]): JsonNode =
  let r = w.run(@["--json"] & @args)
  if r.code != 0:
    checkpoint(@args.join(" ") & ": " & r.said)
  doAssert r.code == 0, @args.join(" ") & ": " & r.said
  parseJson(r.stdout)["result"]

proc newPolicy(w: World, name = "p.cbor"): string =
  result = w / name
  removeFile(result)
  discard w.ok("policy", "init", "--out", result)

proc rules(path: string): seq[CborValue] =
  decodeCbor(policyFileShow(path).expect("policy file").rulesCbor).expect("rules").items

proc ruleOf(w: World, args: varargs[string]): string =
  ## The rule `policy add-rule` writes for `args`, in diagnostic notation.
  let p = w.newPolicy()
  discard w.ok(@["policy", "add-rule", "--file", p] & @args)
  let rs = rules(p)
  doAssert rs.len == 1
  toDiag(rs[0])

proc diag(text: string): string =
  ## `text` as the policy's canonical bytes have it.
  let v = parseDiag(text).valueOr:
    raiseAssert error & ": " & text
  toDiag(decodeCbor(encodeCbor(canonicalPolicyCbor(v))).expect("cbor"))

proc refuses(w: World, part: string, args: varargs[string]): bool =
  ## Whether `args` end with exit code 1, `part` in the message, and every file
  ## of the case as it was. Of a lock only that it is there: Windows lets nobody
  ## read what is locked.
  proc files(): Table[string, string] =
    for p in walkDirRec(w.dir):
      let name = p.relativePath(w.dir)
      if not name.startsWith("run"):
        result[name] =
          if p.extractFilename == LockName:
            ""
          else:
            readFile(p)

  let before = files()
  let r = w.run(args)
  result =
    r.code == 1 and part in r.said and files() == before and not dirExists(
      w / "session"
    )
  if not result:
    checkpoint(@args.join(" ") & ": exit " & $r.code & ", " & r.said.substr(0, 400))

proc root(w: World, file: string): string =
  toHex(inspectSchemaRoots(w / file).expect("roots").primary.get.root).toLowerAscii

proc commitment(rootHex: string): string =
  toDiag(commitmentCbor(hex.fromHex(rootHex).expect("hex")))

# 1. The option table --------------------------------------------------------------

proc typed(r: Row): seq[string] =
  r.paths[0].splitWhitespace()

proc value(name: string): string =
  "--" & name & "=x"

suite "ctl_options.table: a command reads what its row names, and nothing else (G1382)":
  test "[G1382] every command refuses an unknown option, a word too many, a value twice and a value on a flag":
    for r in Rows:
      let own = r.typed
      check parseLine(own & @["--no-such-option", "x"]).isErr
      check parseLine(own & @["--no-such-option"]).isErr
      if r.words < 1000:
        check parseLine(own & newSeqWith(r.words + 1, "w")).isErr
      for x in r.one:
        check parseLine(own & @[value(x), value(x)]).isErr
        check parseLine(own & @["--" & x]).isErr
        check parseLine(own & @["--" & x, "--json"]).isErr
      for x in r.flags:
        check parseLine(own & @["--" & x & "=false"]).isErr
        check parseLine(own & @["--" & x & ":no"]).isErr
      for x in optionNames():
        if not r.reads(x):
          let given =
            if parseLine(@["--" & x]).isOk:
              "--" & x
            else:
              value(x)
          check parseLine(own & @[given]).isErr

  test "[G1382] a file replaces the options: none is read beside it":
    for r in Rows:
      if r.file < 0:
        continue
      let line = r.typed & newSeqWith(r.file, "w") & @["@f.cbor"]
      check parseLine(line).isOk
      for x in r.one & r.many:
        if x notin r.beside and x notin ["index"]:
          check parseLine(line & @[value(x)]).isErr
      for x in r.flags:
        if x notin r.beside:
          check parseLine(line & @["--" & x]).isErr

  test "[G1382] a rule reads the options of its kind and of its scope's kind alone":
    let add = parseLine(["policy", "add-rule"]).expect("policy add-rule").row
    const Own = ["file", "merge-into-existing"]
    for kind in RuleRows:
      let scopes =
        if "scope" in kind.one:
          ScopeRows.mapIt(it.path)
        else:
          @[""]
      for scope in scopes:
        for x in add.one & add.many & add.flags:
          if x in Own or x in ["scope", "kind", "effect"]:
            continue
          var reads = kind.reads(x)
          for s in ScopeRows:
            if s.path == scope and s.reads(x):
              reads = true
          let arg =
            if x in add.flags:
              "--" & x
            else:
              value(x)
          let line = parseLine(["policy", "add-rule", arg]).expect(x)
          let held = line.holdsRule(kind.path, scope, Own)
          if reads:
            check held.isOk or "has no effect without" in held.error
          else:
            check held.isErr

  test "[G1382] logosctl.nim reads no option the table lacks, and the table names none that it does not read":
    let known = optionNames().toHashSet
    var read: HashSet[string]
    for getter in [
      "opt", "optAll", "flag", "listOpt", "uintOpt", "uint32Opt", "uint16Opt",
      "boolOpt", "durationOpt", "firstOpt", "parseSignerList", "given",
    ]:
      for start in ["c." & getter & "(\""]:
        var at = LogosctlSource.find(start)
        while at >= 0:
          let close = LogosctlSource.find(')', at)
          let quoted = LogosctlSource[at + start.len - 1 ..< close].split('"')
          for i in countup(1, quoted.high, 2):
            read.incl(quoted[i])
          at = LogosctlSource.find(start, close)
    check read.len > 150
    for x in read:
      checkpoint(x)
      check x in known
    for x in known:
      checkpoint(x)
      check "\"" & x & "\"" in LogosctlSource

  test "[G1382] the usage text names every option of the table, and no other":
    # Second names of an option, which the text leaves out.
    const Second = [
      "code", "effect", "max-file-size-bytes", "max-memory-bytes", "restart-policy",
      "validity-ms", "value-json",
    ]
    let at = LogosctlSource.find("\"\"\"usage: logosctl")
    let text = LogosctlSource[at ..< LogosctlSource.find("\"\"\"", at + 3)]
    var named: HashSet[string]
    for part in text.split("--")[1 .. ^1]:
      var n = 0
      while n < part.len and part[n] in {'a' .. 'z', '-'}:
        inc n
      named.incl(part[0 ..< n])
    let known = optionNames().toHashSet
    for x in named:
      checkpoint(x)
      check x in known
    for x in known:
      if x notin Second:
        checkpoint(x)
        check x in named

  test "[G1382] every command of the program refuses an unknown option and a word too many, and makes nothing":
    let w = open()
    defer:
      w.close()
    for r in Rows:
      check w.refuses(
        "unknown option --no-such-option", r.typed & @["--no-such-option=x"]
      )
    for args in [
      @["status", "w"],
      @["module", "ls", "w"],
      @["grant", "issue", "w"],
      @["policy", "init", "w"],
      @["trust", "evidence-keys", "rotate", "w"],
    ]:
      check w.refuses("does not read the word", args)
    check w.refuses("unknown command", "no-such-command")
    check w.refuses("unknown policy command", "policy", "no-such-command")

# 2. Rules --------------------------------------------------------------------------

suite "ctl_options.rules: the rule holds what was typed":
  setup:
    let w = open()
  teardown:
    w.close()

  test "[G1382] mistyped options, flags with a value and stray words write no rule":
    let p = w.newPolicy()
    let add = @["policy", "add-rule", "--file", p]
    let base = add & @["--subject-instance", "ui", "--contract", "@acme_mod.lcnbd"]
    check w.refuses(
      "unknown option --subject-instances",
      add &
        @[
          "--subject-instances", "ui", "--contract", "@acme_mod.lcnbd", "--providers",
          "acme", "--methods", "balance", "--action", "call",
        ],
    )
    check w.refuses(
      "unknown option --include-extend",
      base &
        @[
          "--provider", "acme", "--action", "call", "--include-extend", "--method",
          "acme_mod.balance",
        ],
    )
    check w.refuses(
      "takes no value", base & @["--action", "call", "--include-extends=false"]
    )
    check w.refuses(
      "does not read --target-instance",
      base & @["--action", "call", "--target-instance", "acme"],
    )
    check w.refuses(
      "does not read --provider",
      add &
        @[
          "--subject-instance", "o", "--scope", "module-execution", "--target-instance",
          "a", "--action", "start", "--provider", "acme",
        ],
    )
    check w.refuses("does not read --ttl", base & @["--action", "call", "--ttl", "60s"])
    check w.refuses(
      "does not read --deny-code",
      base & @["--action", "call", "--deny-code", "target-denied"],
    )
    check w.refuses(
      "has no effect without --include-extends",
      base & @["--action", "call", "--extends", "extends.cddl"],
    )
    check w.refuses(
      "empty value",
      add &
        @[
          "--subject-instance", ",", "--contract", "@acme_mod.lcnbd", "--action", "call"
        ],
    )
    check w.refuses(
      "is given twice", base & @["--contract", "@iface.cddl", "--action", "call"]
    )
    check w.refuses(
      "a rule is @RULE or options", add & @["ui", "--subject-any", "--action", "call"]
    )

  test "[G1382] nothing is read beside @RULE, and an index stands alone":
    let p = w.newPolicy()
    writeFile(
      w / "r.diag",
      """{"kind": "inspect", "subject": {"instances": ["a"]}, "policy_changes": true}""",
    )
    check w.refuses(
      "has no effect beside", "policy", "add-rule", "--file", p, "@r.diag",
      "--subject-instance", "b",
    )
    discard w.ok("policy", "add-rule", "--file", p, "@r.diag")
    check w.refuses(
      "is given twice", "policy", "remove-rule", "--file", p, "--index", "0", "--index",
      "1",
    )
    check w.refuses(
      "names the rule", "policy", "remove-rule", "--file", p, "--index", "0",
      "--subject-instance", "a",
    )
    check w.refuses(
      "has no effect beside", "policy", "remove-rule", "--file", p, "--index", "0",
      "@r.diag",
    )
    # The last rule of a policy file can go too: `policy init` writes none.
    check w.ok("policy", "remove-rule", "--file", p, "--index", "0")["rules"].getInt == 0
    check rules(p).len == 0

  test "[G1384] everyone, every module and no longest validity are words":
    let p = w.newPolicy()
    let add = @["policy", "add-rule", "--file", p]
    let access =
      @["--contract", "@iface.cddl", "--provider", "acme", "--action", "call"]
    check w.refuses("say whom the rule is for", add & access)
    check w.refuses(
      "stands alone", add & access & @["--subject-any", "--subject-instance", "ui"]
    )
    check w.refuses(
      "say what may be started",
      add &
        @["--subject-instance", "o", "--scope", "module-execution", "--action", "start"],
    )
    let issue = add & @["--kind", "issue", "--subject-instance", "lcn_call"] & access
    check w.refuses("say who may get the grant", issue & @["--ttl", "60s"])
    check w.refuses("say how long a grant may last", issue & @["--recipient-any"])
    check w.refuses(
      "does not read --target-instance", issue & @["--target-instance", "b"]
    )
    check w.refuses(
      "say whose grants",
      add & @["--kind", "inspect", "--subject-instance", "a", "--inspect-grants"],
    )
    check w.refuses(
      "the target is self or issued",
      add &
        @["--kind", "revoke", "--subject-instance", "a", "--target-literal", "everyone"],
    )

    let scope =
      """[{"kind": "provider-access", "contract": """ & commitment(w.root("iface.cddl")) &
      """, "actions": ["call"], "providers": {"instances": ["acme"]}}]"""
    check w.ruleOf(access & @["--subject-any"]) ==
      diag("""{"kind": "allow", "subject": {}, "scopes": """ & scope & "}")
    check w.ruleOf(
      @["--kind", "issue", "--subject-instance", "lcn_call", "--recipient-any"] &
        @["--ttl", "any"] & access
    ) ==
      diag(
        """{"kind": "issue", "subject": {"instances": ["lcn_call"]}, "targets": {}, "scopes": """ &
          scope & "}"
      )
    check w.ruleOf(
      @["--kind", "issue", "--subject-instance", "lcn_call", "--recipient-self"] &
        @["--ttl", "60s"] & access
    ) ==
      diag(
        """{"kind": "issue", "subject": {"instances": ["lcn_call"]}, "targets": "self", "max_validity_ms": 60000, "scopes": """ &
          scope & "}"
      )

  test "[G1384] an issue rule says apart what the scope covers and who may get the grant":
    check w.ruleOf(
      "--kind", "issue", "--subject-instance", "o", "--scope", "module-execution",
      "--action", "start", "--target-instance", "a", "--recipient-any", "--ttl", "60s",
    ) ==
      diag(
        """{"kind": "issue", "subject": {"instances": ["o"]}, "targets": {}, "max_validity_ms": 60000,
            "scopes": [{"kind": "module-execution", "actions": ["start"], "targets": {"instances": ["a"]}}]}"""
      )

  test "[G1385] --include-extends holds the names to each extended contract, or refuses":
    let own = inspectSchemaRoots(w / "acme_mod.lcnbd").expect("roots")
    proc methodRoot(d: ContractDocRoots, name: string): string =
      for m in d.methods:
        if m.name == name:
          return toHex(m.subtree).toLowerAscii
      raiseAssert name

    proc scope(d: ContractDocRoots): string =
      """{"kind": "provider-access", "contract": """ &
        commitment(toHex(d.root).toLowerAscii) &
        """, "actions": ["call"], "providers": {"instances": ["acme"]}, "access": {"methods": [h'""" &
        d.methodRoot("acme_mod.balance") & """']}}"""

    let args = @[
      "--subject-instance", "wallet", "--contract", "@acme_mod.lcnbd", "--provider",
      "acme", "--action", "call", "--include-extends",
    ]
    check w.ruleOf(args & @["--method", "acme_mod.balance"]) ==
      diag(
        """{"kind": "allow", "subject": {"instances": ["wallet"]}, "scopes": [""" &
          scope(own.primary.get) & ", " & scope(own.extends[0]) & "]}"
      )
    # The older contract has no transfer: it would have been allowed whole.
    let p = w.newPolicy()
    check w.refuses(
      "transfer",
      @["policy", "add-rule", "--file", p] & args & @["--method", "acme_mod.transfer"],
    )

  test "[IMPL] a deny on a module's contract names the earlier contracts that it leaves open, and what closes them":
    let earlier = toHex(
      inspectSchemaRoots(w / "acme_mod.lcnbd").expect("roots").extends[0].root
    ).toLowerAscii
    let who = @["--subject-instance", "wallet"]
    let calls = who & @["--provider", "acme", "--action", "call"]
    let own = @["--contract", "@acme_mod.lcnbd"]
    proc notes(command: string, p: string, args: seq[string]): seq[string] =
      w.ok(@["policy", command, "--file", p] & args){"notes"}.getElems.mapIt(it.getStr)

    proc said(kind: string, args: seq[string]): seq[string] =
      notes("add-rule", w.newPolicy(), @["--kind", kind] & args)

    let open =
      "the rule refuses nothing on the earlier contract " & earlier &
      ", which the module still provides: with --include-extends it holds there too"
    let balance = @["--method", "acme_mod.balance"]
    let transfer = @["--method", "acme_mod.transfer"]
    check said("deny", calls & own & balance) == @[open]
    check said("deny", calls & own) == @[open]
    check said("deny", who & own & @["--action", "discover"]) == @[open]
    # The earlier contract lacks the one method, so the option refuses the two.
    check said("deny", calls & own & balance & transfer) ==
      @[
        open & ", but not every earlier contract has acme_mod.transfer: deny that by a " &
          "rule for each contract that has it, without --include-extends"
      ]
    # Nothing is left open: a method that no earlier contract has, the option
    # itself, and a contract that extends none, or whose file does not say it.
    check said("deny", calls & own & transfer).len == 0
    check said("deny", calls & own & balance & @["--include-extends"]).len == 0
    check said("deny", calls & @["--contract", "@iface.cddl"]).len == 0
    check said("deny", calls & @["--contract", w.root("acme_mod.lcnbd")]).len == 0
    # An allow that leaves the earlier contract out gives less, not more.
    check open notin said("allow", calls & own & balance)
    # Taking the rule away needs no advice about it.
    let p = w.newPolicy()
    check notes("add-rule", p, @["--kind", "deny"] & calls & own & balance) == @[open]
    check notes("remove-rule", p, @["--kind", "deny"] & calls & own & balance).len == 0

  test "[IMPL-DECISION G1425] a name of an interface is refused in a scope on the contract that implements it":
    let iface = inspectSchemaRoots(w / "iface.cddl").expect("roots").primary.get
    let root = toHex(iface.root).toLowerAscii
    let ping = toHex(iface.methods[0].subtree).toLowerAscii
    let pinged = toHex(iface.events[0].subtree).toLowerAscii
    let p = w.newPolicy()
    let what = @["--contract", "@acme_mod.lcnbd", "--action"]
    let advice = "--contract " & root & ", and "
    for kind in ["allow", "deny"]:
      let add =
        @["policy", "add-rule", "--file", p, "--kind", kind] &
        @["--subject-instance", "ui"] & what
      for name in ["ping", "acme.iface.ping", ping]:
        check w.refuses(advice & ping, add & @["call", "--method", name])
      check w.refuses(
        advice & pinged, add & @["subscribe-event", "--subscribe-event", "pinged"]
      )
      # One of its own beside it does not help.
      check w.refuses(
        advice & ping, add & @["call", "--method", "balance", "--method", "ping"]
      )
    check w.refuses(
      advice & ping,
      @["grant", "issue", "--target", "b", "--provider", "acme"] & what &
        @["call", "--method", "ping"],
    )
    # What the refusal says to write.
    check w.ruleOf(
      "--subject-instance", "ui", "--contract", root, "--action", "call", "--method",
      ping,
    ) ==
      diag(
        """{"kind": "allow", "subject": {"instances": ["ui"]}, "scopes": [
            {"kind": "provider-access", "contract": """ &
          commitment(root) & """, "actions": ["call"], "access": {"methods": [h'""" &
          ping & """']}}]}"""
      )
    # A rule from before is found by the same options, to take it away.
    let old = w.newPolicy("old.cbor")
    writeFile(
      w / "old.diag",
      """{"kind": "allow", "subject": {"instances": ["ui"]}, "scopes": [
          {"kind": "provider-access", "contract": """ &
        commitment(w.root("acme_mod.lcnbd")) &
        """, "actions": ["call"], "access": {"methods": [h'""" & ping & """']}}]}""",
    )
    discard w.ok("policy", "add-rule", "--file", old, "@old.diag")
    discard w.ok(
      @["policy", "remove-rule", "--file", old, "--subject-instance", "ui"] & what &
        @["call", "--method", "ping"]
    )
    check rules(old).len == 0

  test "[IMPL-DECISION G1425] a module with one interface and no contract of its own: the names are the interface's":
    let b = acceptBinding(
        "iface_mod",
        Opt.none(string),
        @[readFile(w / "iface.cddl")],
        @[],
        AcceptOptions(byOwnName: true),
        @[],
      )
      .expect("acceptBinding")
    writeRawFile(
      w / "iface_mod.lcnbd",
      describe(Described(interfaces: b.interfaces, module: Opt.some("iface_mod")))
        .expect("describe"),
    )
    let by = @["--subject-instance", "ui", "--action", "call", "--method", "ping"]
    check w.ruleOf(@["--contract", "@iface_mod.lcnbd"] & by) ==
      w.ruleOf(@["--contract", "@iface.cddl"] & by)

  test "[IMPL-DECISION G1425] what a contract declares itself is not refused, beside an interface with the same name":
    let head =
      """
_module = "acme_mod"
_implements = [h'""" & w.root("iface.cddl") & """']

acme_mod.info_request = {}
acme_mod.info_response = { height: uint64 }
"""
    let given = @["--contract", "@own.cddl", "--interface", "iface.cddl"]
    # Two events may have one short name, which means the contract's own then.
    writeFile(w / "own.cddl", head & "acme_mod.pinged_event = { seq: uint64 }\n")
    let who = @["--subject-instance", "ui", "--action", "subscribe-event"] & given
    check w.ruleOf(who & @["--subscribe-event", "pinged"]) ==
      w.ruleOf(who & @["--subscribe-event", "acme_mod.pinged_event"])
    let p = w.newPolicy()
    let add = @["policy", "add-rule", "--file", p]
    check w.refuses(
      "belongs to an interface",
      add & who & @["--subscribe-event", "acme.iface.pinged_event"],
    )
    # A method of the interface is never the contract's own too: no such contract
    # is accepted, under either name [SPEC INTERFACE §1.4].
    for (name, why) in [
      ("acme_mod", "two exposed methods have the bare name ping"),
      ("acme.iface", "declarations share no namespace"),
    ]:
      writeFile(
        w / "own.cddl",
        head & name & ".ping_request = {}\n" & name & ".ping_response = { ok: bool }\n",
      )
      check w.refuses(
        why,
        add & @["--subject-instance", "ui", "--action", "call", "--method", "ping"] &
          given,
      )

  test "[IMPL-DECISION G1425] --include-extends: an earlier version of an interface does not make its name one of the contract's":
    # The rule would hold for that version alone, and not for the interface.
    writeFile(
      w / "own.cddl",
      """
_module = "acme_mod"
_implements = [h'""" & w.root("iface.cddl") & """']

acme_mod.info_request = {}
acme_mod.info_response = { height: uint64 }
""",
    )
    writeFile(
      w / "iface_v1.cddl",
      """
_interface = "acme.iface"

acme.iface.ping_request = {}
acme.iface.ping_response = { ok: bool }
""",
    )
    let p = w.newPolicy()
    for kind in ["allow", "deny"]:
      check w.refuses(
        "--contract " & w.root("iface.cddl") & ", and ",
        @["policy", "add-rule", "--file", p, "--kind", kind, "--subject-instance", "ui"] &
          @["--contract", "@own.cddl", "--interface", "iface.cddl"] &
          @["--extends", "iface_v1.cddl", "--include-extends"] &
          @["--action", "call", "--method", "ping"],
      )

  test "[G1386] a Runtime Control pattern refuses or allows what its words say":
    let p = w.newPolicy()
    let add =
      @["policy", "add-rule", "--file", p, "--subject-instance", "a", "--scope"] &
      @["runtime-control"]
    check w.refuses("--method", add)
    check w.refuses(
      "--event", add & @["--method", "list_modules", "--event", "module_state_changed"]
    )
    # A deny with both would refuse the event alone.
    check w.ruleOf(
      "--kind", "deny", "--subject-instance", "a", "--scope", "runtime-control",
      "--method", "stop_module", "--event", "module_state_changed",
    ) ==
      diag(
        """{"kind": "deny", "subject": {"instances": ["a"]}, "scopes": [
            {"kind": "runtime-control", "methods": ["stop_module"]},
            {"kind": "runtime-control", "methods": [], "events": ["module_state_changed"]}]}"""
      )
    check w.ruleOf(
      "--subject-instance", "a", "--scope", "runtime-control", "--method",
      "stop_module", "--target-instance", "b",
    ) ==
      diag(
        """{"kind": "allow", "subject": {"instances": ["a"]}, "scopes": [
            {"kind": "runtime-control", "methods": ["stop_module"], "targets": {"instances": ["b"]}}]}"""
      )

  test "[G1384] control of another Runtime is refused by a rule, never given":
    const Far = "11111111-1111-4111-8111-111111111111"
    let p = w.newPolicy()
    let scope = @["--scope", "runtime-control", "--remote-runtime", Far]
    let add = @["policy", "add-rule", "--file", p, "--subject-instance", "a"]
    const Instead = "--scope remote-use --remote-runtime"
    check w.refuses(Instead, add & scope)
    check w.refuses(Instead, add & scope & @["--method", "list_modules"])
    check w.refuses(
      Instead, add & scope & @["--kind", "issue", "--recipient-any", "--ttl", "any"]
    )
    check w.refuses(
      "at every address", add & scope & @["--kind", "deny", "--method", "list_modules"]
    )
    const Old = """{"kind": "allow", "subject": {"instances": ["a"]}, "scopes": [
            {"kind": "runtime-control", "runtimes": ["11111111-1111-4111-8111-111111111111"]}]}"""
    check w.ruleOf(@["--subject-instance", "a", "--kind", "deny"] & scope) ==
      diag(Old.replace("allow", "deny"))
    # The way out that the message names is there.
    discard w.ok(
      add &
        @[
          "--scope", "remote-use", "--remote-runtime", Far, "--address", "10.0.0.2:4000"
        ]
    )
    # A rule from before goes as it came: nothing is written then.
    let old = w.newPolicy("old.cbor")
    writeAtomicFile(w / "rule.cbor", encodeCbor(parseDiag(Old).get)).expect("the rule")
    discard w.ok("policy", "add-rule", "--file", old, "@rule.cbor")
    check rules(old).len == 1
    let gone =
      w.ok(@["policy", "remove-rule", "--file", old, "--subject-instance", "a"] & scope)
    check gone["rules"].getInt == 0

  test "[G1386] a start and its permissions are one rule, and no rule is merged with one":
    let start = @[
      "--subject-instance", "orch", "--scope", "module-execution", "--action", "start"
    ]
    let expected = """{"kind": "allow", "subject": {"instances": ["orch"]}, "scopes": [
          {"kind": "module-execution", "actions": ["start"], "targets": {"instances": ["appA"]}},
          {"kind": "permission", "permission": "logos-core-nim.host-ambient", "constraints": h'a0'}]}"""
    check w.ruleOf(
      start & @["--target-instance", "appA", "--permission", "host-ambient"]
    ) == diag(expected)

    for kind in ["allow", "issue"]:
      let more =
        if kind == "issue":
          @["--kind", "issue", "--recipient-any", "--ttl", "any"]
        else:
          @["--kind", "allow"]
      let p = w.newPolicy()
      let add = @["policy", "add-rule", "--file", p, "--merge-into-existing"] & more
      check w.refuses(
        "a permission alone",
        add &
          @[
            "--subject-instance", "orch", "--scope", "permission", "--permission",
            "host-ambient",
          ],
      )
      let one = w.ok(add & start & @["--target-instance", "appA"])
      check not one["merged"].getBool
      let two = w.ok(
        add & start & @["--target-instance", "appB", "--permission", "host-ambient"]
      )
      check not two["merged"].getBool
      check rules(p).len == 2
      # Nor does an access scope join them; access scopes join each other.
      let access =
        @["--subject-instance", "orch", "--contract", "@iface.cddl", "--action"]
      check not w.ok(add & access & @["call"])["merged"].getBool
      check rules(p).len == 3
      let last = w.ok(add & access & @["establish-route"])
      check last["merged"].getBool
      check last["merged_rule"]["scopes"].len == 2
      check rules(p).len == 3

  test "[G1387] the command shows the rule it wrote, in text and in JSON":
    let p = w.newPolicy()
    let args = @[
      "policy", "add-rule", "--file", p, "--subject-instance", "ui", "--contract",
      "@acme_mod.lcnbd", "--provider", "acme", "--action", "call", "--action",
      "discover",
    ]
    let shown = w.run(@["--text"] & args)
    check shown.code == 0
    check toDiag(rules(p)[0]) in shown.stdout
    check "at every provider" in shown.stdout # [I148] discovery names none
    let p2 = w.newPolicy("p2.cbor")
    var again = args
    again[3] = p2
    let j = w.ok(again)
    check j["rule"]["kind"].getStr == "allow"
    check j["rule"]["scopes"].len == 2
    check j["notes"].len == 2
    # Denied so, every provider's discovery would go.
    check w.refuses("discover", again & @["--kind", "deny"])

  test "[G1384] the answer names what an option left out leaves open":
    let p = w.newPolicy()
    let add = @["policy", "add-rule", "--file", p, "--subject-instance", "ui"]
    proc notesOf(args: seq[string]): seq[string] =
      for x in w.ok(add & args){"notes"}.getElems:
        result.add(x.getStr)

    let start = @["--scope", "module-execution", "--target-instance", "a", "--action"]
    check notesOf(start & @["start"]) ==
      @[
        "not limited (module-execution: start): every mode and placement, direct and " &
          "process included"
      ]
    check notesOf(start & @["start", "--mode", "local-transport"]) ==
      @["not limited (module-execution: start): every placement, process included"]
    check notesOf(
      start & @["start", "--mode", "local-transport", "--placement", "sandbox"]
    ).len == 0
    check notesOf(start & @["start", "--mode", "direct"]).len == 0
    check notesOf(start & @["stop"]).len == 0

    let access = @["--contract", "@acme_mod.lcnbd", "--action"]
    check notesOf(access & @["call,subscribe-event"]) ==
      @[
        "not limited (provider-access: call, subscribe-event): every provider, every " &
          "method, every event"
      ]
    check notesOf(
      access & @["call,subscribe-event", "--provider", "acme", "--method", "balance"]
    ) == @["not limited (provider-access: call, subscribe-event): every event"]
    # A provider publishes as itself.
    check notesOf(access & @["publish-event"]) ==
      @["not limited (provider-access: publish-event): every event"]
    check notesOf(access & @["call", "--provider", "acme", "--method", "balance"]).len ==
      0

    let control = @["--scope", "runtime-control", "--method", "stop_module"]
    check notesOf(control) ==
      @["not limited (runtime-control): every module, every Runtime Control event"]
    check notesOf(control & @["--target-instance", "a"]) ==
      @["not limited (runtime-control): every Runtime Control event"]
    let watch = @["--scope", "runtime-control", "--event", "module_state_changed"]
    check notesOf(watch & @["--target-instance", "a"]).len == 0
    # A deny rule that names less refuses more.
    check notesOf(@["--kind", "deny"] & start & @["start"]).len == 0

  test "[G1384] so does a grant's, and it says that a grant never ends":
    let scopes = cborArray(
      @[
        cborMap(
          (cbor("kind"), cbor("module-execution")),
          (cbor("runtime"), cbor("local")),
          (cbor("module"), cbor("acme_mod")),
          (cbor("actions"), cborArray(@[cbor("start")])),
        )
      ]
    )
    check leftOpen(scopes, "the grant") ==
      @[
        "not limited (module-execution: start): every instance of acme_mod, every " &
          "mode and placement, direct and process included"
      ]
    # A grant holds what its command left out, so its methods hold every event.
    proc control(entries: varargs[CborEntry]): CborValue =
      cborArray(
        @[
          cborMap(
            @[
              (cbor("kind"), cbor("runtime-control")),
              (cbor("runtime"), cbor("local")),
              (cbor("modules"), cborArray(@[cbor("acme_mod")])),
            ] & @entries
          )
        ]
      )

    let one = cborArray(@[cbor(newSeq[byte](32))])
    check leftOpen(control((cbor("methods"), one)), "the grant") ==
      @["not limited (runtime-control): every Runtime Control event"]
    check leftOpen(
      control((cbor("methods"), cborArray(@[])), (cbor("events"), one)), "the grant"
    ).len == 0

  test "[G1388] a contract's roots are computed from the file, never read from it":
    # A `.lcnbd` whose stored root is another's.
    let raw = readFile(w / "acme_mod.lcnbd")
    let own = hex.fromHex(w.root("acme_mod.lcnbd")).expect("hex")
    var text = newString(own.len)
    for i, b in own:
      text[i] = char(b)
    check text in raw
    var other = text
    other[0] = char(ord(other[0]) xor 1)
    writeFile(w / "other.lcnbd", raw.replace(text, other))
    let p = w.newPolicy()
    check w.refuses(
      "other.lcnbd", "policy", "add-rule", "--file", p, "--subject-instance", "ui",
      "--contract", "@other.lcnbd", "--action", "call",
    )
    check w.refuses("other.lcnbd", "schema", "roots", "other.lcnbd")

  test "[G1382] grant issue holds its options to the scope's kind before it asks logosd":
    let issue = @["grant", "issue", "--target", "b"]
    let access = @["--contract", "@acme_mod.lcnbd", "--provider", "acme", "--action"]
    check w.refuses(
      "unknown option --methods", issue & access & @["call", "--methods", "balance"]
    )
    check w.refuses(
      "does not read --target-module",
      issue & access & @["call", "--target-module", "acme_mod"],
    )
    check w.refuses(
      "a grant of a permission alone",
      issue & @["--scope", "permission", "--permission", "host-ambient"],
    )
    # A grant is for one Runtime: of two, the first alone was written.
    let far = "11111111-1111-4111-8111-111111111111"
    let two = far & ",22222222-2222-4222-8222-222222222222"
    check w.refuses(
      "names one --remote-runtime",
      issue & @["--scope", "module-execution", "--action", "stop"] &
        @["--target-module", "acme_mod", "--remote-runtime", two],
    )
    # [G1384] Control of another Runtime is asked for as remote use.
    for remote in [far, two]:
      check w.refuses(
        "--scope remote-use --remote-runtime",
        issue & @["--scope", "runtime-control", "--method", "stop_module"] &
          @["--remote-runtime", remote],
      )

# 3. Permissions --------------------------------------------------------------------

suite "ctl_options.permissions: no limit is the word any (G1383)":
  setup:
    let w = open()
  teardown:
    w.close()

  test "[G1383] permissions encode refuses what it does not understand":
    for (part, args) in [
      ("any", @["net-outbound"]),
      ("unknown option --ports", @["net-outbound", "--ports", "443"]),
      ("protocol", @["net-outbound", "--spec", "protocol=tcp;port=443"]),
      ("any", @["net-outbound", "--spec", ";"]),
      ("max_procs", @["process-spawn", "--spec", "max_procs=2"]),
      ("has no limit --paths", @["net-listen", "--paths", "/x", "--max-processes", "3"]),
      ("any", @["resources"]),
      ("any", @["resources", "--spec", "{}"]),
      ("has no limit --paths", @["host-ambient", "--paths", "/only/this"]),
      ("excludes", @["net-outbound", "--spec", "any", "--tcp-ports", "443"]),
    ]:
      check w.refuses(part, @["permissions", "encode"] & args)
    for name in ["net-listen", "net-outbound", "process-spawn", "resources"]:
      check w.ok("permissions", "encode", name, "--spec", "any")["diag"].getStr == "{}"
    for name in ["display", "host-ambient"]:
      check w.ok("permissions", "encode", name)["diag"].getStr == "{}"
    check w.ok("permissions", "encode", "net-outbound", "--tcp-ports", "443")["diag"].getStr ==
      """{"tcp_ports": [443]}"""

  test "[G1383] so do the inline form, the bare name and the policy pattern":
    discard w.ok(
      "daemon",
      "config",
      "init",
      "--out",
      w / "dc.cbor",
      "--module-host",
      getAppFilename(),
      "--permissions-profile",
      "v3",
    )
    let add = @[
      "daemon",
      "config",
      "add-module",
      "--file",
      w / "dc.cbor",
      "--instance",
      "acme",
      "--module",
      "acme_mod",
      "--lib",
      w / "libacme_mod.so",
      "--contract",
      "@acme_mod.lcnbd",
    ]
    check w.refuses("any", add & @["--permission", "net-outbound"])
    check w.refuses("any", add & @["--permission", "process-spawn"])
    check w.refuses("protocol", add & @["--net-outbound", "protocol=tcp;port=443"])
    check w.refuses("/only", add & @["--permission", "host-ambient=/only"])
    # Understood now, and refused for what it is: this profile enforces none.
    check w.refuses("is not enforced", add & @["--permission", "net-outbound=any"])
    # [G1392] What else the description names, and the entry does not.
    let notes = w.ok(add & @["--permission", "host-ambient"])["notes"]
    check notes.len == 2
    for (note, option, file) in [
      (notes[0].getStr, "--implements", "iface.cddl"),
      (notes[1].getStr, "--extends", ""),
    ]:
      check option in note
      check file.len == 0 or w.root(file) in note.toLowerAscii
    let dc = decodeDaemonConfig(readBytesFile(w / "dc.cbor").expect("dc")).expect("dc")
    let given = dc.permissions.get.initial.get[0].permissions
    check given.len == 1
    check given[0].permission == "logos-core-nim.host-ambient"
    check given[0].constraints == @[0xA0'u8]

    let p = w.newPolicy()
    let start = @[
      "--subject-instance", "o", "--scope", "module-execution", "--action", "start",
      "--target-instance", "a",
    ]
    check w.refuses(
      "any",
      @["policy", "add-rule", "--file", p] & start & @["--permission", "net-outbound"],
    )
    check w.ruleOf(start & @["--permission", "net-outbound=any"]) ==
      diag(
        """{"kind": "allow", "subject": {"instances": ["o"]}, "scopes": [
            {"kind": "module-execution", "actions": ["start"], "targets": {"instances": ["a"]}},
            {"kind": "permission", "permission": "logos-core-nim.net-outbound"}]}"""
      )

  test "[G1383] the answer says what empty constraints allow, or that it cannot know":
    writeFile(w / "empty.cbor", "\xA0")
    writeFile(w / "limits.cbor", "\xA1\x65scope\x68loopback")
    let rule =
      @["policy", "add-rule", "--file", w.newPolicy(), "--subject-instance", "o"] &
      @["--scope", "module-execution", "--action", "start", "--target-instance", "a"] &
      @["--mode", "local-transport", "--placement", "sandbox", "--permission"]
    proc notesOf(spec: string): seq[string] =
      for x in w.ok(rule & @[spec]){"notes"}.getElems:
        result.add(x.getStr)

    for name in ["net-listen", "net-outbound", "process-spawn", "resources"]:
      # Written on purpose, so it goes on; the word `any` says it already.
      check notesOf(name & "=@" & w / "empty.cbor") ==
        @["logos-core-nim." & name & " without a limit allows everything"]
      check notesOf(name & "=any").len == 0
    check notesOf("net-outbound=@" & w / "limits.cbor").len == 0
    check notesOf("host-ambient").len == 0
    check notesOf("display").len == 0
    # A deny rule refuses, and a rule that goes allows nothing.
    check "notes" notin
      w.ok(rule & @["net-outbound=@" & w / "empty.cbor", "--kind", "deny"])
    check "notes" notin
      w.ok(@["policy", "remove-rule"] & rule[2 ..^ 1] & @["resources=any"])

    # logosd refuses each name that this one lacks, so a rule and a grant that
    # hold one are read here as they are.
    proc permission(name: string, constraints: CborValue): CborValue =
      cborArray(
        @[
          cborMap(
            (cbor("kind"), cbor("permission")),
            (cbor("permission"), cbor(name)),
            (cbor("constraints"), cbor(encodeCbor(constraints))),
          )
        ]
      )

    check leftOpen(permission("logos.example.thing", cborMap()), "the grant") ==
      @[
        "logos.example.thing was given empty constraints: whoever defines this " &
          "permission says what they allow"
      ]
    check leftOpen(
      permission("logos.example.thing", cborMap((cbor("x"), cbor(1'u64)))), "the grant"
    ).len == 0
    check leftOpen(permission("logos-core-nim.resources", cborMap()), "the grant") ==
      @["logos-core-nim.resources without a limit allows everything"]

  test "[G1383] another's permission is passed on by its full name, a mistyped short name is not":
    const foreign = "logos.example.thing"
    let config = w / "dc.cbor"
    discard w.ok(
      "daemon", "config", "init", "--out", config, "--module-host", getAppFilename()
    )
    let start = @[
      "--subject-instance", "o", "--scope", "module-execution", "--action", "start",
      "--target-instance", "a",
    ]
    writeFile(w / "limits.cbor", "\xA1\x61x\x01")
    # Those that check a whole file: the loader answers for a name it lacks.
    for (answer, args) in [
      (
        "the permission NAME is not defined",
        @["policy", "add-rule", "--file", w.newPolicy()] & start,
      ),
      (
        "a permission the profile does not define",
        @["daemon", "config", "add-module", "--file", config, "--instance", "acme"] &
          @["--module", "acme_mod", "--lib", w / "libacme_mod.so"] &
          @["--contract", "@acme_mod.lcnbd"],
      ),
      (
        "controls may only specify",
        @["daemon", "config", "add-group", "--file", config, "g", "--member"] &
          @["acme_mod:" & repeat("ab", 48)],
      ),
    ]:
      # One of ours that is mistyped in full has a full name as well.
      for name in [foreign, "logos-core-nim.fs-raed"]:
        for spec in [name, name & "=@" & w / "limits.cbor"]:
          check w.refuses(answer.replace("NAME", name), args & @["--permission", spec])
      check w.refuses(
        "give them as " & foreign & "=@FILE",
        args & @["--permission", foreign & "=max=3"],
      )
      check w.refuses(
        "the short names are host-ambient, fs-read, fs-write, net-listen, " &
          "net-outbound, process-spawn, resources, display",
        args & @["--permission", "fs-raed=/x"],
      )
      check w.refuses("unknown permission fs-raed", args & @["--permission", "fs-raed"])
    # `permissions encode` writes limits, so it needs a name whose limits it knows.
    for spec in [@["--spec", "any"], @["--paths", "/x"], @[]]:
      check w.refuses(
        "unknown permission " & foreign, @["permissions", "encode", foreign] & spec
      )

# 4. Files --------------------------------------------------------------------------

proc bytesOf(path: string): seq[byte] =
  readBytesFile(path).expect(path)

suite "ctl_options.files: a session's file is under its lock, and no file is lost":
  setup:
    let w = open()
  teardown:
    w.close()

  test "[G1389] a target in a session's directory needs that session's lock":
    let dir = w / "held"
    let r = runOnce(logosctlAlone(), ["--session-dir", dir, "init"], w.dir)
    check r.code == 0
    let config = dir / "daemon-config.cbor"
    let before = bytesOf(config)
    discard w.newPolicy()
    let rule =
      @["policy", "add-rule", "--subject-any", "--contract", "@iface.cddl", "--action"] &
      @["call"]
    let commands = @[
      rule & @["--file", config],
      @["policy", "remove-rule", "--index", "0", "--file", config],
      @["daemon", "config", "set-runtime", "--stop-deadline-ms", "5000", "--file"] &
        @[config],
      @["daemon", "config", "remove-module", "a", "--file", config],
      @["policy", "init", "--out", dir / "new.cbor"],
      @["daemon", "config", "init", "--out", dir / "new.cbor"],
      @["permissions", "encode", "display", "--out", dir / "run" / "new.cbor"],
    ]
    block held:
      # As logosd holds it, for as long as it runs.
      var lock = lockSession(Session(dir: dir)).expect("the lock")
      defer:
        lock.release()
      for c in commands:
        check w.refuses("holds this session", c)
        # [IMPL-DECISION G560] The `code` of `daemon start`, for a program.
        check w.refuses("\"code\":\"session-locked\"", @["--json"] & c)
      when defined(posix):
        # The same directory by another name.
        createSymlink(dir, w / "alias")
        check w.refuses(
          "holds this session", rule & @["--file", w / "alias" / "daemon-config.cbor"]
        )
    check bytesOf(config) == before
    discard w.ok(commands[0])
    check bytesOf(config) != before

  test "[G1390] init makes a new file and keeps an old one":
    let p = w.newPolicy()
    discard w.ok(
      "policy", "add-rule", "--file", p, "--subject-any", "--contract", "@iface.cddl",
      "--action", "call",
    )
    check w.refuses("exists", "policy", "init", "--file", p)
    check w.refuses("exists", "policy", "init", "--out", p)
    check w.refuses("exists", "daemon", "config", "init", "--out", p)
    check rules(p).len == 1

  test "[G1390] a .diag file is not overwritten with CBOR":
    writeFile(w / "p.diag", toDiag(decodeCbor(bytesOf(w.newPolicy())).expect("cbor")))
    check w.refuses(
      ".diag",
      "policy",
      "add-rule",
      "--file",
      w / "p.diag",
      "--subject-any",
      "--contract",
      "@iface.cddl",
      "--action",
      "call",
    )
    check w.refuses(
      ".diag",
      "daemon",
      "config",
      "set-runtime",
      "--file",
      w / "p.diag",
      "--stop-deadline-ms",
      "5000",
    )

  when defined(posix):
    test "[G1390] neither a link nor a file prepared beside the target is written to":
      proc mode(path: string): int =
        var st: Stat
        doAssert lstat(cstring(path), st) == 0
        int(st.st_mode) and 0o7777

      let encode = @["permissions", "encode", "host-ambient", "--out"]
      writeFile(w / "victim", "kept")
      createSymlink(w / "victim", w / "u.cbor.tmp")
      discard w.ok(encode & @[w / "u.cbor"])
      check readFile(w / "victim") == "kept"
      check not symlinkExists(w / "u.cbor")
      writeFile(w / "t.cbor.tmp", "")
      check chmod(cstring(w / "t.cbor.tmp"), 0o666) == 0
      discard w.ok(encode & @[w / "t.cbor"])
      check mode(w / "t.cbor") == 0o600
      createSymlink(w / "victim", w / "l.cbor")
      check w.refuses("is a link", encode & @[w / "l.cbor"])
      check w.refuses("exists", "policy", "init", "--out", w / "l.cbor")
      # What was there with more rights does not pass them on.
      writeFile(w / "o.cbor", "old")
      check chmod(cstring(w / "o.cbor"), 0o644) == 0
      discard w.ok(encode & @[w / "o.cbor"])
      check mode(w / "o.cbor") == 0o600
      for x in walkDir(w.dir):
        check not (
          x.path.endsWith(".tmp") and
          x.path.extractFilename notin ["u.cbor.tmp", "t.cbor.tmp"]
        )

  test "[G1382] --build-only belongs to the commands that have it":
    for args in [
      @["trust", "evidence-keys", "rotate"],
      @["remote", "trust", "init"],
      @["remote", "credential", "new"],
    ]:
      check w.refuses("--build-only", args & @["--build-only"])
      check w.refuses("does not read", args & @["--out", w / "c.cbor"])
    # And what makes a file only there needs the word.
    check w.refuses(
      "has no effect without --build-only",
      "trust",
      "development",
      "on",
      "--out",
      w / "c.cbor",
    )

# 5. daemon config ------------------------------------------------------------------

proc moduleSpec(w: World, instance: string): ModuleAddSpec =
  ModuleAddSpec(
    instance: instance,
    module: "acme_mod",
    libPath: w / "libacme_mod.so",
    contractSpec: "@" & w / "acme_mod.lcnbd",
    placement: "process",
  )

proc config(w: World, name: string, instances: varargs[string]): string =
  ## A daemon-config with these modules, no rules.
  var dc = initDaemonConfig(moduleHost = Opt.some(getAppFilename())).expect("init")[0]
  for x in instances:
    dc = addModuleToConfig(dc, w.moduleSpec(x)).expect(x)[0]
  result = w / name
  writeAtomicFile(result, dc.encode.expect("encode")).expect(name)

proc edit(path: string, change: proc(dc: var LcnDaemonConfig)) =
  var dc = decodeDaemonConfig(bytesOf(path)).expect("decode")
  change(dc)
  writeAtomicFile(path, dc.encode.expect("encode")).expect(path)

proc addRule(path, text: string) =
  let v = parseDiag(text).expect("diag")
  discard policyFileAddRule(path, encodeCbor(v)).expect(text)

suite "ctl_options.daemon_config: a merge says what it leaves out, a check what it did not do":
  setup:
    let w = open()
    let scope =
      """[{"kind": "provider-access", "contract": """ & commitment(w.root("iface.cddl")) &
      """, "actions": ["call"], "providers": {"instances": ["extra"]}}]"""
  teardown:
    w.close()

  proc merge(w: World, base, overlay: string, args: varargs[string]): seq[string] =
    @[
      "daemon",
      "config",
      "merge",
      "--base",
      "@" & base,
      "--overlay",
      "@" & overlay,
      "--out",
      w / "out.cbor",
    ] & @args

  proc notes(j: JsonNode): string =
    for x in j["notes"]:
      result.add(x.getStr & "\n")

  test "[G1382] a number too large is refused, never cut":
    let dc = w.config("dc.cbor")
    for (name, value) in [
      ("startup-deadline-ms", "4295087296"),
      ("stop-deadline-ms", "4294977296"),
      ("shutdown-grace-ms", "4294977296"),
      ("apply-deadline-ms", "4294977296"),
      ("max-payload-depth", "65736"),
    ]:
      check w.refuses(
        "is at most",
        "daemon",
        "config",
        "set-runtime",
        "--file",
        dc,
        "--" & name,
        value,
      )
    check w.refuses(
      "is at most",
      "daemon",
      "config",
      "init",
      "--out",
      w / "n.cbor",
      "--startup-deadline-ms",
      "4295087296",
    )
    let group =
      @["daemon", "config", "add-group", "--file", dc, "ui", "--member", "acme_mod"]
    check w.refuses(
      "is at most",
      group & @["--recovery-mode", "disabled", "--settle-ms", "4294977296"],
    )
    check w.refuses("without --recovery-mode", group & @["--settle-ms", "5"])

  test "[G1382] a merge puts its modules into one host program, never into the first of two":
    let (base, overlay) = (w.config("base.cbor"), w.config("more.cbor", "extra"))
    let two = @["--module-host", getAppFilename(), "--host-program", "plain"]
    check w.refuses(
      "names one host program", w.merge(base, overlay) & two & @["--host-program", "qt"]
    )
    check w.refuses(
      "names one host program",
      w.merge(base, overlay) & @["--module-host", getAppFilename()] &
        @["--host-program", "plain,qt"],
    )
    discard w.ok(w.merge(base, overlay) & two)

  test "[G1382] a number of a JSON value stays a number, or is refused":
    writeFile(w / "wide.cddl", "acme_mod.wide = { name: uint64 / tstr }\n")
    proc encoded(value: string): string =
      discard w.ok(
        "schema",
        "encode-config",
        "--cddl",
        w / "wide.cddl",
        "--root",
        "acme_mod.wide",
        "--out",
        w / "wide.cbor",
        "--json",
        """{"name": """ & value & "}",
      )
      toDiag(decodeCbor(readBytesFile(w / "wide.cbor").expect("file")).expect("cbor"))

    check encoded("9223372036854775808") == """{"name": 9223372036854775808}"""
    check encoded("18446744073709551615") == """{"name": 18446744073709551615}"""
    check encoded("\"9223372036854775808\"") == """{"name": "9223372036854775808"}"""
    check w.refuses(
      "past 64 bits",
      "schema",
      "encode-config",
      "--cddl",
      w / "wide.cddl",
      "--root",
      "acme_mod.wide",
      "--out",
      w / "wide2.cbor",
      "--json",
      """{"name": 18446744073709551616}""",
    )

  test "[IMPL-DECISION G1428] a patch comes from a file or the standard input, and no message repeats a value":
    const Mark = "zq7secret"
    let dc = w.config("dc.cbor", "acme")
    let declared = buildConfigDecl(w / "config.cddl", "acme_mod.configuration")
      .expect("declaration").bytes
    dc.edit(
      proc(d: var LcnDaemonConfig) =
        d.modules.get[0].configuration = Opt.some(declared)
    )
    let set = @["daemon", "config", "module-config", "--file", dc, "acme"]
    let encode = @[
      "schema",
      "encode-config",
      "--cddl",
      w / "config.cddl",
      "--root",
      "acme_mod.configuration",
      "--out",
      w / "patched.cbor",
    ]
    proc value(): string =
      let its = decodeDaemonConfig(bytesOf(dc)).expect("decode").modules.get
      let bytes = its.filterIt(it.instance == "acme")[0].provisioned_configuration.get
      toDiag(decodeCbor(bytes).expect("cbor"))

    writeFile(w / "patch.json", """{"port": 7}""" & "\n")
    discard w.ok(set & @["--json", """{"log_level": "info", "port": 6}"""])
    discard w.ok(set & @["--patch-json", """{"port": 7}"""])
    let typed = value()
    check "7" in typed and "info" in typed
    discard w.ok(set & @["--set", "port=6"])
    discard w.ok(set & @["--patch-json", "@" & w / "patch.json"])
    check value() == typed
    discard w.ok(
      encode & @["--patch-json", "@" & w / "patch.json", "--set", "log_level=info"]
    )
    check "7" in
      toDiag(
        decodeCbor(readBytesFile(w / "patched.cbor").expect("file")).expect("cbor")
      )
    when defined(posix):
      discard w.ok(set & @["--set", "port=5"])
      let piped = runOnce(
        "/bin/sh",
        @[
          "-c",
          "exec \"$0\" \"$@\" < " & quoteShell(w / "patch.json"),
          logosctlAlone(),
          "--session-dir",
          w / "session",
        ] & set & @["--patch-json", "@-"],
        w.dir,
        timeoutMs = 120_000,
      )
      checkpoint(piped.said)
      check piped.code == 0
      check value() == typed

    check w.refuses("needs a FILE", set & @["--patch-json", "@"])
    # The answer is JSON, which doubles each `\` of a path.
    check w.refuses(
      "--patch-json: " & escapeJsonUnquoted(w / "none.json"),
      set & @["--patch-json", "@" & w / "none.json"],
    )
    writeFile(w / "large.json", '"' & 'x'.repeat(16 * 1024 * 1024) & '"')
    check w.refuses(
      "larger than 16 MiB", set & @["--patch-json", "@" & w / "large.json"]
    )
    removeFile(w / "large.json")

    # What a message names is the option, the place or the key.
    let big = "98765432109876543210"
    for (what, secret, args) in [
      ("number 2 has no key", Mark, @["--set", "port=1", "--set", Mark]),
      ("a word that begins with --", Mark, @["--set", "--" & Mark & "=1"]),
      (
        "takes a value, and --patch-json follows it",
        Mark,
        @["--set", "--patch-json=" & Mark],
      ),
      (
        "port: the number is past 64 bits",
        big,
        @["--patch-json", "{\"port\": " & big & "}"],
      ),
      (
        "a.b[1]: the number is",
        big,
        @["--patch-json", "{\"a\": {\"b\": [1, " & big & "]}}"],
      ),
      ("--patch-json: ", Mark, @["--patch-json", "{\"port\": " & Mark & "}"]),
      ("does not match schema", Mark, @["--patch-json", "{\"port\": \"" & Mark & "\"}"]),
      ("does not match schema", Mark, @["--set", "port=" & Mark]),
      ("does not match schema", Mark, @["--set", "log_level=" & Mark]),
      ("does not match schema", Mark, @["--set", "nokey=" & Mark]),
    ]:
      check w.refuses(what, set & args)
      let said = w.run(set & args).said
      checkpoint(said.substr(0, 300))
      check secret notin said

  test "[G1382] one source of a value, and a switch that is true or false":
    let dc = w.config("dc.cbor", "acme")
    check w.refuses(
      "exclude each other", "daemon", "config", "module-config", "--file", dc, "acme",
      "--json", """{"port": 1}""", "--set", "port=5",
    )
    for other in [@["--remove"], @["--json", """{"port": 1}"""]]:
      check w.refuses(
        "exclude each other",
        @["daemon", "config", "module-config", "--file", dc, "acme", "--unset", "port"] &
          other,
      )
    check w.refuses(
      "exclude each other",
      "schema",
      "encode-config",
      "--cddl",
      w / "config.cddl",
      "--root",
      "acme_mod.configuration",
      "--out",
      w / "c.cbor",
      "--json",
      """{"port": 1}""",
      "--set",
      "port=5",
    )
    check w.refuses(
      "takes no value",
      "daemon",
      "config",
      "init",
      "--out",
      w / "n.cbor",
      "--allow-all=false",
    )
    check w.refuses(
      "the same", "daemon", "config", "remove-module", "--file", dc, "acme",
      "--instance", "acme",
    )
    writeFile(
      w / "g.diag",
      """{"name": "ui", "placement": "process", "members": [{"module": "acme_mod", "signer": h'""" &
        "ab".repeat(48) & """'}]}""",
    )
    let group = @["daemon", "config", "add-group", "--file", dc]
    check w.refuses("the file's group", group & @["other", "@g.diag"])
    check w.refuses("takes @FILE", group & @["ui", "other"])
    check w.ok(group & @["ui", "@g.diag"])["group"].getStr == "ui"

  test "[G1391] a merge refuses one instance id in both files, and takes the modules named":
    let base = w.config("base.cbor", "storage")
    let overlay = w.config("overlay.cbor", "storage", "extra")
    check w.refuses("both files", w.merge(base, overlay))
    check w.refuses(
      "does not read --module", w.merge(base, overlay, "--module", "extra")
    )
    let j = w.ok(w.merge(base, overlay, "--modules", "extra"))
    check j["modules"].getInt == 2
    check "modules not taken: storage" in j.notes
    # Its rules would hold for the base's module of that name.
    overlay.addRule(
      """{"kind": "allow", "subject": {"instances": ["storage"]}, "scopes": """ & scope &
        "}"
    )
    check w.refuses(
      "would hold for the base's module", w.merge(base, overlay, "--modules", "extra")
    )
    discard w.ok(
      w.merge(
        base, overlay, "--modules", "extra", "--exclude-policy-subjects", "storage"
      )
    )

  test "[G1391] an excluded subject takes no rule from the others":
    let base = w.config("base.cbor", "storage")
    let overlay = w.config("overlay.cbor", "extra")
    overlay.addRule(
      """{"kind": "deny", "subject": {"instances": ["extra", "lcn_call"]}, "scopes": """ &
        scope & "}"
    )
    overlay.addRule(
      """{"kind": "allow", "subject": {"instances": ["lcn_call"]}, "scopes": """ & scope &
        "}"
    )
    let j = w.ok(w.merge(base, overlay, "--exclude-policy-subjects", "lcn_call"))
    let merged = rules(w / "out.cbor").mapIt(toDiag(it))
    check merged ==
      @[
        diag(
          """{"kind": "deny", "subject": {"instances": ["extra"]}, "scopes": """ & scope &
            "}"
        )
      ]
    check "without the excluded subjects" in j.notes
    check "its subject is excluded" in j.notes

  test "[G1391] a base that allows everything does not swallow a deny rule":
    let base = w.config("base.cbor", "storage")
    base.edit(
      proc(dc: var LcnDaemonConfig) =
        dc.policy = LcnDcPolicy(kind: LcnDcPolicyKind.Allow_all)
    )
    let overlay = w.config("overlay.cbor", "extra")
    overlay.addRule(
      """{"kind": "allow", "subject": {"instances": ["extra"]}, "scopes": """ & scope &
        "}"
    )
    check "1 policy rule(s) are not taken" in w.ok(w.merge(base, overlay)).notes
    overlay.addRule(
      """{"kind": "deny", "subject": {"instances": ["extra"]}, "scopes": """ & scope &
        "}"
    )
    check w.refuses("allow-all", w.merge(base, overlay))

  test "[G1391] --widen-issuer widens the operator's own rule, its limits kept":
    let base = w.config("base.cbor", "storage")
    let overlay = w.config("overlay.cbor", "extra")
    check w.refuses("there are 0", w.merge(base, overlay, "--widen-issuer", "lcn_call"))
    base.addRule(
      """{"kind": "issue", "subject": {"instances": ["lcn_call"]}, "targets": {"instances": ["ui"]},
          "max_validity_ms": 60000, "scopes": """ &
        scope & "}"
    )
    let j = w.ok(w.merge(base, overlay, "--widen-issuer", "lcn_call"))
    let merged = rules(w / "out.cbor")
    check merged.len == 1
    check toDiag(merged[0].lookup("targets").get) == """{"instances": ["ui"]}"""
    check merged[0].lookup("max_validity_ms").get.getUint64.get == 60_000
    check merged[0].lookup("scopes").get.items.len > 1
    check "issue rule widened" in j.notes

  test "[G1391] what a merge does not take, it names":
    let base = w.config("base.cbor", "storage")
    let overlay = w.config("overlay.cbor", "extra")
    overlay.edit(
      proc(dc: var LcnDaemonConfig) =
        dc.runtime.stop_deadline_ms = Opt.some(7000'u32)
        dc.runtime.shutdown_grace_ms = Opt.some(8000'u32)
        dc.remote = Opt.some(LcnDcRemote(enabled: false))
    )
    let j = w.ok(w.merge(base, overlay))
    check "not taken: runtime.stop_deadline_ms 7000" in j.notes
    check "not taken: runtime.shutdown_grace_ms 8000" in j.notes
    check "not taken: remote " in j.notes
    check "module_host" notin j.notes # the same in both

  test "[G1392] remove-module names what still names the instance":
    let dc = w.config("dc.cbor", "extra", "storage")
    dc.addRule(
      """{"kind": "allow", "subject": {"instances": ["ui"]}, "scopes": """ & scope & "}"
    )
    let j = w.ok("daemon", "config", "remove-module", "--file", dc, "extra")
    check "still names extra, policy rule 0" in j.notes
    check "notes" notin
      w.ok("daemon", "config", "remove-module", "--file", dc, "storage")

  test "[G1392] a check without a session says what a start may still refuse":
    let dc = w.config("dc.cbor", "extra")
    proc open(w: World, path: string): string =
      for x in w.ok("daemon", "config", "check", "@" & path)["not_checked"]:
        result.add(x.getStr & "\n")

    check "trust file" in w.open(dc)
    check "development switch" notin w.open(dc)
    check "module_host" notin w.open(dc)
    dc.edit(
      proc(dc: var LcnDaemonConfig) =
        dc.policy = LcnDcPolicy(kind: LcnDcPolicyKind.Allow_all)
        dc.runtime.module_host = Opt.none(string)
    )
    check "development switch" in w.open(dc)
    check "module_host" in w.open(dc)

  test "[IMPL-DECISION G1425] a check and a set name the rules that do not cover a module's interfaces":
    let dc = w.config("dc.cbor", "extra")
    let iface = w.root("iface.cddl")
    let check0 = @["daemon", "config", "check", "@" & dc]
    check "notes" notin w.ok(check0)
    dc.edit(
      proc(dc: var LcnDaemonConfig) =
        dc.modules.get[0].implements =
          Opt.some(@[SchemaCommitment(schema_root: hex.fromHex(iface).expect("hex"))])
    )
    dc.addRule(
      """{"kind": "allow", "subject": {"instances": ["ui"]}, "scopes": [
          {"kind": "provider-access", "contract": """ &
        commitment(w.root("acme_mod.lcnbd")) & """, "actions": ["call"]}]}"""
    )
    let want =
      "policy.rules[0] allows call on a contract of acme_mod, which does not cover " &
      "the interface " & iface & ": an interface needs a scope of its own"
    check w.ok(check0)["notes"] == %*[want]
    let text = w.run(@["--text"] & check0)
    checkpoint text.said
    check ("\nnote: " & want) in text.stdout
    # In a session, the check, and the set that writes it.
    proc inSession(args: varargs[string]): Ran =
      runOnce(logosctlAlone(), @["--session-dir", w / "s1"] & @args, w.dir)

    check inSession("init").code == 0
    dc.edit(
      proc(dc: var LcnDaemonConfig) =
        dc.runtime.runtime_instance_id = decodeDaemonConfig(
            bytesOf(w / "s1" / "daemon-config.cbor")
          )
          .expect("the session's").runtime.runtime_instance_id
    )
    for sub in ["check", "set"]:
      let r = inSession("--json", "daemon", "config", sub, "@" & dc)
      checkpoint r.said
      check r.code == 0
      check parseJson(r.stdout)["result"]["notes"] == %*[want]

  test "[IMPL-DECISION G1425] a command that changes a rule names what the change leaves uncovered, and no more":
    let dc = w.config("dc.cbor", "extra")
    let iface = w.root("iface.cddl")
    dc.edit(
      proc(dc: var LcnDaemonConfig) =
        dc.modules.get[0].implements =
          Opt.some(@[SchemaCommitment(schema_root: hex.fromHex(iface).expect("hex"))])
    )
    proc rule(who, root: string): string =
      """{"kind": "allow", "subject": {"instances": [""" & "\"" & who & "\"" &
        """]}, "scopes": [{"kind": "provider-access", "contract": """ & commitment(root) &
        """, "actions": ["call"]}]}"""

    proc change(command, text: string): (JsonNode, seq[string]) =
      writeFile(w / "rule.diag", text)
      let r = w.ok("policy", command, "--file", dc, "@rule.diag")
      (r, r{"notes"}.getElems.mapIt(it.getStr))

    let own = w.root("acme_mod.lcnbd")
    let want =
      " allows call on a contract of acme_mod, which does not cover the interface " &
      iface & ": an interface needs a scope of its own"
    let (_, first) = change("add-rule", rule("ui", own))
    check first == @["policy.rules[0]" & want]
    # The second rule has a note of its own; the first one's is not said again.
    let (_, second) = change("add-rule", rule("cron", own))
    check second.len == 1 and second[^1].endsWith(want)
    let (_, third) = change("add-rule", rule("ui", iface))
    check third.len == 0
    # Without the interface's rule the first is named again.
    let (_, fourth) = change("remove-rule", rule("ui", iface))
    check fourth.len == 1 and fourth[^1].endsWith(want)
    let (_, fifth) = change("remove-rule", rule("cron", own))
    check fifth.len == 0
    # A module that comes after its rule, by a `daemon config` command.
    let late = w.config("late.cbor")
    late.addRule(rule("ui", own))
    let added = w.ok(
      @["daemon", "config", "add-module", "--file", late, "--instance", "acme"] &
        @["--module", "acme_mod", "--lib", w / "libacme_mod.so"] &
        @["--contract", "@acme_mod.lcnbd", "--implements", iface]
    )
    check added["notes"].getElems.countIt(it.getStr == "policy.rules[0]" & want) == 1

  test "[IMPL-DECISION G1425] a deny that leaves an interface out is named by the command that gives it to somebody":
    let dc = w.config("dc.cbor", "extra")
    let (own, iface) = (w.root("acme_mod.lcnbd"), w.root("iface.cddl"))
    dc.edit(
      proc(dc: var LcnDaemonConfig) =
        dc.modules.get[0].implements =
          Opt.some(@[SchemaCommitment(schema_root: hex.fromHex(iface).expect("hex"))])
    )
    proc change(command, kind, who, root: string): seq[string] =
      let r = w.ok(
        "policy", command, "--file", dc, "--kind", kind, "--subject-instance", who,
        "--contract", root, "--action", "call",
      )
      checkpoint $r
      # Without logosctl's own note on what the permission alone does not give.
      r{"notes"}.getElems.mapIt(it.getStr).filterIt(it.startsWith("policy.rules["))

    # Nobody has the interface: the deny is complete.
    check change("add-rule", "deny", "ui", own).len == 0
    let notes = change("add-rule", "allow", "cron", iface)
    check notes.len == 1
    check notes[^1].endsWith(
      " denies call on a contract of acme_mod, which does not hold for the interface " &
        iface & ": an interface needs a deny of its own"
    )
    check change("add-rule", "deny", "ui", iface).len == 0

  when defined(posix): # Windows gets an archive, which has every program in one place
    test "[G1396] without a daemon, the Module Host is the one of the logosd that would start":
      # As the Nix packages lie: beside logosctl only a link to logosd, whose own
      # package has the programs that logosd starts.
      let ctl = w / "ctl" / "bin" / "logosctl"
      let pkg = w / "pkg"
      let host = pkg / "libexec" / "logos-core" / "logos-module-host"
      let remote = pkg / "libexec" / "logos-core" / "logos_remote"
      for d in [ctl.parentDir, pkg / "bin", host.parentDir]:
        createDir(d)
      copyFileWithPermissions(logosctlAlone(), ctl)
      for program in [pkg / "bin" / "logosd", host, remote]:
        writeFile(program, "")
        check chmod(cstring(program), 0o755) == 0
      createSymlink(pkg / "bin" / "logosd", ctl.parentDir / "logosd")
      proc packaged(args: varargs[string]): Ran =
        runOnce(ctl, @["--json"] & @args, w.dir, timeoutMs = 120_000)

      let dc = w.config("dc.cbor", "acme")
      dc.edit(
        proc(dc: var LcnDaemonConfig) =
          dc.runtime.runtime_instance_id = "00000000-0000-4000-8000-0000000000a1"
          dc.runtime.module_host = Opt.none(string)
          dc.remote = Opt.some(LcnDcRemote(enabled: true))
      )
      let own = @["--session-dir", w / "s1"]
      let given = @["--session-dir", w / "s2"]
      let add =
        @["daemon", "config", "add-module", "--instance", "acme"] &
        @["--module", "acme_mod", "--lib", w / "libacme_mod.so"] &
        @["--contract", "@" & w / "acme_mod.lcnbd"]
      for args in [
        own & @["init"],
        own & add,
        own & @["daemon", "config", "check"],
        given & @["init", "--config", "@" & dc],
      ]:
        let r = packaged(args)
        checkpoint(args.join(" ") & ": " & r.said)
        check r.code == 0
      # The place that was found is the check's alone: a start looks again.
      for s in ["s1", "s2"]:
        let c = decodeDaemonConfig(bytesOf(w / s / "daemon-config.cbor")).expect(s)
        check c.modules.get.len == 1
        check c.runtime.module_host.isNone and c.runtime.remote_program.isNone
      # Without a session, a check leaves neither open.
      let nowhere = @["--session-dir", w / "none"]
      proc open(): string =
        let r = packaged(nowhere & @["daemon", "config", "check", "@" & dc])
        doAssert r.code == 0, r.said
        $parseJson(r.stdout)["result"]["not_checked"]

      check "runtime.module_host" notin open()
      check "runtime.remote_program" notin open()

      # A program that a start would refuse is as good as none, and nothing that
      # needs none is refused for it: a build sandbox shows all of the Nix store
      # as another user's.
      check chmod(cstring(host), 0o777) == 0
      check packaged(@["--session-dir", w / "s3", "init"]).code == 0
      let refused = packaged(@["--session-dir", w / "s3"] & add)
      check refused.code == 1 and "hosted_dynamic needs module_host" in refused.said
      check "runtime.module_host" in open()
      # The place beside logosctl itself counts as before.
      copyFileWithPermissions(remote, ctl.parentDir / "logos-module-host")
      check packaged(@["--session-dir", w / "s3"] & add).code == 0

      # With no logosd beside it, logosctl is itself the place, and a program
      # that is missing is only named, not refused as a file that is not there.
      let alone = w / "alone" / "logosctl"
      createDir(alone.parentDir)
      for name in ["logosctl", "logos-module-host"]:
        copyFileWithPermissions(ctl.parentDir / name, alone.parentDir / name)
      let r = runOnce(
        alone,
        @["--json"] & nowhere & @["daemon", "config", "check", "@" & dc],
        w.dir,
        timeoutMs = 120_000,
      )
      checkpoint(r.said)
      check r.code == 0
      check "runtime.remote_program" in r.stdout
      check "runtime.module_host" notin r.stdout
