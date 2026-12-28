## [IMPL-DECISION G1382] The words and options of every `logosctl` command.
##
## `logosctl` writes exactly what was typed, or refuses. So an option is known
## by its command's row in `Rows`, or it is refused before the command does
## anything: an unknown name, an option this command does not read, a word too
## many, a value on a flag, a single value given twice, an option beside
## `@FILE` that the file replaces. A rule and a grant are narrower still: which
## options they read depends on the kind of rule and the kind of scope
## (`RuleRows`, `ScopeRows`, `GrantRows`).
##
## The table fails closed. A command that is not in it cannot be called, and an
## option that is not in its command's row cannot be given. In a build that is
## not a release, `logosctl` also stops when a command reads an option its row
## does not name, or leaves a given one unread (`tests/test_ctl_options.nim`).

import std/[sets, strutils, tables]
import results

{.push raises: [].}

type
  Row* = object ## One command: its words, its options, and what excludes what.
    path*: string ## the command's words; the last may be `a|b`
    words*: int ## how many words may follow them
    one*: seq[string] ## options with one value
    many*: seq[string] ## options with a value that may be repeated
    flags*: seq[string]
    file*: int
      ## the last following word that may be `@FILE` instead of options; -1: none
    beside*: seq[string] ## the options still read beside that `@FILE`
    needs*: seq[(string, string)] ## the first is read only with the second
    clash*: seq[(string, string)] ## never both

  Line* = object ## A command line that its row allows.
    path*: string ## the command's words as typed
    row*: Row
    words*: seq[string] ## all of them, the command's own first
    opts*: Table[string, seq[string]]
    flags*: HashSet[string]

const
  NoLimit = 1_000_000 ## words without a bound of their own
  GlobalOne = ["session-dir", "timeout"]
  GlobalFlags = ["json", "text", "help", "version"]
  GlobalOptions* = ["session-dir", "timeout", "json", "text", "help", "version"]
    ## every command's: the program reads them itself

  # Groups that several rows share.
  PermissionOne = "net-listen net-outbound process-spawn resources display"
  PermissionMany = "permission fs-read fs-write"
  PermissionFlags = "host-ambient"
  RecoveryNumbers =
    "settle-ms crash-window-ms max-group-restarts quarantine-after " &
    "backoff-initial-ms backoff-max-ms"
  BuildOnly = "out:build-only from:build-only revision:build-only"

func names(text: string): seq[string] =
  text.splitWhitespace()

func pairs(text: string): seq[(string, string)] =
  for x in text.splitWhitespace():
    let at = x.find(':')
    result.add((x[0 ..< at], x[at + 1 .. ^1]))

func row(
    path: string,
    words = 0,
    one = "",
    many = "",
    flags = "",
    file = -1,
    beside = "",
    needs = "",
    clash = "",
): Row =
  Row(
    path: path,
    words: words,
    one: names(one),
    many: names(many),
    flags: names(flags),
    file: file,
    beside: names(beside),
    needs: pairs(needs),
    clash: pairs(clash),
  )

func union(rows: openArray[Row], path: string, words, file: int, extra: Row): Row =
  ## The row of a command whose options depend on the kinds it is given: all of
  ## them, so nothing is in a kind's row and refused by the command's.
  result = extra
  result.path = path
  result.words = words
  result.file = file
  for r in rows:
    for x in r.one:
      if x notin result.one and x notin result.many:
        result.one.add(x)
    for x in r.many:
      if x notin result.many:
        result.many.add(x)
    for x in r.flags:
      if x notin result.flags:
        result.flags.add(x)
  # One scope takes one value where another takes several.
  var one: seq[string]
  for x in result.one:
    if x notin result.many:
      one.add(x)
  result.one = one

const
  SubjectMany =
    " subject-instance subject-module subject-package subject-signer subject-runtime"
  SubjectFlags = " subject-any"
  TargetMany =
    " target-instance target-module target-package target-signer module package"
  RecipientMany =
    " recipient-instance recipient-module recipient-package recipient-signer " &
    "recipient-runtime"
  ProviderAccessMany =
    "interface supporting action method publish-event subscribe-event event provider " &
    "provider-instance"

  RuleRows* = [
    ## What each kind of rule reads beside its scope's options.
    row(
      "allow",
      one = "kind effect scope",
      many = SubjectMany,
      flags = "subject-admission" & SubjectFlags,
    ),
    row(
      "deny",
      one = "kind effect scope deny-code code",
      many = SubjectMany,
      flags = "subject-admission" & SubjectFlags,
    ),
    row(
      "issue",
      one = "kind effect scope ttl validity-ms",
      many = SubjectMany & RecipientMany,
      flags = "recipient-any recipient-self" & SubjectFlags,
    ),
    row(
      "revoke",
      one = "kind effect target-literal",
      many = SubjectMany & TargetMany & " target-runtime",
      flags = "target-any" & SubjectFlags,
    ),
    row(
      "inspect",
      one = "kind effect target-literal",
      many = SubjectMany & TargetMany & " target-runtime",
      flags =
        "target-any inspect-grants inspect-audit inspect-policy-changes" & SubjectFlags,
    ),
  ]

  ScopeRows* = [
    ## What each kind of scope reads in a policy rule.
    row(
      "provider-access",
      one = "contract",
      many =
        ProviderAccessMany & " provider-module provider-package provider-signer extends",
      flags = "include-extends",
      needs = "extends:include-extends interface:contract supporting:contract",
    ),
    row("runtime-control", many = "method event remote-runtime" & TargetMany),
    row(
      "module-execution",
      one = PermissionOne,
      many = "action mode placement host-group" & TargetMany & " " & PermissionMany,
      flags = "target-any " & PermissionFlags,
    ),
    row("remote-trust", one = "remote-runtime profile", many = "action"),
    row(
      "remote-use",
      one =
        "remote-runtime address profile server-name admission-listener admission-provider",
      needs =
        "admission-listener:admission-provider admission-provider:admission-listener",
    ),
    row(
      "admission",
      one = "address provider profile server-name ttl validity-ms",
      flags = "admission",
    ),
  ]

  GrantRows* = [
    ## What each kind of scope reads in `grant issue`. A grant names instances
    ## where a rule may name modules, packages and signers.
    row(
      "provider-access",
      one = "contract",
      many = ProviderAccessMany,
      needs = "interface:contract supporting:contract",
    ),
    row(
      "runtime-control",
      one = "remote-runtime",
      many = "method event target-instance target-module module",
    ),
    row(
      "module-execution",
      one =
        "remote-runtime target-instance target-module module target-package package " &
        PermissionOne,
      many = "action mode placement host-group " & PermissionMany,
      flags = PermissionFlags,
    ),
    row("remote-trust", one = "remote-runtime profile", many = "action"),
    row(
      "remote-use",
      one =
        "remote-runtime address profile server-name admission-listener admission-provider",
      needs =
        "admission-listener:admission-provider admission-provider:admission-listener",
    ),
  ]

  # Options of the policy file, not of the rule.
  AddRuleOwn = row(
    "", one = "file", flags = "merge-into-existing", beside = "file merge-into-existing"
  )
  RemoveRuleOwn = row("", one = "file index", beside = "file")
  # `--admission` and its options are read to say why no grant has them.
  GrantOwn = row(
    "", one = "target expires-in node scope kind ttl validity-ms", flags = "admission"
  )

const Rows* = block:
  var rows = @[
    # Starting logosd.
    row("daemon start", one = "log-level", flags = "wait-ready"),
    # Online, through logosd's socket.
    row("status"),
    row("module ls|list", one = "module"),
    row("module status|readiness", 1, one = "instance provider"),
    row("module wait", 1, one = "instance provider state"),
    row("module summary", 1),
    row("module create", 1, one = "package placement expect-commitment request-key"),
    row(
      "module configure-install",
      1,
      one = "instance host-program resource-subdir resource-config-field",
      many = "host-channel permission",
      flags = "clear-host-channels",
    ),
    row("module clear-install", 1, one = "instance"),
    row("module install-config", 1),
    row(
      "module grant-provider", 2, many = "action contract", flags = "describe-provider"
    ),
    row("module start|stop", 1, one = "instance provider if-revision"),
    row("module recover|retire", 1, one = "revision"),
    row("group ls|list", 1),
    row(
      "group create",
      2,
      one = "program bootstrap-member recovery-mode restart-policy " & PermissionOne,
      many = "member " & PermissionMany,
      flags = "allow-solo-fallback allow-runtime-admission " & PermissionFlags,
      file = 1,
    ),
    row("group delete", 1),
    row(
      "group set-controls",
      2,
      one = PermissionOne,
      many = PermissionMany,
      flags = "clear " & PermissionFlags,
      file = 1,
    ),
    row("group set-recovery", 2, one = "mode " & RecoveryNumbers, file = 1),
    row("group admit", 2, one = "signer instance expect-commitment"),
    row(
      "group remove",
      2,
      one = "signer",
      flags = "stop-removed offline",
      clash = "stop-removed:offline",
    ),
    row("group stop", 1, one = "deadline-ms", flags = "force start-again"),
    row("group clear-quarantine", 2),
    row("policy show", one = "file"),
    row("policy revision"),
    row("policy init", one = "out file source decision-validity-ms remote-use-ttl-ms"),
    row(
      "policy replace",
      1,
      one = "decision-validity-ms remote-use-ttl-ms",
      flags = "clear-decision-validity clear-remote-use-ttl",
      clash =
        "decision-validity-ms:clear-decision-validity " &
        "remote-use-ttl-ms:clear-remote-use-ttl",
    ),
    union(@RuleRows & @ScopeRows, "policy add-rule", 1, 0, AddRuleOwn),
    union(@RuleRows & @ScopeRows, "policy remove-rule", 1, 0, RemoveRuleOwn),
    row("policy diff", 1, one = "file"),
    row("orchestration show"),
    row(
      "orchestration set-restart",
      1,
      one = "initial-delay-ms max-delay-ms multiplier max-attempts stable-ms instance",
    ),
    row("orchestration add-start|remove-start", 1),
    row("daemon routing", 1, flags = "clear"),
    row("daemon ordering", 1, many = "pair", flags = "clear", clash = "pair:clear"),
    row(
      "daemon stop-deadline",
      one = "module instance ms deadline-ms",
      flags = "clear",
      clash = "ms:clear deadline-ms:clear",
    ),
    row("daemon register-declaration", 1),
    row("daemon stop", flags = "wait"),
    row("remote listener ls|list"),
    row(
      "remote listener set",
      1,
      one = "address profile server-name enabled",
      flags = "rc-enabled no-rc-enabled persist",
      clash = "rc-enabled:no-rc-enabled",
    ),
    row(
      "remote listener enable|disable",
      1,
      one = "address profile server-name",
      flags = "rc-enabled no-rc-enabled persist",
      clash = "rc-enabled:no-rc-enabled",
    ),
    row(
      "remote export ls|list",
      one = "listener profile server-name",
      needs = "profile:listener server-name:listener",
    ),
    row(
      "remote export set",
      2,
      one = "listener address provider profile server-name enabled",
      flags = "persist",
    ),
    row(
      "remote export enable|disable",
      2,
      one = "listener address provider profile server-name",
      flags = "persist",
    ),
    row("remote open-admission", 1),
    row("remote facade ls|list"),
    row(
      "remote facade add",
      1,
      one =
        "provider module contract remote-runtime runtime address profile server-name " &
        "remote-provider remote-module",
      many = "interface supporting",
      flags = "started",
      file = 0,
    ),
    row("remote facade remove", 1),
    row("remote node ls|list"),
    row(
      "remote node add",
      1,
      one =
        "runtime remote-runtime address profile server-name admission-listener " &
        "admission-provider",
      file = 0,
      needs =
        "admission-listener:admission-provider admission-provider:admission-listener",
    ),
    row("remote node remove", 1),
    row("route ls", one = "module"),
    row("permissions get", 1),
    row(
      "permissions set",
      2,
      one = "revision " & PermissionOne,
      many = PermissionMany,
      flags = "clear " & PermissionFlags,
      file = 1,
      beside = "revision",
    ),
    row("config schema|summary|get", 1),
    row(
      "config stage",
      2,
      one = "value-json patch-json revision schema",
      many = "set",
      file = 1,
      beside = "revision schema",
      clash = "value-json:patch-json value-json:set",
    ),
    row("config discard", 1, one = "revision schema"),
    row("config apply", 1, one = "revision"),
    row("revoke-auto-grants", one = "instance package"),
    row("clear-package-pin", 1),
    row("host-stats"),
    row("view-pairs"),
    row("held-packages"),
    row("reload-package-trust", 1),
    row(
      "reload-package-catalog",
      one = "storage object digest file",
      clash = "digest:file",
    ),
    row("catalog reload", one = "storage object digest file", clash = "digest:file"),
    row("reload-remote-trust", 1),
    # Online, through the lcn_call instance.
    row("call", NoLimit, one = "request instance provider contract node"),
    row("describe", 1, one = "instance provider contract node"),
    row("subscribe", 2, one = "count for instance provider contract node"),
    row("events", 16, one = "count for node"),
    row("package list", 1, one = "node"),
    row("package inspect", 2, one = "node"),
    row("package install", 2, one = "node", flags = "progress"),
    row("package remove", 2, one = "node", flags = "progress even-if-held"),
    row("package update", 2, one = "node to", flags = "progress even-if-held"),
    row("package handoff", 3, one = "node"),
    row("package watch", one = "node count for"),
    row("catalog list", 1, one = "node"),
    union(GrantRows, "grant issue", 0, -1, GrantOwn),
    row("grant ls|list", one = "target status limit node"),
    row("grant get|revoke", 1, one = "node"),
    row(
      "audit query",
      one = "consumer kind from to limit target decision-id grant-id node",
    ),
    # Offline: the session's files, and files of their own.
    row(
      "init",
      one = "config policy",
      many = "module-config",
      flags = "development print-template",
    ),
    row("schema roots", 1, many = "interface supporting extends method event"),
    row("schema config-decl", one = "cddl root out default-json", flags = "live"),
    row(
      "schema encode-config",
      one = "decl cddl root base out value-json json-file patch-json",
      many = "set",
      needs = "cddl:root root:cddl",
      clash =
        "decl:cddl value-json:json-file value-json:patch-json value-json:set " &
        "value-json:base json-file:patch-json json-file:set json-file:base",
    ),
    row(
      "permissions encode",
      1,
      one =
        "max-processes max-memory max-memory-bytes max-open-files max-file-size " &
        "max-file-size-bytes max-cpu-seconds value-json spec scope out",
      many = "paths protocols tcp-ports features",
      flags = "diag",
      clash = "value-json:spec",
    ),
    row(
      "daemon config init",
      one =
        "out runtime-id policy-source permissions-profile module-host " &
        "startup-deadline-ms stop-deadline-ms shutdown-grace-ms",
      flags = "allow-all",
      clash = "allow-all:policy-source",
    ),
    row(
      "daemon config merge",
      one = "base overlay out module-host startup-deadline-ms widen-issuer",
      many = "modules host-program exclude-policy-subjects",
      flags = "auto-start",
    ),
    row("daemon config diff", 2),
    row(
      "daemon config set-runtime",
      one =
        "file runtime-id startup-deadline-ms stop-deadline-ms shutdown-grace-ms " &
        "apply-deadline-ms max-payload-depth module-host remote-program " &
        "allow-core-dumps require-host-assignment",
      many = "add-host-program remove-host-program",
    ),
    row(
      "daemon config add-module",
      one =
        "file instance module lib contract artifact-id config-decl config-json " &
        "config-file state-assignment placement host-program " & PermissionOne,
      many = "interface supporting implements extends after " & PermissionMany,
      flags = "auto-start " & PermissionFlags,
      needs = "config-json:config-decl config-file:config-decl",
      clash = "config-json:config-file",
    ),
    row("daemon config remove-module", 1, one = "file instance"),
    row(
      "daemon config add-group",
      2,
      one =
        "file program bootstrap-member recovery-mode restart-policy " & RecoveryNumbers &
        " " & PermissionOne,
      many = "member " & PermissionMany,
      flags = "allow-solo-fallback allow-runtime-admission " & PermissionFlags,
      file = 1,
      beside = "file",
    ),
    row("daemon config remove-group", 1, one = "file"),
    row("daemon config get", one = "out format", needs = "format:out"),
    row("daemon config check", 1),
    row("daemon config set", 1),
    row(
      "daemon config module-config",
      2,
      one = "file value-json json-file patch-json",
      many = "set unset",
      flags = "remove",
      file = 1,
      beside = "file",
      clash =
        "remove:value-json remove:json-file remove:patch-json remove:set " &
        "remove:unset value-json:json-file value-json:patch-json value-json:set " &
        "value-json:unset json-file:patch-json json-file:set json-file:unset",
    ),
    row("trust show", flags = "offline"),
    row(
      "trust anchor add",
      NoLimit,
      one = "kid key out from revision",
      flags = "development offline build-only",
      needs = BuildOnly,
      clash = "offline:build-only",
    ),
    row(
      "trust anchor remove",
      one = "kid out from revision",
      flags = "offline build-only",
      needs = BuildOnly,
      clash = "offline:build-only",
    ),
    row(
      "trust anchor add-names|remove-names",
      NoLimit,
      one = "kid out from revision",
      flags = "offline build-only",
      needs = BuildOnly,
      clash = "offline:build-only",
    ),
    row(
      "trust development",
      1,
      one = "out from revision",
      flags = "build-only",
      needs = BuildOnly,
    ),
    row("trust reestablish", one = "revision"),
    row("trust evidence-keys ls|rotate"),
    row("remote trust init"),
    row("remote trust show", flags = "offline"),
    row("remote trust reestablish", one = "revision"),
    row(
      "remote trust build-record",
      one = "runtime profile revision anchor out",
      many = "spki",
      flags = "revoked",
    ),
    row(
      "remote trust anchor add",
      1,
      one = "id out from revision",
      flags = "offline build-only",
      needs = BuildOnly,
      clash = "offline:build-only",
    ),
    row(
      "remote trust anchor remove",
      one = "id out from revision",
      flags = "offline build-only",
      needs = BuildOnly,
      clash = "offline:build-only",
    ),
    row(
      "remote trust enroll add",
      1,
      one = "out from revision",
      flags = "offline build-only",
      needs = BuildOnly,
      clash = "offline:build-only",
    ),
    row(
      "remote trust enroll revoke",
      1,
      one = "profile out from revision",
      flags = "offline build-only",
      needs = BuildOnly,
      clash = "offline:build-only",
    ),
    row(
      "remote trust import",
      1,
      one = "node address admission-listener admission-provider out from revision",
      flags = "offline build-only",
      needs = BuildOnly,
      clash = "offline:build-only node:build-only address:build-only",
    ),
    row("remote credential new|rotate", one = "days profile"),
    row("remote credential show"),
    row("remote exposure list"),
    row("remote exposure reset", one = "listener provider", flags = "all"),
    row("audit evidence ls"),
    row("audit evidence export", one = "seq out"),
    row("state list"),
    row("state show", 1, one = "config"),
    row("state purge", 1, one = "assignment", flags = "yes"),
    row("pin list"),
    row("pin remove", 1),
    row("version"),
  ]
  rows

func paths*(r: Row): seq[string] =
  ## Each way to type the command: `module ls|list` is two.
  let at = r.path.rfind(' ')
  let head =
    if at < 0:
      ""
    else:
      r.path[0 .. at]
  for last in r.path[at + 1 .. ^1].split('|'):
    result.add(head & last)

func reads*(r: Row, name: string): bool =
  ## Whether the command may read this option; the global ones are everyone's.
  name in GlobalOne or name in GlobalFlags or name in r.one or name in r.many or
    name in r.flags

type Kind = enum
  okUnknown
  okValue
  okFlag

func buildKinds(): Table[string, Kind] =
  for x in GlobalOne:
    result[x] = okValue
  for x in GlobalFlags:
    result[x] = okFlag
  for r in Rows:
    for x in r.one & r.many:
      # A name is a flag everywhere or takes a value everywhere: the parser
      # meets it before it knows the command.
      doAssert result.getOrDefault(x, okValue) == okValue, x
      result[x] = okValue
    for x in r.flags:
      doAssert result.getOrDefault(x, okFlag) == okFlag, x
      result[x] = okFlag

const Kinds = buildKinds()

func optionNames*(): seq[string] =
  ## Every option some command reads.
  for x in Kinds.keys:
    result.add(x)

func findRow(words: openArray[string]): Result[(Row, string), string] =
  ## The row with the longest path that `words` begin with.
  var best = -1
  var bestPath = ""
  for i, r in Rows:
    for p in r.paths:
      let own = p.splitWhitespace()
      if own.len <= words.len and own == words[0 ..< own.len] and p.len > bestPath.len:
        best = i
        bestPath = p
  if best >= 0:
    return ok((Rows[best], bestPath))
  # The longest beginning that some command shares says what is wrong.
  var known = 0
  for r in Rows:
    for p in r.paths:
      let own = p.splitWhitespace()
      var n = 0
      while n < own.len and n < words.len and own[n] == words[n]:
        inc n
      known = max(known, n)
  let shared = words[0 ..< known].join(" ")
  if known == words.len:
    return err("missing a command after \"" & shared & "\"")
  err(
    "unknown " & (if known > 0: shared & " " else: "") & "command \"" & words[known] &
      "\""
  )

func given(line: Line, name: string): bool =
  name in line.flags or name in line.opts

func givenNames*(line: Line): seq[string] =
  ## The options given, the global ones left out.
  for x in line.opts.keys:
    if x notin GlobalOne:
      result.add(x)
  for x in line.flags:
    if x notin GlobalFlags:
      result.add(x)

func dashed(name: string): string =
  if name == "value-json":
    "--json VALUE"
  else:
    "--" & name

func holds(line: Line, r: Row, what: string): Result[void, string] =
  ## The options given are ones `r` reads, once where it takes one value, and
  ## none is there without the one it needs or beside the one it excludes.
  for name in line.givenNames:
    if not r.reads(name):
      return err(what & " does not read " & dashed(name))
    if name in r.one and line.opts.getOrDefault(name).len > 1:
      return err(dashed(name) & " is given twice; " & what & " takes one value")
  for (name, other) in r.needs:
    if line.given(name) and not line.given(other):
      return err(dashed(name) & " has no effect without " & dashed(other))
  for (name, other) in r.clash:
    if line.given(name) and line.given(other):
      return err(dashed(name) & " and " & dashed(other) & " exclude each other")
  ok()

func parseLine*(args: openArray[string]): Result[Line, string] =
  ## Reads the command line as `std/parseopt` does (`--name VALUE`,
  ## `--name=VALUE`, `--name:VALUE`), and refuses what no command would read.
  ## `--json` before a JSON object, array or string, and `--json=VALUE`, are the
  ## option `value-json`; else it is the output flag. With `--help` or
  ## `--version`, or without a word, no command is looked up: `path` is empty.
  var line: Line
  var i = 0
  while i < args.len:
    let a = args[i]
    inc i
    if not a.startsWith("-") or a.len == 1:
      line.words.add(a)
      continue
    var stop = 2
    while stop < a.len and a[stop] notin {'=', ':'}:
      inc stop
    if not a.startsWith("--") or stop == 2:
      return err("unknown option " & a)
    var name = a[2 ..< stop]
    let attached = stop < a.len
    var value = a[min(stop + 1, a.len) .. ^1]
    if name == "json" and (
      attached or (i < args.len and args[i].len > 0 and args[i][0] in {'{', '[', '"'})
    ):
      name = "value-json"
    case Kinds.getOrDefault(name, okUnknown)
    of okUnknown:
      return err("unknown option --" & name)
    of okFlag:
      if attached:
        return err("--" & name & " takes no value; it is on when given")
      line.flags.incl(name)
    of okValue:
      if not attached:
        if i >= args.len or args[i].len == 0:
          return err("--" & name & " takes a value")
        value = args[i]
        inc i
        if value.startsWith("--"):
          # The word can be the value itself, and secret: only an option's name is
          # repeated.
          let its = value[2 .. ^1].split({'=', ':'})[0]
          return err(
            "--" & name & " takes a value, and " & (
              if Kinds.getOrDefault(its, okUnknown) != okUnknown: "--" & its
              else: "a word that begins with --"
            ) & " follows it; write --" & name & "=VALUE if that is the value"
          )
      if value.len == 0:
        return err("--" & name & " takes a value")
      line.opts.mgetOrPut(name, @[]).add(value)
  for name in GlobalOne:
    if line.opts.getOrDefault(name).len > 1:
      return err("--" & name & " is given twice; it takes one value")
  if "json" in line.flags and "text" in line.flags:
    return err("--json and --text exclude each other")
  if line.words.len == 0 or "help" in line.flags or "version" in line.flags:
    return ok(line)
  let (r, path) = ?findRow(line.words)
  line.row = r
  line.path = path
  let own = path.splitWhitespace().len
  let what = "\"" & path & "\""
  if line.words.len > own + r.words:
    return err(
      what & " does not read the word \"" & line.words[own + r.words] & "\"" &
        (if r.words == 0: "" else: "; it takes at most " & $r.words)
    )
  ?line.holds(r, what)
  if r.file >= 1 and line.words.len > own + r.file:
    let word = line.words[own + r.file]
    if not word.startsWith("@"):
      return err(what & " takes @FILE there, not \"" & word & "\"")
    if line.words[own].startsWith("@"):
      return err(what & " takes one @FILE")
  # [G1382] A file given for the whole value: nothing else can change it.
  for k in own .. min(own + r.file, line.words.high):
    if line.words[k].startsWith("@"):
      for name in line.givenNames:
        if name notin r.beside:
          return err(dashed(name) & " has no effect beside " & line.words[k])
  ok(line)

func find(rows: openArray[Row], path: string): int =
  for i, r in rows:
    if r.path == path:
      return i
  -1

func kindNames(rows: openArray[Row]): string =
  var xs: seq[string]
  for r in rows:
    xs.add(r.path)
  xs[0 ..^ 2].join(", ") & " or " & xs[^1]

func joined(a, b: Row): Row =
  result = a
  result.one.add(b.one)
  result.many.add(b.many)
  result.flags.add(b.flags)
  result.needs.add(b.needs)
  result.clash.add(b.clash)

func holdsRule*(
    line: Line, kind, scope: string, own: openArray[string]
): Result[void, string] =
  ## [G1382] A policy rule's options are ones its kind and its scope's kind
  ## read; `own` are the command's (`--file`). A rule without scopes (`revoke`,
  ## `inspect`) reads no scope's.
  let k = RuleRows.find(kind)
  if k < 0:
    return err("--kind is " & kindNames(RuleRows))
  var r = RuleRows[k]
  var what = "a rule of kind " & kind
  if "scope" in r.one:
    if scope == "permission":
      return err(
        "a rule with a permission alone allows nothing: a start is allowed by one " &
          "rule that holds the start and each permission. Give the permission " &
          "options beside --scope module-execution --action start"
      )
    let s = ScopeRows.find(scope)
    if s < 0:
      return err("--scope is " & kindNames(ScopeRows))
    r = joined(r, ScopeRows[s])
    what.add(" and scope " & scope)
  for x in own:
    r.one.add(x)
  line.holds(r, what)

func holdsGrant*(
    line: Line, scope: string, own: openArray[string]
): Result[void, string] =
  ## [G1382] The same for `grant issue`.
  if scope == "permission":
    return err(
      "a grant of a permission alone lets nothing start: one grant holds the start " &
        "and each permission. Give the permission options beside " &
        "--scope module-execution --action start"
    )
  let s = GrantRows.find(scope)
  if s < 0:
    return err("--scope is " & kindNames(GrantRows))
  var r = GrantRows[s]
  for x in own:
    r.one.add(x)
  line.holds(r, "a grant of scope " & scope)

{.pop.}
