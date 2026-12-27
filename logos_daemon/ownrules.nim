## A person's own rules and settings for a Runtime, as lines of a file
## [IMPL-DECISION G1426]: what a line means, what is wrong with it, how it may be
## shown, the way back from a rule to a line, and the file's checks.
##
## A line is one `logosctl` command, `policy add-rule` or `daemon config
## module-config`, without the file it works on. Who sets the Runtime's configuration
## has `logosctl` run the lines on it, at each start and upgrade.
##
## - **This module knows no program and no module.** A caller gives a table,
##   `NodeNames`: its instances, the contracts of its modules, and what its messages
##   call it. It is written against logosd and the core alone, so that logosd can take
##   it as it is.
## - **Names.** Each name that an instance ever had means the present one: `storage`
##   and `storage_g2` are `storage_g3` when that one runs. A contract is named by its
##   module or its interface, and the caller's table has the file.
## - **A deny on a module that serves several versions of its contract** is a rule for
##   each: a route to an older version is another route. An allow is for the current
##   version alone.
## - **A line that names what this build does not have is a fault.** `logosctl` and
##   logosd take most of those without a word, and the rule then does nothing.
##
## Nothing here starts a program: the caller runs the commands.

import std/[algorithm, json, os, sequtils, sets, strutils, tables]
when defined(posix):
  import std/posix
elif defined(windows):
  from std/winlean import closeHandle
  from logos_core/transport/io/sock import
    winCheckAncestors, winCheckPrivateDir, winCheckVolume
  import ./winutil
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_core/durable
import ./[config, ctlhelpers, ctloptions]
from logos_core/authority/scopes import caContractInfo, rcContractInfo
from logos_core/loader/contract import LoaderInstanceId, LoaderModuleName
from logos_core/orchestration/settings import OrchestratorModule
from logos_core/runtime/authscopes import AuthorityModule

const
  AddRule* = "policy add-rule"
  ModuleConfig* = "daemon config module-config"
  KeptRule* = "kept-rule" ## a line with a whole deny rule, for what no option says
  MaxOwnBytes* = 1_048_576
  MaxKeptBytes* = 65_536 ## of the rule in a `KeptRule` line

# Options of a rule, by what their value names. A new option of `logosctl` must be put
# in one of these, or the build ends here: one that names an instance and passes as
# typed would mean nothing after an upgrade. A new flag too: it can change what a rule
# is for, as `--include-extends` does.
const
  InstanceOptions =
    ["subject-instance", "recipient-instance", "target-instance", "provider-instance"]
  ModuleOptions =
    ["subject-module", "recipient-module", "target-module", "module", "provider-module"]
  PackageOptions = [
    "subject-package", "recipient-package", "target-package", "package",
    "provider-package",
  ]
  SignerOptions =
    ["subject-signer", "recipient-signer", "target-signer", "provider-signer"]
  GroupOption = "host-group"
  ElsewhereOptions = [
    "subject-runtime", "recipient-runtime", "target-runtime", "remote-runtime",
    "address", "profile", "server-name", "admission-listener", "admission-provider",
  ]
  DeclOptions = ["method", "event", "publish-event", "subscribe-event"]
  FileOptions = ["interface", "supporting", "extends"]
  TypedLists = ["action", "mode", "placement"]
  TypedOptions = [
    "kind", "effect", "scope", "deny-code", "code", "ttl", "validity-ms",
    "target-literal", "net-listen", "net-outbound", "process-spawn", "resources",
    "display", "permission", "fs-read", "fs-write",
  ]
  ApartOptions = ["contract", "provider"] ## each has its own reading
  NotInTheFile = ["file", "merge-into-existing"]
  KnownFlags = [
    "subject-any", "subject-admission", "recipient-any", "recipient-self", "target-any",
    "inspect-grants", "inspect-audit", "inspect-policy-changes", "include-extends",
    "admission", "host-ambient",
  ]

static:
  for rows in [@RuleRows, @ScopeRows]:
    for r in rows:
      for x in r.one & r.many:
        doAssert x in InstanceOptions or x in ModuleOptions or x in PackageOptions or
          x in SignerOptions or x == GroupOption or x in ElsewhereOptions or
          x in DeclOptions or x in FileOptions or x in TypedLists or x in TypedOptions or
          x in ApartOptions, "ownrules.nim does not know logosctl's --" & x
      for x in r.flags:
        doAssert x in KnownFlags, "ownrules.nim does not know logosctl's flag --" & x

# What the names mean ---------------------------------------------------------------------

type
  FaultClass* = enum ## What a caller can decide by.
    fcForm = "form" ## wrong with every table
    fcUnknown = "unknown" ## wrong with this table: `what` is the name
    fcInstance = "instance" ## `what` is an instance whose name does not last

  Fault* = object
    class*: FaultClass
    what*, text*: string

  ModuleContract* = object ## A contract that a build's modules provide.
    name*: string ## what a line calls it: its module, or the interface
    version*: string ## `v3`, where the module provides several versions
    args*: seq[string] ## the options that give `logosctl` this one
    described*: string
      ## the module's description with its earlier contracts, for `--include-extends`
    names*: ResolvedContract
    byRoot*: bool
      ## its file is not here, only `names`: `logosctl` gets roots in place of `args`

  PackagedModule* = object ## A module of an installed package.
    module*, package*: string
    signers*: seq[string] ## the keys of its publisher, in lower-case hex

  NamedInstance* = object
    base*, module*: string
    present*: string ## `base`, or its present generation `base_gN`

  NodeNames* = object ## What a line can name, in one build and one Runtime.
    by* {.requiresInit.}: string ## what sets the configuration, as the messages call it
    here* {.requiresInit.}: string ## what has the instances, as the messages call it
    unread*: seq[string]
      ## the modules whose package is gone: their contracts are another build's
    instances*: seq[NamedInstance]
    others*: seq[(string, string)]
      ## further instances with their modules, each with one name for good
    unlasting*: seq[(string, string)]
      ## instances with their modules whose name goes with an installation: no line
      ## can have it
    packaged*: seq[PackagedModule]
    contracts*: seq[ModuleContract]
      ## the versions of one module follow each other, the current one first
    settings* = true ## the file takes settings too
    keepsDenies*: bool
      ## a deny stays when what it names is gone: `KeptRule` is a line, and a deny may
      ## have a contract by its root and an instance of `unlasting` by its name

  Named* = object ## A name of the table that a line has: one of the four.
    at*: string ## `subject`, `provider`, `target`, `recipient` or `contract`
    module*, package*, signer*, contract*: string

  Asked* = object ## Of a rule with one scope, as the line has it.
    scope*: string
    contract*: string ## the name of its contract, for `provider-access`
    actions*, methods*: seq[string]
    events*, remote*: bool ## it names events; it is about another Runtime
    everyone*: bool ## any subject
    instances*, modules*: seq[string] ## those that its subject names

  Meaning* = object ## What a line gives, in one build and one Runtime.
    wrong*: seq[Fault]
    commands*: seq[seq[string]] ## what `logosctl` runs, without the file
    kind*: string ## the rule's kind; empty for a setting
    renamed*: seq[(string, string)] ## an instance as typed, and the present one
    notes*: seq[string]
    unchecked*: seq[string] ## what nobody can check there
    current*: string ## the module whose current contract an allow or an issue rule means
    keys*: seq[string] ## the keys that a setting changes
    named*: seq[Named] ## the packages, their modules and the contracts that it names
    kept*: seq[byte] ## the rule of a `KeptRule` line, as it stands in a policy
    fixed*: seq[string]
      ## `contract`: it holds for one version of a contract, by the root; `instance`: for
      ## an instance whose name does not last. Neither follows a new installation.
    asked*: Asked ## what a rule is about; for a caller's own questions
    forControl*: bool ## it gives something to `logosctl`, or decides on remote trust

  OwnLine* = object
    number*: int
    text*: string
    taken*: bool ## the caller wrote it

const SystemInstances = [
  # The system's instances with their modules, which every logosd has.
  (OrchestratorInstance, OrchestratorModule),
  (AuthorityInstance, AuthorityModule),
  (config.CtlInstance, CtlModule),
  (config.CliInstance, CliModule),
  (LoaderInstanceId, LoaderModuleName),
]

func form(text: string): Fault =
  Fault(class: fcForm, text: text)

func unknown(what, text: string): Fault =
  Fault(class: fcUnknown, what: what, text: text)

func faults*(m: Meaning): seq[string] =
  m.wrong.mapIt(it.text)

func called*(c: ModuleContract): string =
  ## What a line calls exactly this one.
  if c.version.len > 0:
    c.name & ":" & c.version
  else:
    c.name

func hexOf(b: openArray[byte]): string =
  hex.toHex(b).toLowerAscii

func isHex(s: string, digits: int): bool =
  s.len == digits and s.allCharsInSet(HexDigits)

func generation(base, name: string): int =
  ## 1 for `base`, N for `base_gN`, else 0.
  if name == base:
    return 1
  if not name.startsWith(base & "_g"):
    return 0
  let n = name[base.len + 2 .. ^1]
  if n.len in 1 .. 6 and n.allCharsInSet(Digits) and n[0] != '0':
    let g =
      try:
        parseInt(n)
      except ValueError:
        0
    if g >= 2:
      return g
  0

proc listed(xs: seq[string], last = " and "): string =
  if xs.len < 2:
    xs.join("")
  else:
    xs[0 ..^ 2].join(", ") & last & xs[^1]

proc present*(names: NodeNames, word: string): Result[string, Fault] =
  ## The instance that `word` means now.
  for x in names.instances:
    let g = generation(x.base, word)
    if g == 0:
      continue
    if g > generation(x.base, x.present):
      return err(
        unknown(
          word, "there is no " & word & " yet: " & names.here & " has " & x.present
        )
      )
    return ok(x.present)
  for (instance, _) in names.others & @SystemInstances:
    if word == instance:
      return ok(word)
  err(
    unknown(
      word,
      names.here & " has no instance \"" & word & "\": it has " &
        listed(
          names.instances.mapIt(it.present) & names.others.mapIt(it[0]) &
            SystemInstances.mapIt(it[0])
        ),
    )
  )

proc hasModule(names: NodeNames, word: string): Result[void, Fault] =
  if names.instances.anyIt(it.module == word) or names.packaged.anyIt(it.module == word) or
      (names.others & @SystemInstances).anyIt(it[1] == word):
    return ok()
  err(unknown(word, names.here & " has no module \"" & word & "\""))

proc namesOf(root: seq[byte], names: Table[string, seq[byte]]): string =
  ## The shortest name of a method or an event, by its root.
  for name, its in names:
    if its == root and (
      result.len == 0 or name.len < result.len or
      (name.len == result.len and name < result)
    ):
      result = name

proc hexBytes(s: string): seq[byte] =
  for i in countup(0, s.high - 1, 2):
    result.add(byte(fromHex[int](s[i .. i + 1])))

proc versions(names: NodeNames, module: string): seq[ModuleContract] =
  names.contracts.filterIt(it.name == module)

proc contractsFor(
    names: NodeNames, word: string
): Result[(seq[ModuleContract], bool), Fault] =
  ## The contracts that `word` names, and whether it names one version exactly.
  if isHex(word, 64):
    for c in names.contracts:
      if hexOf(c.names.root) == word.toLowerAscii:
        return
          err(form("write --contract " & c.called & ", not its root: a name lasts"))
    return err(unknown(word, "no contract of this build has the root " & word))
  if word.startsWith("@"):
    return err(
      form(
        "write the module or the interface after --contract, not a file: " & names.by &
          " puts this build's file in"
      )
    )
  let colon = word.find(':')
  let name = (if colon < 0: word else: word[0 ..< colon])
  let its = names.versions(name)
  if its.len == 0:
    return err(
      unknown(
        name,
        "this build has no contract \"" & name & "\": it has " &
          listed(names.contracts.mapIt(it.name).deduplicate(isSorted = true)) &
          ", runtime-control and capability-authority",
      )
    )
  if colon < 0:
    return ok((its, its.len == 1))
  for c in its:
    if c.version.len > 0 and c.called == word:
      return ok((@[c], true))
  err(
    unknown(
      word,
      if its[0].version.len == 0:
        name & " has one version in this build: write --contract " & name
      else:
        "this build has no " & word & ": it has " & listed(its.mapIt(it.called)),
    )
  )

# A line ----------------------------------------------------------------------------------

const Utf8Mark = "\xEF\xBB\xBF"
  ## A byte order mark: some programs begin a text with it when they save it as UTF-8.

proc ownLines*(text, takenMark: string): seq[OwnLine] =
  ## The lines of the file. `takenMark` begins a block of the caller's own. A byte order
  ## mark is no part of the first line; anywhere else it stays in its line.
  var taken = false ## in such a block, which an empty line ends
  for i, raw in text.splitLines.toSeq:
    var line = raw
    if i == 0:
      line.removePrefix(Utf8Mark)
    line = line.strip
    if line.len == 0:
      taken = false
      continue
    if line.startsWith("#"):
      taken = taken or line.startsWith(takenMark)
      continue
    result.add(OwnLine(number: i + 1, text: line, taken: taken))

func controlLine*(text: string): int =
  ## The first line that holds a control character; 0: none does.
  for i, c in text:
    # The second kind is U+0080 to U+009F, which some terminals act on.
    if c < ' ' and c notin {'\t', '\r', '\n'} or c == '\x7f' or
        c == '\xc2' and i < text.high and text[i + 1] in {'\x80' .. '\x9f'}:
      return text[0 .. i].count('\n') + 1

func isWord*(text: string): bool =
  ## Whether a line can hold it as one word.
  text.len > 0 and not text.contains(Whitespace) and text.controlLine == 0

func parts(values: seq[string]): seq[string] =
  ## The values of an option that takes `a,b` and may be repeated.
  for v in values:
    for x in v.split(','):
      if x.strip.len > 0:
        result.add(x.strip)

func argsOf(
    path: seq[string], opts: Table[string, seq[string]], flags: HashSet[string]
): seq[string] =
  ## One form for one meaning: lines that say the same give the same words.
  result = path
  for name in opts.keys.toSeq.sorted:
    for value in opts.getOrDefault(name):
      result.add("--" & name & "=" & value)
  for name in flags.toSeq.sorted:
    result.add("--" & name)

func has*(a: Asked, instance, module: string): bool =
  ## The rule's subject has this instance.
  a.everyone or instance in a.instances or module in a.modules

proc declsIn(c: ModuleContract, option: string): Table[string, seq[byte]] =
  if option == "method": c.names.methods else: c.names.events

proc checkDecls(
    names: NodeNames,
    its: seq[ModuleContract],
    opts: Table[string, seq[string]],
    m: var Meaning,
): seq[Table[string, seq[string]]] =
  ## For each of the contracts `its`: the methods and events of the line that it
  ## has. One that none of them has is a fault.
  result.setLen(its.len)
  for option in DeclOptions:
    let what = if option == "method": "method" else: "event"
    for x in opts.getOrDefault(option):
      if isHex(x, 64):
        let root = hexBytes(x)
        var name = ""
        for c in names.contracts:
          if name.len == 0:
            name = namesOf(root, c.declsIn(option))
        m.wrong.add(
          if name.len > 0:
            form("write --" & option & " " & name & ", not its root")
          else:
            unknown(
              x, "no contract of this build has a " & what & " with the root " & x
            )
        )
        continue
      var found = false
      var other = ""
      for i, c in its:
        let root = c.declsIn(option).getOrDefault(x)
        if x in c.declsIn(option) and root.len == 0:
          m.wrong.add(
            unknown(
              x,
              c.called & " declares \"" & x &
                "\" more than once: write it with its namespace",
            )
          )
          found = true
        elif root.len > 0 and root in c.names.inInterface:
          for y in names.contracts:
            if y.names.root == c.names.inInterface.getOrDefault(root):
              other = y.called
        elif root.len > 0:
          found = true
          result[i].mgetOrPut(option, @[]).add(x)
      if not found:
        m.wrong.add(
          unknown(
            x,
            if other.len > 0:
              what & " \"" & x & "\" belongs to the interface " & other &
                ": write --contract " & other
            else:
              its.mapIt(it.called).listed & (if its.len == 1: " has" else: " have") &
                " no " & what & " \"" & x & "\" in this build",
          )
        )

proc namedAt(
    names: NodeNames, at: string, instances, modules, packages, signers: seq[string]
): seq[Named] =
  ## What a caller asks its own list of packages with.
  for x in instances:
    for (instance, module) in names.unlasting:
      if instance == x:
        result.add(Named(at: at, module: module))
  for x in modules:
    if names.packaged.anyIt(it.module == x):
      result.add(Named(at: at, module: x))
  for x in packages:
    if names.packaged.anyIt(it.package == x):
      result.add(Named(at: at, package: x))
  for x in signers:
    if names.packaged.anyIt(x in it.signers):
      result.add(Named(at: at, signer: x))

const Selectors = ["subject", "provider", "target", "recipient"]

proc namedIn(names: NodeNames, opts: Table[string, seq[string]]): seq[Named] =
  template its(option: string): seq[string] =
    opts.getOrDefault(option).parts

  for at in Selectors:
    result.add(
      names.namedAt(
        at,
        its(at & "-instance") & (if at == "provider": its(at) else: @[]),
        its(at & "-module"),
        its(at & "-package"),
        its(at & "-signer").mapIt(it.toLowerAscii),
      )
    )
  for x in opts.getOrDefault("contract"):
    for c in names.contracts:
      if c.name == x.split(':')[0] or hexOf(c.names.root) == x.toLowerAscii:
        result.add(Named(at: "contract", contract: c.name))
  result = result.deduplicate

proc checkTogether(names: NodeNames, opts: Table[string, seq[string]], m: var Meaning) =
  ## The parts of a selector have to match one package together: the module of one with
  ## the key of another names nobody.
  if names.packaged.len == 0:
    return # `rule` has said that such an option matches nothing.
  for at in Selectors:
    let modules = opts.getOrDefault(at & "-module").parts
    let packages = opts.getOrDefault(at & "-package").parts
    let signers = opts.getOrDefault(at & "-signer").parts
    let all = modules & packages & signers
    if packages.len + signers.len == 0 or m.wrong.anyIt(it.what in all):
      continue
    let fit = names.packaged.filterIt(
      (modules.len == 0 or it.module in modules) and
        (packages.len == 0 or it.package in packages) and
        (signers.len == 0 or it.signers.anyIt(it in signers))
    )
    for x in all:
      if not fit.anyIt(x == it.module or x == it.package or x in it.signers):
        m.wrong.add(
          unknown(
            x,
            names.here & " knows no package that has " & x &
              " and also what the line's other --" & at & " options name",
          )
        )

proc rootsOnly(
    names: NodeNames, root: string, opts: var Table[string, seq[string]], m: var Meaning
) =
  ## A deny on a contract that is given by its root, with roots for all that it names.
  let c = names.contracts.findIt(hexOf(it.names.root) == root)
  for option in DeclOptions:
    if option notin opts:
      continue
    for x in opts[option]:
      if not isHex(x, 64):
        m.wrong.add(
          form(
            "after a root, --" & option & " takes roots too, and \"" & x & "\" is none"
          )
        )
      elif c >= 0 and hexBytes(x) notin names.contracts[c].declsIn(option).values.toSeq:
        m.wrong.add(
          unknown(x, names.contracts[c].called & " has nothing with the root " & x)
        )
    opts[option] = opts[option].mapIt(it.toLowerAscii).deduplicate.sorted
  m.fixed.add("contract")
  m.notes.add(
    "it is for one version of a contract, which the line has by its root" & (
      if c >= 0:
        ". " & names.here & " has it: a line with --contract " &
          names.contracts[c].called & " holds for the next version too"
      else:
        ", and " & names.here & " does not have that one"
    )
  )

proc rule(names: NodeNames, line: Line, m: var Meaning) =
  m.named = names.namedIn(line.opts)
  if line.words.len > 2:
    m.wrong.add(
      form(
        "a rule is written as options here, and \"" & line.words[2] & "\" is not one"
      )
    )
    return
  var opts = line.opts
  var flags = line.flags
  proc one(name, other: string): string =
    opts.getOrDefault(name, opts.getOrDefault(other, @[""]))[0]

  m.kind = one("kind", "effect")
  if m.kind.len == 0:
    m.kind = "allow"
  var scope = one("scope", "scope")
  if scope.len == 0:
    scope = if "admission" in flags: "admission" else: "provider-access"
  holdsRule(line, m.kind, scope, []).isOkOr:
    m.wrong.add(form(error))
    return
  if scope notin ScopeRows.mapIt(it.path):
    return

  template instances(option: string) =
    var now: seq[string]
    for x in opts.getOrDefault(option).parts:
      let short = names.unlasting.findIt(it[0] == x)
      if short >= 0 and names.keepsDenies and m.kind == "deny":
        now.add(x)
        m.fixed.add("instance")
        m.notes.add(
          "the name " & x & " is for this installation alone: --" &
            option.replace("-instance", "-module") & " " & names.unlasting[short][1] &
            " would last"
        )
        continue
      if short >= 0:
        m.wrong.add(
          Fault(
            class: fcInstance,
            what: x,
            text:
              "the name " & x & " is for this installation alone: write --" &
              option.replace("-instance", "-module") & " " & names.unlasting[short][1],
          )
        )
        continue
      let its = names.present(x)
      if its.isErr:
        m.wrong.add(its.error)
        continue
      now.add(its.get)
      if its.get != x and (x, its.get) notin m.renamed:
        m.renamed.add((x, its.get))
    if option in opts:
      opts[option] = @[now.deduplicate.sorted.join(",")]

  for option in InstanceOptions:
    instances(option)
  if scope == "provider-access":
    # `logosctl` takes `--provider` for `--provider-instance` in this scope alone.
    if "provider" in opts:
      opts["provider-instance"] =
        opts.getOrDefault("provider-instance") & opts["provider"]
      opts.del("provider")
      instances("provider-instance")
  for option in ModuleOptions:
    if option in opts:
      for x in opts[option].parts:
        names.hasModule(x).isOkOr:
          m.wrong.add(error)
      opts[option] = @[opts[option].parts.deduplicate.sorted.join(",")]
  template nothing(option: string): string =
    "--" & option & " matches nothing: no module of " & names.here &
      " comes from an installed package, and it has no host group"

  for option in @PackageOptions & @SignerOptions:
    if option notin opts:
      continue
    let its =
      opts[option].parts.mapIt(if option in SignerOptions: it.toLowerAscii else: it)
    opts[option] = @[its.deduplicate.sorted.join(",")]
    if names.packaged.len == 0:
      m.wrong.add(unknown(opts[option][0], nothing(option)))
      continue
    for x in its:
      if option in SignerOptions:
        if not names.packaged.anyIt(x in it.signers):
          m.wrong.add(
            unknown(
              x, names.here & " knows no package that is signed with the key " & x
            )
          )
      elif not names.packaged.anyIt(it.package == x):
        m.wrong.add(unknown(x, names.here & " knows no package \"" & x & "\""))
  names.checkTogether(opts, m)
  if GroupOption in opts:
    m.wrong.add(form(nothing(GroupOption)))
  for option in FileOptions:
    if option in opts:
      m.wrong.add(
        form(
          "leave --" & option & " out: " & names.by & " puts the contract's files in"
        )
      )
  for option in ElsewhereOptions:
    if option in opts:
      m.unchecked.add(
        "not checked: --" & option & " names another Runtime or an address"
      )
      break
  for x in opts.getOrDefault("permission"):
    if "=@" in x:
      m.wrong.add(form("a file has no place in a line: --permission " & x))
  for option in TypedLists:
    if option in opts:
      opts[option] = @[opts[option].parts.deduplicate.sorted.join(",")]
  for option in DeclOptions:
    if option in opts:
      opts[option] = opts[option].parts.deduplicate.sorted

  let actions = opts.getOrDefault("action").parts
  let methods = opts.getOrDefault("method")
  m.asked = Asked(
    scope: scope,
    actions: actions,
    methods: methods,
    events: "event" in opts,
    remote: "remote-runtime" in opts,
    everyone: "subject-any" in flags,
    instances: opts.getOrDefault("subject-instance").parts,
    modules: opts.getOrDefault("subject-module").parts,
  )
  if m.kind in ["allow", "issue"]:
    m.forControl =
      m.asked.has(config.CtlInstance, CtlModule) or
      (scope == "remote-trust" and (actions.len == 0 or "provision" in actions))

  template command(changed: Table[string, seq[string]], contract: seq[string]) =
    block:
      var all = opts
      all.del("contract")
      all.del("effect")
      all["kind"] = @[m.kind]
      for name, values in changed:
        all[name] = values
      for option in DeclOptions:
        if option in all:
          all[option] = @[all[option].join(",")]
      m.commands.add(argsOf(line.words & contract, all, flags))

  let word = opts.getOrDefault("contract", @[""])[0]
  if scope != "provider-access" or
      word in ["", "runtime-control", "capability-authority"]:
    for option in DeclOptions:
      for x in opts.getOrDefault(option):
        if isHex(x, 64):
          let name = block:
            let (rc, ca) = (rcContractInfo(), caContractInfo())
            let root = hexBytes(x)
            var its = ""
            for t in [rc.methods, rc.events, ca.methods, ca.events]:
              for known, r in t:
                if @r == root:
                  its = known
            its
          m.wrong.add(
            form(
              "write the name" & (if name.len > 0: " " & name else: "") &
                ", not the root " & x
            )
          )
    command(
      initTable[string, seq[string]](),
      if word.len > 0:
        @["--contract=" & word]
      else:
        @[],
    )
    return

  if names.keepsDenies and m.kind == "deny" and isHex(word, 64):
    if "include-extends" in flags:
      m.wrong.add(form("--include-extends has no place after a root"))
    names.rootsOnly(word.toLowerAscii, opts, m)
    if m.wrong.len == 0:
      command(initTable[string, seq[string]](), @["--contract=" & word.toLowerAscii])
    return

  var (its, exact) = names.contractsFor(word).valueOr:
    m.wrong.add(error)
    return
  let earlier = names.versions(its[0].name)
  let extends = "include-extends" in flags
  if extends and exact:
    m.wrong.add(
      form(
        "--include-extends goes with a module that provides several versions, and then " &
          "without a version after --contract"
      )
    )
  elif extends and its[0].described.len == 0:
    m.wrong.add(
      form("--include-extends has no place here: write a line for each version")
    )
  if m.kind != "deny":
    if its.len > 1:
      m.current = its[0].name
      if not extends:
        m.notes.add(
          its[0].name & ": " & its[0].version & " alone, its current version (" &
            its[1 .. ^1].mapIt(it.version).listed & " are others)"
        )
    its.setLen(1)
  else:
    # A rule for each version is written here, also for a method that one lacks.
    flags.excl("include-extends")
    if exact and earlier.len > 1:
      let open = earlier.filterIt(it.version != its[0].version)
      m.notes.add(
        "only " & its[0].called & ": " & open.mapIt(it.version).listed & " stay open"
      )

  let decls = names.checkDecls(its, opts, m)
  # The provider must have the contract.
  proc offers(module: string): bool =
    if its.anyIt(it.name == module):
      return true
    for c in names.versions(module):
      for root in c.names.inInterface.values:
        if its.anyIt(it.names.root == root):
          return true

  let wanted = its[0].name
  func noContract(x: string): Fault =
    unknown(x, x & " does not provide " & wanted)

  let having =
    names.instances.mapIt((it.present, it.module)) & names.others & names.unlasting &
    names.packaged.mapIt((it.module, it.module))
  for option in ["provider-instance", "provider-module"]:
    for x in opts.getOrDefault(option).parts:
      let i = having.findIt(x in [it[0], it[1]])
      if i >= 0 and not offers(having[i][1]) or
          i < 0 and SystemInstances.anyIt(x in [it[0], it[1]]):
        m.wrong.add(noContract(x))
  for x in opts.getOrDefault("provider-package").parts:
    let modules = names.packaged.filterIt(it.package == x)
    if modules.len > 0 and not modules.anyIt(offers(it.module)):
      m.wrong.add(noContract(x))
  if m.wrong.len > 0:
    return

  m.asked.contract = its[0].name
  let given = DeclOptions.filterIt(it in opts)
  var without: seq[string]
  for i, c in its:
    var changed: Table[string, seq[string]]
    for option in given:
      changed[option] = decls[i].getOrDefault(option)
    let empty = given.filterIt(changed[it].len == 0)
    if empty.len > 0:
      if empty.len < given.len:
        # A list that is left out means all of them.
        m.wrong.add(
          unknown(
            opts[empty[0]].join(","),
            c.called & " has nothing that --" & empty[0] &
              " names: write the methods and the events in a line each",
          )
        )
        continue
      without.add(c.version)
      continue
    for option in given:
      let lacks = opts[option].filterIt(it notin changed[option])
      if lacks.len > 0:
        m.notes.add(c.called & " has no " & lacks.listed)
    if c.byRoot:
      for option, its in changed.mpairs:
        its = its.mapIt(hexOf(c.declsIn(option).getOrDefault(it)))
      command(changed, @["--contract=" & hexOf(c.names.root)])
    elif extends and m.kind != "deny":
      command(changed, @["--contract=@" & c.described])
    else:
      command(changed, c.args)
  if its.len > 1:
    let has = its.filterIt(it.version notin without)
    m.notes.add(
      its[0].name & ": " & has.mapIt(it.version).listed &
        (if without.len > 0: " (" & without.listed & " has none of it)"
        else: "")
    )

proc leaves(prefix: string, j: JsonNode, into: var seq[string]) =
  if j.kind == JObject and j.len > 0:
    for k, v in j:
      leaves((if prefix.len > 0: prefix & "." else: "") & k, v, into)
  else:
    into.add(prefix)

const SettingForm = "a setting is --set KEY=VALUE, --unset KEY or --patch-json JSON"

proc setting(names: NodeNames, line: Line, m: var Meaning) =
  if line.words.len < 4:
    m.wrong.add(form("say which instance the setting is for"))
    return
  if line.words.len > 4:
    m.wrong.add(form("a file or a further word has no place in a line"))
    return
  var its = line.words[3]
  let i = names.instances.findIt(generation(it.base, its) > 0)
  let now = names.present(its)
  if now.isErr:
    m.wrong.add(now.error)
  elif i < 0:
    m.wrong.add(unknown(its, its & " has no configuration that a line can set"))
  else:
    if now.get != its:
      m.renamed.add((its, now.get))
    its = now.get
  for name in line.givenNames:
    if name notin ["set", "unset", "patch-json"]:
      m.wrong.add(
        form(
          "--" & (if name == "value-json": "json" else: name) &
            " has no place in this file: " & SettingForm
        )
      )
  m.keys.add(line.opts.getOrDefault("unset"))
  for x in line.opts.getOrDefault("set"):
    m.keys.add(x.split('=')[0])
  for x in line.opts.getOrDefault("patch-json"):
    try:
      leaves("", parseJson(x), m.keys)
    except CatchableError as e:
      m.wrong.add(form("--patch-json: " & e.msg))
  if line.givenNames.len == 0:
    m.wrong.add(form("it sets nothing: " & SettingForm))
  if m.wrong.len == 0:
    m.commands.add(argsOf(line.words[0 .. 2] & @[its], line.opts, line.flags))

const
  SettingOptions = ["--set", "--unset", "--patch-json"]
    ## those that a line of the file takes
  OnlyThese =
    "this file takes \"" & AddRule & "\" and \"" & ModuleConfig & "\", nothing else"

proc meaningOf*(line: Line, names: NodeNames): Meaning =
  ## What a command gives in this build and node, or what is wrong with it.
  if line.path notin [AddRule, ModuleConfig]:
    result.wrong.add(form(OnlyThese))
    return
  for name in line.opts.keys.toSeq & line.flags.toSeq:
    if name in GlobalOptions or name in NotInTheFile:
      result.wrong.add(form("--" & name & " has no place in this file"))
  if result.wrong.len > 0:
    return
  if line.path == AddRule:
    names.rule(line, result)
  else:
    names.setting(line, result)

func isRule(words: openArray[string]): bool =
  words.len >= 2 and words[0 .. 1].join(" ") == AddRule

func isSetting(words: openArray[string]): bool =
  words.len >= 3 and words[0 .. 2].join(" ") == ModuleConfig

func optionOf(word: string): (string, int) =
  ## An option's name, and where a value that is attached to it begins; 0: none is.
  let stop = word.find({'=', ':'})
  if stop < 0:
    (word, 0)
  else:
    (word[0 ..< stop], stop + 1)

func plain(word: string): bool =
  ## It can be the name of an instance, or a setting's key.
  word.len > 0 and word[0] != '-' and
    word.allCharsInSet(Letters + Digits + {'_', '-', '.'})

func holdsSetting(words: openArray[string]): bool =
  ## A setting stands in the line, as one does behind a rule whose line break is lost.
  for i in 0 .. words.high:
    if optionOf(words[i])[0] in @SettingOptions & "--json" or words[i .. ^1].isSetting:
      return true

type Word = object ## Of a rule's line.
  shown: string
  fault: string

const RuleValues = block:
  ## The options of a rule that have a value. It may be shown.
  var its: seq[string]
  for r in @RuleRows & @ScopeRows:
    its.add(r.one & r.many)
  its

func takesValue(option: string): bool =
  option in RuleValues or option in ["session-dir", "timeout"] or
    Rows.anyIt(option in it.one or option in it.many)

func ruleWords(words: openArray[string]): seq[Word] =
  ## The words of a rule's line, as `logosctl`'s parser takes them. What it does not
  ## read is named by its place alone: it can be a piece of something that was pasted.
  for w in words[0 .. 1]:
    result.add(Word(shown: w))
  var i = 2
  while i < words.len:
    let (name, start) = optionOf(words[i])
    let option = name.substr(2)
    var w = Word(shown: "…")
    if not name.startsWith("--"):
      w.fault =
        "a rule is written as options here, and word " & $(i + 1) & " belongs to none"
    elif option notin optionNames():
      w.fault = "word " & $(i + 1) & " is no option that logosctl knows"
    else:
      let known = option in RuleValues
      w.shown =
        if start == 0 or known:
          words[i]
        else:
          words[i][0 ..< start] & "…"
      if start == 0 and option.takesValue:
        if i == words.high or words[i + 1].startsWith("--"):
          w.fault = name & " has no value"
        else:
          inc i
          result.add(w)
          w = Word(shown: (if known: words[i] else: "…"))
    result.add(w)
    inc i

func isKept(words: openArray[string]): bool =
  words.len > 0 and words[0] == KeptRule

proc keptRule(words: openArray[string]): Result[seq[byte], string] =
  ## The rule of a `KeptRule` line: one deny rule with one scope at most, in the form
  ## that a policy has it in.
  if words.len != 2:
    return err(KeptRule & " takes one word, the rule in hex")
  if words[1].len > 2 * MaxKeptBytes:
    return
      err("the rule after " & KeptRule & " is larger than " & $MaxKeptBytes & " bytes")
  if not words[1].allCharsInSet({'0' .. '9', 'a' .. 'f'}):
    return err("the word after " & KeptRule & " is not hex in lower case")
  let bytes = hex.fromHex(words[1]).valueOr:
    return err("the word after " & KeptRule & " is not hex")
  let rule = decode(LcnApRule, bytes).valueOr:
    return err("what stands after " & KeptRule & " is no rule of a policy")
  if encodeCbor(toCbor(rule)) != bytes:
    return err("what stands after " & KeptRule & " is not in the form of a policy")
  if rule.kind != LcnApRuleKind.lcn_Ap_deny:
    return err(KeptRule & " is for a deny rule alone")
  if rule.arm_lcn_Ap_deny.scopes.len > 1:
    return err(KeptRule & " takes a rule with one scope")
  ok(bytes)

proc texts(v: CborValue, key: string): seq[string] =
  let xs = v.lookup(key)
  if xs.isSome and xs.get.kind == ckArray:
    for x in xs.get.items:
      if x.kind == ckText:
        result.add(x.text)

proc keptMeaning(names: NodeNames, rule: seq[byte]): Meaning =
  ## What a kept rule is about comes from its bytes: nothing holds the comment above
  ## the line to them. What the table lacks is no fault here.
  var its = Meaning(kind: "deny", kept: rule)
  let r = decodeCbor(rule).valueOr:
    return its
  proc selector(at: string, v: Opt[CborValue]) =
    if v.isNone or v.get.kind != ckMap:
      return
    let instances = v.get.texts("instances")
    var signers: seq[string]
    let keys = v.get.lookup("signers")
    if keys.isSome and keys.get.kind == ckArray:
      signers = keys.get.items.filterIt(it.kind == ckBytes).mapIt(hexOf(it.bytes))
    its.named.add(
      names.namedAt(
        at, instances, v.get.texts("modules"), v.get.texts("packages"), signers
      )
    )
    if instances.anyIt(names.present(it).get("") != it):
      its.fixed.add("instance")

  selector("subject", r.lookup("subject"))
  for scope in r.lookup("scopes").get(cborArray(@[])).items:
    selector("provider", scope.lookup("providers"))
    selector("target", scope.lookup("targets"))
    let contract = scope.lookup("contract")
    if contract.isSome and contract.get.kind == ckMap:
      let root = contract.get.lookup("schema_root")
      its.fixed.add("contract")
      for c in names.contracts:
        if root.isSome and root.get.kind == ckBytes and root.get.bytes == c.names.root:
          its.named.add(Named(at: "contract", contract: c.name))
  its.named = its.named.deduplicate
  its.fixed = its.fixed.deduplicate.sorted
  its

func wordFault(words: openArray[string]): Opt[string] =
  ## What is wrong with the words of a line that is not a rule alone. Said here
  ## since `logosctl`'s parser repeats the word that it does not read, and a word of a
  ## setting can be part of a value, which can be secret.
  if words.isRule:
    return Opt.some("a rule and a setting have a line each, and this one has both")
  if not words.isSetting:
    return Opt.some(OnlyThese)
  if words.len < 4 or not words[3].plain:
    return Opt.some(
      "say which instance the setting is for, right after \"" & ModuleConfig & "\""
    )
  var i = 4
  while i < words.len:
    let (name, start) = optionOf(words[i])
    if words[i][0] == '@':
      return Opt.some("a file has no place in a line")
    if not words[i].startsWith("--"):
      return Opt.some(
        "a word there belongs to no option. Words are split at blanks, so a value has " &
          "none: write JSON without blanks between its parts, and \\u0020 for a blank " &
          "in a text, as in --set some.key=\"two\\u0020words\""
      )
    if name notin SettingOptions:
      let known = name.substr(2) in optionNames()
      return Opt.some(
        (if known: name & " has no place in this file" else: "an option is unknown") &
          ": " & SettingForm
      )
    if start == 0:
      inc i
      if i == words.len or words[i].startsWith("--"):
        return Opt.some(name & " has no value")
    let value = words[i].substr(start)
    if name == "--set" and value.find('=') < 1:
      return Opt.some("--set takes KEY=VALUE")
    if name == "--set" and not value[0 ..< value.find('=')].plain:
      return Opt.some(
        "a key after --set is names with dots between them. For JSON there is " &
          "--patch-json JSON"
      )
    if name == "--unset" and not value.plain:
      return Opt.some("--unset takes a key, names with dots between them")
    inc i

proc meaningOf*(text: string, names: NodeNames): Meaning =
  ## The same of a line of the file.
  let words = text.splitWhitespace
  for w in words:
    if w[0] == '\'' or w[^1] == '\'':
      result.wrong.add(
        form("quotes are not read here: words are split at blanks. Leave them out")
      )
      return
  if not words.isRule or words.holdsSetting:
    if words.isKept and names.keepsDenies:
      let rule = keptRule(words)
      if rule.isErr:
        result.wrong.add(form(rule.error))
        return
      return names.keptMeaning(rule.get)
    let fault =
      if names.settings:
        wordFault(words)
      elif words.isRule:
        Opt.some("a setting has no place in this file, and this line has one")
      else:
        Opt.some(
          "this file takes \"" & AddRule & "\"" &
            (if names.keepsDenies: " and \"" & KeptRule & "\"" else: "") &
            ", nothing else"
        )
    if fault.isSome:
      result.wrong.add(form(fault.get))
      return
  else:
    for w in ruleWords(words):
      if w.fault.len > 0:
        result.wrong.add(form(w.fault))
        return
  let line = parseLine(words).valueOr:
    result.wrong.add(form(error))
    return
  result = meaningOf(line, names)
  result.fixed = result.fixed.deduplicate.sorted

proc isRuleAlone*(text: string): bool =
  ## The line is a rule and nothing else, so all of it may be shown.
  let words = text.splitWhitespace
  if words.isKept:
    return keptRule(words).isOk
  words.isRule and not words.holdsSetting and ruleWords(words).mapIt(it.shown) == words

proc oneForm*(text: string): string =
  ## A rule's line as `logosctl` reads it: the same text for lines that differ in the
  ## order of their options and of a list, in `=` or a blank before a value.
  let words = text.splitWhitespace
  result = words.join(" ")
  if not words.isRule:
    return
  var line = parseLine(words).valueOr:
    return
  for name, values in line.opts.mpairs:
    if name in InstanceOptions or name in ModuleOptions or name in PackageOptions or
        name in SignerOptions or name in DeclOptions or name in TypedLists:
      if name in SignerOptions:
        values = values.mapIt(it.toLowerAscii)
      values = @[values.parts.deduplicate.sorted.join(",")]
  result = argsOf(line.words, line.opts, line.flags).join(" ")

func visible(text: string): string =
  ## Without the control characters that `controlLine` finds.
  var i = 0
  while i < text.len:
    let wide = text[i] == '\xc2' and i < text.high and text[i + 1] in {'\x80' .. '\x9f'}
    result.add(
      if wide or text[i] < ' ' or text[i] == '\x7f':
        '?'
      else:
        text[i]
    )
    i += (if wide: 2 else: 1)

proc said*(text: string): string =
  ## A line as it may be shown. A setting's values can be secret, and a line that is
  ## at fault has them anywhere: of all that is not a rule alone only the command, the
  ## instance, the names of options and the keys of `--set` and `--unset` are shown. A
  ## rule at fault has all but the words that nothing reads. A kept rule is shown as its
  ## bytes say it.
  let words = text.splitWhitespace
  if words.isKept:
    let rule = decodeCbor(keptRule(words).get(@[]))
    return KeptRule & " " & (if rule.isOk: visible(toDiag(rule.get)) else: "…")
  if text.isRuleAlone:
    return text
  func joined(shown: seq[string]): string =
    for w in shown:
      if w != "…" or not result.endsWith("…"):
        result.add((if result.len > 0: " " else: "") & w)

  if words.isRule and not words.holdsSetting:
    return joined(ruleWords(words).mapIt(it.shown))
  let command = (if words.isRule: AddRule else: ModuleConfig).splitWhitespace
  func keyAt(word: string, start: int): string =
    ## The key and its `=`, when it is one.
    let eq = word.find('=', start)
    if eq > start and word[start ..< eq].plain:
      word[start .. eq]
    else:
      ""
  func removedAt(word: string, start: int): string =
    ## A key to remove, when it is one.
    if word.substr(start).plain:
      word.substr(start)
    else:
      "…"
  var shown: seq[string]
  var waits = "" ## the word before, when it was an option that is followed by a key
  for i, w in words:
    let (name, start) = optionOf(w)
    var its = "…"
    if i < command.len and w == command[i] or
        i == command.len and words.isSetting and w.plain:
      its = w
    elif waits.len == 0 and name.startsWith("--") and name.substr(2) in optionNames():
      its = name
      if start > 0:
        its = w[0 ..< start] & "…"
        if name == "--set":
          its = w[0 ..< start] & keyAt(w, start) & "…"
        elif name == "--unset":
          its = w[0 ..< start] & removedAt(w, start)
    elif waits == "--set":
      its = keyAt(w, 0) & "…"
    elif waits == "--unset":
      its = removedAt(w, 0)
    waits = if waits.len == 0 and w in ["--set", "--unset"]: w else: ""
    shown.add(its)
  joined(shown)

proc hushed*(message, text: string): string =
  ## `logosctl`'s message about a line, without the values of a setting.
  result = message
  let line = parseLine(text.splitWhitespace).valueOr:
    return
  if line.path != ModuleConfig:
    return
  var values: seq[string]
  proc scalars(j: JsonNode) =
    case j.kind
    of JObject:
      for x in j.fields.values:
        scalars(x)
    of JArray:
      for x in j.elems:
        scalars(x)
    of JString:
      values.add(j.str)
    else:
      values.add($j)

  let sets = line.opts.getOrDefault("set").mapIt(it.substr(it.find('=') + 1))
  for x in sets & line.opts.getOrDefault("patch-json"):
    values.add(x)
    try:
      scalars(parseJson(x))
    except CatchableError:
      discard
  # A short one says little, and it can be part of any word.
  for x in values.filterIt(it.len > 3).sortedByIt(-it.len):
    result = result.replace(x, "…")

proc movedTo*(m: Meaning, before, now: NodeNames): Opt[string] =
  ## Where an allow or an issue rule means another version of a contract in `now`
  ## than it did in `before`: a method there can do something else.
  if m.current.len == 0:
    return
  let (old, new) = (before.versions(m.current), now.versions(m.current))
  if new.len > 0 and m.current in before.unread:
    return Opt.some(
      "it allows " & new[0].called & ". Whether it allowed another version before is " &
        "not known: the package that ran cannot be read any more"
    )
  if old.len == 0 or new.len == 0 or old[0].names.root == new[0].names.root:
    return
  Opt.some(
    "it allows " & new[0].called & " now, and allowed " & old[0].called & (
      if new.anyIt(it.names.root == old[0].names.root):
        ". To keep that one, write --contract " & old[0].called
      else:
        ", which this build does not have"
    )
  )

# From a rule to a line -------------------------------------------------------------------

proc selector(
    v: CborValue, prefix, everyone: string, words: var seq[string]
): Result[void, string] =
  if v.kind != ckMap:
    return err("a selector that is no map")
  if v.entries.len == 0:
    words.add(everyone)
  for (k, xs) in v.entries:
    case k.text
    of "instances", "modules", "packages", "runtimes":
      let its = v.texts(k.text)
      if its.len == 0:
        return err("an empty list of " & k.text)
      words.add(["--" & prefix & "-" & k.text[0 ..^ 2], its.sorted.join(",")])
    of "signers":
      words.add(["--" & prefix & "-signer", xs.items.mapIt(hexOf(it.bytes)).join(",")])
    of "admission":
      words.add("--" & prefix & "-admission")
    else:
      return err("a selector with " & k.text)
  ok()

proc scopeWords(
    p: CborValue,
    contracts: openArray[ModuleContract],
    here: string,
    roots: bool,
    words: var seq[string],
): Result[(string, string), string] =
  ## The options of a scope; and the module and version of its contract.
  template need(xs: seq[string], what: string): seq[string] =
    if xs.len == 0:
      return err("an empty list of " & what)
    xs

  let kind = p.lookup("kind").get(cbor("")).text
  var contract = ("", "")
  if kind != "provider-access":
    words.add(["--scope", kind])
  for name in ["actions", "modes", "placements"]:
    if p.lookup(name).isSome:
      words.add(["--" & name[0 ..^ 2], need(p.texts(name), name).sorted.join(",")])
  case kind
  of "provider-access":
    let c = p.lookup("contract").get(cbor(""))
    var its: ModuleContract
    if c.kind == ckText:
      words.add(["--contract", c.text])
    else:
      let root = c.lookup("schema_root").get(cbor(newSeq[byte]())).bytes
      for x in contracts:
        if x.names.root == root:
          its = x
      if its.name.len > 0:
        contract = (its.name, its.version)
        words.add(["--contract", its.called])
      elif roots:
        words.add(["--contract", hexOf(root)])
      else:
        return
          err("the contract " & hexOf(root) & ", which no module of " & here & " has")
    let access = p.lookup("access")
    if access.isSome:
      for (list, option) in {
        "methods": "method",
        "publish_events": "publish-event",
        "subscribe_events": "subscribe-event",
      }:
        let xs = access.get.lookup(list)
        if xs.isNone:
          continue
        var named: seq[string]
        for x in xs.get.items:
          if x.kind == ckText:
            named.add(x.text)
            continue
          let name =
            if its.name.len == 0:
              hexOf(x.bytes)
            else:
              namesOf(x.bytes, its.declsIn(option))
          if name.len == 0:
            return err("a " & option & " that " & its.called & " does not have")
          named.add(name)
        words.add(["--" & option, need(named, option & "s").sorted.join(",")])
    if p.lookup("providers").isSome:
      ?selector(p.lookup("providers").get, "provider", "", words)
  of "runtime-control":
    for (list, option) in {"methods": "method", "events": "event"}:
      if p.lookup(list).isSome:
        words.add(["--" & option, need(p.texts(list), option & "s").sorted.join(",")])
    if p.lookup("runtimes").isSome:
      words.add(["--remote-runtime", need(p.texts("runtimes"), "runtimes").join(",")])
    if p.lookup("targets").isSome:
      ?selector(p.lookup("targets").get, "target", "", words)
  of "module-execution":
    if p.lookup("host_groups").isSome:
      words.add(["--host-group", need(p.texts("host_groups"), "groups").join(",")])
    ?selector(p.lookup("targets").get(cborMap()), "target", "--target-any", words)
  of "remote-trust":
    for (key, option) in {"remote_runtime": "remote-runtime", "profile": "profile"}:
      if p.lookup(key).isSome:
        words.add(["--" & option, p.lookup(key).get.text])
  else:
    return err("a scope of the kind " & kind)
  ok(contract)

type RuleLine* = object ## A rule with one scope, as a line.
  text*: string
  module*, version*: string ## of its contract

proc lineOf*(
    r: CborValue, contracts: openArray[ModuleContract], here: string, roots = false
): Result[RuleLine, string] =
  ## The line that gives the rule `r`, which has one scope at most. The caller runs
  ## it and compares: what no option says is not seen here. With `roots` a deny on a
  ## contract that `contracts` lacks gets its roots.
  let kind = r.lookup("kind").get(cbor("")).text
  var words = @["policy", "add-rule", "--kind", kind]
  if r.lookup("code").isSome:
    words.add(["--deny-code", r.lookup("code").get.text])
  ?selector(r.lookup("subject").get(cborMap()), "subject", "--subject-any", words)
  var line: RuleLine
  proc targets(v: Opt[CborValue], prefix: string): Result[void, string] =
    if v.isNone:
      return ok()
    if v.get.kind != ckText:
      return selector(v.get, prefix, "--" & prefix & "-any", words)
    if prefix == "recipient":
      if v.get.text != "self":
        return err("the recipients " & v.get.text)
      words.add("--recipient-self")
    else:
      words.add(["--target-literal", v.get.text])
    ok()

  case kind
  of "allow", "deny", "issue":
    if kind == "issue":
      ?targets(r.lookup("targets"), "recipient")
      let most = r.lookup("max_validity_ms")
      words.add(
        [
          "--ttl",
          if most.isSome:
            $most.get.uint & "ms"
          else:
            "any",
        ]
      )
    let scopes = r.lookup("scopes").get(cborArray(@[]))
    if scopes.items.len != 1:
      return err($scopes.items.len & " scopes")
    (line.module, line.version) =
      ?scopeWords(scopes.items[0], contracts, here, roots and kind == "deny", words)
  of "revoke":
    ?targets(r.lookup("targets"), "target")
  of "inspect":
    if r.lookup("grants").isSome:
      words.add("--inspect-grants")
    if r.lookup("audit").isSome:
      words.add("--inspect-audit")
    if r.lookup("policy_changes").isSome:
      words.add("--inspect-policy-changes")
    ?targets(
      if r.lookup("grants").isSome:
        r.lookup("grants")
      else:
        r.lookup("audit"),
      "target",
    )
  else:
    return err("a rule of the kind " & kind)
  if not words.allIt(it.isWord):
    return err("a word that a line cannot hold")
  line.text = words.join(" ")
  ok(line)

proc inVersion*(line: RuleLine, contract: string): string =
  ## `line` for another version of its contract, or for all of them.
  var words = line.text.splitWhitespace
  words[words.find("--contract") + 1] = contract
  words.join(" ")

# The file --------------------------------------------------------------------------------

proc checkText(path, text: string): Result[void, string] =
  ## [IMPL] UTF-16 has words of its own: Windows PowerShell 5 writes it with `>`, and
  ## appends it with `>>` to a file that is not.
  if text.startsWith("\xFF\xFE") or text.startsWith("\xFE\xFF"):
    return err(path & " is UTF-16: save it as UTF-8")
  let line = text.controlLine
  if line == 0:
    return ok()
  if '\0' in text.split('\n')[line - 1]:
    return err(
      path & ": line " & $line &
        " is UTF-16, which some programs append: write it again as UTF-8"
    )
  err(path & ": line " & $line & " holds a control character")

when defined(posix):
  var O_NOFOLLOW {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
    # `std/posix` does not have it.

  proc checkRights(path: string, st: Stat, here: string): Result[void, string] =
    if not S_ISREG(st.st_mode):
      return err(path & " is not a regular file")
    if st.st_uid != geteuid():
      return err(
        path & " belongs to another user. It has to be yours: it gives rights on " & here
      )
    if (st.st_mode.int and 0o7777) != 0o600:
      return err(
        path &
          " can be read or changed by others, or is not yours to change (its rights are " &
          toOct(st.st_mode.int and 0o7777, 4) & "). Run: chmod 600 " & quoteShell(path)
      )
    ok()

  proc checkPlace(path: string): Result[void, string] =
    ## Who can write into the file's directory can replace it.
    let dir = path.parentDir
    var st: Stat
    if lstat(cstring(dir), st) != 0:
      return err(dir & ": " & $strerror(errno))
    if S_ISLNK(st.st_mode):
      return err(dir & " is a symbolic link: it has to be a directory of yours")
    if not S_ISDIR(st.st_mode):
      return err(dir & " is not a directory")
    if st.st_uid != geteuid() or (st.st_mode.int and 0o022) != 0:
      return err(
        dir & " can be changed by others, and with it " & path.extractFilename &
          ". Run: chmod 700 " & quoteShell(dir)
      )
    ok()

  proc readOwn*(path, here: string): Result[Opt[string], string] =
    ## The file's text; none when there is no file.
    ?checkPlace(path)
    let fd =
      posix.open(cstring(path), O_RDONLY or O_NOFOLLOW or O_NONBLOCK or O_CLOEXEC)
    if fd < 0:
      let e = errno
      if e == ENOENT:
        return ok(Opt.none(string))
      if e == ELOOP:
        return err(path & " is a symbolic link: it has to be a regular file of yours")
      return err(path & " cannot be opened: " & $strerror(e))
    defer:
      discard posix.close(fd)
    var st: Stat
    if fstat(fd, st) != 0:
      return err(path & ": " & $strerror(errno))
    ?checkRights(path, st, here)
    if st.st_size > MaxOwnBytes:
      return err(path & " is larger than " & $MaxOwnBytes & " bytes")
    var text = ""
    var buf = newString(65_536)
    while true:
      let r = posix.read(fd, addr buf[0], buf.len)
      if r < 0:
        if errno == EINTR:
          continue
        return err(path & " cannot be read: " & $strerror(errno))
      if r == 0:
        break
      text.add(buf[0 ..< r])
      if text.len > MaxOwnBytes:
        return err(path & " is larger than " & $MaxOwnBytes & " bytes")
    ?checkText(path, text)
    ok(Opt.some(text))

  proc writeOwn*(path, text: string): Result[void, string] =
    ## A new file with the same rights, renamed over the old one: a reader finds the
    ## old text or the new one.
    ?checkPlace(path)
    writeAtomic(
      path.parentDir, path.extractFilename, text.toOpenArrayByte(0, text.high)
    )

elif defined(windows):
  proc checkPlace(path: string): Result[void, string] =
    ## [IMPL] The file's directory gives nobody else a right, and nothing that is made in
    ## it does: core's check of a private directory. So a file that any program of the
    ## user's makes there is private from its first moment, and `icacls /reset` gives
    ## that back to one that was moved there with another list. Nobody else is whoever is
    ## not this account, SYSTEM, Administrators or TrustedInstaller.
    let dir = path.parentDir
    if dir.len < 3 or dir[0] notin Letters or dir[1] != ':' or dir[2] notin {'\\', '/'}:
      return err(path & " has to begin with a drive, as in C:\\Users")
    winCheckNoReparseDir(dir).isOkOr:
      return err(error & ". It has to be a directory of yours")
    if not winOwnerTrusted(dir):
      return err(dir & " belongs to another user. It has to be yours")
    var why: array[512, char]
    if winCheckPrivateDir(cstring(dir), addr why[0], cint(why.len)) < 0:
      let sid = ?winSelfSid()
      return err(
        dir & " can be read or changed by others, and with it " & path.extractFilename &
          " (" & $cast[cstring](addr why[0]) & "). Run: icacls \"" & dir &
          "\" /reset and after it: icacls \"" & dir & "\" /inheritance:r /grant:r \"*" &
          sid & ":(OI)(CI)F\""
      )
    ok()

  proc checkAbove(path: string): Result[void, string] =
    ## [IMPL] Nobody else can change where the path leads, whatever list the directory
    ## itself has: the owner and the list are asked by the path, and they have to be
    ## those of the file that is read. Asked where there is a file to read or to write,
    ## so a person without one starts also below a junction of their own.
    let dir = path.parentDir
    var why: array[512, char]
    if winCheckVolume(cstring(dir), addr why[0], cint(why.len)) < 0:
      return err(
        dir & " has to be on a drive of this computer that keeps rights, as NTFS does (" &
          $cast[cstring](addr why[0]) & ")"
      )
    if winCheckAncestors(cstring(dir), 1'i32, addr why[0], cint(why.len)) < 0:
      let link = winLinkAbove(dir)
      if link.isSome:
        let real = winFinalPath(dir).valueOr:
          return
            err(dir & " lies below " & link.get & ", a junction or a symbolic link")
        return err(
          dir & " lies below " & link.get & ", a junction or a symbolic link, which can " &
            "be turned to another folder. Use the real folder in its place: " & real
        )
      return err(
        "a folder above " & dir &
          " can be changed by others, or cannot be checked, and with it " &
          path.extractFilename & " (" & $cast[cstring](addr why[0]) &
          "). It has to lie below folders that nobody else can change, as those of " &
          "your profile are"
      )
    ok()

  proc checkRights(path, here: string): Result[void, string] =
    const Look = ". Look at what it says. Then "
    if not winOwnerTrusted(path):
      return err(
        path & " belongs to another user. It has to be yours: it gives rights on " & here &
          Look & "make a copy of it in the same folder, delete the first and give the " &
          "copy its name"
      )
    checkPrivateFile(path).isOkOr:
      return err(
        path & " can be read or changed by others (" & error & ")" & Look &
          "run: icacls \"" & path & "\" /reset"
      )
    ok()

  proc readOwn*(path, here: string): Result[Opt[string], string] =
    ## The file's text; none when there is no file.
    ?checkPlace(path)
    let there = winEntry(path).valueOr:
      return err(path & " cannot be looked at: Windows error " & $error)
    if not there:
      return ok(Opt.none(string))
    ?checkAbove(path)
    let h = winOpenRegularNoReparse(path).valueOr:
      if winHeldOpen(path):
        return err(path & " is open in another program: close it there")
      return err(error & ". It has to be a regular file of yours")
    defer:
      discard closeHandle(h)
    # Nobody can replace the file while it is open here, nor a folder above it, so the
    # path is still this one.
    ?checkRights(path, here)
    var text = ""
    var buf = newString(65_536)
    while true:
      let r = winReadRaw(h, addr buf[0], buf.len).valueOr:
        return err(path & " cannot be read: Windows error " & $error)
      if r == 0:
        break
      text.add(buf[0 ..< r])
      if text.len > MaxOwnBytes:
        return err(path & " is larger than " & $MaxOwnBytes & " bytes")
    ?checkText(path, text)
    ok(Opt.some(text))

  proc writeOwn*(path, text: string): Result[void, string] =
    ## A new file, renamed over the old one. It has the rights that its directory gives.
    ?checkPlace(path)
    ?checkAbove(path)
    writeAtomic(
      path.parentDir, path.extractFilename, text.toOpenArrayByte(0, text.high)
    ).isOkOr:
      if winHeldOpen(path, replacing = true):
        return err("it is open in another program. Close it there")
      return err(error)
    ok()

proc appended*(before, added: string): string =
  ## `before` as it is, byte by byte, and `added` after it, between empty lines: a line
  ## that somebody appends does not stand under the caller's comment.
  result = before
  while result.len > 0 and not result.endsWith("\n\n"):
    result.add("\n")
  result.add(added & "\n")
