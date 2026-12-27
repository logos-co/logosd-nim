## `own-rules-reader`: `ownrules.nim` as a program, for a caller that is not written in
## Nim [IMPL-DECISION G1426]. It reads a person's own rules for a Runtime, says for each
## line what it names and which `logosctl` words it gives, and turns a rule into a line.
## It runs no program and opens no session.
##
## `own-rules-reader contracts|read|lines|add`: one JSON object on stdin, one on stdout.
## `docs/OWN-RULES-READER.md` has the form.
##
## Exit codes: 0 an answer (faults of lines are one), 2 the call or its table is wrong,
## 3 the file cannot be used, 4 (`add`) the file is another than the one that was read.

import std/[algorithm, json, os, sequtils, strutils, tables]
from std/unicode import validateUtf8
import results
import bearssl/hash
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import ./logos_daemon/[ctlhelpers, daemon_config_types, ownrules]

const
  Form = 1
  MostInput = 4_194_304
  MostContracts = 256
  Taken = "taken over by " ## A block of the caller's begins with it, as a comment.

type
  Refused = object of CatchableError ## An answer with another exit code than 0.
    code: int

  Failure = enum
    WrongCall = 2
    WrongFile = 3
    OtherFile = 4

proc refuse(why: Failure, text: string) {.noreturn.} =
  let e = newException(Refused, text)
  e.code = ord(why)
  raise e

# The input -------------------------------------------------------------------------------

type At = object ## A value of the input and its place there, for a message.
  j: JsonNode
  place: string

proc wrong(a: At, what: string) {.noreturn.} =
  refuse(WrongCall, (if a.place.len > 0: a.place else: "the input") & " " & what)

proc fields(a: At, names: openArray[string]) =
  ## Every one of them, and no other: a caller of a newer form finds out.
  if a.j.kind != JObject:
    a.wrong("is no object")
  for name in names:
    if name notin a.j:
      a.wrong("has no \"" & name & "\"")
  for name in a.j.keys:
    if name notin names:
      a.wrong("has the field \"" & name & "\", which this form does not know")

proc `[]`(a: At, name: string): At =
  At(j: a.j[name], place: a.place & (if a.place.len > 0: "." else: "") & name)

proc text(a: At): string =
  if a.j.kind != JString:
    a.wrong("is no text")
  a.j.str

proc word(a: At): string =
  ## A name that a line can have as a part of an option's value.
  result = a.text
  if not result.isWord or result[0] in {'-', '@'} or result.contains({',', ':', '='}):
    a.wrong("is no name that a line can hold")

proc textOrNone(a: At): Opt[string] =
  if a.j.kind == JNull:
    Opt.none(string)
  else:
    Opt.some(a.text)

proc items(a: At): seq[At] =
  if a.j.kind != JArray:
    a.wrong("is no list")
  for i, x in a.j.elems:
    result.add(At(j: x, place: a.place & "[" & $i & "]"))

proc yes(a: At): bool =
  if a.j.kind != JBool:
    a.wrong("is neither true nor false")
  a.j.bval

proc bytes(a: At, count = 0): seq[byte] =
  result = hex.fromHex(a.text).valueOr:
    a.wrong("is not hex")
  if count > 0 and result.len != count:
    a.wrong("is not " & $(count * 2) & " hex digits")

proc hexOf(b: openArray[byte]): string =
  hex.toHex(b).toLowerAscii

proc digest(text: string): string =
  var ctx: Sha256Context
  ctx.sha256Init()
  if text.len > 0:
    ctx.sha256Update(unsafeAddr text[0], csize_t(text.len))
  var its: array[32, byte]
  ctx.sha256Out(addr its[0])
  hexOf(its)

# The table -------------------------------------------------------------------------------

proc roots(a: At): Table[string, seq[byte]] =
  if a.j.kind != JObject:
    a.wrong("is no object")
  for name in a.j.keys:
    # A line has several names in one option, parted by commas.
    if not name.isWord or name[0] == '-' or ',' in name:
      a.wrong("has a name that a line cannot hold")
    let its = a[name]
    # Empty: two documents declare the name.
    result[name] =
      if its.text.len == 0:
        @[]
      else:
        its.bytes(32)

proc contract(a: At): ModuleContract =
  ## Its file is read; else its names are taken as they are given.
  result.name = a["name"].word
  if a["version"].text.len > 0:
    result.version = a["version"].word
  let root =
    if a["root"].j.kind == JNull:
      @[]
    else:
      a["root"].bytes(32)
  let interfaces = a["interfaces"].items.mapIt(it.text)
  let file = a["file"].textOrNone
  if file.isSome:
    result.names = resolveContractSpec("@" & file.get, interfaces).valueOr:
      a.wrong("cannot be read: " & error)
    if root.len > 0 and result.names.root != root:
      a.wrong("has another root in its file: " & hexOf(result.names.root))
    result.args = @["--contract=@" & file.get] & interfaces.mapIt("--interface=" & it)
    return
  if "names" notin a.j or a["names"].j.kind == JNull or root.len == 0:
    a.wrong("has neither a file nor its names and its root")
  let names = a["names"]
  names.fields(["methods", "events", "in_interface"])
  result.byRoot = true
  result.names = ResolvedContract(
    root: root, methods: names["methods"].roots, events: names["events"].roots
  )
  for its, root in names["in_interface"].roots:
    let key = hex.fromHex(its).valueOr:
      names["in_interface"].wrong("has a name that is not hex")
    result.names.inInterface[key] = root

proc contracts(a: At, given: openArray[string]): seq[ModuleContract] =
  let its = a.items
  if its.len > MostContracts:
    a.wrong("has more than " & $MostContracts & " contracts")
  for x in its:
    x.fields(@["name", "version", "root", "file", "interfaces"] & @given)
    result.add(x.contract)

proc table(a: At, caller: string): NodeNames =
  a.fields(["instances", "others", "unlasting", "modules", "contracts"])
  result = NodeNames(by: caller, here: caller, keepsDenies: true)
  for x in a["instances"].items:
    x.fields(["base", "module", "present"])
    result.instances.add(
      NamedInstance(
        base: x["base"].word, module: x["module"].word, present: x["present"].word
      )
    )
  for x in a["others"].items:
    x.fields(["instance", "module"])
    result.others.add((x["instance"].word, x["module"].word))
  for x in a["unlasting"].items:
    x.fields(["instance", "module"])
    result.unlasting.add((x["instance"].word, x["module"].word))
  for x in a["modules"].items:
    x.fields(["module", "package", "signers"])
    result.packaged.add(
      PackagedModule(
        module: x["module"].word,
        package: x["package"].word,
        signers: x["signers"].items.mapIt(it.text.toLowerAscii),
      )
    )
  result.contracts = a["contracts"].contracts(["names"])

# The answers -----------------------------------------------------------------------------

proc orNone(text: string): JsonNode =
  if text.len > 0:
    %text
  else:
    newJNull()

proc names(roots: Table[string, seq[byte]]): JsonNode =
  result = newJObject()
  for name in roots.keys.toSeq.sorted:
    result[name] = %hexOf(roots.getOrDefault(name))

proc contractsCall(a: At): JsonNode =
  a.fields(["form", "contracts"])
  var its: seq[JsonNode]
  for i, c in a["contracts"].contracts([]):
    let given = a["contracts"].j[i]
    var inside: Table[string, seq[byte]]
    for its, root in c.names.inInterface:
      inside[hexOf(its)] = root
    its.add(
      %*{
        "name": c.name,
        "version": c.version,
        "root": hexOf(c.names.root),
        "file": given["file"],
        "interfaces": given["interfaces"],
        "names": {
          "methods": names(c.names.methods),
          "events": names(c.names.events),
          "in_interface": names(inside),
        },
      }
    )
  %*{"form": Form, "contracts": its}

proc present(a: At): Opt[string] =
  ## The file's text.
  let path = a["file"].text
  if not path.isAbsolute:
    a["file"].wrong("is no absolute path")
  result = readOwn(path, a["caller"].text).valueOr:
    refuse(WrongFile, error)
  if result.isSome:
    let at = validateUtf8(result.get)
    if at >= 0:
      refuse(
        WrongFile,
        path & ": line " & $(result.get[0 ..< at].count('\n') + 1) & " is not UTF-8",
      )

proc meaning(l: OwnLine, names: NodeNames, adding: bool): Meaning =
  ## `adding`: the caller is about to write the line. It may only be one that takes
  ## something away, whatever stood in the rule or in an app's name.
  result = meaningOf(l.text, names)
  if adding and result.wrong.len == 0 and result.kind != "deny":
    result.wrong.add(Fault(class: fcForm, text: "only a deny can be taken over"))

proc line(l: OwnLine, names: NodeNames, adding: bool): JsonNode =
  let m = l.meaning(names, adding)
  # Of a line that can hold a secret not even a digest: a short one can be guessed.
  let key =
    if l.text.isRuleAlone:
      digest(oneForm(l.text))
    else:
      ""
  let commands =
    if m.wrong.len > 0:
      @[]
    else:
      m.commands
  var named, faults: seq[JsonNode]
  for x in m.named:
    named.add(
      %*{
        "at": x.at,
        "module": orNone(x.module),
        "package": orNone(x.package),
        "signer": orNone(x.signer),
        "contract": orNone(x.contract),
      }
    )
  for x in m.wrong:
    faults.add(%*{"class": $x.class, "what": orNone(x.what), "text": x.text})
  %*{
    "number": l.number,
    "taken": l.taken,
    "key": orNone(key),
    "shown": said(l.text),
    "kind": orNone(m.kind),
    "commands": commands,
    "kept": orNone(hexOf(m.kept)),
    "names": named,
    "fixed": m.fixed,
    "renamed": m.renamed.mapIt(@[it[0], it[1]]),
    "notes": m.notes & m.unchecked,
    "faults": faults,
  }

type Addition = object ## A block of comments and lines that the caller adds.
  text: string
  places: seq[string] ## of its lines in the input

proc oneLine(a: At): string =
  ## A text that stays in one line of the file.
  result = a.text
  if result.controlLine > 0 or result.contains({'\t', '\r', '\n'}):
    a.wrong("has a line break or another control character")

proc comment(a: At): string =
  ("# " & a.oneLine).strip(leading = false) & "\n"

proc addition(a: At): Addition =
  ## The `#` is written here, so that no comment can become a line.
  let parts = a.items
  for x in parts:
    x.fields(["comment", "lines"])
    for c in x["comment"].items:
      if result.text.len == 0 and not c.text.startsWith(Taken):
        c.wrong("does not begin with \"" & Taken & "\"")
      result.text.add(c.comment)
    if result.text.len == 0:
      x["comment"].wrong("is empty")
    for l in x["lines"].items:
      let its = l.oneLine.strip
      if its.len == 0 or its[0] == '#':
        l.wrong("is no line of a rule")
      result.text.add(its & "\n")
      result.places.add(l.place)
  if result.places.len == 0:
    a.wrong("has no line")

proc readCall(a: At): JsonNode =
  a.fields(["form", "caller", "file", "add", "table", "settings"])
  var names = a["table"].table(a["caller"].text)
  names.settings = a["settings"].yes
  let file = a.present
  var text = file.get("")
  var more = 0
  # What the caller is about to add is read as if it stood there.
  if a["add"].j.kind != JNull:
    let its = a["add"].addition
    text = appended(text, its.text)
    more = its.places.len
  let known =
    if file.isSome:
      %digest(file.get)
    else:
      newJNull()
  let its = ownLines(text, "# " & Taken)
  var lines: seq[JsonNode]
  for i, l in its:
    lines.add(l.line(names, i >= its.len - more))
  %*{"form": Form, "digest": known, "lines": lines}

proc linesCall(a: At): JsonNode =
  a.fields(["form", "caller", "table", "rules"])
  let names = a["table"].table(a["caller"].text)
  var its: seq[JsonNode]
  for x in a["rules"].items:
    let rule = decode(LcnApRule, x.bytes).valueOr:
      x.wrong("is no rule of a policy")
    let line = lineOf(toCbor(rule), names.contracts, names.here, names.keepsDenies)
    var m: Meaning
    if line.isOk:
      m = meaningOf(line.get.text, names)
    let why =
      if line.isErr:
        line.error
      elif m.wrong.len > 0:
        m.wrong[0].text
      else:
        ""
    its.add(
      if why.len > 0:
        %*{
          "line": newJNull(), "commands": newJArray(), "fixed": newJArray(), "why": why
        }
      else:
        %*{
          "line": line.get.text,
          "commands": m.commands,
          "fixed": m.fixed,
          "why": newJNull(),
        }
    )
  %*{"form": Form, "rules": its}

proc addCall(a: At): JsonNode =
  a.fields(["form", "caller", "file", "digest", "head", "add", "table"])
  let names = a["table"].table(a["caller"].text)
  let head = a["head"].items.mapIt(it.comment).join("")
  let its = a["add"].addition
  for i, l in ownLines(its.text, "# " & Taken):
    let m = l.meaning(names, true)
    if m.wrong.len > 0:
      refuse(WrongCall, its.places[i] & ": " & m.wrong[0].text)
  let now = a.present
  let known = a["digest"].textOrNone
  let path = a["file"].text
  if now.isSome != known.isSome or now.isSome and digest(now.get) != known.get:
    refuse(OtherFile, path & " was changed since it was read")
  let text = appended(now.get(head), its.text)
  if text.len > MaxOwnBytes:
    refuse(WrongFile, path & " would be larger than " & $MaxOwnBytes & " bytes")
  writeOwn(path, text).isOkOr:
    refuse(WrongFile, path & " cannot be written: " & error)
  %*{"form": Form, "digest": digest(text)}

# The program -----------------------------------------------------------------------------

proc input(): At =
  var text = newString(MostInput + 1)
  text.setLen(stdin.readBuffer(addr text[0], text.len))
  if text.len > MostInput:
    refuse(WrongCall, "the input is larger than " & $MostInput & " bytes")
  if validateUtf8(text) >= 0:
    refuse(WrongCall, "the input is not UTF-8")
  try:
    result.j = parseJson(text)
  except CatchableError:
    # The parser's own message can repeat a part of it.
    refuse(WrongCall, "the input is not JSON")
  if result.j.kind != JObject or "form" notin result.j:
    refuse(WrongCall, "the input has no \"form\"")
  if result.j["form"] != %Form:
    refuse(WrongCall, "the input has another form than " & $Form)

proc answer(): JsonNode =
  let call =
    if paramCount() == 1:
      paramStr(1)
    else:
      ""
  case call
  of "contracts":
    contractsCall(input())
  of "read":
    readCall(input())
  of "lines":
    linesCall(input())
  of "add":
    addCall(input())
  else:
    refuse(WrongCall, "the one argument is contracts, read, lines or add")

proc main(): int =
  var its: JsonNode
  try:
    its = answer()
  except Refused as e:
    result = e.code
    its = %*{"form": Form, "error": e.msg}
  stdout.write($its & "\n")
  stdout.flushFile()

when isMainModule:
  let code =
    try:
      main()
    except Exception as e:
      # Its message can have a part of the input.
      stderr.writeLine("own-rules-reader: " & $e.name)
      1
  quit(code)
