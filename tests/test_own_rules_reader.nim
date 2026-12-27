## `own-rules-reader` (G1429; docs/OWN-RULES-READER.md): the program itself, on the cases
## of `own_rules_cases.json`, which know no Runtime and no real package.
##
## - Each line gives what its case says, and `logosctl` of the same build takes the
##   commands. The rule that it writes, given back to the reader, gives a line for the
##   same rule again, byte by byte.
## - Digests and two whole answers are fixed values, computed outside of this program: a
##   caller keeps a digest and compares it later, also with another version's.
## - `LCN_OWN_RULES_READER` and `LCN_LOGOSCTL` may name built programs, so a package that
##   has both can run the cases on what it ships.

import std/[json, os, osproc, sequtils, streams, strutils, tempfiles]
import unittest2
import logos_sdk_common/base/hex
import support/[ctlfixture, daemonbuild, daemonproc]
when defined(posix):
  import std/posix
elif defined(windows):
  from std/winlean import
    Handle, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, GENERIC_READ, INVALID_HANDLE_VALUE,
    OPEN_EXISTING, closeHandle, createFileW
  import results
  import logos_core/durable
  import ../logos_daemon/winutil

const
  Cases = staticRead("own_rules_cases.json")
  Secret = "HUSH" ## in the cases for what no output may have
  Deny =
    "policy add-rule --kind deny --action call --subject-any --contract intents_module"
  KeyDigests = [
    "f72ac6e83e9740a9b2c0fc5d1099d1bd17558962c7684a3ade015d007fdfbe0d",
    "44e84218697c1ea8251eea01e5cab321dd89ca2722f68a75eb2f6eccf4c96aa3",
    "bf90ed0a9f9c90486af8bd04c188bd0e293073bba14f5c703e31d8dc6a1df83f",
    "aeca13e2b4601fb6e93e1f65bc9ee7e44a33c6cf26a614e1733ec9565b1e86ad",
    "afb6af9722eab5589b8f042c35db21f07749652d99890179bf0b2d135d92c772",
    "bc0e9efc679df3be27cc9d92b7cbd60bece8b8ac2591ccfd49b78035cc16428c",
  ] ## SHA-256 of the `form` of each case in `keys`
  Good = "policy add-rule --kind deny --subject-any --contract intents_module\n"
  GoodDigest = "255baf5fdc6782a115507cfe550edb74a733cd535ea307a731b29564e4bd979b"

let cases = parseJson(Cases)

template want(cond: bool, what: string) =
  if not cond:
    checkpoint(what)
    fail()

proc differs(given, wanted: JsonNode, place = ""): string =
  ## What differs, or "": an object may have more fields than `wanted`, nothing else
  ## more. `{"part": "…"}` stands for a text that has this in it.
  if given == nil:
    return place & " is missing"
  if wanted.kind == JObject and wanted.len == 1 and "part" in wanted:
    if given.kind == JString and wanted["part"].str in given.str:
      return ""
    return place & " is " & $given & ", without " & $wanted["part"]
  if wanted.kind == JObject and given.kind == JObject:
    for k, v in wanted:
      let its = differs(given{k}, v, place & "." & k)
      if its.len > 0:
        return its
    return ""
  if wanted.kind == JArray and given.kind == JArray and wanted.len == given.len:
    for i in 0 ..< wanted.len:
      let its = differs(given[i], wanted[i], place & "[" & $i & "]")
      if its.len > 0:
        return its
    return ""
  if given == wanted:
    ""
  else:
    place & " is " & $given & ", not " & $wanted

type Answer = tuple[code: int, its: JsonNode]

proc raw(call, text: string): (int, string) =
  ## The program's exit code and its answer. It reads all of its input first.
  let p = startProcess(ownRulesReaderProgram(), args = [call], options = {})
  defer:
    p.close()
  if text.len > 0:
    p.inputStream.write(text)
  p.inputStream.close()
  let answer = p.outputStream.readAll()
  let errors = p.errorStream.readAll()
  result = (p.waitForExit(), answer)
  want(errors.len == 0, call & ": stderr has " & errors)
  want(answer.count('\n') == 1 and answer.endsWith("\n"), call & ": not one line")
  want(Secret notin answer, call & ": a value is shown: " & answer)

proc ask(call, text: string): Answer =
  let (code, answer) = raw(call, text)
  try:
    (code, parseJson(answer))
  except ValueError:
    (code, newJObject())

proc ask(call: string, fields: JsonNode): Answer =
  ask(call, $fields)

proc about(more: openArray[(string, JsonNode)], table = cases["table"]): JsonNode =
  ## A call with the caller and the table of the cases, and `more`.
  result = %*{"form": 1, "caller": "Logos Test"}
  result["table"] = table
  for (k, v) in more:
    result[k] = v

proc withTable(more: JsonNode): JsonNode =
  ## The table of the cases with `more` in place of its own fields.
  result = copy(cases["table"])
  for k, v in more:
    result[k] = v

proc lines(rules: seq[string]): Answer =
  ask("lines", about({"rules": %rules}))

type Place = object ## A folder with the file in it.
  dir, file: string

proc open(name = "lcn-own-rules-", private = true): Place =
  ## `private`: made as a caller makes it. On Linux and macOS a new one is.
  let dir = createTempDir(name, "")
  when defined(windows):
    if private:
      winProtectPath(dir, isDir = true).expect("a private folder")
  Place(dir: dir, file: dir / "own-changes")

proc close(p: Place) =
  removeDir(p.dir)

proc utf16(line: string): string =
  ## An ASCII line and its end as Windows PowerShell 5 writes them.
  for c in line & "\r\n":
    result.add(c & '\0')

proc rulesOf(p: Place, what: string, command: JsonNode): seq[byte] =
  ## The one rule that `logosctl` writes into an empty policy. What stands around it in
  ## the file is known, so nothing here has to read CBOR.
  const
    Head = "\xa3\x65rules"
    Tail = "\x66format\x78\x22logos-core-nim.authority-policy.v1\x66source\x64test"
  let policy = p.dir / "policy.cbor"
  writeFile(policy, Head & "\x80" & Tail)
  setFilePermissions(policy, {fpUserRead, fpUserWrite})
  # A session of its own: without `--file` it would ask the one of whoever runs this.
  let ran = runOnce(
    logosctlAlone(),
    @["--session-dir", p.dir / "none", "--json"] & command.elems.mapIt(it.str) &
      @["--file=" & policy],
    p.dir,
    timeoutMs = 120_000,
  )
  want(ran.code == 0, what & ": logosctl: " & ran.stdout & ran.stderr)
  let its = readFile(policy)
  if its.startsWith(Head & "\x81") and its.endsWith(Tail):
    result = @(its.toOpenArrayByte(Head.len + 1, its.len - Tail.len - 1))
  want(result.len > 0, what & " gives no rule, or several")

proc write(p: Place, text: string, mode = 0o600) =
  ## `mode` for Linux and macOS. On Windows the folder's list holds for a new file.
  removeFile(p.file)
  writeFile(p.file, text)
  when defined(posix):
    doAssert chmod(cstring(p.file), Mode(mode)) == 0

proc call(
    p: Place, add = newJNull(), settings = false, table = cases["table"]
): JsonNode =
  about({"file": %p.file, "add": add, "settings": %settings}, table)

proc read(
    p: Place, add = newJNull(), settings = false, table = cases["table"]
): Answer =
  ask("read", p.call(add, settings, table))

proc isPrivate(path: string): bool =
  when defined(posix):
    getFilePermissions(path) == {fpUserRead, fpUserWrite}
  elif defined(windows):
    checkPrivateFile(path).isOk

when defined(windows):
  proc ran(command: string) =
    ## As a person runs it, in `cmd`.
    let (output, code) = execCmdEx("cmd /c " & command)
    want(code == 0, command & ": " & output)

  proc refused(p: Place, why: string): string =
    ## The words of the refusal.
    let (code, its) = p.read()
    result = its{"error"}.getStr
    want(
      code == 3 and why in result, "not refused for " & why & ": " & $code & ", " & $its
    )

  proc reads(p: Place): bool =
    let (code, its) = p.read()
    checkpoint($its)
    code == 0 and its{"digest"}.getStr == GoodDigest

suite "own-rules-reader (G1429; docs/OWN-RULES-READER.md)":
  test "two whole answers, byte by byte":
    const Empty =
      """"table":{"instances":[],"others":[],"unlasting":[],"modules":[],"contracts":[]}"""
    check raw(
      "lines",
      """{"form":1,"caller":"Logos Test",""" & Empty &
        ""","rules":["a3646b696e646464656e796673636f70657381a2646b696e646f72756e74696d652d636f6e74726f6c676d6574686f6473816b73746f705f6d6f64756c65677375626a656374a0"]}""",
    ) == (
      0,
      """{"form":1,"rules":[{"line":"policy add-rule --kind deny --subject-any --scope runtime-control --method stop_module","commands":[["policy","add-rule","--kind=deny","--method=stop_module","--scope=runtime-control","--subject-any"]],"fixed":[],"why":null}]}""" &
        "\n",
    )
    check raw("lines", """{"form":1,"caller":"Logos Test",""" & Empty & "}") ==
      (2, """{"form":1,"error":"the input has no \"rules\""}""" & "\n")

  test "a rule gives its line":
    for c in cases["rules"]:
      let (code, its) = lines(@[c["rule"].str])
      want(code == 0, c["what"].str & ": " & $its)
      let d = differs(its{"rules"}{0}, c["gives"])
      want(d.len == 0, c["what"].str & ": " & d)

  test "a line for a rule gives this rule":
    let p = open()
    defer:
      p.close()
    var ran = 0
    for c in cases["rules"]:
      let (_, its) = lines(@[c["rule"].str])
      for command in its{"rules"}{0}{"commands"}.getElems:
        inc ran
        let rule = p.rulesOf(c["what"].str, command)
        want(toHex(rule).toLowerAscii == c["rule"].str, c["what"].str & ": " & $its)
    check ran > 0

  test "input that is no call":
    for text in [
      "", "[]", "{\"form\":1", "{\"form\":1,\"x\":\"\xff\"}", repeat('{', 5000)
    ]:
      let (code, its) = ask("read", text)
      want(
        code == 2 and "error" in its, "read of " & text[0 ..< min(20, text.len)].escape
      )
    let large = ask("read", '"' & repeat('a', 4_194_303) & '"')
    check large.code == 2
    check "larger" in large.its{"error"}.getStr
    check ask("else", "").code == 2

  test "what each line gives":
    let p = open()
    defer:
      p.close()
    p.write(cases["lines"].elems.mapIt(it["text"].str & "\n").join(""))
    let (code, its) = p.read()
    check code == 0
    let given = its{"lines"}.getElems
    require given.len == cases["lines"].len
    var ran = 0
    for i, x in given:
      let c = cases["lines"][i]
      let text = c["text"].str
      var wanted = copy(c["gives"])
      wanted["number"] = %(i + 1)
      wanted["taken"] = %false
      let d = differs(x, wanted)
      want(d.len == 0, text & ": " & d)
      want(
        x["faults"].len == 0 or x["commands"].len == 0, text & ": a fault and commands"
      )
      let whole =
        x["shown"].getStr == text.splitWhitespace.join(" ") or x["kept"].kind != JNull
      want((x["key"].kind != JNull) == whole, text & ": the key is " & $x["key"])
      # `logosctl` takes the words, and the rule comes back as a line that gives it.
      for command in x["commands"]:
        inc ran
        let rule = p.rulesOf(text, command)
        let back =
          lines(@[toHex(rule).toLowerAscii]).its{"rules"}{0}{"commands"}.getElems
        # Another word can say the same: `1h` and `3600000ms`.
        want(
          back == @[command] or back.len == 1 and p.rulesOf(text, back[0]) == rule,
          text & " comes back as " & $back & ", not as " & $command,
        )
        if x["kind"].getStr == "deny":
          let kept = toHex(rule).toLowerAscii
          p.write("kept-rule " & kept & "\n")
          let d = differs(
            p.read().its{"lines"},
            %*[{"kind": "deny", "kept": kept, "commands": [], "faults": []}],
          )
          want(d.len == 0, text & " as a kept rule: " & d)
    check ran > 0

  test "a line's key is the same for the same rule in other words":
    let p = open()
    defer:
      p.close()
    check cases["keys"].len == KeyDigests.len
    for i, c in cases["keys"].elems:
      p.write(c["lines"].elems.mapIt(it.str & "\n").join(""))
      let keys = p.read().its{"lines"}.getElems.mapIt(it["key"].getStr)
      want(
        keys == newSeqWith(c["lines"].len, KeyDigests[i]), c["form"].str & ": " & $keys
      )

  test "with settings, and a call that is wrong":
    let p = open()
    defer:
      p.close()
    p.write("daemon config module-config intents --set log.level=warn\n")
    let d = differs(
      p.read(settings = true).its{"lines"},
      %*[
        {
          "key": nil,
          "shown": "daemon config module-config intents --set log.level=…",
          "commands": [
            ["daemon", "config", "module-config", "intents_g2", "--set=log.level=warn"]
          ],
          "faults": [],
          "kind": nil,
        }
      ],
    )
    want(d.len == 0, d)
    p.write("")
    let taken = %*[{"comment": ["taken over by Logos Test, now"], "lines": [Deny]}]
    for c in cases["wrong"]:
      let name = c["call"].str
      var fields =
        case name
        of "lines":
          about({"rules": newJArray()})
        of "contracts":
          %*{"form": 1, "contracts": []}
        of "add":
          about(
            {"file": %p.file, "digest": newJNull(), "head": newJArray(), "add": taken}
          )
        else:
          p.call()
      for k, v in c["with"]:
        fields[k] =
          if k == "table":
            withTable(v)
          else:
            v
      for k in c{"without"}.getElems:
        fields.delete(k.str)
      let (code, its) = ask(name, fields)
      want(
        code == c["code"].getInt and c["error"].str in its{"error"}.getStr,
        name & " with " & $c["with"] & ": " & $code & ", " & $its,
      )
      want(readFile(p.file) == "", name & " with " & $c["with"] & " wrote the file")

  test "bounds, packages that are not there, an allow that is about to be added":
    let p = open()
    defer:
      p.close()
    # Without installed packages an option for them has one fault, also with a list.
    p.write("policy add-rule --kind deny --action call --subject-package a.one,b.two\n")
    let faults =
      p.read(table = withTable(%*{"modules": []})).its{"lines"}{0}{"faults"}.getElems
    require faults.len == 1
    check faults[0]["class"].getStr == "unknown"
    check faults[0]["what"].getStr == "a.one,b.two"
    check "matches nothing" in faults[0]["text"].getStr
    let one = cases["table"]["contracts"][0]
    let many = p.read(table = withTable(%*{"contracts": newSeqWith(257, one)}))
    check many.code == 2
    check "more than 256" in many.its{"error"}.getStr
    p.write("kept-rule " & repeat('0', 131_074) & "\n")
    let large = differs(
      p.read().its{"lines"},
      %*[
        {
          "kept": nil,
          "shown": "kept-rule …",
          "faults": [
            {"class": "form", "what": nil, "text": {"part": "larger than 65536 bytes"}}
          ],
        }
      ],
    )
    want(large.len == 0, large)
    let allow = Deny.replace("deny", "allow")
    p.write(Deny & "\n" & allow & "\n")
    let its = p.read(add = %*[{"comment": ["taken over by x"], "lines": [Deny, allow]}])
    check its.its{"lines"}.getElems.mapIt(it["faults"].len > 0) ==
      @[false, false, false, true]

  test "a file that cannot be used":
    let p = open()
    defer:
      p.close()
    p.write(Good)
    let good = p.read()
    check good.code == 0
    check good.its{"digest"}.getStr == GoodDigest
    when defined(posix):
      for mode in [0o644, 0o620, 0o400, 0o606]:
        p.write(Good, mode)
        let (code, its) = p.read()
        want(
          code == 3 and "chmod 600" in its{"error"}.getStr, "rights " & toOct(mode, 4)
        )
    for (text, why) in {
      Secret & "\n\x1b[2J\n": "line 2 holds a control character",
      Secret & "\n" & "\u0085\n": "line 2 holds a control character",
      Secret & "\n\xff\n": "line 2 is not UTF-8",
      "\xff\xfe" & Secret.utf16: "is UTF-16: save it as UTF-8",
      "\xfe\xff\0#": "is UTF-16: save it as UTF-8",
      Good & "\n" & Secret.utf16: "line 3 is UTF-16, which some programs append",
      repeat(Secret, 262_145): "larger than 1048576 bytes",
    }:
      p.write(text)
      let (code, its) = p.read()
      want(code == 3 and why in its{"error"}.getStr, why & ": " & $code & ", " & $its)
    removeFile(p.file)
    let none = p.read()
    check none.code == 0
    check none.its{"digest"}.kind == JNull
    check none.its{"lines"}.len == 0
    let other = p.dir / "other"
    p.write(Good)
    moveFile(p.file, other)
    # On Windows a link takes a privilege, or the developer mode.
    let linked =
      try:
        createSymlink(other, p.file)
        true
      except OSError as e:
        want(defined(windows), "no link: " & e.msg)
        echo "no right to make a link, so no file that is one: ", e.msg.strip
        false
    if linked:
      let link = p.read()
      check link.code == 3
      check "a regular file of yours" in link.its{"error"}.getStr
      removeFile(p.file)
    createDir(p.file)
    check p.read().code == 3
    removeDir(p.file)
    when defined(posix):
      p.write(Good)
      check chmod(cstring(p.dir), Mode(0o777)) == 0
      let opened = p.read()
      check opened.code == 3
      check "chmod 700" in opened.its{"error"}.getStr
      check chmod(cstring(p.dir), Mode(0o700)) == 0

  test "a byte order mark begins the file and is no part of it":
    const Mark = "\xEF\xBB\xBF"
    let p = open()
    defer:
      p.close()

    proc numbers(): seq[(int, bool, int)] =
      let (code, its) = p.read()
      check code == 0
      its{"lines"}.getElems.mapIt(
        (it["number"].getInt, it["taken"].getBool, it["faults"].len)
      )

    p.write(Good)
    let without = p.read().its{"lines"}
    p.write(Mark & Good)
    let its = p.read().its
    check its{"lines"} == without
    check its{"digest"}.getStr != GoodDigest # the digest is of the file as it is
    for (text, wanted) in {
      Mark: @[],
      Mark & "\r\n" & Good: @[(2, false, 0)],
      Mark & "# mine\n" & Good: @[(2, false, 0)],
      Mark & "# taken over by x\n" & Good: @[(2, true, 0)],
      # Anywhere else it is a part of its line, which is no rule then.
      Mark & Mark & Good: @[(1, false, 1)],
      Good & Mark & Good: @[(1, false, 0), (2, false, 1)],
    }:
      p.write(text)
      let given = numbers()
      want(given == wanted, escape(text) & ": " & $given)

    # What is added comes after it, and the file keeps it.
    p.write(Mark & Good)
    let added = ask(
      "add",
      about(
        {
          "file": %p.file,
          "head": %["mine"],
          "digest": its{"digest"},
          "add": %*[{"comment": ["taken over by x"], "lines": [Deny]}],
        }
      ),
    )
    check added.code == 0
    check readFile(p.file) == Mark & Good & "\n# taken over by x\n" & Deny & "\n\n"
    check numbers() == @[(1, false, 0), (4, true, 0)]

  test "adding a block":
    let p = open()
    defer:
      p.close()
    p.write(Good)
    # What stands in a comment stays one: no name in it can become a line.
    let kept = "kept-rule " & cases["rules"][0]["rule"].str
    let adding = %*[
      {
        "comment": ["taken over by Logos Test, now", "", "  a policy add-rule"],
        "lines": [Deny],
      },
      {"comment": ["policy add-rule --subject-any"], "lines": [kept]},
    ]
    let its = p.read(add = adding)
    check its.code == 0
    check its.its{"digest"}.getStr == GoodDigest
    check its.its{"lines"}.getElems.mapIt((it["number"].getInt, it["taken"].getBool)) ==
      @[(1, false), (6, true), (8, true)]
    check readFile(p.file) == Good

    proc add(digest: JsonNode): Answer =
      ask(
        "add",
        about({"file": %p.file, "head": %["mine", ""], "add": adding, "digest": digest}),
      )

    check add(%repeat('0', 64)).code == 4
    check add(newJNull()).code == 4
    check readFile(p.file) == Good
    let block1 =
      "# taken over by Logos Test, now\n#\n#   a policy add-rule\n" & Deny &
      "\n# policy add-rule --subject-any\n" & kept & "\n"
    let added = add(%GoodDigest)
    check added.code == 0
    check readFile(p.file) == Good & "\n" & block1 & "\n"
    check isPrivate(p.file)
    let again = p.read()
    check again.its{"digest"} == added.its{"digest"}
    check again.its{"lines"}.len == 3
    removeFile(p.file)
    check add(%GoodDigest).code == 4
    check not fileExists(p.file)
    check add(newJNull()).code == 0
    check readFile(p.file) == "# mine\n#\n\n" & block1 & "\n"
    check isPrivate(p.file)
    p.write(repeat('#', 1_048_570) & "\n")
    let full = add(p.read().its{"digest"})
    check full.code == 3
    check "larger" in full.its{"error"}.getStr
    check toSeq(walkDir(p.dir)).len == 1

  test "a contract by its file and by its names alone gives the same rules":
    let p = open()
    let fixture = makeTestFixtureDir()
    defer:
      p.close()
      removeDir(fixture)
    const Name = "a_module"
    let byFile = %*{
      "name": Name,
      "version": "",
      "root": nil,
      "file": fixture / "acme_mod.lcnbd",
      "interfaces": [],
    }
    let (code, its) = ask("contracts", %*{"form": 1, "contracts": [byFile]})
    check code == 0
    require its{"contracts"}.len == 1
    let full = its["contracts"][0]
    var own: seq[string]
    for x, root in full["names"]["methods"]:
      if root.str.len > 0 and root.str notin full["names"]["in_interface"]:
        own.add(x)
    require own.len > 0
    const Start =
      "policy add-rule --kind deny --subject-any --action call --contract " & Name
    p.write(own.mapIt(Start & " --method " & it & "\n").join("") & Start & "\n")
    var both: array[2, seq[seq[byte]]]
    for i, without in ["names", "file"]:
      var its = copy(full)
      its[without] = newJNull()
      let given = p.read(table = withTable(%*{"contracts": [its]}))
      check given.code == 0
      for x in given.its{"lines"}.getElems:
        for command in x["commands"]:
          both[i].add(p.rulesOf(x["shown"].getStr, command))
    check both[0] == both[1]
    check both[0].len == own.len + 1
    var other = copy(full)
    other["root"] = %repeat("00", 32)
    let wrong = p.read(table = withTable(%*{"contracts": [other]}))
    check wrong.code == 2
    check "another root" in wrong.its{"error"}.getStr

  when defined(windows):
    test "Windows: a file that another program makes in the folder passes as it is":
      # In a folder that the caller has made private, in one with the usual list of a
      # person's profile, and below a name with an accent.
      for (name, private) in {
        "lcn-own-rules-": true, "lcn-own-rules-": false, "José Núñez ": true
      }:
        let p = open(name, private)
        defer:
          p.close()
        for made in [
          "(echo " & Good.strip & ")> \"" & p.file & "\"",
          "powershell -NoProfile -Command \"[IO.File]::WriteAllText('" & p.file & "', '" &
            Good.strip & "' + [char]10)\"",
        ]:
          removeFile(p.file)
          ran(made)
          let (code, its) = p.read()
          want(code == 0 and its{"lines"}.len == 1, p.dir & ": " & $its)
        # An editor can also write elsewhere in the profile and move the file here.
        let written = createTempDir("lcn-own-rules-", "")
        writeFile(written / "written", Good)
        removeFile(p.file)
        moveFile(written / "written", p.file)
        removeDir(written)
        check p.reads

    test "Windows: rights for others are refused, and the command in the message cures it":
      let p = open()
      defer:
        p.close()
      let self = winSelfSid().expect("this user's SID")
      for given in [
        "icacls \"" & p.file & "\" /grant *S-1-1-0:R",
        "icacls \"" & p.file & "\" /grant *S-1-5-32-545:M",
        # A conditional entry may let others in as well, whatever its condition.
        # Windows PowerShell on its own modules only, as test_remote_trust does it.
        "powershell -NoProfile -Command \"$env:PSModulePath = $PSHOME + '\\Modules'; " &
          "$a = Get-Acl -LiteralPath '" & p.file &
          "'; $a.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;" & self &
          ")(XA;;FR;;;BU;(Member_of {SID(BU)}))', 'Access'); Set-Acl -LiteralPath '" &
          p.file & "' $a\"",
      ]:
        checkpoint(given)
        p.write(Good)
        check p.reads
        ran(given)
        let said = p.refused("can be read or changed by others")
        ran(said.split("run: ")[1])
        check p.reads

      # A file keeps its list when it is moved, so one from a shared folder has rights for
      # others here too.
      let shared = open()
      defer:
        shared.close()
      ran("icacls \"" & shared.dir & "\" /grant *S-1-1-0:(OI)(CI)R")
      shared.write(Good)
      discard shared.refused("with it own-changes") # to read there is enough
      removeFile(p.file)
      moveFile(shared.file, p.file)
      let said = p.refused("can be read or changed by others")
      ran(said.split("run: ")[1])
      check p.reads

      # The same of the folder, also with a private file in it: whoever may add a file there
      # can be first with the one that a write makes. Its message has two commands.
      winProtectPath(shared.dir, isDir = true).expect("a private folder")
      shared.write(Good)
      winProtectPath(shared.file).expect("a private file")
      check shared.reads
      ran("icacls \"" & shared.dir & "\" /grant *S-1-1-0:(WD,AD)")
      let folder = shared.refused("with it own-changes")
      let two = folder.split("Run: ")[1].split(" and after it: ")
      require two.len == 2
      let adding = ask(
        "add",
        about(
          {
            "file": %shared.file,
            "head": newJArray(),
            "digest": %GoodDigest,
            "add": %*[{"comment": ["taken over by x"], "lines": [Deny]}],
          }
        ),
      )
      check adding.code == 3
      check readFile(shared.file) == Good
      for command in two:
        ran(command)
      check shared.read().code == 0
      shared.write(Good)
      check shared.reads

    test "Windows: another owner, and the copy that the message advises":
      let p = open()
      defer:
        p.close()
      p.write(Good)
      let (output, code) =
        execCmdEx("icacls " & quoteShell(p.file) & " /setowner *S-1-5-19")
      if code != 0: # only an elevated shell may give a file away
        echo "not elevated, so no file of another owner: ", output.strip
      else:
        discard p.refused("belongs to another user")
        let copied = p.dir / "copy"
        ran("copy \"" & p.file & "\" \"" & copied & "\"")
        ran("del \"" & p.file & "\"")
        ran("ren \"" & copied & "\" own-changes")
        check p.reads

    test "Windows: a folder above that can be turned or changed: refused where there is a file to read or to write":
      let around = open()
      defer:
        around.close()
      let real = around.dir / "real"
      createDir(real)
      let p = Place(dir: real / "sub", file: real / "sub" / "own-changes")
      createDir(p.dir)
      winProtectPath(p.dir, isDir = true).expect("a private folder")
      let joined = around.dir / "joined"
      ran("mklink /J \"" & joined & "\" \"" & real & "\"")
      let through = Place(dir: joined / "sub", file: joined / "sub" / "own-changes")

      proc added(at: Place, digest: JsonNode): Answer =
        ask(
          "add",
          about(
            {
              "file": %at.file,
              "head": newJArray(),
              "digest": digest,
              "add": %*[{"comment": ["taken over by x"], "lines": [Deny]}],
            }
          ),
        )

      # Without a file it goes on, below the junction too. Nothing is written there.
      let (code, its) = through.read()
      want(code == 0 and its{"digest"}.kind == JNull, $its)
      let adding = through.added(newJNull())
      want(adding.code == 3 and joined in adding.its{"error"}.getStr, $adding.its)
      check not fileExists(p.file)

      p.write(Good)
      check p.reads
      let said = through.refused(joined & ", a junction or a symbolic link")
      # The real folder that the message names is taken.
      let named = said.split("in its place: ")[1]
      check named.endsWith("real\\sub")
      check Place(dir: named, file: named / "own-changes").reads
      check through.added(%GoodDigest).code == 3
      check readFile(p.file) == Good
      ran("rmdir \"" & joined & "\"") # `removeDir` would empty the folder behind it

      # A folder above that others may change: the same, and no command for it.
      ran("icacls \"" & real & "\" /grant *S-1-1-0:M")
      let above = p.refused("a folder above " & p.dir & " can be changed by others")
      check "icacls" notin above
      removeFile(p.file)
      check p.read().code == 0
      check p.added(newJNull()).code == 3
      ran("icacls \"" & real & "\" /remove *S-1-1-0")
      p.write(Good)
      check p.reads

    test "Windows: a file that cannot be looked at is refused, and does not count as none":
      let p = open()
      defer:
        p.close()
      check p.read().code == 0 # no file here
      discard Place(dir: p.dir, file: p.dir / "own?changes").refused(
        "cannot be looked at: Windows error"
      )

    test "Windows: a folder that is a junction, and a file that another program holds":
      let p = open()
      let around = open()
      defer:
        p.close()
        around.close()
      p.write(Good)
      let joined = around.dir / "joined"
      ran("mklink /J \"" & joined & "\" \"" & p.dir & "\"")
      discard Place(dir: joined, file: joined / "own-changes").refused("reparse point")
      for no in [r"\\localhost\c$\own-changes", r"\\?\" & p.file]:
        discard Place(file: no).refused("has to begin with a drive")
      ran("rmdir \"" & joined & "\"") # `removeDir` would empty the folder behind it
      check p.reads

      proc held(share: int32): Handle =
        result = createFileW(
          newWideCString(p.file),
          GENERIC_READ,
          share,
          nil,
          OPEN_EXISTING,
          FILE_ATTRIBUTE_NORMAL,
          0,
        )
        doAssert result != INVALID_HANDLE_VALUE

      let whole = held(0)
      discard p.refused("is open in another program: close it there")
      discard closeHandle(whole)
      check p.reads
      let shared = held(FILE_SHARE_READ)
      check p.reads
      let adding = ask(
        "add",
        about(
          {
            "file": %p.file,
            "head": newJArray(),
            "digest": %GoodDigest,
            "add": %*[{"comment": ["taken over by x"], "lines": [Deny]}],
          }
        ),
      )
      check adding.code == 3
      check "is open in another program" in adding.its{"error"}.getStr
      discard closeHandle(shared)
      check readFile(p.file) == Good
      check toSeq(walkDir(p.dir)).len == 1
