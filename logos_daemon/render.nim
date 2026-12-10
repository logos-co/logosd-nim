## The logosctl shell's output (Tier 4b step 4b-6; DECISIONS G89, U2).
## docs/DAEMON.md §7.
##
## JSON is one object per command: `{"deployment", "command", "status":
## "ok"|"error", ? "code", ? "message", ? "request_key", ? "result"}`.
## Results are rendered from their CBOR as G89 says: maps keyed by text (any
## other key by its diagnostic notation), byte strings as lowercase hex,
## integers outside ±2^53 as decimal strings, a tag as `{"tag", "value"}`, a
## float by its diagnostic notation. Configuration values, schemas and the
## daemon-config also carry a `"diag"` member beside their hex.
##
## Text is tables and diagnostic notation. Anything a publisher supplied (a
## `reason`) is quoted and labelled "(declared)", never shown as an
## identifier (BOOTSTRAP l.386).
##
## Every result and failure line logosctl and lcn_call print goes through
## `terminalSafe`: JSON and diagnostic notation escape the C0 controls but leave
## DEL and the C1 controls raw, and a terminal acts on C1 (U+009B is CSI), so
## text a provider, the daemon or a file supplied could otherwise move the
## cursor or rewrite the screen. A text line of logosctl's also goes through
## `textSafe`, since text is not always JSON or diagnostic notation, and a
## message from the Runtime or logosd has its newlines escaped too
## (`ctlFailureLine`).

{.push raises: [].}

import std/[json, strutils]
import results
import logos_sdk_common/cbor
import logos_sdk_common/base/hex
import logos_sdk_common/contracts/rc_types
import logos_core/package/trustdoc

export json

const JsonSafe = 9_007_199_254_740_992'u64 ## 2^53

proc jsonOf*(v: CborValue): JsonNode =
  ## [G89] A CBOR value as JSON.
  case v.kind
  of ckUint:
    if v.uint > JsonSafe:
      newJString($v.uint)
    else:
      newJInt(BiggestInt(v.uint))
  of ckNint:
    # The value is -1 - nint.
    if v.nint >= JsonSafe:
      if v.nint == high(uint64):
        newJString("-18446744073709551616")
      else:
        newJString("-" & $(v.nint + 1))
    else:
      newJInt(-BiggestInt(v.nint) - 1)
  of ckBytes:
    newJString(toHex(v.bytes).toLowerAscii)
  of ckText:
    newJString(v.text)
  of ckArray:
    var a = newJArray()
    for x in v.items:
      a.add(jsonOf(x))
    a
  of ckMap:
    var o = newJObject()
    for (k, x) in v.entries:
      let key =
        if k.kind == ckText:
          k.text
        else:
          toDiag(k)
      o[key] = jsonOf(x)
    o
  of ckTag:
    %*{"tag": jsonOf(cbor(v.tag)), "value": jsonOf(v.content)}
  of ckSimple:
    case v.simple
    of SimpleFalse:
      newJBool(false)
    of SimpleTrue:
      newJBool(true)
    of SimpleNull:
      newJNull()
    else:
      %*{"simple": int(v.simple)}
  of ckFloat:
    newJString(toDiag(v))

func displayOptions(): DecodeOptions =
  ## A display shows whatever bytes it is given, so it reads the generic data
  ## model; nothing here is validated or acted on [DECISIONS G38].
  result = defaultDecodeOptions()
  result.allowExtended = true

proc jsonOfBytes*(bytes: openArray[byte]): JsonNode =
  ## A response's bytes as JSON; bytes that do not decode as their hex.
  let v = decodeCbor(bytes, displayOptions())
  if v.isErr:
    return %*{"hex": toHex(bytes).toLowerAscii}
  jsonOf(v.get)

proc valueJson*(bytes: openArray[byte]): JsonNode =
  ## A configuration value, schema or daemon-config: hex and diag.
  var o = %*{"hex": toHex(bytes).toLowerAscii}
  let v = decodeCbor(bytes, displayOptions())
  if v.isOk:
    o["diag"] = newJString(toDiag(v.get))
  o

proc diagOf*(bytes: openArray[byte]): string =
  let v = decodeCbor(bytes, displayOptions())
  if v.isErr:
    return "h'" & toHex(bytes).toLowerAscii & "'"
  toDiag(v.get)

proc envelope*(
    deployment, command: string, ok: bool, code = "", message = "", requestKey = ""
): JsonNode =
  result = %*{
    "deployment": deployment, "command": command, "status": (if ok: "ok" else: "error")
  }
  if code.len > 0:
    result["code"] = newJString(code)
  if message.len > 0:
    result["message"] = newJString(message)
  if requestKey.len > 0:
    result["request_key"] = newJString(requestKey)

proc withResult*(env: JsonNode, r: JsonNode): JsonNode =
  if not r.isNil:
    env["result"] = r
  env

func terminalSafe*(s: string): string =
  ## [IMPL] DEL and the C1 controls (U+0080 to U+009F) as `\u` escapes. They
  ## occur in JSON and diagnostic notation only inside strings, where the escape
  ## means the same character. A C1 control is its UTF-8 form, C2 80 to C2 9F; a
  ## lone byte 0x80 to 0x9F is not UTF-8, so it is left as it is: a UTF-8
  ## terminal does not act on it.
  result = newStringOfCap(s.len)
  var i = 0
  while i < s.len:
    let c = s[i]
    if c == '\x7F':
      result.add("\\u007f")
      inc i
    elif c == '\xC2' and i + 1 < s.len and s[i + 1] in {'\x80' .. '\x9F'}:
      result.add("\\u" & toHex(ord(s[i + 1]), 4).toLowerAscii)
      i += 2
    else:
      result.add(c)
      inc i

func textSafe*(s: string, newlines = true): string =
  ## [IMPL] `terminalSafe`, and every C0 control as a `\u` escape too, the
  ## newline only when `newlines` is false. For a text line, which is not always
  ## JSON or diagnostic notation: ESC (0x1B) begins a control sequence as CSI does.
  let t = terminalSafe(s)
  result = newStringOfCap(t.len)
  for c in t:
    if c < ' ' and (c != '\n' or not newlines):
      result.add("\\u" & toHex(ord(c), 4).toLowerAscii)
    else:
      result.add(c)

func ctlFailureLine*(code, message: string, external: bool): string =
  ## [IMPL] logosctl's text failure line, `logosctl: CODE: message`, through
  ## `textSafe`. A message logosctl did not write (`external`: a Runtime Control
  ## error's, or logosd's refusal) has its newlines escaped too, so it cannot
  ## begin a line of its own; logosctl's own messages keep theirs (the usage text,
  ## a start's log tail).
  textSafe(
    "logosctl: " & (if code.len > 0: code & ": " else: "") &
      (if external: textSafe(message, newlines = false) else: message)
  )

# Text ---------------------------------------------------------------------------------

func declaredText*(reason: string): string =
  ## [BCP l.386] Publisher-supplied text, quoted and labelled.
  escapeJson(reason) & " (declared)"

func table*(header: openArray[string], rows: openArray[seq[string]]): string =
  ## Left-aligned columns, two spaces apart.
  var widths = newSeq[int](header.len)
  for i, h in header:
    widths[i] = h.len
  for r in rows:
    for i, c in r:
      if i < widths.len:
        widths[i] = max(widths[i], c.len)
  proc line(cells: openArray[string]): string =
    for i, c in cells:
      if i > 0:
        result.add("  ")
      if i == cells.high:
        result.add(c)
      else:
        result.add(c.alignLeft(widths[i]))

  result = line(header)
  for r in rows:
    result.add("\n" & line(r))

# The package trust file (G397) --------------------------------------------------------

func kidText*(kid: openArray[byte]): Opt[string] =
  ## [G397] A kid as text when it is printable ASCII, as `lcn-pkg sign --kid`
  ## takes it, so the text can be passed back to `--kid`; otherwise it is
  ## shown in hex only. A text beginning `hex:` is hex only too: `--kid`
  ## would read it as hex digits, a different kid.
  var t = newString(kid.len)
  for i, b in kid:
    if b < 0x20 or b > 0x7e:
      return Opt.none(string)
    t[i] = char(b)
  if t.startsWith("hex:"):
    return Opt.none(string)
  Opt.some(t)

func selectionJson(x: LcnTrustSelection): JsonNode =
  result = newJObject()
  if x.selected.isSome:
    result["selected"] = newJString(x.selected.get)

func selectionText(x: LcnTrustSelection): string =
  if x.selected.isSome:
    "selects " & escapeJson(x.selected.get)
  else:
    "none selected"

proc trustJson*(t: LcnPackageTrust): JsonNode =
  ## [G89; G397] `trust show`'s file: the CBOR's fields, keys and kids in
  ## hex, and per anchor its kid as text (`kidText`) and `in_force`, what the
  ## file says (its switch and the anchor's marker), not what a running
  ## logosd uses.
  var anchors = newJArray()
  for a in t.signing.anchors:
    var j = %*{
      "kid": toHex(a.kid),
      "public_key": toHex(a.public_key),
      "packages": a.packages,
      "development": a.development,
      "in_force": t.inForce(a),
    }
    let text = kidText(a.kid)
    if text.isSome:
      j["kid_text"] = newJString(text.get)
    anchors.add(j)
  %*{
    "revision": t.revision,
    "development": t.development,
    "signing": {"profile": t.signing.profile, "anchors": anchors},
    "catalog": selectionJson(t.catalog),
    "provenance": selectionJson(t.provenance),
  }

func yesNo(b: bool): string =
  if b: "yes" else: "no"

func trustRows*(t: LcnPackageTrust): seq[seq[string]] =
  ## [G397] `trust show`'s fields in text, after the revision.
  var inForce = 0
  for a in t.signing.anchors:
    if t.inForce(a):
      inc inForce
  @[
    @["development", (if t.development: "on" else: "off")],
    @["profile", t.signing.profile],
    @["anchors", $t.signing.anchors.len & " (" & $inForce & " in force)"],
    @["catalog", selectionText(t.catalog)],
    @["provenance", selectionText(t.provenance)],
  ]

func anchorsTable*(t: LcnPackageTrust): string =
  ## [G397] One row per anchor. Names are quoted: they are compared byte for
  ## byte and may hold anything (PM l.418-419).
  var rows: seq[seq[string]]
  for a in t.signing.anchors:
    var names: seq[string]
    for n in a.packages:
      names.add(escapeJson(n))
    rows.add(
      @[
        toHex(a.kid),
        kidText(a.kid).get("-"),
        yesNo(a.development),
        yesNo(t.inForce(a)),
        names.join(" "),
        toHex(a.public_key),
      ]
    )
  table(["KID", "TEXT", "DEVELOPMENT", "IN_FORCE", "PACKAGES", "PUBLIC_KEY"], rows)

func field*(v: CborValue, key: string): Opt[CborValue] =
  if v.kind != ckMap:
    return Opt.none(CborValue)
  v.lookup(key)

func textField*(v: CborValue, key: string, absent = "-"): string =
  let f = v.field(key)
  if f.isNone:
    return absent
  let x = f.get
  case x.kind
  of ckText:
    x.text
  of ckUint:
    $x.uint
  of ckMap:
    # A choice rendered as a one-entry map or a { kind } map.
    let k = x.lookup("kind")
    if k.isSome and k.get.kind == ckText:
      k.get.text
    else:
      toDiag(x)
  else:
    toDiag(x)

func rcStateText*(s: LogosNSRuntimeControlState): string =
  ($s.kind).toLowerAscii

func rcModeText*(m: LogosNSRuntimeControlMode): string =
  case m.kind
  of LogosNSRuntimeControlModeKind.Direct: "direct"
  of LogosNSRuntimeControlModeKind.Local_transport: "local-transport"
  of LogosNSRuntimeControlModeKind.Remote_transport: "remote-transport"

func rcRemoteTargetText*(t: LogosNSRuntimeControlRemoteProviderTarget): string =
  ## Human-readable remote target summary for a facade record.
  let rt = t.runtime.runtime_instance_id.get("-")
  let where =
    case t.runtime.address.kind
    of LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_control_Tls_tcp_runtime_address:
      let a = t.runtime.address.arm_logos_NS_runtime_control_Tls_tcp_runtime_address
      a.host & ":" & $a.port
    of LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_control_Quic_runtime_address:
      let a = t.runtime.address.arm_logos_NS_runtime_control_Quic_runtime_address
      "quic://" & a.host & ":" & $a.port
    of LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_control_Unix_stream_runtime_address:
      let a = t.runtime.address.arm_logos_NS_runtime_control_Unix_stream_runtime_address
      "unix://" & a.path
  result = rt & "@" & where
  if t.provider.isSome:
    result.add("/" & t.provider.get)

proc moduleTable*(xs: openArray[LogosNSRuntimeControlModuleRecord]): string =
  ## Renders `list_modules` records, expanding to include MODE, PROVIDER and
  ## REMOTE columns when any remote-transport facade record is present.
  var hasFacade = false
  for x in xs:
    if x.mode.kind == LogosNSRuntimeControlModeKind.Remote_transport or x.remote.isSome:
      hasFacade = true
      break
  var rows: seq[seq[string]]
  for x in xs:
    let v = x.toCbor
    var failure = v.textField("failure", "")
    if x.reason.isSome:
      failure.add(
        (if failure.len > 0: " " else: "") & declaredText(v.textField("reason"))
      )
    if hasFacade:
      let prov = if x.provider.isSome: x.provider.get.provider else: "-"
      let rem =
        if x.remote.isSome:
          rcRemoteTargetText(x.remote.get)
        else:
          "-"
      rows.add(
        @[
          x.instance.get("-"),
          x.module,
          rcModeText(x.mode),
          prov,
          rcStateText(x.state),
          (if x.execution.isSome: $x.execution.get.revision else: "-"),
          rem,
          failure,
        ]
      )
    else:
      rows.add(
        @[
          x.instance.get("-"),
          x.module,
          rcStateText(x.state),
          (if x.execution.isSome: $x.execution.get.revision else: "-"),
          failure,
        ]
      )
  if hasFacade:
    table(
      [
        "INSTANCE", "MODULE", "MODE", "PROVIDER", "STATE", "REVISION", "REMOTE",
        "FAILURE",
      ],
      rows,
    )
  else:
    table(["INSTANCE", "MODULE", "STATE", "REVISION", "FAILURE"], rows)

proc readinessText*(
    r: LogosNSRuntimeControlGetReadinessResponse, rawBytes: openArray[byte]
): string =
  ## Renders `get_readiness` in text mode: for a remote-transport facade
  ## (`instance` and `execution` absent), formats a clean field table without
  ## `instance`/`execution`; for local instances, keeps diagnostic CBOR.
  if r.instance.isNone and r.execution.isNone:
    var rows = @[
      @["module", r.module],
      @["mode", "remote-transport"],
      @["provider", (if r.provider.isSome: r.provider.get.provider else: "-")],
      @["state", rcStateText(r.state)],
    ]
    if r.failure.isSome:
      rows.add(@["failure", r.failure.get])
    if r.reason.isSome:
      rows.add(@["reason", declaredText(r.reason.get)])
    return table(["FIELD", "VALUE"], rows)
  diagOf(rawBytes)

{.pop.}
