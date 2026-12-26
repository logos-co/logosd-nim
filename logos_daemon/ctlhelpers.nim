## Shared CLI helpers for Phase 2 live admin & configuration mutators:
## - Contract / method / event root resolution from `.lcnbd`, `.cddl`, or hex
## - Policy rule builder (all 7 CA scope kinds, `[I148]` discover splitting,
##   `[SPEC CA §3]` canonical set sorting, `[SPEC CA §3.6]` admission TTL)
## - Grant scope builder (all 6 non-admission scopes, strict `admission`
##   rejection per `[SPEC CA §3.6 l.472]`)
## - Inline permission constraint encoder validated against `logos_core/permissions`
## - Inline module configuration JSON / patch / `--set` encoder validated
##   directly against `get_configuration_schema`

{.push raises: [], gcsafe.}

import std/[algorithm, json, sequtils, sets, strutils, tables]
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
from logos_sdk_common/cbor/encode import cmpBytes
from logos_sdk_common/codegen/describe import readDescription
import logos_sdk_common/codegen/nimrt
import logos_sdk_common/commitment
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/iface/[accept, surface]
from logos_sdk_common/pins import CommitmentModelId, HashProfileId, HashSuiteId
import logos_core/authority/scopes
import logos_core/permissions
import ./[config, daemon_config_types, scopenotes]

export results

type ResolvedContract* = object
  named*: string ## "runtime-control" or "capability-authority", else ""
  root*: seq[byte] ## 32-byte schema_root when named == ""
  methods*: Table[string, seq[byte]]
    ## bare and qualified name -> 32-byte subtree root; empty where two documents
    ## of one kind declare the bare name
  events*: Table[string, seq[byte]] ## the same for events
  inInterface*: Table[seq[byte], seq[byte]]
    ## [G1425] by the root of a method or event of an interface that the contract
    ## implements: the interface's root
  extended*: seq[ResolvedContract]
    ## the earlier contracts the module still provides, each with its own names

func sortDedupCbor*(items: openArray[CborValue]): seq[CborValue] =
  var keyed: seq[(seq[byte], CborValue)]
  for x in items:
    keyed.add((encodeCbor(x), x))
  keyed.sort(
    proc(a, b: (seq[byte], CborValue)): int =
      cmpBytes(a[0], b[0])
  )
  for i, x in keyed:
    if i > 0 and x[0] == keyed[i - 1][0]:
      continue
    result.add(x[1])

func canonicalPolicyCbor*(v: CborValue): CborValue =
  ## [SPEC CA §3] Recursively sorts and deduplicates arrays in deterministic-CBOR order.
  case v.kind
  of ckArray:
    var items: seq[CborValue]
    for x in v.items:
      items.add(canonicalPolicyCbor(x))
    cborArray(sortDedupCbor(items))
  of ckMap:
    var entries: seq[CborEntry]
    for e in v.entries:
      entries.add((e.key, canonicalPolicyCbor(e.value)))
    cborMap(entries)
  else:
    v

func commitmentCbor*(root: openArray[byte]): CborValue =
  cborMap(
    (cbor("commitment_model"), cbor(CommitmentModelId)),
    (cbor("schema_root"), cbor(@root)),
    (cbor("hash_profile"), cbor(HashProfileId)),
    (cbor("hash_suite"), cbor(HashSuiteId)),
  )

func bareOf(name, ns: string): string =
  if ns.len > 0 and name.startsWith(ns & "."):
    name[ns.len + 1 .. ^1]
  else:
    let dot = name.rfind('.')
    if dot >= 0 and dot + 1 < name.len:
      name[dot + 1 .. ^1]
    else:
      name

func eventNames(name: string): seq[string] =
  ## An event's name, and without its `_event` ending.
  result = @[name]
  if name.endsWith("_event"):
    result.add(name[0 ..< name.len - "_event".len])

func addNames(t: var Table[string, seq[byte]], own: Table[string, seq[byte]]) =
  ## The names of further documents: what is there keeps its name.
  for name, root in own:
    if name notin t:
      t[name] = root

func addName(t: var Table[string, seq[byte]], name: string, root: seq[byte]) =
  ## Within documents of one kind: a name that means two declarations means
  ## neither.
  if t.getOrDefault(name, root) == root:
    t[name] = root
  else:
    t[name] = @[]

proc namesOf(
    docs: openArray[Contract]
): (Table[string, seq[byte]], Table[string, seq[byte]]) =
  for c in docs:
    for d in c.model.declarations:
      let sub = @(declarationRoot(c.model, d))
      for name in [d.name, bareOf(d.name, c.model.namespace)]:
        case d.kind
        of dkMethod:
          result[0].addName(name, sub)
        of dkEvent:
          for x in eventNames(name):
            result[1].addName(x, sub)
        else:
          discard

proc resolvedOf(
    path: string, primary: Opt[Contract], interfaces, extends: seq[Contract]
): Result[ResolvedContract, string] =
  ## The contract a file describes, every root computed from its schema. The
  ## root is the primary contract's; a module without one provides interfaces,
  ## and only a single one can be meant.
  var res: ResolvedContract
  if primary.isSome:
    res.root = @(primary.get.root)
    (res.methods, res.events) = namesOf([primary.get])
  elif interfaces.len == 1:
    res.root = @(interfaces[0].root)
  else:
    return err(
      path & " has no contract of its own and " & $interfaces.len &
        " interfaces: give the one you mean, as its own file or its 64-hex root"
    )
  if primary.isSome:
    # None of these is a declaration of the contract too, or of an earlier one, as
    # long as the module's namespace is not the interface's: each document has its
    # own, and it is part of the root [SPEC INTERFACE §1.4].
    for i in interfaces:
      for d in i.model.declarations:
        if d.kind in {dkMethod, dkEvent}:
          res.inInterface[@(declarationRoot(i.model, d))] = @(i.root)
  for docs in [interfaces, extends]:
    let (methods, events) = namesOf(docs)
    res.methods.addNames(methods)
    res.events.addNames(events)
  for c in extends:
    let (methods, events) = namesOf([c])
    res.extended.add(
      ResolvedContract(root: @(c.root), methods: methods, events: events)
    )
  ok(res)

proc readText(path: string): Result[string, string] =
  try:
    ok(readFile(path))
  except IOError as e:
    err("cannot read " & path & ": " & e.msg)

proc resolveFromLcnbd(path: string): Result[ResolvedContract, string] =
  ## [IMPL-DECISION G1388] The roots are computed from the schema the file
  ## carries (`readDescription`), never taken from the file.
  let raw = ?readText(path)
  let (d, _) = readDescription(raw.toOpenArrayByte(0, raw.high)).valueOr:
    return err(
      path & ": " & error &
        ". Describe the module again with this SDK, or give the contract's 64-hex root"
    )
  resolvedOf(path, d.primary, d.interfaces, d.extends)

proc resolveFromCddl(
    path: string, ifacePaths, suppPaths, extPaths: openArray[string]
): Result[ResolvedContract, string] =
  let primary = ?readText(path)
  var ifaces, supp, exts: seq[string]
  for p in ifacePaths:
    ifaces.add(?readText(p))
  for p in suppPaths:
    supp.add(?readText(p))
  for p in extPaths:
    exts.add(?readText(p))
  let set = acceptContractSet(primary, ifaces, supp, AcceptOptions(byOwnName: true)).valueOr:
    return err(path & ": " & error)
  if exts.len == 0:
    return resolvedOf(path, Opt.some(set.primary), set.interfaces, @[])
  let b = acceptBinding(
    set.primary.model.moduleName.get("module"),
    Opt.some(primary),
    ifaces,
    supp,
    AcceptOptions(byOwnName: true),
    exts,
  ).valueOr:
    return err(path & ": " & error)
  resolvedOf(path, b.primary, b.interfaces, b.extends)

proc resolveContractSpec*(
    spec: string,
    ifacePaths: openArray[string] = @[],
    suppPaths: openArray[string] = @[],
    extPaths: openArray[string] = @[],
): Result[ResolvedContract, string] =
  ## Resolves `--contract` from `"runtime-control"`, `"capability-authority"`,
  ## `@FILE.lcnbd`, `@FILE.cddl`, or 64-hex root. The further files belong to a
  ## `.cddl`; the others say all by themselves.
  let isCddl = spec.startsWith("@") and not spec.endsWith(".lcnbd")
  if not isCddl and ifacePaths.len + suppPaths.len + extPaths.len > 0:
    return err(
      "--interface, --supporting and --extends FILE.cddl belong to --contract " &
        "@FILE.cddl, not to " & spec
    )
  if spec == "runtime-control" or spec == "capability-authority":
    return ok(ResolvedContract(named: spec))
  if spec.startsWith("@"):
    let path = spec[1 .. ^1]
    if path.len == 0:
      return err("--contract @FILE requires a path")
    if path.endsWith(".lcnbd"):
      return resolveFromLcnbd(path)
    return resolveFromCddl(path, ifacePaths, suppPaths, extPaths)
  let b = hex.fromHex(spec).valueOr:
    return err(
      "--contract must be @FILE.lcnbd, @FILE.cddl, 64-hex root, runtime-control, or capability-authority: " &
        error
    )
  if b.len != 32:
    return err("--contract hex root must be 32 bytes (64 hex characters)")
  ok(ResolvedContract(root: b))

proc resolveRoot(
    what, spec: string, names: Table[string, seq[byte]]
): Result[seq[byte], string] =
  if spec in names:
    let root = names.getOrDefault(spec)
    if root.len == 0:
      return err(
        what & " " & spec & " is declared in several documents of --contract: give " &
          "its name with the namespace"
      )
    return ok(root)
  let b = hex.fromHex(spec)
  if b.isOk and b.get.len == 32:
    return ok(b.get)
  err(
    what & " " & spec &
      " is not a 64-hex root and could not be resolved from --contract (@FILE.lcnbd or @FILE.cddl)"
  )

proc resolveMethodRoot*(
    spec: string, contract: Opt[ResolvedContract]
): Result[seq[byte], string] =
  resolveRoot("method", spec, contract.get(ResolvedContract()).methods)

proc resolveEventRoot*(
    spec: string, contract: Opt[ResolvedContract]
): Result[seq[byte], string] =
  resolveRoot("event", spec, contract.get(ResolvedContract()).events)

# Network address & export helpers --------------------------------------------

proc parseHostPortSpec*(spec: string): Result[(string, uint16), string] =
  let colon = spec.rfind(':')
  if colon <= 0 or colon >= spec.len - 1:
    return err("expected HOST:PORT, got " & spec)
  var host = spec[0 ..< colon]
  if host.startsWith("[") and host.endsWith("]") and host.len > 2:
    host = host[1 .. ^2]
  let portStr = spec[colon + 1 .. ^1]
  var p: int
  try:
    p = parseInt(portStr)
  except ValueError:
    return err("invalid port in " & spec)
  if p < 1 or p > 65535:
    return err("port must be 1..65535, got " & $p)
  ok((host, uint16(p)))

proc makeListenerAddressCbor*(
    host: string,
    port: uint16,
    profile = "logos.remote.tls-tcp",
    serverName = Opt.none(string),
    transport = "tls-tcp",
): CborValue =
  var entries: seq[CborEntry] = @[
    (cbor("transport"), cbor(transport)),
    (cbor("host"), cbor(host)),
    (cbor("port"), cbor(uint64(port))),
    (cbor("profile"), cbor(profile)),
  ]
  if serverName.isSome and serverName.get.len > 0:
    entries.add((cbor("server_name"), cbor(serverName.get)))
  cborMap(entries)

# Inline permissions encoder (validated against logos_core/permissions) -------

proc jsonToCborGeneric*(j: JsonNode, at = ""): Result[CborValue, string] =
  ## `at`: the key of `j`. A refusal names it, never the value, which can be secret.
  case j.kind
  of JNull:
    ok(cborNull())
  of JBool:
    ok(cbor(j.bval))
  of JInt:
    if j.num >= 0:
      ok(cbor(uint64(j.num)))
    else:
      ok(cbor(int64(j.num)))
  of JFloat:
    err("CBOR deterministic values do not accept floating-point numbers")
  of JString:
    # `std/json` keeps a number past `int64` as a text that it prints unquoted.
    if not ($j).startsWith("\""):
      try:
        return ok(cbor(uint64(parseBiggestUInt(j.str))))
      except ValueError:
        return err(
          (if at.len > 0: at & ": the number" else: "the number") & " is past 64 bits"
        )
    ok(cbor(j.str))
  of JArray:
    var items: seq[CborValue]
    for i, el in j.elems:
      items.add(?jsonToCborGeneric(el, at & "[" & $i & "]"))
    ok(cborArray(items))
  of JObject:
    var entries: seq[CborEntry]
    for k, val in j.fields:
      let cv = ?jsonToCborGeneric(val, (if at.len > 0: at & "." else: "") & k)
      entries.add((cbor(k), cv))
    ok(cborMap(entries))

proc parseKvSpec(
    what, spec: string, known: openArray[string]
): Result[Table[string, string], string] =
  ## `KEY=VALUE` pairs parted by `;` or `,`. A key that is not one of `known`, a
  ## key given twice, and a key without a value are refused: each would leave a
  ## limit out.
  var t = initTable[string, string]()
  for rawPart in spec.split({';', ','}):
    let part = rawPart.strip()
    if part.len == 0:
      continue
    let eq = part.find('=')
    if eq <= 0:
      return err(what & ": expected KEY=VALUE in " & spec)
    let key = part[0 ..< eq].strip()
    let value = part[eq + 1 .. ^1].strip()
    if key notin known:
      return err(what & " has no limit " & key & "; it has " & known.join(", "))
    if value.len == 0:
      return err(what & ": " & key & " has no value")
    if key in t:
      return err(what & ": " & key & " is given twice")
    t[key] = value
  ok(t)

proc splitListTokens(s: string): seq[string] =
  for p in s.split({'+', '|', ','}):
    let t = p.strip()
    if t.len > 0:
      result.add(t)

const
  NoLimit* = "any" ## the word for a permission without a limit
  OwnPrefix = "logos-core-nim."

func fullPermissionName*(name: string): string =
  ## The permission's name; the Runtime's own may be given without
  ## `logos-core-nim.`.
  if OwnPrefix & name in OwnPermissions:
    OwnPrefix & name
  else:
    name

func checkPermissionName*(name: string): Result[void, string] =
  ## [IMPL-DECISION G1383] A name without a dot is a short one, so it is one of
  ## ours or mistyped. A full name need not be known here: whoever defines a
  ## permission names it (CA l.433-437), and logosd may be newer than this program.
  if name.len == 0:
    return err("a permission needs a name")
  if '.' notin name and OwnPrefix & name notin OwnPermissions:
    var short: seq[string]
    for own in OwnPermissions:
      short.add(own[OwnPrefix.len .. ^1])
    return err(
      "unknown permission " & name & ": the short names are " & short.join(", ") &
        "; any other permission is given by its full name"
    )
  ok()

func noLimitText(fullName: string): string =
  fullName.noLimit & ": write its limits, or " & NoLimit & " if it is to have none"

proc encodeInlinePermission*(
    permName, spec: string
): Result[LogosNSRuntimeControlPermissionSetting, string] =
  ## Encodes one inline permission (`host-ambient`, `fs-read`, `fs-write`,
  ## `net-listen`, `net-outbound`, `process-spawn`, `resources`, `display`)
  ## and validates it directly against `logos_core/permissions` (`profileV3`).
  ## [IMPL-DECISION G1383] What it does not understand it refuses, and a
  ## permission without a limit needs the word `any`. A full name that is none of
  ## these goes as it is with the empty constraints, and logosd decides; its limits
  ## cannot be encoded here.
  ?checkPermissionName(permName)
  let fullName = fullPermissionName(permName)
  var val: CborValue
  let trimmed = spec.strip()
  if fullName notin OwnPermissions:
    if trimmed.len > 0:
      return err(
        "logosctl does not know the limits of " & fullName & ": give them as " & fullName &
          "=@FILE, a file with the constraints in CBOR"
      )
    return ok(
      LogosNSRuntimeControlPermissionSetting(
        permission: fullName, constraints: encodeCbor(cborMap())
      )
    )
  if trimmed.startsWith("{"):
    var j: JsonNode
    try:
      j = parseJson(trimmed)
    except CatchableError as e:
      return err(fullName & ": invalid JSON constraints: " & e.msg)
    val = ?jsonToCborGeneric(j)
    # Canonicalize known set fields if arrays.
    if val.kind == ckMap:
      var entries: seq[CborEntry]
      for (k, v) in val.entries:
        if k.kind == ckText and k.text in [
          "paths", "protocols", "tcp_ports", "features"
        ] and v.kind == ckArray:
          entries.add((k, cborArray(sortDedupCbor(v.items))))
        else:
          entries.add((k, v))
      val = cborMap(entries)
    if fullName in Limitable and val.kind == ckMap and val.entries.len == 0:
      return err(noLimitText(fullName))
  elif fullName in Limitable and trimmed == NoLimit:
    val = cborMap()
  elif fullName in Limitable and trimmed.len == 0:
    return err(noLimitText(fullName))
  else:
    case fullName
    of HostAmbient:
      if trimmed.len > 0:
        return err(fullName & " takes no limits, got " & trimmed)
      val = cborMap()
    of FsRead, FsWrite:
      var paths: seq[CborValue]
      for p in trimmed.split(','):
        let tp = p.strip()
        if tp.len > 0:
          paths.add(cbor(tp))
      if paths.len == 0:
        return err(fullName & " requires at least one normalized absolute path")
      val = cborMap((cbor("paths"), cborArray(sortDedupCbor(paths))))
    of NetListen, NetOutbound:
      if trimmed == "loopback":
        val = cborMap((cbor("scope"), cbor("loopback")))
      else:
        let kv =
          ?parseKvSpec(fullName, trimmed, ["protocols", "scope", "tcp_ports", "ports"])
        if kv.len == 0:
          return err(noLimitText(fullName))
        if "tcp_ports" in kv and "ports" in kv:
          return err(fullName & ": tcp_ports and ports are the same limit: give one")
        var entries: seq[CborEntry]
        if "protocols" in kv:
          var ps: seq[CborValue]
          for tok in splitListTokens(kv.getOrDefault("protocols")):
            ps.add(cbor(tok))
          entries.add((cbor("protocols"), cborArray(sortDedupCbor(ps))))
        if "scope" in kv:
          entries.add((cbor("scope"), cbor(kv.getOrDefault("scope"))))
        let portsStr =
          if "tcp_ports" in kv:
            kv.getOrDefault("tcp_ports")
          elif "ports" in kv:
            kv.getOrDefault("ports")
          else:
            ""
        if portsStr.len > 0:
          var ports: seq[CborValue]
          for tok in splitListTokens(portsStr):
            var p: int
            try:
              p = parseInt(tok)
            except ValueError:
              return err(fullName & ": invalid port " & tok)
            if p < 0 or p > 65535:
              return err(fullName & ": port out of range " & tok)
            ports.add(cbor(uint64(p)))
          entries.add((cbor("tcp_ports"), cborArray(sortDedupCbor(ports))))
        val = cborMap(entries)
    of ProcessSpawn:
      var nStr = trimmed
      if trimmed.contains('='):
        let kv = ?parseKvSpec(fullName, trimmed, ["max_processes", "max"])
        if kv.len != 1:
          return err(fullName & ": max_processes and max are the same limit: give one")
        for v in kv.values:
          nStr = v
      var n: int
      try:
        n = parseInt(nStr)
      except ValueError:
        return err(fullName & ": invalid max_processes " & nStr)
      if n < 1 or n > int(MaxSandboxProcesses):
        return err(fullName & ": max_processes must be 1.." & $MaxSandboxProcesses)
      val = cborMap((cbor("max_processes"), cbor(uint64(n))))
    of Resources:
      let kv = ?parseKvSpec(
        fullName,
        trimmed,
        ["max_memory_bytes", "max_open_files", "max_file_size_bytes", "max_cpu_seconds"],
      )
      if kv.len == 0:
        return err(noLimitText(fullName))
      var entries: seq[CborEntry]
      for k, vStr in kv:
        var n: uint64
        try:
          n = parseBiggestUInt(vStr).uint64
        except ValueError:
          return err(fullName & ": " & k & " expects unsigned integer, got " & vStr)
        entries.add((cbor(k), cbor(n)))
      val = cborMap(entries)
    of Display:
      if trimmed.len == 0 or trimmed == "default" or trimmed == "base":
        val = cborMap()
      else:
        var featRaw = trimmed
        if trimmed.startsWith("features="):
          featRaw = trimmed["features=".len .. ^1]
        var fs: seq[CborValue]
        for tok in splitListTokens(featRaw):
          fs.add(cbor(tok))
        if fs.len == 0:
          val = cborMap()
        else:
          val = cborMap((cbor("features"), cborArray(sortDedupCbor(fs))))
    else:
      discard # `OwnPermissions` has no other
  let bytes = encodeCbor(val)
  let prof = profileV3()
  let checkRes = prof.validate(fullName, bytes)
  if checkRes.isErr:
    return
      err(fullName & " constraints failed profile validation (" & $checkRes.error & ")")
  ok(LogosNSRuntimeControlPermissionSetting(permission: fullName, constraints: bytes))

# Inline module configuration encoder (validated against live schema) ---------

proc mergeCborMaps(base, patch: CborValue): CborValue =
  if base.kind != ckMap or patch.kind != ckMap:
    return patch
  var entries: seq[CborEntry]
  var patchKeys = initHashSet[seq[byte]]()
  for (pk, _) in patch.entries:
    patchKeys.incl(encodeCbor(pk))
  for (bk, bv) in base.entries:
    let kBytes = encodeCbor(bk)
    if kBytes in patchKeys:
      for (pk, pv) in patch.entries:
        if encodeCbor(pk) == kBytes:
          entries.add((bk, mergeCborMaps(bv, pv)))
          break
    else:
      entries.add((bk, bv))
  var baseKeys = initHashSet[seq[byte]]()
  for (bk, _) in base.entries:
    baseKeys.incl(encodeCbor(bk))
  for (pk, pv) in patch.entries:
    if encodeCbor(pk) notin baseKeys:
      entries.add((pk, pv))
  cborMap(entries)

proc parseSetValue(raw: string): CborValue =
  if raw == "true":
    return cbor(true)
  if raw == "false":
    return cbor(false)
  if raw.startsWith("{") or raw.startsWith("[") or raw.startsWith("\""):
    try:
      let j = parseJson(raw)
      let c = jsonToCborGeneric(j)
      if c.isOk:
        return c.get
    except CatchableError:
      discard
  if raw.startsWith("hex:"):
    let b = hex.fromHex(raw[4 .. ^1])
    if b.isOk:
      return cbor(b.get)
  var isInt = raw.len > 0
  for i, ch in raw:
    if i == 0 and ch == '-' and raw.len > 1:
      continue
    if ch notin {'0' .. '9'}:
      isInt = false
      break
  if isInt:
    try:
      if raw.startsWith("-"):
        return cbor(parseBiggestInt(raw).int64)
      else:
        return cbor(parseBiggestUInt(raw).uint64)
    except ValueError:
      discard
  cbor(raw)

proc applySetPath(base: CborValue, path: seq[string], val: CborValue): CborValue =
  if path.len == 0:
    return val
  let head = cbor(path[0])
  var nextVal = val
  if path.len > 1:
    var subBase = cborMap()
    if base.kind == ckMap:
      let ex = base.lookup(path[0])
      if ex.isSome:
        subBase = ex.get
    nextVal = applySetPath(subBase, path[1 .. ^1], val)
  mergeCborMaps(base, cborMap((head, nextVal)))

proc unsetPath(spec: string): Result[seq[string], string] =
  ## `--unset`'s key: `a.b`, or a JSON list of the parts, `["a.b","c"]`, for a key
  ## with a dot.
  var path: seq[string]
  if spec.startsWith("["):
    var j: JsonNode
    try:
      j = parseJson(spec)
    except CatchableError as e:
      return err("--unset " & spec & ": " & e.msg)
    for x in j:
      if x.kind != JString:
        return err("--unset " & spec & ": each part of a key is a text")
      path.add(x.getStr)
  else:
    path = spec.split('.')
  if path.len == 0 or spec.len == 0:
    return err("--unset requires a KEY")
  ok(path)

proc unsetAt(base: CborValue, path: openArray[string]): Opt[CborValue] =
  ## `base` without the key at `path`; none where there is no such key.
  if base.kind != ckMap:
    return
  let head = encodeCbor(cbor(path[0]))
  var entries: seq[CborEntry]
  var found = false
  for (k, v) in base.entries:
    if encodeCbor(k) != head:
      entries.add((k, v))
      continue
    found = true
    if path.len > 1:
      let rest = unsetAt(v, path.toOpenArray(1, path.high))
      if rest.isNone:
        return
      entries.add((k, rest.get))
  if found:
    return Opt.some(cborMap(entries))

proc encodeInlineModuleConfig*(
    schemaDoc, schemaRoot: string,
    curCbor: Opt[seq[byte]],
    jsonStr: Opt[string],
    patchJsonStr: Opt[string],
    setArgs: openArray[string],
    unsetArgs: openArray[string] = [],
): Result[seq[byte], string] =
  ## Builds a deterministic RFC 8949 CBOR configuration value from `--json`, or
  ## from the current one by repeatable `--unset KEY`, then `--patch-json`, then
  ## repeatable `--set KEY=VAL`, and validates it directly against the module's
  ## configuration schema before staging. Keys are removed first, so a map can be
  ## replaced whole: `--unset a --set a.b=1`.
  var val = cborMap()
  if jsonStr.isSome:
    if patchJsonStr.isSome or setArgs.len > 0 or unsetArgs.len > 0:
      return
        err("a whole JSON value and --patch-json, --set or --unset exclude each other")
    var j: JsonNode
    try:
      j = parseJson(jsonStr.get)
    except CatchableError as e:
      return err("--json: " & e.msg)
    val = ?jsonToCborGeneric(j)
  else:
    if curCbor.isSome and curCbor.get.len > 0:
      val = decodeCbor(curCbor.get).valueOr:
        return err("current configuration does not decode: " & error.msg)
    for spec in unsetArgs:
      let path = ?unsetPath(spec)
      val = unsetAt(val, path).valueOr:
        return err("--unset " & spec & ": the value has no such key")
    if patchJsonStr.isSome:
      var j: JsonNode
      try:
        j = parseJson(patchJsonStr.get)
      except CatchableError as e:
        return err("--patch-json: " & e.msg)
      let patch = ?jsonToCborGeneric(j)
      val = mergeCborMaps(val, patch)
    for i, kv in setArgs:
      let eq = kv.find('=')
      if eq <= 0:
        # The word can be a value whose key was forgotten.
        return err("--set requires KEY=VALUE: number " & $(i + 1) & " has no key and =")
      let keyPath = kv[0 ..< eq].split('.')
      let v = parseSetValue(kv[eq + 1 .. ^1])
      val = applySetPath(val, keyPath, v)
  let set = acceptContractSet(schemaDoc, [], [], AcceptOptions(byOwnName: true)).valueOr:
    return err("configuration schema failed to load: " & error)
  let gs = loadSchemaSet(set)
  gs.check(schemaRoot, val).isOkOr:
    return err("configuration value does not match schema " & schemaRoot & ": " & error)
  ok(encodeCbor(val))

# Policy Rule & Grant Scope Builders ------------------------------------------

const FarControl =
  "a runtime-control scope with --remote-runtime allows nothing. For another " &
  "Runtime, write --scope remote-use --remote-runtime R --address HOST:PORT: before " &
  "a module reaches it, this one asks for remote use, with the address. For this " &
  "Runtime, leave --remote-runtime out"
  ## [G1384] The way out for who has the form from before 513c8faa, or who names
  ## this Runtime by its own id, which `runtimes` never means (G574).

type
  SelectorSpec* = object
    instances*: seq[string]
    modules*: seq[string]
    packages*: seq[string]
    signers*: seq[seq[byte]]
    runtimes*: seq[string]
    admission*: bool

  PermissionBuildSpec* = object
    permission*: string
    constraints*: Opt[seq[byte]] ## none: any constraints (a policy pattern alone)

  ScopeBuildSpec* = object
    scopeKind*: string
    contract*: Opt[ResolvedContract]
    actions*: seq[string]
    includeExtends*: bool ## the same for each earlier contract of `contract`
    providers*: SelectorSpec
    targets*: SelectorSpec
    methods*: seq[string]
    publishEvents*: seq[string]
    subscribeEvents*: seq[string]
    events*: seq[string]
    modes*: seq[string]
    placements*: seq[string]
    hostGroups*: seq[string]
    runtimes*: seq[string]
    profiles*: seq[string]
    bindingRuntime*: string
    bindingListener*: Opt[CborValue]
    bindingAdmission*: Opt[CborValue]
    admissionExport*: Opt[CborValue]
    validityMs*: Opt[uint64]
    permission*: string
    constraints*: Opt[seq[byte]]
    permissions*: seq[PermissionBuildSpec]
      ## beside a module-execution scope: what the start may bring with it

func buildSelectorCbor(s: SelectorSpec): CborValue =
  var entries: seq[CborEntry]
  if s.instances.len > 0:
    var xs: seq[CborValue]
    for x in s.instances:
      xs.add(cbor(x))
    entries.add((cbor("instances"), cborArray(sortDedupCbor(xs))))
  if s.modules.len > 0:
    var xs: seq[CborValue]
    for x in s.modules:
      xs.add(cbor(x))
    entries.add((cbor("modules"), cborArray(sortDedupCbor(xs))))
  if s.packages.len > 0:
    var xs: seq[CborValue]
    for x in s.packages:
      xs.add(cbor(x))
    entries.add((cbor("packages"), cborArray(sortDedupCbor(xs))))
  if s.signers.len > 0:
    var xs: seq[CborValue]
    for x in s.signers:
      xs.add(cbor(x))
    entries.add((cbor("signers"), cborArray(sortDedupCbor(xs))))
  if s.runtimes.len > 0:
    var xs: seq[CborValue]
    for x in s.runtimes:
      xs.add(cbor(x))
    entries.add((cbor("runtimes"), cborArray(sortDedupCbor(xs))))
  if s.admission:
    entries.add((cbor("admission"), cbor(true)))
  cborMap(entries)

func selectorNonEmpty*(s: SelectorSpec): bool =
  s.instances.len > 0 or s.modules.len > 0 or s.packages.len > 0 or s.signers.len > 0 or
    s.runtimes.len > 0 or s.admission

func textArray(xs: openArray[string]): CborValue =
  var items: seq[CborValue]
  for x in xs:
    items.add(cbor(x))
  cborArray(sortDedupCbor(items))

proc accessOf(
    spec: ScopeBuildSpec, byName: bool, toRemove = false
): Result[seq[CborEntry], string] =
  ## The method and event lists of a provider-access scope. `byName`: the
  ## Runtime's own contracts, whose policy patterns name their methods. An option
  ## for which the scope has no action is refused: it would limit nothing. So is a
  ## name that only an interface of the contract declares [IMPL-DECISION G1425]: no
  ## route to the contract carries it, so an allow would give nothing and a deny
  ## stop nothing. `toRemove`: such a rule may be there from before.
  template needs(option: string, given: bool, action: string) =
    if given and action notin spec.actions and "establish-route" notin spec.actions and
        "renew-route" notin spec.actions:
      return err(
        option & " limits --action " & action &
          ", establish-route or renew-route, and none of them is given"
      )

  needs("--method", spec.methods.len > 0, "call")
  needs("--publish-event", spec.publishEvents.len > 0, "publish-event")
  needs("--subscribe-event", spec.subscribeEvents.len > 0, "subscribe-event")
  var pubEvents = spec.publishEvents
  var subEvents = spec.subscribeEvents
  if spec.events.len > 0:
    if pubEvents.len + subEvents.len > 0:
      return err(
        "--event is for the event actions given: beside --publish-event or " &
          "--subscribe-event, use these two alone"
      )
    if "publish-event" in spec.actions:
      pubEvents = spec.events
    else:
      needs("--event", true, "subscribe-event")
    if "subscribe-event" in spec.actions or "publish-event" notin spec.actions:
      subEvents = spec.events
  var entries: seq[CborEntry]
  template add(key: string, names: seq[string], resolve: untyped) =
    if names.len > 0:
      var xs: seq[CborValue]
      for name in names:
        if byName:
          xs.add(cbor(name))
          continue
        let root = ?resolve(name, spec.contract)
        let its = spec.contract.get(ResolvedContract()).inInterface.getOrDefault(root)
        if its.len > 0 and not toRemove:
          return err(
            name & " belongs to an interface that --contract implements, and a scope " &
              "on the contract does not cover it: write one on the interface, with " &
              "--contract " & hex.toHex(its) & ", and " & hex.toHex(root) &
              " in place of the name"
          )
        xs.add(cbor(root))
      entries.add((cbor(key), cborArray(sortDedupCbor(xs))))

  add("methods", spec.methods, resolveMethodRoot)
  add("publish_events", pubEvents, resolveEventRoot)
  add("subscribe_events", subEvents, resolveEventRoot)
  ok(entries)

func splitsDiscover*(spec: ScopeBuildSpec): bool =
  ## [I148] Discovery names no provider, no method and no event: beside any of
  ## them it stands in a scope of its own, and then for every provider.
  spec.scopeKind == "provider-access" and "discover" in spec.actions and (
    selectorNonEmpty(spec.providers) or
    spec.methods.len + spec.events.len + spec.publishEvents.len +
    spec.subscribeEvents.len > 0
  )

proc providerScopes(
    spec: ScopeBuildSpec,
    contract: CborValue,
    providers: Opt[CborValue],
    access: seq[CborEntry],
): seq[CborValue] =
  func scope(actions: seq[string]): seq[CborEntry] =
    @[
      (cbor("kind"), cbor("provider-access")),
      (cbor("contract"), contract),
      (cbor("actions"), textArray(actions)),
    ]

  var actions = spec.actions
  if spec.splitsDiscover:
    result.add(cborMap(scope(@["discover"])))
    actions.keepItIf(it != "discover")
  if actions.len > 0:
    var entries = scope(actions)
    if providers.isSome:
      entries.add((cbor("providers"), providers.get))
    if access.len > 0:
      entries.add((cbor("access"), cborMap(access)))
    result.add(cborMap(entries))

proc lacking(names: seq[string], table: Table[string, seq[byte]]): seq[string] =
  ## Of `names`, bare, qualified or as roots, those that `table` does not have.
  for name in names:
    let r = hex.fromHex(name)
    var found = table.getOrDefault(name).len > 0
    if r.isOk:
      for x in table.values:
        found = found or x == r.get
    if not found:
      result.add(name)

proc earlierNote*(spec: ScopeBuildSpec): Opt[string] =
  ## [IMPL] What a deny rule on a module's contract leaves out: the earlier
  ## contracts that the module still provides. A caller that names one of them is
  ## not refused by it. Known where the contract's file says what it extends.
  if spec.scopeKind != "provider-access" or spec.includeExtends or spec.contract.isNone:
    return Opt.none(string)
  let events = spec.events & spec.publishEvents & spec.subscribeEvents
  var open, missing: seq[string]
  for e in spec.contract.get.extended:
    let no = lacking(spec.methods, e.methods) & lacking(events, e.events)
    if spec.methods.len + events.len == 0 or no.len < spec.methods.len + events.len:
      open.add(hex.toHex(e.root))
    for name in no:
      if name notin missing:
        missing.add(name)
  if open.len == 0:
    return Opt.none(string)
  let s = if open.len > 1: "s" else: ""
  var text =
    "the rule refuses nothing on the earlier contract" & s & " " & open.join(", ") &
    ", which the module still provides: with --include-extends it holds there too"
  if missing.len > 0:
    text.add(
      ", but not every earlier contract has " & missing.join(", ") &
        ": deny that by a rule for each contract that has it, without --include-extends"
    )
  Opt.some(text)

proc extendedSpecs(spec: ScopeBuildSpec): Result[seq[ScopeBuildSpec], string] =
  ## [IMPL-DECISION G1385] `--include-extends`: the same scope for each earlier
  ## contract, each method and event looked up in that contract. One that lacks
  ## a name refuses the whole: without the name the scope would hold every method.
  let c = spec.contract.get(ResolvedContract())
  if c.extended.len == 0:
    return err("--include-extends: the contract extends no earlier one")
  var specs: seq[ScopeBuildSpec]
  for e in c.extended:
    let root = hex.toHex(e.root)
    let noMethod = lacking(spec.methods, e.methods)
    if noMethod.len > 0:
      return err(
        "--include-extends: the earlier contract " & root & " has no method " &
          noMethod[0] & ": write a rule for it alone, without --include-extends"
      )
    let noEvent =
      lacking(spec.events & spec.publishEvents & spec.subscribeEvents, e.events)
    if noEvent.len > 0:
      return err(
        "--include-extends: the earlier contract " & root & " has no event " & noEvent[
          0
        ] & ": write a rule for it alone, without --include-extends"
      )
    var own = spec
    own.contract = Opt.some(e)
    own.includeExtends = false
    specs.add(own)
  ok(specs)

func permissionScopes(spec: ScopeBuildSpec): seq[CborValue] =
  for p in spec.permissions:
    var entries: seq[CborEntry] =
      @[(cbor("kind"), cbor("permission")), (cbor("permission"), cbor(p.permission))]
    if p.constraints.isSome:
      entries.add((cbor("constraints"), cbor(p.constraints.get)))
    result.add(cborMap(entries))

proc buildPolicyScopesCbor*(
    spec: ScopeBuildSpec, deny = false, toRemove = false
): Result[seq[CborValue], string] =
  ## Builds canonical `lcn.ap_scope` patterns for ALL 7 CA policy scope kinds.
  ## Automatically splits `discover` without `providers` per `[I148]`.
  ## `toRemove`: the rule is there, and only looked for.
  if spec.includeExtends and spec.scopeKind != "provider-access":
    return err("--include-extends belongs to --scope provider-access")
  if spec.permissions.len > 0 and spec.scopeKind != "module-execution":
    return err("permission options belong to --scope module-execution")
  case spec.scopeKind
  of "provider-access":
    if spec.contract.isNone:
      return err("provider-access scope requires --contract")
    if spec.actions.len == 0:
      return err("provider-access scope requires at least one --action")
    if deny and spec.splitsDiscover:
      return err(
        "a rule cannot refuse the discovery of one provider or method: a " &
          "discovery names neither, so it is refused at every provider or at none. " &
          "Leave discover out, or refuse it by a rule of its own without them"
      )
    let named = spec.contract.get.named
    let contract =
      if named.len > 0:
        cbor(named)
      else:
        commitmentCbor(spec.contract.get.root)
    let providers =
      if selectorNonEmpty(spec.providers):
        Opt.some(buildSelectorCbor(spec.providers))
      else:
        Opt.none(CborValue)
    var scopes = providerScopes(
      spec, contract, providers, ?accessOf(spec, named.len > 0, toRemove)
    )
    if spec.includeExtends:
      for own in ?extendedSpecs(spec):
        scopes.add(?buildPolicyScopesCbor(own, deny))
    ok(sortDedupCbor(scopes))
  of "runtime-control":
    # [IMPL-DECISION G1386] A request names one method or one event, never both
    # (core's `authscopes.nim`): `methods` alone covers its methods and, in an
    # allow, every event; `methods: []` with `events` covers these events alone.
    let (m, e) = (spec.methods.len > 0, spec.events.len > 0)
    if spec.runtimes.len > 0:
      # [G1384] For a deny, or to take away a rule from before.
      if not deny and not toRemove:
        return err(FarControl)
      # [G574] Such a deny is whole.
      if m or e or selectorNonEmpty(spec.targets):
        return err(
          "--remote-runtime in a runtime-control scope stands alone: such a deny " &
            "refuses each remote use of that Runtime, at every address, and no " &
            "--method, --event or target can make it narrower"
        )
      return ok(
        @[
          cborMap(
            (cbor("kind"), cbor("runtime-control")),
            (cbor("runtimes"), textArray(spec.runtimes)),
          )
        ]
      )
    if not m and not e:
      return err(
        "runtime-control scope requires --method or --event" &
          (if deny: " (or --remote-runtime alone)" else: "") &
          ": without them it would hold every event"
      )
    if m and e and not deny:
      return err(
        "a rule that names methods allows every Runtime Control event with them, so " &
          "--event beside --method would limit nothing. Give the method alone, or " &
          "write a rule for the event alone"
      )
    proc pattern(methods: seq[string], events: seq[string]): CborValue =
      var entries: seq[CborEntry] = @[
        (cbor("kind"), cbor("runtime-control")), (cbor("methods"), textArray(methods))
      ]
      if events.len > 0:
        entries.add((cbor("events"), textArray(events)))
      if selectorNonEmpty(spec.targets):
        entries.add((cbor("targets"), buildSelectorCbor(spec.targets)))
      cborMap(entries)

    var scopes: seq[CborValue]
    if m:
      scopes.add(pattern(spec.methods, @[]))
    if e:
      scopes.add(pattern(@[], spec.events))
    ok(sortDedupCbor(scopes))
  of "module-execution":
    if spec.actions.len == 0:
      return err("module-execution scope requires --action start|stop")
    var acts: seq[CborValue]
    for a in spec.actions:
      acts.add(cbor(a))
    var entries: seq[CborEntry] = @[
      (cbor("kind"), cbor("module-execution")),
      (cbor("targets"), buildSelectorCbor(spec.targets)),
      (cbor("actions"), cborArray(sortDedupCbor(acts))),
    ]
    if spec.modes.len > 0:
      var xs: seq[CborValue]
      for x in spec.modes:
        xs.add(cbor(x))
      entries.add((cbor("modes"), cborArray(sortDedupCbor(xs))))
    if spec.placements.len > 0:
      var xs: seq[CborValue]
      for x in spec.placements:
        xs.add(cbor(x))
      entries.add((cbor("placements"), cborArray(sortDedupCbor(xs))))
    if spec.hostGroups.len > 0:
      var xs: seq[CborValue]
      for x in spec.hostGroups:
        xs.add(cbor(x))
      entries.add((cbor("host_groups"), cborArray(sortDedupCbor(xs))))
    # [G207, G378] A start is allowed by one rule that holds it and each of its
    # permissions.
    if spec.permissions.len > 0 and "start" notin spec.actions:
      return err("permission options need --action start: a stop brings none")
    ok(sortDedupCbor(@[cborMap(entries)] & permissionScopes(spec)))
  of "remote-trust":
    if spec.runtimes.len != 1:
      return err("remote-trust scope requires --remote-runtime UUID")
    if spec.profiles.len != 1:
      return err("remote-trust scope requires --profile PROFILE")
    if spec.actions.len == 0:
      return err("remote-trust scope requires --action provision|refresh|revoke")
    var acts: seq[CborValue]
    for a in spec.actions:
      acts.add(cbor(a))
    ok(
      @[
        cborMap(
          (cbor("kind"), cbor("remote-trust")),
          (cbor("remote_runtime"), cbor(spec.runtimes[0])),
          (cbor("profile"), cbor(spec.profiles[0])),
          (cbor("actions"), cborArray(sortDedupCbor(acts))),
        )
      ]
    )
  of "remote-use":
    if spec.bindingRuntime.len == 0 or spec.bindingListener.isNone:
      return
        err("remote-use scope requires --remote-runtime UUID and --address HOST:PORT")
    var bEntries: seq[CborEntry] = @[
      (cbor("runtime_instance_id"), cbor(spec.bindingRuntime)),
      (cbor("address"), spec.bindingListener.get),
    ]
    if spec.bindingAdmission.isSome:
      bEntries.add((cbor("admission"), spec.bindingAdmission.get))
    ok(
      @[
        cborMap(
          (cbor("kind"), cbor("remote-use")), (cbor("binding"), cborMap(bEntries))
        )
      ]
    )
  of "admission":
    if spec.admissionExport.isNone:
      return err("admission scope requires --address HOST:PORT and --provider ID")
    if spec.validityMs.isNone or spec.validityMs.get == 0'u64:
      return err(
        "admission scope requires a finite positive TTL (--ttl / --validity-ms; SPEC CA §3.6)"
      )
    ok(
      @[
        cborMap(
          (cbor("kind"), cbor("admission")),
          (cbor("export"), spec.admissionExport.get),
          (cbor("validity_ms"), cbor(spec.validityMs.get)),
        )
      ]
    )
  of "permission":
    if spec.permission.len == 0:
      return err("permission scope requires --permission NAME")
    var entries: seq[CborEntry] =
      @[(cbor("kind"), cbor("permission")), (cbor("permission"), cbor(spec.permission))]
    if spec.constraints.isSome:
      entries.add((cbor("constraints"), cbor(spec.constraints.get)))
    ok(@[cborMap(entries)])
  else:
    err(
      "unknown scope kind " & spec.scopeKind &
        " (expected provider-access, runtime-control, module-execution, remote-trust, remote-use, admission, or permission)"
    )

proc buildPolicyRuleCbor*(
    kind: string,
    subject: SelectorSpec,
    scopeSpec: ScopeBuildSpec,
    denyCode = Opt.none(string),
    ttlMs = Opt.none(uint64),
    target = Opt.none(SelectorSpec),
    targetLiteral = Opt.none(string),
    inspectGrants = false,
    inspectAudit = false,
    inspectPolicyChanges = false,
    toRemove = false,
): Result[seq[byte], string] =
  ## Builds one deterministic-CBOR `lcn.ap_rule`, validating `admission` finite
  ## TTL (`[SPEC CA §3.6]`) and canonical set sorting (`[SPEC CA §3]`).
  ## `toRemove`: the rule is there, and only looked for.
  if kind notin ["allow", "deny", "issue", "revoke", "inspect"]:
    return err("rule kind must be allow, deny, issue, revoke, or inspect")
  var entries: seq[CborEntry] =
    @[(cbor("kind"), cbor(kind)), (cbor("subject"), buildSelectorCbor(subject))]
  if targetLiteral.isSome:
    if targetLiteral.get notin ["self", "issued"]:
      return err("the target is self or issued, got " & targetLiteral.get)
    if targetLiteral.get == "issued" and kind == "issue":
      return err("issued is a target of revoke and inspect rules, not of issue rules")
    if target.isSome and selectorNonEmpty(target.get):
      return err("the target " & targetLiteral.get & " stands alone")
  let targetVal =
    if targetLiteral.isSome:
      cbor(targetLiteral.get)
    else:
      buildSelectorCbor(target.get(SelectorSpec()))
  case kind
  of "allow":
    var sp = scopeSpec
    if sp.scopeKind == "admission" and sp.validityMs.isNone and ttlMs.isSome:
      sp.validityMs = ttlMs
    let scopes = ?buildPolicyScopesCbor(sp, toRemove = toRemove)
    entries.add((cbor("scopes"), cborArray(scopes)))
  of "deny":
    let scopes = ?buildPolicyScopesCbor(scopeSpec, deny = true)
    entries.add((cbor("scopes"), cborArray(scopes)))
    if denyCode.isSome:
      entries.add((cbor("code"), cbor(denyCode.get)))
  of "issue":
    if scopeSpec.scopeKind == "admission":
      return err("admission scope is prohibited in issue rules (SPEC CA §3.6)")
    let scopes = ?buildPolicyScopesCbor(scopeSpec, toRemove = toRemove)
    entries.add((cbor("targets"), targetVal))
    entries.add((cbor("scopes"), cborArray(scopes)))
    if ttlMs.isSome:
      entries.add((cbor("max_validity_ms"), cbor(ttlMs.get)))
  of "revoke":
    entries.add((cbor("targets"), targetVal))
  of "inspect":
    if inspectGrants:
      entries.add((cbor("grants"), targetVal))
    if inspectAudit:
      entries.add((cbor("audit"), targetVal))
    if inspectPolicyChanges:
      entries.add((cbor("policy_changes"), cbor(true)))
    if not inspectGrants and not inspectAudit and not inspectPolicyChanges:
      return err(
        "an inspect rule says what may be read: --inspect-grants, --inspect-audit or " &
          "--inspect-policy-changes"
      )
  else:
    discard
  let ruleVal = canonicalPolicyCbor(cborMap(entries))
  discard LcnApRule.fromCbor(ruleVal).valueOr:
    return err("built policy rule does not match lcn.ap_rule: " & error)
  ok(encodeCbor(ruleVal))

func grantRuntime(spec: ScopeBuildSpec): Result[string, string] =
  ## [G1382] A grant's scope is for one Runtime; without one, for this Runtime.
  ## [G1384] Control of another one is no longer asked for.
  if spec.scopeKind == "runtime-control" and spec.runtimes.len > 0:
    return err(FarControl)
  if spec.runtimes.len > 1:
    return err(
      "a " & spec.scopeKind & " grant names one --remote-runtime: issue one for each"
    )
  ok(
    if spec.runtimes.len == 1:
      spec.runtimes[0]
    else:
      "local"
  )

proc buildGrantScopesCbor*(spec: ScopeBuildSpec): Result[seq[byte], string] =
  ## [RDC-F6] Builds deterministic-CBOR `[* logos.capability_authority.scope]`
  ## for ALL 6 non-admission grant scope kinds. Strictly rejects `admission`
  ## (`INVALID_PARAMS`; SPEC CA §3.6 l.472).
  if spec.scopeKind == "admission":
    return err(
      "INVALID_PARAMS: admission scope is not valid in grants (SPEC CA §3.6 l.472)"
    )
  var scopes: seq[CborValue]
  case spec.scopeKind
  of "provider-access":
    if spec.contract.isNone:
      return err("provider-access grant requires --contract")
    if spec.actions.len == 0:
      return err("provider-access grant requires at least one --action")
    let contractRoot =
      if spec.contract.get.named == "runtime-control":
        @(rcContract().schema_root)
      elif spec.contract.get.named == "capability-authority":
        @(caContract().schema_root)
      else:
        spec.contract.get.root
    var spec = spec
    if spec.contract.get.named.len > 0:
      # A grant holds roots, never names.
      let info =
        if spec.contract.get.named == "runtime-control":
          rcContractInfo()
        else:
          caContractInfo()
      for name, root in info.methods:
        spec.contract.get.methods[name] = @root
      for name, root in info.events:
        spec.contract.get.events[name] = @root
    let providers =
      if spec.providers.instances.len > 0:
        var xs: seq[CborValue]
        for p in spec.providers.instances:
          xs.add(cbor(p))
        Opt.some(cborArray(xs))
      else:
        Opt.none(CborValue)
    scopes = providerScopes(
      spec, commitmentCbor(contractRoot), providers, ?accessOf(spec, byName = false)
    )
  of "runtime-control":
    let rcInfo = rcContractInfo()
    let rtId = ?spec.grantRuntime()
    # [G1386] As in a rule: a method list alone covers every event with it.
    if spec.methods.len == 0 and spec.events.len == 0:
      return err(
        "runtime-control grant requires --method or --event: without them it would " &
          "hold every method and event"
      )
    if spec.methods.len > 0 and spec.events.len > 0:
      return err(
        "a grant that names methods holds every Runtime Control event with them, so " &
          "--event beside --method would limit nothing. Give the method alone, or " &
          "issue a grant for the event alone"
      )
    var entries: seq[CborEntry] = @[
      (cbor("kind"), cbor("runtime-control")),
      (cbor("runtime"), cbor(rtId)),
      (cbor("contract"), commitmentCbor(rcContract().schema_root)),
    ]
    var ms: seq[CborValue]
    for m in spec.methods:
      let hexTry = hex.fromHex(m)
      if hexTry.isOk and hexTry.get.len == 32:
        ms.add(cbor(hexTry.get))
      elif m in rcInfo.methods:
        ms.add(cbor(@(rcInfo.methods.getOrDefault(m))))
      else:
        return err("unknown runtime-control method " & m)
    entries.add((cbor("methods"), cborArray(sortDedupCbor(ms))))
    if spec.events.len > 0:
      var es: seq[CborValue]
      for e in spec.events:
        let hexTry = hex.fromHex(e)
        if hexTry.isOk and hexTry.get.len == 32:
          es.add(cbor(hexTry.get))
        elif e in rcInfo.events:
          es.add(cbor(@(rcInfo.events.getOrDefault(e))))
        else:
          return err("unknown runtime-control event " & e)
      entries.add((cbor("events"), cborArray(sortDedupCbor(es))))
    if spec.targets.modules.len > 0:
      entries.add((cbor("modules"), textArray(spec.targets.modules)))
    if spec.targets.instances.len > 0:
      entries.add((cbor("instances"), textArray(spec.targets.instances)))
    scopes.add(cborMap(entries))
  of "module-execution":
    if spec.targets.modules.len != 1:
      return err("module-execution grant requires exactly one --module NAME")
    if spec.actions.len == 0:
      return err("module-execution grant requires --action start|stop")
    let rtId = ?spec.grantRuntime()
    var acts: seq[CborValue]
    for a in spec.actions:
      acts.add(cbor(a))
    var entries: seq[CborEntry] = @[
      (cbor("kind"), cbor("module-execution")),
      (cbor("runtime"), cbor(rtId)),
      (cbor("module"), cbor(spec.targets.modules[0])),
      (cbor("actions"), cborArray(sortDedupCbor(acts))),
    ]
    if spec.targets.instances.len > 0:
      entries.add((cbor("instance"), cbor(spec.targets.instances[0])))
    if spec.modes.len > 0:
      var xs: seq[CborValue]
      for x in spec.modes:
        xs.add(cbor(x))
      entries.add((cbor("modes"), cborArray(sortDedupCbor(xs))))
    if spec.placements.len > 0:
      var xs: seq[CborValue]
      for x in spec.placements:
        xs.add(cbor(x))
      entries.add((cbor("placements"), cborArray(sortDedupCbor(xs))))
    if spec.hostGroups.len > 0:
      var xs: seq[CborValue]
      for x in spec.hostGroups:
        xs.add(cbor(x))
      entries.add((cbor("host_groups"), cborArray(sortDedupCbor(xs))))
    if spec.targets.packages.len > 0:
      entries.add((cbor("package"), cbor(spec.targets.packages[0])))
    scopes.add(cborMap(entries))
    # [G207] One grant holds the start and each of its permissions.
    if spec.permissions.len > 0 and "start" notin spec.actions:
      return err("permission options need --action start: a stop brings none")
    for p in spec.permissions:
      if p.constraints.isNone:
        return err("a grant holds the exact limits of " & p.permission)
    scopes.add(permissionScopes(spec))
  of "remote-trust":
    if spec.runtimes.len != 1:
      return err("remote-trust grant requires --remote-runtime UUID")
    if spec.profiles.len != 1:
      return err("remote-trust grant requires --profile PROFILE")
    if spec.actions.len == 0:
      return err("remote-trust grant requires --action provision|refresh|revoke")
    var acts: seq[CborValue]
    for a in spec.actions:
      acts.add(cbor(a))
    scopes.add(
      cborMap(
        (cbor("kind"), cbor("remote-trust")),
        (cbor("remote_runtime"), cbor(spec.runtimes[0])),
        (cbor("profile"), cbor(spec.profiles[0])),
        (cbor("actions"), cborArray(sortDedupCbor(acts))),
      )
    )
  of "remote-use":
    if spec.bindingRuntime.len == 0 or spec.bindingListener.isNone:
      return
        err("remote-use grant requires --remote-runtime UUID and --address HOST:PORT")
    var bEntries: seq[CborEntry] = @[
      (cbor("runtime_instance_id"), cbor(spec.bindingRuntime)),
      (cbor("address"), spec.bindingListener.get),
    ]
    if spec.bindingAdmission.isSome:
      bEntries.add((cbor("admission"), spec.bindingAdmission.get))
    scopes.add(
      cborMap((cbor("kind"), cbor("remote-use")), (cbor("binding"), cborMap(bEntries)))
    )
  of "permission":
    if spec.permission.len == 0 or spec.constraints.isNone:
      return err("permission grant requires --permission NAME and constraints")
    scopes.add(
      cborMap(
        (cbor("kind"), cbor("permission")),
        (cbor("permission"), cbor(spec.permission)),
        (cbor("constraints"), cbor(spec.constraints.get)),
      )
    )
  else:
    return err(
      "unknown grant scope kind " & spec.scopeKind &
        " (expected provider-access, runtime-control, module-execution, remote-trust, remote-use, or permission)"
    )
  ok(encodeCbor(cborArray(sortDedupCbor(scopes))))

{.pop.}
