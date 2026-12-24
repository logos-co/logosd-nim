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

import std/[algorithm, json, sets, strutils, tables]
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
from logos_sdk_common/cbor/encode import cmpBytes
import logos_sdk_common/codegen/nimrt
import logos_sdk_common/commitment
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/iface/[accept, surface]
from logos_sdk_common/pins import CommitmentModelId, HashProfileId, HashSuiteId
import logos_core/authority/scopes
import logos_core/permissions
import ./[config, daemon_config_types]

export results

type ResolvedContract* = object
  named*: string ## "runtime-control" or "capability-authority", else ""
  root*: seq[byte] ## 32-byte schema_root when named == ""
  methods*: Table[string, seq[byte]] ## bare and qualified name -> 32-byte subtree root
  events*: Table[string, seq[byte]] ## bare and qualified name -> 32-byte subtree root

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

proc resolveFromLcnbd(path: string): Result[ResolvedContract, string] =
  var raw: string
  try:
    raw = readFile(path)
  except IOError as e:
    return err("cannot read " & path & ": " & e.msg)
  var bytes = newSeq[byte](raw.len)
  if raw.len > 0:
    copyMem(addr bytes[0], unsafeAddr raw[0], raw.len)
  let v = decodeCbor(bytes).valueOr:
    return err(path & " is not valid CBOR: " & error.msg)
  if v.kind != ckMap:
    return err(path & " is not a binding description map")
  let fmt = v.lookup("format")
  if fmt.isNone or fmt.get.kind != ckText or fmt.get.text != "logos-binding-description":
    return err(path & " is not a logos-binding-description (.lcnbd)")
  let docsOpt = v.lookup("documents")
  if docsOpt.isNone or docsOpt.get.kind != ckArray or docsOpt.get.items.len == 0:
    return err(path & " has no documents")
  var res = ResolvedContract(
    methods: initTable[string, seq[byte]](), events: initTable[string, seq[byte]]()
  )
  for doc in docsOpt.get.items:
    if doc.kind != ckMap:
      continue
    let place = doc.lookup("place")
    let placeStr = if place.isSome and place.get.kind == ckText: place.get.text else: ""
    let nsOpt = doc.lookup("namespace")
    let ns = if nsOpt.isSome and nsOpt.get.kind == ckText: nsOpt.get.text else: ""
    let rootOpt = doc.lookup("root")
    if res.root.len == 0 and (placeStr == "primary" or placeStr == "interface") and
        rootOpt.isSome and rootOpt.get.kind == ckBytes and rootOpt.get.bytes.len == 32:
      res.root = rootOpt.get.bytes
    if placeStr in ["primary", "interface", "extends"]:
      let decls = doc.lookup("declarations")
      if decls.isSome and decls.get.kind == ckArray:
        for d in decls.get.items:
          if d.kind != ckMap:
            continue
          let kOpt = d.lookup("kind")
          let nOpt = d.lookup("name")
          let sOpt = d.lookup("subtree")
          if kOpt.isNone or nOpt.isNone or sOpt.isNone:
            continue
          if kOpt.get.kind != ckText or nOpt.get.kind != ckText or
              sOpt.get.kind != ckBytes or sOpt.get.bytes.len != 32:
            continue
          let nm = nOpt.get.text
          let bare = bareOf(nm, ns)
          if kOpt.get.text == "method":
            if placeStr != "extends" or nm notin res.methods:
              res.methods[nm] = sOpt.get.bytes
            if placeStr != "extends" or bare notin res.methods:
              res.methods[bare] = sOpt.get.bytes
          elif kOpt.get.text == "event":
            let shortNm =
              if nm.endsWith("_event"):
                nm[0 ..< nm.len - 6]
              else:
                nm
            let shortBare =
              if bare.endsWith("_event"):
                bare[0 ..< bare.len - 6]
              else:
                bare
            for k in [nm, bare, shortNm, shortBare]:
              if placeStr != "extends" or k notin res.events:
                res.events[k] = sOpt.get.bytes
  if res.root.len != 32:
    return err(path & " does not contain a primary or interface contract root")
  ok(res)

proc resolveFromCddl(
    path: string,
    ifacePaths: openArray[string] = @[],
    suppPaths: openArray[string] = @[],
): Result[ResolvedContract, string] =
  var primarySrc: string
  var ifaces, supp: seq[string]
  try:
    primarySrc = readFile(path)
    for p in ifacePaths:
      ifaces.add(readFile(p))
    for p in suppPaths:
      supp.add(readFile(p))
  except IOError as e:
    return err("cannot read CDDL file: " & e.msg)
  let set = acceptContractSet(primarySrc, ifaces, supp, AcceptOptions(byOwnName: true)).valueOr:
    return err(path & ": " & error)
  var res = ResolvedContract(
    root: @(set.primary.root),
    methods: initTable[string, seq[byte]](),
    events: initTable[string, seq[byte]](),
  )
  proc addDoc(c: Contract) =
    for d in c.model.declarations:
      let sub = @(declarationRoot(c.model, d))
      let bare = bareOf(d.name, c.model.namespace)
      if d.kind == dkMethod:
        res.methods[d.name] = sub
        res.methods[bare] = sub
      elif d.kind == dkEvent:
        let shortNm =
          if d.name.endsWith("_event"):
            d.name[0 ..< d.name.len - 6]
          else:
            d.name
        let shortBare =
          if bare.endsWith("_event"):
            bare[0 ..< bare.len - 6]
          else:
            bare
        res.events[d.name] = sub
        res.events[bare] = sub
        res.events[shortNm] = sub
        res.events[shortBare] = sub

  addDoc(set.primary)
  for ic in set.interfaces:
    addDoc(ic)
  ok(res)

proc resolveContractSpec*(
    spec: string,
    ifacePaths: openArray[string] = @[],
    suppPaths: openArray[string] = @[],
): Result[ResolvedContract, string] =
  ## Resolves `--contract` from `"runtime-control"`, `"capability-authority"`,
  ## `@FILE.lcnbd`, `@FILE.cddl`, or 64-hex root.
  if spec == "runtime-control" or spec == "capability-authority":
    return ok(
      ResolvedContract(
        named: spec,
        methods: initTable[string, seq[byte]](),
        events: initTable[string, seq[byte]](),
      )
    )
  if spec.startsWith("@"):
    let path = spec[1 .. ^1]
    if path.len == 0:
      return err("--contract @FILE requires a path")
    if path.endsWith(".lcnbd"):
      return resolveFromLcnbd(path)
    return resolveFromCddl(path, ifacePaths, suppPaths)
  let b = hex.fromHex(spec).valueOr:
    return err(
      "--contract must be @FILE.lcnbd, @FILE.cddl, 64-hex root, runtime-control, or capability-authority: " &
        error
    )
  if b.len != 32:
    return err("--contract hex root must be 32 bytes (64 hex characters)")
  ok(
    ResolvedContract(
      root: b,
      methods: initTable[string, seq[byte]](),
      events: initTable[string, seq[byte]](),
    )
  )

proc resolveMethodRoot*(
    spec: string, contract: Opt[ResolvedContract]
): Result[seq[byte], string] =
  let b = hex.fromHex(spec)
  if b.isOk and b.get.len == 32:
    return ok(b.get)
  if contract.isSome and spec in contract.get.methods:
    return ok(contract.get.methods.getOrDefault(spec))
  err(
    "method " & spec &
      " is not a 64-hex root and could not be resolved from --contract (@FILE.lcnbd or @FILE.cddl)"
  )

proc resolveEventRoot*(
    spec: string, contract: Opt[ResolvedContract]
): Result[seq[byte], string] =
  let b = hex.fromHex(spec)
  if b.isOk and b.get.len == 32:
    return ok(b.get)
  if contract.isSome and spec in contract.get.events:
    return ok(contract.get.events.getOrDefault(spec))
  err(
    "event " & spec &
      " is not a 64-hex root and could not be resolved from --contract (@FILE.lcnbd or @FILE.cddl)"
  )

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

proc jsonToCborGeneric*(j: JsonNode): Result[CborValue, string] =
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
    ok(cbor(j.str))
  of JArray:
    var items: seq[CborValue]
    for el in j.elems:
      items.add(?jsonToCborGeneric(el))
    ok(cborArray(items))
  of JObject:
    var entries: seq[CborEntry]
    for k, val in j.fields:
      let cv = ?jsonToCborGeneric(val)
      entries.add((cbor(k), cv))
    ok(cborMap(entries))

proc parseKvSpec(spec: string): Result[Table[string, string], string] =
  var t = initTable[string, string]()
  for rawPart in spec.split(';'):
    for subPart in rawPart.split(','):
      let part = subPart.strip()
      if part.len == 0:
        continue
      let eq = part.find('=')
      if eq <= 0:
        return err("expected KEY=VALUE in " & spec)
      t[part[0 ..< eq].strip()] = part[eq + 1 .. ^1].strip()
  ok(t)

proc splitListTokens(s: string): seq[string] =
  for p in s.split({'+', '|', ','}):
    let t = p.strip()
    if t.len > 0:
      result.add(t)

proc encodeInlinePermission*(
    permName, spec: string
): Result[LogosNSRuntimeControlPermissionSetting, string] =
  ## Encodes one inline permission (`host-ambient`, `fs-read`, `fs-write`,
  ## `net-listen`, `net-outbound`, `process-spawn`, `resources`, `display`)
  ## and validates it directly against `logos_core/permissions` (`profileV3`).
  let fullName =
    if permName.startsWith("logos-core-nim."):
      permName
    else:
      "logos-core-nim." & permName
  var val: CborValue
  let trimmed = spec.strip()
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
  else:
    case fullName
    of HostAmbient:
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
      if trimmed.len == 0 or trimmed == "any":
        val = cborMap()
      elif trimmed == "loopback":
        val = cborMap((cbor("scope"), cbor("loopback")))
      else:
        let kv = ?parseKvSpec(trimmed)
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
      if trimmed.len == 0:
        val = cborMap()
      else:
        var nStr = trimmed
        if trimmed.contains('='):
          let kv = ?parseKvSpec(trimmed)
          nStr =
            if "max_processes" in kv:
              kv.getOrDefault("max_processes")
            elif "max" in kv:
              kv.getOrDefault("max")
            else:
              ""
        if nStr.len == 0:
          val = cborMap()
        else:
          var n: int
          try:
            n = parseInt(nStr)
          except ValueError:
            return err(fullName & ": invalid max_processes " & nStr)
          if n < 1 or n > int(MaxSandboxProcesses):
            return err(fullName & ": max_processes must be 1.." & $MaxSandboxProcesses)
          val = cborMap((cbor("max_processes"), cbor(uint64(n))))
    of Resources:
      if trimmed.len == 0:
        val = cborMap()
      else:
        let kv = ?parseKvSpec(trimmed)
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
      return err("unknown inline permission " & fullName)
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

proc encodeInlineModuleConfig*(
    schemaDoc, schemaRoot: string,
    curCbor: Opt[seq[byte]],
    jsonStr: Opt[string],
    patchJsonStr: Opt[string],
    setArgs: openArray[string],
): Result[seq[byte], string] =
  ## Builds a deterministic RFC 8949 CBOR configuration value from `--json`,
  ## `--patch-json`, and/or repeatable `--set KEY=VAL`, and validates it
  ## directly against the module's configuration schema before staging.
  var val = cborMap()
  if jsonStr.isSome:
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
    if patchJsonStr.isSome:
      var j: JsonNode
      try:
        j = parseJson(patchJsonStr.get)
      except CatchableError as e:
        return err("--patch-json: " & e.msg)
      let patch = ?jsonToCborGeneric(j)
      val = mergeCborMaps(val, patch)
    for kv in setArgs:
      let eq = kv.find('=')
      if eq <= 0:
        return err("--set requires KEY=VALUE, got " & kv)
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

type
  SelectorSpec* = object
    instances*: seq[string]
    modules*: seq[string]
    packages*: seq[string]
    signers*: seq[seq[byte]]
    runtimes*: seq[string]
    admission*: bool

  ScopeBuildSpec* = object
    scopeKind*: string
    contract*: Opt[ResolvedContract]
    actions*: seq[string]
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

func selectorNonEmpty(s: SelectorSpec): bool =
  s.instances.len > 0 or s.modules.len > 0 or s.packages.len > 0 or s.signers.len > 0 or
    s.runtimes.len > 0 or s.admission

proc buildPolicyScopesCbor*(spec: ScopeBuildSpec): Result[seq[CborValue], string] =
  ## Builds canonical `lcn.ap_scope` patterns for ALL 7 CA policy scope kinds.
  ## Automatically splits `discover` without `providers` per `[I148]`.
  case spec.scopeKind
  of "provider-access":
    if spec.contract.isNone:
      return err("provider-access scope requires --contract")
    if spec.actions.len == 0:
      return err("provider-access scope requires at least one --action")
    let contractVal =
      if spec.contract.get.named.len > 0:
        cbor(spec.contract.get.named)
      else:
        commitmentCbor(spec.contract.get.root)
    var accessEntries: seq[CborEntry]
    if spec.methods.len > 0:
      var ms: seq[CborValue]
      for m in spec.methods:
        if spec.contract.get.named.len > 0:
          ms.add(cbor(m))
        else:
          ms.add(cbor(?resolveMethodRoot(m, spec.contract)))
      accessEntries.add((cbor("methods"), cborArray(sortDedupCbor(ms))))
    var pubEvents = spec.publishEvents
    var subEvents = spec.subscribeEvents
    if spec.events.len > 0 and pubEvents.len == 0 and subEvents.len == 0:
      if "publish-event" in spec.actions:
        pubEvents = spec.events
      if "subscribe-event" in spec.actions or "publish-event" notin spec.actions:
        subEvents = spec.events
    if pubEvents.len > 0:
      var pe: seq[CborValue]
      for ev in pubEvents:
        if spec.contract.get.named.len > 0:
          pe.add(cbor(ev))
        else:
          pe.add(cbor(?resolveEventRoot(ev, spec.contract)))
      accessEntries.add((cbor("publish_events"), cborArray(sortDedupCbor(pe))))
    if subEvents.len > 0:
      var se: seq[CborValue]
      for ev in subEvents:
        if spec.contract.get.named.len > 0:
          se.add(cbor(ev))
        else:
          se.add(cbor(?resolveEventRoot(ev, spec.contract)))
      accessEntries.add((cbor("subscribe_events"), cborArray(sortDedupCbor(se))))

    var hasDiscover = false
    var otherActs: seq[CborValue]
    var allActs: seq[CborValue]
    for a in spec.actions:
      allActs.add(cbor(a))
      if a == "discover":
        hasDiscover = true
      else:
        otherActs.add(cbor(a))
    allActs = sortDedupCbor(allActs)
    otherActs = sortDedupCbor(otherActs)

    var scopes: seq[CborValue]
    if selectorNonEmpty(spec.providers):
      let provSel = buildSelectorCbor(spec.providers)
      if hasDiscover:
        # [I148] Discovery names no provider; split into its own pattern.
        scopes.add(
          cborMap(
            (cbor("kind"), cbor("provider-access")),
            (cbor("contract"), contractVal),
            (cbor("actions"), cborArray([cbor("discover")])),
          )
        )
      if otherActs.len > 0:
        var entries: seq[CborEntry] = @[
          (cbor("kind"), cbor("provider-access")),
          (cbor("contract"), contractVal),
          (cbor("actions"), cborArray(otherActs)),
          (cbor("providers"), provSel),
        ]
        if accessEntries.len > 0:
          entries.add((cbor("access"), cborMap(accessEntries)))
        scopes.add(cborMap(entries))
    else:
      var entries: seq[CborEntry] = @[
        (cbor("kind"), cbor("provider-access")),
        (cbor("contract"), contractVal),
        (cbor("actions"), cborArray(allActs)),
      ]
      if accessEntries.len > 0:
        entries.add((cbor("access"), cborMap(accessEntries)))
      scopes.add(cborMap(entries))
    ok(sortDedupCbor(scopes))
  of "runtime-control":
    var entries: seq[CborEntry] = @[(cbor("kind"), cbor("runtime-control"))]
    var ms: seq[CborValue]
    for m in spec.methods:
      ms.add(cbor(m))
    entries.add((cbor("methods"), cborArray(sortDedupCbor(ms))))
    if spec.events.len > 0:
      var es: seq[CborValue]
      for e in spec.events:
        es.add(cbor(e))
      entries.add((cbor("events"), cborArray(sortDedupCbor(es))))
    if selectorNonEmpty(spec.targets):
      entries.add((cbor("targets"), buildSelectorCbor(spec.targets)))
    if spec.runtimes.len > 0:
      var rs: seq[CborValue]
      for r in spec.runtimes:
        rs.add(cbor(r))
      entries.add((cbor("runtimes"), cborArray(sortDedupCbor(rs))))
    ok(@[cborMap(entries)])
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
    ok(@[cborMap(entries)])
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
): Result[seq[byte], string] =
  ## Builds one deterministic-CBOR `lcn.ap_rule`, validating `admission` finite
  ## TTL (`[SPEC CA §3.6]`) and canonical set sorting (`[SPEC CA §3]`).
  if kind notin ["allow", "deny", "issue", "revoke", "inspect"]:
    return err("rule kind must be allow, deny, issue, revoke, or inspect")
  var entries: seq[CborEntry] =
    @[(cbor("kind"), cbor(kind)), (cbor("subject"), buildSelectorCbor(subject))]
  let targetVal =
    if targetLiteral.isSome and targetLiteral.get in ["self", "issued"]:
      cbor(targetLiteral.get)
    elif target.isSome:
      buildSelectorCbor(target.get)
    else:
      cborMap()
  case kind
  of "allow":
    var sp = scopeSpec
    if sp.scopeKind == "admission" and sp.validityMs.isNone and ttlMs.isSome:
      sp.validityMs = ttlMs
    let scopes = ?buildPolicyScopesCbor(sp)
    entries.add((cbor("scopes"), cborArray(scopes)))
  of "deny":
    let scopes = ?buildPolicyScopesCbor(scopeSpec)
    entries.add((cbor("scopes"), cborArray(scopes)))
    if denyCode.isSome:
      entries.add((cbor("code"), cbor(denyCode.get)))
  of "issue":
    if scopeSpec.scopeKind == "admission":
      return err("admission scope is prohibited in issue rules (SPEC CA §3.6)")
    let scopes = ?buildPolicyScopesCbor(scopeSpec)
    entries.add((cbor("targets"), targetVal))
    entries.add((cbor("scopes"), cborArray(scopes)))
    if ttlMs.isSome and ttlMs.get > 0'u64:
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
      entries.add((cbor("grants"), targetVal))
      entries.add((cbor("audit"), targetVal))
  else:
    discard
  let ruleVal = canonicalPolicyCbor(cborMap(entries))
  discard LcnApRule.fromCbor(ruleVal).valueOr:
    return err("built policy rule does not match lcn.ap_rule: " & error)
  ok(encodeCbor(ruleVal))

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
    let contractVal = commitmentCbor(contractRoot)
    var accessEntries: seq[CborEntry]
    if spec.methods.len > 0:
      var ms: seq[CborValue]
      for m in spec.methods:
        ms.add(cbor(?resolveMethodRoot(m, spec.contract)))
      accessEntries.add((cbor("methods"), cborArray(sortDedupCbor(ms))))
    var pubEvents = spec.publishEvents
    var subEvents = spec.subscribeEvents
    if spec.events.len > 0 and pubEvents.len == 0 and subEvents.len == 0:
      if "publish-event" in spec.actions:
        pubEvents = spec.events
      if "subscribe-event" in spec.actions or "publish-event" notin spec.actions:
        subEvents = spec.events
    if pubEvents.len > 0:
      var pe: seq[CborValue]
      for ev in pubEvents:
        pe.add(cbor(?resolveEventRoot(ev, spec.contract)))
      accessEntries.add((cbor("publish_events"), cborArray(sortDedupCbor(pe))))
    if subEvents.len > 0:
      var se: seq[CborValue]
      for ev in subEvents:
        se.add(cbor(?resolveEventRoot(ev, spec.contract)))
      accessEntries.add((cbor("subscribe_events"), cborArray(sortDedupCbor(se))))

    var hasDiscover = false
    var otherActs, allActs: seq[CborValue]
    for a in spec.actions:
      allActs.add(cbor(a))
      if a == "discover":
        hasDiscover = true
      else:
        otherActs.add(cbor(a))
    allActs = sortDedupCbor(allActs)
    otherActs = sortDedupCbor(otherActs)

    if spec.providers.instances.len > 0:
      var provs: seq[CborValue]
      for p in spec.providers.instances:
        provs.add(cbor(p))
      if hasDiscover:
        # [I148; RDC-P2-N2] Discovery names no provider; emit discover without
        # `providers` / `access` whether passed alone or alongside other actions.
        scopes.add(
          cborMap(
            (cbor("kind"), cbor("provider-access")),
            (cbor("contract"), contractVal),
            (cbor("actions"), cborArray([cbor("discover")])),
          )
        )
      if otherActs.len > 0:
        var entries: seq[CborEntry] = @[
          (cbor("kind"), cbor("provider-access")),
          (cbor("contract"), contractVal),
          (cbor("actions"), cborArray(otherActs)),
          (cbor("providers"), cborArray(provs)),
        ]
        if accessEntries.len > 0:
          entries.add((cbor("access"), cborMap(accessEntries)))
        scopes.add(cborMap(entries))
    else:
      var entries: seq[CborEntry] = @[
        (cbor("kind"), cbor("provider-access")),
        (cbor("contract"), contractVal),
        (cbor("actions"), cborArray(allActs)),
      ]
      if accessEntries.len > 0:
        entries.add((cbor("access"), cborMap(accessEntries)))
      scopes.add(cborMap(entries))
  of "runtime-control":
    let rcInfo = rcContractInfo()
    let rtId =
      if spec.runtimes.len > 0:
        spec.runtimes[0]
      else:
        "local"
    var entries: seq[CborEntry] = @[
      (cbor("kind"), cbor("runtime-control")),
      (cbor("runtime"), cbor(rtId)),
      (cbor("contract"), commitmentCbor(rcContract().schema_root)),
    ]
    if spec.methods.len > 0:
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
      var xs: seq[CborValue]
      for x in spec.targets.modules:
        xs.add(cbor(x))
      entries.add((cbor("modules"), cborArray(sortDedupCbor(xs))))
    if spec.targets.instances.len > 0:
      var xs: seq[CborValue]
      for x in spec.targets.instances:
        xs.add(cbor(x))
      entries.add((cbor("instances"), cborArray(sortDedupCbor(xs))))
    scopes.add(cborMap(entries))
  of "module-execution":
    if spec.targets.modules.len != 1:
      return err("module-execution grant requires exactly one --module NAME")
    if spec.actions.len == 0:
      return err("module-execution grant requires --action start|stop")
    let rtId =
      if spec.runtimes.len > 0:
        spec.runtimes[0]
      else:
        "local"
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
