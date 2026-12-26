## [IMPL] What `logosctl state show` prints (DAEMON.md §11): core's offline reader
## (`stateadmin.showState`, core's I245) as JSON and as text, and the values which
## the session's own configuration gives.
##
## In the JSON every field is there. What an instance does not have is null, and
## null never stands for something empty: an instance without a settings record is
## not one whose permissions are all denied. A value is hex; the text has it in
## diagnostic notation. The JSON has each permission's limit also when no instance
## was named, since a program that replaces instances takes them from there. The
## text for all instances is what a person shows to others: it has sizes only.

{.push raises: [].}

import std/[json, strutils]
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_core/runtime/stateadmin
import ./[config, daemon_config_types, render]

const
  EnforcementFailed = "enforcement-failed"
    ## [SPEC RUNTIME l.2450] the one defined `failure` value
  MadeByLogosd* = "made-by-logosd"
    ## `provided.status` of one of logosd's own modules: logosd makes its value at
    ## each start, so the session's configuration has none to compare
  SecretNote* =
    "The values are printed in full. A value or a limit may be secret: mind who sees this."
  LeftOutNote* =
    "Values and permission limits are left out here, only their sizes are given. " &
    "`state show INSTANCE` prints one module's. The JSON (--json) has the limits of " &
    "every module, and a limit may be secret."

func heldValues*(dc: LcnDaemonConfig): seq[HeldValue] =
  ## The provisioned value of each configured module that has one.
  for m in dc.modules.get(@[]):
    if m.provisioned_configuration.isSome:
      result.add(
        HeldValue(
          instance: m.instance,
          declaration:
            if m.implementation.isPackageBacked:
              Opt.none(seq[byte])
            else:
              m.configuration,
          value: m.provisioned_configuration.get,
        )
      )

func payloadDepth*(dc: LcnDaemonConfig): int =
  ## The nesting which this session's Runtime allows a value.
  int(dc.runtime.max_payload_depth.get(uint16(DefaultMaxDepth)))

func hexOf(bytes: openArray[byte]): string =
  toHex(bytes).toLowerAscii

proc orNull[T](x: Opt[T], f: proc(v: T): JsonNode {.nimcall, raises: [].}): JsonNode =
  if x.isSome:
    f(x.get)
  else:
    newJNull()

proc digestJson(d: Digest): JsonNode =
  newJString(hexOf(d))

proc digestsJson(ds: seq[Digest]): JsonNode =
  result = newJArray()
  for d in ds:
    result.add(digestJson(d))

proc textJson(s: string): JsonNode =
  newJString(s)

proc numberJson(n: uint64): JsonNode =
  jsonOf(cbor(n))

proc packageJson(x: ShownInstance): JsonNode =
  if x.package.isNone:
    return newJNull()
  let p = x.package.get
  %*{"package": p.package, "version": p.version, "resolved": x.packageResolved}

proc providersJson(x: ShownInstance): JsonNode =
  if x.provider.isNone:
    return newJNull()
  let p = x.provider.get
  var o = newJObject()
  o["provider"] = newJString(p.id)
  o["primary"] = p.primaryContract.orNull(digestJson)
  o["implements"] = digestsJson(p.implements)
  o["extends"] = digestsJson(p.extends)
  result = newJArray()
  result.add(o)

proc settingsJson(s: SettingsState): JsonNode =
  var permissions = newJArray()
  for p in s.permissions:
    permissions.add(%*{"permission": p.permission, "constraints": hexOf(p.constraints)})
  result = newJObject()
  result["revision"] = numberJson(s.revision)
  result["application"] = newJString($s.application)
  result["failure"] =
    if s.application == saFailed:
      newJString(EnforcementFailed)
    else:
      newJNull()
  result["permissions"] = permissions

proc recordJson(r: ShownRecord): JsonNode =
  result = newJObject()
  result["value_root"] = digestJson(r.valueRoot)
  result["value_revision"] = numberJson(r.valueRevision)
  result["provenance"] = newJString($r.provenance)
  result["schema_root"] = digestJson(r.commitment.schemaRoot)
  result["schema_subtree_root"] = digestJson(r.commitment.subtreeRoot)
  result["eligible"] = newJBool(r.eligible)
  result["bytes"] = newJInt(r.bytes)
  result["value"] =
    if r.value.isSome:
      newJString(hexOf(r.value.get))
    else:
      newJNull()

proc configurationJson(c: ShownConfiguration): JsonNode =
  result = newJObject()
  result["root"] = newJString(c.root)
  result["schema_root"] = digestJson(c.commitment.schemaRoot)
  result["schema_subtree_root"] = digestJson(c.commitment.subtreeRoot)
  result["state_revision"] = numberJson(c.stateRevision)
  result["selected"] = newJString($c.selected)
  result["last_provisioned"] = c.lastProvisioned.orNull(digestJson)
  result["current"] = c.current.orNull(recordJson)
  result["staged"] = c.staged.orNull(recordJson)

func madeByLogosd(x: ShownInstance): bool =
  x.instance in ReservedInstances and x.configuration.isSome

proc providedJson(x: ShownInstance): JsonNode =
  ## What a configuration gives the instance: the session's, or a file's.
  if x.madeByLogosd:
    return %*{"status": MadeByLogosd, "value_root": newJNull(), "refusal": newJNull()}
  if x.provided.isNone:
    return newJNull()
  let p = x.provided.get
  result = newJObject()
  result["status"] = newJString($p.kind)
  result["value_root"] = p.valueRoot.orNull(digestJson)
  result["refusal"] =
    if p.kind == pkRefused:
      newJString(p.refusal)
    else:
      newJNull()

proc shown(xs: openArray[ShownInstance], instance: string): Opt[ShownInstance] =
  for x in xs:
    if x.instance == instance:
      return Opt.some(x)

proc stateShowJson*(
    xs: openArray[ShownInstance], inFile: openArray[ShownInstance] = []
): JsonNode =
  ## The result of `state show`. DAEMON.md §11 names each field. `inFile`: the
  ## same instances with the values of the file that `--config` names, one that the
  ## session held before for example.
  var instances = newJArray()
  for x in xs:
    var o = newJObject()
    o["instance"] = newJString(x.instance)
    o["module"] = newJString(x.module)
    o["source"] = newJString(if x.created: "create_module" else: "host")
    o["state_assignment"] = x.stateAssignment.orNull(textJson)
    o["package"] = packageJson(x)
    o["providers"] = providersJson(x)
    o["permission_settings"] = x.settings.orNull(settingsJson)
    o["configuration"] = x.configuration.orNull(configurationJson)
    o["provided"] = providedJson(x)
    o["in_file"] = inFile.shown(x.instance).orNull(providedJson)
    instances.add(o)
  result = newJObject()
  result["instances"] = instances

# Text -------------------------------------------------------------------------------

func who(p: Provenance, own: bool): string =
  case p
  of pvPackageDefault:
    "the package's default"
  of pvProtectedProvisioning:
    if own: "given by logosd" else: "given by the session's configuration"
  of pvRuntimeControlUpdate:
    "set while logosd ran"

func oneLine*(s: string): string =
  ## A name as the store has it. One with a line break must not begin a line that
  ## reads like another instance's.
  textSafe(s, newlines = false)

func sizeOf(n: int): string =
  $n & (if n == 1: " byte" else: " bytes")

func rootsText(ds: seq[Digest]): string =
  var xs: seq[string]
  for d in ds:
    xs.add(hexOf(d))
  xs.join(", ")

proc recordText(name: string, r: ShownRecord, own: bool): seq[string] =
  var line =
    "    " & name & ": " & r.provenance.who(own) & ", revision " & $r.valueRevision
  if not r.eligible:
    line.add(", under another declaration: no start can use it")
  if r.value.isSome:
    line.add(", root " & hexOf(r.valueRoot))
    result.add(line)
    result.add("      " & diagOf(r.value.get))
  else:
    line.add(", " & $r.bytes & " bytes")
    result.add(line)

func selectedText(s: Selection): string =
  case s
  of selStaged: "the waiting value"
  of selCurrent: "the value in force"
  of selNone: "none: it has no value"
  of selIneligible: "none: its record is under another declaration"

func refusalText(x: ShownInstance, whose: string): Opt[string] =
  if x.provided.isSome and x.provided.get.kind == pkRefused:
    return Opt.some(
      "    " & whose & " gives a value that no start takes: " &
        x.provided.get.refusal.oneLine
    )

proc inFileText(x: ShownInstance): seq[string] =
  ## `x` with the values of the file that `--config` names.
  let refusal = x.refusalText("the file given with --config")
  if refusal.isSome:
    return @[refusal.get]
  if x.madeByLogosd or x.configuration.isNone:
    return
  let last = x.configuration.get.lastProvisioned
  if x.provided.isNone:
    return @["    the file given with --config has no value for it"]
  let p = x.provided.get
  @[
    case p.kind
    of pkAccepted:
      "    the file given with --config has " & (
        if p.valueRoot == last: "the value that a configuration gave last"
        else: "another value than a configuration gave last"
      ) & ", root " & hexOf(p.valueRoot.get)
    of pkOtherDeclaration:
      "    the file given with --config declares another configuration than this " &
        "instance has: nothing to compare"
    of pkNoDeclaration:
      "    the file given with --config cannot be compared before its package's first start"
    of pkRefused:
      "" # `refusalText`
  ]

proc configurationText(x: ShownInstance): seq[string] =
  let refusal = x.refusalText("the session's configuration")
  if x.configuration.isNone:
    result.add(
      if x.package.isSome and not x.packageResolved:
        "  configuration: not known before its package's first start"
      else:
        "  configuration: its module has none"
    )
    if refusal.isSome:
      result.add(refusal.get)
    return
  let c = x.configuration.get
  result.add(
    "  configuration (" & c.root.oneLine & "), state revision " & $c.stateRevision &
      "; the next start uses " & c.selected.selectedText
  )
  if c.current.isSome:
    result.add(recordText("in force", c.current.get, x.madeByLogosd))
  if c.staged.isSome:
    result.add(recordText("waiting", c.staged.get, x.madeByLogosd))
  if x.madeByLogosd:
    result.add("    logosd makes this value itself, at each start")
  elif refusal.isSome:
    result.add(refusal.get)
  elif x.provided.isSome:
    let p = x.provided.get
    result.add(
      case p.kind
      of pkAccepted:
        if p.valueRoot == c.lastProvisioned:
          "    the session's configuration gives the same value as before: the next " &
            "start adds nothing"
        else:
          "    the session's configuration gives a new value: the next start uses it, " &
            "in place of the one it would have used"
      of pkOtherDeclaration:
        "    the session's configuration declares another configuration than this " &
          "instance has: nothing to compare"
      of pkNoDeclaration, pkRefused:
        ""
    )

proc settingsText(x: ShownInstance, named: bool): seq[string] =
  if x.settings.isNone:
    return @[
      "  permission settings: none stored (no permission profile, or not started yet)"
    ]
  let s = x.settings.get
  var line = "  permission settings: revision " & $s.revision & " (" & $s.application
  if s.application == saFailed:
    line.add(", " & EnforcementFailed)
  line.add(")")
  if s.revision == 1:
    line.add(", changed by nobody")
  if s.permissions.len == 0:
    line.add(": every permission is denied")
  result.add(line)
  for p in s.permissions:
    result.add(
      "    " & p.permission.oneLine & (
        if named: " " & diagOf(p.constraints)
        else: ", its limit has " & sizeOf(p.constraints.len)
      )
    )

proc stateShowText*(
    xs: openArray[ShownInstance], named: bool, inFile: openArray[ShownInstance] = []
): string =
  ## For people: who set a value in words, and the value in diagnostic notation.
  ## Without a named instance neither a value nor a permission's limit.
  var lines: seq[string]
  if named:
    lines.add(SecretNote)
  for x in xs:
    var head = x.instance.oneLine & "  " & x.module.oneLine
    head.add(
      if x.instance in ReservedInstances:
        "  logosd's own"
      elif x.created:
        "  made while logosd ran"
      else:
        "  from the configuration"
    )
    if x.stateAssignment.isSome:
      head.add("  state " & x.stateAssignment.get.oneLine)
    lines.add(head)
    if x.package.isSome:
      let p = x.package.get
      lines.add(
        "  package " & p.package.oneLine & " " & p.version.oneLine &
          (if x.packageResolved: "" else: ", never started")
      )
    if x.provider.isSome:
      let p = x.provider.get
      var line = "  provider " & p.id.oneLine
      if named:
        if p.primaryContract.isSome:
          line.add(", contract " & hexOf(p.primaryContract.get))
        if p.implements.len > 0:
          line.add(", implements " & rootsText(p.implements))
        if p.extends.len > 0:
          line.add(", extends " & rootsText(p.extends))
      lines.add(line)
    lines.add(settingsText(x, named))
    lines.add(configurationText(x))
    let f = inFile.shown(x.instance)
    if f.isSome:
      lines.add(inFileText(f.get))
  if not named:
    lines.add(LeftOutNote)
  lines.join("\n")
