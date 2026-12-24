## [IMPL-DECISION G1384] What a policy scope or a grant's scope leaves open, in
## words. A part that is left out means every one of its kind, and only an option
## that was not typed says so; the answer to the command names it, so that nobody
## has to know. `logosctl` says it of a rule, `lcn_call` of a grant. Also what the
## empty constraints of a permission mean (G1383).

{.push raises: [], gcsafe.}

import std/strutils
import results
import logos_sdk_common/cbor
import logos_core/permissions

const
  Limitable* = [NetListen, NetOutbound, ProcessSpawn, Resources]
    ## [IMPL-DECISION G1383] The permissions whose empty constraints allow
    ## everything: they need the word.
  OwnPermissions* = [
    HostAmbient, FsRead, FsWrite, NetListen, NetOutbound, ProcessSpawn, Resources,
    Display,
  ] ## the permissions whose limits this program can encode

func noLimit*(permission: string): string =
  permission & " without a limit allows everything"

func permissionNote*(permission: string, constraints: openArray[byte]): Opt[string] =
  ## [G1383] What the answer says of empty constraints that nobody wrote as `any`.
  if @constraints != encodeCbor(cborMap()):
    Opt.none(string)
  elif permission in Limitable:
    Opt.some(permission.noLimit)
  elif permission notin OwnPermissions:
    Opt.some(
      permission & " was given empty constraints: whoever defines this permission says " &
        "what they allow"
    )
  else:
    Opt.none(string)

func texts(v: CborValue): seq[string] =
  if v.kind == ckArray:
    for x in v.items:
      if x.kind == ckText:
        result.add(x.text)

func listAt(v: CborValue, key: string): Opt[seq[string]] =
  let x = v.lookup(key)
  if x.isSome:
    Opt.some(x.get.texts)
  else:
    Opt.none(seq[string])

func anyOf(xs: openArray[string], names: varargs[string]): bool =
  for name in names:
    if name in xs:
      return true

func openParts(scope: CborValue, kind: string, actions: seq[string]): seq[string] =
  case kind
  of "provider-access":
    # A provider publishes as itself, whatever the scope names.
    if scope.lookup("providers").isNone and
        actions.anyOf("establish-route", "renew-route", "call", "subscribe-event"):
      result.add("every provider")
    let access = scope.lookup("access").get(cborMap())
    # A route carries what its two sides may do besides; it opens nothing alone.
    if "call" in actions and access.lookup("methods").isNone:
      result.add("every method")
    if ("publish-event" in actions and access.lookup("publish_events").isNone) or
        ("subscribe-event" in actions and access.lookup("subscribe_events").isNone):
      result.add("every event")
  of "runtime-control":
    if scope.lookup("runtimes").isSome: # [G574] whole, or not at all
      result.add("every method and event of the remote Runtime")
      return
    if scope.lookup("targets").isNone and scope.lookup("modules").isNone and
        scope.lookup("instances").isNone:
      result.add("every module")
    # [G1386] A method list alone holds every event with it.
    if scope.lookup("methods").get(cborArray(@[])).items.len > 0 and
        scope.lookup("events").isNone:
      result.add("every Runtime Control event")
  of "module-execution":
    let module = scope.lookup("module")
    if module.isSome and scope.lookup("instance").isNone: # a grant's
      result.add("every instance of " & module.get.text)
    if "start" in actions:
      let modes = scope.listAt("modes")
      if modes.isNone:
        result.add("every mode and placement, direct and process included")
      elif "local-transport" in modes.get and scope.lookup("placements").isNone:
        result.add("every placement, process included")
  else:
    discard

func leftOpen*(scopes: CborValue, what: string): seq[string] =
  ## One line for each scope that leaves something open; `what` holds them, "the
  ## rule" or "the grant".
  if scopes.kind != ckArray:
    return
  for scope in scopes.items:
    let kind = scope.lookup("kind").get(cbor("")).text
    let actions = scope.listAt("actions").get(@[])
    let note =
      if kind == "provider-access" and actions == @["discover"]:
        # [I148]
        "discover names no provider, method or event: " & what &
          " allows the discovery of the contract at every provider"
      elif kind == "permission":
        let constraints = scope.lookup("constraints").get(cbor(newSeq[byte]())).bytes
        permissionNote(scope.lookup("permission").get(cbor("")).text, constraints).valueOr:
          continue
      else:
        let parts = scope.openParts(kind, actions)
        if parts.len == 0:
          continue
        "not limited (" & kind & (
          if actions.len > 0: ": " & actions.join(", ") else: ""
        ) & "): " & parts.join(", ")
    if note notin result:
      result.add(note)

{.pop.}
