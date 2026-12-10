## The pairs of a UI app's backend and its view instance (DECISIONS G967 on;
## tier5-plans/basecamp-per-app-plan.md §2.2): `state/view-pairs.cbor`, owner
## only, beside `package-auto-grants.cbor`. Which app an instance belongs to
## comes from this record, never from an instance's name.

{.push raises: [], gcsafe.}

import std/[algorithm, os, sets, sysrand]
import results
import logos_sdk_common/base/hex
import logos_core/durable
import ../session
import ./[view_pairs_types, viewsettings]

export results, view_pairs_types

const
  ViewPairsFormat* = "logos-core-nim.view-pairs.v1"
  MaxViewPairsBytes* = 4 * 1024 * 1024
  MaxViewPairs* = 256 ## [IMPL] one pair per UI app; as many as `ui_views` lists packages
  PairIdLen* = 8 ## lowercase hex digits
  MaxNameBytes = 128
  PairIdTries = 16

func socketOf*(pair: string): string =
  ## The view instance's socket name, `v<pair>`: no app id in a path.
  "v" & pair

func viewSocketPath*(s: Session, pair: string): string =
  ## `<session>/run/views/v<pair>.sock` (plan §2.2 [F2]).
  s.runDir / ViewsDirName / socketOf(pair) & ".sock"

proc ensureViewsDir*(s: Session): Result[void, string] =
  ## `<session>/run/views/`, owner-only, where each view instance binds.
  ensurePrivateDir(s.runDir).isOkOr:
    return err("run directory: " & error)
  ensurePrivateDir(s.runDir / ViewsDirName).isOkOr:
    return err("views directory: " & error)
  ok()

func isPairId*(x: string): bool =
  if x.len != PairIdLen:
    return false
  for ch in x:
    if ch notin {'0' .. '9', 'a' .. 'f'}:
      return false
  true

func stateOf*(kind: LcnViewPairStateKind): LcnViewPairState =
  LcnViewPairState(kind: kind)

func named(x: string): bool =
  x.len in 1 .. MaxNameBytes

proc checkPairsDoc*(doc: LcnViewPairs): Result[void, string] =
  ## Every rule the schema cannot say: the ids, the socket, one pair per app,
  ## an instance in one pair only and in one role, `ready` only with both
  ## instances, ascending pair ids.
  if doc.format != ViewPairsFormat:
    return err("unexpected view pairs format " & doc.format)
  if doc.pairs.len > MaxViewPairs:
    return err("more than " & $MaxViewPairs & " view pairs")
  var apps, instances: HashSet[string]
  for i, p in doc.pairs:
    if not p.pair.isPairId:
      return err("pair " & p.pair & " is not 8 lowercase hex digits")
    if i > 0 and cmp(doc.pairs[i - 1].pair, p.pair) >= 0:
      return err("view pairs are not strictly ascending by pair")
    if p.socket != socketOf(p.pair):
      return err("pair " & p.pair & " names socket " & p.socket)
    if not p.app.named:
      return err("pair " & p.pair & ": an app name must have 1 to 128 bytes")
    if apps.containsOrIncl(p.app):
      return err("app " & p.app & " has two pairs")
    if p.commitment.len != 32:
      return err("pair " & p.pair & ": the commitment is not 32 bytes")
    for x in [p.backend, p.view]:
      if x.isSome:
        if not x.get.named:
          return err("pair " & p.pair & ": an instance id must have 1 to 128 bytes")
        if instances.containsOrIncl(x.get):
          return err("instance " & x.get & " is in two pairs, or in two roles")
    if p.state.kind == LcnViewPairStateKind.Ready and (
      p.backend.isNone or p.view.isNone
    ):
      return err("pair " & p.pair & " is ready without both instances")
  ok()

proc readViewPairs*(s: Session): Result[LcnViewPairs, string] =
  ## Revision 0 and no pairs when the file is absent; refused on its mode,
  ## owner, a link, its bytes or any rule (fails closed).
  let raw = ?readSessionFile(s.viewPairsPath, MaxViewPairsBytes)
  if raw.isNone:
    return ok(LcnViewPairs(format: ViewPairsFormat))
  let doc = LcnViewPairs.decode(raw.get).valueOr:
    return err("view-pairs.cbor does not match lcn.view_pairs: " & error)
  ?checkPairsDoc(doc)
  ok(doc)

proc writeViewPairs*(s: Session, doc: LcnViewPairs): Result[void, string] =
  ## Sorted, checked, the next revision, written atomically (fsync, rename,
  ## 0600). A document over `MaxViewPairsBytes` is refused, so a file that was
  ## written can be read.
  var next = doc
  next.format = ViewPairsFormat
  next.revision = doc.revision + 1
  next.pairs.sort(
    proc(a, b: LcnViewPair): int =
      cmp(a.pair, b.pair)
  )
  ?checkPairsDoc(next)
  let bytes = next.encode.valueOr:
    return err("view-pairs.cbor does not encode: " & error)
  if bytes.len > MaxViewPairsBytes:
    return err("view-pairs.cbor would be larger than " & $MaxViewPairsBytes & " bytes")
  ensurePrivateDir(s.stateDir).isOkOr:
    return err("state directory: " & error)
  writeAtomic(s.stateDir, ViewPairsName, bytes)

proc newPairId*(
    doc: LcnViewPairs, configured: openArray[string] = []
): Result[string, string] =
  ## A random pair id no pair in `doc` has, nor a built-in app's (G984).
  var taken: HashSet[string]
  for p in doc.pairs:
    taken.incl(p.pair)
  for p in configured:
    taken.incl(p)
  for _ in 1 .. PairIdTries:
    var b: array[PairIdLen div 2, byte]
    if not urandom(b):
      return err("the system random source failed")
    let id = toHex(b)
    if id notin taken:
      return ok(id)
  err("no free pair id after " & $PairIdTries & " tries")

func find*(doc: LcnViewPairs, pair: string): int =
  ## The index of `pair`, or -1.
  for i, p in doc.pairs:
    if p.pair == pair:
      return i
  -1

func pairOfApp*(doc: LcnViewPairs, app: string): Opt[LcnViewPair] =
  for p in doc.pairs:
    if p.app == app:
      return Opt.some(p)
  Opt.none(LcnViewPair)

func pairOfInstance*(doc: LcnViewPairs, instance: string): Opt[LcnViewPair] =
  ## The pair `instance` belongs to, as its backend or its view.
  for p in doc.pairs:
    if p.backend == Opt.some(instance) or p.view == Opt.some(instance):
      return Opt.some(p)
  Opt.none(LcnViewPair)

{.pop.}
