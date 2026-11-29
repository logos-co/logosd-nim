## logosd's preparation requests (Tier 5 wave 3 step W3-S.3; DECISIONS G568,
## G562-G565): the input logosd hands over before the Runtime starts, and what
## its requesting paths share. docs/DAEMON.md §7, §13.
##
## - **The input** (`setPrepInput`): the Runtime's id, and the checked
##   `orchestration.preparations` and `prepare_grace_ms` of the start's daemon
##   configuration (`DaemonConfig.prep`), in shared memory under a lock, as the
##   ctl module's presentation is. It is protected input: nothing from a
##   command's arguments or a caller's request enters it (G562).
## - **The paths that prepare** (G563, G564): the first SIGTERM or SIGINT, on a
##   helper thread (`logosd.nim`), and the ctl instance's `shutdown_runtime` and
##   `stop_module` (`ctlmodule.nim`; `logosctl daemon stop`, `module stop`). Every
##   other path requests at once: a signal before the Runtime existed, a start
##   that failed, the Module Loader's loss, any other consumer's
##   `shutdown_runtime`, and a C host's request.
## - **No entry, no request:** with an empty list nothing is asked, and the stop
##   or shutdown goes out at once, as before W3-S.3.
## - Each request's report is one line here; the orchestrator logs one line per
##   outcome itself (G562).

{.push raises: [], gcsafe.}

import std/locks
import results
import logos_core/orchestration/prepare

export prepare

type PrepInput* = object ## [IMPL-DECISION G568] what each preparation request carries
  runtimeId*: string ## the Runtime's `runtime_instance_id`, P7's registry key
  entries*: seq[Preparation]
  graceMs*: int64 ## `prepare_grace_ms`

var
  inputLock: Lock
  inputData: ptr UncheckedArray[byte] ## the packed input, in shared memory
  inputLen: int
  inputSet: bool

initLock(inputLock)

proc clearPrepInput*() =
  withLock inputLock:
    if inputData != nil:
      deallocShared(inputData)
      inputData = nil
    inputLen = 0
    inputSet = false

proc setPrepInput*(p: PrepInput) =
  ## [IMPL-DECISION G568] logosd's handoff, before `runtimeStart`.
  var b: seq[byte]
  b.putText(p.runtimeId)
  b.putInt(p.graceMs)
  b.packPreparations(p.entries)
  clearPrepInput()
  withLock inputLock:
    inputData = cast[ptr UncheckedArray[byte]](allocShared(b.len))
    copyMem(inputData, addr b[0], b.len)
    inputLen = b.len
    inputSet = true

proc prepInput*(): Opt[PrepInput] =
  ## The handed-over input, read into the calling thread's own memory; none
  ## before the handoff or after `clearPrepInput`.
  var b: seq[byte]
  withLock inputLock:
    if not inputSet:
      return Opt.none(PrepInput)
    b = newSeq[byte](inputLen)
    copyMem(addr b[0], inputData, inputLen)
  var r = reader(b)
  let id = r.getText().valueOr:
    return Opt.none(PrepInput)
  let grace = r.getInt().valueOr:
    return Opt.none(PrepInput)
  let entries = r.unpackPreparations().valueOr:
    return Opt.none(PrepInput)
  Opt.some(PrepInput(runtimeId: id, entries: entries, graceMs: grace))

proc preparing*(): Opt[PrepInput] =
  ## The input when it holds an entry: a path then asks first.
  let p = prepInput()
  if p.isSome and p.get.entries.len > 0:
    p
  else:
    Opt.none(PrepInput)

func summary*(r: PreparationReport): string =
  ## One line's worth: the service unavailable, or the outcomes by kind.
  if not r.available:
    return "the preparation service is unavailable"
  var counts: array[PreparationOutcomeKind, int]
  for o in r.outcomes:
    inc counts[o.kind]
  var parts: seq[string]
  for k in PreparationOutcomeKind:
    if counts[k] > 0:
      parts.add($counts[k] & " " & $k)
  if parts.len == 0:
    return "nothing to prepare"
  var s = ""
  for i, p in parts:
    if i > 0:
      s.add(", ")
    s.add(p)
  s

func undoable*(r: PreparationReport): bool =
  ## [IMPL-DECISION G564] An outcome an undo follows when the stop is not
  ## accepted: `prepared` or `timed-out`.
  for o in r.outcomes:
    if o.kind in {poPrepared, poTimedOut}:
      return true
  false

{.pop.}
