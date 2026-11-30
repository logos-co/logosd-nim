## The wait for a start list's instances (DECISIONS G560; the node launcher's
## rule, `node-launcher-l1-rulings.md` #5): when each instance that
## `orchestration.start` names has reached its end state. The one copy:
## `logosctl daemon start --wait-ready` takes it, and so should the node
## launcher.
##
## - **Ready** ends the wait for that instance.
## - **An `error` at the revision of the first read is waited on.** After an
##   unclean end a restored instance comes back in `error` (`host-terminated`,
##   RUNTIME l.3634) and the orchestrator then recovers it once; a fresh
##   failure is started again under the restart policy (I94). Either way the
##   next attempt has a newer execution revision.
## - **An `error` at a newer revision is final**: the instance failed.
## - **A stored intent `stopped` is named and not waited for**: the
##   orchestrator does not start it again, so it never becomes ready.
## - Anything else (not listed yet, `unloaded`, `loaded`, `stopping`) is
##   waited on.
##
## A wait that times out with an instance still in `error` at its first
## revision (`unrecovered`) says the orchestrator did not recover it, and
## names the recover command.

{.push raises: [].}

import results
import logos_sdk_common/contracts/rc_types

export results

type
  StartState* = enum
    ssWaiting = "waiting" ## not at its end state yet
    ssReady = "ready"
    ssFailed = "failed" ## `error` at a revision after the first read's
    ssStopped = "stopped" ## its stored intent is `stopped`

  StartWatch* = object ## One instance of the start list, as the wait saw it.
    instance*: string
    first*: Opt[uint64] ## the execution revision at the first read; none: unlisted then
    record*: Opt[LogosNSRuntimeControlModuleRecord] ## the last read
    state*: StartState

func revisionOf*(r: LogosNSRuntimeControlModuleRecord): uint64 =
  if r.execution.isSome: r.execution.get.revision else: 0

func intentStopped(r: LogosNSRuntimeControlModuleRecord): bool =
  r.execution.isSome and
    r.execution.get.intent.kind ==
    LogosNSRuntimeControlExecutionStateIntentChoiceKind.Stopped

func judge*(r: LogosNSRuntimeControlModuleRecord, first: Opt[uint64]): StartState =
  ## The rule above for one record. `first` is its revision at the first read,
  ## none when it was not listed then: any `error` is then a newer revision's.
  case r.state.kind
  of LogosNSRuntimeControlStateKind.Ready:
    ssReady
  else:
    if r.intentStopped:
      ssStopped
    elif r.state.kind == LogosNSRuntimeControlStateKind.Error:
      if first.isSome and r.revisionOf == first.get: ssWaiting else: ssFailed
    else:
      ssWaiting

proc watchList*(names: openArray[string]): seq[StartWatch] =
  for n in names:
    result.add(StartWatch(instance: n))

proc observe*(
    ws: var seq[StartWatch], records: openArray[LogosNSRuntimeControlModuleRecord]
) =
  ## One read of the instance records. The first read of each instance sets
  ## its `first` revision; every read judges it again.
  for w in ws.mitems:
    var found = false
    for r in records:
      if r.instance == Opt.some(w.instance):
        found = true
        if w.record.isNone and w.first.isNone:
          w.first = Opt.some(r.revisionOf)
        w.record = Opt.some(r)
        w.state = judge(r, w.first)
        break
    if not found:
      w.state = ssWaiting

func settled*(ws: openArray[StartWatch]): bool =
  for w in ws:
    if w.state == ssWaiting:
      return false
  true

func failed*(ws: openArray[StartWatch]): seq[StartWatch] =
  for w in ws:
    if w.state == ssFailed:
      result.add(w)

func unrecovered*(w: StartWatch): bool =
  ## Still in `error` at the revision of the first read.
  w.state == ssWaiting and w.record.isSome and
    w.record.get.state.kind == LogosNSRuntimeControlStateKind.Error and
    w.first == Opt.some(w.record.get.revisionOf)

{.pop.}
