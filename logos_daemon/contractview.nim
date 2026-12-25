## [IMPL-DECISION G1425; SPEC RUNTIME l.411-420, l.878-886] What a route to one
## exact contract view carries, for the two programs that make routes by a method's
## or an event's name: `lcn_call` and the view bridge.

{.push raises: [], gcsafe.}

import std/sequtils
import logos_sdk_common/iface/[accept, surface]

func ownSurface*(set: ContractSet): CallSurface =
  ## The methods and events that the set's own contract defines. Those of an
  ## interface it implements need a route to that interface: the Runtime knows
  ## none of them on a route to this contract.
  let all = callSurface(set)
  CallSurface(
    methods: all.methods.filterIt(it.contract == set.primary.root),
    events: all.events.filterIt(it.contract == set.primary.root),
  )

{.pop.}
