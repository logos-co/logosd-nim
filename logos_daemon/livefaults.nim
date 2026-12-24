## Steps of a live change that a test can make fail (G1375; `lcnTestHooks` builds
## only; in any other build none does): the ways back from a failed change are
## reached in no other way. The file that `LCN_LIVE_TEST_FAULTS` names holds one
## step a line, and is read at every step, so a test arms and disarms them while
## logosd runs.

{.push raises: [].}

type LiveFault* = enum
  lfConfigWrite = "config-write"
  lfConfigRestore = "config-restore"
  lfGroupsRestore = "groups-restore"
  lfPolicy = "policy-replace"
  lfPolicyRestore = "policy-restore"
  lfGroupRemove = "group-remove"
  lfOrchestration = "orchestration"
  lfOpenAdmission = "open-admission" ## the switch stays as it is, unreported
  lfTrustWrite = "trust-write"
  lfTrustMark = "trust-mark"
  lfTrustRuntime = "trust-runtime"
  lfTrustSwap = "trust-swap"
  lfCatalogSwap = "catalog-swap" ## the Runtime refuses package_manager's input
  lfNodesStore = "nodes-store"
  lfPushHold = "push-hold" ## one push to lcn_call waits after it read the table
  lfGroupHold = "group-hold"
    ## host-group recovery waits once between a host's status and its members'

when defined(lcnTestHooks):
  import std/[os, strutils]

  const LiveFaultsVar* = "LCN_LIVE_TEST_FAULTS"

  proc fails*(f: LiveFault): bool =
    let path = getEnv(LiveFaultsVar)
    if path.len == 0 or not fileExists(path):
      return false
    try:
      for line in readFile(path).splitLines:
        if line.strip == $f:
          return true
    except IOError, OSError:
      discard
    false

  proc holdOnce*(f: LiveFault, ms: int) =
    ## Waits when `f` is armed, and disarms every fault first, so that only one
    ## waits.
    if fails(f):
      try:
        removeFile(getEnv(LiveFaultsVar))
      except OSError:
        discard
      sleep(ms)

else:
  template holdOnce*(f: LiveFault, ms: int) =
    discard

  template fails*(f: LiveFault): bool =
    false

{.pop.}
