## lcn_call's remote node bindings (Tier 5 step 5-7a-4, D2; DECISIONS G347,
## G418; INTERFACE §5.2 l.3871-3899). docs/DAEMON.md §7a.
##
## Configured nodes come from `lcn_call.settings.nodes` (provisioned by logosd
## from `daemon-config.remote.nodes`). Each remote node's binding is acquired
## lazily on first use via `logos_sdk/kit/remote.connectRemote` through
## `lcn_call`'s own local binding, kept for reuse across commands, dropped
## without replay on `TRANSPORT_ERROR`, and released before `_MODULE_destroy`
## returns (`closeNodeTable`).
##
## All state in `NodeTableObj` sits in C-allocated shared memory (`allocShared0`
## and `SharedBuf`) with no GC-managed fields so worker threads share it safely
## under both `--mm:orc` and `--mm:refc`.
##
## Lock order: `t.lock` -> `RemoteBinding`'s gate lock (`beginOp` only, never
## blocking). Blocking `connectRemote` and `release` always run outside
## `t.lock`, and `release` runs only after `endOp`.

{.push raises: [], gcsafe.}

import std/locks
import results
import logos_sdk_common/abi/types
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/iface/outcome
from logos_sdk/codegen/kitrt import ModuleServices
from logos_sdk/kit/remote import
  RemoteBinding, RemoteBindingInput, admissionValidUntil, connectRemote, beginOp, endOp,
  release
from logos_core/authority/scopes import rcContract
import ./[hops, lcn_call_configuration_types, rpc, wire]

export results

type
  SharedBuf = object
    data: ptr UncheckedArray[byte]
    len: int

  NodeSlot = object
    name: SharedBuf
    runtimeId: SharedBuf
    host: SharedBuf
    port: uint16
    profile: SharedBuf
    hasAdmission: bool
    admHost: SharedBuf
    admPort: uint16
    admProvider: SharedBuf
    binding: RemoteBinding
    hasBinding: bool
    connecting: bool
    cfgEpoch: uint64
    gen: uint64

  NodeTableObj = object
    lock: Lock
    cond: Cond
    services: ModuleServices
    nodes: ptr UncheckedArray[NodeSlot]
    count: int
    nextCfgEpoch: uint64
    ownId: SharedBuf
    hasOwnId: bool
    closed: bool

  NodeTable* = ptr NodeTableObj

  NodeLease* = object ## One command's use of a node's Runtime Control binding.
    table: NodeTable
    isRemote*: bool
    name*: string
    runtimeId*: string
    rc*: ptr LogosRuntimeControlBinding
    rb: RemoteBinding
    admissionValidUntil*: uint64
    cfgEpoch: uint64
    gen: uint64
    dropOnRelease*: bool

proc share(s: string): SharedBuf =
  if s.len > 0:
    result.data = cast[ptr UncheckedArray[byte]](allocShared(s.len))
    copyMem(result.data, unsafeAddr s[0], s.len)
    result.len = s.len

proc textOf(b: SharedBuf): string =
  result = newString(b.len)
  if b.len > 0:
    copyMem(addr result[0], b.data, b.len)

proc free(b: var SharedBuf) =
  if b.data != nil:
    deallocShared(b.data)
  b = SharedBuf()

proc rcExpectedRoot(): ContractRoot =
  let root = rcContract().schema_root
  for i in 0 ..< min(result.len, root.len):
    result[i] = root[i]

proc newNodeTable*(services: ModuleServices, nodes: openArray[LcnCallNode]): NodeTable =
  result = cast[NodeTable](allocShared0(sizeof(NodeTableObj)))
  initLock(result.lock)
  initCond(result.cond)
  result.services = services
  result.count = nodes.len
  if nodes.len > 0:
    result.nodes =
      cast[ptr UncheckedArray[NodeSlot]](allocShared0(sizeof(NodeSlot) * nodes.len))
    for i, n in nodes:
      let prof =
        if n.profile.isSome and n.profile.get.kind == LcnCallNodeProfileChoiceKind.Case1:
          "logos.remote.open.tls-tcp"
        else:
          "logos.remote.tls-tcp"
      var slot = NodeSlot(
        name: share(n.name),
        runtimeId: share(n.runtime_instance_id),
        host: share(n.host),
        port: n.port,
        profile: share(prof),
      )
      if n.admission.isSome:
        let a = n.admission.get
        slot.hasAdmission = true
        slot.admHost = share(a.host)
        slot.admPort = a.port
        slot.admProvider = share(a.provider)
      inc result.nextCfgEpoch
      slot.cfgEpoch = result.nextCfgEpoch
      result.nodes[i] = slot

proc findSlot(t: NodeTable, name: string): int =
  ## Under `t.lock`: slot index for `name`, or -1.
  for i in 0 ..< t.count:
    if textOf(t.nodes[i].name) == name:
      return i
  -1

proc hasNode*(t: NodeTable, name: string): bool =
  ## Whether `name` is `local` or a configured remote node.
  if name == LocalNode:
    return true
  if t == nil:
    return false
  withLock t.lock:
    result = t.findSlot(name) >= 0

proc configuredNodes*(t: NodeTable): seq[ConfiguredNode] =
  ## [G347] The protected node list, for `hops.nextHop`.
  if t == nil:
    return @[]
  withLock t.lock:
    result = newSeqOfCap[ConfiguredNode](t.count)
    for i in 0 ..< t.count:
      result.add(
        ConfiguredNode(
          name: textOf(t.nodes[i].name), runtimeId: textOf(t.nodes[i].runtimeId)
        )
      )

proc ownRuntimeId*(t: NodeTable, cancelFd: cint = -1): Result[string, Failure] =
  ## This Runtime's own `runtime_instance_id` via `get_self` on the local
  ## binding, cached after the first call.
  if t == nil or t.services.runtimeControl == nil:
    return err(failure(ecModule, "no local Runtime Control binding"))
  withLock t.lock:
    if t.hasOwnId:
      return ok(textOf(t.ownId))
  let selfResp = ?rcCall(
    t.services.runtimeControl,
    "get_self",
    LogosNSRuntimeControlGetSelfRequest(),
    LogosNSRuntimeControlGetSelfResponse,
    cancelFd,
  )
  let rid = selfResp.consumer.runtime_instance_id
  withLock t.lock:
    if not t.hasOwnId:
      t.ownId = share(rid)
      t.hasOwnId = true
    result = ok(textOf(t.ownId))

proc acquireNode*(t: NodeTable, name: string): Result[NodeLease, Failure] =
  ## [G418] Leases the Runtime Control binding for `name` (`local` or a
  ## configured node), lazily calling `connectRemote` on first use.
  if t == nil:
    return err(failure(ecModule, "node table is not initialized"))
  if name == LocalNode:
    return ok(
      NodeLease(
        table: t, isRemote: false, name: LocalNode, rc: t.services.runtimeControl
      )
    )
  while true:
    var rid, host, profile, admHost, admProvider: string
    var port, admPort: uint16
    var hasAdmission = false
    var doConnect = false
    var myEpoch = 0'u64
    withLock t.lock:
      if t.closed:
        return err(failure(ecNotReady, "lcn_call is closing"))
      let idx = t.findSlot(name)
      if idx < 0:
        return err(failure(ecInvalidParams, "unknown node " & name))
      let s = addr t.nodes[idx]
      if s.connecting:
        wait(t.cond, t.lock)
        continue
      if s.hasBinding:
        let op = s.binding.beginOp()
        if op.isOk:
          return ok(
            NodeLease(
              table: t,
              isRemote: true,
              name: name,
              runtimeId: textOf(s.runtimeId),
              rc: op.get,
              rb: s.binding,
              admissionValidUntil: s.binding.admissionValidUntil(),
              cfgEpoch: s.cfgEpoch,
              gen: s.gen,
            )
          )
        s.hasBinding = false
      s.connecting = true
      myEpoch = s.cfgEpoch
      rid = textOf(s.runtimeId)
      host = textOf(s.host)
      port = s.port
      profile = textOf(s.profile)
      if profile.len == 0:
        profile = "logos.remote.tls-tcp"
      hasAdmission = s.hasAdmission
      if hasAdmission:
        admHost = textOf(s.admHost)
        admPort = s.admPort
        admProvider = textOf(s.admProvider)
      doConnect = true
    if doConnect:
      var admOpt = Opt.none(LogosNSRuntimeExportReference)
      if hasAdmission:
        admOpt = Opt.some(
          LogosNSRuntimeExportReference(
            listener: LogosNSRuntimeRemoteListenerAddress(
              kind:
                LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
              arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
                host: admHost, port: admPort, profile: profile
              ),
            ),
            provider: admProvider,
          )
        )
      let input = RemoteBindingInput(
        runtimeInstanceId: rid,
        address: LogosNSRuntimeRemoteListenerAddress(
          kind:
            LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
          arm_logos_NS_runtime_Tls_tcp_runtime_address:
            LogosNSRuntimeTlsTcpRuntimeAddress(host: host, port: port, profile: profile),
        ),
        admission: admOpt,
      )
      let connected = connectRemote(t.services, input, rcExpectedRoot())
      var rejectRb = Opt.none(RemoteBinding)
      var outLease = Opt.none(NodeLease)
      var outErr = Opt.none(Failure)
      var retryAfterReplace = false
      withLock t.lock:
        let idx = t.findSlot(name)
        if idx >= 0 and t.nodes[idx].cfgEpoch == myEpoch:
          let s = addr t.nodes[idx]
          s.connecting = false
          if connected.isErr:
            outErr = Opt.some(failure(connected.error.code, connected.error.message))
          elif t.closed:
            rejectRb = Opt.some(connected.get)
            outErr = Opt.some(failure(ecNotReady, "lcn_call is closing"))
          else:
            let rb = connected.get
            s.binding = rb
            s.hasBinding = true
            inc s.gen
            let op = rb.beginOp()
            if op.isOk:
              outLease = Opt.some(
                NodeLease(
                  table: t,
                  isRemote: true,
                  name: name,
                  runtimeId: rid,
                  rc: op.get,
                  rb: rb,
                  admissionValidUntil: rb.admissionValidUntil(),
                  cfgEpoch: s.cfgEpoch,
                  gen: s.gen,
                )
              )
            else:
              s.hasBinding = false
              rejectRb = Opt.some(rb)
              outErr = Opt.some(failure(op.error.code, op.error.message))
        elif idx >= 0:
          # [RDC-P2-B1] Slot was replaced by live `updateNodes` while `connectRemote`
          # was in flight: never touch v2's `connecting`/`binding`; release stale v1
          # binding outside `t.lock` and retry against the updated v2 slot.
          if connected.isOk:
            rejectRb = Opt.some(connected.get)
          if t.closed:
            outErr = Opt.some(failure(ecNotReady, "lcn_call is closing"))
          else:
            retryAfterReplace = true
        else:
          if connected.isOk:
            rejectRb = Opt.some(connected.get)
          outErr = Opt.some(failure(ecInvalidParams, "unknown node " & name))
        broadcast(t.cond)
      if rejectRb.isSome:
        discard rejectRb.get.release()
      if retryAfterReplace:
        continue
      if outLease.isSome:
        return ok(outLease.get)
      return err(outErr.get(failure(ecModule, "connect_remote failed")))

proc releaseLease*(nl: var NodeLease) =
  ## Ends one command's use of the binding. If `nl.dropOnRelease` was set
  ## (e.g. after `TRANSPORT_ERROR`), detaches and releases the failed remote
  ## binding outside `t.lock` after `endOp` so the next command reconnects.
  if nl.rc == nil:
    return
  nl.rc = nil
  if not nl.isRemote:
    return
  nl.rb.endOp()
  if nl.dropOnRelease and nl.table != nil:
    var toRelease = Opt.none(RemoteBinding)
    withLock nl.table.lock:
      let idx = nl.table.findSlot(nl.name)
      if idx >= 0:
        let s = addr nl.table.nodes[idx]
        if s.hasBinding and s.cfgEpoch == nl.cfgEpoch and s.gen == nl.gen:
          toRelease = Opt.some(s.binding)
          s.hasBinding = false
    if toRelease.isSome:
      discard toRelease.get.release()

proc slotEquals(s: NodeSlot, n: LcnCallNode, prof: string): bool =
  if textOf(s.name) != n.name or textOf(s.runtimeId) != n.runtime_instance_id or
      textOf(s.host) != n.host or s.port != n.port or textOf(s.profile) != prof:
    return false
  if s.hasAdmission != n.admission.isSome:
    return false
  if s.hasAdmission:
    let a = n.admission.get
    if textOf(s.admHost) != a.host or s.admPort != a.port or
        textOf(s.admProvider) != a.provider:
      return false
  true

proc freeSlotStrings(s: var NodeSlot) =
  free(s.name)
  free(s.runtimeId)
  free(s.host)
  free(s.profile)
  free(s.admHost)
  free(s.admProvider)

proc updateNodes*(t: NodeTable, nodes: openArray[LcnCallNode]) =
  ## Live reconfiguration of `lcn_call`'s remote node table (`liveReconfiguration = true`).
  ## Preserves active bindings for unchanged nodes and releases bindings for removed
  ## or modified nodes cleanly outside `t.lock`.
  if t == nil:
    return
  var toRelease: seq[RemoteBinding] = @[]
  var nextArr: ptr UncheckedArray[NodeSlot] = nil
  if nodes.len > 0:
    nextArr =
      cast[ptr UncheckedArray[NodeSlot]](allocShared0(sizeof(NodeSlot) * nodes.len))
  withLock t.lock:
    if t.closed:
      if nextArr != nil:
        deallocShared(nextArr)
      return
    var reused = newSeq[bool](t.count)
    for i, n in nodes:
      let prof =
        if n.profile.isSome and n.profile.get.kind == LcnCallNodeProfileChoiceKind.Case1:
          "logos.remote.open.tls-tcp"
        else:
          "logos.remote.tls-tcp"
      var slot = NodeSlot(
        name: share(n.name),
        runtimeId: share(n.runtime_instance_id),
        host: share(n.host),
        port: n.port,
        profile: share(prof),
      )
      if n.admission.isSome:
        let a = n.admission.get
        slot.hasAdmission = true
        slot.admHost = share(a.host)
        slot.admPort = a.port
        slot.admProvider = share(a.provider)
      let oldIdx = t.findSlot(n.name)
      if oldIdx >= 0 and slotEquals(t.nodes[oldIdx], n, prof):
        slot.binding = t.nodes[oldIdx].binding
        slot.hasBinding = t.nodes[oldIdx].hasBinding
        slot.connecting = t.nodes[oldIdx].connecting
        slot.cfgEpoch = t.nodes[oldIdx].cfgEpoch
        slot.gen = t.nodes[oldIdx].gen
        reused[oldIdx] = true
      else:
        inc t.nextCfgEpoch
        slot.cfgEpoch = t.nextCfgEpoch
      nextArr[i] = slot
    for i in 0 ..< t.count:
      if not reused[i] and t.nodes[i].hasBinding:
        toRelease.add(t.nodes[i].binding)
        t.nodes[i].hasBinding = false
      freeSlotStrings(t.nodes[i])
    if t.nodes != nil:
      deallocShared(t.nodes)
    t.nodes = nextArr
    t.count = nodes.len
    broadcast(t.cond)
  for rb in toRelease:
    discard rb.release()

proc closeNodeTable*(t: NodeTable) =
  ## [SPEC INTERFACE l.3891-3898; IFC-0503] At destroy, after every worker has
  ## ended: releases every open remote binding and frees the table.
  if t == nil:
    return
  var toRelease: seq[RemoteBinding] = @[]
  withLock t.lock:
    t.closed = true
    for i in 0 ..< t.count:
      let s = addr t.nodes[i]
      if s.hasBinding:
        toRelease.add(s.binding)
        s.hasBinding = false
  for rb in toRelease:
    discard rb.release()
  for i in 0 ..< t.count:
    free(t.nodes[i].name)
    free(t.nodes[i].runtimeId)
    free(t.nodes[i].host)
    free(t.nodes[i].profile)
    free(t.nodes[i].admHost)
    free(t.nodes[i].admProvider)
  if t.nodes != nil:
    deallocShared(t.nodes)
  free(t.ownId)
  deinitCond(t.cond)
  deinitLock(t.lock)
  deallocShared(t)

{.pop.}
