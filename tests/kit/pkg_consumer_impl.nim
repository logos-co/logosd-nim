## Package-backed consumer fixture for `test_logosd_installs.nim` (Option A2:
## `grant-provider-access`, GPA-C1..GPA-C4).
## Implements `sensor_module` so `logosctl call` can drive it inside a real
## `logos-module-host` process:
## - `configure(limit = 1)`: reads provider id from `<stateDir>/target.txt`,
##   establishes & materializes a route through Runtime Control to that
##   provider, invokes `meter_module.read(channel = 7)`, closes the route, and
##   records `reading.value`.
## - `configure(limit = 2)`: calls Runtime Control `describe_provider` on the
##   provider id from `<stateDir>/target.txt`.
## - `configure(limit = 3)`: calls Runtime Control `list_modules` (must be
##   refused even when `describe_provider` is granted).
## - `snapshot()`: returns the last observed `meter.reading.value`.

{.used.}
{.push raises: [], gcsafe.}

import std/[atomics, locks, os, strutils]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/cbor
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/iface/[accept, provider]
import logos_sdk/testing/generated/sensor_module_kit
import logos_sdk/testing/generated/meter_module_calls

const MeterContractDoc =
  "; -- metadata --\n_module = \"meter_module\"\n\nmeter.changed_event = {\n  value: uint64,\n}\n\nmeter.reading = {\n  ? label: tstr,\n  value: uint64,\n}\n\nmeter.read_request = {\n  channel: uint32,\n}\n\nmeter.read_response = {\n  label: tstr .size (1..64),\n  reading: meter.reading,\n}\n"

type
  SharedConsumer = object
    lock: Lock
    rc: ptr LogosRuntimeControlBinding
    stateDir: array[512, char]
    stateDirLen: int
    lastValue: Atomic[uint64]
    reqSeq: Atomic[uint64]

  PkgConsumer* = ref object
    shared: ptr SharedConsumer

proc readTarget(s: ptr SharedConsumer): Result[string, InvocationFailure] =
  if s.stateDirLen == 0:
    return err(failure(ecModule, "missing stateDir"))
  var dir = newString(s.stateDirLen)
  copyMem(addr dir[0], addr s.stateDir[0], s.stateDirLen)
  let path = dir / "target.txt"
  if not fileExists(path):
    return err(failure(ecModule, "missing target.txt in " & dir))
  try:
    let t = readFile(path).strip()
    if t.len == 0:
      return err(failure(ecModule, "empty target.txt"))
    ok(t)
  except IOError as e:
    err(failure(ecModule, "read target.txt: " & e.msg))

proc rcCallSync[Req, Resp](
    rc: ptr LogosRuntimeControlBinding, bare: string, req: Req, respType: typedesc[Resp]
): Result[Resp, InvocationFailure] =
  let params = req.encode.valueOr:
    return err(failure(ecModule, "encode " & bare & ": " & error))
  let p =
    if params.len > 0:
      cast[ptr UncheckedArray[uint8]](unsafeAddr params[0])
    else:
      nil
  var buf: ptr UncheckedArray[uint8] = nil
  var blen: csize_t = 0
  let r = rc.vtable.call(rc, cstring(bare), p, csize_t(params.len), addr buf, addr blen)
  let checked = checkOutcome(r, bufferShape(buf, blen))
  if checked.isErr:
    if transfersBuffer(r, buf):
      rc.vtable.releaseResponse(rc, buf, blen)
    return err(
      InvocationFailure(
        code: checked.error.code,
        message: checked.error.message,
        detail: checked.error.detail,
      )
    )
  var bytes = newSeq[byte](int(blen))
  if blen > 0:
    copyMem(addr bytes[0], buf, int(blen))
  rc.vtable.releaseResponse(rc, buf, blen)
  let decoded = respType.decode(bytes).valueOr:
    return err(failure(ecModule, "decode " & bare & ": " & error))
  ok(decoded)

proc meterContractInfo(): Result[(ContractRoot, seq[byte]), InvocationFailure] =
  let b = acceptBinding("meter_module", Opt.some(MeterContractDoc)).valueOr:
    return err(failure(ecModule, "accept meter contract: " & error))
  let rootDigest = b.primary.get.root
  let sr = schemaResponse(b, rootDigest).valueOr:
    return err(failure(ecModule, "meter schemaResponse: " & error))
  var root: ContractRoot
  for i in 0 ..< root.len:
    root[i] = rootDigest[i]
  ok((root, encodeCbor(sr)))

proc initModule(
    _: type PkgConsumer, init: ModuleInit
): Result[PkgConsumer, InvocationFailure] =
  let s = cast[ptr SharedConsumer](allocShared0(sizeof(SharedConsumer)))
  initLock(s.lock)
  s.rc = init.services.runtimeControl
  if init.stateDir.isSome:
    let d = init.stateDir.get
    s.stateDirLen = min(d.len, s.stateDir.len)
    if s.stateDirLen > 0:
      copyMem(addr s.stateDir[0], unsafeAddr d[0], s.stateDirLen)
    try:
      writeFile(d / "consumer.ready", "ok")
    except IOError:
      discard
  ok(PkgConsumer(shared: s))

proc destroyModule(m: PkgConsumer) =
  if m.shared != nil:
    deinitLock(m.shared.lock)
    deallocShared(m.shared)
    m.shared = nil

proc routeAndRead(s: ptr SharedConsumer): Result[void, InvocationFailure] =
  let (root, schemaBytes) = ?meterContractInfo()
  let provId = ?readTarget(s)
  let seqNo = s.reqSeq.fetchAdd(1) + 1
  let estReq = LogosNSRuntimeControlEstablishRouteRequest(
    request_key: "pkgcons-" & $seqNo,
    contract: SchemaCommitment(schema_root: @root),
    cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
      kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
    ),
    provider: Opt.some(LogosNSRuntimeModuleProviderAddress(provider: provId)),
    access: LogosNSRuntimeControlRouteAccess(),
  )
  let estResp = ?rcCallSync(
    s.rc, "establish_route", estReq, LogosNSRuntimeControlEstablishRouteResponse
  )
  if estResp.routes.len != 1:
    return err(
      failure(ecNotReady, "establish_route returned " & $estResp.routes.len & " routes")
    )
  let routeId = estResp.routes[0].route
  var handle: LogosRouteHandle
  var rootCopy = root
  let sp =
    if schemaBytes.len > 0:
      cast[ptr UncheckedArray[uint8]](unsafeAddr schemaBytes[0])
    else:
      nil
  let mr = s.rc.vtable.materializeRoute(
    s.rc, cstring(routeId), addr rootCopy, sp, csize_t(schemaBytes.len), addr handle
  )
  let checked = checkOutcome(mr, handleShape(handle.vtable, handle.state))
  if checked.isErr:
    return err(
      InvocationFailure(
        code: checked.error.code,
        message: checked.error.message,
        detail: checked.error.detail,
      )
    )
  defer:
    handle.vtable.release(addr handle)
  let ans = ?invoke(addr handle, MeterReadRequest(channel: 7'u32))
  s.lastValue.store(ans.reading.value)
  ok()

proc describeTarget(s: ptr SharedConsumer): Result[void, InvocationFailure] =
  let provId = ?readTarget(s)
  let req = LogosNSRuntimeControlDescribeProviderRequest(
    provider: LogosNSRuntimeModuleProviderAddress(provider: provId)
  )
  discard ?rcCallSync(
    s.rc, "describe_provider", req, LogosNSRuntimeControlDescribeProviderResponse
  )
  ok()

proc tryListModules(s: ptr SharedConsumer): Result[void, InvocationFailure] =
  let req = LogosNSRuntimeControlListModulesRequest()
  discard
    ?rcCallSync(s.rc, "list_modules", req, LogosNSRuntimeControlListModulesResponse)
  ok()

func providerFailure(f: InvocationFailure): InvocationFailure =
  if f.code == ecModule:
    return f
  let said =
    if f.message.isSome:
      ": " & f.message.get
    else:
      ""
  failure(ecModule, $f.code & said)

proc `configure`(
    m: PkgConsumer, request: SensorNSControlConfigureRequest
): Result[SensorNSControlConfigureResponse, InvocationFailure] =
  let s = m.shared
  var r: Result[void, InvocationFailure]
  withLock s.lock:
    case request.settings.limit
    of 1'u64:
      r = routeAndRead(s)
    of 2'u64:
      r = describeTarget(s)
    of 3'u64:
      r = tryListModules(s)
    else:
      return err(failure(ecInvalidParams, "unknown action limit"))
  if r.isErr:
    return err(providerFailure(r.error))
  ok(SensorNSControlConfigureResponse())

proc `snapshot`(
    m: PkgConsumer, request: MetricsProviderSnapshotRequest
): Result[MetricsProviderSnapshotResponse, InvocationFailure] =
  ok(MetricsProviderSnapshotResponse(count: m.shared.lastValue.load))

exportSensorModule(PkgConsumer)

{.pop.}
