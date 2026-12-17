## Hosted consumer fixture for `test_remote_facades_e2e.nim` (Tier 5 step 5-7b).
## Implements `sensor_module` so `logosctl call` can drive it inside a real
## `logos-module-host` process on Daemon A:
## - `configure(limit = 1)`: establishes & materializes a route through its local
##   Runtime Control binding to the facade provider id written in
##   `<stateDir>/target.txt`, invokes `meter_module.read(channel = 7)`, and keeps
##   the route handle open.
## - `configure(limit = 2)`: invokes `meter_module.read(channel = 11)` on the
##   already-open route handle (proving `TXT-0187` route survival after an
##   intermediate facade is stopped).
## - `configure(limit = 3)`: invokes `meter_module.read(channel = 0x6C636E31)` on
##   the already-open route handle (for the zero-payload-through-logosd proof).
## - `configure(limit = 4)`: releases the open route handle cleanly.
## - `snapshot()`: returns the last observed `meter.reading.value`.
##
## `configure` fails only as a provider may (`providerFailure`): a failure of its
## own work is MODULE_ERROR, with that failure's code and message in the message
## ("NOT_READY: timed out waiting for remote Runtime Control response").
##
## All cross-thread state sits in C-allocated shared memory (`SharedConsumer`)
## guarded by a `Lock` / `Atomic` so this module runs safely under both
## `--mm:orc` and `--mm:refc`.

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
    target: array[128, char]
    targetLen: int
    hasRoute: bool
    route: LogosRouteHandle
    lastValue: Atomic[uint64]
    reqSeq: Atomic[uint64]

  FacadeConsumer* = ref object
    shared: ptr SharedConsumer

proc targetProvider(s: ptr SharedConsumer): string =
  result = newString(s.targetLen)
  if s.targetLen > 0:
    copyMem(addr result[0], addr s.target[0], s.targetLen)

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

proc releaseOpenRoute(s: ptr SharedConsumer) =
  ## Caller holds `s.lock`.
  if s.hasRoute:
    s.route.vtable.release(addr s.route)
    s.route = LogosRouteHandle()
    s.hasRoute = false

proc initModule(
    _: type FacadeConsumer, init: ModuleInit
): Result[FacadeConsumer, InvocationFailure] =
  let s = cast[ptr SharedConsumer](allocShared0(sizeof(SharedConsumer)))
  initLock(s.lock)
  s.rc = init.services.runtimeControl
  if init.stateDir.isSome:
    let targetFile = init.stateDir.get / "target.txt"
    if fileExists(targetFile):
      try:
        let t = readFile(targetFile).strip()
        s.targetLen = min(t.len, s.target.len)
        if s.targetLen > 0:
          copyMem(addr s.target[0], unsafeAddr t[0], s.targetLen)
      except IOError:
        discard
  ok(FacadeConsumer(shared: s))

proc destroyModule(m: FacadeConsumer) =
  if m.shared != nil:
    withLock m.shared.lock:
      releaseOpenRoute(m.shared)
    deinitLock(m.shared.lock)
    deallocShared(m.shared)
    m.shared = nil

proc openAndCall(
    s: ptr SharedConsumer, channel: uint32
): Result[void, InvocationFailure] =
  let (root, schemaBytes) = ?meterContractInfo()
  let provId = targetProvider(s)
  if provId.len == 0:
    return err(failure(ecModule, "missing target.txt in stateDir"))
  let seqNo = s.reqSeq.fetchAdd(1) + 1
  let estReq = LogosNSRuntimeControlEstablishRouteRequest(
    request_key: "fcons-" & $seqNo,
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
  releaseOpenRoute(s)
  s.route = handle
  s.hasRoute = true
  let ans = ?invoke(addr s.route, MeterReadRequest(channel: channel))
  s.lastValue.store(ans.reading.value)
  ok()

func providerFailure(f: InvocationFailure): InvocationFailure =
  ## [SPEC INTERFACE l.3306-3311; IMPL] A provider answers LOGOS_OK,
  ## METHOD_NOT_FOUND, INVALID_PARAMS or MODULE_ERROR. Any other status from
  ## this fixture's own work (its Runtime Control call, its route's call, or "no
  ## open facade route") would reach the caller as MODULE_ERROR with no message
  ## (`providerChecked`), and a test could not tell a facade refresh that passed
  ## G797's cap from any other failure; an inner INVALID_PARAMS or
  ## METHOD_NOT_FOUND passed on would say this `configure` request was wrong.
  ## Every such failure is MODULE_ERROR here, its code and message kept in the
  ## message (text for people and this fixture's own test, INTERFACE l.3274-3275).
  if f.code == ecModule:
    return f
  let said =
    if f.message.isSome:
      ": " & f.message.get
    else:
      ""
  failure(ecModule, $f.code & said)

proc act(
    m: FacadeConsumer, request: SensorNSControlConfigureRequest
): Result[void, InvocationFailure] =
  let s = m.shared
  withLock s.lock:
    case request.settings.limit
    of 1'u64:
      ?openAndCall(s, 7'u32)
    of 2'u64:
      if not s.hasRoute:
        return err(failure(ecNotReady, "no open facade route"))
      let ans = ?invoke(addr s.route, MeterReadRequest(channel: 11'u32))
      s.lastValue.store(ans.reading.value)
    of 3'u64:
      if not s.hasRoute:
        return err(failure(ecNotReady, "no open facade route"))
      let ans = ?invoke(addr s.route, MeterReadRequest(channel: 0x6C636E31'u32))
      s.lastValue.store(ans.reading.value)
    of 4'u64:
      releaseOpenRoute(s)
    else:
      discard # `configure` refuses any other limit first
  ok()

proc `configure`(
    m: FacadeConsumer, request: SensorNSControlConfigureRequest
): Result[SensorNSControlConfigureResponse, InvocationFailure] =
  if request.settings.limit notin 1'u64 .. 4'u64:
    return err(failure(ecInvalidParams, "unknown action limit"))
  let r = act(m, request)
  if r.isErr:
    return err(providerFailure(r.error))
  ok(SensorNSControlConfigureResponse())

proc `snapshot`(
    m: FacadeConsumer, request: MetricsProviderSnapshotRequest
): Result[MetricsProviderSnapshotResponse, InvocationFailure] =
  ok(MetricsProviderSnapshotResponse(count: m.shared.lastValue.load))

exportSensorModule(FacadeConsumer)

{.pop.}
