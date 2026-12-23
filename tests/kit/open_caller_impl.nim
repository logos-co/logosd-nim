## [SPEC TRANSPORT §8.4.3; RUNTIME §9.3.9; CA §3.6, §3.7; PLAN-C1..PLAN-C3; D33]
## Hosted dynamic `meter_module` consumer+provider used by `test_remote_e2e.nim`
## inside live `logosd` A to exercise live Open Admission (`logos.remote.open.tls-tcp`)
## over `connectRemote` -> `establish_route` -> separate exporter-bound provider
## connection -> `meter.read(channel=7)` against live `logosd` B.
##
## Reads `<stateDir>/targets.txt` (lines of `<idB>|<ctrlPort>|<invPort>|<pid>`)
## indexed by `req.channel`:
##   - Returns `label = remoteResp.label` (e.g. `admission:<idB>:<hex>`),
##   - Returns `reading.value = rb.admissionValidUntil()` (> 0),
##   - Returns `reading.label = some($remoteResp.reading.value)` ("700").
## Propagates the exact `InvocationFailure` error code (e.g. `NOT_AUTHORISED`)
## on refusal so negative controls assert exact failure codes.

{.used.}
{.push raises: [], gcsafe.}

import std/[os, strutils]
import logos_sdk_common/abi/types
import logos_sdk_common/cbor
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/iface/[accept, outcome, surface]
from logos_core/authority/scopes import rcContract
import logos_sdk/kit/[remote, routes]
import logos_sdk/testing/generated/[meter_module_calls, meter_module_kit]

type
  OpenTarget = object
    runtimeId: string
    ctrlPort: uint16
    invPort: uint16
    provider: string

  OpenCaller = ref object
    services: ModuleServices
    targets: seq[OpenTarget]
    meterRoot: ContractRoot
    meterSchema: seq[byte]

proc rcExpectedRoot(): ContractRoot =
  let root = rcContract().schema_root
  for i in 0 ..< min(result.len, root.len):
    result[i] = root[i]

proc initModule(
    _: type OpenCaller, init: ModuleInit
): Result[OpenCaller, InvocationFailure] =
  if init.stateDir.isNone:
    return err(failure(ecModule, "missing stateDir"))
  let path = init.stateDir.get / "targets.txt"
  var text = ""
  try:
    text = readFile(path)
  except CatchableError as e:
    return err(failure(ecModule, "cannot read targets.txt: " & e.msg))
  var targets: seq[OpenTarget]
  for raw in text.splitLines:
    let line = raw.strip
    if line.len == 0:
      continue
    let parts = line.split('|')
    if parts.len != 4:
      return err(failure(ecModule, "bad target line: " & line))
    try:
      targets.add(
        OpenTarget(
          runtimeId: parts[0],
          ctrlPort: uint16(parseUInt(parts[1])),
          invPort: uint16(parseUInt(parts[2])),
          provider: parts[3],
        )
      )
    except CatchableError as e:
      return err(failure(ecModule, "bad target port: " & e.msg))
  let b = acceptBinding("meter_module", Opt.some(meterDocuments()[0])).valueOr:
    return err(failure(ecModule, "meter binding: " & error))
  let sel = b.primary.get.root
  var mRoot: ContractRoot
  for i in 0 ..< 32:
    mRoot[i] = sel[i]
  let sr = schemaResponse(b, sel).valueOr:
    return err(failure(ecModule, "meter schemaResponse: " & error))
  ok(
    OpenCaller(
      services: init.services,
      targets: targets,
      meterRoot: mRoot,
      meterSchema: encodeCbor(sr),
    )
  )

proc read(
    m: OpenCaller, request: MeterReadRequest
): Result[MeterReadResponse, InvocationFailure] =
  let idx = int(request.channel)
  if idx < 0 or idx >= m.targets.len:
    return err(failure(ecInvalidParams, "target index out of range"))
  let t = m.targets[idx]
  const OpenProf = "logos.remote.open.tls-tcp"
  let ctrlAddr = LogosNSRuntimeRemoteListenerAddress(
    kind:
      LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
    arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
      host: "127.0.0.1", port: t.ctrlPort, profile: OpenProf
    ),
  )
  let invAddr = LogosNSRuntimeRemoteListenerAddress(
    kind:
      LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
    arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
      host: "127.0.0.1", port: t.invPort, profile: OpenProf
    ),
  )
  let input = RemoteBindingInput(
    runtimeInstanceId: t.runtimeId,
    address: ctrlAddr,
    admission:
      Opt.some(LogosNSRuntimeExportReference(listener: invAddr, provider: t.provider)),
  )
  let rb = connectRemote(m.services, input, rcExpectedRoot()).valueOr:
    return ok(
      MeterReadResponse(
        label: "err:" & $error.code,
        reading: MeterReading(value: 0'u64, label: Opt.some(error.message)),
      )
    )
  defer:
    discard rb.release()
  let validUntil = rb.admissionValidUntil()
  let rcPtr = rb.beginOp().valueOr:
    return ok(
      MeterReadResponse(
        label: "err:" & $error.code,
        reading: MeterReading(value: validUntil, label: Opt.some(error.message)),
      )
    )
  defer:
    rb.endOp()
  let rs = newRouteSet(rcPtr).valueOr:
    return ok(
      MeterReadResponse(
        label: "err:" & $error.code,
        reading: MeterReading(value: validUntil, label: error.message),
      )
    )
  defer:
    discard rs.close()
  let opened = rs.openRoute(
    m.meterRoot,
    m.meterSchema,
    access = LogosNSRuntimeControlRouteAccess(),
    cardinality = Cardinality.Single,
    provider = Opt.some(LogosNSRuntimeModuleProviderAddress(provider: t.provider)),
  ).valueOr:
    return ok(
      MeterReadResponse(
        label: "err:" & $error.code,
        reading: MeterReading(value: validUntil, label: error.message),
      )
    )
  if opened.routes.len != 1:
    return err(failure(ecModule, "expected 1 opened route, got " & $opened.routes.len))
  let h = opened.routes[0].handle.valueOr:
    return ok(
      MeterReadResponse(
        label: "err:" & $error.code,
        reading: MeterReading(value: validUntil, label: error.message),
      )
    )
  let remoteResp = invoke(h.raw(), MeterReadRequest(channel: 7'u32)).valueOr:
    return ok(
      MeterReadResponse(
        label: "err:" & $error.code,
        reading: MeterReading(value: validUntil, label: error.message),
      )
    )
  ok(
    MeterReadResponse(
      label: remoteResp.label,
      reading:
        MeterReading(value: validUntil, label: Opt.some($remoteResp.reading.value)),
    )
  )

exportMeterModule(OpenCaller)

{.pop.}
