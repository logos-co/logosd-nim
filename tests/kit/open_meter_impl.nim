## [SPEC TRANSPORT §8.4.3; RUNTIME §9.3.9; INTERFACE §2.6; D33]
## Hosted dynamic `meter_module` provider opting into Open Admission via
## `accepts_admission_reference: true` in its call surface. On `read`, inspects
## `LogosCallerView` via `init.services.caller()` and returns
## `admission:<target_runtime>:<16-hex-prefix>` (<= 63 bytes, fitting
## `tstr .size (1..64)`) when invoked over Open Admission (`CallerAdmission`),
## or `module:<module_instance_id>` for module callers.

{.used.}
{.push raises: [], gcsafe.}

import std/[locks, strutils]
import logos_sdk_common/abi/types
import logos_sdk_common/iface/[accept, outcome, provider]
import logos_sdk/kit
import logos_sdk/testing/generated/meter_module_types

type OpenMeter = ref object
  services: ModuleServices

var
  surfLock: Lock
  surfacePtr: ptr UncheckedArray[uint8]
  surfaceLen: int

initLock(surfLock)

proc ensureSurface() =
  withLock surfLock:
    if surfacePtr != nil:
      return
    var b = acceptBinding("meter_module", Opt.some(meterDocuments()[0])).valueOr:
      doAssert false, "meter binding: " & error
      return
    b.acceptsAdmissionReference = true
    let enc = callSurfaceDescriptor(b).valueOr:
      doAssert false, "meter call surface: " & error
      return
    surfaceLen = enc.len
    surfacePtr = cast[ptr UncheckedArray[uint8]](allocShared(max(enc.len, 1)))
    if enc.len > 0:
      copyMem(surfacePtr, unsafeAddr enc[0], enc.len)

proc openMeterCreate(
    init: ModuleInit
): Result[pointer, InvocationFailure] {.nimcall, gcsafe, raises: [].} =
  ?kitNoConfiguration(init)
  let inst = OpenMeter(services: init.services)
  GC_ref(inst)
  ok(cast[pointer](inst))

proc openMeterDispose(p: pointer) {.nimcall, gcsafe, raises: [].} =
  let inst {.cursor.} = cast[OpenMeter](p)
  GC_unref(inst)

proc openMeterRoute(
    p: pointer, bare: string, params: openArray[byte]
): Result[seq[byte], InvocationFailure] {.nimcall, gcsafe, raises: [].} =
  if bare != "read":
    return err(failure(ecMethodNotFound, "unknown method " & bare))
  let req = MeterReadRequest.decode(params).valueOr:
    return err(failure(ecInvalidParams, "bad read request: " & error))
  let inst {.cursor.} = cast[OpenMeter](p)
  var label = "unknown"
  let c = inst.services.caller()
  if c.isOk:
    let cv = c.get
    case cv.kind
    of ckAdmission:
      var idHex = newStringOfCap(16)
      if cv.admissionId.isSome:
        let aid = cv.admissionId.get
        for i in 0 ..< 8:
          idHex.add(toHex(int(aid[i]), 2).toLowerAscii)
      label = "admission:" & cv.runtimeInstance & ":" & idHex
    of ckModule:
      label = "module:" & cv.moduleInstance.get("")
    of ckSystemService:
      label = "system:" & cv.runtimeInstance
  if label.len > 64:
    label = label[0 ..< 64]
  let resp = MeterReadResponse(
    label: label, reading: MeterReading(value: uint64(req.channel) * 100'u64)
  )
  let enc = encode(resp).valueOr:
    return err(moduleError("encode failed: " & error))
  ok(enc)

proc openMeterName(): cstring {.
    exportc: "logos_meter_module_MODULE_name",
    dynlib,
    cdecl,
    gcsafe,
    raises: [],
    lcnNoNimHeap: "a static string"
.} =
  "meter_module"

proc openMeterInit(
    input: ptr LogosModuleInitInput, outCtx: ptr ptr LogosModuleContext
): LogosResult {.
    exportc: "logos_meter_module_MODULE_init", dynlib, cdecl, gcsafe, raises: []
.} =
  kitEnter()
  ensureSurface()
  kitInit(
    input,
    outCtx,
    declaresEvents = true,
    openMeterCreate,
    acceptsAdmissionReference = true,
  )

proc openMeterDestroy(
    module: ptr LogosModuleContext
) {.exportc: "logos_meter_module_MODULE_destroy", dynlib, cdecl, gcsafe, raises: [].} =
  kitEnter()
  kitDestroy(module, openMeterDispose)

proc openMeterCallSurface(
    outLen: ptr csize_t
): ptr uint8 {.
    exportc: "logos_meter_module_MODULE_call_surface", dynlib, cdecl, gcsafe, raises: []
.} =
  kitEnter()
  ensureSurface()
  withLock surfLock:
    if outLen != nil:
      outLen[] = csize_t(surfaceLen)
    result = cast[ptr uint8](surfacePtr)

proc openMeterFree(
    module: ptr LogosModuleContext, p: pointer
) {.exportc: "logos_meter_module_MODULE_free", dynlib, cdecl, gcsafe, raises: [].} =
  kitEnter()
  kitFree(module, p)

proc openMeterDispatch(
    module: ptr LogosModuleContext,
    methodName: cstring,
    paramsCbor: ptr UncheckedArray[uint8],
    paramsLen: csize_t,
    outResponseCbor: ptr ptr UncheckedArray[uint8],
    outResponseLen: ptr csize_t,
): LogosResult {.
    exportc: "logos_meter_module_MODULE_dispatch", dynlib, cdecl, gcsafe, raises: []
.} =
  kitEnter()
  kitDispatch(
    module, methodName, paramsCbor, paramsLen, outResponseCbor, outResponseLen,
    openMeterRoute,
  )

proc openMeterCallRead(
    p0: ptr LogosModuleContext,
    p1: ptr LogosResponseOwner,
    p2: uint32,
    p3: pointer,
    p4: pointer,
): LogosResult {.
    exportc: "logos_meter_module_CALL_meter_Read", dynlib, cdecl, gcsafe, raises: []
.} =
  kitEnter()
  LogosResult(code: CErrorCode(ecModule))

{.pop.}
