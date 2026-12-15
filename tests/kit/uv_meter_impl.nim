## A native module for `meter_module` (INTERFACE §3.9.1), for `test_ui_views`'s
## live basecamp_shell case: the channels of the SDK's `meter_impl` that case
## uses (15, 17, 20, 27, any other `c`), and one it adds (Fable's Stage 2
## review, fix 3):
##
## - 15 publishes `meter.changed_event`;
## - 17 reads the caller and publishes in the invocation's scope;
## - 20 reads this instance's own state (the last part of its state directory);
## - 27 adds a line to the file `held` in its state directory, waits until the
##   invocation is cancelled or the file `open` is there (ten minutes at most),
##   and answers CANCELLED once it sees the invocation cancelled;
## - 40 publishes `meter.changed_event` in the invocation's scope 520 times,
##   waits one second, then 520 times again, and reads `ch40` with the count of
##   publications the callback took: more than the 1024 one scoped subscription
##   may hold unsent, in two bursts each under it;
## - any other channel `c` reads `ch<c>` with value `10 c`.
##
## Kept apart from the SDK's fixture: a channel added there would change a
## pinned dependency for one logosd case.

{.used.} # imported by the tests for the C symbols it exports
import std/[monotimes, os, times]
import logos_sdk/testing/generated/meter_module_kit

const
  BurstSize = 520
  BurstPauseMs = 1_000

type UvMeter* = ref object
  services*: ModuleServices
  stateDir*: Opt[string]

proc initModule(_: type UvMeter, init: ModuleInit): Result[UvMeter, InvocationFailure] =
  ok(UvMeter(services: init.services, stateDir: init.stateDir))

proc destroyModule(m: UvMeter) =
  discard

proc `read`(
    m: UvMeter, request: MeterReadRequest
): Result[MeterReadResponse, InvocationFailure] =
  let c = request.channel
  case c
  of 15:
    ?m.services.publish(MeterChangedEvent(value: 150))
    ok(MeterReadResponse(label: "published", reading: MeterReading(value: 15)))
  of 17:
    let who = ?m.services.caller()
    let published = m.services.publishScoped(MeterChangedEvent(value: 170))
    if published.isErr:
      return ok(
        MeterReadResponse(
          label: "refused",
          reading: MeterReading(value: uint64(ord(published.error.code))),
        )
      )
    ok(
      MeterReadResponse(
        label: who.moduleInstance.get("system"),
        reading: MeterReading(
          label: Opt.some(who.runtimeInstance),
          value: (if m.services.isCancelled: 1'u64 else: 0'u64),
        ),
      )
    )
  of 20:
    ok(
      MeterReadResponse(
        label: lastPathPart(m.stateDir.get("none")), reading: MeterReading(value: 20)
      )
    )
  of 27:
    let dir = m.stateDir.get("/nonexistent")
    try:
      let f = open(dir / "held", fmAppend)
      f.write("held\n")
      f.close()
    except CatchableError:
      discard
    let until = getMonoTime() + initDuration(minutes = 10)
    while not m.services.isCancelled and not fileExists(dir / "open") and
        getMonoTime() < until:
      sleep(1)
    if m.services.isCancelled:
      return err(failure(ecCancelled, "channel 27 was cancelled"))
    ok(MeterReadResponse(label: "ch27", reading: MeterReading(value: 270)))
  of 40:
    var took = 0'u64
    for burst in 0 ..< 2:
      if burst > 0:
        sleep(BurstPauseMs)
      for i in 0 ..< BurstSize:
        if m.services.publishScoped(MeterChangedEvent(value: uint64(i))).isOk:
          inc took
    ok(MeterReadResponse(label: "ch40", reading: MeterReading(value: took)))
  else:
    ok(
      MeterReadResponse(label: "ch" & $c, reading: MeterReading(value: uint64(c) * 10))
    )

exportMeterModule(UvMeter)
