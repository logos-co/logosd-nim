## logosctl: the client of logosd's logosctl instance, and the owner's offline
## tool for a session (Tier 4b step 4b-6; DECISIONS G88, G89, D26; decision
## 9). docs/DAEMON.md §7, §8.
##
##   logosctl [--session-dir DIR] [--json | --text] [--timeout DURATION] <command> …
##
## [G89] Output is JSON with `--json`, or when stdout is not a terminal;
## `--text` [IMPL] keeps text output in a pipe.
## Online commands go through the socket: each is one or more Runtime Control
## calls the logosctl instance makes through its own binding. The shell
## encodes their requests with the generated `rc_types` codecs (D26) and
## renders the responses' CBOR (G89). Offline commands read the session, and
## those that write hold its lock, so they are refused while logosd runs.
## Policy, grants and trust change through no online command (BOOTSTRAP
## l.385-387): only the owner's files, offline. `audit evidence` reads the
## call-evidence store and exports a record as call evidence, offline and
## read-only, while logosd runs or not (G301; DAEMON.md §9). `state list` and
## `state purge` read the Runtime's store under the session's lock and then
## the store's; a purge removes a retired instance's preserved state (G143,
## I96 part 7c; DAEMON.md §11).
##
## `call` and `describe` are not logosctl instance commands: the shell is the
## CLI module's launcher (Tier 5 step N-2b; G344, G349; DAEMON.md §7a). It
## hands its stdout, stderr and each `@FILE` to the `lcn_call` instance, which
## makes the calls through its own binding and writes the result to them; no
## argument, response or event passes through logosd. The launcher starts
## `lcn_call` through the logosctl instance when its socket does not answer.
## SIGINT or SIGTERM cancels the command; a second one ends the shell at once.
##
## `daemon start` starts logosd (G88's third follow-up, G560; DAEMON.md §13):
## the logosd beside logosctl, detached in a session of its own, its log in
## `<session>/logs/logosd.log`, then waits until that logosd answers `status`
## on the socket (and, with `--wait-ready`, until each `orchestration.start`
## instance is ready, failed or stopped: `logos_daemon/cli/startwait.nim`). The waits are
## this file's; the process part is `logos_daemon/cli/daemonstart.nim`.
##
## | Exit | Meaning |
## |---|---|
## | 0 | done |
## | 1 | usage, a refused frame or command, an offline command that failed; `daemon start`: the session is held (`session-locked`), no usable logosd, or logosd ended with 1 |
## | 2 | no daemon, busy, or the outcome unknown; `daemon start`: logosd did not answer in time (it still runs) or ended otherwise |
## | 4 | the Runtime Control call failed: its code and message; `daemon start --wait-ready`: a start list instance failed (logosd still runs) |
## | 5 | `call`: the provider's error channel answered (G349) |
## | 6 | a stream `lcn_call` ended (N-2c) |
## | 130 | interrupted |

{.push raises: [].}

import std/[algorithm, json, os, parseopt, sets, strutils, sysrand, tables]
import results
import logos_core/coredumps
import logos_sdk_common/base/entrymarks
import ./logos_daemon/version

proc say(text: string) =
  try:
    stderr.writeLine(text)
  except IOError:
    discard

proc show(text: string) =
  try:
    stdout.writeLine(text)
  except IOError:
    discard

when defined(posix) or defined(windows):
  import std/[monotimes, times]
  when defined(posix):
    import std/posix
  elif defined(windows):
    import std/[atomics, winlean]
    from logos_core/transport/io/sock import winCreateEvent, winSetEvent, winCloseHandle
    import ./logos_daemon/winutil
  import logos_sdk_common/base/hex
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_core/durable
  import logos_sdk_common/iface/outcome
  import
    logos_sdk_common/contracts/rc_types,
    logos_sdk_common/contracts/rc_arms,
    logos_core/runtime/stateadmin
  import
    ./logos_daemon/[
      compose, credential, ctlwire, evexport, evkey, evstore, hostgroups, moduleinstall,
      packagepins, remoteexposure, remotetrust, render, session, sessioninit, signsvc,
      trustfile,
    ]
  import ./logos_daemon/cli/[cli_types, daemonstart, launcher, startwait]
  from logos_core/orchestration/prepare import DefaultPrepareGraceMs, HandoffMs
  from ./logos_daemon/logging import parseLevel
  from logos_sdk_common/codegen/nimrt import wipeTyped

  proc isTerminal(fd: int): bool =
    when defined(posix):
      isatty(cint(fd)) != 0
    elif defined(windows):
      winIsTty(if fd == 0: WIN_STD_INPUT_HANDLE else: WIN_STD_OUTPUT_HANDLE)
    else:
      false

  const
    Usage =
      """usage: logosctl [--session-dir DIR] [--json | --text] [--timeout DURATION] <command> ...

starting logosd (detached; its log in <session>/logs/logosd.log):
  daemon start [--wait-ready] [--log-level error|warn|info]

online (through logosd's socket):
  status
  module ls|list [--module M]
  module status|readiness MODULE [--instance I | --provider P]
  module wait MODULE [--instance I | --provider P] [--state unloaded|loaded|ready|stopping]
  module summary INSTANCE
  module create MODULE [--package NAME@VERSION [--placement process|sandbox] [--expect-commitment HEX]] [--request-key K]
  module configure-install MODULE [--instance I] [--host-program NAME]
         [--resource-subdir REL [--resource-config-field KEY]]
         [--host-channel NAME:TARGET_MOD[:TARGET_INST][+display]]... [--clear-host-channels]
         [--permission NAME[=@FILE|=CBOR_HEX]]...
  module clear-install MODULE [--instance I]
  module install-config [MODULE]
  module grant-provider CONSUMER PROVIDER [--describe-provider] [--action ACT]... [--contract HEX]...
  module start|stop MODULE [--instance I | --provider P] [--if-revision N]
  module recover|retire INSTANCE [--revision N]
  group ls|list [GROUP]
  group admit GROUP MODULE --signer HEX [--instance I] [--expect-commitment HEX]
  group remove GROUP MODULE [--signer HEX] [--stop-removed] [--offline]
  group stop GROUP [--force] [--deadline-ms N]
  group clear-quarantine GROUP [INSTANCE]
  route ls [--module M]
  permissions get INSTANCE
  permissions set INSTANCE (@FILE | --permission NAME[=@FILE]... | --clear) [--revision N]
  config schema|summary|get INSTANCE
  config stage INSTANCE @VALUE [--revision N --schema HEX]
  config discard INSTANCE [--revision N --schema HEX]
  config apply INSTANCE [--revision N]
  revoke-auto-grants [--instance I] [--package P]
  clear-package-pin MODULE
  host-stats
  view-pairs
  held-packages
  reload-package-trust FILE
  reload-package-catalog --storage BINDING --object LOCATOR --digest HEX
  reload-remote-trust FILE
  daemon stop [--wait]

online, through the lcn_call instance (it writes the result itself):
  call MODULE METHOD [NAME=VALUE | NAME=@FILE | NAME=@-]... [--request JSON]
       [--instance I | --provider P] [--contract ROOT] [--node NAME]
  describe MODULE [--instance I | --provider P] [--contract ROOT] [--node NAME]
  subscribe MODULE EVENT [--count N] [--for DURATION]
       [--instance I | --provider P] [--contract ROOT] [--node NAME]
  events [NAME]... [--count N] [--for DURATION] [--node NAME]
  package list [PACKAGE]
  package inspect PACKAGE [VERSION]
  package install PACKAGE [VERSION] [--progress]
  package remove PACKAGE VERSION [--progress] [--even-if-held]
  package update PACKAGE VERSION [--to VERSION] [--progress] [--even-if-held]
  package handoff PACKAGE VERSION MODULE
  package watch [--count N] [--for DURATION]
  catalog list [PACKAGE]
  grant issue --target INSTANCE --contract ROOT --action ACTION...
        [--provider ID]... [--method ROOT]... [--publish-event ROOT]...
        [--subscribe-event ROOT]... [--expires-in DURATION]
  grant revoke GRANT_ID

offline (the session's files; writers hold its lock):
  init [--config @FILE] [--policy @FILE] [--module-config INSTANCE=@FILE]... [--development]
  init --print-template
  daemon config get [--format diag|cbor] [--out FILE]
  daemon config check [@FILE]
  daemon config set @FILE
  daemon config module-config INSTANCE (@FILE | --remove)
  trust show
  trust anchor add --kid KID --key HEX|@FILE [--development] NAME...
  trust anchor remove --kid KID
  trust anchor add-names|remove-names --kid KID NAME...
  trust development on|off
  trust reestablish --revision N
  trust evidence-keys ls|rotate
  remote trust init
  remote trust show
  remote trust reestablish --revision N
  remote trust anchor add CERT [--id HEX]
  remote trust anchor remove --id HEX
  remote trust enroll add @RECORD
  remote trust enroll revoke RUNTIME [--profile tls-tcp|open-tls-tcp|quic|open-quic]
  remote trust import @PEER [--node NAME --address ADDR
         [--admission-listener ADDR --admission-provider ID]]
  remote credential new [--days N] [--profile tls-tcp|open-tls-tcp]
  remote credential show
  remote credential rotate [--days N] [--profile tls-tcp|open-tls-tcp]
  remote exposure list
  remote exposure reset (--listener ADDR [--provider ID] | --all)
  audit evidence ls
  audit evidence export --seq N [--out FILE]
  state list
  state purge INSTANCE [--yes]
  state purge --assignment A [--yes]
  pin list
  pin remove MODULE
  version

KID is text, or hex: and hex digits, as lcn-pkg sign --kid takes it; HEX is the
public key's 96 hex digits, or @FILE holding them (lcn-pkg keygen's line too).
remote trust: CERT is a DER ML-DSA-65 certificate file, the anchor's id its
BLAKE3-256 unless --id names one; @RECORD is one logos.runtime_trust
trust_record and @PEER a logos-core-nim.remote-peer.v2 file, each .cbor or
.diag. Offline changes apply at the next start of logosd; reload-remote-trust
applies a new remote/trust.cbor live to a running logosd.
remote credential: this Runtime's ML-DSA-65 TLS key and self-signed certificate
(valid --days, default 3650), and peer.cbor, the anchor and trust record each
peer imports; rotate writes the next one, taken up at the next start of logosd
with remote.enabled (a cutover).
DURATION is milliseconds, or a number with ms, s, m or h: each socket command's
bound (default 65 s), and daemon start's whole wait (default 120 s).
daemon start: runs the logosd beside logosctl, detached, its log in
<session>/logs/logosd.log, and exits 0 once it answers status; 1 when the
session is held (session-locked, naming its holder's pid), there is no usable
logosd, or logosd ends with 1; 2 when it ends otherwise or does not answer in
time, when it still runs (the log's last lines, and its pid). --wait-ready
also waits for each orchestration.start instance: 4 when one failed (logosd
still runs); one whose stored intent is stopped is named, not waited for.
remote exposure: the listener and export fields Runtime Control turned off,
which stay off across restarts until the configuration entry changes, Runtime
Control enables them, or reset removes them (at the next start). ADDR is the
address as list prints it, quoted (\"tls-tcp HOST:PORT\" and its optional
fields); --provider names an export of that listener."""
    DefaultTimeoutMs = 65_000
    ExitOk = 0
    ExitUsage = 1
    ExitUnreachable = 2
    ExitRc = 4
    ExitInterrupted = 130
    MaxFileArgs = 14 ## [G344] 16 descriptors, stdout and stderr included
    NoValue = [
      "json", "text", "wait", "development", "remove", "print-template", "help",
      "version", "yes", "all", "progress", "wait-ready", "clear", "even-if-held",
      "clear-host-channels", "describe-provider", "force", "offline", "stop-removed",
    ]

  type
    Cli = object
      sessionFlag: string
      json: bool
      timeoutMs: int
      args: seq[string]
      opts: Table[string, seq[string]]
      flags: HashSet[string]

    Fail = object
      exit: int
      code: string
      message: string
      requestKey: string
      result: JsonNode ## the response, for a typed refusal (`--json`)
      external: bool
        ## [IMPL] The message is the Runtime's or logosd's, not logosctl's: in
        ## text its newlines are escaped too (`render.ctlFailureLine`).

    Done = object
      deployment: string
      command: string
      requestKey: string
      result: JsonNode
      text: string
      raw: bool ## the bytes went to stdout themselves: nothing else is printed

  func fail(exit: int, message: string, code = ""): Fail =
    Fail(exit: exit, message: message, code: code)

  func usage(message: string): Fail =
    fail(ExitUsage, message & "\n" & Usage)

  proc opt(c: Cli, name: string): Opt[string] =
    let xs = c.opts.getOrDefault(name)
    if xs.len > 0:
      return Opt.some(xs[^1])
    Opt.none(string)

  proc optAll(c: Cli, name: string): seq[string] =
    c.opts.getOrDefault(name)

  proc uintOpt(c: Cli, name: string): Result[Opt[uint64], Fail] =
    let v = c.opt(name)
    if v.isNone:
      return ok(Opt.none(uint64))
    try:
      ok(Opt.some(parseBiggestUInt(v.get).uint64))
    except ValueError:
      err(usage("--" & name & " takes a non-negative integer"))

  proc durationMs(name, value: string, most: uint64): Result[uint64, Fail] =
    ## [G349] A duration: milliseconds, or a number with `ms`, `s`, `m` or
    ## `h`; 1 ms to `most`.
    var text = value
    var unit = 1'u64
    for (suffix, ms) in [
      ("ms", 1'u64), ("s", 1_000'u64), ("m", 60_000'u64), ("h", 3_600_000'u64)
    ]:
      if text.endsWith(suffix) and text.len > suffix.len:
        text = text[0 ..< text.len - suffix.len]
        unit = ms
        break
    var n: uint64
    try:
      n = parseBiggestUInt(text).uint64
    except ValueError:
      return err(usage("--" & name & " takes a duration such as 500ms, 30s or 2m"))
    if n == 0 or n > most div unit:
      return err(
        usage(
          "--" & name & " is 1 ms to " &
            (if most == high(uint32).uint64: "49 days"
            else: $most & " ms")
        )
      )
    ok(n * unit)

  proc durationOpt(c: Cli, name: string): Result[Opt[uint32], Fail] =
    ## [G349] `--for`: a duration (`durationMs`) of at most 49 days.
    let v = c.opt(name)
    if v.isNone:
      return ok(Opt.none(uint32))
    ok(Opt.some(uint32(?durationMs(name, v.get, high(uint32).uint64))))

  proc countOpt(c: Cli): Result[Opt[uint32], Fail] =
    let n = ?c.uintOpt("count")
    if n.isSome and (n.get < 1 or n.get > high(uint32).uint64):
      return err(usage("--count is 1 to " & $high(uint32)))
    ok(
      n.map(
        proc(x: uint64): uint32 =
          uint32(x)
      )
    )

  proc arg(c: Cli, i: int, what: string): Result[string, Fail] =
    if i < c.args.len:
      return ok(c.args[i])
    err(usage("missing " & what))

  # Value files ------------------------------------------------------------------------

  proc readValue(spec: string): Result[seq[byte], Fail] =
    ## [G89] `@FILE`: `.cbor` (deterministic CBOR, checked) or `.diag`
    ## (parsed, then encoded deterministically).
    if not spec.startsWith("@"):
      return err(usage("a value is given as @FILE, got " & spec))
    let path = spec[1 .. ^1]
    var text: string
    try:
      text = readFile(path)
    except IOError as e:
      return err(fail(ExitUsage, path & ": " & e.msg))
    if path.endsWith(".cbor"):
      let v = decodeCbor(text).valueOr:
        return err(fail(ExitUsage, path & " is not deterministic CBOR: " & error.msg))
      return ok(encodeCbor(v))
    if path.endsWith(".diag"):
      let v = parseDiag(text).valueOr:
        return err(fail(ExitUsage, path & ": " & error))
      # The notation can spell what the wire refuses: held to the `.cbor` rule.
      let bytes = encodeCbor(v)
      discard decodeCbor(bytes).valueOr:
        return err(fail(ExitUsage, path & " is not deterministic CBOR: " & error.msg))
      return ok(bytes)
    err(usage(path & ": a value file ends in .cbor or .diag"))

  proc writeOut(path: string, data: openArray[byte]): Result[void, Fail] =
    ## [IMPL] `--out`: a new file, 0600 (Windows: protected self-only DACL); an existing one is refused.
    when defined(posix):
      let fd =
        posix.open(cstring(path), O_WRONLY or O_CREAT or O_EXCL or O_CLOEXEC, 0o600)
      if fd < 0:
        return err(fail(ExitUsage, path & ": " & $strerror(errno)))
      var off = 0
      while off < data.len:
        let n = posix.write(fd, unsafeAddr data[off], data.len - off)
        if n <= 0:
          discard posix.close(fd)
          return err(fail(ExitUsage, path & ": " & $strerror(errno)))
        off += n
      discard fsync(fd)
      discard posix.close(fd)
      ok()
    elif defined(windows):
      let h = winOpenExclWrite(path).valueOr:
        return err(fail(ExitUsage, path & ": " & error))
      defer:
        discard closeHandle(h)
      if data.len > 0:
        let wr = winWriteAllHandle(h, unsafeAddr data[0], data.len)
        if wr.isErr:
          return err(fail(ExitUsage, path & ": write error " & $wr.error))
      discard flushFileBuffers(h)
      ok()

  # Deployment -----------------------------------------------------------------------

  proc offlineDeployment(s: Session): string =
    let t = readTrust(s)
    if t.isErr:
      return "unknown"
    if t.get.file.development: "non-production" else: "production"

  # The socket ------------------------------------------------------------------------

  type Client = object
    fd: cint
    path: string
    timeoutMs: int
    deadline: MonoTime ## --timeout from the first connection: busy retries end here
    deployment: string
    extraMs: int
      ## [IMPL-DECISION G568] added to the reply's wait: logosd's preparation
      ## before a stop or a shutdown (`preparationMs`)

  proc socketOf(s: Session): string =
    let r = readDaemonConfig(s)
    if r.isOk:
      let dc = r.get[0]
      if dc.ctl.isSome and dc.ctl.get.socket_dir.isSome:
        return s.socketPath(dc.ctl.get.socket_dir.get)
    s.socketPath()

  proc connect(s: Session, c: Cli): Result[Client, Fail] =
    let path = socketOf(s)
    let fd = connectCtl(path, c.timeoutMs).valueOr:
      return err(fail(ExitUnreachable, "no daemon: " & error))
    ok(
      Client(
        fd: fd,
        path: path,
        timeoutMs: c.timeoutMs,
        deadline: getMonoTime() + initDuration(milliseconds = c.timeoutMs),
        deployment: "unknown",
      )
    )

  proc close(cl: var Client) =
    closeFd(cl.fd)
    cl.fd = -1

  func isBusy(r: LcnCtlReply): bool =
    r.outcome.kind == LcnCtlOutcomeKind.lcn_Ctl_refused and
      r.outcome.arm_lcn_Ctl_refused.reason.kind == LcnCtlRefusedReasonChoiceKind.Busy

  proc exchangeOnce(
      cl: var Client, bytes: seq[byte]
  ): Result[LcnCtlReply, (Fail, bool)] =
    ## A busy refusal is written as the connection is accepted, before the
    ## command is read, so a failed write still reads what the daemon said.
    let wrote = writeFrame(cl.fd, bytes, cl.timeoutMs)
    let frame = readFrame(
      cl.fd,
      if wrote.isOk:
        cl.timeoutMs + cl.extraMs
      else:
        1000,
    ).valueOr:
      if wrote.isErr:
        return err(
          (
            fail(ExitUnreachable, "the daemon did not take the command: " & wrote.error),
            false,
          )
        )
      # [IMPL] The client's own words, as `roundTrip`'s: `readFrame`'s texts
      # are the server's ("no request before the idle timeout").
      let why =
        case error.kind
        of feTimeout:
          "no reply within " & $(cl.timeoutMs + cl.extraMs) & " ms"
        of feEof, fePartial:
          "no reply: the daemon closed the connection"
        else:
          "no reply: " & error.message
      return err((fail(ExitUnreachable, why), true))
    let r = LcnCtlReply.decode(frame).valueOr:
      return
        err((fail(ExitUnreachable, "the reply does not decode: " & error), wrote.isOk))
    ok(r)

  proc exchange(cl: var Client, m: LcnCtlMessage): Result[LcnCtlReply, (Fail, bool)] =
    ## One message and its reply. The flag says the message was sent, so an
    ## error leaves the outcome unknown. [IMPL] A busy refusal ran nothing:
    ## the shell connects again and retries, with backoff, until --timeout.
    let bytes = m.encode.valueOr:
      return err((fail(ExitUsage, error), false))
    var pause = 20
    while true:
      let r = ?cl.exchangeOnce(bytes)
      cl.deployment = r.deployment.deploymentText
      if not r.isBusy or
          getMonoTime() + initDuration(milliseconds = pause) >= cl.deadline:
        return ok(r)
      sleep(pause)
      pause = min(pause * 2, 500)
      closeFd(cl.fd)
      let left = max(1, inMilliseconds(cl.deadline - getMonoTime()).int)
      cl.fd = connectCtl(cl.path, min(left, cl.timeoutMs)).valueOr:
        cl.fd = -1
        return err((fail(ExitUnreachable, "no daemon: " & error), false))

  proc preparationMs(s: Session, shutdown: bool): int =
    ## [IMPL-DECISION G568] How much longer a `daemon stop` or `module stop`
    ## reply may take when logosd prepares first (DAEMON.md §14): P7's bound
    ## and its 1 s of handoff, twice, since a refused request is followed by
    ## the shutdown phase's end or the stop's undo. For a shutdown,
    ## `prepare_grace_ms`; for a stop, the longest entry's deadline and its
    ## undo's. Read from the session's daemon configuration as it is now; 0
    ## with no preparation.
    let r = readDaemonConfig(s)
    if r.isErr:
      return 0
    let o = r.get[0].orchestration
    if o.isNone or o.get.preparations.get(@[]).len == 0:
      return 0
    if shutdown:
      let g = int(o.get.prepare_grace_ms.get(uint32(DefaultPrepareGraceMs)))
      return 2 * (g + int(HandoffMs))
    for e in o.get.preparations.get:
      var w = int(e.deadline_ms) + int(HandoffMs)
      if e.undo.isSome:
        w += int(e.undo.get.deadline_ms) + int(HandoffMs)
      result = max(result, w)

  proc outcomeOf(r: LcnCtlReply): Result[seq[byte], Fail] =
    case r.outcome.kind
    of LcnCtlOutcomeKind.lcn_Ctl_ok:
      ok(r.outcome.arm_lcn_Ctl_ok.result.get(@[]))
    of LcnCtlOutcomeKind.lcn_Ctl_rc_error:
      let e = r.outcome.arm_lcn_Ctl_rc_error
      let code = errorCode(int64(e.code)).get(ecModule)
      var f = fail(ExitRc, e.message.get(""), $code)
      f.external = true
      err(f)
    of LcnCtlOutcomeKind.lcn_Ctl_refused:
      let e = r.outcome.arm_lcn_Ctl_refused
      let reason = reasonOf(e.reason.kind)
      let exit = if reason in ["busy", "closing"]: ExitUnreachable else: ExitUsage
      var f = fail(
        exit,
        "refused (" & reason & ")" & (
          if e.message.isSome: ": " & e.message.get else: ""
        ),
      )
      f.external = e.message.isSome
      err(f)

  proc call(
      cl: var Client, m: LcnCtlMethodKind, params: seq[byte]
  ): Result[seq[byte], Fail] =
    let deadline = Opt.some(uint32(min(cl.timeoutMs, 60_000)))
    let r = cl.exchange(rcMessage(m, params, deadline)).valueOr:
      return err(error[0])
    outcomeOf(r)

  proc callTyped[Req, Resp](
      cl: var Client, m: LcnCtlMethodKind, req: Req, resp: typedesc[Resp]
  ): Result[(Resp, seq[byte]), Fail] =
    let params = req.encode.valueOr:
      return err(fail(ExitUsage, "the request has no encoding: " & error))
    let bytes = ?cl.call(m, params)
    let v = Resp.decode(bytes).valueOr:
      return err(fail(ExitRc, "the response does not decode: " & error, $ecModule))
    ok((v, bytes))

  proc refusedFail(e: LogosNSRuntimeControlError, bytes: seq[byte]): Fail =
    ## [SPEC RUNTIME l.1818-1822; re-pin P4a] A response's error arm: exit 4,
    ## as any Runtime Control refusal, with the code as the schema spells it
    ## [IMPL; no exit code is defined for typed errors].
    result = fail(
      ExitRc,
      if e.current_revision.isSome:
        "current revision " & $e.current_revision.get
      else:
        "the Runtime refused the request",
      e.codeText,
    )
    result.result = jsonOfBytes(bytes)

  proc callArm[Req, Resp](
      cl: var Client, m: LcnCtlMethodKind, req: Req, resp: typedesc[Resp]
  ): Result[(Resp, seq[byte]), Fail] =
    ## `callTyped` for a response with an error arm (`kit/rc_arms`): the
    ## error arm is a failure, so the result arm is there.
    let (x, bytes) = ?cl.callTyped(m, req, resp)
    let e = x.refusal
    if e.isSome:
      return err(refusedFail(e.get, bytes))
    ok((x, bytes))

  proc info(cl: var Client): Result[LcnCtlDaemonInfo, Fail] =
    let r = cl.exchange(infoMessage()).valueOr:
      return err(error[0])
    let bytes = ?outcomeOf(r)
    LcnCtlDaemonInfo.decode(bytes).mapErr(
      proc(e: string): Fail =
        fail(ExitRc, "daemon-info does not decode: " & e, $ecModule)
    )

  proc target(
      cl: var Client, instance: string
  ): Result[LogosNSRuntimeModuleInstanceAddress, Fail] =
    let i = ?cl.info()
    ok(
      LogosNSRuntimeModuleInstanceAddress(
        module_instance_id: instance, runtime_instance_id: i.runtime_instance_id
      )
    )

  proc listModules(
      cl: var Client, module, instance: Opt[string]
  ): Result[seq[LogosNSRuntimeControlModuleRecord], Fail] =
    var all: seq[LogosNSRuntimeControlModuleRecord]
    var cursor = Opt.none(LogosNSRuntimeControlCursor)
    while true:
      let req = LogosNSRuntimeControlListModulesRequest(
        cursor: cursor, module: module, instance: instance
      )
      let (r, _) = ?cl.callTyped(
        LcnCtlMethodKind.List_modules, req, LogosNSRuntimeControlListModulesResponse
      )
      all.add(r.modules)
      if r.next_cursor.isNone:
        break
      cursor = r.next_cursor
    ok(all)

  proc recordsJson(xs: seq[LogosNSRuntimeControlModuleRecord]): JsonNode =
    result = newJArray()
    for x in xs:
      result.add(jsonOf(x.toCbor))

  func stateText(s: LogosNSRuntimeControlState): string =
    ($s.kind).toLowerAscii

  proc moduleRows(xs: seq[LogosNSRuntimeControlModuleRecord]): string =
    moduleTable(xs)

  proc providerTargetOpt(
      c: Cli
  ): Result[(Opt[string], Opt[LogosNSRuntimeModuleProviderAddress]), Fail] =
    let inst = c.opt("instance")
    let prov = c.opt("provider")
    if inst.isSome and prov.isSome:
      return err(usage("--instance and --provider exclude each other"))
    let pAddr =
      if prov.isSome:
        Opt.some(LogosNSRuntimeModuleProviderAddress(provider: prov.get))
      else:
        Opt.none(LogosNSRuntimeModuleProviderAddress)
    ok((inst, pAddr))

  # Online commands ------------------------------------------------------------------

  proc done(cl: Client, command: string, value: JsonNode, text: string): Done =
    Done(deployment: cl.deployment, command: command, result: value, text: text)

  proc cmdStatus(cl: var Client): Result[Done, Fail] =
    let i = ?cl.info()
    let xs = ?cl.listModules(Opt.none(string), Opt.none(string))
    var counts = initOrderedTable[string, int]()
    var failed: seq[LogosNSRuntimeControlModuleRecord]
    for x in xs:
      let k = stateText(x.state)
      counts[k] = counts.getOrDefault(k) + 1
      if x.state.kind == LogosNSRuntimeControlStateKind.Error or x.failure.isSome:
        failed.add(x)
    var cj = newJObject()
    var parts: seq[string]
    for k, n in counts:
      cj[k] = newJInt(n)
      parts.add(k & " " & $n)
    let r = %*{"daemon": jsonOf(i.toCbor), "counts": cj, "failed": recordsJson(failed)}
    var text = table(
      ["FIELD", "VALUE"],
      [
        @["runtime", i.runtime_instance_id],
        @["version", i.version],
        @["deployment", cl.deployment],
        @["trust revision", $i.trust_revision],
        @["socket", i.socket],
        @["instances", parts.join(", ")],
      ],
    )
    if failed.len > 0:
      text.add("\n\nfailed:\n" & moduleRows(failed))
    ok(cl.done("status", r, text))

  proc keyOf(c: Cli): Result[string, Fail] =
    let k = c.opt("request-key")
    if k.isSome:
      return ok(k.get)
    var b: array[16, byte]
    if not urandom(b):
      return err(fail(ExitUsage, "no randomness for a request key"))
    ok("lcli-" & toHex(b).toLowerAscii)

  proc cmdWait(cl: var Client, c: Cli): Result[Done, Fail] =
    ## [G349; plan §3.7] `module wait`: `get_readiness` until the state is
    ## reached (0), the instance is in `error` (4) or the timeout (2). It polls
    ## every 100 ms, backing off to 1 s.
    let module = ?c.arg(2, "MODULE")
    let (inst, prov) = ?c.providerTargetOpt()
    let wanted = c.opt("state").get("ready")
    var want = LogosNSRuntimeControlStateKind.Ready
    block found:
      for k in LogosNSRuntimeControlStateKind:
        if k != LogosNSRuntimeControlStateKind.Error and ($k).toLowerAscii == wanted:
          want = k
          break found
      return err(usage("--state is unloaded, loaded, ready or stopping"))
    var ms = 100
    while true:
      let (r, bytes) = ?cl.callTyped(
        LcnCtlMethodKind.Get_readiness,
        LogosNSRuntimeControlGetReadinessRequest(
          module: module, instance: inst, provider: prov
        ),
        LogosNSRuntimeControlGetReadinessResponse,
      )
      if r.state.kind == want:
        return ok(cl.done("module wait", jsonOfBytes(bytes), stateText(r.state)))
      if r.state.kind == LogosNSRuntimeControlStateKind.Error:
        var f = fail(
          ExitRc,
          module & " is in error" &
            (if r.reason.isSome: ": " & declaredText(r.reason.get)
            else: ""),
          r.failure.get(""),
        )
        f.result = jsonOfBytes(bytes)
        return err(f)
      if getMonoTime() + initDuration(milliseconds = ms) >= cl.deadline:
        return err(
          fail(
            ExitUnreachable,
            module & " did not reach " & wanted & " within " & $c.timeoutMs &
              " ms (last state " & stateText(r.state) & ")",
          )
        )
      sleep(ms)
      ms = min(ms * 2, 1000)

  proc cmdModule(cl: var Client, c: Cli, s: Session): Result[Done, Fail] =
    let sub = ?c.arg(1, "a module command")
    case sub
    of "wait":
      cl.cmdWait(c)
    of "ls", "list":
      let xs = ?cl.listModules(c.opt("module"), Opt.none(string))
      ok(cl.done("module " & sub, %*{"modules": recordsJson(xs)}, moduleRows(xs)))
    of "status", "readiness":
      let module = ?c.arg(2, "MODULE")
      let (inst, prov) = ?c.providerTargetOpt()
      let req = LogosNSRuntimeControlGetReadinessRequest(
        module: module, instance: inst, provider: prov
      )
      let (r, bytes) = ?cl.callTyped(
        LcnCtlMethodKind.Get_readiness, req, LogosNSRuntimeControlGetReadinessResponse
      )
      ok(cl.done("module " & sub, jsonOfBytes(bytes), readinessText(r, bytes)))
    of "summary":
      let instance = ?c.arg(2, "INSTANCE")
      let target = ?cl.target(instance)
      let req = LogosNSRuntimeControlGetExecutionSummaryRequest(target: target)
      let (_, bytes) = ?cl.callTyped(
        LcnCtlMethodKind.Get_execution_summary, req,
        LogosNSRuntimeControlGetExecutionSummaryResponse,
      )
      ok(cl.done("module summary", jsonOfBytes(bytes), diagOf(bytes)))
    of "create":
      let module = ?c.arg(2, "MODULE")
      let key = ?keyOf(c)
      let pkgFlag = c.opt("package")
      if pkgFlag.isNone and c.opt("expect-commitment").isSome:
        return err(usage("--expect-commitment needs --package"))
      if pkgFlag.isNone and c.opt("placement").isSome:
        return err(usage("--placement needs --package"))
      if pkgFlag.isSome:
        let spec = pkgFlag.get
        let atPos = spec.rfind('@')
        if atPos <= 0 or atPos >= spec.len - 1 or spec.find('@') != atPos:
          return err(usage("--package expects NAME@VERSION (exact SemVer 2.0.0)"))
        let pkgName = spec[0 ..< atPos]
        let pkgVer = spec[atPos + 1 .. ^1]
        var placement = Opt.none(LcnCtlPinCommandPlacementChoice)
        let plOpt = c.opt("placement")
        if plOpt.isSome:
          case plOpt.get
          of "process":
            placement = Opt.some(
              LcnCtlPinCommandPlacementChoice(
                kind: LcnCtlPinCommandPlacementChoiceKind.Process
              )
            )
          of "sandbox":
            placement = Opt.some(
              LcnCtlPinCommandPlacementChoice(
                kind: LcnCtlPinCommandPlacementChoiceKind.Sandbox
              )
            )
          else:
            return err(usage("--placement must be process or sandbox"))
        # [G967 on; plan §2.6] The approved manifest commitment's value root, 64
        # hex digits: a package that changed after the approval creates nothing.
        var expected = Opt.none(seq[byte])
        let ec = c.opt("expect-commitment")
        if ec.isSome:
          let b = hex.fromHex(ec.get).valueOr:
            return err(usage("--expect-commitment expects 64 hex digits"))
          if b.len != 32:
            return err(usage("--expect-commitment expects 64 hex digits"))
          expected = Opt.some(b)
        let pr = cl.exchange(pinMessage(module, pkgName, pkgVer, expected, placement)).valueOr:
          return err(error[0])
        discard ?outcomeOf(pr)
      let req =
        LogosNSRuntimeControlCreateModuleRequest(module: module, request_key: key)
      let params = req.encode.valueOr:
        return err(fail(ExitUsage, error))
      let deadline = Opt.some(uint32(min(cl.timeoutMs, 60_000)))
      let r = cl.exchange(rcMessage(LcnCtlMethodKind.Create_module, params, deadline))
      if r.isErr:
        var f = r.error[0]
        if r.error[1]:
          f.requestKey = key
          say("logosctl: the outcome is unknown; retry with --request-key " & key)
        return err(f)
      let bytes = outcomeOf(r.get).valueOr:
        var f = error
        f.requestKey = key
        return err(f)
      let made = LogosNSRuntimeControlCreateModuleResponse.decode(bytes).valueOr:
        return err(fail(ExitRc, "the response does not decode: " & error, $ecModule))
      if made.refusal.isSome:
        var f = refusedFail(made.refusal.get, bytes)
        f.requestKey = key
        return err(f)
      let x = made.accepted.get
      var jsonOut = jsonOfBytes(bytes)
      var textOut = "created " & x.instance & " (" & x.module & ")\nrequest key " & key
      # [BCP l.386; 5-8] Query Runtime's verified execution summary to print
      # verified package, version, and signer key id/fingerprint clearly apart
      # from manifest metadata.
      let targetRes = cl.target(x.instance)
      if targetRes.isOk:
        let sumReq =
          LogosNSRuntimeControlGetExecutionSummaryRequest(target: targetRes.get)
        let sumRes = cl.callTyped(
          LcnCtlMethodKind.Get_execution_summary, sumReq,
          LogosNSRuntimeControlGetExecutionSummaryResponse,
        )
        if sumRes.isOk and sumRes.get[0].selection.isSome:
          let sel = sumRes.get[0].selection.get
          if sel.package.isSome or sel.signer.isSome:
            var vs = newJObject()
            if sel.package.isSome:
              let p = sel.package.get
              vs["package"] = %p.package
              vs["version"] = %p.version
              textOut.add("\nverified package: " & p.package & "@" & p.version)
            if sel.signer.isSome:
              let sig = sel.signer.get
              let pubHex = toHex(sig.public_key).toLowerAscii
              let fp = toHex(blake3(sig.public_key)).toLowerAscii
              vs["signer"] = %*{
                "profile": sig.profile, "public_key": pubHex, "fingerprint_blake3": fp
              }
              textOut.add(
                "\nverified signer: " & sig.profile & " key " & pubHex & " (blake3 " & fp &
                  ")"
              )
            if jsonOut.kind == JObject:
              jsonOut["verified_selection"] = vs
      var d = cl.done("module create", jsonOut, textOut)
      d.requestKey = key
      ok(d)
    of "start", "stop":
      let module = ?c.arg(2, "MODULE")
      let (inst, prov) = ?c.providerTargetOpt()
      let rev = ?c.uintOpt("if-revision")
      if sub == "start":
        let req = LogosNSRuntimeControlStartModuleRequest(
          module: module,
          instance: inst,
          provider: prov,
          expected_execution_revision: rev,
        )
        let (r, bytes) = ?cl.callArm(
          LcnCtlMethodKind.Start_module, req, LogosNSRuntimeControlStartModuleResponse
        )
        let x = r.accepted.get
        let label =
          if x.instance.isSome:
            x.instance.get
          elif x.provider.isSome:
            x.provider.get.provider
          else:
            module
        ok(
          cl.done("module start", jsonOfBytes(bytes), label & ": " & stateText(x.state))
        )
      else:
        let req = LogosNSRuntimeControlStopModuleRequest(
          module: module,
          instance: inst,
          provider: prov,
          expected_execution_revision: rev,
        )
        cl.extraMs = preparationMs(s, shutdown = false)
        let (r, bytes) = ?cl.callArm(
          LcnCtlMethodKind.Stop_module, req, LogosNSRuntimeControlStopModuleResponse
        )
        let x = r.accepted.get
        let label =
          if x.instance.isSome:
            x.instance.get
          elif x.provider.isSome:
            x.provider.get.provider
          else:
            module
        ok(
          cl.done("module stop", jsonOfBytes(bytes), label & ": " & stateText(x.state))
        )
    of "recover", "retire":
      let instance = ?c.arg(2, "INSTANCE")
      let xs = ?cl.listModules(Opt.none(string), Opt.some(instance))
      if xs.len == 0:
        return err(fail(ExitUsage, "no instance " & instance))
      let rec = xs[0]
      var rev = ?c.uintOpt("revision")
      if rev.isNone:
        if rec.execution.isNone:
          return err(
            fail(ExitUsage, instance & " has no execution revision; give --revision")
          )
        rev = Opt.some(rec.execution.get.revision)
      if sub == "recover":
        let req = LogosNSRuntimeControlRecoverModuleRequest(
          instance: instance, module: rec.module, expected_execution_revision: rev.get
        )
        let (r, bytes) = ?cl.callArm(
          LcnCtlMethodKind.Recover_module, req,
          LogosNSRuntimeControlRecoverModuleResponse,
        )
        let x = r.accepted.get
        ok(
          cl.done(
            "module recover", jsonOfBytes(bytes), x.instance & ": " & stateText(x.state)
          )
        )
      else:
        let target = ?cl.target(instance)
        let req = LogosNSRuntimeControlRetireModuleRequest(
          target: target, expected_execution_revision: rev.get
        )
        let (_, bytes) = ?cl.callArm(
          LcnCtlMethodKind.Retire_module, req, LogosNSRuntimeControlRetireModuleResponse
        )
        # [BCP l.400] Retirement keeps the state.
        ok(
          cl.done(
            "module retire",
            jsonOfBytes(bytes),
            instance & ": retired; its state directory is kept",
          )
        )
    of "configure-install":
      let module = ?c.arg(2, "MODULE")
      var cmd: LcnCtlConfigureInstallCommand
      cmd.module = module
      let instOpt = c.opt("instance")
      if instOpt.isSome:
        cmd.instance = Opt.some(instOpt.get)
      let hpOpt = c.opt("host-program")
      if hpOpt.isSome:
        cmd.host_program = Opt.some(hpOpt.get)
      let resSubdir = c.opt("resource-subdir")
      let resField = c.opt("resource-config-field")
      if resField.isSome and resSubdir.isNone:
        return err(usage("--resource-config-field requires --resource-subdir"))
      if resSubdir.isSome:
        var rb: LcnCtlResourceBinding
        rb.subdir = resSubdir.get
        if resField.isSome:
          rb.config_field = Opt.some(resField.get)
        cmd.resource = Opt.some(rb)
      let chanSpecs = c.optAll("host-channel")
      let clearChans = "clear-host-channels" in c.flags
      if clearChans and chanSpecs.len > 0:
        return err(usage("--clear-host-channels and --host-channel exclude each other"))
      if clearChans:
        cmd.host_channels = Opt.some(newSeq[LcnCtlHostChannelSpec]())
      elif chanSpecs.len > 0:
        var chans: seq[LcnCtlHostChannelSpec]
        for rawSpec in chanSpecs:
          var s = rawSpec
          var reqDisp = false
          if s.endsWith("+display"):
            reqDisp = true
            s = s[0 ..< s.len - "+display".len]
          let parts = s.split(':')
          if parts.len < 2 or parts.len > 3 or parts[0].len == 0 or parts[1].len == 0 or
              (parts.len == 3 and parts[2].len == 0):
            return err(
              usage(
                "--host-channel expects NAME:TARGET_MOD[:TARGET_INST][+display], got " &
                  rawSpec
              )
            )
          var spec: LcnCtlHostChannelSpec
          spec.name = parts[0]
          spec.target_module = parts[1]
          if parts.len == 3:
            spec.target_instance = Opt.some(parts[2])
          if reqDisp:
            spec.require_display = Opt.some(true)
          chans.add(spec)
        cmd.host_channels = Opt.some(chans)
      let permSpecs = c.optAll("permission")
      if permSpecs.len > 0:
        var perms: seq[LcnCtlPermissionSetting]
        for spec in permSpecs:
          let eq = spec.find('=')
          var name: string
          var constraints: seq[byte]
          if eq < 0:
            name = spec
            constraints = @AmbientConstraints
          else:
            name = spec[0 ..< eq]
            let rhs = spec[eq + 1 .. ^1]
            if rhs.startsWith("@"):
              constraints = ?readValue(rhs)
            else:
              constraints = hex.fromHex(rhs).valueOr:
                return err(
                  usage(
                    "--permission expects NAME, NAME=@FILE, or NAME=<cbor_hex>, got " &
                      spec
                  )
                )
              discard decodeCbor(constraints).valueOr:
                return err(
                  usage(
                    "--permission constraints hex is not deterministic CBOR: " &
                      error.msg
                  )
                )
          if name.len == 0:
            return err(usage("--permission requires a non-empty permission name"))
          perms.add(LcnCtlPermissionSetting(permission: name, constraints: constraints))
        cmd.permissions = Opt.some(perms)
      let r = cl.exchange(configureInstallMessage(cmd)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlConfigureInstallResult.decode(bytes).valueOr:
        return err(
          fail(
            ExitRc,
            "configure-module-install response does not decode: " & error,
            $ecModule,
          )
        )
      var lines = @[res.module & ": install configured"]
      if res.host_program.isSome:
        lines.add("host_program: " & res.host_program.get)
      if res.resource_folder.isSome:
        lines.add("resource_folder: " & res.resource_folder.get)
      lines.add("channels_set: " & $res.channels_set)
      lines.add("permissions_applied: " & $res.permissions_applied)
      ok(cl.done("module configure-install", jsonOfBytes(bytes), lines.join("\n")))
    of "clear-install":
      let module = ?c.arg(2, "MODULE")
      let instOpt = c.opt("instance")
      let r = cl.exchange(clearInstallMessage(module, instOpt)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlClearInstallResult.decode(bytes).valueOr:
        return err(
          fail(
            ExitRc, "clear-module-install response does not decode: " & error, $ecModule
          )
        )
      let text =
        res.module & ": cleared=" & $res.cleared & ", permissions_revoked=" &
        $res.permissions_revoked
      ok(cl.done("module clear-install", jsonOfBytes(bytes), text))
    of "install-config":
      let modOpt =
        if c.args.len > 2:
          Opt.some(c.args[2])
        else:
          Opt.none(string)
      let r = cl.exchange(installConfigMessage(modOpt)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlInstallConfigResult.decode(bytes).valueOr:
        return err(
          fail(
            ExitRc,
            "module-install-config response does not decode: " & error,
            $ecModule,
          )
        )
      var lines = @["revision " & $res.revision]
      for e in res.entries:
        var desc = e.module
        if e.host_program.isSome:
          desc.add(" host_program=" & e.host_program.get)
        if e.resource_folder.isSome:
          desc.add(" resource_folder=" & e.resource_folder.get)
        if e.host_channels.len > 0:
          desc.add(" channels=" & $e.host_channels.len)
        lines.add(desc)
      ok(cl.done("module install-config", jsonOfBytes(bytes), lines.join("\n")))
    of "grant-provider":
      let consumer = ?c.arg(2, "CONSUMER")
      let provider = ?c.arg(3, "PROVIDER")
      var cmd: LcnCtlGrantProviderAccessCommand
      cmd.consumer = consumer
      cmd.provider = provider
      if "describe-provider" in c.flags:
        cmd.describe_provider = Opt.some(true)
      let actSpecs = c.optAll("action")
      if actSpecs.len > 0:
        var acts: seq[LcnCtlGrantProviderAction]
        for a in actSpecs:
          case a
          of "discover":
            acts.add(
              LcnCtlGrantProviderAction(kind: LcnCtlGrantProviderActionKind.Discover)
            )
          of "establish-route":
            acts.add(
              LcnCtlGrantProviderAction(
                kind: LcnCtlGrantProviderActionKind.Establish_route
              )
            )
          of "renew-route":
            acts.add(
              LcnCtlGrantProviderAction(kind: LcnCtlGrantProviderActionKind.Renew_route)
            )
          of "call":
            acts.add(
              LcnCtlGrantProviderAction(kind: LcnCtlGrantProviderActionKind.Call)
            )
          of "subscribe-event":
            acts.add(
              LcnCtlGrantProviderAction(
                kind: LcnCtlGrantProviderActionKind.Subscribe_event
              )
            )
          else:
            return err(
              usage(
                "--action must be one of discover, establish-route, renew-route, " &
                  "call, subscribe-event; got " & a
              )
            )
        cmd.actions = Opt.some(acts)
      let contractSpecs = c.optAll("contract")
      if contractSpecs.len > 0:
        var roots: seq[seq[byte]]
        for h in contractSpecs:
          let raw = hex.fromHex(h).valueOr:
            return err(usage("--contract expects 64 hex chars (32 bytes), got " & h))
          if raw.len != 32:
            return err(usage("--contract expects 64 hex chars (32 bytes), got " & h))
          roots.add(raw)
        cmd.contracts = Opt.some(roots)
      let r = cl.exchange(grantProviderAccessMessage(cmd)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlGrantProviderAccessResult.decode(bytes).valueOr:
        return err(
          fail(
            ExitRc,
            "grant-provider-access response does not decode: " & error,
            $ecModule,
          )
        )
      let text =
        res.consumer & " -> " & res.provider & ": grants=" &
        (if res.grants.len == 0: "(none)" else: res.grants.join(","))
      ok(cl.done("module grant-provider", jsonOfBytes(bytes), text))
    else:
      err(usage("unknown module command " & sub))

  proc cmdRoute(cl: var Client, c: Cli): Result[Done, Fail] =
    let sub = ?c.arg(1, "a route command")
    if sub != "ls":
      return err(usage("unknown route command " & sub))
    var all = newJArray()
    var rows: seq[seq[string]]
    var cursor = Opt.none(LogosNSRuntimeControlCursor)
    while true:
      let req =
        LogosNSRuntimeControlListRoutesRequest(cursor: cursor, module: c.opt("module"))
      let (r, _) = ?cl.callTyped(
        LcnCtlMethodKind.List_routes, req, LogosNSRuntimeControlListRoutesResponse
      )
      for x in r.routes:
        let v = x.toCbor
        all.add(jsonOf(v))
        let consumerText =
          case x.consumer.kind
          of LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Module_instance_address:
            x.consumer.arm_logos_NS_runtime_Module_instance_address.module_instance_id
          of LogosNSRuntimeConsumerReferenceKind.logos_NS_runtime_Admission_reference:
            "admission:" &
              anchorName(
                x.consumer.arm_logos_NS_runtime_Admission_reference.admission_id
              )
        rows.add(
          @[x.route, x.module, consumerText, x.instance.get("-"), v.textField("state")]
        )
      if r.next_cursor.isNone:
        break
      cursor = r.next_cursor
    ok(
      cl.done(
        "route ls",
        %*{"routes": all},
        table(["ROUTE", "MODULE", "CONSUMER", "PROVIDER", "STATE"], rows),
      )
    )

  proc schemaGuard(
      cl: var Client, c: Cli, t: LogosNSRuntimeModuleInstanceAddress
  ): Result[(uint64, LogosNSModuleConfigurationSchemaCommitment), Fail] =
    ## `--revision N --schema HEX` (the schema root then its subtree root, 128
    ## hex digits), or both from `get_configuration_summary`.
    let rev = ?c.uintOpt("revision")
    let schema = c.opt("schema")
    if rev.isSome and schema.isSome:
      let b = hex.fromHex(schema.get).valueOr:
        return err(usage("--schema: " & error))
      if b.len != 64:
        return err(
          usage("--schema takes the schema root and its subtree root: 128 hex digits")
        )
      return ok(
        (
          rev.get,
          LogosNSModuleConfigurationSchemaCommitment(
            schema_root: b[0 ..< 32], schema_subtree_root: b[32 ..< 64]
          ),
        )
      )
    if rev.isSome or schema.isSome:
      return err(usage("--revision and --schema go together"))
    let (s, _) = ?cl.callTyped(
      LcnCtlMethodKind.Get_configuration_summary,
      LogosNSRuntimeControlGetConfigurationSummaryRequest(target: t),
      LogosNSRuntimeControlGetConfigurationSummaryResponse,
    )
    if s.state.schema_commitment.isNone:
      return err(fail(ExitUsage, t.module_instance_id & " has no configuration schema"))
    ok((s.state.state_revision, s.state.schema_commitment.get))

  proc cmdConfig(cl: var Client, c: Cli): Result[Done, Fail] =
    let sub = ?c.arg(1, "a config command")
    let instance = ?c.arg(2, "INSTANCE")
    let t = ?cl.target(instance)
    case sub
    of "schema":
      let (_, bytes) = ?cl.callTyped(
        LcnCtlMethodKind.Get_configuration_schema,
        LogosNSRuntimeControlGetConfigurationSchemaRequest(target: t),
        LogosNSRuntimeControlGetConfigurationSchemaResponse,
      )
      ok(cl.done("config schema", jsonOfBytes(bytes), diagOf(bytes)))
    of "summary":
      let (_, bytes) = ?cl.callTyped(
        LcnCtlMethodKind.Get_configuration_summary,
        LogosNSRuntimeControlGetConfigurationSummaryRequest(target: t),
        LogosNSRuntimeControlGetConfigurationSummaryResponse,
      )
      ok(cl.done("config summary", jsonOfBytes(bytes), diagOf(bytes)))
    of "get":
      let (_, bytes) = ?cl.callTyped(
        LcnCtlMethodKind.Get_configuration,
        LogosNSRuntimeControlGetConfigurationRequest(target: t),
        LogosNSRuntimeControlGetConfigurationResponse,
      )
      ok(cl.done("config get", jsonOfBytes(bytes), diagOf(bytes)))
    of "stage", "discard":
      let (rev, schema) = ?cl.schemaGuard(c, t)
      var req: LogosNSRuntimeControlUpdateConfigurationRequest
      if sub == "stage":
        let value = ?readValue(?c.arg(3, "@VALUE"))
        req = LogosNSRuntimeControlUpdateConfigurationRequest(
          kind: LogosNSRuntimeControlUpdateConfigurationRequestKind.Stage,
          arm_Stage: LogosNSRuntimeControlUpdateConfigurationRequestARStageMap(
            target: t,
            expected_state_revision: rev,
            expected_schema_commitment: schema,
            value: value,
          ),
        )
      else:
        req = LogosNSRuntimeControlUpdateConfigurationRequest(
          kind: LogosNSRuntimeControlUpdateConfigurationRequestKind.Discard,
          arm_Discard: LogosNSRuntimeControlUpdateConfigurationRequestARDiscardMap(
            target: t, expected_state_revision: rev, expected_schema_commitment: schema
          ),
        )
      let (r, bytes) = ?cl.callArm(
        LcnCtlMethodKind.Update_configuration, req,
        LogosNSRuntimeControlUpdateConfigurationResponse,
      )
      let x = r.accepted.get
      ok(
        cl.done(
          "config " & sub,
          jsonOfBytes(bytes),
          instance & ": state revision " & $x.state_revision,
        )
      )
    of "apply":
      var rev = ?c.uintOpt("revision")
      if rev.isNone:
        let (s, _) = ?cl.callTyped(
          LcnCtlMethodKind.Get_configuration_summary,
          LogosNSRuntimeControlGetConfigurationSummaryRequest(target: t),
          LogosNSRuntimeControlGetConfigurationSummaryResponse,
        )
        rev = Opt.some(s.state.state_revision)
      let (r, bytes) = ?cl.callArm(
        LcnCtlMethodKind.Apply_configuration,
        LogosNSRuntimeControlApplyConfigurationRequest(
          target: t, expected_state_revision: rev.get
        ),
        LogosNSRuntimeControlApplyConfigurationResponse,
      )
      let x = r.accepted.get
      ok(
        cl.done(
          "config apply",
          jsonOfBytes(bytes),
          instance & ": applied value revision " & $x.applied_value_revision,
        )
      )
    else:
      err(usage("unknown config command " & sub))

  proc cmdStop(cl: var Client, c: Cli, s: Session): Result[Done, Fail] =
    let path = socketOf(s)
    cl.extraMs = preparationMs(s, shutdown = true)
    let (_, bytes) = ?cl.callTyped(
      LcnCtlMethodKind.Shutdown_runtime,
      LogosNSRuntimeControlShutdownRuntimeRequest(),
      LogosNSRuntimeControlShutdownRuntimeResponse,
    )
    var text = "shutdown accepted"
    if "wait" in c.flags:
      when defined(windows):
        let process = block:
          let p = peerOf(cl.fd)
          if p.isOk and p.get.pid.isSome:
            winOpenToWait(int(p.get.pid.get))
          else:
            0'u
        defer:
          if process != 0:
            discard winCloseHandle(process)
      cl.close()
      let until = getMonoTime() + initDuration(milliseconds = c.timeoutMs)
      while entryExists(path) or (
        when defined(windows):
          process != 0 and not winIsSet(process)
        else:
          false
      )
      :
        if getMonoTime() >= until:
          return err(
            fail(
              ExitUnreachable, "the daemon did not stop within " & $c.timeoutMs & " ms"
            )
          )
        sleep(50)
      text = "stopped"
    ok(cl.done("daemon stop", jsonOfBytes(bytes), text))

  func permApplicationText(
      a: LogosNSRuntimeControlPermissionSettingsStateApplicationChoice
  ): string =
    case a.kind
    of LogosNSRuntimeControlPermissionSettingsStateApplicationChoiceKind.Applied:
      "applied"
    of LogosNSRuntimeControlPermissionSettingsStateApplicationChoiceKind.Pending:
      "pending"
    of LogosNSRuntimeControlPermissionSettingsStateApplicationChoiceKind.Failed:
      "failed"

  proc parsePermissionsFile(
      spec: string
  ): Result[seq[LogosNSRuntimeControlPermissionSetting], Fail] =
    ## Reads `@FILE` (`.cbor` or `.diag`) as a CBOR array of
    ## `logos.runtime_control.permission_setting` maps, preserving wire order.
    let bytes = ?readValue(spec)
    let v = decodeCbor(bytes).valueOr:
      return err(fail(ExitUsage, spec[1 .. ^1] & ": " & error.msg))
    if v.kind != ckArray:
      return err(
        fail(
          ExitUsage,
          spec[1 .. ^1] & ": expected a CBOR array of {permission, constraints} maps",
        )
      )
    var perms: seq[LogosNSRuntimeControlPermissionSetting]
    for i, item in v.items:
      let ps = LogosNSRuntimeControlPermissionSetting.fromCbor(item).valueOr:
        return err(fail(ExitUsage, spec[1 .. ^1] & "[" & $i & "]: " & error))
      perms.add(ps)
    ok(perms)

  proc parsePermissionSpecs(
      specs: seq[string]
  ): Result[seq[LogosNSRuntimeControlPermissionSetting], Fail] =
    ## Parses repeatable `--permission NAME[=@FILE]` options, sorts strictly
    ## ascending by UTF-8 `permission` bytes, and refuses duplicate names.
    var perms: seq[LogosNSRuntimeControlPermissionSetting]
    var seen = initHashSet[string]()
    for spec in specs:
      let eq = spec.find('=')
      var name: string
      var constraints: seq[byte]
      if eq < 0:
        name = spec
        constraints = @AmbientConstraints
      else:
        name = spec[0 ..< eq]
        let fileSpec = spec[eq + 1 .. ^1]
        if not fileSpec.startsWith("@"):
          return err(
            usage("--permission constraints must be given as NAME=@FILE, got " & spec)
          )
        constraints = ?readValue(fileSpec)
      if name.len == 0:
        return err(usage("--permission requires a non-empty permission name"))
      if seen.containsOrIncl(name):
        return err(usage("duplicate --permission " & name))
      perms.add(
        LogosNSRuntimeControlPermissionSetting(
          permission: name, constraints: constraints
        )
      )
    perms.sort(
      proc(a, b: LogosNSRuntimeControlPermissionSetting): int =
        cmp(a.permission, b.permission)
    )
    ok(perms)

  proc cmdPermissions(cl: var Client, c: Cli): Result[Done, Fail] =
    let sub = ?c.arg(1, "a permissions command")
    case sub
    of "get":
      let instance = ?c.arg(2, "INSTANCE")
      let t = ?cl.target(instance)
      let (_, bytes) = ?cl.callTyped(
        LcnCtlMethodKind.Get_permission_settings,
        LogosNSRuntimeControlGetPermissionSettingsRequest(target: t),
        LogosNSRuntimeControlGetPermissionSettingsResponse,
      )
      ok(cl.done("permissions get", jsonOfBytes(bytes), diagOf(bytes)))
    of "set":
      let instance = ?c.arg(2, "INSTANCE")
      if c.args.len > 4:
        return err(usage("unexpected argument " & c.args[4]))
      let hasFile = c.args.len == 4
      let permSpecs = c.optAll("permission")
      let hasPerm = permSpecs.len > 0
      let hasClear = "clear" in c.flags
      let modes = ord(hasFile) + ord(hasPerm) + ord(hasClear)
      if modes == 0:
        return err(usage("permissions set requires @FILE, --permission, or --clear"))
      if modes > 1:
        return err(usage("@FILE, --permission, and --clear exclude each other"))
      let perms =
        if hasFile:
          ?parsePermissionsFile(c.args[3])
        elif hasPerm:
          ?parsePermissionSpecs(permSpecs)
        else:
          @[]
      var rev = ?c.uintOpt("revision")
      let t = ?cl.target(instance)
      if rev.isNone:
        let (s, _) = ?cl.callTyped(
          LcnCtlMethodKind.Get_permission_settings,
          LogosNSRuntimeControlGetPermissionSettingsRequest(target: t),
          LogosNSRuntimeControlGetPermissionSettingsResponse,
        )
        rev = Opt.some(s.state.revision)
      let (r, bytes) = ?cl.callArm(
        LcnCtlMethodKind.Update_permission_settings,
        LogosNSRuntimeControlUpdatePermissionSettingsRequest(
          target: t, expected_revision: rev.get, permissions: perms
        ),
        LogosNSRuntimeControlUpdatePermissionSettingsResponse,
      )
      let x = r.accepted.get
      var names: seq[string]
      for p in x.state.permissions:
        names.add(p.permission)
      let permSummary =
        if names.len == 0:
          "none"
        else:
          names.join(", ")
      var text =
        instance & ": revision " & $x.state.revision & " (" &
        permApplicationText(x.state.application) & "): " & permSummary
      if x.state.failure.isSome:
        text.add(" [" & x.state.failure.get & "]")
      ok(cl.done("permissions set", jsonOfBytes(bytes), text))
    else:
      err(usage("unknown permissions command " & sub))

  proc cmdRevokeAutoGrants(cl: var Client, c: Cli): Result[Done, Fail] =
    ## [G979] Online cleanup of Option 2 protected grants on package uninstall.
    let inst = c.opt("instance")
    let pkg = c.opt("package")
    if inst.isNone and pkg.isNone:
      return err(usage("revoke-auto-grants requires --instance and/or --package"))
    let r = cl.exchange(revokeAutoGrantsMessage(inst, pkg)).valueOr:
      return err(error[0])
    let bytes = ?outcomeOf(r)
    let res = LcnCtlRevokeAutoGrantsResult.decode(bytes).valueOr:
      return
        err(fail(ExitRc, "revoke-auto-grants does not decode: " & error, $ecModule))
    let text =
      "revoked " & $res.revoked_grants & " auto-grant(s) across " & $res.instances.len &
      " instance(s)"
    ok(cl.done("revoke-auto-grants", jsonOf(res.toCbor), text))

  proc cmdClearPackagePin(cl: var Client, c: Cli): Result[Done, Fail] =
    ## [G979] Online removal of a live runtime package pin and its persisted entry.
    let module = ?c.arg(1, "MODULE")
    let r = cl.exchange(clearPinMessage(module)).valueOr:
      return err(error[0])
    let bytes = ?outcomeOf(r)
    let res = LcnCtlClearPinResult.decode(bytes).valueOr:
      return err(fail(ExitRc, "clear-package-pin does not decode: " & error, $ecModule))
    let text =
      if res.cleared:
        "cleared runtime package pin for " & res.module
      else:
        "cleared runtime package pin for " & res.module & " (none persisted)"
    ok(cl.done("clear-package-pin", jsonOf(res.toCbor), text))

  proc cmdHostStats(cl: var Client): Result[Done, Fail] =
    ## OS PID, RSS bytes, and CPU time (ms) of live supervised logos-module-host children.
    let r = cl.exchange(hostStatsMessage()).valueOr:
      return err(error[0])
    let bytes = ?outcomeOf(r)
    let res = LcnCtlHostStatsResult.decode(bytes).valueOr:
      return err(fail(ExitRc, "host-stats does not decode: " & error, $ecModule))
    var rows: seq[seq[string]]
    for h in res.hosts:
      rows.add(
        @[$h.pid, h.instance.get("-"), h.module.get("-"), $h.rss_bytes, $h.cpu_time_ms]
      )
    let text =
      if rows.len == 0:
        "daemon pid " & $res.daemon_pid & ": no running module hosts"
      else:
        "daemon pid " & $res.daemon_pid & "\n" &
          table(["PID", "INSTANCE", "MODULE", "RSS_BYTES", "CPU_MS"], rows)
    ok(cl.done("host-stats", jsonOf(res.toCbor), text))

  proc cmdViewPairs(cl: var Client): Result[Done, Fail] =
    ## [G975] The UI apps' view pairs as the running logosd sees them.
    let r = cl.exchange(viewPairsMessage()).valueOr:
      return err(error[0])
    let bytes = ?outcomeOf(r)
    let res = LcnCtlViewPairsResult.decode(bytes).valueOr:
      return err(fail(ExitRc, "view-pairs does not decode: " & error, $ecModule))
    var rows: seq[seq[string]]
    for p in res.pairs:
      rows.add(
        @[
          p.pair,
          p.app,
          p.backend.get("-"),
          p.view.get("-"),
          ($p.state.kind).toLowerAscii,
          (if p.usable: "yes" else: "no: " & p.reason.get("")),
        ]
      )
    let text =
      if rows.len == 0:
        "no view pairs (revision " & $res.revision & ")"
      else:
        table(["PAIR", "APP", "BACKEND", "VIEW", "STATE", "USABLE"], rows)
    ok(cl.done("view-pairs", jsonOf(res.toCbor), text))

  proc heldPackages(cl: var Client): Result[LcnCtlHeldPackagesResult, Fail] =
    let r = cl.exchange(heldPackagesMessage()).valueOr:
      return err(error[0])
    let bytes = ?outcomeOf(r)
    LcnCtlHeldPackagesResult.decode(bytes).mapErr(
      proc(e: string): Fail =
        fail(ExitRc, "held-packages does not decode: " & e, $ecModule)
    )

  proc cmdHeldPackages(cl: var Client): Result[Done, Fail] =
    ## [G1034] The installed versions a package pin or an instance names.
    let res = ?cl.heldPackages()
    var rows: seq[seq[string]]
    for h in res.packages:
      rows.add(
        @[
          h.package,
          h.version,
          (if h.pins.len == 0: "-" else: h.pins.join(",")),
          (if h.instances.len == 0: "-" else: h.instances.join(",")),
        ]
      )
    let text =
      if rows.len == 0:
        "no package is held"
      else:
        table(["PACKAGE", "VERSION", "PINNED-BY", "INSTANCES"], rows)
    ok(cl.done("held-packages", jsonOf(res.toCbor), text))

  proc cmdReloadPackageTrust(cl: var Client, c: Cli): Result[Done, Fail] =
    ## [IMPL-DECISION G966] Monotonically additive online trust reload.
    var path = ?c.arg(1, "FILE")
    if path.startsWith("@"):
      path = path[1 .. ^1]
    var raw: seq[byte]
    try:
      let text = readFile(path)
      raw = newSeq[byte](text.len)
      if text.len > 0:
        copyMem(addr raw[0], unsafeAddr text[0], text.len)
    except IOError as e:
      return err(fail(ExitUsage, path & ": " & e.msg))
    # Accept either raw CBOR or CBOR diagnostic notation.
    if decodeCbor(raw).isErr:
      var str = newString(raw.len)
      if raw.len > 0:
        copyMem(addr str[0], unsafeAddr raw[0], raw.len)
      let diag = parseDiag(str).valueOr:
        return err(
          fail(ExitUsage, path & ": neither CBOR nor diagnostic notation: " & $error)
        )
      raw = encodeCbor(diag)
    let r = cl.exchange(reloadTrustMessage(raw)).valueOr:
      return err(error[0])
    let bytes = ?outcomeOf(r)
    let res = LcnCtlReloadTrustResult.decode(bytes).valueOr:
      return
        err(fail(ExitRc, "reload-package-trust does not decode: " & error, $ecModule))
    let text =
      "reloaded package trust: revision " & $res.previous_revision & " -> " &
      $res.revision & " (" & $res.anchors & " anchor(s))"
    ok(cl.done("reload-package-trust", jsonOf(res.toCbor), text))

  proc cmdReloadRemoteTrust(cl: var Client, c: Cli): Result[Done, Fail] =
    ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7; D33] Live protected remote trust reload.
    let path = ?c.arg(1, "the remote trust file (CBOR or diagnostic notation)")
    var raw: seq[byte]
    try:
      let text = readFile(path)
      raw = newSeq[byte](text.len)
      if text.len > 0:
        copyMem(addr raw[0], unsafeAddr text[0], text.len)
    except IOError as e:
      return err(fail(ExitUsage, path & ": " & e.msg))
    if decodeCbor(raw).isErr:
      var str = newString(raw.len)
      if raw.len > 0:
        copyMem(addr str[0], unsafeAddr raw[0], raw.len)
      let diag = parseDiag(str).valueOr:
        return err(
          fail(ExitUsage, path & ": neither CBOR nor diagnostic notation: " & $error)
        )
      raw = encodeCbor(diag)
    let r = cl.exchange(reloadRemoteTrustMessage(raw)).valueOr:
      return err(error[0])
    let bytes = ?outcomeOf(r)
    let res = LcnCtlReloadRemoteTrustResult.decode(bytes).valueOr:
      return
        err(fail(ExitRc, "reload-remote-trust does not decode: " & error, $ecModule))
    let text =
      "reloaded remote trust: revision " & $res.previous_revision & " -> " &
      $res.revision & " (" & $res.anchors & " anchor(s), " & $res.records &
      " record key(s))"
    ok(cl.done("reload-remote-trust", jsonOf(res.toCbor), text))

  proc cmdReloadPackageCatalog(cl: var Client, c: Cli): Result[Done, Fail] =
    ## [IMPL-DECISION G966] Online refresh of pinned pm_input.catalog digest.
    let storage = c.opt("storage").valueOr:
      return err(usage("reload-package-catalog requires --storage BINDING"))
    let objArg = c.opt("object").valueOr:
      return err(usage("reload-package-catalog requires --object LOCATOR"))
    let digestHex = c.opt("digest").valueOr:
      return err(usage("reload-package-catalog requires --digest HEX"))
    var objBytes: seq[byte]
    if objArg.startsWith("hex:"):
      objBytes = hex.fromHex(objArg[4 .. ^1]).valueOr:
        return err(usage("--object hex: " & error))
    else:
      objBytes = newSeq[byte](objArg.len)
      if objArg.len > 0:
        copyMem(addr objBytes[0], unsafeAddr objArg[0], objArg.len)
    let digestBytes = hex.fromHex(digestHex).valueOr:
      return err(usage("--digest: " & error))
    if digestBytes.len != 32:
      return err(usage("--digest must be 64 hex characters (32 bytes BLAKE3-256)"))
    let r = cl.exchange(reloadCatalogMessage(storage, objBytes, digestBytes)).valueOr:
      return err(error[0])
    let bytes = ?outcomeOf(r)
    let res = LcnCtlReloadCatalogResult.decode(bytes).valueOr:
      return
        err(fail(ExitRc, "reload-package-catalog does not decode: " & error, $ecModule))
    let text =
      "reloaded package catalog: storage " & res.storage & ", digest " &
      toHex(res.digest).toLowerAscii
    ok(cl.done("reload-package-catalog", jsonOf(res.toCbor), text))

  proc cmdGroup(cl: var Client, c: Cli): Result[Done, Fail] =
    let sub = ?c.arg(1, "ls, admit, remove, stop, or clear-quarantine")
    case sub
    of "ls", "list":
      let gOpt =
        if c.args.len > 2:
          Opt.some(c.args[2])
        else:
          Opt.none(string)
      let r = cl.exchange(hostGroupsMessage(gOpt)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlHostGroupsResult.decode(bytes).valueOr:
        return
          err(fail(ExitRc, "host-groups response does not decode: " & error, $ecModule))
      var lines = @["store_revision " & $res.store_revision]
      for g in res.groups:
        var desc =
          g.name & " alive=" & $g.host_alive & " rev=" & $g.definition_revision & " gen=" &
          $g.host_generation & " live=" & $g.live_members.len & " offline=" &
          $g.offline_members & " admitted=" & $g.runtime_admissions.len & " quarantined=" &
          $g.quarantined.len
        if g.host_pid.isSome:
          desc.add(" pid=" & $g.host_pid.get)
        if g.program.isSome:
          desc.add(" program=" & g.program.get)
        if g.bootstrap_member.isSome:
          desc.add(" bootstrap=" & g.bootstrap_member.get)
        if g.exhausted:
          desc.add(" exhausted=true")
        lines.add(desc)
      ok(cl.done("group ls", jsonOfBytes(bytes), lines.join("\n")))
    of "admit":
      let group = ?c.arg(2, "GROUP")
      let module = ?c.arg(3, "MODULE")
      let signerHex = c.opt("signer")
      if signerHex.isNone:
        return err(usage("group admit requires --signer HEX (96 hex chars / 48 bytes)"))
      let signerBytes = hex.fromHex(signerHex.get).valueOr:
        return err(usage("--signer: " & error))
      if signerBytes.len != PackageSignerKeyLen:
        return err(usage("--signer must be 48 bytes (96 hex characters)"))
      let instOpt = c.opt("instance")
      var rootOpt = Opt.none(seq[byte])
      let rootHex = c.opt("expect-commitment")
      if rootHex.isSome:
        let rb = hex.fromHex(rootHex.get).valueOr:
          return err(usage("--expect-commitment: " & error))
        if rb.len != 32:
          return err(usage("--expect-commitment must be 32 bytes (64 hex characters)"))
        rootOpt = Opt.some(rb)
      let r = cl.exchange(
        admitGroupMemberMessage(group, module, signerBytes, instOpt, rootOpt)
      ).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlAdmitGroupMemberResult.decode(bytes).valueOr:
        return err(
          fail(
            ExitRc, "admit-group-member response does not decode: " & error, $ecModule
          )
        )
      let text =
        res.group & ": admitted " & res.module & " already_admitted=" &
        $res.already_admitted & " store_revision=" & $res.store_revision &
        " runtime_group_revision=" & $res.runtime_group_revision & " restart_required=" &
        $res.restart_required
      ok(cl.done("group admit", jsonOfBytes(bytes), text))
    of "remove":
      let group = ?c.arg(2, "GROUP")
      let module = ?c.arg(3, "MODULE")
      var signerOpt = Opt.none(seq[byte])
      let signerHex = c.opt("signer")
      if signerHex.isSome:
        let sb = hex.fromHex(signerHex.get).valueOr:
          return err(usage("--signer: " & error))
        if sb.len != PackageSignerKeyLen:
          return err(usage("--signer must be 48 bytes (96 hex characters)"))
        signerOpt = Opt.some(sb)
      let stopRem =
        if "stop-removed" in c.flags:
          Opt.some(true)
        else:
          Opt.none(bool)
      let r = cl.exchange(removeGroupMemberMessage(group, module, signerOpt, stopRem)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlRemoveGroupMemberResult.decode(bytes).valueOr:
        return err(
          fail(
            ExitRc, "remove-group-member response does not decode: " & error, $ecModule
          )
        )
      let text =
        res.group & ": removed " & res.module & " removed=" & $res.removed &
        " store_revision=" & $res.store_revision & " runtime_group_revision=" &
        $res.runtime_group_revision & " stopped=" & $res.stopped_instances.len
      ok(cl.done("group remove", jsonOfBytes(bytes), text))
    of "stop":
      let group = ?c.arg(2, "GROUP")
      let forceOpt =
        if "force" in c.flags:
          Opt.some(true)
        else:
          Opt.none(bool)
      var deadlineOpt = Opt.none(uint32)
      let dm = ?c.uintOpt("deadline-ms")
      if dm.isSome:
        if dm.get > uint64(high(uint32)):
          return err(usage("--deadline-ms out of range"))
        deadlineOpt = Opt.some(uint32(dm.get))
      let r = cl.exchange(stopGroupMessage(group, forceOpt, deadlineOpt)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlStopGroupResult.decode(bytes).valueOr:
        return
          err(fail(ExitRc, "stop-group response does not decode: " & error, $ecModule))
      let text =
        res.group & ": stopped=" & $res.stopped.len & " forced=" & $res.forced &
        " host_ended=" & $res.host_ended
      ok(cl.done("group stop", jsonOfBytes(bytes), text))
    of "clear-quarantine":
      let group = ?c.arg(2, "GROUP")
      let instOpt =
        if c.args.len > 3:
          Opt.some(c.args[3])
        else:
          Opt.none(string)
      let r = cl.exchange(clearGroupQuarantineMessage(group, instOpt)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlClearGroupQuarantineResult.decode(bytes).valueOr:
        return err(
          fail(
            ExitRc,
            "clear-group-quarantine response does not decode: " & error,
            $ecModule,
          )
        )
      let text =
        res.group & ": cleared=" & $res.cleared & " exhausted_reset=" &
        $res.exhausted_reset
      ok(cl.done("group clear-quarantine", jsonOfBytes(bytes), text))
    else:
      err(usage("unknown group command " & sub))

  proc online(c: Cli, s: Session): Result[Done, Fail] =
    var cl = ?connect(s, c)
    defer:
      cl.close()
    case c.args[0]
    of "status":
      cl.cmdStatus()
    of "module":
      cl.cmdModule(c, s)
    of "group":
      cl.cmdGroup(c)
    of "route":
      cl.cmdRoute(c)
    of "permissions":
      cl.cmdPermissions(c)
    of "config":
      cl.cmdConfig(c)
    of "revoke-auto-grants":
      cl.cmdRevokeAutoGrants(c)
    of "clear-package-pin":
      cl.cmdClearPackagePin(c)
    of "host-stats":
      cl.cmdHostStats()
    of "view-pairs":
      cl.cmdViewPairs()
    of "held-packages":
      cl.cmdHeldPackages()
    of "reload-package-trust":
      cl.cmdReloadPackageTrust(c)
    of "reload-package-catalog":
      cl.cmdReloadPackageCatalog(c)
    of "reload-remote-trust":
      cl.cmdReloadRemoteTrust(c)
    of "daemon":
      cl.cmdStop(c, s)
    else:
      err(usage("unknown command " & c.args[0]))

  # Starting logosd (G88's third follow-up, G560) ------------------------------------

  const DaemonStartMs = 120_000
    ## [G560] `daemon start`'s wait without --timeout: the socket and, with
    ## --wait-ready, the start list, as the Module Loader's startup wait (§14)

  func msText(ms: int): string =
    ## A wait as its user wrote it: whole seconds as "N s", else "N ms".
    if ms >= 1000 and ms mod 1000 == 0:
      $(ms div 1000) & " s"
    else:
      $ms & " ms"

  proc connectWithin(s: Session, ms: int, deadline: MonoTime): Result[Client, Fail] =
    ## `connect`, bounded by `ms` and, for busy retries, by `deadline`.
    let path = socketOf(s)
    let fd = connectCtl(path, ms).valueOr:
      return err(fail(ExitUnreachable, "no daemon: " & error))
    ok(
      Client(
        fd: fd, path: path, timeoutMs: ms, deadline: deadline, deployment: "unknown"
      )
    )

  proc startFail(
      s: Session,
      exit: int,
      code, message: string,
      pid: int,
      ended = Opt.none(int),
      tail = true,
  ): Fail =
    ## [G560] A failed start: the log's last lines in the message and the
    ## result, with logosd's pid and, once it has ended, its exit status.
    var text = message
    var t = ""
    if tail:
      t = logTail(s.logPath)
      text.add(
        if t.len > 0:
          "\n" & s.logPath & " ends:\n" & t
        else:
          "\n" & s.logPath & " is empty"
      )
    result = fail(exit, text, code)
    result.result = %*{"session": s.dir, "log": s.logPath}
    if pid > 0:
      result.result["pid"] = %pid
    if tail:
      result.result["log_tail"] = %t
    if ended.isSome:
      result.result["exit"] = %ended.get

  # [G560] An interrupted wait: logosd is in a session of its own, so it goes on.
  var startNote: array[1024, char]
  var startNoteLen = 0

  when defined(posix):
    proc onStartSignal(
        sig: cint
    ) {.noconv, lcnOwnRuntime: "this program's signal handler".} =
      discard posix.write(2, addr startNote[0], startNoteLen)
      exitnow(ExitInterrupted)

  elif defined(windows):
    proc onStartWinCtrl(
        ctrlType: uint32
    ): int32 {.stdcall, lcnOwnRuntime: "this program's console control handler".} =
      if ctrlType in [WIN_CTRL_C_EVENT, WIN_CTRL_BREAK_EVENT, WIN_CTRL_CLOSE_EVENT]:
        let h = winStdHandle(WIN_STD_ERROR_HANDLE)
        if h != 0 and h != INVALID_HANDLE_VALUE and startNoteLen > 0:
          discard winWriteAllHandle(h, addr startNote[0], startNoteLen)
        terminateCurrentProcess(ExitInterrupted)
      0'i32

  func killText(pid: int): string =
    ## How to end a logosd whose socket does not answer. Windows has no signal to
    ## ask it with: only a hard end is left.
    when defined(windows):
      "taskkill /F /PID " & $pid & " (an unclean end)"
    else:
      "kill " & $pid

  proc noteOnInterrupt(pid: int, s: Session) =
    ## SIGINT/SIGTERM (or Ctrl+C/Break/Close on Windows) during the wait print
    ## logosd's pid and log, and end logosctl with 130.
    let t =
      "\nlogosctl: interrupted; logosd (pid " & $pid & ") goes on: logosctl daemon " &
      "stop, or " & killText(pid) & ", ends it; its log is " & s.logPath & "\n"
    startNoteLen = min(t.len, startNote.len)
    copyMem(addr startNote[0], unsafeAddr t[0], startNoteLen)
    when defined(posix):
      var sa: Sigaction
      sa.sa_handler = onStartSignal
      discard sigemptyset(sa.sa_mask)
      for sig in [SIGINT, SIGTERM]:
        discard sigaction(sig, sa, nil)
    elif defined(windows):
      discard setConsoleCtrlHandler(onStartWinCtrl)

  proc ours(cl: Client, pid: int): Result[void, string] =
    ## [G560] The socket's listener is the logosd this command started: an
    ## answer from another logosd on the same path is not this start's.
    let c = peerOf(cl.fd).valueOr:
      return err(error)
    if c.pid.isNone:
      return err("the listener's pid is not reported")
    if int(c.pid.get) != pid:
      return err("pid " & $c.pid.get & " answers on " & cl.path & ", not this logosd")
    ok()

  proc cmdDaemonStart(c: Cli, s: Session): Result[Done, Fail] =
    ## [G560] `daemon start [--wait-ready] [--log-level L]`: exits 0 started;
    ## 1 refused (usage, no session, the session held, no usable logosd,
    ## logosd ended with 1); 2 not up (no answer within --timeout, logosd ended
    ## otherwise); 4 a start list instance failed (--wait-ready).
    if c.args.len > 2:
      return err(usage("daemon start takes no argument " & c.args[2]))
    var args = @["--session-dir=" & s.dir]
    let level = c.opt("log-level")
    if level.isSome:
      if parseLevel(level.get).isErr:
        return err(usage("--log-level is error, warn or info"))
      args.add("--log-level=" & level.get)
    let ms = if c.opts.hasKey("timeout"): c.timeoutMs else: DaemonStartMs
    let deadline = getMonoTime() + initDuration(milliseconds = ms)
    # A directory that is no session is left as it was: no lock file, no logs/.
    checkSession(s).isOkOr:
      return err(fail(ExitUsage, error, "not-a-session"))
    let program = logosdProgram().valueOr:
      return err(fail(ExitUsage, error, "logosd-unusable"))
    # The session lock, held while the daemon-config is read and the log
    # rotated: a session logosd holds is refused here, its log untouched.
    # logosd's own lock decides a race with another writer between this
    # release and its start (it exits 1).
    var probe = lockSession(s).valueOr:
      if error != SessionBusy:
        return err(fail(ExitUsage, error))
      let h = holderOf(s)
      var f = fail(
        ExitUsage, "the session " & s.dir & " is " & holderText(h), "session-locked"
      )
      f.result = %*{"session": s.dir}
      if h.isSome:
        f.result["holder"] = %*{"pid": h.get.pid, "program": h.get.program}
      return err(f)
    # What the daemon-config gives logosd's Module Hosts, and what it starts.
    # [IMPL] One it cannot read is logosd's to refuse, in its log.
    var hostEnv, starting: seq[string]
    let dc = readDaemonConfig(s)
    if dc.isOk:
      hostEnv = daemonHostEnvNames(dc.get[0])
      if dc.get[0].orchestration.isSome:
        starting = dc.get[0].orchestration.get.start.get(@[])
    let log = openLog(s)
    probe.release()
    when defined(posix):
      let fd = log.valueOr:
        return err(fail(ExitUsage, error))
      # [G795] logosd inherits the limits logosctl found, not its own: a hard
      # limit it inherited lowered could not be raised, and
      # `runtime.allow_core_dumps` could not work. It turns its own off first.
      settleCoreDumps(allow = true).isOkOr:
        say("logosctl: " & error)
      let spawned = spawnDaemon(program, args, daemonEnv(hostEnv), s.dir, fd)
      coreDumpsOff().isOkOr:
        say("logosctl: " & error)
      discard posix.close(fd)
      let childPid = spawned.valueOr:
        return err(fail(ExitUsage, error, "logosd-unusable"))
      let pid = int(childPid)
      template checkReaped(): Opt[int] =
        reaped(childPid)

    elif defined(windows):
      let logH = log.valueOr:
        return err(fail(ExitUsage, error))
      let spawned = spawnDaemon(program, args, daemonEnv(hostEnv), s.dir, logH)
      discard closeHandle(logH)
      var daemon = spawned.valueOr:
        return err(fail(ExitUsage, error, "logosd-unusable"))
      defer:
        closeSpawned(daemon)
      let pid = daemon.pid
      template checkReaped(): Opt[int] =
        reaped(daemon)

    noteOnInterrupt(pid, s)
    let stopHint =
      "logosctl --session-dir " & quoteShell(s.dir) & " daemon stop --wait ends it, or " &
      killText(pid)
    template endedFail(phase: string, st: int): Fail =
      startFail(
        s,
        (if st == 1: ExitUsage else: ExitUnreachable),
        "logosd-ended",
        "logosd ended " & phase & " (exit " & $st & ")",
        pid,
        Opt.some(st),
      )

    # [G560] Up: logosd alive, the socket answering `status`, and its
    # listener this logosd.
    var last = ""
    var pause = 20
    var status = Done() # the first answer's; with --wait-ready, the last one's
    while true:
      let ended = checkReaped()
      if ended.isSome:
        return err(endedFail("during its start", ended.get))
      let left = inMilliseconds(deadline - getMonoTime()).int
      if left <= 0:
        # [IMPL] `last` may be a Runtime Control error's message, inside one of
        # logosctl's own: in text its newlines are escaped there, so it stays in its
        # line; JSON keeps it as it came, as every JSON value reads back to its text.
        let quoted = (if c.json: last else: textSafe(last, newlines = false))
        var f = startFail(
          s,
          ExitUnreachable,
          "start-timeout",
          "logosd (pid " & $pid & ") did not answer status within " & msText(ms) &
            " (last: " & quoted & "); it still runs: " & stopHint,
          pid,
        )
        f.result["phase"] = %"socket"
        return err(f)
      var cl = connectWithin(s, left, deadline)
      if cl.isOk:
        let mine = cl.get.ours(pid)
        if mine.isOk:
          let st = cl.get.cmdStatus()
          cl.get.close()
          if st.isOk:
            status = st.get
            break
          last = st.error.message
        else:
          cl.get.close()
          last = mine.error
      else:
        last = cl.error.message
      sleep(min(pause, max(1, left)))
      pause = min(pause * 2, 250)
    var r = %*{
      "pid": pid,
      "program": program,
      "session": s.dir,
      "log": s.logPath,
      "status": status.result,
    }
    var watch = watchList(starting)
    if "wait-ready" in c.flags:
      # [G560; startwait] The start list: ready, failed or stopped.
      pause = 20
      while true:
        let ended = checkReaped()
        if ended.isSome:
          return err(endedFail("before its start list was ready", ended.get))
        var cl = connectWithin(
          s, max(1, inMilliseconds(deadline - getMonoTime()).int), deadline
        )
        if cl.isOk:
          let xs = cl.get.listModules(Opt.none(string), Opt.none(string))
          cl.get.close()
          if xs.isOk:
            watch.observe(xs.get)
          else:
            last = xs.error.message
        else:
          last = cl.error.message
        if watch.settled:
          break
        let left = inMilliseconds(deadline - getMonoTime()).int
        if left <= 0:
          var seen, hints: seq[string]
          var records: seq[LogosNSRuntimeControlModuleRecord]
          for w in watch:
            if w.record.isSome:
              records.add(w.record.get)
            seen.add(
              w.instance & " " &
                (if w.record.isSome: stateText(w.record.get.state)
                else: "not listed")
            )
            if w.unrecovered:
              hints.add(
                w.instance & " is still in error at the revision it had when logosd " &
                  "answered: the orchestrator did not recover it (logosctl " &
                  "--session-dir " & quoteShell(s.dir) & " module recover " &
                  quoteShell(w.instance) & ")"
              )
          var f = startFail(
            s,
            ExitUnreachable,
            "start-timeout",
            "logosd (pid " & $pid & ") answered, but its start list was not ready " &
              "within " & msText(ms) & " (" & seen.join(", ") & ")" &
              (if hints.len > 0: "; " & hints.join("; ") else: "") & "; it still runs: " &
              stopHint,
            pid,
          )
          f.result["phase"] = %"instances"
          f.result["instances"] = recordsJson(records)
          return err(f)
        sleep(min(pause, left))
        pause = min(pause * 2, 250)
      # The status once they are: its `failed` lists those in error.
      var cl =
        connectWithin(s, max(1, inMilliseconds(deadline - getMonoTime()).int), deadline)
      if cl.isOk:
        let st = cl.get.cmdStatus()
        cl.get.close()
        if st.isOk:
          status = st.get
      var records, failedRecs: seq[LogosNSRuntimeControlModuleRecord]
      var stopped: seq[string]
      for w in watch:
        records.add(w.record.get)
        case w.state
        of ssFailed:
          failedRecs.add(w.record.get)
        of ssStopped:
          stopped.add(w.instance)
        else:
          discard
      r["status"] = status.result
      r["instances"] = recordsJson(records)
      r["failed"] = recordsJson(failedRecs)
      r["stopped"] = %stopped
      if failedRecs.len > 0:
        # [G560] 4, as `module wait`: logosd keeps running.
        var names: seq[string]
        for x in failedRecs:
          names.add(x.instance.get(x.module) & " (" & x.failure.get("error") & ")")
        var f = startFail(
          s,
          ExitRc,
          "instance-failed",
          "logosd (pid " & $pid & ") started, but " & names.join(", ") &
            (if names.len == 1: " is" else: " are") & " in error; it still runs\n\n" &
            "orchestration.start:\n" & moduleRows(records),
          pid,
        )
        for k, v in r:
          if not f.result.hasKey(k):
            f.result[k] = v
        return err(f)
    var text =
      "logosd started: pid " & $pid & "\nlog: " & s.logPath & "\n\n" & status.text
    if "wait-ready" in c.flags and watch.len > 0:
      var records: seq[LogosNSRuntimeControlModuleRecord]
      var stopped: seq[string]
      for w in watch:
        records.add(w.record.get)
        if w.state == ssStopped:
          stopped.add(w.instance)
      text.add("\n\norchestration.start:\n" & moduleRows(records))
      if stopped.len > 0:
        text.add(
          "\n\nnot waited for, their stored intent is stopped: " & stopped.join(", ")
        )
    ok(
      Done(
        deployment: status.deployment, command: "daemon start", result: r, text: text
      )
    )

  # The launcher (Tier 5 step N-2b; G344, G349) ---------------------------------------

  when defined(posix):
    var cancelPipe = [cint(-1), cint(-1)]
    var signals = 0

    proc onSignal(
        sig: cint
    ) {.noconv, lcnOwnRuntime: "this program's signal handler".} =
      ## The first SIGINT or SIGTERM cancels the command (the launcher half-closes
      ## and waits for `done`); a second ends the shell at once.
      inc signals
      if signals > 1:
        exitnow(ExitInterrupted)
      var one = 1'u8
      discard posix.write(cancelPipe[1], addr one, 1)

    proc cancelOnSignals(): Result[cint, Fail] =
      ## A descriptor that becomes readable on SIGINT or SIGTERM.
      if pipe(cancelPipe) != 0:
        return err(fail(ExitUsage, "pipe: " & $strerror(errno)))
      for f in cancelPipe:
        discard fcntl(f, F_SETFD, FD_CLOEXEC)
      discard fcntl(cancelPipe[1], F_SETFL, fcntl(cancelPipe[1], F_GETFL) or O_NONBLOCK)
      var sa: Sigaction
      sa.sa_handler = onSignal
      discard sigemptyset(sa.sa_mask)
      sa.sa_flags = SA_RESTART
      for sig in [SIGINT, SIGTERM]:
        discard sigaction(sig, sa, nil)
      ok(cancelPipe[0])

  elif defined(windows):
    var winCancelEv: uint = 0
    var winSignals: Atomic[int]

    proc onWinCancelCtrl(
        ctrlType: uint32
    ): int32 {.stdcall, lcnOwnRuntime: "this program's console control handler".} =
      if ctrlType in [WIN_CTRL_C_EVENT, WIN_CTRL_BREAK_EVENT, WIN_CTRL_CLOSE_EVENT]:
        if winSignals.fetchAdd(1) >= 1:
          terminateCurrentProcess(ExitInterrupted)
        if winCancelEv != 0:
          discard winSetEvent(winCancelEv)
        return 1'i32
      0'i32

    proc cancelOnSignalsWin(): Result[uint, Fail] =
      winCancelEv = winCreateEvent()
      if winCancelEv == 0:
        return err(fail(ExitUsage, "CreateEvent failed"))
      discard setConsoleCtrlHandler(onWinCancelCtrl)
      ok(winCancelEv)

  proc cliSocketOf(s: Session): string =
    ## [G344] lcn_call's socket, from the daemon configuration's `cli`.
    let r = readDaemonConfig(s)
    var dir = ""
    if r.isOk and r.get[0].cli.isSome and r.get[0].cli.get.socket_dir.isSome:
      dir = r.get[0].cli.get.socket_dir.get
    cliSocketPath(s, dir)

  proc providerOf(c: Cli, module: string): Result[LcnCliProvider, Fail] =
    let inst = c.opt("instance")
    let prov = c.opt("provider")
    if inst.isSome and prov.isSome:
      return err(usage("--instance and --provider exclude each other"))
    var p = LcnCliProvider(module: module, instance: inst, provider: prov)
    let root = c.opt("contract")
    if root.isSome:
      let b = hex.fromHex(root.get)
      if b.isErr or b.get.len != 32:
        return err(usage("--contract takes a contract root, 64 hex digits"))
      p.contract = Opt.some(b.get)
    ok(p)

  when defined(windows):
    type FileHandles = seq[(Handle, bool)] ## (handle, owned)
  else:
    type FileHandles = seq[cint]

  proc argsOf(c: Cli, files: var FileHandles): Result[seq[LcnCliArg], Fail] =
    ## [D26 (a); G349] `NAME=VALUE`, or `NAME=@FILE` (`@-`: stdin) passed as a
    ## descriptor; lcn_call types each from the method's request rule.
    ##
    ## [N-2d] The launcher has no schema, so it treats every argument as one
    ## that may be marked: a malformed one is named by its position, never
    ## echoed, and the copies made here are wiped (`launch` wipes the
    ## message). The process's own argv is not erased: lcn_call refuses an
    ## inline value for a marked request.
    var args: seq[LcnCliArg]
    var stdinUsed = false
    for k in 3 ..< c.args.len:
      template a(): untyped =
        c.args[k]

      let eq = a.find('=')
      if eq <= 0:
        return err(
          usage(
            "argument " & $(k - 2) & " after the method is not NAME=VALUE or NAME=@FILE"
          )
        )
      let name = a[0 ..< eq]
      if a.len <= eq + 1 or a[eq + 1] != '@':
        args.add(
          LcnCliArg(
            kind: LcnCliArgKind.lcn_Cli_text_arg,
            arm_lcn_Cli_text_arg: LcnCliTextArg(name: name, value: a[eq + 1 .. ^1]),
          )
        )
        continue
      let value = a[eq + 1 .. ^1]
      if files.len >= MaxFileArgs:
        return err(usage("at most " & $MaxFileArgs & " @FILE arguments"))
      let path = value[1 .. ^1]
      when defined(posix):
        var fd = cint(0)
        if path == "-":
          if stdinUsed:
            return err(usage("@- (stdin) can be given once"))
          stdinUsed = true
        else:
          fd = posix.open(cstring(path), O_RDONLY or O_CLOEXEC)
          if fd < 0:
            return err(fail(ExitUsage, path & ": " & $strerror(errno)))
        files.add(fd)
      elif defined(windows):
        if path == "-":
          if stdinUsed:
            return err(usage("@- (stdin) can be given once"))
          stdinUsed = true
          files.add((winStdHandle(WIN_STD_INPUT_HANDLE), false))
        else:
          let h = winOpenReadFile(path).valueOr:
            return err(fail(ExitUsage, path & ": " & error))
          files.add((h, true))
      # The message's descriptors are stdout, stderr, then the files.
      args.add(
        LcnCliArg(
          kind: LcnCliArgKind.lcn_Cli_file_arg,
          arm_lcn_Cli_file_arg: LcnCliFileArg(name: name, fd: uint8(files.len + 1)),
        )
      )
    ok(args)

  proc packageOf(c: Cli): Result[LcnCliCommand, Fail] =
    ## [G503] `package ACTION ...` and `catalog list [PACKAGE]`: the Package Manager's
    ## methods through lcn_call (DAEMON.md §7a).
    if c.args[0] == "catalog":
      if c.args.len < 2 or c.args[1] != "list" or c.args.len > 3:
        return err(usage("catalog list takes at most one PACKAGE"))
      return ok(
        LcnCliCommand(
          kind: LcnCliCommandKind.lcn_Cli_catalog_command,
          arm_lcn_Cli_catalog_command: LcnCliCatalogCommand(
            package: (if c.args.len > 2: Opt.some(c.args[2])
            else: Opt.none(string))
          ),
        )
      )
    let action = ?c.arg(1, "a package action")
    let rest = c.args[2 .. ^1]
    var cmd = LcnCliPackageCommand()
    template positional(least, most: int, shape: string) =
      if rest.len < least or rest.len > most:
        return err(usage("package " & action & " takes " & shape))
      if rest.len > 0:
        cmd.package = Opt.some(rest[0])
      if rest.len > 1:
        cmd.version = Opt.some(rest[1])

    let progress = "progress" in c.flags
    if progress and action notin ["install", "remove", "update"]:
      return err(usage("--progress is for package install, remove and update"))
    if c.opt("to").isSome and action != "update":
      return err(usage("--to is for package update"))
    if "even-if-held" in c.flags and action notin ["remove", "update"]:
      return err(usage("--even-if-held is for package remove and update"))
    case action
    of "list":
      cmd.action = LcnCliPackageAction(kind: LcnCliPackageActionKind.List)
      positional(0, 1, "at most one PACKAGE")
    of "inspect":
      cmd.action = LcnCliPackageAction(kind: LcnCliPackageActionKind.Inspect)
      positional(1, 2, "PACKAGE [VERSION]")
    of "install":
      cmd.action = LcnCliPackageAction(kind: LcnCliPackageActionKind.Install)
      positional(1, 2, "PACKAGE [VERSION]")
    of "remove":
      cmd.action = LcnCliPackageAction(kind: LcnCliPackageActionKind.Remove)
      positional(2, 2, "PACKAGE VERSION")
    of "update":
      cmd.action = LcnCliPackageAction(kind: LcnCliPackageActionKind.Update)
      positional(2, 2, "PACKAGE VERSION")
      cmd.to = c.opt("to")
    of "handoff":
      cmd.action = LcnCliPackageAction(kind: LcnCliPackageActionKind.Handoff)
      positional(3, 3, "PACKAGE VERSION MODULE")
      cmd.module = Opt.some(rest[2])
    of "watch":
      cmd.action = LcnCliPackageAction(kind: LcnCliPackageActionKind.Watch)
      positional(0, 0, "no arguments")
      cmd.count = ?c.countOpt()
      cmd.for_ms = ?c.durationOpt("for")
    else:
      return err(usage("unknown package action " & action))
    if progress:
      cmd.progress = Opt.some(true)
    ok(
      LcnCliCommand(
        kind: LcnCliCommandKind.lcn_Cli_package_command,
        arm_lcn_Cli_package_command: cmd,
      )
    )

  proc parseRootHex(flag, text: string): Result[seq[byte], Fail] =
    let b = hex.fromHex(text)
    if b.isErr or b.get.len != 32:
      return err(usage("--" & flag & " takes a 32-byte root, 64 hex digits"))
    ok(b.get)

  proc parseGrantAction(text: string): Result[LcnCliGrantAction, Fail] =
    case text
    of "discover":
      ok(LcnCliGrantAction(kind: LcnCliGrantActionKind.Discover))
    of "establish-route":
      ok(LcnCliGrantAction(kind: LcnCliGrantActionKind.Establish_route))
    of "renew-route":
      ok(LcnCliGrantAction(kind: LcnCliGrantActionKind.Renew_route))
    of "call":
      ok(LcnCliGrantAction(kind: LcnCliGrantActionKind.Call))
    of "publish-event":
      ok(LcnCliGrantAction(kind: LcnCliGrantActionKind.Publish_event))
    of "subscribe-event":
      ok(LcnCliGrantAction(kind: LcnCliGrantActionKind.Subscribe_event))
    else:
      err(
        usage(
          "unknown grant action " & text &
            " (expected discover, establish-route, renew-route, call, publish-event or subscribe-event)"
        )
      )

  proc grantOf(c: Cli): Result[LcnCliCommand, Fail] =
    ## [5-8 Option 2; G728] `grant issue ...` and `grant revoke GRANT_ID`: invoke
    ## `logos_capability_authority.issue_grant` and `revoke_grant` through lcn_call (S15).
    let action = ?c.arg(1, "issue or revoke")
    if action == "revoke":
      let id = ?c.arg(2, "GRANT_ID")
      if c.args.len > 3:
        return err(usage("grant revoke takes one GRANT_ID"))
      if id.len notin 1 .. 128:
        return err(usage("a grant id is 1 to 128 bytes"))
      return ok(
        LcnCliCommand(
          kind: LcnCliCommandKind.lcn_Cli_grant_revoke_command,
          arm_lcn_Cli_grant_revoke_command: LcnCliGrantRevokeCommand(grant_id: id),
        )
      )
    if action != "issue":
      return
        err(usage("unknown grant action " & action & " (expected issue or revoke)"))
    if c.args.len > 2:
      return err(usage("grant issue takes options only, no extra positional arguments"))
    let target = c.opt("target")
    if target.isNone or target.get.len == 0:
      return err(usage("grant issue requires --target INSTANCE"))
    let contractHex = c.opt("contract")
    if contractHex.isNone:
      return err(usage("grant issue requires --contract ROOT"))
    let contract = ?parseRootHex("contract", contractHex.get)
    var actions: seq[LcnCliGrantAction]
    for raw in c.optAll("action"):
      for part in raw.split(','):
        let trimmed = part.strip()
        if trimmed.len > 0:
          actions.add(?parseGrantAction(trimmed))
    if actions.len == 0:
      return err(usage("grant issue requires at least one --action"))
    let providers = c.optAll("provider")
    var methods: seq[seq[byte]]
    for raw in c.optAll("method"):
      methods.add(?parseRootHex("method", raw))
    var pubEvents: seq[seq[byte]]
    for raw in c.optAll("publish-event"):
      pubEvents.add(?parseRootHex("publish-event", raw))
    var subEvents: seq[seq[byte]]
    for raw in c.optAll("subscribe-event"):
      subEvents.add(?parseRootHex("subscribe-event", raw))
    var expiresInMs = Opt.none(uint64)
    let expOpt = c.opt("expires-in")
    if expOpt.isSome:
      expiresInMs =
        Opt.some(?durationMs("expires-in", expOpt.get, 365'u64 * 86_400_000'u64))
    let cmd = LcnCliGrantCommand(
      target_instance: target.get,
      contract: contract,
      actions: actions,
      providers: (if providers.len > 0: Opt.some(providers)
      else: Opt.none(seq[string])),
      methods: (if methods.len > 0: Opt.some(methods)
      else: Opt.none(seq[seq[byte]])),
      publish_events:
        (if pubEvents.len > 0: Opt.some(pubEvents)
        else: Opt.none(seq[seq[byte]])),
      subscribe_events:
        (if subEvents.len > 0: Opt.some(subEvents)
        else: Opt.none(seq[seq[byte]])),
      expires_in_ms: expiresInMs,
    )
    ok(
      LcnCliCommand(
        kind: LcnCliCommandKind.lcn_Cli_grant_command, arm_lcn_Cli_grant_command: cmd
      )
    )

  proc commandOf(c: Cli, files: var FileHandles): Result[LcnCliCommand, Fail] =
    if c.args[0] == "grant":
      return c.grantOf()
    if c.args[0] in ["package", "catalog"]:
      return c.packageOf()
    if c.args[0] == "events":
      # [G346, G349] The target's Runtime Control events; no names: the
      # events rule's three.
      let names = c.args[1 .. ^1]
      if names.len > 16:
        return err(usage("events takes at most 16 names"))
      let count = ?c.countOpt()
      let forMs = ?c.durationOpt("for")
      var cmd = LcnCliEventsCommand(count: count, for_ms: forMs)
      if names.len > 0:
        cmd.names = Opt.some(names)
      return ok(
        LcnCliCommand(
          kind: LcnCliCommandKind.lcn_Cli_events_command,
          arm_lcn_Cli_events_command: cmd,
        )
      )
    let module = ?c.arg(1, "MODULE")
    let provider = ?c.providerOf(module)
    if c.args[0] == "subscribe":
      let event = ?c.arg(2, "EVENT")
      if c.args.len > 3:
        return err(usage("subscribe takes one MODULE and one EVENT"))
      let count = ?c.countOpt()
      let forMs = ?c.durationOpt("for")
      return ok(
        LcnCliCommand(
          kind: LcnCliCommandKind.lcn_Cli_subscribe_command,
          arm_lcn_Cli_subscribe_command: LcnCliSubscribeCommand(
            provider: provider, event: event, count: count, for_ms: forMs
          ),
        )
      )
    if c.args[0] == "describe":
      if c.args.len > 2:
        return err(usage("describe takes one MODULE"))
      return ok(
        LcnCliCommand(
          kind: LcnCliCommandKind.lcn_Cli_describe_command,
          arm_lcn_Cli_describe_command: LcnCliDescribeCommand(provider: provider),
        )
      )
    let meth = ?c.arg(2, "METHOD")
    var call =
      LcnCliCallCommand(`method`: meth, provider: provider, json: c.opt("request"))
    let args = ?c.argsOf(files)
    if args.len > 0:
      if call.json.isSome:
        return err(usage("--request and NAME=VALUE arguments exclude each other"))
      call.args = Opt.some(args)
    ok(
      LcnCliCommand(
        kind: LcnCliCommandKind.lcn_Cli_call_command, arm_lcn_Cli_call_command: call
      )
    )

  proc cmdLaunch(c: Cli, s: Session): Result[int, Fail] =
    ## [G344] Hands the command to lcn_call; its exit status, or a failure the
    ## shell prints itself.
    var files: FileHandles
    defer:
      when defined(posix):
        for f in files:
          if f > 0:
            discard posix.close(f)
      elif defined(windows):
        for (h, owned) in files:
          if owned and h != 0 and h != INVALID_HANDLE_VALUE:
            discard closeHandle(h)
    var command = ?c.commandOf(files)
    when defined(posix):
      let cancelFd = ?cancelOnSignals()
    elif defined(windows):
      let cancelEv = ?cancelOnSignalsWin()
      defer:
        discard winCloseHandle(cancelEv)
        winCancelEv = 0
      var handles = newSeqOfCap[Handle](files.len)
      for (h, _) in files:
        handles.add(h)
    var l = Launch(
      cliSocket: cliSocketOf(s),
      ctlSocket: socketOf(s),
      message: LcnCliMessage(
        target: c.opt("node"),
        output: LcnCliOutput(
          kind: if c.json: LcnCliOutputKind.Json else: LcnCliOutputKind.Text
        ),
        # [G349] A stream has no deadline; `--timeout` bounds activation.
        deadline_ms: (
          if c.args[0] in ["subscribe", "events"] or
              (c.args[0] == "package" and c.args.len > 1 and c.args[1] == "watch"):
            Opt.none(uint32)
          else:
            Opt.some(uint32(c.timeoutMs))
        ),
        command: move command,
      ),
      stdoutFd: 1,
      stderrFd: 2,
      timeoutMs: c.timeoutMs,
      cancelFd: (
        when defined(posix):
          cancelFd
        else:
          cint(-1)
      ),
    )
    when defined(posix):
      l.files = files
    elif defined(windows):
      l.stdoutHandle = winStdHandle(WIN_STD_OUTPUT_HANDLE)
      l.stderrHandle = winStdHandle(WIN_STD_ERROR_HANDLE)
      l.fileHandles = handles
      l.cancelEv = cancelEv
    let r = launch(l)
    wipeTyped(l.message) # [N-2d] the arguments' values
    if r.isErr:
      # [IMPL] The launcher's messages carry a Runtime Control error's, logosd's
      # or lcn_call's text as it came, each in one line: in text, the newlines a
      # message brings are escaped too (`render.ctlFailureLine`).
      var f = fail(r.error.exit, r.error.message, r.error.code)
      f.external = true
      return err(f)
    ok(r.get)

  # Offline commands -----------------------------------------------------------------

  proc offline(s: Session, command: string, r: JsonNode, text: string): Done =
    Done(deployment: offlineDeployment(s), command: command, result: r, text: text)

  proc locked(s: Session): Result[DurableLock, Fail] =
    checkSession(s).isOkOr:
      return err(fail(ExitUsage, error))
    lockSession(s).mapErr(
      proc(e: string): Fail =
        fail(ExitUsage, e)
    )

  proc check(s: Session, bytes: openArray[byte]): Result[Prepared, Fail] =
    let t = readTrust(s).valueOr:
      return err(fail(ExitUsage, "the trust file: " & error))
    let installDoc = validateModuleInstallStore(s).valueOr:
      return err(fail(ExitUsage, "the module install config: " & error))
    let groupDoc = validateHostGroupsStore(s).valueOr:
      return err(fail(ExitUsage, "the host groups store: " & error))
    # [IMPL] Whether logosd was built with test hooks is logosd's to say at
    # start; the shell checks everything else, the development switch included.
    # [G491] So is whether it has the companion Package Manager library.
    prepareDaemon(
      s,
      bytes,
      t,
      hooksBuild = true,
      exe = getAppFilename(),
      pmCompanion = true,
      installs = installDoc.entries,
      groupAdmissions = groupDoc.admissions,
    )
      .mapErr(
        proc(e: string): Fail =
          fail(ExitUsage, e)
      )

  proc cmdGroupRemoveOffline(c: Cli, s: Session): Result[Done, Fail] =
    let group = ?c.arg(2, "GROUP")
    let module = ?c.arg(3, "MODULE")
    var signerOpt = Opt.none(seq[byte])
    let signerHex = c.opt("signer")
    if signerHex.isSome:
      let sb = hex.fromHex(signerHex.get).valueOr:
        return err(usage("--signer: " & error))
      if sb.len != PackageSignerKeyLen:
        return err(usage("--signer must be 48 bytes (96 hex characters)"))
      signerOpt = Opt.some(sb)
    var lock = ?locked(s)
    defer:
      lock.release()
    let (removed, rev) = removeGroupAdmissionOffline(s, group, module, signerOpt).valueOr:
      return err(fail(ExitUsage, error))
    let j =
      %*{"group": group, "module": module, "removed": removed, "store_revision": rev}
    let text =
      group & ": offline remove " & module & " removed=" & $removed & " store_revision=" &
      $rev
    ok(s.offline("group remove --offline", j, text))

  proc configTemplate(): string =
    ## [E3] `init --print-template`: a daemon-config in diagnostic notation
    ## with one operator module, hosted; its artifact's path and hash are the
    ## operator's to fill in.
    """{
  "format": "logos-core-nim.daemon-config.v1",
  "runtime": {"runtime_instance_id": "assigned-by-init"},
  "policy": {"kind": "capability-authority", "source": "operator", "recovery": true, "rules": []},
  "modules": [
    {
      "instance": "example",
      "module": "example_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "example_module",
          "local_path": "/absolute/path/to/libexample_module.so",
          "hash": h'0000000000000000000000000000000000000000000000000000000000000000',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      }
    }
  ],
  "orchestration": {"start": ["example"]}
}"""

  proc cmdInit(c: Cli, s: Session): Result[Done, Fail] =
    if "print-template" in c.flags:
      return ok(
        Done(
          deployment: "production",
          command: "init",
          result: newJString(configTemplate()),
          text: configTemplate(),
        )
      )
    var o = InitOptions(development: "development" in c.flags, exe: getAppFilename())
    let cfg = c.opt("config")
    if cfg.isSome:
      let bytes = ?readValue(cfg.get)
      o.config = Opt.some(
        ?decodeDaemonConfig(bytes).mapErr(
          proc(e: string): Fail =
            fail(ExitUsage, "--config: " & e)
        )
      )
    let pol = c.opt("policy")
    if pol.isSome:
      let bytes = ?readValue(pol.get)
      let v = decodeCbor(bytes).valueOr:
        return err(fail(ExitUsage, "--policy: " & error.msg))
      if v.kind != ckArray:
        return err(fail(ExitUsage, "--policy: an array of lcn.ap_rule"))
      for x in v.items:
        o.rules.add(
          ?LcnApRule.fromCbor(x).mapErr(
            proc(e: string): Fail =
              fail(ExitUsage, "--policy: " & e)
          )
        )
    for spec in c.optAll("module-config"):
      let i = spec.find('=')
      if i <= 0:
        return err(usage("--module-config takes INSTANCE=@FILE"))
      let value = ?readValue(spec[i + 1 .. ^1])
      o.moduleConfigs.add((spec[0 ..< i], value))
    let r = initSession(s, o).valueOr:
      return err(fail(ExitUsage, error))
    let kid = toHex(r.key.binding.kid).toLowerAscii
    let j = %*{
      "session": s.dir,
      "runtime_instance_id": r.runtimeId,
      "evidence_kid": kid,
      "trust_revision": r.trust.file.revision,
      "development": r.trust.file.development,
    }
    ok(
      s.offline(
        "init",
        j,
        "session " & s.dir & "\nruntime " & r.runtimeId & "\nevidence kid " & kid &
          "\ntrust revision " & $r.trust.file.revision &
          (if r.trust.file.development: " (development switch on)" else: ""),
      )
    )

  proc cmdDaemonConfig(c: Cli, s: Session): Result[Done, Fail] =
    let sub = ?c.arg(2, "a daemon config command")
    case sub
    of "get":
      let (_, bytes) = readDaemonConfig(s).valueOr:
        return err(fail(ExitUsage, error))
      let outPath = c.opt("out")
      let format = c.opt("format").get("diag")
      if format notin ["diag", "cbor"]:
        return err(usage("--format is diag or cbor"))
      if outPath.isSome:
        let data =
          if format == "cbor":
            bytes
          else:
            let d = diagOf(bytes)
            @(d.toOpenArrayByte(0, d.high))
        ?writeOut(outPath.get, data)
        return ok(
          s.offline(
            "daemon config get", %*{"out": outPath.get}, "written to " & outPath.get
          )
        )
      ok(s.offline("daemon config get", %*{"config": valueJson(bytes)}, diagOf(bytes)))
    of "check":
      let bytes =
        if c.args.len > 3:
          ?readValue(c.args[3])
        else:
          (
            ?readDaemonConfig(s).mapErr(
              proc(e: string): Fail =
                fail(ExitUsage, e)
            )
          )[1]
      discard ?check(s, bytes)
      ok(
        s.offline(
          "daemon config check",
          %*{"valid": true},
          "the daemon-config passes logosd's checks",
        )
      )
    of "set":
      let bytes = ?readValue(?c.arg(3, "@FILE"))
      var lock = ?locked(s)
      defer:
        lock.release()
      let (cur, _) = readDaemonConfig(s).valueOr:
        return err(fail(ExitUsage, error))
      let dc = decodeDaemonConfig(bytes).valueOr:
        return err(fail(ExitUsage, error))
      if dc.runtime.runtime_instance_id != cur.runtime.runtime_instance_id:
        return err(
          fail(
            ExitUsage,
            "runtime.runtime_instance_id is fixed at init (" &
              cur.runtime.runtime_instance_id & "); a new id needs a new session",
          )
        )
      discard ?check(s, bytes)
      writeAtomic(s.dir, DaemonConfigName, bytes).isOkOr:
        return err(fail(ExitUsage, error))
      ok(
        s.offline(
          "daemon config set",
          %*{"written": true},
          "written; it applies at the next start",
        )
      )
    of "module-config":
      let instance = ?c.arg(3, "INSTANCE")
      var value = Opt.none(seq[byte])
      if "remove" notin c.flags:
        value = Opt.some(?readValue(?c.arg(4, "@FILE or --remove")))
      var lock = ?locked(s)
      defer:
        lock.release()
      var (dc, _) = readDaemonConfig(s).valueOr:
        return err(fail(ExitUsage, error))
      var found = false
      if dc.modules.isSome:
        for m in dc.modules.get.mitems:
          if m.instance == instance:
            m.provisioned_configuration = value
            found = true
      if not found:
        return err(fail(ExitUsage, "no operator instance " & instance))
      let bytes = dc.encode.valueOr:
        return err(fail(ExitUsage, error))
      discard ?check(s, bytes)
      writeAtomic(s.dir, DaemonConfigName, bytes).isOkOr:
        return err(fail(ExitUsage, error))
      ok(
        s.offline(
          "daemon config module-config",
          %*{"instance": instance},
          "written; it applies at the next start",
        )
      )
    else:
      err(usage("unknown daemon config command " & sub))

  proc keysJson(xs: seq[EvidenceKeyInfo], current: string): (JsonNode, string) =
    var a = newJArray()
    var rows: seq[seq[string]]
    for x in xs:
      let kid = toHex(x.binding.kid).toLowerAscii
      let state =
        if x.binding.retired_ms.isSome:
          "retired"
        elif kid == current:
          "current"
        else:
          "unused"
      a.add(
        %*{
          "kid": kid,
          "runtime_instance_id": x.binding.runtime_instance_id,
          "public_key": toHex(x.binding.public_key).toLowerAscii,
          "created_ms": x.binding.created_ms,
          "state": state,
        }
      )
      rows.add(
        @[
          kid,
          x.binding.runtime_instance_id,
          $x.binding.created_ms,
          state,
          toHex(x.binding.public_key).toLowerAscii,
        ]
      )
    (a, table(["KID", "RUNTIME", "CREATED_MS", "STATE", "PUBLIC_KEY"], rows))

  proc currentKid(s: Session, xs: seq[EvidenceKeyInfo]): string =
    ## The key daemon-config names, else the newest key not retired.
    let r = readDaemonConfig(s)
    if r.isOk:
      let dc = r.get[0]
      if dc.call_audit.isSome and dc.call_audit.get.evidence.isSome:
        return toHex(dc.call_audit.get.evidence.get.kid).toLowerAscii
    for i in countdown(xs.high, 0):
      if xs[i].binding.retired_ms.isNone:
        return toHex(xs[i].binding.kid).toLowerAscii
    ""

  proc trustEvidenceKeys(
      s: Session, files: openArray[LcnPackageTrust]
  ): Result[seq[seq[byte]], string] =
    ## [G397] What logosd's start compares for key separation: the session's
    ## evidence keys, the configured one included, read only when one of
    ## `files` names an anchor.
    var anchors = false
    for f in files:
      if f.signing.anchors.len > 0:
        anchors = true
    if not anchors:
      return ok(newSeq[seq[byte]]())
    let (dc, _) = ?readDaemonConfig(s)
    if dc.call_audit.isSome and dc.call_audit.get.evidence.isSome:
      let e = dc.call_audit.get.evidence.get
      return sessionEvidenceKeys(s, e.secret_key_file, e.kid)
    sessionEvidenceKeys(s)

  proc kidOpt(c: Cli): Result[seq[byte], Fail] =
    ## [G397; I41] `--kid KID`: text, or `hex:` and hex digits, as
    ## `lcn-pkg sign --kid` takes it, so the operator passes the value the
    ## producer signed with.
    let v = c.opt("kid")
    if v.isNone:
      return err(usage("--kid KID is required"))
    if v.get.startsWith("hex:"):
      return hex.fromHex(v.get[4 .. ^1]).mapErr(
          proc(e: string): Fail =
            usage("--kid hex: takes hex digits: " & e)
        )
    ok(@(v.get.toOpenArrayByte(0, v.get.high)))

  proc keyOpt(c: Cli): Result[seq[byte], Fail] =
    ## [G397; IMPL] `--key HEX`: the public key's 96 hex digits, or `@FILE`
    ## holding them alone or as the `public key: <hex>` line `lcn-pkg keygen`
    ## prints; surrounding whitespace is ignored and nothing else is taken.
    const Line = "public key:"
    let v = c.opt("key")
    if v.isNone:
      return err(usage("--key HEX is required"))
    var text = v.get
    if text.startsWith("@"):
      try:
        text = readFile(text[1 .. ^1])
      except IOError as e:
        return err(fail(ExitUsage, text[1 .. ^1] & ": " & e.msg))
    text = text.strip
    if text.startsWith(Line):
      text = text[Line.len .. ^1].strip
    let key = hex.fromHex(text)
    if key.isErr or key.get.len != 48:
      return err(
        fail(
          ExitUsage,
          "--key: a public key is 96 hex digits (48 bytes), alone or as lcn-pkg keygen's \"public key:\" line",
        )
      )
    ok(key.get)

  proc trustCommit(
      s: Session, cur: TrustFileState, next: LcnPackageTrust
  ): Result[TrustChange, Fail] =
    ## [G397] Every writer's last step: logosd's checks, the unchanged rule.
    let keys = trustEvidenceKeys(s, [cur.file, next]).valueOr:
      return err(fail(ExitUsage, "the evidence keys: " & error))
    commitTrust(s, cur, next, keys).mapErr(
      proc(e: string): Fail =
        fail(ExitUsage, e)
    )

  proc trustWritten(
      s: Session, command: string, ch: TrustChange, what: string, extra: JsonNode
  ): Done =
    ## [G397; Q16] A writer's answer: the revision written, or unchanged.
    let rev = $ch.state.file.revision
    var j = %*{"revision": ch.state.file.revision, "changed": ch.changed}
    for k, v in extra.pairs:
      j[k] = v
    let text =
      if ch.changed:
        "trust revision " & rev & ": " & what & "; it applies at the next start"
      else:
        "unchanged at trust revision " & rev & ": nothing was written"
    s.offline(command, j, text)

  proc cmdTrust(c: Cli, s: Session): Result[Done, Fail] =
    let sub = ?c.arg(1, "a trust command")
    case sub
    of "show":
      let t = readTrust(s).valueOr:
        return err(fail(ExitUsage, error))
      let mark = readMark(s).valueOr:
        return err(fail(ExitUsage, error))
      # [G397] The file is decoded without the rules, so a refused one shows,
      # with the reason logosd's start would give.
      let refusal = block:
        let keys = trustEvidenceKeys(s, [t.file])
        if keys.isErr:
          Opt.some("the evidence keys: " & keys.error)
        else:
          let v = validateTrust(t.file, keys.get)
          if v.isErr:
            Opt.some(v.error)
          else:
            Opt.none(string)
      # [G396] A start applies the rules before continuity, so a file they
      # refuse never reaches it.
      let continuity = block:
        let d = decide(t, mark)
        if refusal.isSome:
          "not reached: a start refuses the file before continuity (see refusal)"
        elif d.isErr:
          "refused: " & d.error
        elif d.get == cAccept:
          "accepted (the revision in use)"
        else:
          "accepted at the next start (a higher revision)"
      var j = trustJson(t.file)
      j["file"] = %t.present
      j["continuity"] = %continuity
      if refusal.isSome:
        j["refusal"] = %refusal.get
      if mark.isSome:
        j["mark"] = %*{
          "revision": mark.get.revision, "digest": toHex(mark.get.digest).toLowerAscii
        }
      var rows = @[
        @[
          "revision",
          $t.file.revision & (if t.present: "" else: " (the floor; no file)"),
        ]
      ]
      rows.add(trustRows(t.file))
      rows.add(@["mark", (if mark.isSome: $mark.get.revision else: "none")])
      rows.add(@["continuity", continuity])
      if refusal.isSome:
        rows.add(@["refusal", refusal.get])
      var text = table(["FIELD", "VALUE"], rows)
      if t.file.signing.anchors.len > 0:
        text.add("\n\n" & anchorsTable(t.file))
      ok(s.offline("trust show", j, text))
    of "anchor":
      let op = ?c.arg(2, "add, remove, add-names or remove-names")
      if op notin ["add", "remove", "add-names", "remove-names"]:
        return err(usage("unknown trust anchor command " & op))
      let kid = ?c.kidOpt
      let names =
        if c.args.len > 3:
          c.args[3 .. ^1]
        else:
          newSeq[string]()
      var key: seq[byte]
      if op == "add":
        key = ?c.keyOpt
      if op == "remove" and names.len > 0:
        return
          err(usage("trust anchor remove takes no NAME; remove-names removes names"))
      if op != "remove" and names.len == 0:
        return err(usage("trust anchor " & op & " needs at least one NAME"))
      var lock = ?locked(s)
      defer:
        lock.release()
      let cur = readTrust(s).valueOr:
        return err(fail(ExitUsage, error))
      let next =
        case op
        of "add":
          cur.file.withAnchor(
            LcnTrustAnchor(
              kid: kid,
              public_key: key,
              packages: names,
              development: "development" in c.flags,
            )
          )
        of "remove":
          cur.file.withoutAnchor(kid)
        of "add-names":
          cur.file.withNames(kid, names)
        else:
          cur.file.withoutNames(kid, names)
      let f = next.valueOr:
        return err(fail(ExitUsage, error))
      let ch = ?trustCommit(s, cur, f)
      let what =
        case op
        of "add": "anchor added"
        of "remove": "anchor removed"
        of "add-names": "names added"
        else: "names removed"
      ok(
        s.trustWritten(
          "trust anchor " & op,
          ch,
          what & " (kid " & toHex(kid) & ")",
          %*{"kid": toHex(kid)},
        )
      )
    of "development":
      let v = ?c.arg(2, "on or off")
      if v notin ["on", "off"]:
        return err(usage("trust development takes on or off"))
      var lock = ?locked(s)
      defer:
        lock.release()
      let cur = readTrust(s).valueOr:
        return err(fail(ExitUsage, error))
      let ch = ?trustCommit(s, cur, cur.file.withDevelopment(v == "on"))
      # [G137] The anchors the file marks `development`: those that enter or
      # leave force with a change, and are in or out of force without one.
      var marked = 0
      for a in ch.state.file.signing.anchors:
        if a.development:
          inc marked
      let anchors =
        $marked & " development anchor" & (if marked == 1: " " else: "s ") &
        (if v == "on": "enter" else: "leave") & (if marked == 1: "s" else: "") & " force"
      ok(
        s.trustWritten(
          "trust development",
          ch,
          "development switch " & v & ", " & anchors,
          %*{"development": ch.state.file.development, "development_anchors": marked},
        )
      )
    of "reestablish":
      let rev = ?c.uintOpt("revision")
      if rev.isNone:
        return err(usage("trust reestablish needs --revision N"))
      var lock = ?locked(s)
      defer:
        lock.release()
      let cur = readTrust(s).valueOr:
        return err(fail(ExitUsage, error))
      let keys = trustEvidenceKeys(s, [cur.file]).valueOr:
        return err(fail(ExitUsage, "the evidence keys: " & error))
      let t = reestablish(s, rev.get, keys).valueOr:
        return err(fail(ExitUsage, error))
      ok(
        s.offline(
          "trust reestablish",
          %*{"revision": t.file.revision},
          "the mark records revision " & $t.file.revision,
        )
      )
    of "evidence-keys":
      let op = ?c.arg(2, "ls or rotate")
      case op
      of "ls":
        let xs = listEvidenceKeys(s.keysDir).valueOr:
          return err(fail(ExitUsage, error))
        let (j, text) = keysJson(xs, currentKid(s, xs))
        ok(s.offline("trust evidence-keys ls", %*{"keys": j}, text))
      of "rotate":
        var lock = ?locked(s)
        defer:
          lock.release()
        var (dc, _) = readDaemonConfig(s).valueOr:
          return err(fail(ExitUsage, error))
        let xs = listEvidenceKeys(s.keysDir).valueOr:
          return err(fail(ExitUsage, error))
        let cur = currentKid(s, xs)
        if cur.len == 0:
          return err(fail(ExitUsage, "no current evidence key"))
        let old = hex.fromHex(cur).valueOr:
          return err(fail(ExitUsage, error))
        let fresh = rotateEvidenceKey(s.keysDir, old, dc.runtime.runtime_instance_id).valueOr:
          return err(fail(ExitUsage, error))
        if dc.call_audit.isSome and dc.call_audit.get.evidence.isSome:
          var a = dc.call_audit.get
          var e = a.evidence.get
          e.kid = fresh.binding.kid
          e.secret_key_file = fresh.keyFile
          a.evidence = Opt.some(e)
          dc.call_audit = Opt.some(a)
          let bytes = dc.encode.valueOr:
            return err(fail(ExitUsage, error))
          writeAtomic(s.dir, DaemonConfigName, bytes).isOkOr:
            return err(fail(ExitUsage, error))
        let kid = toHex(fresh.binding.kid).toLowerAscii
        ok(
          s.offline(
            "trust evidence-keys rotate",
            %*{"kid": kid},
            "new evidence key " & kid & "; it applies at the next start",
          )
        )
      else:
        err(usage("unknown evidence-keys command " & op))
    else:
      err(usage("unknown trust command " & sub))

  # Remote trust (G408) -----------------------------------------------------------------

  func lowerHex(b: openArray[byte]): string =
    anchorName(b)

  proc recordJson(r: Enrollment): JsonNode =
    let k = keyOf(r)
    result = %*{
      "runtime": k.runtime,
      "profile": k.profile,
      "revision": revisionOf(r),
      "status": (if r.active: "active" else: "revoked"),
    }
    if r.active:
      result["anchor"] = %lowerHex(r.arm_Active.trust_anchor)
      var keys = newJArray()
      for key in keysOf(r):
        keys.add(%lowerHex(key))
      result["keys"] = keys

  proc recordRow(r: Enrollment, note = ""): seq[string] =
    let k = keyOf(r)
    @[
      k.runtime,
      k.profile,
      $revisionOf(r),
      (if r.active: "active" else: "revoked") & note,
      (if r.active: lowerHex(r.arm_Active.trust_anchor) else: ""),
      (if r.active: $keysOf(r).len else: ""),
    ]

  proc linesJson(xs: openArray[string]): JsonNode =
    result = newJArray()
    for x in xs:
      result.add(%x)

  proc reportText(report, conflicts: openArray[string]): string =
    ## [G324 extended] The loader report, as logosd logs it at its start.
    for x in conflicts:
      result.add("\nremote-trust-report: " & x)
    for x in report:
      result.add("\nremote-trust-report: " & x)

  func profileArg(p: string): string =
    ## Shorthand names (`tls-tcp`, `open-tls-tcp`, `quic`, `open-quic`) expand
    ## to their full `logos.remote.*` profile identifiers.
    case p
    of "tls-tcp":
      TlsTcpProfile
    of "open-tls-tcp":
      TlsOpenTcpProfile
    of "quic":
      "logos.remote.quic"
    of "open-quic":
      "logos.remote.open.quic"
    else:
      if p.startsWith("logos.remote."):
        p
      else:
        "logos.remote." & p

  proc remoteWritten(
      s: Session,
      command: string,
      ch: RemoteChange,
      what: string,
      extra: JsonNode,
      after = "",
  ): Done =
    ## [G408] A writer's answer: the revision written, or unchanged, and the
    ## loader report of the input it leaves.
    let rev = $ch.state.file.revision
    var j = %*{
      "revision": ch.state.file.revision,
      "changed": ch.changed,
      "report": linesJson(ch.report),
      "conflicts": linesJson(ch.conflicts),
    }
    for k, v in extra.pairs:
      j[k] = v
    var text =
      if ch.changed:
        "remote trust revision " & rev & ": " & what & "; " & AppliesAtNextStart & after
      else:
        "unchanged at remote trust revision " & rev & ": nothing was written"
    text.add(reportText(ch.report, ch.conflicts))
    s.offline(command, j, text)

  proc remoteCurrent(s: Session): Result[RemoteTrustState, Fail] =
    let t = readRemoteTrust(s).valueOr:
      return err(fail(ExitUsage, error))
    if t.isNone:
      return err(
        fail(
          ExitUsage, "there is no " & RemoteTrustFile & "; remote trust init makes one"
        )
      )
    ok(t.get)

  proc remoteCommit(
      s: Session, cur: RemoteTrustState, next: Result[LcnRemoteTrust, string]
  ): Result[RemoteChange, Fail] =
    let f = next.valueOr:
      return err(fail(ExitUsage, error))
    commitRemoteTrust(s, cur, f).mapErr(
      proc(e: string): Fail =
        fail(ExitUsage, e)
    )

  proc readDer(path: string): Result[seq[byte], Fail] =
    let bytes = readBounded(path, MaxRemoteTrustBytes).valueOr:
      return err(fail(ExitUsage, path & ": " & error))
    if bytes.isNone:
      return err(fail(ExitUsage, path & ": no such file"))
    ok(bytes.get)

  proc idOpt(c: Cli): Result[Opt[seq[byte]], Fail] =
    let v = c.opt("id")
    if v.isNone:
      return ok(Opt.none(seq[byte]))
    let id = hex.fromHex(v.get).valueOr:
      return err(usage("--id takes hex digits: " & error))
    if id.len notin 1 .. 128:
      return err(usage("--id is 1 to 128 bytes"))
    ok(Opt.some(id))

  proc cmdRemoteTrust(c: Cli, s: Session): Result[Done, Fail] =
    let sub = ?c.arg(2, "a remote trust command")
    case sub
    of "init":
      var lock = ?locked(s)
      defer:
        lock.release()
      let t = initRemoteTrust(s).valueOr:
        return err(fail(ExitUsage, error))
      ok(
        s.offline(
          "remote trust init",
          %*{"revision": t.file.revision},
          "remote trust revision " & $t.file.revision &
            ": an empty remote trust input and its mark; logosd reads them only with " &
            "remote.enabled, and " & AppliesAtNextStart,
        )
      )
    of "show":
      let t = readRemoteTrust(s).valueOr:
        return err(fail(ExitUsage, error))
      let mark = readRemoteMark(s).valueOr:
        return err(fail(ExitUsage, error))
      var j = %*{"file": t.isSome}
      var rows: seq[seq[string]]
      if mark.isSome:
        j["mark"] =
          %*{"revision": mark.get.revision, "digest": lowerHex(mark.get.digest)}
      if t.isNone:
        rows.add(@["file", "none (remote trust init makes one)"])
        rows.add(@["mark", (if mark.isSome: $mark.get.revision else: "none")])
        return ok(s.offline("remote trust show", j, table(["FIELD", "VALUE"], rows)))
      let f = t.get.file
      j["revision"] = %f.revision
      j["digest"] = %lowerHex(t.get.digest)
      # [G408] Decoded without the rules, so a refused input shows, with the
      # reason logosd's start would give.
      let v = validateRemoteTrust(f, mark)
      let (continuity, refusal) =
        if v.isErr:
          ("refused", Opt.some(v.error))
        elif mark.isNone:
          ("refused", Opt.some(RemoteNotEstablished))
        elif v.get.advance:
          ("accepted at the next start (a higher revision)", Opt.none(string))
        else:
          ("accepted (the revision in use)", Opt.none(string))
      j["continuity"] = %continuity
      if refusal.isSome:
        j["refusal"] = %refusal.get
      var anchors = newJArray()
      var anchorRows: seq[seq[string]]
      for a in f.anchors:
        let problems = directAnchorProblems(a.certificate)
        anchors.add(
          %*{
            "id": lowerHex(a.id),
            "certificate_bytes": a.certificate.len,
            "problems": linesJson(problems),
          }
        )
        anchorRows.add(
          @[
            lowerHex(a.id),
            $a.certificate.len,
            (if problems.len == 0: "direct anchor"
            else: problems.join("; ")),
          ]
        )
      j["anchors"] = anchors
      var records = newJArray()
      var recordRows: seq[seq[string]]
      for r in f.enrollments:
        records.add(recordJson(r))
        recordRows.add(recordRow(r))
      j["enrollments"] = records
      rows.add(@["revision", $f.revision])
      rows.add(@["mark", (if mark.isSome: $mark.get.revision else: "none")])
      rows.add(@["continuity", continuity])
      if refusal.isSome:
        rows.add(@["refusal", refusal.get])
      var text = table(["FIELD", "VALUE"], rows)
      if anchorRows.len > 0:
        text.add("\n\n" & table(["ANCHOR", "BYTES", "CHECK"], anchorRows))
      if recordRows.len > 0:
        text.add(
          "\n\n" &
            table(
              ["RUNTIME", "PROFILE", "REVISION", "STATUS", "ANCHOR", "KEYS"], recordRows
            )
        )
      if v.isOk:
        j["report"] = linesJson(v.get.report)
        j["conflicts"] = linesJson(v.get.conflicts)
        text.add(reportText(v.get.report, v.get.conflicts))
      ok(s.offline("remote trust show", j, text))
    of "reestablish":
      let rev = ?c.uintOpt("revision")
      if rev.isNone:
        return err(usage("remote trust reestablish needs --revision N"))
      var lock = ?locked(s)
      defer:
        lock.release()
      let st = reestablishRemote(s, rev.get).valueOr:
        return err(fail(ExitUsage, error))
      ok(
        s.offline(
          "remote trust reestablish",
          %*{"revision": st.accepted.revision, "report": linesJson(st.report)},
          "the remote trust mark records revision " & $st.accepted.revision & "; " &
            AppliesAtNextStart & reportText(st.report, []),
        )
      )
    of "anchor":
      let op = ?c.arg(3, "add or remove")
      case op
      of "add":
        let path = ?c.arg(4, "the anchor's DER certificate file")
        let der = ?readDer(path)
        let id = (?c.idOpt).get(anchorIdOf(der))
        var lock = ?locked(s)
        defer:
          lock.release()
        let cur = ?remoteCurrent(s)
        let ch = ?remoteCommit(
          s, cur, cur.file.withRemoteAnchor(LcnRemoteAnchor(id: id, certificate: der))
        )
        ok(
          s.remoteWritten(
            "remote trust anchor add",
            ch,
            "anchor " & lowerHex(id) & " added",
            %*{"id": lowerHex(id)},
          )
        )
      of "remove":
        let id = (?c.idOpt).valueOr:
          return err(usage("remote trust anchor remove needs --id HEX"))
        var lock = ?locked(s)
        defer:
          lock.release()
        let cur = ?remoteCurrent(s)
        let ch = ?remoteCommit(s, cur, cur.file.withoutRemoteAnchor(id))
        ok(
          s.remoteWritten(
            "remote trust anchor remove",
            ch,
            "anchor " & lowerHex(id) & " withdrawn",
            %*{"id": lowerHex(id)},
          )
        )
      else:
        err(usage("unknown remote trust anchor command " & op))
    of "enroll":
      let op = ?c.arg(3, "add or revoke")
      case op
      of "add":
        let spec = ?c.arg(4, "the record, @FILE")
        let bytes = ?readValue(spec)
        let rec = Enrollment.decode(bytes).valueOr:
          return
            err(fail(ExitUsage, spec[1 .. ^1] & " is not a trust_record: " & error))
        var lock = ?locked(s)
        defer:
          lock.release()
        let cur = ?remoteCurrent(s)
        let ch = ?remoteCommit(s, cur, cur.file.withEnrollment(rec))
        ok(
          s.remoteWritten(
            "remote trust enroll add",
            ch,
            $keyOf(rec) & " enrolled at revision " & $revisionOf(rec),
            %*{"record": recordJson(rec)},
          )
        )
      of "revoke":
        let runtime = ?c.arg(4, "the Runtime id")
        let profile = profileArg(c.opt("profile").get(TlsTcpProfile))
        var lock = ?locked(s)
        defer:
          lock.release()
        let cur = ?remoteCurrent(s)
        let ch = ?remoteCommit(s, cur, cur.file.withRevocation(runtime, profile))
        ok(
          s.remoteWritten(
            "remote trust enroll revoke",
            ch,
            "Runtime " & runtime & " (" & profile & ") revoked",
            %*{"runtime": runtime, "profile": profile},
            after = "; " & RevokeCloses,
          )
        )
      else:
        err(usage("unknown remote trust enroll command " & op))
    of "import":
      let spec = ?c.arg(3, "the peer file, @FILE")
      let bytes = ?readValue(spec)
      let peer = decodePeer(bytes).valueOr:
        return err(fail(ExitUsage, spec[1 .. ^1] & ": " & error))
      let nodeOpt = c.opt("node")
      let addrOpt = c.opt("address")
      let admListenerOpt = c.opt("admission-listener")
      let admProviderOpt = c.opt("admission-provider")
      if nodeOpt.isSome != addrOpt.isSome:
        return err(
          usage(
            "remote trust import needs --node NAME and --address HOST:PORT together"
          )
        )
      if admListenerOpt.isSome != admProviderOpt.isSome:
        return err(
          usage(
            "remote trust import needs --admission-listener HOST:PORT and --admission-provider ID together"
          )
        )
      if admListenerOpt.isSome and nodeOpt.isNone:
        return err(
          usage(
            "remote trust import --admission-listener/--admission-provider requires --node and --address"
          )
        )
      var nodeName, nodeHost = ""
      var nodePort = 0'u16
      var nodeProfile = TlsTcpProfile
      var nodeAdm = Opt.none(RemoteNodeAdmission)
      if nodeOpt.isSome:
        nodeName = nodeOpt.get
        if nodeName == "local":
          return err(fail(ExitUsage, "node name \"local\" is reserved"))
        if not isRemoteNodeName(nodeName):
          return err(
            fail(
              ExitUsage,
              "node name \"" & nodeName &
                "\" must be lowercase letters, digits and '-' (starting with a letter)",
            )
          )
        let hp = parseHostPort(addrOpt.get).valueOr:
          return err(fail(ExitUsage, "--address " & addrOpt.get & ": " & error))
        nodeHost = hp[0]
        nodePort = hp[1]
        nodeProfile = keyOf(peer.enrollment).profile
        if nodeProfile notin [TlsTcpProfile, TlsOpenTcpProfile]:
          return err(
            fail(
              ExitUsage,
              "remote trust import --node supports only " & TlsTcpProfile & " and " &
                TlsOpenTcpProfile & " peers",
            )
          )
        if nodeProfile == TlsOpenTcpProfile:
          if admListenerOpt.isNone:
            return err(
              fail(
                ExitUsage,
                "remote trust import --node for " & TlsOpenTcpProfile &
                  " requires --admission-listener HOST:PORT and --admission-provider ID",
              )
            )
          let ahp = parseHostPort(admListenerOpt.get).valueOr:
            return err(
              fail(
                ExitUsage, "--admission-listener " & admListenerOpt.get & ": " & error
              )
            )
          nodeAdm = Opt.some(
            RemoteNodeAdmission(
              host: ahp[0], port: ahp[1], provider: admProviderOpt.get
            )
          )
        elif admListenerOpt.isSome:
          return err(
            fail(
              ExitUsage,
              "--admission-listener/--admission-provider is only valid for " &
                TlsOpenTcpProfile & " peers",
            )
          )
      var lock = ?locked(s)
      defer:
        lock.release()
      let cur = ?remoteCurrent(s)
      let ch = ?remoteCommit(s, cur, cur.file.withPeer(peer))
      let peerRuntime = keyOf(peer.enrollment).runtime
      var j = %*{"id": lowerHex(peer.anchor.id), "record": recordJson(peer.enrollment)}
      var text =
        "anchor " & lowerHex(peer.anchor.id) & " and " & $keyOf(peer.enrollment) &
        " at revision " & $revisionOf(peer.enrollment) & " imported"
      if nodeOpt.isSome:
        proc addNodeToConfig(): Result[void, string] =
          let (curDc, _) = ?readDaemonConfig(s)
          let updated = ?withRemoteNode(
            curDc, nodeName, peerRuntime, nodeHost, nodePort, nodeProfile, nodeAdm
          )
          let nextBytes = ?updated.encode
          let t = ?readTrust(s)
          let installDoc = ?validateModuleInstallStore(s)
          let groupDoc = ?validateHostGroupsStore(s)
          discard ?prepareDaemon(
            s,
            nextBytes,
            t,
            hooksBuild = true,
            exe = getAppFilename(),
            pmCompanion = true,
            installs = installDoc.entries,
            groupAdmissions = groupDoc.admissions,
          )
          writeAtomic(s.dir, DaemonConfigName, nextBytes)

        let added = addNodeToConfig()
        if added.isErr:
          return err(
            fail(
              ExitUsage,
              "remote trust import succeeded (revision " & $ch.state.file.revision &
                "), but adding node \"" & nodeName & "\" to daemon-config failed (" &
                added.error &
                "): the node entry is missing from daemon-config; add it under " &
                "remote.nodes with `logosctl daemon config get` and `logosctl daemon config set`",
            )
          )
        j["node"] = %*{
          "name": nodeName,
          "runtime": peerRuntime,
          "host": nodeHost,
          "port": int(nodePort),
        }
        text.add(
          "; node " & nodeName & " (" & nodeHost & ":" & $nodePort &
            ") added to daemon-config"
        )
      ok(s.remoteWritten("remote trust import", ch, text, j))
    else:
      err(usage("unknown remote trust command " & sub))

  # Remote credential (G409) --------------------------------------------------------------

  proc isoTime(t: int64): string =
    try:
      fromUnix(t).utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'")
    except CatchableError:
      $t

  proc credentialJson(i: CredentialInfo): JsonNode =
    %*{
      "runtime": keyOf(i.peer.enrollment).runtime,
      "revision": i.revisionOf,
      "certificate_sha256": lowerHex(i.certificateSha256),
      "anchor_id": lowerHex(i.anchorId),
      "spki": lowerHex(i.spki),
      "certificate": lowerHex(i.certificate),
      "not_before": isoTime(i.notBefore),
      "not_after": isoTime(i.notAfter),
      "peer_file": i.peerFile,
    }

  proc credentialRows(i: CredentialInfo, what: string): seq[seq[string]] =
    @[
      @[what, i.dir],
      @["runtime", keyOf(i.peer.enrollment).runtime],
      @["enrollment revision", $i.revisionOf],
      @["certificate sha-256", lowerHex(i.certificateSha256)],
      @["anchor id", lowerHex(i.anchorId)],
      @["key (spki)", lowerHex(i.spki)],
      @["valid", isoTime(i.notBefore) & " to " & isoTime(i.notAfter)],
      @["peer file", i.peerFile],
    ]

  proc daysOpt(c: Cli): Result[int, Fail] =
    let v = c.opt("days")
    if v.isNone:
      return ok(DefaultValidityDays)
    let n =
      try:
        parseInt(v.get)
      except ValueError:
        return err(usage("--days takes a number of days"))
    if n notin 1 .. MaxValidityDays:
      return err(usage("--days is 1 to " & $MaxValidityDays))
    ok(n)

  proc cmdRemoteCredential(c: Cli, s: Session): Result[Done, Fail] =
    let sub = ?c.arg(2, "new, show or rotate")
    case sub
    of "new", "rotate":
      let days = ?daysOpt(c)
      let profOpt = c.opt("profile")
      let prof =
        if profOpt.isSome:
          profileArg(profOpt.get)
        elif sub == "new":
          TlsTcpProfile
        else:
          ""
      if prof.len > 0 and prof notin [TlsTcpProfile, TlsOpenTcpProfile]:
        return err(
          usage(
            "--profile must be tls-tcp or open-tls-tcp (or full logos.remote.* name)"
          )
        )
      var lock = ?locked(s)
      defer:
        lock.release()
      let (dc, _) = readDaemonConfig(s).valueOr:
        return err(fail(ExitUsage, error))
      let runtime = dc.runtime.runtime_instance_id
      let made = (
        if sub == "new":
          newCredential(s, runtime, days, prof)
        else:
          rotateCredential(s, runtime, days, prof)
      ).valueOr:
        return err(fail(ExitUsage, error))
      let give =
        "give each peer " & made.peerFile &
        " (logosctl remote trust import @peer.cbor there)"
      let text =
        if sub == "new":
          "a TLS credential for Runtime " & runtime & ", enrolled at revision 1; " & give &
            "; logosd uses it at its next start with remote.enabled"
        else:
          "the next TLS credential, enrolled at revision " & $made.revisionOf &
            " with the new key alone, is in remote/" & NextCredentialName & "; " & give &
            "; logosd takes it up at its next start with remote.enabled. A rotation " &
            "is a cutover: connections with a peer fail until it holds the new record"
      ok(
        s.offline(
          "remote credential " & sub,
          credentialJson(made),
          text & "\n" & table(["FIELD", "VALUE"], credentialRows(made, "credential")),
        )
      )
    of "show":
      let cur = currentCredential(s).valueOr:
        return err(fail(ExitUsage, error))
      let next = pendingCredential(s).valueOr:
        return err(fail(ExitUsage, error))
      let count = readHolderCount(s).valueOr:
        return err(fail(ExitUsage, error))
      var j = %*{"credential": nil, "pending": nil, "key_holder": nil}
      var rows: seq[seq[string]]
      if cur.isSome:
        j["credential"] = credentialJson(cur.get)
        rows.add(credentialRows(cur.get, "credential"))
      else:
        rows.add(@["credential", "none (remote credential new makes one)"])
      if next.isSome:
        j["pending"] = credentialJson(next.get)
        rows.add(credentialRows(next.get, "pending rotation"))
      if count.isSome:
        j["key_holder"] = %*{"signed": count.get.signed, "refused": count.get.refused}
        rows.add(
          @[
            "key holder",
            $count.get.signed & " signed, " & $count.get.refused & " refused",
          ]
        )
      ok(s.offline("remote credential show", j, table(["FIELD", "VALUE"], rows)))
    else:
      err(usage("unknown remote credential command " & sub))

  proc exposureJson(e: LcnRemoteExposureEntry): JsonNode =
    let a = addressOf(e.listener)
    var off = newJArray()
    for f in e.offOf:
      off.add(%($f))
    %*{
      "listener": (if a.isOk: a.get.addressText else: "0x" & toHex(e.listener)),
      "provider": (if e.provider.isSome: %e.provider.get
      else: newJNull()),
      "off": off,
      "by": e.by,
      "at_ms": e.at_ms,
      "configuration_entry": e.config.isSome,
    }

  proc exposureRow(e: LcnRemoteExposureEntry): seq[string] =
    let a = addressOf(e.listener)
    @[
      (if a.isOk: a.get.addressText else: "0x" & toHex(e.listener)),
      e.provider.get("-"),
      offText(e.offOf),
      $fromUnix(int64(e.at_ms div 1000)).utc,
      e.by,
    ]

  proc cmdRemoteExposure(c: Cli, s: Session): Result[Done, Fail] =
    ## [G412; Q4] The durable disables, offline.
    let sub = ?c.arg(2, "list or reset")
    case sub
    of "list":
      let entries = readExposure(s).valueOr:
        return err(fail(ExitUsage, error))
      var a = newJArray()
      var rows: seq[seq[string]]
      for e in entries:
        a.add(exposureJson(e))
        rows.add(exposureRow(e))
      let text =
        if rows.len == 0:
          "no durable disable: each record starts as the configuration has it"
        else:
          table(["LISTENER", "PROVIDER", "OFF", "SINCE", "BY"], rows)
      ok(s.offline("remote exposure list", %*{"entries": a}, text))
    of "reset":
      let all = "all" in c.flags
      let listener = c.opt("listener")
      let provider = c.opt("provider")
      if all == listener.isSome or (all and provider.isSome):
        return err(
          usage("remote exposure reset takes --listener ADDR [--provider ID], or --all")
        )
      var lock = ?locked(s)
      defer:
        lock.release()
      let removed = resetExposure(s, listener.get(""), provider.get(""), all).valueOr:
        return err(fail(ExitUsage, error))
      if removed.len == 0 and not all:
        return err(
          fail(
            ExitUsage,
            "no durable disable of " &
              (if provider.isSome: "the export of " & provider.get & " on "
              else: "") & listener.get,
          )
        )
      var a = newJArray()
      var rows: seq[seq[string]]
      for e in removed:
        a.add(exposureJson(e))
        rows.add(exposureRow(e))
      let text =
        "removed " & $removed.len & " durable disable" &
        (if removed.len == 1: "" else: "s") & "; " & AppliesAtNextStart & (
          if rows.len > 0:
          "\n" & table(["LISTENER", "PROVIDER", "OFF", "SINCE", "BY"], rows)
          else: ""
        )
      ok(s.offline("remote exposure reset", %*{"removed": a}, text))
    else:
      err(usage("unknown remote exposure command " & sub))

  proc cmdRemote(c: Cli, s: Session): Result[Done, Fail] =
    let sub = ?c.arg(1, "a remote command")
    case sub
    of "trust":
      cmdRemoteTrust(c, s)
    of "credential":
      cmdRemoteCredential(c, s)
    of "exposure":
      cmdRemoteExposure(c, s)
    else:
      err(usage("unknown remote command " & sub))

  # Call evidence ------------------------------------------------------------------------

  proc segmentsJson(xs: seq[SegmentSummary]): (JsonNode, string) =
    var a = newJArray()
    var rows: seq[seq[string]]
    for x in xs:
      let producer = if x.header.isSome: x.header.get.producer else: ""
      let kid =
        if x.header.isSome:
          toHex(x.header.get.kid).toLowerAscii
        else:
          ""
      let boot =
        if x.header.isSome:
          $x.header.get.boot
        else:
          ""
      a.add(
        %*{
          "segment": x.name,
          "first_seq": x.first,
          "end_seq": x.endSeq,
          "records": x.records,
          "gaps": x.gaps,
          "dropped": x.dropped,
          "producer": producer,
          "kid": kid,
          "boot": (if x.header.isSome: %x.header.get.boot else: newJNull()),
          "damaged": x.damaged,
        }
      )
      rows.add(
        @[
          x.name,
          $x.first,
          $x.endSeq,
          $x.records,
          $x.dropped & (if x.damaged: " (damaged tail)" else: ""),
          producer,
          kid,
          boot,
        ]
      )
    (
      a,
      table(
        [
          "SEGMENT", "FIRST_SEQ", "END_SEQ", "RECORDS", "DROPPED", "PRODUCER", "KID",
          "BOOT",
        ],
        rows,
      ),
    )

  proc writeStdout(data: openArray[byte]): Result[void, Fail] =
    try:
      if data.len > 0:
        if stdout.writeBuffer(unsafeAddr data[0], data.len) != data.len:
          return err(fail(ExitUsage, "stdout: a short write"))
      flushFile(stdout)
      ok()
    except IOError as e:
      err(fail(ExitUsage, "stdout: " & e.msg))

  proc cmdAudit(c: Cli, s: Session): Result[Done, Fail] =
    let sub = ?c.arg(1, "an audit command")
    if sub != "evidence":
      return err(usage("unknown audit command " & sub))
    let op = ?c.arg(2, "ls or export")
    case op
    of "ls":
      let xs = summarize(s.evidenceDir).valueOr:
        return err(fail(ExitUsage, error))
      let (j, text) = segmentsJson(xs)
      ok(s.offline("audit evidence ls", %*{"segments": j}, text))
    of "export":
      let seqNo = ?c.uintOpt("seq")
      if seqNo.isNone:
        return err(usage("audit evidence export needs --seq N"))
      let outPath = c.opt("out")
      if outPath.isNone and isTerminal(1):
        return err(
          fail(
            ExitUsage,
            "call evidence is not written to a terminal: use --out FILE or a pipe",
          )
        )
      let container = exportStored(s, seqNo.get).valueOr:
        return err(fail(ExitUsage, error.message))
      if outPath.isSome:
        ?writeOut(outPath.get, container)
        return ok(
          s.offline(
            "audit evidence export",
            %*{"seq": seqNo.get, "out": outPath.get, "bytes": container.len},
            "seq " & $seqNo.get & ": call evidence written to " & outPath.get,
          )
        )
      ?writeStdout(container)
      var d = s.offline("audit evidence export", newJNull(), "")
      d.raw = true
      ok(d)
    else:
      err(usage("unknown audit evidence command " & op))

  proc stateFail(e: StateError): Fail =
    fail(ExitUsage, e.message, code = $e.code)

  proc entriesJson(xs: seq[StateEntry]): (JsonNode, string) =
    var j = newJArray()
    var lines: seq[string] = @[]
    for x in xs:
      j.add(
        %*{
          "name": x.name,
          "holder": $x.holder,
          "instance": x.instance,
          "present": x.present,
          "link": x.link,
          "bytes": x.bytes,
          "files": x.files,
          "origin": x.origin,
          "moved": x.moved,
        }
      )
      var line = x.name & "  " & $x.holder
      if x.instance.len > 0:
        line.add(" " & x.instance)
      if x.present:
        line.add("  " & $x.bytes & " bytes in " & $x.files & " files")
        if x.link:
          line.add(" (a symbolic link)")
      else:
        line.add("  no directory")
      if x.origin.len > 0:
        line.add("  " & x.origin)
      if x.moved.len > 0:
        line.add("  " & x.moved)
      lines.add(line)
    (j, (if lines.len == 0: "no module state" else: lines.join("\n")))

  proc cmdState(c: Cli, s: Session): Result[Done, Fail] =
    ## [G143; I96 part 7c] Offline: the session's lock, then the store's.
    let sub = ?c.arg(1, "list or purge")
    case sub
    of "list":
      var lock = ?locked(s)
      defer:
        lock.release()
      let xs = listState(s.storeDir, s.modulesDir).valueOr:
        return err(stateFail(error))
      let (j, text) = entriesJson(xs)
      ok(s.offline("state list", %*{"entries": j}, text))
    of "purge":
      let assignment = c.opt("assignment")
      let instance =
        if c.args.len > 2:
          Opt.some(c.args[2])
        else:
          Opt.none(string)
      if instance.isSome == assignment.isSome:
        return err(usage("state purge needs an instance or --assignment A"))
      var lock = ?locked(s)
      defer:
        lock.release()
      let (dc, _) = readDaemonConfig(s).valueOr:
        return err(fail(ExitUsage, error))
      var configured: seq[string] = @[]
      for m in dc.modules.get(@[]):
        if m.state_assignment.isSome:
          configured.add(m.state_assignment.get)
      if "yes" notin c.flags:
        if not isTerminal(0):
          return
            err(fail(ExitUsage, "state purge deletes module state for good: add --yes"))
        let what =
          if instance.isSome:
            "the preserved state of retired instance " & instance.get
          else:
            "the state directory " & assignment.get
        say("logosctl: delete " & what & " for good? [y/N]")
        var answer = ""
        try:
          answer = stdin.readLine()
        except IOError:
          discard
        if answer.strip.toLowerAscii notin ["y", "yes"]:
          return err(fail(ExitUsage, "nothing purged"))
      let p = purgeState(s.storeDir, s.modulesDir, instance, assignment, configured).valueOr:
        return err(stateFail(error))
      let text =
        if p.removed:
          "purged " & p.dir & ": " & $p.bytes & " bytes in " & $p.files & " files"
        else:
          "nothing to purge: " & p.dir & " does not exist"
      ok(
        s.offline(
          "state purge",
          %*{
            "assignment": p.assignment,
            "dir": p.dir,
            "removed": p.removed,
            "bytes": p.bytes,
            "files": p.files,
          },
          text,
        )
      )
    else:
      err(usage("unknown state command " & sub))

  proc pinJson(e: LcnPackagePinEntry): JsonNode =
    %*{
      "module": e.module,
      "package": e.package,
      "version": e.version,
      "requested_by": {"uid": e.requested_by.uid, "pid": e.requested_by.pid},
      "recorded_at_ms": e.recorded_at_ms,
    }

  proc pinRow(e: LcnPackagePinEntry): seq[string] =
    @[
      e.module,
      e.package,
      e.version,
      $e.requested_by.uid,
      $e.requested_by.pid,
      $fromUnix(int64(e.recorded_at_ms div 1000)).utc,
    ]

  proc cmdPin(c: Cli, s: Session): Result[Done, Fail] =
    ## [5-8; RUNTIME l.3490] Offline runtime package pin administration under
    ## the session lock; edits `state/package-pins.cbor` and never touches
    ## existing Runtime instances.
    let sub = ?c.arg(1, "list or remove")
    case sub
    of "list":
      var lock = ?locked(s)
      defer:
        lock.release()
      let doc = readPackagePins(s).valueOr:
        return err(fail(ExitUsage, error))
      var a = newJArray()
      var rows: seq[seq[string]]
      for e in doc.pins:
        a.add(pinJson(e))
        rows.add(pinRow(e))
      let text =
        if rows.len == 0:
          "no runtime package pins (revision " & $doc.revision & ")"
        else:
          table(["MODULE", "PACKAGE", "VERSION", "UID", "PID", "RECORDED"], rows)
      ok(s.offline("pin list", %*{"revision": doc.revision, "pins": a}, text))
    of "remove":
      let module = ?c.arg(2, "MODULE")
      var lock = ?locked(s)
      defer:
        lock.release()
      let removed = removePackagePin(s, module).valueOr:
        return err(fail(ExitUsage, error))
      if removed.isNone:
        return err(fail(ExitUsage, "no runtime package pin for module " & module))
      let e = removed.get
      let text =
        "removed runtime package pin for " & e.module & " (" & e.package & "@" &
        e.version & "); existing instances are unchanged; " & AppliesAtNextStart
      ok(s.offline("pin remove", %*{"removed": pinJson(e)}, text))
    else:
      err(usage("unknown pin command " & sub))

  # Main --------------------------------------------------------------------------------

  proc parse(): Result[Cli, Fail] =
    var c = Cli(timeoutMs: DefaultTimeoutMs)
    var p = initOptParser(commandLineParams(), longNoVal = @NoValue)
    while true:
      p.next()
      case p.kind
      of cmdEnd:
        break
      of cmdLongOption, cmdShortOption:
        if p.key in NoValue:
          c.flags.incl(p.key)
        elif p.val.len == 0:
          return err(usage("--" & p.key & " takes a value"))
        else:
          c.opts.mgetOrPut(p.key, @[]).add(p.val)
      of cmdArgument:
        c.args.add(p.key)
    if "json" in c.flags and "text" in c.flags:
      return err(usage("--json and --text exclude each other"))
    c.json = "json" in c.flags or ("text" notin c.flags and not isTerminal(1))
    let sd = c.opt("session-dir")
    if sd.isSome:
      c.sessionFlag = sd.get
    # [G560] A duration, as `--for` takes: a bare number is milliseconds.
    let t = c.opt("timeout")
    if t.isSome:
      c.timeoutMs = int(?durationMs("timeout", t.get, 3_600_000'u64))
    ok(c)

  # [IMPL] Every result and failure line through `terminalSafe`, as lcn_call's
  # (`cli/present.nim`): JSON and diagnostic notation leave DEL and C1 raw. A
  # text line also through `textSafe`, for the C0 controls (ESC) a renderer or a
  # message left raw; a failure's message from the Runtime or logosd has its
  # newlines escaped too (`ctlFailureLine`).
  proc emit(c: Cli, d: Done) =
    if d.raw:
      return
    if c.json:
      show(
        terminalSafe(
          $envelope(d.deployment, d.command, true, requestKey = d.requestKey).withResult(
            d.result
          )
        )
      )
    else:
      if d.deployment == "non-production":
        show("NON-PRODUCTION deployment: the development switch is on")
      if d.text.len > 0:
        show(textSafe(d.text))

  proc emitFail(c: Cli, command, deployment: string, f: Fail) =
    if c.json:
      show(
        terminalSafe(
          $envelope(deployment, command, false, f.code, f.message, f.requestKey)
            .withResult(f.result)
        )
      )
    else:
      if deployment == "non-production":
        say("NON-PRODUCTION deployment: the development switch is on")
      say(ctlFailureLine(f.code, f.message, f.external))

  proc guardHeld(c: Cli, s: Session): Result[void, Fail] =
    ## [G1034; Fable, basecamp-app-upgrade.md, "The logosctl refusal"]
    ## `package remove|update PACKAGE VERSION` refuses a version a durable
    ## package pin or an instance's retained selection names: what selects it
    ## would fail at its next start. A guard, not a boundary: `--even-if-held`
    ## skips it, and a raw `call package_manager remove_package` never meets it
    ## (DEPLOYMENT.md §15).
    let (package, version) = (c.args[2], c.args[3])
    var cl = ?connect(s, c)
    defer:
      cl.close()
    let res = ?cl.heldPackages()
    for h in res.packages:
      if h.package == package and h.version == version:
        var by: seq[string]
        for m in h.pins:
          by.add("the pin of " & m)
        for i in h.instances:
          by.add("instance " & i)
        let shown =
          if by.len > 6:
            by[0 ..< 6].join(", ") & " and " & $(by.len - 6) & " more"
          else:
            by.join(", ")
        return err(
          fail(
            ExitRc,
            package & " " & version & " is held by " & shown &
              ": what it selects would fail at its next start. Retire the " &
              "instances and clear the pins first, or pass --even-if-held",
            "held",
          )
        )
    ok()

  proc main(): int =
    # [G795] Off before anything else. Only `daemon start` keeps the hard limit,
    # for the logosd it starts (`cmdDaemonStart`).
    holdCoreDumps().isOkOr:
      say("logosctl: " & error)
    let c = parse().valueOr:
      say("logosctl: " & error.message)
      return error.exit
    if c.args.len < 2 or c.args[0] != "daemon" or c.args[1] != "start":
      settleCoreDumps(allow = false).isOkOr:
        say("logosctl: " & error)
    if "version" in c.flags or (c.args.len > 0 and c.args[0] == "version"):
      show("logosctl " & lcnVersion)
      return ExitOk
    if "help" in c.flags or c.args.len == 0:
      show(Usage)
      return (if c.args.len == 0 and "help" notin c.flags: ExitUsage else: ExitOk)
    let s = resolveSession(c.sessionFlag).valueOr:
      c.emitFail(c.args[0], "unknown", fail(ExitUsage, error))
      return ExitUsage
    let command = c.args.join(" ")
    if c.args[0] in
        ["call", "describe", "subscribe", "events", "package", "catalog", "grant"]:
      if c.args[0] == "package" and c.args.len == 4 and c.args[1] in [
        "remove", "update"
      ] and "even-if-held" notin c.flags:
        let g = guardHeld(c, s)
        if g.isErr:
          c.emitFail(command, "unknown", g.error)
          return g.error.exit
      let r = cmdLaunch(c, s)
      if r.isErr:
        if r.error.exit != ExitInterrupted:
          c.emitFail(command, "unknown", r.error)
        return r.error.exit
      return r.get
    let r =
      case c.args[0]
      of "init":
        cmdInit(c, s)
      of "trust":
        cmdTrust(c, s)
      of "remote":
        cmdRemote(c, s)
      of "audit":
        cmdAudit(c, s)
      of "state":
        cmdState(c, s)
      of "pin":
        cmdPin(c, s)
      of "group":
        if c.args.len > 1 and c.args[1] == "remove" and "offline" in c.flags:
          cmdGroupRemoveOffline(c, s)
        else:
          online(c, s)
      of "daemon":
        if c.args.len > 1 and c.args[1] == "config":
          cmdDaemonConfig(c, s)
        elif c.args.len > 1 and c.args[1] == "stop":
          online(c, s)
        elif c.args.len > 1 and c.args[1] == "start":
          cmdDaemonStart(c, s)
        else:
          Result[Done, Fail].err(usage("unknown daemon command"))
      else:
        online(c, s)
    if r.isErr:
      let deployment =
        if c.args[0] in ["init", "trust", "remote", "audit", "state", "pin"] or
            (c.args[0] == "daemon" and c.args.len > 1 and c.args[1] == "start"):
          # [G560; D27] A failed start names the session's deployment too.
          offlineDeployment(s)
        else:
          "unknown"
      c.emitFail(command, deployment, r.error)
      return r.error.exit
    c.emit(r.get)
    ExitOk

else:
  proc main(): int =
    if "version" in commandLineParams():
      show("logosctl " & lcnVersion)
      return 0
    say("logosctl: not supported on this platform (logosd's socket needs unix-stream)")
    2

when isMainModule:
  # [IMPL] Not `quit`: it saturates at `high(int8)` on POSIX (Nim's system.nim),
  # so 130 would leave as 127. exit(3) keeps the low 8 bits and still runs the
  # exit procedures and flushes stdio.
  proc cExit(code: cint) {.importc: "exit", header: "<stdlib.h>", noreturn.}
  cExit(cint(main()))

{.pop.}
