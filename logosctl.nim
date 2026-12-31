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
## read-only, while logosd runs or not (G301; DAEMON.md §9). `state list`,
## `state show` and `state purge` read the Runtime's store under the session's
## lock and then the store's; `show` prints what it holds of the live instances,
## and a purge removes a retired instance's preserved state (G143, I96 part 7c,
## core's I245; DAEMON.md §11).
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
## | 2 | no daemon, busy, or the outcome unknown; `daemon stop --wait`: logosd had not ended when the time was up; `daemon start`: logosd did not answer in time (it still runs) or ended otherwise |
## | 4 | the Runtime Control call failed: its code and message; `daemon start --wait-ready`: a start list instance failed (logosd still runs) |
## | 5 | `call`: the provider's error channel answered (G349) |
## | 6 | a stream `lcn_call` ended (N-2c) |
## | 130 | interrupted |

{.push raises: [].}

import std/[algorithm, json, os, sequtils, sets, strutils, sysrand, tables]
import results
import logos_core/coredumps
import logos_core/utf8codepage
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
      builders, compose, credential, ctlhelpers, ctloptions, ctlwire, evexport, evkey,
      evstore, hostgroups, interfacenotes, moduleinstall, packagepins, remoteexposure,
      remotetrust, render, scopenotes, session, sessioninit, signsvc, stateshow,
      trustfile,
    ]
  import ./logos_daemon/cli/[cli_types, daemonstart, launcher, startwait]
  from ./logos_daemon/config import longestExitMs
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
       logosctl --help | --version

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
         [--permission NAME[=@FILE|=CBOR_HEX|=SPEC]]...
  module clear-install MODULE [--instance I]
  module install-config [MODULE]
  module grant-provider CONSUMER PROVIDER [--describe-provider] [--action ACT]... [--contract HEX]...
  module start|stop MODULE [--instance I | --provider P] [--if-revision N]
  module recover|retire INSTANCE [--revision N]
  group ls|list [GROUP]
  group create GROUP (@FILE | --member MODULE:SIGNER_HEX... [--program P]
        [--bootstrap-member INST] [--allow-solo-fallback] [--allow-runtime-admission]
        [--recovery-mode bootstrap-only|bootstrap-then-serial|bootstrap-then-all|disabled]
        [--host-ambient])
  group delete GROUP
  group set-controls GROUP (@FILE | --host-ambient | --clear)
  group set-recovery GROUP (@FILE | --mode bootstrap-only|bootstrap-then-serial|bootstrap-then-all|disabled
        [--settle-ms N] [--crash-window-ms N] [--max-group-restarts N]
        [--quarantine-after N] [--backoff-initial-ms N] [--backoff-max-ms N])
  group admit GROUP MODULE --signer HEX [--instance I] [--expect-commitment HEX]
  group remove GROUP MODULE [--signer HEX] [--stop-removed] [--offline]
  group stop GROUP [--force] [--deadline-ms N] [--start-again]
  group clear-quarantine GROUP [INSTANCE]
  policy show [--file PATH]
  policy revision
  policy init --out FILE.cbor [--source NAME] [--decision-validity-ms N] [--remote-use-ttl-ms N]
  policy replace @FILE [--decision-validity-ms N | --clear-decision-validity]
         [--remote-use-ttl-ms N | --clear-remote-use-ttl]
  policy add-rule [--file PATH] [--merge-into-existing] (@RULE | RULE)
  policy remove-rule [--file PATH] (--index N | @RULE | RULE)
  RULE: [--kind allow|deny] SUBJECT SCOPE [--deny-code consumer-denied|target-denied]
        --kind issue SUBJECT RECIPIENT (--ttl DURATION | --ttl any) SCOPE
        --kind revoke SUBJECT TARGET
        --kind inspect SUBJECT [TARGET] [--inspect-grants] [--inspect-audit] [--inspect-policy-changes]
  SUBJECT, who asks: --subject-instance I, --subject-module M, --subject-package P,
        --subject-signer HEX, --subject-runtime R, --subject-admission, or --subject-any
  RECIPIENT, who may get the grant: --recipient-instance I, --recipient-module M,
        --recipient-package P, --recipient-signer HEX, --recipient-runtime R,
        --recipient-self or --recipient-any
  TARGET: --target-instance I, --target-module M, --target-package P,
        --target-signer HEX, or --target-any; for revoke and inspect also
        --target-runtime R and --target-literal self|issued
  SCOPE: [--scope provider-access] --contract CONTRACT
              --action discover,establish-route,renew-route,call,publish-event,subscribe-event
              [--provider-instance I] [--provider-module M] [--provider-package P] [--provider-signer HEX]
              [--method NAME|HEX] [--event NAME|HEX] [--publish-event NAME|HEX] [--subscribe-event NAME|HEX]
              [--include-extends [--extends FILE.cddl]...]
        --scope runtime-control (--method NAME | --event NAME)
              [--target-instance I] [--target-module M] [--target-package P] [--target-signer HEX]
        --scope runtime-control --remote-runtime R
              (for a deny rule alone: it refuses each remote use of R, at every address)
        --scope module-execution TARGET --action start,stop [--mode MODE]
              [--placement P] [--host-group G] [PERMISSION]...
        --scope remote-trust --remote-runtime R --profile P --action provision,refresh,revoke
        --scope remote-use --remote-runtime R --address HOST:PORT [--profile P] [--server-name N]
              [--admission-listener HOST:PORT --admission-provider ID]
        --admission --address HOST:PORT --provider ID --ttl DURATION [--profile P] [--server-name N]
  CONTRACT: HEX, @FILE.lcnbd, runtime-control, capability-authority, or @FILE.cddl
        [--interface FILE.cddl]... [--supporting FILE.cddl]...
  PERMISSION: --permission NAME[=@FILE|=SPEC] and the options of permissions set
  policy diff [--file PATH] @FILE
  orchestration show
  orchestration set-restart (disabled | backoff [--initial-delay-ms N] [--max-delay-ms N]
        [--multiplier N] [--max-attempts N] [--stable-ms N]) [--instance I]
  orchestration add-start INSTANCE
  orchestration remove-start INSTANCE
  daemon routing (@ROUTING_FILE | --clear)
  daemon ordering (--pair BEFORE:AFTER... | @ORDERING_FILE | --clear)
  daemon stop-deadline [--instance I | --module M] (--ms N | --clear)
  daemon register-declaration @FILE
  remote listener ls
  remote listener set|enable|disable HOST:PORT [--profile P] [--server-name N]
         [--enabled true|false (set)] [--rc-enabled | --no-rc-enabled] [--persist]
  remote export ls [--listener HOST:PORT [--profile P] [--server-name N]]
  remote export set|enable|disable HOST:PORT PROVIDER [--profile P] [--server-name N]
         [--enabled true|false (set)] [--persist]
  remote open-admission on|off|status
  remote facade ls
  remote facade add (@FILE | PROVIDER --module NAME --contract HEX|@FILE.lcnbd|@FILE.cddl
         --remote-runtime R --address HOST:PORT [--profile P] [--server-name N]
         [--remote-provider ID] [--remote-module NAME] [--started])
  remote facade remove PROVIDER
  remote node ls
  remote node add (@FILE | NAME --runtime R --address HOST:PORT [--profile P] [--server-name N]
         [--admission-listener HOST:PORT --admission-provider ID])
  remote node remove NAME
  route ls [--module M]
  permissions get INSTANCE
  permissions set INSTANCE (@FILE | --permission NAME[=@FILE|=SPEC]... | --fs-read PATH... | --fs-write PATH...
        | --net-listen SPEC | --net-outbound SPEC | --process-spawn SPEC | --resources SPEC
        | --display FEATURES | --host-ambient | --clear) [--revision N]
        SPEC is KEY=VALUE pairs, or any for no limit
  permissions encode NAME [--paths P,...] [--protocols P,...] [--scope loopback|any]
        [--tcp-ports N,...] [--max-processes N] [--max-memory N] [--max-open-files N]
        [--max-file-size N] [--max-cpu-seconds N] [--features F,...]
        [--spec SPEC | --spec any | --json STR] [--out FILE.cbor] [--diag]
  config schema|summary|get INSTANCE
  config stage INSTANCE (@VALUE | --json JSON | --patch-json (JSON|@FILE|@-) | --set KEY=VAL...) [--revision N --schema HEX]
  config discard INSTANCE [--revision N --schema HEX]
  config apply INSTANCE [--revision N]
  revoke-auto-grants [--instance I] [--package P]
  clear-package-pin MODULE
  host-stats
  view-pairs
  held-packages
  reload-package-trust FILE
  reload-package-catalog --storage BINDING --object LOCATOR --digest HEX
  catalog reload --file PATH [--storage BINDING --object LOCATOR]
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
  grant issue --target INSTANCE [--expires-in DURATION] SCOPE
        SCOPE as in a rule, but exact: --provider ID, for a start one --target-module
        and at most one --target-instance and --target-package, and no
        --include-extends, --provider-module, --provider-package, --provider-signer,
        --target-signer or --admission
  grant ls|list [--target INSTANCE] [--status STATUS] [--limit N]
  grant get GRANT_ID
  grant revoke GRANT_ID
  audit query [--consumer INSTANCE] [--target INSTANCE] [--kind KIND] [--from MS] [--to MS]
        [--decision-id ID] [--grant-id ID] [--limit N]

offline (the session's files; writers hold its lock):
  init [--config @FILE] [--policy @FILE] [--module-config INSTANCE=@FILE]... [--development]
  init --print-template
  schema roots <FILE.cddl|FILE.lcnbd> [--interface FILE.cddl]... [--supporting FILE.cddl]...
         [--extends FILE.cddl]... [--method NAME]... [--event NAME]... [--json]
  schema config-decl --cddl FILE.cddl --root RULE [--default-json JSON|@FILE] [--live] --out FILE.cbor
  schema encode-config (--decl @DECL.cbor | --cddl FILE.cddl --root RULE)
         (--json STR | --json-file FILE | [--patch-json (STR|@FILE|@-)] [--set KEY=VAL]... [--base @CUR.cbor]) --out FILE.cbor
  daemon config init --out FILE.cbor [--runtime-id UUID] [--policy-source NAME] [--allow-all]
         [--permissions-profile v1|v2|v3] [--module-host PATH] [--startup-deadline-ms N]
  daemon config merge --base @A.cbor --overlay @B.cbor [--modules LIST] [--host-program NAME]
         [--module-host PATH] [--startup-deadline-ms N] [--exclude-policy-subjects LIST]
         [--auto-start] [--widen-issuer INST] --out FILE.cbor
         (it prints what it left out of the overlay)
  daemon config diff @A.cbor @B.cbor
  daemon config set-runtime [--file F] [--runtime-id UUID] [--startup-deadline-ms N]
         [--stop-deadline-ms N] [--shutdown-grace-ms N] [--apply-deadline-ms N]
         [--max-payload-depth N] [--module-host PATH] [--remote-program PATH]
         [--allow-core-dumps true|false] [--require-host-assignment true|false]
         [--add-host-program NAME=PATH[:ENV,...]]... [--remove-host-program NAME]...
  daemon config add-module [--file F] --instance ID --module NAME --lib PATH
         --contract @FILE|HEX [--implements @FILE|HEX]... [--extends @FILE|HEX]...
         [--artifact-id ID] [--config-decl @FILE [--config-json STR | --config-file PATH]]
         [--state-assignment ID]
         [--placement direct|process|sandbox] [--host-program NAME] [--auto-start]
         [--after ID]... [--permission NAME[=@FILE]]...
  daemon config remove-module [--file F] INSTANCE
  daemon config add-group [--file F] GROUP (@FILE | --member MODULE[:SIGNER_HEX]...
         [--program P] [--bootstrap-member INST] [--allow-solo-fallback]
         [--allow-runtime-admission] [--recovery-mode MODE] [--host-ambient])
  daemon config remove-group [--file F] GROUP
  daemon config get [--format diag|cbor] [--out FILE]
  daemon config check [@FILE]
  daemon config set @FILE
  daemon config module-config [--file F] INSTANCE (@FILE | --json STR | --json-file FILE | --patch-json (STR|@FILE|@-) | [--unset KEY]... [--set KEY=VAL]... | --remove)
  trust show [--offline]
  trust anchor add --kid KID --key HEX|@FILE [--development] [--offline] [--build-only --out FILE [--from FILE] [--revision N]] NAME...
  trust anchor remove --kid KID [--offline] [--build-only --out FILE [--from FILE] [--revision N]]
  trust anchor add-names|remove-names --kid KID [--offline] [--build-only --out FILE [--from FILE] [--revision N]] NAME...
  trust development on|off [--build-only --out FILE [--from FILE] [--revision N]]
  trust reestablish --revision N
  trust evidence-keys ls|rotate
  remote trust init
  remote trust show [--offline]
  remote trust reestablish --revision N
  remote trust build-record --runtime UUID --profile logos.remote.tls-tcp|logos.remote.open.tls-tcp
         --revision N [--anchor HEX|@CERT] [--spki @CERT|HEX]... [--revoked] --out FILE.cbor
  remote trust anchor add CERT [--id HEX] [--offline] [--build-only --out FILE [--from FILE] [--revision N]]
  remote trust anchor remove --id HEX [--offline] [--build-only --out FILE [--from FILE] [--revision N]]
  remote trust enroll add @RECORD [--offline] [--build-only --out FILE [--from FILE] [--revision N]]
  remote trust enroll revoke RUNTIME [--profile tls-tcp|open-tls-tcp|quic|open-quic] [--offline] [--build-only --out FILE [--from FILE] [--revision N]]
  remote trust import @PEER [--node NAME --address ADDR
         [--admission-listener ADDR --admission-provider ID]] [--offline] [--build-only --out FILE [--from FILE] [--revision N]]
  remote credential new [--days N] [--profile tls-tcp|open-tls-tcp]
  remote credential show
  remote credential rotate [--days N] [--profile tls-tcp|open-tls-tcp]
  remote exposure list
  remote exposure reset (--listener ADDR [--provider ID] | --all)
  audit evidence ls
  audit evidence export --seq N [--out FILE]
  state list
  state show [INSTANCE] [--config @FILE]
  state purge INSTANCE [--yes]
  state purge --assignment A [--yes]
  pin list
  pin remove MODULE
  version

policy: a rule holds what was typed. Several values go in one option, parted by
commas, or in the option again. A provider-access scope without a provider or a
method is for every one, and discover is always for the whole contract. A
runtime-control scope with --method in an allow or issue rule also allows every
Runtime Control event. A start and its permissions are one rule. The command
prints the rule it wrote. --file edits a file of its own, or
<session>/daemon-config.cbor while logosd is stopped.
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
daemon stop --wait: exits 0 once that logosd has ended and the session is free;
2 when it has not ended in time (the shutdown goes on). Without --timeout the
time is 65 s and what preparations may take more, or logosd's longest exit by
the session's configuration and 5 s, if that is longer.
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
fields); --provider names an export of that listener.
state show: without INSTANCE the text leaves out configuration values and
permission limits. The JSON (--json) leaves out the values only: it always has
the permissions' limits, and a limit may be secret.
startup-only / offline-only settings (require logosd restart):
  storage_dir, runtime_id, process_host/sandbox_host/module_host binaries,
  remote.enabled, remote.tls_key/tls_cert (credential rotate), remote trust init/reestablish,
  trust development on|off, trust catalog/provenance profiles, trust reestablish,
  host_groups[].bootstrap_digest, ui_views / basecamp_shell wiring."""
    DefaultTimeoutMs = 65_000
    AfterExitMs = 5_000
      ## [G1398] What `daemon stop --wait` adds to logosd's longest exit: after
      ## its last bound logosd frees what it holds, and the Module Hosts end.
    ExitOk = 0
    ExitUsage = 1
    ExitUnreachable = 2
    ExitRc = 4
    ExitInterrupted = 130
    MaxFileArgs = 14 ## [G344] 16 descriptors, stdout and stderr included
    MaxPatchBytes = 16_777_216 ## [IMPL] as for a file of `call`

  type
    Cli = object
      sessionFlag: string
      json: bool
      timeoutMs: int
      timeoutGiven: bool
      path: string ## the command's words, as its row in `ctloptions.Rows` has them
      row: Row
      line: Line ## the whole command line, for the rule and grant checks
      args: seq[string]
      opts: Table[string, seq[string]]
      flags: HashSet[string]
      read: ref HashSet[string] ## the options the command has read
      notes: ref seq[string]
        ## [G1383] what the answer says of the permissions that were given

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

  func offlineFail(message: string): Fail =
    ## [IMPL-DECISION G560] An offline command's failure. When somebody holds the session
    ## it has the `code` that `daemon start` gives: a program does not read the words.
    fail(ExitUsage, message, (if SessionBusy in message: "session-locked" else: ""))

  func usage(message: string): Fail =
    fail(ExitUsage, message & "\n" & Usage)

  proc reads(c: Cli, name: string) =
    ## [G1382] The command reads this option. A name its row does not have could
    ## never be given, so the command's row is wrong: a build that is not a
    ## release stops there.
    when not defined(release):
      doAssert c.row.reads(name),
        "\"" & c.path & "\" reads --" & name & ", which its row in ctloptions.nim lacks"
    if c.read != nil:
      c.read[].incl(name)

  proc given(c: Cli, name: string): bool =
    ## Whether the option was typed, for the choice of the command alone.
    name in c.opts or name in c.flags

  proc unread(c: Cli): seq[string] =
    ## [G1382] The options that were typed and that the command did not read.
    if c.read == nil:
      return
    for name in c.opts.keys:
      if name notin GlobalOptions and name notin c.read[]:
        result.add(name)
    for name in c.flags:
      if name notin GlobalOptions and name notin c.read[]:
        result.add(name)

  proc settled(c: Cli) =
    ## [G1382] After a command that is done, in a build that is not a release:
    ## an option it left unread has a place in its row or a refusal missing.
    when not defined(release):
      let xs = c.unread
      doAssert xs.len == 0, "\"" & c.path & "\" never read --" & xs.join(", --")

  proc opt(c: Cli, name: string): Opt[string] =
    c.reads(name)
    let xs = c.opts.getOrDefault(name)
    if xs.len > 0:
      return Opt.some(xs[^1])
    Opt.none(string)

  proc optAll(c: Cli, name: string): seq[string] =
    c.reads(name)
    c.opts.getOrDefault(name)

  proc flag(c: Cli, name: string): bool =
    c.reads(name)
    name in c.flags

  proc firstOpt(c: Cli, a, b: string): Result[Opt[string], Fail] =
    ## Two names of one option.
    let (x, y) = (c.opt(a), c.opt(b))
    if x.isSome and y.isSome:
      return err(usage("--" & a & " and --" & b & " are the same option: give one"))
    ok(if x.isSome: x else: y)

  proc listOpt(c: Cli, name: string): Result[seq[string], Fail] =
    ## A repeatable option whose value may hold several, `a,b`. An empty one
    ## (`,`) is refused: it would leave the list empty, and an empty list means
    ## everything in most places.
    var r: seq[string]
    for raw in c.optAll(name):
      for part in raw.split(','):
        let one = part.strip()
        if one.len == 0:
          return err(usage("--" & name & " has an empty value in \"" & raw & "\""))
        r.add(one)
    ok(r)

  proc uintOpt(c: Cli, name: string): Result[Opt[uint64], Fail] =
    let v = c.opt(name)
    if v.isNone:
      return ok(Opt.none(uint64))
    try:
      ok(Opt.some(parseBiggestUInt(v.get).uint64))
    except ValueError:
      err(usage("--" & name & " takes a non-negative integer"))

  proc uint32Opt(c: Cli, name: string): Result[Opt[uint32], Fail] =
    let v = ?c.uintOpt(name)
    if v.isNone:
      return ok(Opt.none(uint32))
    if v.get > high(uint32).uint64:
      return err(usage("--" & name & " is at most " & $high(uint32)))
    ok(Opt.some(uint32(v.get)))

  proc uint16Opt(c: Cli, name: string): Result[Opt[uint16], Fail] =
    let v = ?c.uintOpt(name)
    if v.isNone:
      return ok(Opt.none(uint16))
    if v.get > high(uint16).uint64:
      return err(usage("--" & name & " is at most " & $high(uint16)))
    ok(Opt.some(uint16(v.get)))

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

  proc wordOrOption(c: Cli, i: int, name, what: string): Result[string, Fail] =
    ## A value that is the word at `i` or `--name`: given once.
    let v = c.opt(name)
    if v.isNone:
      return c.arg(i, what & " or --" & name)
    if i < c.args.len:
      return err(
        usage("the word " & c.args[i] & " and --" & name & " are the same: give one")
      )
    ok(v.get)

  proc boolOpt(c: Cli, name: string): Result[Opt[bool], Fail] =
    let v = c.opt(name)
    if v.isNone:
      return ok(Opt.none(bool))
    case v.get.toLowerAscii
    of "true", "1", "yes", "on":
      ok(Opt.some(true))
    of "false", "0", "no", "off":
      ok(Opt.some(false))
    else:
      err(usage("--" & name & " takes true or false"))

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

  proc patchOf(c: Cli): Result[Opt[string], Fail] =
    ## [IMPL-DECISION G1428] `--patch-json`: JSON, or `@FILE`, or `@-` for the standard
    ## input. A value on the command line is in the shell's history, and every user of
    ## the machine can read it while the command runs. JSON never begins with `@`.
    let spec = c.opt("patch-json").valueOr:
      return ok(Opt.none(string))
    if not spec.startsWith("@"):
      return ok(Opt.some(spec))
    let path = spec[1 .. ^1]
    if path.len == 0:
      return err(usage("--patch-json @ needs a FILE, or - for the standard input"))
    let what = if path == "-": "the standard input" else: path
    var text = newString(MaxPatchBytes + 1)
    try:
      let f =
        if path == "-":
          stdin
        else:
          open(path)
      defer:
        if path != "-":
          f.close()
      text.setLen(f.readBuffer(addr text[0], text.len))
    except IOError as e:
      return err(fail(ExitUsage, "--patch-json: " & what & ": " & e.msg))
    if text.len > MaxPatchBytes:
      return err(fail(ExitUsage, "--patch-json: " & what & " is larger than 16 MiB"))
    ok(Opt.some(text))

  proc permissionSpec(
      spec: string, pattern = false, hexToo = false
  ): Result[PermissionBuildSpec, Fail] =
    ## [IMPL-DECISION G1383] One `--permission NAME[=LIMITS|=@FILE]`. A name alone
    ## is enough where the empty constraints give the least (`host-ambient`,
    ## `display`); where they allow everything it needs the word `any`. In a
    ## policy `pattern`, `NAME=any` admits every constraints of that permission.
    ## `hexToo`: the constraints may be typed, CBOR in hex; those of the eight are
    ## maps, so `process-spawn=10` stays a limit.
    let eq = spec.find('=')
    let typed =
      if eq < 0:
        spec
      else:
        spec[0 ..< eq]
    checkPermissionName(typed).isOkOr:
      return err(fail(ExitUsage, "--permission " & spec & ": " & error))
    let name = fullPermissionName(typed)
    let limits =
      if eq < 0:
        ""
      else:
        spec[eq + 1 .. ^1]
    if eq >= 0 and limits.len == 0:
      return err(usage("--permission " & spec & " has no limits after the ="))
    if pattern and limits == NoLimit:
      return ok(PermissionBuildSpec(permission: name))
    if limits.startsWith("@"):
      let value = ?readValue(limits)
      return ok(PermissionBuildSpec(permission: name, constraints: Opt.some(value)))
    if hexToo:
      let bytes = hex.fromHex(limits)
      if bytes.isOk:
        let value = decodeCbor(bytes.get)
        if value.isOk and (name notin OwnPermissions or value.get.kind == ckMap):
          return
            ok(PermissionBuildSpec(permission: name, constraints: Opt.some(bytes.get)))
    let ps = encodeInlinePermission(name, limits).valueOr:
      return err(fail(ExitUsage, "--permission " & spec & ": " & error))
    ok(
      PermissionBuildSpec(
        permission: ps.permission, constraints: Opt.some(ps.constraints)
      )
    )

  proc permissionsOf(
      c: Cli, specs: openArray[string], pattern = false, hexToo = false
  ): Result[seq[PermissionBuildSpec], Fail] =
    ## Each once, by name. [G1383] What empty constraints mean is in the answer,
    ## unless the word `any` said it.
    var perms: seq[PermissionBuildSpec]
    var seen = initHashSet[string]()
    for spec in specs:
      let p = ?permissionSpec(spec, pattern, hexToo)
      if seen.containsOrIncl(p.permission):
        return err(usage("duplicate permission " & p.permission))
      if p.constraints.isSome and spec.split('=', maxsplit = 1)[^1].strip() != NoLimit:
        let note = permissionNote(p.permission, p.constraints.get)
        if note.isSome:
          c.notes[].add(note.get)
      perms.add(p)
    perms.sort(
      proc(a, b: PermissionBuildSpec): int =
        cmp(a.permission, b.permission)
    )
    ok(perms)

  proc groupFile(c: Cli, i: int): Result[Opt[(string, seq[byte])], Fail] =
    ## `@FILE` or `GROUP @FILE` at the word `i`: the file's value, and the name
    ## typed before it.
    if i < c.args.len and c.args[i].startsWith("@"):
      let value = ?readValue(c.args[i])
      return ok(Opt.some(("", value)))
    if i + 1 < c.args.len:
      let value = ?readValue(c.args[i + 1])
      return ok(Opt.some((c.args[i], value)))
    ok(Opt.none((string, seq[byte])))

  proc sameGroup(typed, inFile: string): Result[void, Fail] =
    if typed.len > 0 and typed != inFile:
      return err(usage("the file's group is \"" & inFile & "\", not " & typed))
    ok()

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

  proc startAnswer(
      cl: var Client,
      command, label: string,
      instance: Opt[string],
      state: LogosNSRuntimeControlState,
      bytes: seq[byte],
  ): Result[Done, Fail] =
    ## [IMPL-DECISION G1500] The answer of `module start` and `module recover`. The Runtime
    ## reports a start as done, with the state that the instance has now, also when the
    ## start failed or when a stop that somebody else ordered ended it. A script that goes
    ## on needs the module: it is told so, with the whole answer. A module of another
    ## Runtime (no `instance`) has its state there.
    let text = label & ": " & stateText(state)
    let why =
      case state.kind
      of LogosNSRuntimeControlStateKind.Loaded, LogosNSRuntimeControlStateKind.Ready:
        return ok(cl.done(command, jsonOfBytes(bytes), text))
      of LogosNSRuntimeControlStateKind.Unloaded,
          LogosNSRuntimeControlStateKind.Stopping:
        "a stop ended this start"
      of LogosNSRuntimeControlStateKind.Error:
        "the start failed"
    if instance.isNone:
      return ok(cl.done(command, jsonOfBytes(bytes), text))
    var f = fail(ExitRc, text & ": " & why, $ecNotReady)
    if state.kind == LogosNSRuntimeControlStateKind.Error:
      # The answer does not name the cause. The instance's record does, if it is still so.
      let xs = cl.listModules(Opt.none(string), instance)
      if xs.isOk and xs.get.len == 1 and xs.get[0].failure.isSome:
        f.message.add(" (" & xs.get[0].failure.get & ")")
        f.external = true
    f.result = jsonOfBytes(bytes)
    err(f)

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
        cl.startAnswer("module start", label, x.instance, x.state, bytes)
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
        cl.startAnswer(
          "module recover", x.instance, Opt.some(x.instance), x.state, bytes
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
      let clearChans = c.flag("clear-host-channels")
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
        for p in ?c.permissionsOf(permSpecs, hexToo = true):
          perms.add(
            LcnCtlPermissionSetting(
              permission: p.permission, constraints: p.constraints.get(@[])
            )
          )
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
      if c.flag("describe-provider"):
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
      # Read before anything is asked of the Runtime.
      let patch =
        if sub == "stage":
          ?c.patchOf()
        else:
          Opt.none(string)
      let (rev, schema) = ?cl.schemaGuard(c, t)
      var req: LogosNSRuntimeControlUpdateConfigurationRequest
      if sub == "stage":
        let jsonOpt = c.opt("value-json")
        let hasJson = jsonOpt.isSome
        let hasPatch = patch.isSome
        let setArgs = c.optAll("set")
        let hasInline = hasJson or hasPatch or setArgs.len > 0
        var value: seq[byte]
        if hasInline:
          if c.args.len > 3:
            return err(
              usage(
                "config stage takes either @VALUE or --json/--patch-json/--set, not both"
              )
            )
          if hasJson and (hasPatch or setArgs.len > 0):
            return err(usage("--json cannot be combined with --patch-json or --set"))
          let (scResp, _) = ?cl.callTyped(
            LcnCtlMethodKind.Get_configuration_schema,
            LogosNSRuntimeControlGetConfigurationSchemaRequest(target: t),
            LogosNSRuntimeControlGetConfigurationSchemaResponse,
          )
          var curCbor = Opt.none(seq[byte])
          if hasPatch or setArgs.len > 0:
            let curRes = cl.callTyped(
              LcnCtlMethodKind.Get_configuration,
              LogosNSRuntimeControlGetConfigurationRequest(target: t),
              LogosNSRuntimeControlGetConfigurationResponse,
            )
            if curRes.isOk:
              if curRes.get[0].state.staged.isSome:
                curCbor = Opt.some(curRes.get[0].state.staged.get.value)
              elif curRes.get[0].state.current.isSome:
                curCbor = Opt.some(curRes.get[0].state.current.get.value)
          value = encodeInlineModuleConfig(
            scResp.schema.document, scResp.schema.root, curCbor, jsonOpt, patch, setArgs
          ).valueOr:
            return err(fail(ExitUsage, error))
        else:
          value = ?readValue(?c.arg(3, "@VALUE"))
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
    ## `--wait` [G1398]: until the logosd that was asked has ended and given the
    ## session back, or the session's lock names another process (the next
    ## logosd, which a service manager may start at once). `--timeout` bounds
    ## the call and the wait together, with what the call may take more (G568).
    ## Without it, the wait is longer than logosd's longest exit.
    let path = socketOf(s)
    cl.extraMs = preparationMs(s, shutdown = true)
    var allMs = c.timeoutMs + cl.extraMs
    if not c.timeoutGiven:
      let dc = readDaemonConfig(s)
      if dc.isOk:
        allMs = max(allMs, int(dc.get[0].longestExitMs) + AfterExitMs)
    let until = cl.deadline + initDuration(milliseconds = allMs - c.timeoutMs)
    # Who answers here, read while it does.
    let peer = peerOf(cl.fd)
    let pid =
      if peer.isOk:
        int(peer.get.pid.get(0))
      else:
        0
    let before = holderOf(s)
    when defined(windows):
      let process =
        if pid > 0:
          winOpenToWait(pid)
        else:
          0'u
      defer:
        if process != 0:
          discard winCloseHandle(process)
    proc stopping(): bool =
      if pid <= 0: # not known: its socket's file goes when it shuts down
        return entryExists(path)
      when defined(windows):
        if winIsSet(process):
          return false
      if processEnded(pid):
        return false
      if before.isSome and before.get.pid == pid:
        let now = holderOf(s)
        return now.isNone or now.get.pid == pid
      true

    let (_, bytes) = ?cl.callTyped(
      LcnCtlMethodKind.Shutdown_runtime,
      LogosNSRuntimeControlShutdownRuntimeRequest(),
      LogosNSRuntimeControlShutdownRuntimeResponse,
    )
    var text = "shutdown accepted"
    if c.flag("wait"):
      cl.close()
      while stopping():
        if getMonoTime() >= until:
          var why = "the daemon did not stop within " & $allMs & " ms"
          if pid > 0:
            why.add(": logosd has not ended (pid " & $pid & ")")
          return err(fail(ExitUnreachable, why))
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

  proc permissionOptions(
      c: Cli, pattern = false
  ): Result[seq[PermissionBuildSpec], Fail] =
    ## The permissions given as options, by name.
    var specs: seq[string]
    if c.flag("host-ambient"):
      specs.add("host-ambient")
    for name in ["fs-read", "fs-write"]:
      let paths = c.optAll(name)
      if paths.len > 0:
        specs.add(name & "=" & paths.join(","))
    for name in ["net-listen", "net-outbound", "process-spawn", "resources", "display"]:
      let limits = c.opt(name)
      if limits.isSome:
        specs.add(name & "=" & limits.get)
    specs.add(c.optAll("permission"))
    c.permissionsOf(specs, pattern)

  proc collectInlinePermissions(
      c: Cli
  ): Result[seq[LogosNSRuntimeControlPermissionSetting], Fail] =
    var perms: seq[LogosNSRuntimeControlPermissionSetting]
    for p in ?c.permissionOptions():
      perms.add(
        LogosNSRuntimeControlPermissionSetting(
          permission: p.permission, constraints: p.constraints.get(@[])
        )
      )
    ok(perms)

  proc hasInlinePermFlags(c: Cli): bool =
    if c.flag("host-ambient") or c.optAll("permission").len > 0:
      return true
    for flag in [
      "fs-read", "fs-write", "net-listen", "net-outbound", "process-spawn", "resources",
      "display",
    ]:
      if c.optAll(flag).len > 0:
        return true
    false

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
      let hasInline = c.hasInlinePermFlags()
      let hasClear = c.flag("clear")
      let modes = ord(hasFile) + ord(hasInline) + ord(hasClear)
      if modes == 0:
        return err(
          usage(
            "permissions set requires @FILE, --permission, inline flags (--fs-read/--fs-write/--net-listen/--net-outbound/--process-spawn/--resources/--display/--host-ambient), or --clear"
          )
        )
      if modes > 1:
        return
          err(usage("@FILE, --permission/inline flags, and --clear exclude each other"))
      let perms =
        if hasFile:
          ?parsePermissionsFile(c.args[3])
        elif hasInline:
          ?c.collectInlinePermissions()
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
    ## Supports `--file PATH` (auto-computing BLAKE3-256 digest).
    let storage = c.opt("storage").valueOr:
      return err(usage("catalog reload requires --storage BINDING"))
    var objBytes: seq[byte]
    var digestBytes: seq[byte]
    if c.opt("file").isSome:
      let filePath = c.opt("file").get
      var fileRaw: seq[byte]
      try:
        let s = readFile(filePath)
        fileRaw = newSeq[byte](s.len)
        if s.len > 0:
          copyMem(addr fileRaw[0], unsafeAddr s[0], s.len)
      except IOError as e:
        return err(fail(ExitUsage, filePath & ": " & e.msg))
      digestBytes = @(blake3(fileRaw))
      if c.opt("object").isSome:
        let objArg = c.opt("object").get
        if objArg.startsWith("hex:"):
          objBytes = hex.fromHex(objArg[4 .. ^1]).valueOr:
            return err(usage("--object hex: " & error))
        else:
          objBytes = newSeq[byte](objArg.len)
          if objArg.len > 0:
            copyMem(addr objBytes[0], unsafeAddr objArg[0], objArg.len)
      else:
        objBytes = digestBytes
    else:
      let objArg = c.opt("object").valueOr:
        return
          err(usage("reload-package-catalog requires --object LOCATOR or --file PATH"))
      let digestHex = c.opt("digest").valueOr:
        return err(usage("reload-package-catalog requires --digest HEX or --file PATH"))
      if objArg.startsWith("hex:"):
        objBytes = hex.fromHex(objArg[4 .. ^1]).valueOr:
          return err(usage("--object hex: " & error))
      else:
        objBytes = newSeq[byte](objArg.len)
        if objArg.len > 0:
          copyMem(addr objBytes[0], unsafeAddr objArg[0], objArg.len)
      digestBytes = hex.fromHex(digestHex).valueOr:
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

  # Phase 2 Live Admin Helpers & Commands ---------------------------------------

  proc parseSignerList(c: Cli, name: string): Result[seq[seq[byte]], Fail] =
    var outSeq: seq[seq[byte]]
    for h in ?c.listOpt(name):
      let b = hex.fromHex(h).valueOr:
        return err(usage("--" & name & ": " & error))
      if b.len != PackageSignerKeyLen:
        return err(usage("--" & name & " must be 48 bytes (96 hex chars)"))
      outSeq.add(b)
    ok(outSeq)

  proc scopeSpecOf(c: Cli, kind: string, grant = false): Result[ScopeBuildSpec, Fail] =
    ## The scope a rule or a grant is given by options. It reads what
    ## `ctloptions.ScopeRows` (a grant: `GrantRows`) has for `kind`.
    var spec = ScopeBuildSpec(scopeKind: kind)
    case kind
    of "provider-access":
      let contract = c.opt("contract")
      let (ifaces, supporting) = (c.optAll("interface"), c.optAll("supporting"))
      if contract.isSome:
        let extends =
          if grant:
            @[]
          else:
            c.optAll("extends")
        let resolved = resolveContractSpec(contract.get, ifaces, supporting, extends).valueOr:
          return err(fail(ExitUsage, error))
        spec.contract = Opt.some(resolved)
      if not grant:
        spec.includeExtends = c.flag("include-extends")
      spec.actions = ?c.listOpt("action")
      spec.providers.instances =
        ?c.listOpt("provider") & ?c.listOpt("provider-instance")
      if not grant:
        spec.providers.modules = ?c.listOpt("provider-module")
        spec.providers.packages = ?c.listOpt("provider-package")
        spec.providers.signers = ?c.parseSignerList("provider-signer")
      spec.methods = ?c.listOpt("method")
      spec.publishEvents = ?c.listOpt("publish-event")
      spec.subscribeEvents = ?c.listOpt("subscribe-event")
      spec.events = ?c.listOpt("event")
    of "runtime-control", "module-execution":
      if kind == "runtime-control":
        spec.methods = ?c.listOpt("method")
        spec.events = ?c.listOpt("event")
      else:
        spec.actions = ?c.listOpt("action")
        spec.modes = ?c.listOpt("mode")
        spec.placements = ?c.listOpt("placement")
        spec.hostGroups = ?c.listOpt("host-group")
        spec.permissions = ?c.permissionOptions(pattern = not grant)
      if kind == "runtime-control" or grant:
        spec.runtimes = ?c.listOpt("remote-runtime")
      spec.targets.instances = ?c.listOpt("target-instance")
      spec.targets.modules = ?c.listOpt("target-module") & ?c.listOpt("module")
      if kind == "module-execution" or not grant:
        spec.targets.packages = ?c.listOpt("target-package") & ?c.listOpt("package")
      if not grant:
        spec.targets.signers = ?c.parseSignerList("target-signer")
      elif kind == "module-execution" and
          (spec.targets.instances.len > 1 or spec.targets.packages.len > 1):
        return err(usage("a grant of a start names one instance and one package"))
    of "remote-trust":
      spec.actions = ?c.listOpt("action")
      spec.runtimes = ?c.listOpt("remote-runtime")
      spec.profiles = ?c.listOpt("profile")
    of "remote-use", "admission":
      let address = c.opt("address")
      let profile = c.opt("profile")
      let serverName = c.opt("server-name")
      if address.isSome:
        let (h, p) = parseHostPortSpec(address.get).valueOr:
          return err(usage("--address: " & error))
        let default = if kind == "admission": TlsOpenTcpProfile else: TlsTcpProfile
        spec.bindingListener =
          Opt.some(makeListenerAddressCbor(h, p, profile.get(default), serverName))
      if kind == "admission":
        discard c.flag("admission")
        let provider = c.opt("provider")
        if spec.bindingListener.isSome and provider.isSome:
          spec.admissionExport = Opt.some(
            cborMap(
              (cbor("listener"), spec.bindingListener.get),
              (cbor("provider"), cbor(provider.get)),
            )
          )
        let ttl = ?c.firstOpt("ttl", "validity-ms")
        if ttl.isSome:
          spec.validityMs =
            Opt.some(?durationMs("ttl", ttl.get, 365'u64 * 86_400_000'u64))
      else:
        spec.bindingRuntime = c.opt("remote-runtime").get("")
        let listener = c.opt("admission-listener")
        let provider = c.opt("admission-provider")
        if listener.isSome and provider.isSome:
          let (h, p) = parseHostPortSpec(listener.get).valueOr:
            return err(usage("--admission-listener: " & error))
          spec.bindingAdmission = Opt.some(
            cborMap(
              (
                cbor("listener"),
                makeListenerAddressCbor(h, p, TlsOpenTcpProfile, serverName),
              ),
              (cbor("provider"), cbor(provider.get)),
            )
          )
    else:
      discard # `holdsRule` and `holdsGrant` have refused it
    ok(spec)

  proc whose(
      c: Cli, sel: SelectorSpec, everyone, what, options: string
  ): Result[void, Fail] =
    ## [IMPL-DECISION G1384] An empty selector means everyone, so it is typed as a
    ## word, never left out.
    let all = c.flag(everyone)
    let some = selectorNonEmpty(sel)
    if all and some:
      return err(usage("--" & everyone & " stands alone: " & what & " is given twice"))
    if not all and not some:
      return
        err(usage("say " & what & ": " & options & ", or --" & everyone & " for all"))
    ok()

  type RuleTyped = object ## A rule as the command line gives it.
    bytes: seq[byte]
    notes: seq[string] ## what the rule holds that the options do not say

  proc parsePolicyRuleFromCli(c: Cli, argIdx: int): Result[RuleTyped, Fail] =
    ## A rule from `@RULE`, or from options that say it whole: an option its kind
    ## and scope do not read is refused, and so is a part that is missing and
    ## would then mean everything [G1382, G1384].
    if c.args.len > argIdx:
      if not c.args[argIdx].startsWith("@"):
        return err(usage("a rule is @RULE or options, got " & c.args[argIdx]))
      let raw = ?readValue(c.args[argIdx])
      let v = decodeCbor(raw).valueOr:
        return err(fail(ExitUsage, error.msg))
      let canon = canonicalPolicyCbor(v)
      discard LcnApRule.fromCbor(canon).valueOr:
        return err(fail(ExitUsage, "invalid policy rule: " & error))
      return ok(RuleTyped(bytes: encodeCbor(canon)))
    let kind = (?c.firstOpt("kind", "effect")).get("allow")
    let scoped = kind in ["allow", "deny", "issue"]
    var scope = ""
    if scoped:
      let named = c.opt("scope")
      scope =
        if c.flag("admission"):
          "admission"
        else:
          named.get("provider-access")
      if named.get(scope) != scope:
        return
          err(usage("--admission and --scope " & named.get & " exclude each other"))
    c.line.holdsRule(kind, scope, ["file", "index", "merge-into-existing"]).isOkOr:
      return err(usage(error))

    var subject: SelectorSpec
    subject.instances = ?c.listOpt("subject-instance")
    subject.modules = ?c.listOpt("subject-module")
    subject.packages = ?c.listOpt("subject-package")
    subject.signers = ?c.parseSignerList("subject-signer")
    subject.runtimes = ?c.listOpt("subject-runtime")
    subject.admission = kind in ["allow", "deny"] and c.flag("subject-admission")
    ?c.whose(
      subject,
      "subject-any",
      "whom the rule is for",
      "--subject-instance, --subject-module, --subject-package, --subject-signer or " &
        "--subject-runtime",
    )
    var spec: ScopeBuildSpec
    if scoped:
      spec = ?c.scopeSpecOf(scope)
      if scope == "module-execution":
        ?c.whose(
          spec.targets, "target-any", "what may be started or stopped",
          "--target-instance, --target-module, --target-package or --target-signer",
        )
    var denyCode = Opt.none(string)
    var ttl = Opt.none(uint64)
    var target: SelectorSpec
    var literal = Opt.none(string)
    case kind
    of "deny":
      denyCode = ?c.firstOpt("deny-code", "code")
    of "issue":
      # [G1384] Whom the grant is for; `--target-*` say what the scope covers.
      target.instances = ?c.listOpt("recipient-instance")
      target.modules = ?c.listOpt("recipient-module")
      target.packages = ?c.listOpt("recipient-package")
      target.signers = ?c.parseSignerList("recipient-signer")
      target.runtimes = ?c.listOpt("recipient-runtime")
      if c.flag("recipient-self"):
        if selectorNonEmpty(target) or c.flag("recipient-any"):
          return err(usage("--recipient-self stands alone"))
        literal = Opt.some("self")
      else:
        ?c.whose(
          target,
          "recipient-any",
          "who may get the grant",
          "--recipient-instance, --recipient-module, --recipient-package, " &
            "--recipient-signer, --recipient-runtime or --recipient-self",
        )
      let longest = (?c.firstOpt("ttl", "validity-ms")).valueOr:
        return err(
          usage(
            "say how long a grant may last: --ttl DURATION, or --ttl any for no limit"
          )
        )
      if longest != NoLimit:
        ttl = Opt.some(?durationMs("ttl", longest, 365'u64 * 86_400_000'u64))
    of "revoke", "inspect":
      target.instances = ?c.listOpt("target-instance")
      target.modules = ?c.listOpt("target-module") & ?c.listOpt("module")
      target.packages = ?c.listOpt("target-package") & ?c.listOpt("package")
      target.signers = ?c.parseSignerList("target-signer")
      target.runtimes = ?c.listOpt("target-runtime")
      literal = c.opt("target-literal")
      let reads =
        kind == "revoke" or c.flag("inspect-grants") or c.flag("inspect-audit")
      let given = selectorNonEmpty(target) or literal.isSome or c.flag("target-any")
      if not reads and given:
        return err(
          usage(
            "a target belongs to --inspect-grants and --inspect-audit; policy " &
              "changes have none"
          )
        )
      if literal.isSome and (selectorNonEmpty(target) or c.flag("target-any")):
        return err(usage("--target-literal stands alone"))
      if reads and literal.isNone:
        ?c.whose(
          target,
          "target-any",
          "whose grants or records",
          "--target-instance, --target-module, --target-package, --target-signer, " &
            "--target-runtime or --target-literal self|issued",
        )
    else:
      discard
    let bytes = buildPolicyRuleCbor(
      kind = kind,
      subject = subject,
      scopeSpec = spec,
      denyCode = denyCode,
      ttlMs = ttl,
      target = Opt.some(target),
      targetLiteral = literal,
      inspectGrants = kind == "inspect" and c.flag("inspect-grants"),
      inspectAudit = kind == "inspect" and c.flag("inspect-audit"),
      inspectPolicyChanges = kind == "inspect" and c.flag("inspect-policy-changes"),
      toRemove = c.args[1] == "remove-rule",
    ).valueOr:
      return err(fail(ExitUsage, error))
    var notes: seq[string]
    if kind in ["allow", "issue"]: # a deny rule that names less refuses more
      let rule = decodeCbor(bytes).valueOr:
        return err(fail(ExitUsage, error.msg))
      notes = leftOpen(rule.lookup("scopes").get(cborArray(@[])), "the rule")
    elif kind == "deny" and c.args[1] == "add-rule":
      let note = earlierNote(spec)
      if note.isSome:
        notes.add(note.get)
    if notes.len == 0 or c.args[1] == "remove-rule":
      c.notes[].setLen(0) # nothing new is allowed
    ok(RuleTyped(bytes: bytes, notes: notes))

  proc indexAlone(c: Cli): Result[void, Fail] =
    ## `--index N` names the rule to remove; a rule beside it could be another.
    for name in c.line.givenNames:
      if name notin ["index", "file"]:
        return
          err(usage("--index names the rule: --" & name & " has no effect beside it"))
    if c.args.len > 2:
      return err(usage("--index names the rule: give it or " & c.args[2]))
    ok()

  proc withNotes(
      j: JsonNode, text: string, notes: openArray[string]
  ): (JsonNode, string) =
    ## An answer with its notes, when there are any: `notes` in JSON, and a line
    ## `note: ` for each as text.
    result = (j, text)
    if notes.len > 0:
      j["notes"] = %notes
      for n in notes:
        result[1].add("\nnote: " & n)

  proc ruleShown(
      rule: RuleTyped, merged = Opt.none(seq[byte]), more: seq[string] = @[]
  ): (JsonNode, string) =
    ## [IMPL-DECISION G1387] The rule a command wrote, for its JSON result and as
    ## text; `merged`: the rule it was joined to, as it is now; `more`: notes on
    ## the file it is in.
    var j = %*{"rule": jsonOfBytes(rule.bytes)}
    var text = "\nrule: " & diagOf(rule.bytes)
    if merged.isSome:
      j["merged_rule"] = jsonOfBytes(merged.get)
      text.add("\nnow one rule: " & diagOf(merged.get))
    withNotes(j, text, rule.notes & more)

  proc parsePolicyFileForReplace(
      spec: string
  ): Result[(seq[byte], Opt[uint64], Opt[uint64]), Fail] =
    ## Accepts either an array of `lcn.ap_rule` or a full `authority-policy.v1`
    ## map (extracting its `rules`, `decision_validity_ms`, `remote_use_decision_ttl_ms`).
    let raw = ?readValue(spec)
    let v = decodeCbor(raw).valueOr:
      return err(fail(ExitUsage, error.msg))
    var valMs = Opt.none(uint64)
    var ruTtlMs = Opt.none(uint64)
    var rulesVal: CborValue
    if v.kind == ckArray:
      rulesVal = canonicalPolicyCbor(v)
    elif v.kind == ckMap:
      let rOpt = v.lookup("rules")
      if rOpt.isNone or rOpt.get.kind != ckArray:
        return err(fail(ExitUsage, spec & ": expected a policy map with rules array"))
      rulesVal = canonicalPolicyCbor(rOpt.get)
      let dv = v.lookup("decision_validity_ms")
      if dv.isSome and dv.get.getUint64.isSome:
        valMs = Opt.some(dv.get.getUint64.get)
      let ru = v.lookup("remote_use_decision_ttl_ms")
      if ru.isSome and ru.get.getUint64.isSome:
        ruTtlMs = Opt.some(ru.get.getUint64.get)
    else:
      return
        err(fail(ExitUsage, spec & ": expected a CBOR array of rules or policy map"))
    ok((encodeCbor(rulesVal), valMs, ruTtlMs))

  proc cmdPolicy(cl: var Client, c: Cli): Result[Done, Fail] =
    let sub = ?c.arg(1, "show, revision, replace, add-rule, remove-rule, or diff")
    case sub
    of "show":
      let r = cl.exchange(policyShowMessage()).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlPolicyShowResult.decode(bytes).valueOr:
        return err(fail(ExitRc, "policy-show does not decode: " & error, $ecModule))
      let rulesJson = jsonOfBytes(res.rules_cbor)
      let kindStr =
        if res.kind.kind == LcnCtlPolicyShowResultKindChoiceKind.Allow_all:
          "allow-all"
        else:
          "capability-authority"
      var j = %*{"kind": kindStr, "rules": rulesJson}
      if res.source.isSome:
        j["source"] = %res.source.get
      if res.policy_revision.isSome:
        j["policy_revision"] = %res.policy_revision.get
      if res.decision_validity_ms.isSome:
        j["decision_validity_ms"] = %res.decision_validity_ms.get
      if res.remote_use_decision_ttl_ms.isSome:
        j["remote_use_decision_ttl_ms"] = %res.remote_use_decision_ttl_ms.get
      let revText =
        if res.policy_revision.isSome:
          " revision " & $res.policy_revision.get
        else:
          ""
      let text =
        "policy (" & kindStr & revText & ", " & $rulesJson.len & " operator rule(s)):\n" &
        diagOf(res.rules_cbor)
      ok(cl.done("policy show", j, text))
    of "revision":
      let r = cl.exchange(policyRevisionMessage()).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlPolicyRevisionResult.decode(bytes).valueOr:
        return err(fail(ExitRc, "policy-revision does not decode: " & error, $ecModule))
      ok(
        cl.done(
          "policy revision",
          %*{"policy_revision": res.policy_revision},
          "policy_revision " & $res.policy_revision,
        )
      )
    of "replace":
      let spec = ?c.arg(2, "@POLICY_FILE")
      let (rulesBytes, fileValMs, fileRuMs) = ?parsePolicyFileForReplace(spec)
      let cliValMs = ?c.uintOpt("decision-validity-ms")
      let cliRuMs = ?c.uintOpt("remote-use-ttl-ms")
      let effValMs = if cliValMs.isSome: cliValMs else: fileValMs
      let effRuMs = if cliRuMs.isSome: cliRuMs else: fileRuMs
      let r = cl.exchange(
        policyReplaceMessage(
          rulesBytes,
          effValMs,
          effRuMs,
          c.flag("clear-decision-validity"),
          c.flag("clear-remote-use-ttl"),
        )
      ).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlPolicyMutateResult.decode(bytes).valueOr:
        return err(fail(ExitRc, "policy-replace does not decode: " & error, $ecModule))
      let text =
        "policy replaced: revision " & $res.previous_revision & " -> " &
        $res.policy_revision & " (" & $res.rules & " operator rule(s))"
      ok(cl.done("policy replace", jsonOf(res.toCbor), text))
    of "add-rule":
      let rule = ?c.parsePolicyRuleFromCli(2)
      var joined = Opt.none(seq[byte])
      var res: LcnCtlPolicyMutateResult
      if c.flag("merge-into-existing"):
        let showR = cl.exchange(policyShowMessage()).valueOr:
          return err(error[0])
        let showBytes = ?outcomeOf(showR)
        let showRes = LcnCtlPolicyShowResult.decode(showBytes).valueOr:
          return err(fail(ExitRc, "policy-show does not decode: " & error, $ecModule))
        let curArr = decodeCbor(showRes.rules_cbor).valueOr:
          return
            err(fail(ExitRc, "current rules do not decode: " & error.msg, $ecModule))
        let newV = decodeCbor(rule.bytes).valueOr:
          return err(fail(ExitUsage, error.msg))
        let merged = mergeRuleIntoExisting(curArr.items, newV)
        joined = merged.joined.map(encodeCbor)
        let r = cl.exchange(
          policyReplaceMessage(
            encodeCbor(cborArray(merged.rules)),
            showRes.decision_validity_ms,
            showRes.remote_use_decision_ttl_ms,
            expectedRevision = showRes.policy_revision,
          )
        ).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        res = LcnCtlPolicyMutateResult.decode(bytes).valueOr:
          return
            err(fail(ExitRc, "policy-replace does not decode: " & error, $ecModule))
      else:
        let r = cl.exchange(policyAddRuleMessage(rule.bytes)).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        res = LcnCtlPolicyMutateResult.decode(bytes).valueOr:
          return
            err(fail(ExitRc, "policy-add-rule does not decode: " & error, $ecModule))
      let (own, shown) = ruleShown(rule, joined)
      var j = jsonOf(res.toCbor)
      for k, v in own.pairs:
        j[k] = v
      let text =
        "policy rule " & (if joined.isSome: "merged" else: "added") & ": revision " &
        $res.previous_revision & " -> " & $res.policy_revision & " (" & $res.rules &
        " operator rule(s))" & shown
      ok(cl.done("policy add-rule", j, text))
    of "remove-rule":
      let idxOpt = ?c.uintOpt("index")
      var idx32 = Opt.none(uint32)
      var ruleOpt = Opt.none(seq[byte])
      if idxOpt.isSome:
        if idxOpt.get > uint64(high(uint32)):
          return err(usage("--index out of range"))
        ?c.indexAlone()
        idx32 = Opt.some(uint32(idxOpt.get))
      else:
        ruleOpt = Opt.some((?c.parsePolicyRuleFromCli(2)).bytes)
      let r = cl.exchange(policyRemoveRuleMessage(idx32, ruleOpt)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlPolicyMutateResult.decode(bytes).valueOr:
        return
          err(fail(ExitRc, "policy-remove-rule does not decode: " & error, $ecModule))
      let text =
        "policy rule removed: revision " & $res.previous_revision & " -> " &
        $res.policy_revision & " (" & $res.rules & " operator rule(s))"
      ok(cl.done("policy remove-rule", jsonOf(res.toCbor), text))
    of "diff":
      let spec = ?c.arg(2, "@POLICY_FILE")
      let (wantBytes, _, _) = ?parsePolicyFileForReplace(spec)
      let r = cl.exchange(policyShowMessage()).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlPolicyShowResult.decode(bytes).valueOr:
        return err(fail(ExitRc, "policy-show does not decode: " & error, $ecModule))
      let curArr = decodeCbor(res.rules_cbor).valueOr:
        return err(fail(ExitRc, "current rules do not decode: " & error.msg, $ecModule))
      let wantArr = decodeCbor(wantBytes).valueOr:
        return err(fail(ExitUsage, "target rules do not decode: " & error.msg))
      var curSet, wantSet = initHashSet[seq[byte]]()
      var added, removed: seq[CborValue]
      for x in curArr.items:
        curSet.incl(encodeCbor(canonicalPolicyCbor(x)))
      for x in wantArr.items:
        wantSet.incl(encodeCbor(canonicalPolicyCbor(x)))
      for x in wantArr.items:
        if encodeCbor(canonicalPolicyCbor(x)) notin curSet:
          added.add(x)
      for x in curArr.items:
        if encodeCbor(canonicalPolicyCbor(x)) notin wantSet:
          removed.add(x)
      var addJ = newJArray()
      var remJ = newJArray()
      var lines: seq[string]
      for x in removed:
        remJ.add(jsonOf(x))
        lines.add("- " & toDiag(x))
      for x in added:
        addJ.add(jsonOf(x))
        lines.add("+ " & toDiag(x))
      let text =
        if lines.len == 0:
          "no policy differences"
        else:
          lines.join("\n")
      ok(cl.done("policy diff", %*{"added": addJ, "removed": remJ}, text))
    else:
      err(usage("unknown policy command " & sub))

  proc makeRcListenerAddress(
      hostPort: string, profile: string, serverName: Opt[string]
  ): Result[LogosNSRuntimeRemoteListenerAddress, Fail] =
    let (h, p) = parseHostPortSpec(hostPort).valueOr:
      return err(usage("listener address: " & error))
    ok(
      LogosNSRuntimeRemoteListenerAddress(
        kind:
          LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
        arm_logos_NS_runtime_Tls_tcp_runtime_address: LogosNSRuntimeTlsTcpRuntimeAddress(
          host: h, port: p, profile: profile, server_name: serverName
        ),
      )
    )

  proc setExposure(cl: var Client, m: LcnCtlMessage): Result[(seq[byte], bool), Fail] =
    ## [RDC-D1] One change of a listener or export: Runtime Control's answer,
    ## and whether it is persisted.
    let r = cl.exchange(m).valueOr:
      return err(error[0])
    let x = LcnCtlSetExposureResult.decode(?outcomeOf(r)).valueOr:
      return err(fail(ExitRc, "the answer does not decode: " & error, $ecModule))
    ok((x.response_cbor, x.persisted))

  proc cmdRemoteOnline(cl: var Client, c: Cli): Result[Done, Fail] =
    let sub = ?c.arg(1, "listener, export, open-admission, facade, or node")
    case sub
    of "listener":
      let op = ?c.arg(2, "ls, set, enable, or disable")
      case op
      of "ls", "list":
        let (_, bytes) = ?cl.callTyped(
          LcnCtlMethodKind.List_remote_listeners,
          LogosNSRuntimeControlListRemoteListenersRequest(),
          LogosNSRuntimeControlListRemoteListenersResponse,
        )
        ok(cl.done("remote listener ls", jsonOfBytes(bytes), diagOf(bytes)))
      of "set", "enable", "disable":
        let hp = ?c.wordOrOption(3, "address", "HOST:PORT")
        let profile = c.opt("profile").get(TlsTcpProfile)
        let lAddr = ?makeRcListenerAddress(hp, profile, c.opt("server-name"))
        let enabled =
          if op == "enable":
            true
          elif op == "disable":
            false
          else:
            (?c.boolOpt("enabled")).get(true)
        # [G1369] Without a flag logosd keeps the listener's own value.
        let rcEnabled =
          if c.flag("rc-enabled"):
            Opt.some(true)
          elif c.flag("no-rc-enabled"):
            Opt.some(false)
          else:
            Opt.none(bool)
        let addrBytes = lAddr.encode.valueOr:
          return err(fail(ExitUsage, "failed to encode listener address: " & error))
        let (bytes, persisted) = ?cl.setExposure(
          setListenerMessage(addrBytes, enabled, rcEnabled, c.flag("persist"))
        )
        let made = LogosNSRuntimeControlSetRemoteListenerResponse.decode(bytes).valueOr:
          return err(fail(ExitRc, "the response does not decode: " & error, $ecModule))
        let text =
          "remote listener " & hp & " (" & profile & ") enabled=" &
          $made.listener.enabled & " rc=" & $made.listener.runtime_control_enabled &
          (if persisted: " (persisted)" else: "")
        ok(cl.done("remote listener " & op, jsonOfBytes(bytes), text))
      else:
        err(usage("unknown remote listener command " & op))
    of "export":
      let op = ?c.arg(2, "ls, set, enable, or disable")
      case op
      of "ls", "list":
        var req = LogosNSRuntimeControlListProviderExportsRequest()
        if c.opt("listener").isSome:
          req.listener = Opt.some(
            ?makeRcListenerAddress(
              c.opt("listener").get,
              c.opt("profile").get(TlsTcpProfile),
              c.opt("server-name"),
            )
          )
        let (_, bytes) = ?cl.callTyped(
          LcnCtlMethodKind.List_provider_exports, req,
          LogosNSRuntimeControlListProviderExportsResponse,
        )
        ok(cl.done("remote export ls", jsonOfBytes(bytes), diagOf(bytes)))
      of "set", "enable", "disable":
        let listener = ?c.firstOpt("listener", "address")
        let hp =
          if listener.isSome:
            listener.get
          else:
            ?c.arg(3, "HOST:PORT")
        let prov =
          ?c.wordOrOption((if listener.isSome: 3 else: 4), "provider", "PROVIDER")
        let profile = c.opt("profile").get(TlsTcpProfile)
        let lAddr = ?makeRcListenerAddress(hp, profile, c.opt("server-name"))
        let enabled =
          if op == "enable":
            true
          elif op == "disable":
            false
          else:
            (?c.boolOpt("enabled")).get(true)
        let rec = LogosNSRuntimeControlProviderExportRecord(
          listener: lAddr,
          provider: LogosNSRuntimeModuleProviderAddress(provider: prov),
          enabled: enabled,
        )
        let recBytes = rec.encode.valueOr:
          return err(fail(ExitUsage, "failed to encode export record: " & error))
        let (bytes, persisted) =
          ?cl.setExposure(setExportMessage(recBytes, c.flag("persist")))
        let text =
          "remote export " & prov & " on " & hp & " (" & profile & ") enabled=" &
          $enabled & (if persisted: " (persisted)" else: "")
        ok(cl.done("remote export " & op, jsonOfBytes(bytes), text))
      else:
        err(usage("unknown remote export command " & op))
    of "open-admission":
      let op = ?c.arg(2, "on, off, or status")
      case op
      of "on", "off":
        let r = cl.exchange(setOpenAdmissionMessage(op == "on")).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        let res = LcnCtlOpenAdmissionStatusResult.decode(bytes).valueOr:
          return
            err(fail(ExitRc, "set-open-admission does not decode: " & error, $ecModule))
        ok(
          cl.done(
            "remote open-admission " & op,
            %*{"enabled": res.enabled, "next_start": res.next_start},
            "open-admission enabled=" & $res.enabled & " next-start=" & $res.next_start,
          )
        )
      of "status":
        let r = cl.exchange(openAdmissionStatusMessage()).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        let res = LcnCtlOpenAdmissionStatusResult.decode(bytes).valueOr:
          return err(
            fail(ExitRc, "open-admission-status does not decode: " & error, $ecModule)
          )
        ok(
          cl.done(
            "remote open-admission status",
            %*{"enabled": res.enabled, "next_start": res.next_start},
            "open-admission enabled=" & $res.enabled & " next-start=" & $res.next_start,
          )
        )
      else:
        err(usage("remote open-admission takes on, off, or status"))
    of "facade":
      let op = ?c.arg(2, "ls, add, or remove")
      case op
      of "ls", "list":
        let r = cl.exchange(facadeLsMessage()).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        let res = LcnCtlFacadeLsResult.decode(bytes).valueOr:
          return err(fail(ExitRc, "facade-ls does not decode: " & error, $ecModule))
        ok(
          cl.done(
            "remote facade ls",
            %*{"facades": jsonOfBytes(res.facades_cbor)},
            diagOf(res.facades_cbor),
          )
        )
      of "add":
        var facBytes: seq[byte]
        if c.args.len > 3 and c.args[3].startsWith("@"):
          facBytes = ?readValue(c.args[3])
        else:
          let prov = ?c.wordOrOption(3, "provider", "@FILE, PROVIDER")
          let modName = c.opt("module").valueOr:
            return err(usage("remote facade add requires --module NAME"))
          let cSpec = c.opt("contract").valueOr:
            return err(usage("remote facade add requires --contract @FILE|HEX"))
          let resolved = resolveContractSpec(
            cSpec, c.optAll("interface"), c.optAll("supporting")
          ).valueOr:
            return err(fail(ExitUsage, error))
          if resolved.root.len != 32:
            return err(
              usage("remote facade --contract must resolve to a 32-byte schema root")
            )
          let remRt = (?c.firstOpt("remote-runtime", "runtime")).valueOr:
            return err(usage("remote facade add requires --remote-runtime UUID"))
          let hp = c.opt("address").valueOr:
            return err(usage("remote facade add requires --address HOST:PORT"))
          let (h, p) = parseHostPortSpec(hp).valueOr:
            return err(usage("--address: " & error))
          let addrCbor = makeListenerAddressCbor(
            h, p, c.opt("profile").get(TlsTcpProfile), c.opt("server-name")
          )
          var targetEntries: seq[CborEntry] =
            @[(cbor("runtime_instance_id"), cbor(remRt)), (cbor("address"), addrCbor)]
          if c.opt("remote-provider").isSome:
            targetEntries.add((cbor("provider"), cbor(c.opt("remote-provider").get)))
          if c.opt("remote-module").isSome:
            targetEntries.add((cbor("module"), cbor(c.opt("remote-module").get)))
          var fEntries: seq[CborEntry] = @[
            (cbor("provider"), cbor(prov)),
            (cbor("module"), cbor(modName)),
            (cbor("primary_contract"), commitmentCbor(resolved.root)),
            (cbor("target"), cborMap(targetEntries)),
          ]
          if c.flag("started"):
            fEntries.add((cbor("started"), cbor(true)))
          facBytes = encodeCbor(cborMap(fEntries))
        let r = cl.exchange(facadeAddMessage(facBytes)).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        let res = LcnCtlFacadeMutateResult.decode(bytes).valueOr:
          return err(fail(ExitRc, "facade-add does not decode: " & error, $ecModule))
        ok(
          cl.done(
            "remote facade add",
            jsonOf(res.toCbor),
            "facade " & res.provider & " added (" & $res.count & " total)",
          )
        )
      of "remove":
        let prov = ?c.arg(3, "PROVIDER")
        let r = cl.exchange(facadeRemoveMessage(prov)).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        let res = LcnCtlFacadeMutateResult.decode(bytes).valueOr:
          return err(fail(ExitRc, "facade-remove does not decode: " & error, $ecModule))
        ok(
          cl.done(
            "remote facade remove",
            jsonOf(res.toCbor),
            "facade " & res.provider & " removed (" & $res.count & " remaining)",
          )
        )
      else:
        err(usage("unknown remote facade command " & op))
    of "node":
      let op = ?c.arg(2, "ls, add, or remove")
      case op
      of "ls", "list":
        let r = cl.exchange(remoteNodeLsMessage()).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        let res = LcnCtlRemoteNodeLsResult.decode(bytes).valueOr:
          return
            err(fail(ExitRc, "remote-node-ls does not decode: " & error, $ecModule))
        ok(
          cl.done(
            "remote node ls",
            %*{"nodes": jsonOfBytes(res.nodes_cbor)},
            diagOf(res.nodes_cbor),
          )
        )
      of "add":
        var nodeBytes: seq[byte]
        if c.args.len > 3 and c.args[3].startsWith("@"):
          nodeBytes = ?readValue(c.args[3])
        else:
          let nm = ?c.arg(3, "NODE_NAME")
          let rtId = (?c.firstOpt("runtime", "remote-runtime")).valueOr:
            return err(usage("remote node add requires --runtime UUID"))
          let hp = c.opt("address").valueOr:
            return err(usage("remote node add requires --address HOST:PORT"))
          let (h, p) = parseHostPortSpec(hp).valueOr:
            return err(usage("--address: " & error))
          let prof = c.opt("profile").get(TlsTcpProfile)
          let addrCbor = makeListenerAddressCbor(h, p, prof, c.opt("server-name"))
          var epEntries: seq[CborEntry] =
            @[(cbor("runtime_instance_id"), cbor(rtId)), (cbor("address"), addrCbor)]
          if c.opt("admission-listener").isSome and c.opt("admission-provider").isSome:
            let (ah, ap) = parseHostPortSpec(c.opt("admission-listener").get).valueOr:
              return err(usage("--admission-listener: " & error))
            epEntries.add(
              (
                cbor("admission"),
                cborMap(
                  (
                    cbor("listener"),
                    makeListenerAddressCbor(
                      ah, ap, TlsOpenTcpProfile, c.opt("server-name")
                    ),
                  ),
                  (cbor("provider"), cbor(c.opt("admission-provider").get)),
                ),
              )
            )
          nodeBytes = encodeCbor(
            cborMap((cbor("name"), cbor(nm)), (cbor("endpoint"), cborMap(epEntries)))
          )
        let r = cl.exchange(remoteNodeAddMessage(nodeBytes)).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        let res = LcnCtlRemoteNodeMutateResult.decode(bytes).valueOr:
          return
            err(fail(ExitRc, "remote-node-add does not decode: " & error, $ecModule))
        ok(
          cl.done(
            "remote node add",
            jsonOf(res.toCbor),
            "remote node " & res.name & " added (" & $res.count & " total, live_pushed=" &
              $res.live_pushed & ")",
          )
        )
      of "remove":
        let nm = ?c.arg(3, "NODE_NAME")
        let r = cl.exchange(remoteNodeRemoveMessage(nm)).valueOr:
          return err(error[0])
        let bytes = ?outcomeOf(r)
        let res = LcnCtlRemoteNodeMutateResult.decode(bytes).valueOr:
          return
            err(fail(ExitRc, "remote-node-remove does not decode: " & error, $ecModule))
        ok(
          cl.done(
            "remote node remove",
            jsonOf(res.toCbor),
            "remote node " & res.name & " removed (" & $res.count &
              " remaining, live_pushed=" & $res.live_pushed & ")",
          )
        )
      else:
        err(usage("unknown remote node command " & op))
    else:
      err(usage("unknown remote command " & sub))

  proc cmdOrchestration(cl: var Client, c: Cli): Result[Done, Fail] =
    let sub = ?c.arg(1, "show, set-restart, add-start, or remove-start")
    let showRes = cl.exchange(orchestrationShowMessage()).valueOr:
      return err(error[0])
    let showBytes = ?outcomeOf(showRes)
    let curOrchRes = LcnCtlOrchestrationResult.decode(showBytes).valueOr:
      return
        err(fail(ExitRc, "orchestration-show does not decode: " & error, $ecModule))
    if sub == "show":
      return ok(
        cl.done(
          "orchestration show",
          jsonOfBytes(curOrchRes.orchestration_cbor),
          diagOf(curOrchRes.orchestration_cbor),
        )
      )
    var orch = LcnDcOrchestration.decode(curOrchRes.orchestration_cbor).valueOr:
      return
        err(fail(ExitRc, "orchestration value does not decode: " & error, $ecModule))
    case sub
    of "add-start":
      let inst = ?c.arg(2, "INSTANCE")
      var list = orch.start.get(@[])
      if inst notin list:
        list.add(inst)
      orch.start = Opt.some(list)
    of "remove-start":
      let inst = ?c.arg(2, "INSTANCE")
      var list = orch.start.get(@[])
      let idx = list.find(inst)
      if idx < 0:
        return
          err(fail(ExitUsage, "instance " & inst & " is not in orchestration.start"))
      list.delete(idx)
      orch.start =
        if list.len > 0:
          Opt.some(list)
        else:
          Opt.none(seq[string])
    of "set-restart":
      let mode = ?c.arg(2, "disabled or backoff")
      var nextRestart: LcnDcRestart
      case mode
      of "disabled":
        nextRestart = LcnDcRestart(kind: LcnDcRestartKind.Disabled)
      of "backoff":
        let initMs = (?c.uintOpt("initial-delay-ms")).get(1_000'u64)
        let maxMs = (?c.uintOpt("max-delay-ms")).get(30_000'u64)
        let mult = (?c.uintOpt("multiplier")).get(2'u64)
        let stableMs = (?c.uintOpt("stable-ms")).get(60_000'u64)
        let maxAtt = ?c.uintOpt("max-attempts")
        nextRestart = LcnDcRestart(
          kind: LcnDcRestartKind.Backoff,
          arm_Backoff: LcnDcRestartARBackoffMap(
            initial_delay_ms: uint32(initMs),
            max_delay_ms: uint32(maxMs),
            multiplier: uint32(mult),
            max_attempts:
              (if maxAtt.isSome: Opt.some(uint32(maxAtt.get))
              else: Opt.none(uint32)),
            stable_ms: uint32(stableMs),
          ),
        )
      else:
        return err(usage("orchestration set-restart takes disabled or backoff"))
      if c.opt("instance").isSome:
        let inst = c.opt("instance").get
        var ovs = orch.overrides.get(@[])
        var found = false
        for i in 0 ..< ovs.len:
          if ovs[i].instance == inst:
            ovs[i].restart = nextRestart
            found = true
            break
        if not found:
          ovs.add(LcnDcOverride(instance: inst, restart: nextRestart))
        orch.overrides = Opt.some(ovs)
      else:
        orch.restart = Opt.some(nextRestart)
    else:
      return err(usage("unknown orchestration command " & sub))
    let encOrch = orch.encode.valueOr:
      return err(fail(ExitUsage, "failed to encode orchestration: " & error))
    let updRes = cl.exchange(orchestrationUpdateMessage(encOrch)).valueOr:
      return err(error[0])
    let updBytes = ?outcomeOf(updRes)
    let outOrch = LcnCtlOrchestrationResult.decode(updBytes).valueOr:
      return
        err(fail(ExitRc, "orchestration-update does not decode: " & error, $ecModule))
    ok(
      cl.done(
        "orchestration " & sub,
        jsonOfBytes(outOrch.orchestration_cbor),
        diagOf(outOrch.orchestration_cbor),
      )
    )

  proc cmdDaemonLive(cl: var Client, c: Cli, s: Session): Result[Done, Fail] =
    let sub =
      ?c.arg(1, "stop, routing, ordering, stop-deadline, or register-declaration")
    case sub
    of "stop":
      cl.cmdStop(c, s)
    of "routing":
      var routingBytes: seq[byte]
      if c.flag("clear"):
        routingBytes = encodeCbor(cborArray(@[]))
      else:
        routingBytes = ?readValue(?c.arg(2, "@ROUTING_FILE"))
      let r = cl.exchange(routingSetMessage(routingBytes)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlCountResult.decode(bytes).valueOr:
        return err(fail(ExitRc, "routing-set does not decode: " & error, $ecModule))
      ok(
        cl.done(
          "daemon routing",
          jsonOf(res.toCbor),
          "routing updated (" & $res.count & " rule(s))",
        )
      )
    of "ordering":
      var ordBytes: seq[byte]
      if c.flag("clear"):
        ordBytes = encodeCbor(cborArray(@[]))
      elif c.optAll("pair").len > 0:
        var items: seq[CborValue]
        for pair in c.optAll("pair"):
          let sep = pair.find(':')
          if sep <= 0 or sep >= pair.len - 1:
            return err(usage("--pair expects PREREQUISITE:DEPENDENT, got " & pair))
          items.add(
            cborMap(
              (cbor("prerequisite"), cbor(pair[0 ..< sep])),
              (cbor("dependent"), cbor(pair[sep + 1 .. ^1])),
            )
          )
        ordBytes = encodeCbor(cborArray(items))
      else:
        ordBytes = ?readValue(?c.arg(2, "@ORDERING_FILE"))
      let r = cl.exchange(orderingSetMessage(ordBytes)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlCountResult.decode(bytes).valueOr:
        return err(fail(ExitRc, "ordering-set does not decode: " & error, $ecModule))
      ok(
        cl.done(
          "daemon ordering",
          jsonOf(res.toCbor),
          "ordering updated (" & $res.count & " edge(s))",
        )
      )
    of "stop-deadline":
      let modOpt = c.opt("module")
      let instOpt = c.opt("instance")
      var msOpt = Opt.none(uint64)
      if not c.flag("clear"):
        let rawMs = ?c.firstOpt("ms", "deadline-ms")
        if rawMs.isNone:
          return err(usage("daemon stop-deadline requires --ms N or --clear"))
        msOpt = Opt.some(?durationMs("ms", rawMs.get, uint64(high(uint32))))
      let r = cl.exchange(stopDeadlineSetMessage(modOpt, instOpt, msOpt)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlCountResult.decode(bytes).valueOr:
        return
          err(fail(ExitRc, "stop-deadline-set does not decode: " & error, $ecModule))
      ok(
        cl.done(
          "daemon stop-deadline",
          jsonOf(res.toCbor),
          "stop deadline updated (" & $res.count & " override(s))",
        )
      )
    of "register-declaration":
      let declBytes = ?readValue(?c.arg(2, "@DECLARATION_FILE"))
      let r = cl.exchange(registerDeclarationMessage(declBytes)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlCountResult.decode(bytes).valueOr:
        return
          err(fail(ExitRc, "register-declaration does not decode: " & error, $ecModule))
      ok(
        cl.done(
          "daemon register-declaration",
          jsonOf(res.toCbor),
          "declaration registered (" & $res.count & " declaration(s))",
        )
      )
    else:
      err(usage("unknown daemon command " & sub))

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
        if c.flag("stop-removed"):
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
        if c.flag("force"):
          Opt.some(true)
        else:
          Opt.none(bool)
      var deadlineOpt = Opt.none(uint32)
      let dm = ?c.uintOpt("deadline-ms")
      if dm.isSome:
        if dm.get > uint64(high(uint32)):
          return err(usage("--deadline-ms out of range"))
        deadlineOpt = Opt.some(uint32(dm.get))
      let again =
        if c.flag("start-again"):
          Opt.some(true)
        else:
          Opt.none(bool)
      let r = cl.exchange(stopGroupMessage(group, forceOpt, deadlineOpt, again)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlStopGroupResult.decode(bytes).valueOr:
        return
          err(fail(ExitRc, "stop-group response does not decode: " & error, $ecModule))
      var text =
        res.group & ": stopped=" & $res.stopped.len & " forced=" & $res.forced &
        " host_ended=" & $res.host_ended
      if res.started_again.isSome:
        text.add " started_again=" & $res.started_again.get
      if res.not_ready.isSome:
        text.add " (" & res.not_ready.get & ")"
      if not res.started_again.get(true):
        # [IMPL-DECISION G1474] A script that goes on needs the member. The answer is whole.
        var f = fail(ExitRc, text, $ecNotReady)
        f.result = jsonOfBytes(bytes)
        return err(f)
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
    of "create":
      var gBytes: seq[byte]
      let file = ?c.groupFile(2)
      if file.isSome:
        gBytes = file.get[1]
        let v = decodeCbor(gBytes).valueOr:
          return err(fail(ExitUsage, error.msg))
        let name = v.lookup("name")
        if name.isSome and name.get.kind == ckText:
          ?sameGroup(file.get[0], name.get.text)
      else:
        let name = ?c.arg(2, "GROUP_NAME")
        var membersArr: seq[CborValue]
        for ms in c.optAll("member"):
          let col = ms.find(':')
          if col <= 0 or col >= ms.len - 1:
            return err(usage("--member expects MODULE:SIGNER_HEX"))
          let mName = ms[0 ..< col]
          let sHex = ms[col + 1 .. ^1]
          let sBytes = hex.fromHex(sHex).valueOr:
            return err(usage("--member signer hex: " & error))
          if sBytes.len != PackageSignerKeyLen:
            return err(usage("--member signer must be 48 bytes (96 hex chars)"))
          membersArr.add(
            cborMap((cbor("module"), cbor(mName)), (cbor("signer"), cbor(sBytes)))
          )
        var entries: seq[CborEntry] = @[
          (cbor("name"), cbor(name)),
          (cbor("placement"), cbor("process")),
          (cbor("members"), cborArray(membersArr)),
        ]
        if c.opt("program").isSome:
          entries.add((cbor("program"), cbor(c.opt("program").get)))
        if c.opt("bootstrap-member").isSome:
          entries.add((cbor("bootstrap_member"), cbor(c.opt("bootstrap-member").get)))
        if c.flag("allow-solo-fallback"):
          entries.add((cbor("allow_solo_fallback"), cbor(true)))
        if c.flag("allow-runtime-admission"):
          entries.add((cbor("allow_runtime_admission"), cbor(true)))
        if c.hasInlinePermFlags():
          var ctrls: seq[CborValue]
          for ps in ?c.collectInlinePermissions():
            ctrls.add(
              cborMap(
                (cbor("permission"), cbor(ps.permission)),
                (cbor("constraints"), cbor(ps.constraints)),
              )
            )
          entries.add((cbor("controls"), cborArray(ctrls)))
        let recMode = ?c.firstOpt("recovery-mode", "restart-policy")
        if recMode.isSome:
          entries.add((cbor("recovery"), cborMap((cbor("mode"), cbor(recMode.get)))))
        gBytes = encodeCbor(cborMap(entries))
      let r = cl.exchange(groupCreateMessage(gBytes)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlGroupMutateResult.decode(bytes).valueOr:
        return err(fail(ExitRc, "group-create does not decode: " & error, $ecModule))
      ok(
        cl.done(
          "group create",
          jsonOf(res.toCbor),
          "group " & res.group & " created (runtime_group_revision=" &
            $res.runtime_group_revision & ")",
        )
      )
    of "delete":
      let group = ?c.arg(2, "GROUP")
      let r = cl.exchange(groupDeleteMessage(group)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlGroupMutateResult.decode(bytes).valueOr:
        return err(fail(ExitRc, "group-delete does not decode: " & error, $ecModule))
      ok(
        cl.done(
          "group delete",
          jsonOf(res.toCbor),
          "group " & res.group & " deleted (runtime_group_revision=" &
            $res.runtime_group_revision & ")",
        )
      )
    of "set-controls":
      let group = ?c.arg(2, "GROUP")
      var rcPerms: seq[LogosNSRuntimeControlPermissionSetting]
      if c.flag("clear"):
        rcPerms = @[]
      elif c.args.len > 3 and c.args[3].startsWith("@"):
        rcPerms = ?parsePermissionsFile(c.args[3])
      elif c.hasInlinePermFlags():
        rcPerms = ?c.collectInlinePermissions()
      else:
        return err(
          usage(
            "group set-controls requires @FILE, inline permission flags, or --clear"
          )
        )
      var ctlPerms: seq[LcnCtlPermissionSetting]
      for p in rcPerms:
        ctlPerms.add(
          LcnCtlPermissionSetting(permission: p.permission, constraints: p.constraints)
        )
      let r = cl.exchange(groupSetControlsMessage(group, ctlPerms)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlGroupMutateResult.decode(bytes).valueOr:
        return
          err(fail(ExitRc, "group-set-controls does not decode: " & error, $ecModule))
      ok(
        cl.done(
          "group set-controls",
          jsonOf(res.toCbor),
          "group " & res.group & " controls updated (rev=" & $res.runtime_group_revision &
            ", restart_required=" & $res.restart_required & ")",
        )
      )
    of "set-recovery":
      let group = ?c.arg(2, "GROUP")
      var recBytes: seq[byte]
      if c.args.len > 3 and c.args[3].startsWith("@"):
        recBytes = ?readValue(c.args[3])
      else:
        let mode = c.opt("mode").valueOr:
          return err(usage("group set-recovery requires @FILE or --mode MODE"))
        var entries: seq[CborEntry] = @[(cbor("mode"), cbor(mode))]
        for (flag, field) in [
          ("settle-ms", "settle_ms"),
          ("crash-window-ms", "crash_window_ms"),
          ("max-group-restarts", "max_group_restarts"),
          ("quarantine-after", "quarantine_after"),
          ("backoff-initial-ms", "backoff_initial_ms"),
          ("backoff-max-ms", "backoff_max_ms"),
        ]:
          let u = ?c.uintOpt(flag)
          if u.isSome:
            entries.add((cbor(field), cbor(u.get)))
        recBytes = encodeCbor(cborMap(entries))
      let r = cl.exchange(groupSetRecoveryMessage(group, recBytes)).valueOr:
        return err(error[0])
      let bytes = ?outcomeOf(r)
      let res = LcnCtlGroupMutateResult.decode(bytes).valueOr:
        return
          err(fail(ExitRc, "group-set-recovery does not decode: " & error, $ecModule))
      ok(
        cl.done(
          "group set-recovery",
          jsonOf(res.toCbor),
          "group " & res.group & " recovery updated",
        )
      )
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
    of "catalog":
      cl.cmdReloadPackageCatalog(c)
    of "reload-remote-trust":
      cl.cmdReloadRemoteTrust(c)
    of "policy":
      cl.cmdPolicy(c)
    of "remote":
      cl.cmdRemoteOnline(c)
    of "orchestration":
      cl.cmdOrchestration(c)
    of "daemon":
      cl.cmdDaemonLive(c, s)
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
    let ms = if c.timeoutGiven: c.timeoutMs else: DaemonStartMs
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
    if c.flag("wait-ready"):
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
    if c.flag("wait-ready") and watch.len > 0:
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

    let progress = action in ["install", "remove", "update"] and c.flag("progress")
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

  proc auditQueryOf(c: Cli): Result[LcnCliCommand, Fail] =
    ## [RDC-F6; S15] `audit query`: invokes `logos_capability_authority.query_audit`
    ## through `lcn_call`.
    let lim = ?c.uintOpt("limit")
    if lim.isSome and lim.get > uint64(high(uint32)):
      return err(usage("--limit out of range"))
    let sinceOpt = ?c.uintOpt("from")
    let untilOpt = ?c.uintOpt("to")
    let cmd = LcnCliAuditQueryCommand(
      record_consumer: c.opt("consumer"),
      target_instance: c.opt("target"),
      decision_id: c.opt("decision-id"),
      grant_id: c.opt("grant-id"),
      operation: c.opt("kind"),
      since: sinceOpt,
      until: untilOpt,
      limit: (if lim.isSome: Opt.some(uint32(lim.get)) else: Opt.none(uint32)),
    )
    ok(
      LcnCliCommand(
        kind: LcnCliCommandKind.lcn_Cli_audit_query_command,
        arm_lcn_Cli_audit_query_command: cmd,
      )
    )

  proc grantOf(c: Cli): Result[LcnCliCommand, Fail] =
    ## [5-8 Option 2; G728; RDC-F6] `grant issue|ls|list|get|revoke`: invokes
    ## `logos_capability_authority.{issue_grant,list_grants,get_grant,revoke_grant}`
    ## through `lcn_call` (S15).
    let action = ?c.arg(1, "issue, ls, get, or revoke")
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
    if action in ["ls", "list"]:
      var statusOpt = Opt.none(LcnCliGrantListCommandStatusChoice)
      if c.opt("status").isSome:
        case c.opt("status").get
        of "active":
          statusOpt = Opt.some(
            LcnCliGrantListCommandStatusChoice(
              kind: LcnCliGrantListCommandStatusChoiceKind.Active
            )
          )
        of "expired":
          statusOpt = Opt.some(
            LcnCliGrantListCommandStatusChoice(
              kind: LcnCliGrantListCommandStatusChoiceKind.Expired
            )
          )
        of "revoked":
          statusOpt = Opt.some(
            LcnCliGrantListCommandStatusChoice(
              kind: LcnCliGrantListCommandStatusChoiceKind.Revoked
            )
          )
        else:
          return err(usage("--status must be active, expired, or revoked"))
      let lim = ?c.uintOpt("limit")
      if lim.isSome and lim.get > uint64(high(uint16)):
        return err(usage("--limit must be 1..65535"))
      return ok(
        LcnCliCommand(
          kind: LcnCliCommandKind.lcn_Cli_grant_list_command,
          arm_lcn_Cli_grant_list_command: LcnCliGrantListCommand(
            target_instance: c.opt("target"),
            status: statusOpt,
            limit: (if lim.isSome: Opt.some(uint16(lim.get))
            else: Opt.none(uint16)),
          ),
        )
      )
    if action == "get":
      let id = ?c.arg(2, "GRANT_ID")
      if c.args.len > 3:
        return err(usage("grant get takes one GRANT_ID"))
      if id.len notin 1 .. 128:
        return err(usage("a grant id is 1 to 128 bytes"))
      return ok(
        LcnCliCommand(
          kind: LcnCliCommandKind.lcn_Cli_grant_get_command,
          arm_lcn_Cli_grant_get_command: LcnCliGrantGetCommand(grant_id: id),
        )
      )
    if action != "issue":
      return err(
        usage(
          "unknown grant action " & action & " (expected issue, ls, get, or revoke)"
        )
      )
    if c.args.len > 2:
      return err(usage("grant issue takes options only, no extra positional arguments"))
    let named = ?c.firstOpt("scope", "kind")
    if c.flag("admission") or named.get("") == "admission":
      return err(
        fail(
          ExitUsage,
          "INVALID_PARAMS: admission scope is not valid in grants (SPEC CA §3.6 l.472)",
          $ecInvalidParams,
        )
      )
    let scope = named.get("provider-access")
    c.line.holdsGrant(scope, ["target", "expires-in", "scope", "kind", "node"]).isOkOr:
      return err(usage(error))
    let target = c.opt("target")
    if target.isNone or target.get.len == 0:
      return err(usage("grant issue requires --target INSTANCE"))
    var expiresInMs = Opt.none(uint64)
    let expOpt = c.opt("expires-in")
    if expOpt.isSome:
      expiresInMs =
        Opt.some(?durationMs("expires-in", expOpt.get, 365'u64 * 86_400_000'u64))
    let scopeSpec = ?c.scopeSpecOf(scope, grant = true)
    let scopesBytes = buildGrantScopesCbor(scopeSpec).valueOr:
      let code =
        if "INVALID_PARAMS" in error:
          $ecInvalidParams
        else:
          ""
      return err(fail(ExitUsage, error, code))
    ok(
      LcnCliCommand(
        kind: LcnCliCommandKind.lcn_Cli_grant_scopes_command,
        arm_lcn_Cli_grant_scopes_command: LcnCliGrantScopesCommand(
          target_instance: target.get,
          scopes_cbor: scopesBytes,
          expires_in_ms: expiresInMs,
        ),
      )
    )

  proc commandOf(c: Cli, files: var FileHandles): Result[LcnCliCommand, Fail] =
    if c.args[0] == "grant":
      return c.grantOf()
    if c.args[0] == "audit":
      return c.auditQueryOf()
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
    lockSession(s).mapErr(offlineFail)

  proc lockTarget(path: string): Result[DurableLock, Fail] =
    ## [IMPL-DECISION G1389] A file in a session's directory belongs to who holds
    ## that session: the lock is taken before the file is read, and logosd's own
    ## refuses the command. Elsewhere there is nothing to hold.
    let held = sessionHolding(path)
    if held.isNone:
      return ok(DurableLock())
    lockSession(held.get).mapErr(
      proc(e: string): Fail =
        offlineFail(
          path & " belongs to the session " & held.get.dir & ": " & e &
            "; the same command without --file changes a session that runs, where " &
            "it can"
        )
    )

  proc writeTarget(
      path: string, bytes: openArray[byte], fresh = false
  ): Result[void, Fail] =
    ## A file a command makes, under its session's lock if it goes into one;
    ## `fresh`: it must not be there yet [G1390].
    var lock = ?lockTarget(path)
    defer:
      lock.release()
    let written =
      if fresh:
        writeNewFile(path, bytes)
      else:
        writeAtomicFile(path, bytes)
    written.isOkOr:
      return err(fail(ExitUsage, error))
    ok()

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
      exe = programsExe(getAppFilename()),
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
    if c.flag("print-template"):
      return ok(
        Done(
          deployment: "production",
          command: "init",
          result: newJString(configTemplate()),
          text: configTemplate(),
        )
      )
    var o = InitOptions(
      development: c.flag("development"), exe: programsExe(getAppFilename())
    )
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
      return err(offlineFail(error))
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

  # Track B: Standalone/Offline Builders (schema, permissions encode, policy --file) --

  proc standaloneDone(command: string, r: JsonNode, text: string): Done =
    Done(deployment: "standalone", command: command, result: r, text: text)

  proc docRootsJson(d: ContractDocRoots): JsonNode =
    var ms = newJObject()
    for m in d.methods:
      ms[m.name] = %toHex(m.subtree).toLowerAscii
    var es = newJObject()
    for e in d.events:
      es[e.name] = %toHex(e.subtree).toLowerAscii
    result = %*{
      "place": d.place,
      "namespace": d.namespace,
      "root": toHex(d.root).toLowerAscii,
      "methods": ms,
      "events": es,
    }
    if d.module.isSome:
      result["module"] = %d.module.get

  proc cmdSchema(c: Cli): Result[Done, Fail] =
    let sub = ?c.arg(1, "roots, config-decl, or encode-config")
    case sub
    of "roots":
      let path = ?c.arg(2, "FILE.cddl or FILE.lcnbd")
      let rep = inspectSchemaRoots(
        path,
        c.optAll("interface"),
        c.optAll("supporting"),
        c.optAll("extends"),
        ?c.listOpt("method"),
        ?c.listOpt("event"),
      ).valueOr:
        return err(fail(ExitUsage, error))
      var j = newJObject()
      var lines: seq[string]
      if rep.primary.isSome:
        let p = rep.primary.get
        j["primary"] = docRootsJson(p)
        j["root"] = %toHex(p.root).toLowerAscii
        lines.add("primary " & p.namespace & ": " & toHex(p.root).toLowerAscii)
      var implArr = newJArray()
      for ic in rep.implements:
        implArr.add(docRootsJson(ic))
        lines.add("implements " & ic.namespace & ": " & toHex(ic.root).toLowerAscii)
      j["implements"] = implArr
      var extArr = newJArray()
      for ec in rep.extends:
        extArr.add(docRootsJson(ec))
        lines.add("extends " & ec.namespace & ": " & toHex(ec.root).toLowerAscii)
      j["extends"] = extArr
      var mObj = newJObject()
      for m in rep.methods:
        mObj[m.name] = %toHex(m.subtree).toLowerAscii
        lines.add("  method " & m.name & ": " & toHex(m.subtree).toLowerAscii)
      j["methods"] = mObj
      var eObj = newJObject()
      for e in rep.events:
        eObj[e.name] = %toHex(e.subtree).toLowerAscii
        lines.add("  event " & e.name & ": " & toHex(e.subtree).toLowerAscii)
      j["events"] = eObj
      if rep.configuration.isSome:
        let cfg = rep.configuration.get
        j["configuration"] = %*{
          "root": cfg.root,
          "schema_root": toHex(cfg.schemaRoot).toLowerAscii,
          "schema_subtree_root": toHex(cfg.subtreeRoot).toLowerAscii,
          "live_reconfiguration": cfg.liveReconfiguration,
        }
        lines.add(
          "configuration " & cfg.root & ": schema_root=" &
            toHex(cfg.schemaRoot).toLowerAscii & " subtree_root=" &
            toHex(cfg.subtreeRoot).toLowerAscii
        )
      ok(standaloneDone("schema roots", j, lines.join("\n")))
    of "config-decl":
      let cddlPath = c.opt("cddl").valueOr:
        return err(usage("schema config-decl requires --cddl FILE.cddl"))
      let rootRule = c.opt("root").valueOr:
        return err(usage("schema config-decl requires --root RULE"))
      let outPath = c.opt("out").valueOr:
        return err(usage("schema config-decl requires --out FILE.cbor"))
      let built = buildConfigDecl(
        cddlPath, rootRule, c.opt("default-json"), c.flag("live")
      ).valueOr:
        return err(fail(ExitUsage, error))
      ?writeTarget(outPath, built.bytes)
      var j = %*{
        "out": outPath,
        "root": built.root,
        "schema_root": toHex(built.schemaRoot).toLowerAscii,
        "schema_subtree_root": toHex(built.subtreeRoot).toLowerAscii,
        "live_reconfiguration": built.liveReconfiguration,
        "bytes": built.bytes.len,
      }
      if built.defaultValueRoot.isSome:
        j["default_value_root"] = %toHex(built.defaultValueRoot.get).toLowerAscii
      let text =
        "written " & outPath & " (root=" & built.root & ", schema_root=" &
        toHex(built.schemaRoot).toLowerAscii & ", subtree_root=" &
        toHex(built.subtreeRoot).toLowerAscii & ")"
      ok(standaloneDone("schema config-decl", j, text))
    of "encode-config":
      let outPath = c.opt("out").valueOr:
        return err(usage("schema encode-config requires --out FILE.cbor"))
      let encoded = encodeConfigValue(
        declPath = c.opt("decl"),
        cddlPath = c.opt("cddl"),
        rootRule = c.opt("root"),
        basePath = c.opt("base"),
        jsonStr = c.opt("value-json"),
        jsonFile = c.opt("json-file"),
        patchJsonStr = ?c.patchOf(),
        setArgs = c.optAll("set"),
      ).valueOr:
        return err(fail(ExitUsage, error))
      ?writeTarget(outPath, encoded.bytes)
      let j = %*{
        "out": outPath,
        "root": encoded.root,
        "schema_root": toHex(encoded.schemaRoot).toLowerAscii,
        "schema_subtree_root": toHex(encoded.subtreeRoot).toLowerAscii,
        "value_root": toHex(encoded.valueRoot).toLowerAscii,
        "bytes": encoded.bytes.len,
      }
      let text =
        "written " & outPath & " (" & $encoded.bytes.len & " bytes, value_root=" &
        toHex(encoded.valueRoot).toLowerAscii & ")"
      ok(standaloneDone("schema encode-config", j, text))
    else:
      err(usage("unknown schema command " & sub))

  proc cmdPermissionsEncode(c: Cli): Result[Done, Fail] =
    let permName = ?c.arg(2, "PERMISSION_NAME")
    let maxProcs = ?c.uintOpt("max-processes")
    let maxMem = ?c.uintOpt("max-memory")
    let maxMemBytes = ?c.uintOpt("max-memory-bytes")
    let maxFds = ?c.uintOpt("max-open-files")
    let maxFsize = ?c.uintOpt("max-file-size")
    let maxFsizeBytes = ?c.uintOpt("max-file-size-bytes")
    discard ?c.firstOpt("max-memory", "max-memory-bytes")
    discard ?c.firstOpt("max-file-size", "max-file-size-bytes")
    let maxCpu = ?c.uintOpt("max-cpu-seconds")
    let rawSpec = ?c.firstOpt("value-json", "spec")
    let ps = encodePermissionConstraint(
      permName = permName,
      paths = ?c.listOpt("paths"),
      protocols = ?c.listOpt("protocols"),
      tcpPorts = ?c.listOpt("tcp-ports"),
      features = ?c.listOpt("features"),
      scope = c.opt("scope"),
      maxProcesses = maxProcs,
      maxMemory = (if maxMem.isSome: maxMem else: maxMemBytes),
      maxOpenFiles = maxFds,
      maxFileSize = (if maxFsize.isSome: maxFsize else: maxFsizeBytes),
      maxCpuSeconds = maxCpu,
      rawSpec = rawSpec,
    ).valueOr:
      return err(fail(ExitUsage, error))
    let outPath = c.opt("out")
    if outPath.isSome:
      ?writeTarget(outPath.get, ps.constraints)
    let diag = diagOf(ps.constraints)
    let hexStr = toHex(ps.constraints).toLowerAscii
    var j = %*{
      "permission": ps.permission,
      "constraints_hex": hexStr,
      "diag": diag,
      "bytes": ps.constraints.len,
    }
    if outPath.isSome:
      j["out"] = %outPath.get
    let text =
      if c.flag("diag"):
        diag
      elif outPath.isSome:
        "written " & outPath.get & " (" & ps.permission & ": " & diag & ")"
      else:
        ps.permission & " " & diag & " (" & hexStr & ")"
    ok(standaloneDone("permissions encode", j, text))

  proc cmdPolicyOffline(c: Cli): Result[Done, Fail] =
    let sub = ?c.arg(1, "init, show, add-rule, remove-rule, or diff")
    case sub
    of "init":
      let outPath = (?c.firstOpt("out", "file")).valueOr:
        return err(usage("policy init requires --out FILE.cbor"))
      var lock = ?lockTarget(outPath)
      defer:
        lock.release()
      let source = c.opt("source").get(DefaultPolicySource)
      let dv = ?c.uintOpt("decision-validity-ms")
      let ru = ?c.uintOpt("remote-use-ttl-ms")
      let info = policyFileInit(outPath, source, dv, ru).valueOr:
        return err(fail(ExitUsage, error))
      ok(
        standaloneDone(
          "policy init",
          %*{"out": outPath, "source": info.source, "rules": info.ruleCount},
          "written " & outPath & " (source=" & info.source & ", 0 rules)",
        )
      )
    of "show":
      let filePath = c.opt("file").valueOr:
        return err(usage("offline policy show requires --file PATH"))
      let info = policyFileShow(filePath).valueOr:
        return err(fail(ExitUsage, error))
      let rulesJson = jsonOfBytes(info.rulesCbor)
      var j = %*{
        "file": filePath,
        "format": $info.fileKind,
        "source": info.source,
        "rules": rulesJson,
      }
      if info.decisionValidityMs.isSome:
        j["decision_validity_ms"] = %info.decisionValidityMs.get
      if info.remoteUseDecisionTtlMs.isSome:
        j["remote_use_decision_ttl_ms"] = %info.remoteUseDecisionTtlMs.get
      let text =
        "policy (" & $info.fileKind & ", source=" & info.source & ", " & $info.ruleCount &
        " rule(s)):\n" & diagOf(info.rulesCbor)
      ok(standaloneDone("policy show", j, text))
    of "add-rule":
      let filePath = c.opt("file").valueOr:
        return err(usage("offline policy add-rule requires --file PATH"))
      let rule = ?c.parsePolicyRuleFromCli(2)
      let merge = c.flag("merge-into-existing")
      var lock = ?lockTarget(filePath)
      defer:
        lock.release()
      let info = policyFileAddRule(filePath, rule.bytes, merge).valueOr:
        return err(fail(ExitUsage, error))
      let (j, shown) = ruleShown(rule, info.joined.map(encodeCbor), info.notes)
      j["file"] = %filePath
      j["format"] = %($info.fileKind)
      j["rules"] = %info.ruleCount
      j["merged"] = %info.joined.isSome
      let verb = if info.joined.isSome: "merged into " else: "added to "
      ok(
        standaloneDone(
          "policy add-rule",
          j,
          "policy rule " & verb & filePath & " (" & $info.ruleCount & " rule(s))" & shown,
        )
      )
    of "remove-rule":
      let filePath = c.opt("file").valueOr:
        return err(usage("offline policy remove-rule requires --file PATH"))
      let idxOpt = ?c.uintOpt("index")
      var idx32 = Opt.none(uint32)
      var ruleOpt = Opt.none(seq[byte])
      if idxOpt.isSome:
        if idxOpt.get > uint64(high(uint32)):
          return err(usage("--index out of range"))
        ?c.indexAlone()
        idx32 = Opt.some(uint32(idxOpt.get))
      else:
        ruleOpt = Opt.some((?c.parsePolicyRuleFromCli(2)).bytes)
      var lock = ?lockTarget(filePath)
      defer:
        lock.release()
      let info = policyFileRemoveRule(filePath, idx32, ruleOpt).valueOr:
        return err(fail(ExitUsage, error))
      let (j, text) = withNotes(
        %*{"file": filePath, "format": $info.fileKind, "rules": info.ruleCount},
        "policy rule removed from " & filePath & " (" & $info.ruleCount & " rule(s))",
        info.notes,
      )
      ok(standaloneDone("policy remove-rule", j, text))
    of "diff":
      let filePath = c.opt("file").valueOr:
        return err(usage("offline policy diff requires --file PATH"))
      let otherSpec = ?c.arg(2, "@POLICY_FILE")
      let curInfo = policyFileShow(filePath).valueOr:
        return err(fail(ExitUsage, error))
      let otherPath =
        if otherSpec.startsWith("@"):
          otherSpec[1 .. ^1]
        else:
          otherSpec
      let otherInfoRes = policyFileShow(otherPath)
      let wantBytes =
        if otherInfoRes.isOk:
          otherInfoRes.get.rulesCbor
        else:
          (?parsePolicyFileForReplace(otherSpec))[0]
      let curArr = decodeCbor(curInfo.rulesCbor).valueOr:
        return err(fail(ExitUsage, "current rules do not decode: " & error.msg))
      let wantArr = decodeCbor(wantBytes).valueOr:
        return err(fail(ExitUsage, "target rules do not decode: " & error.msg))
      var curSet, wantSet = initHashSet[seq[byte]]()
      var added, removed: seq[CborValue]
      for x in curArr.items:
        curSet.incl(encodeCbor(canonicalPolicyCbor(x)))
      for x in wantArr.items:
        wantSet.incl(encodeCbor(canonicalPolicyCbor(x)))
      for x in wantArr.items:
        if encodeCbor(canonicalPolicyCbor(x)) notin curSet:
          added.add(x)
      for x in curArr.items:
        if encodeCbor(canonicalPolicyCbor(x)) notin wantSet:
          removed.add(x)
      var addJ = newJArray()
      var remJ = newJArray()
      var lines: seq[string]
      for x in removed:
        remJ.add(jsonOf(x))
        lines.add("- " & toDiag(x))
      for x in added:
        addJ.add(jsonOf(x))
        lines.add("+ " & toDiag(x))
      let text =
        if lines.len == 0:
          "no policy differences"
        else:
          lines.join("\n")
      ok(standaloneDone("policy diff", %*{"added": addJ, "removed": remJ}, text))
    else:
      err(usage("unknown offline policy command " & sub))

  proc parseHostGroupFromCli(c: Cli, nameIdx: int): Result[LcnDcHostGroup, Fail] =
    let file = ?c.groupFile(nameIdx)
    if file.isSome:
      let g = LcnDcHostGroup.decode(file.get[1]).valueOr:
        return err(fail(ExitUsage, "invalid host group file: " & error))
      ?sameGroup(file.get[0], g.name)
      return ok(g)
    let name = ?c.arg(nameIdx, "GROUP_NAME")
    var members: seq[LcnAppHostGroupMember]
    for ms in c.optAll("member"):
      let parts = ms.split(':')
      if parts.len == 1:
        members.add(LcnAppHostGroupMember(module: parts[0]))
      elif parts.len == 2:
        let mName = parts[0]
        if parts[1].startsWith("digest="):
          let dBytes = hex.fromHex(parts[1][7 .. ^1]).valueOr:
            return err(usage("--member digest hex: " & error))
          if dBytes.len != BootstrapDigestLen:
            return err(usage("--member digest must be 32 bytes (64 hex chars)"))
          members.add(
            LcnAppHostGroupMember(module: mName, bootstrap_digest: Opt.some(dBytes))
          )
        else:
          let sBytes = hex.fromHex(parts[1]).valueOr:
            return err(usage("--member signer hex: " & error))
          if sBytes.len != PackageSignerKeyLen:
            return err(usage("--member signer must be 48 bytes (96 hex chars)"))
          members.add(LcnAppHostGroupMember(module: mName, signer: Opt.some(sBytes)))
      elif parts.len == 3:
        let mName = parts[0]
        let sBytes = hex.fromHex(parts[1]).valueOr:
          return err(usage("--member signer hex: " & error))
        if sBytes.len != PackageSignerKeyLen:
          return err(usage("--member signer must be 48 bytes (96 hex chars)"))
        let dBytes = hex.fromHex(parts[2]).valueOr:
          return err(usage("--member digest hex: " & error))
        if dBytes.len != BootstrapDigestLen:
          return err(usage("--member digest must be 32 bytes (64 hex chars)"))
        members.add(
          LcnAppHostGroupMember(
            module: mName, signer: Opt.some(sBytes), bootstrap_digest: Opt.some(dBytes)
          )
        )
      else:
        return err(usage("--member expects MODULE[:SIGNER_HEX[:DIGEST_HEX]]"))
    var controlsOpt = Opt.none(seq[LcnAppPermissionSetting])
    if c.hasInlinePermFlags():
      var ctrls: seq[LcnAppPermissionSetting]
      for ps in ?c.collectInlinePermissions():
        ctrls.add(
          LcnAppPermissionSetting(
            permission: ps.permission, constraints: ps.constraints
          )
        )
      controlsOpt = Opt.some(ctrls)
    var recOpt = Opt.none(LcnDcGroupRecovery)
    let recMode = ?c.firstOpt("recovery-mode", "restart-policy")
    if recMode.isNone:
      for name in [
        "settle-ms", "crash-window-ms", "max-group-restarts", "quarantine-after",
        "backoff-initial-ms", "backoff-max-ms",
      ]:
        if c.opt(name).isSome:
          return err(usage("--" & name & " has no effect without --recovery-mode"))
    else:
      let modeChoice =
        case recMode.get
        of "bootstrap-only":
          LcnDcGroupRecoveryModeChoice(
            kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_only
          )
        of "bootstrap-then-serial":
          LcnDcGroupRecoveryModeChoice(
            kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_serial
          )
        of "bootstrap-then-all":
          LcnDcGroupRecoveryModeChoice(
            kind: LcnDcGroupRecoveryModeChoiceKind.Bootstrap_then_all
          )
        of "disabled":
          LcnDcGroupRecoveryModeChoice(kind: LcnDcGroupRecoveryModeChoiceKind.Disabled)
        else:
          return err(usage("unknown --recovery-mode " & recMode.get))
      let settle = ?c.uint32Opt("settle-ms")
      let crashWin = ?c.uint32Opt("crash-window-ms")
      let maxR = ?c.uint32Opt("max-group-restarts")
      let quar = ?c.uint32Opt("quarantine-after")
      let bInit = ?c.uint32Opt("backoff-initial-ms")
      let bMax = ?c.uint32Opt("backoff-max-ms")
      recOpt = Opt.some(
        LcnDcGroupRecovery(
          mode: modeChoice,
          settle_ms: settle,
          crash_window_ms: crashWin,
          max_group_restarts: maxR,
          quarantine_after: quar,
          backoff_initial_ms: bInit,
          backoff_max_ms: bMax,
        )
      )
    ok(
      LcnDcHostGroup(
        name: name,
        program: c.opt("program"),
        controls: controlsOpt,
        bootstrap_member: c.opt("bootstrap-member"),
        members: members,
        allow_solo_fallback:
          (if c.flag("allow-solo-fallback"): Opt.some(true)
          else: Opt.none(bool)),
        allow_runtime_admission:
          (if c.flag("allow-runtime-admission"): Opt.some(true)
          else: Opt.none(bool)),
        recovery: recOpt,
      )
    )

  type ConfigEdit = proc(
    dc: LcnDaemonConfig, standalone: bool
  ): Result[(LcnDaemonConfig, seq[byte]), string]
    ## A change of a daemon-config; `standalone`: of a file, not of a session's

  proc editConfig(
      c: Cli,
      s: Session,
      command: string,
      about: JsonNode,
      said: string,
      edit: ConfigEdit,
      after: proc(dc: LcnDaemonConfig): seq[string] = nil,
  ): Result[Done, Fail] =
    ## One change of `--file FILE`, or of the session's daemon-config: read,
    ## changed, checked and written under the session's lock. `after`: what the
    ## operator should know of the result.
    let file = c.opt("file")
    var j = about
    var notes: seq[string]
    var text = said
    if file.isSome:
      let path = file.get.strip(trailing = false, chars = {'@'})
      if path.endsWith(".diag"):
        return err(
          usage(
            path & " would be overwritten with CBOR, which a .diag file cannot hold: " &
              "edit a .cbor file"
          )
        )
      var lock = ?lockTarget(path)
      defer:
        lock.release()
      let raw = readCborOrDiagFile(path).valueOr:
        return err(fail(ExitUsage, error))
      let dc = decodeDaemonConfig(raw).valueOr:
        return err(fail(ExitUsage, error))
      let (next, bytes) = edit(dc, true).valueOr:
        return err(fail(ExitUsage, error))
      discard validateDaemonConfigStandalone(bytes).valueOr:
        return err(fail(ExitUsage, error))
      writeAtomicFile(path, bytes).isOkOr:
        return err(fail(ExitUsage, error))
      j["file"] = %path
      text.add(" in " & path)
      if after != nil:
        notes = after(next)
      notes.add(newInterfaceNotes(dc, next))
    else:
      var lock = ?locked(s)
      defer:
        lock.release()
      let (dc, _) = readDaemonConfig(s).valueOr:
        return err(fail(ExitUsage, error))
      let (next, bytes) = edit(dc, false).valueOr:
        return err(fail(ExitUsage, error))
      discard ?check(s, bytes)
      writeAtomic(s.dir, DaemonConfigName, bytes).isOkOr:
        return err(fail(ExitUsage, error))
      text.add("; it applies at the next start")
      if after != nil:
        notes = after(next)
      notes.add(newInterfaceNotes(dc, next))
    (j, text) = withNotes(j, text, notes)
    if file.isSome:
      ok(standaloneDone(command, j, text))
    else:
      ok(s.offline(command, j, text))

  proc cmdDaemonConfig(c: Cli, s: Session): Result[Done, Fail] =
    let sub = ?c.arg(2, "a daemon config command")
    case sub
    of "init":
      let outPath = c.opt("out").valueOr:
        return err(usage("daemon config init requires --out FILE.cbor"))
      let startMs = ?c.uint32Opt("startup-deadline-ms")
      let stopMs = ?c.uint32Opt("stop-deadline-ms")
      let graceMs = ?c.uint32Opt("shutdown-grace-ms")
      let (dc, bytes) = initDaemonConfig(
        runtimeId = c.opt("runtime-id"),
        policySource = c.opt("policy-source").get(DefaultPolicySource),
        allowAll = c.flag("allow-all"),
        permissionsProfile = c.opt("permissions-profile"),
        moduleHost = c.opt("module-host"),
        startupDeadlineMs = startMs,
        stopDeadlineMs = stopMs,
        shutdownGraceMs = graceMs,
      ).valueOr:
        return err(fail(ExitUsage, error))
      ?writeTarget(outPath, bytes, fresh = true)
      ok(
        standaloneDone(
          "daemon config init",
          %*{
            "out": outPath,
            "runtime_instance_id": dc.runtime.runtime_instance_id,
            "bytes": bytes.len,
          },
          "written " & outPath & " (runtime=" & dc.runtime.runtime_instance_id & ")",
        )
      )
    of "merge":
      let baseSpec = c.opt("base").valueOr:
        return err(usage("daemon config merge requires --base @A.cbor"))
      let overlaySpec = c.opt("overlay").valueOr:
        return err(usage("daemon config merge requires --overlay @B.cbor"))
      let outPath = c.opt("out").valueOr:
        return err(usage("daemon config merge requires --out FILE.cbor"))
      let baseBytes = readCborOrDiagFile(baseSpec).valueOr:
        return err(fail(ExitUsage, error))
      let overlayBytes = readCborOrDiagFile(overlaySpec).valueOr:
        return err(fail(ExitUsage, error))
      let baseDc = decodeDaemonConfig(baseBytes).valueOr:
        return err(fail(ExitUsage, "base config: " & error))
      let overlayDc = decodeDaemonConfig(overlayBytes).valueOr:
        return err(fail(ExitUsage, "overlay config: " & error))
      let startMs = ?c.uint32Opt("startup-deadline-ms")
      let modules = ?c.listOpt("modules")
      let hostPrograms = ?c.listOpt("host-program")
      let exclude = ?c.listOpt("exclude-policy-subjects")
      let mSpec = MergeConfigSpec(
        modules: modules,
        hostPrograms: hostPrograms,
        moduleHost: c.opt("module-host"),
        startupDeadlineMs: startMs,
        excludePolicySubjects: exclude,
        autoStart: c.flag("auto-start"),
        widenIssuer: c.opt("widen-issuer"),
      )
      let (merged, bytes, notes) = mergeDaemonConfigs(baseDc, overlayDc, mSpec).valueOr:
        return err(fail(ExitUsage, error))
      ?writeTarget(outPath, bytes)
      let modCount = merged.modules.get(@[]).len
      let ruleCount =
        if merged.policy.kind == LcnDcPolicyKind.Capability_authority:
          merged.policy.arm_Capability_authority.rules.len
        else:
          0
      ok(
        standaloneDone(
          "daemon config merge",
          %*{
            "out": outPath,
            "modules": modCount,
            "rules": ruleCount,
            "bytes": bytes.len,
            "notes": notes,
          },
          "written " & outPath & " (" & $modCount & " module(s), " & $ruleCount &
            " policy rule(s))" & notes.mapIt("\nnote: " & it).join,
        )
      )
    of "diff":
      let aSpec = ?c.arg(3, "@A.cbor")
      let bSpec = ?c.arg(4, "@B.cbor")
      let aBytes = readCborOrDiagFile(aSpec).valueOr:
        return err(fail(ExitUsage, error))
      let bBytes = readCborOrDiagFile(bSpec).valueOr:
        return err(fail(ExitUsage, error))
      let d = diffDaemonConfigs(aBytes, bBytes).valueOr:
        return err(fail(ExitUsage, error))
      var changesJ = newJArray()
      var lines: seq[string]
      for e in d.entries:
        var obj = %*{"path": e.path, "kind": e.kind}
        if e.before.isSome:
          obj["before"] = jsonOf(e.before.get)
        if e.after.isSome:
          obj["after"] = jsonOf(e.after.get)
        changesJ.add(obj)
        case e.kind
        of "added":
          lines.add("+ " & e.path & ": " & toDiag(e.after.get))
        of "removed":
          lines.add("- " & e.path & ": " & toDiag(e.before.get))
        else:
          lines.add(
            "~ " & e.path & ": " & toDiag(e.before.get) & " -> " & toDiag(e.after.get)
          )
      let text =
        if d.equal:
          "no differences"
        else:
          lines.join("\n")
      ok(
        standaloneDone(
          "daemon config diff", %*{"equal": d.equal, "changes": changesJ}, text
        )
      )
    of "set-runtime":
      let startMs = ?c.uint32Opt("startup-deadline-ms")
      let stopMs = ?c.uint32Opt("stop-deadline-ms")
      let graceMs = ?c.uint32Opt("shutdown-grace-ms")
      let applyMs = ?c.uint32Opt("apply-deadline-ms")
      let depthOpt = ?c.uint16Opt("max-payload-depth")
      var addProgs: seq[LcnAppHostProgram]
      for ps in c.optAll("add-host-program"):
        let hp = parseHostProgramSpec(ps).valueOr:
          return err(fail(ExitUsage, error))
        addProgs.add(hp)
      let allowCoreDumpsOpt = ?c.boolOpt("allow-core-dumps")
      let reqHostAssignOpt = ?c.boolOpt("require-host-assignment")
      let removeProgs = ?c.listOpt("remove-host-program")
      let rSpec = RuntimeEditSpec(
        runtimeId: c.opt("runtime-id"),
        startupDeadlineMs: startMs,
        stopDeadlineMs: stopMs,
        shutdownGraceMs: graceMs,
        applyDeadlineMs: applyMs,
        maxPayloadDepth: depthOpt,
        moduleHost: c.opt("module-host"),
        remoteProgram: c.opt("remote-program"),
        allowCoreDumps: allowCoreDumpsOpt,
        requireHostAssignment: reqHostAssignOpt,
        addHostPrograms: addProgs,
        removeHostPrograms: removeProgs,
      )
      c.editConfig(
        s,
        "daemon config set-runtime",
        %*{"written": true},
        "updated the runtime settings",
        proc(
            dc: LcnDaemonConfig, standalone: bool
        ): Result[(LcnDaemonConfig, seq[byte]), string] =
          editRuntimeConfig(dc, rSpec, allowRuntimeIdChange = standalone),
      )
    of "add-module":
      let inst = c.opt("instance").valueOr:
        return err(usage("daemon config add-module requires --instance ID"))
      let modName = c.opt("module").valueOr:
        return err(usage("daemon config add-module requires --module NAME"))
      let libPath = c.opt("lib").valueOr:
        return err(usage("daemon config add-module requires --lib PATH"))
      let contractSpec = c.opt("contract").valueOr:
        return err(usage("daemon config add-module requires --contract @FILE|HEX"))
      var appPerms: seq[LcnAppPermissionSetting]
      if c.hasInlinePermFlags():
        for ps in ?c.collectInlinePermissions():
          appPerms.add(
            LcnAppPermissionSetting(
              permission: ps.permission, constraints: ps.constraints
            )
          )
      let after = ?c.listOpt("after")
      let mSpec = ModuleAddSpec(
        instance: inst,
        module: modName,
        libPath: libPath,
        artifactId: c.opt("artifact-id"),
        contractSpec: contractSpec,
        interfacePaths: c.optAll("interface"),
        supportingPaths: c.optAll("supporting"),
        implementsSpecs: c.optAll("implements"),
        extendsSpecs: c.optAll("extends"),
        configDeclPath: c.opt("config-decl"),
        configJson: c.opt("config-json"),
        configFile: c.opt("config-file"),
        stateAssignment: c.opt("state-assignment"),
        placement: c.opt("placement").get("process"),
        hostProgram: c.opt("host-program"),
        autoStart: c.flag("auto-start"),
        afterInstances: after,
        permissions: appPerms,
      )
      c.editConfig(
        s,
        "daemon config add-module",
        %*{"instance": inst, "module": modName},
        "added module instance " & inst & " (" & modName & ")",
        proc(
            dc: LcnDaemonConfig, standalone: bool
        ): Result[(LcnDaemonConfig, seq[byte]), string] =
          addModuleToConfig(dc, mSpec),
        after = proc(dc: LcnDaemonConfig): seq[string] =
          dc.notListed(inst, contractSpec),
      )
    of "remove-module":
      let inst = ?c.wordOrOption(3, "instance", "INSTANCE")
      c.editConfig(
        s,
        "daemon config remove-module",
        %*{"instance": inst},
        "removed module instance " & inst,
        proc(
            dc: LcnDaemonConfig, standalone: bool
        ): Result[(LcnDaemonConfig, seq[byte]), string] =
          removeModuleFromConfig(dc, inst),
        after = proc(dc: LcnDaemonConfig): seq[string] =
          for x in dc.leftOf(inst):
            result.add("still names " & inst & ", " & x),
      )
    of "add-group":
      let grp = ?c.parseHostGroupFromCli(3)
      c.editConfig(
        s,
        "daemon config add-group",
        %*{"group": grp.name},
        "added host group " & grp.name,
        proc(
            dc: LcnDaemonConfig, standalone: bool
        ): Result[(LcnDaemonConfig, seq[byte]), string] =
          addGroupToConfig(dc, grp),
      )
    of "remove-group":
      let grpName = ?c.arg(3, "GROUP")
      c.editConfig(
        s,
        "daemon config remove-group",
        %*{"group": grpName},
        "removed host group " & grpName,
        proc(
            dc: LcnDaemonConfig, standalone: bool
        ): Result[(LcnDaemonConfig, seq[byte]), string] =
          removeGroupFromConfig(dc, grpName),
      )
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
      if s.dir.len == 0 or not dirExists(s.dir):
        let prepared = validateDaemonConfigStandalone(bytes).valueOr:
          return err(fail(ExitUsage, error))
        let dc = decodeDaemonConfig(bytes).valueOr:
          return err(fail(ExitUsage, error))
        let open = notCheckedStandalone(dc)
        let (j, text) = withNotes(
          %*{"valid": true, "not_checked": open},
          "the daemon-config passes the checks that need no session; not checked:\n- " &
            open.join("\n- "),
          prepared.interfaceNotes,
        )
        return ok(standaloneDone("daemon config check", j, text))
      let prepared = ?check(s, bytes)
      let (j, text) = withNotes(
        %*{"valid": true},
        "the daemon-config passes logosd's checks",
        prepared.interfaceNotes,
      )
      ok(s.offline("daemon config check", j, text))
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
      let prepared = ?check(s, bytes)
      writeAtomic(s.dir, DaemonConfigName, bytes).isOkOr:
        return err(fail(ExitUsage, error))
      let (j, text) = withNotes(
        %*{"written": true},
        "written; it applies at the next start",
        prepared.interfaceNotes,
      )
      ok(s.offline("daemon config set", j, text))
    of "module-config":
      let instance = ?c.arg(3, "INSTANCE")
      let removeFlag = c.flag("remove")
      let hasJson = c.opt("value-json").isSome or c.opt("json-file").isSome
      let hasPatch =
        c.opt("patch-json").isSome or c.optAll("set").len > 0 or
        c.optAll("unset").len > 0
      let fileArg =
        if c.args.len > 4:
          Opt.some(c.args[4])
        else:
          Opt.none(string)
      if not removeFlag and fileArg.isNone and not hasJson and not hasPatch:
        return err(
          usage(
            "daemon config module-config requires @FILE, --json, --json-file, --patch-json, --set KEY=VAL, --unset KEY, or --remove"
          )
        )
      let (json, jsonFile) = (c.opt("value-json"), c.opt("json-file"))
      let (patch, sets) = (?c.patchOf(), c.optAll("set"))
      let unsets = c.optAll("unset")
      c.editConfig(
        s,
        "daemon config module-config",
        %*{"instance": instance},
        (if removeFlag: "removed" else: "updated") & " the configuration of " & instance,
        proc(
            dc: LcnDaemonConfig, standalone: bool
        ): Result[(LcnDaemonConfig, seq[byte]), string] =
          editModuleConfig(
            dc, instance, removeFlag, fileArg, json, jsonFile, patch, sets, unsets
          ),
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

  proc loadBasePackageTrust(c: Cli, s: Session): Result[LcnPackageTrust, Fail] =
    if c.opt("from").isSome:
      let raw = readCborOrDiagFile(c.opt("from").get).valueOr:
        return err(fail(ExitUsage, error))
      let f = decodeTrust(raw).valueOr:
        return err(fail(ExitUsage, "--from is not a trust file: " & error))
      return ok(f)
    if s.dir.len > 0 and fileExists(s.trustPath):
      let t = readTrust(s).valueOr:
        return err(fail(ExitUsage, error))
      return ok(t.file)
    ok(floorTrust())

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
      if c.flag("build-only"):
        let outPath = c.opt("out").valueOr:
          return err(usage("--build-only requires --out FILE.cbor"))
        let baseFile = ?loadBasePackageTrust(c, s)
        let next =
          case op
          of "add":
            baseFile.withAnchor(
              LcnTrustAnchor(
                kid: kid,
                public_key: key,
                packages: names,
                development: c.flag("development"),
              )
            )
          of "remove":
            baseFile.withoutAnchor(kid)
          of "add-names":
            baseFile.withNames(kid, names)
          else:
            baseFile.withoutNames(kid, names)
        let f = next.valueOr:
          return err(fail(ExitUsage, error))
        let explicitRev = ?c.uintOpt("revision")
        let (st, bytes) = buildPackageTrustCandidate(baseFile, f, explicitRev).valueOr:
          return err(fail(ExitUsage, error))
        ?writeTarget(outPath, bytes)
        return ok(
          standaloneDone(
            "trust anchor " & op,
            %*{
              "out": outPath,
              "revision": st.file.revision,
              "anchors": st.file.signing.anchors.len,
              "kid": toHex(kid),
              "build_only": true,
            },
            "written " & outPath & " (trust revision " & $st.file.revision & ", kid " &
              toHex(kid) & ")",
          )
        )
      # [RDC-F3] Auto-online when logosd is running (unless --offline is set).
      if not c.flag("offline"):
        let conn = connect(s, c)
        if conn.isOk:
          var cl = conn.get
          defer:
            cl.close()
          let showR = cl.exchange(packageTrustShowMessage()).valueOr:
            return err(error[0])
          let showBytes = ?outcomeOf(showR)
          let showRes = LcnCtlTrustShowResult.decode(showBytes).valueOr:
            return err(
              fail(ExitRc, "package-trust-show does not decode: " & error, $ecModule)
            )
          let curFile = decodeTrust(showRes.trust_cbor).valueOr:
            return err(fail(ExitRc, "live trust does not decode: " & error, $ecModule))
          let next =
            case op
            of "add":
              curFile.withAnchor(
                LcnTrustAnchor(
                  kid: kid,
                  public_key: key,
                  packages: names,
                  development: c.flag("development"),
                )
              )
            of "remove":
              curFile.withoutAnchor(kid)
            of "add-names":
              curFile.withNames(kid, names)
            else:
              curFile.withoutNames(kid, names)
          var f = next.valueOr:
            return err(fail(ExitUsage, error))
          if f == curFile:
            return ok(
              cl.done(
                "trust anchor " & op,
                %*{
                  "changed": false,
                  "revision": curFile.revision,
                  "kid": toHex(kid),
                  "online": true,
                },
                "no change (revision " & $curFile.revision & ")",
              )
            )
          if curFile.revision == high(uint64):
            return err(fail(ExitUsage, "the trust file's revision cannot grow"))
          f.revision = curFile.revision + 1
          let encTrust = f.encode.valueOr:
            return err(fail(ExitUsage, "trust does not encode: " & error))
          let relR = cl.exchange(reloadTrustMessage(encTrust)).valueOr:
            return err(error[0])
          let relBytes = ?outcomeOf(relR)
          let relRes = LcnCtlReloadTrustResult.decode(relBytes).valueOr:
            return err(
              fail(ExitRc, "reload-package-trust does not decode: " & error, $ecModule)
            )
          let what =
            case op
            of "add": "anchor added"
            of "remove": "anchor removed"
            of "add-names": "names added"
            else: "names removed"
          return ok(
            cl.done(
              "trust anchor " & op,
              %*{
                "changed": true,
                "online": true,
                "previous_revision": relRes.previous_revision,
                "revision": relRes.revision,
                "anchors": relRes.anchors,
                "kid": toHex(kid),
              },
              what & " live (kid " & toHex(kid) & ", revision " & $relRes.revision & ")",
            )
          )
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
              development: c.flag("development"),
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
      if c.flag("build-only"):
        let outPath = c.opt("out").valueOr:
          return err(usage("--build-only requires --out FILE.cbor"))
        let baseFile = ?loadBasePackageTrust(c, s)
        let explicitRev = ?c.uintOpt("revision")
        let (st, bytes) = buildPackageTrustCandidate(
          baseFile, baseFile.withDevelopment(v == "on"), explicitRev
        ).valueOr:
          return err(fail(ExitUsage, error))
        ?writeTarget(outPath, bytes)
        return ok(
          standaloneDone(
            "trust development",
            %*{
              "out": outPath,
              "revision": st.file.revision,
              "development": st.file.development,
              "build_only": true,
            },
            "written " & outPath & " (trust revision " & $st.file.revision &
              ", development=" & $st.file.development & ")",
          )
        )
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

  proc sameRemoteTrust(a, b: LcnRemoteTrust): bool =
    let ea = a.encode
    let eb = b.encode
    ea.isOk and eb.isOk and ea.get == eb.get

  proc loadBaseRemoteTrust(
      c: Cli, s: Session, requireExisting = false
  ): Result[LcnRemoteTrust, Fail] =
    if c.opt("from").isSome:
      let raw = readCborOrDiagFile(c.opt("from").get).valueOr:
        return err(fail(ExitUsage, error))
      let st = decodeRemoteTrust(raw).valueOr:
        return err(fail(ExitUsage, error))
      return ok(st.file)
    if s.dir.len > 0 and fileExists(s.remoteTrustPath):
      let cur = ?remoteCurrent(s)
      return ok(cur.file)
    if requireExisting:
      return err(
        fail(
          ExitUsage,
          "--build-only requires --from FILE or an existing session remote/trust.cbor",
        )
      )
    ok(LcnRemoteTrust(revision: 0))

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
    of "build-record":
      let runtime = c.opt("runtime").valueOr:
        return err(usage("remote trust build-record requires --runtime UUID"))
      let profile = profileArg(c.opt("profile").get(TlsTcpProfile))
      let revOpt = ?c.uintOpt("revision")
      if revOpt.isNone:
        return err(usage("remote trust build-record requires --revision N"))
      let outPath = c.opt("out").valueOr:
        return err(usage("remote trust build-record requires --out FILE.cbor"))
      let built = buildRemoteTrustRecord(
        runtime = runtime,
        profile = profile,
        revision = revOpt.get,
        anchorSpec = c.opt("anchor"),
        spkiSpecs = c.optAll("spki"),
        revoked = c.flag("revoked"),
      ).valueOr:
        return err(fail(ExitUsage, error))
      ?writeTarget(outPath, built.bytes)
      let j =
        %*{"out": outPath, "record": recordJson(built.record), "bytes": built.bytes.len}
      let kindWord = if built.record.active: "active" else: "revoked"
      ok(
        standaloneDone(
          "remote trust build-record",
          j,
          "written " & outPath & " (" & kindWord & " record for " & $keyOf(built.record) &
            " revision " & $revisionOf(built.record) & ")",
        )
      )
    of "anchor":
      let op = ?c.arg(3, "add or remove")
      case op
      of "add":
        let path = ?c.arg(4, "the anchor's DER certificate file")
        let der = ?readDer(path)
        let id = (?c.idOpt).get(anchorIdOf(der))
        if c.flag("build-only"):
          let outPath = c.opt("out").valueOr:
            return err(usage("--build-only requires --out FILE.cbor"))
          let baseFile = ?loadBaseRemoteTrust(c, s, requireExisting = false)
          let nextFile = baseFile.withRemoteAnchor(
            LcnRemoteAnchor(id: id, certificate: der)
          ).valueOr:
            return err(fail(ExitUsage, error))
          let explicitRev = ?c.uintOpt("revision")
          let (st, bytes) = buildRemoteTrustCandidate(baseFile, nextFile, explicitRev).valueOr:
            return err(fail(ExitUsage, error))
          ?writeTarget(outPath, bytes)
          return ok(
            standaloneDone(
              "remote trust anchor add",
              %*{
                "out": outPath,
                "revision": st.state.file.revision,
                "id": lowerHex(id),
                "report": linesJson(st.report),
                "build_only": true,
              },
              "written " & outPath & " (remote trust revision " & $st.state.file.revision &
                ", anchor " & lowerHex(id) & ")",
            )
          )
        if not c.flag("offline"):
          let conn = connect(s, c)
          if conn.isOk:
            var cl = conn.get
            defer:
              cl.close()
            let showR = cl.exchange(remoteTrustShowMessage()).valueOr:
              return err(error[0])
            let showBytes = ?outcomeOf(showR)
            let showRes = LcnCtlTrustShowResult.decode(showBytes).valueOr:
              return err(
                fail(ExitRc, "remote-trust-show does not decode: " & error, $ecModule)
              )
            let cur = decodeRemoteTrust(showRes.trust_cbor).valueOr:
              return err(
                fail(ExitRc, "live remote trust does not decode: " & error, $ecModule)
              )
            var nextFile = cur.file.withRemoteAnchor(
              LcnRemoteAnchor(id: id, certificate: der)
            ).valueOr:
              return err(fail(ExitUsage, error))
            if sameRemoteTrust(nextFile, cur.file):
              return ok(
                cl.done(
                  "remote trust anchor add",
                  %*{
                    "changed": false,
                    "online": true,
                    "revision": cur.file.revision,
                    "id": lowerHex(id),
                  },
                  "no change (revision " & $cur.file.revision & ")",
                )
              )
            nextFile.revision = cur.file.revision + 1
            let enc = nextFile.encode.valueOr:
              return err(fail(ExitUsage, "remote trust does not encode: " & error))
            let relR = cl.exchange(reloadRemoteTrustMessage(enc)).valueOr:
              return err(error[0])
            let relBytes = ?outcomeOf(relR)
            let relRes = LcnCtlReloadRemoteTrustResult.decode(relBytes).valueOr:
              return err(
                fail(ExitRc, "reload-remote-trust does not decode: " & error, $ecModule)
              )
            return ok(
              cl.done(
                "remote trust anchor add",
                %*{
                  "changed": true,
                  "online": true,
                  "previous_revision": relRes.previous_revision,
                  "revision": relRes.revision,
                  "id": lowerHex(id),
                },
                "anchor " & lowerHex(id) & " added live (revision " & $relRes.revision &
                  ")",
              )
            )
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
        if c.flag("build-only"):
          let outPath = c.opt("out").valueOr:
            return err(usage("--build-only requires --out FILE.cbor"))
          let baseFile = ?loadBaseRemoteTrust(c, s, requireExisting = true)
          let nextFile = baseFile.withoutRemoteAnchor(id).valueOr:
            return err(fail(ExitUsage, error))
          let explicitRev = ?c.uintOpt("revision")
          let (st, bytes) = buildRemoteTrustCandidate(baseFile, nextFile, explicitRev).valueOr:
            return err(fail(ExitUsage, error))
          ?writeTarget(outPath, bytes)
          return ok(
            standaloneDone(
              "remote trust anchor remove",
              %*{
                "out": outPath,
                "revision": st.state.file.revision,
                "id": lowerHex(id),
                "report": linesJson(st.report),
                "build_only": true,
              },
              "written " & outPath & " (remote trust revision " & $st.state.file.revision &
                ", removed anchor " & lowerHex(id) & ")",
            )
          )
        if not c.flag("offline"):
          let conn = connect(s, c)
          if conn.isOk:
            var cl = conn.get
            defer:
              cl.close()
            let showR = cl.exchange(remoteTrustShowMessage()).valueOr:
              return err(error[0])
            let showBytes = ?outcomeOf(showR)
            let showRes = LcnCtlTrustShowResult.decode(showBytes).valueOr:
              return err(
                fail(ExitRc, "remote-trust-show does not decode: " & error, $ecModule)
              )
            let cur = decodeRemoteTrust(showRes.trust_cbor).valueOr:
              return err(
                fail(ExitRc, "live remote trust does not decode: " & error, $ecModule)
              )
            var nextFile = cur.file.withoutRemoteAnchor(id).valueOr:
              return err(fail(ExitUsage, error))
            if sameRemoteTrust(nextFile, cur.file):
              return ok(
                cl.done(
                  "remote trust anchor remove",
                  %*{
                    "changed": false,
                    "online": true,
                    "revision": cur.file.revision,
                    "id": lowerHex(id),
                  },
                  "no change (revision " & $cur.file.revision & ")",
                )
              )
            nextFile.revision = cur.file.revision + 1
            let enc = nextFile.encode.valueOr:
              return err(fail(ExitUsage, "remote trust does not encode: " & error))
            let relR = cl.exchange(reloadRemoteTrustMessage(enc)).valueOr:
              return err(error[0])
            let relBytes = ?outcomeOf(relR)
            let relRes = LcnCtlReloadRemoteTrustResult.decode(relBytes).valueOr:
              return err(
                fail(ExitRc, "reload-remote-trust does not decode: " & error, $ecModule)
              )
            return ok(
              cl.done(
                "remote trust anchor remove",
                %*{
                  "changed": true,
                  "online": true,
                  "previous_revision": relRes.previous_revision,
                  "revision": relRes.revision,
                  "id": lowerHex(id),
                },
                "anchor " & lowerHex(id) & " withdrawn live (revision " &
                  $relRes.revision & ")",
              )
            )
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
        if c.flag("build-only"):
          let outPath = c.opt("out").valueOr:
            return err(usage("--build-only requires --out FILE.cbor"))
          let baseFile = ?loadBaseRemoteTrust(c, s, requireExisting = false)
          let nextFile = baseFile.withEnrollment(rec).valueOr:
            return err(fail(ExitUsage, error))
          let explicitRev = ?c.uintOpt("revision")
          let (st, outBytes) = buildRemoteTrustCandidate(
            baseFile, nextFile, explicitRev
          ).valueOr:
            return err(fail(ExitUsage, error))
          ?writeTarget(outPath, outBytes)
          return ok(
            standaloneDone(
              "remote trust enroll add",
              %*{
                "out": outPath,
                "revision": st.state.file.revision,
                "record": recordJson(rec),
                "report": linesJson(st.report),
                "build_only": true,
              },
              "written " & outPath & " (remote trust revision " & $st.state.file.revision &
                ", " & $keyOf(rec) & ")",
            )
          )
        if not c.flag("offline"):
          let conn = connect(s, c)
          if conn.isOk:
            var cl = conn.get
            defer:
              cl.close()
            let showR = cl.exchange(remoteTrustShowMessage()).valueOr:
              return err(error[0])
            let showBytes = ?outcomeOf(showR)
            let showRes = LcnCtlTrustShowResult.decode(showBytes).valueOr:
              return err(
                fail(ExitRc, "remote-trust-show does not decode: " & error, $ecModule)
              )
            let cur = decodeRemoteTrust(showRes.trust_cbor).valueOr:
              return err(
                fail(ExitRc, "live remote trust does not decode: " & error, $ecModule)
              )
            var nextFile = cur.file.withEnrollment(rec).valueOr:
              return err(fail(ExitUsage, error))
            if sameRemoteTrust(nextFile, cur.file):
              return ok(
                cl.done(
                  "remote trust enroll add",
                  %*{
                    "changed": false,
                    "online": true,
                    "revision": cur.file.revision,
                    "record": recordJson(rec),
                  },
                  "no change (revision " & $cur.file.revision & ")",
                )
              )
            nextFile.revision = cur.file.revision + 1
            let enc = nextFile.encode.valueOr:
              return err(fail(ExitUsage, "remote trust does not encode: " & error))
            let relR = cl.exchange(reloadRemoteTrustMessage(enc)).valueOr:
              return err(error[0])
            let relBytes = ?outcomeOf(relR)
            let relRes = LcnCtlReloadRemoteTrustResult.decode(relBytes).valueOr:
              return err(
                fail(ExitRc, "reload-remote-trust does not decode: " & error, $ecModule)
              )
            return ok(
              cl.done(
                "remote trust enroll add",
                %*{
                  "changed": true,
                  "online": true,
                  "previous_revision": relRes.previous_revision,
                  "revision": relRes.revision,
                  "record": recordJson(rec),
                },
                $keyOf(rec) & " enrolled live (revision " & $relRes.revision & ")",
              )
            )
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
        if c.flag("build-only"):
          let outPath = c.opt("out").valueOr:
            return err(usage("--build-only requires --out FILE.cbor"))
          let baseFile = ?loadBaseRemoteTrust(c, s, requireExisting = true)
          let nextFile = baseFile.withRevocation(runtime, profile).valueOr:
            return err(fail(ExitUsage, error))
          let explicitRev = ?c.uintOpt("revision")
          let (st, outBytes) = buildRemoteTrustCandidate(
            baseFile, nextFile, explicitRev
          ).valueOr:
            return err(fail(ExitUsage, error))
          ?writeTarget(outPath, outBytes)
          return ok(
            standaloneDone(
              "remote trust enroll revoke",
              %*{
                "out": outPath,
                "revision": st.state.file.revision,
                "runtime": runtime,
                "profile": profile,
                "report": linesJson(st.report),
                "build_only": true,
              },
              "written " & outPath & " (remote trust revision " & $st.state.file.revision &
                ", revoked " & runtime & ")",
            )
          )
        if not c.flag("offline"):
          let conn = connect(s, c)
          if conn.isOk:
            var cl = conn.get
            defer:
              cl.close()
            let showR = cl.exchange(remoteTrustShowMessage()).valueOr:
              return err(error[0])
            let showBytes = ?outcomeOf(showR)
            let showRes = LcnCtlTrustShowResult.decode(showBytes).valueOr:
              return err(
                fail(ExitRc, "remote-trust-show does not decode: " & error, $ecModule)
              )
            let cur = decodeRemoteTrust(showRes.trust_cbor).valueOr:
              return err(
                fail(ExitRc, "live remote trust does not decode: " & error, $ecModule)
              )
            var nextFile = cur.file.withRevocation(runtime, profile).valueOr:
              return err(fail(ExitUsage, error))
            if sameRemoteTrust(nextFile, cur.file):
              return ok(
                cl.done(
                  "remote trust enroll revoke",
                  %*{
                    "changed": false,
                    "online": true,
                    "revision": cur.file.revision,
                    "runtime": runtime,
                    "profile": profile,
                  },
                  "no change (revision " & $cur.file.revision & ")",
                )
              )
            nextFile.revision = cur.file.revision + 1
            let enc = nextFile.encode.valueOr:
              return err(fail(ExitUsage, "remote trust does not encode: " & error))
            let relR = cl.exchange(reloadRemoteTrustMessage(enc)).valueOr:
              return err(error[0])
            let relBytes = ?outcomeOf(relR)
            let relRes = LcnCtlReloadRemoteTrustResult.decode(relBytes).valueOr:
              return err(
                fail(ExitRc, "reload-remote-trust does not decode: " & error, $ecModule)
              )
            return ok(
              cl.done(
                "remote trust enroll revoke",
                %*{
                  "changed": true,
                  "online": true,
                  "previous_revision": relRes.previous_revision,
                  "revision": relRes.revision,
                  "runtime": runtime,
                  "profile": profile,
                },
                "Runtime " & runtime & " (" & profile & ") revoked live (revision " &
                  $relRes.revision & ")",
              )
            )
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
      if c.flag("build-only"):
        let outPath = c.opt("out").valueOr:
          return err(usage("--build-only requires --out FILE.cbor"))
        let baseFile = ?loadBaseRemoteTrust(c, s, requireExisting = false)
        let nextFile = baseFile.withPeer(peer).valueOr:
          return err(fail(ExitUsage, error))
        let explicitRev = ?c.uintOpt("revision")
        let (st, outBytes) = buildRemoteTrustCandidate(baseFile, nextFile, explicitRev).valueOr:
          return err(fail(ExitUsage, error))
        ?writeTarget(outPath, outBytes)
        return ok(
          standaloneDone(
            "remote trust import",
            %*{
              "out": outPath,
              "revision": st.state.file.revision,
              "id": lowerHex(peer.anchor.id),
              "record": recordJson(peer.enrollment),
              "report": linesJson(st.report),
              "build_only": true,
            },
            "written " & outPath & " (remote trust revision " & $st.state.file.revision &
              ", imported " & $keyOf(peer.enrollment) & ")",
          )
        )
      if not c.flag("offline"):
        let conn = connect(s, c)
        if conn.isOk:
          var cl = conn.get
          defer:
            cl.close()
          let showR = cl.exchange(remoteTrustShowMessage()).valueOr:
            return err(error[0])
          let showBytes = ?outcomeOf(showR)
          let showRes = LcnCtlTrustShowResult.decode(showBytes).valueOr:
            return err(
              fail(ExitRc, "remote-trust-show does not decode: " & error, $ecModule)
            )
          let cur = decodeRemoteTrust(showRes.trust_cbor).valueOr:
            return err(
              fail(ExitRc, "live remote trust does not decode: " & error, $ecModule)
            )
          var nextFile = cur.file.withPeer(peer).valueOr:
            return err(fail(ExitUsage, error))
          var rev = cur.file.revision
          var changed = false
          if not sameRemoteTrust(nextFile, cur.file):
            nextFile.revision = cur.file.revision + 1
            let enc = nextFile.encode.valueOr:
              return err(fail(ExitUsage, "remote trust does not encode: " & error))
            let relR = cl.exchange(reloadRemoteTrustMessage(enc)).valueOr:
              return err(error[0])
            let relBytes = ?outcomeOf(relR)
            let relRes = LcnCtlReloadRemoteTrustResult.decode(relBytes).valueOr:
              return err(
                fail(ExitRc, "reload-remote-trust does not decode: " & error, $ecModule)
              )
            rev = relRes.revision
            changed = true
          let peerRuntime = keyOf(peer.enrollment).runtime
          var j = %*{
            "changed": changed,
            "online": true,
            "revision": rev,
            "id": lowerHex(peer.anchor.id),
            "record": recordJson(peer.enrollment),
          }
          var text =
            "anchor " & lowerHex(peer.anchor.id) & " and " & $keyOf(peer.enrollment) &
            " imported live (revision " & $rev & ")"
          if nodeOpt.isSome:
            let addrCbor = makeListenerAddressCbor(nodeHost, nodePort, nodeProfile)
            var epEntries: seq[CborEntry] = @[
              (cbor("runtime_instance_id"), cbor(peerRuntime)),
              (cbor("address"), addrCbor),
            ]
            if nodeAdm.isSome:
              let a = nodeAdm.get
              epEntries.add(
                (
                  cbor("admission"),
                  cborMap(
                    (
                      cbor("listener"),
                      makeListenerAddressCbor(a.host, a.port, TlsOpenTcpProfile),
                    ),
                    (cbor("provider"), cbor(a.provider)),
                  ),
                )
              )
            let nodeBytes = encodeCbor(
              cborMap(
                (cbor("name"), cbor(nodeName)), (cbor("endpoint"), cborMap(epEntries))
              )
            )
            let nr = cl.exchange(remoteNodeAddMessage(nodeBytes)).valueOr:
              return err(error[0])
            discard ?outcomeOf(nr)
            j["node"] = %*{
              "name": nodeName,
              "runtime": peerRuntime,
              "host": nodeHost,
              "port": int(nodePort),
            }
            text.add("; node " & nodeName & " added live")
          return ok(cl.done("remote trust import", j, text))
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
            exe = programsExe(getAppFilename()),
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
      let all = c.flag("all")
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
      var line = x.name.oneLine & "  " & $x.holder
      if x.instance.len > 0:
        line.add(" " & x.instance.oneLine)
      if x.present:
        line.add("  " & $x.bytes & " bytes in " & $x.files & " files")
        if x.link:
          line.add(" (a symbolic link)")
      else:
        line.add("  no directory")
      if x.origin.len > 0:
        line.add("  " & x.origin.oneLine)
      if x.moved.len > 0:
        line.add("  " & x.moved.oneLine)
      lines.add(line)
    (j, (if lines.len == 0: "no module state" else: lines.join("\n")))

  proc cmdState(c: Cli, s: Session): Result[Done, Fail] =
    ## [G143; I96 part 7c] Offline: the session's lock, then the store's.
    let sub = ?c.arg(1, "list, show or purge")
    case sub
    of "list":
      var lock = ?locked(s)
      defer:
        lock.release()
      let xs = listState(s.storeDir, s.modulesDir).valueOr:
        return err(stateFail(error))
      let (j, text) = entriesJson(xs)
      ok(s.offline("state list", %*{"entries": j}, text))
    of "show":
      # Core's offline reader (its I245), with the values that the session's
      # configuration gives now. Whoever holds the session's files may read
      # them: no policy is asked.
      let instance =
        if c.args.len > 2:
          Opt.some(c.args[2])
        else:
          Opt.none(string)
      # `--config`: the values of another file too. A program compares the one
      # that the Runtime accepted last with the file that gave it.
      var file = Opt.none(LcnDaemonConfig)
      if c.opt("config").isSome:
        let bytes = ?readValue(c.opt("config").get)
        file = Opt.some(
          decodeDaemonConfig(bytes).valueOr do:
            return err(fail(ExitUsage, error))
        )
      var lock = ?locked(s)
      defer:
        lock.release()
      proc read(dc: LcnDaemonConfig): Result[seq[ShownInstance], Fail] =
        showState(s.storeDir, instance, heldValues(dc), payloadDepth(dc)).mapErr(
          stateFail
        )

      let (dc, _) = readDaemonConfig(s).valueOr:
        return err(fail(ExitUsage, error))
      let xs = ?read(dc)
      var inFile: seq[ShownInstance]
      if file.isSome:
        inFile = ?read(file.get)
      ok(
        s.offline(
          "state show",
          stateShowJson(xs, inFile),
          stateShowText(xs, named = instance.isSome, inFile),
        )
      )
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
      if not c.flag("yes"):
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
    ## [G1382] The command line, held to the command's row in `ctloptions.Rows`.
    var c = Cli(timeoutMs: DefaultTimeoutMs)
    let line = parseLine(commandLineParams()).valueOr:
      return err(usage(error))
    c.path = line.path
    c.row = line.row
    c.line = line
    c.args = line.words
    c.opts = line.opts
    c.flags = line.flags
    new(c.read)
    new(c.notes)
    c.json = "json" in c.flags or ("text" notin c.flags and not isTerminal(1))
    for dir in c.opts.getOrDefault("session-dir"):
      c.sessionFlag = dir
    # [G560] A duration, as `--for` takes: a bare number is milliseconds.
    for t in c.opts.getOrDefault("timeout"):
      c.timeoutMs = int(?durationMs("timeout", t, 3_600_000'u64))
      c.timeoutGiven = true
    ok(c)

  proc withNotes(c: Cli, r: JsonNode): (JsonNode, string) =
    ## [G1383] The result with the notes on the permissions that were given, and
    ## those it did not have as text.
    if c.notes[].len == 0:
      return (r, "")
    var j =
      if r == nil:
        newJObject()
      else:
        r.copy()
    if j.kind != JObject:
      return (r, "")
    var notes = j{"notes"}
    if notes == nil or notes.kind != JArray:
      notes = newJArray()
    var text = ""
    for n in c.notes[]:
      if %n notin notes.elems:
        notes.add(%n)
        text.add("\nnote: " & n)
    j["notes"] = notes
    (j, text)

  # [IMPL] Every result and failure line through `terminalSafe`, as lcn_call's
  # (`cli/present.nim`): JSON and diagnostic notation leave DEL and C1 raw. A
  # text line also through `textSafe`, for the C0 controls (ESC) a renderer or a
  # message left raw; a failure's message from the Runtime or logosd has its
  # newlines escaped too (`ctlFailureLine`).
  proc emit(c: Cli, d: Done) =
    if d.raw:
      return
    let (value, notes) = c.withNotes(d.result)
    if c.json:
      show(
        terminalSafe(
          $envelope(d.deployment, d.command, true, requestKey = d.requestKey).withResult(
            value
          )
        )
      )
    else:
      if d.deployment == "non-production":
        show("NON-PRODUCTION deployment: the development switch is on")
      let text = d.text & notes
      if text.len > 0:
        show(textSafe(text))

  proc emitFail(c: Cli, command, deployment: string, f: Fail) =
    # A refusal by logosd is an answer too; what did not reach it has none.
    let (value, notes) =
      if f.exit == ExitRc:
        c.withNotes(f.result)
      else:
        (f.result, "")
    if c.json:
      show(
        terminalSafe(
          $envelope(deployment, command, false, f.code, f.message, f.requestKey)
            .withResult(value)
        )
      )
    else:
      if deployment == "non-production":
        say("NON-PRODUCTION deployment: the development switch is on")
      say(ctlFailureLine(f.code, f.message, f.external) & textSafe(notes))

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
    if c.flag("version") or (c.args.len > 0 and c.args[0] == "version"):
      show("logosctl " & lcnVersion)
      return ExitOk
    if c.flag("help") or c.args.len == 0:
      show(Usage)
      return (if c.args.len == 0 and not c.flag("help"): ExitUsage else: ExitOk)
    let command = c.args.join(" ")
    # Truly standalone builder commands do not require an initialized session or $HOME.
    let isStandalone =
      c.args[0] == "schema" or
      (c.args[0] == "permissions" and c.args.len > 1 and c.args[1] == "encode") or (
        c.args[0] == "policy" and
        (c.given("file") or (c.args.len > 1 and c.args[1] == "init"))
      ) or (
        c.args[0] == "daemon" and c.args.len > 2 and c.args[1] == "config" and (
          c.args[2] in ["init", "merge", "diff"] or c.given("file") or
          (c.args[2] == "check" and c.args.len > 3)
        )
      ) or (
        c.args[0] == "remote" and c.args.len > 2 and c.args[1] == "trust" and
        c.args[2] == "build-record"
      ) or (c.given("build-only") and c.args[0] in ["trust", "remote"])
    let s =
      if isStandalone:
        let sr = resolveSession(c.sessionFlag)
        if sr.isOk:
          sr.get
        else:
          Session(dir: "")
      else:
        resolveSession(c.sessionFlag).valueOr:
          c.emitFail(c.args[0], "unknown", fail(ExitUsage, error))
          return ExitUsage
    if c.args[0] in ["call", "describe", "subscribe", "events", "package", "grant"] or
        (c.args[0] == "catalog" and (c.args.len < 2 or c.args[1] != "reload")) or
        (c.args[0] == "audit" and c.args.len > 1 and c.args[1] == "query"):
      if c.args[0] == "package" and c.args.len == 4 and c.args[1] in [
        "remove", "update"
      ] and not c.flag("even-if-held"):
        let g = guardHeld(c, s)
        if g.isErr:
          c.emitFail(command, "unknown", g.error)
          return g.error.exit
      let r = cmdLaunch(c, s)
      if r.isErr:
        if r.error.exit != ExitInterrupted:
          c.emitFail(command, "unknown", r.error)
        return r.error.exit
      c.settled()
      return r.get
    let r =
      case c.args[0]
      of "schema":
        cmdSchema(c)
      of "permissions":
        if c.args.len > 1 and c.args[1] == "encode":
          cmdPermissionsEncode(c)
        else:
          online(c, s)
      of "init":
        cmdInit(c, s)
      of "trust":
        cmdTrust(c, s)
      of "remote":
        if c.args.len > 1 and
            c.args[1] in ["listener", "export", "open-admission", "facade", "node"]:
          online(c, s)
        else:
          cmdRemote(c, s)
      of "catalog":
        online(c, s)
      of "policy":
        if c.given("file") or (c.args.len > 1 and c.args[1] == "init"):
          cmdPolicyOffline(c)
        else:
          online(c, s)
      of "orchestration":
        online(c, s)
      of "audit":
        cmdAudit(c, s)
      of "state":
        cmdState(c, s)
      of "pin":
        cmdPin(c, s)
      of "group":
        if c.args.len > 1 and c.args[1] == "remove" and c.flag("offline"):
          cmdGroupRemoveOffline(c, s)
        else:
          online(c, s)
      of "daemon":
        if c.args.len > 1 and c.args[1] == "config":
          cmdDaemonConfig(c, s)
        elif c.args.len > 1 and
            c.args[1] in
            ["stop", "routing", "ordering", "stop-deadline", "register-declaration"]:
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
    c.settled()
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
