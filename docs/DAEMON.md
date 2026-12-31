# logosd and logosctl

> [!WARNING]
> **Spec Upgrade (`91b1e4cd` + `D32` Provisional Overlay — `D33`):** `v0.7.0-rc` builds on the Logos Core specifications at `91b1e4cd` plus `logos-sdk-common`'s provisional `D32` overlay `spec/overlay/shared-module-host.patch`. See [SPEC-STATUS.md](SPEC-STATUS.md). **Clean start (`Owner A3`, `Q-E` Option 1, `G1247`):** pre-`513c8faa` P-256 credentials, `.lgx` packages (`d517cf20…`), and legacy durable stores (`remote-trust.v1`, `evidence-store.v1`, pre-overlay CA stores) fail closed on open; remote peers must be upgraded simultaneously. From `513c8faa` to `91b1e4cd` the state and the credentials are kept, but the contract root of Runtime Control changed: a Runtime of one revision cannot open Runtime Control to a Runtime of the other, and modules have to be built again (core's `G1492`).

`logosd` hosts one Logos Runtime as a long-running process for one user; `logosctl` is its shell.
For a high-level architectural overview with diagrams and end-to-end walkthroughs of all `logosd-nim` subsystems, see [ARCHITECTURE.md](ARCHITECTURE.md).
This page is the daemon's chapter of the deployment documentation (BOOTSTRAP-COMPOSITION-PROFILES,
BCP), and the documentation BCP l.364 asks for of `logos-core-nim.daemon-config.v1`, logosd's
deployment input. The host configuration logosd derives from it is documented in
[HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md); the authority policy in [AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md).
Decisions: DECISIONS I95, G293–G304; the CLI module `lcn_call`, I102 and G343–G350.

| | |
|---|---|
| Programs | `logosd`, `logosctl`, `logos_keyholder` (Linux, macOS, and qualified Windows builds; M12 / G333) |
| Packages | `nix build .#logosd .#logosctl`; `nimble install` (Linux, macOS, Windows) |
| Session | `--session-dir DIR`, else `$LOGOSCTL_SESSION_DIR`, else `$HOME/.logos-core` (Windows: `%USERPROFILE%\.logos-core` when `HOME` is unset) |
| Socket | `<session>/run/logosctl.sock` (or in `ctl.socket_dir`), owner-only (POSIX 0600; Windows protected self-only DACL + peer SID check) |
| Wire format | `logos-core-nim.ctl.v1` (§7) |
| CLI module | `lcn_call`, from `liblcn_call` (`lcn_call.dll` on Windows) installed with logosd; socket `<session>/run/lcn_call.sock` (or in `cli.socket_dir`), wire format `logos-core-nim.cli.v1` (§7a) |

```sh
logosctl init                 # the session: daemon-config, trust file, evidence key
logosctl daemon start         # logosd, detached, logging to <session>/logs (§13); or logosd
                              # in the foreground, under a service manager (§13)
logosctl status
logosctl module create my_module
logosctl call my_module ping       # through the CLI module, lcn_call (§7a)
logosctl daemon stop --wait
```

## 1. What logosd is

logosd is the host of one Runtime (RUNTIME §13: it calls the Host Embedding API like any embedding
host). It is not a participant: it has no module identity of its own and makes no call as one
(BCP l.102-106). What runs in its process:

- the Module Loader, `logos_module_loader`, established by the Runtime itself;
- the orchestration instance `orchestrator` (the reference module, `lcn_orchestrator`);
- under `capability-authority`, the Capability Authority instance `authority`;
- the `logosctl` instance, which serves the socket (§7);
- every operator module the configuration realizes as `direct_dynamic`.

A `hosted_dynamic` module (placement `process`) runs in its own `logos-module-host` process, which logosd
starts through the Runtime, under logosd's user ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Module Hosts"). So does
the CLI module `lcn_call` once a CLI command has started it (§7a).

**`direct_dynamic` means this module's payloads are in the daemon's process** (R l.1525-1527): its
method payloads and events pass through logosd's memory, as any in-process module's do. Choose
`hosted_dynamic` for a module whose data should stay out of logosd's process. logosd itself relays no
payload and no event: nothing in its own code, the `logosctl` instance included, carries one.

The packaged logosd is an orc build (`--mm:orc -d:release`). A refc build refuses every contract with a
marked field, as the library does (G277).

## 2. The session directory

```text
<session>/                 0700  $HOME/.logos-core by default
  lock                           held by logosd while it runs, and by offline writers; names the holder
  daemon-config.cbor       0600  lcn.daemon_config (§3)
  trust.cbor               0600  lcn.package_trust (§6; absent: the compiled-in floor)
  keys/                    0700  evidence keys and their bindings (§9)
  remote/                  0700  with remote.enabled: trust.cbor, lcn.remote_trust (§6a)
    credential/            0700  the TLS credential: key.p8 0600, cert.der, peer.cbor (§6b)
    credential-next/       0700  a rotation not yet taken up (§6b)
    keyholder.count        0600  the key holder's own count (§6b; key-holder mode)
  state/                   0700  trust-mark.cbor, remote-trust-mark.cbor, remote-exposure.cbor (§6c),
                                 package-pins.cbor, package-auto-grants.cbor (§7),
                                 store/, modules/, evidence/
  work/                    0700  runtime.work_dir; never emptied (restart locks; remote/ the
                                 listener processes' locks, §10)
  run/                     0700  recreated at each start: logosctl.sock, lcn_call.sock, ep/
  logs/                    0700  made by `logosctl daemon start`: logosd.log and logosd.log.1 to .3, each
                                 0600 (§13); `state purge` and a state restore leave it
```

- Every directory is owner-only. A session directory that group or other can access is refused, as is a
  path component that is a link where a directory is expected.
- **On Windows** each mode above is an access list that names the session's user and nobody else, and an
  owner that is this user, Administrators (to whom the files of an elevated process belong), SYSTEM or
  TrustedInstaller. A directory's is protected, so that nothing is inherited from above the session; a
  file may inherit its directory's. A file that others may read, or a link, is refused. So is a
  directory that others may read or change (core's G742), one made beforehand (a session directory,
  `ctl.socket_dir`) included. A directory above
  `run/` or `ctl.socket_dir` that others may change is refused too, by logosd at its start (exit 1) and
  by logosctl before it speaks (which places pass: [DEPLOYMENT.md](DEPLOYMENT.md) §0). `lock` is a lock
  on the file's first byte (`LockFileEx`), ended by Windows with its holder; the record is after it, so
  it can be read.
- `lock` is an advisory lock (`flock`). logosd holds it for its whole life. Every offline `logosctl`
  command that writes (`init`, `daemon config set`, `trust anchor …`, `trust development`,
  `trust reestablish`, `trust evidence-keys rotate`, `remote trust …` and `remote credential …` except
  `show`, `remote exposure reset`, `state purge`, `pin remove`), and
  `state list`, `state show` and `pin list`, which read the
  Runtime's store under the store's own lock, takes it, and is refused while logosd runs: "another logosd
  or an offline logosctl command holds this session" (exit 1). Other offline reads take no lock. Each
  holder writes `<pid> <program>` into `lock` once it has it, through the lock's own descriptor (the
  `flock` stays as it was), and `logosctl daemon start` names it when it finds the session held (§13).
  The record is advisory: a hint for that message, parsed strictly, never used to signal a process. A
  program that takes the lock some other way writes nothing, or leaves the record of the holder before it,
  which then names no live holder.
- `run/` is emptied and recreated at each start while logosd holds the lock, so a socket left by a killed
  daemon never blocks a new one. The Runtime's transport endpoints are under `run/ep/`. Each is
  `run/ep/<8 hex>/logos_<module>.sock`, the module's name cut when the path would not fit `sun_path`
  (DECISIONS G58, amended 2026-11-21). A session directory that leaves no room even for
  `run/ep/<8 hex>/logos_.sock` (the session path plus 28 bytes) fails the start (exit 2) when the
  Runtime serves endpoints, as it does with a Module Host: "start: the endpoint directory: … does not
  fit sun_path …: the base leaves no room for an endpoint". So the session directory's path may be at
  most 75 bytes on macOS and 79 on Linux and Windows (`sun_path` is 104 and 108 bytes, its NUL included); the next
  tightest bound is the control socket, `run/logosctl.sock`, at plus 18 (85 and 89) unless `ctl.socket_dir`
  moves it. logosd always
  sets the endpoint directory itself; there is no setting for it.
- `work/` is the Runtime's `work_dir`. It keeps the Module Hosts' restart locks (`work/hosts/`), so it is
  never emptied.
- `state/` holds the Runtime's persistent state (`state/store`, `state/modules`), the trust mark, the
  remote trust mark (§6a) and the call-evidence store (`state/evidence/`, §9).
- **The store is made by `init`, never by logosd.** `logosctl init` writes `state/store/runtime-state.cbor`
  holding the session's Runtime id and no instance. A start that finds no such file is refused (exit 1):
  "the Runtime state store is missing …; restore state/ from a backup, or make a new session with
  logosctl init". The Runtime id is fixed for the session, and the system instance ids are fixed
  strings, so a new store under the old id would give the old instances' addresses to unrelated ones
  (RUNTIME l.2557-2559). A lost `state/` therefore needs a new session; a restored backup of it starts.

## 3. `logos-core-nim.daemon-config.v1`

`<session>/daemon-config.cbor` holds one Logos deterministic-CBOR `lcn.daemon_config` value, at most
64 MiB. It is a protected input: the session's owner writes it, offline (§8). `logosctl init` writes the
first one; `logosctl daemon config get|check|set` read, check and replace it. A change applies at the
next start; logosd reads the file once (SIGHUP is only logged).

```cddl
; logos-core-nim.daemon-config.v1: logosd's protected deployment input (Tier 4b
; step 4b-6; DECISIONS I95, G293). One Logos deterministic-CBOR
; lcn.daemon_config value in <session>/daemon-config.cbor. docs/DAEMON.md
; documents each field (BCP l.364).
;
; logosd derives one logos-core-nim.app-config.v1 value from it
; (daemon/compose.nim, G294) and hands that to logos_runtime_create; it is not a
; configuration_format of the library. Where the host configuration has a rule,
; this format uses it, so a field means the same in both: the rules named
; lcn.app_* and lcn.ap_* are host_config.cddl's and policy.cddl's, resolved in
; one document with this one. Every path is absolute. The checks the schema
; cannot express (reserved names, the strategies an operator may use, the
; development switch, the evidence key's binding) are applied by
; daemon/config.nim before anything starts.

lcn.daemon_config = {
  format: "logos-core-nim.daemon-config.v1",
  runtime: lcn.dc_runtime,
  policy: lcn.dc_policy,
  ? modules: [* lcn.app_module],
  ? declarations: [* lcn.app_declaration],
  ? ordering: [* lcn.app_ordering],
  ? stop_deadlines: [* lcn.app_stop_deadline],
  ? orchestration: lcn.dc_orchestration,
  ? call_audit: lcn.dc_call_audit,
  ? routing: [* lcn.app_routing_rule],
  ? transport: lcn.app_transport,
  ? remote: lcn.dc_remote,
  ? permissions: lcn.dc_permissions,
  ? state_transfers: [* lcn.app_state_transfer],
  ? ctl: lcn.dc_ctl,
  ? cli: lcn.dc_cli,
  ? ui_views: lcn.dc_ui_views,
  ? package_manager: lcn.dc_package_manager,
  ? host_program_assignments: [* lcn.app_host_program_assignment],
  ? host_channels: [* lcn.app_host_channel],
  ? resource_folders: [* lcn.app_resource_folder],
  ? host_groups: [* lcn.dc_host_group],
  ? test_hooks: lcn.dc_test_hooks,
}

; runtime_instance_id: assigned by logosctl init (RUNTIME l.2586) and fixed for
; the session's life. The directories come from the session layout.
; host_programs [G1121]: named Module Host programs for host_program_assignments
; and online module install records. require_host_assignment [G1127]: defaults
; to true whenever host_programs is present; set explicitly to false to disable.
lcn.dc_runtime = {
  runtime_instance_id: tstr .size (1..128),
  ? startup_deadline_ms: uint32,
  ? stop_deadline_ms: uint32,
  ? shutdown_grace_ms: uint32,
  ? apply_deadline_ms: uint32,
  ? max_payload_depth: uint16,
  ? module_host: lcn.app_path,
  ? module_host_env: [* lcn.app_env_name],
  ? remote_program: lcn.app_path,
  ? allow_core_dumps: bool,
  ? host_programs: [* lcn.app_host_program],
  ? require_host_assignment: bool,
}

; allow_core_dumps: logosd, its Module Hosts and its remote processes may dump
; core, for debugging (DECISIONS G795; DAEMON.md section 3). Absent or false: off.

; allow-all needs the development switch in the trust file (decision 11).
; capability-authority: the authority instance is logosd's own; rules are the
; operator's, and logosd adds the system rules (DAEMON.md §5). recovery: absent
; is off; logosctl init writes true (RUNTIME l.1592).
lcn.dc_policy =
  { kind: "allow-all" } /
  {
    kind: "capability-authority",
    source: tstr .size (1..128),
    ? decision_validity_ms: uint64,
    ? remote_use_decision_ttl_ms: uint64,
    ? audit: { ? records: uint64 },
    ? evaluation_deadline_ms: uint32,
    ? recovery: bool,
    rules: [* lcn.ap_rule],
  }

; stop_deadlines: the host rule, passed through as it is (DECISIONS G561; HOST-
; CONFIG.md): an operator instance's explicit and enforcement stops take the
; entry naming it, else its module's, else runtime.stop_deadline_ms; never
; inside a Runtime shutdown. An entry naming a system instance or module is
; refused: logosd's own take runtime.stop_deadline_ms.

; The orchestration module's value (decision 8): the operator instances it
; starts, and its restart policy. lcn.dc_restart and lcn.dc_override repeat
; lcn_orchestrator.restart and lcn_orchestrator.override (config.cddl).
; preparations and prepare_grace_ms are not in that value (DECISIONS G562,
; G569): logosd passes them with each preparation request it makes (G568), the
; first signal's and logosctl daemon stop's before the shutdown request, and
; logosctl module stop's before the stop. prepare_grace_ms bounds a shutdown's
; preparation phase, 1-600000 (default 30000), outside the shutdown's own
; grace (G563).
lcn.dc_orchestration = {
  ? start: [* lcn.app_instance_id],
  ? restart: lcn.dc_restart,
  ? overrides: [* lcn.dc_override],
  ? resync_ms: uint32,
  ? preparations: [* lcn.dc_preparation],
  ? prepare_grace_ms: uint32,
}

; [G562, G568] One preparation: before an operator instance is stopped or the
; Runtime shut down, the orchestrator calls method on it over a route of its
; own and releases the answer unread. Exactly one of module (every instance of
; it) and instance (this one; its entry wins), naming no system instance or
; module, and an instance an operator instance in modules. contract: the
; method's contract (absent: the module's primary_contract, which a
; capability-authority policy then needs in modules or declarations, for the
; grant logosd writes). request: one deterministic-CBOR value, at most 65536
; bytes (absent: the empty map). deadline_ms: 1-600000. undo: the method that
; reverses it, called after a stop refused or unanswered, or a shutdown request
; refused (G564). The method's payloads must be unmarked (INTERFACE §1.4.1).
; daemon/config.nim applies core's validatePreparations, which P7 applies again.
lcn.dc_preparation = {
  ? module: tstr .size (1..64),
  ? instance: lcn.app_instance_id,
  method: tstr .size (1..128),
  ? contract: logos.schema_commitment,
  ? request: bstr .size (1..65536),
  deadline_ms: uint32,
  ? undo: lcn.dc_preparation_undo,
}

lcn.dc_preparation_undo = {
  method: tstr .size (1..128),
  ? request: bstr .size (1..65536),
  deadline_ms: uint32,
}

lcn.dc_restart =
  { kind: "disabled" } /
  {
    kind: "backoff",
    initial_delay_ms: uint32,
    max_delay_ms: uint32,
    multiplier: uint32,
    ? max_attempts: uint32,
    stable_ms: uint32,
  }

lcn.dc_override = {
  instance: lcn.app_instance_id,
  restart: lcn.dc_restart,
}

; call_records and evidence as in the host configuration; store: logosd's
; call-evidence store (G301), which needs evidence.
lcn.dc_call_audit = {
  ? call_records: uint32,
  ? evidence: lcn.app_evidence_key,
  ? store: lcn.dc_evidence_store,
}

lcn.dc_evidence_store = {
  ? max_records: uint32,
  ? max_age_days: uint16,
  ? queue: uint32,
}

; profile: absent selects the reference profile (v1), since logosd always selects
; one (decision 3). v2 adds OS-enforced sandbox permissions for placement "sandbox".
; v3 [G1134] adds logos-core-nim.display for sandboxed display-capable modules.
; initial: the operator instances' settings; logosd adds the system instances'
; settings (host-ambient for process/direct, empty default-deny for a sandboxed
; Package Manager).
lcn.dc_permissions = {
  ? profile: "logos-core-nim.permission-profile.v1" / "logos-core-nim.permission-profile.v2" / "logos-core-nim.permission-profile.v3",
  ? initial: [* lcn.app_initial_settings],
}

; The logosctl instance's socket (G296).
lcn.dc_ctl = {
  ? socket_dir: lcn.app_path,
  ? workers: uint8,
  ? idle_timeout_ms: uint32,
}

; The lcn_call instance, the CLI module (DECISIONS G343, G344; DAEMON.md
; §7a). artifact replaces the library installed with logosd; socket_dir must
; be owner-only, as ctl.socket_dir; workers 1-32 (default 8), streams 1-64
; (default 8), idle_timeout_ms 100-600000 (default 30000), route_idle_ms
; 1000-86400000 (default 600000).
lcn.dc_cli = {
  ? artifact: lcn.app_artifact,
  ? socket_dir: lcn.app_path,
  ? workers: uint8,
  ? streams: uint8,
  ? idle_timeout_ms: uint32,
  ? route_idle_ms: uint32,
}

; Logos Basecamp's per-app views (DECISIONS G967 on; DAEMON.md section 7b;
; tier5-plans/basecamp-per-app-plan.md): logosd composes basecamp_shell, the
; shell's own consumer instance of the module basecamp_view, as
; hosted_dynamic(placement: "process"), from artifact if given, else the
; companion library installed with logosd, whose BLAKE3-256 is compiled in. Its
; targets are the composed Package Manager (its read methods) and, with intents,
; the intents module's instance (its presenter methods). Each UI app's view
; instance (its id the Runtime's, named only by the pair record) is created
; with the app's backend by logosctl module create --package, never from this
; section.
; - socket_dir: where basecamp_shell binds basecamp-shell.sock; owner-only, as
;   ctl.socket_dir; absent: run/.
; - idle_timeout_ms: 100 to 600000 (default 30000), every instance's.
; - auto_start: the orchestrator starts basecamp_shell (default false: the shell
;   starts it through logosctl.sock).
; - system_packages: the package names whose backends keep the placement their
;   manifest asks; any other package's backend runs in sandbox (Windows: is
;   refused unless the development switch is on). Changed offline only.
; - in_process: the built-in apps (builtin_apps) whose views may open with no
;   confined view host, which no system has yet: in the shell's own process
;   where there is no view host (macOS, Windows), in an unconfined one where
;   there is (Linux). A name that is no built-in app is refused [G1050].
;   Changed offline only.
; - in_process_packages [G1050]: the packages whose views may open so, each
;   with its signer's public key (the 48-byte key logosctl prints as the
;   verified signer). The mark holds only while the package's backend runs
;   under that key, so another publisher's package of the same name is never
;   marked, and only while its pair is usable: the installed package is the
;   one that backend runs (its manifest commitment and signer). After the
;   publisher rotates its key, the mark holds again only once the new key is
;   written here. No package twice, none with a built-in app's name. Changed
;   offline only.
;   A marked view has the shell's whole authority in its process, and the
;   person's in an unconfined view host (G972). Its screens are not confined:
;   they can do what you can, such as read and write your files, start
;   programs and reach the network.
; - Basecamp opens no other package's view until a view host is confined.
; - intents: the intents module's instance (a modules entry, whose configuration
;   binds its presenter and requesters), its contract root (which that entry
;   states, as primary_contract or in implements), and the
;   declaration roots of its presenter methods and events, which only
;   basecamp_shell is granted; requester_methods, the roots of the requester
;   methods basecamp_shell may call as well (invoke_intent, get_intent_result,
;   cancel_intent: the shell's own intents), none in presenter_methods; absent,
;   the shell asks no intent of its own.
; - builtin_apps [G984]: the built-in apps, each a configured pair: `backend`
;   is a hosted_dynamic `modules` entry, not package-backed; logosd composes
;   its view instance, with that one target by `contract_root`. Each app and
;   each backend appears once; no package may take an app's name. Changed
;   offline only.
lcn.dc_ui_views = {
  ? artifact: lcn.app_artifact,
  ? socket_dir: lcn.app_path,
  ? idle_timeout_ms: uint32,
  ? auto_start: bool,
  ? system_packages: [* tstr .size (1..128)],
  ? in_process: [* tstr .size (1..128)],
  ? in_process_packages: [* lcn.dc_in_process_package],
  ? intents: lcn.dc_ui_views_intents,
  ? builtin_apps: [* lcn.dc_builtin_app],
}
lcn.dc_in_process_package = {
  package: tstr .size (1..128),
  signer: bstr .size 48,
}
lcn.dc_builtin_app = {
  app: tstr .size (1..128),
  backend: tstr .size (1..128),
  contract_root: bstr .size 32,
}

lcn.dc_ui_views_intents = {
  instance: tstr .size (1..128),
  contract_root: bstr .size 32,
  presenter_methods: [* bstr .size 32],
  ? presenter_events: [* bstr .size 32],
  ? requester_methods: [* bstr .size 32],
}

; The Package Manager (DECISIONS G399, G491; DAEMON.md §3;
; docs/PACKAGE-MANAGER.md): logosd composes it as the reserved hosted_dynamic
; instance package_manager of logos_package_manager (placement process by default,
; or opt-in sandbox), from artifact if given, else the companion library installed
; with logosd, whose BLAKE3-256 is compiled in; with neither, the section refuses
; to start. state is the instance's state_assignment. storage holds at least one
; binding, each naming a hosted_dynamic entry of modules, with unique names;
; catalog.storage names one of them. resolver_limits, when present, holds all four
; limits; absent, logosd's preset applies (DAEMON.md §3). The lcn.pm_* rules are
; pm/input.cddl's, resolved in one document as lcn.app_* are. logosd composes the
; instance's lcn.pm_input from this section and the trust file the start accepted.
; The former instance field is refused, naming state and artifact.
lcn.dc_package_manager = {
  state: tstr .size (1..128),
  ? artifact: lcn.app_artifact,
  ? placement: "process" / "sandbox",
  storage: [* lcn.pm_binding],
  catalog: lcn.pm_catalog_ref,
  ? resolver_limits: lcn.pm_resolver_limits,
  ? limits: lcn.pm_limits,
  ; [G498] C4's readers: instances this start runs whose ordinary calls may
  ; observe the installed set and the catalog. Absent: lcn_call when logosd
  ; composes it, else none. Empty: none.
  ? readers: [* tstr .size (1..128)],
  ; [5-8] Offline opt-in for runtime package pins (`logosctl module create --package`).
  ; Absent or false: runtime package pinning is refused (RUNTIME l.3483-3490).
  ? allow_runtime_pins: bool,
}

; Accepted only by a logosd built with lcnTestHooks, with the development
; switch on (G300); a packaged logosd refuses the field. The Module Loader
; reports its failure loader_failure_after_ms after the start, or once the
; file loader_failure_on_file names exists, whichever comes first.
; prepare_unavailable: logosd's preparation requests name a Runtime no
; orchestrator registered, so the service answers unavailable at once
; (RUN-1079; W3-S.3).
lcn.dc_test_hooks = {
  ? ctl_command_delay_ms: uint32,
  ? loader_failure_after_ms: uint32,
  ? loader_failure_on_file: lcn.app_path,
  ? diagnostics: lcn.dc_test_diagnostics,
  ? prepare_unavailable: true,
}

; count diagnostics holding text, recorded as text the Runtime did not write
; once the start's own diagnostics are logged (I95, amended 2026-11-16).
lcn.dc_test_diagnostics = {
  text: tstr .size (1..1024),
  count: uint32,
}

; remote: the remote profiles logos.remote.tls-tcp and
; logos.remote.open.tls-tcp (G407-G410; D33; REMOTE.md).
; enabled: logosd starts its remote side, which needs runtime_instance_id to be
; a lowercase UUID version 4 (RUNTIME l.2592-2593) and the remote trust input
; (section 6a), and refuses policy allow-all (G415). signing: what signs the
; TLS handshakes with the Runtime's ML-DSA-65 key; absent is "logosd".
; key-holder needs key_holder, the logos_keyholder program, and key_holder needs
; key-holder; "process-copy" is accepted only by a logosd built with
; -d:logosTestSigning.
; listeners, exports, nodes, facades, facade_freshness_ms and
; max_continuation_hops (G412, G418, G355; RUNTIME §9.3.9, §9.3.10): the
; deployment's remote listener, provider export and remote-module facade
; records, lcn_call's configured remote nodes, the facade reflected-state TTL
; (100-3600000 ms, default 30000) and continuation hop bound (1-16, default 4),
; only with enabled. Open Admission (`logos.remote.open.tls-tcp`) uses
; `export_reference = { listener, provider }` (`PLAN-C1`) and always uses a
; dedicated provider connection (`share_control_connection: false`, `PLAN-C2`).
; open_admission_enabled (G1371): the Runtime-wide Open Admission switch (RUNTIME
; §9.3.9) as a start sets it, before any listener opens; absent is on, only with
; enabled.
; `logosctl remote open-admission on|off` writes it.
lcn.dc_remote = {
  enabled: bool,
  ? signing: lcn.dc_remote_signing,
  ? key_holder: lcn.app_path,
  ? listeners: [* lcn.rc_remote_listener_record],
  ? exports: [* lcn.rc_provider_export_record],
  ? nodes: [* lcn.dc_remote_node],
  ? facades: [* lcn.app_remote_facade],
  ? facade_freshness_ms: uint32,
  ? max_continuation_hops: uint8,
  ? open_admission_enabled: bool,
}

lcn.dc_export_reference = {
  listener: lcn.rt_remote_listener_address,
  provider: lcn.rt_module_provider_id,
}

lcn.dc_remote_endpoint = {
  ? runtime_instance_id: lcn.rt_runtime_instance_id,
  address: lcn.rt_remote_listener_address,
  ? admission: lcn.dc_export_reference,
}

lcn.dc_remote_node = {
  name: tstr .size (1..63),
  endpoint: lcn.dc_remote_endpoint,
}

lcn.dc_remote_signing = "logosd" / "key-holder" / "process-copy"

; [AMEND LOADER §6.1, RUNTIME §5.3, BCP §5.4; G1240]
; Generic protected host-group definition in daemon-config (POSIX only in Phase 4).
; Reuses lcn.app_host_group_member and lcn.app_permission_setting from host_config.cddl.
lcn.dc_host_group = {
  name: tstr .size (1..128),
  placement: "process",
  ? program: tstr .size (1..64),
  ? controls: [* lcn.app_permission_setting],
  ? bootstrap_member: lcn.app_instance_id,
  members: [* lcn.app_host_group_member],
  ? allow_solo_fallback: bool,
  ? allow_runtime_admission: bool,
  ? recovery: lcn.dc_group_recovery,
}

; [AMEND BCP §5.4; G1245, G1246] Shared-failure recovery policy for one host group.
lcn.dc_group_recovery = {
  mode: "bootstrap-only" / "bootstrap-then-serial" / "bootstrap-then-all" / "disabled",
  ? settle_ms: uint32,
  ? crash_window_ms: uint32,
  ? max_group_restarts: uint32,
  ? quarantine_after: uint32,
  ? backoff_initial_ms: uint32,
  ? backoff_max_ms: uint32,
}
```

The rules named `lcn.app_*` and `lcn.ap_*` are the host configuration's and the authority policy's, and
those named `lcn.pm_*` the Package Manager's input's (`pm/input.cddl`), with the meaning those pages give
them ([PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md) for the last).

### Fields

| Field | Meaning |
|---|---|
| `runtime.runtime_instance_id` | The Runtime's id (RUNTIME l.2586). `init` assigns a random UUIDv4; it is fixed for the session's life, and `daemon config set` refuses a value that changes it. |
| `runtime.*_deadline_ms`, `shutdown_grace_ms`, `max_payload_depth` | As in the host configuration (§14). |
| `runtime.module_host` | The `logos-module-host` program. Default: `<d>/../libexec/logos-core/logos-module-host` if it exists, else `<d>/logos-module-host`, where `<d>` is the directory of logosd's executable with links resolved. `logosctl` without a daemon (`init`, `daemon config …`) looks beside the `logosd` that it would start (§13), then beside itself, and writes no place it found into the configuration (G1396). |
| `runtime.module_host_env` | As in the host configuration. |
| `runtime.allow_core_dumps` | Default false: logosd, its Module Hosts and its `logos_remote` processes turn their own core dumps off (§13; DECISIONS G795). True allows them, for debugging: each process keeps the limits it was started with and logs or writes one warning line, "core dumps are allowed (runtime.allow_core_dumps): marked values can reach a core image". It applies at the next start. No effect on Windows, nor on `logosctl`, `logos_keyholder` and `lcn-pkg`, which never allow them. What an operator sees is in [DEPLOYMENT.md](DEPLOYMENT.md) §19. |
| `policy` | `allow-all`, which needs the development switch (§6), or `capability-authority`: `source`, the operator's `rules`, and the policy options; logosd adds the system rules (§5). `recovery` absent is off; `init` writes `true` (RUNTIME l.1592). |
| `modules` | Operator instances: `lcn.app_module` with `direct_dynamic` or `hosted_dynamic`. logosd registers no operator binding, so `direct_static` is refused. |
| `declarations` | Modules `module create` may instantiate (RUNTIME l.3481-3490), with the same strategies. |
| `ordering` | Start-order pairs between operator instances, and with a `package_manager` section the instance `package_manager` (DECISIONS G491). |
| `stop_deadlines` | Per-module and per-instance stop deadlines, the host rule as it is ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), `stop_deadlines`; DECISIONS G561): an operator instance's explicit and enforcement stops take the entry naming it, else its module's, else `runtime.stop_deadline_ms`, and none applies inside a Runtime shutdown, which `shutdown_grace_ms` alone bounds. An entry naming a system instance or module is refused (G568). |
| `orchestration` | `start`: the operator instances the orchestrator starts, in order; `restart`, `overrides`, `resync_ms`: its restart policy ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "The reference orchestration module"). An override may name `logosctl` or `authority`, and with a `package_manager` section `package_manager`. `start` may not name `package_manager`: logosd starts it itself, after the operator's list (G491). `preparations` and `prepare_grace_ms` are not part of the orchestrator's value: logosd passes them with each preparation request it makes (§7, §13; DECISIONS G562, G568). `preparations`: the calls the orchestrator makes before an operator instance is stopped or the Runtime shut down, each `lcn.dc_preparation`, checked by core's `validatePreparations` and logosd's rules: operator modules only, an `instance` in `modules`, and under `capability-authority` a contract, the entry's own or its module's `primary_contract`, for the grant logosd writes (S2). `prepare_grace_ms`: the bound of a shutdown's preparation phase, 1 to 600000, default 30000, before and outside `shutdown_grace_ms` (G563). |
| `call_audit` | `call_records` and `evidence` as in the host configuration; `store` (§9) needs `evidence`. |
| `routing`, `transport` | As in the host configuration. |
| `remote` | The remote profile `logos.remote.tls-tcp` ([REMOTE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/REMOTE.md); DECISIONS G355, G356, G407-G410, G412, G416, G418). `enabled`: logosd starts its remote side, which reads the remote trust input (§6a) and needs `runtime.runtime_instance_id` to be a lowercase UUID version 4 (RUNTIME l.2592-2593). `signing`: what signs the TLS handshakes with the Runtime's key, `logosd` (the default) or `key-holder`, the `logos_keyholder` program at `key_holder` (an absolute path, checked as `runtime.module_host` is); `process-copy` is refused except by a logosd built for tests. `listeners` and `exports`: this Runtime's served listeners and provider exports. `nodes`: `lcn_call`'s configured remote nodes (`[a-z][a-z0-9-]*`, never `"local"`, unique names, lowercase UUIDv4 `runtime_instance_id` other than this Runtime's, `tls-tcp` address); provisioned into `lcn_call.settings` at start (G418). A node naming an unenrolled Runtime loads with a start warning and fails `NOT_AUTHORISED` at use. `facades` (`[* lcn.app_remote_facade]`): remote-module facade provider records (`provider`, `module`, `primary_contract`, optional `implements`/`extends`, `target`, optional `started`; no local realization fields, `RUN-0286`). Provider ids must be unique, not reserved, not `logos_*`, and not collide with any operator instance; module names must not be reserved or `logos_*`, and are included in `configuredModuleNames` so runtime package pins cannot hijack them; `target.runtime_instance_id` must be a lowercase UUIDv4 distinct from this Runtime's. `facade_freshness_ms`: TTL for reflected facade state, `100`–`3600000` ms (default `30000`). `max_continuation_hops`: transparent continuation hop bound for local consumers, `1`–`16` (default `4`). `open_admission_enabled`: the Runtime-wide Open Admission switch as the next start sets it, before any listener opens (default on; RUNTIME §9.3.9); `logosctl remote open-admission on\|off` writes it. `listeners`, `exports`, `nodes`, `facades`, `facade_freshness_ms`, `max_continuation_hops` and `open_admission_enabled` are all refused when `remote.enabled` is false. The daemon configuration has no setting for core's limits on Open Admission (`remote.open_admission`), for the keep-alive of Open Admission connections (`remote.keep_alive_*`, `remote.unacknowledged_ms`) or for the audit and call records of Open Admission consumers (`audit.admission_records`, `call_audit.admission_call_records`): core's defaults hold, listed in HOST-CONFIG.md ("Open Admission limits" and the table of limits) and, for the audit records, in AUTHORITY-POLICY.md. |
| `permissions` | `profile`: absent selects the reference profile `logos-core-nim.permission-profile.v1` (frozen); `logos-core-nim.permission-profile.v2` enables OS-enforced sandbox permissions (`fs-read`, `fs-write`, `net-outbound`, `net-listen`, `process-spawn`, `resources`) for `placement: "sandbox"` instances (`CAP-0084`). `initial`: the operator instances' settings. An entry naming a system instance or module is refused: logosd provisions those itself (§5). Operator `sandbox` instances without an explicit entry default to `[]` (default-deny OS sandbox), while `direct_*`/`process` instances default to `logos-core-nim.host-ambient`. |
| `state_transfers` | As in the host configuration: an operator instance's replacement continues from its state, applied once at the next start (§11, "Replacing an instance"). Neither side may be a system instance. |
| `ctl` | The socket (§7): `socket_dir` (absolute; default `<session>/run`), `workers` (1–32, default 4), `idle_timeout_ms` (100–600000, default 30000). |
| `cli` | The CLI module (§7a): `artifact` (`lcn.app_artifact`, an absolute path; default the library installed with logosd, with the hash compiled into logosd), `socket_dir` (absolute, owner-only; default `<session>/run`), `workers` (1–32, default 8), `streams` (1–64, default 8), `idle_timeout_ms` (100–600000, default 30000), `route_idle_ms` (1000–86400000, default 600000). |
| `package_manager` | The Package Manager (DECISIONS G399, G491; [PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md)). logosd composes it itself, as the reserved instance `package_manager` of the module `logos_package_manager`, `hosted_dynamic` with placement `process` by default (host-ambient) or opt-in `placement: "sandbox"` (default-deny `[]`), with PM App A as its `primary_contract` (from the pinned documents; with it the Runtime gives the instance a provider record, which callers find), and starts it after the operator's `orchestration.start` list. `state`: its state assignment. `artifact` (`lcn.app_artifact`, an absolute path, with the id `logos_package_manager`): a development or test override of its library; default the library installed with logosd at `<d>/../lib/logos-core/`, with the hash compiled into logosd. Each start logs which: `package_manager: the Package Manager library is <path> (package_manager.artifact)` or `(installed with logosd)`. A library with another hash under that id is adopted at the next start, keeping the instance's state and grants (DECISIONS G505; [DEPLOYMENT.md](DEPLOYMENT.md) §1). A logosd with neither refuses the section at start: "package_manager: this logosd has no Package Manager library; give package_manager.artifact" (`logosctl`'s checks cannot know which logosd starts, and leave that to the start). `storage`, its bindings, each a name and the operator instance that provides `lcn.storage_fetch` under it; `catalog`, the binding, object locator and BLAKE3-256 digest of the catalog it acquires; `resolver_limits`, all four limits or none; `limits`, its bounds; `readers` (DECISIONS G498; C4), the instances whose ordinary calls observe the installed set and the catalog: absent, `lcn_call` when logosd composes it and `basecamp_shell` with `ui_views` (G967), none otherwise, and an empty list is none. A built-in app's backend reads only when listed (S22, G988). Each reader is an instance this start runs, named once, never `package_manager` itself; otherwise the start is refused before anything runs: "package_manager.readers names X twice", "package_manager.readers names the Package Manager's own instance", "package_manager.readers names X, which is not an instance this start runs". The list says what the Package Manager answers, not who may call it: a reader other than `lcn_call` needs the operator's grants ([PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md) §15). The former `instance` field is refused, naming `state` and `artifact`; an operator's old Package Manager entry and its installed state are not carried over ([DEPLOYMENT.md](DEPLOYMENT.md) §1). Absent `resolver_limits` is logosd's preset (DECISIONS G443): `partial_closure_names` 256, `dependency_depth` 32, `candidates_per_name` 256 and `assignment_attempts` 1024, the same on every platform and build and never computed from the machine (PM l.1279-1280). An operator may write up to the maxima ([CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md), "Resolver limits"), at the cost [DEPLOYMENT.md](DEPLOYMENT.md) §12 states. A changed preset changes the results of an unchanged configuration (PM l.1314-1315), so it comes with a recorded decision and a release note. Each start logs the limits it composed and their origin, as `package_manager: <instance> gets resolver limits partial_closure_names N, dependency_depth N, candidates_per_name N, assignment_attempts N (logosd's preset)`, or `(package_manager.resolver_limits)` when the section names them; `<instance>` is `package_manager`. |
| `test_hooks` | Refused by a packaged logosd (§6). `ctl_command_delay_ms` holds each socket command; `loader_failure_after_ms` has the Module Loader report its failure that long after the start, and `loader_failure_on_file` once the file it names exists, whichever comes first; `diagnostics` has the Runtime record `count` diagnostics holding `text`, as text it did not write, after the start's own are logged (§12); `prepare_unavailable` has logosd's preparation requests name a Runtime no orchestrator registered, so each is answered unavailable at once (§13, RUN-1079). |

### The checks

logosd and `logosctl daemon config check|set` run the same checks, in order; the first failure is
reported with the field it concerns, and logosd exits 1. A configuration that passes can still get notes: the
rules that cover a module's own contract and not the interfaces it implements (§5, "Interfaces").

1. The bytes decode as one deterministic-CBOR `lcn.daemon_config`.
2. Names and strategies: no operator instance uses a reserved id (`orchestrator`, `authority`,
   `logosctl`, `lcn_call`, `logos_module_loader`, `package_manager`) and no operator module a reserved
   name (`logos_module_loader`, `logos_capability_authority`, `logosctl`, `lcn_call`, `lcn_orchestrator`,
   `logos_package_manager`), nor any name beginning with `logos_`, in `modules` or `declarations` (G490:
   only logosd's own composition writes one); no `direct_static`; `ordering` and
   `orchestration.start` name operator instances, each once, and `ordering` may also name
   `package_manager` when the section is present; `permissions.initial` names no system one;
   `state_transfers` names no system instance on either side, and no `orchestration.start` entry is
   the source of a transfer (the transfer retires it).
   With `package_manager`: `artifact.local_path`, when given, is absolute; `storage` holds at least
   one binding, each name once, each naming a `hosted_dynamic` operator entry (not the Package
   Manager's own instance); and `catalog.storage` names one of them. Then the `lcn.pm_input` composed from the section, the
   resolver limits and the trust file passes the Package Manager's own decoder, which the instance
   runs again at its initialization. A refusal names the field and quotes no bytes.
3. The development switch: `allow-all` and `test_hooks` need it (§6).
4. `ctl`'s and `cli`'s bounds and absolute paths; `call_audit.store` needs `call_audit.evidence`; the evidence key's file, its `kid`
   and its binding name this Runtime (§9).
   `remote`: `key_holder` with `signing` `key-holder` only, and the reverse; `process-copy` only in a
   test build; with `enabled`, the Runtime id is a lowercase UUID version 4.
5. The derived host configuration passes the library's own checks (`logos_runtime_create`'s), and the
   orchestrator's value passes the module's.

### The derived host configuration

With `package_manager`, the value also carries the Package Manager's entry (G491), the top-level
`package_manager` mark naming it (G490; [HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md)), and one `protected_inputs` entry:
the instance and its `lcn.pm_input`, its protected realization input (G400), with the readers and this Runtime's
id added (G498). No other instance gets one.

logosd hands one `logos-core-nim.app-config.v1` value to `logos_runtime_create`. It supplies the bootstrap
inputs through it: `work_dir`, `state_root`, `store_dir` and `endpoint_dir` from the session layout, the
Runtime id, the instances of §4, the merged policy of §5, and the permission settings of §5. `routing`,
`transport`, `state_transfers` and `call_audit.call_records`/`evidence` pass through unchanged.

`endpoint_dir` is always `<session>/run/ep`; the daemon configuration has no field for it. Since an endpoint
needs `<endpoint_dir>/<8 hex>/logos_.sock` to fit `sun_path` (DECISIONS G58, amended 2026-11-21), the session
directory's path may be at most **75 bytes on macOS and 79 on Linux**; a longer one fails the start (exit 2)
with "the endpoint directory: … does not fit sun_path …: the base leaves no room for an endpoint" (§2). Before
the amendment the tightest limit was the control socket's, 85 and 89 bytes. The check is the Runtime's at
open, not logosd's at assembly.

## 4. Composition and bootstrap

| Instance | Module | Implementation | State assignment |
|---|---|---|---|
| `logos_module_loader` | `logos_module_loader` | the Runtime's own | none |
| `orchestrator` | `lcn_orchestrator` | `direct_static` binding `lcn_orchestrator` | `orchestrator` |
| `authority` | `logos_capability_authority` | the library's static binding (capability-authority only) | `authority` |
| `logosctl` | `logosctl` | `direct_static` binding `logosctl` | none |
| `lcn_call` | `lcn_call` | `hosted_dynamic`, the companion library or `cli.artifact` (§7a); not started at boot | none |
| operator | daemon-config `modules` | `direct_dynamic` or `hosted_dynamic` | as configured |

- The Module Loader is established first, by the Runtime, before anything else is realized; every other
  instance is realized through it, the system ones included (BCP l.292-296). logosd registers two native
  bindings before start (`lcn_orchestrator`, `logosctl`) and selects nothing else: no instance, binding,
  artifact or profile is substituted for one the configuration names.
- `runtimeStart` returns when the orchestrator is ready. logosd then logs
  `ready: runtime <id>, socket <path>, trust revision N, production|NON-PRODUCTION`.
- The orchestrator starts, in order: `authority` (under capability-authority), `logosctl`, then
  `orchestration.start`, with `ordering` applied. The socket appears when the Loader realizes `logosctl`,
  just after the ready line; a client that finds no socket yet retries. A failure is the
  orchestrator's to report: it logs it (`orchestrator: …` lines) and `logosctl status` shows it.
- A failure before the orchestrator is ready, the Loader's included, ends logosd with exit 2 after the
  host sequence (request shutdown, wait, destroy).

## 5. Authority policy

Under `capability-authority`, logosd merges the operator's rules with its own system rules into one
`logos-core-nim.authority-policy.v1` value for the `authority` instance. The system rules are derived
from the reserved ids and the orchestrator's start list; they are not configurable. With `init`'s
default configuration they are, one per line (S1–S5; S6–S8 below come with `lcn_call`; S9–S13 with
`package_manager`, and S14 with both):

```text
{"kind": "allow", "subject": {"modules": ["logos_capability_authority"]}, "scopes": [{"kind": "provider-access", "contract": "capability-authority", "actions": ["publish-event"], "access": {"publish_events": ["observed_change"]}}]}
{"kind": "allow", "subject": {"instances": ["orchestrator"]}, "scopes": [{"kind": "runtime-control", "methods": ["get_self", "list_modules", "get_readiness", "recover_module", "start_module"]}]}
{"kind": "deny", "subject": {"instances": ["orchestrator"]}, "scopes": [{"kind": "runtime-control", "methods": [], "events": ["route_state_changed"]}], "code": "consumer-denied"}
{"kind": "allow", "subject": {"instances": ["orchestrator"]}, "scopes": [{"kind": "module-execution", "targets": {"instances": ["authority", "logosctl"]}, "actions": ["start"]}, {"kind": "permission", "permission": "logos-core-nim.host-ambient"}]}
{"kind": "allow", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "runtime-control", "methods": ["get_self", "list_modules", "list_routes", "get_readiness", "get_execution_summary", "get_permission_settings", "get_configuration_schema", "get_configuration_summary", "get_configuration", "update_configuration", "apply_configuration", "create_module", "start_module", "stop_module", "recover_module", "retire_module", "shutdown_runtime", "list_remote_listeners", "list_provider_exports", "set_remote_listener", "set_provider_export"]}]}
{"kind": "deny", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "runtime-control", "methods": []}], "code": "consumer-denied"}
{"kind": "allow", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "module-execution", "targets": {}, "actions": ["start", "stop"]}, {"kind": "permission", "permission": "logos-core-nim.host-ambient"}]}
{"kind": "deny", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "runtime-control", "methods": ["start_module", "stop_module", "recover_module", "retire_module", "update_configuration", "apply_configuration", "update_permission_settings"], "targets": {"modules": ["logos_module_loader", "logos_capability_authority", "logosctl"]}}, {"kind": "module-execution", "targets": {"instances": ["logos_module_loader", "authority", "logosctl"]}, "actions": ["start", "stop"]}], "code": "target-denied"}
{"kind": "deny", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "runtime-control", "methods": ["start_module", "stop_module", "retire_module", "update_configuration", "apply_configuration", "update_permission_settings"], "targets": {"modules": ["lcn_orchestrator"]}}, {"kind": "module-execution", "targets": {"instances": ["orchestrator"]}, "actions": ["stop"]}], "code": "target-denied"}
```

- **S1** (the first rule): the Capability Authority may publish its `observed_change` event.
- **S2** (the next three): the orchestrator may call the Runtime Control methods it needs, subscribes to
  no event it does not use, and may start the instances in its start list (here `authority` and
  `logosctl`; an operator `orchestration.start` adds its instances, and an enabled restart policy adds
  `stop`), with `logos-core-nim.host-ambient`. When `host_groups` is non-empty (`G1241`, `D2-C1`),
  `compose()` attaches the sorted list of configured group names as `host_groups` to S2's `starts` and
  `stops` allow rules and to S3's `["start", "stop"]` allow rule. Every `deny` rule (**S4**, **S5**,
  **S7**, **S16**) and **S19** (`sandbox`) omits `host_groups` so denies match both solo and grouped
  execution requests unconditionally and sandboxed instances cannot join a host group.
  With `orchestration.preparations` (§7, §13; DECISIONS G568, G562), S2 also lets the orchestrator
  call `describe_provider`, `establish_route` and `close_route` (core's `PreparationRcMethods`), and
  adds one rule per entry, after the stop rule, on the contract the entry resolves to (its own
  `contract`, else its instance's or module's `primary_contract`):

  ```text
  {"kind": "allow", "subject": {"instances": ["orchestrator"]}, "scopes": [{"kind": "provider-access", "contract": C, "actions": ["discover"]}, {"kind": "provider-access", "contract": C, "actions": ["call", "establish-route"], "providers": {"instances": ["I"]}}]}
  ```

  A discovery names a contract and no provider, so `discover` is a pattern of its own (I148); the route
  and the call reach only the entry's instance (`{"instances": [I]}`) or module (`{"modules": [M]}`).
  A policy names no method with a schema commitment, so the grant is the whole contract at those
  providers. Under `allow-all` there are no system rules.
- **S3** (the next three): the `logosctl` instance may call twenty-one of its twenty-two Runtime Control
  methods (§7; including `list_remote_listeners`, `list_provider_exports`, `set_remote_listener`, and
  `set_provider_export` per `RDC-D1`), subscribes to no event, and may start and stop instances, with
  `host-ambient`. The twenty-second, `update_permission_settings` (`logosctl permissions set`), remains
  explicit-policy-only and needs an operator rule ("Permission settings" below; DECISIONS G729). With
  `remote.enabled` one more rule lets it renew and withdraw what the remote trust input enrolls, and
  nothing new ("Remote trust" below; CA §3.4):

  ```text
  {"kind": "allow", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "remote-trust", "actions": ["refresh", "revoke"]}]}
  ```

- **S4**: `logosctl` may not start, stop, recover, retire, reconfigure or change the permission settings
  of the Module Loader, the Capability Authority or itself.
- **S5**: `logosctl` may restore the orchestrator only with `recover_module` (R l.3669-3670); it may not
  stop, retire, reconfigure or change the permission settings of it. The orchestrator is configured only
  by daemon-config.
- **Codes** (CA l.783-784; DECISIONS G377): the event denials of S2 and S3 deny the consumer an action,
  so they answer `consumer-denied`; S4 and S5 protect the targets they name, so they answer
  `target-denied`.

When logosd composes the CLI module `lcn_call` (§7a), it adds five more:

```text
{"kind": "allow", "subject": {"instances": ["lcn_call"]}, "scopes": [{"kind": "runtime-control", "methods": ["get_self", "list_modules", "describe_provider", "establish_route", "renew_route", "close_route"]}]}
{"kind": "deny", "subject": {"instances": ["lcn_call"]}, "scopes": [{"kind": "runtime-control", "methods": [], "events": ["configuration_state_changed", "permission_settings_changed", "route_state_changed"]}], "code": "consumer-denied"}
{"kind": "deny", "subject": {"instances": ["lcn_call"]}, "scopes": [{"kind": "module-execution", "targets": {}, "actions": ["start", "stop"]}], "code": "consumer-denied"}
{"kind": "deny", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "runtime-control", "methods": ["retire_module", "update_configuration", "apply_configuration", "update_permission_settings"], "targets": {"modules": ["lcn_call"]}}], "code": "target-denied"}
{"kind": "allow", "subject": {"instances": ["lcn_call"]}, "scopes": [{"kind": "provider-access", "contract": "capability-authority", "actions": ["discover"]}, {"kind": "provider-access", "contract": "capability-authority", "actions": ["call", "establish-route", "renew-route"], "providers": {"instances": ["authority"]}, "access": {"methods": ["get_grant", "issue_grant", "list_grants", "query_audit", "revoke_grant"]}}]}
```

- **S6**: `lcn_call` may call the six Runtime Control methods a consumer needs to discover providers
  and hold routes (`materialize_route` and `connect_remote` are operations of its binding, not methods).
  A method list with no event list also covers every subscription.
- **S7** (the next two) and **the events rule** (G346): of the Runtime Control events, `lcn_call` may
  follow only `module_state_changed`, `execution_state_changed` and `inventory_changed`, the read-only
  three `logosctl events` follows; each is checked per observed instance before delivery (R l.3362).
  S7's event deny is needed because S6, a method list with no event list, would otherwise allow every
  subscription. It may originate no execution, start or stop, on any target.
- **S8**: `logosctl` may not retire, reconfigure or change the permission settings of `lcn_call`, whose
  configuration is daemon-config's; it may start, stop and recover it, which is the launcher's activation
  (§7a).
- **S15** (Step 5-8 Option 2; DECISIONS G728, `RDC-F6`): `lcn_call` may discover the Capability Authority,
  establish/renew a route to `authority`, and call `get_grant`, `issue_grant`, `list_grants`, `query_audit`,
  and `revoke_grant` (`logosctl grant issue|ls|get|revoke`, `logosctl audit query`). Actual issuance,
  revocation, and what grant/audit inspection discloses stay strictly gated by the operator's `issue`,
  `revoke`, and `inspect` policy rules (default zero-disclosure without an operator `inspect` rule; CA §4, §7, l.806).
- **S16 to S18** (with `ui_views`; DECISIONS G967 on; §7c): every instance of module `basecamp_view` may
  call Runtime Control's `get_self`, `establish_route`, `renew_route` and `close_route`; `basecamp_shell`
  may also call `describe_provider`, and a view instance may only on its backend, through its grant
  (G975). `basecamp_shell` is denied every Runtime Control event and every execution decision
  (`consumer-denied`) (**S16**); it may discover,
  route to and call its targets, the Package Manager's read methods and `installed_packages_changed_event`
  and, with `ui_views.intents`, that instance's presenter methods and events, and the requester methods
  `ui_views.intents.requester_methods` names (the shell's own intents; Fable's ruling (D)), each scope
  naming the provider (**S17**); `logosctl` may not reconfigure, apply the configuration of or change the
  permission settings of any instance of module `basecamp_view` (**S18**). A `basecamp_view`
  instance's retirement is logosd's own and goes out as the same instance, so the `logosctl` socket
  refuses a client's `retire_module` of one, `basecamp_shell` included (`not-authorised`; G975), as it
  refuses a client's `create_module` of `basecamp_view`.
- **S19** (with `ui_views` under `permission-profile.v2`; DECISIONS G973; Fable's stage-2 points §6):
  `logosctl` may `start` any local instance into `sandbox` (mode `local-transport`) with any of profile
  v2's OS-enforced permissions (`fs-read`, `fs-write`, `net-outbound`, `net-listen`, `process-spawn`,
  `resources`), read from the profile when the policy is written. It names no instance, module or
  signer, so an application installed later is covered. What an instance holds is its settings', which
  the owner's approval sets within its manifest's requests (G970). It is S3's counterpart for `sandbox`
  and narrower than S3: `start` only, `sandbox` only, never `host-ambient`; S3 covers the stop. A
  permission the profile gains later is covered only once `daemon config set` writes the policy again;
  until then a start that carries it is denied.
- **S20** (with `ui_views.builtin_apps`; DECISIONS G984; Fable's built-in-backends ruling, item 3): one
  allow rule per built-in app, its subject the app's view instance `basecamp_view_<pair>`, with the
  scopes an installed app's view grant holds (G975): `discover` on the backend's primary contract, with
  no provider; `call`, `establish-route`, `renew-route` and `subscribe-event` on that contract, the
  backend alone as provider; and Runtime Control's `describe_provider`, the backend alone as target. It
  is S17's counterpart for a view: a composition rule instead of a grant, as the pair is stated by
  protected input instead of made by `module create --package`. S16 covers the view's other Runtime
  Control methods. An interface that the backend implements needs an operator rule for the view's instance
  on that interface's root (G1425); the same holds for an installed app's view.
- **S21** (with `ui_views.intents` naming a `modules` entry; DECISIONS G985; Fable's built-in-backends
  ruling, the intents settings, condition 1): as S12 and S18, `logosctl` may not reconfigure, apply the
  configuration of or change the permission settings of that entry's module (`target-denied`). The
  module's configuration binds its presenter and the instances that may ask its confirmations
  (`intents_module`'s `intents_config.config`), so it changes offline only. A runtime-control deny names
  modules, so S21 covers every instance of that module. An `intents` instance that is not a `modules`
  entry is refused at load (Fable's Stage 2 review, fix 8): it would get no S21, and its configuration
  could then change online. So is an entry that does not state `contract_root`, as its `primary_contract`
  or in `implements`: the Runtime's record of the instance would not offer that contract, and the
  shell's first call by that root would find no provider.
- **S22** (with `ui_views.builtin_apps` and a `package_manager` section; DECISIONS G988; Fable's
  built-in-backends ruling (b), its rule table): for each built-in app's backend that
  `package_manager.readers` lists (an absent list's defaults never name one), three allow rules, its
  subject that backend instance:
  - Runtime Control's `establish_route`, `renew_route` and `close_route`, which a route needs. No
    `list_modules` and no `describe_provider`: a `single` route request enumerates no candidates and needs
    no `discover` decision (RUNTIME l.1423), the Runtime takes the first candidate the authority allows
    (core's choice), and the next two rules name one provider each. When no provider offers the
    contract, core asks `discover` only to choose between "not found" and "not authorised"; with no
    `discover` the backend reads "not authorised" there, as RUNTIME l.3060 asks for a caller without
    discovery authority. A backend asking `all-runtime-visible` is refused.
  - `call`, `establish-route` and `renew-route` on the Package Manager's contract, `package_manager`
    alone as provider, with its read methods `inspect_package`, `list_installed_packages`,
    `list_packages` and `watch_installed_packages`; and `subscribe-event` on
    `installed_packages_changed_event` there. These are `basecamp_shell`'s reads (S17). The watch is in
    because the event arrives only through a watch's own call, never broadcast (PM l.1744-1745).
  - `call`, `establish-route` and `renew-route` on `lcn.storage_fetch`, with `stat_object` and
    `read_object`, the provider of the catalog's binding (`package_manager.catalog.storage`) alone.

  Nothing else of either provider: no operation, no `get_runtime_handoff`, no `operation_progress`, no
  `fetch_readiness`, no other binding. Under Fable's ruling the backends hold reads and requests, and
  the shell makes the store step through `lcn_call` (S14). logosd composes these rules because Logos
  Basecamp holds no description of those two providers; the rules for `intents_module`, whose
  description its package carries (`intents_module.lcnbd`), are managed mode's to write. The catalog
  locator a backend reads is its own protected configuration's (DEPLOYMENT.md §15).
- **What an operator rule can add.** The system rules give `lcn_call` no provider access besides S14's
  (the Package Manager) and S15's (`get_grant`, `issue_grant`, `list_grants`, `query_audit`, and `revoke_grant`): operator rules grant it the rest, provider by
  provider (§7a, "Grants"), or protected auto-grants cover runtime-created package instances. An operator rule may also grant it more Runtime Control
  methods, but no rule can let it start or stop an instance, itself included: a start or stop also needs
  an execution decision for the requester, which S7 denies (so `lcn_call` never stops itself, G350). Nor
  can a rule give it another Runtime Control event: S7 denies `configuration_state_changed`,
  `permission_settings_changed` and `route_state_changed`, and a deny wins over any allow (G346). A
  granted `recover_module` would take effect, since a recovery is decided on the authority of the
  instance's original starter (its execution decision is for the retained origin); `lcn_call` never
  calls it. A deny over every other method cannot be written: in this policy language a deny that
  covers a method request covers every event subscription too, which would remove the events rule.
  S3 has the same shape: an operator rule may grant the `logosctl` instance methods beyond S3's, and
  only S3's event deny keeps it from every subscription. These limits bind under the
  `capability-authority` policy; under the development switch (allow-all) nothing is denied to any
  module, and neither `lcn_call` nor the `logosctl` instance calls a method outside its list.
- **Codes:** S7 denies the consumer (`consumer-denied`), S8 protects its target (`target-denied`).

With a `package_manager` section (§3), logosd adds seven more, and an eighth when it also composes
`lcn_call`, here for its instance `package_manager` with one binding to the instance `storage` (G402,
G491, G503):

```text
{"kind": "allow", "subject": {"instances": ["package_manager"]}, "scopes": [{"kind": "runtime-control", "methods": ["close_route", "establish_route", "list_modules", "renew_route"]}]}
{"kind": "deny", "subject": {"instances": ["package_manager"]}, "scopes": [{"kind": "runtime-control", "methods": []}], "code": "consumer-denied"}
{"kind": "allow", "subject": {"instances": ["package_manager"]}, "scopes": [{"kind": "provider-access", "contract": {"commitment_model": "logos.commitment-model.2026-10", "schema_root": h'09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429', "hash_profile": "logos.hash-profile.2026-08.choice-index", "hash_suite": "logos.hash-suite.blake3-256"}, "actions": ["call", "establish-route", "renew-route"], "providers": {"instances": ["storage"]}, "access": {"methods": [h'418d34e832ad67e1cd8d7005849c23c7d999bbe7fed23bcb21699af2f5eea306', h'57c99cdac774cfd30bdd6b4b660accab99880c88f92cadbcbfeabd176ae117bc', h'cc09befbc412829dec5ec07657e71a51de1cf8497daafb99bec73568550d95b6']}}]}
{"kind": "allow", "subject": {"instances": ["package_manager"]}, "scopes": [{"kind": "provider-access", "contract": {"commitment_model": "logos.commitment-model.2026-10", "schema_root": h'09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429', "hash_profile": "logos.hash-profile.2026-08.choice-index", "hash_suite": "logos.hash-suite.blake3-256"}, "actions": ["subscribe-event"], "providers": {"instances": ["storage"]}, "access": {"subscribe_events": [h'41073cd8d01b1dc9f3a6eca873f2b9e41969984b89163e2f5761d538435f3389']}}]}
{"kind": "allow", "subject": {"instances": ["storage"]}, "scopes": [{"kind": "provider-access", "contract": {"commitment_model": "logos.commitment-model.2026-10", "schema_root": h'09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429', "hash_profile": "logos.hash-profile.2026-08.choice-index", "hash_suite": "logos.hash-suite.blake3-256"}, "actions": ["publish-event"], "access": {"publish_events": [h'41073cd8d01b1dc9f3a6eca873f2b9e41969984b89163e2f5761d538435f3389']}}]}
{"kind": "deny", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "runtime-control", "methods": ["retire_module", "update_configuration", "apply_configuration", "update_permission_settings"], "targets": {"modules": ["logos_package_manager"]}}], "code": "target-denied"}
{"kind": "allow", "subject": {"instances": ["package_manager"]}, "scopes": [{"kind": "provider-access", "contract": {"commitment_model": "logos.commitment-model.2026-10", "schema_root": h'e62363b8f732b4fcd82b453dedc975a08158a02f50bcaee87245884752143796', "hash_profile": "logos.hash-profile.2026-08.choice-index", "hash_suite": "logos.hash-suite.blake3-256"}, "actions": ["publish-event"]}]}
{"kind": "allow", "subject": {"instances": ["lcn_call"]}, "scopes": [{"kind": "provider-access", "contract": {"commitment_model": "logos.commitment-model.2026-10", "schema_root": h'e62363b8f732b4fcd82b453dedc975a08158a02f50bcaee87245884752143796', "hash_profile": "logos.hash-profile.2026-08.choice-index", "hash_suite": "logos.hash-suite.blake3-256"}, "actions": ["discover"]}, {"kind": "provider-access", "contract": {"commitment_model": "logos.commitment-model.2026-10", "schema_root": h'e62363b8f732b4fcd82b453dedc975a08158a02f50bcaee87245884752143796', "hash_profile": "logos.hash-profile.2026-08.choice-index", "hash_suite": "logos.hash-suite.blake3-256"}, "actions": ["call", "establish-route", "renew-route", "subscribe-event"], "providers": {"instances": ["package_manager"]}}]}
```

- **S9** (the first three): the Package Manager may call the three Runtime Control methods that hold
  a route, and `list_modules`. A route names a provider record, whose id the Runtime assigns, so the
  Package Manager looks up its binding's instance before each establishment: one `list_modules` with
  an `instance` filter per binding. It subscribes to no Runtime Control event (as S3). It may establish
  and renew routes to `lcn.storage_fetch` at its providers and call the contract's three methods
  (`stat_object`, `read_object`, `fetch_readiness`; their roots, in byte order).
- **What S9 does not narrow** (DECISIONS G402). Its Runtime Control rule names no `targets`:
  `establish_route` and a list are decided with no target, `renew_route` and `close_route` name a
  route, and the Capability Authority never narrows an allow ([AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md);
  CA l.124 permits narrowing and does not require it), so a rule with `targets` would allow none of
  them. So the Package Manager can read every module record of the Runtime: module names, instances,
  provider addresses, states, contracts, and failure classes with their reasons. Listing a provider
  grants no authority to call it (RUNTIME l.3217); the provider-access rule names the providers.
- **S10**: it may subscribe to `fetch_readiness_changed` on those routes.
- **S11**: the providers may publish that event (STORAGE-FETCH §8).
- **S12** (G491): as S8 for `lcn_call`, `logosctl` may not retire, reconfigure or change the permission
  settings of the Package Manager, whose instance and configuration are logosd's composition; it may
  start, stop and recover it.
- **S13** (G503): the Package Manager may publish its own contract's events: `installed_packages_changed`
  to a watch and `operation_progress` to an operation, each in that call's own scope (PM §15; CA
  l.244-247). Without it every hint and every progress publication would be skipped.
- **S14** (G503; the owner's Q14 (a)), only when logosd composes `lcn_call`: `lcn_call` may discover the
  Package Manager's contract, and hold routes to it, call every method of it, the operations included,
  and subscribe to its events at the provider `package_manager` only. A discovery names a contract and
  no provider, so a pattern with `providers` never covers one: the rule has a `discover` pattern of its
  own, with none. This is what `logosctl package` and
  `catalog` use (§7a); no operator rule is needed for them. Whether the Package Manager answers its
  queries is its own decision: `lcn_call` is its default reader (`package_manager.readers`, §3).
- **The providers** are the bindings' instances, each once and in byte order, in S9's and S10's
  `providers` and S11's subject; the contract is `lcn.storage_fetch`'s pinned
  commitment.
- **Codes:** S9's event deny denies the consumer (`consumer-denied`). A rule cannot give the Package
  Manager a Runtime Control event, since a deny wins; it needs no other method.

The operator's rules follow, sorted and deduplicated with the system ones. An operator rule may grant
more to operator instances, and may grant the `logosctl` instance access to operator providers; it
cannot undo a system deny, since a deny wins ([AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md)).

**Permission settings.** The reference profile is always selected. logosd writes `host-ambient` (empty
constraints) for `orchestrator`, `logosctl`, `authority` and, when composed, `lcn_call` and
`package_manager`, and the module entry `host-ambient` for each operator module the operator gave no
module entry: the minimum each realization needs. `logosctl permissions set` updates operator instances'
permission settings live through `update_permission_settings`, and only under an operator rule
(the owner's O3, 2026-12-02; DECISIONS G729), for example:

```text
{"kind": "allow", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "runtime-control", "methods": ["update_permission_settings"], "targets": {"modules": ["counter_module"]}}]}
```

Without one the command answers `NOT_AUTHORISED` (exit 4). The rule can only be added offline
("Rules for `logosctl` itself" below). `targets` absent is any instance. A method
that changes one instance names its target's module, so `targets` holds `modules` only: with `instances`,
`packages` or `signers` the rule allows nothing. A rule that names a module also stops runtime package
pins for it (§7), so a deployment that uses them leaves `targets` out. No module administers the system
instances' settings, which S4, S5, S8 and S12 deny (`target-denied`, BCP l.369), whatever the operator's
rules.

**Open Admission** (DECISIONS G1369). Whoever holds logosd's socket may open and close remote
listeners and exports. A listener or export under a `logos.remote.open.*` profile lets Runtimes in
that nobody enrolled, so opening one takes the operator's own word: an operator rule of exactly this
shape, for a listener and for turning the Runtime-wide switch on (`logosctl remote open-admission
on`), and for an export:

```text
{"kind": "allow", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "runtime-control", "methods": ["set_remote_listener"]}]}
{"kind": "allow", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "runtime-control", "methods": ["set_provider_export"]}]}
```

logosd reads the rules of the configuration it last loaded or wrote, before it calls Runtime Control,
and the Capability Authority still decides the call, so an operator deny rule wins. Nothing else counts
as the rule: not one without a `methods` list, nor one that lists `events` beside it, not a subject by
module nor an empty one, not one with further subject fields. An export's rule may name the providers it is for with `"targets": {"instances":
[…]}`; a listener's has nothing to select on (CA l.343-349). Closing a listener or an export, turning the
switch off, and every change of a mutually enrolled listener (`logos.remote.tls-tcp`) need no rule.
Without it the command answers `NOT_AUTHORISED` (exit 4), names the rule, and changes nothing, in the
Runtime or in the configuration.

**Remote trust** (DECISIONS G1372). A live change of the remote trust input (§6a) is asked of the
authority record by record, as `remote_trust_scope` (CA §3.4), against the accepted state and before
anything is written. `refresh` and `revoke` are allowed by the system rules. A Runtime that is not
enrolled now, and a key that the record in force does not hold, need `provision`, which only an
operator rule gives:

```text
{"kind": "allow", "subject": {"instances": ["logosctl"]}, "scopes": [{"kind": "remote-trust", "actions": ["provision"]}]}
```

`remote_runtime` and `profile` in the pattern narrow it to one record. With logosd stopped, the operator
edits the input directly and no rule is asked for.

**Rules for `logosctl` itself** (DECISIONS G1373). The three rules above would be worth nothing if
the socket could add them. So no live policy command gives `logosctl` more control authority: `policy
add-rule`, `policy replace` and `policy remove-rule` refuse (`NOT_AUTHORISED`, nothing changed) a
change that adds or widens an allow or an issue rule that can apply to the `logosctl` instance, by
instance, by module or with no subject, and holds a `runtime-control`, `remote-trust` or `permission`
pattern; and one that takes away or narrows a deny rule that covers it. What logosd cannot show to be
equal or narrower than one earlier rule counts as wider. A permission is compared together with the
starts in the same rule, since the authority allows a start with a permission only when one rule holds
both: the same permission beside another start is a wider rule. Taking such a rule away, sending again
the ones that are there, and every other change but those of the next paragraph stay live. To add one:
stop logosd, then `logosctl policy add-rule --file <session>/daemon-config.cbor …` (§8), or `daemon config
get`, edit `policy.rules` and `daemon config set`; then start logosd. The offline commands ask for no rule:
whoever can write the session's files is the operator.

**Rules for any module** (DECISIONS G1393; the owner's decision of 2026-12-24). A module that the holder
of the socket installed and started could make the calls that `logosctl` may not. So no live policy
command gives any module, `lcn_call` and a remote Runtime's module included, one of three Runtime Control
methods: `set_remote_listener`, `set_provider_export` and `update_permission_settings`. Refused in the
same way, with the same offline way named, are

- an allow rule whose `runtime-control` pattern covers one of the three, for whatever subject. A pattern
  without a `methods` list covers all three; one that lists `events` covers none;
- an issue rule whose pattern does, whoever may get the grant;
- the loss of a deny rule that refused one of the three to somebody.

It stays live when an earlier rule of the same kind already gives the same or more to the same subject or
a wider one, and for an issue rule to the same recipients for as long. The earlier rule must cover the
whole new subject: a rule for an instance does not cover its module, which may have another instance. Every
other live rule for other modules stays live. So does a rule whose `runtime-control` pattern names another
Runtime (`runtimes`, `--remote-runtime`), since it never opens this one (below). What a module may do at
another Runtime is decided by that Runtime's policy, where this same paragraph holds for a rule whose subject
is the connecting module. What the operator's own rules already give can still reach a module without a
restart: a start of a module that such a rule names, an installation of a package that it selects, a grant
issued under an issue rule for one of the three, and a Runtime enrolled later that a rule already names in
its subject.

**Another Runtime is reached under `remote-use`, not `runtime-control`.** Before a module reaches another
Runtime, this one asks its authority for remote use of that Runtime at one address.

- **To allow it,** write `--scope remote-use --remote-runtime R --address HOST:PORT`, one rule for each
  address: that of the Runtime's control listener, and that of the provider's listener where it is another.
  Addresses are compared as written. The forms of an Open Admission use are in the usage text.
- **A `runtime-control` pattern with `runtimes`** in an allow or an issue rule allows nothing: it is the form
  from before the `513c8faa` specifications. `logosctl` no longer writes it, nor such a grant, and names
  `remote-use` in the refusal. A rule that is there already does no harm; `policy remove-rule` takes it away
  by the same options as before.
- **The same pattern in a deny rule** refuses each remote use of that Runtime by the subject, at every
  address, and it stands alone, without methods, events or targets. It does not refuse changes to that
  Runtime's trust records (`remote-trust`). A live deny is taken without a restart.

The authority's report on rules that load and allow nothing (`authority-policy-report:`) is in logosd's log
at the start only. The answer to a live policy change does not have it.

**Interfaces** (DECISIONS G1425). A scope of kind `provider-access` holds for its contract alone. A module can
also implement interfaces, contracts that several modules share, such as `lcn.storage_fetch` and
`lcn.metrics_source`. Each has a root of its own, and a rule on the module's own contract gives nothing of it.

- **To allow an interface's methods or events,** add a scope with the interface's root, for the same subject,
  actions and provider. `logosctl describe MODULE` prints the roots.
- **For an interface's events** the provider also needs `publish-event` on the interface's root. Without it
  nothing is delivered, and nobody gets an error.
- **A deny rule on an interface** holds whichever contract a caller names. **One on the module's own contract does
  not stop the interface**, also when it lists the interface's method. Before version 0.7.0 it was the other way
  round: a route to the module's own contract carried its interfaces too, decided by the rules on that contract
  alone. So whoever denied something of an interface that way must deny it on the interface's root as well, before
  a scope there allows it.
- **After an update** a rule from before loads as it did, and a call of an interface's method under it is
  refused. `logosctl daemon config check` and `daemon config set` name such rules in a note (`notes` in JSON),
  and logosd logs the same at its start as `interface-rules:`. For example: `policy.rules[3] allows call,
  subscribe-event on a contract of storage_module, which does not cover the interfaces ROOT, ROOT: an interface
  needs a scope of its own`; or `policy.rules[4] denies call on a contract of storage_module, which does not hold
  for the interface ROOT: an interface needs a deny of its own`. `N` in `policy.rules[N]` counts the rules of the
  daemon-config file from 0.
- **Commands that change the file** (`policy add-rule|remove-rule --file` on a daemon-config, and the `daemon config`
  commands for the runtime, a module or a group) print the notes that their change brings. A change of the live
  policy prints none: logosd logs them, as `interface-rules:`.

**What the notes go by.** They are about modules whose `modules` or `declarations` entry states `implements`.

- **Lists are not looked at.** The configuration has a contract's root and not its names, so a scope that lists
  methods or events gets no note, even where a name in it is an interface's. Such a name allows nothing there and
  denies nothing. `logosctl schema roots FILE.lcnbd` prints each contract's methods and events with their roots.
  `policy add-rule` and `grant issue` refuse such a name when `--contract` is the module's file.
- **An allow or issue rule** gets no note for an interface where its subject also has `call` or `subscribe-event`,
  with `establish-route` if it has that on the module's own contract. Such a rule was written for the interface,
  which may have no events. So nothing is said of a subject that has `call` alone there and got the interface's
  events before. A deny of the interface for the same subject ends an allow rule's note too.
- **One action alone** can leave a note where there is nothing to allow: a subject that only subscribes on the
  module's own contract, and an interface without events, or one that only calls, and an interface without methods.
  The roots do not tell this, so the note stands. The same action written for the interface ends it, and for an
  allow rule a deny there does too.
- **A deny rule** gets no note as long as nobody may use the interface, since it leaves nothing out then. It gets one
  as soon as an allow or issue rule gives the interface to anybody, until the subject of the deny has a deny of
  `call`, `subscribe-event` or `establish-route` there. logosd's own rules and grants count too: with a
  `package_manager` section every interface counts as given, with `ui_views` the contracts that `intents` and
  `builtin_apps` name, and with `orchestration.preparations` the `contract` that an entry states. Grants that an
  earlier rule let somebody issue are not looked at.
- **`publish-event`** is compared by itself: in an allow or issue rule only when a rule lets somebody subscribe to
  the interface's events, and in a deny rule only when a rule lets somebody publish them.
- **Subjects** are compared as they are written, and a rule for everybody (`{}`) counts for each subject of this
  Runtime. Two rules for two instances do not count for one rule that names both: it keeps its note.
- **`providers`** is not compared: a scope on the interface for one provider counts for the others too.

**A stored rule that the authority refuses** stops the start. The Capability Authority's loader refuses
rules that would not do what they say, for example a deny pattern that lists a Runtime Control method and an
event (DECISIONS G1381; such a rule loaded before, so a daemon that has one does not start after the upgrade
until the pattern is split in two). logosd ends with exit 1 and logs `the derived host configuration is
refused: policy: rules[N].scopes[M]: <reason>`; `logosctl daemon start` prints that line, and `logosctl daemon
config check` says the same without a start. `N` counts logosd's own rules first, then the operator's in their
order.

**allow-all** gives every operation to everyone (RUNTIME l.1547). logosd accepts it only with the
development switch on (§6).

**recovery** (RUNTIME l.1592): the derived rules also apply after a binding loss. Absent is off; `init`
writes `true`.

## 6. The trust file and the development switch

`<session>/trust.cbor` is the package trust file (PACKAGE MANAGER l.401-449, l.733-745): one revision
covering the development switch, the package-signing profile and anchors, and the catalog and provenance
selections (DECISIONS G396, G398). Its schema is core's, `src/logos_core/package/trustdoc.cddl`, since the
Package Manager reads the same document. Without the file, the compiled-in floor applies: revision 1,
switch off, no anchor, nothing selected. `state/trust-mark.cbor` records the highest revision used and
the BLAKE3-256 digest of its bytes, written durably before that revision is used.

```cddl
; The package trust file, and the Tier 4b trust file it replaces (Tier 5 step
; 5-3a-2; DECISIONS G137, G299, G396, G398; C2, C3). Each is one Logos
; deterministic-CBOR value; docs/DAEMON.md §6 documents them.

; logos-core-nim.trust.v2, <session>/trust.cbor: the package trust file
; (PACKAGE MANAGER l.401-449, l.733-745). One revision covers every field.
; Closed: an unknown field is refused. development is D27's switch.
lcn.package_trust = {
  format: "logos-core-nim.trust.v2",
  revision: uint64,
  development: bool,
  signing: lcn.trust_signing,
  catalog: lcn.trust_selection,
  provenance: lcn.trust_selection,
}

; The baseline package-signing profile (PACKAGE MANAGER l.485-488) and every
; anchor, in strictly ascending kid byte order (by rule).
lcn.trust_signing = {
  profile: "logos.package-signing.cose-sign1-slh-dsa-sha2-192s",
  anchors: [* lcn.trust_anchor],
}

; One signer: its kid, its key, the exact names it may sign (non-empty and in
; strictly ascending UTF-8 byte order, by rule), and whether it is a
; development anchor, in force only while `development` is on (G137).
lcn.trust_anchor = {
  kid: bstr .size (1..128),
  public_key: bstr .size 48,
  packages: [* tstr .size (1..128)],
  development: bool,
}

; A profile selection. An empty section selects none (PACKAGE MANAGER l.736). A
; selected profile this build does not support is refused (l.745; C3, C9).
lcn.trust_selection = {
  ? selected: tstr .size (1..128),
}

; logos-core-nim.trust.v1: the Tier 4b trust file (G299). Still read, as the
; v2 content with no anchor and nothing selected; never written.
lcn.trust_file = {
  format: "logos-core-nim.trust.v1",
  revision: uint64,
  development: bool,
}
```

```cddl
; logosd's trust continuity record and the binding of a call-evidence key
; (Tier 4b step 4b-6; DECISIONS I95, G297, G299). Each is one Logos
; deterministic-CBOR value in a file of its own; docs/DAEMON.md documents
; them. The trust file itself, lcn.package_trust, is package/trustdoc.cddl
; (G396).

; logos-core-nim.trust-mark.v1, <session>/state/trust-mark.cbor: the highest
; revision of the trust file used and the digest of that revision's bytes
; (BLAKE3-256; PACKAGE MANAGER l.401-406).
lcn.trust_mark = {
  format: "logos-core-nim.trust-mark.v1",
  revision: uint64,
  digest: bstr .size 32,
}

; logos-core-nim.evidence-key.v1, <session>/keys/evidence-<kid>.cbor: the
; call-evidence key a kid names, and the one Runtime it signs for (CAPABILITY
; AUTHORITY l.1309, l.1334). kid is the first 16 bytes of BLAKE3-256 of the
; public key. A retired key keeps its binding, with retired_ms, and loses its
; secret half.
lcn.ev_key_binding = {
  format: "logos-core-nim.evidence-key.v1",
  kid: bstr .size 16,
  runtime_instance_id: tstr .size (1..128),
  public_key: bstr .size 48,
  created_ms: uint64,
  ? retired_ms: uint64,
}
```

What the schema does not say (`package/trustdoc.nim`; key separation is `logos_daemon/trustfile.nim`'s):

- **Canonical form.** Anchors in strictly ascending `kid` byte order, so no two share a kid; each
  anchor's `packages` non-empty and in strictly ascending UTF-8 byte order, so each name once. One
  content has one encoding, so the mark's digest names contents, not spellings.
- **Names are exact.** Compared byte for byte, never folded or normalized; no name is special (`*`
  authorizes only a package named `*`).
- **Keys** are any 48 bytes; two kids may share a key. No anchor may use a call-evidence key of the
  session, retired ones included (§9). A start reads the bindings for this only when the file names an
  anchor, and a binding it cannot read then refuses the start.
- **Bounds.** The file is at most 1 MiB; that is its only bound beyond the schema's.
- **Revision.** Not below the floor's, 1.
- **Development anchors** (`development: true`) are in force only while the file's `development` switch
  is on: turning the switch off withdraws them in the same revision.
- **Selections.** No catalog profile is built, and no provenance profile until Tier 5 step 5-11: a file
  that selects either is refused, naming the profile, before continuity, so a refused revision never moves
  the mark.
- **Format v1** (`logos-core-nim.trust.v1`, Tier 4b) is still read, as the v2 content with no anchor and
  nothing selected, with the digest of its own bytes, so a Tier 4b session keeps its continuity. Every
  writer writes v2.

At each start logosd reads and decodes the file, applies the rules, refuses an anchor whose key is an
evidence key, builds the package-signing trust input from the anchors in force, and only then reads the
mark and decides, so nothing is refused after the mark moved:

| Mark | File | Decision |
|---|---|---|
| absent | any | refused: "trust continuity is not established" |
| revision r | revision > r | the mark is written, then the revision used |
| revision r | revision = r, same digest | accepted (an identical replay) |
| revision r | revision = r, other digest | refused: a changed file needs a higher revision |
| revision r | revision < r | refused: rollback |

A session without `trust.cbor` reads the v2 floor, whose digest is not the Tier 4b floor's: when its mark
holds revision 1 with the v1 floor's digest, the refusal names the fix, `logosctl trust reestablish
--revision 1`.

A refusal is exit 1. logosd never creates a mark. `logosctl init` writes the file and its mark together;
`logosctl trust reestablish --revision N` writes a mark from the current file when the owner names its
revision (after the mark alone was lost, or `state/` was restored from a backup; a lost `state/` also
lost the Runtime's store and needs a new session, §2). It first applies everything a start applies before
continuity (the schema and bound, the rules, key separation, the conversion), so the mark never names a
revision logosd refuses; a file that fails is refused and no mark is written. The trust file is read twice
during start, and a change between the reads is refused.

**The development switch** (D27). `logosctl trust development on|off` writes the next revision with the
switch set or cleared, and nothing when it is already so; `init --development` starts at revision 2 with it
on, so revision 1 keeps the floor's content. With the switch on:

- `policy: allow-all` is accepted;
- `test_hooks` is accepted by a logosd built with test hooks (a test build). A packaged logosd has none
  and refuses the field whatever the switch says: "test_hooks: this logosd has no test hooks". The flake
  check `no-test-hooks` verifies no packaged output holds hook code;
- development anchors (`development: true`) are in force, so packages they sign verify;
- the deployment is **non-production**, and says so: a `NON-PRODUCTION` warning in the start log; every
  `logosctl` output, online and offline (`deployment: "non-production"` in JSON, a
  `NON-PRODUCTION deployment` line in text); every socket reply's `deployment`.

The switch weakens nothing else. Continuity still applies (a rollback is refused with the switch on), the
other anchors and every rule of the file are unchanged, and under capability-authority the system rules still
deny, for example, `module stop logos_module_loader`.

**The Package Manager's copy** (G399, G400). With `package_manager` (§3), each start puts the trust state
it accepted, as the trust file's deterministic bytes, into the Package Manager's `lcn.pm_input`. The
instance reads its copy once, at initialization, and checks it again. A trust command therefore applies
to it at the next start, never to a running instance. The copy is protected input, not configuration
(CONFIGURATION l.58): no Runtime Control method reads or changes it.

### The trust commands

`logosctl trust` administers the file offline, under the session lock (DECISIONS G397). Every change
applies at the next start, when logosd reads the file again (BCP l.364): a removed anchor or name, or the
switch turned off, is withdrawn from that start on, and nothing running is affected before it.

| Command | What it does |
|---|---|
| `trust show` | the revision, the switch, the profile, the selections, the mark and what continuity would decide; each anchor with its kid (in hex, and as text when `--kid` would read that text back as the same kid), its names, its key, its development marker and whether the file puts it in force. The file is decoded without the rules, so a file logosd refuses is shown, with the reason; continuity is then "not reached", since a start applies the rules first |
| `trust anchor add --kid KID --key HEX [--development] NAME…` | a new anchor authorizing the names. A kid already present is refused (`add-names` adds names to it) |
| `trust anchor remove --kid KID` | removes the anchor: a withdrawal (PACKAGE MANAGER l.436-437). A kid that names no anchor is refused |
| `trust anchor add-names --kid KID NAME…` | adds names; one added name is a new revision (PACKAGE MANAGER l.420) |
| `trust anchor remove-names --kid KID NAME…` | removes names, all or nothing: a name the anchor does not authorize is refused, naming every such name, and none is removed; leaving the anchor none is refused (remove the anchor instead) |
| `trust development on\|off` | the switch, and how many development anchors enter or leave force with it |
| `trust reestablish --revision N` | the mark, as above |
| `trust evidence-keys ls\|rotate` | the call-evidence keys (§9) |

- `KID` is text, or `hex:` and hex digits, as `lcn-pkg sign --kid` takes it, so the operator passes the
  value the producer signed with. `HEX` is the public key's 96 hex digits, or `@FILE` holding them alone
  or as the `public key: <hex>` line `lcn-pkg keygen` prints; surrounding whitespace is ignored. A name is
  taken as given, 1 to 128 bytes; the file keeps names and anchors in canonical order whatever order they
  are given in.
- **Every writer** reads the current file, makes its one change, and checks the result as a start would
  (schema and bound, the rules, key separation against every evidence key of the session, the conversion),
  so it never writes a file logosd refuses. The result is written as the next revision, in format v2, and
  the command says "it applies at the next start". A Tier 4b v1 file becomes v2 with its first change,
  without re-establishment.
- **A command that adds or sets what is already so writes nothing**: names already present, the same
  anchor added again, the switch set as it is. The command exits 0 and says "unchanged" (`"changed":
  false` in JSON), so scripts can repeat it and no revision is spent on nothing.
- **A command that withdraws what is not there is refused** (exit 1, nothing written): `anchor remove`
  of a kid that names no anchor ("no anchor has kid HEX"), and `anchor remove-names` with a name the
  anchor does not authorize. Names match byte for byte (PACKAGE MANAGER l.418-419), so a name in another
  case or normalization form is not there. A mistyped withdrawal then fails instead of passing for one
  while the key or name it meant stays in force. `add-names` and `remove-names` refuse a kid that names no
  anchor too.
- **A file logosd refuses** is refused by every writer, a change that changes nothing included, and the
  refusal ends "correct trust.cbor by hand, then run a trust change or logosctl trust reestablish
  --revision N". A selection written by hand is one such file: no command selects a catalog or provenance
  profile, since none can be selected. A change that removes what is refused (for example, removing an
  anchor whose key is an evidence key) is written.
- JSON follows §7's envelope with `deployment` (DECISIONS G89). `trust show`'s result carries the file's
  fields (`revision`, `development`, `signing` with `profile` and `anchors`, `catalog`, `provenance`; keys
  and kids in hex), `file`, `mark`, `continuity` and, for a file logosd refuses, `refusal`, the reason a
  start would give. Each anchor also carries `in_force`, what the file says (its switch and the anchor's
  marker), not what a running logosd uses, which is the revision it started with; and `kid_text`, the kid
  as text, only when it is printable ASCII and does not begin `hex:` (`--kid` would read such a text as hex
  digits, another kid). A writer's result carries `revision` and `changed`, an anchor command's `kid`, and
  `trust development`'s `development` and `development_anchors`, the number of anchors the file marks
  `development`, whether or not anything changed.

## 6a. The remote trust input

With `remote.enabled` (§3), `<session>/remote/trust.cbor` is the remote trust input (RUNTIME §9.3.7,
l.2590-2682; DECISIONS G408): the complete remote trust-anchor set and the enrollment records, under one
revision of its own, apart from the package trust file. `state/remote-trust-mark.cbor` records the highest
revision used, the BLAKE3-256 digest of that file's bytes, its anchor set, and for each enrollment key
(`runtime_instance_id`, `profile`) the record accepted, or every record of a conflict. Without
`remote.enabled` logosd reads neither file, so a session that never enables it needs neither.

The enrollment records are RUNTIME's published supporting schema, `logos.runtime_enrollment`
(l.2599-2632), held unchanged: a record another implementation writes reads as it is. A supporting schema
imports nothing (COMMITMENT §3.1 step 6), so lcn-gen appends the mirrored rules
(`spec/mirrors/RNT/9.3.7.runtime-enrollment.cddl`) to the document below, each name
`logos.runtime_enrollment.x` renamed `lcn.enrollment_x`; nothing else changes, and CBOR carries no rule
name. Each anchor is a direct anchor (G324): the DER certificate the Runtime enrolled under it presents.
The peer file is what `logosctl remote credential` writes for each peer and `remote trust import`
reads.

```cddl
; logosd's remote trust input and its continuity mark (Tier 5 step 5-7a-1;
; DECISIONS G408, D33; RUNTIME §9.3.7). Each is one Logos deterministic-CBOR
; value in a file of its own; docs/DAEMON.md §6a documents them. The trust
; records are RUNTIME's published supporting schema, logos.runtime_trust, held
; unchanged: lcn-gen appends the mirrored rules
; (spec/mirrors/RNT/9.3.7.runtime-enrollment.cddl) to this document, each name
; logos.runtime_trust.x renamed lcn.trust_x, since a supporting document imports
; nothing (COMMITMENT §3.1 step 6). The names below that start lcn.trust_ are
; those rules.
;
; Format bumped to .v2 under D33 / Owner A3 (ML-DSA-65 + logos.runtime_trust):
; pre-513c8faa .v1 files carrying P-256 credentials fail closed.

; logos-core-nim.remote-trust.v2, <session>/remote/trust.cbor: the complete
; trust-anchor set and the trust records, under one revision that every change
; raises by one. Each anchor is a direct anchor (owner decision B2; G324): the
; DER ML-DSA-65 certificate the Runtime presents.
lcn.remote_trust = {
  format: "logos-core-nim.remote-trust.v2",
  revision: uint64,
  anchors: [* lcn.remote_anchor],
  enrollments: [* lcn.trust_trust_record],
}

lcn.remote_anchor = {
  id: lcn.trust_trust_anchor_id,
  certificate: bstr .size (1..16384),
}

; logos-core-nim.remote-trust-mark.v2, <session>/state/remote-trust-mark.cbor:
; the highest revision used, the BLAKE3-256 of that file's bytes, its anchor
; set, and for each trust-record key (runtime_instance_id, profile) the newest
; record accepted, or every record of a conflict at that revision.
lcn.remote_trust_mark = {
  format: "logos-core-nim.remote-trust-mark.v2",
  revision: uint64,
  digest: bstr .size 32,
  anchors: [* lcn.remote_anchor],
  enrollments: [* lcn.trust_trust_record],
}

; logos-core-nim.remote-peer.v2: what logosctl remote credential writes for the
; operator to give each peer, and logosctl remote trust import reads there:
; one Runtime's ML-DSA-65 anchor and its trust record, which names that anchor.
lcn.remote_peer = {
  format: "logos-core-nim.remote-peer.v2",
  anchor: lcn.remote_anchor,
  enrollment: lcn.trust_trust_record,
}
```

**At start**, before any remote process starts, logosd applies the input's rules (schema and the 16 MiB
bound; anchor ids distinct; each enrollment key once; each Runtime id a lowercase UUID version 4,
l.2592; an active record's keys distinct), reads it twice as the package trust file is read (a change in
between refuses the start), and decides against the mark:

| Mark | File | Decision |
|---|---|---|
| absent | any | refused: re-establish (l.2680-2682) |
| revision r | revision > r, the enrollment rules pass | mark written, then used |
| revision r | revision = r, same digest | accepted (identical replay; l.2676) |
| revision r | revision = r, other digest | refused (l.2675) |
| revision r | revision < r | refused (l.2675) |

- **The enrollment rules**, for a file above the mark, key by key against the mark's record
  (l.2650-2656): a higher revision replaces it; the same record keeps it; a different record at the same
  revision is a **conflict**: logosd starts, that identity is rejected (G324: the verifier holds it as
  conflicting, with every key either record names) until a later file carries a higher revision for the
  key, and the start logs `remote-trust-report: Runtime … has 2 conflicting records …`. A `revoked`
  record supersedes lower revisions and admits no session (l.2655), from the next start (B3).
- **Two rules are stricter than the text** (G408): a **stale record** (a lower revision than the mark's
  for its key) refuses the whole start, not only that peer, since the file as a whole is then older than
  what this node accepted; and a **key the mark holds that the file omits** refuses the start, since the
  text has no deletion, only revocation, so records are kept for good. REMOTE.md gives their cost.
- **Refused** means logosd does not start (exit 1) and names the cause; the mark is unchanged. Both
  inputs' checks are done before either mark moves, so nothing is refused after a mark moved except a
  failed write (G299).
- **The loader report** (G324 extended): the start logs `remote-trust-report:` lines, and the offline
  commands print the same, for (1) an active `tls-tcp` record whose anchor is not in the set, or whose
  anchor's key is not among its keys; (2) a record's key no anchor can match (under a direct anchor only
  the anchor certificate's key can); (3) an anchor that cannot be a direct anchor (not a self-issued
  ML-DSA-65 certificate signed by its own key; a CA; Key Usage without digitalSignature; Extended Key Usage
  without both serverAuth and clientAuth, since a Runtime is both; a critical extension validation does
  not process) or that no active record names. Records stay unchanged and fail closed in the verifier;
  `anchor add` refuses (3) up front. A record whose anchor was withdrawn stays in force as data and fails
  every handshake at the anchor check.
- **The enrollment-start events** (G417): a start that moves the mark logs one line per key whose
  accepted state it changes, in key order: `remote enrollment accepted: Runtime <id> (<profile>) at
  revision <r>` (a new key, or a higher revision), `remote enrollment revoked: …` (a `revoked` record
  accepted) and `remote enrollment conflict: … at revision <r>, <n> records: that identity is
  rejected`. A key kept as it was, a conflict carried on, and an identical replay log nothing. A stale
  record and an omitted key are not events: the start is refused, and the refusal names the key and
  both revisions. A re-established mark is `logosctl remote trust reestablish`'s own output (`the
  remote trust mark records revision <r>; …`), since it runs offline; the start after it is a replay.
- **The snapshot** the remote processes take at spawn (`logos_daemon/remotetrust.nim` `snapshotOf`): every
  anchor by its id in lowercase hex at the input's revision, and the current record of each
  `logos.remote.tls-tcp` and `logos.remote.open.tls-tcp` key. Records of `logos.remote.quic` and
  `logos.remote.open.quic` are held and unused. Live updates while `logosd` runs are pushed via
  `logosctl reload-remote-trust <file>` (`host.runtimeUpdateRemoteTrust`).

### The remote trust commands

`init`, `reestablish`, and any writer with `--offline` or while logosd is stopped, are offline: they hold
the session lock, are refused while logosd runs, and apply at its next start (B3), and the command says
so. While logosd runs, `anchor add|remove`, `enroll add|revoke`, `import` and `reload-remote-trust FILE`
go through it and apply at once.

**A live change asks the authority first** (DECISIONS G1363, G1372). logosd compares the new input
with the accepted state (the mark, never the file) and asks for each record that changes, as the
`logosctl` instance:

| In force for the key | New record | Asked for |
|---|---|---|
| nothing | active | `provision` |
| active | active, different | `refresh`, and `provision` too when it holds a key the one in force does not |
| a revoked record, or a conflict | active | `provision` |
| anything | revoked, different | `revoke` |
| the same record | | nothing |

A change of the anchors alone asks nothing, since it changes no record. One denial refuses the whole
input, and nothing is written. By default `refresh` and `revoke` are allowed, and `provision` needs an
operator rule (§5, "Remote trust").

**Key rotation.** A peer's new key is new trust, also as an overlap `[old, new]`, so it needs the
`provision` rule, or logosd stopped. Dropping the old key afterwards, another anchor id, or a new
certificate for the same key are a plain `refresh`.

**What is in force after a failure** (DECISIONS G1364). The input and the mark are durable before the
Runtime takes them. When a later step fails, the answer says which revision the file holds and what
the Runtime has of it; nothing goes back, and the same input sent again, or the next start, finishes
the change.

| Command | What it does |
|---|---|
| `remote trust init` | an empty input at revision 1 and its mark. Refused where either exists, which would roll back |
| `remote trust show` | the revision, the mark, what continuity would decide (or the refusal a start would give), each anchor with its check, each record, and the report |
| `remote trust reestablish --revision N` | after loss of the mark: a new one from the current file, when N is the file's revision and the file passes the start's rules. A conflict the lost mark held is gone (l.2680-2682) |
| `remote trust anchor add CERT [--id HEX]` | a direct anchor from a DER certificate file, its id the certificate's BLAKE3-256 unless `--id` names one. The same anchor again changes nothing; the same id with another certificate is refused |
| `remote trust anchor remove --id HEX` | a withdrawal (l.2677). Records that name the anchor stay, and fail closed |
| `remote trust enroll add @RECORD` | one record, `.cbor` or `.diag`, in the published schema: a new key, or a higher revision than the record held. The same record changes nothing; a lower revision, or another record at the same revision, is refused, so no command makes a stale record or a conflict |
| `remote trust enroll revoke RUNTIME [--profile tls-tcp\|open-tls-tcp\|quic\|open-quic]` | a `revoked` record one revision above the record held; apply live with `reload-remote-trust` or at the next start |
| `remote trust import @PEER [--node NAME --address ADDR [--admission-listener HOST:PORT --admission-provider PROVIDER]]` | a peer file's anchor and record as one change; the record must name that anchor. With `--node NAME --address HOST:PORT` (both together; G418), performs a second offline write under the session lock adding `NAME` to `daemon-config`'s `remote.nodes` (and for `logos.remote.open.tls-tcp`, requires `--admission-listener` + `--admission-provider` as `export_reference = { listener, provider }`, `PLAN-C1`); if the second write fails, the trust import stays committed and the error names the missing node entry and how to add it with `daemon config set` |

- **Every writer** builds the next file with one edit and checks it as a start would, against the mark
  when there is one, so it never writes a file logosd refuses. It writes revision + 1, or nothing when the
  edit changes nothing ("unchanged", `"changed": false`).
- Provisioning errors are printed locally, exit 1; no command reports through the Logos error registry
  (RUNTIME l.2646-2649).
- JSON: `remote trust show`'s result carries `file`, `revision`, `digest`, `mark`, `continuity`,
  `refusal`, `anchors` (`id`, `certificate_bytes`, `problems`), `enrollments` (`runtime`, `profile`,
  `revision`, `status`, and for an active one `anchor` and `keys`, in hex), `report` and `conflicts`. A
  writer's result carries `revision`, `changed`, `report` and `conflicts`.

## 6b. The TLS credential

With `remote.enabled`, logosd authenticates to other Runtimes with one long-term ML-DSA-65 key (FIPS 204 /
RFC 9881; `D33`) and a self-signed certificate that each peer holds as a direct anchor (owner decision B2;
DECISIONS G409, G324). Pre-`513c8faa` P-256 keys and certificates fail closed (`Owner A3`). Both are in
`<session>/remote/credential/`:

| File | What |
|---|---|
| `key.p8` | the private key, PKCS#8 ML-DSA-65, mode 0600, never a link |
| `cert.der` | the certificate: ML-DSA-65, signed by its own key; Key Usage critical digitalSignature; no Extended Key Usage; subject `CN=logos runtime <id>`, which no verifier uses; valid from 300 s before it was made |
| `peer.cbor` | `lcn.remote_peer` (§6a): the anchor (its id the certificate's BLAKE3-256) and this Runtime's enrollment record naming it with the one key, for each peer to import |

- **A start with `remote.enabled` and no credential is refused** (exit 1): "remote.enabled needs a TLS
  credential: logosctl remote credential new makes one". A start logs the certificate's SHA-256, the
  enrollment revision and who signs.
- **The key is separate from every other key** (PKG-0435; CA l.1312): its own command, file and
  algorithm. The call-evidence key loader refuses `key.p8` and the TLS loader refuses an evidence key,
  by shape and by path.

| Command | What it does |
|---|---|
| `remote credential new [--days N] [--profile tls-tcp\|open-tls-tcp]` | the session's first ML-DSA-65 credential, valid N days (default 3650, at most 36500), its record at revision 1. Refused when one exists |
| `remote credential show` | the credential, a pending rotation, and the key holder's count, without the key |
| `remote credential rotate [--days N] [--profile tls-tcp\|open-tls-tcp]` | the next ML-DSA-65 credential in `remote/credential-next/`, its record at the current revision + 1 with the new key alone. Refused while one is pending |

- `new` and `rotate` hold the session lock and are refused while logosd runs. Each prints the
  certificate's SHA-256, the anchor id, the key and the peer file to give each peer (`logosctl remote
  trust import @peer.cbor` there).
- **Rotation is a cutover** (G324 limit 1): an enrollment names one anchor and a direct anchor has one
  key, so old and new keys cannot overlap. Each peer imports the new peer file; this node takes the
  rotation up at its next start with `remote.enabled`. It renames `credential` to `credential-old`, then
  `credential-next` to `credential`, and removes `credential-old`, overwriting its key first. A start
  interrupted between or after the renames finishes them. Connections with a peer fail from the first of
  the two restarts until both hold the new credential. REMOTE.md gives the order of steps.
- JSON: `credential` (and `pending`) carry `runtime`, `revision`, `certificate_sha256`, `anchor_id`,
  `spki`, `certificate` (hex), `not_before`, `not_after` (UTC) and `peer_file`; `show` adds
  `key_holder` (`signed`, `refused`) once the holder has written its count.

**Who signs** (`remote.signing`, §3; owner decision B1; G410). The TLS processes hold no key: each sends
its handshake's CertificateVerify input over its control channel, and the answer is a signature or a
refusal, which fails that handshake.

| `remote.signing` | Who holds the key |
|---|---|
| absent or `logosd` | logosd's signing service, which loads `key.p8` at start |
| `key-holder` | `logos_keyholder` (the program `remote.key_holder` names), which loads `key.p8` itself. logosd never opens it: it checks the credential at start without reading the key, and relays each request to the holder |
| `process-copy` | each TLS process, sent the key at spawn; accepted only by a logosd built with `-d:logosTestSigning` (tests) |

- Each request is checked where it is signed, and in key-holder mode by logosd too: a TLS 1.3
  CertificateVerify input for the role logosd fixed for that process (a request names none), ML-DSA-65
  only, at most 100 a second with bursts of 200 for each process at logosd and for the holder as a whole
  [IMPL].
- The key holder takes `--session=<dir> --parent=<logosd's pid>` and its channel as descriptor 3. It
  binds itself to logosd first and exits once logosd is gone (its channel ends, or its parent changes).
  It keeps its own count in `remote/keyholder.count` (two lines, `signed N` and `refused N`, carried
  across its runs, written every 60 s while it changes and at its exit), which logosd neither writes nor
  reads. On Windows a logosd that is killed takes the holder with it at once, and what it counted since
  the last write is lost. logosd starts the holder at its start in key-holder mode, before any listener
  process. The holder's core dumps are always off, whatever `runtime.allow_core_dumps` says (G795).

**logosd holds no TLS code** (G409). It signs through BoringSSL's libcrypto
(`transport/tls/mldsa65.nim`) and imports no libssl binding (lint `daemon-no-ssl`). The binding compiles
libssl's sources into every program that imports it. logosd's link drops them by dead stripping, and
the binary is checked to hold none of their symbols: `test_logosd` checks plain builds, and the flake
check `logosd-no-ssl` checks the deployed logosd. The link line still names libssl's objects.

## 6c. Durable remote disables

A listener's `enabled` or `runtime_control_enabled`, or an export's `enabled`, turned off through
Runtime Control stays off across restarts and crashes; an enable through Runtime Control lasts for the
run (Q4 as planning ruled; DECISIONS G412; RUNTIME leaves it open, l.3289, l.3319-3321). The fields
turned off are kept in `state/remote-exposure.cbor` (`logos_daemon/remote_exposure.cddl`,
`logos-core-nim.remote-exposure.v1`), one entry per listener address or per export (the listener
address and the provider id), with the fields off, the consumer that turned them off and when, and the
BLAKE3-256 digest of the configuration's entry for that key as that run started.

- **A disable** turns the exposure off for the run first (new connections stop, Runtime Control
  sessions end where Runtime Control was turned off), then writes the entry. A failed write fails the
  call with MODULE_ERROR "disabled for this run; not recorded, so the next start applies the
  configuration: <cause>", the exposure still off; a repeat once the write can succeed records it.
- **An enable** removes the entry first, then turns the exposure on; a failed removal fails the call
  and the exposure stays off.
- **At start** each entry whose digest matches its configuration entry is applied, so the record starts
  with those fields off, logged as `remote exposure: kept disabled: …`; any other entry (its
  configuration entry changed or gone, or a record Runtime Control made) is dropped, logged as `remote
  exposure: dropped, …`, and the file rewritten.
  So changing a listener's or export's configuration entry (`daemon config set`) re-enables it.
- **Offline:** `logosctl remote exposure list` prints the entries (a reader: no lock). `logosctl remote
  exposure reset (--listener ADDR [--provider ID] | --all)` removes entries under the session lock,
  applying at the next start; ADDR is the address as `list` prints it (`tls-tcp HOST:PORT` and any
  optional field as ` name=value`).

## 7. The logosctl instance and its socket

The `logosctl` module is a consumer-only module linked into logosd (`direct_static`), realized by the
Loader like every instance, and persistent. Its instance serves the socket. Each command becomes one
Runtime Control call **by the instance**, through its own binding: the shell is never the consumer.

### Activation (BCP l.389)

The socket is external application activation, documented by the five items BCP l.389 lists:

1. **Mechanism.** A Unix stream socket at `<session>/run/logosctl.sock` (or `ctl.socket_dir`), in a
   directory owned by logosd's user with mode 0700, the socket itself 0600. The path is handed to the
   instance at initialization (the presentation handoff, item 4) and must fit `sun_path`; a longer path,
   or a `ctl.socket_dir` that group or other can access, is exit 1 naming `ctl.socket_dir`.
2. **Admission.** Each connection's peer credentials are read on accept. A peer of another uid is closed
   with nothing written, and logged ("refused a connection from uid U pid P", at most one line per
   second). The shell does the converse: before it sends anything it checks that the listener runs as its
   own uid, and refuses otherwise ("nothing was sent").
3. **Selection.** The socket reaches exactly one instance, `logosctl`, accepted and realized by the
   Loader. No command chooses an instance id or bypasses a realization constraint (BCP l.391-392): the
   commands are the eighteen methods below, with the Runtime's own checks, and nine of logosd's own:
   `daemon-info` and `set-package-pin`, the five of §7b (`clear-package-pin`, `revoke-auto-grants`,
   `host-stats`, `reload-package-trust`, `reload-package-catalog`), and `view-pairs` and
   `held-packages` (§7c); and the live administration commands of §7b (`LiveConfigManager`), with
   `reload-remote-trust`. `set-package-pin` selects the package of a module name, within
   the checks under "Runtime package pins" and only with `package_manager.allow_runtime_pins`. Three
   kinds of command change what a module may do: `update_permission_settings`, only under an operator
   rule (§5); `create_module`, after which logosd issues the instance's automatic grants ("Option 2
   protected auto-grants"); and the live policy commands, which never give `logosctl` itself more
   control authority (§5).
4. **Presentation handoff.** At initialization logosd hands the instance, in process: the socket path,
   the worker count and idle timeout, the deployment, the trust revision, logosd's version and start
   time. Nothing that authenticates a caller crosses it, or the socket: no binding, ticket or invocation
   descriptor. Addresses cross only as data, never as identity (R l.1522, l.2489).
5. **Failure behaviour.** The instance binds the socket during its initialization and serves only after
   initialization returned; a command that arrives earlier waits (BCP l.393). A bind failure fails the
   initialization; the orchestrator reports it and there is no socket. What the shell sees:

| Situation | `logosctl` |
|---|---|
| No daemon, or no socket yet | exit 2, "no daemon" |
| Busy | retried until `--timeout`, then exit 2 |
| A listener of another uid | nothing sent; exit 2 |
| A frame the instance refuses | `refused` with its reason; exit 1 |
| A Runtime Control failure | exit 4, with the code and message |
| `module start` or `module recover` was answered, and the module does not run: the start failed, or a stop that somebody else ordered ended it (`G1500`) | exit 4, with which of the two, and the whole answer |
| The reply lost after the command was sent | exit 2; the outcome is unknown (`module create` prints its request key) |

**Same user, same authority.** The peer check admits every process of logosd's user. Each of them can
drive the instance with all of its grants, so the grants are the least the commands need (S3–S5). A
shared operating-system user is not an isolation boundary (TRANSPORT l.1088): run logosd under a user of
its own where that matters. The peer's uid and pid are kept with each command as requester provenance, in
the instance's log lines; they never reach a Runtime Control request and never stand for the consumer
(BCP l.387).

**No payload is relayed.** The eighteen methods are reads, lifecycle, permissions, configuration and
shutdown. No
method payload of any operator module, and no event, crosses the socket or passes through the instance.
Calls to providers from the command line go through the CLI module `lcn_call` (§7a), a module instance
of its own whose routes carry the payloads between module processes; neither this instance nor logosd
relays them. The shell never holds a route, ticket or endpoint: for `call` and `describe` it is only
`lcn_call`'s launcher.

### The methods

`get_self`, `list_modules`, `list_routes`, `get_readiness`, `get_execution_summary`,
`get_permission_settings`, `update_permission_settings`, `get_configuration_schema`,
`get_configuration_summary`, `get_configuration`, `update_configuration`, `apply_configuration`,
`create_module`, `start_module`, `stop_module`, `recover_module`, `retire_module`,
`shutdown_runtime`. Nothing else (`evaluate` and the remote methods) can be encoded. `list_routes`
returns no invocation in any record (R l.3223).

`permissions set INSTANCE (@FILE | --permission NAME[=@FILE|=SPEC]... | --clear) [--revision N]` updates an
operator instance's permission settings live (`update_permission_settings`), when an operator rule allows
it (§5, "Permission settings"; without one, `NOT_AUTHORISED`, exit 4). When `--revision` is
omitted, the shell reads the current revision via `get_permission_settings` first. `@FILE` (`.cbor` or
`.diag`) supplies a CBOR array of `{permission, constraints}` maps in wire order; repeatable
`--permission NAME[=@FILE|=SPEC]` entries are sorted strictly ascending by UTF-8 permission bytes. A bare
`--permission NAME` writes empty `constraints` (`h'a0'`) for `host-ambient`, which has no limits, and for
`display`, where they are the basic access.
For `net-listen`, `net-outbound`, `process-spawn` and `resources` empty constraints mean no limit at all, so
the command wants that said: `--permission net-outbound=any` (DECISIONS G1383); the bare name is refused.
The same empty map from `=@FILE` was written on purpose, so it goes on, and the answer has a note that it
allows everything. A full name that is none of these eight goes to logosd as it was typed, with empty
`constraints` or with those of `=@FILE`, and logosd decides (CA §3.5: whoever defines a permission names
it). Where the `constraints` are empty the answer has a note that says so, a refusal by logosd too: what
they allow is for whoever defines the permission to say. Its limits have no short form, so `=SPEC` is
refused; so is a short name, one without a dot, that is none of the eight. A deployment may define a
permission whose name has no dot: give it in an `@FILE` here, and in a rule as `@RULE`.
`--permission` and its short forms (`--net-listen SPEC` and the others) exclude `@FILE` and `--clear`. `--clear`
sends an empty array (stopping a running instance and refusing subsequent starts until permissions are
restored). System instances are protected by S4, S5, S8 and S12 (`NOT_AUTHORISED`, exit 4); a stale
revision returns the typed `stale-revision` refusal (exit 4).

`module create` carries a request key: `lcli-` and 32 random hex digits, generated by the shell for each
command and printed with the result. `--request-key K` repeats an earlier key, so a create whose answer
was lost can be retried, across a daemon restart too, and returns the same instance.

### Package-backed selection, runtime pins, and Option 2 auto-grants (Step 5-8)

With a `package_manager` section (§3), operator `modules` and `declarations` may use package-backed
selection (`implementation: { strategy: "package", placement: "process", package: { package, version } }`).
logosd automatically places `package_manager` ahead of configured package-backed entries in the
orchestrator's start list and appends `(package_manager, <instance>)` to `ordering` (deduplicated and
cycle-checked), and sets `permissions.default_package_permissions` to `[host-ambient]` whenever
package-backed entries or `package_manager.allow_runtime_pins = true` are configured.

- **Runtime package pins (`logosctl module create MODULE --package NAME@VERSION`).** Disabled by default;
  enable offline via `package_manager.allow_runtime_pins = true`. The shell first sends `set-package-pin`
  over `logosctl.sock`, then sends standard `create_module` (no package selector crosses the Runtime
  Control wire). logosd validates every pin both online and on startup replay: (1) `allow_runtime_pins`
  enabled; (2) `module` is a valid flat name, not reserved, not `logos_*`, and not in `daemon-config`
  `modules`, `declarations` or `remote.facades`; (3) no rule of `policy.rules` names `module` without a
  signer (R l.1381; see below); (4) an existing pin for `module` must name the same `package` (another exact
  SemVer 2.0.0 `version` is allowed); (5) atomic durable write (`fsync` + rename, mode `0600`, revision incremented)
  to `<session>/state/package-pins.cbor` with requester `uid`/`pid` provenance (BCP l.387) before
  `create_module`. After `create_module` succeeds, `logosctl` queries `get_execution_summary` and prints
  verified `package`, `version`, and `signer` key id/fingerprint clearly apart from manifest metadata
  (BCP l.386).
- **Which rules refuse a pin (`G1461`).** A rule that names a module and no signer holds for whatever
  package takes the name, so such a rule refuses the pin, a stored pin at the next start, and
  `module grant-provider` for that module. It counts in the subject and in every target of an `allow`,
  `issue`, `revoke` or `inspect` rule, each selector for itself, also with `packages` beside it: a package's
  name proves no publisher. The refusal names the rule, as `policy.rules[N]`. The package can be installed when
  that rule is gone or names the signer too, or as a module of the daemon configuration. Two kinds of
  rule refuse no pin:
  - **A selector with `signers`** gives nothing to another publisher's package. Without `packages` it holds for
    every package of those signers that carries the module name, not for one app alone.
  - **A `deny`** only takes away, and holds for whoever has the name. It can also shield: a `runtime-control`
    deny with targets, or a `module-execution` deny of `stop`, keeps its subject from stopping or
    observing the module it names, a package that takes the name later included.

  A rule set while logosd runs (`policy add-rule`, `replace`, `remove-rule`) counts from then on for the next
  pin and the next `grant-provider`; so do a declaration that is registered and a facade that is added or
  removed. A pin that is already there stays until logosd starts again.
- **The approved commitment (`--expect-commitment HEX`, G967 on).** With `--package`, the shell may name
  the `value_root` of the manifest commitment the owner approved (64 hex digits, from `package inspect`).
  `set-package-pin` carries it as `expected_manifest_root` and logosd keeps it with the pin. After each
  `create_module` of that module, the `logosctl` instance reads the new instance's verified handoff
  (`runtimeInstanceHandoff`); when its commitment is not the approved one (or uses another model,
  profile or suite), the instance retires it before anyone can start it, issues none of its automatic
  grants, and answers `invalid-params` with the reason. The Runtime drops a retired instance's create
  keys (RUN-1028), so the same create replayed with its request key makes a fresh instance, refused and
  retired in the same way. A create with no `--package` after a restart is checked the same way, since
  the pin keeps the root; a new `set-package-pin` replaces it.
- **No pin under another version's instance (G1038; Fable's basecamp-ui review, F4).** Online,
  `set-package-pin` is refused (`invalid-params`) while a live instance of `module`, in any state, runs another
  package version than the pin names, as its verified handoff says; a handoff that cannot be read refuses too.
  It is refused (`not-ready`) while a `create_module` of `module` through `logosctl.sock` is in flight: one lock
  is held from that check to the pin's write, and a create takes it to enter and to leave. A pin every instance
  agrees with passes: a second instance of the same version, or the pin set again after `clear-package-pin`.
  The commitment is not compared: a new root replaces the old (G967 on), and an instance without it is not
  started (G969). Moving a module to another version means retiring its instances first, until the online
  upgrade (G1037). Not covered: a `create_module` by a subject an operator rule allows, outside
  `logosctl.sock`, is not tracked as in flight (its instance counts once the Runtime lists it).
  `clear-package-pin` is not guarded: the uninstall order clears the pin before it retires, and G1034 keeps
  the version an instance holds installed.
- **Offline pin administration (`logosctl pin list`, `logosctl pin remove MODULE`).** Runs under the
  session lock against `state/package-pins.cbor` and never alters existing Runtime instances (R l.3490).
- **Option 2 protected auto-grants.** Under `capability-authority`, when `create_module` succeeds for a
  package-backed instance, logosd inspects `runtimeInstanceHandoff` and issues protected grants
  (source `"logosd.runtime-package-grants"`, CA l.688): Grant 1 to the new instance (`provider-access`
  `publish-event` on its declared contracts), and Grant 2 to `lcn_call` when composed (`discover` on
  those contracts plus `establish-route`, `renew-route`, `call`, and `subscribe-event` scoped to that
  instance's provider address). The log names each grant ("package auto-grant: issued … grant ID …").
  - **They stay when the instance retires** (RUNTIME l.3453: retirement does not revoke grants; the
    owner's O2, 2026-12-02; DECISIONS G728). Grant 1 names the retired instance, and the route, call and
    subscribe scopes of Grant 2 name its provider; neither id is used again, so what they allow ends with
    the instance. Grant 2's `discover` scope names the contract alone, so `lcn_call` may still discover
    that contract after the retirement, at any provider. It cannot be narrowed: the Runtime asks for a
    discovery by contract, with no provider, and the Capability Authority never narrows an allow, so a
    `discover` scope with `providers` would allow none (I148, as S2 and S14). Retired instances' grants
    count in the authority's 16,384 until `logosctl grant revoke` (§7a) ends them.
  - `<session>/state/package-auto-grants.cbor` (0600) maps each instance to its grant ids. A repeated
    create (`--request-key`) finds its instance there and issues nothing, not even in place of a revoked
    grant. logosd issues first and writes second: after a crash between the two, the repeat issues the
    same grants once more. If the file cannot be read at a create, logosd logs that, leaves the file as it
    is and issues nothing; a write that would pass 4 MiB, the most it reads, is refused and logged.

```cddl
; logos-core-nim.package-pins.v1: logosd's durable runtime package pins (Tier 5
; step 5-8; RUNTIME l.3483-3490; BCP l.387). One Logos deterministic-CBOR
; lcn.package_pins value in <session>/state/package-pins.cbor (mode 0600).
; docs/DAEMON.md documents each field.

lcn.package_pins = {
  format: "logos-core-nim.package-pins.v1",
  revision: uint64,
  pins: [* lcn.package_pin_entry],
}

; expected_manifest_root [G967 on]: set-package-pin's, kept with the pin.
; placement [G1139; D1-C1]: absent defaults to "process".
lcn.package_pin_entry = {
  module: tstr .size (1..64),
  package: tstr .size (1..128),
  version: tstr .size (1..128),
  ? placement: "process" / "sandbox",
  ? expected_manifest_root: bstr .size 32,
  requested_by: lcn.package_pin_peer,
  recorded_at_ms: uint64,
}

lcn.package_pin_peer = {
  uid: uint32,
  pid: int32,
}
```

### Preparations before a stop or a shutdown (W3-S.3)

With `orchestration.preparations` (§3), two commands ask the reference orchestrator to prepare first,
through core's preparation service (P7; [HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "The reference
orchestration module"; DECISIONS G562-G565, G568). The instance still sends the stop or the shutdown
itself, so the request's origin stays its own (R l.3708):

- **`module stop`** (`stop_module`): the instance reads the request's module and instance (from
  `list_modules` when it names only a module with one instance) and asks for that instance's preparation
  (`prepareForStop`), bounded by the entry's `deadline_ms` plus 1 s. It then sends the stop. A stop that
  is not accepted (refused, an error arm, or no answer) after a `prepared` or `timed-out` outcome gets
  the entry's `undo` (`undoPreparation`), and the module runs on; without an `undo` it stays prepared,
  and the orchestrator's line says so. A request naming a provider, or a module with several instances,
  goes out unprepared, and the Runtime answers it as it would. The preparation comes before the engine
  authorizes the stop, so a caller whose stop the policy refuses can still have the module prepared and
  undone (stepW3-S-plan §4.2; Fable's review §7); the preparations name operator modules only.
- **`daemon stop`** (`shutdown_runtime`): the instance runs the shutdown's preparation phase
  (`prepareForShutdown`), every entry, dependents first, within `prepare_grace_ms` plus 1 s, then sends
  the shutdown. A shutdown that is refused ends the phase (`endPreparation`): quiescing stops, and each
  instance whose outcome was `prepared` or `timed-out` gets its `undo`.
- **The entries are protected input** (G562): the start's checked daemon configuration, handed to the
  instance with the presentation, never anything from a command's arguments or a caller's request.
- **The log**: one line per request, `logosctl: stop_module of I: preparation: 1 prepared`,
  `logosctl: shutdown_runtime: preparation: …`, and on an undo or an end, `… was not accepted (…): undo:
  …` or `shutdown_runtime was refused (…): the preparation ends: …`; the orchestrator logs one line per
  outcome (`orchestrator: preparation I M: prepared in N ms`, `orchestrator: undo I M: …`).
- **Unavailable** (RUN-1079): when the orchestrator is not there, stopping, or does not answer within
  P7's bound, the request returns `available: false`, the line says "the preparation service is
  unavailable", and the stop or shutdown is sent at once.
- **Nothing else prepares**: a `stop_module` or `shutdown_runtime` from any other consumer, through its
  own binding, goes to the engine at once, as does a C host's request.
- **logosctl's wait** (§14): `daemon stop` and `module stop` wait for the reply `--timeout` plus the
  preparation's bound, read from the session's daemon configuration as it is when the command runs, not
  from the one logosd started with (I172). A configuration changed since logosd started (other entries,
  another `prepare_grace_ms`) can make logosctl wait longer than it needs, or stop waiting too early
  and report no reply, though the stop or the shutdown itself carries on in logosd: `logosctl module
  status MODULE` shows a stop's end, and logosd's log a shutdown's.

### The wire format `logos-core-nim.ctl.v1`

BCP l.395 assigns no encoding; this one is logos-core-nim's.

- A frame is a 4-byte big-endian length and one Logos deterministic-CBOR value, at most 32 MiB
  (33554432 bytes) each way.
- A connection carries any number of message and reply pairs, in sequence. It is closed after
  `idle_timeout_ms` without a complete message (a partial frame included), and after a refusal.
- A message is `lcn.ctl_message`; the reply `lcn.ctl_reply`, which always names the deployment.
- `rc` carries a method, the Runtime Control request bytes, and an optional deadline. The instance makes
  one Runtime Control call with those bytes, deadline `min(deadline_ms, 60 s)`, and returns the response
  bytes verbatim (BCP l.397), or the call's error code, message and detail. It does not decode `params`:
  the Runtime validates them as for any consumer.
- `daemon-info` returns `lcn.ctl_daemon_info` (one `get_self` call for the Runtime id).
- A refusal names its reason: `protocol` (not one deterministic-CBOR map of this protocol), `command`
  (not a valid command), `too-large`, `busy` (every worker taken; sent as the connection is accepted, and
  nothing ran) or `closing`.

```cddl
; logos-core-nim.ctl.v1: the protocol between the logosctl shell and the
; logosctl instance's socket (Tier 4b step 4b-6; DECISIONS G296; BOOTSTRAP
; l.389-395). BOOTSTRAP assigns no interoperable encoding, so this one is the
; implementation's own; docs/DAEMON.md §7 documents it.
;
; A frame is a 4-byte big-endian length, then one Logos deterministic-CBOR
; value of at most 33554432 bytes. One connection carries any number of
; request and response pairs, in sequence: an lcn.ctl_message from the shell,
; then an lcn.ctl_reply from the module. (Names ending in _request or
; _response are callable rules, INTERFACE §1.3, so these are not.)

lcn.ctl_message = {
  protocol: "logos-core-nim.ctl.v1",
  command: lcn.ctl_command,
}

; daemon-info: the presentation logosd handed to the module, and the Runtime's
; id. rc: one Runtime Control call by the logosctl instance, with these
; request bytes; the response bytes come back verbatim. set-package-pin:
; records a durable runtime package pin before a subsequent create_module
; (Step 5-8; RUNTIME l.3483-3490). clear-package-pin / revoke-auto-grants:
; uninstall cleanup for runtime package pins and Option 2 protected grants
; (G979; CAP-0155). host-stats: OS PID, RSS and CPU time of live supervised
; logos-module-host children. reload-package-trust / reload-package-catalog:
; owner-only online refresh of package_manager's protected input via
; SideTable.replaceProtected while leaving sibling modules running (G965,
; G966; the owner's O-BC1). held-packages: the installed versions a durable
; package pin or an instance's retained selection names (G1034).
lcn.ctl_command =
  lcn.ctl_info_command /
  lcn.ctl_rc_command /
  lcn.ctl_pin_command /
  lcn.ctl_clear_pin_command /
  lcn.ctl_revoke_auto_grants_command /
  lcn.ctl_host_stats_command /
  lcn.ctl_view_pairs_command /
  lcn.ctl_held_packages_command /
  lcn.ctl_reload_trust_command /
  lcn.ctl_reload_catalog_command /
  lcn.ctl_reload_remote_trust_command /
  lcn.ctl_configure_install_command /
  lcn.ctl_clear_install_command /
  lcn.ctl_install_config_command /
  lcn.ctl_grant_provider_access_command /
  lcn.ctl_admit_group_member_command /
  lcn.ctl_remove_group_member_command /
  lcn.ctl_stop_group_command /
  lcn.ctl_host_groups_command /
  lcn.ctl_clear_group_quarantine_command /
  lcn.ctl_policy_show_command /
  lcn.ctl_policy_revision_command /
  lcn.ctl_policy_replace_command /
  lcn.ctl_policy_add_rule_command /
  lcn.ctl_policy_remove_rule_command /
  lcn.ctl_set_listener_command /
  lcn.ctl_set_export_command /
  lcn.ctl_set_open_admission_command /
  lcn.ctl_open_admission_status_command /
  lcn.ctl_remote_trust_show_command /
  lcn.ctl_package_trust_show_command /
  lcn.ctl_facade_ls_command /
  lcn.ctl_facade_add_command /
  lcn.ctl_facade_remove_command /
  lcn.ctl_remote_node_ls_command /
  lcn.ctl_remote_node_add_command /
  lcn.ctl_remote_node_remove_command /
  lcn.ctl_group_create_command /
  lcn.ctl_group_delete_command /
  lcn.ctl_group_set_controls_command /
  lcn.ctl_group_set_recovery_command /
  lcn.ctl_orchestration_show_command /
  lcn.ctl_orchestration_update_command /
  lcn.ctl_routing_set_command /
  lcn.ctl_ordering_set_command /
  lcn.ctl_stop_deadline_set_command /
  lcn.ctl_register_declaration_command

lcn.ctl_info_command = { op: "daemon-info" }

; [G967 on; plan §2.6; G1139] expected_manifest_root: the value_root of the
; manifest commitment the owner approved (inspect_package's manifest_commitment).
; With it, a create_module of this module whose verified handoff carries another
; commitment is refused: logosd retires the instance it made and issues none of
; its automatic grants. placement: "process" (default when absent) or "sandbox".
lcn.ctl_pin_command = {
  op: "set-package-pin",
  module: tstr .size (1..64),
  package: tstr .size (1..128),
  version: tstr .size (1..128),
  ? placement: "process" / "sandbox",
  ? expected_manifest_root: bstr .size 32,
}

lcn.ctl_clear_pin_command = {
  op: "clear-package-pin",
  module: tstr .size (1..64),
}

lcn.ctl_revoke_auto_grants_command = {
  op: "revoke-auto-grants",
  ? instance: tstr .size (1..128),
  ? package: tstr .size (1..128),
}

lcn.ctl_host_stats_command = { op: "host-stats" }

; [G975] The UI apps' view pairs (state/view-pairs.cbor) as this run sees them:
; what the shell needs to open an app's view, and nothing a client chooses.
lcn.ctl_view_pairs_command = { op: "view-pairs" }

; [G1034; Fable, basecamp-app-upgrade.md, "The logosctl refusal"] What
; `logosctl package remove|update` refuses to take away unless told to.
lcn.ctl_held_packages_command = { op: "held-packages" }

lcn.ctl_reload_trust_command = {
  op: "reload-package-trust",
  trust_cbor: bstr .size (1..1048576),
}

lcn.ctl_reload_catalog_command = {
  op: "reload-package-catalog",
  storage: tstr .size (1..128),
  object: bstr .size (1..4096),
  digest: bstr .size 32,
}

; [SPEC TRANSPORT §8.4; RUNTIME §9.3.7; D33] Owner-only online remote trust
; update: validates `trust_cbor` (`logos-core-nim.remote-trust.v2`) against the
; session's continuity mark, commits the new file and mark durably, and pushes
; the updated snapshot to live listeners/targets via `runtimeUpdateRemoteTrust`.
lcn.ctl_reload_remote_trust_command = {
  op: "reload-remote-trust",
  trust_cbor: bstr .size (1..16777216),
}

; Generic per-module install binding operations (D1): ordered host-program,
; server-derived resource folder, host channels, and approved permissions.
lcn.ctl_configure_install_command = {
  op: "configure-module-install",
  module: tstr .size (1..64),
  ? instance: tstr .size (1..128),
  ? host_program: tstr .size (1..64),
  ? resource: lcn.ctl_resource_binding,
  ? host_channels: [* lcn.ctl_host_channel_spec],
  ? permissions: [* lcn.ctl_permission_setting],
}

lcn.ctl_resource_binding = {
  subdir: tstr .size (1..512),
  ? config_field: tstr .size (1..128),
}

lcn.ctl_host_channel_spec = {
  name: tstr .size (1..64),
  target_module: tstr .size (1..64),
  ? target_instance: tstr .size (1..128),
  ? require_display: bool,
}

lcn.ctl_permission_setting = {
  permission: tstr .size (1..128),
  constraints: bstr .size (1..1048576),
}

lcn.ctl_clear_install_command = {
  op: "clear-module-install",
  module: tstr .size (1..64),
  ? instance: tstr .size (1..128),
}

lcn.ctl_install_config_command = {
  op: "module-install-config",
  ? module: tstr .size (1..64),
}

; [IMPL; SPEC CA §8.1 l.688] Owner-authenticated protected grant from one
; package-backed instance (`consumer`) to another (`provider`), with contract
; commitments derived strictly from `provider`'s verified handoff. `actions`
; defaults to all five read/route/call/subscribe actions and never includes
; `publish-event`; when present, `actions` and `contracts` must be non-empty.
lcn.ctl_grant_provider_action =
  "discover" / "establish-route" / "renew-route" / "call" / "subscribe-event"

lcn.ctl_grant_provider_access_command = {
  op: "grant-provider-access",
  consumer: tstr .size (1..128),
  provider: tstr .size (1..128),
  ? actions: [* lcn.ctl_grant_provider_action],
  ? describe_provider: bool,
  ? contracts: [* bstr .size 32],
}

; Generic host-group runtime admission, teardown, status, and quarantine commands (D2; G1243, G1244, G1246).
lcn.ctl_admit_group_member_command = {
  op: "admit-group-member",
  group: tstr .size (1..128),
  module: tstr .size (1..64),
  signer: bstr .size 48,
  ? instance: tstr .size (1..128),
  ? expected_manifest_root: bstr .size 32,
}

lcn.ctl_remove_group_member_command = {
  op: "remove-group-member",
  group: tstr .size (1..128),
  module: tstr .size (1..64),
  ? signer: bstr .size 48,
  ? stop_removed: bool,
}

lcn.ctl_stop_group_command = {
  op: "stop-group",
  group: tstr .size (1..128),
  ? force: bool,
  ? deadline_ms: uint32,
  ? start_again: bool, ; then start the group's bootstrap_member (G1474)
}

lcn.ctl_host_groups_command = {
  op: "host-groups",
  ? group: tstr .size (1..128),
}

lcn.ctl_clear_group_quarantine_command = {
  op: "clear-group-quarantine",
  group: tstr .size (1..128),
  ? instance: tstr .size (1..128),
}

; Live Capability Authority policy management (Phase 2; SPEC CA §8).
; All mutators operate strictly on operator policy rules and always recompose
; mandatory system rules S1-S22 + deny guards before validating, persisting
; atomically under the daemon-config BLAKE3 conflict guard, and calling
; runtimeReplacePolicy.
lcn.ctl_policy_show_command = { op: "policy-show" }

lcn.ctl_policy_revision_command = { op: "policy-revision" }

lcn.ctl_policy_replace_command = {
  op: "policy-replace",
  rules_cbor: bstr .size (1..16777216),
  ? decision_validity_ms: uint64,
  ? remote_use_decision_ttl_ms: uint64,
  ? clear_decision_validity: bool,
  ? clear_remote_use_ttl: bool,
  ? expected_revision: uint64, ; the policy revision these rules were made from
}

lcn.ctl_policy_add_rule_command = {
  op: "policy-add-rule",
  rule_cbor: bstr .size (1..1048576),
}

lcn.ctl_policy_remove_rule_command = {
  op: "policy-remove-rule",
  ? index: uint32,
  ? rule_cbor: bstr .size (1..1048576),
}

; [RDC-D1, RDC-F2; DECISIONS G1369] One listener or export, in one command:
; logosd decides whether the change needs an operator rule (docs/DAEMON.md,
; "Open Admission"), calls Runtime Control as the logosctl instance, and with
; persist then writes the record into daemon-config.cbor.
; address_cbor: one logos.runtime.remote_listener_address.
; runtime_control_enabled absent keeps the value the listener has, and is off
; for a new one. record_cbor: one
; logos.runtime_control.provider_export_record.
lcn.ctl_set_listener_command = {
  op: "set-listener",
  address_cbor: bstr .size (1..4096),
  enabled: bool,
  ? runtime_control_enabled: bool,
  persist: bool,
}

lcn.ctl_set_export_command = {
  op: "set-export",
  record_cbor: bstr .size (1..65536),
  persist: bool,
}

; [SPEC RUNTIME §9.3.9 l.2901-2904] The Runtime-wide Open Admission switch, live
; and stored in daemon-config.cbor (remote.open_admission_enabled; DECISIONS
; G1371). Turning it on needs the operator rule that enabling an Open Admission
; listener needs.
lcn.ctl_set_open_admission_command = {
  op: "set-open-admission",
  enabled: bool,
}

lcn.ctl_open_admission_status_command = { op: "open-admission-status" }

; Live trust state reads for auto-online logosctl mutators.
lcn.ctl_remote_trust_show_command = { op: "remote-trust-show" }

lcn.ctl_package_trust_show_command = { op: "package-trust-show" }

; [SPEC RUNTIME §9.3.10; RDC-F5] Live remote-module facades.
lcn.ctl_facade_ls_command = { op: "facade-ls" }

lcn.ctl_facade_add_command = {
  op: "facade-add",
  facade_cbor: bstr .size (1..65536),
}

lcn.ctl_facade_remove_command = {
  op: "facade-remove",
  provider: tstr .size (1..128),
}

; Live lcn_call remote client nodes (persisted to daemon-config.cbor and
; pushed live to lcn_call without weakening S8).
lcn.ctl_remote_node_ls_command = { op: "remote-node-ls" }

lcn.ctl_remote_node_add_command = {
  op: "remote-node-add",
  node_cbor: bstr .size (1..65536),
}

lcn.ctl_remote_node_remove_command = {
  op: "remote-node-remove",
  name: tstr .size (1..63),
}

; [AMEND RUNTIME §5.3; AMEND LOADER §6.1; RDC-F5] Live host group lifecycle.
lcn.ctl_group_create_command = {
  op: "group-create",
  group_cbor: bstr .size (1..1048576),
}

lcn.ctl_group_delete_command = {
  op: "group-delete",
  group: tstr .size (1..128),
}

lcn.ctl_group_set_controls_command = {
  op: "group-set-controls",
  group: tstr .size (1..128),
  controls: [* lcn.ctl_permission_setting],
}

lcn.ctl_group_set_recovery_command = {
  op: "group-set-recovery",
  group: tstr .size (1..128),
  recovery_cbor: bstr .size (1..65536),
}

; [RDC-F5] Live orchestration settings update (keeps S5 raw RC denial intact).
lcn.ctl_orchestration_show_command = { op: "orchestration-show" }

lcn.ctl_orchestration_update_command = {
  op: "orchestration-update",
  orchestration_cbor: bstr .size (1..1048576),
}

; [RDC-F5] Live routing, ordering, stop deadlines, and declaration registration.
lcn.ctl_routing_set_command = {
  op: "routing-set",
  routing_cbor: bstr .size (1..1048576),
}

lcn.ctl_ordering_set_command = {
  op: "ordering-set",
  ordering_cbor: bstr .size (1..1048576),
}

lcn.ctl_stop_deadline_set_command = {
  op: "stop-deadline-set",
  ? module: tstr .size (1..64),
  ? instance: tstr .size (1..128),
  ? deadline_ms: uint64,
}

lcn.ctl_register_declaration_command = {
  op: "register-declaration",
  declaration_cbor: bstr .size (1..4194304),
}

lcn.ctl_rc_command = {
  op: "rc",
  method: lcn.ctl_method,
  params: bstr .size (0..33554432),
  ? deadline_ms: uint32,
}

lcn.ctl_method = "get_self" / "list_modules" / "list_routes" / "get_readiness" /
  "get_execution_summary" / "get_permission_settings" /
  "update_permission_settings" / "get_configuration_schema" /
  "get_configuration_summary" / "get_configuration" / "update_configuration" /
  "apply_configuration" / "create_module" / "start_module" / "stop_module" /
  "recover_module" / "retire_module" / "shutdown_runtime" /
  "list_remote_listeners" / "list_provider_exports" / "set_remote_listener" /
  "set_provider_export"

lcn.ctl_reply = {
  protocol: "logos-core-nim.ctl.v1",
  deployment: lcn.ctl_deployment,
  outcome: lcn.ctl_outcome,
}

lcn.ctl_deployment = "production" / "non-production"

lcn.ctl_outcome = lcn.ctl_ok / lcn.ctl_rc_error / lcn.ctl_refused

; result: the Runtime Control response, or for daemon-info an
; lcn.ctl_daemon_info value.
lcn.ctl_ok = { status: "ok", ? result: bstr }

; The shared error channel's values (INTERFACE §5.1, §5.2): the code, and
; the message and detail the Runtime forwarded.
lcn.ctl_rc_error = {
  status: "rc-error",
  code: uint8,
  ? message: tstr .size (0..512),
  ? detail: bstr .size (0..4096),
}

; A frame or a command the module refuses; the connection is closed after it.
lcn.ctl_refused = {
  status: "refused",
  reason: "protocol" / "command" / "too-large" / "busy" / "closing",
  ? message: tstr,
}

lcn.ctl_daemon_info = {
  version: tstr,
  runtime_instance_id: tstr,
  trust_revision: uint64,
  started_at_ms: uint64,
  socket: tstr,
}

; [G975] revision: view-pairs.cbor's. in_process (G972): the apps marked now,
; whose views may open with no confined view host: each built-in app
; ui_views.in_process names, and [G1050] each package of
; ui_views.in_process_packages whose pair is usable, with a backend that runs
; that package under that signer's key.
; Each pair: socket, the absolute path its view binds; usable, whether its view
; may start in this run (its input set), and reason when it may not;
; configured, a built-in app's pair, stated by ui_views.builtin_apps (G984).
; [G1034] A ready pair whose backend's package version is not installed is
; not usable, and its reason says so; [G1050] so is one whose installed
; package is not the one its backend runs (another manifest commitment or
; signer, after a forced removal and a new install).
lcn.ctl_view_pairs_result = {
  revision: uint64,
  in_process: [* tstr .size (1..128)],
  pairs: [* lcn.ctl_view_pair],
}

lcn.ctl_view_pair = {
  pair: tstr .size (8),
  app: tstr .size (1..128),
  ? backend: tstr .size (1..128),
  ? view: tstr .size (1..128),
  socket: tstr .size (1..1024),
  state: "creating" / "ready" / "removing",
  usable: bool,
  ? reason: tstr .size (1..512),
  ? configured: true,
}

; [G1034] Each installed version something would start from, by package
; then version: pins, the modules whose durable package pins name it (read
; whether or not this run replays them); instances, the Runtime's instances
; whose retained selection it is, in any state (each can start again). Both
; sorted. Never a partial answer: a pin or an instance that cannot be read
; fails the command.
lcn.ctl_held_packages_result = {
  packages: [* lcn.ctl_held_package],
}

lcn.ctl_held_package = {
  package: tstr .size (1..128),
  version: tstr .size (1..128),
  pins: [* tstr .size (1..64)],
  instances: [* tstr .size (1..128)],
}

lcn.ctl_clear_pin_result = {
  module: tstr .size (1..64),
  cleared: bool,
}

lcn.ctl_revoke_auto_grants_result = {
  revoked_grants: uint32,
  instances: [* tstr .size (1..128)],
}

lcn.ctl_host_stat_entry = {
  pid: uint32,
  ? instance: tstr .size (1..128),
  ? module: tstr .size (1..64),
  rss_bytes: uint64,
  cpu_time_ms: uint64,
}

lcn.ctl_host_stats_result = {
  daemon_pid: uint32,
  hosts: [* lcn.ctl_host_stat_entry],
}

lcn.ctl_reload_trust_result = {
  previous_revision: uint64,
  revision: uint64,
  anchors: uint32,
}

lcn.ctl_reload_catalog_result = {
  storage: tstr .size (1..128),
  object: bstr .size (1..4096),
  digest: bstr .size 32,
}

lcn.ctl_reload_remote_trust_result = {
  previous_revision: uint64,
  revision: uint64,
  anchors: uint32,
  records: uint32,
}

lcn.ctl_configure_install_result = {
  module: tstr .size (1..64),
  ? host_program: tstr .size (1..64),
  ? resource_folder: tstr .size (1..4096),
  channels_set: uint32,
  permissions_applied: bool,
}

lcn.ctl_clear_install_result = {
  module: tstr .size (1..64),
  cleared: bool,
  permissions_revoked: uint32,
}

lcn.ctl_install_config_entry = {
  module: tstr .size (1..64),
  ? host_program: tstr .size (1..64),
  ? resource_folder: tstr .size (1..4096),
  host_channels: [* lcn.ctl_host_channel_spec],
}

lcn.ctl_install_config_result = {
  revision: uint64,
  entries: [* lcn.ctl_install_config_entry],
}

lcn.ctl_grant_provider_access_result = {
  consumer: tstr .size (1..128),
  provider: tstr .size (1..128),
  grants: [* tstr .size (1..128)],
}

lcn.ctl_admit_group_member_result = {
  group: tstr .size (1..128),
  module: tstr .size (1..64),
  signer: bstr .size 48,
  already_admitted: bool,
  store_revision: uint64,
  runtime_group_revision: uint64,
  restart_required: bool,
}

lcn.ctl_remove_group_member_result = {
  group: tstr .size (1..128),
  module: tstr .size (1..64),
  removed: bool,
  store_revision: uint64,
  runtime_group_revision: uint64,
  stopped_instances: [* tstr .size (1..128)],
}

lcn.ctl_stop_group_result = {
  group: tstr .size (1..128),
  stopped: [* tstr .size (1..128)],
  forced: bool,
  host_ended: bool,
  ? started_again: bool, ; with start_again alone: the member is ready
  ? not_ready: tstr .size (1..512), ; why not: no start was made, or it failed
}

lcn.ctl_host_groups_result = {
  store_revision: uint64,
  groups: [* lcn.ctl_host_group_info],
}

lcn.ctl_host_group_info = {
  name: tstr .size (1..128),
  ? program: tstr .size (1..64),
  ? bootstrap_member: tstr .size (1..128),
  allow_solo_fallback: bool,
  allow_runtime_admission: bool,
  recovery_mode: "bootstrap-only" / "bootstrap-then-serial" / "bootstrap-then-all" / "disabled",
  definition_revision: uint64,
  host_alive: bool,
  host_generation: uint64,
  ? host_pid: uint32,
  exhausted: bool,
  offline_members: uint32,
  runtime_admissions: [* lcn.ctl_host_group_admission_info],
  live_members: [* lcn.ctl_host_group_live_member],
  quarantined: [* lcn.ctl_host_group_quarantine_info],
}

lcn.ctl_host_group_admission_info = {
  module: tstr .size (1..64),
  signer: bstr .size 48,
  ? package: tstr .size (1..128),
  ? version: tstr .size (1..128),
}

lcn.ctl_host_group_live_member = {
  instance: tstr .size (1..128),
  module: tstr .size (1..64),
  state: tstr .size (1..32),
  realization_live: bool,
  pending_force: bool,
}

lcn.ctl_host_group_quarantine_info = {
  instance: tstr .size (1..128),
  module: tstr .size (1..64),
  crashes_attributed: uint32,
  quarantined_at_ms: uint64,
  reason: tstr .size (1..512),
}

lcn.ctl_clear_group_quarantine_result = {
  group: tstr .size (1..128),
  cleared: uint32,
  exhausted_reset: bool,
}

lcn.ctl_policy_show_result = {
  kind: "allow-all" / "capability-authority",
  ? source: tstr .size (1..128),
  ? policy_revision: uint64,
  ? decision_validity_ms: uint64,
  ? remote_use_decision_ttl_ms: uint64,
  rules_cbor: bstr,
}

lcn.ctl_policy_revision_result = {
  policy_revision: uint64,
}

lcn.ctl_policy_mutate_result = {
  previous_revision: uint64,
  policy_revision: uint64,
  rules: uint32,
}

; enabled: the switch now. next_start: what the next start sets it to.
lcn.ctl_open_admission_status_result = {
  enabled: bool,
  next_start: bool,
}

; response_cbor: Runtime Control's answer, verbatim. persisted: the record is
; in daemon-config.cbor.
lcn.ctl_set_exposure_result = {
  response_cbor: bstr .size (1..65536),
  persisted: bool,
}

lcn.ctl_trust_show_result = {
  trust_cbor: bstr,
}

lcn.ctl_facade_ls_result = {
  facades_cbor: bstr,
}

lcn.ctl_facade_mutate_result = {
  provider: tstr .size (1..128),
  count: uint32,
}

lcn.ctl_remote_node_ls_result = {
  nodes_cbor: bstr,
}

lcn.ctl_remote_node_mutate_result = {
  name: tstr .size (1..63),
  count: uint32,
  live_pushed: bool,
}

lcn.ctl_group_mutate_result = {
  group: tstr .size (1..128),
  runtime_group_revision: uint64,
  restart_required: bool,
}

lcn.ctl_orchestration_result = {
  orchestration_cbor: bstr,
}

lcn.ctl_count_result = {
  count: uint32,
}
```

The module's own contract (consumer-only, no configuration):

```cddl
; -- metadata --
_module = "logosctl"

; The logosctl module (Tier 4b step 4b-6; DECISIONS G296; D13(a); BOOTSTRAP
; l.389-395): a consumer-only module with no method, no event and no
; configuration. Its instance serves the owner's socket and makes each
; command's Runtime Control call through its own binding (RUNTIME
; l.173-175); logosd hands it the socket path before start. ctl.cddl is the
; socket's protocol.

; A module document declares at least one type: the module's name.
logosctl.name = "logosctl"
```

### Limits

| | |
|---|---|
| Workers | `ctl.workers`, default 4: commands in service at once; one more connection is answered `busy` |
| Idle timeout | `ctl.idle_timeout_ms`, default 30 s |
| Frame | 32 MiB each way |
| Call deadline | the shell's `--timeout` (default 65 s), at most 60 s per call |
| Listen backlog | 64 |

When the instance stops (shutdown, or a stop by the orchestrator), it stops accepting, ends the
connections that are reading, lets a command in a call get the Runtime's answer (its result, or
CANCELLED), unlinks its socket and joins its threads. A `shutdown_runtime` command is answered before
the instance stops, with the Runtime's own outcome: its call is the one call the closing does not cancel,
so the wait for it ends with that outcome or the command's deadline (I97).

## 7a. The `lcn_call` instance and its socket

`logosctl call`, `describe`, `subscribe`, `events`, `package` and `catalog` are not logosctl instance commands. They go to `lcn_call`, the CLI module: a consumer-only system instance,
`hosted_dynamic` in a Module Host of its own, that makes the calls through its own binding and routes
and writes the result to the user's terminal itself (DECISIONS G343–G350; Tier 5 plan A3, design (f)).
The shell is its launcher: it hands over its stdout, stderr and each `@FILE`, names the command, and waits
for an exit status. The data path is provider host ⇄ `lcn_call`'s host (the route's session) ⇄ the
terminal; logosd issues the routes and decides each Hello as for any consumer, and no argument, response
or event passes through logosd or the logosctl instance. Argument values pass through the launcher only
because the user typed them there.

```sh
logosctl describe shapes_module
logosctl call shapes_module reflect n=3 label=@label.txt
logosctl call shapes_module reflect --request '{"n": 3, "label": "x"}' --text
logosctl module wait shapes_module --state ready
logosctl subscribe meter_module changed --count 3
logosctl events --for 30s
```

### Composition and lifetime

- **The instance.** `lcn_call` (module `lcn_call`, both names reserved, §3), `hosted_dynamic` with
  placement `process`, no state assignment, `host-ambient` with empty constraints (§5).
- **The artifact.** The library installed with logosd, `<d>/../lib/logos-core/liblcn_call.{so,dylib}`
  (`<d>` as for the Module Host, §3), whose BLAKE3-256 is compiled into logosd at build time: a protected
  bootstrap digest (SEC l.519). `cli.artifact` overrides it; it is protected configuration like every
  other field of this file, and its id must be `lcn_call`. A logosd built without the hash and given no `cli.artifact` composes no
  `lcn_call`: `logosctl call` then exits 2, "this logosd has no CLI module (lcn_call)". A missing or
  altered file fails the start with `loader-artifact-unavailable` or `loader-artifact-integrity-failed`,
  which the launcher prints. The start log names the source logosd used.
- **A new library.** logosd lists `lcn_call` and `package_manager` in the derived configuration's
  `artifact_adoption` (DECISIONS G505): when a logosd upgrade or an override brings other bytes under
  the same id, the next start gives the retained record the new hash, keeping the instance's grants and
  the Package Manager's installed state, and logs `runtime: instance <id> adopted artifact <artifact id>
  with digest <new> in place of <old>`. Any other changed fact, a new lcn_call settings schema included,
  is refused before anything runs; an operator instance never takes a new hash this way.
- **When it runs.** `lcn_call` is not started with logosd. The first `logosctl call`, `describe`,
  `subscribe` or `events` starts it. From then on it is resumed at every start of logosd, like any
  instance with requested intent, until `logosctl module stop lcn_call` cancels that intent; the next CLI
  command starts it again. Stopping it ends no other instance and drops its routes.
- **Idle.** It does not stop itself (an [IMPL] choice, G350: a self-stop would cancel the retained intent,
  R l.1735). What expires is routes: each closes after `cli.route_idle_ms` without a call (R l.3123).
- **After a crash.** The Module Host exits when its carrier to logosd closes, so a killed logosd leaves no
  live `lcn_call` socket. The next start empties `run/` and restores `lcn_call` as `error`
  `host-terminated` (R l.3634) with its requested intent: the orchestrator's first pass resumes it, as it
  does any such instance (G289), and a command that comes first recovers it itself (Activation, below).
- **Configuration.** `lcn_call.settings`, provisioned by logosd at every start from `cli`, `remote.nodes`
  (G418) and the trust file (socket, workers, streams, idle timeouts, deployment, configured remote nodes).
  The logosctl instance may not stage, apply, change permissions of, or retire it (S8, §5).

### Activation (BCP l.389)

1. **Mechanism.** A Unix stream socket at `<session>/run/lcn_call.sock` (or in `cli.socket_dir`, owner-only
   as `ctl.socket_dir` is), 0600, bound in the instance's initialization and served only after the
   initialization returned (BCP l.393). When the socket is absent or refuses, the launcher starts
   `lcn_call` through the logosctl instance (§7): it reads the instance's record with `list_modules`, and
   - `unloaded` → `start_module`;
   - `error` with `requested` intent (`host-terminated` after an unclean end included) →
     `recover_module` at the record's execution revision; `error` with any other intent →
     `start_module` (R l.3512; recovery would be refused, R l.3403);
   - `loaded` or `stopping` → wait; `ready` → the socket again;
   - `NOT_READY` (a cleanup not yet resolved, R l.578) or the error arm `stale-revision` (R l.1819) → read
     again; any other error → exit 4;
   - an attempt the launcher's own request began that ended in `error` → exit 4 with its classification.

   It backs off from 20 to 500 ms, acting again whenever the record is `unloaded` or `error` again, until
   `--timeout`, then exits 2 naming the last state it read. It does not depend on when `start_module`
   answers: it waits for the socket.
2. **Admission.** As §7: the peer's uid on accept, another uid closed with nothing written and logged at
   most once a second; the launcher checks the listener's uid before it sends anything, descriptors
   included.
3. **Selection.** The socket reaches exactly one instance, `lcn_call`, fixed by composition. The launcher
   selects nothing: the start and recovery run under the logosctl instance's own authority (S3) and name
   the exact instance (BCP l.391-392).
4. **Presentation handoff.** At initialization, the settings above. Per command, the terminal's
   descriptors and the output format (BCP l.524-526). Nothing that authenticates crosses: no binding,
   ticket or Runtime descriptor. The peer's uid and pid are requester provenance, in `lcn_call`'s log line
   only (BCP l.387).
5. **Failure behaviour.** The exit codes below.

### The wire format `logos-core-nim.cli.v1`

BCP l.395 assigns no encoding; this one is logos-core-nim's, in `logos_daemon/cli/cli.cddl`. Frames are
§7's: a 4-byte big-endian length, one deterministic-CBOR value. A connection carries one command.

```cddl
; logos-core-nim.cli.v1: the protocol between the logosctl launcher and the
; lcn_call instance's socket (Tier 5 step N-2; DECISIONS G344; BOOTSTRAP
; l.389-395). BOOTSTRAP assigns no interoperable activation encoding or
; terminal protocol, so this one is the implementation's own; docs/DAEMON.md
; §7a documents it.
;
; A frame is a 4-byte big-endian length, then one Logos deterministic-CBOR
; value. A connection carries one command: the launcher sends one
; lcn.cli_request, with its descriptors attached to the frame's first byte as
; SCM_RIGHTS ancillary data, in the order its fds list names them; lcn_call
; answers accepted once it has taken the command, then done with the exit
; status, or refused instead of both. lcn_call writes everything the user reads
; to the passed descriptors itself; a reply carries no payload, argument or
; provider text. The launcher cancels by shutting down its write side. (Names
; ending in _request or _response are callable rules, INTERFACE §1.3; the
; request here is lcn.cli_message.)

; Lists are [* ...] (G10: no other occurrence); lcn_call checks the limits the
; comments give.
lcn.cli_message = {
  protocol: "logos-core-nim.cli.v1",
  ? target: lcn.cli_node_name,
  output: lcn.cli_output,
  fds: [* lcn.cli_fd_role],
  ? deadline_ms: uint32,
  command: lcn.cli_command,
}

; The target node's name: "local" is this Runtime (G347); absent, lcn_call's
; default, "local" in N-2. lcn_call checks the name's syntax,
; [a-z][a-z0-9_-]*.
lcn.cli_node_name = tstr .size (1..63)

lcn.cli_output = "json" / "text"

; 2 to 16 descriptors: the first two are always stdout and stderr; each file is
; the content of one @FILE argument (@- passes the launcher's stdin).
lcn.cli_fd_role = "stdout" / "stderr" / "file"

lcn.cli_command =
  lcn.cli_call_command / lcn.cli_describe_command /
  lcn.cli_subscribe_command / lcn.cli_events_command / lcn.cli_rc_command /
  lcn.cli_package_command / lcn.cli_catalog_command / lcn.cli_grant_command /
  lcn.cli_grant_scopes_command / lcn.cli_grant_revoke_command /
  lcn.cli_grant_list_command / lcn.cli_grant_get_command /
  lcn.cli_audit_query_command / lcn.cli_sync_nodes_command

; A provider: the instance or provider id of a module (instance and provider
; are exclusive), and the contract to use, an implemented interface or earlier
; contract by its root. Absent, a method or event selects the contract that
; defines it, the primary contract or an implemented interface.
lcn.cli_provider = {
  module: tstr .size (1..64),
  ? instance: tstr .size (1..128),
  ? provider: tstr .size (1..128),
  ? contract: bstr .size 32,
}

; One call (D26: named arguments only). args (at most 256) and json are
; exclusive; json is one JSON object, the whole request.
lcn.cli_call_command = {
  op: "call",
  provider: lcn.cli_provider,
  method: tstr .size (1..128),
  ? args: [* lcn.cli_arg],
  ? json: tstr .size (1..1048576),
}

; key=value, or key=@FILE: fd indexes the message's fds, a "file" role.
lcn.cli_arg = lcn.cli_text_arg / lcn.cli_file_arg

lcn.cli_text_arg = {
  kind: "text",
  name: tstr .size (1..128),
  value: tstr .size (0..65536),
}

lcn.cli_file_arg = {
  kind: "file",
  name: tstr .size (1..128),
  fd: uint8,
}

lcn.cli_describe_command = {
  op: "describe",
  provider: lcn.cli_provider,
}

; A stream ends at count events, after for_ms, at the launcher's EOF, or when
; lcn_call ends it (G349).
lcn.cli_subscribe_command = {
  op: "subscribe",
  provider: lcn.cli_provider,
  event: tstr .size (1..128),
  ? count: uint32,
  ? for_ms: uint32,
}

; The target Runtime's own Runtime Control events; names (1 to 16) absent:
; the default set, the three the events rule grants (G346).
lcn.cli_events_command = {
  op: "events",
  ? names: [* tstr .size (1..128)],
  ? count: uint32,
  ? for_ms: uint32,
}

; Runtime Control at a named node, through lcn_call's binding for it (RUNTIME
; l.229; G347): reserved for Tier 5 step 5-7a, refused until then. params is
; the method's deterministic-CBOR request.
lcn.cli_rc_command = {
  op: "rc",
  method: tstr .size (1..64),
  params: bstr .size (0..1048576),
}

; The Package Manager's methods (PACKAGE MANAGER §15; Tier 5 step 5-6b-3;
; DECISIONS G503), on the composed logos_package_manager instance through
; lcn_call's routes. action names the method: list (list_installed_packages,
; every page), inspect (inspect_package), install, remove and update (their
; *_package methods; progress follows operation_progress), handoff
; (get_runtime_handoff for module), and watch (watch_installed_packages and
; installed_packages_changed: a stream, ended as subscribe's is). package and
; version name a package, or filter list; to is update's target version. The
; bounds are the Package Manager's (PM §4, §15); its own rules check every
; value again.
lcn.cli_package_command = {
  op: "package",
  action: lcn.cli_package_action,
  ? package: tstr .size (1..128),
  ? version: tstr .size (1..128),
  ? to: tstr .size (1..128),
  ? module: tstr .size (1..64),
  ? progress: bool,
  ? count: uint32,
  ? for_ms: uint32,
}

lcn.cli_package_action =
  "list" / "inspect" / "install" / "remove" / "update" / "handoff" / "watch"

; The Package Manager's catalog (list_packages, every page), package a
; filter.
lcn.cli_catalog_command = {
  op: "catalog",
  action: "list",
  ? package: tstr .size (1..128),
}

; Capability Authority grant issuance (Step 5-8 Option 2; S15), on the composed
; logos_capability_authority instance through lcn_call's route. contract is a
; 32-byte schema root; actions are provider-access actions; providers are local
; instance ids or provider ids; methods / publish_events / subscribe_events are
; 32-byte declaration roots; expires_in_ms is relative to issue time.
lcn.cli_grant_command = {
  op: "grant",
  action: "issue",
  target_instance: tstr .size (1..128),
  contract: bstr .size 32,
  actions: [* lcn.cli_grant_action],
  ? providers: [* tstr .size (1..128)],
  ? methods: [* bstr .size 32],
  ? publish_events: [* bstr .size 32],
  ? subscribe_events: [* bstr .size 32],
  ? expires_in_ms: uint64,
}

; Generic Capability Authority grant issuance supporting all 6 non-admission
; scope kinds (provider-access, runtime-control, module-execution, remote-trust,
; remote-use, permission; admission strictly rejected per SPEC CA §3.6 l.472).
; scopes_cbor is a deterministic-CBOR array of logos.capability_authority.scope
; values (with provider instance names optionally resolved by lcn_call).
lcn.cli_grant_scopes_command = {
  op: "grant",
  action: "issue-scopes",
  target_instance: tstr .size (1..128),
  scopes_cbor: bstr .size (1..1048576),
  ? expires_in_ms: uint64,
}

; Capability Authority grant revocation (revoke_grant), on the same route. The
; operator's own revoke policy rules decide it (DECISIONS G728).
lcn.cli_grant_revoke_command = {
  op: "grant",
  action: "revoke",
  grant_id: tstr .size (1..128),
}

; [RDC-F6] Capability Authority grant listing (list_grants) and lookup
; (get_grant), gated by operator inspect policy rules.
lcn.cli_grant_list_command = {
  op: "grant",
  action: "list",
  ? target_instance: tstr .size (1..128),
  ? status: "active" / "expired" / "revoked",
  ? limit: uint16,
}

lcn.cli_grant_get_command = {
  op: "grant",
  action: "get",
  grant_id: tstr .size (1..128),
}

; [RDC-F6] Capability Authority audit query (query_audit), gated by operator
; inspect policy rules.
lcn.cli_audit_query_command = {
  op: "audit",
  action: "query",
  ? record_consumer: tstr .size (1..128),
  ? target_instance: tstr .size (1..128),
  ? decision_id: tstr .size (1..128),
  ? grant_id: tstr .size (1..128),
  ? operation: tstr .size (1..32),
  ? since: uint64,
  ? until: uint64,
  ? limit: uint32,
}

; Live remote node synchronization pushed by logosd to lcn_call's NodeTable.
lcn.cli_sync_nodes_command = {
  op: "sync-nodes",
  nodes_cbor: bstr .size (1..1048576),
}

lcn.cli_grant_action =
  "discover" / "establish-route" / "renew-route" / "call" / "publish-event" /
  "subscribe-event"

lcn.cli_reply = {
  protocol: "logos-core-nim.cli.v1",
  outcome: lcn.cli_outcome,
}

lcn.cli_outcome = lcn.cli_accepted / lcn.cli_done / lcn.cli_refused

lcn.cli_accepted = { status: "accepted" }

; The launcher's exit status (G349).
lcn.cli_done = { status: "done", exit: uint8 }

; A frame or a command lcn_call refuses before taking it; the connection is
; closed after it and every descriptor that arrived is closed.
lcn.cli_refused = {
  status: "refused",
  reason: "protocol" / "too-large" / "busy" / "closing",
  ? message: tstr .size (0..512),
}
```


- The launcher sends one `lcn.cli_message`: `protocol`, an optional `target` node (absent: `local`, this
  Runtime; or a name from `remote.nodes`, lazily bound with `connect_remote` and released before destroy),
  `output` (`json` or `text`), `fds` naming each descriptor's role (`stdout`, `stderr`, then one
  `file` per `@FILE`), an optional `deadline_ms`, and the `command`: `call` (provider, method, `args` or
  `json`), `describe` (provider), `subscribe` and `events` (Streams, below; `events --node NAME` subscribes
  to remote Runtime Control events over `connect_remote`, G413 lifted), or `rc` (enabled on configured
  remote node bindings; refused on `local`). A provider is a module, an optional `instance` or `provider`
  selector (mutually exclusive; `--provider P` targets a remote-module facade or disambiguates when multiple
  records share a module name), and an optional `contract` root that selects any of its exact contract views
  (primary, implemented interface or extended view). Absent, the name of the method or event selects:
  the primary contract if that defines it, else the implemented interface that does ("Which contract",
  below). For a `remote-transport` facade record that is started but not yet refreshed (or whose
  reflected state exceeded `facade_freshness_ms`), `lcn_call` does not abort early on `state != ready`
  and triggers consumer-attributed facade refresh via `establish_route` (or follows continuations via
  `hops.nim` on `--node NAME`) before reading the call surface. On a remote node, continuations from
  `establish_route` are followed through `hops.nim` over configured node addresses only (at most 4 hops,
  cycle-checked, own Runtime refused) for both `call` and `subscribe`.
- On POSIX, the descriptors travel as `SCM_RIGHTS` on the frame's first byte, at most 16. `lcn_call` makes them
  close-on-exec at once, closes every one it received when it refuses a frame, and closes them all when
  the command ends, before it answers, so a reader of a pipe sees its end. On Windows (where AF_UNIX
  does not carry `SCM_RIGHTS`), after `accepted` the authenticated `lcn_call.sock` carries framed I/O
  messages (`stdout`, `stderr`, `reply`, and lazy `pull-file` chunks for `@FILE`/`@-` with immediate
  buffer wiping on both ends), preserving marked-payload erasure and Ctrl+C cancellation (`SD_SEND`).
  The launcher writes the output to its own stdout and acknowledges each chunk once it is written; at
  most two are unacknowledged. `lcn_call` answers `done` only when every chunk is acknowledged, or the
  launcher says that its reader closed, so what a pipe gets and the exit status are the POSIX ones however
  slow its reader is. A stdout that cannot be written (a full disk) ends the command with 2.
- `lcn_call` answers `accepted` once it has taken the command, then one `done` with the exit status; or
  `refused` (`protocol`, `too-large`, `busy` or `closing`, with a message) instead of both. A reply
  carries no payload, argument or provider text.
- **Cancel = half-close.** On SIGINT or SIGTERM the launcher shuts down its write side; `lcn_call` cancels
  the call in flight, writes nothing more and answers `done` with 130. A second signal ends the launcher
  at once. A launcher that disappears is the same end of input.

### Arguments and output (G349)

- **Arguments** are named only (D26): `NAME=VALUE` for a scalar field of the request, `NAME=@FILE` (or
  `@-` for stdin) for one read from the passed descriptor, or `--request '{…}'` for the whole request as
  JSON (structured fields, unions, arrays). Values are typed from the method's request rule: integers in
  decimal, `true`/`false`, text as given, byte strings as hex, a text-literal choice as its text. From
  `@FILE`, a text or byte string is the file's bytes as they are (text must be UTF-8), and any other kind
  is the file's text less exactly one trailing newline (`echo 3 > n`); in a union each alternative reads
  the file by its own rule, so `12` and a newline is refused for `uint32 / tstr` as ambiguous. A file is
  read up to 16 MiB, or up to its field's `.size` bound and one byte more, and refused past either. An unknown field, a structured field
  given as `NAME=VALUE`, a value that a union's alternatives read differently, and a float are refused
  (exit 1) with the field's name and the request's fields. The value is checked against the request rule
  before it is sent; the provider's host checks it again.
- **Output** follows §7's rule (JSON when stdout is not a terminal; `--json`, `--text`): the logosctl
  envelope with the response rendered as G89 writes values, or the response in diagnostic notation. Text
  a provider supplied (an error message or detail) is labelled "(declared)" and has control characters
  replaced. Every output carries the `NON-PRODUCTION deployment` line when the switch is on.
- **Marked methods** (a request or response with a marked field; G349's N-2d amendment, INTERFACE §1.4.1)
  are called on a local non-facade provider only: a call to a marked method through a remote node or a
  `remote-transport` facade is refused locally (exit 1 naming the method) before any file is read. A marked request takes each field from a file, `NAME=@FILE` or
  `NAME=@-`: a `NAME=VALUE` or `--request` for one is refused before anything is read (exit 1), since a
  value on the command line is in the shell's history and in the process's arguments, which nothing
  erases; do not type a secret there even so. A structured field of a marked request cannot be given
  yet (there is no `--request @FILE`). A marked response is written to stdout only, as any response, and
  never to a failure or the log. The launcher and `lcn_call` erase every copy they make of a marked
  request, response, or provider-supplied failure message and detail (`present.failed` marked-aware),
  whatever the outcome: a refusal, a provider's failure, a cancel, a reader that
  closed stdout. Their messages name the field and the request's fields, never a value: a type error
  says the file does not read as the field's type, and a size error states the length. A marked method
  is refused (exit 1) on another node (a remote path has no erasure promise, INTERFACE l.373) and by a
  refc build of `lcn_call` (G277). `@-` on a terminal echoes what is typed, and the newline that ends it
  is part of a text or byte value (use `printf %s`, or a file without one). Text a provider puts in its
  own failure is its own and is shown "(declared)": a provider that quotes a secret there discloses it
  (CONFORMANCE.md).
- **Which contract** (DECISIONS G1425). A route carries the methods and events that its selected contract
  defines, and none of an interface which that contract implements (RUNTIME l.411-420, l.878-886). So
  `call` and `subscribe` select by the name: the module's primary contract, else the interface that defines
  it. No two exposed methods of a module share a name (INTERFACE §1.4); a short event name that two contracts
  share is refused with both. With `--contract` only the named contract's names count, and the refusal of
  another says which contract has it. The rules are read for the contract selected: a `NOT_AUTHORISED` for an
  interface that a name selected adds "the route was to the interface NAMESPACE, ROOT, which defines NAME".
- **`describe`** lists the provider's contract views (primary, interfaces, extended views) with their
  roots, the roots its module record carries, and the selected contract's methods (request fields and
  response rule) and events. Without `--contract` it also lists those of the implemented interfaces, since
  `call` and `subscribe` reach them by name: each has its contract in JSON, and `[interface NAMESPACE]` after
  it in text.
- **`module wait MODULE [--instance I | --provider P] [--state S]`** is a logosctl instance command: it polls
  `get_readiness` (100 ms, backing off to 1 s) until the state is `S` (default `ready`; exit 0), the
  target is in `error` (exit 4, with its failure), or `--timeout` (exit 2, naming the last state).
  `module ls|list`, `module status|readiness`, and `module start|stop` likewise accept `--provider P` for
  remote-module facades and render facade records without `instance` or `execution` (showing `mode:
  remote-transport`, `provider`, `remote`, `state` and NL-07 `failure`).

### Exit codes

| Exit | Meaning |
|---|---|
| 0 | done |
| 1 | refused before anything was called: usage, an unknown node, module, method or event, invalid arguments, a marked value on the command line, a marked method on another node, a refused frame |
| 2 | no daemon, `lcn_call` not reachable or not started before `--timeout`, busy or closing past it, or **the outcome unknown**: a `TRANSPORT_ERROR`, `TIMEOUT` or a `CANCELLED` nobody asked for after the call was sent, or a lost `done`. The provider may have run the call. |
| 4 | a Runtime Control failure: `NOT_AUTHORISED`, `NOT_READY`, an error arm, a continuation fault, with code and message |
| 5 | the provider's error channel answered the call (`METHOD_NOT_FOUND`, `INVALID_PARAMS`, `MODULE_ERROR`): the code and the provider's declared text; for `package` and `catalog`, also the Package Manager's error arm (below) |
| 6 | a stream `lcn_call` or the Runtime ended: the route, its session or the subscription ended, the terminal did not keep up, or `lcn_call` is stopping (Streams, below) |
| 130 | interrupted |

**One retry.** A call whose `prepare_call` failed (nothing was submitted), or that completed `NOT_READY`
or `NOT_AUTHORISED` (refused before the provider ran it), is retried once on a new route, within what
remains of the deadline. A `TRANSPORT_ERROR`, `TIMEOUT` or `CANCELLED` after submission is never retried:
the call may have run. A route whose handle has ended is never used again.

### Grants

The system rules give `lcn_call` the Runtime Control methods it needs and the three events `events`
follows (S6, the events rule, §5); of the providers they grant it only the Package Manager (S14; "Package
and catalog commands", below). To call another provider, an operator rule
allows `discover` on **every exact contract view** of that provider (`describe_provider` answers all of
them or nothing; R l.413-416, l.428, l.90-91), and `establish-route`, `renew-route` and `call` (or
`subscribe-event`) on the contract called (R l.1642):

```cbor-diag
{
  "kind": "allow",
  "subject": {"instances": ["lcn_call"]},
  "scopes": [
    {
      "kind": "provider-access",
      "contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "schema_root": h'<the root logosctl describe prints>',
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256"
      },
      "actions": ["discover", "establish-route", "renew-route", "call"]
    }
  ]
}
```

with one more `discover` scope for each other contract view of the provider; `logosctl describe`
prints the roots. To call the methods of an interface that the module implements, or to follow its events,
add the same scope with the interface's root: the scope on the module's own contract does not cover them
(§5, "Interfaces"). Where the Runtime answers `NOT_AUTHORISED`, the launcher prints that code and the
Runtime's message, with the interface when the name selected one; it guesses no reason. Every process of
logosd's user can use `lcn_call` with all of
these grants, as with the logosctl instance (§7): grant it what the session's user may call.

**Example: a payload module** (`blockchain_module`; [DEPLOYMENT.md](DEPLOYMENT.md) §26; DECISIONS
G424, G469, G476). It calls no other module, and `report_failure` needs no grant. Its module record
names contract v3's root as `primary_contract`, v1's and v2's under `extends`, and `lcn.metrics_source`'s
under `implements`; the Runtime compares the sets exactly (G393), so with one missing the start ends
`initialization-failed`. `contracts/roots` in the module's repository holds the three contract roots. The
rules it needs are two. The first is the rule above for `lcn_call`, with `subscribe-event` added, with one
scope on each of the four roots (v3's, v2's, v1's and `lcn.metrics_source`'s): the Runtime describes a
provider only if each of its contracts may be discovered, so with one missing every call is
`NOT_AUTHORISED`. With it `logosctl call`, `describe` and `subscribe` reach the module, on v3 or
`lcn.metrics_source` by the name and on an earlier view with `--contract <its root>`. A rule that narrows
`access.methods` names the methods of the module's policy classes the session's user may call (the
module's `policy-classes.json`); its `spend`, `keys` and `pow-mining` classes are for local subjects only.
The second allows the `blockchain_module` instance its own `publish-event` on v3's root; without it every
`chain_progress_event`, `new_block_event` and `lib_event` is skipped (Streams). Its permission
settings must hold the profile's minimum, `logos-core-nim.host-ambient` with the empty constraints. With
no `permissions.initial` entry for the module, logosd writes that entry itself ("Permission settings"
above; G294), so the entry is optional. An entry that is present but lacks host-ambient refuses the start
`NOT_AUTHORISED` (`authority-denied`; DECISIONS G110; [PERMISSIONS.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PERMISSIONS.md), "Admission and
the snapshot").

### Streams (G349)

- **`subscribe MODULE EVENT [--count N] [--for DURATION] [--instance I] [--contract ROOT]`**: one event
  the provider declares, named by its identifier (`meter.changed_event`), without its namespace
  (`changed_event`), or without the `_event` suffix too (`changed`); an unknown or ambiguous name is
  refused (1) with the provider's events. `lcn_call` establishes a route whose access names that event
  only (`subscribe_events: [root]`), so the grant needs `establish-route` and `subscribe-event` on the
  contract (Grants), then subscribes on it. A refused subscription writes nothing but the failure (4).
  Each delivery also needs the provider's own `publish-event` on that contract (CA l.244-247), an
  operator rule naming the provider's instance, as S1 does for the Capability Authority. For the event of
  an interface that is `publish-event` on the interface's root. Without it
  every publication is skipped: the stream stays open and sees nothing.
- **`events [NAME]... [--count N] [--for DURATION]`**: this Runtime's Runtime Control events, on
  `lcn_call`'s own binding. NAME as above (`module_state_changed`,
  `logos.runtime_control.module_state_changed_event`), at most 16; none names the events rule's three
  (§5). Another Runtime Control event is `NOT_AUTHORISED` (4): S7 denies it, and a deny wins over any
  operator rule.
- **Output.** One line per event, written as it arrives: JSON `{"event": ID, "data": VALUE}`, VALUE as
  G89 renders a response, or with `--text` `ID VALUE` in diagnostic notation. A stream that fails after
  its events adds the failure: one envelope line on stdout in JSON, `logosctl: CODE: message` on stderr
  in text.
- **Its end.** `--count` events written, or `--for` elapsed (milliseconds, or a number with `ms`, `s`, `m`
  or `h`; 1 ms to 49 days): 0. The launcher's EOF, at SIGINT or SIGTERM: 130. Exit 6, after the events it
  had, when `lcn_call` or the Runtime ends it:
  - "the route ended: the provider is not ready" (`NOT_READY`): the provider stopped, or `lcn_call`
    is stopping and the Runtime ended its routes before `lcn_call` ended the stream itself;
  - "the route's session ended; run the command again" (`NOT_AUTHORISED`): below;
  - "the subscription ended: authority to receive the event ended" (`NOT_AUTHORISED`): the authority
    no longer allows a delivery, such as after a revoked grant (T l.753; IF l.1472-1485);
  - "the terminal did not keep up; the stream ended": below;
  - "lcn_call is stopping; the stream ended": `module stop lcn_call`, or logosd's stop, for an `events`
    stream, or a `subscribe` stream whose route had not ended yet.
- **One route session.** A subscription stays on the route it was made on and ends with that route's
  session: the decision's validity, one hour by default ([AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md)). A
  renewal does not extend a session (R l.3337-3338).
- **A terminal that does not keep up.** `lcn_call` copies each event into a queue of 1024 events or 16
  MiB; when it is full, the stream ends (6) rather than lose events silently. The message goes to stderr
  whatever the output (in JSON, its envelope), since stdout waits for the same reader; `lcn_call` waits
  at most a second for room there.

### Package and catalog commands (G503)

`logosctl package` and `logosctl catalog` call the Package Manager logosd composes (§3) through
`lcn_call`, on S14's grants (§5). `lcn_call` types each request from the contract the Package Manager
describes, as `call` does (it imports none of the Package Manager's types), and checks it before
sending: a value past a bound or a missing name is refused (1) with the request's fields.

| Command | Method | Text output |
|---|---|---|
| `catalog list [PACKAGE]` | `list_packages`, every page | `NAME VERSION (KIND)` per entry, or `the catalog lists no packages` |
| `package list [PACKAGE]` | `list_installed_packages`, every page | `NAME VERSION` per record, or `no packages installed` |
| `package inspect PACKAGE [VERSION]` | `inspect_package` | the inspection, in diagnostic notation |
| `package install PACKAGE [VERSION] [--progress]` | `install_package` | `installed NAME VERSION` |
| `package remove PACKAGE VERSION [--progress] [--even-if-held]` | `remove_package` | `NAME VERSION is not installed` |
| `package update PACKAGE VERSION [--to VERSION] [--progress] [--even-if-held]` | `update_package` | `installed NAME VERSION` |
| `package handoff PACKAGE VERSION MODULE` | `get_runtime_handoff` | the handoff, in diagnostic notation |
| `package watch [--count N] [--for DURATION]` | `watch_installed_packages`, with lists | a line at its start and at each change |

In JSON the envelope's `result` is the response; a list's is `{"packages": [...]}` with every page's
items. `package watch` writes `{"installed": [{"package": NAME, "version": VERSION}, ...]}` per line,
`installed: NAME VERSION, ...` in text.

[G1034] Before `package remove` and `package update`, the shell asks logosd's `held-packages` (§7c) and
refuses a version a durable package pin or an instance's retained selection names (exit 4, code
`held`), since what selects it would fail at its next start; `--even-if-held` skips the check, and
logosd must be running for it. The flag is refused on any other command.

- **Pages.** A list reads every page, in order. When the Package Manager no longer holds the listing
  (`invalid-request` for its cursor: a commit or a catalog change between two pages), the listing starts
  over, at most 3 times; then it fails (5) saying the list kept changing. So that a start over writes
  nothing twice, `lcn_call` collects a list whole before it writes anything: what it holds is the
  installed set, or the catalog's entries, all at once.
- **`lcn_call`'s own bounds.** The Package Manager serves a reader at most 2 page calls (list pages and
  handoffs) and 4 watches in flight, 8 and 16 in all (PACKAGE-MANAGER.md §15), and every logosctl
  command is the one caller `lcn_call`. So `lcn_call` holds a third page call, or a fifth watch, until
  one of its own ends, rather than send it to be refused; a held call past `--timeout` ends (2) with
  nothing sent. A fifth watch says on stderr that it waits (`notice: lcn_call has 4 watches open: this
  one waits for one of them to end`; in JSON `{"notice": ...}`), and its `--for` bounds the wait: past
  it, it ends (2) with nothing sent. It cannot see the other readers' calls.
- **A refusal (`PM §15`; `D33`).** A reader's method returns the `package_error` arm `{"code": "denied"}`
  (omitting `message`, retiring `[G498]` `MODULE_ERROR`) when the caller is not in `package_manager.readers`
  after request validation (`limit: 0` fails `invalid-request` before authorization, and unauthorized
  `inspect_package` on an absent package fails `denied`). `MODULE_ERROR` with no message remains for query
  bounds (8 page calls or 16 watches in all) or internal failure; `lcn_call` reports `PmRefusal` (exit 5)
  for that case. The log has one line naming the caller, the method and the cause, limited as the next item
  says.
- **The Package Manager's lines a caller can repeat.** Its lines for a refused call, a watch, a call the
  Runtime cancels and a reader's handoff that fails are limited for each caller and kind of line, in a
  window of a minute from the kind's first line: a refusal is written once a window, and the other lines 8
  times (a watch admitted, cancelled by the Runtime or ended; an operation or a handoff cancelled by the
  Runtime; a reader's handoff that failed).
  The rest are counted, and the kind's first line after the window carries the count (`… (12 more like it
  since its last line)`); counts not written yet are written as the Package Manager stops. It holds at
  most 1024 kinds: past that, with none whose window has passed, a line of a new kind is counted into one
  line for all callers ("lines of a new kind are counted, not written: 1024 kinds of line are held"),
  written at most once a minute. An operation's own lines are not limited: at most one end line for each
  `inspect_package`, `install_package`, `remove_package` or `update_package`, and its limit or fault
  lines; so a module allowed to call those methods writes the log at the rate of its operations. Neither
  is a reader's list's detail line when the installed state cannot be read (G495). A hosted module's own
  stderr reaches this log unfiltered in any case.
- **Package errors.** The Package Manager's error arm (`package-not-installed`, `package-in-use`, …; PM
  §14) is exit 5 with its code and its declared text.
- **Remove.** `remove_package` succeeds with `{}` whether or not the package was installed (PM §15
  l.1693-1699), so `lcn_call` cannot tell the two apart. `package remove` prints what is true after
  either, `NAME VERSION is not installed`, and exits 0.
- **Progress.** With `--progress`, `lcn_call` subscribes to `operation_progress`, then sends the
  operation with a fresh `progress_key`, and writes each publication for that key as it comes: on
  stderr in either format, since stdout carries the one result (`progress: fetching 1024 of 34497
  bytes`; in JSON `{"progress": {"phase": ..., "bytes_completed": ..., "bytes_total": ...}}`). The
  Package Manager publishes it in the operation's own scope, which reaches only the session that carried
  the request (TRANSPORT §5.2), so the subscription and the call share one route, whose access names
  both. A pending publication is replaced by the next and the last is dropped at the answer, so not
  every phase is shown. A progress stream that ends only stops the lines (PKG-0573): the outcome is the
  call's, and a cancel, a timeout or a lost route after sending is exit 2, the outcome unknown, never a
  rollback. Progress is a reader's: for another caller the operation runs with no lines.
- **The watch.** A hint only says to look again, and a submitted watch proves no observation boundary
  (PKG-0554), so `lcn_call` lists the installed packages when the watch starts, after each hint, every
  30 s, and after a lost watch, which it makes again (PKG-0555); it writes a line when the list differs
  from the last one it wrote. The hints come in the watch's own scope, so, as for progress, the watch and
  its subscription share a route, and both end with that route's session ("One route session", above).
- **A lost watch.** A watch that ended, whose route or hints were lost, or whose Package Manager stopped
  or restarts (`NOT_READY`, a transport failure, a timeout, a cancel nobody asked for) is made again, on
  the provider looked up again, every second for up to 30 s from the loss, and lists once it is. Each
  loss writes one notice on stderr (`notice: the watch on the Package Manager was lost (…); it is made
  again for up to 30 s`; in JSON `{"notice": ...}`). A Package Manager that is back within the 30 s
  goes on being watched; one that is not ends the watch with the last failure.
- **Its end.** As `subscribe`'s: `--count` lines or `--for` (0), the launcher's EOF (130), or a failure:
  a refusal or a package error (5), a list that failed with anything else, a watch not made again within
  30 s of its loss, or a failure before the watch was first made, as for `package list`. A watch counts
  as a stream (`cli.streams`).
- **Who can.** S14 includes the operations: every process of logosd's user can install, update and
  remove packages through `lcn_call`, as it can stop modules through the logosctl instance (§7). Keep
  the session directory to the users who may.

### Grants & Audit (`logosctl grant ...`, `logosctl audit query`, `RDC-F6`)

`logosctl grant issue --target INSTANCE [--scope provider-access|runtime-control|module-execution|remote-trust|remote-use] ... [--expires-in DURATION]`
routes through `lcn_call` to `logos_capability_authority.issue_grant` on `authority`, permitted by
system rule S15 (§5). A grant of a start names the module's permissions beside it (`--scope module-execution
--action start --permission NAME…`): the authority allows a start only by one rule or grant that holds both,
so there is no `--scope permission` (DECISIONS G1386). `--contract` accepts raw 64-hex
commitments or `@FILE.lcnbd`/`@FILE.cddl`, and `--method`/`--publish-event`/`--subscribe-event` accept
either method/event names (resolved from the contract document) or 64-hex roots. `--admission` /
`--scope admission` is strictly refused with `INVALID_PARAMS` (CA §3.6 l.472).
A grant without `--provider`, `--method`, an event option or a target holds every one of them, and
one without `--expires-in` never expires; the answer says so (`notes`; `note:` lines in text).
`logosctl grant ls|list [--target INSTANCE]`, `logosctl grant get GRANT_ID`, and
`logosctl audit query [--consumer INSTANCE] [--kind KIND] [--from MS] [--to MS] [--limit N]`
route through `lcn_call` under S15 (`list_grants`, `get_grant`, `query_audit`), subject to operator
`inspect` rules (zero disclosure without one). Actual grant issuance remains strictly gated by the
operator's `issue` policy rules. A denial or error arm exits 5 with the Capability Authority's code.

### Grant revocation (`logosctl grant revoke GRANT_ID`, DECISIONS G728)

`logosctl grant revoke GRANT_ID` calls `revoke_grant` on `authority` the same way, under S15. It revokes
one grant: an issued one (`grant issue` prints its id) or an automatic one (the log and
`state/package-auto-grants.cbor` have the ids; above, "Option 2 protected auto-grants"), of a retired
instance too. The operator's offline `revoke` policy rules decide it, for example:

```text
{"kind": "revoke", "subject": {"instances": ["lcn_call"]}, "targets": {"packages": ["example.counter"]}}
```

`targets` is matched with the facts of the grant's target as they were at issuance. `"issued"` covers only
what `lcn_call` issued itself, so never an automatic grant, which the protected policy issues. Grant 2's
target is `lcn_call`: a rule for it names `{"instances": ["lcn_call"]}`. With no rule that covers the
grant the answer is `grant-not-found`, or `not-authorised` when an `inspect` rule shows it (CA l.806,
l.1435); an error exits 5 with the code. Revoking a revoked grant answers the same record again.

### Limits

| | |
|---|---|
| Workers | `cli.workers` (1–32, default 8): one-shot commands in service at once; one more is refused `busy` and retried until `--timeout` |
| Streams | `cli.streams` (1–64, default 8): subscriptions and event streams at once |
| Stream queue | 1024 events or 16 MiB per stream; `events` names at most 16 |
| Idle timeout | `cli.idle_timeout_ms` (100–600000, default 30 s): a connection without a complete request |
| Route idle | `cli.route_idle_ms` (1000–86400000, default 10 min) |
| Request frame | 1 MiB of argument text and 128 KiB for the rest; larger values as `@FILE` |
| Descriptors | 16: stdout, stderr and 14 `@FILE` |
| Call deadline | the shell's `--timeout` (default 65 s), what remains of it after activation |
| Hops | 4 continuations on one call (remote nodes, Tier 5 step 5-7a) |
| Listen backlog | 64 |

## 7b. logosd's own online commands on `logosctl.sock`

Besides one Runtime Control call per command (§7), the `logosctl` instance serves logosd's own commands
(`daemon-info` and `set-package-pin` there).

- **Online `logosctl.sock` extensions (DECISIONS G979, G966, the owner's O-BC1):**
  - `revoke-auto-grants`: revokes persisted Option 2 protected grants (`state/package-auto-grants.cbor`)
    via `runtimeRevokeProtectedGrant` (`CAP-0155`) on package uninstall (including both consumer-side and
    provider-side cross-package grants while preserving unrelated grants).
  - `grant-provider-access` (`logosctl module grant-provider CONSUMER PROVIDER [--describe-provider] [--action ACT]... [--contract HEX]...`; `[IMPL]` under `[SPEC CA §8.1 l.688]`):
    owner-authenticated issuance of a protected grant (`Authority.issueProtected`) letting one local,
    non-reserved, package-backed instance (`consumer`) route to and call another (`provider`). Both
    instances must hold verified (`resolved == true`) package handoffs and must not be reserved, system
    or `daemon-config` modules, nor modules whose runtime pin a rule of `policy.rules` refuses (`G1461`, §7), and `consumer != provider`; if `provider`'s
    module pin carries `expected_manifest_root`, the provider's verified manifest commitment must match
    before any grant is issued. Contract commitments are derived strictly from `provider`'s verified
    handoff (optionally filtered by a non-empty `contracts` subset); `actions` defaults to
    `["discover", "establish-route", "renew-route", "call", "subscribe-event"]` (never `publish-event`,
    with `discover` untargeted per `[I148]` and the remaining actions bound strictly to `provider`).
    The grant always includes untargeted Runtime Control `{close_route, establish_route, renew_route}`
    on `consumer` and, when `describe_provider: true`, targeted `describe_provider` on `provider` (never
    `list_modules`). Issued grants are appended (never overwriting prior grants) to `consumer`'s list in
    `state/package-auto-grants.cbor` and dual-indexed in `provider_grants`, making identical replays
    idempotent and letting `revoke-auto-grants` on either `consumer` (or its package) or `provider` (or
    its package) revoke the cross-package grant cleanly without disturbing unrelated grants.
  - `clear-package-pin`: clears a live runtime package pin (`runtimeClearPackagePin`) and removes it
    from `state/package-pins.cbor`.
  - `host-stats`: reports OS PID, RSS bytes, and CPU time (ms) of live supervised `logos-module-host`
    children.
  - `view-pairs` (with `ui_views`; G975): the UI apps' view pairs as this run sees them, each with its
    view's socket path and whether that view may start (§7c).
  - `held-packages` (G1034): the installed versions a durable package pin, a durable module install
    `resource_package`, a durable runtime host-group admission (`state/host-groups.cbor`, `G1242`), or
    an instance's retained selection names, which `logosctl package remove|update` refuses to take away
    (§7c, §7d).
  - `configure-module-install`, `clear-module-install`, and `module-install-config` (Phase 2 Step D1):
    generic per-module install bindings persisted in `<session>/state/module-install-config.cbor`
    (mode `0600`, `logos-core-nim.module-install-config.v1`). `configure-module-install` requires target
    instances to be `unloaded`, validates server-derived packaged `resource_folder` paths under
    `<pmStateDir>/install/r/<rid>/a/<subdir>` against the verified `InstalledRecord` (segment-exact
    matching, zero `module-binary` artifacts, symlink-free traversal, signed BLAKE3-256 verification),
    stages `config_field` via `update_configuration` without `apply_configuration`, and applies
    `host_program` first, `resource_folder` / `host_channels` second, and approved `permissions` last
    with full rollback on failure. `clear-module-install` reverses the order (permissions revoked first,
    then channels and resource folder, then `host_program` last) and refuses partial `--instance`
    clearing when other instances of the module still exist. `runtime.host_programs` defaults
    `runtime.require_host_assignment` to `true` (omitting `default_package_permissions`), and
    `checkPermissionUpdate` refuses `host-ambient` for `sandbox` instances or unassigned hosts while
    `require_host_assignment` is active.

```cddl
; logos-core-nim.module-install-config.v1: logosd's durable generic per-module
; install records (G1190-G1197; D1). One Logos deterministic-CBOR
; lcn.module_install_config value in <session>/state/module-install-config.cbor
; (mode 0600). docs/DAEMON.md documents each field.

lcn.module_install_config = {
  format: "logos-core-nim.module-install-config.v1",
  revision: uint64,
  entries: [* lcn.module_install_entry],
}

; Entries are stored strictly ascending by module name; host_channels within
; each entry are canonically sorted ascending by (name, target_module,
; target_instance). resource_package records the verified package identity that
; owns resource_folder so held-packages protects it from premature removal.
lcn.module_install_entry = {
  module: tstr .size (1..64),
  ? host_program: tstr .size (1..64),
  ? resource_folder: tstr .size (1..4096),
  ? resource_package: lcn.module_install_package,
  ? host_channels: [* lcn.module_install_channel],
  requested_by: lcn.module_install_peer,
  updated_at_ms: uint64,
}

lcn.module_install_package = {
  package: tstr .size (1..128),
  version: tstr .size (1..128),
}

lcn.module_install_channel = {
  name: tstr .size (1..64),
  target_module: tstr .size (1..64),
  ? target_instance: tstr .size (1..128),
  ? require_display: bool,
}

lcn.module_install_peer = {
  uid: uint32,
  pid: int32,
}
```
  - `reload-package-trust`: owner-only live package trust update (`revision > cur`, the development
    switch and the catalog and provenance selections unchanged per `[D27]`; anchor and package-name
    additions **and** withdrawals are supported live per `RDC-F3`), refreshing `package_manager` and
    runtime trust via the exact safe sequence: `stop_module` (`package_manager`) ->
    write `trust.cbor` -> advance `trust-mark.cbor` -> `runtimeInvalidatePackageTrust`
    (clearing/updating running signer trust & revoking dependent authority) ->
    `SideTable.replaceProtected` -> `start_module`, without interrupting sibling modules (G965, G966,
    G1374, `RDC-F3`). Nothing goes back once `trust.cbor` is written: a withdrawn signer is never
    trusted again because a later step failed. After such a failure `package_manager` is left stopped
    and does not start, the answer says what each part has, and the same reload again, or a restart
    of logosd, finishes the change. Refused while `trust.cbor` on disk is not the trust in force (an
    offline edit waiting for a restart), nor what such a failed reload left there.
    `logosctl trust anchor add|remove|add-names|remove-names` operate auto-online through this path
    when `logosd` is running (falling back to offline under session lock when stopped, or when
    `--offline` is passed).
  - `reload-package-catalog` (and `logosctl catalog reload --file PATH`): owner-only refresh of
    `pm_input.catalog` (`{ storage, object, digest }`) across the same `package_manager`
    stop/replace/start cycle, guarded by `daemon-config.cbor`'s tracked BLAKE3 digest.
  - **Live Administration & Config Digest Guard (`LiveConfigManager`):** All live `daemon-config.cbor`
    mutators (`policy-show|revision|replace|add-rule|remove-rule`, `set-listener|set-export`,
    `set-open-admission|open-admission-status`, `facade-ls|add|remove`, `remote-node-ls|add|remove`,
    `group-create|delete|set-controls|set-recovery`, `orchestration-show|update`, `routing-set`,
    `ordering-set`, `stop-deadline-set`, `register-declaration`) serialize under a mutex, verify the
    on-disk BLAKE3 digest of `daemon-config.cbor` against `logosd`'s last loaded/written digest
    (failing closed with `conflict` without clobbering offline edits), validate via `prepareDaemon`,
    persist atomically (`0600` + fsync + dir fsync), and push live into the running Runtime. A change the
    Runtime refuses is taken back; when a step of that fails too, the answer says so first, with what the
    file holds and what the next start applies (G1375). When it is the file that could not be put back,
    later live changes, `reload-package-catalog` too, answer `conflict` until it holds the earlier
    configuration again or `logosd` restarts. What `logosctl` shows from the configuration (`policy show`,
    `orchestration show`, `remote facade ls`, `remote node ls`) answers `conflict` too while the file is
    not the one logosd last loaded or wrote, since it is not in force. The log line of a change says what
    it changed:
    - **`PolicyReloader`:** operates strictly on operator policy rules and always recomposes mandatory
      system rules S1–S22 and deny guards (S4, S5, S7, S8, S12, S16) before calling `runtimeReplacePolicy`.
      A change that gives `logosctl` itself more control authority is refused (§5).
    - **Remote exposure (`RDC-D1`, `RDC-F2`):** `logosctl remote listener|export ls|set|enable|disable [--persist]`
      is one command in logosd (`set-listener`, `set-export`): it decides whether the change needs an
      operator rule (§5, "Open Admission"), invokes Runtime Control under S3 and, with `--persist`,
      persists to `daemon-config.cbor` while updating `ExposureSink`'s lock-guarded config digests so
      subsequent non-`--persist` emergency disables still survive restart (`G412; Q4`). When the record
      cannot be persisted, the live change stays and the answer says so. A listener keeps its
      `runtime_control_enabled` unless `--rc-enabled` or `--no-rc-enabled` is given; a new one has it
      off. A `set_remote_listener` or `set_provider_export` sent as a plain Runtime Control request is
      held to the same rule.
    - **Remote trust & Open Admission:** `logosctl remote trust anchor add|remove`, `enroll add|revoke`,
      and `import` auto-detect a running `logosd` and push live via `reload-remote-trust` ->
      `runtimeUpdateRemoteTrust` (closing revoked peers' PQ TLS connections and invalidating CA
      forwarded-consumer evaluation immediately), once the authority allowed every change (§6a).
      `logosctl remote open-admission on|off|status` turns the Runtime-wide switch and stores it
      (`remote.open_admission_enabled`; G1371), so that `off` holds across a restart: a start sets it
      before any listener opens, and fails when it cannot. `on` needs the operator rule (§5); `off`
      never does, and takes effect even when it cannot be stored, which the answer then says.
    - **Facades & Remote Nodes (`RDC-F5`):** `facade-add|remove` calls `runtimeAddFacade`/`runtimeRemoveFacade`;
      `remote-node-add|remove` persists `remote.nodes` and pushes live to `lcn_call` (`live_reconfiguration = true`,
      `G569`) over `lcn_call.sock` (`sync-nodes`) without disturbing S8's denial of raw RC reconfiguration.
      One push runs at a time and carries the newest table, so two changes at once end in the last one
      (G1376). The Runtime gets the same settings for `lcn_call`'s next start, so a start the
      orchestrator makes after a failure has them too.
    - **Host Groups & Orchestration (`RDC-F5`):** `group-create|delete|set-controls|set-recovery` calls
      `runtimeUpdateHostGroup`/`runtimeRemoveHostGroup` and recomposes S2/S3 `host_groups` live;
      `orchestration-update` keeps S5's raw RC denial intact while updating operator orchestration
      settings, recomposing S2, preserving composed `package_manager`/`basecamp_shell` entries, and
      pushing via `runtimeUpdateOrchestration`. None of them touches a module that runs: an added start
      starts nothing the operator stopped, and a removed one stops nothing. S2 therefore names an
      instance taken off the start list until logosd restarts (a module ends when no rule allows its
      start any more, CA l.945-955; G1367, G1377); the orchestrator starts only what its settings list.
  - **Startup-Only / Offline-Only Settings (require `logosd` restart):**
    `storage_dir`, `runtime_id`, `process_host` / `sandbox_host` / `module_host` / `remote_program`
    binaries, `remote.enabled`, `remote.tls_key` / `remote.tls_cert` (`remote credential rotate`),
    `remote trust init` / `reestablish` (`RUNTIME §9.3.7`), `trust development on|off`,
    `trust` `catalog`/`provenance` profile selections (`[D27]`), `trust reestablish`,
    `host_groups[].bootstrap_digest`, and `ui_views` / `basecamp_shell` wiring.

  - `admit-group-member`, `remove-group-member`, `stop-group`, `host-groups`, and
    `clear-group-quarantine` (Phase 4 Step D2; `G1240`–`G1246`, extended to Windows in Phase 6 `G1311`–`G1314`): generic
    shared-module-host group management backed by `<session>/state/host-groups.cbor` (mode `0600`,
    `logos-core-nim.host-groups.v1`; §7d).

```cddl
; logos-core-nim.host-groups.v1: logosd's durable runtime host-group admissions,
; shared-failure recovery accounting, and quarantine records (G1241, G1246;
; RUNTIME §10.1 l.3648; AMEND BCP §5.4). Mode 0600, atomic write + fsync.

lcn.host_groups_store = {
  format: "logos-core-nim.host-groups.v1",
  revision: uint64,
  admissions: [* lcn.host_group_admission],
  ? recovery_episodes: [* lcn.host_group_episode],
  ? quarantined: [* lcn.host_group_quarantine],
}

; Strictly ascending by (group, module, signer).
; Runtime admission admits ONLY verified package-backed modules by SLH-DSA-SHA2-192s
; 48-byte signer key — never bootstrap_digest (offline-only in daemon-config).
lcn.host_group_admission = {
  group: tstr .size (1..128),
  module: tstr .size (1..64),
  signer: bstr .size 48,
  ? package: lcn.host_group_package,
  requested_by: lcn.host_group_peer,
  admitted_at_ms: uint64,
}

lcn.host_group_package = {
  package: tstr .size (1..128),
  version: tstr .size (1..128),
}

lcn.host_group_peer = {
  uid: uint32,
  pid: int32,
}

; Durable shared-failure retry accounting (survives daemon/orchestrator restart, RUN-0686).
; Two counts reach max_group_restarts (G1462): the crashes of a group that had settled, by
; their times within crash_window_ms, and the starts of the bootstrap_member in a row that
; did not settle, with the time of the last one.
lcn.host_group_episode = {
  group: tstr .size (1..128),
  crash_timestamps_ms: [* uint64],
  consecutive_crashes: uint32,
  bootstrap_crashes: uint32,
  ? bootstrap_crashed_at_ms: uint64,
  ? last_recover_at_ms: uint64,
  exhausted: bool,
  suspects: [* lcn.host_group_suspect],
}

lcn.host_group_suspect = {
  instance: tstr .size (1..128),
  module: tstr .size (1..64),
  attributed_crashes: uint32,
  co_present_crashes: uint32,
}

; Durable quarantine record (G1246): suppresses automatic recovery of a repeatedly
; crashing non-bootstrap member until operator clears quarantine or manually starts
; it cleanly past settle_ms.
lcn.host_group_quarantine = {
  group: tstr .size (1..128),
  instance: tstr .size (1..128),
  module: tstr .size (1..64),
  crashes_attributed: uint32,
  quarantined_at_ms: uint64,
  reason: tstr .size (1..512),
}
```

## 7c. Per-app UI views (`basecamp_shell` and the view instances)

With a `ui_views` section (§3; DECISIONS G967 on), logosd composes the consumer-only module
`basecamp_view` (`libbasecamp_view`, `hosted_dynamic(placement: "process")`, compiled with `--mm:orc` for
`_sensitive` marked contracts). It is a relay: each instance serves one owner-only socket, and its
protected settings (`logos_daemon/ui_views/settings.cddl`) fix its targets, each with the contract root
it is routed by and the methods and events it may reach. No frame names a module, an application or an
instance.

- **`basecamp_shell`** (shape `shell`), composed at start: `<session>/run/basecamp-shell.sock` (or in
  `ui_views.socket_dir`), one connection at a time. Its targets are the composed Package Manager (its read
  methods and `installed_packages_changed_event`, as a Package Manager reader) and, with
  `ui_views.intents`, the presenter methods and events of the named `intents_module` instance. Rules S16
  to S18 (§5): the route methods of Runtime Control only, no Runtime Control event and no execution
  authority (S16); discover, route and call access to its targets, providers named (S17); `logosctl` is
  refused `update_configuration`, `apply_configuration` and `update_permission_settings` on module
  `basecamp_view` (S18); a client's `retire_module` of a `basecamp_view` instance is refused at the
  socket.
- **View instances** (shape `view`), one per UI application, created with the application by
  `logosctl module create --package` (the pairing, below): `<session>/run/views/v<pair>.sock`, one view
  connection and one shell connection at a time, the application's backend as the only target. A view's
  id is the Runtime's; which application it serves comes from the pair record below, never from a name.
  A built-in application's view is composed instead (below).
- **Settings are protected input** (G976): `basecamp_view` has no configuration. `basecamp_shell` reads
  its settings from `protected_inputs` (state assignment `basecamp_shell`); a view instance from the
  input logosd sets for it (`runtimeReplaceProtectedInput`, G400 as amended by G965 and G975), at most
  16 KiB, canonical. An instance that finds no input, or one that does not decode or check, fails its
  init and binds nothing.
- **The wire `logos-core-nim.ui-view.v1`** (`logos_daemon/ui_views/ui_view.cddl`): 4-byte big-endian
  length (at most 16 MiB), one deterministic-CBOR frame. The first frame is `hello {role}` (`view` or
  `shell`), answered by `ready` with the instance's own id (from `get_self`; the shell compares it with
  the pair's `view`) and the targets; a second connection of a role is refused and logged, and a second
  `hello` closes the connection. A role is free again only once its connection is torn down: the
  relay learns of a close after the fact (on Windows within one 100 ms wait), cancels the connection's
  calls and waits for them up to 5 s (`CloseWaitMs`), ends its subscriptions, closes its routes and, on
  a view instance, its files. Until then a `hello` for that role is answered `NOT_READY` ("a view
  connection is already open", or "a shell connection …"), as it is while every connection slot is in
  use or before the instance can name itself; a client retries a `NOT_READY` hello for a little longer
  than 5 s (Fable's logosd v0.6.2 review, addendum). View role: `call`, `cancel`, `subscribe`, `unsubscribe`,
  `read {file_id, offset, length}` (at most 1 MiB). Shell role on a view instance: `file` and
  `close_file`. On `basecamp_shell`: `call`, `cancel`, `subscribe`, `unsubscribe`, each naming a target
  by its index. Answers and events carry contract bytes and Core codes unchanged.
- **Files by id** (G974; POSIX only; RUNTIME l.3779's five items, in `ui_view.cddl`): the shell sends one
  descriptor of a regular file opened read-only in a `file` frame on the view instance's shell
  connection, and gets a `file_id`. Only the same instance's view connection reads it, with `pread` at
  an offset. It dies with `close_file`, the end of either connection, or the instance's stop; ids are
  never reused. A view instance holds at most 64 files. Only that shell connection accepts descriptors:
  elsewhere frames are read with no ancillary buffer, so the kernel discards one, and the connection
  ends. Two costs: the bytes cross the relay twice and the view host's QML engine, and a secret file read
  this way stays in that engine's memory, which nothing erases.
- **Files to write** ([G1051]; Fable's QML design addendum, F11). The save service's half in logosd: a
  `file` frame with `write: {? max_bytes}` passes a new file the person chose to save to.
  - **The relay checks the descriptor:** a regular file, empty, with one name (`st_nlink` 1), opened
    exactly `O_WRONLY`. Anything else is closed and refused.
  - **Its mode is the shell's** (Fable's W1). The shell creates the file owner-only in the `open` itself
    (`O_CREAT | O_EXCL`, mode `0600`, never a later `fchmod`; Fable's read of QML design draft 3). The
    relay does not check the mode: a volume without modes (FAT, exFAT, most network mounts) shows group
    and other bits on every file, and a check would refuse every save there.
  - **`max_bytes`** is 1 to 64 GiB `[IMPL]`, and absent means 64 GiB.
  - **The view connection appends** with `write {file_id, data ≤ 1 MiB, ? sensitive}`. The relay writes
    with `pwrite` at its own position for the file, never at the descriptor's shared offset: no offset on
    the wire, no hole, no rewrite.
  - **`write_result`** carries `written`, the file's length as the relay wrote it, on every answer for a
    known file to write.
  - **A failure is sticky:** a write past `max_bytes` writes nothing of its frame, and it and an I/O error
    (`MODULE`: `ENOSPC`, `EFBIG`, ...) fail the file, so every later write is refused.
  - **A read file is never written, and a write file never read.**
  - **Every close of a file to write is a barrier:** `close_file`, the end of either connection, or the
    instance's stop waits for a write in progress, and none lands after it. A `close_file` of an id
    already closed answers `file_closed`. Once the shell has `file_closed`, the file is final.
  - **`file_closed` says how it ended** (Fable's W2): `written`, the file's final length, and
    `failed: true` when a write on it failed. The relay keeps this for the last 64 files to write it
    closed, whichever close it was. The shell renames only a file not failed whose length by its own
    `fstat` equals `written`, after its device and inode check and `fsync`. A view host that goes on after
    `ENOSPC` therefore never has a broken file renamed over the chosen one. The relay never sees a path
    and does not `fsync`.
  - **A `pwrite` that never returns** (a dead network mount) holds every close of that file (Fable's W3).
    The shell's wait for `file_closed` has its own deadline; past it the save failed and nothing is
    renamed. The instance's stop then rests on the Runtime ending its process.
  - **A view instance ignores `SIGXFSZ`** `[IMPL]`, so a write past `RLIMIT_FSIZE` answers `EFBIG`
    instead of ending it. It is alone in its Module Host (placement `process`).
  - `sensitive: true` on a write wipes its decoded data after the write. The view host flags a download's
    writes when its chunk response is marked; the relay cannot tie bytes to a call, so it honours the
    flag.
  - What a view host can do with it: append up to `max_bytes` bytes to one new, empty, single-name file
    the person chose, and nothing else. **The cost is disk** (Fable's W4): up to `max_bytes` for each file
    chosen, 64 GiB when absent, so one save dialog lets a view fill the disk. It takes the person's own
    choice of a file.
- **Admission:** the peer's uid (Windows: the owner SID) before a byte is read; a refused peer is logged.
- **Wiping:** frame buffers after decoding, parameters after the call, and for `_sensitive` methods the
  answer's bytes and frames after they are sent.
- **A marked method's call must come flagged** ([G1052]; Fable's QML design addendum, F14, S6). A call to a
  method marked sensitive, on its request or its response, without `sensitive: true` is refused
  `INVALID_PARAMS` before any call: its parameters are wiped, and the target sees nothing. This holds on
  every instance, a view instance and `basecamp_shell` alike. Before G1052 the relay flagged such a call
  itself.
- **Administration** is not on these sockets: grants, the Module Inspector, starts and stops go through
  `logosctl.sock` (§7) and `lcn_call.sock` (§7a).

**The pairing** (G975, G977). A package is a UI app when its signed record has a `basecamp-app-meta`
artifact (`lcn.basecamp_app_meta.v1`: `schema`, `backend_module`, and optionally `display_name`,
`main_qml`, `app_id`). `logosctl module create --package NAME@VER --expect-commitment HEX` of its
backend module, in a session with `ui_views` and a composed Package Manager, does this under one lock:

1. Reads the resource from the Package Manager's installed store, read-only, through core's decoders:
   the approved root must equal the commitment recomputed over the installed manifest; the artifact's
   bytes must give its signed hash; `backend_module` must be the module being created and `app_id`, if
   present, the package's name. Every file of the package the view can reach is checked, whatever its
   artifact kind: one that is a shared library, unless it is a `module-binary`, and any `qmldir` that
   holds a byte outside ASCII (Qt splits a `qmldir`'s words at every Unicode space) or a `plugin` line,
   refuse the create, as does compiled QML (`.qmlc`, `.jsc`, `.mjsc`, by name, in any kind), which Qt
   can load in place of its source. Names are compared without ASCII case, with the long s (U+017F)
   read as `s`, as macOS opens it; and a file named with a character HFS+ ignores in a name (U+200C to
   U+200F, U+202A to U+202E, U+206A to U+206F, U+FEFF) refuses the create, since `qml<U+200C>dir`
   opens there as `qmldir`. Each such file is read whole, at most 64 MiB, and a larger one refuses
   too. A UI app with no approved root is refused. Nothing is written before this.
2. Writes the pair `creating`; creates and checks the backend (G969) with its automatic grants.
3. Creates the view: logosd's own `create_module` of `basecamp_view`; the Runtime's id is written to
   the pair at once. Sets the view's settings as its protected input (one target, `backend`, by the
   backend's primary contract root).
4. Issues the view's grant (recorded in `package-auto-grants.cbor`, view as grantee): `discover` on
   each contract of the backend's surface; `call`, `establish-route`, `renew-route` and
   `subscribe-event` on its primary contract, on the backend alone; Runtime Control
   `describe_provider` on the backend alone. Then the pair is `ready`.

A failure after the backend exists undoes the view, its grant and the pair, keeps the backend and says
so (`module`). A second create of a paired app's module is retired and refused; a create replayed with
its request key keeps its answer. A client's `create_module` of `basecamp_view` is refused
(`not-authorised`).

At each start, after G969's check: `creating` and `removing` pairs are removed with their views; each
`ready` pair is checked (both instances, the view's module, its recorded grant, the backend's handoff
commitment) and its view's input set (an `error` view stopped first, 30 s at most). The orchestrator
recovers a view that ran at the last stop meanwhile, and the Runtime refuses the input (`NOT_READY`) unless
the view is `unloaded` with nothing in flight: a view that recovery moved is then stopped and its input set
again, within the same 30 s. A view stopped here stays stopped, since the stop ends its run intent: it
starts when its app is opened (`module start`). A pair that fails is unusable for the run, with its
reason. Every other `basecamp_view` instance but `basecamp_shell` is retired. `logosctl module start` and
`recover` of a view instance need a `ready` pair whose view's input this run set. `revoke-auto-grants`
and `clear-package-pin` of a UI app mark its pair `removing`, retire the view and revoke its grant before
the backend's own steps, then remove the pair.

**Built-in applications** (G984; Fable's built-in-backends ruling, option (a) as configured pairs). An
application that is part of the deployment, not a package, is stated by `ui_views.builtin_apps` (§3), each
`{app, backend, contract_root}`, offline only. The checks at load: `backend` is a `modules` entry of
strategy `hosted_dynamic` (`process` or `sandbox`), not package-backed and not a reserved instance;
`contract_root`, 32 bytes, is the root of the entry's `primary_contract`, which the entry must state (G1038:
absent is refused as different is); each app and
each backend appears once; at most 16 apps; no `modules` entry takes a view's id. For each, logosd
composes, as it composes `basecamp_shell`:

- the pair id: the first four bytes of BLAKE3 over `logos-core-nim.builtin-view-pair.v1`, a zero byte
  and the app's name, as 8 lowercase hex digits, the same at every start (two apps whose ids collide are
  refused: rename one); a package's new pair never takes it;
- the view instance `basecamp_view_<pair>`: shape `view`, the shell's artifact, `process`, state
  assignment its own id, in `artifact_adoption`, not started at start; `logosctl module start` and
  `recover` of it need no pair record entry;
- its settings as its protected input: one target, `backend`, by `contract_root`, with the whole
  contract; the socket `<session>/run/views/v<pair>.sock`;
- its authority: S20 (§5) and S16.

The start sweep keeps these views. Nothing installs under a built-in app's name: `set-package-pin` (and so
`module create --package`) of a package with that name is refused (`not-authorised`), and nothing is
created. Nothing removes one online: `revoke-auto-grants` naming the app, its backend or its view,
`clear-package-pin` of its backend's module, and a client's `retire_module` of its backend or its view
are refused (`not-authorised`); it changes with `ui_views.builtin_apps`. `ui_views.in_process` may name
it. The pair record does not hold it.

**The mark ([G1050]; Fable's ruling on the QML write hole, point 5).** No system has a confined view host
yet, so Basecamp opens an app's view only when it is marked:
- in its own process where there is no view host (macOS, Windows), with the shell's whole authority;
- in an unconfined view host where there is one (Linux), with the person's.

Either way, a marked app's screens are not confined (G972): they can do what you can, such as read and
write your files, start programs and reach the network.
- `ui_views.in_process` names built-in apps only. A built-in app's name is safe as a mark, since no
  package may take it.
- A package is marked in `ui_views.in_process_packages`, with its signer's public key.
- **When a package mark holds:** while the package's pair is `ready` and usable, and its backend's verified
  handoff names that package and that key (and the package signing profile). Usable includes that the
  installed `package@version` is the package the backend runs: the same manifest commitment and the same
  signer (Fable's Stage 2 recheck, addendum 2). It does not hold when:
  - another publisher's package of the same name is installed after a removal;
  - the package is removed under its running backend (a raw `remove_package`, or `--even-if-held`), and
    when another package of the same name and version is then installed: another publisher's, or other
    bytes under the same key;
  - a trust file lets a second anchor sign the name;
  - the backend's handoff cannot be read;
  - the publisher has rotated its signing key, until the operator writes the new key. That is the safe
    way round.
- The marked names are computed at each `view-pairs` answer.
- **Not closed:** the shell reads `view-pairs`, then loads the app's files. A removal and a new install
  between the two are the shell's to notice, by the pair or the revision it read.

`logosctl view-pairs` (op `view-pairs`) answers the record's revision, the apps marked now (`in_process`,
above), and per pair its id, app, instances, socket path, state, and whether its view may start in this
run (with the reason when not); the built-in apps' pairs come first, `ready`, usable, with `configured: true`.
Without `ui_views`, or without a composed Package Manager and with no built-in app, it answers
`not-ready`. [G1034] A `ready` pair whose backend's package version is no longer installed is not
usable, with the reason "its backend's package P@V is not installed; installing that version again
makes the app usable": the backend's next start would fail.

`logosctl held-packages` (op `held-packages`; G1034, Fable's `basecamp-app-upgrade.md`, "The logosctl
refusal") answers, by package then version, each installed version something would start from: `pins`,
the modules whose durable package pins name it (read from `state/package-pins.cbor` whether or not
this run replays them), and `instances`, the Runtime's instances whose retained selection it is, in any
state (each can start again; a retired instance is not listed). A pin or an instance that cannot be
read fails the command (`module-error`); it never answers in part. `logosctl package remove` and
`package update PACKAGE VERSION` ask it first and refuse a held version (exit 4, code `held`), naming
the pins and instances; `--even-if-held` skips that check. It is a guard, not a boundary: a raw
`logosctl call package_manager remove_package` never meets it (DEPLOYMENT.md §15).

The pair record, `<session>/state/view-pairs.cbor` (0600, beside `package-auto-grants.cbor`), one entry
per UI application:

```cddl
; logos-core-nim.view-pairs.v1: logosd's pairs of a UI app's backend and its
; view instance (DECISIONS G967 on; tier5-plans/basecamp-per-app-plan.md §2.2).
; One Logos deterministic-CBOR lcn.view_pairs value in
; <session>/state/view-pairs.cbor (mode 0600), beside package-auto-grants.cbor.
; docs/DAEMON.md documents each field.

lcn.view_pairs = {
  format: "logos-core-nim.view-pairs.v1",
  revision: uint64,
  pairs: [* lcn.view_pair],
}

; pair: 8 lowercase hex digits, random, unique in the session. app: the
; package's name as the Package Manager records it, byte for byte; one pair per
; app. backend: the instance `module create --package` made from it; view: its
; view instance; each absent until it is created. socket: "v" and the pair; the
; view instance serves <session>/run/views/<socket>.sock. commitment: the value
; root of the manifest commitment the owner approved, which the backend's pin
; carries. state: "creating" until both instances and the view's grant exist,
; then "ready"; "removing" from the start of an uninstall until the pair is
; gone.
lcn.view_pair = {
  pair: tstr .size 8,
  app: tstr .size (1..128),
  ? backend: tstr .size (1..128),
  ? view: tstr .size (1..128),
  socket: tstr .size 9,
  commitment: bstr .size 32,
  state: lcn.view_pair_state,
}

lcn.view_pair_state = "creating" / "ready" / "removing"
```

## 7d. Generic shared module host groups (`host_groups`, `logosctl group`, and `[AMEND BCP §5.4]`)

On POSIX and Windows platforms (Linux, macOS, and Windows; `G1240`, `G1311`–`G1314`), operators may
declare generic `host_groups` in `daemon_config.cddl` (`G1240`) to run a set of compatible
`placement: "process"` modules inside one shared `logos-module-host` process (`[AMEND RUNTIME §5.3]`).
Each group declares its `name`, optional `program` (a named `runtime.host_programs` entry),
`controls` (restricted to `logos-core-nim.host-ambient` `{}`), optional `bootstrap_member` instance
id, offline `members` (each carrying exclusively a 48-byte `signer` or 32-byte `bootstrap_digest`),
`allow_solo_fallback`, `allow_runtime_admission` (requires `package_manager.allow_runtime_pins`),
and `recovery` policy (`G1245`).

- **Windows unsandboxed execution (`O11`, `G998`, `G1127`, `G1129`, `G1135`):** Windows supports
  `host_groups` (`placement: "process"`) with Job Object containment (`G1312`), while `sandbox`
  placement (`G998`), `logos-core-nim.display` (`G1135`), and `host_channels` (`G1129`) remain
  refused on Windows. On Windows, both solo native backends (including third-party packages assigned
  explicitly to a `"plain"` host program under `require_host_assignment`, `G1127`) and `host_groups`
  members run **unsandboxed under the current Windows user account** with `logos-core-nim.host-ambient`;
  `logosd` does not enforce OS-level filesystem, network, process, or resource isolation on Windows
  until a Windows sandbox exists (see [DEPLOYMENT.md](DEPLOYMENT.md) §8).

- **UI-view isolation (`BCP-A001`, `G1249`, `D2-C6`):** Reserved system modules, `basecamp_view`, and
  any configured `ui_views.intents.module` are unconditionally refused from every host group both at
  offline validation (`checkHostGroups`) and at runtime (`admit-group-member`).
- **Offline + durable merge (`G1241`):** `compose()` merges offline `host_groups` with durable
  runtime admissions in `<session>/state/host-groups.cbor` (`0600`) and fails closed on stale group
  names, disabled `allow_runtime_admission`, or cross-group `(module, signer)` collisions.
  `logosctl daemon config set` validates the new configuration against `state/host-groups.cbor`
  before writing; stale admissions can be cleared offline with `logosctl group remove --offline`.
- **Runtime admission and D1 integration (`G1242`, `G1243`, `D2-C5`):**
  - `logosctl group admit <group> <module> --signer <hex> [--expect-commitment <hex>] [--instance <id>]`
    requires an active `placement: "process"` package pin, verifies the 48-byte SLH-DSA signer (and
    manifest root) against the installed package record, enforces host-program consistency, refuses
    live/transitioning instances of `<module>`, persists `state/host-groups.cbor`, and atomically
    updates the Runtime via `runtimeUpdateHostGroup` (rolling back on failure).
  - Admitted group members pass `require_host_assignment` (`hasGroupHostProgram`) without a redundant
    solo `host_program` assignment, are protected in `held-packages`, and block `clear-module-install`
    / `clear-package-pin` until removed.
  - `logosctl group remove <group> <module> [--signer <hex>] [--stop-removed]` allows live revocation
    (triggering Rule 8 `authority-revoked` enforcement stops on live removed members) and optionally
    clears retained intent with `stop_module`.
  - **Without a restart of the group (`G1478`; core's `G1477`):** a module that is admitted while the group's
    Module Host runs joins that host when it is started; the members go on. Capability Authority is asked about
    each of them again first. One that it now denies stops with `authority-revoked`. While a member is stopping, or
    while it gives no answer about one, the module's start is refused as `NOT_READY` and can be repeated.
  - `restart_required` in the answers of `admit-group-member`, `group-set-controls` and `group-create` says that the
    running host takes no newly admitted module until it has ended: a member that runs no more cannot leave it, or the
    group was deleted and made again with another `program` while the host was still ending. `logosctl group stop` ends the
    host. Until then the start of such a module is refused with "running Module Host for host group … predates the
    group's current definition". The refused start stays requested: once the host is gone, `lcn_orchestrator` may
    start the module by itself. `logosctl module stop` takes the request back. Before `G1478` the field said only that a
    host was running.
- **Coordinated stop (`G1244`, `D2-C3`):** `logosctl group stop <group> [--deadline-ms <ms>] [--force] [--start-again]`
  quiesces group recovery, stops non-bootstrap members first and `bootstrap_member` last (running
  preparations and `undoPreparation` on non-forced refusal, with `cancelAtClose = false` once drain
  begins), and on `--force` or deadline expiry invokes `runtimeForceStopHostGroup` so members end
  cleanly in `unloaded` with confirmed OS reap.
- **A stop with a new start (`G1474`):** with `--start-again` (`start_again`), `logosd` starts the group's
  `bootstrap_member` once the host has ended, also when the caller is gone: a member of the group can ask for the
  restart of its own host. That is a new start of that member as `logosctl module start` makes it, with the same
  rights, and the other members stay stopped. Refused before anything is stopped: a group without a
  `bootstrap_member`; a rule against the request to start it, where the member is loaded or ready (one that is still
  starting is not asked about); and the option itself by an older `logosd`. Any other refusal shows at the start alone,
  when the old host has ended: a rule against the member's execution (`module-execution`) is the likely one. Nothing is
  started where the host has not ended, where this member is still being stopped or its cleanup failed, or where
  `logosd` was asked to end meanwhile. The answer and the log say whether the member is ready again (`started_again`),
  and why not (`not_ready`); `logosctl` then ends with 4 and prints the whole answer. It has a `result` then, which a
  refusal does not have. The group's recovery waits until the Runtime has answered the start, which it does once the
  member is ready or has failed, but at most 60 seconds: the end of the old host is no crash, and with a member that
  failed the recovery goes on as after any other start of it. So a member that is not ready in the answer can still
  come up.
- **Shared-failure recovery (`[AMEND BCP §5.4]`, `G1245`, `G1246`, `D2-C4`):** `logosd` runs a
  single-owner `GroupRecoveryCoordinator` wired to `runtimeSetHostGroupHook` and
  `orchestration.setExternalRecoveryPredicate` (suppressing `lcn_orchestrator` retry on every
  configured host-group member, including `recovery.mode == disabled`, while letting solo fallback
  instances recover normally). An initial resync pass immediately after `runtimeStart` recovers
  persisted `intent == requested, life == unloaded` members `bootstrap_member`-first. Supported modes:
  - `bootstrap-only` (default when `bootstrap_member` is set): recovers only `bootstrap_member` with
    exponential backoff (`uint64` clamped shift `0..30`).
  - `bootstrap-then-serial` (default when `bootstrap_member` is omitted): recovers `bootstrap_member`
    first, waits `settle_ms`, then
    recovers each non-quarantined member one at a time waiting `settle_ms` per canary. After
    `quarantine_after` attributed crashes, the crashing member is durably quarantined in
    `state/host-groups.cbor` without penalizing healthy siblings or the bootstrap member; reaching
    `max_group_restarts` (enforced `>= quarantine_after + 1`) crashes within `crash_window_ms` isolates
    the members that ran beside the `bootstrap_member` and starts that one alone, or, with none to
    isolate, marks the episode `exhausted`. A quarantine is cleared with `logosctl group clear-quarantine`
    or by a manual start that lasts past `settle_ms`.
  - `bootstrap-then-all`: recovers `bootstrap_member` first, then starts all remaining members once
    bootstrap settles.
  - `disabled`: no automatic recovery; operator restarts explicitly.

  A member that the recovery leaves down, because of the mode, a quarantine or a group that is used up,
  loses its request to run, so that nothing starts it later by itself. The log has a line for each
  (`withdrew the request to run`), with the member, its module and the reason. It is a warning if the
  change could not be written yet. The recovery never ends a
  start that the Runtime has accepted (`G1499`): the Runtime withdraws the request only at the execution
  revision that the recovery has read, and only while no start, stop or decision for that member is open.
  logosd does this itself, without asking the policy, as `group stop --force` ends a host. So a policy
  that refuses `logosctl` the `stop_module` of a member does not keep the recovery from withdrawing a
  request that nobody works on. The recovery's own starts do ask the policy, as before. The mode
  `disabled` turns this off, with the rest of the group's recovery; no mode turns off this alone.

  A slow start is not a crash (`G1378`). The coordinator waits for as long as the Runtime says that the
  member is starting (`loaded`), and counts a failure only when the Runtime reports `error` or the
  group's host ends. A start past `runtime.startup_deadline_ms` is such a failure (`startup-timeout`):
  when the Loader has not answered the member's realization by then, the module's own initialization
  included, the Runtime ends the group's host, and every member with it. Each failure counts once, and a
  start that was refused counts nothing. The end of the host counts against the group and not against a
  member that only shows it, and nothing is started again before a host that is ending is gone. One
  worker recovers all groups in turn, so another group's recovery waits while a member starts slowly: at
  most that deadline for each member, and for a group whose members start slowly one after the other,
  the sum. After a start that timed out the worker also waits, once and for at most 10 s, for the report
  that the group's host has ended. The deadline is the operator's (120 s is only the default). Stopping
  the group or logosd ends each wait.

  What uses a group up (`G1462`). Two counts end its automatic recovery at `max_group_restarts`. Both
  are in `state/host-groups.cbor`, so they outlive logosd:
  - the crashes of a group that had settled, or of its `bootstrap_member` alone, within `crash_window_ms`;
  - the starts of the `bootstrap_member` in a row that did not settle (`bootstrap_crashes`). These have no
    window while logosd runs: a member that takes long to fail would otherwise be started again for ever.
    Whoever started the member, a start that lasts past `settle_ms` sets this count to 0, and clears a
    group that was used up.

  The `bootstrap_member` can fail alone, while its host lives on. The failure that begins such a row is the
  first of the row, also when the member had settled before it, so `max_group_restarts` − 1 starts follow it;
  where the host ends with the member, `max_group_restarts` starts follow the crash. A member beside a live
  host is looked at every 5 s, so one that fails up to about 10 s after `settle_ms` can still count as not
  settled.

  `bootstrap_crashed_at_ms` is in the store only while such a row is open. A logosd from before `G1462`
  refuses a store that has it: before you go back to one, `logosctl group clear-quarantine GROUP`.

  Bringing the members back at a start of logosd is a resumption and no retry: it is not counted, and a
  failure from before it is not counted again. The counts are kept, but what is older than
  `crash_window_ms` is dropped there, and with the last of it the mark `exhausted`. (A time in the future
  is dropped too: the clock was set back.) If the group is still used up, its `bootstrap_member` alone is
  started once, since without it an app may have nothing to act with. When that start settles, all counts
  are 0. When it fails, it counts, and nothing more is tried in this run.

  A stop is not a crash either (`G1462`). From the first SIGTERM, SIGINT or `logosctl daemon stop` on, the
  preparation phase included, nothing of a group is counted or started again; a shutdown that the Runtime
  refuses lifts that. The same holds for a group from its `group stop` on, and for a member that was told to
  stop. When a group is used up, the log says so once, in every mode, with the command that clears it:
  "nothing of it is started again while logosd runs, until `logosctl group clear-quarantine GROUP`".

## 8. Administration

The session owner administers `logosd` either **online** over the owner-only `logosctl.sock` (`policy`, `remote`, `trust`, `group`, `orchestration`, `daemon`, `permissions`, `config`, `reload-package-trust`, `reload-package-catalog`, `reload-remote-trust`; see §7b) or **offline / standalone** using `logosctl`'s first-class configuration builders (`logos_daemon/builders.nim`), without hand-crafting CBOR or external scripts. Every builder encodes deterministic RFC 8949 CBOR, computes all contract, subtree, and value roots from the CDDL text, or from the schema that a `.lcnbd` carries (a file whose stored root differs is refused; DECISIONS G1388), sorts and deduplicates canonical CA sets (`[SPEC CA §3]`), validates through `checkDaemonConfig` / `prepareDaemon` / `loadPolicy` / CDDL schemas before writing, and replaces the file whole (`0600` + fsync, through a temporary file of a random name; a target that is a symbolic link is refused; G1390). Outside a session the checks cannot see the session's files, so they run as for a development deployment; `daemon config check @FILE` then lists what it did not check (`not_checked`; G1392). The `ui_views` sockets administer nothing (§7c; [DEPLOYMENT.md](DEPLOYMENT.md) §17).

### Standalone & Offline Configuration Builders (`Track B`)

A program that starts logosd can keep a person's own rules as such commands in a file, one in each line, and set them
anew at each start. [OWN-RULES-READER.md](OWN-RULES-READER.md) has the program that reads that file for it (G1429).

A command writes exactly what was typed, or refuses (DECISIONS G1382 to G1392):

- **Options.** Each command, and each kind of rule and of scope, reads its own options
  (`logos_daemon/ctloptions.nim`). An option it does not read, a word too many, a value on a flag, a
  single value given twice, and an option beside the `@FILE` that replaces it are errors (exit 1), and
  nothing is written.
- **Nothing left out means everything.** A subject, a recipient, a target of a start or a longest
  validity that is missing is asked for: `--subject-any`, `--recipient-any`, `--target-any` and `--ttl
  any` say it. A permission without limits needs the word `any` (`net-listen`, `net-outbound`,
  `process-spawn`, `resources`), and another's permission is given by its full name (§7). What needs no
  word is said by the answer, in `notes`: a `provider-access` scope without a provider, a method or an
  event option is for every one; a `runtime-control` scope without a target is for every module, and with
  methods it holds every Runtime Control event; a start without `--mode` or `--placement` is for every
  mode and placement, `direct` and `process` included; a grant without `--expires-in` never expires
  (G1384); and what empty `constraints` of a permission allow (G1383, §7).
- **One, not the first of several.** A grant names one `--remote-runtime`, and a merge puts the
  overlay's modules into one `--host-program`; two are refused.
- **The session's lock.** A target file inside a session directory, `daemon-config.cbor` above all, is
  edited under that session's lock, so not while logosd runs (G1389). Each offline command that finds the
  lock held exits 1 with the code `session-locked` in its `--json` answer, as `daemon start` does (G560).
- **A value from a file (`G1428`).** `--patch-json` takes JSON, `@FILE`, or `@-` for the standard input, in
  `config stage`, `daemon config module-config` and `schema encode-config`; at most 16 MiB. What stands on a
  command line is in the shell's history, and every user of the machine can read it while the command runs, so
  a secret belongs into a file or the standard input. The file is yours to protect (`chmod 600`) and to remove.
  No message of these commands repeats a value: it names the option, the key or the place in the list.
- **`init` makes a file and never replaces one** (G1390).

- **Schema & root introspection (`logosctl schema …`):**
  - `schema roots <FILE.cddl|FILE.lcnbd> [--interface FILE.cddl]... [--supporting FILE.cddl]... [--extends FILE.cddl]... [--method NAME]... [--event NAME]... [--json]` — recomputes and prints primary, `implements`, and `extends` contract roots plus method/event declaration subtree roots (and embedded configuration roots from `.lcnbd`).
  - `schema config-decl --cddl FILE.cddl --root RULE [--default-json JSON|@FILE] [--live] --out FILE.cbor` — builds a canonical `logos.module_configuration.configuration_declaration` CBOR file.
  - `schema encode-config (--decl @DECL.cbor | --cddl FILE.cddl --root RULE) (--json STR | --json-file FILE | --patch-json (STR|@FILE|@-) | --set KEY=VAL...) [--base @CUR.cbor] --out FILE.cbor` — validates typed JSON/KV/deep-merge patches directly against the CDDL schema and computes `value_root` before atomic write.
- **Daemon config builders (`logosctl daemon config …`):**
  - `daemon config init --out FILE.cbor [--runtime-id UUID] [--policy-source NAME] [--allow-all] [--permissions-profile v1|v2|v3] [--module-host PATH] [--startup-deadline-ms N]`
  - `daemon config merge --base @A.cbor --overlay @B.cbor [--modules LIST] [--host-program NAME] [--module-host PATH] [--startup-deadline-ms N] [--exclude-policy-subjects LIST] [--auto-start] [--widen-issuer INST] --out FILE.cbor` — merges modules, declarations, ordering, `permissions.initial`, `orchestration.{start,overrides}`, `runtime.host_programs`, `host_program_assignments`, `host_channels`, `resource_folders`, and `policy.rules` (canonically sorted, deduplicated, and validated via `checkDaemonConfig` + `prepareDaemon` before atomic write). Everything else of the overlay is left out, and the command prints each part it left out (`notes`). It refuses an instance id that both files have, unless `--modules` leaves it out of the overlay; an overlay rule for an instance of the base; and a deny rule of the overlay when the base is `allow-all`. `--exclude-policy-subjects` takes the listed instances out of a rule's subject and keeps the rule for the others. `--widen-issuer INST` adds the overlay's patterns to the base's one issue rule of INST, with that rule's recipients and longest validity; without exactly one such rule it refuses (G1391).
  - `daemon config diff @A.cbor @B.cbor` — structural diff (text or `--json`).
  - `daemon config set-runtime [--file F] [--runtime-id UUID] [--startup-deadline-ms N] [--stop-deadline-ms N] [--shutdown-grace-ms N] [--apply-deadline-ms N] [--max-payload-depth N] [--module-host PATH] [--remote-program PATH] [--allow-core-dumps true|false] [--require-host-assignment true|false] [--add-host-program NAME=PATH[:ENV,...]]... [--remove-host-program NAME]...`
  - `daemon config add-module / remove-module [--file F] --instance ID --module NAME --lib PATH --contract @FILE|HEX [--implements @FILE|HEX]... [--extends @FILE|HEX]... [--config-decl @FILE] [--config-json STR | --config-file PATH] [--state-assignment ID] [--placement direct|process|sandbox] [--host-program NAME] [--auto-start] [--after ID]... [--permission NAME[=@FILE]]...` — computes artifact BLAKE3 in-process, extracts contract roots from `.lcnbd`/`.cddl`, and validates config against `--config-decl` before writing. `--contract @FILE.lcnbd` takes the module's primary contract; the command lists the interfaces and extended contracts that the file names and the entry does not. `remove-module` lists what still names the instance (policy rules, host channels, folders, stop deadlines): a later module of the same id would inherit it (G1392).
  - `daemon config add-group / remove-group [--file F] GROUP …`
  - `daemon config module-config [--file F] INSTANCE (@FILE | --json STR | --json-file FILE | --patch-json (STR|@FILE|@-) | [--unset KEY]... [--set KEY=VAL]... | --remove)` — validates against the module's embedded `configuration` declaration before atomic write. `--unset a.b` removes one key; it is refused where the value has none. For a key with a dot, give its parts as JSON: `--unset '["a.b","c"]'`. Keys are removed first, then the patch and the `--set` values apply. `--remove` takes the whole value away.
- **Offline / standalone policy builder (`logosctl policy … --file PATH`):**
  - `policy init --out FILE.cbor`, `policy show --file PATH`, `policy diff --file PATH @OTHER`, `policy add-rule --file PATH [--merge-into-existing] [--include-extends] …`, and `policy remove-rule --file PATH (--index N | @RULE | …)`. The options of a rule are in the usage text (`logosctl --help`); `policy add-rule` prints the rule it wrote, in diagnostic notation, and has it as `rule` in the JSON result, online and offline (G1387).
  - Operates on both standalone `logos-core-nim.authority-policy.v1` files (validated via `loadPolicy`) and `daemon-config.cbor`'s `policy.rules` (validated via `prepareDaemon`). `--merge-into-existing` adds the new scopes to the one `issue` or `allow` rule with the same subject, recipients and longest validity. Online it answers `NOT_READY` when the policy changed since it was read, and the command can be repeated (G1394). A rule that holds a start, a stop or a permission is never merged, nor is anything merged into one: the authority allows a start with its permissions by one rule, so joined rules would allow each start with every permission of both (G1386).
  - **A start and its permissions** are one call: `--scope module-execution --action start --target-instance I --permission NAME…`. There is no `--scope permission`.
  - **`discover`** names no provider and no method (`[I148]`): beside them the command writes it as a scope of its own, for every provider, and says so. In a deny rule it is refused beside them.
  - **`--include-extends`** writes the same scope for each contract that the module extends, with each method and event looked up in that contract; it refuses when one of them lacks a name (G1385). A deny without it holds for the current contract alone, and a caller that names an earlier one is not refused: `policy add-rule` then says so in a note (`notes` in JSON), offline and online, with the earlier contracts' roots and the names that not all of them have. It knows them from the contract's `.lcnbd` or from `--extends`; for a contract given as its root it says nothing.
  - **`runtime-control`**: `--method` in an allow or an issue rule also allows every Runtime Control event, so `--event` beside it is refused there; a deny with both writes a pattern for each (G1386). `--remote-runtime` is for a deny rule alone; an allow, an issue rule or a grant for another Runtime is `--scope remote-use` (§5).
  - `--contract @FILE.lcnbd --method <name>` / `--event <name>` resolves subtree roots directly in both `policy add-rule` and `grant issue`. A name of an interface that the contract implements is refused, since a scope on the contract does not cover it; the refusal has the interface's root and the name's, for a scope on the interface (§5, "Interfaces"; G1425). `policy remove-rule` still finds such a rule from before.
- **Permissions constraint builder (`logosctl permissions encode …`):**
  - `permissions encode NAME [--paths … | --protocols … --scope … --tcp-ports … | --max-processes N | --max-memory N … | --features … | --spec SPEC | --spec any] [--out FILE.cbor] [--diag]` — encodes and validates all v1/v2/v3 permission constraint schemas (`host-ambient`, `fs-read`, `fs-write`, `net-listen`, `net-outbound`, `process-spawn`, `resources`, `display`) against `logos_core/permissions` (`profileV3`).
- **Standalone trust & remote trust builders:**
  - `remote trust build-record --runtime UUID --profile logos.remote.tls-tcp|logos.remote.open.tls-tcp --revision N [--anchor HEX|@CERT] [--spki @CERT|HEX]... [--revoked] --out FILE.cbor` (supports 1–2 SPKIs for key-rotation overlap and both remote profiles).
  - `--build-only --out FILE.cbor [--from FILE.cbor] [--revision N]` on `logosctl trust …` and `logosctl remote trust …` builds validated candidate `package-trust.v2` / `remote-trust.v2` files (e.g. for `reload-package-trust` / `reload-remote-trust`) without mutating any session. Without `--from` and without a session it starts from an empty trust file. `--build-only` and `--offline` exclude each other, and the commands that make keys (`trust evidence-keys rotate`, `remote trust init`, `remote credential new|rotate`) have no `--build-only`.

- **Authentication** of the offline path is the operating system's: the files are the session owner's, mode
  0600 in 0700 directories, and logosd refuses a session others can access.
- **What it authorizes**: everything logosd does. Whoever can write the session can change the policy,
  the trust file with its anchors and switch, and the evidence key.
- An `issue` rule in the policy is protected input too. Under it a module may issue grants while the
  daemon runs (CA l.744), within what the rule allows.
- **State transfers** are the same kind of input (decision 9): an entry in `state_transfers`, set with
  `daemon config set` while logosd is stopped, authorizes one replacement instance to take another's
  state at the next start (§11). No socket command and no Runtime Control method moves state.
- **Grants to `lcn_call`** for operator providers are ordinary policy rules in the same file (§7a,
  "Grants"); the system rules give it none.
- **State disposal** is offline too: `logosctl state purge`, with logosd stopped, removes a retired
  instance's preserved state directory, the separately authorized deletion of BCP l.400;
  `logosctl state list` shows what is kept and where it came from (§11). No socket command and no
  Runtime Control method deletes module state.
- **Reading the store** (`state list`, `state show`) is offline and asks no policy: the session's files
  are enough (§11). `state show INSTANCE` prints that module's configuration values and permission limits
  in full. For all modules its text leaves both out, and its JSON has the limits.

## 9. Call evidence

The Runtime's invocation boundary keeps a `call` record for each call whose applied decision retains a
commitment (CA l.1215-1243), in a ring of `call_audit.call_records` records, lost at exit (I85).
logosd can also keep them on disk, so the owner can later export one as call evidence (G301; G115,
G143, G149).

### The store

- **Off by default** (G115). Without `call_audit.store` nothing is persisted. `logosctl init` makes the
  evidence key anyway (G149), so turning the store on is one change: `call_audit.evidence` (the kid and
  key file `trust evidence-keys ls` shows) and `call_audit.store` (`{}` for the defaults), then a
  `daemon config set` and a restart. The store needs the key (§3, check 4).
- **Where.** `state/evidence/` (0700), segments `seg-<first seq, 20 digits>.lcr` (0600). logosd logs
  `call-evidence store: boot N, next seq S in DIR` when it opens it.
- **How a record gets there.** logosd sets the store as the Runtime's call record sink (G304). Each
  record the ring takes is offered at once, on the thread that made it: copied into memory and queued
  under a short lock, never waiting for the disk. A record's seq is the store's base (the seq after the
  last one stored when it opened) plus the ring's index, so records from concurrent calls keep unique,
  ordered seqs. One writer thread writes up to 256 entries at a time in seq order and flushes the segment
  to the medium after each batch.
- **Drops.** At most `queue` records wait (default 4096). A record past that window is dropped; the
  writer writes a gap entry for each run of dropped seqs and logs the drops once per batch. Drops are
  recorded, never silent.
- **Format** (`evstore.cddl`). Each entry is a 4-byte big-endian length, then one deterministic-CBOR
  `lcn.ev_entry`. A segment's first entry is its header: the producer (the Runtime id), the kid
  configured when the store opened, and the open's number (`boot`, from 1). Each open starts a segment;
  a segment is rotated at 10,000 entries or 16 MiB.

```cddl
; logos-core-nim.evidence-store.v2: logosd's call-evidence store (Tier 4b step
; 4b-6; DECISIONS G301, D33, Owner A3). <session>/state/evidence/ holds segments
; named seg-<the first seq, 20 digits>.lcr. A segment is a sequence of entries,
; each a 4-byte big-endian length, then one Logos deterministic-CBOR
; lcn.ev_entry. Its first entry is its header; then records and gaps, in seq
; order. Pre-513c8faa .v1 segments fail closed (Owner A3). docs/DAEMON.md §9.
lcn.ev_entry = lcn.ev_header / lcn.ev_record / lcn.ev_gap

; Who wrote the segment: the Runtime whose invocation boundary made its
; records, the kid of the evidence key configured when the store opened, that
; open's number counted from 1, and the (common_schema, authority_schema_root)
; pair bound into call_evidence_claim (SPEC CAPABILITY AUTHORITY §9.2; D33).
lcn.ev_header = {
  format: "logos-core-nim.evidence-store.v2",
  producer: tstr .size (1..128),
  kid: bstr .size 16,
  boot: uint64,
  common_schema: logos.schema_commitment,
  authority_schema_root: bstr .size 32,
}

; One call record as the Runtime retained it (a CAPABILITY AUTHORITY
; audit_record in deterministic CBOR), and when the store was handed it.
lcn.ev_record = {
  seq: uint64,
  at_ms: uint64,
  record: bstr .size (1..1048576),
}

; Records the store dropped because its queue was full: count seqs from first.
lcn.ev_gap = {
  gap: { first: uint64, count: uint64 },
}
```

- **Bounds** (G143; CA l.1202). Whole segments, oldest first, are reaped when the store opens and at each
  rotation, while the store spans more than `max_records` seqs (default 1,000,000; dropped seqs count,
  as if stored) or while the oldest segment was last written more than `max_age_days` ago (default 30;
  the file's modification time, so a restore that resets it keeps a segment longer). The segment being
  written is never reaped.
- **Crash.** Segments are only appended to. At open, a torn or undecodable tail of the newest segment is
  cut off and logged. A failed write closes the segment and the next batch starts another, so damage
  stays at a segment's end; readers stop there.

### Export

```sh
logosctl audit evidence ls
logosctl audit evidence export --seq N --out FILE      # or: … --seq N > FILE
```

- **Selection.** `ls` lists the segments: first and end seq, records, dropped seqs, producer, kid and
  boot. `export` takes one seq.
- **Authorization.** Both are offline and read-only, and work while logosd runs. The owner's command on
  the owner-only session files is the protected integration's authorization to disclose the complete
  record (CA l.1365, as I85 reads it; CAP-0416). There is no export through the socket and no client
  command.
- **What is exported.** A `logos.call-evidence.cose-sign1-slh-dsa-sha2-192s` container for the record as
  stored, complete and with no proofs (CA l.1366; as I85). It is signed with the current evidence key,
  the one daemon-config names, checked against its binding (§3, check 4), for the Runtime that binding
  names: a kid maps to one producer (CA l.1309, l.1334). Signing in the shell uses the Runtime's own key
  on the Runtime's behalf. A segment whose header names another Runtime is refused: "seg-… was written by
  Runtime X; the current evidence key belongs to Runtime Y". The container authorizes nothing (CAP-0256).
- **Not retained.** A seq that was reaped, dropped, cut off or never stored is refused: "seq N is not
  retained", exit 1 (CAP-0417).
- **Delivery.** `--out FILE` creates the file with `O_EXCL` and mode 0600; an existing file is refused.
  Without `--out` the container goes to stdout when stdout is not a terminal, and is never written to a
  terminal.
- **The key.** A rotated key (`trust evidence-keys rotate`) applies at the next start. Its binding stays,
  marked retired, with only the public half (CA l.1317). An export always signs with the current key, so a
  record stored under an older kid is re-signed; a verifier needs the current key's binding.

### Limits

These are what the store does and does not protect (CA l.1364; CAP-0415):
- **What a record holds**: the consumer's address, the decision id, one call scope, a timestamp, and for
  each retained side its schema subtree root and value root. No payload, proof or constraint value.
- **No marked side.** A call whose decision would retain a marked side's root is refused before dispatch
  (IF l.377, IFC-0581, G278), so no record holds one.
- **Guessable data.** A retained root of guessable data discloses it to whoever can read the store (SEC
  l.403).
- **Who can read it.** Other operating-system users are kept out by the modes; processes of the same user,
  backups and the disk are not. The store is plaintext at rest.
- **Integrity.** None beyond the file modes: whoever can write the session can change a record before it
  is exported, and the export signs what the store holds.
- **Load.** Under load records are dropped, as recorded gaps.
- **Rotation** re-signs with the current key (above).
- **Hosted providers.** A hosted provider's call roots are the ones its Module Host reports (G274);
  CONFORMANCE states the trust that rests on.

## 10. Remote surfaces

Without `remote.enabled` nothing is reachable from another host (SEC l.525; R l.2769). With it, each
enabled listener record (`remote.listeners`, or one Runtime Control enabled) is one `logos_remote`
process (DECISIONS G411; [REMOTE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/REMOTE.md)): logosd binds the address, takes the restart lock
`work/remote/listener-<hash>.lock` and spawns the program (`runtime.remote_program`) with the socket;
the record is enabled once the process listens. The process authenticates each peer against this
start's trust snapshot, with logosd's certificate and signer (§6b), and relays what Runtime Control
needs to logosd: no module payload crosses logosd. It ends with logosd however logosd ends (a SIGKILL
included), and a lock another process holds refuses the start, naming the pid written in it (on Windows
only that it is held: the holder opens the file for itself alone, so the pid cannot be read).

- **Runtime Control to another Runtime** (G413): a listener with `runtime_control_enabled` serves the
  `logos_runtime_control` endpoint to enrolled Runtimes' consumers, including Runtime Control event
  subscriptions (`subscribe`/`unsubscribe`, e.g. `logosctl events module_state_changed --node NAME`;
  G413 interim lifted, delivering events for exported providers only and hiding unexported ones,
  `RUN-0676`/`RUN-0677`). Each call and subscription is judged by the capability-authority policy for that
  forwarded consumer, which only a subject naming its Runtime matches ([AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md),
  subjects; G415); `policy: allow-all` with `remote.enabled` refuses the start.
- **Records:** the four methods hold real records (G412): a disabled record for any valid address,
  enabling a `quic` one or any one without `runtime.remote_program` MODULE_ERROR, a bind failure
  TRANSPORT_ERROR. The disables they make last (§6c). `logosctl` calls none of them.
- **Provider sessions to another Runtime** (G414, step 5-7a-3): an enabled export through an enabled
  listener lets a forwarded consumer's `establish_route` or `renew_route` make a `remote-transport`
  route, with a one-time ticket bound to the listener and the consumer's Runtime; the session comes in
  on the same listener and reaches the provider through the listener process's local leg, never
  through logosd ([REMOTE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/REMOTE.md), "Remote routes to this Runtime's providers"). A
  listener or export disable revokes the routes it carried.
- **What logosd records** (G417, G570, G571; [REMOTE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/REMOTE.md), "What the Runtime
  records"): each remote session's admission, each refused Hello with its cause and the authenticated
  source Runtime, and each end with its cause; a forwarded `establish_route` that found only
  unexported providers (`no remote route for <consumer>: <n> provider(s) of the contract have no
  enabled export through an enabled listener`; the consumer's answer discloses none of it); each failed handshake
  at a listener by its cause and the TLS verifier's step, never the peer (RUN-0587: `remote listener
  <host:port>: <n> TLS handshake(s) failed (<cause>[, step <s>])`, folded per cause and step); and the
  enrollment-start events (§6a). No ticket, channel binding or key material is in any of them.
- **Source side — outbound Runtime Control and remote routes** (G416, G418, G572–G575, step 5-7a-4):
  a module authorized by a `remote-use` policy rule for the target Runtime and its address may call
  `connect_remote` toward an actively enrolled target Runtime. logosd spawns one `logos_remote target`
  process per target Runtime (supervised with restart lock `work/remote/target-<hash>.lock`, stopped after
  an idle grace once its bindings and sessions end, G572). Remote Runtime Control calls travel over the
  control channel; materialized remote routes connect the consumer's Module Host directly to the target
  process's local leg (`consumer host <-> target process <-> TLS <-> listener process <-> provider host`),
  never routing module payloads through logosd (G573). `lcn_call` exposes configured `remote.nodes` via
  `--node NAME` and `{op: "rc"}`, follows continuations through `hops.nim` for both `call` and `subscribe`,
  refuses marked methods on remote nodes and `remote-transport` facades locally, and releases its remote
  bindings before destroy (G418).
- **Remote-module facades and continuations** (G355, G356, G697, G698, step 5-7b): `remote.facades` entries
  configure local `remote-transport` provider records pointing to remote Runtimes (never local instances,
  never persisted as local execution intent). Starting a facade activates its dedicated `logos_remote target`
  process without background polling (initial NL-07 state `error`/`remote-state-unknown`); consumer-attributed
  `establish_route` refreshes reflected state within `remote.facade_freshness_ms` (default 30 s) and resolves
  continuations transparently within `remote.max_continuation_hops` (default 4). Materialized continuation-resolved
  routes connect directly to the final target Runtime and survive stopping intermediate facades (`TXT-0187`),
  while forwarded consumers targeting an exported facade receive a `route_continuation` (`TXT-0188`).

## 11. State protection

- **At rest**, the session is protected by file modes only: 0700 directories, 0600 files (on Windows by
  access lists for the one user, §2, which an administrator can pass). There is no
  secret store and no encryption. Backups see everything, the evidence key's secret half included.
- **Same-uid processes** can read everything, and write the policy, the trust file with its switch, and
  the evidence key (§8).
- **Restore and rollback.** A restored older `trust.cbor` is refused by continuity (§6); a restored
  `state/` without its mark needs `trust reestablish`. A restored `state/` keeps the Runtime id, which is
  in `daemon-config.cbor`. A lost `state/` is not recreated: logosd refuses to start without the store
  (§2), and the owner makes a new session with `logosctl init`.
- **Retirement** (`module retire`) keeps the instance's state directory: "retired; its state directory
  is kept". Only `logosctl state purge`, below, removes it.
- **Replacing an instance** (an upgrade under a new instance id; DECISIONS G92 as re-decided
  2026-11-15, I96). An operator instance's state stays with its state assignment, and a new instance
  starts empty. To carry `a`'s state over to a new instance `b`:
  1. Read `a`'s configuration if `b` should keep it, and
     turn it into `b`'s `provisioned_configuration` outside Core: the transfer discards `a`'s
     ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Keeping a configuration across an upgrade"). It discards
     `a`'s permission settings and its provider id too: set `b`'s after its start (`logosctl permissions
     set`), and name `b` in a grant that named `a`. All three are read while logosd runs (`logosctl
     config get a`, `permissions get a`) or, with logosd stopped, with `logosctl state show a`, below:
     before the start of step 3, since afterwards nobody can read them. Then stop
     logosd, and back up `state/` (`state/store` and `state/modules` together). `move` takes no
     snapshot: the backup is the rollback.
  2. With `daemon config get`, edit the configuration: add `b` to `modules` with its own
     `state_assignment`; remove `a` from `modules`, from `orchestration.start` and from anything
     else naming it; add `{from: "a", to: "b", mode: "move"}` to `state_transfers`; name `b` where
     `a` was. Set it with `daemon config set`.
  3. Start logosd. Before anything starts, the Runtime retires `a`, creates `b` and renames `a`'s
     directory under `state/modules` to `b`'s; afterwards `logosctl module ls` lists `b` and not `a`.
     The orchestrator then starts `b` like any operator instance, under the policy's rules for `b`: a
     grant or rule naming `a` does not cover it. The transfer's record is `b`'s transfer record in
     `state/store`, kept even after `b` is retired: with logosd stopped, `logosctl state list` shows
     `b`'s assignment "from a (a-state), move" and `a`'s "to b, move".

  `mode: "copy"` instead leaves `a`'s directory as it was: the copy is the
  rollback, and a later `{from: "a", to: "c", mode: "copy"}` gives a new `c` `a`'s state again.
  **A `copy` reads `a`'s state in logosd's process**: the Runtime thread reads and writes every
  byte through one 64 KiB buffer, zeroed before it is freed, and keeps, logs and records nothing
  of it ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "State transfer to a replacement instance"). It is
  the one place module state passes through logosd.

  An applied entry changes nothing at later starts; remove it when convenient. A refused transfer
  fails the start with nothing changed, and the log names the reason ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md),
  "State transfer to a replacement instance"). `a` must have stopped cleanly or the daemon's last run
  must have ended: a hosted `a` whose Module Host of an earlier run still holds its restart lock is
  refused until that process is gone; find it with `lsof <file>` or `fuser <file>` on the file the
  message names, end it, and start again. A `move` reads nothing: the files are renamed in place.
- **Listing, showing and purging state** (DECISIONS G143 as re-decided 2026-11-15, I96, I245). Offline, with logosd
  stopped; each takes the session's lock, then the store's, and none writes a record of the Runtime's store.
  In the session's folder each does what a start does too: it writes who holds the session into the lock file,
  makes the store's lock file if there is none, and removes temporary files that an interrupted write left.
  - `logosctl state list`: one line per state assignment the store names and per directory in
    `state/modules`: its holder (`live <id>`, `retired <id>`, `none`, or `unfinished` for a
    `+transfer-…` or `+purge-…` name the next start removes), its size, and its transfer history
    ("from a (a-state), move" on the replacement, "to b, move" on the source).
  - `logosctl state show [INSTANCE] [--config @FILE]`: what the store holds of each live instance, or of one: its
    configuration records, permission settings and provider id ("What `state show` prints", below).
  - `logosctl state purge INSTANCE` removes a retired instance's preserved state directory, for
    good (the separately authorized disposal of RUNTIME l.3452-3453; BCP l.399-400). The
    tombstone keeps the assignment reserved: it is never reused. `--assignment A` removes a
    directory no instance and no tombstone names. It asks first; `--yes` confirms (needed when
    stdin is not a terminal). Refused: a live instance ("retire it first"), an assignment the
    configuration names, a symbolic link (the target is yours to remove), and, with
    `LOGOS_ERR_NOT_READY`, an assignment a state transfer still owes to its replacement (start
    logosd once to complete it). The directory is renamed to `+purge-<random>` first, so an
    interrupted purge leaves only a name the next start removes. No link inside is followed.

### What `state show` prints

`logosctl state show [INSTANCE] [--config @FILE]` says what a start would find in the store: the value that each module's
next start uses, who set it, the saved permission settings, and the provider id that a grant names. These
end with their instance, so a program that replaces an instance reads them first.

- **Who may.** Whoever can read the session's files. The Runtime does not run, so its policy is not asked,
  as for `state list`. Reading `a` gives no right to configure `b`: that is an act of its own, done in the
  session's configuration or through `config stage`, which the policy decides (CONFIG l.268).
- **Values and limits. Either may be secret.** For a named instance both are printed in full, also to a
  terminal. Without a name:
  - no configuration value is given, only its size;
  - the text gives the size of a permission's limit, not the limit;
  - **the JSON always has the permissions' limits,** those of every instance. Keep it as you keep the
    session's files.
- **As stored.** Permission settings are not checked against a profile here, and a `pending` status is
  given as it is: the next start settles both.
- **`--config @FILE`** compares with another daemon configuration as well, one that the session held
  before for example. Its values are only accepted and hashed, as those of the session's own; nothing is
  taken from the file.
- **A failure is not an answer.** Where the next start would refuse an instance's records, the command
  fails too (exit 1) and names the instance. A program that starts logosd after reading stops there. An
  instance that is retired, or that was never there, has the code `INVALID_PARAMS`.
- **A value that a start refuses is an answer,** with the reason: `"refused"`, in the session's
  configuration or in `--config`'s file. A start that was refused leaves its configuration in the session,
  and a program that is about to replace it reads the store first.

The text says these things in words and has values in diagnostic notation. With `--json` the result has
these fields. **Each is always there; what an instance does not have is `null`, and `null` never stands for
something empty.** Bytes and roots are lowercase hex.

| Field | |
|---|---|
| `instances` | one entry for each live instance, by name, logosd's own modules and the Module Loader (`logos_module_loader`) included |
| `instances[].instance`, `instances[].module` | |
| `instances[].source` | `"host"`: from the configuration; `"create_module"` |
| `instances[].state_assignment` | `null`: it keeps no state |
| `instances[].package` | `null`: not from a package |
| `instances[].package.package`, `instances[].package.version` | |
| `instances[].package.resolved` | whether its first start supplied its contracts and configuration declaration |
| `instances[].providers` | a list; `null`: it provides no contract, or its package was never started |
| `instances[].providers[].provider` | the provider id |
| `instances[].providers[].primary` | its contract's root; `null` for a module of interfaces only |
| `instances[].providers[].implements`, `instances[].providers[].extends` | lists of roots |
| `instances[].permission_settings` | `null`: none stored, since no permission profile was selected or it was not started since. That does not mean that every permission is denied |
| `instances[].permission_settings.revision` | 1: nobody has changed them |
| `instances[].permission_settings.application` | `"pending"`, `"applied"` or `"failed"` |
| `instances[].permission_settings.failure` | `"enforcement-failed"` with `"failed"`; else `null` |
| `instances[].permission_settings.permissions` | the complete list; an empty one denies everything |
| `instances[].permission_settings.permissions[].permission`, `instances[].permission_settings.permissions[].constraints` | the constraints (the permission's limit) are deterministic CBOR in hex. **They are always given,** also when no instance was named |
| `instances[].configuration` | `null`: its module declares none, or its package was never started |
| `instances[].configuration.root`, `instances[].configuration.schema_root`, `instances[].configuration.schema_subtree_root` | the declaration that the instance has |
| `instances[].configuration.state_revision` | |
| `instances[].configuration.selected` | what the store gives the next start: `"staged"`, `"current"`, `"none"`, or `"ineligible"` when the record is under another declaration, with which no start can go on |
| `instances[].configuration.last_provisioned` | the root of the value that the session's configuration gave last; `null`: it never gave one |
| `instances[].configuration.current`, `instances[].configuration.staged` | a record, or `null`. `staged` waits for the next start |
| `….value_root`, `….value_revision` | |
| `….provenance` | who set it: `"package-default"`, `"protected-provisioning"` (the session's configuration) or `"runtime-control-update"` (`config stage`) |
| `….schema_root`, `….schema_subtree_root`, `….eligible` | the declaration that it was accepted under, and whether that is the instance's |
| `….bytes` | the value's size |
| `….value` | deterministic CBOR in hex; `null` when no instance was named |
| `instances[].provided` | what the session's configuration gives now; `null`: no value |
| `instances[].provided.status` | `"accepted"`; `"other-declaration"`: it declares another configuration than the instance has; `"no-declaration"`: the package was never started; `"refused"`: a start is refused for this value; `"made-by-logosd"`: one of logosd's own modules, whose value logosd makes at each start |
| `instances[].provided.value_root` | with `"accepted"`; else `null` |
| `instances[].provided.refusal` | with `"refused"`: why, in words; else `null` |
| `instances[].in_file` | what `--config`'s file gives; `null`: no value, or no `--config` |
| `instances[].in_file.status`, `instances[].in_file.value_root`, `instances[].in_file.refusal` | as in `provided`. A file with a `"refused"` value gave the instance nothing |

- **Did a person set the value?** The record that `selected` names has `"runtime-control-update"`. If its
  root is `last_provisioned` all the same, it holds what the configuration gave.
  A program that writes a person's change into the configuration has to keep that change in a place of
  its own as well: from the next start on, the store has it as the configuration's.
- **What did that person change?** Compare the record's value with the one that a configuration gave last.
  That is the session's own while `provided.value_root` is `last_provisioned`. When it is not, a newer
  configuration was set that no start has taken: look for the file whose `in_file.value_root` is
  `last_provisioned`.
- **Will the next start put the configuration's value over it?** It does when `provided.value_root` is not
  `last_provisioned` (CONFIG l.142; DECISIONS G141).

## 12. Diagnostics

logosd logs to stderr, one line per event: `logosd[<pid>]: <level>: <text>`, levels `error`, `warn` and
`info` (`--log-level`, default `info`). A service manager collects it. The start log has the ready line
(§4), the `NON-PRODUCTION` warning when the switch is on, the call-evidence store's line when it is on
(§9), the orchestrator's lines, the Runtime's diagnostics (below), and one line per socket command
(`logosctl: <method> from uid U pid P: <code>`). The `lcn_call` instance's Module Host writes to the same
stream: `lcn_call: serving <socket>` when it starts, and one line per CLI command
(`lcn_call: <command> node <name> from uid U pid P: exit N [code]`), never an argument or a result. The store warns when it drops records or cuts off a torn
tail.

**The logging rule** (IF l.375, SEC l.305-306, l.404, G278): no log line holds a payload, a value root, a
ticket, a key, record content, or the failure text of a method with a marked field. Method names, schema
roots, codes and instance ids are metadata and may appear. **Every line is one line:** logosd replaces each
control character (a line break, an escape, a C1 control) with a space before it writes, so no text in a
line, whoever wrote it, ends it, starts another or moves a terminal's cursor.

### The Runtime's diagnostics

The Runtime keeps a diagnostic for what it reports to no caller: a publication it could not deliver
(RUNTIME l.1149), a call record it could not keep (RUNTIME l.1672), state it could not persist, a state
transfer (§11), a module's or the Module Loader's reported failure, what a failed `_MODULE_init` said, and
the like. logosd logs each as `runtime: <text>`, at `warn` for a call record not kept and for state not
persisted, at `info` otherwise.
This is the logging integration BCP l.557-559 describes, and it states what that asks:

- **Attribution.** Text the Runtime did not write is quoted, cut to 256 bytes (`...` marks a cut) and
  followed by `(text from <who>)`: the instance whose reported or initialization failure it is,
  `logos_module_loader` for the Loader's, or `the transport serving <provider>` for a publication or link
  failure a Module Host reported. It is that supplier's word and no evidence of another module's identity
  (BCP l.558). Everything else in a `runtime:` line is the Runtime's.
- **A module that does not start.** `runtime: the initialization of <instance> failed: <code>: "<message>"
  (text from <instance>)` has what the module's `_MODULE_init` returned, such as the configuration field it
  refused (core G796). It is only here: `logosctl` shows the instance as `initialization-failed`, and module
  records have the Runtime's sentence with the code, never the module's message. The text is the module's, so
  a module that quotes a secret there has put it in this log.
- **Who can read it.** The log is logosd's stderr, which only the service manager receives: the owner's
  user journal under systemd (`journalctl --user -u logosd`), `~/Library/Logs/logosd.log` under launchd
  (§13), or `<session>/logs/logosd.log` (0600 in a 0700 directory) when `logosctl daemon start` started
  it. The session owner and whoever the host lets read that journal or file can read it; logosd serves
  it to no one, and `logosctl` has no command for it: only `daemon start`, run by the session's owner,
  prints the file's last lines when the logosd it started ends or does not answer.
- **Sensitive data.** The logging rule above. No diagnostic carries a payload, a value root, a ticket, a
  key, record content or a marked method's failure text; a validation failure's message names no marked
  path (G278).
- **Retention.** The Runtime holds the latest 4096 in memory only. Those not yet logged are lost when the
  process ends; nothing in the session keeps them.
- **Delivery bounds.** logosd reads them once at start, after bootstrap, so a state transfer's line is in
  the start log; every second while it runs; and once after the Runtime's shutdown, before it exits 0, 3
  or 4 (§15). A failed start logs them before it exits 2. When more than 4096 arrive between two reads,
  the oldest are lost and the next read logs one warning, `runtime: N diagnostics dropped`. If the
  periodic read cannot start, logosd logs an error and runs on with the start and final reads. Required
  audit does not depend on this log (BCP l.559): call records and the evidence store (§9) are kept as
  before.

Hosted modules' stdout and stderr are inherited and pass through unfiltered: a module that logs its own
data puts it in logosd's log.

| Exit | logosd |
|---|---|
| 0 | stopped cleanly |
| 1 | refused: arguments, session, lock, a missing Runtime store, daemon-config, trust file, socket path, the call-evidence store |
| 2 | the Runtime could not be created or started |
| 3 | shutdown ended with an error |
| 4 | the Module Loader failed (§15) |

| Exit | logosctl |
|---|---|
| 0 | done |
| 1 | usage, a refused value or frame, an offline check or export (§9); `daemon start`: no session, the session held, no usable logosd, or logosd ended with 1 (§13) |
| 2 | no daemon, busy, or the outcome unknown; `daemon stop --wait`: logosd had not ended when the time was up (§13); `daemon start`: logosd ended otherwise, or did not answer in time and still runs (§13) |
| 4 | the Runtime Control call failed (code and message on stderr); `daemon start --wait-ready`: an instance of the start list failed, logosd still runs (§13); `group stop --start-again`: the group is stopped and its `bootstrap_member` is not ready (§7d); `module start`, `module recover`: the start failed, or a stop that somebody else ordered ended it, and the module does not run (`G1500`; the message says which, the whole answer is in `result`) |

`--json` prints one envelope per command: `deployment`, `command`, `status` (`ok` or `error`), and
`result`, or `code` and `message`. Bytes are hex; integers beyond 2^53 are strings. In every result and
failure line, JSON and text, DEL and the C1 controls (U+0080 to U+009F) are written as `\u` escapes, as
`lcn_call` writes them (§7a). In text, so is every other C0 control (ESC among them) but the newline, and
a failure message from the Runtime, logosd or `lcn_call` (through `call` and the other commands `lcn_call`
runs) has its newlines escaped too, also where logosctl quotes one in its own message (a start's last
status error). So no text from the daemon, a provider or a file reaches a terminal as a control sequence,
and no such message begins a line of its own [IMPL]. A start that fails prints the log's last lines as
lines of their own, under a line naming the log, by design (G560). Bytes that are not UTF-8 (a lone 0x9B)
are left as they are: a UTF-8 terminal does not act on them.

## 13. Signals and service managers

| Signal | logosd |
|---|---|
| SIGTERM, SIGINT | the first requests shutdown, after the preparation phase when `orchestration.preparations` has entries; a second during that phase requests the shutdown at once and cancels the phase; any later one logs "shutdown in progress" |
| SIGHUP | logged: "configuration changes apply at the next start" |
| SIGPIPE | ignored |
| SIGUSR1, SIGUSR2 | internal (the Loader-loss notice; stopping the signal thread) |

Shutdown requests the Runtime's shutdown, waits for it, then destroys the Runtime, retrying while module
code still runs for at most `shutdown_grace_ms` plus 5 s; then it removes the socket and releases the
lock.

**`logosctl daemon stop --wait`** (DECISIONS G1398) returns once the logosd it asked has ended, not when the
socket goes, which is earlier. So the session is free: an offline command, a backup of `state/` or the next
`daemon start` can follow at once. It also returns when the session's lock names another process, the next
logosd, which a service manager may start at once. Where the system does not tell logosctl the process behind
the socket (another PID namespace on Linux), the socket's file decides instead, which can be a little before
the lock is free.

- **Its time.** `--timeout`, 65 s by default, bounds the call and this wait together, plus what the preparation
  phase may add to the call (§14). Without `--timeout` it is never shorter than logosd's worst exit by the
  session's configuration (below) plus 5 s, for what comes after its last bound: logosd frees what it holds,
  and the Module Hosts end.
- **When the time is up,** logosctl exits 2 with "the daemon did not stop within N ms: logosd has not ended
  (pid P)". The shutdown goes on in logosd. Its socket is gone by then, so a second `daemon stop` answers "no
  daemon" at once and does not wait: try the offline command again until it is no longer refused, or wait for
  the end of process P.
- **Exit 0** says that logosd has ended, not that nothing was left open: its log says that, and its own exit
  status (3, §12).

**The preparation phase** (DECISIONS G563, G568; §7). With preparation entries, the first SIGTERM or
SIGINT starts a thread that runs the shutdown's preparation phase (`prepareForShutdown`, every entry,
dependents first, within `prepare_grace_ms` plus P7's 1 s of handoff), logs `SIGTERM: preparing first: N
entries, at most G ms` and then `shutdown preparation: …` with the outcomes, and then requests the
shutdown, whatever they were. If that thread cannot start, the shutdown is requested at once. A second
SIGTERM or SIGINT during the phase requests the shutdown first ("shutting down now; the preparation is
cancelled") and then cancels the phase's calls, waiting on nothing. These paths request the shutdown at
once, with no preparation: a signal before the Runtime existed, a start that failed, the Module Loader's
loss (§15), another consumer's `shutdown_runtime`, and a C host's request. When the preparation service is
unavailable (RUN-1079), the line says so and the shutdown is requested at once.

**Core dumps** (DECISIONS G795). logosd's first act sets its soft core limit and, on Linux, its
`coredump_filter` to off, and leaves the hard limit. Right after it decodes the daemon-config, before it
reads a trust file or a key, it lowers the hard limit too, or with `runtime.allow_core_dumps` restores the
soft limit and the filter it was started with. A start refused before that point ran with core dumps off.
A unit must not set `LimitCORE=0`: on Linux logosd's own value is 1, which a hard limit of 0 does not
allow, and 0 does not stop a dump that `core_pattern` pipes to a program ([DEPLOYMENT.md](DEPLOYMENT.md)
§19). The units in `contrib/` set none.

**On Windows** there are no signals. A logosd that runs in a console takes the console's events, and
logs each as `CTRL_EVENT: …` where the lines above say `SIGTERM: …`:

| Event | logosd |
|---|---|
| Ctrl+C, Ctrl+Break | as SIGTERM and SIGINT above, the later ones included, until the process ends |
| the console window is closed | Windows ends the process about 5 s after the event, whatever it is doing. logosd takes it as a first event and, 2 s later, as a second: the preparation phase has 2 s, and the rest is the shutdown's. A shutdown that needs longer is an unclean end (§11) |
| logoff, system shutdown | as the window's close where the event arrives. Windows sends it to services only, so a logosd of a login session is ended without it: an unclean end |

- `logosctl daemon stop --wait` is the one clean stop of a logosd that has no console of its own to type in,
  one started by `daemon start` included. Run it before logging off or restarting the machine.
- The Module Hosts, the remote processes and the key holder are on logosd's console when its output goes
  there. Ctrl+C and Ctrl+Break are logosd's alone; they do nothing to the others (core's G746). Closing the
  window ends the Module Hosts and the remote processes at once, so a hosted module gets neither a preparation
  nor an orderly stop then (the key holder still writes its count). Before closing it, stop the logosd with
  Ctrl+C or with `daemon stop --wait`.
- `taskkill /PID` without `/F` does nothing to a console program. `taskkill /F /PID`, the Task Manager and
  PowerShell's `Stop-Process` (its `kill`) end logosd at once: an unclean end. What it started ends with
  it, by its kill-on-close Job Object. It is the one way to end a logosd whose socket never answered.
- A process started from an ssh session or a CI job may be in a Job Object that ends all it holds when the
  session does; logosd leaves no such job, so it ends there too.
- There is no unit in `contrib/` for Windows, and logosd is no Windows service: nothing restarts it.

`contrib/` has a systemd user unit (`contrib/systemd/logosd.service`) and a launchd agent
(`contrib/launchd/org.logos-core.logosd.plist`). Both run one logosd per user session, never as root, and
restart it after a failure exit, exit 4 included; the systemd unit does not restart after exit 1, which a
restart would repeat. A stop of the systemd unit signals logosd alone (`KillMode=mixed`, `G1463`), and logosd
stops the modules in order; what is left of the unit when logosd has ended is killed, after a crash of
logosd too. Their stop timeouts (90 s) are above the shutdown logosd waits for with the default
deadlines. logosd's worst exit from the first signal is `prepare_grace_ms` + 1 s + 2 × `shutdown_grace_ms`
+ 5 s (the phase and P7's handoff, the grace, then the destroy retries), plus the Module Hosts' own exit:
25 s with no preparation and the default grace (10 s), 76 s at the node's figures (`prepare_grace_ms`
30000, `shutdown_grace_ms` 20000). A deployment above 90 s raises the unit's timeout with it.

### `logosctl daemon start`

`logosctl daemon start [--wait-ready] [--log-level error|warn|info]` starts logosd for the session logosctl
resolved and returns once that logosd answers (DECISIONS G560, G88's third follow-up). It gives a daemon
for the length of a login session, and does not supervise it: nothing restarts a logosd that ends, after
exit 4 included. A node that should outlive a logout or a crash runs under the unit above, which starts
logosd directly.

- **Which logosd.** The `logosd` beside logosctl's own program, once links are resolved, checked as
  `module_host` is (a regular executable file of this user or root, writable by its owner only). The
  flake's `logosctl` package has a link to its `logosd` there; a release archive has both in one
  directory. Never one found through `PATH`, and no variable names another.
  *Testing note:* a Nix build sandbox shows the store as owned by nobody, which this check refuses, so
  `logosd-smoke` checks the package's link and then starts from a copy of logosd's package with
  `logosctl` in its `bin/`. The copy is on purpose; the owner rule stays (G272, G560).
- **A session in use.** A directory that is no session is left as it was (exit 1, `not-a-session`): no lock
  file, no `logs/`, so `init` still takes it. Then logosctl takes the session lock. Held, it starts
  nothing and exits 1, code `session-locked`: "the session `<dir>` is held by logosd, pid `<pid>`". The pid
  is the holder's own record in `lock` (§2): a hint, shown only when it parses and that process lives, never
  used to signal anything, and possibly the previous holder's for a moment after a new one takes the lock.
  With no such record the message says the holder is an offline `logosctl` command, or a logosd starting or
  stopping.
  Free, logosctl reads the daemon-config and rotates the log while it holds the lock, releases it and
  starts logosd, whose own lock decides a race with another writer (the loser exits 1).
- **Detached.** logosd runs in a session of its own (`setsid`), with the session directory as its working
  directory and the file mask 077, fd 0 from `/dev/null`, fds 1 and 2 the log, no other descriptor of the
  shell's (a command substitution around `daemon start` returns), an empty signal mask and every signal at
  its default action, whatever the shell ignored. Its arguments are `--session-dir=<session>` and the
  `--log-level` given. Its core limits are the ones logosctl was started with, not logosctl's own, so that
  `runtime.allow_core_dumps` can work; logosd turns them off first (G795). On Windows it has a console of
  its own without a window, which its Module Hosts share, and a process group of its own, stdin from `NUL`,
  the log as stdout and stderr, and no other handle of the shell's.
- **The log.** `<session>/logs/logosd.log`, made new at each start; the three before it are kept as
  `logosd.log.1` (the newest) to `.3`. A refused start never moves the running logosd's log. Module Hosts
  write there too. The file only rotates at a start; logosd does not reopen it, so a long-running node
  belongs under a unit, whose manager keeps its log. On Windows a program that has the log open without
  delete sharing keeps it from being renamed: logosctl tries for 2 s, then refuses the start (1), saying so.
- **The environment.** What logosd takes from its environment: `HOME` and `LOGOSCTL_SESSION_DIR` (the
  session, the table above); the names `runtime.module_host_env` lists, which it copies to its Module
  Hosts ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md)); and the sanitizer settings (`ASAN_OPTIONS`, `LSAN_OPTIONS`,
  `MSAN_OPTIONS`, `TSAN_OPTIONS`, `UBSAN_OPTIONS`), which it passes to its remote program (§10).
  `daemon start` gives it `HOME`, those names (read under the lock) and those settings, each when set;
  not `LOGOSCTL_SESSION_DIR`, since `--session-dir=` names the session; nothing else, `PATH` included. A
  test-hook variable cannot reach logosd through this command, on purpose. On Windows it also gives
  `SystemRoot`, which Windows' libraries need, and `USERPROFILE`, where the session is when `HOME` is
  unset; and core adds `SystemRoot` and `PATH` to every process it starts, this logosd, its Module Hosts
  and remote processes alike. Only the key holder (§6b) gets an empty `PATH`.
- **Up.** It waits until three things hold together: the logosd it started is alive, the socket answers
  `status`, and the socket's listener is that logosd (an answer from another logosd on the same path is
  not this start's). It then prints logosd's pid, its log and the status.
- **`--wait-ready`.** Then it waits until each `orchestration.start` instance is at its end: `ready`;
  failed, an `error` at a newer execution revision than the first read's; or named and not waited for,
  when its stored intent is `stopped` (nothing starts it again). An `error` at the first read's revision
  is waited on: after an unclean end a restored instance comes back in `error` and the orchestrator
  recovers it once, and a fresh failure is started again under the restart policy. The rule is the node
  launcher's, in `logos_daemon/cli/startwait.nim`.
- **Its bound and exits.** `--timeout`, a duration (`500ms`, `30s`, `2m`; a bare number is
  milliseconds), 120 s by default, the Module Loader's own startup wait (§14), covers both waits. 0
  started; 1 refused, where repeating gives the same answer (usage, `not-a-session`, `session-locked`,
  `logosd-unusable`: no logosd beside logosctl or one failing its check, `logosd-ended` with logosd's exit
  1); 2 not up (`logosd-ended` with another status, `start-timeout` with `result.phase` `socket` or
  `instances`); 4 `instance-failed` under `--wait-ready`, as `module wait`. A failed start prints the
  log's last 20 lines, control characters replaced and each line cut, and puts them in
  `result.log_tail`. **Exit 2 after a timeout, or 4, does not mean nothing runs:** logosd still runs and
  holds the session, and the message names its pid, its log and how to end it (`logosctl daemon stop
  --wait`, or a signal to that pid when the socket never answered; on Windows `taskkill /F`, which is an
  unclean end). logosctl does not end it on its own clock: a start
  may be in the middle of a state transfer. Ctrl+C during the wait ends logosctl (130), not logosd, which
  is in its own session; logosctl prints the pid and the log.
- **Non-production.** The output names the deployment as every command's does (§12): the running daemon's
  on success, the session's trust file on a failure, with the NON-PRODUCTION notice when the development
  switch is on (D27).
- **Platforms.** `setsid` takes logosd off the terminal, not out of the login session. On Linux it stays in
  the login session's cgroup, where logind may end it at logout (a setting); a unit's script that runs
  `daemon start` loses logosd when the unit stops; as a container's first process logosctl's exit ends the
  container. A `ctl.socket_dir` under the user's runtime directory goes when the last login session ends,
  unless lingering is on. On macOS a logosd started from Terminal belongs to the desktop login session and
  ends at logout; one started over ssh has no unlocked login keychain. The system's privacy prompts, the
  local network one included, are charged to the starter (Terminal), not to logosd as under the launchd
  agent, so a pass under `daemon start` proves nothing about the agent.

## 14. Profiles and waits

**Profiles** (BCP l.366). The local transport profile is `logos.local.unix-stream`, with endpoints under
`run/ep/`. No remote profile is enabled. The permission profile is `logos-core-nim.permission-profile.v1`.
A selected profile that cannot be used fails the start or the realization that needs it; nothing falls
back.

**Waits** (BCP l.376):

| Wait | Value |
|---|---|
| The Module Loader's startup | 120 s, fixed |
| An instance's start, stop, the shutdown grace, a configuration apply | `runtime.startup_deadline_ms`, `stop_deadline_ms`, `shutdown_grace_ms`, `apply_deadline_ms` ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md)) |
| Destroy retries | `shutdown_grace_ms` plus 5 s |
| A shutdown's preparation phase, before the shutdown is requested | `orchestration.prepare_grace_ms` (30 s by default) plus 1 s (§13) |
| A stop's preparation, before the stop is sent; its undo after a refusal | the entry's `deadline_ms` plus 1 s; the undo's `deadline_ms` plus 1 s (§7) |
| logosd's exit from the first signal | `prepare_grace_ms` + 1 s + 2 × `shutdown_grace_ms` + 5 s, plus the Module Hosts' exit (§13) |
| Module Hosts gone after a Loader loss | 10 s |
| A socket connection without a complete message | `ctl.idle_timeout_ms` |
| `logosctl daemon start`: logosd answering, then (`--wait-ready`) the start list | `--timeout`, 120 s by default, over both (§13) |
| One Runtime Control call through the socket | at most 60 s |
| `logosctl`'s wait for a reply | `--timeout`, 65 s by default. With preparations in the session's daemon configuration, plus: for `daemon stop`, twice `prepare_grace_ms` + 1 s (the phase, then its end after a refusal); for `module stop`, the longest entry's `deadline_ms` + 1 s and its undo's `deadline_ms` + 1 s. The configuration is read as it is when the command runs (§7). For `daemon stop --wait` the same time, counted once, also covers the wait for logosd's end, and without `--timeout` it is never shorter than logosd's exit from the first signal, as this table gives it, with 5 s for the Module Hosts' (§13) |
| A service manager's stop | `TimeoutStopSec`, `ExitTimeOut`: 90 s |

## 15. Loader loss

If the Module Loader fails, the Runtime cannot realize anything again, and the process that hosts it
must end (R l.3685-3688). logosd:

1. receives the Runtime's termination notice (it names the instances left unresolved) and logs
   "the Module Loader failed; termination required for …". The notice comes through the Host API's
   termination hook on whichever thread the Runtime ran it, which signals the process
   (`kill(getpid(), SIGUSR1)`), so logosd's signal thread takes it;
2. requests shutdown; the wait returns with the loss;
3. does not destroy the Runtime. It ends the logosctl instance's start checks and joins their thread,
   waiting up to 5 s (a thread still running then ends with the process), writes out the call-evidence
   store (§9), waits up to 10 s for every Module Host to be gone (their restart locks under
   `work/hosts/`), logs "exiting with 4", and exits 4.
   It keeps the session lock to the end: the kernel drops it with the process, so no offline writer or
   second logosd holds the session while the orphaned in-process code still runs (R l.3688, l.2568).

The Runtime sends the notice only when the failed Loader leaves in-process realizations. Under logosd
that is always so: `orchestrator`, `logosctl` and, under capability-authority, `authority` are
`direct_static`.

A service manager restarts it (§13); the new process composes a new Runtime from the same session.
Run without one, logosd stays stopped after exit 4 until someone starts it.
