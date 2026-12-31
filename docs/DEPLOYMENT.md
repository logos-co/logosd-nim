# logosd deployment profile (BCP §5.4)

> [!WARNING]
> **Spec Upgrade (`91b1e4cd` + `D32` Provisional Overlay — `D33`):** `v0.7.0-rc` builds on the Logos Core specifications at `91b1e4cd` plus `logos-sdk-common`'s provisional `D32` overlay `spec/overlay/shared-module-host.patch`. Conformant `6cac8335` builds live on `release/v0.6.x`. See [SPEC-STATUS.md](SPEC-STATUS.md). **Clean start (`Owner A3`, `Q-E` Option 1, `G1247`):** pre-`513c8faa` P-256 credentials, `.lgx` packages (`d517cf20…`), and legacy durable stores fail closed cleanly; start a clean session and upgrade remote peers simultaneously. From `513c8faa` to `91b1e4cd` the state and the credentials are kept, but the contract root of Runtime Control changed: a Runtime of one revision cannot open Runtime Control to a Runtime of the other, and modules have to be built again (core's `G1492`).

This page is the deployment document BOOTSTRAP-COMPOSITION-PROFILES (BCP) §5.4 asks for, for the
deployment that `logosd` is with its documented defaults: one Runtime per user session, composed and
started by logosd, on Linux and macOS. It also describes the Windows builds logosd runs on (M12), which the
complete-system claim does not cover (§0). A host that embeds `liblogos_runtime` itself is a different
deployment and writes its own.

It indexes choices; it does not restate formats. Formats and procedures are in
[DAEMON.md](DAEMON.md) (the daemon's chapter), [HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md) (the host
configuration logosd derives), [AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md),
[PERMISSIONS.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PERMISSIONS.md) and [CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md). Requirement-level claims are in
CONFORMANCE and `conformance/`.

## 0. This document

- **What logosd claims.** A logosd session on Linux or macOS whose daemon-config has a `package_manager`
  section and no `ui_views` section claims conformance as a **complete Logos module system** (Tier 5 Step
  5-13; Batch E decision E1 / TF-43; BCP §5.1 l.283-296; CONFORMANCE, "Claims"). The section is optional
  ([DAEMON.md](DAEMON.md) §3) and `logosctl init` without `--config` writes none. A session without it
  deploys no Package Manager, so it makes no complete-system claim: it claims the individual specifications
  only (BCP l.283-284).
- **A session with `ui_views` makes no complete-system claim.** With that section logosd serves the Logos
  Basecamp presentation surface (§15, §17): the `basecamp_shell` instance and, one per UI application
  (an installed package's, or a built-in one that `ui_views.builtin_apps` states, G984), a view instance
  whose only target is that application's backend (the owner's choice of 2026-12-09; DECISIONS G967 on). The surface does not yet meet BCP l.386: Basecamp's approval sheets still show
  requester-supplied descriptions as if they were authenticated facts (§17), and an installed
  application's backend does not yet run in `sandbox` as the owner chose (§15; DECISIONS G973). Until both
  are done, such a session claims the
  individual specifications only, and this document describes what it does without claiming it. The
  claim, once restored, is joint: logosd at one version with Logos Basecamp at another as presenter.
  The claiming session follows BCP §5.1's bootstrap: it binds a Module Loader first (`direct_static`) and
  realizes every other instance through it (BCP l.292-296), including the hosted Package Manager and
  its Storage providers. Its member set is: the Runtime (`logos-core-nim` engine with the reference
  orchestration module `lcn_orchestrator` as instance `orchestrator`; BCP l.286; facts
  `runtime_claim`), the Module Loader (`logos_module_loader`), the Capability Authority
  (`logos_capability_authority`), and the Package Manager (`logos_package_manager`, composed hosted
  by the `package_manager` section, realizing `lgx` sources and exact package-backed selection —
  configured entries and opt-in runtime pins, Step 5-8). No Credential Store is deployed or claimed
  (optional per BCP l.287-290; §25). Optional profiles not selected (`logos.remote.quic`, `nix`
  realization, package provenance profiles, and `container` placement; Batch E decision
  E2) are refused fail-closed (§1, §4, §5, §6, §8). This document answers every BCP §5.4 item.
- **Windows, outside that claim.** A session on Windows makes no complete-system claim: the owner's answer of
  2026-12-02 is "not yet", and a claim for Windows is a later decision of its own (DECISIONS G768). logosd
  runs on the builds DECISIONS G333 qualifies (M12), each named by its OS build and its `afunix.sys` build
  and by the probe facts committed for it: Windows 11 25H2 (26200 with 26100), Windows Server 2025 (26100
  with 26100) and Windows Server 2022 (20348 with 20348). On any other Windows build, Windows 10 and the
  other Windows 11 releases included, the local transport is refused (T l.1152) and logosd does not start. On the qualified
  builds, hosted modules (`logos-module-host.exe`), the hosted CLI module (`lcn_call.dll`), the hosted
  Package Manager (`logos_package_manager.dll`), remote processes (`logos_remote.exe`), and the key holder
  (`logos_keyholder.exe`) run under the same OS user with kill-on-close Job Objects (no `sandbox` placement
  is claimed on Windows, §8), protected self-only
  DACLs on session files and AF_UNIX sockets, SID-based peer authentication, and framed `cli.v1` I/O over
  `lcn_call.sock` (wiping marked payload buffers immediately on both ends). What these builds rest on: this
  repository's suites, debug orc builds, run by CI on Windows Server 2025 and by hand on Windows 11 25H2. On
  Windows Server 2022 only core's probe of the local transport has run, so there it is the same code and the
  probe's facts.
- **Where programs and sessions may be on Windows.** The programs and libraries a configuration names
  (`logos-module-host.exe`, `logos_remote.exe`, each `artifact`) and the `logosd.exe` beside
  `logosctl.exe` are refused when anyone but the owner, SYSTEM, Administrators or TrustedInstaller may
  write them. So is a session with a directory above its control or CLI socket that others may delete,
  change the access list of or, for the socket's own directory, write to: logosd does not start there,
  and logosctl does not speak to a socket there. The user's profile and `C:\Program Files` pass. A second
  drive usually does not: its root gives Authenticated Users or Users *modify*, and every file made below
  inherits it. Put the files on such a drive in a directory of their own, and take the inherited entries
  away once, before anything is in it:
  `icacls D:\logos /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" SYSTEM:(OI)(CI)F`. The root of the drive
  stays as it is (core's G1466). A directory deeper on the drive needs each one above it closed in the same way.
- **The item table** has one row per §5.4 item, split where one part is supported and another is not.
  *Verdict* says what this deployment does: `Supported` (it makes the choice and implements it), `None`
  (it has no subject for the item), `Not supported` (it offers nothing, and an operation that needs it
  fails, BCP l.408-410). *Changes in* names the tier expected to change a `None` or `Not supported`
  answer, `—` when none is expected. *Units* are the BCP requirement units the row answers. Rows 24
  and 25 answer the items added at logos-lips `6cac8335`; they keep the next free numbers and sit in
  BCP-line order, so a row's number is not its section's.
- **The label rule** (DECISIONS G309): a §5.4 unit is claimed by inspection when this document
  answers every part of its item truthfully, *none* included; its inspection reason lists the *none*
  and *not supported* parts and the tier that changes them. The Verdict does not decide a label.
- **Kept honest.** `spectrace deploydoc` (flake check `spec-deploydoc`, the daemon's: DECISIONS G673)
  checks that every gated §5.4 unit is in a row, that each row's units are claimed with their evidence,
  that a `None` or `Not supported` row's units carry that tier in their inspection reason, that every
  Section link resolves, and that the facts block parses. `tests/test_deployment.nim` (suite
  `bcp.deployment`) compares the facts block with the running code.

### The item table

| Item | BCP | Part | Verdict | Changes in | Answer | Section | Units |
|---|---|---|---|---|---|---|---|
| 0 | l.360-361 | this document, its two tables, every applicable choice indexed | Supported | — | this page; the second table sweeps the other specifications | [§0](#0-this-document) | BCP-0038, BCP-0039 |
| 1a | l.363 | Package Manager source kinds | Supported | — | the packaged Package Manager (`logos_package_manager`, composed hosted with a `package_manager` section) realizes `lgx` sources (including package-backed selection, Step 5-8) and answers `nix` `unsupported-source` (dropped 5-10 under E2) | [§1](#1-package-manager) | BCP-0040 |
| 1b | l.363 | package-provenance profiles | None | — | none selected; baseline package-signature verification is claimed, and a provenance profile selection is refused (dropped 5-11 under E2) | [§1](#1-package-manager) | BCP-0040 |
| 2 | l.364 | protected inputs: representations, provisioning, validation, replacement, revocation | Supported | — | owner-only session files, checked at start; startup-only inputs replace offline for the next start, while operator policy, remote trust, package trust anchors/names (including withdrawals), catalog reference, listeners/exports/facades/nodes, host groups, orchestration, routing/ordering/stop-deadlines, and declarations may also be replaced live over the owner-only `logosctl` socket guarded by BLAKE3 config digests | [§2](#2-protected-inputs) | BCP-0074 |
| 3 | l.365 | authority-policy format, administration, permissions of bootstrap and system instances | Supported | — | `authority-policy.v1` in daemon-config; system rules S1–S5, S6–S8 & S15 with the CLI module, S9–S14 with `package_manager`; Option 2 auto-grants for runtime package creations; host-ambient for system instances and `default_package_permissions` | [§3](#3-authority-policy) | BCP-0075 |
| 4a | l.366 | local transport profile | Supported | — | `logos.local.unix-stream` | [§4](#4-transport) | BCP-0041 |
| 4b | l.366 | remote transport profile, this Runtime's providers served to enrolled Runtimes (the target side) | Supported | — | `logos.remote.tls-tcp` with `remote.enabled`; listeners and exports disabled by default; remote RC calls and event subscriptions (`G413` lifted) for exported providers and exported facades (emitting continuations) | [§4](#4-transport) | BCP-0041 |
| 4c | l.366 | remote transport profile, this Runtime's consumers routed to another Runtime's providers (the source side) | Supported | — | `logos.remote.tls-tcp` with `remote.enabled`, `runtime.remote_program` (`logos_remote target`), active target enrollment, and a `remote-use` policy rule for the Runtime and its address; remote-module facades (`remote.facades`), reflected-state freshness TTL (`remote.facade_freshness_ms`) and transparent continuation resolution (`remote.max_continuation_hops`); `lcn_call` nodes in `remote.nodes` and `--provider` facade support; payloads stay off logosd | [§4](#4-transport) | BCP-0041 |
| 4d | l.366 | remote transport profile: QUIC | Not supported | — | `logos.remote.quic` is not enabled; enabling a `quic` listener is refused with `MODULE_ERROR` (dropped 5-12 under E2) | [§4](#4-transport) | BCP-0041 |
| 5a | l.367 | call-evidence signing trust | Supported | — | one evidence key per session, bound to the Runtime, rotated offline | [§5](#5-trust-inputs) | BCP-0042 |
| 5b | l.367 | package-signing trust | Supported | — | the package trust file: anchors with exact names under one revision, administered offline or auto-online by `logosctl trust` / `reload-package-trust` (including anchor and package-name withdrawals via `runtimeInvalidatePackageTrust`, `RDC-F3`); the development switch and catalog/provenance selections change only offline, at the next start | [§5](#5-trust-inputs) | BCP-0042 |
| 5c | l.367 | package-provenance and source-evidence requirements | None | — | none selected; baseline package-signature verification is claimed, and a provenance profile selection is refused (dropped 5-11 under E2) | [§5](#5-trust-inputs) | BCP-0042 |
| 5d | l.367 | remote Runtime enrollment | Supported | — | the remote trust input: anchors and enrollment records under one revision with its mark, administered offline or auto-online by `logosctl remote trust` / `reload-remote-trust` (`runtimeUpdateRemoteTrust`); `init` and `reestablish` remain strictly offline | [§5](#5-trust-inputs) | BCP-0042 |
| 6a | l.368 | Module Loader mappings; the `process` and `sandbox` mechanisms | Supported | — | `direct_static`, `direct_dynamic`, `hosted_dynamic` with placement `process` or `sandbox` (advertised when the startup OS sandbox probe succeeds; omitted and refused `unsupported-strategy` when unavailable); the CLI module `lcn_call` hosted (`process`) | [§6](#6-module-loader-mappings) | BCP-0043 |
| 6b | l.368 | `container` mechanism | Not supported | — | not advertised; a request for `container` is `unsupported-strategy`; outside Tier 5 (D16) | [§6](#6-module-loader-mappings) | BCP-0043 |
| 6c | AMEND §5.2, §5.4 | shared module host groups (`host_groups`), UI-view isolation, and shared-failure recovery | Supported | — | POSIX and Windows (`host_groups: true` on Linux, macOS, and Windows; `G1311`–`G1314`); `basecamp_view` and `ui_views.intents` unconditionally refused offline & online (`BCP-A001`); single-owner `GroupRecoveryCoordinator` with `bootstrap-only`, `bootstrap-then-serial` canary quarantine, `bootstrap-then-all`, or `disabled` | [§6](#6-module-loader-mappings) | BCP-A001 |
| 7 | l.369 | permission definitions, constraint mappings, enforcers | Supported | — | default `logos-core-nim.permission-profile.v1` (`host-ambient`, Runtime admission); opt-in `logos-core-nim.permission-profile.v2` adds six OS-enforced sandbox permissions (`fs-read`, `fs-write`, `net-outbound`, `net-listen`, `process-spawn`, `resources`) for `placement: "sandbox"` (`CAP-0084`) | [§7](#7-permission-definitions) | BCP-0044 |
| 8a | l.370 | isolation and process behaviour | Supported | — | separate address spaces for hosted modules, the CLI module included; one OS user, a process group per host; under `placement: "sandbox"` the Module Host confines itself before it loads the module's library (core's tests show the order; logosd's do not) | [§8](#8-isolation-and-the-data-path) | BCP-0045 |
| 8b | l.370 | filesystem, network, process and resource controls under `placement: "sandbox"` | Supported | — | on Linux and macOS, under `placement: "sandbox"` with `permission-profile.v2`, the Module Host's OS confinement (Landlock, seccomp and rlimits; Seatbelt and rlimits) denies by default; logosd's suite tests default deny for reading, writing and a Unix connect, and one `fs-read` grant; a v2 grant also needs an authority rule the operator writes; not confined on Linux at this revision: signals below Landlock ABI 6, metadata changes by path, terminal input injection; no `sandbox` on Windows | [§8](#8-isolation-and-the-data-path) | BCP-0045 |
| 8c | l.370 | device and credential controls; OS controls under `placement: "process"` | Not supported | — | no per-module device or credential controls, and `placement: "process"` has its OS user's access; outside Tier 5 (D16) | [§8](#8-isolation-and-the-data-path) | BCP-0045 |
| 9 | l.371 | directories, state, retention, cleanup, recovery, migration | Supported | — | the session tree (`run/lcn_call.sock` included); state kept after retirement; restart lock; `state_transfers` | [§9](#9-directories-and-state) | BCP-0046 |
| 10a | l.372 | accepted-declaration selection | Supported | — | daemon-config `modules` and `declarations`, one declaration per module name | [§10](#10-declaration-selection) | BCP-0076 |
| 10b | l.372 | exact package/version pinning | Supported | — | configured package-backed `modules` & `declarations` (`strategy: "package"`), plus opt-in runtime pins (`allow_runtime_pins`, `state/package-pins.cbor`, `logosctl module create --package`, offline `logosctl pin`) | [§10](#10-declaration-selection) | BCP-0076 |
| 11 | l.373 | attribute-source integration | Supported | — | the Runtime's registry, in process: instance id, module name, and `selection.package` + `selection.signer` (verified signer public key, updated on equal-commitment signer rotation) for package-backed instances | [§11](#11-the-attribute-source) | BCP-0077 |
| 24 | l.374 | Credential Store: credential, format and sealing profiles; backend durability and recovery; operation-record retention; protected delivery and activation | None | — | no Credential Store is deployed or claimed | [§25](#25-credential-store) | BCP-0101 |
| 12a | l.375 | bounds of the Runtime, Transport, Module Loader and schema processing | Supported | — | finite, listed with their scope and exhaustion behaviour; the CLI module's in DAEMON.md §7a | [§12](#12-resource-bounds) | BCP-0047 |
| 12b | l.375 | Package Manager bounds, dependency resolution | Supported | — | the packaged Package Manager (`logos_package_manager`, composed hosted with a `package_manager` section) enforces finite bounds, resolver limits, queues, cursor/snapshot retention limits, operation deadline and budget | [§12](#12-resource-bounds) | BCP-0047 |
| 13 | l.376 | deadlines: start points, phases, effects, escalation, shared-process limits | Supported | — | seven deadlines; a Module Host may be ended by force; a direct realization never | [§13](#13-deadlines) | BCP-0078 |
| 14 | l.377 | configuration-preserving upgrade; verified defaults | Supported | — | the operator carries configuration; defaults come from accepted declarations | [§14](#14-upgrade-and-verified-defaults) | BCP-0079 |
| 15a | l.378 | presentation profile | None | — | none selected, and Core assigns none (BCP l.346); the CLI writes to the launcher's terminal, which is not a presentation profile | [§15](#15-presentation) | BCP-0048 |
| 15b | l.378 | platform integration of a presentation surface (with `ui_views`) | Supported | — | the consumer-only module `basecamp_view` serves Logos Basecamp as `basecamp_shell` over `run/basecamp-shell.sock` and, per UI application (installed or built-in, G984), as its view instance over `run/views/v<pair>.sock`, with the `logos-core-nim.ui-view.v1` wire; Basecamp's view hosts are its own processes, not Loader realizations | [§15](#15-presentation) | BCP-0048 |
| 16a | l.380 | Package Manager installation, inventory, shared state | Supported | — | the packaged Package Manager (`logos_package_manager`, composed hosted with a `package_manager` section) installs into its own instance's `install/` state directory, one inventory per instance, never shared | [§1](#1-package-manager) | BCP-0080 |
| 16b | l.380 | operating-system integration material | Supported | — | a systemd user unit and a launchd agent, owner-installed | [§16](#16-facilities-that-cannot-be-supplied) | BCP-0080 |
| 17 | l.380-382 | a facility or constraint that cannot be supplied fails | Supported | — | the dependent realization fails; nothing falls back | [§16](#16-facilities-that-cannot-be-supplied) | BCP-0081 |
| 25 | l.383 | each finite admission pool shared by consumers or providers: whether a per-consumer or per-provider limit applies | Supported | — | each pool with its total and its per-consumer or per-provider limit, or none | [§12](#admission-pools) | BCP-0102 |
| 18a | l.385 | the administrative path and its authentication | Supported | — | offline edits of owner-only files; online, the owner-only `logosctl` and `lcn_call` sockets' commands; the `ui_views` sockets administer nothing; the OS authenticates the session's user, and nothing finer | [§17](#17-approval-and-activation) | BCP-0082 |
| 18b | l.385-386 | approval presentation | None | — | logosd presents no approval; with `ui_views`, Logos Basecamp's consent sheets, intent chooser and password prompt do, and they do not yet meet l.386, so such a session makes no complete-system claim (§0) | [§17](#17-approval-and-activation) | BCP-0083 |
| 18c | l.387 | requester provenance kept apart | Supported | — | peer uid and pid logged, never the consumer, on the `logosctl` and `lcn_call` sockets; the `ui_views` sockets record no requester, and every call there is its instance's own, as consumer | [§17](#17-approval-and-activation) | BCP-0084 |
| 19 | l.389-395 | activation: mechanism, admission, selection, presentation handoff, failure | Supported | — | the `logosctl` socket and its instance; the `lcn_call` socket and its instance, started through the first; with `ui_views`, `basecamp-shell.sock` and each view instance's socket, and Logos Basecamp's `basecamp://` links | [§17](#17-approval-and-activation) | BCP-0085, BCP-0086, BCP-0087, BCP-0088, BCP-0089 |
| 20 | l.397 | deployment representations keep Core meaning | Supported | — | the ctl wire, the CLI wire, the CLI and, with `ui_views`, the `logos-core-nim.ui-view.v1` wire carry Core values unchanged | [§18](#18-deployment-representations) | BCP-0090 |
| 21 | l.399-401 | state at rest, principals, secrets, backup, restore and rollback, retention and deletion | Supported | — | file modes only; no secret store; `state purge` is the deletion | [§19](#19-state-at-rest) | BCP-0091, BCP-0092 |
| 22 | l.403-406 | non-production mechanisms: development trust anchors, relaxed debugging entitlements, Transport test hooks, unknown-artifact analysis | Supported | — | development anchors are in force only with the trust file's development switch on, and the other three are not in a deployed logosd; what the switch gates is announced everywhere | [§20](#20-non-production) | BCP-0103, BCP-0094, BCP-0095, BCP-0096 |
| 23 | l.408-410 | fail closed, no weaker mechanism | Supported | — | every refusal below; no fallback anywhere | [§21](#21-failing-closed) | BCP-0049, BCP-0050 |
| 26 | l.383 | Open Admission enablement, enabled exports and target trust provisioning (including key rotation and withdrawal) | Supported | — | `logos.remote.open.tls-tcp` listeners, `export_reference = { listener, provider }` (`PLAN-C1`), `share_control_connection: false` only (`PLAN-C2`), provider `accepts_admission_reference: true` opt-in, target ML-DSA-65 trust provisioning in `remote/trust.cbor` (`logos-core-nim.remote-trust.v2`) with cutover rotation and offline/live withdrawal (`reload-remote-trust`) | [§26](#26-open-admission) | BCP-0110 |
| 27 | l.399 | Open Admission evaluation limits, behavior on exhaustion and shared evaluation/audit resources | Supported | — | finite association bounds (`open_max_associations_per_listener`, `open_max_associations_total`), uniform fail-closed refusal on exhaustion, sharing the Runtime's single Capability Authority evaluation and audit pools | [§26](#26-open-admission) | BCP-0111 |

### Choices the other specifications assign to deployment

BCP l.360 asks for *every* applicable choice. This table is the result of a search of the pinned
specifications (logos-lips `6cac8335`) for `MUST document`, `MUST be documented`, `documentation MUST`,
`MUST identify`, `MUST state`, `MUST describe` and `documented`, read hit by hit; the hits that assign
a choice to a deployment or an implementation are rows. R is RUNTIME, T TRANSPORT, CA CAPABILITY
AUTHORITY, IF INTERFACE, CFG CONFIGURATION, PM PACKAGE MANAGER. At `6cac8335` the search was run again
over the lines the revision changed: it added IF l.1473 and PM l.1727, the Credential Store's duties
(below) and BCP l.374 and l.383 (rows 24 and 25).

| Spec | Line | Duty | Answer | Units |
|---|---|---|---|---|
| R | l.178, l.182 | bind the orchestration role to a local instance and identify it | instance `orchestrator`, module `lcn_orchestrator`, `direct_static` in logosd ([DAEMON.md](DAEMON.md) §4) | RUN-0023, RUN-0784 |
| R | l.1317 | verify retained signed package declarations of a static module | none retained: logosd registers two native bindings and keeps no package declaration ([§10](#10-declaration-selection)) | RUN-0844 |
| R | l.2946 | the time assurance authority and certificate policies need | the host's wall clock, each validity also held on a monotonic clock, no skew tolerance ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Under `capability-authority`"); the certificates and enrollments of remote sessions, the same wall clock ([REMOTE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/REMOTE.md), "The model") | RUN-0940 |
| R | l.3252, l.3255 | snapshot capacity, retention, reclamation and overload | [HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Observation", Limits | RUN-0965, RUN-0967 |
| R | l.3632 | resumption after a restart apart from retries after a failure | [§9](#9-directories-and-state), recovery; [HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "The reference orchestration module" | RUN-1064 |
| R | l.3900 | each configuration format and how protected inputs are supplied | `logos-core-nim.app-config.v1` ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md)); logosd derives it from `daemon-config.v1` ([DAEMON.md](DAEMON.md) §3) | RUN-0740 |
| IF | l.853 | code-generation tooling's identifier-length and resource limits | lcn-gen's usage text, `Limits`, for both directions (`lcn-gen cddl` included) | IFC-0624 |
| IF | l.1473 | the bound on a subscription's pending deliveries at which a binding ends it | a direct route's subscription: `eventQueue`, 1,024 deliveries or 16 MiB, then it ends with `LOGOS_ERR_MODULE` ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Runtime limits"; DECISIONS G176); a Runtime Control subscription: 256 queued events ("Runtime Control subscriptions", Limits; G178, G225) | IFC-0964 |
| IF | l.3104 | a documented, finite, configurable payload depth | `max_payload_depth`, 128 to 1024, default 1024 ([§12](#12-resource-bounds)) | IFC-0923, IFC-0924, IFC-0925 |
| CA | l.104-106 | a protected attribute-source integration | [§11](#11-the-attribute-source) | CAP-0274, CAP-0275, CAP-0276, CAP-0277, CAP-0278 |
| CA | l.404-405 | each permission's enforcement component and behaviour | [§7](#7-permission-definitions) | CAP-0083 |
| CA | l.406 | the consent principal of a profile claiming per-module device restrictions | no such claim ([PERMISSIONS.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PERMISSIONS.md)) | CAP-0292, CAP-0293 |
| CA | l.752 | historical retention when the Authority contract is replaced | a different contract refuses to start ([AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md), "State") | CAP-0339 |
| CA | l.1207-1208 | the point at which an evaluation audit record counts as retained | at its append in memory under the backlog bound, with no audit write failing ([AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md), "Audit retention") | CAP-0439 |
| CA | l.1364 | evidence export: selection, authorization, limits, delivery | [DAEMON.md](DAEMON.md) §9, "Export" and "Limits" | CAP-0415 |
| T | l.803-804 | event output overflow actions, waits, closure | [CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md), "Event output overflow" | TRN-0309, TRN-0310 |
| T | l.1329-1331 | finite Transport limits, their scope and exhaustion | [CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md), "Transport limits" | TRN-0378, TRN-0379, TRN-0380 |
| CFG | l.134 | whether package defaults are accepted; a verified default for reset | [§14](#14-upgrade-and-verified-defaults) | CFG-0129 |
| PM | l.1252 | the maximum value supported for each resolver limit | [CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md), "Resolver limits" | PKG-0597 |
| CFG | l.266 | the configuration-preserving upgrade workflow | [§14](#14-upgrade-and-verified-defaults) | CFG-0134, CFG-0135 |
| PM | l.408 | whether continued execution depends on current package-signing trust | running realizations: signer-gated authority is invalidated immediately on live anchor/name withdrawal (`runtimeInvalidatePackageTrust`, `RDC-F3`); subsequent starts/restarts/recoveries of package-backed instances also verify via fresh PM handoff ([§1](#1-package-manager)) | PKG-0422 |
| PM | l.857 | the retrieval API and locator encoding of each Storage binding | every binding is an `lcn.storage_fetch` provider instance; the locators of `lcn_local_store`, `storage_module` and `https_fetch_module` ([§1](#1-package-manager), "Storage bindings and their locators") | PKG-0474 |
| PM | l.926-931 | the installation and inventory scope, shared state, and the root's path-comparison rules | the instance's own `install/`, never shared, its rules found at each start ([§1](#1-package-manager)) | PKG-0487, PKG-0488, PKG-0489 |
| PM | l.950 | the supported `os`, `architecture` and `abi` values and their matching rules | the host's platform, G73's values and rules ([§1](#1-package-manager)) | PKG-0493 |
| PM | l.1181-1183 | how a module reaches its packaged resources and data | through its schema-typed configuration only ([§1](#1-package-manager)); with `ui_views`, logosd itself reads a UI app's `basecamp-app-meta` and `resource` artifacts from the installed store, read-only and verified, for its pairing (G977; [§15](#15-presentation)) | PKG-0498 |
| PM | l.1721-1727 | the storage failure model under which installed state is committed | a write is complete once synced; the index replaced atomically ([§19](#19-state-at-rest)) | PKG-0610 |
| PM | l.1731 | the retention policy, reclamation and overload behaviour of installed-state snapshots and cursors | 8 cursors per origin, 256 aggregate; idle 60 s / max 10 min; per-origin LRU eviction; aggregate overload `MODULE_ERROR`; superseded snapshots not retained ([PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md) §15; [§12](#12-resource-bounds)) | PKG-0538, PKG-0539, PKG-0540, PKG-0541 |

The Package Manager's catalogs (PM l.834) and its bindings' retrieval and locators (PM l.854-857) are
documented in [PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md) §3 and §4, with the locator encodings in
`sdk/docs/STORAGE-FETCH.md` §5; the providers logosd's sessions bind, and their locators, are in §1
below (the duty row PM l.857). Its duties of l.926-931 (installation scope), l.950 (the platform profile),
l.1183 (resource access), l.1727 (the storage failure model) and l.1731 (the retention policy of
installed-state snapshots and cursors, built in step 5-6b) are rows of this table. The Credential
Store's (CS l.319, l.370, l.476) belong to a Credential Store, which it does not deploy (§25).
The other hits of the search are duties of a specification, a record or a message (for example HASH
l.35, R l.3265, T l.564), not choices of a deployment.

## 1. Package Manager

Items 1, 5b, 5c, 10b, 12b and 16a.

- **Hosted, when configured.** With a `package_manager` section in daemon-config ([DAEMON.md](DAEMON.md)
  §3; DECISIONS G399, G491), logosd composes the reserved instance `package_manager` of the module
  `logos_package_manager`, `hosted_dynamic`, from the library installed beside it (or
  `package_manager.artifact`), and hands it its `lcn.pm_input` as protected realization input (G400):
  the bindings to its Storage providers, the protected catalog, the resolver limits and a copy of the
  trust file the start accepted. It acquires the catalog over its own routes (G401, G402), inspects,
  installs, removes and updates packages against it ([PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md) §11, §14;
  DECISIONS G449), and serves authenticated Runtime handoffs (`get_runtime_handoff`, PM §12) for
  package-backed module selection (Step 5-8; §10).
- **Moving from an operator entry** (5-6a-1). Before 5-6a-1 the section named an operator instance
  (`package_manager.instance`); that field is now refused, naming `state` and `artifact`. The old
  installed state is not carried: the old instance's record (live, or a tombstone once it is removed from
  `modules`) keeps its state assignment, so the reserved instance starts on the new `state`, empty, and
  the operator installs again. The old state directory is the operator's to keep or delete. There is no
  migration code. A module still comes from daemon-config as an artifact path with
  its digest (§10). `lcn-pkg`, the LGX parser and the resolver are also tools (DECISIONS I49, I69).
- **Upgrading logosd** (DECISIONS G505). An upgrade whose companion libraries only change bytes keeps
  the session: logosd lists `package_manager` and `lcn_call` for artifact adoption, so the next start
  gives their retained records the new hashes, and both keep their state (the installed packages, the
  kept catalog) and grants. The start log names each library's source, and the Runtime's line both
  digests. A re-pinned Package Manager contract, or a new `lcn_call` settings schema, is a changed fact:
  such a logosd cannot start an existing session ("… cannot be upgraded in place (G505)"), which then
  needs a replacement, still on the end list. One daemon-config value is such a fact:
  `package_manager.state`, the Package Manager's state assignment. It cannot change under an existing
  session, which refuses it the same way; every other setting is provisioned or kept beside the
  records. `test_system_facts` and `test_daemon_facts` pin these facts, and rewriting their tables is
  a decision (DECISIONS G569, G685). An override (`package_manager.artifact`, `cli.artifact`)
  must carry its companion's id; over a kept session it keeps the state and grants too, and the
  Package Manager's contract check still applies. An `lcn_call` override expecting other settings fails
  at its own init. The three static system instances, the orchestrator, the ctl instance (`logosctl`)
  and the Capability Authority, are linked into logosd and follow its upgrade as G569 rules (BCP l.371):
  their code is the new logosd's, their records are kept, and nothing an operator configures, the
  preparations included (§13), enters their values.
- **The installed-files format** (DECISIONS G505). The Package Manager's `install/` has one format number,
  in its index. A newer library writes its format only at a commit, never at opening; after that an
  older library refuses the root at start, naming both numbers, and changes nothing.
- **Source kinds** (BCP l.343-349): `lgx` is realized, from a Storage binding's object (PM §7.1, §13);
  `nix` is not, and a request that selects it is answered `unsupported-source` (PKG-0190). No
  provenance profile is selected (below).
- **Storage bindings and their locators** (PM l.857). A binding in `package_manager.storage` is a name and
  an operator `hosted_dynamic` instance that provides `lcn.storage_fetch`; the retrieval API is that
  contract's `stat_object`, `read_object` and `fetch_readiness`, over one route per binding
  ([PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md) §4). The Package Manager fetches only through these routes: it embeds no storage
  library and no HTTP client. A locator (a source's `object`) means what its provider says:
  - **`lcn_local_store`**, installed with logosd (`lib/logos-core/liblcn_local_store`): a read-only
    directory of content-addressed files, its `root` set in the instance's configuration. A locator is the
    32-byte BLAKE3-256 digest of the object, naming the file `<root>/<64 lowercase hex digits>`; any other
    length is `invalid-locator`. It reads no network and writes nothing.
  - **`storage_module`** (Logos Storage), a module package of its own: the binary form of a manifest CID
    (`sdk/docs/STORAGE-FETCH.md` §5).
  - **`https_fetch_module`**, a module of its own: the bytes of an `https://` URL (at most 4096, no
    fragment, no user information); it refuses other schemes and addresses that resolve to loopback,
    private or link-local ranges, at the first lookup and at every redirect. The owner decided on
    2026-12-09 that logosd ships it beside `lcn_local_store`; this logosd does not yet, so a binding to it
    names an instance with its own `artifact`. A host allowlist and method-narrowed routes for it are still
    open.
- **The target platform** (PM l.950; DECISIONS G453, G73). The Package Manager installs for the host it
  runs on, since the Loader that uses the artifacts runs there too. The values: `os` `linux`,
  `darwin` or `windows`, `architecture` `x86_64` or `aarch64` (`x86_64` only on Windows), `abi` `gnu` or
  `musl` on Linux (as the build), none on Darwin and `mingw` on Windows. The values the profile defines
  are those and `android`, `ios` and `msvc`. The rules: each field a variant names matches a defined value byte for byte, a value with
  no defined rule never matches, a field it leaves out constrains nothing, and the first compatible
  variant in declared order is selected; with none, `incompatible-platform`.
- **The installation root** (PM l.924-934; DECISIONS G444). Step 5-5-2 builds it and step 5-5-4's
  operations install into it. Its scope is choice (a) of the owner's question Q5, answered on
  2026-11-22.
  - **Place and scope:** `install/` in the Package Manager instance's own state directory
    (`state/modules/<assignment>/install/`, [§9](#9-directories-and-state)). The inventory is the service
    instance's (PM l.927): one per Package Manager instance, and two instances never share one, since
    each has its own state assignment. No setting names another root or a shared store, so there is no
    shared mutable installation state and no shared artifact storage (l.929-931). A second writer on the
    same root is refused by the root's lock (`install/lock`), and that instance does not start.
  - **Layout:** `index`, the committed set; `r/<rid>/`, one installed record in a directory of 128 random
    bits (`a/` the selected variant's files, `m/` the signed manifest, its signature and the record);
    `spool/`, the archives of running operations; `lock`. Directories are 0700 and files 0400, and
    nothing in it is made executable.
  - **Path-comparison rules** (l.924): those of the filesystem holding the root, found at each start, not
    from the operating system's name alone (l.932). They are case-insensitive on Darwin, and on Linux
    when a probe in the root finds that the filesystem folds case (a casefold directory, vfat, exFAT).
    LGX paths are NFC, so no normalization differs. A selected variant whose paths or directory prefixes
    collide under these rules is refused before anything is written. The root is built for POSIX
    systems (Linux and Darwin), as the hosted Package Manager is.
  - **Inside the root** (PM l.932-933): every entry is created relative to a directory the extraction opened,
    never following a link, so no destination can leave the root; an existing name or a planted link
    fails the installation with `artifact-integrity-failed`.
- **Resource access** (PM l.1180-1185; DECISIONS G93, G444). The convention is the implementation's,
  stated in [PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md) §13, "Resource access". For the operator: a module
  that should read a file gets the file's location in its configuration.
- **The baseline only** (G404). The Package Manager applies the package-signature and
  artifact-verification baseline (PM §4.1, §4.3, §4.4) and selects no catalog or provenance profile: it
  provides no authenticated catalog ordering, freshness or external anchoring, and claims no package
  provenance ([PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md) §6).
- **Does continued execution depend on current package-signing trust acceptance** (PM l.408; updated at `RDC-F3`)?
  1. **Already-running realizations and ongoing authority (`RDC-F3`):** When a package trust anchor or
     package name is withdrawn live (`logosctl trust anchor remove|remove-names` or `reload-package-trust`),
     `logosd` stops `package_manager`, writes the new trust and its mark, and calls
     `runtimeInvalidatePackageTrust`, which clears the withdrawn signer from running package-backed
     instances' authority attributes and invalidates cached CA decisions (so signer-gated routes/calls fail
     immediately), before it starts `package_manager` again. Already-running module processes are not
     force-killed by trust withdrawal alone, but lose signer-gated authority immediately and cannot restart
     or recover under the withdrawn signer. Only rules that select by `signers` react: a rule that names the
     package alone, or no package, keeps allowing a running instance whatever its signer's trust is now. A
     deployment that wants a withdrawal to end what a running package may do names the signer in its rules,
     or stops the instance. The same key identifier with another public key is a withdrawal of the old key.
  2. **Subsequent starts, restarts, and recoveries of package-backed instances: yes.** Every start, restart,
     or recovery of a package-backed instance requests a fresh authenticated Package Manager handoff
     (`get_runtime_handoff`, D2 / TF-44), which verifies the installed package against the trust the
     Package Manager holds (including live additions and withdrawals). Removing the package or revoking its
     trust anchor (without a currently trusted replacement signer under an equal `manifest_commitment`) refuses
     the next start, restart, or recovery (`signature-verification-failed`).
     Under signer rotation with an equal `manifest_commitment` signed by a currently trusted anchor, recovery
     succeeds and retains the originally accepted signer in the execution summary.
  3. **Ongoing Capability Authority policy decisions: yes on handoff / equal-commitment signer rotation (`PKG-0423`, `RUN-0996`; D8 lifted).**
     The attribute source (§11) records `selection.package` and `selection.signer` (the currently verified
     signer public key) for package-backed instances, matching `packages` and `signers` selectors. When a
     package-backed instance starts, restarts, or recovers under an equal-commitment signer rotation to a
     new trusted signer, the Runtime updates `selection.signer` in the attribute source and invalidates
     cached authority decisions so subsequent policy evaluations reflect the rotated signer while already-running
     realizations are never re-verified mid-run.
  4. **Non-package instances: no.** `direct_static`, `direct_dynamic`, and explicit-artifact `hosted_dynamic`
     instances never consult package-signing trust and carry neither package nor signer in their selection.

## 2. Protected inputs

Item 2. Each is a file of the session, owned by its user, mode 0600 in 0700 directories
([DAEMON.md](DAEMON.md) §2); a session others can access is refused.

| Input | Representation | Written by | Validated | Replaced |
|---|---|---|---|---|
| daemon-config, the authority policy in it, module configuration values, `state_transfers` | one deterministic-CBOR `lcn.daemon_config` ([DAEMON.md](DAEMON.md) §3) | `logosctl init`, `daemon config set`; live via `logosctl` admin mutators (`policy`, `remote`, `group`, `orchestration`, `daemon`, `reload-package-catalog`) | the five checks of DAEMON.md §3, at `set`, before every live mutation (with BLAKE3 disk-digest conflict guard), and at every start | startup-only fields at the next start; operator policy, catalog, remote listeners/exports/facades/nodes, host groups, orchestration, routing/ordering/stop-deadlines, and declarations also live over `ctl.sock` |
| the package trust file and its mark | `lcn.package_trust` (a Tier 4b `lcn.trust_file` is still read), `lcn.trust_mark` (§6 there) | `init`, `trust anchor …` (auto-online or offline), `trust development` (offline), `trust reestablish` (offline); live `reload-package-trust` | at every start, and by every writer/reloader before it writes: the schema and its 1 MiB bound, the rules (canonical order, exact names, nothing selected), key separation from the evidence keys; revision continuity (rollback and changed contents refused); online reloads keep `development`, `catalog`, and `provenance` unchanged (`[D27]`) | anchor/name additions and withdrawals live via `reload-package-trust` / auto-online `logosctl trust anchor` (`runtimeInvalidatePackageTrust`, `RDC-F3`); `development`, `catalog`/`provenance`, and `reestablish` offline at the next start |
| the evidence key and its binding | `lcn.ev_key_binding` (§6 there) | `init`, `trust evidence-keys rotate` | the binding names this Runtime (§3 check 4) | at the next start |
| the remote trust input and its mark (with `remote.enabled`) | `lcn.remote_trust` (`logos-core-nim.remote-trust.v2`), its records RUNTIME's `logos.runtime_trust` unchanged; `lcn.remote_trust_mark` (`logos-core-nim.remote-trust-mark.v2`, §6a there) | `remote trust init`, `reestablish`, `anchor …`, `enroll …`, `import`; live via `reload-remote-trust` | at every start, and by every writer/reloader before it writes: the schema and its 16 MiB bound, the rules, the loader report; revision continuity (rollback and changed contents refused) and the trust-record rules per key (a stale or omitted record refused) | at the next start, or live via `reload-remote-trust` (`runtimeUpdateRemoteTrust`) |
| the TLS credential (with `remote.enabled`) | `key.p8` (PKCS#8 ML-DSA-65), `cert.der`, `peer.cbor` (`logos-core-nim.remote-peer.v2`, §6b there) | `remote credential new`, `rotate` | at every start: present, ML-DSA-65 key matching the ML-DSA-65 certificate (pre-`513c8faa` P-256 fails closed, `Owner A3`), the peer file naming both; a pending rotation taken up | at the next start (a rotation is a cutover) |

**Online replacement** (DECISIONS G966; `RDC-D1`, `RDC-F2`, `RDC-F3`, `RDC-F5`, `RDC-F6`). Owner-only
commands on the `logosctl` socket ([DAEMON.md](DAEMON.md) §7b) replace protected inputs live while
`logosd` runs, serialized under a mutex and guarded by BLAKE3 disk digests (`conflict` fail-closed on
external offline edits):
- **Package trust and catalog (`reload-package-trust`, `reload-package-catalog`, auto-online `logosctl trust anchor ...`):**
  validates the new value as a start would, stops `package_manager`, writes `trust.cbor` or
  `daemon-config.cbor` atomically and, for the trust, advances `trust-mark.cbor` and invokes
  `runtimeInvalidatePackageTrust` (clearing withdrawn signer trust and invalidating cached authority
  decisions, `RDC-F3`), swaps `package_manager`'s protected input, and restarts `package_manager` without
  interrupting sibling modules (file -> mark -> Runtime -> swap). A trust change never goes back once its
  file is written: after a failure `package_manager` stays stopped, and the same reload again, or a restart
  of logosd, finishes it. `development`, `catalog.selected`, and `provenance.selected` changes remain strictly offline-only (`[D27]`).
- **Authority policy (`logosctl policy replace|add-rule|remove-rule`):** mutates operator policy rules only,
  always recomposing mandatory system rules S1–S22 and deny guards (S4, S5, S7, S8, S12, S16), persists
  atomically to `daemon-config.cbor`, and applies immediately via `runtimeReplacePolicy`. A change that
  gives `logosctl` itself more control authority, or any module one of three Runtime Control methods, is
  refused live and made offline (§17).
- **Remote trust & exposure (`reload-remote-trust`, auto-online `logosctl remote trust ...`, `remote listener|export|open-admission|facade|node`):**
  live remote trust reloads via `runtimeUpdateRemoteTrust` close revoked peers' PQ TLS connections and
  invalidate CA forwarded-consumer evaluation immediately; `--persist` listener/export updates also sync
  `ExposureSink` digests (`RDC-F2`) so subsequent non-`--persist` disables survive restart. Enrolling a
  Runtime, a peer's new key, and opening anything under Open Admission need an operator rule (§17).
- **Host groups, orchestration, routing, ordering, stop-deadlines, declarations:** validated via `prepareDaemon`,
  persisted atomically, and pushed live (`runtimeUpdateHostGroup`/`runtimeRemoveHostGroup`,
  `runtimeUpdateOrchestration` while preserving S5's raw RC denial, and `lcn_call` `sync-nodes`).
Startup-only settings (`storage_dir`, `runtime_id`, host binaries, `remote.enabled`, TLS credentials,
`remote trust init|reestablish`, `trust development|reestablish`, `host_groups[].bootstrap_digest`,
`ui_views`) remain strictly offline and require a `logosd` restart.

**Revocation.** A grant's end, its expiry, a live policy removal/replacement (`runtimeReplacePolicy`), a
live package trust anchor/name withdrawal (`runtimeInvalidatePackageTrust`), and a live remote trust
enrollment revocation (`runtimeUpdateRemoteTrust`, closing the peer's PQ TLS connection and failing CA
evaluation for its forwarded consumers) all take effect at once while `logosd` runs (CA §8). A removal
that names an anchor or package name the file does not hold withdraws nothing and is refused, so a mistyped
revocation is reported, not taken for one (BCP l.364). A withdrawn development switch or rotated evidence
or TLS key still takes effect at the next start.

## 3. Authority policy

Item 3. The format is `logos-core-nim.authority-policy.v1` ([AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md)).
logosd merges the operator's rules with its system rules S1–S5, S6–S8 when it composes the CLI
module `lcn_call`, and S9–S12 with a `package_manager` section (the Package Manager's routes to its
Storage providers, and what `logosctl` may not do to it), which are derived and not configurable ([DAEMON.md](DAEMON.md) §5). Administration is
the offline path of §17. The explicit permissions of the bootstrap and system instances: host-ambient for
`orchestrator`, `logosctl`, `authority` and `lcn_call`, written by logosd; the Module Loader holds it by construction ([PERMISSIONS.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PERMISSIONS.md), "What BCP asks to
be documented"). `allow-all` is accepted only with the development switch on (§20).

## 4. Transport

Items 4a, 4b and 4c.

- **Local:** `logos.local.unix-stream`, the only local profile, with endpoints under `<session>/run/ep/`
  ([CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md), "Unix-stream endpoints and peer checks").
- **Remote:** `logos.remote.tls-tcp` (Mutual Runtime Enrollment) and `logos.remote.open.tls-tcp` (Open Admission, `PLAN-C1..PLAN-C3`, separate exporter-bound provider connection `share_control_connection: false` only), with `remote.enabled` and `runtime.remote_program` (the `logos_remote` program) over post-quantum ML-DSA-65 TLS 1.3. Remote listeners and provider exports are disabled by default; the
  deployment's records are `remote.listeners` and `remote.exports` in the daemon configuration,
  validated as Runtime Control validates the same records, a bad one refusing the start (RUNTIME
  l.3319-3321; DECISIONS G412). Each enabled listener is one `logos_remote` process that logosd spawns,
  supervises and ends with itself ([REMOTE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/REMOTE.md), "The listener process and its end"; G411).
  A listener with `runtime_control_enabled` serves Runtime Control to enrolled Runtimes' consumers, as
  a capability-authority policy with `runtimes` rules allows (G413, G415); `policy: allow-all` with
  `remote.enabled` refuses the start. **Which changes last** (Q4): a listener's `enabled` or
  `runtime_control_enabled`, or an export's `enabled`, turned off through Runtime Control stays off
  across restarts and crashes until its configuration entry changes, Runtime Control enables it, or
  `logosctl remote exposure reset` removes it; an enable through Runtime Control lasts for the run
  ([DAEMON.md](DAEMON.md) §6c). `quic` records are kept, and enabling one is `MODULE_ERROR` (not supported; dropped 5-12 under E2).
- **The target side** (item 4b; steps 5-7a-3, 5-7b): an enabled export through an enabled listener serves
  its provider's sessions to an enrolled Runtime's consumer, and Runtime Control event subscriptions
  (`subscribe`/`unsubscribe`; G413 interim lifted) deliver events for exported providers while hiding
  unexported ones (`RUN-0676`/`RUN-0677`). A forwarded consumer's `establish_route` or `renew_route` makes
  a `remote-transport` route for an exported local provider (whose one-time ticket is bound to the listener
  and the consumer's Runtime, admitted on the same authenticated connection; RUNTIME §9.3.8; DECISIONS G414;
  [REMOTE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/REMOTE.md), "Remote routes to this Runtime's providers"), or returns a
  `route_continuation` for an exported remote-module facade (`TXT-0188`). logosd's diagnostics record each
  admission, refusal and end, and each failed handshake at a listener (G417, G570, G571; [DAEMON.md](DAEMON.md) §10).
- **The source side** (item 4c; steps 5-7a-4, 5-7b): with `remote.enabled` and `runtime.remote_program`,
  consumers authorized by a `remote-use` rule for the Runtime and its address acquire bindings to actively
  enrolled Runtimes with `connect_remote` through one supervised `logos_remote target` process per target
  Runtime (G416, G572, G575). `remote.facades` configures local `remote-transport` facade provider records
  (routing state only, never local instances or execution intent; `RUN-0286`) with consumer-attributed
  refresh bounded by `remote.facade_freshness_ms` (100–3,600,000 ms, default 30,000 ms; NL-07 states) and
  transparent continuation resolution bounded by `remote.max_continuation_hops` (1–16, default 4; resolved
  routes connect directly to the final target Runtime and survive stopping intermediate facades, `TXT-0187`).
  Materialized remote routes connect a hosted consumer directly to the target process's unix-stream local leg
  (`consumer host <-> target process <-> TLS <-> listener process <-> provider host`), never routing module
  payloads through logosd (G573). `lcn_call` receives configured remote nodes from `remote.nodes` (G418),
  supports `--provider` facade selection and consumer-attributed refresh, refuses marked methods on remote
  nodes and `remote-transport` facades locally, follows continuations only over configured node addresses
  (`hops.nim`) for both `call` and `subscribe`, supports remote RC event subscriptions (`events --node`),
  and releases its remote bindings before destroy.

## 5. Trust inputs

Items 5a–5d.

- **Call-evidence signing** (5a): one evidence key per session, made by `logosctl init`, bound to the
  Runtime id and rotated offline (DECISIONS G149; [DAEMON.md](DAEMON.md) §9). A rotation applies at
  the next start; the retired key keeps its binding and loses its secret half.
- **Package signing** (5b): the package trust file, `<session>/trust.cbor` (`lcn.package_trust`;
  [DAEMON.md](DAEMON.md) §6; DECISIONS G396, G397, `RDC-F3`): the baseline profile
  `logos.package-signing.cose-sign1-slh-dsa-sha2-192s` and each anchor's kid, 48-byte key, exact package
  names and development marker, all under one revision with its continuity mark. It is checked at every
  start and by every writer/reloader. `logosctl trust anchor add|remove|add-names|remove-names` operate
  auto-online when `logosd` is running (falling back to offline under session lock when stopped, or with
  `--offline`), pushing both additions and anchor/name withdrawals live via `reload-package-trust` and
  `runtimeInvalidatePackageTrust` (§2, "Online replacement"); `development`, `catalog`/`provenance`
  profile selections, and `reestablish` remain strictly offline (`[D27]`).
  No anchor may use a call-evidence key. The Package Manager receives a copy at every start and live reload (§1;
  [DAEMON.md](DAEMON.md) §6).
- **Package provenance and source evidence** (5c): none selected. The trust file's `provenance` section
  is empty, baseline package-signature verification is claimed, and a file that selects a provenance
  profile is refused (DECISIONS G398; dropped 5-11 under E2).
- **Remote Runtime enrollment** (5d): the remote trust input, `<session>/remote/trust.cbor`
  (`lcn.remote_trust`; [DAEMON.md](DAEMON.md) §6a; DECISIONS G408): the complete remote trust-anchor set
  and the enrollment records in RUNTIME's published schema, under one revision of its own with its own
  continuity mark, apart from the package trust file. `logosctl remote trust anchor add|remove`,
  `enroll add|revoke`, and `import` operate auto-online when `logosd` is running (pushing live via
  `reload-remote-trust` -> `runtimeUpdateRemoteTrust`, immediately disconnecting revoked peers and
  invalidating forwarded-consumer CA decisions), falling back to offline when stopped; `init` and
  `reestablish` remain strictly offline (`RUNTIME §9.3.7`). Each
  anchor is a direct anchor, a peer's own self-signed certificate (G324); the Runtime's own credential
  is `logosctl remote credential`'s (§6b there; G409), its key apart from every other key.
  **Interoperation** (TRANSPORT l.1245): this implementation accepts only direct anchors, so a peer of
  another implementation must support the direct-anchor case to enroll this Runtime's certificate, and
  must present a certificate DER-equal to an anchor this Runtime holds. Two Runtimes of this
  implementation interoperate. The listener processes use it (§4).

Each trust input has its own file and purpose (SEC l.521).

## 6. Module Loader mappings

Items 6a and 6b. The Loader is built in, `direct_static`, bound first, never configured
([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "The Module Loader").

| Strategy | Where the module runs | Selected by |
|---|---|---|
| `direct_static` | in logosd | logosd's own two bindings, `lcn_orchestrator` and `logosctl`, and the library's `logos_capability_authority`; an operator `direct_static` module is refused |
| `direct_dynamic` | in logosd: a verified copy of the artifact under `work/`, mapped | a `modules` or `declarations` entry |
| `hosted_dynamic`, placement `process` | in a `logos-module-host` process of its own, under logosd's user | the same, with `runtime.module_host` set (logosd's default sets it); the CLI module `lcn_call`, from the library installed with logosd or `cli.artifact` ([DAEMON.md](DAEMON.md) §7a); `package_manager` by default |
| `hosted_dynamic`, placement `sandbox` | on Linux and macOS, in a `logos-module-host` process that confines itself at the OS kernel boundary before it loads the module's library (§8; none on Windows) | a `modules` or `declarations` entry (including `strategy: "package"`), or opt-in `package_manager.placement: "sandbox"`, when the startup OS sandbox probe succeeds |

- `sandbox` is advertised only when the startup platform probe succeeds (Linux Landlock+seccomp,
  macOS Seatbelt outside an outer Seatbelt sandbox; no `sandbox` is claimed on Windows, §8); when
  unavailable (for example, Linux kernels without Landlock, or macOS inside an outer Seatbelt
  sandbox such as Nix builds), the Loader omits `sandbox` and fails closed with
  `unsupported-strategy` (`LDR-0067`) without loading module code.
- `container` is never advertised. A descriptor naming it is refused with `unsupported-strategy`
  before any artifact is read (L l.377); this Runtime never selects another strategy in its place.
- `force_release: true` is advertised whenever `hosted_dynamic` is active (`[AMEND LOADER §4]`, `C3`);
  `host_groups: true` is advertised on POSIX and Windows (Linux, macOS, and Windows; `G1311`–`G1314`).
  `host_channels` remains POSIX-only (`G1129`).
- **Shared module host groups (`host_groups`, `[AMEND BCP §5.2]`, `[AMEND BCP §5.4]`, `G1240`–`G1249`, `G1311`–`G1314`):**
  on POSIX and Windows, operators may group compatible `placement: "process"` modules into one shared
  `logos-module-host` process (see [DAEMON.md](DAEMON.md) §7d). UI-view isolation (`BCP-A001`, `[AMEND BCP §5.4]`)
  unconditionally refuses `basecamp_view` and any configured `ui_views.intents.module` from every host
  group. Shared-failure recovery is owned by `logosd`'s single-owner `GroupRecoveryCoordinator`
  (`bootstrap-only`, `bootstrap-then-serial` with `settle_ms` canary attribution and durable
  quarantine in `state/host-groups.cbor`, `bootstrap-then-all`, or `disabled`), suppressing
  `lcn_orchestrator` retry on every configured group member (including `disabled`, `D2-C4`).
- The strategy is required in every entry: logosd chooses none. `logosctl init --print-template`
  writes `hosted_dynamic` with placement `process` for operator modules.

## 7. Permission definitions

Item 7. logosd always selects a permission profile: `logos-core-nim.permission-profile.v1` (frozen)
by default, or opt-in `logos-core-nim.permission-profile.v2` or `logos-core-nim.permission-profile.v3`
via `permissions.profile` (DECISIONS G110, G279, G283, G1134).

| Permission | Profile | Constraints | Facility classes | Enforced by | When it cannot be enforced | When revoked |
|---|---|---|---|---|---|---|
| `logos-core-nim.host-ambient` | `v1`, `v2`, `v3` | the empty map (`0xa0`) | all seven (CA l.396-402) | Runtime admission (`direct_*`, `process` only; refused on `sandbox`) | the start or recovery is refused | the Runtime stops the execution form; intent is kept |
| `logos-core-nim.fs-read` | `v2`, `v3` | `{ paths: [* tstr] }` | filesystem | OS sandbox (`sandbox` only; refused on `direct_*`/`process`) | the start or recovery is refused (`CAP-0084`) | the Runtime stops the execution form; intent is kept |
| `logos-core-nim.fs-write` | `v2`, `v3` | `{ paths: [* tstr] }` | filesystem (noexec) | OS sandbox (`sandbox` only) | the start or recovery is refused (`CAP-0084`) | the Runtime stops the execution form; intent is kept |
| `logos-core-nim.net-outbound` | `v2`, `v3` | `{ ? protocols, ? scope, ? tcp_ports }` | network | OS sandbox (`sandbox` only) | the start or recovery is refused (`CAP-0084`) | the Runtime stops the execution form; intent is kept |
| `logos-core-nim.net-listen` | `v2`, `v3` | `{ ? protocols, ? scope, ? tcp_ports }` | network | OS sandbox (`sandbox` only) | the start or recovery is refused (`CAP-0084`) | the Runtime stops the execution form; intent is kept |
| `logos-core-nim.process-spawn` | `v2`, `v3` | `{ ? max_processes }` | process | OS sandbox (`sandbox` only) | the start or recovery is refused (`CAP-0084`) | the Runtime stops the execution form; intent is kept |
| `logos-core-nim.resources` | `v2`, `v3` | `{ ? max_memory_bytes, ? max_open_files, ? max_file_size_bytes, ? max_cpu_seconds }` | resources | OS sandbox (`sandbox` only) | the start or recovery is refused (`CAP-0084`) | the Runtime stops the execution form; intent is kept |
| `logos-core-nim.display` | `v3` | the empty map (`0xa0`) | display / presentation | OS sandbox (`sandbox` only; gates `host_channels` with `require_display: true`) | the start or recovery is refused (`CAP-0084`) | the Runtime stops the execution form; intent is kept |

An unknown permission and one that cannot be enforced are refused (CAP-0074, CAP-0084). Operator
`sandbox` instances without an explicit `permissions.initial` entry default to `[]` (default-deny
OS sandbox); `direct_*` and `process` instances default to `logos-core-nim.host-ambient`. Details
and the platform enforcement matrix:
[PERMISSIONS.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PERMISSIONS.md).

## 8. Isolation and the data path

Items 8a, 8b and 8c.

**Isolation (8a).** A `direct_*` module shares logosd's address space. A `hosted_dynamic` module runs in
a separate process: its own address space, a process group of its own that is killed after every end
of the host, an environment of only `module_host_env`, and the descriptors listed in
[HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Module Hosts". Every process runs as logosd's user. The CLI module
`lcn_call` is such a module; the terminal descriptors a launcher hands it are its own for the command.
The Package Manager and its Storage providers are such modules too: logosd composes the Package Manager
`hosted_dynamic` (defaulting to `placement: "process"`, with opt-in `package_manager.placement: "sandbox"`)
and refuses a `package_manager` section whose Storage instances are not `hosted_dynamic` (DECISIONS
G399, G491), so no archive enters logosd's process.

**Sandbox controls (8b).** On Linux and macOS, under `placement: "sandbox"` with
`permission-profile.v2`, the Module Host confines itself on its main thread before it starts worker
threads or loads the module's library: Landlock, `NO_NEW_PRIVS`, a seccomp filter and `setrlimit` on
Linux; Seatbelt (`sandbox_init`) and `setrlimit` on macOS
([PERMISSIONS.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PERMISSIONS.md)). Core's
tests show that order; logosd's do not.

- **Default.** A sandboxed host is denied everything outside its own `state_dir` (read and write, no
  execute) and the route connections the Runtime brokers; it has no `AF_UNIX` access to
  `endpoint_dir`. A constraint the platform cannot enforce refuses the start before module code loads.
- **Grants.** A `v2` permission on a sandboxed instance needs two things: the instance's permission
  settings, and an authority rule the operator writes that lets the start carry it. logosd's bootstrap
  rules carry only the ambient scope (`logos_daemon/compose.nim`, the orchestrator's start rule).
- **What logosd's suite tests** (`tests/test_daemon_sandbox.nim`): default deny for reading, for writing
  and for a Unix connect, and one `fs-read` grant that reads its directory and nothing else. The other
  permissions (`fs-write`, `net-outbound`, `net-listen`, `process-spawn`, `resources`) rest on core's
  suite.
- **Not confined on Linux at this revision** (Fable's Track B review, 2026-12-09, findings 2, 4 and 6):
  signals, below Landlock ABI 6 (kernels before 6.12), so a sandboxed module can signal any process of
  logosd's user; changes of file metadata by path (`chmod`, `chown`, extended attributes, times) and
  `stat` of any path; and input injected into a terminal logosd was started on (`TIOCSTI`).
- **Windows — unsandboxed execution (`O11`, `G998`, `G1127`, `G1135`).** No `sandbox` placement is
  claimed on Windows (`G998`), and `logos-core-nim.display` (`G1135`) and `host_channels` (`G1129`) are
  refused there. Its confinement (AppContainer and a Job Object) has no passing live test (logosd's
  `test_daemon_sandbox` has been red on Windows since `ca32ede`), and the Track B fixes stop offering
  it until one passes. Consequently, on Windows every hosted native module — including third-party
  package-backed backends and `host_groups` members — runs under `placement: "process"` with
  `logos-core-nim.host-ambient` (and an explicit `host_program` assignment such as `"plain"` when
  `runtime.require_host_assignment` is active, `G1127`) **unsandboxed under the current Windows user
  account**. `logosd` does **not** enforce OS-level filesystem, network, process, or resource
  restrictions on Windows: a `process`-placed module can read and write the user's files, access the
  network, inspect or signal other processes of the same user, and reach `logosd`'s own session files.
  Installers and operators deploying third-party Windows modules must surface this plain-words notice
  before enabling execution (`O11`).

**Not supported (8c).** Placement `process` is a separate address space, **not a sandbox** (DECISIONS
G265): a `process`-placed hosted module has the filesystem, network, device, process and credential
access of logosd's user, and no operating-system resource control is applied. Per-module device and
credential controls are not supported on any placement. A process the module moves out of its
group or session outlives the host. Processes of the same user can reach each other's sockets and
files (CONFORMANCE, "Properties not claimed"). So it is with the Package Manager's protected input: its
file is written by logosd's Runtime, owner-only, which keeps other users out; any process of logosd's
user can replace it between the write and the Package Manager's read ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md),
`protected_inputs`). A payload module's own network behaviour, beside its peers, is in §26.

**The data path.**

- A module placed `direct_dynamic` runs inside logosd, and so do its payloads; `init` writes
  `hosted_dynamic` for operator modules, and `strategy` stays required.
- A hosted consumer of a provider in logosd's process (a `direct_dynamic` module, or the Capability
  Authority) is served at an endpoint in logosd (DECISIONS G257).
- Otherwise no method payload and no event data goes through logosd or `logosctl`: hosted consumers
  and providers exchange payloads over the route's socket; the Runtime decides the Hello, each call
  and delivery from names, roots and connection numbers.
- **Calls from the command line** (`logosctl call`, `describe`) take the same path: provider host ⇄
  `lcn_call`'s host ⇄ the terminal. `lcn_call` is the consumer and writes the result to the descriptors
  the launcher passed it; the launcher sees only an exit status, and logosd only the route's control
  ([DAEMON.md](DAEMON.md) §7a). Argument values pass through the launcher because the user typed them.
- A state transfer by `copy` passes the module's state through logosd's Runtime thread in one 64 KiB
  buffer, zeroed after use; `move` reads nothing.
- What does cross logosd (control path, not payloads): Runtime Control requests, responses and events,
  module configuration values (stored by the Runtime, handed to a host at init and apply), a provider's
  call surface, call-record roots, and reported failure text in diagnostics (attributed, §23). A Module
  Host's stdout and stderr are inherited descriptors and do not pass through logosd's memory.
- **The Package Manager's data path** (G402): the catalog and the archives travel over its own routes
  from the Storage provider's process to the Package Manager's; logosd issues the routes and decides
  their Hello, and never carries a catalog, an archive or the trust input.
- **The trust in the host program** (DECISIONS G273, G274): a hosted provider's host checks and
  commits its calls and reports its call records' roots; what it sends a consumer and those roots rest
  on the host program. CONFORMANCE, "Properties not claimed", says so.

## 9. Directories and state

Item 9.

- **Directories.** The session tree of [DAEMON.md](DAEMON.md) §2: every directory 0700, every file
  and socket 0600, owned by logosd's user. The one exception is the Loader's copy of a dynamic
  artifact, `work/lcn-artifacts-…/`, made 0500 before it is hashed and mapped, so that the bytes
  mapped are the bytes verified. `run/` is recreated at each start; `work/` is never emptied.
- **State realization.** An instance with persistent state gets `state/modules/<assignment>`, keyed by
  its state assignment, not its instance id (DECISIONS G143).
- **Reserved names.** `.lcn-protected-input` and its temporary names `.lcn-protected-input.<32 hex>`
  are reserved in every state directory (DECISIONS G400): the protected realization input's file,
  written before each realization attempt's initialization and removed when it returns, at release
  and at retirement. A state transfer by `copy` skips them; a backup of the state directory does
  not, so it may hold the input while an attempt runs ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md)). The Package
  Manager's own state is `catalog.kept`, the last catalog it accepted, and `install/`, its installation
  root ([§1](#1-package-manager)), both under its state assignment ([PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md)
  §3, §8). `install/` is reserved in the Package Manager's state directory; nothing else writes in it,
  and its own start deletes what its index does not name (DECISIONS G445).
- **Retention.** Retiring an instance keeps its state directory ("retired; its state directory is
  kept"). Nothing removes it but `logosctl state purge` (§19).
- **Cleanup.** At start the Runtime removes the `+transfer-…` and `+purge-…` names an interrupted
  transfer or purge left. Restart-lock files under `work/hosts/` hold no data and stay.
- **Recovery.** After a run that did not complete shutdown, each stored instance that was `loaded`,
  `ready` or `stopping` is restored as `error` (`host-terminated`; RUNTIME l.3634); bringing it back is a
  resumption, not a retry, and is not charged to the restart policy (DECISIONS G193, G289; RUNTIME
  l.3638). After a completed shutdown that left an instance `stopping` past the shutdown grace, a direct
  one completes its stop at the next start and a hosted one completes it once its restart lock is free
  (DECISIONS G357). A hosted instance whose Module Host of the previous
  run may still be alive keeps `realization` `unknown`, and its start and recovery answer NOT_READY,
  until its restart lock can be taken (DECISIONS G275). After a Module Loader loss logosd exits 4 and a
  service manager starts it again ([DAEMON.md](DAEMON.md) §15).
- **Migration.** `state_transfers` gives a replacement instance another's state at the next start,
  by `move` (a rename) or `copy` ([DAEMON.md](DAEMON.md) §11; DECISIONS G92, G143, I96). No socket
  command moves state.

## 10. Declaration selection

Items 10a and 10b (DECISIONS G55, G311).

- **10a.** The accepted declarations are daemon-config's `modules` (the configured instances) and
  `declarations` (what `logosctl module create` may instantiate): one declaration per module name,
  protected input. `create_module` for a name with no declaration is refused as a denied request; a
  created instance keeps the declaration it was created from. logosd links two bindings and keeps no
  signed package declaration for them (R l.1317).
- **10b.** Exact package/version pinning is supported (Step 5-8):
  - **Configured entries** (forms `(a)` and `(a2)`): `modules` and `declarations` entries with
    `implementation: { strategy: "package", placement: "process", package: { package, version } }`,
    requiring a `package_manager` section; logosd automatically orders `package_manager` ahead of
    configured package-backed entries and sets `permissions.default_package_permissions` to `[host-ambient]`.
  - **Opt-in runtime pins** (form `(b)`): enabled offline via `package_manager.allow_runtime_pins = true`,
    stored durably in `<session>/state/package-pins.cbor` (0600, `logos-core-nim.package-pins.v1`) with
    optional `placement` (`"process"` default or `"sandbox"`, `G1139`) and requester uid/pid provenance,
    administered via `logosctl module create MODULE --package NAME@VERSION [--placement process|sandbox]`
    (never sending a package selector on the Runtime Control wire) and offline `logosctl pin list` /
    `logosctl pin remove MODULE` (under the session lock; never altering existing instances, R l.3490).
    Generic per-module host-program assignments, server-derived read-only packaged `resource_folder`
    bindings (`<pmStateDir>/install/r/<rid>/a/<subdir>`, `G1133`, `G1139`), and POSIX `host_channels`
    (`G1132`) are stored durably in `<session>/state/module-install-config.cbor` (0600,
    `logos-core-nim.module-install-config.v1`) via `logosctl module configure-install` / `clear-install`.
    When `runtime.host_programs` is configured, `runtime.require_host_assignment` defaults to `true`
    (`G1127`) and `default_package_permissions` is omitted.
    Runtime pins are refused for reserved/`logos_*` modules, configured `modules`/`declarations`, modules
    that a rule of `policy.rules` other than a `deny` names without a signer (R l.1381; DAEMON.md §7), or a different package for an already-pinned module.

## 11. The attribute source

Item 11 (CA l.104-106; DECISIONS G47).

- **Source.** The Runtime's own registry, read by the in-process Capability Authority over a protected
  in-process path; not Runtime Control, not `evaluate`, not deployment input.
- **Facts and binding.** For the consumer and the target: the instance id, the module name, and (for
  package-backed instances) `selection.package` and `selection.signer` (the verified signer public key
  from the Package Manager handoff, matching CA policy `packages: [...]` and `signers: [...]` selectors;
  non-package instances carry neither).
- **Freshness.** Identity, module, and package facts are fixed for an instance's life; `selection.signer`
  is what the last Package Manager handoff of this run verified: none after a restart until the first
  one, updated with decision-cache invalidation on equal-commitment signer rotation, and cleared when a
  handoff is refused (`PKG-0423`, `PKG-0424`, `RUN-0996`; DECISIONS G726); the only other transition is
  retirement.
- **Failure.** A fact that is missing is an evaluation failure, never an allow or an invented deny. For a
  missing signer that holds for the evaluations that depend on it (DECISIONS G727).
- **Disclosure.** The facts go to the authority only.

## 12. Resource bounds

Items 12a, 12b and 25. Every bound is finite and listed with its scope and what happens when it is
reached:

- the Runtime: [HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Runtime limits" (instances, workers, store snapshot,
  asynchronous calls, Module Hosts, state transfers, payload depth `max_payload_depth` 128 to 1024,
  default 1024, DECISIONS G241);
- the Transport: [CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md), "Transport limits";
- the Module Loader: one instance with one thread; its calls run on the lifecycle workers (same table);
- schema processing: the INTERFACE §5.3 limits (`MaxSchemaNodes` and the others in `iface/accept.nim`);
- the daemon: [DAEMON.md](DAEMON.md) §7 "Limits" and §9 "Limits";
- the Package Manager's resolver: [CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md), "Resolver limits" (the protected
  policy supplies the values; these are their maxima). logosd supplies `package_manager.resolver_limits`,
  or its preset when the section names none ([DAEMON.md](DAEMON.md) §3; DECISIONS G443: 256 names,
  depth 32, 256 candidates per name, 1,024 attempts). A new preset changes the results of a
  configuration that names no limits, so an operator who needs results fixed across upgrades writes the
  four values. A limit that ends an operation answers `dependency-unavailable`, as a missing dependency
  does; the Package Manager's log names the limit;
  - **What raising a limit costs.** Nothing but the limits ends a resolution (PM l.1279-1280). Since
    5-3c-2 (DECISIONS G455) a resolution is one run that holds the Package Manager's module thread a
    turn at a time and is never rerun: a turn ends at each inspection or after a fixed count of work,
    and route answers, timers and other operations go between two turns. At the preset and at the
    maxima the longest turn measured is under 11 ms on the Mac and under 9 ms on Linux, a package
    with a maximum-size manifest (4 MiB, about 80,000 dependency entries) in the closure included,
    and most turns take 1 to 3 ms. Before 5-3c-1 and 5-3c-2 one step at the preset held the thread about 56 s
    on the Mac. So a raised limit no longer lengthens a hold; it costs time and memory in all. A dense
    closure of 4,096 names takes about 4 to 6 s of the thread in about 940 turns and 6.5 GiB of memory
    at peak; the maximum `assignment_attempts` with such a manifest in the closure about 1.8 s in
    about 1,340 turns. The resolution's setup over the catalog and the release of its state are turns
    too. CONFORMANCE "Resolver limits" gives the measured figures on both machines, before and after.
    Any accepted signer with a package in the closure can bring these costs, not only the root's, so
    a raised limit is the operator's choice for every package its trust admits;
- the Package Manager's own bounds, `package_manager.limits` ([PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md)
  §2): one archive (`archive_bytes`, 1 GiB by default, spooled to the instance's state directory and
  judged by the worker thread, never held in memory: the budget below), the catalog document (4 MiB) and
  its entries (65,536), the verification cache (256 entries, each at most 256 KiB by its estimate),
  the records, entries and contracts one operation reads (`operation_entries`, 262,144) and one
  operation's time (`operation_deadline_ms`, 1 h, from taking its slot). A larger archive leaves its
  candidate unavailable; a larger catalog is refused and the one in use stays; the cache drops its
  least recently used entry, and keeps no inspection over its estimate's bound; an operation past
  `operation_entries` ends `package-unavailable`, and the log names the key; one past
  `operation_deadline_ms` ends `package-unavailable` too, its retrieval cancelled, unless its last
  commit has begun. Each slot queues at most 16 requests, and the next is refused with `MODULE_ERROR`
  at once (DECISIONS G449);
- the LGX reader's table (DECISIONS G75, `DefaultLgxLimits`): compressed 1 GiB, decompressed 4 GiB,
  65,536 entries, one entry 1 GiB, the selected variant's files 4 GiB, and its kept contract and
  configuration documents 64 MiB in all (fixed, not derived from `archive_bytes`; G446). The table is
  the cap: an `archive_bytes` below 1 GiB lowers decompressed and extracted in the table's proportion,
  today four times `archive_bytes`, and one entry to the decompressed bound (DECISIONS G453). A package
  past any of them is `invalid-package`. The reader reads an archive in 1 MiB pieces, so its memory does
  not grow with the archive: 11 to 13 MiB at 1 GiB (CONFORMANCE, "The streaming reader").

### The Package Manager's budget

What one Package Manager instance holds, by part (DECISIONS G446, G447, G449, G477; plan 5-5 §4.13).
The module's operations run in the slots; only the test module `pmtest_module`'s `resolve`, a 5-3b
test method outside them, runs any number of resolutions at once.

| Part | Resource | Lives for | Bound |
|---|---|---|---|
| The spool | disk, the state directory's file system | an archive's judgment; a mutation's selected archives until their commits | the inspections' archives spooled at once are at most 4 × `archive_bytes`, 4 GiB at the default; a retrieval that would pass it waits. A mutation keeps its selected archives under 4 × `archive_bytes` of its own, the oldest deleted past it and fetched again by digest when needed, so the host's spool is at most 8 × `archive_bytes`, 8 GiB. Not synced; the start empties it |
| The reader's working set | worker memory | one inspection | 1 MiB pieces, a 4 MiB manifest, at most 64 MiB of documents: 10.6 MiB measured at 1 GiB under orc, 13.2 MiB under refc. One worker per instance, one job at a time; the benchmark's whole process, both sides, peaked at 13.8 MiB under orc judging 1 GiB (CONFORMANCE "The worker and the spool") |
| The resolver's state | module thread memory | an operation | `operation_entries` × the bytes a unit takes: at the default at most about 460 MiB (1.8 KiB a unit, the worst measured, with the corrected unit); at the maximum, 2^24, about 29 GiB for one operation (DECISIONS G477). With the two slots, two in flight per instance, about 0.9 GiB at the default. Each takes a copy of the installed records it resolves against: 147 MiB under orc and 261 MiB under refc at the index's bound (200,000 records) |
| The verification cache | module thread memory | the instance | `cache_entries` × 256 KiB by the estimate: 64 MiB at the default, 1 GiB at the maximum |
| The catalog | module thread memory | the instance, and a copy for each operation | the catalog in use, from at most `catalog_bytes` (4 MiB): about 43 MiB under orc and 66 MiB under refc for the most entries 4 MiB holds (49,930 short ones), its document's bytes included. Each running operation's resolver takes its own copy of the entries (`pm/driver.nim` `initDriver`), about 20 MiB under orc at that size |
| A judgment in flight | both threads | one hand-over, then its decoding turns | one encoded judgment, at most the manifest's 4 MiB of bytes, moved under orc and copied under refc (up to about 23 ms of the module thread for 80,000 entries), then decoded at most 1,024 entries and contracts a turn; one whose operation went is freed at the same rate |
| An archive's pieces in flight | memory, the worker's queue | one retrieval | at most 4 pieces of 1 MiB (`SpoolLag`) per retrieval, one retrieval at a time per binding |
| The installed-state snapshots | module thread memory | an operation | each running operation and query holds the snapshot current when it began, so with two slots and queries up to a few are alive; they share every record they have in common, so a commit adds one record's size. One snapshot at the index's bound (`MaxIndexBytes`, 64 MiB encoded; 200,000 records at the longest identities) is 188 MiB under orc and 259 MiB under refc |
| The installed state's start | time, inside `_MODULE_init` | each start | every record read, decoded and checked against its manifest (PKG-0471): about 1 ms of CPU a record under orc on the Mac, half of it the manifest's commitment, and 1.5 ms under refc (CONFORMANCE, "The operations"). 50 s at 50,000 records under orc, so the default startup deadline (120 s, item 13) holds about 120,000 records under orc and 80,000 under refc, below the index's bound of 200,000; a larger installed state needs a larger `runtime.startup_deadline_ms` (DECISIONS G445) |
| A module declaration being decoded | module thread | one turn | one selected module's declaration a turn: 21 ms under orc and 38 ms under refc for a 4 MiB module of 22,076 commitments |
| A response being built | module thread memory | one call | within the 16 MiB body (PM l.824, the admission bound), one for each running call; the root's `{installed}` and an inspection's `{inspection}` are encoded on the worker. On its way out a reply holds threads by its nodes, not its bytes: a maximal `{installed}` (65,536 artifacts) holds the module thread 5.4 s under orc and 10.5 s under refc on the Mac, 13.4 s and 24.9 s on server.lan (medians), then its host's I/O thread about as long ("A large reply's passes", below; DECISIONS G447's exception, G497) |
| Retired directories | disk, the installation root | while a snapshot older than their retirement is held | a removed or replaced package's directory, each within the extracted bound, 4 GiB at the default |
| The queues | module thread memory | while waiting | 2 × 16 decoded requests; the 17th in a slot is refused with `MODULE_ERROR` |
| A request's wait | time | while queued | 16 × `operation_deadline_ms`, 16 h at the defaults, for a caller with no deadline of its own; in work, 16 operations each within `operation_entries` |
| An operation | time | from taking its slot | `operation_deadline_ms`, 1 h at the default; then `package-unavailable`, unless its last commit has begun. A worker job it leaves runs to its end: at most one more extraction of the largest archive (DECISIONS G449) |


### A large reply's passes

DECISIONS G447's exception and G497; the owner's choice of 2026-11-24, "Merge, state the limit".

**The cost of a reply's way out follows its nodes, not its bytes** [SPEC TRANSPORT §4.1]: every map, field, leaf
and choice is validated and hashed as an object of its own, at both ends. A confined kit module's reply makes three
passes, each over the whole value:
- **the sender's module thread:** the Module Host's `checkResponse`, the schema check and the value root;
- **the sender's host I/O thread:** the transport's commitment, computed again at `respond`;
- **the receiver's I/O thread:** `acceptResponse`'s check and value root.

Each pass holds its thread for its whole length.

**Measured.** `tools/pmbench.nim reply facade`: the Package Manager's `{installed}`, checked against PACKAGE MANAGER
App A. CPU time, best / median / max of 15 samples. The Mac is an M1 Max; server.lan is a Ryzen 5 4500U. The raw
figures are in `tier5-plans/evidence/step5-6a-1/`.

| Reply | Host | The module thread (the check) | The host's I/O thread (the commitment) |
|---|---|---|---|
| a maximal `{installed}`: 65,536 artifacts, 16.0 MiB, 327,703 values | the Mac, orc | 5.3 / 5.4 / 5.7 s | 4.8 / 4.8 / 4.9 s |
| | the Mac, refc | 10.1 / 10.5 / 11.6 s | 9.2 / 9.7 / 10.0 s |
| | server.lan, orc | 13.3 / 13.4 / 14.2 s | 12.3 / 12.3 / 12.4 s |
| | server.lan, refc | 24.6 / 24.9 / 28.8 s | 22.6 / 23.7 / 24.5 s |
| one module's declaration: 4 MiB, 110,412 values | the Mac, orc | 1.29 / 1.32 / 1.34 s | 1.29 / 1.31 / 1.33 s |
| | the Mac, refc | 2.35 / 2.46 / 2.55 s | 2.64 / 2.76 / 2.91 s |
| | server.lan, orc | 3.23 / 3.31 / 3.37 s | 3.24 / 3.31 / 3.36 s |
| | server.lan, refc | 5.75 / 5.87 / 5.98 s | 6.43 / 6.69 / 6.93 s |

- **The receiver's pass:** about the module thread's. This is estimated from the check, not measured through the
  transport.
- **Per value:** 12–14 µs on the Mac under orc and 21–26 µs under refc; 29–37 µs on server.lan under orc and
  50–63 µs under refc.
- **The one-string case:** a reply of the same bytes in a few strings is cheap. 5-5-4 measured that case with
  pmtest's `{response: bstr}`: about 99 ms and 175 ms on the Mac, 200 ms and 390 ms on server.lan, for 16 MiB.
  Those figures stay as measured, named as the one-string case. pmtest's `install` went in 5-6a-2 (G496), so they
  can no longer be rerun from `tools/pmbench.nim`.

**Limits, stated.** The fix is the core item "large-response completion": held until after the pause, and needed
before a release.
- **A Hello times out during a pass.**
  - While the Package Manager's host I/O thread or the receiver's I/O thread holds, it reads nothing.
  - A connection opened to that host then fails its Hello at `hello_timeout_ms` (10 s), with `TRANSPORT_ERROR` on
    the caller's side.
  - A maximal reply already passes 10 s on server.lan under orc (the host's I/O thread 12.3 s, the check 13.4 s),
    and under refc (23.7 s and 24.9 s).
  - On the Mac under refc it is the receiver's check that passes it (10.0–11.5 s).
- **The Package Manager answers nothing else during a pass.**
  - Its module thread and its host's I/O thread serve all its sessions: the CLI's routes, the system binding,
    every other consumer, and its own retrievals from Storage.
  - So other operations' turns, queries, handoffs and the shell's timers wait. For a maximal reply that is 5.4 s
    to 24.9 s on the module thread, then 4.8 s to 23.7 s on the I/O thread.
  - A Storage read whose answer arrived during the hold may be judged late against `read_deadline_ms`.
- **A stop waits for the pass.**
  - The cancel is seen only when the module thread returns.
  - With the stop deadline at 10 s (§13), a stop during a maximal reply ends in `cleanup-timeout` on server.lan
    (13.4 s under orc, 24.9 s under refc).
- **The receiver's I/O thread stalls for its own pass, and with it every session of the receiver's host.**
  - For `logosctl` the receiver is the `lcn_call` instance's Module Host, so every concurrent CLI call waits.
  - That is 5.4 s on the Mac under orc, up to about 25 s on server.lan under refc (28.6 s at the worst sample).
- **`logosctl`'s default `--timeout` (65 s) is missed by a maximal install or update on every host.**
  - Extraction alone is about 100 s on the Mac. This is 5-5's 20,000-artifact figures scaled to 65,536, not
    measured at that size.
  - On server.lan under refc, the reply's way out alone is 74–82 s: the three passes, after the worker's answer.
  - An operator installing packages of tens of thousands of files passes a larger `--timeout`. The largest
    allowed is 3,600,000 ms.
  - By this arithmetic, 1,800,000 ms (30 min) covers the largest legal package on both hosts with margin.
  - On a client `TIMEOUT` the outcome is unknown (exit 2). The operation goes on under its own deadline and may
    still commit.
- **`write_stall_timeout_ms` (30 s) is close on server.lan under refc.**
  - A writer whose output to a host waits through that host's pass has no byte written for that whole time. At
    the worst samples that is the receiver's check, 28.6 s, and the host's I/O thread, 24.5 s.
  - Any further load on such a host crosses 30 s. The writer then closes the connection, and every call in flight
    on it ends `TRANSPORT_ERROR`.
- **Other modules' hosts are not affected.** Each has its own loop, and their Hellos and admissions reach the
  Runtime by the supervision thread.

### Admission pools

Item 25 (BCP l.383). A pool counts here when it is finite, shared by more than one consumer or
provider, and its exhaustion refuses or ends a request (DECISIONS G309). SECURITY l.394 names seven
examples; each is answered first, a "no pool" included. No pool has a per-provider limit. The facts
block lists each pool's total and per-consumer limit (`admission_pools`; the audit storage's under
`authority_audit`), and a test compares them with the code.

| Pool | Total | Per consumer or provider | When it is exhausted |
|---|---|---|---|
| prepared calls: asynchronous calls prepared and not released (`MaxAsyncCalls`) | 4,096 per Runtime | none | preparing one more is `LOGOS_ERR_MODULE` |
| native borrows | no pool: a borrow lasts for the one call or callback that lends it | — | — |
| sessions: Transport connections | per I/O loop: 1,024 accepted, at most 64 of them before their Hello completes; 1,024 outbound | none; each connection has its own limits | below, Transport |
| routes | no pool: routes are not counted; a transported route's session takes the Transport totals | — | — |
| route tickets | no pool: tickets are not counted; each expires within 60 s of its issue (`MaxTicketLifetime`), sooner if its route's authorization ends | — | — |
| grants | 16,384 kept | none | the oldest revoked or expired grant goes; with all active, issuance is `authority-unavailable` |
| audit storage: unwritten evaluation records | 4,096 | none | evaluations fail closed, `authority-unavailable` ([AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md), "Audit retention") |
| audit storage: retained records (`audit.records`) | 65,536 by default | none | no pool: the oldest written records go and nothing is refused, so one consumer's evaluations can push out others' records ([AUTHORITY-POLICY.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/AUTHORITY-POLICY.md), "State") |
| module instances, retained ones included (`MaxInstances`) | 1,024 | none | `create_module` is `LOGOS_ERR_MODULE` |
| call workers for asynchronous calls | 64, then 64 more | none | with all 128 busy for 1 s, the oldest call not started completes `LOGOS_ERR_MODULE` |
| evaluations waiting for an evaluation worker (`EvalQueue`) | 256, behind 4 workers | none | one more is an evaluation failure at once |
| observation snapshots | 256 and 64 MiB | 8 and 8 MiB per consumer | past the total, `LOGOS_ERR_MODULE`; past a consumer's own, its oldest snapshot goes |
| `observe_end` registrations | 16,384 | 1,024 per consumer | `LOGOS_ERR_MODULE` |
| Runtime Control subscriptions | 1,024 | 32 per module instance | `subscribe` is `LOGOS_ERR_MODULE` |
| the Runtime store's snapshot (`MaxStoreBytes`) | 64 MiB | none | a change that would pass it fails |
| the authority's queued module requests | 1,024 | none | `authority-unavailable` |
| the authority's watches | 64 | 8 per consumer | `watch_changes` is `authority-unavailable` |
| Transport, per I/O loop (the Runtime's, and each hosted provider's Module Host) | the connections above; 16,384 outbound calls, 16,384 callee subscriptions, 65,536 subscription ids; 32 MiB of frames before a Hello completes, 256 MiB held after, 256 MiB of committed output, 64 MiB of output not yet committed | none; each connection has its own limits | [CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md), "Transport limits" |
| the reference orchestrator's open restart episodes | 4,096 | none (one per instance) | no new retry is made, with a diagnostic ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "The reference orchestration module", Limits) |

- **Not pools:** they queue, evict or drop, and refuse nothing: the lifecycle workers (G242), the
  Module Host proxy workers, the Transport's execution slots, the ended route records kept per
  consumer, the call records and diagnostics kept in memory, and the call-evidence store's queue (off
  by default). A subscription's own event queue is not shared.
- **The `logosctl` socket's workers** (`ctl.workers`, [DAEMON.md](DAEMON.md) §7) serve shell clients,
  which reach the Runtime as one consumer, the `logosctl` instance.
- **The Package Manager** has no pool: its bounds (above) are its own, and it reaches its providers
  as one consumer, through the routes and Transport totals above.

## 13. Deadlines

Item 13. Seven deadlines, in milliseconds, each 1 to 3,600,000 where configurable, except the
preparation phase's 1 to 600,000:

| Deadline | Default | Set by | Starts | Covers | When it passes |
|---|---|---|---|---|---|
| The Module Loader's startup | 120000 | fixed | when `start` begins | binding, `_MODULE_init`, readiness, the contract and capability checks | the Loader is `error` `startup-timeout`; logosd exits 2 |
| Startup | 120000 | `runtime.startup_deadline_ms` | when the execution attempt is accepted, after its ordering prerequisites | binding, `_MODULE_init`, readiness | `error` `startup-timeout` |
| Application | 120000 | `runtime.apply_deadline_ms` | when `apply_configuration` is accepted | until the module answers | the outcome is unknown: `error` `configuration-indeterminate`; an instance already `stopping` stays `stopping` (CONFIG l.328) |
| Stop (drain) | 10000 | `runtime.stop_deadline_ms` | when the stop begins | the stop, through the module's `_MODULE_destroy` and its release | `stopping` with `cleanup-timeout` until the cleanup ends, then `unloaded` (RUNTIME l.575-576; DECISIONS G180) |
| The end of a start that is stopped | 2000, at most a fifth of the stop's or the shutdown's own deadline | fixed | when a stop or the shutdown is requested while the module starts | what is left of its `_MODULE_init`, inside the stop's or the shutdown's deadline | the Module Host is ended by force and the stop completes: `unloaded`, with no failure and nothing unresolved (DECISIONS G1436) |
| Shutdown grace (cleanup) | 10000 | `runtime.shutdown_grace_ms` | when shutdown begins | in-flight work and every release | an instance still `stopping` reports `cleanup-timeout`; shutdown completes with an error; logosd exits 3 |
| Preparation | 30000 | `orchestration.prepare_grace_ms` | at logosd's own shutdown request (the first SIGTERM or SIGINT, `logosctl daemon stop`), before the shutdown is requested | each `orchestration.preparations` entry's call, dependents first, each cut to what is left | the calls still running are cancelled and reported `timed-out`; the shutdown is requested whatever the outcomes, and at once when the service is unavailable (RUN-1079) |

- **Escalation.** A Module Host still running past its startup, stop or shutdown deadline is ended by
  force: SIGKILL to its process group (DECISIONS G269). Past the application deadline, a host whose hook
  has not returned one stop deadline later is ended the same way. Past the startup or application
  deadline the state stays `error` with the deadline's classification; past the stop or shutdown
  deadline it stays `stopping` with `cleanup-timeout`, and the confirmed end completes the stop
  (`unloaded`). `realization` is `unknown` until the end is confirmed.
  The end of a start that is stopped is the exception: that forced end completes the stop with no
  failure. Two cases wait for the stop's own deadline instead: a member of a shared host whose
  neighbour runs on, which that deadline then ends too, and a direct realization (next point).
- **Shared-process limitation.** A direct realization is never ended by force: its code shares
  logosd's process, so past a deadline the failure is recorded and its code may run on (DECISIONS G61,
  G173). A shutdown that leaves one `stopping` says so in its result ("forced cleanup of … is requested:
  the host process must end"). At shutdown logosd retries the Runtime's destruction for `shutdown_grace_ms` plus 5 s; ending
  the process is the remaining escalation, which a service manager's stop timeout (90 s) performs.
- **Loader loss** ends logosd with exit 4 ([DAEMON.md](DAEMON.md) §15).
- **Per-module stop deadlines** (`stop_deadlines`, DECISIONS G561): an instance or module entry replaces
  `runtime.stop_deadline_ms` for an explicit stop of it (RUN-1092). No stop deadline applies inside a
  shutdown: the grace alone bounds it, and a module late in the ordering gets what is left of it
  (RUN-1198, RUN-1200).
- **Preparations** (DECISIONS G562-G565, G568; [DAEMON.md](DAEMON.md) §7, §13): an entry's
  `deadline_ms` bounds its call before an explicit stop (`logosctl module stop`), and inside a shutdown's
  phase it is cut to what is left of `prepare_grace_ms`. `prepare_grace_ms` should cover the longest
  chain of preparation deadlines through the ordering. The phase lies before and outside the grace: the
  shutdown deadline starts only when the Runtime accepts the request (RUNTIME l.3700).
- **The service manager's stop timeout.** logosd's worst exit from the first signal is
  `prepare_grace_ms` + 1 s (P7's handoff) + 2 × `shutdown_grace_ms` (the grace, then the destroy retries
  for the grace) + 5 s, plus the Module Hosts' own exit. `test_deployment` computes it against the
  shipped units' 90 s:

| Case | Preparation | Grace | Destroy retries | Sum | Unit timeout (90 s) |
|---|---|---|---|---|---|
| no preparation, the default grace | none | 10 s | 15 s | 25 s | holds |
| preparations, the defaults | 30 s + 1 s | 10 s | 15 s | 56 s | holds |
| the node (`prepare_grace_ms` 30000, `shutdown_grace_ms` 20000) | 30 s + 1 s | 20 s | 25 s | 76 s | holds |
| a grace of 45000 with the phase's 30000 | 30 s + 1 s | 45 s | 50 s | 126 s | does not hold: raise the unit's timeout to at least 130 s |

- **The node's preparations** (stepW3-S-plan §3.3; the node profile writes them, Tier 5 step N-6a):
  storage's `stop` as `{drain_ms: 20000}` with `deadline_ms` 30000, inside the phase, since storage's
  own call deadline is `drain_ms` + 10 s; its undo is storage's `start`. Delivery and storage are
  independent, so nothing is prepared before storage. The blockchain node needs none (§26).
- **The Package Manager's read deadline** (`package_manager.limits.read_deadline_ms`, 300000 by
  default, 1 to 86400000): it bounds one call to a Storage provider (`stat_object`, `read_object`,
  `fetch_readiness`) and the wait for `ready` after `not-ready`. It sits above the provider's own bound
  for one call (storage_module's longest is 180 s at its defaults), so it catches a provider that broke
  its bound; availability comes from the provider's `unavailable`, never from the deadline
  ([PACKAGE-MANAGER.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/PACKAGE-MANAGER.md) §4).
- **Shared module host group waits (`G1244`, `G1245`, `[AMEND BCP §5.4]`):** `logosctl group stop`
  defaults to a 30 s drain deadline (1 s..300 s) across non-bootstrap members first and
  `bootstrap_member` last, invoking `runtimeForceStopHostGroup` on `--force` or deadline expiry.
  Group recovery defaults (`daemon_config.cddl` `host_groups[].recovery`): `mode: "bootstrap-only"`
  when `bootstrap_member` is set (else `"bootstrap-then-serial"`), `settle_ms: 5000`,
  `crash_window_ms: 60000`, `max_group_restarts: 5`, `quarantine_after: 2`,
  `backoff_initial_ms: 1000`, `backoff_max_ms: 30000`. Recovery has no deadline of its own for a
  member's start: `runtime.startup_deadline_ms` (120 s by default) decides, and passing it counts as
  a crash of the member. Raise it for a module that starts more slowly on the host at hand.
- **A payload module's figures** (its stop time, the shutdown grace its profile sets) are in §26.
- **Large packages and `logosctl --timeout`:** a maximal install or update passes the default 65 s on every host,
  and its client `TIMEOUT` leaves the outcome unknown (§12, "A large reply's passes").

## 14. Upgrade and verified defaults

Item 14 (CFG l.134, l.266).

- **Configuration-preserving upgrade** is the operator's: read the old instance's configuration with
  `logosctl config get`, turn it into the replacement's `provisioned_configuration` under the new
  schema, and name the replacement in daemon-config ([DAEMON.md](DAEMON.md) §11, step 1). The state
  transfer moves state only; configuration and authority never follow a module name.
- **Package defaults are accepted.** A declaration's `default_value` (in daemon-config's `modules` or
  `declarations`, or from a verified installed package's configuration declaration) is staged for a
  new instance that has no provisioned value, after the Runtime checked it as a complete value of the
  accepted schema ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Module configuration"; DECISIONS
  I87). For non-package declarations, "the package's default" is the declaration's own.
- **A verified complete default for a reset.** No Runtime Control method returns the default. An
  application offering a reset takes it from the same declaration, checks its `schema_commitment`
  against the one `get_configuration_schema` reports for the instance, and stages it with
  `update_configuration`, which validates it as a complete value before anything changes
  ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Package defaults and reset").

## 15. Presentation

Item 15.

- **Profile** (15a). No presentation profile is selected and none is assigned (BCP l.346). logosctl is a
  terminal command, not a presentation profile; neither is the CLI module, which writes a command's result
  to the terminal descriptors its launcher handed it ([DAEMON.md](DAEMON.md) §7a).
- **The Logos Basecamp surface** (15b), only with a `ui_views` section ([DAEMON.md](DAEMON.md) §7c).
  logosd composes the consumer-only module `basecamp_view` (`hosted_dynamic`, placement `process`; DECISIONS
  G967 on), a relay whose protected settings fix its targets. As the instance `basecamp_shell` it binds the
  owner-only `run/basecamp-shell.sock` (or in `ui_views.socket_dir`) and reaches the Package Manager's
  read methods and, with `ui_views.intents`, the presenter methods of the named `intents_module` instance.
  As an application's view instance (one per UI application, created with the application by
  `logosctl module create --package`; DECISIONS G975) it binds `run/views/v<pair>.sock` and reaches that
  application's backend only. Its id is the Runtime's; the pair record `state/view-pairs.cbor` says which
  application it serves, and `logosctl view-pairs` reports it. Its settings are its protected input,
  set by logosd between the create and the first start and again at each start (G976; G400 as amended). Both speak the
  `logos-core-nim.ui-view.v1` wire (`logos_daemon/ui_views/ui_view.cddl`): length-prefixed deterministic
  CBOR frames of at most 16 MiB, a first `hello` naming the connection's role, then calls, cancels and
  event subscriptions to a target named by its index. Route handles and tickets never cross it. Its client
  is Logos Basecamp, a desktop application of the same OS user. Basecamp runs an application's view inside
  its own process or, on Linux and when chosen, in a separate view-host process. Neither is realized by the
  Module Loader: a view is presentation, outside the participant model (RUNTIME l.133), and what it does on
  the node it does through its application's view instance, under that instance's identity. This surface
  promises no confinement of views yet.
  - **Files.** The shell passes a file the person picked to read, by descriptor (G974). It also passes a
    new file the person chose to save to (G1051): created owner-only by the shell, empty, with one name,
    opened write-only. Through it the view host can append up to `max_bytes` bytes to that one file, and
    nothing else; the relay never sees a path. The cost is disk: up to `max_bytes` for each file chosen,
    64 GiB when absent, so one save dialog lets a view fill the disk.
  - **Marked methods.** A call to a method marked sensitive must come flagged, or it is refused (G1052).
- **Built-in applications** (G984; Fable's ruling of 2026-12-09, option (a) as configured pairs). An
  application that is part of the deployment, not a package: Basecamp's Package Manager and App Manager
  screens. `ui_views.builtin_apps` (protected, offline) states each as `{app, backend, contract_root}`;
  its backend is a `hosted_dynamic` `modules` entry (`process`, or `sandbox` where it runs), whose
  library and BLAKE3-256 the deployment states like any configured module's. No package signature covers
  either: their trust is the bundle's and the artifact hashes in protected configuration (BCP l.365,
  l.372), as for the Package Manager and `intents_module`. For each, logosd composes a `basecamp_view`
  instance `basecamp_view_<pair>`, its settings its protected input (one target, the backend, by its
  root), binding `run/views/v<pair>.sock`; the pair id is the first four bytes of BLAKE3 over
  `logos-core-nim.builtin-view-pair.v1`, a zero byte and the application's name, so it is the same at
  every start, and neither the id nor the socket's name holds the name. The system rule S20
  ([DAEMON.md](DAEMON.md) §5) gives the view what an installed application's view grant gives. A
  built-in application's authority beyond its view comes from protected input too: for the Package
  Manager's reads and the catalog's storage provider, S22 ([DAEMON.md](DAEMON.md) §5; DECISIONS G988)
  composes the rules for a backend that `package_manager.readers` lists; for any other provider, operator
  rules name its backend; and `intents_module`'s settings name it among the confirmation requesters
  (G985). Nothing installs under its name: `set-package-pin` and
  `module create --package` of a package with that name are refused. It changes offline only:
  `revoke-auto-grants`, `clear-package-pin` and a client's `retire_module` are refused for it.
  `logosctl view-pairs` reports it with `configured: true`. **A limit:** a storage-fetch object is "URL
  bytes, CID bytes, or local store locator", and the HTTPS fetch module refuses loopback and private
  targets but keeps no list of hosts; so a backend allowed `read_object` there, or `inspect_package`
  with a source, can make the node fetch a public address it chooses, with no network permission of
  its own. The UI catalog's locator is to come from protected configuration, and S22 (DAEMON.md §5;
  DECISIONS G988) gives a built-in backend `stat_object` and `read_object` at the catalog binding's
  provider alone. The limit holds where an operator binds the catalog to the HTTPS fetch module; Logos
  Basecamp's managed mode binds it to the local store (binding `local`, instance `local_store`), where a
  locator names an object the store already holds and nothing is fetched.
- **Marked applications** (G972, owner's choice; G1050). No system has a confined view host yet (Basecamp's
  `confinementAvailable()` is false), so Basecamp opens an application's view only when the operator marks
  it:
  - on macOS and Windows, in Basecamp's own process;
  - on Linux, in an unconfined view host.

  Both marks are protected and changed offline:
  - a built-in application, by name, in `ui_views.in_process`;
  - a package, by name and its signer's public key, in `ui_views.in_process_packages`. That mark holds
    only while the package's backend runs under that key, so another publisher's package of the same
    name is never marked. It also holds only while the application is usable: if its package is removed
    under the running backend and another package of the same name and version is installed, that one
    is not what the backend runs, and the mark stops. **After the publisher rotates its signing key, the
    mark stops holding until you write the new key** in `in_process_packages`. That is the safe way
    round.

  `logosctl view-pairs` reports the applications marked now. In Basecamp's process such an application
  holds the shell's whole authority, the owner's `logosctl.sock` included; in an unconfined view host it
  holds the person's. Either way, **its screens are not confined: they can do what you can, such as read
  and write your files, start programs and reach the network.** Its view instance gives attribution, not
  isolation. (The field keeps its name, `in_process`, on Linux too.)
- **Placement of package instances** (G973, owner's choice: "screens only"). In a `ui_views` session every
  package instance that is not a system package (`ui_views.system_packages`) is to run in `sandbox`.
  The policy part is built: under `permission-profile.v2` the system rule S19 ([DAEMON.md](DAEMON.md) §5)
  lets the owner's `logosctl` instance start a `sandbox` instance with the OS permissions its settings
  hold, and nothing more. **Not built yet:** the Runtime's run-time pins select `process`, so an installed
  application's backend still runs there. Windows has no `sandbox`, so such a session there will run no
  third-party package. **Linux 6.2 is the minimum for third-party applications** (the owner's "Kernel 6.2+
  only", 2026-12-09; core G996): `sandbox` needs Landlock ABI 3, so on kernels 5.13-6.1, which do have
  Landlock (Debian 12's 6.1, Ubuntu 22.04's first kernel 5.15), it is not offered and every third-party
  backend's start is refused (`NOT_AUTHORISED`, `authority-evaluation-failed`). From core's G996 (Track B
  fixes, not in the core this logosd pins yet) the Runtime writes the reason once per start as a
  diagnostic ("the sandbox placement is not offered here: …"); `view-pairs` and the start's answer do not
  carry it yet.
- **A UI application's resource** (PM l.1182-1183, the access convention; G977). A package is a UI
  application when its signed record has a `basecamp-app-meta` artifact (`lcn.basecamp_app_meta.v1`). At
  `module create --package` logosd reads it from the Package Manager's installation root, read-only,
  through core's decoders (`install/index`, then the record's `m/manifest.cbor`, `m/record.<g>`,
  `a/<path>`; another `format` refuses): the owner's approved commitment must equal the one recomputed
  over the installed manifest, the artifact's bytes must give its signed hash, and it must name the module
  being created. Reading is below the record's directory by descriptor, no link followed, regular files
  only, bounded. logosd holds nothing in the store and takes none of its locks; a read that fails refuses
  the create. So does any file of the package the view can reach, whatever its artifact kind, that is
  native code (a shared library by its bytes or its name), unless it is a `module-binary`, or that is a
  `qmldir` holding a byte outside ASCII or a `plugin` line, or that is compiled QML (`.qmlc`, `.jsc`,
  `.mjsc`, by name, in any kind). So does a file named with a character HFS+ ignores in a name (U+200C
  to U+200F, U+202A to U+202E, U+206A to U+206F, U+FEFF), since on HFS+ `qml<U+200C>dir` opens as
  `qmldir`. Each such file is read whole, at most 64 MiB; a larger one refuses the create.

## 16. Facilities that cannot be supplied

Items 16b and 17.

- **Operating-system integration material** (16b): `contrib/systemd/logosd.service` (a user unit) and
  `contrib/launchd/org.logos-core.logosd.plist` (a user agent), installed by the owner, never as root
  (DECISIONS G146; [DAEMON.md](DAEMON.md) §13). Nothing installs or changes them at run time. A systemd
  unit of your own needs the `KillMode=mixed` of this one (`G1463`): with systemd's default a stop
  signals the Module Hosts too, and they end before logosd can stop their modules in order.
- **A facility or constraint that cannot be supplied** (17) fails the dependent realization: a strategy
  or placement the Loader does not advertise (`unsupported-strategy`), a missing `module_host`
  ("hosted_dynamic needs module_host"), a permission that cannot be enforced (the start refused), a
  socket path that does not fit (the route or the start fails). Nothing is substituted.

## 17. Approval and activation

Items 18a–18c and 19.

- **The administrative path** (18a). Startup-only inputs (`storage_dir`, `runtime_id`, host binaries,
  `package_manager.allow_runtime_pins`, the evidence key, TLS credentials, `remote.enabled`,
  `remote trust init|reestablish`, `trust development|reestablish`, `host_groups[].bootstrap_digest`,
  and `ui_views`) change only through the owner-only files, offline, applying at the next start
  ([DAEMON.md](DAEMON.md) §8). Online, operator policy, package trust anchors/names, remote trust,
  remote listeners/exports/Open Admission/facades/nodes, host groups, orchestration, routing/ordering/stop-deadlines,
  declarations, and package catalogs may also be administered live over the owner-only `logosctl` socket
  (serialized with a BLAKE3 disk-digest conflict guard; §2, "Online replacement"). Both online surfaces
  authenticate the peer via the operating system: the peer must run as the session's user, and nothing
  finer is checked. Whoever runs as that user can use both, and whoever can write the session can change
  everything logosd does.
- **What the holder of the `logosctl` socket can do.** Any program that runs as the session's user can,
  with logosd running and without another question:
  - start, stop, create and retire every module that is not a system one, and change host groups,
    orchestration, routing, ordering and stop deadlines;
  - add, replace and remove operator policy rules, and so give any *other* module any authority the policy
    can express, except the three Runtime Control methods below and what the system deny rules keep (S4,
    S5, S7, S8, S12, S16);
  - add and withdraw package-signing anchors and package names, and so decide whose packages this Runtime
    runs;
  - open, change and close remote listeners and exports for enrolled Runtimes, close those of Open
    Admission and turn it off, renew and revoke enrollments, add and remove remote anchors, nodes and
    facades.

  It cannot, unless the operator wrote the rule into the configuration with logosd stopped
  ([DAEMON.md](DAEMON.md) §5): enroll a Runtime or accept a peer's new key; open a listener or an export
  under Open Admission, or turn Open Admission on; change an instance's permission settings; give
  `logosctl` itself any such rule; or give any module the Runtime Control calls among them
  (`set_remote_listener`, `set_provider_export`, `update_permission_settings`), by an allow rule, by a rule
  to issue grants, or by taking away a deny rule. The holder can still start a module that the operator's
  own rules allow these calls, and install a package under a name such a rule selects. Nor do the limits
  hold against the user, who can stop logosd and edit the session's files. A deployment that needs a
  boundary there runs what it does not trust as another user, or as sandboxed modules.
- **A removed facade's provider id can be used again after a restart.** While logosd runs, the id of a
  facade that `logosctl remote facade remove` took away is not given to another target. That is kept in
  memory only: after a restart of logosd, as after an offline edit, a new facade may have the same id and
  name another Runtime. Consumers' rules that select the id then apply to the new target. An operator who
  reuses an id checks the rules that name it first.
  - **The `logosctl` socket** ([DAEMON.md](DAEMON.md) §7, §7b). Under an offline `issue` rule naming
    `lcn_call`, `logosctl grant issue` invokes `logos_capability_authority.issue_grant` via S15 within what
    the rule allows (Step 5-8 Option 2), and under an offline `revoke` rule `logosctl grant revoke`
    invokes `revoke_grant`; under an operator rule for `update_permission_settings`, `logosctl
    permissions set` changes an operator instance's permission settings live; on a package-backed
    instance only to permissions its verified manifest requests, with the requested constraints.
    `set-package-pin` (with `allow_runtime_pins`) and `create_module` bring a runtime-created
    package-backed instance its protected auto-grants (source `logosd.runtime-package-grants`), which stay
    when the instance retires (RUNTIME l.3453; DECISIONS G728, G729); with `--expect-commitment` a create
    whose package does not carry the approved manifest commitment is retired at once and gets none.
    `revoke-auto-grants` and `clear-package-pin` undo them at an uninstall. [G1034] `logosctl package
    remove|update` refuses an installed version that a durable package pin or an instance's retained
    selection names (`held-packages`), unless given `--even-if-held`. That is the shell's guard, not a
    boundary: a raw `logosctl call package_manager remove_package` still removes the version. Then the
    instance's next start fails, and a UI app's pair shows not usable in `view-pairs`; installing the same
    version again (the approved build) recovers both. `logosctl group admit`, `remove`, `stop`, `ls`,
    and `clear-quarantine` administer generic POSIX host groups (`state/host-groups.cbor`, mode `0600`;
    [DAEMON.md](DAEMON.md) §7d) within offline `host_groups` definitions; runtime admission requires
    `allow_runtime_admission: true`, `allow_runtime_pins: true`, an active `placement: "process"` pin,
    and cryptographic SLH-DSA signer verification against the installed package record, and protects
    admitted packages in `held-packages`. `reload-package-trust` and `reload-package-catalog` replace
    the Package Manager's protected
    input (§2, "Online replacement").
  - **The `lcn_call` socket** ([DAEMON.md](DAEMON.md) §7a): provider calls under `lcn_call`'s grants only.
  - **The `ui_views` sockets administer nothing.** `basecamp_shell` has the route methods of Runtime
    Control only, no Runtime Control event and no execution authority (rule S16), and a view instance has
    its application's backend as its only target; neither reaches the Capability Authority. Basecamp's
    grants, Module Inspector, starts and stops go through the two sockets above.
- **Approval presentation** (18b). logosd presents no approval: `logosctl module create` prints the
  verified `package`, `version` and signer key id and fingerprint from the Runtime's execution summary,
  apart from the manifest's descriptions (BCP l.386), and asks nothing. With `ui_views`, Logos Basecamp
  presents approvals: consent sheets for what a package asks for, the intent chooser of `intents_module`,
  and a password prompt. They do not meet BCP l.386 yet: the fields the intent chooser shows as
  authenticated are fields of the request, and the first caller of the presenter's method becomes the
  presenter. A session with `ui_views` therefore makes no complete-system claim (§0).
- **Requester provenance** (18c). The peer uid and pid of each socket command, on the logosctl socket and
  on `lcn_call`'s, are logged with it (and recorded in `state/package-pins.cbor` for runtime pins) and
  never reach a Runtime Control request or stand for the consumer. The `ui_views` sockets log a refused
  peer and record nothing about an admitted one: every call there is its instance's own, as consumer. No
  client states an application: which application a view instance serves comes from the pair record
  (`state/view-pairs.cbor`), never from a name or a frame.
- **Activation** (19).
  - **The `logosctl` socket** and instance, with BCP l.389's five items, are documented in
    [DAEMON.md](DAEMON.md) §7, "Activation": mechanism, admission (peer uid), selection (one instance; the
    eighteen methods; logosd's own commands `daemon-info`, `set-package-pin`, `clear-package-pin`,
    `revoke-auto-grants`, `host-stats`, `reload-package-trust` and `reload-package-catalog` (§7b there),
    `view-pairs` and `held-packages` (§7c there), and its live administration commands (§7b there);
    live operator permission updates via `logosctl permissions set` only under an operator rule; system
    instances denied by S4, S5, S8 and S12), presentation handoff (socket path, worker count, idle timeout,
    deployment, trust revision, version, start time; nothing that authenticates), failure behaviour.
  - **The CLI module's socket** is a second activation surface, documented with the same five items in
    [DAEMON.md](DAEMON.md) §7a: `lcn_call`'s socket, which the launcher activates through the logosctl
    instance (`start_module` or `recover_module` under that instance's authority, never the launcher's),
    admission by peer uid, selection of one instance fixed by composition, a handoff of settings at
    initialization and terminal descriptors per command, and its exit codes.
  - **The `ui_views` sockets** (with `ui_views`; [DAEMON.md](DAEMON.md) §7c). *Mechanism:* the instance
    binds its socket, mode 0600, during its initialization and serves it after initialization returns.
    *Admission:* the peer's uid, before a byte is read; `basecamp_shell` serves one connection at a time,
    and a view instance one view connection and one shell connection; the first frame, `hello`, names the
    role, and a second connection of a role is refused and logged. *Selection:* the instance's targets are
    fixed by its protected settings (the Package Manager and the `intents_module` instance for
    `basecamp_shell`; the application's backend for a view instance), each with its contract root and the
    methods and events it may reach; a frame names a target by its index in `ready`, and the route goes by
    that root to the granted provider. No frame names a module, an application or an instance, and no
    request chooses an artifact or creates an instance. *Presentation handoff:* `ready` with the instance's
    own id (the shell compares it with the pair's `view`) and the targets, and opaque request and
    subscription numbers; never a route handle, a ticket or an address that authenticates. Files go by id
    (DECISIONS G974): the shell passes one descriptor of a regular file opened read-only on a view
    instance's shell connection and gets a `file_id`; only that instance's view connection reads it, at
    an offset, at most 1 MiB a read; the id dies with `close_file`, either connection's end or the
    instance's stop, and is never reused. A descriptor anywhere else ends the connection. *Failure:* an
    `error` with the Core code; a frame that does not decode, an oversized header or a second `hello`
    closes the connection, and a closed connection ends its calls, subscriptions and files.
  - **Logos Basecamp's `basecamp://` links** (Basecamp's `app/links/`). *Mechanism:* Basecamp registers
    the scheme with the operating system for its user (macOS: the bundle's `CFBundleURLTypes`; Linux: a
    desktop entry in `~/.local/share/applications`; Windows: `HKCU\Software\Classes\basecamp`), and
    a second launch hands its URL to the running Basecamp over a local socket. *Admission:* anything that
    can open a URL, such as a web page, so the source is untrusted. *Selection:* `basecamp://` raises the
    window; `basecamp://app/<name>` asks to launch an installed application; `basecamp://intent/<name>?p=<base64url JSON>`
    submits an intent as Basecamp's link requester, which the intent broker resolves to an installed
    provider application and presents in its chooser. Anything else is refused. *Presentation handoff:* the intent's name
    and its JSON parameters, as application input only; a link never names an instance, an artifact or a
    grant. *Failure:* one link at a time (others are dropped and logged); a link that waits too long for
    the installed set is refused; failures are shown in Basecamp and logged, and nothing goes back to the
    source.

## 18. Deployment representations

Item 20. The ctl wire `logos-core-nim.ctl.v1`, the CLI's arguments and its `--json` output carry Core
values unchanged: each command is one Runtime Control call whose request and answer are the
contract's values, validated by the Runtime as any module's are; the text and JSON forms only display
them ([DAEMON.md](DAEMON.md) §7, §12; DECISIONS G89, D26). The CLI wire `logos-core-nim.cli.v1` carries
a provider call's arguments as the user typed them; `lcn_call` types them from the method's request rule,
refuses an ambiguous value rather than choose a reading (BCP l.397), and checks the assembled value
against the rule before the call, which the provider's host checks again ([DAEMON.md](DAEMON.md) §7a,
DECISIONS G349). The `ui_views` wire `logos-core-nim.ui-view.v1` carries a call's parameters and its
answer as the contract's deterministic-CBOR bytes, unchanged in both directions, with the Core result
code as its number; the provider's host validates the parameters as for any consumer
([DAEMON.md](DAEMON.md) §7c).

## 19. State at rest

Item 21.

- **Protection at rest:** file modes only: 0700, 0600, and 0500 for the artifact copies (§9). No
  encryption, no secret store.
- **Other principals:** other operating-system users are kept out by the modes. Processes of the same
  user can read everything, and write the policy, the trust file and the evidence key.
- **Core dumps** ([DAEMON.md](DAEMON.md) §3, §13; DECISIONS G795): off by default in logosd, its Module
  Hosts, `logos_remote`, `logos_keyholder`, `logosctl` and `lcn-pkg`, so that a crash does not write
  marked payloads or keys to disk or to the system's crash collector. `runtime.allow_core_dumps` allows
  them in logosd, its Module Hosts and `logos_remote`, for debugging.
  - **Linux:** each process has `RLIMIT_CORE` 1, soft and hard, and `coredump_filter` 0. When one crashes
    and `core_pattern` pipes to a program (systemd-coredump, apport), the kernel logs one line that says
    the process has `RLIMIT_CORE` set to 1 and that the core is aborted. That line is intended, and its
    wording depends on the kernel. The value 1 is a kernel convention that core(5) does not document.
    Should a kernel dump anyway, the filter keeps heap, stack and static data out of the dump; the
    registers stay in it. Child processes of a module inherit both. Do not set `LimitCORE=0` in a unit or
    `ulimit -Hc 0`: the limit is then 0, which a piped `core_pattern` ignores, and only the filter is left.
    A `core_pattern` that names a socket was not tested.
  - **macOS:** `RLIMIT_CORE` is 0, soft and hard. The crash reports macOS writes itself are outside this
    and were not checked.
  - **Windows:** nothing is set. The dumps of Windows Error Reporting are the operator's setting.
  - **Not covered:** root, which can raise the limits of a running process (`prlimit`) and read its
    memory; a debugger of the same user; swap; an application that embeds `liblogos_runtime` or
    `liblcn_call`, which decides for itself ([HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md)).
  - A deployment with a Credential Store must leave the switch off (CS l.449); this one has none (§25).
- **Backup and synchronization:** no synchronization facility exists. A backup or a synchronized copy
  of the session holds everything, the evidence key's secret half included, and a payload module's
  keys (§26).
- **Restore:** a restored older `trust.cbor` is refused by continuity; a restored `state/` without its
  mark needs `logosctl trust reestablish`; a lost `state/` needs a new session ([DAEMON.md](DAEMON.md)
  §2, §6, §11).
- **Rollback of a state transfer:** a `move` takes no snapshot, so the operator's backup of `state/`,
  made with logosd stopped, is the rollback; a `copy` leaves the source in place.
- **Retention and deletion:** retirement keeps the state directory and is not deletion. The separately
  authorized deletion is `logosctl state purge`, offline; `logosctl state list` shows what is kept and
  where it came from ([DAEMON.md](DAEMON.md) §11). An instance's configuration, permission settings and
  provider id end with it: `logosctl state show` reads them offline before that. Physical erasure from storage media, snapshots or
  backups is not claimed (BCP l.401).
- **The storage failure model** (PM l.1725-1728; DECISIONS G445). A write is complete when it is synced
  and renamed into place, and a crash leaves either the old state or the new one. For the installation
  root ([§1](#1-package-manager)), an installed-state mutation is complete when its new `install/index`
  is in place:
  1. the new record's directory is written in full while nothing names it, and synced: on Linux from
     5.8 on ext4, one `syncfs` of the root's filesystem through a descriptor held since the start;
     elsewhere, a `fsync` of each file and each directory;
  2. the new index is written to a temporary file, synced (on Darwin with `F_FULLFSYNC`, which also
     flushes the drive's cache for every file synced before it) and renamed over the old one, and the
     directory holding it is synced.

  A crash before the rename leaves the old installed state; after it, the new one. The next start
  exposes only what the index names and deletes the rest. Where a filesystem refuses `F_FULLFSYNC`
  (some network and external filesystems), a commit is as durable as `fsync` makes it: the data has
  reached the drive, which may still lose its cache on power loss. Under `syncfs`, a write error
  anywhere on the same filesystem since the last commit, another module's included, fails the commit:
  that is the safe direction, and the installation can be tried again.
- **Verified-byte binding** (PM l.1176, l.1185): installed bytes stay while their record is named; the
  files are 0400 in 0700 directories, nothing in the Package Manager rewrites one, and a replacement is
  always a new directory. A process of the same user can still change them. Each use hashes a record's
  artifacts again, and the Loader hashes its own copy, so a change is caught, not prevented.
- **Repair of a changed record:** once an installed file no longer matches its signed digest, every
  operation that reaches the record fails `artifact-integrity-failed` and changes nothing, an install
  of the same package included. The repair is to remove the packages that depend on it, then the package
  itself, then install them again.

## 20. Non-production

Item 22 (BCP l.403-406; DECISIONS D27, G299). BCP l.403 names four non-production mechanisms. A
production logosd has none of them in force:

- **Development trust anchors:** an anchor of the trust file marked `development` is in force only while
  the switch below is on, and turning the switch off withdraws it at the next start (§5; DECISIONS G137).
  With the switch off, which a production deployment has, none is in force.
- **Relaxed debugging entitlements:** none exist.
- **Transport test hooks** (TRANSPORT §8.5): hook code exists only in test builds (the `lcnTestHooks`
  define; the flake check `no-test-hooks` searches every packaged binary for its marker), and a hook
  stays inert until its Runtime's host selects it by an in-process call ([CONFORMANCE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/CONFORMANCE.md),
  "Test hooks").
- **Unknown-artifact analysis:** none: an artifact is loaded only with its daemon-config digest.

What the trust file's development switch gates are held to the same rule: development anchors, and two
mechanisms of this implementation, `policy: allow-all` and `test_hooks` in a test build of logosd. The
switch is protected
input, set offline with `logosctl trust development on`. With it on this deployment is
**non-production**: logosd's start log warns `NON-PRODUCTION`, and every `logosctl` output and socket
reply says so. The build mode enables nothing (BCP l.405): a packaged logosd has no test hooks and
refuses `test_hooks`, and a test build selects one only with the switch on. The switch weakens nothing
else (BCP l.406): continuity, the other anchors and the trust file's rules apply as with it off.

## 21. Failing closed

Item 23. Every refusal in §16, plus: a protected input that fails its checks ends the start (exit 1);
an evaluation that cannot be made is an evaluation failure, never an allow; while no authority is bound
every decision it would make is refused; a peer of another uid gets nothing. No profile, strategy,
permission or carrier falls back to a weaker one.

## 22. Builds

The packaged `logosd`, `logosctl` and `logos-module-host` are orc builds (`--mm:orc -d:release`) without
test hooks (flake check `no-test-hooks`). A refc build of the Runtime or the Module Host refuses every
contract with a marked field (DECISIONS G277): under refc a channel message's copy is freed unerased.
The erasure claim and its five non-claims are in CONFORMANCE, "Properties not claimed". The
`logos.remote.tls-tcp` carrier is built on upstream BoringSSL, which frees decrypted TLS records unerased:
`tls-tcp` gives no erasure and carries no marked payload, and a route on it or on `quic` whose permitted
methods include a marked one is refused (RUNTIME l.1808; DECISIONS G277, G327).

A module library logosd maps (`direct_dynamic`) or a Module Host loads may be built with either memory
manager (DECISIONS G342; measured with the Runtime and the Module Host on macOS and x86_64 Linux). Build
it with `-d:noSignalHandler`, so that loading it leaves the process's signal handlers alone (G340; the
kit warns without it), and link it with its kit's export list (G341). A refc module whose handlers keep
GC'd values in the instance must be generated with `lcn-gen kit --confined`, which runs each instance
on a thread of its own (G335; measured in logosd too, both placements, `tests/test_logosd.nim`); in a
refc module without it, handlers on threads other than the loading one must not store GC'd values
(DECISIONS I71). The author's guide is [sdk/docs/MODULE-KIT.md](https://github.com/logos-co/logos-sdk-nim/blob/master/docs/MODULE-KIT.md).

**On macOS, a rebuilt module library is another library.** The same build gives the same bytes. On
macOS, building the same commit again makes another build. A Nim library built twice there, from the
same sources and the same derivation, has other bytes, for two reasons:
- Nim names the project's types after the absolute source directory, and a Nix build on macOS gets a
  new one each time ([nim-lang/Nim#26823](https://github.com/nim-lang/Nim/issues/26823));
- the linker records the library's output path as its install name, unless the build names one.

DECISIONS D31's note of 2026-11-27 has the details. Linux builds in the Nix sandbox use a fixed
directory and are not affected.

A daemon-config `modules` entry pins its library's hash. That hash stops matching when the library
is collected and built again, after a cache miss, or when the library is built on another Mac:
- **Keep the old hash,** and every realization of the instance fails
  `loader-artifact-integrity-failed`: "the artifact bytes do not match the accepted digest …".
  - **A tampered library fails exactly the same way.** Do not answer the failure by writing the new
    hash unless you know the library was rebuilt.
- **Give the new hash,** and logosd refuses to start: "the configured declaration of instance <id>
  differs from the retained one" (DECISIONS G160).
  - **The way on is [DAEMON.md](DAEMON.md) §11's replacement:** a new instance id, a state transfer,
    and the grants and rules rewritten for the new id.
- **An instance `module create` made** from a `declarations` entry keeps the hash it was created
  with, and it has no way on.
  - A transfer refuses a Runtime-assigned id, so the instance can only be retired, and its state is
    left behind.
  - This concerns declarations, which name a library file of the operator's. A library the Package
    Manager installed is its own copy, which no rebuild touches.

So on macOS:
- keep every module library daemon-config names alive as a garbage-collection root (a kept
  `nix build --out-link`, or a profile);
- take a library from the binary cache where one is published;
- build one again only to replace its instance.

logosd's own `liblcn_call` and `liblogos_package_manager` do not break this way. logosd carries its
own copies and their hashes (DECISIONS G343, G491). At its next start it adopts a new pair (G505) and
logs "adopted artifact … in place of …", even when nothing was upgraded. Two Macs, or a cache miss,
give one logosd version two sets of these digests, so a report cannot be matched to a build by
them.

## 23. Diagnostics and logs

[DAEMON.md](DAEMON.md) §12: logosd logs to stderr, one line per event, collected by the service
manager. The Runtime's diagnostics are drained into it at start, every second and at the end; text the
Runtime did not write is quoted, cut to 256 bytes and attributed; the latest 4096 are kept in memory
only. No line holds a payload, a value root, a ticket, a key, record content or a marked method's
failure text (DECISIONS G278). A Module Host's own output is inherited and unfiltered.

## 24. Safe deployment defaults

SECURITY §13 (l.517-533) lists defaults a production deployment should begin from. Informative:

| Default | logosd |
|---|---|
| unverified dynamic code and unregistered static binding refused | a `direct_dynamic` or `hosted_dynamic` artifact is loaded only with its daemon-config digest; static bindings are logosd's two and the authority's |
| trust configured separately by purpose | evidence key, package trust file (`trust.cbor`) and remote enrollment trust (`remote/trust.cbor`) kept apart, with separate keys and continuity marks (§5) |
| direct loading only for trusted code | `init` writes `hosted_dynamic`; `direct_dynamic` is the operator's explicit choice (§8) |
| third-party native code behind a process or application isolation profile | `process` by default, or opt-in `sandbox` with OS kernel confinement (§8) |
| permissions denied unless allowed and enforceable | default-deny `[]` on `sandbox` with `v2` OS-enforced permissions; `host-ambient` at admission on `process`/`direct_*`; the policy decides (§7) |
| remote surfaces disabled | `remote.enabled` is false by default, and listeners and exports are disabled by default (§4) |
| no fallback from a remote profile | `logos.remote.tls-tcp` fails closed on handshake, enrollment or unsupported-profile errors (`quic` is refused, never downgraded) |
| only what the consumer may see is exposed | the Runtime's visibility rules |
| tickets, keys and credentials out of logs and messages | the logging rule (§23) |
| a launch fails rather than weaken isolation | §16 |
| cached results invalidated when their basis changes | grants and policy re-evaluated; the trust file, anchors included, read once per start, except the Package Manager's copy, which `reload-package-trust` replaces (§2) |
| development trust and test hooks explicit non-production configuration | §20 |

## 25. Credential Store

Item 24 (BCP l.374; DECISIONS G159). The Credential Store is optional to implement and deploy, and
neither lower-layer nor complete-system conformance requires it (BCP l.287-288). This deployment
deploys none and claims no conformance to the CREDENTIAL STORE specification, so no part of the item
has a subject: no credential, format or sealing profile, no backend to state the durability and
recovery of, no operation records, no protected delivery or activation. The Runtime and the authority
start without one (BCP l.290). A Credential Store's own documentation duties (CS l.319, l.370, l.476)
would come with one.

- **None by construction.** The Credential Store contract fixes its provider's module name,
  `logos_credential_store` (CS l.162; BCP l.280), and names beginning with `logos_` are reserved for
  Logos-defined modules (RUNTIME l.292). logosd's composition holds no such module, and since 5-6a-1
  logosd refuses an operator module or declaration whose name begins with `logos_` ("modules: instance
  X uses the reserved module-name prefix logos_"; DECISIONS G490; [DAEMON.md](DAEMON.md) §3). A host
  that configures one anyway still cannot start it: a provider is bound only once its call surface is
  accepted, a `logos_` module name is accepted only for a Logos system module, and the Runtime treats as
  one only its own static registrations (the Module Loader's and the authority's) and the instance the
  host configuration's `package_manager` marks. A Module Host, and the realizer of a `direct_dynamic`
  artifact, bind without that option, so the start fails `abi-invalid`: the name "is reserved for Logos
  system modules".
- **What is not refused** by the Runtime: a module that provides no contract has no call surface to
  accept, so one named `logos_credential_store` binds under a host other than logosd. It serves no
  Credential Store operation, so it is no Credential Store.
- `tests/test_deployment.nim` checks the facts' `credential_store`, the default composition, logosd's
  refusal of the operator module and the refusal at binding.

## 26. Payload modules

Not an item of its own. What items 6a, 8, 9 and 13 answer for logosd holds for every operator module; a
payload module built on the kit adds where it may be placed, what it takes from its realization, its
state, its stop figure and its network behaviour apart from its peers (BCP l.370). The module's README
gives the same answers. Nothing here changes a row of the item table.

### blockchain_module

The Logos blockchain node as a module (DECISIONS G419–G424; contract v3, which extends v2 and v1, both frozen,
G469–G476, G479 and G481; the library's `logos_module/README.md`).

- **Contract v3 and an instance of an earlier version** (DECISIONS G469). A consumer of v1 or v2 keeps
  working: the module still offers both as exact contract views. The record of an operator's instance
  changes, though: `primary_contract` is v3's root, `extends` holds v1's and v2's, and the configuration
  schema is v3 (it adds the optional `metrics`). A value retained under another schema commitment is not
  eligible for startup (CONFIGURATION l.145), and a changed schema binding, comments included, or a changed
  record makes a new instance (CONFIGURATION l.255), so an instance that ran an earlier version is not moved
  in place. Replace it ([DAEMON.md](DAEMON.md), "Replacing an instance"): read its value with
  `logosctl config get`, stop logosd, back up `state/`, and configure an instance with an id and a state
  assignment of its own, the v3 record, the complete value as `provisioned_configuration`, and a
  `state_transfers` entry from the old instance with `"mode": "move"`. The keys, the chain state and the
  spend records go with the state directory. A rule or grant that names the old instance does not cover the
  new one.

- **Placement** (DECISIONS G421): `hosted_dynamic` with placement `process` only, one node per
  process. The library's threads outlive `_MODULE_destroy`, so a host must never unload the library and
  must end with `_exit` after the release; logosd's Module Host does both. Run it `hosted_dynamic`: in an
  embedder's own process the library's signal handling and any fault of the library both belong to the
  embedder (below), and `direct_dynamic` would leave the library's threads in logosd's
  process. Under an embedder with an ordinary SIGINT handler, the library's handler replaces it. Nothing
  refuses another placement while NP-14 is open (a module cannot declare the placements it supports, and
  its init is not told its placement): the operator's daemon-config decides, and the node profile (Tier 5
  step N-6a) sets `hosted_dynamic`.
- **Signals.** The module's start runs the library's `SystemSig` service, which takes the process's
  SIGINT at the start and keeps it: a SIGINT to the node's Module Host stops the node, and the
  instance goes to `error` (`reported-by-module`) as for any stop of the inner node. It takes no other
  signal. logosd ends a Module Host with SIGKILL, which no handler sees.
- **No HTTP API** (the owner's decision O5 of 2026-12-02). The library's HTTP API has no authentication:
  any local process that found its port could spend from the node's wallet, sign any payload and post SDP
  declarations, past the Runtime, the policy classes and the Capability Authority. No setting of the
  library turns it off, so the module starts the library's services itself and leaves the API's out. It stays
  off, and there is no switch (the owner, 2026-12-02): no configuration member, environment variable or call
  starts it. The
  node has no TCP listener. What only the API offered is not available. One loss matters to funds: with
  the library at 0.4.0, `blend_withdraw` fails and the API's `POST /sdp/withdrawal` was the other way out,
  so **a stake locked by `blend_join_as_core_node` stays locked until the module moves to a library
  version that fixes this** (the module's README, "The library's limits at 0.4.0"; `ISSUES.md` 217).
- **Resources** (D5 for blockchain, DECISIONS G422): the module takes only its typed configuration
  (`blockchain_config.cddl`, delivered at init), and no home directory. The library reads 24 environment
  variables of its own in place of that configuration (the README names them), so init refuses to start
  while any of them is set, empty or not, naming it: `runtime.module_host_env` must not list them. The
  chain's deployment is built in, or a read-only file the configuration names, with an optional SHA-256
  that init checks (DECISIONS G441). Its circuits are compiled in, and it logs to standard error, which
  its Module Host inherits (§23). It runs one tokio worker per CPU; `TOKIO_WORKER_THREADS` in
  `runtime.module_host_env` sets fewer. Mining and auto-claim are configuration (`pow`), applied at
  every start (DECISIONS G474). `pow_start_mining` and `pow_stop_mining` (v3) toggle the running node only:
  a toggle lasts until the next start, a restart policy's included, and changes no configuration, so a
  lasting change is a new value. `pow_status` reports the running state. On Linux its prover
  (rapidsnark, as the circuits' prebuilt archive ships it) also logs each proof, about 1.4 KB of phase
  names, to `MyLogFile.log` in the working directory. While the node runs, the module's process works
  in its state directory's `prover/`, and the module empties that file in place past 1 MiB (DECISIONS
  G421, G422). Its permission settings must
  hold `logos-core-nim.host-ambient` (§7; [DAEMON.md](DAEMON.md), "Grants"); with it, its host has the
  access of logosd's user (§8, 8b).
- **State** (§9): its state directory `state/modules/<assignment>/` holds `keystore.yaml` (0600: the
  node's keys, which the library makes at the first start, or placed before it; rewritten only by the
  key methods, through a synced copy, `keystore.yaml.tmp`, renamed over it, DECISIONS G473),
  `key-import` (a key the operator placed, until `add_placed_key` takes it), `spends.cbor` (0600: the
  spend records, kept at least ten minutes each, 1024 at most, rewritten through `spends.cbor.tmp`;
  DECISIONS G472), `node/` (the library's database), `run/` (the configuration rendered for the library,
  rewritten at each start, no secret) and `prover/` (the process's working directory; on Linux, the
  prover's log). The keystore is the node's identity and the key to its funds, protected by its
  mode only (§19). Each key method leaves the old keystore's blocks free but not erased, and the
  overwrite of `key-import` is best effort: an operator who needs more puts the state directory on an
  encrypted volume. A `state_transfers` entry with `copy` clones it: two instances then hold one identity
  and spend the same funds. `move` hands it over. The key methods change the keystore the node reads at
  its next start, never the running node; they, the spends and the mining toggles are local only (the
  `keys`, `spend` and `pow-mining` classes, `remote: never`, DECISIONS G476).
- **Stop figure** (DECISIONS G423): `_MODULE_init` starts the node and `_MODULE_destroy` stops it,
  joins its work before returning and awaits no posted callback. Measured unprepared destroys: 1.2 ms on
  macOS and 1.3 ms on Linux for an idle node, 0.5 to 670 ms under logosd in a Module Host. A library call
  in flight holds destroy until it returns. Destroy starts no new spend, records the queued ones
  cancelled, and waits for the running one and the spend records' writes (DECISIONS G471); the slowest
  spend measured took 425 ms (G475), and a spend cut by a kill reads `interrupted`, its outcome
  unknown until the chain is read (G472). So does a spend whose call panicked, or whose answer was lost
  because the node stopped by itself: read the chain before sending it again. An interrupted record is
  never dropped. The default `runtime.stop_deadline_ms` (10000) holds, so it
  needs no `stop_deadlines` entry, and no preparation: its destroy is its stop. A
  daemon-config that runs the node sets `runtime.shutdown_grace_ms` to 20000, the node's figure (§13);
  the node profile (Tier 5 step N-6a) will. An inner node that stops by itself makes
  every method answer `unavailable` (`node-stopped`) and reports one failure: the instance is `error`
  (`reported-by-module`) and a restart policy recovers it.
- **Network behaviour apart from its peers** (BCP l.370):
  - **Time.** The node asks the NTP server `time.ntp_server` at start and every `time.update_interval`
    (15 s when absent), one request to each address the name resolves to. An unreachable server leaves
    the slot timer on the local clock, with one warning each interval. `127.0.0.1:9` is the offline
    value: an IP literal, so no resolver is asked, and nothing answers.
  - **NAT.** With `network.nat` `static` the node sends nothing to the network's gateway. `traversal`
    turns on the library's NAT behaviour: a gateway lookup, autonat, and port mapping through PCP,
    NAT-PMP and UPnP.
  - It listens on `network.listen_host` and `network.port`, and on `blend.port` once the blend
    membership reaches the era's minimum size; it dials `network.initial_peers`. Both ports are UDP:
    nothing listens on TCP (above).
- **Bootstrap period.** With `cryptarchia.prolonged_bootstrap_period` absent, the library's hour
  applies: for that hour a fresh node's `mode` is `bootstrapping` and it does not lead. A value set is
  logged once at start.

## 26. Open Admission

Items 26 and 27 (`BCP-0110`, `BCP-0111`; `91b1e4cd` + `D33`; `PLAN-C1..PLAN-C3`).

- **Enablement, exports, and target trust provisioning (`BCP-0110`):**
  - Open Admission is disabled by default. Enabling it requires `remote.enabled: true`, `runtime.remote_program`, an ML-DSA-65 credential created with `logosctl remote credential new --profile open-tls-tcp`, at least one enabled `logos.remote.open.tls-tcp` listener in `remote.listeners` (Control listener with `runtime_control_enabled: true`, and Invocation listener with `runtime_control_enabled: false`), and enabled provider exports in `remote.exports` naming `export_reference = { listener, provider }` (`PLAN-C1`; no `export_name` string). Those are in the configuration before the start, or opened live under an operator rule that names `set_remote_listener` and `set_provider_export` for the `logosctl` instance; without it the live commands answer `NOT_AUTHORISED` ([DAEMON.md](DAEMON.md) §5, "Open Admission"). `logosctl remote open-admission off` closes all of it without a rule, and stays off across a restart (`remote.open_admission_enabled`); `on` needs the rule.
  - Target providers MUST explicitly opt in via `accepts_admission_reference: true` in their call surface; non-opting providers and unauthorized exports fail closed uniformly with `NOT_AUTHORISED`. Separate exporter-bound provider connections are enforced unconditionally (`share_control_connection: false` only; no `true` configuration knob is offered, `PLAN-C2`).
  - Source-side target trust is provisioned in `<session>/remote/trust.cbor` (`logos-core-nim.remote-trust.v2`, `logos.runtime_trust.trust_record`) via `logosctl remote trust import @peer --node NAME --address CTRL_HOST:PORT --admission-listener INV_HOST:PORT --admission-provider PROVIDER` (or `remote trust anchor add` / `enroll add`), with ML-DSA-65 key rotation cutover (`remote credential rotate`) and withdrawal offline (`remote trust enroll revoke` / `anchor remove`) or live (`logosctl reload-remote-trust <file>` -> `host.runtimeUpdateRemoteTrust`). Live, a new target and a target's new key need the operator's `remote-trust` rule for `provision`; a withdrawal does not. Pre-`513c8faa` P-256 keys/certs and `.v1` trust inputs fail closed (`Owner A3`).
- **Evaluation limits, exhaustion behavior, and shared resources (`BCP-0111`):**
  - Active Open Admission associations are bounded by finite per-listener and per-Runtime pools (`open_max_associations_per_listener`, `open_max_associations_total`, and per-listener handshake/connection/rate bounds in [REMOTE.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/REMOTE.md)); exhaustion refuses new admissions fail-closed without closing existing valid associations or disclosing policy state.
  - Admission policy evaluations (`admission_scope`) share the Runtime's single Capability Authority instance, its evaluation concurrency/deadline bounds, and its audit retention queue/backlog (4,096 records; §12) with ordinary local and Mutual Runtime Enrollment operations.
  - An admission lives on for as long as the Capability Authority admits its consumer: the Runtime asks for the next decision on each live one ahead of the end of the one in force, also on one that nothing uses (core's `G1488`, `G1489`). `validity_ms` in the rule's `admission` scope, or the authority's default, is therefore how soon a changed answer is noticed at the latest, and no longer how long a consumer may stay. A changed policy acts at once. These evaluations count in the same limits and in the audit log: with 1,024 live admissions and 300,000 ms about 4 in a second. What to set for more of them, or for a shorter validity, is in core's [HOST-CONFIG.md](https://github.com/logos-co/logos-core-nim/blob/master/docs/HOST-CONFIG.md), "Live admissions are decided again".

## Facts

The values `tests/test_deployment.nim` checks against the code. Times are milliseconds, modes octal.

```json deployment-facts
{
  "loader": {
    "strategies": ["direct_static", "direct_dynamic", "hosted_dynamic"],
    "hosted_placements": ["process"],
    "conditional_placements": ["sandbox"],
    "unsupported_placements": ["container"],
    "force_release": true,
    "host_groups": true
  },
  "transport": {
    "local_profile": "logos.local.unix-stream",
    "remote_profiles": ["logos.remote.tls-tcp", "logos.remote.open.tls-tcp"],
    "unsupported_remote_profiles": ["logos.remote.quic", "logos.remote.open.quic"],
    "facade_freshness_ms": {"default": 30000, "min": 100, "max": 3600000},
    "max_continuation_hops": {"default": 4, "min": 1, "max": 16}
  },
  "permissions": {
    "profile": "logos-core-nim.permission-profile.v1",
    "profiles": ["logos-core-nim.permission-profile.v1", "logos-core-nim.permission-profile.v2"],
    "definitions": [
      {"name": "logos-core-nim.host-ambient", "constraints": "a0", "enforcer": "Runtime admission"}
    ],
    "sandbox_definitions": [
      "logos-core-nim.fs-read",
      "logos-core-nim.fs-write",
      "logos-core-nim.net-listen",
      "logos-core-nim.net-outbound",
      "logos-core-nim.process-spawn",
      "logos-core-nim.resources"
    ]
  },
  "deadlines": {
    "loader_startup": 120000,
    "startup": 120000,
    "apply": 120000,
    "stop": 10000,
    "cancelled_start": 2000,
    "shutdown_grace": 10000,
    "prepare_grace": 30000
  },
  "stop_timeout": {"unit_seconds": 90, "handoff": 1000, "destroy_extra": 5000, "node_shutdown_grace": 20000},
  "modes": {"directory": "0700", "file": "0600", "artifact_copy": "0500"},
  "hosts_run_as": "the daemon's user",
  "state_after_retire": "kept",
  "evidence_store": {
    "default": "off",
    "queue": 4096,
    "max_records": 1000000,
    "max_age_days": 30,
    "segment_entries": 10000,
    "segment_bytes": 16777216
  },
  "diagnostics_retained": 4096,
  "memory_manager": "orc",
  "admission_pools": {
    "prepared_calls": {"total": 4096, "per_consumer": null},
    "module_instances": {"total": 1024, "per_consumer": null},
    "call_workers": {"total": 128, "per_consumer": null},
    "evaluation_queue": {"total": 256, "per_consumer": null},
    "observation_snapshots": {"total": 256, "per_consumer": 8},
    "observation_snapshot_bytes": {"total": 67108864, "per_consumer": 8388608},
    "observe_end_registrations": {"total": 16384, "per_consumer": 1024},
    "runtime_control_subscriptions": {"total": 1024, "per_consumer": 32},
    "store_snapshot_bytes": {"total": 67108864, "per_consumer": null},
    "authority_queued_requests": {"total": 1024, "per_consumer": null},
    "authority_grants": {"total": 16384, "per_consumer": null},
    "authority_watches": {"total": 64, "per_consumer": 8},
    "transport_inbound": {"total": 1024, "per_consumer": null},
    "transport_pending_hellos": {"total": 64, "per_consumer": null},
    "transport_outbound": {"total": 1024, "per_consumer": null},
    "transport_calls": {"total": 16384, "per_consumer": null},
    "transport_subscriptions": {"total": 16384, "per_consumer": null},
    "transport_subscription_ids": {"total": 65536, "per_consumer": null},
    "transport_hello_input_bytes": {"total": 33554432, "per_consumer": null},
    "transport_input_bytes": {"total": 268435456, "per_consumer": null},
    "transport_output_bytes": {"total": 268435456, "per_consumer": null},
    "transport_pending_output_bytes": {"total": 67108864, "per_consumer": null},
    "orchestrator_open_episodes": {"total": 4096, "per_consumer": null}
  },
  "authority_audit": {"acknowledged": "append", "unwritten_bound": 4096, "retained_records": 65536},
  "credential_store": "none",
  "complete_system_claim": true,
  "runtime_claim": {"orchestration_module": "lcn_orchestrator", "orchestration_instance": "orchestrator"},
  "package_manager": {
    "instance": "package_manager",
    "module": "logos_package_manager",
    "placement": "process",
    "sources": ["lgx"],
    "unsupported_sources": ["nix"],
    "provenance_profiles": [],
    "install_root": "install",
    "shared_inventory": false,
    "resolver_preset": {"names": 256, "depth": 32, "candidates": 256, "attempts": 1024},
    "cursor_retention": {"per_origin": 8, "aggregate": 256, "idle_ms": 60000, "life_ms": 600000},
    "runtime_pins_default": false,
    "default_package_permissions": ["logos-core-nim.host-ambient"]
  },
  "cli": {
    "instance": "lcn_call",
    "placement": "process",
    "started_at_boot": false,
    "socket": "run/lcn_call.sock",
    "workers": 8,
    "streams": 8,
    "idle_timeout": 30000,
    "route_idle": 600000,
    "events": ["execution_state_changed", "inventory_changed", "module_state_changed"],
    "max_hops": 4
  }
}
```
