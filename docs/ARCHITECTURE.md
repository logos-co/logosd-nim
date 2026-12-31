# `logosd-nim` Architecture Guide

> **Audience:** Contributors, node operators, desktop shell developers (such as Logos Basecamp), and security reviewers who want a complete, first-principles architectural map of `logosd-nim`.
>
> **Checked against:** `logosd-nim` `master` (`v0.7.0-rc`, specs at `logos-lips` `91b1e4cd` + `D32` overlay).
>
> **Companion documents:** [DAEMON.md](DAEMON.md) (normative wire schemas, fields, and shell reference), [DEPLOYMENT.md](DEPLOYMENT.md) (BCP §5.4 deployment profile), [RUN-A-NODE.md](RUN-A-NODE.md) (multi-module Logos node deployment walkthrough), and [TUTORIAL.md](TUTORIAL.md) (hands-on module tutorial).

---

## Table of Contents

1. [Overview & Division of Responsibilities (`logosd-nim` vs. `logos-core-nim`)](#1-overview--division-of-responsibilities-logosd-nim-vs-logos-core-nim)
2. [Master Spec-to-Daemon Traceability Matrix](#2-master-spec-to-daemon-traceability-matrix)
3. [Process Architecture, Key Custody & Supervision](#3-process-architecture-key-custody--supervision)
4. [Session Directory Layout, Configuration & Composition Engine](#4-session-directory-layout-configuration--composition-engine)
5. [Control Plane (`logosctl` & `run/logosctl.sock`)](#5-control-plane-logosctl--runlogosctlsock)
6. [Operator Call Plane (`lcn_call` & `run/lcn_call.sock`)](#6-operator-call-plane-lcn_call--runlcn_callsock)
7. [Remote Transport Integration (`logos.remote.tls-tcp`)](#7-remote-transport-integration-logosremotetls-tcp)
8. [Call-Evidence Store & Diagnostics](#8-call-evidence-store--diagnostics)
9. [Local Content Store (`lcn_local_store`)](#9-local-content-store-lcn_local_store)
10. [Per-App UI Views (`basecamp_shell` & `basecamp_view`)](#10-per-app-ui-views-basecamp_shell--basecamp_view)
11. [Operational Lifecycle End-to-End Walkthroughs](#11-operational-lifecycle-end-to-end-walkthroughs)
12. [Source Tree Quick Reference](#12-source-tree-quick-reference)

---

## 1. Overview & Division of Responsibilities (`logosd-nim` vs. `logos-core-nim`)

### Why the Host Daemon Is Separate from the Core Runtime Library

The Logos Core architecture enforces a strict separation between the **embeddable Runtime library** (`logos-core-nim`) and the **deployment host** (`logosd-nim`).

`logos-core-nim` implements the specification-defined Runtime engine, Module Loader, Capability Authority, Reference Orchestrator, Package Manager, local Unix-stream and remote TLS-TCP transports, and the C-ABI Host Embedding API (`spec-module-runtime.md` §13). It deliberately knows nothing about user home directories, CLI ergonomics, systemd/launchd supervision, interactive shells, or desktop UI bridge sockets.

`logosd-nim` is the reference **single-user host daemon**. It links `logos-core-nim` as a Nim package (not through the C library `liblogos_runtime`) and drives the Runtime through `logos_core/runtime/host.nim`: the Host Embedding procedures of `spec-module-runtime.md` §13 plus Nim-only hooks the C surface does not offer (remote signing, package pins, protected grants and inputs, instance handoff, the call-record sink and the termination hook). Together they deliver a complete, fail-closed Logos module system (`spec-module-system-bcp.md` §5.1, §5.4) on Linux, macOS, and qualified Windows builds.

Three foundational design invariants govern this boundary:

1. **`logosd` is the host, never a participant** (`spec-module-system-bcp.md` §2). It holds no module identity of its own, originates no inter-module calls, and relays no operator module payloads or events. All control operations are executed by the in-runtime `logosctl` consumer instance; all operator provider calls are executed by the isolated `lcn_call` hosted module; all desktop UI traffic is relayed by `basecamp_view`'s instances: `basecamp_shell` and each UI app's view instance.
2. **Payloads stay out of `logosd`'s address space when both ends are hosted** (`spec-module-security-considerations.md` §4, §14). Hosted modules (`placement: "process"` or `"sandbox"`) communicate over direct `logos.local.unix-stream` routes between `logos-module-host` processes, and remote module traffic between hosted ends flows `consumer host <-> logos_remote target <-> TLS <-> logos_remote listener <-> provider host` without traversing `logosd`. Three things do put module data inside `logosd`:
   - **Operator `direct_dynamic` modules.** `checkDaemonConfig` refuses only `direct_static` for operator modules and declarations ([logos_daemon/config.nim](../logos_daemon/config.nim) `checkNames`), so an operator may place a module in `logosd`'s own process. Its code, its payloads and its events then live there, and a remote leg to it ends at `logosd`'s Runtime-served endpoint.
   - **A `state_transfers` `copy`**, which streams the source state directory through one 64 KiB buffer in `logosd` (§4, "State Transfers").
   - The in-process system instances (`orchestrator`, `authority`, `logosctl`) carry Runtime Control and authority traffic only, never operator payloads.
3. **Zero `libssl` in `logosd` and strict layer isolation** (`tools/lint/layers.toml`). `logosd-nim` may only import explicitly allowlisted modules from `logos-core-nim` (`daemon_allowlist`) and is forbidden from importing TLS engine modules (`daemon_tls_forbidden`). Even though `logosd` uses BoringSSL's `libcrypto` for ML-DSA-65 signing in default mode, dead-stripping linker flags (`-Wl,-dead_strip` on macOS, `-Wl,--gc-sections` on Linux/Windows) remove all `libssl` symbols, verified continuously by the `logosd-no-ssl` Nix check and `tests/test_logosd.nim`.

```mermaid
flowchart LR
  subgraph HostLayer["logosd-nim (Host & Deployment Layer)"]
    LOGOSD["logosd\nHost Embedding Process\n(No libssl, No Participant ID)"]
    LOGOSCTL_BIN["logosctl\nCLI Client & Offline Admin"]
    KEYHOLDER["logos_keyholder\nIsolated TLS Key Holder"]
    CALL_LIB["liblcn_call\nHosted CLI Consumer Module"]
    VIEW_LIB["libbasecamp_view\nHosted Per-App UI Relay"]
    STORE_LIB["liblcn_local_store\nRead-Only Storage Provider"]
  end

  subgraph CoreLayer["logos-core-nim (Core Runtime Library & Helpers)"]
    HOST_API["Host Embedding API\n(RUNTIME §13)"]
    ENGINE["Runtime Engine\nRegistry, Routes, Audit Ring"]
    LOADER["logos_module_loader\n(Direct Static)"]
    CA["logos_capability_authority\nPolicy & Grants Engine"]
    ORCH["lcn_orchestrator\nStart Order, Restart, W3-S Prep"]
    MODHOST["logos-module-host\nOut-of-Process Module Sandbox"]
    REMOTE["logos_remote\nTLS-TCP Listener & Target"]
    PM_LIB["liblogos_package_manager\nLGX Verifier & Installer"]
  end

  subgraph SdkLayer["logos-sdk-nim / logos-sdk-common"]
    CDDL["Deterministic CBOR, cdCDDLe,\nBLAKE3 Commitments, Kit ABI"]
  end

  LOGOSD -->|"runtimeCreate / runtimeStart\nruntimeSetRemoteHooks / CallSink"| HOST_API
  HOST_API --> ENGINE
  ENGINE --> LOADER
  ENGINE --> CA
  ENGINE --> ORCH
  LOADER -->|"spawns"| MODHOST
  ENGINE -->|"supervises"| REMOTE
  LOGOSD -.->|"optional fd 3 relay"| KEYHOLDER
  LOGOSCTL_BIN -->|"ctl.v1 (logosctl.sock)"| LOGOSD
  LOGOSCTL_BIN -->|"cli.v1 + SCM_RIGHTS"| CALL_LIB
  MODHOST -->|"dlopen + BLAKE3 verify"| CALL_LIB
  MODHOST -->|"dlopen + BLAKE3 verify"| VIEW_LIB
  MODHOST -->|"dlopen + BLAKE3 verify"| STORE_LIB
  MODHOST -->|"dlopen + BLAKE3 verify"| PM_LIB
  HostLayer --> SdkLayer
  CoreLayer --> SdkLayer
```

### Inventory of Built Artifacts

`logosd-nim` builds **7 primary artifacts** and packages **3 companion artifacts** built from `logos-core-nim`. [nix/daemon.nix](../nix/daemon.nix) builds all ten: it takes `logos-module-host` and `logos_remote` from the core's package, and compiles `liblogos_package_manager` itself from the core's sources. `logos_daemon.nimble` builds `logosd`, `logosctl` and `logos_keyholder`, and has tasks for `liblcn_call` and `liblcn_local_store`; it has no task for `libbasecamp_view`. On Windows the libraries carry no `lib` prefix (for example `lcn_call.dll`).

`logosd` resolves five of these relative to its own executable after resolving its links (`<dir>/../libexec/logos-core/` or beside the executable for the two programs, `<dir>/../lib/logos-core/` for the libraries), never through `PATH` ([logos_daemon/compose.nim](../logos_daemon/compose.nim)): `logos-module-host`, `logos_remote`, and the three libraries whose BLAKE3-256 digests are compiled in (`liblcn_call`, `libbasecamp_view`, `liblogos_package_manager`). The other two are located by configuration: `logos_keyholder` by the absolute path in `remote.key_holder`, and `liblcn_local_store` by the operator, who declares it in `modules` with its own hash like any operator module.

| Artifact | Entrypoint | Kind & Build Mode | Packaged Location | Role |
|---|---|---|---|---|
| `logosd` | [logosd.nim](../logosd.nim) | Executable (`--mm:orc -d:release`, dead-stripped) | `bin/logosd` | Long-running user-session Runtime host. Compiles `lcnCallArtifactHash`, `basecampViewArtifactHash`, and `pmArtifactHash` (BLAKE3-256) directly into the binary as protected bootstrap digests. |
| `logosctl` | [logosctl.nim](../logosctl.nim) | Executable (`--mm:orc -d:release`) | `bin/logosctl` (with symlink `bin/logosd`) | Control-plane socket client, `lcn_call` launcher, detached `logosd` starter (`daemon start`), and offline session/trust/evidence/state administrator. |
| `logos_keyholder` | [logos_keyholder.nim](../logos_keyholder.nim) | Executable (`--mm:orc -d:release`, core dumps always off) | `libexec/logos-core/logos_keyholder` (started from the absolute path in `remote.key_holder`) | Optional isolated process holding `remote/credential/key.p8` in `remote.signing = "key-holder"` mode so `logosd` never opens the private TLS key. |
| `own-rules-reader` | [own_rules_reader.nim](../own_rules_reader.nim) | Executable (`--mm:orc -d:release`) | a package of its own, `bin/own-rules-reader`; on Windows beside `logosctl.exe` | Reads a person's own rules for a Runtime, as lines of a file, for a program that starts `logosd` and is not written in Nim. Runs no program and opens no session ([OWN-RULES-READER.md](OWN-RULES-READER.md)). |
| `liblcn_call` | [lcn_call.nim](../lcn_call.nim) | Shared library (`--mm:orc --app:lib`, `.so`/`.dylib`/`.dll`) | `lib/logos-core/liblcn_call.*` | Consumer-only hosted CLI module serving `run/lcn_call.sock` (`logos-core-nim.cli.v1`). Compiled with `--mm:orc` so `_sensitive` marked contracts can erase memory reliably. |
| `liblcn_local_store` | [lcn_local_store.nim](../lcn_local_store.nim) | Shared library (`--mm:orc --app:lib`) + `.cddl`/`.lcnbd`/config decl | `lib/logos-core/liblcn_local_store.*` & `share/logos-core/lcn_local_store/` | Zero-dependency, read-only local content-addressed `lcn.storage_fetch` provider for air-gapped or local LGX package catalogs and archives. |
| `libbasecamp_view` | [basecamp_view.nim](../basecamp_view.nim) | Shared library (`--mm:orc --app:lib`) | `lib/logos-core/libbasecamp_view.*` | Consumer-only hosted relay for desktop shells (Logos Basecamp): `basecamp_shell` serves `run/basecamp-shell.sock`, and each UI app's view instance serves `run/views/v<pair>.sock` (`logos-core-nim.ui-view.v1`). |
| *Companion:* `logos-module-host` | *(from `logos-core-nim`)* | Executable | `libexec/logos-core/logos-module-host` | Isolated child process executing each `hosted_dynamic` module (`process` or kernel-confined `sandbox`). |
| *Companion:* `logos_remote` | *(from `logos-core-nim`)* | Executable | `libexec/logos-core/logos_remote` | Isolated TLS-TCP listener and outbound target process handling mTLS peer handshakes and remote route forwarding. |
| *Companion:* `liblogos_package_manager` | *(compiled by `nix/daemon.nix` from `logos-core-nim`'s sources)* | Shared library (`--mm:orc --app:lib`) | `lib/logos-core/liblogos_package_manager.*` | Hosted `package_manager` instance verifying SLH-DSA-SHA2-192s `.lgx` packages, managing `install/`, and issuing Runtime handoffs. |

> **Why `--mm:orc` is mandatory in production:** Packaged binaries and hosted libraries are compiled with Nim's `--mm:orc` memory manager. A `--mm:refc` build refuses any contract carrying `_sensitive` marked fields because deterministic eager buffer erasure cannot be guaranteed under deferred reference counting.

### Full Daemon Process, Module & Socket Topology

```mermaid
flowchart TB
  subgraph Clients["Same-User Local Clients (UID / Windows SID Verified)"]
    SHELL["logosctl CLI"]
    BASECAMP["Logos Basecamp Shell\n(App Views & Module Inspector)"]
  end

  subgraph DaemonProc["logosd Process (Host Embedding Process)"]
    direction TB
    RT["Logos Runtime Engine\n(Registry, Routes, Diagnostics Ring, Call-Audit Ring)"]
    LOADER["logos_module_loader\n(direct_static)"]
    ORCH["orchestrator\n(lcn_orchestrator, direct_static)"]
    AUTH["authority\n(logos_capability_authority, direct_static)"]
    CTLMOD["logosctl\n(direct_static, consumer-only)"]
    SIGNSVC["SignService / HolderRelay\n& ExposureSink"]
    EVWRITER["EvidenceStore Writer Thread\n(state/evidence/*.lcr)"]
    DIAGDRAIN["Diagnostics Drain Thread\n(1s -> stderr)"]
    SIGTHREAD["Signal Thread + W3-S Prep Thread"]
  end

  subgraph HostedProcs["Supervised logos-module-host Children (Direct Unix-Stream Routes)"]
    LCNCALL["lcn_call\n(process, lazy start)"]
    SHELLI["basecamp_shell\n(process, PM reader, presenter)"]
    VIEWI["view instances\n(process, one per UI app)"]
    PM["package_manager\n(process or sandbox)"]
    LOCALSTORE["lcn_local_store / storage\n(lcn.storage_fetch)"]
    OPMOD["Operator Modules\n(hosted_dynamic / package)"]
  end

  subgraph HelperProcs["Isolated Security & Network Children"]
    KH["logos_keyholder\n(fd 3 socketpair, key.p8)"]
    REMLIST["logos_remote listener\n(mTLS server, work/remote/*.lock)"]
    REMTARG["logos_remote target\n(mTLS client, lazy per peer)"]
  end

  subgraph RemotePeers["Enrolled Remote Logos Runtimes"]
    PEER["Remote Runtime\n(logos.remote.tls-tcp)"]
  end

  SHELL -->|"run/logosctl.sock\n(ctl.v1, <= 32 MiB)"| CTLMOD
  SHELL -->|"run/lcn_call.sock\n(cli.v1 + SCM_RIGHTS)"| LCNCALL
  BASECAMP -->|"run/basecamp-shell.sock\n(ui-view.v1, <= 16 MiB)"| SHELLI
  BASECAMP -->|"run/views/v<pair>.sock\n(ui-view.v1, one per app)"| VIEWI

  CTLMOD -->|"RC Binding"| RT
  ORCH -->|"RC Binding + W3-S Prep"| RT
  AUTH -->|"Policy & Grants"| RT
  RT -->|"Call Records"| EVWRITER
  RT -->|"Diagnostics"| DIAGDRAIN

  LCNCALL <-->|"Direct Unix-Stream Routes\n(run/ep/*)"| OPMOD
  LCNCALL <-->|"Direct Routes (S14)"| PM
  VIEWI <-->|"Direct Route to its app's backend"| OPMOD
  SHELLI <-->|"Direct Routes (S17)"| PM
  PM <-->|"lcn.storage_fetch (S9-S11)"| LOCALSTORE

  SIGNSVC <-->|"fd 3 holder_sign"| KH
  REMLIST <-->|"Control + Sign Lane"| SIGNSVC
  REMTARG <-->|"Control + Sign Lane"| SIGNSVC
  REMLIST <-->|"Direct Local Leg"| OPMOD
  LCNCALL <-->|"Direct Local Leg"| REMTARG
  OPMOD <-->|"Direct Local Leg"| REMTARG
  REMLIST <-->|"mTLS 1.3 TCP"| PEER
  REMTARG <-->|"mTLS 1.3 TCP"| PEER
```

---

## 2. Master Spec-to-Daemon Traceability Matrix

Every section citation below is verified directly against the Logos Core specifications in `logos-lips` (`docs/logos-core/raw/`):

| Specification & Verified Section | Core Requirement / Responsibility | `logosd-nim` Source & Schema Files | Daemon Docs |
|---|---|---|---|
| `spec-module-runtime.md` **§3** (Service Registry: §3.4–§3.7), **§4** (Module Routing and Handle Acquisition: §4.1–§4.4), **§5** (Process Model: §5.1, §5.3) | Local realization via `logos-module-host`, route establishment/renewal, exact package-backed selection, runtime pins, and hybrid direct/hosted process model | `logos_daemon/compose.nim`, `logos_daemon/assemble.nim`, `logos_daemon/packagepins.nim`, `logos_daemon/package_pins.cddl`, `logos_daemon/cli/routes.nim` | [DAEMON.md](DAEMON.md) §3, §4, §7; [DEPLOYMENT.md](DEPLOYMENT.md) §6, §10 |
| `spec-module-runtime.md` **§9** (Runtime-Control Interface: §9.1–§9.3), **Appendix B** (Runtime Control Record Examples: B.1–B.5) | In-runtime `logosctl` consumer binding for 22 RC methods (21 allowed by S3); remote enrollment (`logos.runtime_enrollment`), listeners, exports, and remote-module facades (`remote-transport`) | `logos_daemon/ctlmodule.nim`, `logos_daemon/ctl.cddl`, `logos_daemon/liveconfig.nim`, `logos_daemon/remotetrust.nim`, `logos_daemon/remote_trust.cddl`, `logos_daemon/remoteexposure.nim`, `logos_daemon/remote_exposure.cddl`, `logos_daemon/cli/nodes.nim`, `logos_daemon/cli/hops.nim` | [DAEMON.md](DAEMON.md) §6a, §6c, §7, §10; [DEPLOYMENT.md](DEPLOYMENT.md) §4 |
| `spec-module-runtime.md` **§10** (Error Handling and Recovery: §10.1–§10.2), **§11** (Presentation Boundary), **§13** (Host Embedding API: §13.1–§13.4) | Host lifecycle (`runtimeCreate`/`runtimeStart`/`runtimeRequestShutdown`/`runtimeWaitForShutdown`/`runtimeDestroy`), W3-S clean shutdown preparations, Loader-loss process termination (`_exit(4)`), and presentation boundary isolation | `logosd.nim`, `logos_daemon/assemble.nim`, `logos_daemon/supervise.nim`, `logos_daemon/preparing.nim`, `logos_daemon/cli/server.nim`, `logos_daemon/ui_views/server.nim` | [DAEMON.md](DAEMON.md) §1, §7, §7a, §7b, §13, §15 |
| `spec-module-capability-authority.md` **§2** (Authenticated Call Context), **§3** (Authority Scopes: §3.1–§3.5), **§5–§8** (Decisions, Grants & Revocation, Errors, Enforcement) | Merged `authority-policy.v1` system rules (`S1`–`S15` + `ui_views` rules `S16`–`S18`), live `PolicyReloader`, deny-wins target protection, `permission-profile.v1`/`v2`/`v3` provisioning, `logosctl grant issue/ls/get/revoke`, `audit query`, Option 2 protected auto-grants, and `permissions set` | `logos_daemon/compose.nim`, `logos_daemon/config.nim`, `logos_daemon/liveconfig.nim`, `logos_daemon/packagepins.nim`, `logos_daemon/ctlmodule.nim`, `logos_daemon/cli/commands.nim`, `logos_daemon/cli/cli.cddl` | [DAEMON.md](DAEMON.md) §5, §7, §7a; [DEPLOYMENT.md](DEPLOYMENT.md) §3, §7, §11 |
| `spec-module-capability-authority.md` **§9** (Audit Records: §9.1 Call-Evidence Profile), **§11** (Route and Credential Boundary), **§13** (Security and Privacy Requirements) | Persistent call-evidence segment store (`evstore.cddl`), Runtime-bound SLH-DSA-SHA2-192s evidence keys (`evkey.nim`), offline COSE_Sign1 evidence export (`evexport.nim`), and zero-secret logging | `logos_daemon/evstore.nim`, `logos_daemon/evstore.cddl`, `logos_daemon/evkey.nim`, `logos_daemon/evexport.nim`, `logos_daemon/trust.cddl`, `logos_daemon/logging.nim` | [DAEMON.md](DAEMON.md) §9, §12; [DEPLOYMENT.md](DEPLOYMENT.md) §5, §19 |
| `spec-module-configuration.md` **§1** (Responsibility And Invariants), **§4** (Sources And Provenance), **§5** (Runtime Control Operations), **§6** (Startup Delivery And Promotion), **§8** (Live Reconfiguration) | Separation of protected host inputs (`daemon-config.cbor`, `trust.cbor`, `lcn.pm_input`) from schema-typed module configuration (`config schema/summary/get/stage/discard/apply`), live `lcn_call` node reconfiguration (`live_reconfiguration = true` + `sync-nodes`), and startup-only settings for `basecamp_view` and `lcn_local_store` | `logos_daemon/config.nim`, `logos_daemon/daemon_config.cddl`, `logos_daemon/liveconfig.nim`, `logos_daemon/cli/callsettings.nim`, `logos_daemon/cli/settings.cddl`, `logos_daemon/ui_views/viewsettings.nim`, `logos_daemon/ui_views/settings.cddl`, `logos_daemon/local_store/lcn_local_store_config.cddl`, `logosctl.nim` | [DAEMON.md](DAEMON.md) §3, §7, §8; [DEPLOYMENT.md](DEPLOYMENT.md) §2, §14 |
| `spec-module-loader.md` **§1** (Responsibility Split), **§3–§5** (Realization Descriptors, Capabilities, Handoffs: §5.1–§5.4), **§12** (Security Requirements) | Bootstrap of `logos_module_loader` first, realization of every system and operator instance through the Loader, compiled-in BLAKE3-256 companion artifact digests, `artifact_adoption`, and `placement: "sandbox"` fail-closed refusal | `logos_daemon/compose.nim`, `logos_daemon/assemble.nim`, `logos_daemon/config.nim`, `nix/daemon.nix` | [DAEMON.md](DAEMON.md) §4, §7a; [DEPLOYMENT.md](DEPLOYMENT.md) §1, §6, §8 |
| `spec-module-transport.md` **§2** (Stream Binding: §2.1–§2.3), **§5** (Event Subscriptions: §5.1–§5.3), **§8** (Security: §8.1–§8.4), **§9** (Transport Selection: §9.1–§9.2) | `logos.local.unix-stream` under `run/ep/` with `sun_path` validation and peer UID/SID checks; `logos.remote.tls-tcp` mTLS credential management, signing service / `logos_keyholder`, and bounded event queues | `logos_daemon/session.nim`, `logos_daemon/ctlwire.nim`, `logos_daemon/credential.nim`, `logos_daemon/signsvc.nim`, `logos_daemon/keyholder.nim`, `logos_daemon/remoteside.nim`, `logos_daemon/cli/streams.nim` | [DAEMON.md](DAEMON.md) §2, §6b, §7a, §10, §14; [DEPLOYMENT.md](DEPLOYMENT.md) §4, §12 |
| `spec-module-package-manager.md` **§4** (Manifest Schema Identity: §4.1–§4.5), **§7** (Realization Profiles: §7.1 LGX), **§12** (Runtime Handoff Records), **§13** (Storage Distribution Role), **§15** (Package Manager Methods) | Package trust file (`trust.cbor` + `trust-mark.cbor` anti-rollback), composed `package_manager` protected `lcn.pm_input`, `lcn_local_store` (`lcn.storage_fetch`), `logosctl package/catalog` commands, and live `pmreload.nim` trust/catalog reload | `logos_daemon/trustfile.nim`, `logos_daemon/trust.cddl`, `logos_daemon/compose.nim`, `logos_daemon/pmreload.nim`, `logos_daemon/local_store/store.nim`, `logos_daemon/cli/commands.nim` | [DAEMON.md](DAEMON.md) §3, §5, §6, §7a, §7b; [DEPLOYMENT.md](DEPLOYMENT.md) §1, §5; [RUN-A-NODE.md](RUN-A-NODE.md) §1, §4 |
| `spec-module-interface.md` **§1** (CDDL Schema Conventions: §1.1–§1.7), **§2** (CDDL-to-C Canonical Mapping: §2.6–§2.8), **§4** (CDDL-to-CBOR Canonical Encoding: §4.4–§4.6), **§5** (Logos Common Schema Surface) | Deterministic CBOR validation on all wire protocols and session files, dynamic request typing from accepted call-surface descriptors (`args.nim`), `_sensitive` marked payload zero-wiping (`markedout.nim`, `ui_views/server.nim`), and generated module kits (`*_kit.nim`) | `logos_daemon/cli/args.nim`, `logos_daemon/cli/markedout.nim`, `logos_daemon/cli/present.nim`, `logos_daemon/cli/rpc.nim`, `logos_daemon/ui_views/wire.nim`, `logos_daemon/ui_views/server.nim`, `logos_daemon/*_types.nim` | [DAEMON.md](DAEMON.md) §7a, §7b; [DEPLOYMENT.md](DEPLOYMENT.md) §12, §18 |
| `spec-module-security-considerations.md` **§3** (Independent Trust Decisions), **§4–§6** (Isolation, Remote Access), **§9** (Audit & Trust Binding), **§11–§14** (Platform Models, Baseline Properties, Safe Defaults, Boundary Summary) | Owner-only session modes (`0700`/`0600` POSIX, self-only protected DACLs + backup-privilege drop on Windows), core-dump suppression, non-production banner propagation, key separation (TLS vs. evidence vs. package anchors), and fail-closed defaults | `logosd.nim`, `logos_daemon/session.nim`, `logos_daemon/winutil.nim`, `logos_daemon/credential.nim`, `logos_daemon/evkey.nim`, `logos_daemon/trustfile.nim`, `logos_daemon/logging.nim` | [DAEMON.md](DAEMON.md) §2, §6, §11, §12, §13; [DEPLOYMENT.md](DEPLOYMENT.md) §0, §8, §19–§21 |
| `spec-module-system-bcp.md` **§1–§3** (Three-Layer Stack, System Roles: §2.1, Layer Responsibilities), **§5** (Core Profiles & Conformance: §5.1, §5.4), **§7** (Host-Shell Applications Above The Core Stack (Informative)) | Complete-system bootstrap (Loader first), consumer-only activation sockets (`logosctl`, `lcn_call`, `basecamp_shell` and the per-app view instances), requester provenance separation, online/offline administration, diagnostics attribution (`diagdrain.nim`), and full §5.4 deployment documentation | `logos_daemon/assemble.nim`, `logos_daemon/ctlmodule.nim`, `logos_daemon/liveconfig.nim`, `logos_daemon/cli/launcher.nim`, `logos_daemon/ui_views/server.nim`, `logos_daemon/diagdrain.nim`, `conformance/claims/*.toml`, `conformance/inspection/*.toml` | [DAEMON.md](DAEMON.md) §1, §4, §7–§8, §12; [DEPLOYMENT.md](DEPLOYMENT.md) §0–§26; [TUTORIAL.md](TUTORIAL.md) |

---

## 3. Process Architecture, Key Custody & Supervision

### Process Tree & In-Process vs. Out-of-Process Execution

`logosd` ([logosd.nim](../logosd.nim)) runs as a single long-lived process per user session (never as `root`), started either directly under a service manager ([contrib/systemd/logosd.service](../contrib/systemd/logosd.service) on Linux, [contrib/launchd/org.logos-core.logosd.plist](../contrib/launchd/org.logos-core.logosd.plist) on macOS) or detached via `logosctl daemon start` ([logos_daemon/cli/daemonstart.nim](../logos_daemon/cli/daemonstart.nim), [logos_daemon/cli/daemonspawn.c](../logos_daemon/cli/daemonspawn.c)).

Inside `logosd`'s process live only:
- The Core Runtime engine (`logos-core-nim`) and its in-memory diagnostics and call-audit rings.
- `logos_module_loader` (established first by the Runtime before any other instance is realized).
- `orchestrator` (`lcn_orchestrator`, registered via `direct_static` binding `lcn_orchestrator`).
- `authority` (`logos_capability_authority`, under `capability-authority` policy).
- `logosctl` (registered via `direct_static` binding `logosctl`, serving `run/logosctl.sock`).
- Any operator modules explicitly configured as `direct_dynamic`.
- `logosd`'s own threads: the **signal thread** (`sigMain`), an on-demand **preparation thread** (`prepMain`), the **diagnostics drain thread** (`DrainThread` in [logos_daemon/diagdrain.nim](../logos_daemon/diagdrain.nim)), and (when `call_audit.store` is enabled) the **evidence writer thread** (`StoreObj.thread` in [logos_daemon/evstore.nim](../logos_daemon/evstore.nim)).
- The `logosctl` instance's accept thread and its `ctl.workers` worker threads (default 4, at most 32; [logos_daemon/ctlmodule.nim](../logos_daemon/ctlmodule.nim)).
- When remote transport is enabled, the core's remote supervision and sign threads (`logos_core/runtime/remotesup.nim`), which run `logosd`'s sign hook ([logos_daemon/remoteside.nim](../logos_daemon/remoteside.nim)).
- The core Runtime's own threads (engine, call workers, lifecycle pool, I/O loop and the rest; see `logos-core-nim`'s ARCHITECTURE.md §4).

Everything else runs in supervised child processes:
- **`logos-module-host` children:** One dedicated OS process per `hosted_dynamic` or `package`-backed instance (`lcn_call`, `package_manager`, `basecamp_shell`, each UI app's view instance, and operator modules). Each child holds a restart lock in `work/hosts/` and terminates automatically if its control carrier to `logosd` breaks (or via a kill-on-close Job Object on Windows).
- **`logos_remote` children:** One process per enabled listener (`work/remote/listener-<hash>.lock`) and one process per outbound target Runtime (`work/remote/target-<hash>.lock`), spawned on demand when a route or a started facade needs it and ended after a 2 s idle grace.
- **`logos_keyholder` child (optional):** One isolated process holding the Runtime's TLS private key when `remote.signing = "key-holder"`.

### Isolated Key Custody & Signing Service (`keyholder.nim`, `signsvc.nim`, `credential.nim`, `remoteside.nim`)

When `remote.enabled` is `true` (a `daemon-config.v1` field; the core's own host configuration has no such field), `logosd` authenticates to remote Runtimes with a long-term ML-DSA-65 key (FIPS 204 / RFC 9881) and self-signed direct-anchor X.509 certificate stored in `<session>/remote/credential/` (`key.p8`, `cert.der`, `peer.cbor`; managed by [logos_daemon/credential.nim](../logos_daemon/credential.nim)). Pre-`513c8faa` P-256 keys and certificates are rejected fail-closed (`Owner A3`).

Critically, **`logos_remote` processes never possess the private key** in production. During a TLS 1.3 handshake, a `logos_remote` process sends its `CertificateVerify` signing input over lane 1 of its control channel to `logosd`'s remote sign hook (`signHook` in [logos_daemon/remoteside.nim](../logos_daemon/remoteside.nim)). `remote.signing` selects one of three custody modes ([logos_daemon/signsvc.nim](../logos_daemon/signsvc.nim)):

| `remote.signing` Mode | Key Custody | Validation & Rate Limits | Notes |
|---|---|---|---|
| `"logosd"` *(default)* | Loaded into `SignService` inside `logosd` at start (`newSignService`) | `checkSignInput` for fixed `TlsRole` + ML-DSA-65 only; token bucket 100/s, burst 200 per `logos_remote` process | Private key never leaves `logosd`; wiped on free |
| `"key-holder"` | Loaded exclusively by `logos_keyholder` ([logos_daemon/keyholder.nim](../logos_daemon/keyholder.nim)); **`logosd` never opens `key.p8`** | Checked and rate-limited at **both** `logosd` (`HolderRelay`, per-process 100/s burst 200) **and** `logos_keyholder` (global 100/s burst 200) | Hardened isolation; `logos_keyholder` runs with empty env (Windows: `PATH=` + `SystemRoot`), core dumps permanently disabled, and tracks `remote/keyholder.count` independently |
| `"process-copy"` | Sent to `logos_remote` at spawn | Test-only (`-d:logosTestSigning`) | Refused by packaged `logosd` builds |

`logos_keyholder` binds its lifetime to `logosd` immediately on startup (`parentwatch` + `getppid()` polling on POSIX; inherited parent handle watch thread + kill-on-close Job Object on Windows). Its communication channel is a private socket pair inherited on `fd 3` (POSIX) or `--carrier=<fd>` (Windows). Any malformed frame or unexpected message terminates `logos_keyholder` with exit 1; if `logos_keyholder` exits, `remoteside.nim` closes the relay and returns `unavailable` for subsequent handshakes.

Credential rotation ([logos_daemon/credential.nim](../logos_daemon/credential.nim)) is an **atomic cutover** because direct anchors map one enrollment record to one certificate key: `logosctl remote credential rotate` stages the new key, certificate, and `revision + 1` peer file in `remote/credential-next/`. After peers import the new `peer.cbor`, the next start of `logosd` with `remote.enabled` runs `takeUpCredential` ([logos_daemon/assemble.nim](../logos_daemon/assemble.nim)): it renames `credential/` -> `credential-old/`, renames `credential-next/` -> `credential/`, and zero-overwrites `credential-old/key.p8` (`O_WRONLY | O_NOFOLLOW`, never reading the bytes) before removing `credential-old/`. A crash between the steps is finished on the next start, with one exception: `credential-old/` present with neither `credential-next/` nor `credential/` is refused and left for manual repair.

```mermaid
sequenceDiagram
  autonumber
  participant Peer as Remote Runtime (mTLS)
  participant RemProc as logos_remote (Listener/Target)
  participant Logosd as logosd (remoteside.nim + HolderRelay)
  participant KH as logos_keyholder (fd 3, key.p8)

  Note over Logosd,KH: Startup (remote.signing = "key-holder")
  Logosd->>KH: spawnKeyHolder(--session, --parent, fd 3, empty env)
  KH->>KH: guardCoreDumps + bindToParent + loadCredentialKey(key.p8)

  Note over Peer,KH: TLS 1.3 Handshake
  Peer->>RemProc: TLS ClientHello / ServerHello + Transcript
  RemProc->>Logosd: LcnRchSign(id, alg=ML-DSA-65, input)
  Logosd->>Logosd: Check fixed TlsRole + per-process RateLimit (100/s, burst 200)
  alt Rate limit or role/alg check fails
    Logosd-->>RemProc: SignResult(refused)
    RemProc-->>Peer: TLS Handshake Failure
  else Valid request
    Logosd->>KH: LcnRchHolderSign(relay_id, fixed_role, alg, input) [5s timeout]
    KH->>KH: Re-verify TlsRole + global RateLimit (100/s, burst 200)
    KH->>KH: signMlDsa65(key, input) & increment keyholder.count
    KH-->>Logosd: SignAnswer(relay_id, signature)
    Logosd->>Logosd: Map relay_id -> (origin_process, req_id)
    Logosd-->>RemProc: SignAnswer(req_id, signature)
    RemProc-->>Peer: TLS CertificateVerify + Finished
  end
```

### Signal Handling, Core-Dump Hardening, W3-S Clean Shutdown & Loader-Loss Supervision

1. **Core-Dump Protection:** As its very first action in `main()`, `logosd` calls `holdCoreDumps()` (core's `logos_core/coredumps.nim`), which lowers the soft core limit (and clears the Linux `coredump_filter`) while keeping the hard limit. On Linux the soft limit becomes 1, not 0, unless the hard limit is already 0. Once `daemon-config.cbor` is decoded, and before trust files or keys are read, `settleCoreDumps(allow)` either lowers the hard limit too (default `allow_core_dumps: false`) or restores the startup soft limit with a warning (`allow_core_dumps: true`, debugging only). `logosctl` uses the same pair, `holdCoreDumps` then `settleCoreDumps(false)`; `logosctl daemon start` restores the limits it found around the spawn, so `logosd` makes its own choice. Only `logos_keyholder` calls `guardCoreDumps`, which disables them for good.
2. **Dedicated Signal Thread & Windows Console Control (`logosd.nim`, `winutil.nim`):**
   - **POSIX:** Before spawning any threads, `logosd` blocks `SIGTERM`, `SIGINT`, `SIGHUP`, `SIGUSR1`, and `SIGUSR2` via `pthread_sigmask` and ignores `SIGPIPE`. A dedicated `sigMain` thread consumes them synchronously via `sigwait`.
   - **Windows:** `logosd` disables `SeBackupPrivilege`/`SeRestorePrivilege` (`disableBackupPrivileges`) so ACLs cannot be bypassed, registers `onWinCtrl` via `SetConsoleCtrlHandler`, and dispatches events to `sigMain` via a Win32 event handle. For `CTRL_CLOSE_EVENT` (where Windows forcibly terminates after ~5 s), `logosd` budgets 2 s for W3-S preparation and fires a second signal to force shutdown in the remaining window.
   - `SIGHUP` is logged and ignored (`"configuration changes apply at the next start"`): `logosd` never hot-reloads `daemon-config.cbor`.
3. **W3-S Clean Shutdown Preparations (`preparing.nim`):**
   - When `orchestration.preparations` is configured, `assembleDaemon` hands the validated preparation entries and `prepare_grace_ms` (default 30 s) to shared memory via `setPrepInput`.
   - On the **first** `SIGTERM`/`SIGINT` (Windows: console control event), `logosd` spawns `prepMain` off the signal thread so a second signal remains responsive. `prepMain` calls `prepareForShutdown` on the reference orchestrator, which invokes each module's configured preparation method (dependents first) within `prepare_grace_ms + 1 s`, then calls `runtimeRequestShutdown`.
   - `logosctl daemon stop` takes another path: it sends the Runtime Control `shutdown_runtime` request, and the `logosctl` instance inside `logosd` runs `prepareForShutdown` itself before passing the shutdown on ([logos_daemon/ctlmodule.nim](../logos_daemon/ctlmodule.nim)). Both paths prepare only when `orchestration.preparations` is configured.
   - A **second** `SIGTERM`/`SIGINT` during preparation immediately calls `runtimeRequestShutdown` and `cancelPreparation`, aborting slow preparations.
   - During clean shutdown, `destroyRuntime` retries `runtimeDestroy` with exponential backoff (1 ms to 100 ms) for up to `shutdown_grace_ms + 5 s`, unlinks `run/logosctl.sock`, releases the session lock, and exits `0` (or `3` on shutdown/destroy error).
4. **Module Loader Loss (`supervise.nim`):**
   - If `logos_module_loader` fails while in-process realizations (`orchestrator`, `authority`, `logosctl`) exist, the Runtime cannot safely realize or tear down code in-process (`spec-module-runtime.md` §10.1, §13.2).
   - The engine invokes `terminationHook(sv, unresolved)` on a Runtime thread. The hook copies unresolved instance names into shared memory and raises `SIGUSR1` (Windows: signals `winSigEvent`) without re-entering the engine.
   - `sigMain` calls `onLoaderLoss`, logging the unresolved instances and requesting shutdown. Once `runtimeWaitForShutdown` returns, `logosd`:
     1. Drains remaining diagnostics and flushes `EvidenceStore` (`stop(d.store)`).
     2. Polls `work/hosts/*.lock` (`confirmHostsGone`, every 20 ms up to 10 s) to confirm all `logos-module-host` children exited.
     3. **Skips `runtimeDestroy`** (which would stay `NOT_READY`) and **retains the session lock** until process termination so no second `logosd` or offline writer races orphaned in-process threads.
     4. Terminates immediately via `_exit(4)` (Windows: `terminateCurrentProcess(4)`).
   - [contrib/systemd/logosd.service](../contrib/systemd/logosd.service) (`Restart=on-failure`, `RestartPreventExitStatus=1`) restarts `logosd` after exit `2`, `3` or `4` and stays stopped after exit `1` (configuration or trust refusal). [contrib/launchd/org.logos-core.logosd.plist](../contrib/launchd/org.logos-core.logosd.plist) (`KeepAlive.SuccessfulExit = false`) restarts after any non-zero exit, `1` included, spaced by launchd's throttle interval; launchd has no equivalent of `RestartPreventExitStatus`.

| `logosd` Exit Code | Meaning | Service Manager Action |
|---|---|---|
| `0` | Clean shutdown (`SIGTERM`/`SIGINT` or `logosctl daemon stop`) | Stay stopped |
| `1` | Refused before Runtime start (usage, permissions, lock held, missing store, invalid config, trust rollback, missing TLS credential, socket path too long) | systemd: do not restart (operator fix required); launchd: restarted after the throttle interval |
| `2` | `runtimeCreate`, static binding registration, remote hook setup, or `runtimeStart` failed (diagnostics are drained before exit) | Restart on failure |
| `3` | `runtimeWaitForShutdown` or `runtimeDestroy` reported an error | Restart on failure |
| `4` | Module Loader failed after start (`supervise.nim`); immediate `_exit(4)` | Restart into fresh process |

---

## 4. Session Directory Layout, Configuration & Composition Engine

### On-Disk Session Layout & Permissions (`session.nim`, `sessioninit.nim`)

A session directory defaults to `--session-dir DIR`, else `$LOGOSCTL_SESSION_DIR`, else `$HOME/.logos-core` (Windows: `%USERPROFILE%\.logos-core` if `HOME` is unset). Every directory is verified owner-only (`0700` POSIX; protected self-only DACL with no inherited write/read ACEs on Windows) and every session file must be a regular file owned by the user with no group or other permission bits (so `0600` and `0400` both pass). On POSIX, directories are checked with `stat()`, which follows symbolic links; only session files are refused when they are links (`lstat` plus `S_ISREG` in [logos_daemon/session.nim](../logos_daemon/session.nim)), and emptying `run/` follows no links.

```text
<session>/                          0700  Session root (max 75 B on macOS, 79 B on Linux/Win for sun_path)
├── lock                            0600  flock (advisory) / LockFileEx on byte 0 (mandatory, Windows); "<pid> <program>" hint
├── daemon-config.cbor              0600  Protected deployment input (lcn.daemon_config, <= 64 MiB)
├── trust.cbor                      0600  Package trust file (lcn.package_trust, <= 1 MiB; absent = floor rev 1)
├── keys/                           0700  Call-evidence SLH-DSA-SHA2-192s keys & bindings
│   ├── evidence-<kid>.key          0600  Active 96-byte secret key (zero-wiped & deleted on rotation)
│   └── evidence-<kid>.cbor         0600  lcn.ev_key_binding (kept with retired_ms after rotation)
├── remote/                         0700  Created when remote.enabled is used
│   ├── trust.cbor                  0600  Remote trust input (lcn.remote_trust, <= 16 MiB)
│   ├── keyholder.count             0600  "signed N\nrefused N\n" written exclusively by logos_keyholder
│   ├── credential/                 0700  Active TLS-TCP ML-DSA-65 credential
│   │   ├── key.p8                  0600  PKCS#8 DER ML-DSA-65 private key (never opened by logosd in key-holder mode)
│   │   ├── cert.der                0600  Self-signed direct-anchor X.509 certificate
│   │   └── peer.cbor               0600  lcn.remote_peer bundle distributed to remote peers
│   └── credential-next/            0700  Pending credential rotation (cut over at next logosd start)
├── state/                          0700  Persistent Runtime & security continuity state
│   ├── trust-mark.cbor             0600  Highest used trust.cbor revision + BLAKE3-256 digest (anti-rollback)
│   ├── remote-trust-mark.cbor      0600  Highest used remote/trust.cbor revision + accepted/conflicting enrollments
│   ├── remote-exposure.cbor        0600  Durable RC-disabled remote listeners & exports (lcn.remote_exposure)
│   ├── package-pins.cbor           0600  Durable runtime package pins (lcn.package_pins, <= 4 MiB)
│   ├── package-auto-grants.cbor    0600  Instance -> Option 2 protected auto-grant IDs (<= 4 MiB)
│   ├── store/                      0700  Runtime persistent state store
│   │   └── runtime-state.cbor      0600  Created ONLY by `logosctl init`; missing store refuses start
│   ├── modules/                    0700  Per-state-assignment module data directories (kept after retire)
│   │   ├── orchestrator/           0700  lcn_orchestrator state
│   │   ├── authority/              0700  logos_capability_authority grants & policy state
│   │   ├── <pm-state>/install/     0700  Package Manager isolated LGX store (index, r/<rid>/, spool/, lock)
│   │   └── <operator-state>/       0700  Operator module persistent directories
│   └── evidence/                   0700  Append-only call-evidence log (when call_audit.store enabled)
│       └── seg-00000000000000000000.lcr  0600  Framed lcn.ev_entry segments (<= 10k entries or 16 MiB)
├── work/                           0700  Runtime work_dir; NEVER emptied (holds active restart locks)
│   ├── hosts/*.lock                0600  Per-Module-Host restart locks
│   └── remote/*.lock               0600  Per-logos_remote listener & target restart locks
├── run/                            0700  Emptied & recreated on every logosd start under session lock
│   ├── logosctl.sock               0600  Control-plane Unix stream socket (ctl.v1)
│   ├── lcn_call.sock               0600  Operator call-plane socket (cli.v1, bound when lcn_call starts)
│   ├── basecamp-shell.sock         0600  basecamp_shell's socket (ui-view.v1, with ui_views)
│   ├── views/v<pair>.sock          0600  A UI app's view instance socket (ui-view.v1, with ui_views)
│   └── ep/<8-hex>/logos_<mod>.sock 0600  Direct inter-module local transport endpoints
└── logs/                           0700  Created by `logosctl daemon start`
    └── logosd.log[.1..3]           0600  Rotated at each detached start (untouched by state purge/restore)
```

Key layout invariants:
- **`logosctl init` creates the store; `logosd` never does.** [logos_daemon/sessioninit.nim](../logos_daemon/sessioninit.nim) generates a fresh lowercase UUIDv4 `runtime_instance_id`, writes the initial SLH-DSA-SHA2-192s evidence key & binding, initializes `trust.cbor` + `state/trust-mark.cbor`, writes `daemon-config.cbor`, and creates `state/store/runtime-state.cbor`. Because the Runtime ID and system instance IDs are fixed for the session's lifetime, starting `logosd` with a missing store is refused (`ExitRefused`) to prevent address reuse across unrelated instances.
- **Session locking (`lock`):** `logosd` holds an exclusive advisory lock for its entire lifetime. Offline writers (`init`, `daemon config set`, `daemon config module-config`, `trust` mutators, `remote trust`/`credential` mutators, `remote exposure reset`, `state purge`, `pin remove`) and store readers (`state list`, `pin list`) acquire the same lock and fail cleanly while `logosd` is running. `logosctl daemon start` also holds it while it reads the configuration and rotates the log, then releases it for the daemon it spawns. On POSIX the lock is `flock` (advisory); on Windows it is `LockFileEx` on byte 0, which is mandatory.
- **`sun_path` Path Length Bound:** `logosd` places Runtime endpoints under `<session>/run/ep/<8 hex>/logos_<module>.sock`. Because `sun_path` is 104 bytes on macOS and 108 bytes on Linux/Windows (including NUL), `<session>` may be at most **75 bytes on macOS** and **79 bytes on Linux/Windows** whenever hosted endpoints are served.

### Configuration Validation & Composition Pipeline (`config.nim`, `compose.nim`, `assemble.nim`)

`<session>/daemon-config.cbor` carries a single deterministic-CBOR `lcn.daemon_config` document ([logos_daemon/daemon_config.cddl](../logos_daemon/daemon_config.cddl), format `"logos-core-nim.daemon-config.v1"`). The shared part of validation is `prepareDaemon` in [logos_daemon/compose.nim](../logos_daemon/compose.nim): it decodes the document, runs `checkDaemonConfig` (names and package-manager bindings, the development gates, the `ctl`, `cli`, `ui_views`, audit, remote and preparation sections, and the evidence key), composes the core's host configuration, and parses the result with the core's own `parseHostConfig`. `logosctl daemon config check|set` runs only `prepareDaemon`, with the trust file as read (no rollback mark), as if the build had test hooks and the Package Manager companion, and without the remote inputs. At start, `logosd` wraps `prepareDaemon` in the trust and credential steps ([logos_daemon/assemble.nim](../logos_daemon/assemble.nim)):

```mermaid
flowchart TD
  INPUT["{session}/daemon-config.cbor\n+ trust.cbor + remote/trust.cbor\n+ state/remote-exposure.cbor"]
  T1["logosd only, before: trustfile.checkedTrust (read #1)\n+ (remote.enabled) remotetrust.confirmRemoteTrust"]
  subgraph PREP["prepareDaemon (logosd and logosctl daemon config check|set)"]
    S1["config.decodeDaemonConfig\n(deterministic CBOR <= 64 MiB)"]
    S2["config.checkDaemonConfig\ncheckNames (reserved IDs, no direct_static, no logos_*)\ncheckPackageManager, checkGates (allow-all and test_hooks\nneed development; packaged builds refuse test_hooks)\nctl / cli / ui_views / remote / preparations\ncheckAudit -> checkEvidenceKey"]
    S3["compose.compose()\nDerives logos-core-nim.app-config.v1"]
    S4["core parseHostConfig()\n(policy report)"]
  end
  T2["logosd only, after: (remote.enabled) credential.takeUpCredential\n+ trustfile.establishTrust (read #2, rollback mark)"]

  subgraph Derived["Derived logos-core-nim.app-config.v1"]
    SYSMOD["System Instances\norchestrator, authority, logosctl,\nlcn_call, package_manager,\nbasecamp_shell"]
    SYSPOL["Merged Authority Policy\nSystem Rules S1-S15 + ui_views Rules S16-S18\n+ Operator Rules (canonical sorted sets)"]
    SYSPERM["Permission Profile (v1 or v2)\nSystem host-ambient + Operator defaults\n+ default_package_permissions"]
    ORCHCFG["lcn_orchestrator Settings\nauthority -> logosctl -> non-pkg ->\npackage_manager -> pkg-backed -> basecamp_shell"]
    PMIN["Protected Inputs\nlcn.pm_input (trust bytes + catalog\n+ storage bindings + readers + runtime_id)"]
    XFER["state_transfers + artifact_adoption\n+ remote snapshot & retained disables"]
  end

  CREATE["assemble.assembleDaemon()\nruntimeCreate() + register(lcn_orchestrator, logosctl)\n+ terminationHook + callRecordSink + remoteHooks\n+ PinManager + PmReloader + setPresentation + setPrepInput"]
  START["assemble.startDaemon()\nruntimeStart() -> Loader -> Orchestrator ready\n-> Replay package-pins -> Drain boot diagnostics"]

  INPUT --> T1 --> S1 --> S2 --> S3 --> S4 --> T2
  S3 --> Derived
  T2 --> CREATE --> START
```

#### What `compose.nim` Synthesizes Automatically

1. **System Instances & Artifact Adoption:**
   - Static in-process instances: `orchestrator` (`lcn_orchestrator`, state `orchestrator`), `authority` (`logos_capability_authority`, state `authority`, when `capability-authority`), and `logosctl` (`logosctl`, no state).
   - Hosted companion instances: `lcn_call` (when `cli.artifact` or compiled `lcnCallArtifactHash` is present), `package_manager` (when `package_manager` section is present, `process` or opt-in `sandbox`, state `package_manager.state`), and `basecamp_shell` (when the `ui_views` section is present).
   - All four hosted daemon instances are listed in `artifact_adoption` so upgrading `logosd` adopts updated companion library digests in place while preserving grants and `package_manager`'s installed store (operator instances never use `artifact_adoption`).
2. **System Authority Policy Rules (`systemRules` + `mergedPolicy`):**
   - Under `capability-authority`, `compose.nim` adds non-configurable system rules to the operator's rules and canonicalizes every array, the rule list included, into a strictly ascending, deduplicated set in CBOR byte order (so the system rules are not "first"). Because **deny wins over allow**, operator rules can never weaken system protections:
     - **S1:** `authority` may publish `observed_change`.
     - **S2:** `orchestrator` may call its required RC methods, start instances in its start/restart lists with `host-ambient` and stop them (the stop rule carries only the execution scope), subscribe only to its needed RC events (denying others with `consumer-denied`), and—when `orchestration.preparations` is set—discover/establish-route/call each prepared target contract.
     - **S3–S5:** `logosctl` may call 21 of its 22 RC methods (`list_remote_listeners`, `list_provider_exports`, `set_remote_listener`, and `set_provider_export` included; `update_permission_settings` requires an explicit operator allow rule), subscribe to zero RC events (`consumer-denied`), and start/stop operator instances; **S4** denies modifying `logos_module_loader`, `authority`, or `logosctl` (`target-denied`); **S5** denies stopping, starting, reconfiguring, retiring and `update_permission_settings` on `orchestrator` (`recover_module` remains allowed).
     - **S6–S8 & S15** *(with `lcn_call`)*: `lcn_call` gets discovery/route RC methods (**S6**), read-only RC events `{module_state_changed, execution_state_changed, inventory_changed}` with zero execution authority (**S7**), protection against `logosctl` retiring/reconfiguring it (**S8**), and route/call access to `authority.{get_grant, issue_grant, list_grants, query_audit, revoke_grant}` (**S15**, still gated by operator `issue`/`revoke`/`inspect` policy rules — default zero disclosure without an operator `inspect` rule).
     - **S9–S14** *(with `package_manager`)*: `package_manager` gets route RC methods + `lcn.storage_fetch` (`stat_object`, `read_object`, `fetch_readiness`) and `fetch_readiness_changed` subscription on its storage bindings (**S9–S10**); storage bindings get `publish-event` for `fetch_readiness_changed` (**S11**); `logosctl` is denied retiring/reconfiguring `package_manager` (**S12**); `package_manager` may publish `installed_packages_changed` and `operation_progress` (**S13**); and, when `lcn_call` is composed, it gets full access to `package_manager` (**S14**).
     - **S16–S18** *(with `ui_views`)*: `basecamp_shell` gets the route RC methods only (`get_self`, `describe_provider`, `establish_route`, `renew_route`, `close_route`), no RC events and no execution authority (`consumer-denied`) (**S16**); discover, route and call access to its targets, the Package Manager's read methods and `installed_packages_changed_event`, and with `ui_views.intents` the presenter methods and events of that instance (**S17**); and `logosctl` is denied `retire_module`, `update_configuration`, `apply_configuration` and `update_permission_settings` on module `basecamp_view` (**S18**).
3. **Permission Profiles (`permissionsOf`):**
   - Selects `logos-core-nim.permission-profile.v1` by default (`host-ambient`), or opt-in `logos-core-nim.permission-profile.v2` enabling OS-kernel confinement (`fs-read`, `fs-write`, `net-outbound`, `net-listen`, `process-spawn`, `resources`) for `placement: "sandbox"` instances.
   - System instances receive `host-ambient` (except a sandboxed `package_manager`, which receives empty default-deny `[]`). Operator `sandbox` instances without explicit entries default to `[]` (fail-closed); `direct_*`/`process` instances default to `host-ambient`.
   - When `allow_runtime_pins` or any process package-backed module is present, `default_package_permissions` is set to `[host-ambient]`.
4. **Orchestration Start Ordering & PM-First Ordering (`orchestratorValue`, `effectiveOrdering`):**
   - `orchestrator` boots `authority` -> `logosctl` -> non-package-backed `orchestration.start` entries -> `package_manager` -> package-backed `orchestration.start` entries -> `basecamp_shell` (if `ui_views.auto_start: true`).
   - Automatically appends deduplicated `(package_manager, <pkg-instance>)` ordering edges and cycle-checks the graph.
5. **Trust Continuity & Anti-Rollback (`trustfile.nim`, `trust.cddl`):**
   - `<session>/trust.cbor` (`lcn.package_trust`) unifies the `development` switch, SLH-DSA-SHA2-192s signing anchors (strictly ascending `kid` and exact package names), and catalog/provenance selections under one monotonic `revision`.
   - At startup, `logosd` reads `trust.cbor` **twice** (refusing mid-start tampering), verifies no anchor reuses any session call-evidence key (active or retired), and compares against `state/trust-mark.cbor`: `revision > mark` advances the mark durably before use; `revision == mark` with identical BLAKE3 digest replays; `revision == mark` with different digest or `revision < mark` or missing mark is refused (`ExitRefused`).
   - Turning `development: true` enables `policy: allow-all`, development trust anchors, and test hooks (in test builds only), and stamps `"NON-PRODUCTION"` into logs, every socket reply, and every `logosctl` output.
6. **State Transfers (`state_transfers`):**
   - Passed through from offline `daemon-config.cbor` to `app-config.v1` (system instances forbidden on either side; source cannot remain in `orchestration.start`). Executed atomically by the Runtime before modules start: `move` renames `state/modules/<from>` -> `state/modules/<to>` in place without reading state bytes; `copy` streams through a single 64 KiB buffer in `logosd` that is zeroed before freeing, preserving the source directory as a rollback point.
7. **Runtime Package Pins, Option 2 Auto-Grants & Live PM Reload (`packagepins.nim`, `pmreload.nim`):**
   - **Runtime pins (`state/package-pins.cbor`):** Disabled unless `package_manager.allow_runtime_pins: true`. Before `create_module`, `logosctl module create MODULE --package NAME@VERSION` sends `set-package-pin` over `logosctl.sock`. `PinManager` validates that `MODULE` is not reserved, not `logos_*`, not in `daemon-config` `modules`/`declarations` or among the `remote.facades` module names, not named without a signer by a rule of `policy.rules` other than a `deny` (G1461), and does not switch packages for an existing pin (version upgrades of the same package are allowed), then atomically persists the pin with requester `uid`/`pid` provenance and replays all pins into the Runtime on subsequent boots.
   - **Option 2 auto-grants (`state/package-auto-grants.cbor`):** When `create_module` creates a package-backed instance under `capability-authority`, `PinManager` inspects `runtimeInstanceHandoff` and issues two protected grants (source `"logosd.runtime-package-grants"`): Grant 1 lets the instance publish its own contract events; Grant 2 lets `lcn_call` discover its contracts and route/call/subscribe to that provider instance. Auto-grants are idempotent across `--request-key` retries and remain until explicitly revoked via `logosctl grant revoke` or `logosctl revoke-auto-grants`.
   - **Live Package Manager reload (`pmreload.nim`):** Supports two owner-only online operations over `logosctl.sock` without disturbing sibling modules:
     - `reload-package-trust`: Validates a new `trust.cbor` (`revision > cur`) supporting live anchor and package-name additions **and withdrawals** (while keeping `development`, `catalog.selected`, and `provenance.selected` profile switches strictly offline-only under `[D27]`). Stops `package_manager` first, invalidates affected running package trust bindings via `runtimeInvalidatePackageTrust`, then persists `trust.cbor` and `state/trust-mark.cbor` atomically, swaps `lcn.pm_input`, and restarts `package_manager`.
     - `reload-package-catalog`: Validates a new `{ storage, object, digest }` catalog reference (serialized under `PmReloader.lock` -> `LiveConfigManager.lock` with BLAKE3 `daemon-config.cbor` conflict checking) and stages the matching `daemon-config.cbor` update.
     - Both stop `package_manager`, persist the session files atomically, invoke `runtimeReplaceProtectedInput(rt, "package_manager", newPmInput)` (rolling back disk files on failure), and restart `package_manager`.

---

## 5. Control Plane (`logosctl` & `run/logosctl.sock`)

### Why Control Traffic Uses an In-Runtime Module Instance

Under `spec-module-system-bcp.md` §2.1 and §5.4 (activation), external operator tools must not bypass the Runtime's authenticated call context or inject forged caller identities. Accordingly, `logosd` embeds a consumer-only `direct_static` module named `logosctl` ([logos_daemon/logosctl.cddl](../logos_daemon/logosctl.cddl), [logos_daemon/ctlmodule.nim](../logos_daemon/ctlmodule.nim)) that owns its own Runtime Control binding and serves `<session>/run/logosctl.sock` (mode `0600`, backlog 64).

- **Mutual peer authentication:** On POSIX, `ctlmodule.nim` verifies `peerOf(fd).uid == geteuid()` on `accept()` (rate-limiting refused connection logs to 1/s), and the `logosctl` client verifies the listener's UID *before sending a byte*. On Windows, protected self-only DACLs and parent-directory ACL checks (`checkSocketParents`) pair with `winProcessSid` verification ([logos_daemon/winutil.nim](../logos_daemon/winutil.nim)).
- **Strict presentation handoff (`setPresentation`):** Before `runtimeStart`, `logosd` passes only presentation metadata (`socketPath`, `workers`, `idleTimeoutMs`, `production`, `trustRevision`, `version`, `startedAtMs`). No route handles, tickets, or Runtime bindings cross the socket. Peer UID and PID are requester provenance only, never an authenticated identity: they appear in logs (`logosctl: <method> from uid U pid P: <code>`) and, for `set-package-pin`, in the pin's persisted `requested_by` field.
- **Zero payload relay:** No operator module payloads or events cross `logosctl.sock`.

### Wire Protocol `logos-core-nim.ctl.v1` (`ctl.cddl`, `ctlwire.nim`)

Frames are a **4-byte big-endian length** (at most **32 MiB** = 33,554,432 bytes each way) followed by one deterministic-CBOR `lcn.ctl_message` (client -> module) or `lcn.ctl_reply` (module -> client). A connection serves sequential request/reply pairs across a pool of `ctl.workers` threads (1–32, default 4; excess connections receive `refused: "busy"`) until EOF or `ctl.idle_timeout_ms` (default 30 s). Every reply includes `deployment: "production" | "non-production"`.

Supported `lcn.ctl_command` operations:
1. **`daemon-info`:** Calls `get_self` to fetch the live `runtime_instance_id` and returns `lcn.ctl_daemon_info` (`version`, `runtime_instance_id`, `trust_revision`, `started_at_ms`, `socket`).
2. **`rc`:** Executes one of **22 exact Runtime Control methods** (the system rule S3 allows 21 of them; `update_permission_settings` needs an explicit operator allow rule) (`get_self`, `list_modules`, `list_routes`, `get_readiness`, `get_execution_summary`, `get_permission_settings`, `update_permission_settings`, `get_configuration_schema`, `get_configuration_summary`, `get_configuration`, `update_configuration`, `apply_configuration`, `create_module`, `start_module`, `stop_module`, `recover_module`, `retire_module`, `shutdown_runtime`, `list_remote_listeners`, `list_provider_exports`, `set_remote_listener`, `set_provider_export`), passing request CBOR verbatim (bounded by `min(deadline_ms, 60 s)`) and returning response bytes or typed `rc-error` verbatim. When `orchestration.preparations` is configured, `stop_module` runs `prepareForStop` (with `undoPreparation` if the stop is refused) and `shutdown_runtime` runs `prepareForShutdown` (with `endPreparation` if refused), and `shutdown_runtime` is never cancelled by instance teardown so the client receives the final outcome.
3. **`set-package-pin` / `clear-package-pin`:** Records or clears a runtime package pin via `PinManager` (`state/package-pins.cbor`).
4. **`revoke-auto-grants`:** Revokes persisted Option 2 protected auto-grants by `--instance` or `--package` via `runtimeRevokeProtectedGrant`.
5. **`host-stats`:** Collects OS-level metrics (`daemon_pid`, and per-child `pid`, `rss_bytes`, `cpu_time_ms`) for `logosd`'s direct child processes whose executable path or command line contains `logos-module-host` ([logos_daemon/hoststats.nim](../logos_daemon/hoststats.nim); macOS `proc_listchildpids` + `proc_pidpath` + `proc_pidinfo(PROC_PIDTASKINFO)`, Linux `/proc/<pid>/{stat,statm,cmdline,exe}`, Windows `CreateToolhelp32Snapshot` + `K32GetProcessMemoryInfo` + `GetProcessTimes`). The list is found from the OS, not from the Runtime's supervisor table, so the schema's `instance` and `module` fields are never filled and `logosctl` prints `-` for them.
6. **`reload-package-trust` / `reload-package-catalog` / `reload-remote-trust` / `package-trust-show` / `remote-trust-show`:** Triggers `PmReloader` (including live anchor/name withdrawals) or `RemoteTrustReloader` to inspect or refresh trust and catalog inputs online.
7. **Live Daemon Configuration & Policy (`liveconfig.nim`):** `policy-show|revision|replace|add-rule|remove-rule` (recompositing S1–S22 + deny guards before `runtimeReplacePolicy`), `set-listener|set-export` (the operator-rule check for Open Admission, Runtime Control, then with `persist` the configuration, synchronizing `ExposureSink` digests), `set-open-admission` / `open-admission-status`, `facade-ls|add|remove`, `remote-node-ls|add|remove` (persisting and pushing `sync-nodes` to `lcn_call`), `group-create|delete|set-controls|set-recovery`, `orchestration-show|update`, `routing-set`, `ordering-set`, `stop-deadline-set`, and `register-declaration` — all serialized under `LiveConfigManager.lock` with a BLAKE3 on-disk `daemon-config.cbor` conflict guard.

### Complete `logosctl` Command Taxonomy

Output defaults to JSON (`{"deployment", "command", "status", "result" | ("code", "message")}`, rendered by [logos_daemon/render.nim](../logos_daemon/render.nim) with hex byte strings and stringified integers outside `±2^53`) when stdout is not a TTY or `--json` is passed, and human tables/diagnostic notation on a TTY or `--text`. Provider-supplied strings are quoted, and C0 control characters in them are escaped as `\u00XX`; only a publisher-supplied `reason` is labelled `(declared)`. JSON and diagnostic notation leave DEL and the C1 controls raw, so every line `logosctl` prints for a result or a failure (`emit`, `emitFail`, online and offline, JSON and text) and every line `lcn_call` writes ([logos_daemon/cli/present.nim](../logos_daemon/cli/present.nim)) goes through `render.terminalSafe`, which writes them as `\u007f` and `\u0080`–`\u009f`; inside a string the escape means the same character. A `logosctl` text line also goes through `render.textSafe`, which escapes every C0 control but the newline (ESC among them), and a failure message from the Runtime or logosd has its newlines escaped too (`render.ctlFailureLine`).

| Category | Transport / Lock | Commands |
|---|---|---|
| **Daemon Launch** | Detached spawn (`daemonstart.nim`, `daemonspawn.c`) + `logosctl.sock` and pid poll (in `logosctl.nim`; `startwait.nim` classifies the start-list states for `--wait-ready`) | `daemon start [--wait-ready] [--log-level error\|warn\|info]` |
| **Online Control Plane** | `run/logosctl.sock` (`ctl.v1`, via `logosctl` instance) | `status`, `daemon stop [--wait]`, `daemon routing\|ordering\|stop-deadline\|register-declaration`, `policy show\|revision\|replace\|add-rule\|remove-rule\|diff`, `orchestration show\|set-restart\|add-start\|remove-start`, `group ls\|create\|delete\|set-controls\|set-recovery\|...`, `remote listener ls\|set\|enable\|disable [--persist]`, `remote export ls\|set\|enable\|disable [--persist]`, `remote open-admission on\|off\|status`, `remote facade ls\|add\|remove`, `remote node ls\|add\|remove`, `module ls\|list\|status\|readiness\|wait\|summary\|create\|start\|stop\|recover\|retire\|configure-install\|clear-install`, `route ls`, `permissions get\|set`, `config schema\|summary\|get\|stage\|discard\|apply`, `revoke-auto-grants`, `clear-package-pin`, `host-stats`, `reload-package-trust`, `reload-package-catalog`, `catalog reload`, `reload-remote-trust` |
| **Auto-Online / Offline Fallback** | Live via `run/logosctl.sock` when `logosd` runs, or session `lock` when stopped / `--offline` | `trust anchor add\|remove\|add-names\|remove-names`, `remote trust anchor add\|remove`, `remote trust enroll add\|revoke`, `remote trust import` |
| **Online Operator Call Plane** | `run/lcn_call.sock` (`cli.v1`, via `lcn_call` Module Host; lazily activated) | `call`, `describe`, `subscribe`, `events`, `package list\|inspect\|install\|remove\|update\|handoff\|watch`, `catalog list`, `grant issue\|ls\|list\|get\|revoke`, `audit query` |
| **Offline-Only Administration (Locked)** | Session `lock` (refused while `logosd` runs) | `init`, `daemon config set\|set-runtime\|add-module\|remove-module\|add-group\|remove-group\|module-config`, `trust development on\|off`, `trust reestablish`, `trust evidence-keys rotate`, `remote trust init\|reestablish`, `remote credential new\|rotate`, `remote exposure reset`, `state list\|show\|purge`, `pin list\|remove` |
| **Standalone Configuration Builders (Session-Free)** | Direct file I/O (atomic `0600` + fsync, validated before write; no session required) | `schema roots\|config-decl\|encode-config`, `daemon config init\|merge\|diff`, `daemon config set-runtime\|add-module\|remove-module\|add-group\|remove-group\|module-config --file F`, `policy init\|show\|diff\|add-rule\|remove-rule --file PATH [--merge-into-existing]`, `permissions encode`, `remote trust build-record`, `trust ... --build-only --out`, `remote trust ... --build-only --out` |
| **Offline Read-Only (Lock-Free)** | Direct session file reads (safe while `logosd` runs) | `init --print-template`, `daemon config get\|check`, `trust show`, `trust evidence-keys ls`, `remote trust show`, `remote credential show`, `remote exposure list`, `audit evidence ls\|export`, `version` |

---

## 6. Operator Call Plane (`lcn_call` & `run/lcn_call.sock`)

### Why `lcn_call` Is Separated from `logosctl`

Mixing administrative Runtime Control with operator RPC payloads would violate two core guarantees: it would pull operator method payloads and sensitive secrets into `logosd`'s address space, and it would conflate administrative authority with provider-access grants.

`lcn_call` ([lcn_call.nim](../lcn_call.nim), [logos_daemon/cli/](../logos_daemon/cli/)) solves this by running as a dedicated, consumer-only `hosted_dynamic(placement: "process")` module in its own `logos-module-host` process:
- **Zero payload exposure in `logosd`:** The data path is `provider host <-> lcn_call host <-> user terminal`. `logosd` establishes routes and evaluates policy, but never sees arguments, responses, or event payloads, as long as the provider is hosted (an operator `direct_dynamic` provider runs inside `logosd`; see invariant 2 in §1).
- **Least-privilege system rules:** `lcn_call` holds only **S6** and **S7** (route discovery/management, 3 read-only RC events, zero `start`/`stop` execution authority), **S14** (Package Manager) and **S15** (`authority.{get_grant, issue_grant, list_grants, query_audit, revoke_grant}`, where `get_grant`/`list_grants`/`query_audit` require explicit operator `inspect` rules). **S8** is a rule on `logosctl` that protects `lcn_call` from being retired or reconfigured. Calling any operator module requires explicit operator policy rules granting `discover` on all exact contract views plus `establish-route`/`renew-route`/`call` (or `subscribe-event`) on the invoked contract.
- **Lazy activation (`launcher.nim`):** `lcn_call` is not started at boot. On the first CLI call (`call`, `describe`, `subscribe`, `events`, `package`, `catalog`, `grant`, `audit query`), `logosctl` acts as a thin launcher: if `run/lcn_call.sock` is absent or refuses (a `closing` refusal also goes back through activation), it queries `list_modules {module: "lcn_call"}` over `logosctl.sock`, sends `start_module` (or `recover_module` if in `error` with `requested` intent), and retries with backoff (20 ms to 500 ms) until `lcn_call.sock` accepts.

### Internal Modules of `logos_daemon/cli/`

| File(s) | Responsibility |
|---|---|
| [lcn_call.cddl](../logos_daemon/cli/lcn_call.cddl), [settings.cddl](../logos_daemon/cli/settings.cddl), [callsettings.nim](../logos_daemon/cli/callsettings.nim) | Consumer-only module contract and `lcn_call.settings` provisioned by `logosd` (`socket`, `deployment`, `workers`, `streams`, `idle_timeout_ms`, `route_idle_ms`, `nodes`), with `live_reconfiguration = true` supporting live `NodeTable` updates (`applyConfiguration` + `sync-nodes`). |
| [cli.cddl](../logos_daemon/cli/cli.cddl), [wire.nim](../logos_daemon/cli/wire.nim), [fdpass.nim](../logos_daemon/cli/fdpass.nim), [fdpass.c](../logos_daemon/cli/fdpass.c) | `logos-core-nim.cli.v1` framing (4-byte BE length + deterministic CBOR). On POSIX, passes 2–16 FDs (`stdout`, `stderr`, `@FILE`/`@-`) via `SCM_RIGHTS` on the frame's first byte (immediately `O_CLOEXEC`). On Windows, streams `stdout`/`stderr`/`pull-file` chunks over the authenticated socket with 2-chunk windowing and immediate buffer wiping. |
| [daemonstart.nim](../logos_daemon/cli/daemonstart.nim), [daemonspawn.c](../logos_daemon/cli/daemonspawn.c), [daemonspawn.h](../logos_daemon/cli/daemonspawn.h), [startwait.nim](../logos_daemon/cli/startwait.nim) | `logosctl daemon start`'s side (they run in `logosctl`, not in `lcn_call`): the detached spawn, and the classification of start-list states for `--wait-ready`. |
| [launcher.nim](../logos_daemon/cli/launcher.nim) | `logosctl`'s client side: lazy `lcn_call` activation, UID/SID verification, FD handoff, SIGINT/SIGTERM half-close cancellation (second signal exits immediately), exit code mapping (`0, 1, 2, 4, 5, 6, 130`). |
| [server.nim](../logos_daemon/cli/server.nim) | `lcn_call` socket server (`0600`, backlog 64): admits `cli.workers` (default 8) one-shot slots + `cli.streams` (default 8) stream slots, enforces peer UID/SID, tracks idle timeouts, handles live `sync-nodes` updates, and cleanly tears down routes on `_MODULE_destroy`. |
| [commands.nim](../logos_daemon/cli/commands.nim) | Dispatches `call`, `describe`, `subscribe`, `events`, `package` (through one `lcn_call`-wide gate, `PmGate`, since `lcn_call` is one caller to the Package Manager: ≤ 2 page calls and ≤ 4 watches in flight, more wait; automatic watch recovery for 30 s, and invocation-scoped `--progress`), `catalog`, `grant issue/ls/get/revoke`, and `audit query`. Its `rc` operation is for remote nodes only and is refused for the local Runtime; no `logosctl` command sends it. |
| [args.nim](../logos_daemon/cli/args.nim) | Dynamically types named arguments (`NAME=VALUE`, `NAME=@FILE`, `NAME=@-`, or `--request '{...}'`) against the provider's validated call-surface descriptor (`acceptCallSurfaceDescriptor`), rejecting floats, unknown fields, and ambiguous union inputs before dispatch. |
| [routes.nim](../logos_daemon/cli/routes.nim), [rpc.nim](../logos_daemon/cli/rpc.nim) | Per-(target, provider, contract, access-kind, member-root) route pool with idle reaping (`route_idle_ms`, default 10 min). Executes async `prepare_call`/`submit`, cancels on launcher half-close, copies responses into shared memory (zeroed on free), and retries **at most once**: when `prepare_call` failed with `NOT_READY`, `NOT_AUTHORISED` or `TRANSPORT_ERROR`, or the completion was `NOT_READY` or `NOT_AUTHORISED`. A completion of `TRANSPORT_ERROR`, `TIMEOUT` or `CANCELLED` is never retried. |
| [nodes.nim](../logos_daemon/cli/nodes.nim), [hops.nim](../logos_daemon/cli/hops.nim) | Lazy `connect_remote` bindings for configured `remote.nodes` (`--node NAME`), released before destroy. `hops.nim` follows `route_continuation` responses across configured node addresses only (at most 4 targets on one path, the first included, cycle-checked on `(runtime_id, provider_id)`, refusing own Runtime). |
| [streams.nim](../logos_daemon/cli/streams.nim) | Bounded event delivery hub (1,024 events or 16 MiB per stream). Never blocks the Runtime callback thread; terminates streams cleanly with exit `6` if the terminal falls behind or the route/subscription ends. |
| [markedout.nim](../logos_daemon/cli/markedout.nim), [present.nim](../logos_daemon/cli/present.nim) | Renders JSON envelopes / diagnostic text directly to passed FDs (respecting `PIPE_BUF` and cancel polling, escaping control/C1 characters). For `_sensitive` marked methods: refuses remote nodes, facades, `refc` builds, and CLI-arg values (`NAME=@FILE`/`@-` only); `markedout.nim` performs a two-pass exact-size render into a single buffer and zero-wipes every copy (including failure details) immediately after write. |

The `lcn-gen` outputs in the same directory (`cli_types.nim`, `lcn_call_types.nim`, `lcn_call_configuration_types.nim`, `lcn_call_kit.nim` with `.exports`/`.map`) are generated from the two contracts above and checked for drift.

### Control Plane vs. Call Plane Execution Flow

```mermaid
sequenceDiagram
  autonumber
  participant User as Operator / Shell (logosctl)
  participant CtlMod as logosctl Module (in logosd)
  participant RT as Runtime Engine + CA
  participant CallHost as lcn_call Module Host
  participant ProvHost as Provider Module Host

  Note over User,RT: Control Plane Path (e.g. logosctl module status / stop / config)
  User->>CtlMod: ctl.v1 over run/logosctl.sock (UID/SID verified)
  CtlMod->>RT: RC method via own RC binding (S3-S5 checked)
  RT-->>CtlMod: Deterministic CBOR RC response
  CtlMod-->>User: ctl_reply (deployment + verbatim RC bytes)

  Note over User,ProvHost: Call Plane Path (e.g. logosctl call my_mod secret_op key=@secret.bin)
  alt lcn_call.sock absent (first call)
    User->>CtlMod: list_modules(lcn_call) + start_module(lcn_call)
    CtlMod->>RT: start_module("lcn_call")
    RT->>CallHost: Spawn logos-module-host(liblcn_call) & bind run/lcn_call.sock
  end
  User->>CallHost: cli.v1 + SCM_RIGHTS [stdout, stderr, secret.bin fd]
  CallHost-->>User: cli_reply(status: "accepted")
  CallHost->>RT: describe_provider + establish_route (S6 + operator rules)
  RT-->>CallHost: Route handle + one-time 256-bit route ticket
  CallHost->>CallHost: Read secret.bin -> validate against schema -> wipe temp copies
  CallHost->>ProvHost: Direct Unix-stream Hello(ticket) + Call(params) [bypasses logosd]
  ProvHost-->>CallHost: Call Response
  CallHost->>User: Write formatted output directly to passed stdout FD (markedout.nim wipes buffer)
  CallHost->>CallHost: Close passed FDs
  CallHost-->>User: cli_reply(status: "done", exit: 0)
```

---

## 7. Remote Transport Integration (`logos.remote.tls-tcp`)

By default, `logosd` binds zero network sockets (`spec-module-security-considerations.md` §13). Enabling `remote.enabled: true` activates the `logos.remote.tls-tcp` profile with strict fail-closed preconditions:
- `runtime.runtime_instance_id` must be a lowercase UUIDv4.
- `policy: allow-all` is **refused** by `logosd`'s own check ([logos_daemon/config.nim](../logos_daemon/config.nim); remote access requires `capability-authority` rules naming explicit `runtimes` subjects). The core refuses `allow-all` only for its in-process remote form; `logosd` uses the out-of-process one.
- A valid TLS credential (`remote/credential/`) and remote trust input (`remote/trust.cbor` + `state/remote-trust-mark.cbor`) must exist.
- All prior `work/remote/*.lock` restart locks must be free (`checkRemoteLocks` in [logos_daemon/remoteside.nim](../logos_daemon/remoteside.nim), retried up to 2 s), guaranteeing no stale `logos_remote` process outlives its trust snapshot.

### Remote Enrollment & Trust Continuity (`remotetrust.nim`, `remote_trust.cddl`)

`<session>/remote/trust.cbor` (`logos-core-nim.remote-trust.v2`, ≤ 16 MiB) stores direct-anchor DER certificates (`lcn.remote_anchor`) and trust records in the exact published `logos.runtime_trust` schema (`spec-module-runtime.md` §9.3). Continuity against `state/remote-trust-mark.cbor` (`logos-core-nim.remote-trust-mark.v2`) enforces:
- **Monotonic file revision & digest continuity:** Rollbacks, changed bytes at the same revision, or a missing mark refuse startup (`ExitRefused`). Both reads occur before any mark moves.
- **Per-key enrollment rules (`(runtime_instance_id, profile)`):** A higher record revision replaces the old one; an identical record keeps it; two different records at the same revision mark that peer identity as **conflicting** (rejected by the TLS verifier until resolved by a higher revision); a `revoked` record permanently supersedes lower revisions and can also be applied live via `logosctl reload-remote-trust <file>` (`host.runtimeUpdateRemoteTrust`).
- **Strict fail-closed additions:** A stale record (lower revision than the mark) or an omitted key previously recorded in the mark refuses the entire start (trust records are revoked, never deleted). Pre-`513c8faa` `.v1` trust files fail closed (`Owner A3`).
- **Direct-anchor validation:** Anchors must be self-issued ML-DSA-65 certificates (non-CA, `digitalSignature` Key Usage, valid EKU). Problems are logged via `remote-trust-report:` lines and fail closed in the verifier.

### Durable Remote Exposure Disables (`remoteexposure.nim`, `remote_exposure.cddl`)

Listeners (`remote.listeners`) and provider exports (`remote.exports`) are configured offline in `daemon-config.cbor` and disabled unless explicitly enabled. Runtime Control can toggle `enabled` or `runtime_control_enabled` dynamically, with asymmetric durability (`state/remote-exposure.cbor`):
- **Disabling via Runtime Control is durable:** `logosd` turns exposure off immediately (ending active Runtime Control sessions and revoking carried routes) and persists the disabled fields alongside the BLAKE3-256 digest of that listener/export's configuration entry. Across restarts and crashes, `compose.nim` (`applyRetained`) keeps those fields disabled until the config entry changes, Runtime Control re-enables it, or the operator runs `logosctl remote exposure reset` offline.
- **Enabling via Runtime Control is ephemeral:** Lasts only for the current run.

### Remote-Module Facades, Multi-Hop Forwarding & `"remote": "never"` Protections

- **Outbound target processes (`logos_remote target`):** Consumers authorized by a `remote-use` rule for the target Runtime and its address call `connect_remote`. `logosd` spawns one `logos_remote target` process per target Runtime on demand, and one per started facade (each ended after a 2 s idle grace once its bindings and sessions end). Materialized remote routes connect a hosted consumer's Module Host directly to the target process's Unix-stream local leg; only Runtime Control for the remote binding passes through `logosd`.
- **Remote-module facades (`remote.facades`):** Declare local `remote-transport` provider records pointing to remote Runtimes (routing records only, never local instances or execution intent). Consumer-attributed `establish_route` refreshes reflected state within `remote.facade_freshness_ms` (default 30 s) and resolves continuations transparently up to `remote.max_continuation_hops` (default 4). Resolved routes connect directly to the final target Runtime and survive stopping intermediate facades; forwarded remote consumers targeting an exported facade receive a `route_continuation`.
- **Local-only protections:** Sensitive provider policy classes (such as blockchain `spend`, `keys`, and `pow-mining`) are marked `"remote": "never"` in the provider's own `policy-classes.json`. Neither `logosd` nor the core reads that mark: nothing in code stops an operator rule naming remote `runtimes` from granting such a method, so keeping them local is the operator's job ([RUN-A-NODE.md](RUN-A-NODE.md) says not to grant them). What code does enforce: `lcn_call` refuses any `_sensitive` marked method on remote nodes or `remote-transport` facades locally before reading input files because network paths provide no end-to-end memory erasure guarantee.

```mermaid
flowchart LR
  subgraph NodeA["Runtime A (Source Node)"]
    CONS["Consumer / lcn_call\n(Module Host)"]
    LOGA["logosd A\n(remote.facades + remote.nodes)"]
    TARGA["logos_remote target\n(work/remote/target-*.lock)"]
    KHA["logos_keyholder A\n(optional)"]
    CONS -->|"RC: connect_remote /\nestablish_route"| LOGA
    LOGA -.->|"Sign Lane"| KHA
    LOGA -->|"Control + Sign"| TARGA
    CONS <-->|"Direct Unix-Stream\nLocal Leg"| TARGA
  end

  subgraph NodeB["Runtime B (Intermediate Facade Node)"]
    LISTB["logos_remote listener"]
    LOGB["logosd B\n(Exported Facade -> Node C)"]
    LISTB -->|"Forwarded RC"| LOGB
    LOGB -.->|"route_continuation\n(target: Node C)"| LISTB
  end

  subgraph NodeC["Runtime C (Final Provider Node)"]
    LISTC["logos_remote listener\n(work/remote/listener-*.lock)"]
    LOGC["logosd C\n(remote-exposure.cbor +\nCA policy w/ runtimes)"]
    KHC["logos_keyholder C\n(optional)"]
    PROVC["Exported Provider\n(Module Host)"]
    LISTC -->|"Forwarded RC +\nHello Ticket Auth"| LOGC
    LOGC -.->|"Sign Lane"| KHC
    LISTC <-->|"Direct Unix-Stream\nLocal Leg"| PROVC
  end

  TARGA <-->|"1. mTLS 1.3 TCP\n(establish_route -> continuation)"| LISTB
  TARGA <-->|"2. mTLS 1.3 TCP\n(Direct resolved route, <= 4 hops;\nbypasses logosd A & C)"| LISTC
```

"Bypasses logosd" holds when both ends are hosted. When the provider on node C is an operator `direct_dynamic` module, the listener's local leg ends at `logosd` C's own endpoint and the payloads are handled in `logosd` C's process; likewise for a `direct_dynamic` consumer on node A.

---

## 8. Call-Evidence Store & Diagnostics

### Call-Evidence Persistence & Export (`evstore.nim`, `evstore.cddl`, `evkey.nim`, `evexport.nim`)

The Runtime retains audit call records (consumer address, decision ID, call scope, timestamp, and retained schema/value commitment roots — never payloads, proofs, or `_sensitive` marked sides) in an in-memory ring of `call_audit.call_records`. Enabling `call_audit.store` (which requires `call_audit.evidence`) persists them to `<session>/state/evidence/`:

1. **Non-blocking Offer Path (`evstore.nim`):** `logosd` registers `evidenceSink` via `runtimeSetCallRecordSink`. Each call record is copied into plain shared memory (safe under ORC and refc) under a short lock with `seq = store.base + ring_index`, so concurrent threads never block on disk I/O and records stay globally ordered.
2. **Bounded Queue & Explicit Drop Recording:** Up to `queue` records (default 4,096) wait in memory. Overflowing records are dropped and recorded as explicit `lcn.ev_gap { first, count }` entries — drops are never silent.
3. **Batch Writer & Segment Lifecycle:** A dedicated writer thread flushes up to 256 entries per batch in `seq` order and syncs to disk. Segments are named `seg-<20-digit first seq>.lcr` (`0600`), framed as `4-byte BE length + deterministic-CBOR lcn.ev_entry`. Each segment starts with an `lcn.ev_header` (`format`, `producer` Runtime ID, `kid`, `boot` counter) and rotates at **10,000 entries or 16 MiB**.
4. **Crash Recovery & Reaping:** On open, any torn or undecodable tail in the newest segment is truncated and logged. Oldest whole segments are reaped on open and rotation once the store exceeds `max_records` (default 1,000,000) or `max_age_days` (default 30 days); the active segment is never reaped.
5. **Key Custody & Rotation (`evkey.nim`):** `logosctl init` generates a 96-byte SLH-DSA-SHA2-192s evidence secret key (`keys/evidence-<kid>.key`, mode `0600`) and its Runtime-bound public binding (`keys/evidence-<kid>.cbor`, `lcn.ev_key_binding`), where `kid` is the first 16 bytes of `BLAKE3-256(public_key)`. `logosctl trust evidence-keys rotate` creates a new key/binding, stamps `retired_ms` on the old binding, and zero-overwrites + unlinks the old secret file. Evidence keys are strictly separated from TLS ML-DSA-65 keys and package trust anchors.
6. **Offline Signed Export (`evexport.nim`):** `logosctl audit evidence ls` and `export --seq N [--out FILE]` run offline and read-only (safe while `logosd` runs). `exportStored` verifies the configured key against its binding and checks that the segment's `producer` matches the binding's `runtime_instance_id`, then signs the stored record into a `logos.call-evidence.cose-sign1-slh-dsa-sha2-192s` container (`O_EXCL` `0600` for `--out`, refused on interactive terminals).

> **Honest security boundaries (`DAEMON.md` §9):** The evidence store is plaintext at rest, protected solely by OS file permissions (`0700`/`0600`). Anyone who can write the session directory can modify stored records before export; retained commitment roots of low-entropy/guessable data can be tested offline by anyone who can read the store.

### Diagnostics Drain & Single-Line Logging (`diagdrain.nim`, `logging.nim`)

The Runtime records asynchronous diagnostics (undeliverable events, dropped call records, state transfer outcomes, failed `_MODULE_init` reasons) in a 4,096-entry in-memory ring. [logos_daemon/diagdrain.nim](../logos_daemon/diagdrain.nim) drains this ring with a monotonic serial cursor at **four points**: immediately after bootstrap, every **1 second** on `DrainThread`, once after shutdown (or before exit `4`), and after a failed start before exit `2`.

[logos_daemon/logging.nim](../logos_daemon/logging.nim) writes synchronized single-line entries (`logosd[<pid>]: <level>: <text>`) to `stderr`:
- **No secret logging:** Payloads, value roots, route tickets, keys, record contents, and failure text of marked methods are never logged.
- **Injection resistance:** Every control character (`\n`, `\r`, ESC, C1 controls) is replaced with a space (`oneLine`) so untrusted text cannot forge log lines or manipulate terminals.
- **Explicit attribution (`spec-module-system-bcp.md` §8, closing paragraph):** Text supplied by a module or transport is quoted, clipped to 256 bytes, and tagged `(text from <instance|logos_module_loader|the transport serving <provider>>)`. The Runtime does this before the text reaches `logosd` (`logtext.supplied` in `logos-sdk-common`, applied by the core engine); `logging.nim` adds only the `logosd[<pid>]` prefix and `oneLine`.

```mermaid
flowchart LR
  RT_CALL["Runtime Invocation Boundary\n(Call-Audit Ring)"]
  RT_DIAG["Runtime Diagnostics Ring\n(4,096 entries in RAM)"]

  subgraph EvPipeline["Call-Evidence Store (evstore.nim + evexport.nim)"]
    SINK["evidenceSink()\nNon-blocking copy to shared queue\n(cap 4,096; drops -> lcn.ev_gap)"]
    WRITER["Writer Thread\nBatch <= 256 -> fsync\nRotate @ 10k entries / 16 MiB"]
    SEGS["state/evidence/seg-*.lcr\n(Header + Records + Gaps)"]
    KEY["keys/evidence-{kid}.key\n+ evidence-{kid}.cbor\n(SLH-DSA-SHA2-192s)"]
    EXPORT["logosctl audit evidence export\nVerify binding & producer match\nSign COSE_Sign1 container (0600)"]
  end

  subgraph DiagPipeline["Diagnostics & Logging (diagdrain.nim + logging.nim)"]
    DRAIN["DrainThread\n(Boot + every 1s + Shutdown)"]
    SANITIZE["logging.nim\noneLine() + (text from {who})\nZero secrets / zero payloads"]
    STDERR["stderr -> journald / launchd /\n{session}/logs/logosd.log"]
  end

  RT_CALL --> SINK --> WRITER --> SEGS
  SEGS --> EXPORT
  KEY --> EXPORT
  RT_DIAG --> DRAIN --> SANITIZE --> STDERR
```

---

## 9. Local Content Store (`lcn_local_store`)

`liblcn_local_store` ([lcn_local_store.nim](../lcn_local_store.nim), [logos_daemon/local_store/](../logos_daemon/local_store/)) is a lightweight, zero-external-dependency, strictly read-only Logos module implementing the standard **`lcn.storage_fetch`** interface (`schema_root: h'09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429'`) alongside a `status` inspection method.

Its purpose is to give `logos_package_manager` a self-contained local/air-gapped package and catalog distribution backend without requiring a full P2P `storage_module` node:
- **Configuration (`lcn_local_store_config.cddl`):** Startup-only `{ root: "<absolute path>" }` pointing to an existing directory.
- **Content-addressed layout (`store.nim`):** Every object is stored as `<root>/<64-char-lowercase-hex-blake3>`, addressed by a 32-byte BLAKE3-256 digest locator.
- **Interface operations:**
  - `fetch_readiness`: Immediately reports `ready`.
  - `stat_object`: Validates the 32-byte locator, verifies a regular file without following symlinks/reparse points, and returns `{ size }` (or `invalid-locator` / `unavailable`).
  - `read_object`: Enforces `1 <= length <= 1,048,576` (1 MiB max per read), opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (Windows: `winOpenRegularRead`), checks `offset <= size`, and reads via `pread` / `winReadAt`.
  - `status`: Counts valid 64-hex regular object files in `root`.
- **Packaged metadata:** Nix installs `liblcn_local_store.*` beside `liblcn_call.*` together with `lcn_local_store.cddl`, `configuration-declaration.cbor`, and `lcn_local_store.lcnbd` under `share/logos-core/lcn_local_store/`, ready to declare directly in `daemon-config.cbor` and bind under `package_manager.storage`.

---

## 10. Per-App UI Views (`basecamp_shell` & `basecamp_view`)

When `ui_views` is present in `daemon-config.cbor`, `logosd` composes `libbasecamp_view` ([basecamp_view.nim](../basecamp_view.nim), [logos_daemon/ui_views/](../logos_daemon/ui_views/)) as consumer-only `hosted_dynamic(placement: "process")` module instances compiled with `--mm:orc` (DECISIONS G967 on). The module is a relay with fixed targets: each instance serves one socket, and its protected settings name the only providers it may reach. No instance names a target at run time, carries an app id, or reaches the Runtime Control administration methods.
- **`basecamp_shell`** (shape `shell`): Binds `<session>/run/basecamp-shell.sock` (or `ui_views.socket_dir`), one connection at a time. Its targets are the composed Package Manager (read methods and `installed_packages_changed_event`, as a Package Manager reader) and, with `ui_views.intents`, the presenter methods and events of the named `intents_module` instance.
- **View instances** (shape `view`, one per UI app; the pairing in `logosctl module create --package` is being built): each binds `<session>/run/views/v<pair>.sock` and has exactly one target, its app's backend instance. It serves at most one view connection and one shell connection.
- **Administration** (grants, the Module Inspector, starts and stops) goes through `run/logosctl.sock` and `run/lcn_call.sock`; there is no `admin_op` and no inspector socket.

### Wire Protocol `logos-core-nim.ui-view.v1` ([ui_view.cddl](../logos_daemon/ui_views/ui_view.cddl), [wire.nim](../logos_daemon/ui_views/wire.nim), [server.nim](../logos_daemon/ui_views/server.nim))

- **Framing:** 4-byte big-endian length (at most 16 MiB) and one deterministic-CBOR frame.
- **Roles:** the first frame is `hello {role}` (`view` or `shell`), answered by `ready` with the instance's targets. A second connection of a role is refused and logged; a second `hello` closes the connection.
- **View role:** `call`, `cancel`, `subscribe`, `unsubscribe`, and `read {file_id, offset, length}` (at most 1 MiB).
- **Shell role on a view instance:** `file` (a descriptor passed as `SCM_RIGHTS`, answered with a `file_id` valid until the view connection ends) and `close_file`. On `basecamp_shell`: `call`, `cancel`, `subscribe`, `unsubscribe`, each naming a target by its index.
- Responses and events carry contract bytes and Core error codes unchanged; frames and payload buffers are wiped after use, and always for `_sensitive` methods.
- **Settings:** [settings.cddl](../logos_daemon/ui_views/settings.cddl) (shape, socket, targets with their contract roots and access), provisioned by `logosd`; `logosctl` is refused `retire_module`, `update_configuration`, `apply_configuration` and `update_permission_settings` on module `basecamp_view` (rule S18).
- **The pair record:** `state/view-pairs.cbor` ([view_pairs.cddl](../logos_daemon/ui_views/view_pairs.cddl), [pairs.nim](../logos_daemon/ui_views/pairs.nim)) names, per app, the backend and view instances, the socket, the approved manifest root and the pair's state.

```mermaid
sequenceDiagram
  autonumber
  participant View as App view host
  participant Shell as Basecamp shell
  participant VI as View instance (app A)
  participant SH as basecamp_shell
  participant RT as Runtime Engine
  participant BE as App A backend

  Shell->>VI: hello{role: shell} over run/views/v<pair>.sock
  Shell->>View: spawn with the view connection (inherited descriptor)
  View->>VI: hello{role: view}
  VI-->>View: ready{targets: [A backend]}
  View->>VI: call{target 0, method, params}
  VI->>RT: route by contract root (granted provider only)
  RT->>BE: invoke
  BE-->>VI: response bytes
  VI-->>View: result (contract bytes, Core code)
  Shell->>SH: hello{role: shell} over run/basecamp-shell.sock
  SH->>RT: Package Manager reads, intents presenter calls
```

---

## 11. Operational Lifecycle End-to-End Walkthroughs

### Walkthrough A: Booting a Fresh Session

1. **Initialize session (`logosctl init`):** Creates `<session>/` (`0700`), locks it, generates a random UUIDv4 `runtime_instance_id`, creates the initial SLH-DSA-SHA2-192s evidence key & binding in `keys/`, writes `trust.cbor` (rev 1, `development: false`) and `state/trust-mark.cbor`, writes the default `capability-authority` `daemon-config.cbor`, and creates `state/store/runtime-state.cbor`.
2. **Start detached daemon (`logosctl daemon start --wait-ready`):** Resolves `logosd` beside `logosctl` (verifying owner-only binary permissions, never `PATH`), acquires the session lock briefly to rotate `logs/logosd.log[.1..3]`, spawns `logosd` in its own session (`setsid`, `umask 077`, minimal environment) via `daemonspawn.c`, waits until `run/logosctl.sock` answers `status` from that exact PID, and polls `list_modules` (states classified by `startwait.nim`) until every `orchestration.start` instance reaches `ready` (waiting through initial recovery of `host-terminated` errors).
3. **First operator call (`logosctl call <mod> <method> ...`):** `logosctl` sees no `run/lcn_call.sock`, sends `start_module("lcn_call")` over `logosctl.sock`, waits for `lcn_call` to bind `run/lcn_call.sock`, passes `stdout`/`stderr`/`@FILE` descriptors via `SCM_RIGHTS`, and receives direct terminal output and exit status.

### Walkthrough B: State-Preserving Instance Upgrade (`daemon config set` + `state_transfers` + W3-S Prepare)

Operator instance state is permanently bound to its `state_assignment`. Replacing instance `a` with `b` while preserving state uses an offline, auditable transfer:

1. Read `a`'s current configuration (`logosctl config get a`, or `logosctl state show a` once `logosd` is stopped) and convert it into `b`'s `provisioned_configuration`.
2. Stop `logosd` cleanly (`logosctl daemon stop --wait`). When `orchestration.preparations` is configured, this runs the shutdown preparation (`prepareForShutdown`) so modules flush cleanly before teardown.
3. Back up `state/store` and `state/modules` together (required rollback point for `mode: "move"`).
4. Edit `daemon-config`: replace `a` with `b` (new `state_assignment`), update `orchestration.start`, `ordering`, and `policy.rules`, and add `state_transfers: [{ from: "a", to: "b", mode: "move" }]` (or `"copy"` to preserve `a`'s directory). Apply with `logosctl daemon config set @config.diag`.
5. Start `logosd`. During bootstrap (before any module starts), the Runtime verifies `a`'s restart lock is free, retires `a`, creates `b`, executes the `move` (atomic rename) or `copy` (zeroed 64 KiB stream), records the transfer lineage in `state/store`, and starts `b`.
6. Inspect transfer history offline with `logosctl state list`, and later reclaim retired state directories explicitly with `logosctl state purge a --yes`.

```mermaid
sequenceDiagram
  autonumber
  participant Op as Operator (logosctl)
  participant Ctl as logosctl Module (in logosd)
  participant Orch as orchestrator (lcn_orchestrator)
  participant ModA as Instance "a" (Module Host)
  participant RT as Runtime Engine & Store
  participant ModB as Instance "b" (Module Host)

  Op->>Ctl: logosctl daemon stop --wait
  Ctl->>Orch: prepareForShutdown(entries, prepare_grace_ms) [when preparations configured]
  Orch->>ModA: Call configured prep method (e.g. "stop")
  ModA-->>Orch: Prepared (flushed cleanly)
  Orch-->>Ctl: PreparationReport(1 prepared)
  Ctl->>RT: shutdown_runtime()
  RT->>ModA: Stop & release work/hosts/a.lock
  RT-->>Op: logosd exits 0

  Note over Op,RT: Offline Maintenance (session lock held)
  Op->>Op: Back up state/store + state/modules
  Op->>RT: logosctl daemon config set (add b, remove a, state_transfers: [{from: a, to: b, mode: "move"}])

  Note over Op,ModB: Next Boot (Atomic State Transfer)
  Op->>RT: logosctl daemon start --wait-ready
  RT->>RT: Verify work/hosts/a.lock free -> retire a -> create b
  RT->>RT: Atomic rename state/modules/a-state -> b-state (or zeroed 64 KiB copy)
  RT->>Orch: Start orchestrator -> authority -> logosctl -> b
  Orch->>ModB: start_module("b") with transferred state & new policy rules
  ModB-->>Op: Ready (logosctl state list shows "from a (a-state), move")
```

### Walkthrough C: Installing & Live-Reloading Packages (`package_manager` + `lcn_local_store` + `pmreload`)

1. **Bootstrap:** Configure `lcn_local_store` (air-gapped) or `storage_module` (networked) as a `hosted_dynamic` provider of `lcn.storage_fetch`, bind it in `package_manager.storage`, pin `package_manager.catalog`, and trust the release SLH-DSA-SHA2-192s anchor via `logosctl trust anchor add`.
2. **Compose & Start:** `logosd` composes `package_manager` with protected `lcn.pm_input`, auto-generates system rules **S9–S14**, and orders `package_manager` ahead of any `strategy: "package"` instances.
3. **Install & Instantiate:** `logosctl package install my.pkg 1.0.0 --progress` routes through `lcn_call` to `package_manager`, which fetches the catalog and `.lgx` archive from the storage provider over `lcn.storage_fetch`, verifies SLH-DSA signatures and BLAKE3 digests, and commits into `state/modules/<pm-state>/install/`. With `allow_runtime_pins: true`, `logosctl module create my_mod --package my.pkg@1.0.0` pins the package in `state/package-pins.cbor`, invokes `create_module` (which requests a fresh authenticated `get_runtime_handoff`), and triggers Option 2 auto-grants.
4. **Live Trust / Catalog Refresh (`pmreload.nim`):** To add or withdraw signing anchors/package names or point at a newer catalog without restarting running operator modules, run `logosctl trust anchor add|remove|add-names|remove-names` / `logosctl reload-package-trust new-trust.cbor` (keeping `development`, `catalog.selected`, and `provenance.selected` offline-only under `[D27]`) or `logosctl catalog reload --file ...` / `logosctl reload-package-catalog --storage main --object hex:<hex> --digest <hex>` (without the `hex:` prefix, `--object` is taken as raw text bytes). `ctlmodule.nim` stops `package_manager`, invalidates withdrawn package trust via `runtimeInvalidatePackageTrust`, persists disk files atomically (under `PmReloader.lock` -> `LiveConfigManager.lock` for catalog updates), swaps `lcn.pm_input` via `runtimeReplaceProtectedInput`, and restarts `package_manager` while all unaffected sibling modules keep serving uninterrupted.

```mermaid
flowchart LR
  CLI["logosctl package install /\nreload-package-catalog"]
  LCNCALL["lcn_call\n(S14 route + progress scope)"]
  CTL["logosctl Module\n+ PmReloader"]
  PM["package_manager\n(logos_package_manager\nwith protected lcn.pm_input)"]
  STORE["lcn_local_store or storage_module\n(lcn.storage_fetch, S9-S11)"]
  INSTALL["state/modules/{pm}/install/\n(Verified LGX root, 0400 files)"]
  RT["Runtime Engine\n(get_runtime_handoff +\nPinManager auto-grants)"]
  PKGMOD["Package-Backed Module\n(logos-module-host)"]

  CLI -->|"package install --progress"| LCNCALL
  LCNCALL <-->|"PM contract + operation_progress"| PM
  PM <-->|"stat_object / read_object"| STORE
  PM -->|"Verify SLH-DSA + BLAKE3\nAtomic commit"| INSTALL
  RT -->|"get_runtime_handoff"| PM
  RT -->|"Realize verified artifact\n+ Issue Option 2 auto-grants"| PKGMOD

  CLI -->|"reload-package-trust /\nreload-package-catalog"| CTL
  CTL -->|"1. stop_module(package_manager)\n2. Persist trust/config atomically\n3. runtimeReplaceProtectedInput\n4. start_module(package_manager)"| PM
```

### Walkthrough D: Connecting a Desktop Shell (Logos Basecamp) & Enrolling a Remote Peer

1. **Desktop UI Shell (`Logos Basecamp`):**
   - Add a `ui_views` section to `daemon-config.cbor` (`auto_start: true`, `system_packages`, `in_process`, optional `intents`).
   - Start `logosd`; `orchestrator` boots `basecamp_shell` (`run/basecamp-shell.sock`), which reads the Package Manager and presents `intents_module`'s requests.
   - Each UI app installed with `logosctl module create --package` gets its own view instance (`run/views/v<pair>.sock`) whose one target is that app's backend; the shell hands its connection to the app's view host as an inherited descriptor. Administration and the Module Inspector use `logosctl.sock` and `lcn_call.sock`.
2. **Remote Peer Enrollment (`logos.remote.tls-tcp`):**
   - On both nodes (offline): run `logosctl remote trust init` and `logosctl remote credential new`, and enable `remote.enabled: true` in `daemon-config` (optionally `signing: "key-holder"`).
   - Exchange `remote/credential/peer.cbor` out-of-band and run `logosctl remote trust import @peer.cbor --node peer-b --address host-b:9443`. The `--node` form adds to `remote.nodes` and is refused unless `remote.enabled` is already on.
   - Configure `remote.listeners` / `remote.exports` on Node B and `remote.facades` on Node A, and add `capability-authority` rules naming the remote Runtime's UUIDv4.
   - Start both daemons; invoke remote providers via `logosctl call <mod> <method> --node peer-b` or transparently through local `remote.facades` (`--provider <facade-id>`).

---

## 12. Source Tree Quick Reference

> [!NOTE]
> **Shared Module Host Groups (`D2`, `G1240`–`G1249`, provisional `D32` overlay):** `hostgroups.nim` manages durable `state/host-groups.cbor` admissions, cryptographic signer verification, and leaf-locked snapshots (`hasGroupHostProgram`, `heldGroupPackages`, `isManagedGroupInstance`). `grouprecovery.nim` runs the single-owner `GroupRecoveryCoordinator` wired to `runtimeSetHostGroupHook` and `orchestration.setExternalRecoveryPredicate` for `[AMEND BCP §5.4]` shared-failure recovery (`bootstrap-only`, `bootstrap-then-serial` with `settle_ms` canary quarantine, `bootstrap-then-all`, `disabled`). Upgrading to `v0.7.0-rc` requires a clean state directory (`Q-E` Option 1) and simultaneous remote Runtime Control peer upgrade; see [SPEC-STATUS.md](SPEC-STATUS.md).

The hand-written sources and schemas in `logosd-nim`, grouped by subsystem. The `lcn-gen` outputs (`*_types.nim`, `*_configuration_types.nim`, `*_kit.nim` with `.exports`/`.map`) sit beside the contracts they come from and are omitted, as are `config.nims`, `tools/ci/`, `tools/sanitizer/` and `nix/*.json`.

| Subsystem | Files |
|---|---|
| **Entrypoints & Build** | [logosd.nim](../logosd.nim), [logosctl.nim](../logosctl.nim), [logos_keyholder.nim](../logos_keyholder.nim), [own_rules_reader.nim](../own_rules_reader.nim), [lcn_call.nim](../lcn_call.nim), [lcn_local_store.nim](../lcn_local_store.nim), [basecamp_view.nim](../basecamp_view.nim), `logos_daemon.nimble`, `flake.nix`, [nix/daemon.nix](../nix/daemon.nix), [tools/lint/layers.toml](../tools/lint/layers.toml), [logos_daemon/version.nim](../logos_daemon/version.nim) |
| **Session, Config & Composition** | [logos_daemon/session.nim](../logos_daemon/session.nim), [logos_daemon/sessioninit.nim](../logos_daemon/sessioninit.nim), [logos_daemon/config.nim](../logos_daemon/config.nim), [logos_daemon/daemon_config.cddl](../logos_daemon/daemon_config.cddl), [logos_daemon/compose.nim](../logos_daemon/compose.nim), [logos_daemon/assemble.nim](../logos_daemon/assemble.nim), [logos_daemon/trustfile.nim](../logos_daemon/trustfile.nim), [logos_daemon/trust.cddl](../logos_daemon/trust.cddl), [logos_daemon/packagepins.nim](../logos_daemon/packagepins.nim), [logos_daemon/package_pins.cddl](../logos_daemon/package_pins.cddl), [logos_daemon/moduleinstall.nim](../logos_daemon/moduleinstall.nim), [logos_daemon/module_install.cddl](../logos_daemon/module_install.cddl), [logos_daemon/hostgroups.nim](../logos_daemon/hostgroups.nim), [logos_daemon/host_groups.cddl](../logos_daemon/host_groups.cddl), [logos_daemon/grouprecovery.nim](../logos_daemon/grouprecovery.nim), [logos_daemon/pmreload.nim](../logos_daemon/pmreload.nim) |
| **Supervision, Shutdown Preparation & Platform** | [logos_daemon/supervise.nim](../logos_daemon/supervise.nim), [logos_daemon/preparing.nim](../logos_daemon/preparing.nim), [logos_daemon/winutil.nim](../logos_daemon/winutil.nim), [contrib/systemd/logosd.service](../contrib/systemd/logosd.service), [contrib/launchd/org.logos-core.logosd.plist](../contrib/launchd/org.logos-core.logosd.plist) |
| **Control Plane (`logosctl`)** | [logos_daemon/ctlmodule.nim](../logos_daemon/ctlmodule.nim), [logos_daemon/ctlwire.nim](../logos_daemon/ctlwire.nim), [logos_daemon/ctlhelpers.nim](../logos_daemon/ctlhelpers.nim), [logos_daemon/builders.nim](../logos_daemon/builders.nim), [logos_daemon/ownrules.nim](../logos_daemon/ownrules.nim), [logos_daemon/liveconfig.nim](../logos_daemon/liveconfig.nim), [logos_daemon/ctl.cddl](../logos_daemon/ctl.cddl), [logos_daemon/logosctl.cddl](../logos_daemon/logosctl.cddl), [logos_daemon/hoststats.nim](../logos_daemon/hoststats.nim), [logos_daemon/render.nim](../logos_daemon/render.nim), [logos_daemon/cli/daemonstart.nim](../logos_daemon/cli/daemonstart.nim), [logos_daemon/cli/daemonspawn.c](../logos_daemon/cli/daemonspawn.c), [logos_daemon/cli/daemonspawn.h](../logos_daemon/cli/daemonspawn.h), [logos_daemon/cli/startwait.nim](../logos_daemon/cli/startwait.nim) |
| **Operator Call Plane (`lcn_call`)** | [logos_daemon/cli/cli.cddl](../logos_daemon/cli/cli.cddl), [logos_daemon/cli/lcn_call.cddl](../logos_daemon/cli/lcn_call.cddl), [logos_daemon/cli/settings.cddl](../logos_daemon/cli/settings.cddl), [logos_daemon/cli/callsettings.nim](../logos_daemon/cli/callsettings.nim), [logos_daemon/cli/launcher.nim](../logos_daemon/cli/launcher.nim), [logos_daemon/cli/server.nim](../logos_daemon/cli/server.nim), [logos_daemon/cli/wire.nim](../logos_daemon/cli/wire.nim), [logos_daemon/cli/commands.nim](../logos_daemon/cli/commands.nim), [logos_daemon/cli/args.nim](../logos_daemon/cli/args.nim), [logos_daemon/cli/rpc.nim](../logos_daemon/cli/rpc.nim), [logos_daemon/cli/routes.nim](../logos_daemon/cli/routes.nim), [logos_daemon/cli/nodes.nim](../logos_daemon/cli/nodes.nim), [logos_daemon/cli/hops.nim](../logos_daemon/cli/hops.nim), [logos_daemon/cli/fdpass.nim](../logos_daemon/cli/fdpass.nim), [logos_daemon/cli/fdpass.c](../logos_daemon/cli/fdpass.c), [logos_daemon/cli/streams.nim](../logos_daemon/cli/streams.nim), [logos_daemon/cli/markedout.nim](../logos_daemon/cli/markedout.nim), [logos_daemon/cli/present.nim](../logos_daemon/cli/present.nim) |
| **Remote Transport & Key Custody** | [logos_daemon/credential.nim](../logos_daemon/credential.nim), [logos_daemon/signsvc.nim](../logos_daemon/signsvc.nim), [logos_daemon/keyholder.nim](../logos_daemon/keyholder.nim), [logos_daemon/remoteside.nim](../logos_daemon/remoteside.nim), [logos_daemon/remotetrust.nim](../logos_daemon/remotetrust.nim), [logos_daemon/remote_trust.cddl](../logos_daemon/remote_trust.cddl), [logos_daemon/remoteexposure.nim](../logos_daemon/remoteexposure.nim), [logos_daemon/remote_exposure.cddl](../logos_daemon/remote_exposure.cddl) |
| **Evidence Store & Diagnostics** | [logos_daemon/evstore.nim](../logos_daemon/evstore.nim), [logos_daemon/evstore.cddl](../logos_daemon/evstore.cddl), [logos_daemon/evkey.nim](../logos_daemon/evkey.nim), [logos_daemon/evexport.nim](../logos_daemon/evexport.nim), [logos_daemon/diagdrain.nim](../logos_daemon/diagdrain.nim), [logos_daemon/logging.nim](../logos_daemon/logging.nim) |
| **Local Content Store** | [logos_daemon/local_store/store.nim](../logos_daemon/local_store/store.nim), [logos_daemon/local_store/declaration.nim](../logos_daemon/local_store/declaration.nim), [logos_daemon/local_store/lcn_local_store.cddl](../logos_daemon/local_store/lcn_local_store.cddl), [logos_daemon/local_store/lcn_local_store_config.cddl](../logos_daemon/local_store/lcn_local_store_config.cddl), [tools/local_store_decl.nim](../tools/local_store_decl.nim) |
| **Per-App UI Views** | [logos_daemon/ui_views/server.nim](../logos_daemon/ui_views/server.nim), [logos_daemon/ui_views/wire.nim](../logos_daemon/ui_views/wire.nim), [logos_daemon/ui_views/files.nim](../logos_daemon/ui_views/files.nim), [logos_daemon/ui_views/viewsettings.nim](../logos_daemon/ui_views/viewsettings.nim), [logos_daemon/ui_views/pairs.nim](../logos_daemon/ui_views/pairs.nim), [logos_daemon/ui_views/ui_view.cddl](../logos_daemon/ui_views/ui_view.cddl), [logos_daemon/ui_views/basecamp_view.cddl](../logos_daemon/ui_views/basecamp_view.cddl), [logos_daemon/ui_views/settings.cddl](../logos_daemon/ui_views/settings.cddl), [logos_daemon/ui_views/view_pairs.cddl](../logos_daemon/ui_views/view_pairs.cddl) |
| **Conformance & Regeneration Tools** | [conformance/claims/](../conformance/claims/), [conformance/inspection/](../conformance/inspection/), [tools/artifact_hash.nim](../tools/artifact_hash.nim), [tools/check_installs.nim](../tools/check_installs.nim), [tools/regen_daemon.nim](../tools/regen_daemon.nim) |
