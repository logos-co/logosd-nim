# Spec Status (`logosd-nim`)

> [!WARNING]
> **Spec Upgrade (`513c8faa` + `D32` Provisional Overlay — `D33`):** `master` (`v0.7.0-rc`) builds on the Logos Core specifications at `513c8faa` plus `logos-sdk-common`'s provisional `D32` overlay `spec/overlay/shared-module-host.patch` (proposed amendment `logos-lips` `98328ef0`, awaiting spec-owner acceptance). Conformant `6cac8335` builds live on `release/v0.6.x`.
>
> - **Clean start (`Owner A3`, `Q-E` Option 1, `G1247`, `D33`):** Because `513c8faa` + `D32` upgrades TLS credentials to ML-DSA-65, replaces `logos.runtime_enrollment` with `logos.runtime_trust` (`remote-trust.v2`, `remote-peer.v2`), binds `(common_schema, authority_schema_root)` into `call_evidence_claim` (`evidence-store.v2`), and updates contract roots (`tests/facts/daemon.tsv`: `daemon.authority`, `daemon.package_manager` primary contract `e62363b8…` / `input.package_manager` `72b40c1d…`, `logos.package_manifest` `ee02d7bf…`), all pre-`513c8faa` P-256 credentials, `.lgx` packages (`d517cf20…`), and legacy durable stores fail closed cleanly with zero legacy shims. Operators upgrading to `v0.7.0-rc` MUST start a clean state directory and upgrade remote peers simultaneously.
> - **Windows host groups & unsandboxed backends (`G1311`–`G1314`, `O11`):** Generic `host_groups` (`placement: "process"`, `host_groups: true`) is supported on Linux, macOS, and Windows. On Windows, `sandbox` placement (`G998`), `logos-core-nim.display` (`G1135`), and `host_channels` (`G1129`) remain refused, and native backends (including third-party packages assigned explicitly to a `"plain"` host program under `require_host_assignment`, `G1127`) run unsandboxed under the current Windows user account (`O11`, `docs/DEPLOYMENT.md` §8). Windows packaged `resource_folder` validation (`P6-C5`) walks every intermediate and leaf path segment rejecting NTFS reparse points/junctions (`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandleEx(FileBasicInfo)`) and streams BLAKE3-256 in 64 KiB chunks.

## Conformance Claims (`conformance/claims/BCP.toml`)

`logosd-nim` claims the daemon-owned BCP deployment units (`conformance/claims/BCP.toml`), with `default = "out-of-scope:core"` deferring core-owned units to `logos-core-nim`.

Under the provisional `D32` overlay (`G1249`, `D2-C6`), `logosd-nim` claims:

- **`BCP-A001`** (`[AMEND BCP §5.4]`): UI-view isolation — the view module (`basecamp_view` and any configured `ui_views.intents.module`) is refused from every `host_groups` entry both at offline config validation (`checkHostGroups`) and at runtime (`admit-group-member`). Evidenced by `[BCP-A001]` in `tests/test_host_groups.nim`.

## Phase 4 Step `D2` (`logosd-groups`) Decision Summary (`G1240`–`G1249`)

- **`G1240`**: Generic `host_groups` in `daemon_config.cddl` (POSIX in Phase 4, extended to Windows in Phase 6 `G1311`–`G1314`; zero UI/framework identifiers); `g.controls` restricted to `logos-core-nim.host-ambient` (`{}`).
- **`G1241`**: Pure `compose()` merge of offline `host_groups` + durable `0600` `state/host-groups.cbor` (`logos-core-nim.host-groups.v1`), failing closed on stale/removed groups, collisions, or disabled runtime admission. `S2` (`lcn_orchestrator` `starts` & `stops`) and `S3` (`ctlSubject` `["start", "stop"]`) allow rules carry `host_groups`; all `denyRule`s (`S4`, `S5`, `S7`, `S16`) and `S19` omit `host_groups` (`D2-C1`).
- **`G1242`**: Runtime admission (`admit-group-member`) verifies active `placement: "process"` pin, 48-byte SLH-DSA signer + optional `expected_manifest_root`, host-program consistency, refuses live/transitioning instances (`D2-C5`), persists `state/host-groups.cbor`, and atomically calls `runtimeUpdateHostGroup` (rolling back on failure).
- **`G1243`**: Runtime removal (`remove-group-member`) persists store removal, calls `runtimeUpdateHostGroup` (triggering Rule 8 `authority-revoked` stop on live removed members), and optionally stops removed instances with `stop_removed: true`. Offline removal via `logosctl group remove --offline`.
- **`G1244`**: `stop-group` quiesces group recovery, stops non-bootstrap members first and `bootstrap_member` last with `cancelAtClose = false` (`D2-C3`), calls `undoPreparation` on non-forced refusal, and invokes `runtimeForceStopHostGroup` on `--force` or deadline expiry.
- **`G1245` / `G1246`**: `[AMEND BCP §5.4]` single-owner `GroupRecoveryCoordinator` wired to `runtimeSetHostGroupHook` and `orchestration.setExternalRecoveryPredicate` (`D2-C4`), supporting `bootstrap-only`, `bootstrap-then-serial` (with `settle_ms` canary attribution, persistent quarantine, and `max_group_restarts` cohort circuit breaker), `bootstrap-then-all`, and `disabled`, plus `clear-group-quarantine`.
- **`G1247`**: `v0.7.0` relock, `tests/facts/daemon.tsv` `daemon.authority` update (`G569`), `Q-E` Option 1 clean-start notice.
- **`G1248`**: In-process `logos-core-nim` host-group helpers (`runtimeHostGroupStatus`, `runtimeForceStopHostGroup`, `runtimeSetHostGroupHook`, `setExternalRecoveryPredicate`).
- **`G1249`**: `BCP-A001` conformance claim in `conformance/claims/BCP.toml`.
- **`G1478`** (after `D2`): a module admitted while the group's host runs joins it at its start (core's `G1477`, on the overlay's Appendix E). `restart_required` of `admit-group-member`, `group-set-controls` and `group-create` is core's `needsNewHost`.

## Spec Upgrade `513c8faa` (`D33`, `Owner A1–A4`, `PLAN-C1..PLAN-C5`)

- **Post-quantum remote TLS (`ML-DSA-65`, FIPS 204 / RFC 9881):** `logosctl remote credential`, `logosd`, `logos_keyholder`, and `logos_remote` use ML-DSA-65 keys/certs; pre-`513c8faa` P-256 keys/certs fail closed (`Owner A3`).
- **`logos.runtime_trust` & live reload:** `remote/trust.cbor` (`logos-core-nim.remote-trust.v2`) carries `logos.runtime_trust.trust_record` entries with required `address.profile` (`logos.remote.tls-tcp` / `logos.remote.open.tls-tcp`); `logosctl reload-remote-trust <file>` validates continuity, commits durably, and pushes live updates through `host.runtimeUpdateRemoteTrust`.
- **`remote-use` policy & TTL (`Owner A4`):** `daemon_config.cddl` supports `remote-use` policy scopes and configurable `policy.remote_use_decision_ttl_ms` (default `300_000` ms).
- **Open Admission (`logos.remote.open.tls-tcp`, `PLAN-C1..PLAN-C3`):** Listener/export/node configuration uses `export_reference = { listener, provider }` (no `export_name`) and enforces separate exporter-bound provider connections (`share_control_connection: false` only; no `true` config knob).
- **Package Manager `"denied"` & check order (`PM §15`):** `lcn_call` / `logosctl` handle `package_error` `"denied"` cleanly (omitting `message`, retiring `[G498]` `MODULE_ERROR`). `input.package_manager` root updated to `72b40c1da2885456e53c1112e59aa56fad2948136d62c4495a53682601c4ac31` (`primary_contract` `e62363b8…`).
- **Call-evidence store v2 (`Owner A3`):** `evstore.cddl` (`logos-core-nim.evidence-store.v2`) persists `(common_schema, authority_schema_root)` in segment headers and fails closed on pre-`513c8faa` `.v1` segments without deleting them.
