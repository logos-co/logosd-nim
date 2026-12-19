# Spec Status (`logosd-nim`)

> [!WARNING]
> **Provisional Spec Overlay (`D32` — `shared-module-host`):** `master` (`v0.7.0-rc`) builds on the published Logos Core specifications at `6cac8335` plus `logos-sdk-common`'s provisional overlay `spec/overlay/shared-module-host.patch` (proposed amendment `logos-lips` `98328ef0`, awaiting spec-owner acceptance). Builds from `master` do **not** conform to the published `6cac8335` Loader, Capability Authority, or Runtime Control contracts until the amendment is accepted by the spec owner. Conformant `6cac8335` builds live on `release/v0.6.x`.
>
> - **Clean start (`Q-E` Option 1, `G1247`):** Because the overlay extends `logos.capability_authority.module_execution_scope` with `host_groups`, the Capability Authority contract root changed (`0x44f4…` -> overlaid root, tracked in `tests/facts/daemon.tsv` `daemon.authority` under `G569`). Pre-overlay `v0.6.x` CA state stores fail closed cleanly on open (`meta.cbor` contract-root mismatch); no migration code is carried. Operators upgrading to `v0.7.0-rc` MUST start a clean state directory and upgrade remote Runtime Control peers simultaneously.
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
