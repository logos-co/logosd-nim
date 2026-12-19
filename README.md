# logosd-nim

> [!WARNING]
> **Provisional Spec Overlay (`D32` — `shared-module-host`):** `master` (`v0.7.0-rc`) builds against the published Logos Core specifications at `6cac8335` plus `logos-sdk-common`'s provisional overlay `spec/overlay/shared-module-host.patch` (awaiting spec-owner acceptance). Builds from `master` do **not** conform to the published `6cac8335` Loader, Capability Authority, or Runtime Control contracts until the amendment is accepted; conformant `6cac8335` builds live on `release/v0.6.x`. See [docs/SPEC-STATUS.md](docs/SPEC-STATUS.md) for the clean-start requirement (`Q-E` Option 1) and details.

The Logos Core daemon (`logosd`), shell (`logosctl`), hosted CLI provider (`lcn_call`), and remote key holder (`logos_keyholder`) in Nim, for Linux, macOS and the Windows builds of DECISIONS G333 (docs/DEPLOYMENT.md).

Depends on `logos-sdk-nim` and `logos-core-nim`.

## Building and testing

### With Nix

```bash
nix flake check
nix build .#logosd .#logosctl .#logos-keyholder
```

### With Nimble

Every Nimble command passes `--useSystemNim` so Nimble uses the pinned Nim compiler on `PATH` and never writes a `nim` entry into `nimble.lock`:

```bash
nimble --useSystemNim setup -l
nimble --useSystemNim test
nimble --useSystemNim test_refc
nimble --useSystemNim test_release
nimble --useSystemNim build_lcn_call
```

On macOS, sanitizers run through the Xcode toolchain:

```bash
nimble --useSystemNim test_asan
nimble --useSystemNim test_tsan
```

To regenerate committed `lcn-gen` outputs:

```bash
nimble --useSystemNim regen
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — first-principles architectural guide to `logosd-nim` (process topology, key custody, composition engine, control/call/UI planes, remote transport, evidence store, and spec traceability).
- [docs/TUTORIAL.md](docs/TUTORIAL.md) — quickstart for `logosd` and `logosctl`, building example modules in Rust, Nim, C++, and Plain C with Nix, and a tour of `logosctl` capabilities.
- [docs/RUN-A-NODE.md](docs/RUN-A-NODE.md) — building and running a Storage + Delivery + RLN + Blockchain node with Nix, `logosd`, and `logosctl`.
- [docs/DAEMON.md](docs/DAEMON.md) — `logosd` and `logosctl` architecture, configuration, and shell commands.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — BCP §5.4 deployment profile.
- [docs/SPEC-STATUS.md](docs/SPEC-STATUS.md) — spec revision, provisional `D32` overlay status, and daemon conformance claims.
