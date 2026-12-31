# logosd-nim

> [!WARNING]
> **Spec Upgrade (`91b1e4cd` + `D32` Provisional Overlay — `D33`):** `master` (`v0.7.0-rc`) builds against the Logos Core specifications at `91b1e4cd` (ML-DSA-65 post-quantum TLS 1.3, `logos.runtime_trust`, `remote-use`, Open Admission `logos.remote.open.tls-tcp`, Package Manager `"denied"` error code, and call-evidence schema bindings) plus `logos-sdk-common`'s provisional `D32` overlay `spec/overlay/shared-module-host.patch`. Pre-`513c8faa` credentials (P-256), `.lgx` packages (`d517cf20…`), and durable stores (`remote-trust.v1`, `evidence-store.v1`, pre-overlay CA stores) fail closed cleanly (`Owner A3`, `G1247`). From `513c8faa` to `91b1e4cd` the state and the credentials are kept, but the contract root of Runtime Control changed: a Runtime of one revision cannot open Runtime Control to a Runtime of the other, and modules have to be built again (core's `G1492`). Conformant `6cac8335` builds live on `release/v0.6.x`. See [docs/SPEC-STATUS.md](docs/SPEC-STATUS.md) for details.

The Logos Core daemon (`logosd`), shell (`logosctl`), hosted CLI provider (`lcn_call`), and remote key holder (`logos_keyholder`) in Nim, for Linux, macOS and the Windows builds of DECISIONS G333 (docs/DEPLOYMENT.md).

Depends on `logos-sdk-nim` and `logos-core-nim`.

## Building and testing

### With Nix

```bash
nix flake check
nix build .#logosd .#logosctl .#logos-keyholder .#own-rules-reader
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
- [docs/DAEMON.md](docs/DAEMON.md) — `logosd` and `logosctl` architecture, configuration, live administration (`policy`, `grant`, `audit`, `remote`, `trust`, `group`, `orchestration`, `daemon`, inline `config stage` / `permissions set`), standalone configuration builders (`schema`, `daemon config init|merge|diff|set-runtime|add-module|remove-module|add-group|remove-group|module-config`, `policy --file`, `permissions encode`, `remote trust build-record`, `--build-only`), and startup-only settings.
- [docs/OWN-RULES-READER.md](docs/OWN-RULES-READER.md) — `own-rules-reader`, which reads a person's own rules for a Runtime from a file, for a program that starts `logosd`.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — BCP §5.4 deployment profile.
- [docs/SPEC-STATUS.md](docs/SPEC-STATUS.md) — spec revision, provisional `D32` overlay status, and daemon conformance claims.
