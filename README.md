# logosd-nim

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
