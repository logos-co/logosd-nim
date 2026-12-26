# Running a Logos Node (Testnet v0.4: Storage + Delivery + RLN + Blockchain + OpenMetrics)

This guide walks through running a full **Testnet v0.4** Logos node—combining **Storage** (`storage_module`), **LEZ RLN** (`lez_rln_module`), **RLN** (`rln_module`), **Membership Allocation Client** (`membership_allocation_client_module`), **Delivery** (`delivery_module`), **Blockchain** (`blockchain_module`), and **OpenMetrics** (`openmetrics_module`)—under a single `logosd` Runtime managed with `logosctl` and the built-in **Package Manager (`logos_package_manager`)**.

In this architecture, **`storage_module`** is the single static bootstrap module (providing `lcn.storage_fetch` for `logos_package_manager`), and the other **6 Testnet v0.4 modules** are installed, verified, and upgraded as **SLH-DSA-SHA2-192s-signed `.lgx` packages**.

- **Want a one-command local devnet first?** Jump to [§2.1 One-Command Local Devnet Launcher (`logos-node-nim`)](#21-one-command-local-devnet-launcher-logos-node-nim) (`nix run github:logos-co/logos-node-nim`).
- **Prefer managing all 7 module binaries directly via Nix flakes without `.lgx` packages?** See [Appendix A: Direct Static Nix-Store Deployment (Unpackaged)](#appendix-a-direct-static-nix-store-deployment-unpackaged).
- For a general introduction to `logosd`, `logosctl`, and packaging custom modules, start with [TUTORIAL.md](TUTORIAL.md). For architecture, wire formats, and operational details, see [DAEMON.md](DAEMON.md) and [DEPLOYMENT.md](DEPLOYMENT.md).

---

## 1. Architecture Overview

Every node module runs in its own isolated `logos-module-host` process (`placement: "process"`). `storage_module` starts statically (`strategy: "hosted_dynamic"`) so `logos_package_manager` can fetch signed `.lgx` archives and catalogs over `lcn.storage_fetch`; the remaining six modules run as verified package-backed instances (`strategy: "package"` or runtime-pinned via `logosctl module create --package`):

| Instance | Module | Package Name | Deployment | Contract / Interfaces | Persistent State (`<session>/state/modules/...`) |
|---|---|---|---|---|---|
| `storage` | `storage_module` | *(static bootstrap)* | `hosted_dynamic` | `storage_module.cddl` (v2) + implements `lcn.storage_fetch` & `lcn.metrics_source` | `storage/` (`key`, `mix-identity`, block store) |
| `package_manager` | `logos_package_manager` | *(bundled with `logosd`)* | composed by `logosd` | Package Manager contract; fetches `.lgx` & catalog from `storage` | `pm-state/` (verified package store & catalog) |
| `lez_rln` | `lez_rln_module` | `logos.lez_rln` | signed `.lgx` | `lez_rln_module.cddl` (LEZ RLN registry & payer wallet) | `lez_rln/` (`wallet-home/`) |
| `rln` | `rln_module` | `logos.rln` | signed `.lgx` | `rln_module.cddl` (RLN keystore, memberships, proofs) | `rln/` (sealed keystore, `rln_autounlock.secret`, nullifier log) |
| `membership_alloc` | `membership_allocation_client_module` | `logos.membership_alloc` | signed `.lgx` | `membership_allocation_client_module.cddl` (sponsored RLN allocation client) | `membership_alloc/` (`allocation_node.key`, mode `0600`) |
| `delivery` | `delivery_module` | `logos.delivery` | signed `.lgx` | `delivery_module.cddl` (v1: Messaging / Waku + Mix) + implements `lcn.metrics_source` | `delivery/` (`node.key`, `data/`) |
| `blockchain` | `blockchain_module` | `logos.blockchain` | signed `.lgx` | `blockchain_module.cddl` (v3) + extends `v2.cddl` & `v1.cddl` + implements `lcn.metrics_source` | `blockchain/` (`keystore.yaml`, `node/`, `prover/`, `run/`, `spends.cbor`) |
| `openmetrics` | `openmetrics_module` | `logos.openmetrics` | signed `.lgx` | `openmetrics_module.cddl` (consumes `lcn.metrics_source`, serves `/metrics` & `/health`) | `openmetrics/` |

### 1.1 Inter-Module Route Topology

`package_manager` fetches signed `.lgx` packages and `catalog.cbor` from `storage` over `lcn.storage_fetch` (granted automatically by `logosd` system rules S9–S11). `delivery_module` is built without an embedded zerokit/on-chain RLN engine; it delegates all RLN proof generation, validation, and quota checks over Runtime routes. `membership_allocation_client_module` sits alongside `rln_module` and `lez_rln_module` so operators can request sponsored RLN memberships over libp2p without holding LEZ funds. `openmetrics_module` scrapes `blockchain`, `storage`, and `delivery` exclusively over least-privilege `lcn.metrics_source` Runtime routes:

```text
package_manager  ──(lcn.storage_fetch)──▶  storage  ──▶  Testnet Storage network / seeder

delivery_module  ──(Runtime route)──▶  rln_module  ──(Runtime route)──▶  lez_rln_module  ──▶  LEZ sequencer

membership_allocation_client_module  ──(libp2p /logos/paymaster/rln-membership/1.0.0)──▶  RLN allocator

openmetrics_module  ──(lcn.metrics_source routes only)──▶  {blockchain, storage, delivery}
        │
        └──▶  http://127.0.0.1:9464/{health,metrics}  (Prometheus scrape endpoint)
```

- Because every module runs in its own `logos-module-host` process, **no storage chunks, RLN secrets/proofs, delivery messages, blockchain wallet/chain payloads, or scraped metrics pass through `logosd`**.
- `logosctl call`, `logosctl subscribe`, `logosctl catalog`, and `logosctl package` communicate directly with each module's host through the lazily started `lcn_call` Module Host.

### 1.2 Testnet v0.4 Ports & Firewall

When running on **Testnet v0.4**, allow inbound P2P traffic only on the public protocol ports and keep the OpenMetrics endpoint private:

| Port | Protocol | Component | Exposure | Notes |
|---|---|---|---|---|
| `3000` | UDP (QUIC) | `blockchain_module` (`network.port`) | Public | Blockchain consensus & P2P gossip (QUIC) |
| `3400` | UDP (QUIC) | `blockchain_module` (`blend.port`) | Public | Blend mixnet transport (required for Blend core node; must differ from `network.port`) |
| `9000` | UDP | `delivery_module` (`discv5_udp_port`) | Public | Delivery Node Discovery v5 (`discv5: true`) |
| `30303` | TCP + UDP | `delivery_module` (`tcp_port` + QUIC) | Public | Delivery libp2p relay / messaging transport |
| `9464` | TCP | `openmetrics_module` (`port`) | **Private (`127.0.0.1` only)** | OpenMetrics `/metrics` & `/health`; never expose publicly without firewall / VPN / auth proxy |

`blockchain_module` opens no TCP port: the library's HTTP API is never started, and no configuration member, environment variable or call starts it ([DEPLOYMENT.md §26](DEPLOYMENT.md#26-payload-modules)).

> **Storage P2P port:** If joining a live Storage network, also open the fixed TCP/UDP `network.listen_port` you configure in `cfg/storage.diag` (for example, `8070`).

---

## 2. Quick-Start Launcher & Bootstrap Prerequisites

Supported systems: `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.

### 2.1 One-Command Local Devnet Launcher (`logos-node-nim`)

To boot a self-contained local seven-module Logos devnet (`storage`, `lez_rln`, `rln`, `membership_alloc`, `delivery`, `blockchain`, `openmetrics`) on loopback with zero manual configuration:

```sh
nix run github:logos-co/logos-node-nim
```

On the first run, the launcher creates `~/.local/share/lcn-node` (override with `--data-dir` or `LCN_NODE_DATA_DIR`), generates a standalone devnet blockchain keystore (`0600`), computes all library BLAKE3-256 hashes, contract roots, configuration declarations, Capability Authority policy rules, and W3-S `stop` preparations from the pinned Nix packages, initializes the `logosd` session, and brings all modules to `ready`.

Useful launcher subcommands:

```sh
# Run any logosctl command against the launcher's session
nix run github:logos-co/logos-node-nim -- ctl module ls
nix run github:logos-co/logos-node-nim -- ctl route ls
nix run github:logos-co/logos-node-nim -- ctl call blockchain_module cryptarchia_info
nix run github:logos-co/logos-node-nim -- ctl call delivery_module node_state

# Cleanly stop a detached node, or wipe the local devnet directory
nix run github:logos-co/logos-node-nim -- stop
nix run github:logos-co/logos-node-nim -- reset --yes
```

For full **Testnet v0.4** customization (custom configs, `membership_allocation_client_module`, `openmetrics_module`, kernel-only relay mode, Blend core node, or managing modules through `logos_package_manager`), follow the walkthrough below.

### 2.2 Building the Bootstrap Binaries with Nix

When installing the 6 node modules from a Testnet / Storage catalog, you only need to build `logosctl` (which links `logosd`, `logos-module-host`, `liblcn_call`, and `liblogos_package_manager`), `lcn-common`, `lcn-pkg`, and the single bootstrap `storage_module`:

```sh
mkdir -p ~/logos-node/out ~/logos-node/cfg && cd ~/logos-node

# 1. Daemon, CLI shell, Module Host, and companion lcn_call / Package Manager libraries
nix build 'github:logos-co/logosd-nim#logosctl' -o out/logosctl

# 2. Language-neutral SDK tools (for reading schema roots)
nix build 'github:logos-co/logos-sdk-common#lcn-common' -o out/lcn-common

# 3. LGX package producer & catalog CLI (needed if building/seeding your own packages in §5)
nix build 'github:logos-co/logos-core-nim#lcn-pkg' -o out/lcn-pkg

# 4. Single static bootstrap module: storage_module (implements lcn.storage_fetch & lcn.metrics_source)
nix build 'github:dlipicar/logos-storage-nim/logos-core-module?dir=logos_module' -o out/storage

export PATH="$PWD/out/logosctl/bin:$PWD/out/lcn-common/bin:$PWD/out/lcn-pkg/bin:$PATH"

# Python with cbor2, which §4 and Appendix A read descriptors with:
lcn_python() {
  nix shell --impure --expr 'with builtins.getFlake "nixpkgs"; legacyPackages.${builtins.currentSystem}.python3.withPackages (p: [ p.cbor2 ])' -c python3 "$@"
}
```

> **macOS note:** Keep the `out/storage` symlink (or a Nix profile) while the session exists. Rebuilding `storage_module` on macOS produces different bytes and therefore a different BLAKE3-256 hash than the one pinned for the static `storage` bootstrap entry ([DEPLOYMENT.md §22](DEPLOYMENT.md#22-builds)). All six `.lgx`-packaged modules are verified and stored inside `package_manager`'s own store and are unaffected by Nix garbage collection.

---

## 3. Writing the Module Configuration Files

All seven modules load their typed configuration at initialization (`live_reconfiguration = false`).

The RLN examples below target the **LEZ testnet** registry (`testnet-v03-z3` at `https://testnet.lez.logos.co/`, config account `J3NXPWUspX2zqJU3tUbR6MHmm83aJc5AzvidEaBBKnat` = `fd322d32a46ddf57eece9db8d68e9b722262d1f770760fca63b8cb9e7775b971`), which pairs with Delivery's `logos.test` preset.

```sh
# Shared RLN registry and identifiers:
export RLN_REGISTRY_ID="logos:testnet:fd322d32a46ddf57eece9db8d68e9b722262d1f770760fca63b8cb9e7775b971"
# "rln/waku-rln-relay/v2.0.0" zero-padded to 32 bytes (relay RLN scope):
export RLN_RELAY_ID="726c6e2f77616b752d726c6e2d72656c61792f76322e302e3000000000000000"
# "mix-rln-spam-protection/v1" zero-padded to 32 bytes (mix per-hop RLN scope):
export RLN_MIX_ID="6d69782d726c6e2d7370616d2d70726f74656374696f6e2f7631000000000000"
```

### 3.1 Storage (`cfg/storage.diag`)

Every field is optional; the module keeps its node key and block store inside `<session>/state/modules/storage/` and automatically exposes both `lcn.storage_fetch` (for `package_manager`) and `lcn.metrics_source` (for `openmetrics`).

```sh
cat > cfg/storage.diag <<'EOF'
{
  "network": {
    "listen_ip": "127.0.0.1",
    "nat": {"extip": "127.0.0.1"}
  },
  "log": {"level": "info"}
}
EOF
```

> **Joining a live Storage network (or connecting to a package seeder):** Replace `listen_ip` with `"0.0.0.0"`, set a fixed `listen_port` (e.g., `8070`), set `"nat": "auto"` (or your public `extip`), and add `"bootstrap": ["spr:..."]`. To enable path-based `upload_file` / `download_to_file` (required when seeding your own `.lgx` packages in [§5.3](#53-uploading-lgx-packages--catalog-to-storage_module)), add `"files": {"import_roots": ["/abs/dir"], "export_roots": ["/abs/dir"]}`.

> **Storage v0.6.0 Mix Private Downloads:** To enable anonymous Mix downloads (`private: true` on `download_init`, `download_to_file`, `fetch`, or `manifest`), add a `"mix"` section configuring `"enabled": true`, `"pool": [...]` (mix relay descriptors), and `"dht_proxies": ["spr:..."]` (without `mix.enabled` and `mix.dht_proxies`, `private: true` returns `mix-not-configured`). A `dht_proxies` record is used only when it carries a `/mix` address of its own peer, and only a storage node run with `--dht-proxy-server` answers as a proxy: `storage_module` never sets that, so another `storage_module` is no proxy. Relays and proxies found by service discovery are used as well. With `"nat": {"extip": ...}`, `mix.enabled` also advertises the node as a Mix relay.

### 3.2 LEZ RLN (`cfg/lez-rln.diag`)

Points `lez_rln_module`'s wallet home (`<session>/state/modules/lez_rln/wallet-home`) at the LEZ sequencer and pins the CAIP-2 network reference (`"testnet"`). Note that once initialized, a wallet home cannot be re-pointed to a different `sequencer_url` or `network`.

```sh
cat > cfg/lez-rln.diag <<'EOF'
{
  "sequencer_url": "https://testnet.lez.logos.co/",
  "network": "testnet",
  "log": {"level": "info"}
}
EOF
```

> **Using a local LEZ sequencer instead of testnet:** Build the sequencer with `nix build 'github:dlipicar/logos-rln-modules/logos-core-module?dir=logos-lez-rln-module/logos_module#lez-sequencer'`, run it locally, and point `sequencer_url` at `http://127.0.0.1:<port>/` (omitting `network` if using a custom local chain).

### 3.3 RLN (`cfg/rln.diag`)

Configures the shared rate-limit epoch (`epoch_size_sec`, must match `delivery.diag`), keeps the testnet registry's root window warm for `validate_proof`, and sets `provision` explicitly (`false` avoids spending payer funds automatically; set `true` once the `lez_rln` payer address is funded, or use `membership_allocation_client_module` below to request a sponsored membership without holding LEZ funds).

```sh
cat > cfg/rln.diag <<EOF
{
  "epoch_size_sec": 10,
  "max_epoch_gap": 1,
  "registries": [
    {
      "registry_id": "$RLN_REGISTRY_ID"
    }
  ],
  "rate_limit": 20,
  "provision": false,
  "log": {"level": "info"}
}
EOF
```

### 3.4 Membership Allocation Client (`cfg/membership-alloc.diag`)

Runs an isolated loopback libp2p client node whose persistent secp256k1 key is stored at `<session>/state/modules/membership_alloc/allocation_node.key` (mode `0600`) so its `peer_id` stays stable across restarts. All configuration fields are optional; populate `default_bootstrap_peers` with your Testnet v0.4 allocator discovery bootstrap multiaddrs (or pass `bootstrap_peers` per call).

```sh
cat > cfg/membership-alloc.diag <<'EOF'
{
  "log_level": "info"
}
EOF
```

> **Adding default allocator bootstrap peers:** Add `"default_bootstrap_peers": ["/dns4/.../tcp/.../p2p/<peerId>"]` so `membership_alloc.discover` and `membership_alloc.request` do not need to repeat `bootstrap_peers` on each call.

### 3.5 Delivery (`cfg/delivery.diag`)

`delivery_module` connects to `rln_module` over a Runtime route via `rln` (and `mix_rln` when Mix is enabled) and exposes metrics via `lcn.metrics_source`. `dns_name_servers` is required and must be non-empty.

**Standard Messaging + Relay node:**

```sh
cat > cfg/delivery.diag <<EOF
{
  "preset": "logos.test",
  "listen_ip": "0.0.0.0",
  "tcp_port": 30303,
  "discv5_udp_port": 9000,
  "discv5": true,
  "quic": true,
  "dns_name_servers": ["1.1.1.1", "8.8.8.8"],
  "rln": {
    "registry_id": "$RLN_REGISTRY_ID",
    "rln_identifier": "$RLN_RELAY_ID",
    "epoch_size_sec": 10,
    "max_epoch_gap": 1
  },
  "mix_rln": {
    "registry_id": "$RLN_REGISTRY_ID",
    "metadata_topic": "/logos/1/mix-rln/proto",
    "rln_identifier": "$RLN_MIX_ID"
  },
  "log_level": "info"
}
EOF
```

**Testnet v0.4 Kernel-Only Relay Mode (infrastructure / headless relay):**

When operating a dedicated Testnet v0.4 Delivery relay node without the higher-level messaging/channels client stack, set `"entry_layer": "kernel"` and `"relay": true`, pin the public discv5/libp2p ports (`9000/udp`, `30303/tcp+udp`), and advertise your public IP via `nat`. With the kernel entry layer, the delivery module refuses `mode`, `reliability` and `rate_limit` at its start, since they configure the messaging layer: leave them out ([§4.3](#43-initialize-authorize-trust-start-logosd-and-install-signed-lgx-packages) says where the refusal is logged).

```sh
cat > cfg/delivery-relay.diag <<EOF
{
  "entry_layer": "kernel",
  "preset": "logos.test",
  "relay": true,
  "listen_ip": "0.0.0.0",
  "tcp_port": 30303,
  "discv5_udp_port": 9000,
  "discv5": true,
  "quic": true,
  "nat": {"extip": "<public-ip>"},
  "dns_name_servers": ["1.1.1.1", "8.8.8.8"],
  "rln": {
    "registry_id": "$RLN_REGISTRY_ID",
    "rln_identifier": "$RLN_RELAY_ID",
    "epoch_size_sec": 10,
    "max_epoch_gap": 1
  },
  "log_level": "info"
}
EOF
```

> **Local / loopback Delivery testing:** Omit `"preset"`, set `"listen_ip": "127.0.0.1"`, `"tcp_port": 0`, `"discv5": false`, `"discovery": "none"`, `"mix": false` (omitting `"mix_rln"`), and `"dns_name_servers": ["127.0.0.1"]` while keeping the `"rln"` block (bound to the `"rln"` instance via Capability Authority policy below). Never select `"preset": "twn"` or `"cluster_id": 1` (refused as embedded on-chain EVM RLN).

### 3.6 Blockchain (`cfg/blockchain.diag`)

`blockchain_module` requires `deployment`, `network` (`listen_host`, non-zero `port`, `nat`), `blend` (distinct non-zero `port`), and `time.ntp_server`. The optional `metrics` is what configuration schema v3 adds to v2: with `open_metrics` absent or true the node collects its OpenMetrics text, which `openmetrics_module` reads through `lcn.metrics_source`; with false the collection is off, `open_metrics` answers `metrics-off`, and `openmetrics` has nothing of `blockchain` to serve.

**Local / offline loopback config:**

```sh
cat > cfg/blockchain.diag <<'EOF'
{
  "deployment": "built-in",
  "network": {
    "listen_host": "127.0.0.1",
    "port": 3000,
    "nat": "static",
    "external_address": "/ip4/127.0.0.1/udp/3000/quic-v1"
  },
  "blend": {
    "port": 3400
  },
  "time": {
    "ntp_server": "127.0.0.1:9",
    "update_interval": 3600
  },
  "cryptarchia": {
    "prolonged_bootstrap_period": 5
  },
  "metrics": {
    "open_metrics": true
  },
  "log": {
    "level": "info"
  }
}
EOF
```

> **Built-in deployment note:** `"deployment": "built-in"` has zero genesis stake (so it starts and serves RPCs, but will not produce blocks on its own). For local block production / `chain_progress`, pass a `standalone-deployment-flat.yaml` deployment and a matching devnet keystore, or join Testnet v0.4 below.

> **Joining Testnet v0.4 Blockchain:**
> - Point `"deployment": {"file": "/abs/path/to/deployment.yaml", "sha256": h'<64-hex>'}` at the Testnet v0.4 deployment file (or keep `"built-in"` if matching).
> - Bind Testnet v0.4's public QUIC ports (`3000/udp` and Blend `3400/udp`) and provide Testnet v0.4 bootstrap `initial_peers`:
>   ```json
>   "network": {
>     "listen_host": "0.0.0.0",
>     "port": 3000,
>     "nat": "traversal",
>     "initial_peers": [
>       "/dns4/<testnet-v0.4-bootstrap-host>/udp/3000/quic-v1"
>     ]
>   },
>   "blend": { "port": 3400 }
>   ```
> - Point `"time": {"ntp_server": "pool.ntp.org:123"}` at a real NTP server and leave `update_interval` out (`127.0.0.1:9` is the offline value: nothing answers there, and the node logs one warning each `update_interval`).
> - Omit `prolonged_bootstrap_period` to use the network default (1 hour).

### 3.7 OpenMetrics (`cfg/openmetrics.diag`)

`openmetrics_module` binds **`127.0.0.1`** by default (safe loopback bind) on port `9464` and scrapes `blockchain` (`text`), `storage` (`data`), and `delivery` (`text`) on demand via their shared `lcn.metrics_source` interface, injecting an authoritative `module="<label>"` label on every exported series:

```sh
cat > cfg/openmetrics.diag <<'EOF'
{
  "listen_host": "127.0.0.1",
  "port": 9464,
  "auto_start": true,
  "scrape_timeout_ms": 5000,
  "targets": [
    {"name": "blockchain_module", "label": "blockchain", "format": "text"},
    {"name": "storage_module",    "label": "storage",    "format": "data"},
    {"name": "delivery_module",   "label": "delivery",   "format": "text"}
  ]
}
EOF
```

The targets name modules, not instances: `openmetrics_module` finds each provider by its module name, among those the policy lets it discover (§4.2). `provider` is for several instances of one module and takes the provider id the Runtime assigned, not the instance id.

> **Firewall warning:** Keep `"listen_host": "127.0.0.1"`. Port `9464/tcp` serves unauthenticated HTTP telemetry (`/metrics` and `/health`) and must **never** be exposed directly to the public internet; scrape from a local Prometheus agent, over an SSH tunnel / WireGuard VPN, or behind an authenticated TLS reverse proxy.

---

## 4. Operator Path 1: Installing from a Testnet / Storage Catalog (Standard Path)

For standard Testnet v0.4 node operators, the release team publishes:
1. The release SLH-DSA-SHA2-192s **public key** (`release-v04.pub`) and key ID (`release-v04`).
2. The Storage **catalog locator** (`CATALOG_OBJECT`, hex bytes of the Storage CID) and **BLAKE3-256 digest** (`CATALOG_DIGEST`, 64 hex digits).
3. The package versions (e.g., `PKG_VER=0.4.0`) and contract schema roots (also queryable from any `.lcnbd` or via `logosctl package inspect`).

*(If you are building and seeding your own packages for a private devnet, complete [§5](#5-operator-path-2-building-packaging-and-seeding-your-own-lgx-packages) first to obtain `CATALOG_OBJECT`, `CATALOG_DIGEST`, and your signing public key, then return here.)*

### 4.1 Bootstrap Storage Metadata & `cfg/daemon-config.diag`

Only the single bootstrap `storage` instance pins a local Nix library path and BLAKE3-256 hash. Every other node module uses `"implementation": {"strategy": "package", "placement": "process", "package": {"package": "...", "version": "..."}}`—omitting artifact hashes, `primary_contract`, `implements`, `extends`, and `configuration`, because `logosd` receives all of them from `package_manager`'s verified handoff!

Compute `storage_module`'s bootstrap variables:

```sh
EXT=$( [ "$(uname -s)" = "Darwin" ] && echo dylib || echo so )
STORAGE_LIB=$(realpath "out/storage/lib/liblogos_storage_module.$EXT")
STORAGE_HASH=$(nix run nixpkgs#b3sum -- --no-names "$STORAGE_LIB")
STORAGE_FETCH_ROOT="09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429"
METRICS_SOURCE_ROOT="3ada1c27f23d15cce47a06364185cf528b5131f94025a5ba4e66434b4b381cd3"

mkdir -p cfg/desc
# The interface contracts storage_module implements, from the logos-sdk-common source:
CONTRACTS=$(nix flake metadata --json github:logos-co/logos-sdk-common | jq -r .path)/logos_sdk_common/contracts
lcn-common describe --out:cfg/desc \
  --interface:"$CONTRACTS/lcn_storage_fetch.cddl" \
  --interface:"$CONTRACTS/lcn_metrics_source.cddl" \
  out/storage/storage_module.cddl
STORAGE_ROOT=$(lcn_python -c \
  'import cbor2; print(cbor2.load(open("cfg/desc/storage_module.lcnbd","rb"))["documents"][0]["root"].hex())')
STORAGE_CFG_DECL=$(nix run 'nixpkgs#python3' -- -c \
  'import pathlib; print(pathlib.Path("out/storage/configuration-declaration.cbor").read_bytes().hex())')

# Set from the Testnet v0.4 release announcement (or from §5.3 when self-seeding):
export PKG_VER="0.4.0"
export CATALOG_OBJECT="<hex-catalog-storage-locator>"
export CATALOG_DIGEST="<64-hex-blake3-catalog-digest>"
# Contract roots for policy rules and W3-S preparations (from release notes or §5 / Appendix A):
export LEZ_RLN_ROOT="<64-hex-lez-rln-root>"
export RLN_ROOT="<64-hex-rln-root>"
export MAC_ROOT="95464326411d263c541e65650bd467ce03195e9adf475302f2fc73db0ceadc1f"
export DELIVERY_ROOT="6d61598a06751a798889b886a81f63381720e5ee57a2b9a9a997212e3b49b89e"
export OPENMETRICS_ROOT="9d2a8b2ad033753d5072a44dcd63e9e3fb72bf27910e595bf5e2f7ade0df4539"

# blockchain_module's contract roots, descriptor and policy classes, from its source (nothing is built):
BC_SHARE=$(nix flake metadata --json github:dlipicar/logos-blockchain/lcn/blockchain-module | jq -r .path)/logos_module
BC_DESC=$BC_SHARE/rust/src/generated/blockchain_module.lcnbd
bc_root() { awk -v v="$1" '$1 == v {print $2}' "$BC_SHARE/contracts/roots"; }
BC_V3_ROOT=$(bc_root v3) BC_V2_ROOT=$(bc_root v2) BC_V1_ROOT=$(bc_root v1)
```

> **Not at that ref yet:** `contracts/roots` and the v3 classes reach `lcn/blockchain-module` with the push of contract v3; until then the lines above, and the `blockchain` scopes of §4.2, stop at a missing file.

Write `cfg/daemon-config.diag`:

- Recommended node deadlines: `stop_deadline_ms: 15000`, `shutdown_grace_ms: 20000`, `transport.write_stall_timeout_ms: 10000`.
- `package_manager` binds `"main"` to the bootstrap `"storage"` instance and sets `"allow_runtime_pins": true` so optional modules can also be instantiated live via `logosctl module create --package`.
- `logosd` automatically enforces **PM-first ordering** (starting `package_manager` before any `strategy: "package"` instance) and automatically installs system rules **S9–S14** for `package_manager` <-> `storage` and `lcn_call` <-> `package_manager`.
- W3-S `orchestration.preparations` cleanly call `stop` (with `undo: start`) on `storage`, `delivery`, and `openmetrics` before shutdown (`delivery` and `openmetrics` carry explicit `"contract"` roots because package-backed module entries omit `primary_contract`).
- `ordering` holds the true startup prerequisites only. `openmetrics` scrapes on demand, so it needs none of its three targets to be up and is listed last in `orchestration.start`; with an `ordering` entry, one stopped for maintenance would hold it back.
- Leave `runtime.module_host_env` unset so neither `blockchain_module`'s 24 forbidden config env vars nor `rln_module`'s `LOGOS_RLN_DISABLE_AUTO_UNLOCK` leak into Module Hosts.

```sh
cat > cfg/daemon-config.diag <<EOF
{
  "format": "logos-core-nim.daemon-config.v1",
  "runtime": {
    "runtime_instance_id": "assigned-by-init",
    "stop_deadline_ms": 15000,
    "shutdown_grace_ms": 20000
  },
  "transport": {
    "write_stall_timeout_ms": 10000
  },
  "policy": {
    "kind": "capability-authority",
    "source": "logos-node",
    "recovery": true,
    "rules": []
  },
  "modules": [
    {
      "instance": "storage",
      "module": "storage_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "storage_module",
          "local_path": "$STORAGE_LIB",
          "hash": h'$STORAGE_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$STORAGE_ROOT'
      },
      "implements": [
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$STORAGE_FETCH_ROOT'
        },
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$METRICS_SOURCE_ROOT'
        }
      ],
      "state_assignment": "storage",
      "configuration": h'$STORAGE_CFG_DECL'
    },
    {
      "instance": "lez_rln",
      "module": "lez_rln_module",
      "implementation": {
        "strategy": "package",
        "placement": "process",
        "package": {"package": "logos.lez_rln", "version": "$PKG_VER"}
      },
      "state_assignment": "lez_rln"
    },
    {
      "instance": "rln",
      "module": "rln_module",
      "implementation": {
        "strategy": "package",
        "placement": "process",
        "package": {"package": "logos.rln", "version": "$PKG_VER"}
      },
      "state_assignment": "rln"
    },
    {
      "instance": "membership_alloc",
      "module": "membership_allocation_client_module",
      "implementation": {
        "strategy": "package",
        "placement": "process",
        "package": {"package": "logos.membership_alloc", "version": "$PKG_VER"}
      },
      "state_assignment": "membership_alloc"
    },
    {
      "instance": "delivery",
      "module": "delivery_module",
      "implementation": {
        "strategy": "package",
        "placement": "process",
        "package": {"package": "logos.delivery", "version": "$PKG_VER"}
      },
      "state_assignment": "delivery"
    },
    {
      "instance": "blockchain",
      "module": "blockchain_module",
      "implementation": {
        "strategy": "package",
        "placement": "process",
        "package": {"package": "logos.blockchain", "version": "$PKG_VER"}
      },
      "state_assignment": "blockchain"
    },
    {
      "instance": "openmetrics",
      "module": "openmetrics_module",
      "implementation": {
        "strategy": "package",
        "placement": "process",
        "package": {"package": "logos.openmetrics", "version": "$PKG_VER"}
      },
      "state_assignment": "openmetrics"
    }
  ],
  "package_manager": {
    "state": "pm-state",
    "storage": [
      {"binding": "main", "instance": "storage"}
    ],
    "catalog": {
      "storage": "main",
      "object": h'$CATALOG_OBJECT',
      "digest": h'$CATALOG_DIGEST'
    },
    "allow_runtime_pins": true
  },
  "ordering": [
    {"prerequisite": "lez_rln", "dependent": "rln"},
    {"prerequisite": "rln", "dependent": "delivery"}
  ],
  "orchestration": {
    "start": ["storage", "lez_rln", "rln", "membership_alloc", "delivery", "blockchain", "openmetrics"],
    "preparations": [
      {
        "instance": "storage",
        "method": "stop",
        "deadline_ms": 15000,
        "undo": {"method": "start", "deadline_ms": 15000}
      },
      {
        "instance": "delivery",
        "method": "stop",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$DELIVERY_ROOT'
        },
        "deadline_ms": 15000,
        "undo": {"method": "start", "deadline_ms": 15000}
      },
      {
        "instance": "openmetrics",
        "method": "stop",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$OPENMETRICS_ROOT'
        },
        "deadline_ms": 5000,
        "undo": {"method": "start", "deadline_ms": 5000}
      }
    ],
    "restart": {
      "kind": "backoff",
      "initial_delay_ms": 1000,
      "max_delay_ms": 30000,
      "multiplier": 2,
      "stable_ms": 60000
    }
  }
}
EOF
```

### 4.2 Capability-Authority Policy (`cfg/policy.diag`)

`logosd` automatically composes system rules **S9–S14** for `package_manager` <-> `storage` (`lcn.storage_fetch`) and `lcn_call` <-> `package_manager`. Your operator policy (`cfg/policy.diag`) grants:

1. **`rln` -> `lez_rln`**: `discover` + `call`, `renew-route`, `establish-route` (and Runtime Control route management methods for `rln`, `delivery`, and `openmetrics`).
2. **`delivery` -> `rln`**: `discover` + `call`, `renew-route`, `establish-route`, `subscribe-event` (bound specifically to instance `"rln"`; `subscribe-event` is required because `rln_module.cddl` declares `membership_state_changed_event` and `delivery` requests unconstrained route access).
3. **`openmetrics` -> `blockchain`, `storage`, `delivery` (least-privilege)**: **ONLY** `lcn.metrics_source` (`METRICS_SOURCE_ROOT`) `discover` and `call`/`establish-route`/`renew-route` on those three instances. `openmetrics` receives zero authority over primary contracts (no blockchain wallet/spend methods, no storage upload/delete, no delivery send, no RLN secrets).
4. **`lcn_call` -> all 7 configured modules**: `discover`, `call`, `renew-route`, `establish-route`, and `subscribe-event` where applicable, on the module's own contract. A route carries the methods and events of the one contract it selects, so each interface has its scopes too: `lcn.storage_fetch` at `storage`, and `lcn.metrics_source` at `storage` and `delivery`. `logosctl call storage_module collect_metrics` uses the second. Leave them out, all but `discover`, if the session's user should not read the metrics or the stored objects. The Runtime describes a provider only if each of its contracts may be discovered. For `blockchain` these are four roots, v3's, v2's, v1's and `lcn.metrics_source`'s: with one missing every call is `NOT_AUTHORISED`.
5. **`publish-event`**: for `storage`, `rln` (`membership_state_changed_event`), `delivery`, and `blockchain` on their own primary contracts, and for `storage` on `lcn.storage_fetch` too: without that nobody gets this interface's event, and nothing says so.

On `blockchain`, `lcn_call` gets the module's policy classes (`policy-classes.json`) under contracts v3, v2 and v1: `chain-read`, `node-status`, `wallet-read`, `spend`, `keys` and `pow-mining` (`pow_start_mining` and `pow_stop_mining`, v3 only). Leave out the classes the session's user may not call. `spend`, `keys` and `pow-mining` are for local subjects only (`"remote": "never"`): never grant them to a subject that names a Runtime. The methods of `lcn.metrics_source` are in no class: `openmetrics` has them on that interface's own root.

Write the `blockchain` scopes from the classes: per contract one `discover` scope, one call scope with the methods, and one subscription scope with the events. They are two scopes because a route that leaves an access list out asks for all of it, which a scope limiting that list does not cover.

```sh
lcn_python - "$BC_SHARE" "$BC_DESC" blockchain \
  chain-read node-status wallet-read spend keys pow-mining <<'PY' > cfg/blockchain-scopes.diag
import cbor2, json, pathlib, sys

share, desc, instance, classes = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4:]
doc = json.loads((share / "policy-classes.json").read_text())
roots = dict(line.split() for line in (share / "contracts/roots").read_text().splitlines())
documents = cbor2.loads(pathlib.Path(desc).read_bytes())["documents"]
unknown = set(classes) - {e["class"] for e in doc["classes"]}
if unknown:
    sys.exit(f"policy-classes.json has no class {sorted(unknown)}")

def scope(root, actions, **access):
    text = (
        '{"kind": "provider-access", "contract": {'
        '"commitment_model": "logos.commitment-model.2026-10", '
        '"hash_profile": "logos.hash-profile.2026-08.choice-index", '
        '"hash_suite": "logos.hash-suite.blake3-256", '
        f'"schema_root": h\'{root}\'}}, "actions": {json.dumps(actions)}'
    )
    for kind, found in access.items():
        items = ", ".join(f"h'{x}'" for x in sorted(found))
        text += f', "providers": {{"instances": ["{instance}"]}}, "access": {{"{kind}": [{items}]}}'
    return text + "}"

scopes = []
for version in doc["contracts"]:
    root = roots[version]
    # The descriptor is the binding the Runtime accepts: a root it does not have stops here.
    declared = next(d for d in documents if d["root"].hex() == root)["declarations"]
    subtree = {d["name"]: d["subtree"].hex() for d in declared}
    held = [e for e in doc["classes"] if e["contract"] == version and e["class"] in classes]
    methods = {subtree[m] for e in held for m in e["methods"]}
    events = {subtree[m] for e in held for m in e["events"]}
    scopes.append(scope(root, ["discover"]))
    if methods:
        scopes.append(scope(root, ["call", "establish-route", "renew-route"], methods=methods))
    if events:
        scopes.append(
            scope(root, ["establish-route", "renew-route", "subscribe-event"], subscribe_events=events)
        )
print(",\n".join(scopes))
PY
```

Then the policy, which takes them in at `lcn_call`'s rule:

```sh
cat > cfg/policy.diag <<EOF
[
  {
    "kind": "allow",
    "subject": {"instances": ["rln"]},
    "scopes": [
      {
        "kind": "runtime-control",
        "methods": ["close_route", "establish_route", "renew_route"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$LEZ_RLN_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$LEZ_RLN_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route"],
        "providers": {"instances": ["lez_rln"]}
      }
    ]
  },
  {
    "kind": "allow",
    "subject": {"instances": ["delivery"]},
    "scopes": [
      {
        "kind": "runtime-control",
        "methods": ["close_route", "establish_route", "renew_route"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$RLN_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$RLN_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route", "subscribe-event"],
        "providers": {"instances": ["rln"]}
      }
    ]
  },
  {
    "kind": "allow",
    "subject": {"instances": ["openmetrics"]},
    "scopes": [
      {
        "kind": "runtime-control",
        "methods": ["close_route", "establish_route", "renew_route"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$METRICS_SOURCE_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$METRICS_SOURCE_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route"],
        "providers": {"instances": ["blockchain", "storage", "delivery"]}
      }
    ]
  },
  {
    "kind": "allow",
    "subject": {"instances": ["lcn_call"]},
    "scopes": [
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$STORAGE_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$STORAGE_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route", "subscribe-event"],
        "providers": {"instances": ["storage"]}
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$STORAGE_FETCH_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$STORAGE_FETCH_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route", "subscribe-event"],
        "providers": {"instances": ["storage"]}
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$METRICS_SOURCE_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$METRICS_SOURCE_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route"],
        "providers": {"instances": ["storage", "delivery"]}
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$LEZ_RLN_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$LEZ_RLN_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route"],
        "providers": {"instances": ["lez_rln"]}
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$RLN_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$RLN_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route", "subscribe-event"],
        "providers": {"instances": ["rln"]}
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$MAC_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$MAC_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route"],
        "providers": {"instances": ["membership_alloc"]}
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$DELIVERY_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$DELIVERY_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route", "subscribe-event"],
        "providers": {"instances": ["delivery"]}
      },
$(cat cfg/blockchain-scopes.diag),
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$OPENMETRICS_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$OPENMETRICS_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route"],
        "providers": {"instances": ["openmetrics"]}
      }
    ]
  },
  {
    "kind": "allow",
    "subject": {"instances": ["storage"]},
    "scopes": [
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$STORAGE_ROOT'
        },
        "actions": ["publish-event"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$STORAGE_FETCH_ROOT'
        },
        "actions": ["publish-event"]
      }
    ]
  },
  {
    "kind": "allow",
    "subject": {"instances": ["rln"]},
    "scopes": [
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$RLN_ROOT'
        },
        "actions": ["publish-event"]
      }
    ]
  },
  {
    "kind": "allow",
    "subject": {"instances": ["delivery"]},
    "scopes": [
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$DELIVERY_ROOT'
        },
        "actions": ["publish-event"]
      }
    ]
  },
  {
    "kind": "allow",
    "subject": {"instances": ["blockchain"]},
    "scopes": [
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$BC_V3_ROOT'
        },
        "actions": ["publish-event"]
      }
    ]
  }
]
EOF
```

> **A read-only `lcn_call`:** Leave `spend`, `keys` and `pow-mining` out of the classes above and write `cfg/policy.diag` again before `logosctl init`.

### 4.3 Initialize, Authorize Trust, Start `logosd`, and Install Signed `.lgx` Packages

Choose a short session directory path (<= 75 bytes on macOS, <= 79 bytes on Linux):

```sh
export LOGOSCTL_SESSION_DIR=/tmp/logos-node

# 1. Initialize the session and attach all 7 module configuration files.
#    (Add --development ONLY for self-signed devnet packages; omit for production release keys!)
logosctl init \
  --config @cfg/daemon-config.diag \
  --policy @cfg/policy.diag \
  --module-config storage=@cfg/storage.diag \
  --module-config lez_rln=@cfg/lez-rln.diag \
  --module-config rln=@cfg/rln.diag \
  --module-config membership_alloc=@cfg/membership-alloc.diag \
  --module-config delivery=@cfg/delivery.diag \
  --module-config blockchain=@cfg/blockchain.diag \
  --module-config openmetrics=@cfg/openmetrics.diag

# 2. Authorize the Testnet v0.4 release signing key for the exact package names.
#    (Pass --development here only if using a devnet key in a --development session.)
logosctl trust anchor add \
  --kid release-v04 \
  --key @release-v04.pub \
  logos.lez_rln logos.rln logos.membership_alloc logos.delivery logos.blockchain logos.openmetrics

logosctl trust show

# 3. Start logosd.
#    `storage` and `package_manager` reach `ready` immediately; the 6 configured
#    package-backed instances start cleanly in `unloaded` / `prerequisite-unavailable`
#    (D7) until their packages are installed below.
logosctl daemon start
logosctl module wait storage_module --instance storage --state ready
logosctl module wait logos_package_manager --instance package_manager --state ready

# 4. Browse the catalog and install the 6 signed .lgx packages with live progress:
logosctl catalog list
logosctl package inspect logos.delivery "$PKG_VER"

for pkg in logos.lez_rln logos.rln logos.membership_alloc logos.delivery logos.blockchain logos.openmetrics; do
  logosctl package install "$pkg" "$PKG_VER" --progress
done
```

As each package finishes verifying (SLH-DSA signature, manifest commitment, and BLAKE3 artifact hashes), the orchestrator **automatically recovers (`D7`)** each configured package-backed instance in dependency order (`lez_rln` -> `rln` -> `delivery`) without restarting `logosd`!

Verify overall node health and verified package provenance:

```sh
logosctl status
logosctl module ls
logosctl route ls
logosctl module summary delivery
```

Expected: `storage`, `package_manager`, `lez_rln`, `rln`, `membership_alloc`, `delivery`, `blockchain`, and `openmetrics` all appear in state `ready`, with `module summary` reporting each instance's verified package identity and signer fingerprint, and an active route from `rln` -> `lez_rln` (`delivery` -> `rln` opens lazily on the first RLN operation, and `openmetrics` -> `{blockchain, storage, delivery}` open lazily on the first scrape). On subsequent restarts (`logosctl daemon start --wait-ready`), all packages are already installed and every instance boots straight to `ready`.

An instance shown as `initialization-failed` has its reason in logosd's log (`<session>/logs/logosd.log` after `logosctl daemon start`), such as the configuration field the module refused; `logosctl` does not show the message. The line is `runtime: the initialization of <instance> failed: <code>: "<message>" (text from <instance>)`.

#### Optional: Launching Modules Dynamically at Runtime (`logosctl module create --package`)

If you prefer to leave optional modules like `openmetrics_module` or `membership_allocation_client_module` out of `daemon-config.diag`'s `modules` list and launch them on demand without restarting `logosd` (requires `"allow_runtime_pins": true` in `package_manager`):

```sh
# Install the package and create + start an instance live (Option 2 auto-grants enable logosctl call):
logosctl package install logos.membership_alloc "$PKG_VER" --progress
MAC_INST=$(logosctl --json module create membership_allocation_client_module \
  --package "logos.membership_alloc@$PKG_VER" | jq -r '.result.instance')
logosctl module start membership_allocation_client_module --instance "$MAC_INST"
logosctl module wait  membership_allocation_client_module --instance "$MAC_INST" --state ready

# Inspect or remove recorded runtime pins offline (with logosd stopped):
#   logosctl pin list
#   logosctl pin remove membership_allocation_client_module
```

---

## 5. Operator Path 2: Building, Packaging, and Seeding Your Own `.lgx` Packages

For self-built nodes, custom patches, or private devnets, you can produce your own signed `.lgx` packages and seed them into `storage_module` in three steps.

### 5.1 Generate a Signing Key

```sh
mkdir -p pkgs
lcn-pkg keygen --out:dev.key | tee dev.pub.txt
# dev.key is mode 0600; pass @dev.pub.txt to `logosctl trust anchor add --development`
```

### 5.2 Build & Pack Signed `.lgx` Archives

Choose whichever packaging workflow fits your setup:

#### Option A — One-Command Node Pack Helper (`logos-node-nim#pack-all`)

Package all node modules in one command using the pinned Nix builds from `logos-node-nim`:

```sh
nix run github:logos-co/logos-node-nim#pack-all -- \
  --key ./dev.key \
  --kid dev \
  --out ./pkgs
```

#### Option B — Manual `lcn-pkg pack` (or Nix LGX Bundler) per Module

If you built individual module outputs from source (see [Appendix A.1](#a1-building-all-7-modules-with-nix)), pack any module directly with `lcn-pkg pack`:

```sh
EXT=$( [ "$(uname -s)" = "Darwin" ] && echo dylib || echo so )
# The interface contracts, from the logos-sdk-common source (as in §4.1):
CONTRACTS=$(nix flake metadata --json github:logos-co/logos-sdk-common | jq -r .path)/logos_sdk_common/contracts

# Example 1: delivery_module (with lcn.metrics_source interface + configuration declaration)
lcn-pkg pack \
  --package:logos.delivery \
  --version:0.4.0 \
  --module:delivery_module \
  --binary:"out/delivery/lib/liblogos_delivery_module.$EXT" \
  --contract:out/delivery/delivery_module.cddl \
  --implements:"$CONTRACTS/lcn_metrics_source.cddl" \
  --config-decl:out/delivery/configuration-declaration.cbor \
  --permission:host-ambient \
  --kid:dev \
  --key:./dev.key \
  --out:pkgs/logos.delivery-0.4.0.lgx

# Example 2: blockchain_module (v3 primary + extends v2 and v1 + implements lcn.metrics_source)
lcn-pkg pack \
  --package:logos.blockchain \
  --version:0.4.0 \
  --module:blockchain_module \
  --binary:"out/blockchain/lib/liblogos_blockchain_module.$EXT" \
  --contract:out/blockchain/share/logos-blockchain-module/blockchain_module.lcnbd \
  --config-decl:cfg/blockchain-config-declaration.cbor \
  --permission:host-ambient \
  --kid:dev \
  --key:./dev.key \
  --out:pkgs/logos.blockchain-0.4.0.lgx
```

*(Because `blockchain_module.lcnbd` already carries its primary v3 contract, the extended v2 and v1 contracts, and the `lcn.metrics_source` interface, `lcn-pkg pack --contract:...lcnbd` extracts all four automatically!)*

Or stage reproducibly via the Nix LGX bundler and sign outside `/nix/store`:

```sh
nix bundle --bundler 'github:logos-co/logos-core-nim#lgx' \
  'github:dlipicar/logos-delivery/logos-core-module?dir=logos_module' \
  -o out/delivery-lgx
./out/delivery-lgx/bin/sign-lgx \
  --kid:dev \
  --key:./dev.key \
  --out:pkgs/logos.delivery-0.4.0.lgx
```

### 5.3 Uploading `.lgx` Packages & Catalog to `storage_module`

On a Storage seeder node (or on your node's own `storage` instance configured with `"files": {"import_roots": ["$PWD/pkgs"]}` in `cfg/storage.diag`), upload each `.lgx` file via `storage.upload_file`, build the canonical catalog with `lcn-pkg catalog-from`, and upload `catalog.cbor`:

```sh
# 1. Upload each signed .lgx file and capture its lcn.storage_fetch locator (in hex, as the response
#    gives it; the `cid` beside it is the CID's text, which a catalog does not take):
upload_lgx() {
  logosctl --json call storage_module upload_file path="$(realpath "$1")" | jq -r '.result.locator'
}

LOC_LEZ_RLN=$(upload_lgx pkgs/logos.lez_rln-0.4.0.lgx)
LOC_RLN=$(upload_lgx pkgs/logos.rln-0.4.0.lgx)
LOC_MAC=$(upload_lgx pkgs/logos.membership_alloc-0.4.0.lgx)
LOC_DELIVERY=$(upload_lgx pkgs/logos.delivery-0.4.0.lgx)
LOC_BLOCKCHAIN=$(upload_lgx pkgs/logos.blockchain-0.4.0.lgx)
LOC_OPENMETRICS=$(upload_lgx pkgs/logos.openmetrics-0.4.0.lgx)

# 2. Build canonical catalog.cbor directly from the .lgx manifests and Storage locators:
lcn-pkg catalog-from \
  --storage:main \
  --sequence:1 \
  --entry:"pkgs/logos.lez_rln-0.4.0.lgx=$LOC_LEZ_RLN" \
  --entry:"pkgs/logos.rln-0.4.0.lgx=$LOC_RLN" \
  --entry:"pkgs/logos.membership_alloc-0.4.0.lgx=$LOC_MAC" \
  --entry:"pkgs/logos.delivery-0.4.0.lgx=$LOC_DELIVERY" \
  --entry:"pkgs/logos.blockchain-0.4.0.lgx=$LOC_BLOCKCHAIN" \
  --entry:"pkgs/logos.openmetrics-0.4.0.lgx=$LOC_OPENMETRICS" \
  --out:pkgs/catalog.cbor | tee pkgs/catalog.txt

CATALOG_DIGEST=$(awk '/^digest:/ {print $2}' pkgs/catalog.txt)

# 3. Upload catalog.cbor itself to Storage and record its locator hex:
CATALOG_OBJECT=$(upload_lgx pkgs/catalog.cbor)

echo "CATALOG_OBJECT=$CATALOG_OBJECT"
echo "CATALOG_DIGEST=$CATALOG_DIGEST"
```

Plug `CATALOG_OBJECT`, `CATALOG_DIGEST`, and `@dev.pub.txt` (with `--development`) into [§4](#4-operator-path-1-installing-from-a-testnet--storage-catalog-standard-path) to install and run all 6 packages through `logos_package_manager`.

---

## 6. Upgrading Packaged Node Modules Safely (`logosctl package update` + `state_transfers`)

To upgrade a packaged node module (for example, `logos.delivery` from `0.4.0` to `0.4.1`) without losing persistent node keys, block stores, or RLN keystores:

Edit the session's configuration, not the `cfg/daemon-config.diag` you gave `logosctl init`: `init` assigned the Runtime's id and added the policy's rules and the module configurations to it, and `daemon config set` refuses a changed id. With `logosd` stopped:

```sh
logosctl daemon config get --format diag --out cfg/session.diag
# edit cfg/session.diag, then:
logosctl daemon config check @cfg/session.diag
logosctl daemon config set   @cfg/session.diag
```

1. **Point `package_manager.catalog` at the new catalog sequence (`N+1`)** (offline, as above: `object` and `digest`), and start `logosd`.
2. **Download and verify the new package version live:**

   ```sh
   logosctl package update logos.delivery 0.4.0 --to 0.4.1 --progress
   ```

   Per `RUN-0997`, the currently running `0.4.0` instance stays untouched and continues serving traffic until you explicitly replace it.
3. **Stop `logosd` cleanly:**

   ```sh
   logosctl daemon stop --wait
   ```

   Back up `state/` (`state/store` and `state/modules` together): a `move` takes no snapshot, so the backup is the rollback.
4. **Replace the instance in `cfg/session.diag` with a `state_transfers` move** ([DAEMON.md §11](DAEMON.md#11-state-protection), "Replacing an instance"):
   - Replace `"instance": "delivery"` (`version: "0.4.0"`) with `"instance": "delivery_041"` (`version: "0.4.1"`, `"state_assignment": "delivery_041"`), and name the new instance wherever the old one was: `ordering`, `orchestration.start`, `orchestration.preparations`, and the subjects and `providers` of the policy's rules. A rule or grant that names the old instance does not cover the new one.
   - A static entry is replaced the same way when its library, contract roots or configuration declaration changed. That is the bootstrap `storage` above all (its contract v2 does not extend v1): name its new instance in `package_manager.storage` too.
   - Keep a complete `provisioned_configuration` in the new entry: the transfer discards the old instance's value. If the value was staged with `logosctl config stage` since `init`, read it and write that one: `logosctl config get delivery` before the stop, or `logosctl state show delivery` now, while `logosd` is stopped. After the start of step 5 nobody can read it any more.
   - The transfer discards the old instance's permission settings too, and a grant that names its provider id ends with it. `logosctl state show delivery` prints both: after the start, set the new instance's with `logosctl permissions set` and issue the grant again.
   - Add a `state_transfers` entry moving persistent state atomically from the retired instance to the replacement:

     ```json
     "state_transfers": [
       {"from": "delivery", "to": "delivery_041", "mode": "move"}
     ]
     ```

   > **Always use `"mode": "move"`** for `blockchain`, `lez_rln`, `rln`, and `membership_alloc` so keystores, wallets, and node keys are never cloned across two instances.
5. **Apply offline, start, verify, and clean up:**

   ```sh
   logosctl daemon config set @cfg/session.diag
   logosctl daemon start --wait-ready
   logosctl module summary delivery_041

   # Once verified, remove the superseded package version:
   logosctl package remove logos.delivery 0.4.0
   ```

### 6.1 Moving a `blockchain` Instance of an Earlier Contract to v3

A consumer of contract v1 or v2 keeps working: the module still offers both as exact contract views, and `logosctl call blockchain_module METHOD --contract ROOT` reaches them. The instance does not move in place, though. Its record changes (v3's root as `primary_contract`, v1's and v2's under `extends`), and so does its configuration schema (v3, which adds the optional `metrics`): a value retained under another schema commitment is not eligible for startup, and a changed schema binding or record makes a new instance ([DEPLOYMENT.md §26](DEPLOYMENT.md#26-payload-modules)). So replace it, as above:

1. While `logosd` runs, read its value: `logosctl config get blockchain`. Write it, complete, to `cfg/blockchain.diag`. Every v2 value is a v3 value.
2. Stop `logosd` and back up `state/`.
3. In `cfg/session.diag`, replace `blockchain` with `blockchain_v3` (its own `state_assignment`, and the v3 package or, in Appendix A, the v3 record and configuration declaration), name it wherever `blockchain` was, and add `{"from": "blockchain", "to": "blockchain_v3", "mode": "move"}` to `state_transfers`. In `lcn_call`'s rule, put the scopes §4.2 writes for `blockchain_v3` (the instance is the script's third argument) in place of the old contract's. `publish-event` is on v3's root.
4. Set the configuration and its value, and start:

   ```sh
   logosctl daemon config set @cfg/session.diag
   logosctl daemon config module-config blockchain_v3 @cfg/blockchain.diag
   logosctl daemon start --wait-ready
   ```

The keys, the chain state and the spend records go with the state directory, so `spend_status` still answers for a request made before the move.

---

## 7. Interacting with Each Subsystem via `logosctl`

### 7.1 Storage (`storage_module`, v0.6.0)

Inspect the node, upload data via chunked upload, and read it back:

```sh
logosctl describe storage_module
logosctl call storage_module status
logosctl call storage_module peer_id
logosctl call storage_module space

# Upload a file in chunks (upload sessions stay bound to lcn_call while lcn_call runs):
printf 'hello logos storage\n' > hello.txt
SESSION=$(logosctl --json call storage_module upload_init filename=hello.txt mimetype=text/plain | jq -r '.result.session')
logosctl call storage_module upload_chunk session="$SESSION" data=@hello.txt
CID=$(logosctl --json call storage_module upload_finalize session="$SESSION" | jq -r '.result.cid')

# Verify presence and list stored manifests
logosctl call storage_module exists cid="$CID"
logosctl call storage_module manifests

# Download the stored object back (local)
DL=$(logosctl --json call storage_module download_init cid="$CID" local=true | jq -r '.result.session')
logosctl call storage_module download_chunk session="$DL"
```

#### Mix Private Downloads (v0.6.0)

When `mix.enabled: true` and `mix.dht_proxies` are configured in `cfg/storage.diag` (§3.1 says which proxies answer), pass `private=true` to route both the DHT manifest lookup and every block fetch over the Mix network:

```sh
# Private chunked download over Mix:
DL_PRIV=$(logosctl --json call storage_module download_init cid="$CID" private=true | jq -r '.result.session')
logosctl call storage_module download_chunk session="$DL_PRIV"

# Private download directly to an allowed files.export_roots path:
logosctl call storage_module download_to_file cid="$CID" path=/abs/export/hello.txt private=true
```

#### Storage Name Service — SNS (v0.6.0)

Publish mutable human-readable labels to the Storage DHT, resolve them by name key or `(peer_id, label)`, refresh records, and stop publishing. `name_publish` and `name_stop_publishing` are administrative: a rule that gives another module storage's data methods names them in `access.methods` and leaves these two out.

```sh
# Publish a label pointing to $CID and capture its SNS name key:
NAME_KEY=$(logosctl --json call storage_module name_publish label=my-site cid="$CID" | jq -r '.result.name_key')

# Validate a name key and resolve it from the DHT:
logosctl call storage_module name_is_key name_key="$NAME_KEY"
logosctl call storage_module name_resolve name_key="$NAME_KEY"

# Resolve a label published by a known peer ID:
PEER_ID=$(logosctl --json call storage_module peer_id | jq -r '.result.peer_id')
logosctl call storage_module name_resolve_key peer_id="$PEER_ID" label=my-site

# Re-advertise the DHT name record, or remove it so it is no longer republished:
logosctl call storage_module name_refresh name_key="$NAME_KEY"
logosctl call storage_module name_stop_publishing label=my-site
```

### 7.2 RLN Stack (`lez_rln_module`, `rln_module`, & `membership_allocation_client_module`)

Verify the LEZ wallet, check the RLN registry and payer balance, and inspect RLN memberships:

```sh
# 1. Check LEZ wallet readiness and payer address (fund this payer address to self-register a membership):
logosctl describe lez_rln_module
logosctl call lez_rln_module wallet_status
logosctl call lez_rln_module get_native_balance account_id=""
logosctl call lez_rln_module check_registry \
  config_account_id=fd322d32a46ddf57eece9db8d68e9b722262d1f770760fca63b8cb9e7775b971

# 2. Check RLN module memberships, registry parameters, and membership state:
logosctl describe rln_module
logosctl call rln_module get_memberships registry_id="$RLN_REGISTRY_ID"
logosctl call rln_module get_registry_parameters \
  registry_id="$RLN_REGISTRY_ID" \
  rln_identifier_hex="$RLN_RELAY_ID"
logosctl call rln_module get_membership_state \
  registry_id="$RLN_REGISTRY_ID" \
  rln_identifier_hex="$RLN_RELAY_ID"

# 3. Once the payer address holds sufficient balance, register a membership manually
#    (or set `"provision": true` in cfg/rln.diag and restart):
#    Subscribe to membership_state_changed first to watch pending -> active:
#      logosctl subscribe rln_module membership_state_changed --count 2 --for 120s
logosctl call rln_module register_membership \
  registry_id="$RLN_REGISTRY_ID" \
  rln_identifier_hex="$RLN_RELAY_ID" \
  options_json='[{"key":"rate_limit","value":"20"}]'
```

#### Sponsored RLN Membership Requests (`membership_allocation_client_module`)

Operators without LEZ funds can request a sponsored RLN membership from a Testnet v0.4 allocator over `/logos/paymaster/rln-membership/1.0.0` using `membership_allocation_client_module` (CDDL methods `membership_alloc.peer_id`, `membership_alloc.discover`, and `membership_alloc.request`):

```sh
# Inspect this node's persistent allocation libp2p peer ID (backed by allocation_node.key, mode 0600):
logosctl describe membership_allocation_client_module
logosctl call membership_allocation_client_module peer_id

# Discover allocators advertising the testnet RLN registry over libp2p service discovery:
# (a list is given in the whole request, as JSON):
logosctl call membership_allocation_client_module discover --request '{
  "config": "fd322d32a46ddf57eece9db8d68e9b722262d1f770760fca63b8cb9e7775b971",
  "auth_type": "none",
  "bootstrap_peers": ["/dns4/<allocator-bootstrap>/tcp/30303/p2p/<peerId>"]
}'

# Request a sponsored membership for your 32-byte RLN identity commitment:
logosctl call membership_allocation_client_module request \
  identity_commitment='<64-hex-identity-commitment>' \
  config=fd322d32a46ddf57eece9db8d68e9b722262d1f770760fca63b8cb9e7775b971 \
  rate=20 \
  auth_type=none \
  discover=true
```

> If `default_bootstrap_peers` is configured in `cfg/membership-alloc.diag`, `bootstrap_peers` may be omitted from `discover` and `request`. When an allocator requires an authorization vector, pass `auth_type` + `auth_payload` (or `auth_provider` + `auth_args_json` with a Capability Authority route to that auth provider).

### 7.3 Delivery (`delivery_module`)

`delivery_module` starts its inner networking stack asynchronously after `_MODULE_init`, so check `node_state` (or subscribe to `node_state_changed`) until it reaches `"running"`, and confirm `rln-mounted` (and `mix-rln-mounted` when Mix is enabled) are `"true"`:

```sh
logosctl describe delivery_module
logosctl call delivery_module node_state
logosctl call delivery_module version
logosctl call delivery_module connection_status
logosctl call delivery_module node_info field=rln-mounted
logosctl call delivery_module node_info field=mix-rln-mounted
logosctl call delivery_module node_info field=peer-id
logosctl call delivery_module node_info field=multiaddrs

# Messaging mode (default entry_layer): subscribe to a content topic and publish a message
# (RLN proof generated via rln_module; omit subscribe/send in kernel-only relay mode):
logosctl call delivery_module subscribe content_topic=/logos/1/demo/proto

# In another terminal, stream incoming messages:
#   logosctl --session-dir /tmp/logos-node subscribe delivery_module message_received --for 60s

printf 'hello logos delivery' > msg.bin
logosctl call delivery_module send content_topic=/logos/1/demo/proto payload=@msg.bin
```

### 7.4 Blockchain (`blockchain_module`) — Testnet v0.4 Workflows

#### Chain Info & Wallet State

```sh
logosctl describe blockchain_module
logosctl call blockchain_module node_info
logosctl call blockchain_module deployment_info
logosctl call blockchain_module time_info
logosctl call blockchain_module cryptarchia_info
logosctl call blockchain_module network_info
logosctl call blockchain_module known_addresses

# Wallet addresses, balance, and spendable notes:
ADDR=$(logosctl --json call blockchain_module known_addresses | jq -r '.result.addresses[0]')
logosctl call blockchain_module balance address="$ADDR"
logosctl call blockchain_module wallet_notes address="$ADDR"

# Stream live chain progress events:
logosctl subscribe blockchain_module chain_progress --count 3 --for 60s
```

#### PoW Mining & PoW Reward Claims

```sh
# Start / inspect / stop Testnet v0.4 PoW mining:
logosctl call blockchain_module pow_start_mining
logosctl call blockchain_module pow_status
logosctl call blockchain_module pow_claimable_rewards

# Claim accrued PoW rewards (omit claim_address to use the auto-claim target). request_id is 16 random
# bytes, in hex: keep it, since the same id never claims twice, and `spend_status` answers for it:
CLAIM_ID=$(openssl rand -hex 16)
logosctl call blockchain_module pow_claim request_id="$CLAIM_ID" claim_address="$ADDR"
logosctl call blockchain_module spend_status request_id="$CLAIM_ID"

logosctl call blockchain_module pow_stop_mining
```

`pow_start_mining` and `pow_stop_mining` toggle the running node only: a toggle lasts until the next start, a restart policy's included, and changes no configuration. `pow_status` reports the running state. For a lasting change, set `"pow": {"mining": true}` in the module's configuration.

A spend that reads `interrupted` in `spend_status` has an unknown outcome: the process ended, the call panicked, or its answer was lost. Read the chain before sending it again.

#### Leader Rewards (Block Production Vouchers)

```sh
# Inspect claimable leader vouchers and claim them (a new 16-byte request_id per claim):
logosctl call blockchain_module claimable_vouchers
LEADER_ID=$(openssl rand -hex 16)
logosctl call blockchain_module leader_claim request_id="$LEADER_ID"
```

#### Optional: Blend Core Node Participation

> **Warning: joining locks the stake, and nothing can withdraw it with the library this module runs.** `blend_withdraw` fails (it answers `library-error`), and the library's HTTP API, whose `POST /sdp/withdrawal` was the other way out, is never started (the module's README, "The library's limits at 0.4.0"; `ISSUES.md` 217). Do not join unless the stake may stay locked until the module moves to a library version that fixes this.

Ensure UDP port `3400` (`blend.port`) is reachable from the internet and your Blend ZK key holds a note meeting `blend_requirements`:

```sh
# Check Blend stake requirements first; this locks nothing:
logosctl call blockchain_module blend_requirements
```

Only if the stake may stay locked (the warning above), join as a core node and inspect status and rewards:

```sh
JOIN_ID=$(openssl rand -hex 16)
logosctl call blockchain_module blend_join_as_core_node \
  request_id="$JOIN_ID" \
  locator=/ip4/<public-ip>/udp/3400/quic-v1
logosctl call blockchain_module blend_status
logosctl call blockchain_module blend_rewards
```

### 7.5 Metrics & Prometheus (`openmetrics_module`)

Verify `openmetrics_module` via `logosctl` and HTTP loopback:

```sh
# Inspect configured scrape targets and run an on-demand scrape over logosctl:
logosctl describe openmetrics_module
logosctl call openmetrics_module get_info
logosctl call openmetrics_module scrape

# Check the local HTTP health and OpenMetrics 1.0.0 scrape endpoints:
curl -fsS http://127.0.0.1:9464/health
curl -fsS http://127.0.0.1:9464/metrics | head -n 40
```

Every scraped time series carries an authoritative `module="blockchain"`, `module="storage"`, or `module="delivery"` label injected by `openmetrics_module`.

#### Prometheus `scrape_configs` Snippet

Point a local Prometheus server (or Prometheus Agent / Alloy / VictoriaMetrics) at `127.0.0.1:9464`:

```yaml
scrape_configs:
  - job_name: logos-node
    metrics_path: /metrics
    scrape_interval: 15s
    scrape_timeout: 10s
    static_configs:
      - targets: ["127.0.0.1:9464"]
```

> **Firewall reminder:** Do **not** open `9464/tcp` on your public interface or bind `listen_host: "0.0.0.0"` without explicit host firewall rules, VPN isolation, or an authenticated TLS reverse proxy.

---

## 8. Day-2 Operations & Security Notes

### Clean Shutdown

```sh
logosctl daemon stop --wait
```

Because `daemon-config.diag` configures W3-S `orchestration.preparations` for `storage`, `delivery`, and `openmetrics`, `logosd`'s orchestrator cleanly invokes each module's `stop` method before shutting down Module Hosts.

### Running Persistently Under a Service Manager

`logosctl daemon start` is intended for interactive login sessions and does not supervise `logosd` across logouts or crashes. For an always-on node, install the service unit from `contrib/` (running under your own non-root user):

- **Linux (systemd user unit):** `contrib/systemd/logosd.service` (`journalctl --user -u logosd`)
- **macOS (launchd user agent):** `contrib/launchd/org.logos-core.logosd.plist` (`~/Library/Logs/logosd.log`)

Both units use a 90 s stop timeout, which comfortably exceeds the node's `shutdown_grace_ms` (20 s).

### State, Backups, and Purging

- Persistent state lives under `$LOGOSCTL_SESSION_DIR/state/modules/{storage,pm-state,lez_rln,rln,membership_alloc,delivery,blockchain,openmetrics}/` (directories `0700`, key files `0600`).
- **Always stop `logosd` before backing up `$LOGOSCTL_SESSION_DIR/state/`.**
- Sensitive key material lives in `blockchain/keystore.yaml`, `lez_rln/wallet-home/`, `rln/` (keystore + `rln_autounlock.secret`), `membership_alloc/allocation_node.key`, `delivery/node.key`, and `storage/key`; keep the session on an encrypted volume if disk-level confidentiality is required.
- Inspect or purge state of retired instances offline, and see what the store holds of the live ones (configuration values, permission settings, provider ids):

  ```sh
  logosctl state show [instance]
  logosctl state list
  logosctl state purge <retired-instance> --yes
  ```

### Important Operational Caveats

- **Single instance per process:** `lez_rln_module`, `rln_module`, `membership_allocation_client_module`, `delivery_module`, `blockchain_module`, and `openmetrics_module` must always run with `placement: "process"` (`strategy: "package"` or `hosted_dynamic`), never `direct_dynamic`.
- **RLN keystore custody:** By default `rln_module` auto-unlocks its keystore using `rln_autounlock.secret` (mode `0600`) inside its state directory. To use an operator-supplied password instead, provision the keystore with a custom password and unlock it after each restart via `logosctl call rln_module unlock_keystore password=@pw.txt` (marked field — must be passed via `@FILE` or `@-`).
- **No blockchain HTTP API:** `blockchain_module` never starts the library's HTTP API, which has no authentication, and there is no switch: no configuration member, environment variable or call starts it. The node has no TCP listener. What only that API offered, such as the Blend withdrawal (§7.4), is not available (see [DEPLOYMENT.md §26](DEPLOYMENT.md#26-payload-modules)).
- **Blockchain Tokio threads:** By default `blockchain_module` starts one Tokio worker per CPU core. To cap workers, pass `"module_host_env": ["TOKIO_WORKER_THREADS"]` in `daemon-config.diag`'s `runtime` section and set `TOKIO_WORKER_THREADS` in `logosd`'s environment. Never pass any of the 24 blockchain config env vars or `LOGOS_RLN_DISABLE_AUTO_UNLOCK` in `module_host_env`.
- **OpenMetrics port exposure:** Never expose `openmetrics_module`'s port (`9464/tcp`) publicly without firewall/VPN/auth controls; keep `listen_host: "127.0.0.1"`.

---

## Appendix A: Direct Static Nix-Store Deployment (Unpackaged)

Operators who manage every module revision strictly via Nix flakes (without `logos_package_manager` or `.lgx` packages) can pin all seven shared libraries directly in `daemon-config.diag` using `"strategy": "hosted_dynamic"`.

### A.1 Building All 7 Modules with Nix

```sh
# 1. Daemon, CLI shell, Module Host, and SDK tools
nix build 'github:logos-co/logosd-nim#logosctl' -o out/logosctl
nix build 'github:logos-co/logos-sdk-common#lcn-common' -o out/lcn-common
export PATH="$PWD/out/logosctl/bin:$PWD/out/lcn-common/bin:$PATH"

# 2. All 7 Testnet v0.4 node modules
nix build 'github:dlipicar/logos-storage-nim/logos-core-module?dir=logos_module' -o out/storage
nix build 'github:dlipicar/logos-rln-modules/logos-core-module?dir=logos-lez-rln-module/logos_module' -o out/lez-rln
nix build 'github:dlipicar/logos-rln-modules/logos-core-module?dir=logos-rln-module/logos_module' -o out/rln
nix build 'github:dlipicar/logos-membership-allocation-client-module/logos-core-module?dir=logos_module' -o out/membership-alloc
nix build 'github:dlipicar/logos-delivery/logos-core-module?dir=logos_module' -o out/delivery
nix build 'github:dlipicar/logos-blockchain/lcn/blockchain-module#blockchain-module' -o out/blockchain
nix build 'github:dlipicar/openmetrics-module/logos-core-module?dir=logos_module' -o out/openmetrics
```

#### Optional: Single-Flake Composition

To pin all seven components in one `flake.nix` and build them with a single `nix build`:

```nix
{
  description = "Logos Testnet v0.4 node (logosd + 7 static hosted modules)";

  inputs = {
    logosd-nim.url = "github:logos-co/logosd-nim";
    logos-sdk-common.follows = "logosd-nim/logos-sdk-common";
    logos-sdk-nim.follows = "logosd-nim/logos-sdk-nim";
    logos-core-nim.follows = "logosd-nim/logos-core-nim";
    logos-sdk-rust = {
      url = "github:logos-co/logos-sdk-rust";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
      inputs.logosd-nim.follows = "logosd-nim";
    };
    logos-sdk-cpp = {
      url = "github:logos-co/logos-sdk-cpp";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
      inputs.logosd-nim.follows = "logosd-nim";
    };
    nixpkgs.follows = "logos-sdk-common/nixpkgs";

    logos-storage = {
      url = "github:dlipicar/logos-storage-nim/logos-core-module?dir=logos_module";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
    };
    logos-lez-rln = {
      url = "github:dlipicar/logos-rln-modules/logos-core-module?dir=logos-lez-rln-module/logos_module";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
      inputs.logos-sdk-rust.follows = "logos-sdk-rust";
    };
    logos-rln = {
      url = "github:dlipicar/logos-rln-modules/logos-core-module?dir=logos-rln-module/logos_module";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
      inputs.logos-sdk-rust.follows = "logos-sdk-rust";
    };
    logos-membership-alloc = {
      url = "github:dlipicar/logos-membership-allocation-client-module/logos-core-module?dir=logos_module";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
      inputs.logos-core-nim.follows = "logos-core-nim";
      inputs.logosd-nim.follows = "logosd-nim";
      inputs.logos-sdk-rust.follows = "logos-sdk-rust";
    };
    logos-delivery = {
      url = "github:dlipicar/logos-delivery/logos-core-module?dir=logos_module";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
    };
    logos-blockchain = {
      url = "github:dlipicar/logos-blockchain/lcn/blockchain-module";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
      inputs.logos-core-nim.follows = "logos-core-nim";
      inputs.logosd-nim.follows = "logosd-nim";
      inputs.logos-sdk-rust.follows = "logos-sdk-rust";
    };
    logos-openmetrics = {
      url = "github:dlipicar/openmetrics-module/logos-core-module?dir=logos_module";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
      inputs.logos-core-nim.follows = "logos-core-nim";
      inputs.logosd-nim.follows = "logosd-nim";
      inputs.logos-sdk-cpp.follows = "logos-sdk-cpp";
    };
  };

  outputs = {
    self,
    nixpkgs,
    logosd-nim,
    logos-sdk-common,
    logos-storage,
    logos-lez-rln,
    logos-rln,
    logos-membership-alloc,
    logos-delivery,
    logos-blockchain,
    logos-openmetrics,
    ...
  }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
    in {
      packages = forAll (system: pkgs: {
        default = pkgs.symlinkJoin {
          name = "logos-node-bundle";
          paths = [
            logosd-nim.packages.${system}.logosctl
            logos-sdk-common.packages.${system}.lcn-common
          ];
          postBuild = ''
            ln -s ${logos-storage.packages.${system}.storage-module}                                   $out/storage
            ln -s ${logos-lez-rln.packages.${system}.lez-rln-module}                                   $out/lez-rln
            ln -s ${logos-rln.packages.${system}.rln-module}                                           $out/rln
            ln -s ${logos-membership-alloc.packages.${system}.membership-allocation-client-module}     $out/membership-alloc
            ln -s ${logos-delivery.packages.${system}.delivery-module}                                 $out/delivery
            ln -s ${logos-blockchain.packages.${system}.blockchain-module}                             $out/blockchain
            ln -s ${logos-openmetrics.packages.${system}.openmetrics-module}                           $out/openmetrics
          '';
        };
      });
    };
}
```

### A.2 Extracting Hashes, Contract Roots, and Configuration Declarations

Note that `blockchain_module` declares `primary_contract` (v3), **`extends` (v1 and v2)**, and `implements` (`lcn.metrics_source`). The Runtime compares the sets exactly, so with one missing the start ends `initialization-failed`. `lcn_python` is the function of [§2.2](#22-building-the-bootstrap-binaries-with-nix):

```sh
EXT=$( [ "$(uname -s)" = "Darwin" ] && echo dylib || echo so )

STORAGE_LIB=$(realpath "out/storage/lib/liblogos_storage_module.$EXT")
LEZ_RLN_LIB=$(realpath "out/lez-rln/lib/liblogos_lez_rln_module.$EXT")
RLN_LIB=$(realpath "out/rln/lib/liblogos_rln_module.$EXT")
MAC_LIB=$(realpath "out/membership-alloc/lib/liblogos_membership_allocation_client_module.$EXT")
DELIVERY_LIB=$(realpath "out/delivery/lib/liblogos_delivery_module.$EXT")
BLOCKCHAIN_LIB=$(realpath "out/blockchain/lib/liblogos_blockchain_module.$EXT")
OPENMETRICS_LIB=$(realpath "out/openmetrics/lib/liblogos_openmetrics_module.$EXT")

STORAGE_HASH=$(nix run nixpkgs#b3sum -- --no-names "$STORAGE_LIB")
LEZ_RLN_HASH=$(nix run nixpkgs#b3sum -- --no-names "$LEZ_RLN_LIB")
RLN_HASH=$(nix run nixpkgs#b3sum -- --no-names "$RLN_LIB")
MAC_HASH=$(nix run nixpkgs#b3sum -- --no-names "$MAC_LIB")
DELIVERY_HASH=$(nix run nixpkgs#b3sum -- --no-names "$DELIVERY_LIB")
BLOCKCHAIN_HASH=$(nix run nixpkgs#b3sum -- --no-names "$BLOCKCHAIN_LIB")
OPENMETRICS_HASH=$(nix run nixpkgs#b3sum -- --no-names "$OPENMETRICS_LIB")

mkdir -p cfg/desc
# The interface contracts the two modules implement, from the logos-sdk-common source:
CONTRACTS=$(nix flake metadata --json github:logos-co/logos-sdk-common | jq -r .path)/logos_sdk_common/contracts
./out/lcn-common/bin/lcn-common describe --out:cfg/desc \
  --interface:"$CONTRACTS/lcn_storage_fetch.cddl" \
  --interface:"$CONTRACTS/lcn_metrics_source.cddl" \
  out/storage/storage_module.cddl
./out/lcn-common/bin/lcn-common describe --out:cfg/desc \
  --interface:"$CONTRACTS/lcn_metrics_source.cddl" \
  out/delivery/delivery_module.cddl

# The package holds the contract roots, the policy classes and the descriptor (from contract v3 on; §4.1's note):
BC_SHARE=out/blockchain/share/logos-blockchain-module
BC_DESC=$BC_SHARE/blockchain_module.lcnbd

lcn_python - <<'PY' > cfg/roots.env
import cbor2, pathlib

def load(p):
    return cbor2.load(open(p, "rb"))

storage_desc     = load("cfg/desc/storage_module.lcnbd")
lez_rln_desc     = load("out/lez-rln/lez_rln_module.lcnbd")
rln_desc         = load("out/rln/rln_module.lcnbd")
mac_desc         = load("out/membership-alloc/membership_allocation_client_module.lcnbd")
delivery_desc    = load("cfg/desc/delivery_module.lcnbd")
bc_desc          = load("out/blockchain/share/logos-blockchain-module/blockchain_module.lcnbd")
openmetrics_desc = load("out/openmetrics/openmetrics_module.lcnbd")

storage_root        = storage_desc["documents"][0]["root"].hex()
storage_fetch_root  = "09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429"
metrics_source_root = "3ada1c27f23d15cce47a06364185cf528b5131f94025a5ba4e66434b4b381cd3"
lez_rln_root        = lez_rln_desc["documents"][0]["root"].hex()
rln_root            = rln_desc["documents"][0]["root"].hex()
mac_root            = mac_desc["documents"][0]["root"].hex()
delivery_root       = delivery_desc["documents"][0]["root"].hex()
bc_roots            = dict(l.split() for l in open("out/blockchain/share/logos-blockchain-module/contracts/roots"))
bc_v3_root, bc_v2_root, bc_v1_root = (bc_roots[v] for v in ("v3", "v2", "v1"))
assert bc_v3_root == bc_desc["documents"][0]["root"].hex()
assert {bc_v2_root, bc_v1_root} == {d["root"].hex() for d in bc_desc["documents"] if d["place"] == "extends"}
openmetrics_root    = openmetrics_desc["documents"][0]["root"].hex()

storage_cfg_decl     = pathlib.Path("out/storage/configuration-declaration.cbor").read_bytes().hex()
lez_rln_cfg_decl     = pathlib.Path("out/lez-rln/configuration-declaration.cbor").read_bytes().hex()
rln_cfg_decl         = pathlib.Path("out/rln/configuration-declaration.cbor").read_bytes().hex()
mac_cfg_decl         = pathlib.Path("out/membership-alloc/configuration-declaration.cbor").read_bytes().hex()
delivery_cfg_decl    = pathlib.Path("out/delivery/configuration-declaration.cbor").read_bytes().hex()
openmetrics_cfg_decl = pathlib.Path("out/openmetrics/configuration-declaration.cbor").read_bytes().hex()

# Build deterministic CBOR lcn.configuration_declaration for blockchain_config.cddl:
bc_cfg_doc  = pathlib.Path("out/blockchain/share/logos-blockchain-module/blockchain_config.cddl").read_text("utf-8")
bc_cfg_meta = bc_desc["configuration"]
bc_cfg_root = bc_cfg_meta["document"]["root"]
bc_cfg_sub  = next(
    d["subtree"] for d in bc_cfg_meta["document"]["declarations"]
    if d["name"] == bc_cfg_meta["root"]
)
bc_cfg_decl_bytes = cbor2.dumps({
    "schema": {
        "document": bc_cfg_doc,
        "root": bc_cfg_meta["root"],
        "schema_commitment": {
            "commitment_model": "logos.commitment-model.2026-10",
            "hash_profile": "logos.hash-profile.2026-08.choice-index",
            "hash_suite": "logos.hash-suite.blake3-256",
            "schema_root": bc_cfg_root,
            "schema_subtree_root": bc_cfg_sub,
        },
    }
}, canonical=True)
pathlib.Path("cfg/blockchain-config-declaration.cbor").write_bytes(bc_cfg_decl_bytes)
bc_cfg_decl = bc_cfg_decl_bytes.hex()

for k, v in [
    ("STORAGE_ROOT", storage_root),
    ("STORAGE_FETCH_ROOT", storage_fetch_root),
    ("METRICS_SOURCE_ROOT", metrics_source_root),
    ("LEZ_RLN_ROOT", lez_rln_root),
    ("RLN_ROOT", rln_root),
    ("MAC_ROOT", mac_root),
    ("DELIVERY_ROOT", delivery_root),
    ("BC_V3_ROOT", bc_v3_root),
    ("BC_V2_ROOT", bc_v2_root),
    ("BC_V1_ROOT", bc_v1_root),
    ("OPENMETRICS_ROOT", openmetrics_root),
    ("STORAGE_CFG_DECL", storage_cfg_decl),
    ("LEZ_RLN_CFG_DECL", lez_rln_cfg_decl),
    ("RLN_CFG_DECL", rln_cfg_decl),
    ("MAC_CFG_DECL", mac_cfg_decl),
    ("DELIVERY_CFG_DECL", delivery_cfg_decl),
    ("BC_CFG_DECL", bc_cfg_decl),
    ("OPENMETRICS_CFG_DECL", openmetrics_cfg_decl),
]:
    print(f"{k}={v}")
PY

. ./cfg/roots.env
```

### A.3 Static `cfg/daemon-config-static.diag`

Replace the `package_manager` and `"strategy": "package"` entries from [§4.1](#41-bootstrap-storage-metadata--cfgdaemon-configdiag) with explicit `"strategy": "hosted_dynamic"` entries (keeping the same `cfg/blockchain-scopes.diag` and `cfg/policy.diag` from [§4.2](#42-capability-authority-policy-cfgpolicydiag), written with the variables above, and the same `cfg/*.diag` module configs from [§3](#3-writing-the-module-configuration-files)):

```sh
cat > cfg/daemon-config-static.diag <<EOF
{
  "format": "logos-core-nim.daemon-config.v1",
  "runtime": {
    "runtime_instance_id": "assigned-by-init",
    "stop_deadline_ms": 15000,
    "shutdown_grace_ms": 20000
  },
  "transport": {
    "write_stall_timeout_ms": 10000
  },
  "policy": {
    "kind": "capability-authority",
    "source": "logos-node",
    "recovery": true,
    "rules": []
  },
  "modules": [
    {
      "instance": "storage",
      "module": "storage_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "storage_module",
          "local_path": "$STORAGE_LIB",
          "hash": h'$STORAGE_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$STORAGE_ROOT'
      },
      "implements": [
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$STORAGE_FETCH_ROOT'
        },
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$METRICS_SOURCE_ROOT'
        }
      ],
      "state_assignment": "storage",
      "configuration": h'$STORAGE_CFG_DECL'
    },
    {
      "instance": "lez_rln",
      "module": "lez_rln_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "lez_rln_module",
          "local_path": "$LEZ_RLN_LIB",
          "hash": h'$LEZ_RLN_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$LEZ_RLN_ROOT'
      },
      "state_assignment": "lez_rln",
      "configuration": h'$LEZ_RLN_CFG_DECL'
    },
    {
      "instance": "rln",
      "module": "rln_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "rln_module",
          "local_path": "$RLN_LIB",
          "hash": h'$RLN_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$RLN_ROOT'
      },
      "state_assignment": "rln",
      "configuration": h'$RLN_CFG_DECL'
    },
    {
      "instance": "membership_alloc",
      "module": "membership_allocation_client_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "membership_allocation_client_module",
          "local_path": "$MAC_LIB",
          "hash": h'$MAC_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$MAC_ROOT'
      },
      "state_assignment": "membership_alloc",
      "configuration": h'$MAC_CFG_DECL'
    },
    {
      "instance": "delivery",
      "module": "delivery_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "delivery_module",
          "local_path": "$DELIVERY_LIB",
          "hash": h'$DELIVERY_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$DELIVERY_ROOT'
      },
      "implements": [
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$METRICS_SOURCE_ROOT'
        }
      ],
      "state_assignment": "delivery",
      "configuration": h'$DELIVERY_CFG_DECL'
    },
    {
      "instance": "blockchain",
      "module": "blockchain_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "blockchain_module",
          "local_path": "$BLOCKCHAIN_LIB",
          "hash": h'$BLOCKCHAIN_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$BC_V3_ROOT'
      },
      "extends": [
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$BC_V1_ROOT'
        },
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$BC_V2_ROOT'
        }
      ],
      "implements": [
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$METRICS_SOURCE_ROOT'
        }
      ],
      "state_assignment": "blockchain",
      "configuration": h'$BC_CFG_DECL'
    },
    {
      "instance": "openmetrics",
      "module": "openmetrics_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "openmetrics_module",
          "local_path": "$OPENMETRICS_LIB",
          "hash": h'$OPENMETRICS_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$OPENMETRICS_ROOT'
      },
      "state_assignment": "openmetrics",
      "configuration": h'$OPENMETRICS_CFG_DECL'
    }
  ],
  "ordering": [
    {"prerequisite": "lez_rln", "dependent": "rln"},
    {"prerequisite": "rln", "dependent": "delivery"}
  ],
  "orchestration": {
    "start": ["storage", "lez_rln", "rln", "membership_alloc", "delivery", "blockchain", "openmetrics"],
    "preparations": [
      {
        "instance": "storage",
        "method": "stop",
        "deadline_ms": 15000,
        "undo": {"method": "start", "deadline_ms": 15000}
      },
      {
        "instance": "delivery",
        "method": "stop",
        "deadline_ms": 15000,
        "undo": {"method": "start", "deadline_ms": 15000}
      },
      {
        "instance": "openmetrics",
        "method": "stop",
        "deadline_ms": 5000,
        "undo": {"method": "start", "deadline_ms": 5000}
      }
    ],
    "restart": {
      "kind": "backoff",
      "initial_delay_ms": 1000,
      "max_delay_ms": 30000,
      "multiplier": 2,
      "stable_ms": 60000
    }
  }
}
EOF

export LOGOSCTL_SESSION_DIR=/tmp/logos-node-static
logosctl init \
  --config @cfg/daemon-config-static.diag \
  --policy @cfg/policy.diag \
  --module-config storage=@cfg/storage.diag \
  --module-config lez_rln=@cfg/lez-rln.diag \
  --module-config rln=@cfg/rln.diag \
  --module-config membership_alloc=@cfg/membership-alloc.diag \
  --module-config delivery=@cfg/delivery.diag \
  --module-config blockchain=@cfg/blockchain.diag \
  --module-config openmetrics=@cfg/openmetrics.diag

logosctl daemon start --wait-ready
```

To upgrade an unpackaged module library to a new Nix artifact hash while preserving its state, follow the same replacement + `state_transfers` (`"mode": "move"`) workflow described in [§6](#6-upgrading-packaged-node-modules-safely-logosctl-package-update--state_transfers) and [DAEMON.md §11](DAEMON.md#11-state-protection).
