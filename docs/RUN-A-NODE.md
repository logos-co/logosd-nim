# Running a Logos Node (Testnet v0.4: Storage + Delivery + RLN + Blockchain + OpenMetrics)

This guide walks through building and running a full **Testnet v0.4** Logos node—combining **Storage** (`storage_module`), **LEZ RLN** (`lez_rln_module`), **RLN** (`rln_module`), **Membership Allocation Client** (`membership_allocation_client_module`), **Delivery** (`delivery_module`), **Blockchain** (`blockchain_module`), and **OpenMetrics** (`openmetrics_module`)—under a single `logosd` Runtime managed with `logosctl`. Every component is built reproducibly with Nix.

- **Want a one-command local devnet first?** Jump to [§2.1 One-Command Local Devnet Launcher (`logos-node-nim`)](#21-one-command-local-devnet-launcher-logos-node-nim) (`nix run github:logos-co/logos-node-nim`).
- **Want signed LGX package management (`N-6b`) instead of explicit Nix artifact paths?** See [§8 Packaged-Node Workflow (`N-6b`)](#8-packaged-node-workflow-n-6b-package-manager--signed-lgx-packages).
- For a general introduction to `logosd`, `logosctl`, and custom modules, start with [TUTORIAL.md](TUTORIAL.md). For architecture, wire formats, and operational details, see [DAEMON.md](DAEMON.md) and [DEPLOYMENT.md](DEPLOYMENT.md).

---

## 1. Architecture Overview

All seven node modules run as **`hosted_dynamic`** (`placement: "process"`) instances, each in its own `logos-module-host` process managed by `logosd`:

| Instance | Module | SDK | Contract / Interfaces | Persistent State (`<session>/state/modules/...`) |
|---|---|---|---|---|
| `storage` | `storage_module` | `logos-sdk-nim` | `storage_module.cddl` + implements `lcn.storage_fetch` & `lcn.metrics_source` | `storage/` (`key`, `mix-identity`, block store) |
| `lez_rln` | `lez_rln_module` | `logos-sdk-rust` | `lez_rln_module.cddl` (LEZ RLN registry & payer wallet) | `lez_rln/` (`wallet-home/`) |
| `rln` | `rln_module` | `logos-sdk-rust` | `rln_module.cddl` (RLN keystore, memberships, proofs) | `rln/` (sealed keystore, `rln_autounlock.secret`, nullifier log) |
| `membership_alloc` | `membership_allocation_client_module` | `logos-sdk-rust` | `membership_allocation_client_module.cddl` (sponsored RLN allocation client) | `membership_alloc/` (`allocation_node.key`, mode `0600`) |
| `delivery` | `delivery_module` | `logos-sdk-nim` | `delivery_module.cddl` (Messaging / Waku + Mix) + implements `lcn.metrics_source` | `delivery/` (`node.key`, `data/`) |
| `blockchain` | `blockchain_module` | `logos-sdk-rust` | `blockchain_module.cddl` (v2) + extends `v1.cddl` + implements `lcn.metrics_source` | `blockchain/` (`keystore.yaml`, `node/`, `prover/`, `run/`, `spends.cbor`) |
| `openmetrics` | `openmetrics_module` | `logos-sdk-cpp` | `openmetrics_module.cddl` (consumes `lcn.metrics_source`, serves `/metrics` & `/health`) | `openmetrics/` |

### 1.1 Inter-Module Route Topology

`delivery_module` is built without an embedded zerokit/on-chain RLN engine; it delegates all RLN proof generation, validation, and quota checks over Runtime routes. `membership_allocation_client_module` sits alongside `rln_module` and `lez_rln_module` so operators can request sponsored RLN memberships over libp2p without holding LEZ funds. `openmetrics_module` scrapes `blockchain`, `storage`, and `delivery` exclusively over least-privilege `lcn.metrics_source` Runtime routes:

```text
delivery_module  ──(Runtime route)──▶  rln_module  ──(Runtime route)──▶  lez_rln_module  ──▶  LEZ sequencer

membership_allocation_client_module  ──(libp2p /logos/paymaster/rln-membership/1.0.0)──▶  RLN allocator

openmetrics_module  ──(lcn.metrics_source routes only)──▶  {blockchain, storage, delivery}
        │
        └──▶  http://127.0.0.1:9464/{health,metrics}  (Prometheus scrape endpoint)
```

- Because every module runs `hosted_dynamic`, **no storage chunks, RLN secrets/proofs, delivery messages, blockchain wallet/chain payloads, or scraped metrics pass through `logosd`**.
- `logosctl call` and `logosctl subscribe` communicate directly with each module's host through the lazily started `lcn_call` Module Host.

### 1.2 Testnet v0.4 Ports & Firewall

When running on **Testnet v0.4**, allow inbound P2P traffic only on the public protocol ports and keep the OpenMetrics endpoint private:

| Port | Protocol | Component | Exposure | Notes |
|---|---|---|---|---|
| `3000` | UDP (QUIC) | `blockchain_module` (`network.port`) | Public | Blockchain consensus & P2P gossip (QUIC) |
| `3400` | UDP (QUIC) | `blockchain_module` (`blend.port`) | Public | Blend mixnet transport (required for Blend core node; must differ from `network.port`) |
| `9000` | UDP | `delivery_module` (`discv5_udp_port`) | Public | Delivery Node Discovery v5 (`discv5: true`) |
| `30303` | TCP + UDP | `delivery_module` (`tcp_port` + QUIC) | Public | Delivery libp2p relay / messaging transport |
| `9464` | TCP | `openmetrics_module` (`port`) | **Private (`127.0.0.1` only)** | OpenMetrics `/metrics` & `/health`; never expose publicly without firewall / VPN / auth proxy |

> **Storage P2P port:** If joining a live Storage network, also open the fixed TCP/UDP `network.listen_port` you configure in `cfg/storage.diag` (for example, `8070`).

---

## 2. Quick-Start Launcher & Building Everything with Nix

Supported systems: `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.

### 2.1 One-Command Local Devnet Launcher (`logos-node-nim`)

To boot a self-contained local 5-module Logos devnet (`storage`, `lez_rln`, `rln`, `delivery`, `blockchain`) on loopback with zero manual configuration:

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

For full **Testnet v0.4** customization (custom configs, `membership_allocation_client_module`, `openmetrics_module`, kernel-only relay mode, Blend core node, or signed LGX packages), follow the full build and configuration walkthrough below.

### 2.2 Building All Components with Nix

Create a working directory and build every component with `--out-link` (`-o`) so each output stays pinned as a Nix GC root:

```sh
mkdir -p ~/logos-node/out ~/logos-node/cfg && cd ~/logos-node

# 1. Daemon, CLI shell, Module Host, and companion lcn_call / Package Manager libraries
nix build 'github:logos-co/logosd-nim#logosctl' -o out/logosctl

# 2. Language-neutral SDK tools (for reading schema roots & building config declarations)
nix build 'github:logos-co/logos-sdk-common#lcn-common' -o out/lcn-common

# 3. Storage module (liblogos_storage_module + configuration-declaration.cbor)
nix build 'github:dlipicar/logos-storage-nim/logos-core-module?dir=logos_module' -o out/storage

# 4. LEZ RLN registry & wallet module (liblogos_lez_rln_module + configuration-declaration.cbor + .lcnbd)
nix build 'github:dlipicar/logos-rln-modules/logos-core-module?dir=logos-lez-rln-module/logos_module' -o out/lez-rln

# 5. RLN membership & prover/verifier module (liblogos_rln_module + configuration-declaration.cbor + .lcnbd)
nix build 'github:dlipicar/logos-rln-modules/logos-core-module?dir=logos-rln-module/logos_module' -o out/rln

# 6. Membership Allocation Client module (logos-sdk-rust: liblogos_membership_allocation_client_module + .lcnbd)
nix build 'github:dlipicar/logos-membership-allocation-client-module/logos-core-module?dir=logos_module' -o out/membership-alloc

# 7. Delivery module (liblogos_delivery_module + configuration-declaration.cbor)
nix build 'github:dlipicar/logos-delivery/logos-core-module?dir=logos_module' -o out/delivery

# 8. Blockchain module (liblogos_blockchain_module + CDDL + .lcnbd)
#    Note: the root default package of logos-blockchain is logos-blockchain-c, so select #blockchain-module.
nix build 'github:dlipicar/logos-blockchain/lcn/blockchain-module#blockchain-module' -o out/blockchain

# 9. OpenMetrics exporter module (logos-sdk-cpp: liblogos_openmetrics_module + configuration-declaration.cbor + .lcnbd)
nix build 'github:dlipicar/openmetrics-module/logos-core-module?dir=logos_module' -o out/openmetrics

export PATH="$PWD/out/logosctl/bin:$PATH"
```

> **macOS note:** Keep the `out/*` symlinks (or a Nix profile) while the session exists. Rebuilding a module library on macOS produces different bytes and therefore a different BLAKE3-256 hash than the one pinned in `daemon-config.cbor` ([DEPLOYMENT.md §22](DEPLOYMENT.md#22-builds)).

### 2.3 Optional: Single-Flake Composition

To pin all Testnet v0.4 node components in one `flake.nix` and build them with a single `nix build`:

```nix
{
  description = "Logos Testnet v0.4 node (logosd + 7 hosted modules)";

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

---

## 3. Extracting Hashes, Contract Roots, and Configuration Declarations

Each module entry in `daemon-config.diag` pins:
1. Its shared library's absolute path and **BLAKE3-256** digest (`hash`).
2. Its **contract schema root(s)**:
   - `storage_module`: `primary_contract` + `implements` (`lcn.storage_fetch` `09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429` + `lcn.metrics_source` `3ada1c27f23d15cce47a06364185cf528b5131f94025a5ba4e66434b4b381cd3`).
   - `lez_rln_module`: `primary_contract`.
   - `rln_module`: `primary_contract`.
   - `membership_allocation_client_module`: `primary_contract` (`95464326411d263c541e65650bd467ce03195e9adf475302f2fc73db0ceadc1f`).
   - `delivery_module`: `primary_contract` + `implements` (`lcn.metrics_source` `3ada1c27f23d15cce47a06364185cf528b5131f94025a5ba4e66434b4b381cd3`).
   - `blockchain_module`: `primary_contract` (v2) + **`extends` (v1)** + `implements` (`lcn.metrics_source` `3ada1c27f23d15cce47a06364185cf528b5131f94025a5ba4e66434b4b381cd3`) — omitting `extends` fails start with `initialization-failed`.
   - `openmetrics_module`: `primary_contract` (`9d2a8b2ad033753d5072a44dcd63e9e3fb72bf27910e595bf5e2f7ade0df4539`); consumes shared `lcn.metrics_source` (`3ada1c27f23d15cce47a06364185cf528b5131f94025a5ba4e66434b4b381cd3`).
3. Its serialized `configuration` declaration bytes (`lcn.configuration_declaration`). `out/storage`, `out/lez-rln`, `out/rln`, `out/membership-alloc`, `out/delivery`, and `out/openmetrics` ship `configuration-declaration.cbor` directly; for `blockchain_module` we derive it from `blockchain_module.lcnbd` and `blockchain_config.cddl`.

Compute every value cleanly into `cfg/roots.env`:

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

# Describe storage_module and delivery_module CDDLs into .lcnbd to read their exact schema roots:
mkdir -p cfg/desc
./out/lcn-common/bin/lcn-common describe --out:cfg/desc out/storage/storage_module.cddl
./out/lcn-common/bin/lcn-common describe --out:cfg/desc out/delivery/delivery_module.cddl

nix run 'nixpkgs#python3.withPackages(p: [p.cbor2])' -- - <<'PY' > cfg/roots.env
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
bc_v2_root          = bc_desc["documents"][0]["root"].hex()
bc_v1_root          = bc_desc["extends"][0].hex() if "extends" in bc_desc else bc_desc["documents"][1]["root"].hex()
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
bc_cfg_decl = cbor2.dumps({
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
}, canonical=True).hex()

for k, v in [
    ("STORAGE_ROOT", storage_root),
    ("STORAGE_FETCH_ROOT", storage_fetch_root),
    ("METRICS_SOURCE_ROOT", metrics_source_root),
    ("LEZ_RLN_ROOT", lez_rln_root),
    ("RLN_ROOT", rln_root),
    ("MAC_ROOT", mac_root),
    ("DELIVERY_ROOT", delivery_root),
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

---

## 4. Writing the Module Configuration Files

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

### 4.1 Storage (`cfg/storage.diag`)

Every field is optional; the module keeps its node key and block store inside `<session>/state/modules/storage/` and automatically exposes metrics via `lcn.metrics_source`.

```sh
cat > cfg/storage.diag <<'EOF'
{
  "network": {
    "listen_ip": "127.0.0.1",
    "listen_port": 0,
    "nat": {"extip": "127.0.0.1"}
  },
  "log": {"level": "info"}
}
EOF
```

> **Joining a live Storage network:** Replace `listen_ip` with `"0.0.0.0"`, set a fixed `listen_port` (e.g., `8070`), set `"nat": "auto"` (or your public `extip`), and add `"bootstrap": ["spr:..."]`. To enable path-based `upload_file` / `download_to_file`, add `"files": {"import_roots": ["/abs/dir"], "export_roots": ["/abs/dir"]}`.

> **Storage v0.6.0 Mix Private Downloads:** To enable anonymous Mix downloads (`private: true` on `download_init`, `download_to_file`, `fetch`, or `manifest`), add a `"mix"` section configuring `"enabled": true`, `"pool": [...]` (mix relay descriptors), and `"dht_proxies": ["spr:..."]` (without `mix.enabled` and `mix.dht_proxies`, `private: true` returns `mix-not-configured`).

### 4.2 LEZ RLN (`cfg/lez-rln.diag`)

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

### 4.3 RLN (`cfg/rln.diag`)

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

### 4.4 Membership Allocation Client (`cfg/membership-alloc.diag`)

Runs an isolated loopback libp2p client node whose persistent secp256k1 key is stored at `<session>/state/modules/membership_alloc/allocation_node.key` (mode `0600`) so its `peer_id` stays stable across restarts. All configuration fields are optional; populate `default_bootstrap_peers` with your Testnet v0.4 allocator discovery bootstrap multiaddrs (or pass `bootstrap_peers` per call).

```sh
cat > cfg/membership-alloc.diag <<'EOF'
{
  "log_level": "info"
}
EOF
```

> **Adding default allocator bootstrap peers:** Add `"default_bootstrap_peers": ["/dns4/.../tcp/.../p2p/<peerId>"]` so `membership_alloc.discover` and `membership_alloc.request` do not need to repeat `bootstrap_peers` on each call.

### 4.5 Delivery (`cfg/delivery.diag`)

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

When operating a dedicated Testnet v0.4 Delivery relay node without the higher-level messaging/channels client stack, set `"entry_layer": "kernel"` and `"relay": true`, pin the public discv5/libp2p ports (`9000/udp`, `30303/tcp+udp`), and advertise your public IP via `nat`:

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

### 4.6 Blockchain (`cfg/blockchain.diag`)

`blockchain_module` requires `deployment`, `network` (`listen_host`, non-zero `port`, `nat`), `blend` (distinct non-zero `port`), and `time.ntp_server`. Setting `"metrics": {"open_metrics": true}` enables its `lcn.metrics_source` text exporter so `openmetrics_module` can scrape it.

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
    "ntp_server": "127.0.0.1:9"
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
> - Point `"time": {"ntp_server": "pool.ntp.org:123"}` at a real NTP server (`127.0.0.1:9` disables outbound NTP for offline testing).
> - Omit `prolonged_bootstrap_period` to use the network default (1 hour).

### 4.7 OpenMetrics (`cfg/openmetrics.diag`)

`openmetrics_module` binds **`127.0.0.1`** by default (safe loopback bind) on port `9464` and scrapes `blockchain` (`text`), `storage` (`data`), and `delivery` (`text`) on demand via their shared `lcn.metrics_source` interface, injecting an authoritative `module="<label>"` label on every exported series:

```sh
cat > cfg/openmetrics.diag <<'EOF'
{
  "listen_host": "127.0.0.1",
  "port": 9464,
  "auto_start": true,
  "scrape_timeout_ms": 5000,
  "targets": [
    {"name": "blockchain_module", "provider": "blockchain", "label": "blockchain", "format": "text"},
    {"name": "storage_module",    "provider": "storage",    "label": "storage",    "format": "data"},
    {"name": "delivery_module",   "provider": "delivery",   "label": "delivery",   "format": "text"}
  ]
}
EOF
```

> **Firewall warning:** Keep `"listen_host": "127.0.0.1"`. Port `9464/tcp` serves unauthenticated HTTP telemetry (`/metrics` and `/health`) and must **never** be exposed directly to the public internet; scrape from a local Prometheus agent, over an SSH tunnel / WireGuard VPN, or behind an authenticated TLS reverse proxy.

---

## 5. Daemon Configuration & Capability-Authority Policy

### 5.1 `cfg/daemon-config.diag`

Notice:
- Recommended node deadlines (`stop_deadline_ms: 15000`, `shutdown_grace_ms: 20000`, `transport.write_stall_timeout_ms: 10000`).
- `implements` includes `lcn.metrics_source` (`METRICS_SOURCE_ROOT`) on `storage`, `delivery`, and `blockchain` (and `lcn.storage_fetch` on `storage`).
- `ordering` ensures `lez_rln` starts before `rln`, `rln` starts before `delivery`, and `blockchain`/`storage`/`delivery` start before `openmetrics`.
- W3-S `orchestration.preparations` cleanly call `stop` (with `undo: start`) on `storage`, `delivery`, and `openmetrics` before shutdown.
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
        "schema_root": h'$BC_V2_ROOT'
      },
      "extends": [
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$BC_V1_ROOT'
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
    {"prerequisite": "rln", "dependent": "delivery"},
    {"prerequisite": "storage", "dependent": "openmetrics"},
    {"prerequisite": "delivery", "dependent": "openmetrics"},
    {"prerequisite": "blockchain", "dependent": "openmetrics"}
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
```

### 5.2 `cfg/policy.diag`

Grant:
1. **`rln` -> `lez_rln`**: `discover` + `call`, `renew-route`, `establish-route` (and Runtime Control route management methods for `rln`, `delivery`, and `openmetrics`).
2. **`delivery` -> `rln`**: `discover` + `call`, `renew-route`, `establish-route`, `subscribe-event` (bound specifically to instance `"rln"` via policy; `subscribe-event` is required because `rln_module.cddl` declares `membership_state_changed_event` and `delivery` requests unconstrained route access).
3. **`openmetrics` -> `blockchain`, `storage`, `delivery` (least-privilege)**: **ONLY** `lcn.metrics_source` (`METRICS_SOURCE_ROOT`) `discover` and `call`/`establish-route`/`renew-route` on those three instances. `openmetrics` receives zero authority over primary contracts (no blockchain wallet/spend methods, no storage upload/delete, no delivery send, no RLN secrets).
4. **`lcn_call` -> all 7 modules**: `discover`, `call`, `renew-route`, `establish-route`, and `subscribe-event` where applicable (including `discover` on `lcn.storage_fetch`, `lcn.metrics_source`, and `blockchain_module`'s extended `v1` contract—required for `describe_provider` to succeed).
5. **`publish-event`**: for `storage`, `rln` (`membership_state_changed_event`), `delivery`, and `blockchain` on their own primary contracts.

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
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$BC_V2_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$BC_V2_ROOT'
        },
        "actions": ["call", "renew-route", "establish-route", "subscribe-event"],
        "providers": {"instances": ["blockchain"]}
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$BC_V1_ROOT'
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
          "schema_root": h'$BC_V2_ROOT'
        },
        "actions": ["publish-event"]
      }
    ]
  }
]
EOF
```

> **Hardening `blockchain_module`:** To restrict `lcn_call` to read-only chain queries rather than wallet/key operations, add an `"access": {"methods": [...]}` list to the `blockchain` scope using the method subtree roots from `logos-blockchain/logos_module/policy-classes.json` (never grant `spend` or `keys` classes to remote subjects).

---

## 6. Initializing and Starting Your Node

Choose a short session directory path (<= 75 bytes on macOS, <= 79 bytes on Linux):

```sh
export LOGOSCTL_SESSION_DIR=/tmp/logos-node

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

logosctl daemon start --wait-ready
```

Check overall daemon and module health:

```sh
logosctl status
logosctl module ls
logosctl route ls
```

Expected: `storage`, `lez_rln`, `rln`, `membership_alloc`, `delivery`, `blockchain`, and `openmetrics` all appear in state `ready`, with an active route from `rln` -> `lez_rln` opened during startup (`delivery` -> `rln` is established lazily on the first RLN operation, and `openmetrics` -> `{blockchain, storage, delivery}` are opened lazily on the first scrape). If anything fails to start, inspect `$LOGOSCTL_SESSION_DIR/logs/logosd.log`.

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

When `mix.enabled: true` and `mix.dht_proxies` are configured in `cfg/storage.diag`, pass `private=true` to route both the DHT manifest lookup and every block fetch over the Mix network:

```sh
# Private chunked download over Mix:
DL_PRIV=$(logosctl --json call storage_module download_init cid="$CID" private=true | jq -r '.result.session')
logosctl call storage_module download_chunk session="$DL_PRIV"

# Private download directly to an allowed files.export_roots path:
logosctl call storage_module download_to_file cid="$CID" path=/abs/export/hello.txt private=true
```

#### Storage Name Service — SNS (v0.6.0)

Publish mutable human-readable labels to the Storage DHT, resolve them by name key or `(peer_id, label)`, refresh records, and stop publishing:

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
logosctl call membership_allocation_client_module discover \
  config=fd322d32a46ddf57eece9db8d68e9b722262d1f770760fca63b8cb9e7775b971 \
  auth_type=none \
  bootstrap_peers='["/dns4/<allocator-bootstrap>/tcp/30303/p2p/<peerId>"]'

# Request a sponsored membership for your 32-byte RLN identity commitment:
logosctl call membership_allocation_client_module request \
  identity_commitment=h'<64-hex-identity-commitment>' \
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
ADDR=$(logosctl --json call blockchain_module wallet_addresses | jq -r '.result.addresses[0]')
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

# Claim accrued PoW rewards (idempotent per request_id; omit claim_address to use auto-claim target):
logosctl call blockchain_module pow_claim request_id=pow-claim-0001 claim_address="$ADDR"

logosctl call blockchain_module pow_stop_mining
```

#### Leader Rewards (Block Production Vouchers)

```sh
# Inspect claimable leader vouchers and claim them (idempotent per request_id):
logosctl call blockchain_module claimable_vouchers
logosctl call blockchain_module leader_claim request_id=leader-claim-0001
```

#### Optional: Blend Core Node Participation

Ensure UDP port `3400` (`blend.port`) is reachable from the internet and your Blend ZK key holds a note meeting `blend_requirements`:

```sh
# Check Blend stake requirements, join as a core node, inspect status & rewards, and withdraw:
logosctl call blockchain_module blend_requirements
logosctl call blockchain_module blend_join_as_core_node \
  request_id=blend-join-0001 \
  locator=/ip4/<public-ip>/udp/3400/quic-v1
logosctl call blockchain_module blend_status
logosctl call blockchain_module blend_rewards
logosctl call blockchain_module blend_withdraw request_id=blend-withdraw-0001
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

## 8. Packaged-Node Workflow (`N-6b`: Package Manager & Signed LGX Packages)

Instead of pinning every module's Nix store path and BLAKE3-256 hash by hand in `daemon-config.diag`, `logosd` composes the hosted **`logos_package_manager`** (`instance: "package_manager"`, realizing signed **LGX** packages from any `lcn.storage_fetch` Storage provider such as `storage_module`).

### 8.1 Configure `package_manager` in `daemon-config.diag`

Add a `package_manager` section pointing at your `storage` instance (`implements: [lcn.storage_fetch]`) and the protected catalog object locator + BLAKE3-256 digest:

```json
"package_manager": {
  "state": "pm-state",
  "storage": [
    {"binding": "main", "instance": "storage"}
  ],
  "catalog": {
    "storage": "main",
    "object": h'<catalog-locator-bytes>',
    "digest": h'<64-hex-blake3-catalog-digest>'
  },
  "allow_runtime_pins": true
}
```

> `allow_runtime_pins` defaults to `false` (strict offline declarative selection). Set `"allow_runtime_pins": true` only if you want to instantiate packages dynamically at runtime via `logosctl module create --package`.

### 8.2 Administer Package-Signing Trust Offline (`logosctl trust`)

Before starting `logosd`, authorize the release signing key(s) and exact package names in `<session>/trust.cbor` (applies at the next start):

```sh
# Add a release trust anchor authorizing exact package names:
logosctl trust anchor add \
  --kid release-v04 \
  --key @release-v04.pub \
  logos-storage logos-delivery logos-rln logos-lez-rln logos-blockchain logos-openmetrics

# Verify trust revision, anchors, and continuity:
logosctl trust show
```

Start (or restart) `logosd` so the Package Manager receives the updated trust file.

### 8.3 Browse Catalog & Install Signed LGX Packages (`logosctl catalog` / `package`)

```sh
# List catalog entries and inspect a package before installing:
logosctl catalog list
logosctl package inspect logos-delivery 0.4.0

# Install with live progress (verifies signature, manifest commitment, and artifact digests):
logosctl package install logos-delivery 0.4.0 --progress
logosctl package list

# Optional: watch installed-set changes in another terminal:
#   logosctl package watch --for 300s
```

### 8.4 Run Package-Backed Modules (Declarative or Runtime-Pinned)

- **Declarative (`daemon-config.diag`):** Set `"implementation": {"strategy": "package", "placement": "process", "package": {"package": "logos-delivery", "version": "0.4.0"}}` on the module entry (omit `primary_contract` — the Runtime obtains the verified contract and artifact path directly from `package_manager` via `get_runtime_handoff`).
- **Dynamic runtime pin (requires `allow_runtime_pins: true`):**

  ```sh
  # Instantiate a module from an installed signed package:
  logosctl module create delivery_module --package logos-delivery@0.4.0

  # Inspect or remove recorded runtime pins offline (with logosd stopped):
  logosctl pin list
  logosctl pin remove delivery_module
  ```

### 8.5 Package Upgrades & State-Preserving Replacement (`state_transfers`)

To upgrade an installed package and carry forward its persistent state safely:

```sh
# 1. Install the new version via the Package Manager:
logosctl package update logos-delivery 0.4.0 --to 0.4.1 --progress

# 2. Stop logosd cleanly:
logosctl daemon stop --wait
```

3. Update `daemon-config.diag` to add the replacement instance pinned to `0.4.1` (retiring the old instance) and declare a `state_transfers` entry ([DAEMON.md §11](DAEMON.md#11-state-protection)):
   ```json
   "state_transfers": [
     {"from": "delivery_040", "to": "delivery_041", "mode": "move"}
   ]
   ```
   (Always use `"mode": "move"` for `blockchain`, `lez_rln`, `rln`, and `membership_alloc` so keystores, wallets, and node keys are never cloned across two instances.)
4. Apply offline (`logosctl daemon config set @cfg/daemon-config.diag`) and start `logosd` (`logosctl daemon start --wait-ready`). After verifying the upgraded instance, remove the superseded package (`logosctl package remove logos-delivery 0.4.0`) and purge retired state if desired.

---

## 9. Day-2 Operations & Security Notes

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

### State, Backups, and Upgrades

- Persistent state lives under `$LOGOSCTL_SESSION_DIR/state/modules/{storage,lez_rln,rln,membership_alloc,delivery,blockchain,openmetrics}/` (directories `0700`, key files `0600`).
- **Always stop `logosd` before backing up `$LOGOSCTL_SESSION_DIR/state/`.**
- Sensitive key material lives in `blockchain/keystore.yaml`, `lez_rln/wallet-home/`, `rln/` (keystore + `rln_autounlock.secret`), `membership_alloc/allocation_node.key`, `delivery/node.key`, and `storage/key`; keep the session on an encrypted volume if disk-level confidentiality is required.
- Inspect or purge state of retired instances offline:

  ```sh
  logosctl state list
  logosctl state purge <retired-instance> --yes
  ```

- To upgrade an explicit-artifact module library to a new artifact hash while preserving its state, follow the replacement + `state_transfers` workflow in [DAEMON.md §11](DAEMON.md#11-state-protection) (use `mode: "move"` for `blockchain`, `lez_rln`, `rln`, and `membership_alloc` so two instances never clone the same keystore, wallet, or node key).

### Important Operational Caveats

- **Single instance per process:** `lez_rln_module`, `rln_module`, `membership_allocation_client_module`, `delivery_module`, `blockchain_module`, and `openmetrics_module` must always run as `hosted_dynamic` (`placement: "process"`), never `direct_dynamic`.
- **RLN keystore custody:** By default `rln_module` auto-unlocks its keystore using `rln_autounlock.secret` (mode `0600`) inside its state directory. To use an operator-supplied password instead, provision the keystore with a custom password and unlock it after each restart via `logosctl call rln_module unlock_keystore password=@pw.txt` (marked field — must be passed via `@FILE` or `@-`).
- **Blockchain local HTTP API:** The underlying blockchain node starts an unauthenticated HTTP API on `127.0.0.1:<ephemeral-port>`. Run the node only on a host where all local users are trusted (see [DEPLOYMENT.md §26](DEPLOYMENT.md#26-payload-modules)).
- **Blockchain Tokio threads:** By default `blockchain_module` starts one Tokio worker per CPU core. To cap workers, pass `"module_host_env": ["TOKIO_WORKER_THREADS"]` in `daemon-config.diag`'s `runtime` section and set `TOKIO_WORKER_THREADS` in `logosd`'s environment. Never pass any of the 24 blockchain config env vars or `LOGOS_RLN_DISABLE_AUTO_UNLOCK` in `module_host_env`.
- **OpenMetrics port exposure:** Never expose `openmetrics_module`'s port (`9464/tcp`) publicly without firewall/VPN/auth controls; keep `listen_host: "127.0.0.1"`.
