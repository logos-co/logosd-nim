# Running a Logos Node (Storage + Delivery + RLN + Blockchain)

This guide walks through building and running a full Logos node—combining **Storage** (`storage_module`), **LEZ RLN** (`lez_rln_module`), **RLN** (`rln_module`), **Delivery** (`delivery_module`), and **Blockchain** (`blockchain_module`)—under a single `logosd` Runtime managed with `logosctl`. Every component is built reproducibly with Nix.

> For a general introduction to `logosd`, `logosctl`, and custom modules, start with [TUTORIAL.md](TUTORIAL.md). For architecture, wire formats, and operational details, see [DAEMON.md](DAEMON.md) and [DEPLOYMENT.md](DEPLOYMENT.md).

---

## 1. Architecture Overview

All five node modules run as **`hosted_dynamic`** (`placement: "process"`) instances, each in its own `logos-module-host` process managed by `logosd`:

| Instance | Module | Contract / Interfaces | Persistent State (`<session>/state/modules/...`) |
|---|---|---|---|
| `storage` | `storage_module` | `storage_module.cddl` + implements `lcn.storage_fetch` | `storage/` (`key`, `mix-identity`, block store) |
| `lez_rln` | `lez_rln_module` | `lez_rln_module.cddl` (LEZ RLN registry & payer wallet) | `lez_rln/` (`wallet-home/`) |
| `rln` | `rln_module` | `rln_module.cddl` (RLN keystore, memberships, proofs) | `rln/` (sealed keystore, `rln_autounlock.secret`, nullifier log) |
| `delivery` | `delivery_module` | `delivery_module.cddl` (Messaging / Waku + Mix) | `delivery/` (`node.key`, `data/`) |
| `blockchain` | `blockchain_module` | `blockchain_module.cddl` (v2) + extends `v1.cddl` | `blockchain/` (`keystore.yaml`, `node/`, `prover/`, `run/`, `spends.cbor`) |

### Inter-Module Route Topology

`delivery_module` is built without an embedded zerokit/on-chain RLN engine; it delegates all RLN proof generation, validation, and quota checks over Runtime routes:

```text
delivery_module  ──(Runtime route)──▶  rln_module  ──(Runtime route)──▶  lez_rln_module  ──▶  LEZ sequencer
```

- Because every module runs `hosted_dynamic`, **no storage chunks, RLN secrets/proofs, delivery messages, or blockchain wallet/chain payloads pass through `logosd`**.
- `logosctl call` and `logosctl subscribe` communicate directly with each module's host through the lazily started `lcn_call` Module Host.

---

## 2. Building Everything with Nix

Supported systems: `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.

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

# 6. Delivery module (liblogos_delivery_module + configuration-declaration.cbor)
nix build 'github:dlipicar/logos-delivery/logos-core-module?dir=logos_module' -o out/delivery

# 7. Blockchain module (liblogos_blockchain_module + CDDL + .lcnbd)
#    Note: the root default package of logos-blockchain is logos-blockchain-c, so select #blockchain-module.
nix build 'github:dlipicar/logos-blockchain/lcn/blockchain-module#blockchain-module' -o out/blockchain

export PATH="$PWD/out/logosctl/bin:$PATH"
```

> **macOS note:** Keep the `out/*` symlinks (or a Nix profile) while the session exists. Rebuilding a module library on macOS produces different bytes and therefore a different BLAKE3-256 hash than the one pinned in `daemon-config.cbor` ([DEPLOYMENT.md §22](DEPLOYMENT.md#22-builds)).

### Optional: Single-Flake Composition

To pin all node components in one `flake.nix` and build them with a single `nix build`:

```nix
{
  description = "Logos node (logosd + storage + lez_rln + rln + delivery + blockchain)";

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
  };

  outputs = {
    self,
    nixpkgs,
    logosd-nim,
    logos-sdk-common,
    logos-storage,
    logos-lez-rln,
    logos-rln,
    logos-delivery,
    logos-blockchain,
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
            ln -s ${logos-storage.packages.${system}.storage-module}       $out/storage
            ln -s ${logos-lez-rln.packages.${system}.lez-rln-module}       $out/lez-rln
            ln -s ${logos-rln.packages.${system}.rln-module}               $out/rln
            ln -s ${logos-delivery.packages.${system}.delivery-module}     $out/delivery
            ln -s ${logos-blockchain.packages.${system}.blockchain-module} $out/blockchain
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
   - `storage_module`: `primary_contract` + `implements` (`lcn.storage_fetch`, fixed root `09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429`).
   - `lez_rln_module`: `primary_contract`.
   - `rln_module`: `primary_contract`.
   - `delivery_module`: `primary_contract`.
   - `blockchain_module`: `primary_contract` (v2) + **`extends` (v1)** — omitting `extends` fails start with `initialization-failed`.
3. Its serialized `configuration` declaration bytes (`lcn.configuration_declaration`). `out/storage`, `out/lez-rln`, `out/rln`, and `out/delivery` ship `configuration-declaration.cbor` directly; for `blockchain_module` we derive it from `blockchain_module.lcnbd` and `blockchain_config.cddl`.

Compute every value cleanly into `cfg/roots.env`:

```sh
EXT=$( [ "$(uname -s)" = "Darwin" ] && echo dylib || echo so )

STORAGE_LIB=$(realpath "out/storage/lib/liblogos_storage_module.$EXT")
LEZ_RLN_LIB=$(realpath "out/lez-rln/lib/liblogos_lez_rln_module.$EXT")
RLN_LIB=$(realpath "out/rln/lib/liblogos_rln_module.$EXT")
DELIVERY_LIB=$(realpath "out/delivery/lib/liblogos_delivery_module.$EXT")
BLOCKCHAIN_LIB=$(realpath "out/blockchain/lib/liblogos_blockchain_module.$EXT")

STORAGE_HASH=$(nix run nixpkgs#b3sum -- --no-names "$STORAGE_LIB")
LEZ_RLN_HASH=$(nix run nixpkgs#b3sum -- --no-names "$LEZ_RLN_LIB")
RLN_HASH=$(nix run nixpkgs#b3sum -- --no-names "$RLN_LIB")
DELIVERY_HASH=$(nix run nixpkgs#b3sum -- --no-names "$DELIVERY_LIB")
BLOCKCHAIN_HASH=$(nix run nixpkgs#b3sum -- --no-names "$BLOCKCHAIN_LIB")

# Describe storage_module and delivery_module CDDLs into .lcnbd to read their exact schema roots:
mkdir -p cfg/desc
./out/lcn-common/bin/lcn-common describe --out:cfg/desc out/storage/storage_module.cddl
./out/lcn-common/bin/lcn-common describe --out:cfg/desc out/delivery/delivery_module.cddl

nix run 'nixpkgs#python3.withPackages(p: [p.cbor2])' -- - <<'PY' > cfg/roots.env
import cbor2, pathlib

def load(p):
    return cbor2.load(open(p, "rb"))

storage_desc  = load("cfg/desc/storage_module.lcnbd")
lez_rln_desc  = load("out/lez-rln/lez_rln_module.lcnbd")
rln_desc      = load("out/rln/rln_module.lcnbd")
delivery_desc = load("cfg/desc/delivery_module.lcnbd")
bc_desc       = load("out/blockchain/share/logos-blockchain-module/blockchain_module.lcnbd")

storage_root       = storage_desc["documents"][0]["root"].hex()
storage_fetch_root = "09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429"
lez_rln_root       = lez_rln_desc["documents"][0]["root"].hex()
rln_root           = rln_desc["documents"][0]["root"].hex()
delivery_root      = delivery_desc["documents"][0]["root"].hex()
bc_v2_root         = bc_desc["documents"][0]["root"].hex()
bc_v1_root         = bc_desc["extends"][0].hex() if "extends" in bc_desc else bc_desc["documents"][1]["root"].hex()

storage_cfg_decl  = pathlib.Path("out/storage/configuration-declaration.cbor").read_bytes().hex()
lez_rln_cfg_decl  = pathlib.Path("out/lez-rln/configuration-declaration.cbor").read_bytes().hex()
rln_cfg_decl      = pathlib.Path("out/rln/configuration-declaration.cbor").read_bytes().hex()
delivery_cfg_decl = pathlib.Path("out/delivery/configuration-declaration.cbor").read_bytes().hex()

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
    ("LEZ_RLN_ROOT", lez_rln_root),
    ("RLN_ROOT", rln_root),
    ("DELIVERY_ROOT", delivery_root),
    ("BC_V2_ROOT", bc_v2_root),
    ("BC_V1_ROOT", bc_v1_root),
    ("STORAGE_CFG_DECL", storage_cfg_decl),
    ("LEZ_RLN_CFG_DECL", lez_rln_cfg_decl),
    ("RLN_CFG_DECL", rln_cfg_decl),
    ("DELIVERY_CFG_DECL", delivery_cfg_decl),
    ("BC_CFG_DECL", bc_cfg_decl),
]:
    print(f"{k}={v}")
PY

. ./cfg/roots.env
```

---

## 4. Writing the Five Module Configuration Files

All five modules load their typed configuration at initialization (`live_reconfiguration = false`).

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

Every field is optional; the module keeps its node key and block store inside `<session>/state/modules/storage/`.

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

> **Joining a live Storage network:** Replace `listen_ip` with `"0.0.0.0"`, set a fixed `listen_port` (e.g., `8070`), set `"nat": "auto"` (or your public `extip`), and add `"bootstrap_nodes": ["spr:..."]`. To enable path-based `upload_file` / `download_to_file`, add `"files": {"import_roots": ["/abs/dir"], "export_roots": ["/abs/dir"]}`.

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

Configures the shared rate-limit epoch (`epoch_size_sec`, must match `delivery.diag`), keeps the testnet registry's root window warm for `validate_proof`, and sets `provision` explicitly (`false` avoids spending payer funds automatically; set `true` once the `lez_rln` payer address is funded to auto-register a membership).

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

### 4.4 Delivery (`cfg/delivery.diag`)

`delivery_module` connects to `rln_module` over a Runtime route via `rln` (and `mix_rln` when Mix is enabled). `dns_name_servers` is required and must be non-empty.

```sh
cat > cfg/delivery.diag <<EOF
{
  "preset": "logos.test",
  "listen_ip": "0.0.0.0",
  "tcp_port": 30303,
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

> **Local / loopback Delivery testing:** Omit `"preset"`, set `"listen_ip": "127.0.0.1"`, `"tcp_port": 0`, `"discv5": false`, `"discovery": "none"`, `"mix": false` (omitting `"mix_rln"`), and `"dns_name_servers": ["127.0.0.1"]` while keeping the `"rln"` block (bound to the `"rln"` instance via Capability Authority policy below). Never select `"preset": "twn"` or `"cluster_id": 1` (refused as embedded on-chain EVM RLN).

### 4.5 Blockchain (`cfg/blockchain.diag`)

`blockchain_module` requires `deployment`, `network` (`listen_host`, non-zero `port`, `nat`), `blend` (distinct non-zero `port`), and `time.ntp_server`.

```sh
cat > cfg/blockchain.diag <<'EOF'
{
  "deployment": "built-in",
  "network": {
    "listen_host": "127.0.0.1",
    "port": 30000,
    "nat": "static",
    "external_address": "/ip4/127.0.0.1/udp/30000/quic-v1"
  },
  "blend": {
    "port": 30001
  },
  "time": {
    "ntp_server": "127.0.0.1:9"
  },
  "cryptarchia": {
    "prolonged_bootstrap_period": 5
  },
  "log": {
    "level": "info"
  }
}
EOF
```

> **Built-in deployment note:** `"deployment": "built-in"` has zero genesis stake (so it starts and serves RPCs, but will not produce blocks on its own). For local block production / `chain_progress`, pass a `standalone-deployment-flat.yaml` deployment and a matching devnet keystore, or join a live testnet/devnet below.

> **Joining a live Blockchain testnet/devnet:**
> - Point `"deployment": {"file": "/abs/path/to/deployment.yaml", "sha256": h'<64-hex>'}` at the network's deployment file (or keep `"built-in"` if matching).
> - Set `"network": { "listen_host": "0.0.0.0", "port": 30000, "nat": "traversal", "initial_peers": ["/ip4/.../udp/.../quic-v1"] }`.
> - Point `"time": {"ntp_server": "pool.ntp.org:123"}` at a real NTP server (`127.0.0.1:9` disables outbound NTP for offline testing).
> - Omit `prolonged_bootstrap_period` to use the network default (1 hour).

---

## 5. Daemon Configuration & Capability-Authority Policy

### 5.1 `cfg/daemon-config.diag`

Notice:
- Recommended node deadlines (`stop_deadline_ms: 15000`, `shutdown_grace_ms: 20000`, `transport.write_stall_timeout_ms: 10000`).
- `ordering` ensures `lez_rln` starts before `rln`, and `rln` starts before `delivery` mounts its RLN bridge.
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
      "state_assignment": "blockchain",
      "configuration": h'$BC_CFG_DECL'
    }
  ],
  "ordering": [
    {"before": "lez_rln", "after": "rln"},
    {"before": "rln", "after": "delivery"}
  ],
  "orchestration": {
    "start": ["storage", "lez_rln", "rln", "delivery", "blockchain"],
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
1. **`rln` -> `lez_rln`**: `discover` + `call`, `renew-route`, `establish-route` (and Runtime Control route management methods for `rln` and `delivery`).
2. **`delivery` -> `rln`**: `discover` + `call`, `renew-route`, `establish-route`, `subscribe-event` (bound specifically to instance `"rln"` via policy; `subscribe-event` is required because `rln_module.cddl` declares `membership_state_changed_event` and `delivery` requests unconstrained route access).
3. **`lcn_call` -> all 5 modules**: `discover`, `call`, `renew-route`, `establish-route`, `subscribe-event` (including `discover` on `storage_module`'s `lcn.storage_fetch` and `blockchain_module`'s extended `v1` contract—required for `describe_provider` to succeed).
4. **`publish-event`**: for `storage`, `rln` (`membership_state_changed_event`), `delivery`, and `blockchain` on their own primary contracts.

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
  --module-config delivery=@cfg/delivery.diag \
  --module-config blockchain=@cfg/blockchain.diag

logosctl daemon start --wait-ready
```

Check overall daemon and module health:

```sh
logosctl status
logosctl module ls
logosctl route ls
```

Expected: `storage`, `lez_rln`, `rln`, `delivery`, and `blockchain` all appear in state `ready`, with an active route from `rln` -> `lez_rln` opened during startup (`delivery` -> `rln` is established lazily on the first RLN operation, such as `send`). If anything fails to start, inspect `$LOGOSCTL_SESSION_DIR/logs/logosd.log`.

---

## 7. Interacting with Each Subsystem via `logosctl`

### 7.1 Storage (`storage_module`)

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

# Download the stored object back
DL=$(logosctl --json call storage_module download_init cid="$CID" local=true | jq -r '.result.session')
logosctl call storage_module download_chunk session="$DL"
```

### 7.2 RLN Stack (`lez_rln_module` & `rln_module`)

Verify the LEZ wallet, check the RLN registry and payer balance, and inspect RLN memberships:

```sh
# 1. Check LEZ wallet readiness and payer address (fund this payer address to register a membership):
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

### 7.3 Delivery (`delivery_module`)

`delivery_module` starts its inner networking stack asynchronously after `_MODULE_init`, so check `node_state` (or subscribe to `node_state_changed`) until it reaches `"running"`, and confirm `rln-mounted` (and `mix-rln-mounted`) are `"true"`:

```sh
logosctl describe delivery_module
logosctl call delivery_module node_state
logosctl call delivery_module version
logosctl call delivery_module connection_status
logosctl call delivery_module node_info field=rln-mounted
logosctl call delivery_module node_info field=mix-rln-mounted
logosctl call delivery_module node_info field=peer-id
logosctl call delivery_module node_info field=multiaddrs

# Subscribe to a content topic and publish a message (RLN proof generated via rln_module):
logosctl call delivery_module subscribe content_topic=/logos/1/demo/proto

# In another terminal, stream incoming messages:
#   logosctl --session-dir /tmp/logos-node subscribe delivery_module message_received --for 60s

printf 'hello logos delivery' > msg.bin
logosctl call delivery_module send content_topic=/logos/1/demo/proto payload=@msg.bin
```

### 7.4 Blockchain (`blockchain_module`)

Query chain, time, deployment, and wallet state, or stream live blocks:

```sh
logosctl describe blockchain_module
logosctl call blockchain_module node_info
logosctl call blockchain_module deployment_info
logosctl call blockchain_module time_info
logosctl call blockchain_module cryptarchia_info
logosctl call blockchain_module network_info
logosctl call blockchain_module known_addresses

# Stream live chain progress events
logosctl subscribe blockchain_module chain_progress --count 3 --for 60s
```

---

## 8. Day-2 Operations & Security Notes

### Clean Shutdown

```sh
logosctl daemon stop --wait
```

### Running Persistently Under a Service Manager

`logosctl daemon start` is intended for interactive login sessions and does not supervise `logosd` across logouts or crashes. For an always-on node, install the service unit from `contrib/` (running under your own non-root user):

- **Linux (systemd user unit):** `contrib/systemd/logosd.service` (`journalctl --user -u logosd`)
- **macOS (launchd user agent):** `contrib/launchd/org.logos-core.logosd.plist` (`~/Library/Logs/logosd.log`)

Both units use a 90 s stop timeout, which comfortably exceeds the node's `shutdown_grace_ms` (20 s).

### State, Backups, and Upgrades

- Persistent state lives under `$LOGOSCTL_SESSION_DIR/state/modules/{storage,lez_rln,rln,delivery,blockchain}/` (directories `0700`, key files `0600`).
- **Always stop `logosd` before backing up `$LOGOSCTL_SESSION_DIR/state/`.**
- Sensitive key material lives in `blockchain/keystore.yaml`, `lez_rln/wallet-home/`, `rln/` (keystore + `rln_autounlock.secret`), `delivery/node.key`, and `storage/key`; keep the session on an encrypted volume if disk-level confidentiality is required.
- Inspect or purge state of retired instances offline:

  ```sh
  logosctl state list
  logosctl state purge <retired-instance> --yes
  ```

- To upgrade a module library to a new artifact hash while preserving its state, follow the replacement + `state_transfers` workflow in [DAEMON.md §11](DAEMON.md#11-state-protection) (use `mode: "move"` for `blockchain`, `lez_rln`, and `rln` so two instances never clone the same keystore or payer wallet).

### Important Operational Caveats

- **Single instance per process:** `lez_rln_module`, `rln_module`, `delivery_module`, and `blockchain_module` must always run as `hosted_dynamic` (`placement: "process"`), never `direct_dynamic`.
- **RLN keystore custody:** By default `rln_module` auto-unlocks its keystore using `rln_autounlock.secret` (mode `0600`) inside its state directory. To use an operator-supplied password instead, provision the keystore with a custom password and unlock it after each restart via `logosctl call rln_module unlock_keystore password=@pw.txt` (marked field — must be passed via `@FILE` or `@-`).
- **Blockchain local HTTP API:** The underlying blockchain node starts an unauthenticated HTTP API on `127.0.0.1:<ephemeral-port>`. Run the node only on a host where all local users are trusted (see [DEPLOYMENT.md §26](DEPLOYMENT.md#26-payload-modules)).
- **Blockchain Tokio threads:** By default `blockchain_module` starts one Tokio worker per CPU core. To cap workers, pass `"module_host_env": ["TOKIO_WORKER_THREADS"]` in `daemon-config.diag`'s `runtime` section and set `TOKIO_WORKER_THREADS` in `logosd`'s environment. Never pass any of the 24 blockchain config env vars or `LOGOS_RLN_DISABLE_AUTO_UNLOCK` in `module_host_env`.
