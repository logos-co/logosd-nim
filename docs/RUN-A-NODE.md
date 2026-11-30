# Running a Logos Node (Storage + Delivery + Blockchain)

This guide walks through building and running a full local Logos node—combining **Storage** (`storage_module`), **Delivery** (`delivery_module`), and **Blockchain** (`blockchain_module`)—under a single `logosd` Runtime managed with `logosctl`. Every component is built reproducibly with Nix.

> For a general introduction to `logosd`, `logosctl`, and custom modules, start with [TUTORIAL.md](TUTORIAL.md). For architecture, wire formats, and operational details, see [DAEMON.md](DAEMON.md) and [DEPLOYMENT.md](DEPLOYMENT.md).

---

## 1. Architecture Overview

All three node modules run as **`hosted_dynamic`** (`placement: "process"`) instances, each in its own `logos-module-host` process managed by `logosd`:

| Instance | Module | Contract / Interfaces | Persistent State (`<session>/state/modules/...`) |
|---|---|---|---|
| `storage` | `storage_module` | `storage_module.cddl` + implements `lcn.storage_fetch` | `storage/` (`key`, `mix-identity`, block store) |
| `delivery` | `delivery_module` | `delivery_module.cddl` | `delivery/` (`node.key`, `data/`) |
| `blockchain` | `blockchain_module` | `blockchain_module.cddl` (v2) + extends `v1.cddl` | `blockchain/` (`keystore.yaml`, `node/`, `prover/`, `run/`, `spends.cbor`) |

- Because every module runs `hosted_dynamic`, **no storage chunks, delivery messages, or blockchain wallet/chain payloads pass through `logosd`**. `logosctl call` and `logosctl subscribe` communicate directly with each module's host through the lazily started `lcn_call` Module Host.
- All three modules operate standalone out of the box (no external RLN or libp2p module is required unless explicitly enabled in `delivery_module`'s config).

---

## 2. Building Everything with Nix

Supported systems: `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.

Create a working directory and build all five Nix outputs with `--out-link` (`-o`) so they remain pinned as Nix GC roots:

```sh
mkdir -p ~/logos-node/out ~/logos-node/cfg && cd ~/logos-node

# 1. Daemon, CLI shell, Module Host, and companion lcn_call / Package Manager libraries
nix build 'github:dlipicar/logosd-nim#logosctl' -o out/logosctl

# 2. Language-neutral SDK tools (used for extracting schema roots & config declarations)
nix build 'github:dlipicar/logos-sdk-common#lcn-common' -o out/lcn-common

# 3. Storage module (liblogos_storage_module + configuration-declaration.cbor)
nix build 'github:dlipicar/logos-storage-nim/logos-core-module?dir=logos_module' -o out/storage

# 4. Delivery module (liblogos_delivery_module + configuration-declaration.cbor)
nix build 'github:dlipicar/logos-delivery/logos-core-module?dir=logos_module' -o out/delivery

# 5. Blockchain module (liblogos_blockchain_module + CDDL + .lcnbd)
#    Note: the root default package of logos-blockchain is logos-blockchain-c, so select #blockchain-module.
nix build 'github:dlipicar/logos-blockchain/lcn/blockchain-module#blockchain-module' -o out/blockchain

export PATH="$PWD/out/logosctl/bin:$PATH"
```

> **macOS note:** Always keep the `out/*` symlinks (or a Nix profile) while the session exists. Rebuilding a module library on macOS produces different bytes and therefore a different BLAKE3-256 hash than the one pinned in `daemon-config.cbor` ([DEPLOYMENT.md §22](DEPLOYMENT.md#22-builds)).

### Optional: Single-Flake Composition

If you prefer pinning every component in one `flake.nix` and building everything with a single `nix build`:

```nix
{
  description = "Local Logos node (logosd + storage + delivery + blockchain)";

  inputs = {
    logosd-nim.url = "github:dlipicar/logosd-nim";
    logos-sdk-common.follows = "logosd-nim/logos-sdk-common";
    logos-sdk-nim.follows = "logosd-nim/logos-sdk-nim";
    nixpkgs.follows = "logos-sdk-common/nixpkgs";

    logos-storage = {
      url = "github:dlipicar/logos-storage-nim/logos-core-module?dir=logos_module";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
    };
    logos-delivery = {
      url = "github:dlipicar/logos-delivery/logos-core-module?dir=logos_module";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
    };
    logos-blockchain.url = "github:dlipicar/logos-blockchain/lcn/blockchain-module";
  };

  outputs = { self, nixpkgs, logosd-nim, logos-sdk-common, logos-storage, logos-delivery, logos-blockchain, ... }:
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
   - `delivery_module`: `primary_contract`.
   - `blockchain_module`: `primary_contract` (v2) + **`extends` (v1)** — omitting `extends` fails start with `initialization-failed`.
3. Its serialized `configuration` declaration bytes (`lcn.configuration_declaration`). `out/storage` and `out/delivery` ship `configuration-declaration.cbor` directly; for `blockchain_module` we derive it from `blockchain_module.lcnbd` (or `blockchain_config.cddl`).

Run this Nix-backed helper script to compute every value cleanly into `cfg/env.sh`:

```sh
EXT=$( [ "$(uname -s)" = "Darwin" ] && echo dylib || echo so )

STORAGE_LIB=$(realpath "out/storage/lib/liblogos_storage_module.$EXT")
DELIVERY_LIB=$(realpath "out/delivery/lib/liblogos_delivery_module.$EXT")
BLOCKCHAIN_LIB=$(realpath "out/blockchain/lib/liblogos_blockchain_module.$EXT")

STORAGE_HASH=$(nix run nixpkgs#b3sum -- --no-names "$STORAGE_LIB")
DELIVERY_HASH=$(nix run nixpkgs#b3sum -- --no-names "$DELIVERY_LIB")
BLOCKCHAIN_HASH=$(nix run nixpkgs#b3sum -- --no-names "$BLOCKCHAIN_LIB")

# Describe storage_module and delivery_module CDDLs into .lcnbd to read their exact schema roots:
mkdir -p cfg/desc
./out/lcn-common/bin/lcn-common describe --out:cfg/desc out/storage/storage_module.cddl
./out/lcn-common/bin/lcn-common describe --out:cfg/desc out/delivery/delivery_module.cddl

# Extract roots and configuration-declaration CBOR hex strings:
nix run 'nixpkgs#python3.withPackages(p: [p.cbor2])' -- - <<'PY' > cfg/roots.env
import cbor2, pathlib

def load(p):
    return cbor2.load(open(p, "rb"))

storage_desc = load("cfg/desc/storage_module.lcnbd")
delivery_desc = load("cfg/desc/delivery_module.lcnbd")
bc_desc = load("out/blockchain/share/logos-blockchain-module/blockchain_module.lcnbd")

storage_root = storage_desc["documents"][0]["root"].hex()
# lcn.storage_fetch canonical root (also present in storage_desc["documents"] or implements)
storage_fetch_root = "09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429"
delivery_root = delivery_desc["documents"][0]["root"].hex()

# blockchain_module.lcnbd lists primary (v2) first and extended v1 in documents:
bc_v2_root = bc_desc["documents"][0]["root"].hex()
bc_v1_root = bc_desc["extends"][0].hex() if "extends" in bc_desc else bc_desc["documents"][1]["root"].hex()

storage_cfg_decl = pathlib.Path("out/storage/configuration-declaration.cbor").read_bytes().hex()
delivery_cfg_decl = pathlib.Path("out/delivery/configuration-declaration.cbor").read_bytes().hex()

# Build deterministic CBOR lcn.configuration_declaration for blockchain_config.cddl:
bc_cfg_doc = pathlib.Path("out/blockchain/share/logos-blockchain-module/blockchain_config.cddl").read_text("utf-8")
bc_cfg_meta = bc_desc["configuration"]
bc_cfg_root = bc_cfg_meta["document"]["root"]
bc_cfg_sub = next(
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

print(f"STORAGE_ROOT={storage_root}")
print(f"STORAGE_FETCH_ROOT={storage_fetch_root}")
print(f"DELIVERY_ROOT={delivery_root}")
print(f"BC_V2_ROOT={bc_v2_root}")
print(f"BC_V1_ROOT={bc_v1_root}")
print(f"STORAGE_CFG_DECL={storage_cfg_decl}")
print(f"DELIVERY_CFG_DECL={delivery_cfg_decl}")
print(f"BC_CFG_DECL={bc_cfg_decl}")
PY

. ./cfg/roots.env
```

---

## 4. Writing the Three Module Configuration Files

All three modules load their typed configuration at initialization (`live_reconfiguration = false`).

### 4.1 Storage (`cfg/storage.diag`)

Every field is optional; the module stores its node key and block store inside `<session>/state/modules/storage/`.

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

### 4.2 Delivery (`cfg/delivery.diag`)

`dns_name_servers` is required and must be non-empty.

```sh
cat > cfg/delivery.diag <<'EOF'
{
  "listen_ip": "127.0.0.1",
  "tcp_port": 0,
  "quic": true,
  "discv5": false,
  "discovery": "none",
  "dns_name_servers": ["127.0.0.1"],
  "log_level": "info"
}
EOF
```

> **Joining a live Delivery network:** Add `"preset": "logos.dev"` (or `"logos.test"`), set `"discv5": true`, `"discovery": "builtin-kad"`, and point `dns_name_servers` at reachable resolvers (e.g., `["1.1.1.1", "8.8.8.8"]`). Note that `"twn"` / `cluster_id: 1` require an external RLN provider module and are refused without one.

### 4.3 Blockchain (`cfg/blockchain.diag`)

`blockchain_module` requires `deployment`, `network` (`listen_host`, non-zero `port`, `nat`), `blend` (distinct non-zero `port`), and `time.ntp_server`.

For a local standalone node using the compiled-in deployment (or point `"deployment": {"file": "/abs/path/to/standalone-deployment-flat.yaml"}` at a custom devnet/testnet deployment file):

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

> **Joining a live Blockchain testnet/devnet:**
> - Point `"deployment": {"file": "/abs/path/to/deployment.yaml", "sha256": h'<64-hex>'}` at the network's deployment file (or keep `"built-in"` if matching).
> - Set `"network": { "listen_host": "0.0.0.0", "port": 30000, "nat": "traversal", "initial_peers": ["/ip4/.../udp/.../quic-v1"] }`.
> - Point `"time": {"ntp_server": "pool.ntp.org:123"}` at a real NTP server (`127.0.0.1:9` disables outbound NTP for offline testing).
> - Omit `prolonged_bootstrap_period` to use the network default (1 hour).

---

## 5. Daemon Configuration & Capability-Authority Policy

### 5.1 `cfg/daemon-config.diag`

Note the recommended node deadlines (`stop_deadline_ms: 15000`, `shutdown_grace_ms: 20000`, `transport.write_stall_timeout_ms: 10000`) and keeping `module_host_env` unset so none of `blockchain_module`'s 24 forbidden environment variables leak into its Module Host.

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
  "orchestration": {
    "start": ["storage", "delivery", "blockchain"],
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

Grant `lcn_call` access to discover, call, and subscribe to all three modules (including `discover` on `storage_module`'s `lcn.storage_fetch` and `blockchain_module`'s extended `v1` contract—required for `describe_provider` to succeed), and grant each module `publish-event` on its own primary contract:

```sh
cat > cfg/policy.diag <<EOF
[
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
  --module-config delivery=@cfg/delivery.diag \
  --module-config blockchain=@cfg/blockchain.diag

logosctl daemon start --wait-ready
```

Check overall daemon and module health:

```sh
logosctl status
logosctl module ls
```

Expected: `storage`, `delivery`, and `blockchain` all appear in state `ready`. If anything fails to start, inspect `$LOGOSCTL_SESSION_DIR/logs/logosd.log`.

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

### 7.2 Delivery (`delivery_module`)

`delivery_module` starts its inner networking stack asynchronously after `_MODULE_init`, so check `node_state` (or subscribe to `node_state_changed`) until it reaches `"running"`:

```sh
logosctl describe delivery_module
logosctl call delivery_module node_state
logosctl call delivery_module version
logosctl call delivery_module connection_status
logosctl call delivery_module node_info field=peer-id
logosctl call delivery_module node_info field=multiaddrs

# Subscribe to a content topic and publish a message
logosctl call delivery_module subscribe content_topic=/logos/1/demo/proto

# In another terminal, stream incoming messages:
#   logosctl --session-dir /tmp/logos-node subscribe delivery_module message_received --for 60s

printf 'hello logos delivery' > msg.bin
logosctl call delivery_module send content_topic=/logos/1/demo/proto payload=@msg.bin
```

### 7.3 Blockchain (`blockchain_module`)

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

- Persistent state lives under `$LOGOSCTL_SESSION_DIR/state/modules/{storage,delivery,blockchain}/` (directories `0700`, key files `0600`).
- **Always stop `logosd` before backing up `$LOGOSCTL_SESSION_DIR/state/`.**
- `blockchain/keystore.yaml` holds the node's keys and funds; keep the session on an encrypted volume if disk-level confidentiality is required.
- Inspect or purge state of retired instances offline:

  ```sh
  logosctl state list
  logosctl state purge <retired-instance> --yes
  ```

- To upgrade a module library to a new artifact hash while preserving its state, follow the replacement + `state_transfers` workflow in [DAEMON.md §11](DAEMON.md#11-state-protection) (use `mode: "move"` for `blockchain` so two instances never clone the same keystore).

### Important `blockchain_module` Operational Caveats

- **Local HTTP API:** The underlying blockchain node starts an unauthenticated HTTP API on `127.0.0.1:<ephemeral-port>`. Run the node only on a host where all local users are trusted (see [DEPLOYMENT.md §26](DEPLOYMENT.md#26-payload-modules)).
- **Threads:** By default `blockchain_module` starts one Tokio worker per CPU core. To cap workers, pass `"module_host_env": ["TOKIO_WORKER_THREADS"]` in `daemon-config.diag`'s `runtime` section and set `TOKIO_WORKER_THREADS` in `logosd`'s environment. Never pass any of the 24 blockchain config env vars in `module_host_env`.
- **Single instance per process:** Both `delivery_module` and `blockchain_module` must always run as `hosted_dynamic` (`placement: "process"`), never `direct_dynamic`.
