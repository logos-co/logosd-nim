# logosd & logosctl Tutorial

This guide gets a local `logosd` daemon running, introduces `logosctl`, walks through building cross-language Logos modules in **Rust**, **Nim**, **C++**, and **Plain C**, and shows how to **package, sign, index, install, run, and upgrade** them live through the built-in **Package Manager (`logos_package_manager`)** backed by the bundled **`lcn_local_store`** provider. Every build uses Nix.

> For the complete daemon specification, wire formats, and policy details, see [DAEMON.md](DAEMON.md) and [DEPLOYMENT.md](DEPLOYMENT.md). For running a full Testnet v0.4 Storage + Delivery + RLN + Blockchain + OpenMetrics node, see [RUN-A-NODE.md](RUN-A-NODE.md).

---

## 1. Prerequisites & Building with Nix

You need Nix with flakes enabled on Linux (`x86_64-linux`, `aarch64-linux`) or macOS (`aarch64-darwin`), plus `jq` for extracting JSON fields in shell snippets.

Build the daemon, CLI shell, packaging tool, and schema compiler:

```sh
mkdir -p ~/logos-tutorial && cd ~/logos-tutorial

# 1. logosd (bundles logos-module-host, logos_keyholder, logos_remote,
#    liblcn_call, liblogos_package_manager, and liblcn_local_store + metadata)
nix build 'github:logos-co/logosd-nim#logosd' -o out/logosd

# 2. logosctl CLI shell (links its companion logosd beside it in bin/)
nix build 'github:logos-co/logosd-nim#logosctl' -o out/logosctl

# 3. lcn-pkg (SLH-DSA-SHA2-192s keygen, LGX packing/signing, repo-sync, catalog-from)
nix build 'github:logos-co/logos-core-nim#lcn-pkg' -o out/lcn-pkg

# 4. lcn-common (CDDL contract compiler -> .lcnbd descriptions, headers, exports)
nix build 'github:logos-co/logos-sdk-common#lcn-common' -o out/lcn-common

export PATH="$PWD/out/logosctl/bin:$PWD/out/lcn-pkg/bin:$PWD/out/lcn-common/bin:$PATH"

# Python with cbor2, which §4.4 and Appendix A read descriptors with:
lcn_python() {
  nix shell --impure --expr 'with builtins.getFlake "nixpkgs"; legacyPackages.${builtins.currentSystem}.python3.withPackages (p: [ p.cbor2 ])' -c python3 "$@"
}

logosctl version
lcn-pkg --help | head -n 5
```

> **Tip (macOS):** Keep `-o out/...` garbage-collection roots for every built package. On macOS, rebuilding a shared library from the same commit can produce different bytes (and therefore a different BLAKE3-256 hash). Signed `.lgx` packages carry their own verified binaries inside `package_manager`'s store, while `lcn_local_store`'s pinned hash in `daemon-config.cbor` stays valid as long as `out/logosd` is kept. See [DEPLOYMENT.md §22](DEPLOYMENT.md#22-builds).

---

## 2. Quickstart: Your First `logosd` Session

Every `logosd` instance owns one **session directory** (mode `0700`, default `~/.logos-core`, overridable via `--session-dir` or `$LOGOSCTL_SESSION_DIR`).

> **Path length limit:** Keep the session directory path at most **75 bytes on macOS** (or **79 bytes on Linux**) so Unix-domain transport endpoints under `<session>/run/ep/` fit in `sun_path`. Short paths such as `/tmp/lcn-demo` work everywhere.

```sh
export LOGOSCTL_SESSION_DIR=/tmp/lcn-demo

# 1. Create the session layout, Runtime ID (UUIDv4), evidence key, trust file, and default daemon-config.
#    (Pass --development for local dev sessions that accept dev-signed LGX packages.)
logosctl init

# 2. Start logosd in the background (logs go to $LOGOSCTL_SESSION_DIR/logs/logosd.log).
logosctl daemon start --wait-ready

# 3. Inspect the running daemon and its built-in system instances.
logosctl status
logosctl module ls
```

You will see the built-in system instances (`logos_module_loader`, `orchestrator`, `authority`, `logosctl`, and the lazily started CLI module `lcn_call`).

Stop the daemon cleanly when done:

```sh
logosctl daemon stop --wait
```

You can inspect the generated daemon configuration template at any time:

```sh
logosctl init --print-template
```

---

## 3. Building Example Modules (Rust, Nim, C++, Plain C)

Next we build two simple contracts so modules in different languages can call each other through `logosd` routes **and** be called directly via `logosctl`:

1. **`counter_module`** (provider): maintains an in-memory counter, exposes `counter.increment` and `counter.get`, and publishes `counter.ticked_event`.
2. **`relay_module`** (consumer + provider): opens a Runtime route to `counter_module`, exposes `relay.bump_twice` (which calls `counter.increment` twice), and returns both readings.

Because Logos contracts are language-neutral CBOR/CDDL interfaces, **any** `relay_module` implementation (Nim or C++) can talk to **any** `counter_module` implementation (Rust or Plain C) without knowing what language the other side is written in.

### 3.1 The Shared Contracts (CDDL)

Create a `contracts/` directory with both contract definitions:

**`contracts/counter_module.cddl`**:

```cddl contracts/counter_module.cddl
; -- metadata --
_module = "counter_module"

counter.increment_request = {
  step: uint64,
}

counter.increment_response = {
  value: uint64,
  by: tstr .size (1..64),
}

counter.get_request = {}

counter.get_response = {
  value: uint64,
}

counter.ticked_event = {
  value: uint64,
}
```

**`contracts/relay_module.cddl`**:

```cddl contracts/relay_module.cddl
; -- metadata --
_module = "relay_module"

relay.bump_twice_request = {
  step: uint64,
}

relay.bump_twice_response = {
  first: uint64,
  second: uint64,
  source: tstr .size (1..64),
}
```

Compile both CDDL contracts into language-neutral binary descriptions (`.lcnbd`) using `lcn-common`:

```sh
mkdir -p generated
lcn-common describe --out:generated contracts/counter_module.cddl
lcn-common describe --out:generated contracts/relay_module.cddl
```

---

### 3.2 Rust Provider (`counter_module`)

The Rust SDK (`github:logos-co/logos-sdk-rust`) generates typed bindings from `.lcnbd`, keeps author code 100% safe (`#![deny(unsafe_code)]`), and packages `.so`/`.dylib` artifacts via `lib.mkLogosRustModule`.

1. Generate Rust bindings and canonical export lists:

   ```sh
   nix build 'github:logos-co/logos-sdk-rust#logos-sdk-gen' -o out/logos-sdk-gen
   ./out/logos-sdk-gen/bin/logos-sdk-gen \
     render --out rust-counter/src/generated generated/counter_module.lcnbd
   cp generated/counter_module.lcnbd rust-counter/
   ```

   The description is copied because a flake reads only files inside its own directory.

2. **`rust-counter/Cargo.toml`**:

   ```toml rust-counter/Cargo.toml
   [package]
   name = "counter-module"
   version = "0.1.0"
   edition = "2021"

   [lib]
   name = "counter_module"
   crate-type = ["cdylib"]

   [dependencies]
   logos-sdk = { git = "https://github.com/logos-co/logos-sdk-rust" }
   ```

   The crate and `logos-sdk-gen` must be of one release, since the generated code calls the crate. Nothing here pins one. To pin a release, name its tag in all three places: `github:logos-co/logos-sdk-rust/<tag>` in step 1 and in `flake.nix`, and `tag = "<tag>"` beside `git` here.

3. **`rust-counter/src/lib.rs`**:

   ```rust rust-counter/src/lib.rs
   #![deny(unsafe_code)]

   #[allow(unsafe_code)]
   #[rustfmt::skip]
   mod generated {
       pub mod counter_module_types;
       pub mod counter_module_provider;
       pub mod counter_module_module;

       // The generated files look for it here, beside them.
       pub type Hooks = logos_sdk::provider::SharedHooks<
           counter_module_provider::Runtime<super::imp::Counter>,
       >;
   }

   pub use generated::counter_module_module::*;

   #[forbid(unsafe_code)]
   mod imp {
       use super::generated::counter_module_provider::Provider;
       use super::generated::counter_module_types::counter::{
           GetRequest, GetResponse, IncrementRequest, IncrementResponse, TickedEvent,
       };
       use logos_sdk::failure::Failure;
       use logos_sdk::provider::{Caller, ModuleInit, Services};
       use logos_sdk::typed::BoundedText;
       use std::sync::atomic::{AtomicU64, Ordering};

       pub struct Counter {
           services: Services,
           value: AtomicU64,
       }

       impl Provider for Counter {
           fn init(init: ModuleInit) -> Result<Self, Failure> {
               Ok(Self {
                   services: init.services,
                   value: AtomicU64::new(0),
               })
           }

           fn increment(&self, req: IncrementRequest) -> Result<IncrementResponse, Failure> {
               let next = self.value.fetch_add(req.step, Ordering::SeqCst).wrapping_add(req.step);
               let _ = self.services.publish(&TickedEvent { value: next });
               let caller = match self.services.caller() {
                   Ok(Caller::Module { module_instance, .. }) => module_instance,
                   _ => "unknown".into(),
               };
               Ok(IncrementResponse {
                   value: next,
                   by: BoundedText::new(caller)
                       .unwrap_or_else(|_| BoundedText::new("caller").expect("valid")),
               })
           }

           fn get(&self, _req: GetRequest) -> Result<GetResponse, Failure> {
               Ok(GetResponse {
                   value: self.value.load(Ordering::SeqCst),
               })
           }
       }
   }
   ```

4. **`rust-counter/flake.nix`** & build:

   ```nix rust-counter/flake.nix
   {
     inputs = {
       logos-sdk-rust.url = "github:logos-co/logos-sdk-rust";
       nixpkgs.follows = "logos-sdk-rust/nixpkgs";
     };

     outputs = { self, nixpkgs, logos-sdk-rust }:
       let
         systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
         forAll = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
       in {
         packages = forAll (system: pkgs: {
           default = logos-sdk-rust.lib.mkLogosRustModule {
             inherit system;
             pname = "counter-module";
             src = ./.;
             moduleName = "counter_module";
             exportsFile = if pkgs.stdenv.hostPlatform.isDarwin
               then ./src/generated/counter_module.exports
               else ./src/generated/counter_module.map;
             descFile = ./counter_module.lcnbd;
             placement = "process";
             lintSrcDir = "src";
             # The build is offline: Nix fetches the crates that Cargo.lock names.
             cargoLock = {
               lockFile = ./Cargo.lock;
               allowBuiltinFetchGit = true;
             };
           };
         });
       };
   }
   ```

   ```sh
   # Once, and again after each change of Cargo.toml: writes rust-counter/Cargo.lock.
   nix shell nixpkgs#cargo -c cargo generate-lockfile --manifest-path rust-counter/Cargo.toml

   nix build ./rust-counter -o out/rust-counter
   # Artifact: out/rust-counter/lib/libcounter_module.{so,dylib}
   # Conformance check:
   nix build --no-link "./rust-counter#packages.$(nix eval --impure --raw --expr builtins.currentSystem).default.conformCheck"
   ```

---

### 3.3 Nim Consumer + Provider (`relay_module` calling `counter_module`)

The Nim SDK (`github:logos-co/logos-sdk-nim`) generates both provider kits (`lcn-gen kit`) and typed consumer clients (`lcn-gen calls`).

1. Generate Nim provider kit for `relay_module` and typed client calls for `counter_module`:

   ```sh
   nix build 'github:logos-co/logos-sdk-nim#lcn-gen' -o out/lcn-gen
   mkdir -p nim-relay/generated
   ./out/lcn-gen/bin/lcn-gen kit   --out:nim-relay/generated contracts/relay_module.cddl
   ./out/lcn-gen/bin/lcn-gen calls --out:nim-relay/generated contracts/counter_module.cddl
   cp contracts/counter_module.cddl contracts/relay_module.cddl nim-relay/
   ```

2. **`nim-relay/relay_impl.nim`**:

   ```nim nim-relay/relay_impl.nim
   {.used.}
   import std/locks
   import ./generated/[relay_module_kit, counter_module_calls]
   import logos_sdk/kit/routes
   import logos_sdk_common/cbor
   import logos_sdk_common/iface/[accept, surface]

   const CounterCddl = staticRead("counter_module.cddl")

   type
     Relay* = ref object
       lock: Lock
       set: RouteSet
       route: string ## the Runtime's name for the route to the counter
       counter: RouteHandle ## its handle; nil when there is no route

   proc initModule(_: type Relay, init: ModuleInit): Result[Relay, InvocationFailure] =
     var r = Relay(set: ?newRouteSet(init.services))
     initLock(r.lock)
     ok(r)

   proc destroyModule(r: Relay) =
     discard r.set.close()
     deinitLock(r.lock)

   proc failed(what: string, code: ErrorCode): InvocationFailure =
     ## What a method answers when a call of its own failed. A method may not pass on every code: the caller
     ## would get NOT_READY or NOT_AUTHORISED as a MODULE_ERROR with no message. So the message has the code.
     failure(ecModule, what & ": " & $code)

   proc openRoute(r: Relay): Result[void, InvocationFailure] =
     ## Opens a route to whichever instance provides counter_module's primary contract.
     # The contract's root and the logos.schema_response that names it:
     let cs = acceptContractSet(CounterCddl).valueOr:
       return err(failure(ecModule, $error))
     let schema = schemaResponse(cs, cs.primary.root).valueOr:
       return err(failure(ecModule, error))
     let opened = r.set.openRoute(
       cs.primary.root, encodeCbor(schema), cardinality = Cardinality.Single
     ).valueOr:
       return err(failed("no route to counter_module", error.code))
     if opened.routes.len == 0:
       return err(failure(ecModule, "no route to counter_module"))
     r.route = opened.routes[0].record.route
     r.counter = opened.routes[0].handle.valueOr:
       # The route is open, but has no handle here. Unclosed, each further call would leave one more behind.
       discard r.set.closeRoute(r.route)
       return err(failed("no route to counter_module", error.code))
     ok()

   proc increment(
       r: Relay, step: uint64
   ): Result[CounterIncrementResponse, InvocationFailure] =
     ## One call to the counter. The first one opens the route, so the counter may start after this module.
     if r.counter.isNil:
       ?r.openRoute()
     let answer = r.counter.invoke(CounterIncrementRequest(step: step))
     if answer.isErr:
       if answer.error.code in {ecNotAuthorised, ecNotReady, ecTransport}:
         # The route has ended, or its connection has: the next call opens another one.
         discard r.set.closeRoute(r.route)
         discard r.set.release(r.counter)
         r.counter = nil
       return err(failed("counter_module's increment", answer.error.code))
     ok(answer.get)

   proc bumpTwice(
       r: Relay, req: RelayBumpTwiceRequest
   ): Result[RelayBumpTwiceResponse, InvocationFailure] =
     withLock r.lock:
       let a = ?r.increment(req.step)
       let b = ?r.increment(req.step)
       return ok(RelayBumpTwiceResponse(first: a.value, second: b.value, source: "nim:" & b.by))

   # The kit's template: it defines the C symbols that the Runtime loads.
   exportRelayModule(Relay)
   ```

   A route ends when the counter stops, and also when the decision that allowed it does: under §4.4's policy after an hour, unless `policy.decision_validity_ms` says otherwise. The call that finds the route ended fails, and the next one opens another. The relay never repeats a failed call itself. The C++ SDK has a route lease that does all of this and renews a route before its end (§3.4). The Nim SDK's lease takes over this part of the code once it exists.

3. **`nim-relay/flake.nix`** & build:

   ```nix nim-relay/flake.nix
   {
     inputs = {
       logos-sdk-nim.url = "github:logos-co/logos-sdk-nim";
       # The revisions that the SDK is locked to.
       logos-sdk-common.follows = "logos-sdk-nim/logos-sdk-common";
       nixpkgs.follows = "logos-sdk-nim/nixpkgs";
     };

     outputs = { self, nixpkgs, logos-sdk-common, logos-sdk-nim }:
       let
         systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
         forAll = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
       in {
         packages = forAll (system: pkgs:
           let
             t = logos-sdk-nim.lib.forSystem system;
             # The Nim packages in the SDK's lock file (results, chronos and others).
             deps = logos-sdk-nim.lib.mkDeps {
               inherit pkgs;
               lockFile = "${logos-sdk-nim}/nimble.lock";
               hashesFile = "${logos-sdk-nim}/nix/nimble-deps.json";
               overrides.logos_sdk_common = logos-sdk-common;
             };
             ext = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
             exportFlags = if pkgs.stdenv.hostPlatform.isDarwin
               then "--passL:-Wl,-exported_symbols_list,generated/relay_module_kit.exports --passL:-Wl,-install_name,@rpath/librelay_module.dylib"
               else "--passL:-Wl,--version-script=generated/relay_module_kit.map";
           in {
             default = t.mkNimDerivation { inherit (t) nim; inherit deps; } {
               pname = "nim-relay-module";
               version = "0.1.0";
               src = ./.;
               # What the LGX bundler calls the package (§4.2, option B).
               passthru.logosPackage = { package = "example.relay"; version = "1.0.0"; };
               buildPhase = ''
                 mkdir -p build
                 cp nimble.paths nim.cfg # where the packages of `deps` are
                 nim c --app:lib --mm:orc -d:release -d:noSignalHandler \
                   --path:${logos-sdk-nim} \
                   --import:logos_sdk_common/base/hostsignals \
                   --nimMainPrefix:librelay_module \
                   ${exportFlags} \
                   -o:build/librelay_module${ext} \
                   relay_impl.nim
               '';
               installPhase = ''
                 install -Dm755 build/librelay_module${ext} -t $out/lib/
                 install -Dm444 relay_module.cddl -t $out/
               '';
             };
           });
       };
   }
   ```

   ```sh
   nix build ./nim-relay -o out/nim-relay
   # Artifact: out/nim-relay/lib/librelay_module.{so,dylib}
   ```

---

### 3.4 C++20 Consumer + Provider (`relay_module` calling `counter_module`)

The C++ SDK (`github:logos-co/logos-sdk-cpp`) generates header-only C++20 provider bases, consumer clients, and export lists, and packages modules via `lib.mkLogosCppModule` (statically linking `libstdc++`/`libgcc` on Linux by default).

1. Generate the `relay_module` provider and the `counter_module` client, and put the C headers that `lcn-common describe` wrote beside them:

   ```sh
   mkdir -p cpp-relay/generated
   nix build 'github:logos-co/logos-sdk-cpp#logos-sdk-cpp' -o out/logos-sdk-cpp
   ./out/logos-sdk-cpp/bin/logos-cpp-gen render generated/relay_module.lcnbd   --out:cpp-relay/generated
   ./out/logos-sdk-cpp/bin/logos-cpp-gen render generated/counter_module.lcnbd --out:cpp-relay/generated
   ./out/logos-sdk-cpp/bin/logos-cpp-gen client generated/counter_module.lcnbd --out:cpp-relay/generated
   cp generated/{logos_types,relay_module_types,counter_module_types}.h cpp-relay/generated/
   cp generated/relay_module.lcnbd cpp-relay/
   ```

   The client uses the types that `render` writes for `counter_module`. It also carries the contract's root and schema, which its `route_request()` puts into a route request.

2. **`cpp-relay/src/relay_impl.cpp`**:

   ```cpp cpp-relay/src/relay_impl.cpp
   #include "relay_module.hpp"
   #include "counter_module_client.hpp"

   #include <logos/sdk/consumer.hpp>
   #include <memory>
   #include <string>
   #include <utility>

   namespace {

   using namespace logos::sdk;
   using logos::client::CounterModuleClient;
   using logos::module::RelayModuleBase;

   // What a method answers when a call of its own failed. A method may not pass on every code: the caller would
   // get NOT_READY or NOT_AUTHORISED as a MODULE_ERROR with no message. So the message has the code.
   Failure failed(const Failure& why) {
       return Failure(ErrorCode::Module, "counter_module's increment: " + std::string(name(why.code)));
   }

   class RelayModule final : public RelayModuleBase {
   public:
       RelayModule(RouteSet set, RouteLease counter) : set_(std::move(set)), counter_(std::move(counter)) {}

       // Closes the lease and its route too.
       void destroy() noexcept override { set_.close(); }

       Result<::relay::Bump_twice_response> bump_twice(
           Invocation&, const ::relay::Bump_twice_request& req) override {
           ::counter::Increment_request inc;
           inc.step = req.step;
           auto a = counter_.increment(inc);
           if (!a) return unexpected(failed(a.error()));
           auto b = counter_.increment(inc);
           if (!b) return unexpected(failed(b.error()));

           ::relay::Bump_twice_response resp;
           resp.first = a->value;
           resp.second = b->value;
           resp.source = "cpp:" + b->by;
           return resp;
       }

   private:
       RouteSet set_;
       CounterModuleClient counter_;
   };

   }  // namespace

   namespace logos {
   namespace module LOGOS_SDK_HIDDEN {

   ::logos::sdk::Result<std::unique_ptr<RelayModuleBase>> create_relay_module(
       const ::logos::sdk::ModuleInit& init) {
       auto set = RouteSet::create(init.services);
       if (!set) return unexpected(Failure(ErrorCode::NotReady, "no Runtime Control binding"));
       // A route to whichever instance provides counter_module's primary contract. The first call opens it, so
       // the counter may start after this module.
       auto counter = set.lease(CounterModuleClient::route_request());
       if (!counter) return unexpected(std::move(counter).error());
       return std::unique_ptr<RelayModuleBase>(std::make_unique<RelayModule>(std::move(set), std::move(*counter)));
   }

   }  // namespace module
   }  // namespace logos
   ```

   `set.lease` gives a route lease. It renews the route before its end, opens another one when the counter was replaced (§4.6), and repeats a call only when the first one never reached the counter.

3. **`cpp-relay/CMakeLists.txt`**:

   ```cmake cpp-relay/CMakeLists.txt
   cmake_minimum_required(VERSION 3.24)
   project(relay_module LANGUAGES CXX)
   set(CMAKE_CXX_STANDARD 20)
   set(CMAKE_CXX_STANDARD_REQUIRED ON)

   find_package(LogosSdk REQUIRED)

   add_library(relay_module SHARED
     "${LOGOS_GENERATED_DIR}/relay_module_module.cpp"
     src/relay_impl.cpp)
   target_include_directories(relay_module PRIVATE "${LOGOS_GENERATED_DIR}")
   target_compile_options(relay_module PRIVATE -Wall -Wextra -Wpedantic -Werror)

   logos_configure_module_target(
     TARGET relay_module
     EXPORTS_MAP "${LOGOS_GENERATED_DIR}/relay_module.map"
     EXPORTS_EXP "${LOGOS_GENERATED_DIR}/relay_module.exp"
     PLACEMENT "${LOGOS_PLACEMENT}"
   )
   ```

4. **`cpp-relay/flake.nix`** & build:

   ```nix cpp-relay/flake.nix
   {
     inputs = {
       logos-sdk-cpp.url = "github:logos-co/logos-sdk-cpp";
       nixpkgs.follows = "logos-sdk-cpp/nixpkgs";
     };

     outputs = { self, nixpkgs, logos-sdk-cpp }:
       let
         systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
         forAll = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
       in {
         packages = forAll (system: pkgs: {
           default = logos-sdk-cpp.lib.mkLogosCppModule {
             inherit system;
             pname = "cpp-relay-module";
             src = ./.;
             moduleName = "relay_module";
             exportsFile = if pkgs.stdenv.hostPlatform.isDarwin
               then ./generated/relay_module.exp
               else ./generated/relay_module.map;
             descFile = ./relay_module.lcnbd;
             placement = "process";
             cmakeFlags = [ "-DLOGOS_GENERATED_DIR=${./generated}" ];
           };
         });
       };
   }
   ```

   ```sh
   nix build ./cpp-relay -o out/cpp-relay
   # Artifact: out/cpp-relay/lib/librelay_module.{so,dylib}
   # Conformance check:
   nix build --no-link "./cpp-relay#packages.$(nix eval --impure --raw --expr builtins.currentSystem).default.conformCheck"
   ```

---

### 3.5 Plain C Provider (`counter_module` with only `logos-sdk-common`)

A module can also implement the Logos C ABI directly in C17 with no language SDK runtime—only `logos_types.h`, the generated contract header, and the canonical export list from `lcn-common`.

The required C symbols for a synchronous provider `counter_module` are:

- `logos_counter_module_MODULE_name`
- `logos_counter_module_MODULE_init`
- `logos_counter_module_MODULE_destroy`
- `logos_counter_module_MODULE_call_surface`
- `logos_counter_module_MODULE_free`
- `logos_counter_module_MODULE_dispatch`
- Typed C entry points as `counter_module_types.h` declares them: `logos_counter_module_CALL_counter_Increment`, `logos_counter_module_CALL_counter_Get`

A module without an SDK checks each request itself. It answers `INVALID_PARAMS` with a detail that says why: the bytes are not CBOR, not in the deterministic form, or not what the contract asks for. Only a request with too many arrays and maps in each other gets no detail.

```sh
mkdir -p c-counter/src
cp contracts/counter_module.cddl c-counter/
```

**`c-counter/src/counter_module.c`**:

```c c-counter/src/counter_module.c
#include "logos_types.h"
#include "counter_module_types.h"
#include "counter_call_surface.h" /* generated during Nix build from counter_module.lcnbd */

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define EXPORT __attribute__((visibility("default")))

struct logos_module_context {
    _Atomic uint64_t value;
    void* publish_user_data;
    logos_publish_fn publish;
};

static logos_result_t ok_res(void) {
    return (logos_result_t){LOGOS_OK, NULL, NULL, 0};
}

static logos_result_t err_res(logos_error_code_t code, const char* msg) {
    return (logos_result_t){code, msg, NULL, 0};
}

/* Minimal deterministic CBOR encoder for uint64. */
static size_t cbor_put_uint(uint8_t* dst, uint8_t major, uint64_t v) {
    uint8_t m = (uint8_t)(major << 5);
    if (v < 24) { dst[0] = (uint8_t)(m | v); return 1; }
    if (v <= 0xff) { dst[0] = (uint8_t)(m | 24); dst[1] = (uint8_t)v; return 2; }
    if (v <= 0xffff) {
        dst[0] = (uint8_t)(m | 25);
        dst[1] = (uint8_t)(v >> 8); dst[2] = (uint8_t)v;
        return 3;
    }
    if (v <= 0xffffffffu) {
        dst[0] = (uint8_t)(m | 26);
        for (int i = 0; i < 4; ++i) dst[1 + i] = (uint8_t)(v >> (24 - 8 * i));
        return 5;
    }
    dst[0] = (uint8_t)(m | 27);
    for (int i = 0; i < 8; ++i) dst[1 + i] = (uint8_t)(v >> (56 - 8 * i));
    return 9;
}

static size_t cbor_put_text(uint8_t* dst, const char* s) {
    size_t n = strlen(s);
    size_t off = cbor_put_uint(dst, 3, (uint64_t)n);
    memcpy(dst + off, s, n);
    return off + n;
}

/* Why a request is refused: the detail of INVALID_PARAMS, {"reason": <text>} in CBOR. */
typedef struct {
    const char* cbor;
    size_t len;
} refusal_t;

#define REFUSAL(text) {text, sizeof(text) - 1}
static const refusal_t MALFORMED = REFUSAL("\xa1\x66reason\x6emalformed-cbor");
static const refusal_t NON_DETERMINISTIC = REFUSAL("\xa1\x66reason\x76non-deterministic-cbor");
static const refusal_t SCHEMA_MISMATCH = REFUSAL("\xa1\x66reason\x6fschema-mismatch");
static const refusal_t TOO_DEEP = {NULL, 0}; /* this one has no detail */
#define MAX_DEPTH 128 /* arrays and maps in each other; no limit may be lower */

static logos_result_t refuse(const refusal_t* why) {
    return (logos_result_t){LOGOS_ERR_INVALID_PARAMS, "the request is not valid",
                            (const uint8_t*)why->cbor, why->len};
}

/* What is left to read of a request. `det` goes false at a form that is well-formed CBOR and not deterministic. */
typedef struct {
    const uint8_t* p;
    const uint8_t* end;
    bool det;
} reader_t;

/* Reads the head of an item: its major type, and its value or length. `open`: no length is given, and a
   break ends the item. False: it is not well-formed. */
static bool read_head(reader_t* r, uint8_t* major, uint64_t* n, bool* open) {
    if (r->p == r->end) return false;
    uint8_t info = *r->p & 0x1f;
    *major = (uint8_t)(*r->p++ >> 5);
    *open = info == 31;
    *n = info;
    if (info < 24 || *open) return true;
    if (info > 27) return false;
    size_t bytes = (size_t)1 << (info - 24);
    if ((size_t)(r->end - r->p) < bytes) return false;
    *n = 0;
    while (bytes-- > 0) *n = (*n << 8) | *r->p++;
    /* The shortest form is the only one allowed. */
    if (info == 24 ? *n < 24 : (*n >> (8u << (info - 25))) == 0) r->det = false;
    return *major != 7 || info != 24 || *n >= 32;
}

/* Reads one item with all that is in it, `depth` arrays and maps deep. NULL: it is well-formed. */
static const refusal_t* read_item(reader_t* r, int depth) {
    uint8_t major;
    uint64_t n;
    bool open;
    do {
        if (!read_head(r, &major, &n, &open)) return &MALFORMED;
        if (open && (major < 2 || major > 5)) return &MALFORMED;
        /* Not allowed: an open length, a tag, and of the simple values and floats all but false and true. */
        if (open || major == 6 || (major == 7 && n != 20 && n != 21)) r->det = false;
    } while (major == 6); /* a tag stands before its item */
    uint64_t rest = (uint64_t)(r->end - r->p);
    if (major < 2 || major == 7) return NULL;
    if (major < 4 && !open) { /* bytes or text */
        if (n > rest) return &MALFORMED;
        r->p += n;
        return NULL;
    }
    if (major >= 4 && depth == MAX_DEPTH) return &TOO_DEEP;
    if (major == 4 && !open && n > rest) return &MALFORMED;
    if (major == 5 && !open) { /* a key and a value for each entry */
        if (n > rest / 2) return &MALFORMED;
        n *= 2;
    }
    for (uint64_t i = 0; open || i < n; ++i) {
        if (open && r->p < r->end && *r->p == 0xff) { /* the break */
            ++r->p;
            return major == 5 && i % 2 == 1 ? &MALFORMED : NULL;
        }
        /* Open bytes and text are made of parts of the same type that have a length. */
        if (major < 4 && (r->p == r->end || *r->p >> 5 != major || (*r->p & 0x1f) == 31)) return &MALFORMED;
        const refusal_t* why = read_item(r, depth + 1);
        if (why) return why;
    }
    return NULL;
}

/* Is it one item of deterministic CBOR? A module with another contract has more to check: that the keys of
   a map are in the order of their encoded bytes, that no key is there twice (both NON_DETERMINISTIC), and
   that a text is UTF-8 (SCHEMA_MISMATCH). Here a request has one key at most, and no text beside it. */
static const refusal_t* check_cbor(const uint8_t* p, size_t len) {
    reader_t r = {p, p + len, true};
    const refusal_t* why = read_item(&r, 0);
    if (why) return why;
    if (r.p != r.end) return &MALFORMED;
    return r.det ? NULL : &NON_DETERMINISTIC;
}

/* {"step": <uint64>} */
static const refusal_t* read_step(const uint8_t* p, size_t len, uint64_t* step) {
    static const uint8_t key[] = {0xa1, 0x64, 's', 't', 'e', 'p'};
    const refusal_t* why = check_cbor(p, len);
    if (why) return why;
    if (len <= sizeof key || memcmp(p, key, sizeof key) != 0) return &SCHEMA_MISMATCH;
    reader_t value = {p + sizeof key, p + len, true};
    uint8_t major;
    bool open;
    (void)read_head(&value, &major, step, &open);
    return major == 0 ? NULL : &SCHEMA_MISMATCH;
}

EXPORT const char* logos_counter_module_MODULE_name(void) {
    return "counter_module";
}

EXPORT const uint8_t* logos_counter_module_MODULE_call_surface(size_t* out_len) {
    if (out_len) *out_len = sizeof(COUNTER_CALL_SURFACE_CBOR);
    return COUNTER_CALL_SURFACE_CBOR;
}

EXPORT logos_result_t logos_counter_module_MODULE_init(
    const logos_module_init_input_t* input,
    logos_module_context_t** out_context) {
    if (!out_context) return err_res(LOGOS_ERR_INVALID_PARAMS, "null init argument");
    *out_context = NULL;
    if (!input) return err_res(LOGOS_ERR_INVALID_PARAMS, "null init argument");
    if (input->abi_version != LOGOS_MODULE_INIT_ABI_VERSION ||
        input->struct_size < sizeof(logos_module_init_input_t)) {
        return err_res(LOGOS_ERR_VERSION_MISMATCH, "unsupported init ABI");
    }
    if (!input->publish) return err_res(LOGOS_ERR_INVALID_PARAMS, "the contract has an event: no publish callback");
    logos_module_context_t* ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return err_res(LOGOS_ERR_MODULE, "out of memory");
    atomic_init(&ctx->value, 0);
    ctx->publish_user_data = input->publish_user_data;
    ctx->publish = input->publish;
    *out_context = ctx;
    return ok_res();
}

EXPORT void logos_counter_module_MODULE_destroy(logos_module_context_t* ctx) {
    free(ctx);
}

EXPORT void logos_counter_module_MODULE_free(logos_module_context_t* ctx, void* ptr) {
    (void)ctx;
    free(ptr);
}

static void publish_tick(logos_module_context_t* ctx, uint64_t value) {
    uint8_t ev[32];
    size_t n = 0;
    ev[n++] = 0xa1; /* 1-entry map */
    n += cbor_put_text(ev + n, "value");
    n += cbor_put_uint(ev + n, 0, value);
    (void)ctx->publish(ctx->publish_user_data, "counter.ticked_event", ev, n);
}

EXPORT logos_result_t logos_counter_module_MODULE_dispatch(
    logos_module_context_t* ctx,
    const char* method,
    const uint8_t* params_cbor,
    size_t params_len,
    uint8_t** out_response_cbor,
    size_t* out_response_len) {
    if (!ctx || !method || !out_response_cbor || !out_response_len) {
        return err_res(LOGOS_ERR_INVALID_PARAMS, "null dispatch argument");
    }
    *out_response_cbor = NULL;
    *out_response_len = 0;

    if (strcmp(method, "increment") == 0) { /* the name without its namespace */
        uint64_t step = 0;
        const refusal_t* why = read_step(params_cbor, params_len, &step);
        if (why) return refuse(why);
        uint64_t next = atomic_fetch_add(&ctx->value, step) + step;
        publish_tick(ctx, next);
        /* Deterministic CBOR orders map keys by their encoded bytes: "by" (62 62 79) before "value" (65 76 ...). */
        uint8_t* buf = malloc(64);
        if (!buf) return err_res(LOGOS_ERR_MODULE, "out of memory");
        size_t n = 0;
        buf[n++] = 0xa2;
        n += cbor_put_text(buf + n, "by");
        n += cbor_put_text(buf + n, "plain-c");
        n += cbor_put_text(buf + n, "value");
        n += cbor_put_uint(buf + n, 0, next);
        *out_response_cbor = buf;
        *out_response_len = n;
        return ok_res();
    }

    if (strcmp(method, "get") == 0) {
        const refusal_t* why = check_cbor(params_cbor, params_len);
        if (!why && params_cbor[0] != 0xa0) why = &SCHEMA_MISMATCH; /* {} */
        if (why) return refuse(why);
        uint64_t cur = atomic_load(&ctx->value);
        uint8_t* buf = malloc(32);
        if (!buf) return err_res(LOGOS_ERR_MODULE, "out of memory");
        size_t n = 0;
        buf[n++] = 0xa1;
        n += cbor_put_text(buf + n, "value");
        n += cbor_put_uint(buf + n, 0, cur);
        *out_response_cbor = buf;
        *out_response_len = n;
        return ok_res();
    }

    return err_res(LOGOS_ERR_METHOD_NOT_FOUND, "unknown method");
}

EXPORT logos_result_t logos_counter_module_CALL_counter_Increment(
    logos_module_context_t* ctx,
    logos_response_owner_t* owner,
    uint64_t in_step,
    logos_tstr_size_1_64_t* out_by,
    uint64_t* out_value) {
    if (!ctx || !owner || !out_value || !out_by) return err_res(LOGOS_ERR_INVALID_PARAMS, "null");
    *owner = (logos_response_owner_t){NULL, NULL};
    uint64_t next = atomic_fetch_add(&ctx->value, in_step) + in_step;
    publish_tick(ctx, next);
    *out_value = next;
    *out_by = "plain-c";
    return ok_res();
}

EXPORT logos_result_t logos_counter_module_CALL_counter_Get(
    logos_module_context_t* ctx,
    logos_response_owner_t* owner,
    uint64_t* out_value) {
    if (!ctx || !owner || !out_value) return err_res(LOGOS_ERR_INVALID_PARAMS, "null");
    *owner = (logos_response_owner_t){NULL, NULL};
    *out_value = atomic_load(&ctx->value);
    return ok_res();
}
```

**`c-counter/flake.nix`** & build (generates headers, extracts `binding.call_surface` from `.lcnbd`, compiles C17, and runs `lcn-conform check`):

```nix c-counter/flake.nix
{
  inputs = {
    logos-sdk-common.url = "github:logos-co/logos-sdk-common";
    nixpkgs.follows = "logos-sdk-common/nixpkgs";
  };

  outputs = { self, nixpkgs, logos-sdk-common }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
    in {
      packages = forAll (system: pkgs:
        let
          lcnCommon = logos-sdk-common.packages.${system}.lcn-common;
          lcnConform = logos-sdk-common.packages.${system}.lcn-conform;
          py = pkgs.python3.withPackages (ps: [ ps.cbor2 ]);
          ext = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
          linkFlags = if pkgs.stdenv.hostPlatform.isDarwin
            then "-Wl,-exported_symbols_list,gen/counter_module.exports -Wl,-install_name,@rpath/libcounter_module.dylib"
            else "-Wl,--version-script=gen/counter_module.map -Wl,-z,defs";
        in {
          default = pkgs.stdenv.mkDerivation {
            pname = "c-counter-module";
            version = "0.1.0";
            src = ./.;
            nativeBuildInputs = [ lcnCommon lcnConform py ];
            buildPhase = ''
              mkdir -p gen
              lcn-common logos-types --out:gen
              lcn-common types    --out:gen --module:counter_module counter_module.cddl
              lcn-common describe --out:gen --module:counter_module counter_module.cddl
              lcn-common exports  --out:gen --module:counter_module counter_module.cddl
              python3 -c '
              import cbor2
              d = cbor2.load(open("gen/counter_module.lcnbd", "rb"))
              raw = d["binding"]["call_surface"]
              with open("gen/counter_call_surface.h", "w") as f:
                  f.write("static const uint8_t COUNTER_CALL_SURFACE_CBOR[] = {\n")
                  f.write(",".join(f"0x{b:02x}" for b in raw))
                  f.write("\n};\n")
              '
              $CC -std=c17 -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Wpedantic -Werror \
                -Igen -shared ${linkFlags} \
                src/counter_module.c -o libcounter_module${ext}
            '';
            doCheck = true;
            checkPhase = ''
              lcn-conform check ./libcounter_module${ext} \
                --module:counter_module --desc:gen/counter_module.lcnbd
            '';
            installPhase = ''
              install -Dm755 libcounter_module${ext} -t $out/lib/
              install -Dm444 counter_module.cddl -t $out/
            '';
          };
        });
    };
}
```

```sh
nix build ./c-counter -o out/c-counter
# Artifact: out/c-counter/lib/libcounter_module.{so,dylib}
```

---

## 4. Packaging, Installing, and Running Your Modules via Package Manager

The recommended way to deploy and manage modules under `logosd` is through the built-in **Package Manager (`logos_package_manager`)**:

- Modules are distributed as **SLH-DSA-SHA2-192s-signed `.lgx` archives** containing the canonical manifest, contract commitments, optional configuration schemas/defaults, and platform binaries.
- For local development and air-gapped repositories, `logosd` bundles **`lcn_local_store`**—a zero-dependency, read-only local-directory provider of `lcn.storage_fetch`.
- Once `local_store` and `package_manager` are running, you install, start, inspect, and upgrade modules **live with zero `daemon-config` boilerplate per module**.

Pick any provider (`out/rust-counter` or `out/c-counter`) and any consumer (`out/nim-relay` or `out/cpp-relay`).

### 4.1 Generate a Dev SLH-DSA-SHA2-192s Signing Key

```sh
mkdir -p repo
lcn-pkg keygen --out:dev.key | tee dev.pub.txt
# Prints: public key: <96-hex-digits>
DEV_PUB=$(awk '/^public key:/ {print $3}' dev.pub.txt)
```

`dev.key` is created mode `0600` (owner-readable only). Keep private keys outside your repository and outside the Nix store.

### 4.2 Package Your Modules into Signed `.lgx` Archives

There are two ways to make a signed `.lgx` archive, and each is enough. Option A packs both modules; option B then makes the relay's archive again, into the same file.

#### Option A — One-Command Manual CLI (`lcn-pkg pack`)

`lcn-pkg pack` accepts a module binary and its `.cddl` (or `.lcnbd`) contract directly, validates the contract binding, builds the canonical manifest, signs it with your SLH-DSA key, and writes a verified `.lgx` archive:

```sh
EXT=$( [ "$(uname -s)" = "Darwin" ] && echo dylib || echo so )

lcn-pkg pack \
  --package:example.counter \
  --version:1.0.0 \
  --module:counter_module \
  --binary:"out/rust-counter/lib/libcounter_module.$EXT" \
  --contract:contracts/counter_module.cddl \
  --permission:host-ambient \
  --kid:dev \
  --key:dev.key \
  --out:repo/example.counter-1.0.0.lgx

lcn-pkg pack \
  --package:example.relay \
  --version:1.0.0 \
  --module:relay_module \
  --binary:"out/nim-relay/lib/librelay_module.$EXT" \
  --contract:contracts/relay_module.cddl \
  --permission:host-ambient \
  --kid:dev \
  --key:dev.key \
  --out:repo/example.relay-1.0.0.lgx
```

> **More module features:** For modules with supporting CDDL files, shared interfaces, extended base contracts, or typed configuration schemas, pass `--support:<file>`, `--implements:<iface.cddl>`, `--extends:<base.cddl>`, `--config-decl:<configuration-declaration.cbor>`, and optionally `--config-default:<default.cbor>` to `lcn-pkg pack`.

#### Option B — Reproducible Nix Bundler (`nix bundle --bundler github:logos-co/logos-core-nim#lgx`)

For reproducible CI/release pipelines, `logos-core-nim` provides an LGX Nix bundler (`bundlers.<system>.lgx`). Pure staging (manifest assembly, contract validation, BLAKE3 artifact hashing) runs inside the Nix sandbox, while signing happens **outside** the Nix store through the generated `bin/sign-lgx` wrapper so private keys never touch `/nix/store`:

```sh
# 1. Stage the module reproducibly in Nix. The bundler finds lib/lib*.{so,dylib}, the *.cddl and an
#    optional configuration-declaration.cbor in the package, and the name in passthru.logosPackage:
nix bundle --bundler 'github:logos-co/logos-core-nim#lgx' ./nim-relay -o out/relay-lgx

# 2. Sign outside the Nix store and emit the verified .lgx archive:
./out/relay-lgx/bin/sign-lgx \
  --kid:dev \
  --key:./dev.key \
  --out:repo/example.relay-1.0.0.lgx
```

> **Package metadata:** `passthru.logosPackage` holds `package` and `version`, and may hold `contract`, `implements`, `extends`, `configDecl` and others. Without it the package is named after the Nix derivation (`nim-relay-module`, `0.1.0`). A module whose build does not install its contract has to name it there: `contract = ./counter_module.cddl`. `mkLogosRustModule` is such a build; add the attribute to its result with `.overrideAttrs (old: { passthru = old.passthru // { logosPackage = { … }; }; })`.
>
> **Multi-arch releases:** To combine `linux/x86_64`, `linux/aarch64`, and `darwin/aarch64` builds into one multi-variant `.lgx` archive, use `logos-core-nim.lib.mkMultiPlatformLgxStage` (or `lcn-pkg merge-stages`).

### 4.3 Index the Local Repository & Generate `catalog.cbor` (`lcn-pkg repo-sync`)

Scan `repo/` for every `*.lgx` file, copy each archive into `repo/objects/<blake3-hex>`, generate the canonical `repo/catalog.cbor`, and index the catalog itself into `repo/objects/`:

```sh
lcn-pkg repo-sync --dir:./repo --storage:local --sequence:1 | tee repo/sync.txt
# Prints:
#   catalog: ./repo/catalog.cbor
#   object: <64-hex-blake3>
#   digest: <64-hex-blake3>
#   entries: 2

CATALOG_DIGEST=$(awk '/^digest:/ {print $2}' repo/sync.txt)
```

### 4.4 Write a Minimal `daemon-config.diag` & `policy.diag`

Notice how short the daemon configuration becomes with `package_manager`: `daemon-config.diag` configures only the bundled `lcn_local_store` bootstrap provider and the `package_manager` section—no module binary hashes, no per-module contract roots, and no `lcn_call` rules for packaged modules.

Compute `lcn_local_store`'s metadata from `out/logosd` and `counter_module`'s schema root (used by `policy.diag` for the cross-module `relay` -> `counter` route):

```sh
LOCAL_STORE_LIB=$(realpath "out/logosd/lib/logos-core/liblcn_local_store.$EXT")
LOCAL_STORE_HASH=$(nix run nixpkgs#b3sum -- --no-names "$LOCAL_STORE_LIB")
STORAGE_FETCH_ROOT="09f784c92559ee90dcbf3a47248fdaaf64abbfc29b766dc511edbd9587e72429"

read -r LOCAL_STORE_ROOT LOCAL_STORE_CFG_DECL COUNTER_ROOT < <(
  lcn_python - <<'PY'
import cbor2, pathlib
ls_root = cbor2.load(open("out/logosd/share/logos-core/lcn_local_store/lcn_local_store.lcnbd", "rb"))["documents"][0]["root"].hex()
ls_decl = pathlib.Path("out/logosd/share/logos-core/lcn_local_store/configuration-declaration.cbor").read_bytes().hex()
c_root  = cbor2.load(open("generated/counter_module.lcnbd", "rb"))["documents"][0]["root"].hex()
print(ls_root, ls_decl, c_root)
PY
)
```

Write `local-store-cfg.diag` pointing `lcn_local_store` at the content-addressed objects directory:

```sh
cat > local-store-cfg.diag <<EOF
{"root": "$PWD/repo/objects"}
EOF
```

Write `daemon-config.diag`:

```sh
cat > daemon-config.diag <<EOF
{
  "format": "logos-core-nim.daemon-config.v1",
  "runtime": {
    "runtime_instance_id": "assigned-by-init"
  },
  "policy": {
    "kind": "capability-authority",
    "source": "tutorial",
    "recovery": true,
    "rules": []
  },
  "modules": [
    {
      "instance": "local_store",
      "module": "lcn_local_store",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "lcn_local_store",
          "local_path": "$LOCAL_STORE_LIB",
          "hash": h'$LOCAL_STORE_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$LOCAL_STORE_ROOT'
      },
      "implements": [
        {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$STORAGE_FETCH_ROOT'
        }
      ],
      "configuration": h'$LOCAL_STORE_CFG_DECL'
    }
  ],
  "orchestration": {
    "start": ["local_store"]
  },
  "package_manager": {
    "state": "pm",
    "storage": [
      {"binding": "local", "instance": "local_store"}
    ],
    "catalog": {
      "storage": "local",
      "object": h'$CATALOG_DIGEST',
      "digest": h'$CATALOG_DIGEST'
    },
    "allow_runtime_pins": true
  }
}
EOF
```

Now write `policy.diag`. Notice how little policy you need to write by hand:

- `logosd` automatically composes system rules **S9–S14** granting `package_manager` access to `local_store`'s `lcn.storage_fetch` methods and granting `lcn_call` access to `package_manager`.
- When you instantiate a package-backed module via `logosctl module create <mod> --package <pkg>@<ver>`, `logosd` automatically issues protected **Option 2 auto-grants** giving `lcn_call` `discover`/`establish-route`/`renew-route`/`call`/`subscribe-event` on its primary contract and giving the module `publish-event` on its own contract. They stay when the instance is retired; `logosctl grant revoke` ends them.
- Therefore `policy.diag` only needs **one** rule—authorizing package `example.relay` to discover and call `example.counter` (scoped by package name, never by bare `modules` name, so runtime pinning stays allowed):

```sh
cat > policy.diag <<EOF
[
  {
    "kind": "allow",
    "subject": {"packages": ["example.relay"]},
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
          "schema_root": h'$COUNTER_ROOT'
        },
        "actions": ["discover"]
      },
      {
        "kind": "provider-access",
        "contract": {
          "commitment_model": "logos.commitment-model.2026-10",
          "hash_profile": "logos.hash-profile.2026-08.choice-index",
          "hash_suite": "logos.hash-suite.blake3-256",
          "schema_root": h'$COUNTER_ROOT'
        },
        "actions": ["call", "establish-route", "renew-route"],
        "providers": {"packages": ["example.counter"]}
      }
    ]
  }
]
EOF
```

> **Live grant issuance alternative:** Instead of pre-authorizing `example.relay` -> `example.counter` with an `allow` rule, you can add an offline `issue` rule allowing `lcn_call` to issue bounded provider-access grants to `packages: ["example.relay"]`, and then issue temporary grants live with `logosctl grant issue --target "$RELAY_INST" --contract "$COUNTER_ROOT" --action discover --action establish-route --action renew-route --action call --provider "$COUNTER_INST" --expires-in 10m`.
>
> **Quick prototyping shortcut:** To skip writing policy rules completely during local experiments, set `"policy": {"kind": "allow-all"}` in `daemon-config.diag` alongside `logosctl init --development`. `logosd` and `logosctl` mark every development session `NON-PRODUCTION`.

### 4.5 Initialize with Dev Trust, Install & Run Live (Zero Restart)

Initialize the session, register your dev trust anchor for exact package names `example.counter` and `example.relay`, start `logosd`, and install + launch both modules live:

```sh
export LOGOSCTL_SESSION_DIR=/tmp/lcn-modules

# 1. Initialize the session in development mode (required for --development trust anchors)
logosctl init \
  --config @daemon-config.diag \
  --policy @policy.diag \
  --module-config local_store=@local-store-cfg.diag \
  --development

# 2. Authorize your dev SLH-DSA public key for exact package names
logosctl trust anchor add \
  --kid dev \
  --key "$DEV_PUB" \
  --development \
  example.counter example.relay

# 3. Start logosd and wait for local_store + package_manager to be ready
logosctl daemon start --wait-ready
logosctl module wait lcn_local_store --instance local_store --state ready
logosctl module wait logos_package_manager --instance package_manager --state ready

# 4. Browse the catalog and install both signed .lgx packages
logosctl catalog list
logosctl package install example.counter 1.0.0 --progress
logosctl package install example.relay   1.0.0 --progress

# 5. Create and start instances live (zero restart)
COUNTER_INST=$(logosctl --json module create counter_module --package example.counter@1.0.0 | jq -r '.result.instance')
RELAY_INST=$(logosctl --json module create relay_module --package example.relay@1.0.0 | jq -r '.result.instance')

logosctl module start counter_module --instance "$COUNTER_INST"
logosctl module wait  counter_module --instance "$COUNTER_INST" --state ready
logosctl module start relay_module   --instance "$RELAY_INST"
logosctl module wait  relay_module   --instance "$RELAY_INST" --state ready
```

Verify the verified package selection and signer recorded by the Runtime:

```sh
logosctl module summary "$COUNTER_INST"
logosctl call relay_module bump_twice step=5
# -> {"first":5,"second":10,"source":"nim:<relay-instance-id>"}
```

Both runtime pins (`state/package-pins.cbor`) and Option 2 auto-grants (`state/package-auto-grants.cbor`) persist across `logosd` restarts. After restarting `logosd`, you can even create another instance without repeating `--package`: `logosctl module create counter_module`.

### 4.6 Live Package Upgrade (`1.0.0` -> `1.0.1`)

Suppose you rebuild `counter_module` (for example, swapping the Rust implementation for the Plain C one in `out/c-counter`) and release version `1.0.1`:

1. Pack `1.0.1` and publish catalog sequence `2`:

   ```sh
   lcn-pkg pack \
     --package:example.counter \
     --version:1.0.1 \
     --module:counter_module \
     --binary:"out/c-counter/lib/libcounter_module.$EXT" \
     --contract:contracts/counter_module.cddl \
     --permission:host-ambient \
     --kid:dev \
     --key:dev.key \
     --out:repo/example.counter-1.0.1.lgx

   lcn-pkg repo-sync --dir:./repo --storage:local --sequence:2
   ```

2. Point the running `package_manager` at the new catalog, and install `1.0.1` beside `1.0.0`:

   ```sh
   # Writes the catalog's digest to the session's configuration, and restarts package_manager alone. It returns
   # when package_manager is ready again:
   logosctl catalog reload --file repo/catalog.cbor --storage local

   logosctl package install example.counter 1.0.1 --progress
   ```

   The running `1.0.0` instance stays untouched until you replace it (RUN-0997).

3. Cut over. A module runs in one package version at a time, so the old instance goes before the new one is made:

   ```sh
   logosctl module stop counter_module --instance "$COUNTER_INST"
   logosctl module retire "$COUNTER_INST"

   COUNTER_INST=$(logosctl --json module create counter_module --package example.counter@1.0.1 | jq -r '.result.instance')
   logosctl module start counter_module --instance "$COUNTER_INST"
   logosctl module wait  counter_module --instance "$COUNTER_INST" --state ready

   # The Plain C 1.0.1 instance answers:
   logosctl call counter_module increment step=1
   # -> {"by":"plain-c","value":1}

   # relay_module runs on. Its route ended with the old instance: the Nim relay's next call says so and
   # fails, and the one after it opens a route to the new instance. (With the C++ relay's lease none fails.)
   logosctl call relay_module bump_twice step=0 || echo "the old route has ended"
   logosctl call relay_module bump_twice step=0
   # -> {"first":1,"second":1,"source":"nim:plain-c"}

   # Nothing uses 1.0.0 any more. (The retired instance's Option 2 auto-grants stay until `logosctl grant revoke`.)
   logosctl package remove example.counter 1.0.0
   ```

---

## 5. Tour of `logosctl` Capabilities

The commands below go on from §4: `logosd` runs in `/tmp/lcn-modules` with the relay and the Plain C counter, and the shell still has `$COUNTER_INST`, `$RELAY_INST`, `$COUNTER_ROOT` and `$LOGOSCTL_SESSION_DIR`. The values in the comments are those of the calls in this order.

`logosctl` talks to two Unix sockets inside the session:
- **`logosctl.sock`** (in-process `logosctl` instance): daemon status, module lifecycle, routes, permissions, and live module configuration. No operator payloads pass through `logosd`.
- **`lcn_call.sock`** (hosted `lcn_call` CLI module, started lazily on first use): `call`, `describe`, `subscribe`, `events`, `package`, `catalog`, and `grant issue|revoke`. Payloads go directly between the provider's Module Host and `lcn_call`'s Module Host.

### 5.1 Output Formats & Global Flags

```sh
# Automatic JSON when piped, human-readable text on a terminal; force either explicitly:
logosctl --json status
logosctl --text status | cat

# Override session path or command timeout (ms, s, m, h; default 65s):
logosctl --session-dir /tmp/lcn-modules --timeout 15s status
```

### 5.2 Inspecting Modules, Packages, Routes, Permissions, and Contracts

```sh
# List all instances and their states/revisions
logosctl module ls
logosctl module ls --module counter_module

# Readiness and execution summary (including verified package & signer) for one instance
logosctl module status counter_module --instance "$COUNTER_INST"
logosctl module summary "$COUNTER_INST"

# Wait for an instance to reach a target state (unloaded, loaded, ready, stopping)
logosctl module wait relay_module --instance "$RELAY_INST" --state ready

# Inspect active routes and granted permission settings
logosctl route ls
logosctl permissions get "$COUNTER_INST"

# Browse catalog entries, installed packages, and package metadata (via lcn_call -> package_manager)
logosctl catalog list
logosctl package list
logosctl package inspect example.counter 1.0.1

# Describe a provider's contracts, schema roots, methods, and events (via lcn_call)
logosctl describe counter_module
logosctl describe relay_module
```

### 5.3 Calling Modules & Module-to-Module Calls

`logosctl call` accepts scalar `NAME=VALUE` arguments, file/stdin `NAME=@FILE` / `NAME=@-` descriptors (passed via `SCM_RIGHTS` directly to `lcn_call`, required for `@marked` sensitive fields), or a full JSON object via `--request`:

```sh
# Call counter_module directly
logosctl call counter_module increment step=3
# -> {"by":"plain-c","value":4}

# Call relay_module, which calls increment on counter_module twice
logosctl call relay_module bump_twice step=5
# -> {"first":9,"second":14,"source":"nim:plain-c"}

# Verify counter_module's new value directly
logosctl call counter_module get
# -> {"value":14}

# Pass a structured JSON request (bytes as hex strings, ints > 2^53 as decimal strings)
logosctl call relay_module bump_twice --request '{"step": 10}'

# Pass an argument from a file or stdin (for large values or @marked fields)
printf '2\n' > step.txt
logosctl call counter_module increment step=@step.txt
printf '1\n' | logosctl call counter_module increment step=@-
```

When a module has several instances, name one with `--instance <id>`. A method or an event selects the contract that defines it, the module's own or an interface it implements, and `lcn_call` needs a rule for that contract. `--contract <64-hex-root>` names one yourself, such as an earlier contract that the module still offers.

### 5.4 Streaming Module Events & Runtime Events

Watch live events in a second terminal, or in the background as here, and trigger them with a call:

```sh
# Subscribe to counter_module's ticked_event (stops after 2 events or --for duration)
logosctl subscribe counter_module ticked --count 2 --for 30s &
SUBSCRIBER=$!
sleep 2

logosctl call relay_module bump_twice step=1
wait "$SUBSCRIBER"
```

The subscriber prints two `counter.ticked_event` lines (one per call `relay_module` made to `counter_module`).

You can also follow Runtime Control lifecycle events (`module_state_changed`, `execution_state_changed`, `inventory_changed`) or Package Manager installed-set events:

```sh
logosctl events --for 5s
logosctl package watch --for 5s
```

### 5.5 Module Lifecycle & Runtime Pin Operations

```sh
# Stop and restart an operator instance cleanly
logosctl module stop  relay_module --instance "$RELAY_INST"
logosctl module start relay_module --instance "$RELAY_INST"
logosctl module wait  relay_module --instance "$RELAY_INST" --state ready

# Create another instance of a package. The same --request-key again gives the same instance.
SPARE_INST=$(logosctl --json module create counter_module --package example.counter@1.0.1 \
  --request-key lcli-demo-0001 | jq -r '.result.instance')

# Retire an instance (its Option 2 auto-grants stay; its state directory too, until the offline `state purge`)
logosctl module retire "$SPARE_INST"
```

An instance that entered `error` is brought back with `recover`:

```sh example
logosctl module recover "$RELAY_INST"
```

The durable package pins are listed and removed offline. Existing instances stay untouched; a later `module create` without `--package` needs the pin:

```sh
logosctl daemon stop --wait
logosctl pin list
logosctl pin remove counter_module
```

### 5.6 Offline & Online Configuration Management

**Daemon configuration (offline: `logosd` is stopped since §5.5):**

```sh
# Export current daemon-config in diagnostic notation or CBOR
logosctl daemon config get --format diag --out current.diag

# Validate a modified file before applying it
logosctl daemon config check @current.diag

# Replace daemon-config.cbor (applies on next start)
logosctl daemon config set @current.diag

# Set one instance's provisioned_configuration (--remove in place of the file takes it away)
logosctl daemon config module-config local_store @local-store-cfg.diag

# Add a rule: logosctl itself may change permission settings (used in §5.7). A rule that gives logosctl
# more control is taken only offline, with --file.
logosctl policy add-rule --file "$LOGOSCTL_SESSION_DIR/daemon-config.cbor" \
  --kind allow --subject-instance logosctl \
  --scope runtime-control --method update_permission_settings

logosctl daemon start --wait-ready

# The instances start again by themselves:
logosctl module wait counter_module --instance "$COUNTER_INST" --state ready
logosctl module wait relay_module   --instance "$RELAY_INST"   --state ready
```

**Module configuration (online — for modules declaring a configuration schema):**

```sh
logosctl config schema  local_store
logosctl config summary local_store
logosctl config get     local_store
```

A new value is staged first, and then applied or discarded:

```sh example
logosctl config stage   <instance> @new-cfg.diag
logosctl config apply   <instance>
# or: logosctl config discard <instance>
```

### 5.7 Trust, Live Grants, Audit Evidence, State Disposal, and Remote Nodes

**Package trust and evidence keys:**

```sh
lcn-pkg keygen --out:release.key > release.pub
logosctl trust anchor add --kid release --key @release.pub example.other
logosctl trust show
logosctl trust evidence-keys ls
```

**Permission settings** (operator instances only; system instances are protected). `permissions set` needs the rule that §5.6 added:

```sh
logosctl permissions get "$COUNTER_INST"
logosctl permissions set "$COUNTER_INST" --clear
logosctl permissions set "$COUNTER_INST" --permission logos-core-nim.host-ambient
```

**Live grants.** The operator's rules say who may issue and revoke which grants. These two are taken while `logosd` runs:

```sh
logosctl policy add-rule --kind issue \
  --subject-instance lcn_call --recipient-package example.relay --ttl 10m \
  --contract @generated/counter_module.lcnbd \
  --action discover,establish-route,renew-route,call
logosctl policy add-rule --kind revoke --subject-instance lcn_call --target-literal issued

GRANT_ID=$(logosctl --json grant issue \
  --target "$RELAY_INST" \
  --contract "$COUNTER_ROOT" \
  --action discover --action establish-route --action renew-route --action call \
  --provider "$COUNTER_INST" \
  --expires-in 10m | jq -r '.result.grant.grant_id')

logosctl grant revoke "$GRANT_ID"
```

**Call evidence** (when `call_audit.store` is enabled; read-only, works online or offline):

```sh example
logosctl audit evidence ls
logosctl audit evidence export --seq 1 --out evidence-1.cose
```

**Module state** (offline):

```sh
logosctl daemon stop --wait
logosctl state list
logosctl state purge "$SPARE_INST" --yes
```

**Remote Runtime peering** (TLS-TCP mutual authentication; see [DAEMON.md](DAEMON.md) §6a, §6b and §10). The trust file and this Runtime's credential are made offline:

```sh
logosctl remote trust init
logosctl remote credential new
```

With the peer's file, `remote.enabled` in the daemon configuration and a policy rule for it:

```sh example
logosctl remote trust import @peer.cbor --node peer-a --address 10.0.0.2:7443
logosctl call --node peer-a counter_module get
```

### 5.8 Exit Codes Reference

| Exit | Meaning |
|---|---|
| `0` | Success |
| `1` | Usage error, invalid argument, refused frame, or failed offline check/write |
| `2` | Daemon / `lcn_call` unreachable, busy past `--timeout`, or outcome unknown after send |
| `4` | Runtime Control error (`NOT_AUTHORISED`, `NOT_READY`, error arm, or `--wait-ready` start failure) |
| `5` | Provider error (`METHOD_NOT_FOUND`, `INVALID_PARAMS`, `MODULE_ERROR`, or Package Manager error arm) |
| `6` | Event stream ended by `lcn_call` or Runtime (route ended, authority revoked, or queue overflow) |
| `130` | Interrupted (`SIGINT` / `SIGTERM`) |

---

## Appendix A: Running an Unpacked Local Library Directly

For tight edit-compile-debug loops where you want to load a freshly compiled `.so`/`.dylib` directly without packing an `.lgx` archive, pin its absolute path, BLAKE3-256 hash, and primary contract root directly in `daemon-config.diag` using `"strategy": "hosted_dynamic"`:

```sh
EXT=$( [ "$(uname -s)" = "Darwin" ] && echo dylib || echo so )

COUNTER_LIB=$(realpath "out/rust-counter/lib/libcounter_module.$EXT")
RELAY_LIB=$(realpath "out/nim-relay/lib/librelay_module.$EXT")

COUNTER_HASH=$(nix run nixpkgs#b3sum -- --no-names "$COUNTER_LIB")
RELAY_HASH=$(nix run nixpkgs#b3sum -- --no-names "$RELAY_LIB")

COUNTER_ROOT=$(lcn_python -c \
  'import cbor2; print(cbor2.load(open("generated/counter_module.lcnbd","rb"))["documents"][0]["root"].hex())')
RELAY_ROOT=$(lcn_python -c \
  'import cbor2; print(cbor2.load(open("generated/relay_module.lcnbd","rb"))["documents"][0]["root"].hex())')
```

Write `daemon-config-direct.diag`:

```sh
cat > daemon-config-direct.diag <<EOF
{
  "format": "logos-core-nim.daemon-config.v1",
  "runtime": {
    "runtime_instance_id": "assigned-by-init"
  },
  "policy": {
    "kind": "allow-all"
  },
  "modules": [
    {
      "instance": "counter",
      "module": "counter_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "counter_module",
          "local_path": "$COUNTER_LIB",
          "hash": h'$COUNTER_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$COUNTER_ROOT'
      }
    },
    {
      "instance": "relay",
      "module": "relay_module",
      "implementation": {
        "strategy": "hosted_dynamic",
        "placement": "process",
        "artifact": {
          "id": "relay_module",
          "local_path": "$RELAY_LIB",
          "hash": h'$RELAY_HASH',
          "hash_suite": "logos.hash-suite.blake3-256"
        }
      },
      "primary_contract": {
        "commitment_model": "logos.commitment-model.2026-10",
        "hash_profile": "logos.hash-profile.2026-08.choice-index",
        "hash_suite": "logos.hash-suite.blake3-256",
        "schema_root": h'$RELAY_ROOT'
      }
    }
  ],
  "ordering": [
    {"prerequisite": "counter", "dependent": "relay"}
  ],
  "orchestration": {
    "start": ["counter", "relay"]
  }
}
EOF

export LOGOSCTL_SESSION_DIR=/tmp/lcn-direct
logosctl init --config @daemon-config-direct.diag --development
logosctl daemon start --wait-ready
logosctl call relay_module bump_twice step=5
# -> {"first":5,"second":10,"source":"nim:<relay-instance-id>"}

logosctl daemon stop --wait
```

*(For production sessions with unpacked libraries, switch `"policy"` back to `"kind": "capability-authority"` and provide explicit `allow` rules for `relay` -> `counter`, `lcn_call` -> `counter`/`relay`, and `counter` `publish-event`.)*
