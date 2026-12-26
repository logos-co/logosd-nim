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
