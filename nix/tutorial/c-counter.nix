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
