# The check `tutorial`: docs/TUTORIAL.md done from its first step to its last, as printed (tools/guide.py makes
# the script), with this repository's logosd and logosctl and the locked core, common and Nim SDK. It fails
# when a step fails, or a call does not answer what the guide says.
#
# The sandbox has no network and no Nix, so `nix` is a stand-in here: it puts a package that was built before
# where the guide's command puts it. A command it does not know fails the check. The modules are built from the
# guide's own `flake.nix` files.
#
# Not covered: §3.2 (Rust) and §3.4 (C++), whose SDKs are no inputs of this flake, and what `nix` itself does
# with the published addresses. A run of the script with the real Nix covers both (tools/guide.py's header).
# Nor macOS: the check is there on Linux only.
{
  pkgs,
  nixpkgs,
  common,
  sdk,
  core,
  logosd,
  logosctl,
  guide,
  guideTool,
}:
let
  inherit (pkgs) lib;
  inherit (pkgs.stdenv.hostPlatform) system;
  skipped = [
    "3.2"
    "3.4"
  ];

  # A file the guide shows: the block "```LANGUAGE PATH", without the block's own indent.
  fileOf =
    path:
    let
      lines = lib.splitString "\n" (builtins.readFile guide);
      opens = line: builtins.match "( *)```[a-z]+ ${lib.escapeRegex path}" line;
      at = lib.lists.findFirstIndex (line: opens line != null) (throw "${guide}: no block ${path}") lines;
      indent = lib.head (opens (lib.elemAt lines at));
      rest = lib.drop (at + 1) lines;
      end = lib.lists.findFirstIndex (line: line == "${indent}```") (throw "${path}: no end") rest;
    in
    lib.concatMapStrings (line: lib.removePrefix indent line + "\n") (lib.take end rest);

  # `nix build ./<dir>`: the guide's flake with this flake's inputs. Its `src = ./.` is the directory the
  # guide's steps filled.
  #
  # It is read from its copy in ./tutorial, which must be what the guide shows: a store file made during the
  # evaluation would not be there for `nix flake check --no-build` on a machine that never evaluated this.
  moduleOf =
    dir:
    let
      copy = ./tutorial + "/${dir}.nix";
      flake =
        if builtins.readFile copy == fileOf "${dir}/flake.nix" then
          import copy
        else
          throw "nix/tutorial/${dir}.nix is not the block ${dir}/flake.nix of docs/TUTORIAL.md: copy the block there";
      outputs = flake.outputs (
        builtins.intersectAttrs (builtins.functionArgs flake.outputs) {
          self = { };
          inherit nixpkgs;
          logos-sdk-common = common;
          logos-sdk-nim = sdk;
        }
      );
    in
    outputs.packages.${system}.default.overrideAttrs { src = "${sources}/${dir}"; };
  nimRelay = moduleOf "nim-relay";
  cCounter = moduleOf "c-counter";

  # `build`: what `nix build ./<dir>` does.
  standIn =
    build:
    pkgs.writeShellScriptBin "nix" ''
      set -eu
      out= last=
      for a; do
        [ "$last" != -o ] || out=$a
        last=$a
      done
      [ -z "$out" ] || mkdir -p "$(dirname "$out")"
      package() { ln -sfn "$1" "$out"; }
      case "$*" in
        "build github:logos-co/logosd-nim#logosd -o "*)
          # [G272] The sandbox shows the store as nobody's, and logosctl and logosd take their programs only from
          # the user or root. So these two are copies, linked as the packages are (G560).
          cp -r ${logosd} "$out"
          chmod -R u+w "$out"
          ;;
        "build github:logos-co/logosd-nim#logosctl -o "*)
          mkdir -p "$out/bin"
          cp ${logosctl}/bin/logosctl "$out/bin/"
          ln -s "$(realpath out/logosd/bin/logosd)" "$out/bin/logosd"
          ;;
        "build github:logos-co/logos-core-nim#lcn-pkg -o "*) package ${core.packages.${system}.lcn-pkg} ;;
        "build github:logos-co/logos-sdk-common#lcn-common -o "*) package ${common.packages.${system}.lcn-common} ;;
        "build github:logos-co/logos-sdk-nim#lcn-gen -o "*) package ${sdk.packages.${system}.lcn-gen} ;;
        "build ./"*)
          ${build}
          ;;
        ${lib.optionalString (build != ":") ''
          "bundle --bundler github:logos-co/logos-core-nim#lgx ./nim-relay -o "*)
            package ${core.bundlers.${system}.lgx nimRelay}
            ;;
        ''}
        "run nixpkgs#b3sum -- "*)
          shift 3
          exec ${lib.getExe pkgs.b3sum} "$@"
          ;;
        "shell --impure --expr "*"python3.withPackages (p: [ p.cbor2 ])"*" -c python3"*)
          while [ "$1" != -c ]; do shift; done
          shift 2
          exec ${pkgs.python3.withPackages (p: [ p.cbor2 ])}/bin/python3 "$@"
          ;;
        *)
          echo "nix $*: the check of the tutorial has no stand-in for this (nix/tutorial.nix)" >&2
          exit 1
          ;;
      esac
    '';

  script = args: "python3 ${guideTool} ${guide} ${lib.escapeShellArgs args}";

  # The modules' directories as the guide's steps before `nix build ./<dir>` leave them.
  sources =
    pkgs.runCommand "tutorial-sources"
      {
        nativeBuildInputs = [
          pkgs.python3
          common.packages.${system}.lcn-common
          (standIn ":")
        ];
      }
      ''
        mkdir out
        ${script [
          "--only=3"
          "--skip=3.2"
          "--skip=3.4"
        ]} > guide.sh
        bash guide.sh
        mkdir $out
        cp -r nim-relay c-counter $out
      '';
in
pkgs.runCommand "tutorial"
  {
    nativeBuildInputs = [
      pkgs.python3
      pkgs.jq
      (standIn ''
        case $2 in
          ./nim-relay) package ${nimRelay} ;;
          ./c-counter)
            package ${cCounter}
            # §4 packs the Rust counter first and then this one. The same module stands for both.
            ln -sfn ${cCounter} out/rust-counter
            ;;
          *) echo "nix build $2: not built for the check of the tutorial" >&2; exit 1 ;;
        esac
      '')
    ];
    passthru = { inherit sources nimRelay cCounter; };
  }
  ''
    set -o pipefail
    export HOME=$TMPDIR
    ${script (map (s: "--skip=${s}") skipped)} > guide.sh
    if ! bash guide.sh | tee said; then
      tail -n 40 /tmp/lcn-*/logs/logosd.log
      exit 1
    fi
    # §5.4's subscriber also ends well when `--for` is over and no event came. So its two events are counted.
    events=$(grep -c '^{"event":"counter.ticked_event","data":' said || true)
    if [ "$events" != 2 ]; then
      echo "§5.4: the guide says that the subscriber prints two counter.ticked_event lines; it printed $events" >&2
      exit 1
    fi
    touch $out
  ''
