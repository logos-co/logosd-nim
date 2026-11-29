{
  description = "logosd-nim: the Logos Core daemon and its shell, logosd and logosctl, in Nim";

  inputs = {
    # [stepW2-X-plan §3.3, §6] The SDK and core by their addresses, never fetched before their
    # pushes: every local command overrides them. Core's SDK follows this one, so the SDK is built
    # once, at the daemon's lock's revision, and two locks that disagree fail evaluation.
    logos-sdk-nim.url = "github:dlipicar/logos-sdk-nim";
    logos-core-nim = {
      url = "github:dlipicar/logos-core-nim";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
    };
    nixpkgs.follows = "logos-sdk-nim/nixpkgs";
  };

  # [stepW2-X-plan §3.3, §5, §7; DECISIONS G462] Written at the lift by logos-core-nim's
  # tools/extract/lift.py: nix/daemon.nix is the daemon's flake body, unchanged from the monorepo,
  # called with this repository's tree and the two inputs, which also stand in for their Nimble
  # fetches (`overrides`). The sources sit at the root (option (c)). This file adds CI's groups (no
  # shards, §7) and the SDK's shells and formatter; the daemon is POSIX only, so it has no mobile
  # runners (I95).
  outputs =
    {
      self,
      nixpkgs,
      logos-sdk-nim,
      logos-core-nim,
    }:
    let
      inherit (nixpkgs) lib;
      sdk = logos-sdk-nim;
      daemon = import ./nix/daemon.nix {
        inherit nixpkgs sdk;
        core = logos-core-nim;
        overrides = {
          logos_sdk = logos-sdk-nim;
          logos_core = logos-core-nim;
        };
        tree = {
          root = ./.;
          nimSources = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.difference ./. (
              lib.fileset.unions (
                map lib.fileset.maybeMissing [
                  ./.github
                  ./flake.nix
                  ./flake.lock
                ]
              )
            );
          };
          dir = ".";
          src = ".";
          srcPaths = [
            "logos_daemon"
            "logosd.nim"
            "logosctl.nim"
            "lcn_call.nim"
            "logos_keyholder.nim"
          ];
          tests = "tests";
          tools = "tools";
          nimble = "logos_daemon.nimble";
          spec = "spec";
        };
      };
    in
    daemon
    // {
      checks = sdk.lib.forAllSystems (
        system:
        daemon.checks.${system}
        // sdk.lib.repoChecks {
          inherit system;
          package = "daemon";
          inherit (daemon) tree;
          baseNimbles = [
            (sdk.tree.root + "/${sdk.tree.nimble}")
            (logos-core-nim.tree.root + "/${logos-core-nim.tree.nimble}")
          ];
        }
      );

      # CI's groups (the SDK's nix/ci-layout.nix): asan (2 shards) and msan (3 shards) split across
      # runners so ubuntu-latest finishes comfortably inside the 150-minute sanitizer budget; all
      # other groups stay at one shard. The counts match .github/workflows/ci.yml's.
      legacyPackages = sdk.lib.forAllSystems (
        system:
        sdk.lib.ciLayout {
          inherit (sdk.lib.forSystem system) pkgs;
          checks = self.checks.${system};
          shardCount =
            group:
            if group == "msan" then
              3
            else if group == "asan" then
              2
            else
              1;
          headMinutes = null;
          weights =
            if builtins.pathExists ./nix/ci-weights.json then lib.importJSON ./nix/ci-weights.json else { };
        }
      );

      inherit (sdk) devShells formatter;
    };
}
