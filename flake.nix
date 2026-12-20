{
  description = "logosd-nim: the Logos Core daemon and its shell, logosd and logosctl, in Nim";

  inputs = {
    # [stepW2-X-plan §3.3, §6] Common, SDK and core by their addresses, never fetched before their
    # pushes: every local command overrides them. SDK's common and core's common/SDK follow this
    # one, so each is built once, at the daemon's lock's revision, and disagreeing locks fail
    # evaluation.
    logos-sdk-common.url = "github:logos-co/logos-sdk-common";
    logos-sdk-nim = {
      url = "github:logos-co/logos-sdk-nim";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
    };
    logos-core-nim = {
      url = "github:logos-co/logos-core-nim";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
    };
    nixpkgs.follows = "logos-sdk-common/nixpkgs";
  };

  # [stepW2-X-plan §3.3, §5, §7; DECISIONS G462] Written at the lift by logos-core-nim's
  # tools/extract/lift.py: nix/daemon.nix is the daemon's flake body, unchanged from the monorepo,
  # called with this repository's tree and the inputs, which also stand in for their Nimble
  # fetches (`overrides`). The sources sit at the root (option (c)). This file adds CI's groups (no
  # shards, §7) and the SDK's shells and formatter; the daemon is for Linux, macOS and Windows, so
  # it has no mobile runners (I95).
  outputs =
    {
      self,
      nixpkgs,
      logos-sdk-common,
      logos-sdk-nim,
      logos-core-nim,
    }:
    let
      inherit (nixpkgs) lib;
      common = logos-sdk-common;
      sdk = logos-sdk-nim;
      daemon = import ./nix/daemon.nix {
        inherit nixpkgs common sdk;
        core = logos-core-nim;
        overrides = {
          logos_sdk_common = logos-sdk-common;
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
            "basecamp_view.nim"
            "lcn_local_store.nim"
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
            (common.tree.root + "/${common.tree.nimble}")
            (sdk.tree.root + "/${sdk.tree.nimble}")
            (logos-core-nim.tree.root + "/${logos-core-nim.tree.nimble}")
          ];
          baseLocks = [
            (common.tree.root + "/nimble.lock")
            (sdk.tree.root + "/nimble.lock")
            (logos-core-nim.tree.root + "/nimble.lock")
          ];
        }
      );

      # CI's groups (the SDK's nix/ci-layout.nix), split into shards across runners. [DECISIONS G951]
      # On Linux 3 for orc-spec, asan and msan, 2 for refc, orc-release and tsan; on macOS 2 for
      # orc-spec, refc and orc-release. A check of 25 minutes or more heads its shard on Linux,
      # so it starts with the job, as in core's flake.
      # The weights (nix/ci-weights.json) are run 47365409037's (32a5d44), measured by the SDK's
      # tools/ci_weights.py. The counts match .github/workflows/ci.yml's.
      # [IMPL] x86_64's orc-release ran into its 120-minute limit in runs 47440782215 and
      # 47473516117 (01d0ffca: 20 of 21 checks done, about 409 check-minutes against the
      # weights' 304), where aarch64's took 80 minutes and macOS's 90. After D1/D2/WS6-2 added
      # host-group and install suites, aarch64's orc-release also hit the 120-minute limit twice
      # in run 50467262963 (f926a1a). Two shards for Linux orc-release on both x86_64 and aarch64.
      # [IMPL] macOS's refc took 92 minutes at d5d7f2b (run 47664561047), 112 at ca32ede
      # (47720759918), and was cut off at its 120-minute limit at 9382d47 and 56f666e (47917511137,
      # 48144135716), the remote suites twice as long after the relock to core v0.6.0. Two shards.
      # [IMPL] macOS's orc-release took 88 minutes at ca32ede, 96 at 9382d47 and 113 at 56f666e
      # (runs 47720759918, 47917511137, 48144135716), 7 short of its limit. Two shards as well.
      legacyPackages = sdk.lib.forAllSystems (
        system:
        let
          s = sdk.lib.forSystem system;
          isLinux = s.pkgs.stdenv.hostPlatform.isLinux;
        in
        sdk.lib.ciLayout {
          inherit (s) pkgs;
          checks = self.checks.${system};
          shardCount =
            group:
            if isLinux then
              {
                orc-spec = 3;
                refc = 2;
                orc-release = 2;
                asan = 3;
                tsan = 2;
                msan = 3;
              }
              .${group} or 1
            else if group == "orc-spec" || group == "refc" || group == "orc-release" then
              2
            else
              1;
          headMinutes = if isLinux then 25 else null;
          weights =
            if builtins.pathExists ./nix/ci-weights.json then lib.importJSON ./nix/ci-weights.json else { };
        }
      );

      inherit (sdk) devShells formatter;
    };
}
