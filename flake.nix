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
            "own_rules_reader.nim"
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
      # A check of 25 minutes or more heads its shard on Linux, so it starts with the job, as in
      # core's flake. The counts are .github/workflows/ci.yml's, and each job there compares them.
      # [IMPL] A shard is planned a third below its job's limit: at 80 minutes of 120 at the most,
      # and a sanitizer's at 160 of 240. (orc-spec has 150 for the one check that `weights` names.)
      # The weights (nix/ci-weights.json) are run 51734671500's
      # (2857cba), measured by the SDK's tools/ci_weights.py; that run was itself still cut by run
      # 47365409037's, which had none for ten later suites. Each system has its own counts: the
      # same check takes longer on x86_64, and aarch64 has no -msan check for a suite in
      # nix/msan-dlopen-suites.json.
      # x86_64's orc-spec has five since the third of four stopped at the limit (2492110).
      # No count makes a job shorter than its longest suite. By these weights that is 175 minutes
      # under asan and tsan, and 250 for the two UI package suites under msan; they are from before
      # config.nims made the sanitizer builds faster. Measure again after the next complete run,
      # when suites are added, or when a job passes 90 minutes (180 under a sanitizer).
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
            {
              x86_64-linux = {
                orc-spec = 5;
                refc = 4;
                orc-release = 4;
                asan = 6;
                tsan = 4;
                msan = 6;
              };
              aarch64-linux = {
                orc-spec = 5;
                refc = 4;
                orc-release = 3;
                asan = 5;
                tsan = 3;
                msan = 1;
              };
              aarch64-darwin = {
                orc-spec = 4;
                refc = 4;
                orc-release = 3;
              };
            }
            .${system}.${group} or 1;
          headMinutes = if isLinux then 25 else null;
          # [IMPL] daemon-windows-ucrt needs a gcc for Windows, which this CI builds each time: five
          # builds one after the other, and the tool that measures the weights does not count them
          # as this check's. In both attempts of run 52001245379 (2492110) they were in a shard's
          # tail: the first gcc took 51 and 54 minutes, then they waited about 25 for a build slot,
          # and the second gcc was cut off after 28 and 26. So this is an estimate: 51, 7 for the C
          # library, 62 for the second gcc (1.2 times the first on another machine) and 20 for our
          # programs. The check heads its shard by it and has little beside it.
          weights =
            let
              measured =
                if builtins.pathExists ./nix/ci-weights.json then lib.importJSON ./nix/ci-weights.json else { };
            in
            measured
            // {
              minutes = (measured.minutes or { }) // {
                daemon-windows-ucrt = 140.0;
              };
            };
        }
      );

      inherit (sdk) devShells formatter;
    };
}
