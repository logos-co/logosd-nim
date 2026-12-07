# The daemon's flake body (stepW2-X-plan §3.3, §4 X0.6; DECISIONS G462): logosd, logosctl, the key
# holder and the module libraries logosd carries, the packaged daemon's smoke and no-libssl checks,
# and the daemon's suites and lints, built with the SDK's toolchain and core's programs. Inside the
# monorepo the root flake.nix calls it with the monorepo's tree and the SDK's and core's outputs;
# at the lift logosd-nim's flake.nix calls it with its own tree and the two inputs, and this file
# does not change.
{
  # Common's nixpkgs (at the lift, `nixpkgs.follows` the common input's).
  nixpkgs,
  # Common's outputs (nix/common.nix, or the logos-sdk-common input).
  common,
  # The SDK's outputs (nix/sdk.nix, or the logos-sdk-nim input).
  sdk,
  # Core's outputs (nix/core.nix, or the logos-core-nim input, whose common/SDK follow this one's).
  core,
  # This package's tree, as nix/common.nix describes it, with the daemon's `tools` directory.
  tree,
  # Packages a flake input provides instead of a fetch (nix/nimble-deps.nix): at the lift
  # { logos_sdk_common = <common>; logos_sdk = <sdk>; logos_core = <core>; }.
  overrides ? { },
}:
let
  inherit (nixpkgs) lib;
  inherit (common.lib) forAllSystems versionOf;

  daemonVersion = versionOf (tree.root + "/${tree.nimble}");
  testFiles = common.lib.testFilesIn tree.root tree.tests;
  # [DECISIONS G670] What spectrace reads of the daemon (nix/common.nix's `specTreeOf`): its conformance
  # tree, its suites, its sources and docs (the deployment document, and the code sites the re-pin's
  # list names, G675), its sources as `srcPaths` (after the lift `src` is its root). It holds no
  # ledger and no spec data.
  specTree = common.lib.specTreeOf tree (
    [
      "${tree.dir}/conformance"
      tree.tests
      "${tree.dir}/docs"
    ]
    ++ srcPaths
  );
  daemonSpec =
    cmd:
    "spectrace --package daemon --root . --src-dir ${common.lib.srcDirOf tree} --common-root ${common.specTree} --common-src-dir ${common.specSrcDir} --sdk-root ${sdk.specTree} --sdk-src-dir ${sdk.specSrcDir} --core-root ${core.specTree} --core-src-dir ${core.specSrcDir} ${cmd}";
  # The daemon's sources for its lints (nix/sdk.nix's `tree`).
  srcPaths = tree.srcPaths or [ tree.src ];

  perSystem =
    system:
    let
      t = sdk.lib.forSystem system;
      inherit (t) pkgs;
      nim = t.nimFor (tree.root + "/${tree.nimble}");
      deps = sdk.lib.mkDeps {
        inherit pkgs overrides;
        lockFile = tree.root + "/nimble.lock";
        hashesFile = tree.root + "/nix/nimble-deps.json";
      };
      nimDerivation = t.mkNimDerivation { inherit nim deps; };
      corePackages = core.packages.${system};
      sharedLib = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;

      # The key holder (Tier 5 step 5-7a-1; DECISIONS G410; docs/REMOTE.md): logosd's
      # `remote.signing = "key-holder"` program, which loads the Runtime's key itself.
      # `remote.key_holder` names it; logosd's package puts it at
      # ../libexec/logos-core/logos_keyholder. A release build without test hooks (R5, D27).
      logosKeyholder = nimDerivation {
        pname = "logos-keyholder";
        version = daemonVersion;
        src = tree.nimSources;
        buildPhase = ''
          runHook preBuild
          nim c --mm:orc -d:release --outdir:build/bin ${tree.src}/logos_keyholder.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm755 build/bin/logos_keyholder $out/bin/logos_keyholder
        '';
        meta.mainProgram = "logos_keyholder";
      };

      # The CLI module's library (Tier 5 step N-2b; DECISIONS G343, G340, G341): an orc
      # release library with its own NimMain prefix, no signal handlers and its export
      # list. Its own derivation, so the file logosd's digest is taken of is final.
      # [IMPL] On macOS the link names its install name, `@rpath/<file>`: without one ld64
      # records the output path, the builder's directory, a leaked build path that differs
      # each build (pre-lift survey 2, B). `logosd-install-names` checks it.
      lcnCallLib = nimDerivation {
        pname = "liblcn_call";
        version = daemonVersion;
        src = tree.nimSources;
        buildPhase = ''
          runHook preBuild
          nim c --mm:orc -d:release -d:noSignalHandler --app:lib \
            --nimMainPrefix:liblcn_call ${
              if pkgs.stdenv.hostPlatform.isDarwin then
                "--passL:-Wl,-exported_symbols_list,${tree.src}/logos_daemon/cli/lcn_call_kit.exports"
                + " --passL:-Wl,-install_name,@rpath/liblcn_call${sharedLib}"
              else
                "--passL:-Wl,--version-script=${tree.src}/logos_daemon/cli/lcn_call_kit.map"
            } -o:build/lib/liblcn_call${sharedLib} ${tree.src}/lcn_call.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm444 build/lib/liblcn_call${sharedLib} $out/lib/logos-core/liblcn_call${sharedLib}
        '';
      };

      # The Logos Basecamp presentation bridge module library (Phase 0B; BC-C1, BC-C2,
      # BC-C10; [G277]): an orc release library with its own NimMain prefix, no signal
      # handlers, and its export list.
      basecampBridgeLib = nimDerivation {
        pname = "libbasecamp_bridge";
        version = daemonVersion;
        src = tree.nimSources;
        buildPhase = ''
          runHook preBuild
          nim c --mm:orc -d:release -d:noSignalHandler --app:lib \
            --nimMainPrefix:libbasecamp_bridge ${
              if pkgs.stdenv.hostPlatform.isDarwin then
                "--passL:-Wl,-exported_symbols_list,${tree.src}/logos_daemon/ui_bridge/basecamp_bridge_kit.exports"
                + " --passL:-Wl,-install_name,@rpath/libbasecamp_bridge${sharedLib}"
              else
                "--passL:-Wl,--version-script=${tree.src}/logos_daemon/ui_bridge/basecamp_bridge_kit.map"
            } -o:build/lib/libbasecamp_bridge${sharedLib} ${tree.src}/basecamp_bridge.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm444 build/lib/libbasecamp_bridge${sharedLib} $out/lib/logos-core/libbasecamp_bridge${sharedLib}
        '';
      };

      # The Package Manager module's library (Tier 5 step 5-6a-1; DECISIONS G491, G340,
      # G341): as liblcn_call, and its kit is confined, so it imports hostsignals first
      # (G340, P5). logosd composes it as the reserved instance `package_manager`, so logosd's
      # package builds it from core's input sources (copied entrypoint inside $PWD so Nim
      # discovers $PWD/config.nims and $PWD/nimble.paths in both the monorepo and lifted repos).
      # [IMPL] Its macOS install name is `@rpath/<file>`, as liblcn_call's.
      pmLib =
        let
          coreSrc = "${core.tree.nimSources}/${core.tree.src}";
        in
        nimDerivation {
          pname = "liblogos_package_manager";
          version = daemonVersion;
          src = tree.nimSources;
          buildPhase = ''
            runHook preBuild
            mkdir -p build/pm-src
            cp ${coreSrc}/logos_package_manager.nim build/pm-src/logos_package_manager.nim
            nim c --mm:orc -d:release -d:noSignalHandler --app:lib \
              --path:${coreSrc} \
              --import:logos_sdk_common/base/hostsignals \
              --nimMainPrefix:liblogos_package_manager ${
                if pkgs.stdenv.hostPlatform.isDarwin then
                  "--passL:-Wl,-exported_symbols_list,${coreSrc}/logos_core/pm/logos_package_manager_kit.exports"
                  + " --passL:-Wl,-install_name,@rpath/liblogos_package_manager${sharedLib}"
                else
                  "--passL:-Wl,--version-script=${coreSrc}/logos_core/pm/logos_package_manager_kit.map"
              } -o:build/lib/liblogos_package_manager${sharedLib} build/pm-src/logos_package_manager.nim
            runHook postBuild
          '';
          installPhase = ''
            install -Dm444 build/lib/liblogos_package_manager${sharedLib} \
              $out/lib/logos-core/liblogos_package_manager${sharedLib}
          '';
        };

      # Read-only local-directory provider of `lcn.storage_fetch` (`lcn_local_store`):
      # zero external dependencies, bundled alongside `liblcn_call` and
      # `liblogos_package_manager` together with its contract, configuration
      # declaration, and binding description metadata.
      lcnLocalStoreLib =
        let
          commonSrc = "${common.tree.nimSources}/${common.tree.src}";
          lcnGen = lib.getExe t.lcnGen;
        in
        nimDerivation {
          pname = "liblcn_local_store";
          version = daemonVersion;
          src = tree.nimSources;
          buildPhase = ''
            runHook preBuild
            nim c --mm:orc -d:release -d:noSignalHandler --app:lib \
              --nimMainPrefix:liblcn_local_store ${
                if pkgs.stdenv.hostPlatform.isDarwin then
                  "--passL:-Wl,-exported_symbols_list,${tree.src}/logos_daemon/local_store/lcn_local_store_kit.exports"
                  + " --passL:-Wl,-install_name,@rpath/liblcn_local_store${sharedLib}"
                else
                  "--passL:-Wl,--version-script=${tree.src}/logos_daemon/local_store/lcn_local_store_kit.map"
              } -o:build/lib/liblcn_local_store${sharedLib} ${tree.src}/lcn_local_store.nim
            nim c -d:release --outdir:build/bin ${tree.tools}/local_store_decl.nim
            mkdir -p build/meta
            build/bin/local_store_decl build/meta/configuration-declaration.cbor
            ${lcnGen} describe \
              --interface:${commonSrc}/logos_sdk_common/contracts/lcn_storage_fetch.cddl \
              --configuration:${tree.src}/logos_daemon/local_store/lcn_local_store_config.cddl \
              --configuration-root:lcn_local_store.configuration \
              --out:build/meta \
              ${tree.src}/logos_daemon/local_store/lcn_local_store.cddl
            runHook postBuild
          '';
          installPhase = ''
            install -Dm444 build/lib/liblcn_local_store${sharedLib} \
              $out/lib/logos-core/liblcn_local_store${sharedLib}
            install -Dm444 ${tree.src}/logos_daemon/local_store/lcn_local_store.cddl \
              $out/share/logos-core/lcn_local_store/lcn_local_store.cddl
            install -Dm444 build/meta/configuration-declaration.cbor \
              $out/share/logos-core/lcn_local_store/configuration-declaration.cbor
            install -Dm444 build/meta/lcn_local_store.lcnbd \
              $out/share/logos-core/lcn_local_store/lcn_local_store.lcnbd
          '';
        };

      # logosd and logosctl (Tier 4b step 4b-6; DECISIONS I95; daemon/docs/DAEMON.md): orc
      # release builds without test hooks (R5, D27). logosd finds the Module Host, the key
      # holder and the remote program at ../libexec/logos-core and liblcn_call at
      # ../lib/logos-core, where its package puts them. [G343] logosd is built with the BLAKE3-256 of liblcn_call's final
      # store file, and the library is copied after the fixup, so no strip or patchelf
      # changes the bytes the Module Loader checks against that digest. [G491] The same
      # for liblogos_package_manager (`pmArtifactHash`).
      # [DECISIONS G409] logosd's switches, which the flake check `logosd-no-ssl` builds its
      # probe with, so the same BoringSSL objects compile under the same nimcache names.
      # logosd adds only `lcnVersion`, `lcnCallArtifactHash` and `pmArtifactHash`, constants of its own Nim
      # code. The binding reads platform defines, BORINGSSL_USE_ASM and
      # BORINGSSL_ZERO_RECORD_BUFFERS, and neither of these.
      logosdSwitches = "--mm:orc -d:release";
      logosd = nimDerivation {
        pname = "logosd";
        version = daemonVersion;
        src = tree.nimSources;
        buildPhase = ''
          runHook preBuild
          nim c -d:release --outdir:build/bin ${tree.tools}/artifact_hash.nim
          cliHash=$(build/bin/artifact_hash ${lcnCallLib}/lib/logos-core/liblcn_call${sharedLib})
          bridgeHash=$(build/bin/artifact_hash ${basecampBridgeLib}/lib/logos-core/libbasecamp_bridge${sharedLib})
          pmHash=$(build/bin/artifact_hash ${pmLib}/lib/logos-core/liblogos_package_manager${sharedLib})
          nim c ${logosdSwitches} -d:lcnVersion=${daemonVersion} \
            -d:lcnCallArtifactHash=$cliHash -d:basecampBridgeArtifactHash=$bridgeHash -d:pmArtifactHash=$pmHash \
            --outdir:build/bin ${tree.src}/logosd.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm755 build/bin/logosd $out/bin/logosd
          install -Dm755 ${lib.getExe corePackages.logos-module-host} $out/libexec/logos-core/logos-module-host
          install -Dm755 ${lib.getExe logosKeyholder} $out/libexec/logos-core/logos_keyholder
          install -Dm755 ${lib.getExe corePackages.logos-remote} $out/libexec/logos-core/logos_remote
        '';
        postFixup = ''
          install -Dm444 ${lcnCallLib}/lib/logos-core/liblcn_call${sharedLib} \
            $out/lib/logos-core/liblcn_call${sharedLib}
          install -Dm444 ${basecampBridgeLib}/lib/logos-core/libbasecamp_bridge${sharedLib} \
            $out/lib/logos-core/libbasecamp_bridge${sharedLib}
          install -Dm444 ${pmLib}/lib/logos-core/liblogos_package_manager${sharedLib} \
            $out/lib/logos-core/liblogos_package_manager${sharedLib}
          install -Dm444 ${lcnLocalStoreLib}/lib/logos-core/liblcn_local_store${sharedLib} \
            $out/lib/logos-core/liblcn_local_store${sharedLib}
          install -Dm444 ${lcnLocalStoreLib}/share/logos-core/lcn_local_store/lcn_local_store.cddl \
            $out/share/logos-core/lcn_local_store/lcn_local_store.cddl
          install -Dm444 ${lcnLocalStoreLib}/share/logos-core/lcn_local_store/configuration-declaration.cbor \
            $out/share/logos-core/lcn_local_store/configuration-declaration.cbor
          install -Dm444 ${lcnLocalStoreLib}/share/logos-core/lcn_local_store/lcn_local_store.lcnbd \
            $out/share/logos-core/lcn_local_store/lcn_local_store.lcnbd
        '';
        meta.mainProgram = "logosd";
      };
      # [G560] `logosctl daemon start` runs the logosd beside logosctl's resolved program:
      # its package links logosd's here, so no PATH lookup and no store path compiled into
      # the binary chooses one (G145's archives hold both in one directory).
      logosctl = nimDerivation {
        pname = "logosctl";
        version = daemonVersion;
        src = tree.nimSources;
        buildPhase = ''
          runHook preBuild
          nim c --mm:orc -d:release -d:lcnVersion=${daemonVersion} --outdir:build/bin ${tree.src}/logosctl.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm755 build/bin/logosctl $out/bin/logosctl
          ln -s ${lib.getExe logosd} $out/bin/logosd
        '';
        meta.mainProgram = "logosctl";
      };

      # The packaged daemon and shell, run (step 4b-6 plan §4.6): init, start, status,
      # module ls, stop; the same through `logosctl daemon start` (G560); then test_hooks
      # with the switch on, which this logosd refuses.
      logosdSmoke =
        pkgs.runCommand "logosd-smoke"
          {
            nativeBuildInputs = [
              logosd
              logosctl
            ];
          }
          ''
            set -eu
            s=$TMPDIR/s
            ctl() { logosctl --session-dir "$s" "$@"; }
            # [G343] One grant, so `describe` below runs the packaged lcn_call to the end.
            echo '[{"kind": "allow", "subject": {"instances": ["lcn_call"]}, "scopes": [{"kind": "provider-access", "contract": "capability-authority", "actions": ["discover"]}]}]' > cli.diag
            ctl init --policy @cli.diag > init.out
            # The default module_host is the packaged one. The build sandbox shows the
            # store as owned by nobody, which G272 refuses for a Module Host (a deployed
            # store is root's or the user's), so the smoke runs a copy of it instead.
            host=${logosd}/libexec/logos-core/logos-module-host
            test -x "$host"
            mkdir "$TMPDIR/host"
            cp "$host" "$TMPDIR/host/logos-module-host"
            chmod 0755 "$TMPDIR/host/logos-module-host"
            ctl daemon config get --format diag --out init.diag
            sed "s|\"runtime\": {|\"runtime\": {\"module_host\": \"$TMPDIR/host/logos-module-host\", |" \
              init.diag > host.diag
            grep -q '"module_host"' host.diag
            ctl daemon config set @host.diag
            logosd --session-dir "$s" 2> logosd.err &
            pid=$!
            i=0
            until ctl status > /dev/null 2>&1; do
              i=$((i + 1))
              if [ $i -gt 600 ] || ! kill -0 $pid 2> /dev/null; then
                echo "logosd did not answer"; cat logosd.err; exit 1
              fi
              sleep 0.1
            done
            ctl --json status > status.json
            grep -q '"deployment":"production"' status.json
            ctl --text module ls > modules.out
            for i in orchestrator authority logosctl; do
              grep -q "^$i .* ready" modules.out || { echo "$i is not ready"; cat modules.out; exit 1; }
            done
            # [G343] The packaged lcn_call, started from its compiled digest by the
            # first CLI command; the build sandbox's store ownership does not matter
            # to an artifact, only its digest does.
            test -f ${logosd}/lib/logos-core/liblcn_call${sharedLib}
            test -f ${logosd}/lib/logos-core/libbasecamp_bridge${sharedLib}
            # [G491] The companion Package Manager library, composed only with a
            # `package_manager` section (none here).
            test -f ${logosd}/lib/logos-core/liblogos_package_manager${sharedLib}
            # Read-only local-directory storage provider and its metadata.
            test -f ${logosd}/lib/logos-core/liblcn_local_store${sharedLib}
            test -f ${logosd}/share/logos-core/lcn_local_store/lcn_local_store.cddl
            test -f ${logosd}/share/logos-core/lcn_local_store/configuration-declaration.cbor
            test -f ${logosd}/share/logos-core/lcn_local_store/lcn_local_store.lcnbd
            ctl --json describe logos_capability_authority > describe.json \
              || { echo "describe failed"; cat describe.json logosd.err; exit 1; }
            grep -q '"status":"ok"' describe.json
            grep -q '"module":"logos_capability_authority"' describe.json
            ctl --text module ls > modules.out
            grep -q "^lcn_call .* ready" modules.out || { echo "lcn_call is not ready"; cat modules.out; exit 1; }
            ctl daemon stop --wait
            if ! wait $pid; then echo "logosd did not exit 0"; cat logosd.err; exit 1; fi
            grep -q "ready: runtime " logosd.err
            if grep -o '/nix/store/[^ ,:]*' logosd.err | grep -v "^${logosd}/"; then
              echo "the log names a store path outside logosd"; exit 1
            fi
            # [G560] Started by logosctl: the logosd beside it, detached, its log in the
            # session. logosctl's package links the logosd it was built with. The sandbox
            # shows the store as owned by nobody, which logosd's program check refuses as
            # G272 does a Module Host's, so the start runs from a copy of logosd's package
            # with logosctl in its bin/, as an archive lays the two out (G145). Its end is
            # read from the log, since it is not this shell's child.
            test "$(readlink ${logosctl}/bin/logosd)" = "${lib.getExe logosd}"
            cp -r ${logosd} "$TMPDIR/pkg"
            chmod -R u+w "$TMPDIR/pkg"
            cp ${logosctl}/bin/logosctl "$TMPDIR/pkg/bin/logosctl"
            "$TMPDIR/pkg/bin/logosctl" --session-dir "$s" --json daemon start --wait-ready \
              --timeout 120s > start.json \
              || { echo "daemon start failed"; cat start.json "$s/logs/logosd.log"; exit 1; }
            grep -q '"status":"ok"' start.json
            grep -q "\"program\":\"$TMPDIR/pkg/bin/logosd\"" start.json
            ctl status > /dev/null
            ctl daemon stop --wait
            i=0
            until grep -q "info: stopped" "$s/logs/logosd.log"; do
              i=$((i + 1))
              [ $i -le 600 ] || { echo "logosd did not stop"; cat "$s/logs/logosd.log"; exit 1; }
              sleep 0.1
            done
            grep -q "ready: runtime " "$s/logs/logosd.log"
            if [ -e "$s/logs/logosd.log.1" ]; then echo "a first start rotated a log"; exit 1; fi
            if grep -o '/nix/store/[^ ,:]*' "$s/logs/logosd.log" | grep -v "^${logosd}/"; then
              echo "the log names a store path outside logosd"; exit 1
            fi
            ctl trust development on
            ctl daemon config get --format diag --out cfg.diag
            sed '1s/^{/{"test_hooks": {"ctl_command_delay_ms": 1}, /' cfg.diag > hooks.diag
            ctl daemon config set @hooks.diag
            rc=0
            logosd --session-dir "$s" 2> hooks.err || rc=$?
            [ $rc -eq 1 ] || { echo "logosd exited $rc, not 1"; cat hooks.err; exit 1; }
            grep -q "this logosd has no test hooks" hooks.err
            touch $out
          '';

      # [DECISIONS G409] The shipped logosd holds no libssl code (Fable's check of logosd's
      # link and planning's ruling, 2026-11-22). A probe that imports the BoringSSL binding
      # is built with logosd's switches (`logosdSwitches`); none of the symbols that only
      # libssl's objects in its nimcache define may be in the deployed binary
      # (daemon/tests/support/nossl.nim). The probe itself, linked without dead stripping, must
      # fail the check, so the search is not vacuous. The test build's check is in
      # test_logosd.
      logosdNoSsl = nimDerivation {
        name = "logosd-no-ssl";
        src = tree.nimSources;
        buildPhase = ''
          runHook preBuild
          nim c --hints:off ${logosdSwitches} --nimcache:build/sslprobe \
            -o:build/sslprobe-bin ${tree.tests}/support/sslprobe.nim
          nim c --hints:off -d:release --outdir:build ${tree.tests}/support/nosslcheck.nim
          build/nosslcheck build/sslprobe ${logosd}/bin/logosd
          if build/nosslcheck build/sslprobe build/sslprobe-bin; then
            echo "the probe, which links libssl's objects whole, passes the check"
            exit 1
          fi
          runHook postBuild
        '';
      };

      # [IMPL] The install names of the libraries logosd's package ships (pre-lift survey 2,
      # B): on macOS each is `@rpath/<its file name>`, so none records a build path. Read
      # with otool from the files logosd's digests are of. An ELF library records no name of its
      # own unless its link gives one, so the check is macOS's alone.
      logosdInstallNames = pkgs.runCommandCC "logosd-install-names" { } ''
        set -eu
        for f in liblcn_call libbasecamp_bridge liblogos_package_manager liblcn_local_store; do
          p=${logosd}/lib/logos-core/$f${sharedLib}
          id=$(otool -D "$p" | sed -n 2p)
          if [ "$id" != "@rpath/$f${sharedLib}" ]; then
            echo "$p: install name '$id', not @rpath/$f${sharedLib}"; exit 1
          fi
        done
        touch $out
      '';

      # [DECISIONS I147, G765] Core's tools/lint/cimports.py over the daemon's tree beside its three
      # upstreams': one `importc` of each function our C sources define, in whichever package.
      coreLint = core.tree.root + "/tools/lint";
      lintCimports = pkgs.runCommand "lint-cimports" { nativeBuildInputs = [ pkgs.python3 ]; } ''
        cd ${tree.nimSources}
        python3 -I ${coreLint + "/cimports.py"} . \
          ${common.tree.nimSources} ${sdk.tree.nimSources} \
          ${core.tree.nimSources}/${core.tree.src} ${core.tree.nimSources}/${core.tree.tests}
        touch $out
      '';
      # [DECISIONS G442, G765] The same for core's tools/lint/sanitizerenv.py: every environment a
      # daemon test gives a Module Host names the sanitizer variables
      # (logos_core/testing/sanitizerenv).
      lintSanitizerEnv = pkgs.runCommand "lint-sanitizer-env" { nativeBuildInputs = [ pkgs.python3 ]; } ''
        cd ${tree.nimSources}
        python3 -I ${coreLint + "/sanitizerenv.py"} ${tree.tests}
        touch $out
      '';

      # [stepW2-X-plan §3.3, §8] logos-module-host re-exported from core, so a module
      # repository needs only the SDK and the daemon as inputs.
      packages = {
        logos-keyholder = logosKeyholder;
        basecamp_bridge = basecampBridgeLib;
        inherit logosd logosctl;
        inherit (corePackages) logos-module-host;
      };
      apps = {
        logosd = {
          type = "app";
          program = lib.getExe logosd;
        };
        logosctl = {
          type = "app";
          program = lib.getExe logosctl;
        };
        inherit (sdk.apps.${system}) bump overrides;
      };
      checks =
        t.suiteChecks {
          inherit nimDerivation;
          src = tree.nimSources;
          files = testFiles;
          dlopenSuites = sdk.lib.dlopenSuitesIn tree.root;
        }
        // t.lintChecks {
          src = tree.nimSources;
          code = srcPaths ++ [ tree.tests ];
          formatted = srcPaths ++ [
            tree.tests
            tree.nimble
          ];
          callbacks = srcPaths ++ [ "${tree.tests}/kit" ];
        }
        // {
          no-test-hooks = t.noTestHooks (t.deployedOf packages apps);
          logosd-smoke = logosdSmoke;
          logosd-no-ssl = logosdNoSsl;
          lint-cimports = lintCimports;
          lint-sanitizer-env = lintSanitizerEnv;
          # [DECISIONS G670, G672, G673] The daemon's spec checks, its upstreams through --sdk-root
          # and --core-root: its owners and gate; the deployment document; and the implementation
          # gate, the top package's, over all three trees.
          spec-owners = t.specCheck specTree "spec-owners" (daemonSpec "owners");
          spec-gate = t.specCheck specTree "spec-gate" (daemonSpec "gate ${sdk.lib.specClosedTiers}");
          spec-deploydoc = t.specCheck specTree "spec-deploydoc" (daemonSpec "deploydoc");
          spec-implementation = t.specCheck specTree "spec-implementation" (
            daemonSpec "implementation ${sdk.lib.specClosedTiers}"
          );
          # [DECISIONS G675] The re-pin's list over all three trees.
          spec-pending = t.specCheck specTree "spec-pending" (daemonSpec "pending");
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
          logosd-install-names = logosdInstallNames;
        };
    in
    {
      inherit packages apps checks;
    };

  bySystem = forAllSystems perSystem;
in
{
  inherit tree testFiles specTree;
  version = daemonVersion;
  packages = forAllSystems (system: bySystem.${system}.packages);
  apps = forAllSystems (system: bySystem.${system}.apps);
  checks = forAllSystems (system: bySystem.${system}.checks);
}
