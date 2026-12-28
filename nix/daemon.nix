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

  # [DECISIONS G1314] Shared helper for caller-supplied nixpkgs (`mkDaemonWindows`):
  # mirrors `logos-core-nim/nix/core.nix`'s `mkCallerNimEnv` + `winCrossBuildPy` so
  # `logosd.exe`, `logosctl.exe`, `own-rules-reader.exe`, `logos_keyholder.exe`,
  # `logos_remote.exe`, and the companion DLLs (`lcn_call.dll`, `basecamp_view.dll`, `logos_package_manager.dll`,
  # `lcn_local_store.dll`) cross-compile onto one UCRT runtime (`api-ms-win-crt-*.dll`,
  # zero `msvcrt.dll`) on any caller-supplied `pkgsCross.ucrt64` / `mingw-ucrt-x86_64`.
  mkCallerNimEnv =
    {
      pkgs,
      buildPkgs ? null,
    }:
    let
      isCrossWin = pkgs.stdenv.hostPlatform.isWindows;
      p = if isCrossWin then pkgs else pkgs.extend common.overlays.default;
      buildP = (if buildPkgs != null then buildPkgs else p.buildPackages).extend common.overlays.default;
      requirement = common.lib.nimRequirementOf (tree.root + "/${tree.nimble}");
      nim =
        assert lib.assertMsg (common.lib.meets requirement buildP.lcn-nim.version)
          "${tree.nimble} requires Nim ${requirement}, but this nixpkgs with common's overlay gives ${buildP.lcn-nim.version}";
        buildP.lcn-nim;
      deps = sdk.lib.mkDeps {
        pkgs = buildP;
        inherit overrides;
        lockFile = tree.root + "/nimble.lock";
        hashesFile = tree.root + "/nix/nimble-deps.json";
      };
      nimDerivation = p.callPackage "${common}/nix/nim-derivation.nix" { inherit nim deps; };
      nativeNimDerivation = buildP.callPackage "${common}/nix/nim-derivation.nix" { inherit nim deps; };
    in
    {
      inherit
        p
        buildP
        nim
        deps
        nimDerivation
        nativeNimDerivation
        ;
      isWindows = isCrossWin;
    };

  winCrossBuildPy = ''
    python3 - <<'PY'
    import concurrent.futures, glob, json, os, re, shlex, subprocess

    inc_re = re.compile(r'^(\s*#\s*include\s*")(\\.+?)(".*)$')
    for cpath in glob.glob("build/nimcache/*.c") + glob.glob("build/nimcache/*.cpp"):
        with open(cpath, "r", encoding="utf-8", errors="surrogateescape") as f:
            lines = f.readlines()
        changed = False
        for i, line in enumerate(lines):
            m = inc_re.match(line)
            if m:
                lines[i] = m.group(1) + m.group(2).replace("\\", "/") + m.group(3) + "\n"
                changed = True
        if changed:
            with open(cpath, "w", encoding="utf-8", errors="surrogateescape") as f:
                f.writelines(lines)

    json_files = glob.glob("build/nimcache/*.json")
    assert len(json_files) == 1, f"expected 1 nim json, got {json_files}"
    with open(json_files[0], "r", encoding="utf-8") as f:
        spec = json.load(f)

    def fix_cmd(cmd):
        parts = shlex.split(cmd)
        fixed = []
        for tok in parts:
            if tok.startswith("-I\\"):
                tok = "-I/" + tok[3:].replace("\\", "/")
            elif tok.startswith("\\"):
                tok = "/" + tok[1:].replace("\\", "/")
            fixed.append(tok)
        return fixed

    def run_one(entry):
        cmd = fix_cmd(entry[1])
        r = subprocess.run(cmd)
        if r.returncode != 0:
            raise SystemExit(f"compile failed ({r.returncode}): {cmd}")

    jobs = int(os.environ.get("NIX_BUILD_CORES", "4")) or 4
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        list(ex.map(run_one, spec["compile"]))

    link_cmd = fix_cmd(spec["linkcmd"])
    cleaned_link = []
    i = 0
    while i < len(link_cmd):
        if link_cmd[i] == "-Wl,-Bstatic" and i + 1 < len(link_cmd) and link_cmd[i + 1] == "-lpthread":
            cleaned_link.extend(["-Wl,-Bstatic", "-lpthread", "-Wl,-Bdynamic"])
            i += 2
        elif link_cmd[i] == "-ldl":
            i += 1
        else:
            cleaned_link.append(link_cmd[i])
            i += 1
    r = subprocess.run(cleaned_link)
    if r.returncode != 0:
        raise SystemExit(f"link failed ({r.returncode}): {cleaned_link}")
    PY
  '';

  # [DECISIONS G1314; Phase 6 WS6-2/WS6-4] UCRT Windows cross-build of `logosd.exe`,
  # `logosctl.exe`, `own-rules-reader.exe`, `logos-module-host.exe`, `logos_keyholder.exe`, `logos_remote.exe`,
  # and all companion DLLs (`lcn_call.dll`, `basecamp_view.dll`,
  # `logos_package_manager.dll`, `lcn_local_store.dll` + metadata) in one tree matching
  # `compose.nim`'s `../libexec/logos-core` and `../lib/logos-core` layout.
  mkDaemonWindows =
    {
      pkgs,
      buildPkgs ? null,
    }:
    let
      env = mkCallerNimEnv { inherit pkgs buildPkgs; };
      inherit (env)
        p
        buildP
        nimDerivation
        nativeNimDerivation
        isWindows
        ;
      coreSrc = "${core.tree.nimSources}/${core.tree.src}";
      commonSrc = "${common.tree.nimSources}/${common.tree.src}";
      lcnGen = lib.getExe sdk.packages.${buildP.stdenv.hostPlatform.system}.lcn-gen;
      winCc = "${p.stdenv.cc.targetPrefix}gcc";
      winCxx = "${p.stdenv.cc.targetPrefix}g++";
      winLinkFlags = "--passL:-static-libstdc++ --passL:-static-libgcc --passL:-lws2_32 --passL:-ladvapi32 --passL:-luserenv --passL:-lbcrypt --passL:-lversion";
      logosModuleHostWin = core.lib.mkLogosModuleHost { inherit pkgs buildPkgs; };

      nativeHelpers = nativeNimDerivation {
        pname = "logosd-win-build-helpers";
        version = daemonVersion;
        src = tree.nimSources;
        nativeBuildInputs = [ sdk.packages.${buildP.stdenv.hostPlatform.system}.lcn-gen ];
        buildPhase = ''
          runHook preBuild
          nim c -d:release --outdir:build/bin ${tree.tools}/artifact_hash.nim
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
          install -Dm755 build/bin/artifact_hash $out/bin/artifact_hash
          install -Dm444 ${tree.src}/logos_daemon/local_store/lcn_local_store.cddl \
            $out/share/logos-core/lcn_local_store/lcn_local_store.cddl
          install -Dm444 build/meta/configuration-declaration.cbor \
            $out/share/logos-core/lcn_local_store/configuration-declaration.cbor
          install -Dm444 build/meta/lcn_local_store.lcnbd \
            $out/share/logos-core/lcn_local_store/lcn_local_store.lcnbd
        '';
      };

      mkWinDll =
        {
          pname,
          dllName,
          nimMainPrefix,
          entry,
          extraFlags ? "",
          preStep ? "",
        }:
        nimDerivation {
          inherit pname;
          version = daemonVersion;
          src = tree.nimSources;
          nativeBuildInputs = [ buildP.python3 ];
          buildInputs = [ p.windows.pthreads ];
          buildPhase = ''
            runHook preBuild
            mkdir -p build/lib build/nimcache
            ${preStep}
            nim c --compileOnly --nimcache:build/nimcache \
              --mm:orc -d:release -d:noSignalHandler -d:BORINGSSL_USE_ASM=false --app:lib \
              --nimMainPrefix:${nimMainPrefix} \
              --os:windows --cpu:amd64 --cc:gcc --gcc.exe:"${winCc}" --gcc.linkerexe:"${winCxx}" \
              --passC:-Wno-int-conversion \
              --passL:-Wl,-Bstatic --passL:-lpthread --passL:-Wl,-Bdynamic \
              ${extraFlags} ${winLinkFlags} \
              -o:build/lib/${dllName} ${entry}
            ${winCrossBuildPy}
            runHook postBuild
          '';
          installPhase = ''
            install -Dm444 build/lib/${dllName} $out/lib/logos-core/${dllName}
          '';
        };

      lcnCallWin = mkWinDll {
        pname = "lcn-call-win";
        dllName = "lcn_call.dll";
        nimMainPrefix = "liblcn_call";
        entry = "${tree.src}/lcn_call.nim";
      };

      basecampViewWin = mkWinDll {
        pname = "basecamp-view-win";
        dllName = "basecamp_view.dll";
        nimMainPrefix = "libbasecamp_view";
        entry = "${tree.src}/basecamp_view.nim";
      };

      pmWin = mkWinDll {
        pname = "logos-package-manager-win";
        dllName = "logos_package_manager.dll";
        nimMainPrefix = "liblogos_package_manager";
        preStep = ''
          mkdir -p build/pm-src
          cp ${coreSrc}/logos_package_manager.nim build/pm-src/logos_package_manager.nim
        '';
        extraFlags = "--path:${coreSrc} --import:logos_sdk_common/base/hostsignals";
        entry = "build/pm-src/logos_package_manager.nim";
      };

      lcnLocalStoreWin = mkWinDll {
        pname = "lcn-local-store-win";
        dllName = "lcn_local_store.dll";
        nimMainPrefix = "liblcn_local_store";
        entry = "${tree.src}/lcn_local_store.nim";
      };

      mkWinExe =
        {
          pname,
          exeName,
          entry,
          extraFlags ? "",
          preStep ? "",
        }:
        nimDerivation {
          inherit pname;
          version = daemonVersion;
          src = tree.nimSources;
          nativeBuildInputs = [ buildP.python3 ];
          buildInputs = [ p.windows.pthreads ];
          buildPhase = ''
            runHook preBuild
            mkdir -p build/bin build/nimcache
            ${preStep}
            nim c --compileOnly --nimcache:build/nimcache \
              --mm:orc -d:release -d:BORINGSSL_USE_ASM=false \
              --os:windows --cpu:amd64 --cc:gcc --gcc.exe:"${winCc}" --gcc.linkerexe:"${winCxx}" \
              --passC:-Wno-int-conversion \
              --passL:-Wl,-Bstatic --passL:-lpthread --passL:-Wl,-Bdynamic \
              ${extraFlags} ${winLinkFlags} \
              -o:build/bin/${exeName} ${entry}
            ${winCrossBuildPy}
            runHook postBuild
          '';
          installPhase = ''
            install -Dm755 build/bin/${exeName} $out/bin/${exeName}
          '';
        };

      logosKeyholderWin = mkWinExe {
        pname = "logos-keyholder-win";
        exeName = "logos_keyholder.exe";
        entry = "${tree.src}/logos_keyholder.nim";
      };

      logosRemoteWin = mkWinExe {
        pname = "logos-remote-win";
        exeName = "logos_remote.exe";
        preStep = ''
          mkdir -p build/remote-src
          cp ${coreSrc}/logos_remote.nim build/remote-src/logos_remote.nim
        '';
        extraFlags = "--path:${coreSrc}";
        entry = "build/remote-src/logos_remote.nim";
      };

      logosctlWin = mkWinExe {
        pname = "logosctl-win";
        exeName = "logosctl.exe";
        extraFlags = "-d:lcnVersion=${daemonVersion}";
        entry = "${tree.src}/logosctl.nim";
      };

      ownRulesReaderWin = mkWinExe {
        pname = "own-rules-reader-win";
        exeName = "own-rules-reader.exe";
        entry = "${tree.src}/own_rules_reader.nim";
      };
    in
    assert lib.assertMsg isWindows "mkDaemonWindows requires a Windows cross pkgs (e.g. pkgsCross.ucrt64)";
    nimDerivation {
      pname = "logosd-windows";
      version = daemonVersion;
      src = tree.nimSources;
      nativeBuildInputs = [ buildP.python3 ];
      buildInputs = [ p.windows.pthreads ];
      buildPhase = ''
        runHook preBuild
        mkdir -p build/bin build/nimcache
        cliHash=$(${nativeHelpers}/bin/artifact_hash ${lcnCallWin}/lib/logos-core/lcn_call.dll)
        viewHash=$(${nativeHelpers}/bin/artifact_hash ${basecampViewWin}/lib/logos-core/basecamp_view.dll)
        pmHash=$(${nativeHelpers}/bin/artifact_hash ${pmWin}/lib/logos-core/logos_package_manager.dll)
        nim c --compileOnly --nimcache:build/nimcache \
          --mm:orc -d:release -d:BORINGSSL_USE_ASM=false -d:lcnVersion=${daemonVersion} \
          -d:lcnCallArtifactHash="$cliHash" \
          -d:basecampViewArtifactHash="$viewHash" \
          -d:pmArtifactHash="$pmHash" \
          --os:windows --cpu:amd64 --cc:gcc --gcc.exe:"${winCc}" --gcc.linkerexe:"${winCxx}" \
          --passC:-Wno-int-conversion \
          --passL:-Wl,-Bstatic --passL:-lpthread --passL:-Wl,-Bdynamic \
          ${winLinkFlags} \
          -o:build/bin/logosd.exe ${tree.src}/logosd.nim
        ${winCrossBuildPy}
        runHook postBuild
      '';
      installPhase = ''
        install -Dm755 build/bin/logosd.exe $out/bin/logosd.exe
        install -Dm755 ${logosctlWin}/bin/logosctl.exe $out/bin/logosctl.exe
        install -Dm755 ${ownRulesReaderWin}/bin/own-rules-reader.exe $out/bin/own-rules-reader.exe
        install -Dm755 ${logosModuleHostWin}/bin/logos-module-host.exe $out/libexec/logos-core/logos-module-host.exe
        install -Dm755 ${logosKeyholderWin}/bin/logos_keyholder.exe $out/libexec/logos-core/logos_keyholder.exe
        install -Dm755 ${logosRemoteWin}/bin/logos_remote.exe $out/libexec/logos-core/logos_remote.exe
        ${lib.optionalString (p.windows ? mcfgthreads) ''
          if [ -f "${p.windows.mcfgthreads}/bin/libmcfgthread-2.dll" ]; then
            install -Dm755 "${p.windows.mcfgthreads}/bin/libmcfgthread-2.dll" "$out/bin/libmcfgthread-2.dll"
            install -Dm755 "${p.windows.mcfgthreads}/bin/libmcfgthread-2.dll" "$out/libexec/logos-core/libmcfgthread-2.dll"
          fi
        ''}
      '';
      postFixup = ''
        install -Dm444 ${lcnCallWin}/lib/logos-core/lcn_call.dll \
          $out/lib/logos-core/lcn_call.dll
        install -Dm444 ${basecampViewWin}/lib/logos-core/basecamp_view.dll \
          $out/lib/logos-core/basecamp_view.dll
        install -Dm444 ${pmWin}/lib/logos-core/logos_package_manager.dll \
          $out/lib/logos-core/logos_package_manager.dll
        install -Dm444 ${lcnLocalStoreWin}/lib/logos-core/lcn_local_store.dll \
          $out/lib/logos-core/lcn_local_store.dll
        install -Dm444 ${nativeHelpers}/share/logos-core/lcn_local_store/lcn_local_store.cddl \
          $out/share/logos-core/lcn_local_store/lcn_local_store.cddl
        install -Dm444 ${nativeHelpers}/share/logos-core/lcn_local_store/configuration-declaration.cbor \
          $out/share/logos-core/lcn_local_store/configuration-declaration.cbor
        install -Dm444 ${nativeHelpers}/share/logos-core/lcn_local_store/lcn_local_store.lcnbd \
          $out/share/logos-core/lcn_local_store/lcn_local_store.lcnbd
      '';
    };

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

      # Logos Basecamp's presentation relay module library (DECISIONS G967 on; [G277]):
      # basecamp_shell's and every UI app's view instance's. An orc release library
      # with its own NimMain prefix, no signal handlers, and its export list.
      basecampViewLib = nimDerivation {
        pname = "libbasecamp_view";
        version = daemonVersion;
        src = tree.nimSources;
        buildPhase = ''
          runHook preBuild
          nim c --mm:orc -d:release -d:noSignalHandler --app:lib \
            --nimMainPrefix:libbasecamp_view ${
              if pkgs.stdenv.hostPlatform.isDarwin then
                "--passL:-Wl,-exported_symbols_list,${tree.src}/logos_daemon/ui_views/basecamp_view_kit.exports"
                + " --passL:-Wl,-install_name,@rpath/libbasecamp_view${sharedLib}"
              else
                "--passL:-Wl,--version-script=${tree.src}/logos_daemon/ui_views/basecamp_view_kit.map"
            } -o:build/lib/libbasecamp_view${sharedLib} ${tree.src}/basecamp_view.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm444 build/lib/libbasecamp_view${sharedLib} $out/lib/logos-core/libbasecamp_view${sharedLib}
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
          viewHash=$(build/bin/artifact_hash ${basecampViewLib}/lib/logos-core/libbasecamp_view${sharedLib})
          pmHash=$(build/bin/artifact_hash ${pmLib}/lib/logos-core/liblogos_package_manager${sharedLib})
          nim c ${logosdSwitches} -d:lcnVersion=${daemonVersion} \
            -d:lcnCallArtifactHash=$cliHash -d:basecampViewArtifactHash=$viewHash -d:pmArtifactHash=$pmHash \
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
          install -Dm444 ${basecampViewLib}/lib/logos-core/libbasecamp_view${sharedLib} \
            $out/lib/logos-core/libbasecamp_view${sharedLib}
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

      # The reader of a person's own rules, for a caller that is not written in Nim (G1429;
      # docs/OWN-RULES-READER.md). It starts nothing, so it needs no program beside it.
      ownRulesReader = nimDerivation {
        pname = "own-rules-reader";
        version = daemonVersion;
        src = tree.nimSources;
        buildPhase = ''
          runHook preBuild
          nim c --mm:orc -d:release -o:build/bin/own-rules-reader ${tree.src}/own_rules_reader.nim
          runHook postBuild
        '';
        installPhase = ''
          install -Dm755 build/bin/own-rules-reader $out/bin/own-rules-reader
        '';
        meta.mainProgram = "own-rules-reader";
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
            test -f ${logosd}/lib/logos-core/libbasecamp_view${sharedLib}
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
            # [G1396] The package of logosctl only links logosd: without a daemon, a hosted
            # module's Module Host is found in logosd's package, here again the copy.
            mkdir -p "$TMPDIR/ctl/bin"
            cp ${logosctl}/bin/logosctl "$TMPDIR/ctl/bin/logosctl"
            ln -s "$TMPDIR/pkg/bin/logosd" "$TMPDIR/ctl/bin/logosd"
            hosted() { "$TMPDIR/ctl/bin/logosctl" --session-dir "$TMPDIR/hosted" "$@"; }
            hosted init > /dev/null
            hosted daemon config add-module --instance local_store --module lcn_local_store \
              --lib ${logosd}/lib/logos-core/liblcn_local_store${sharedLib} \
              --contract @${logosd}/share/logos-core/lcn_local_store/lcn_local_store.lcnbd \
              --config-decl @${logosd}/share/logos-core/lcn_local_store/configuration-declaration.cbor \
              --config-json '{"root": "/objects"}'
            hosted daemon config get --format diag --out hosted.diag
            grep -q '"local_store"' hosted.diag
            if grep -q '"module_host"' hosted.diag; then echo "the place found was written"; exit 1; fi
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
        for f in liblcn_call libbasecamp_view liblogos_package_manager liblcn_local_store; do
          p=${logosd}/lib/logos-core/$f${sharedLib}
          id=$(otool -D "$p" | sed -n 2p)
          if [ "$id" != "@rpath/$f${sharedLib}" ]; then
            echo "$p: install name '$id', not @rpath/$f${sharedLib}"; exit 1
          fi
        done
        touch $out
      '';

      # [DECISIONS I147, G765] Core's tools/lint/cimports.py over the daemon's tree beside its three
      # upstreams': one `importc` of each function our C sources define, in whichever package. Of
      # logos-sdk-common and logos-sdk-nim the packages, not their own tests, as in core's check.
      coreLint = core.tree.root + "/tools/lint";
      lintCimports = pkgs.runCommand "lint-cimports" { nativeBuildInputs = [ pkgs.python3 ]; } ''
        cd ${tree.nimSources}
        python3 -I ${coreLint + "/cimports.py"} . \
          ${common.tree.nimSources}/logos_sdk_common ${sdk.tree.nimSources}/logos_sdk \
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

      # [DECISIONS G1314; Phase 6 WS6-2] UCRT Windows cross-build bundle and PE gate
      # on x86_64-linux: verifies every `.exe` and `.dll` imports UCRT (`api-ms-win-crt-*`),
      # imports ZERO `msvcrt.dll`, carries ZERO test-hooks markers (`D27`), exports its
      # expected module entrypoints, and matches `logosd.exe`'s compiled-in BLAKE3 digests.
      daemonWindowsUcrt = mkDaemonWindows {
        pkgs = pkgs.pkgsCross.ucrt64;
        buildPkgs = pkgs;
      };
      daemonWindowsUcrtCheck =
        let
          winPkgs = pkgs.pkgsCross.ucrt64;
          objdump = "${winPkgs.stdenv.cc.bintools.targetPrefix}objdump";
          artifactHash = nimDerivation {
            pname = "logosd-artifact-hash";
            version = daemonVersion;
            src = tree.nimSources;
            buildPhase = ''
              runHook preBuild
              nim c -d:release --outdir:build/bin ${tree.tools}/artifact_hash.nim
              runHook postBuild
            '';
            installPhase = ''
              install -Dm755 build/bin/artifact_hash $out/bin/artifact_hash
            '';
          };
        in
        pkgs.runCommand "daemon-windows-ucrt"
          {
            nativeBuildInputs = [
              winPkgs.stdenv.cc.bintools
              artifactHash
            ];
          }
          ''
            set -euo pipefail
            root="${daemonWindowsUcrt}"
            bins=(
              "bin/logosd.exe"
              "bin/logosctl.exe"
              "bin/own-rules-reader.exe"
              "libexec/logos-core/logos-module-host.exe"
              "libexec/logos-core/logos_keyholder.exe"
              "libexec/logos-core/logos_remote.exe"
              "lib/logos-core/lcn_call.dll"
              "lib/logos-core/basecamp_view.dll"
              "lib/logos-core/logos_package_manager.dll"
              "lib/logos-core/lcn_local_store.dll"
            )
            for rel in "''${bins[@]}"; do
              f="$root/$rel"
              test -f "$f" || { echo "FAIL: missing $rel" >&2; exit 1; }
              ${objdump} -p "$f" > pe.txt
              imports=$(awk '/DLL Name:/ {print $3}' pe.txt | tr '[:upper:]' '[:lower:]' | sort -u)
              echo "=== $rel imports ==="
              echo "$imports"
              if echo "$imports" | grep -qx 'msvcrt\.dll'; then
                echo "FAIL: $rel imports msvcrt.dll (must be UCRT-only)" >&2
                exit 1
              fi
              if ! echo "$imports" | grep -q '^api-ms-win-crt-'; then
                echo "FAIL: $rel does not import UCRT (api-ms-win-crt-*.dll)" >&2
                exit 1
              fi
              # [IMPL-DECISION G1464] Each program runs with UTF-8 as its code page.
              if [ "''${rel%.exe}" != "$rel" ] && ! grep -aq '<activeCodePage .*>UTF-8</activeCodePage>' "$f"; then
                echo "FAIL: $rel has no manifest with the code page" >&2
                exit 1
              fi
            done

            # Verify module DLL exports (consumer-only vs provider modules)
            check_mod_exports() {
              local rel="$1"
              local mod="$2"
              shift 2
              ${objdump} -p "$root/$rel" > pe.txt
              local exps
              exps=$(awk '
                /^\[Ordinal\/Name Pointer\] Table/ { in_exp = 1; next }
                in_exp && /^[[:space:]]*\[[[:space:]]*[0-9]+\]/ { print $NF; next }
                in_exp && /^$/ { in_exp = 0 }
              ' pe.txt)
              for sym in "$@"; do
                local want="logos_''${mod}_MODULE_''${sym}"
                if ! printf '%s\n' "$exps" | grep -qx "$want"; then
                  echo "FAIL: $rel missing export $want" >&2
                  exit 1
                fi
              done
            }
            check_mod_exports "lib/logos-core/lcn_call.dll" "lcn_call" name init destroy
            check_mod_exports "lib/logos-core/basecamp_view.dll" "basecamp_view" name init destroy
            check_mod_exports "lib/logos-core/logos_package_manager.dll" "logos_package_manager" name init destroy call_surface dispatch free async_api
            check_mod_exports "lib/logos-core/lcn_local_store.dll" "lcn_local_store" name init destroy call_surface dispatch free

            # Verify embedded BLAKE3-256 hashes in logosd.exe match shipped companion DLLs
            for dll in lcn_call.dll basecamp_view.dll logos_package_manager.dll; do
              h=$(artifact_hash "$root/lib/logos-core/$dll")
              if ! grep -qaF "$h" "$root/bin/logosd.exe"; then
                echo "FAIL: logosd.exe does not embed BLAKE3 hash $h of $dll" >&2
                exit 1
              fi
            done

            # Verify local_store metadata present
            for meta in lcn_local_store.cddl configuration-declaration.cbor lcn_local_store.lcnbd; do
              test -f "$root/share/logos-core/lcn_local_store/$meta" || {
                echo "FAIL: missing share/logos-core/lcn_local_store/$meta" >&2
                exit 1
              }
            done

            # Verify zero test-hooks markers (D27)
            for marker in LCN_TEST_HOOKS_BUILD LCN_KIT_STRICT_DESTROY_BUILD; do
              if grep -rlaF "$marker" "$root"; then
                echo "FAIL: daemon-windows-ucrt carries $marker" >&2
                exit 1
              fi
            done
            touch $out
          '';

      # [stepW2-X-plan §3.3, §8] logos-module-host re-exported from core, so a module
      # repository needs only the SDK and the daemon as inputs.
      nativePackages = {
        logos-keyholder = logosKeyholder;
        own-rules-reader = ownRulesReader;
        basecamp_view = basecampViewLib;
        inherit logosd logosctl;
        inherit (corePackages) logos-module-host;
      };
      packages =
        nativePackages
        // lib.optionalAttrs (system == "x86_64-linux") {
          daemon-windows-ucrt = daemonWindowsUcrt;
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
          no-test-hooks = t.noTestHooks (t.deployedOf nativePackages apps);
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
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          tutorial = import ./tutorial.nix {
            inherit
              pkgs
              nixpkgs
              common
              sdk
              core
              logosd
              logosctl
              ;
            guide = tree.root + "/docs/TUTORIAL.md";
            guideTool = tree.root + "/${tree.tools}/guide.py";
          };
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          daemon-windows-ucrt = daemonWindowsUcrtCheck;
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
  lib = {
    inherit mkDaemonWindows;
  };
  packages = forAllSystems (system: bySystem.${system}.packages);
  apps = forAllSystems (system: bySystem.${system}.apps);
  checks = forAllSystems (system: bySystem.${system}.checks);
}
