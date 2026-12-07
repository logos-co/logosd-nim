## End-to-end Track B daemon sandbox wiring & enforcement tests:
##   1. Config & composition checks (`prepareDaemon`) for `placement: "sandbox"`,
##      `logos-core-nim.permission-profile.v2`, default-deny `[]`, mixed-placement
##      modules, opt-in `package_manager.placement: "sandbox"`, and `CAP-0084`
##      refusals (`host-ambient` on `sandbox`, `fs-read` on `process`, `fs-read`
##      under `v1`).
##   2. Live `logosd` + `logosctl` default-deny sandbox run: verifies
##      `get_execution_summary` reports `placement: "sandbox"`,
##      `get_permission_settings` and module-side `get_execution_permissions`
##      report `permissions: []`, OS confinement blocks external FS read/write
##      and `AF_UNIX` connect while permitting `state_dir`, live `CAP-0084`
##      refusal via `logosctl permissions set --permission host-ambient`, and
##      clean fail-closed behavior (`unsupported-strategy`, no module execution)
##      when `not sandboxSupported()` (e.g. inside Nix's macOS build sandbox).
##   3. Live `logosd` + `logosctl` v2 `fs-read` grant run: verifies granted path
##      reads succeed, out-of-scope reads fail, writes fail (read-only), and
##      `get_execution_permissions` reports the exact installed `fs-read` grant.

when defined(posix) or defined(windows):
  import std/[json, monotimes, os, sequtils, strutils, times]
  import unittest2
  import logos_core/testing/sanitizerenv
  import logos_sdk_common/cbor
  import logos_sdk_common/base/hex
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/contracts/rc_types
  import
    ../logos_daemon/
      [compose, config, daemon_config_types, session, sessioninit, trustfile]
  from logos_core/permissions import HostAmbient, FsRead, ProfileV1, ProfileV2
  from logos_core/sandbox import sandboxSupported
  from logos_core/durable import writeAtomic
  from logos_sdk_common/iface/accept import acceptContractSet
  import
    ./support/[daemonbuild, daemonproc],
    logos_core/testing/[modulehostbuild, shortdir, slowdown],
    logos_sdk_common/testing/testdirs,
    logos_sdk/testing/kitbuild

  when defined(posix):
    import std/posix

  const
    ReadyMs = 120_000 * Slow
    StopDeadlineMs = 10_000 * Slow
    StopMs = 3 * StopDeadlineMs
    HostsGoneMs = 10_000 * Slow
    ProbeInstance = "sbprobe-1"
    FsProbeInstance = "sbprobe-fs"
    Zero32 = "h'" & repeat("00", 32) & "'"

  let
    dExe = logosdProgram()
    ctlExe = logosctlProgram()
    hostExe = moduleHostProgram()
    probeLib = buildKitLibrary("daemon_sandbox_probe_impl.nim", "lgdsbprobe")
    beaconRoot = @(
      acceptContractSet(readFile(fixtureDir / "beacon_module.cddl"))
      .expect("the beacon_module contract set").primary.root
    )

  var cases = 0
  var children: seq[Child]

  proc digestOfFile(path: string): seq[byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    @(h.finish())

  proc realPathOf(p: string): string =
    when defined(posix):
      var buf: array[4096, char]
      if realpath(cstring(p), cast[cstring](addr buf[0])) != nil:
        return $cast[cstring](addr buf[0])
    p.normalizedPath

  func fsReadConstraints(paths: openArray[string]): seq[byte] =
    var arr = newCborArray(paths.len)
    for i, p in paths:
      arr.items[i] = cbor(p)
    encodeCbor(cborMap((cbor("paths"), arr)))

  type Case = object
    dir: string
    s: Session

  proc newCase(): Case =
    inc cases
    result.dir =
      makeShortBase("lgdsb" & $cases, deepest = "/s/run/logosctl.sock", perCase = true)
    result.s = Session(dir: result.dir / "s")

  proc ctl(c: Case, args: varargs[string]): Ran =
    runOnce(
      ctlExe,
      @["--session-dir", c.s.dir, "--text"] & @args,
      c.dir,
      timeoutMs = 120_000 * Slow,
    )

  proc ctlJson(c: Case, args: varargs[string]): (int, JsonNode) =
    let r = runOnce(
      ctlExe,
      @["--session-dir", c.s.dir, "--json"] & @args,
      c.dir,
      timeoutMs = 120_000 * Slow,
    )
    try:
      (r.code, parseJson(r.stdout))
    except CatchableError:
      checkpoint("not JSON: " & r.stdout & r.stderr)
      (r.code, newJNull())

  proc configFile(c: Case, dc: LcnDaemonConfig): string =
    result = c.dir / "config.cbor"
    writeFile(result, dc.encode.expect("an encoding"))

  proc initWith(c: Case, dc: LcnDaemonConfig, extra: varargs[string]): Ran =
    var dc = dc
    when Slow > 1:
      dc.runtime.stop_deadline_ms = Opt.some(uint32(StopDeadlineMs))
      dc.runtime.shutdown_grace_ms = Opt.some(uint32(StopDeadlineMs))
    c.ctl(@["init", "--config", "@" & c.configFile(dc)] & @extra)

  proc editConfig(c: Case, edit: proc(dc: var LcnDaemonConfig)) =
    var (dc, _) = readDaemonConfig(c.s).expect("the daemon-config")
    edit(dc)
    check writeAtomic(c.s.dir, DaemonConfigName, dc.encode.expect("bytes")).isOk

  proc start(c: Case, name = "logosd"): Child =
    result = spawnChild(dExe, ["--session-dir", c.s.dir], c.dir, name)
    children.add(result)

  proc expectReady(c: Case, d: Child) =
    let until = ReadyMs div 20
    for _ in 0 ..< until:
      if not d.alive:
        break
      if fileExists(c.s.socketPath()) or c.ctl("status").code == 0:
        if c.ctl("status").code == 0:
          return
      sleep(20)
    checkpoint("logosd stderr:\n" & d.errText)
    check false

  proc reaches(c: Case, instance, want: string, ms = ReadyMs): bool =
    let until = getMonoTime() + initDuration(milliseconds = ms)
    while true:
      let (code, j) = c.ctlJson("module", "ls")
      if code == 0 and j{"result", "modules"}.kind == JArray:
        for m in j{"result", "modules"}:
          if m{"instance"}.getStr == instance and m{"state"}.getStr == want:
            return true
      if getMonoTime() >= until:
        return false
      sleep(40)

  proc hostsGone(ms = HostsGoneMs): bool =
    let until = getMonoTime() + initDuration(milliseconds = ms)
    while hostPids().len > 0:
      if getMonoTime() >= until:
        return false
      sleep(20)
    true

  proc stopped(d: Child): int =
    let r = waitExit(d, StopMs)
    if r < 0:
      checkpoint("logosd did not stop; stderr:\n" & d.errText)
      return -1
    if r != 0:
      checkpoint("logosd exited " & $r & "; stderr:\n" & d.errText)
    r

  proc sandboxProbeModule(instance, stateAssign: string): LcnAppModule =
    LcnAppModule(
      instance: instance,
      module: "beacon_module",
      primary_contract: Opt.some(SchemaCommitment(schema_root: beaconRoot)),
      state_assignment: Opt.some(stateAssign),
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Sandbox_hosted_dynamic,
        arm_Sandbox_hosted_dynamic: LcnAppImplementationARSandboxHostedDynamicMap(
          artifact: LcnAppArtifact(
            id: "sbprobe", local_path: probeLib, hash: digestOfFile(probeLib)
          )
        ),
      ),
    )

  proc profileV2Choice(): LcnDcPermissionsProfileChoice =
    LcnDcPermissionsProfileChoice(kind: LcnDcPermissionsProfileChoiceKind.Case1)

  proc parseRule(diag: string): LcnApRule =
    LcnApRule.fromCbor(parseDiag(diag).expect("rule diag")).expect("LcnApRule")

  proc readProbeLines(path: string): seq[string] =
    try:
      for l in readFile(path).splitLines:
        if l.strip.len > 0:
          result.add(l.strip)
    except IOError, OSError:
      discard

  suite "daemon.sandbox: Track B daemon wiring, CAP-0084 refusals, and live OS confinement":
    teardown:
      for d in children:
        if d.alive:
          killChild(d)
      children.setLen(0)
      endCaseBases(testStatusIMPL == TestStatus.FAILED)

    test "compose: placement sandbox with permission-profile.v2 provisions default-deny [], handles mixed placements, and keeps package_manager defaulting to process":
      let c = newCase()
      let prod = TrustFileState(file: floorTrust())
      var dc = defaultDaemonConfig("rt-sb-1")
      dc.runtime.module_host = Opt.some(hostExe)
      dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dc.permissions = Opt.some(LcnDcPermissions(profile: Opt.some(profileV2Choice())))
      let sbMod = sandboxProbeModule("sb-1", "s1")
      let procMod = LcnAppModule(
        instance: "proc-1",
        module: "beacon_module",
        primary_contract: Opt.some(SchemaCommitment(schema_root: beaconRoot)),
        implementation: LcnAppImplementation(
          kind: LcnAppImplementationKind.Process_hosted_dynamic,
          arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
            artifact: LcnAppArtifact(
              id: "sbprobe", local_path: probeLib, hash: digestOfFile(probeLib)
            )
          ),
        ),
      )
      dc.modules = Opt.some(@[sbMod, procMod])
      let prep = prepareDaemon(c.s, dc.encode.expect("encode"), prod).expect("prepared")
      let app = prep.composition.appConfig
      check app.permissions.isSome
      check app.permissions.get.profile.permissionProfileName == ProfileV2
      var byKey: seq[(string, string, seq[string])]
      for e in app.permissions.get.initial.get(@[]):
        byKey.add((e.module, e.instance.get(""), e.permissions.mapIt(it.permission)))
      # Mixed placement for beacon_module: module-level default is host-ambient (for proc-1)
      # and instance-level override for sb-1 is [] (default-deny).
      check ("beacon_module", "", @[HostAmbient]) in byKey
      check ("beacon_module", "sb-1", newSeq[string]()) in byKey

      # Package manager defaults to process (host-ambient); opt-in sandbox gets []
      let pmDiag =
        "{\"format\": \"logos-core-nim.daemon-config.v1\", " &
        "\"runtime\": {\"runtime_instance_id\": \"rt-pm-sb\", \"module_host\": \"" &
        hostExe.replace("\\", "\\\\") & "\"}, " &
        "\"policy\": {\"kind\": \"capability-authority\", \"source\": \"test\", \"rules\": []}, " &
        "\"permissions\": {\"profile\": \"logos-core-nim.permission-profile.v2\"}, " &
        "\"modules\": [{\"instance\": \"st\", \"module\": \"storesvc\", " &
        "\"implementation\": {\"strategy\": \"hosted_dynamic\", \"placement\": \"sandbox\", " &
        "\"artifact\": {\"id\": \"storesvc\", \"local_path\": \"" &
        probeLib.replace("\\", "\\\\") & "\", \"hash\": " & Zero32 &
        ", \"hash_suite\": \"logos.hash-suite.blake3-256\"}}}], " &
        "\"package_manager\": {\"state\": \"pm\", \"storage\": [{\"binding\": \"main\", \"instance\": \"st\"}], " &
        "\"catalog\": {\"storage\": \"main\", \"object\": h'636174', \"digest\": " &
        Zero32 & "}}}"
      let pmDefault = prepareDaemon(
          c.s, encodeCbor(parseDiag(pmDiag).get), prod, pmCompanion = true
        )
        .expect("pm default")
      var foundPm = false
      for m in pmDefault.composition.appConfig.modules:
        if m.instance == PmInstance:
          foundPm = true
          check m.implementation.kind == LcnAppImplementationKind.Process_hosted_dynamic
      check foundPm

      let pmSbDiag = pmDiag.replace(
        "\"package_manager\": {\"state\": \"pm\", ",
        "\"package_manager\": {\"state\": \"pm\", \"placement\": \"sandbox\", ",
      )
      let pmSb = prepareDaemon(
          c.s, encodeCbor(parseDiag(pmSbDiag).get), prod, pmCompanion = true
        )
        .expect("pm sandbox")
      var foundPmSb = false
      for m in pmSb.composition.appConfig.modules:
        if m.instance == PmInstance:
          foundPmSb = true
          check m.implementation.kind == LcnAppImplementationKind.Sandbox_hosted_dynamic
      check foundPmSb
      var pmSbPerms: seq[string] = @["sentinel"]
      for e in pmSb.composition.appConfig.permissions.get.initial.get(@[]):
        if e.instance == Opt.some(PmInstance):
          pmSbPerms = e.permissions.mapIt(it.permission)
      check pmSbPerms.len == 0

    test "[CAP-0084] prepareDaemon refuses host-ambient on sandbox, fs-read on process, and v2 permissions under v1":
      let c = newCase()
      let prod = TrustFileState(file: floorTrust())

      # 1. host-ambient explicitly provisioned on a sandbox instance -> refused (CAP-0084)
      var dc1 = defaultDaemonConfig("rt-cap-1")
      dc1.runtime.module_host = Opt.some(hostExe)
      dc1.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dc1.modules = Opt.some(@[sandboxProbeModule("sb-bad", "s1")])
      dc1.permissions = Opt.some(
        LcnDcPermissions(
          profile: Opt.some(profileV2Choice()),
          initial: Opt.some(
            @[
              LcnAppInitialSettings(
                module: "beacon_module",
                instance: Opt.some("sb-bad"),
                permissions: @[
                  LcnAppPermissionSetting(
                    permission: HostAmbient, constraints: @AmbientConstraints
                  )
                ],
              )
            ]
          ),
        )
      )
      let r1 = prepareDaemon(c.s, dc1.encode.expect("encode"), prod)
      check r1.isErr
      if r1.isErr:
        check "not enforced" in r1.error

      # 2. fs-read explicitly provisioned on a process instance -> refused (CAP-0084)
      var dc2 = defaultDaemonConfig("rt-cap-2")
      dc2.runtime.module_host = Opt.some(hostExe)
      dc2.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dc2.modules = Opt.some(
        @[
          LcnAppModule(
            instance: "proc-bad",
            module: "beacon_module",
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Process_hosted_dynamic,
              arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
                artifact: LcnAppArtifact(
                  id: "sbprobe", local_path: probeLib, hash: digestOfFile(probeLib)
                )
              ),
            ),
          )
        ]
      )
      dc2.permissions = Opt.some(
        LcnDcPermissions(
          profile: Opt.some(profileV2Choice()),
          initial: Opt.some(
            @[
              LcnAppInitialSettings(
                module: "beacon_module",
                instance: Opt.some("proc-bad"),
                permissions: @[
                  LcnAppPermissionSetting(
                    permission: FsRead, constraints: fsReadConstraints(["/tmp"])
                  )
                ],
              )
            ]
          ),
        )
      )
      let r2 = prepareDaemon(c.s, dc2.encode.expect("encode"), prod)
      check r2.isErr
      if r2.isErr:
        check "not enforced" in r2.error

      # 3. fs-read under default profile v1 -> refused (unknown permission)
      var dc3 = defaultDaemonConfig("rt-cap-3")
      dc3.runtime.module_host = Opt.some(hostExe)
      dc3.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dc3.modules = Opt.some(@[sandboxProbeModule("sb-v1", "s1")])
      dc3.permissions = Opt.some(
        LcnDcPermissions(
          initial: Opt.some(
            @[
              LcnAppInitialSettings(
                module: "beacon_module",
                instance: Opt.some("sb-v1"),
                permissions: @[
                  LcnAppPermissionSetting(
                    permission: FsRead, constraints: fsReadConstraints(["/tmp"])
                  )
                ],
              )
            ]
          )
        )
      )
      let r3 = prepareDaemon(c.s, dc3.encode.expect("encode"), prod)
      check r3.isErr
      if r3.isErr:
        check "does not define" in r3.error

    test "live logosd: default-deny sandbox module, get_execution_summary, get_execution_permissions, OS confinement (or fail-closed when sandbox unavailable)":
      let c = newCase()
      let canaryDir = c.dir / "secret"
      createDir(canaryDir)
      let canaryFile = realPathOf(canaryDir) / "canary.txt"
      writeFile(canaryFile, "top-secret-data\n")
      let forbiddenWrite = realPathOf(canaryDir) / "escaped.txt"

      var dc = defaultDaemonConfig("assigned-by-init")
      dc.runtime.module_host = Opt.some(hostExe)
      dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dc.permissions = Opt.some(LcnDcPermissions(profile: Opt.some(profileV2Choice())))
      dc.modules = Opt.some(@[sandboxProbeModule(ProbeInstance, "sb1")])
      dc.orchestration = Opt.some(LcnDcOrchestration(start: Opt.some(@[ProbeInstance])))
      check c.initWith(dc).code == 0

      # Allow logosctl to call update_permission_settings on sbprobe-1 so we can
      # test live CAP-0084 refusal via `logosctl permissions set`.
      c.editConfig(
        proc(dc: var LcnDaemonConfig) =
          dc.policy.arm_Capability_authority.rules.add(
            parseRule(
              """{"kind": "allow", "subject": {"instances": ["logosctl"]}, """ &
                """"scopes": [{"kind": "runtime-control", "methods": ["update_permission_settings"], """ &
                """"targets": {"modules": ["beacon_module"]}}]}"""
            )
          )
      )

      # Pre-create the instance's state directory with sandbox.cmd before logosd starts.
      let stateDir = c.s.modulesDir / "sb1"
      createDir(stateDir)
      when defined(posix):
        discard chmod(cstring(stateDir), Mode(0o700))
      let sockPath = realPathOf(c.s.runDir) / SocketName
      writeFile(
        stateDir / "sandbox.cmd",
        "rc-perms\nread " & canaryFile & "\nwrite " & forbiddenWrite &
          " escaped\nunix-connect " & sockPath & "\n",
      )
      when defined(posix):
        discard chmod(cstring(stateDir / "sandbox.cmd"), Mode(0o600))

      let d = c.start()
      c.expectReady(d)

      if sandboxSupported():
        check c.reaches(ProbeInstance, "ready")

        # 1. logosctl module summary shows placement: "sandbox"
        let (sumCode, sumJ) = c.ctlJson("module", "summary", ProbeInstance)
        check sumCode == 0
        check sumJ{"result", "selection", "implementation", "strategy"}.getStr ==
          "hosted_dynamic"
        check sumJ{"result", "selection", "implementation", "placement"}.getStr ==
          "sandbox"

        # 2. logosctl permissions get shows empty default-deny permissions []
        let (permCode, permJ) = c.ctlJson("permissions", "get", ProbeInstance)
        check permCode == 0
        check permJ{"result", "state", "application"}.getStr == "applied"
        check permJ{"result", "state", "permissions"}.len == 0

        # 3. Module-side probe results: get_execution_permissions == [], OS confinement holds
        let outLines = readProbeLines(stateDir / "sandbox.out")
        checkpoint("sandbox.out:\n" & outLines.join("\n"))
        check outLines.len == 4
        if outLines.len == 4:
          check outLines[0].startsWith("rc-perms ok ")
          let respHex = outLines[0]["rc-perms ok ".len .. ^1]
          let respBytes = hex.fromHex(respHex).expect("hex")
          let gp = LogosNSRuntimeControlGetExecutionPermissionsResponse
            .decode(respBytes)
            .expect("get_execution_permissions")
          check gp.kind ==
            LogosNSRuntimeControlGetExecutionPermissionsResponseKind.Available
          check gp.arm_Available.permissions.len == 0
          check outLines[1].startsWith("read err")
          check outLines[2].startsWith("write err")
          check not fileExists(forbiddenWrite)
          when defined(posix):
            check outLines[3].startsWith("unix-connect err")

        # 4. Live CAP-0084: setting host-ambient on a sandbox instance marks settings
        #    failed (enforcement-failed), stops the instance, and refuses start.
        let (setCode, setJ) =
          c.ctlJson("permissions", "set", ProbeInstance, "--permission", HostAmbient)
        check setCode == 0
        check setJ{"result", "state", "revision"}.getBiggestInt == 2
        check c.reaches(ProbeInstance, "unloaded")
        let (p2Code, p2J) = c.ctlJson("permissions", "get", ProbeInstance)
        check p2Code == 0
        check p2J{"result", "state", "application"}.getStr == "failed"
        check p2J{"result", "state", "failure"}.getStr == "enforcement-failed"
        let (stCode, stJ) =
          c.ctlJson("module", "start", "beacon_module", "--instance", ProbeInstance)
        check stCode == 4
        check stJ{"code"}.getStr == "NOT_AUTHORISED"
      else:
        # Inside an outer sandbox (e.g. Nix macOS build sandbox where sandbox_check == 1):
        # Runtime refuses the unenforceable `sandbox` placement fail-closed (NOT_AUTHORISED
        # at admission under capability-authority, or unsupported-strategy at Loader)
        # without executing module code.
        let (stCode, stJ) =
          c.ctlJson("module", "start", "beacon_module", "--instance", ProbeInstance)
        check stCode == 4
        check stJ{"code"}.getStr in ["NOT_AUTHORISED", "MODULE_ERROR"]
        check not fileExists(stateDir / "sandbox.out")
        let (sumCode, sumJ) = c.ctlJson("module", "summary", ProbeInstance)
        check sumCode == 0
        check sumJ{"result", "selection", "implementation", "placement"}.getStr ==
          "sandbox"

      check c.ctl("daemon", "stop", "--wait").code == 0
      check d.stopped == 0
      check hostsGone()

    test "live logosd: v2 fs-read grant allows reading granted dir, blocks out-of-scope dir and writes, and appears in get_execution_permissions":
      if not sandboxSupported():
        skip()
      else:
        let c = newCase()
        let allowedDir = c.dir / "allowed"
        let deniedDir = c.dir / "denied"
        createDir(allowedDir)
        createDir(deniedDir)
        let allowedReal = realPathOf(allowedDir)
        let deniedReal = realPathOf(deniedDir)
        let allowedFile = allowedReal / "data.txt"
        let deniedFile = deniedReal / "secret.txt"
        let writeAttempt = allowedReal / "nope.txt"
        writeFile(allowedFile, "granted-content\n")
        writeFile(deniedFile, "denied-content\n")

        let fsConstraints = fsReadConstraints([allowedReal])

        var dc = defaultDaemonConfig("assigned-by-init")
        dc.runtime.module_host = Opt.some(hostExe)
        dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
        dc.modules = Opt.some(@[sandboxProbeModule(FsProbeInstance, "sbfs")])
        dc.orchestration =
          Opt.some(LcnDcOrchestration(start: Opt.some(@[FsProbeInstance])))
        dc.permissions = Opt.some(
          LcnDcPermissions(
            profile: Opt.some(profileV2Choice()),
            initial: Opt.some(
              @[
                LcnAppInitialSettings(
                  module: "beacon_module",
                  instance: Opt.some(FsProbeInstance),
                  permissions: @[
                    LcnAppPermissionSetting(
                      permission: FsRead, constraints: fsConstraints
                    )
                  ],
                )
              ]
            ),
          )
        )
        check c.initWith(dc).code == 0

        # Grant orchestrator execution + fs-read permission for FsProbeInstance.
        let constraintsHex = hex.toHex(fsConstraints)
        c.editConfig(
          proc(dc: var LcnDaemonConfig) =
            dc.policy.arm_Capability_authority.rules.add(
              parseRule(
                """{"kind": "allow", "subject": {"instances": ["orchestrator"]}, """ &
                  """"scopes": [""" &
                  """{"kind": "module-execution", "targets": {"instances": ["sbprobe-fs"]}, "actions": ["start"]}, """ &
                  """{"kind": "permission", "permission": "logos-core-nim.fs-read", "constraints": h'""" &
                  constraintsHex & """'}]}"""
              )
            )
        )

        let stateDir = c.s.modulesDir / "sbfs"
        createDir(stateDir)
        when defined(posix):
          discard chmod(cstring(stateDir), Mode(0o700))
        writeFile(
          stateDir / "sandbox.cmd",
          "rc-perms\nread " & allowedFile & "\nread " & deniedFile & "\nwrite " &
            writeAttempt & " nope\n",
        )
        when defined(posix):
          discard chmod(cstring(stateDir / "sandbox.cmd"), Mode(0o600))

        let d = c.start()
        c.expectReady(d)
        check c.reaches(FsProbeInstance, "ready")

        let (sumCode, sumJ) = c.ctlJson("module", "summary", FsProbeInstance)
        check sumCode == 0
        check sumJ{"result", "selection", "implementation", "placement"}.getStr ==
          "sandbox"

        let (permCode, permJ) = c.ctlJson("permissions", "get", FsProbeInstance)
        check permCode == 0
        check permJ{"result", "state", "permissions"}.len == 1
        check permJ{"result", "state", "permissions"}[0]{"permission"}.getStr == FsRead

        let outLines = readProbeLines(stateDir / "sandbox.out")
        checkpoint("sandbox.out:\n" & outLines.join("\n"))
        check outLines.len == 4
        if outLines.len == 4:
          check outLines[0].startsWith("rc-perms ok ")
          let respBytes =
            hex.fromHex(outLines[0]["rc-perms ok ".len .. ^1]).expect("hex")
          let gp = LogosNSRuntimeControlGetExecutionPermissionsResponse
            .decode(respBytes)
            .expect("get_execution_permissions")
          check gp.kind ==
            LogosNSRuntimeControlGetExecutionPermissionsResponseKind.Available
          check gp.arm_Available.permissions.len == 1
          check gp.arm_Available.permissions[0].permission == FsRead
          check gp.arm_Available.permissions[0].constraints == fsConstraints
          check outLines[1] == "read ok granted-content"
          check outLines[2].startsWith("read err")
          check outLines[3].startsWith("write err")
          check not fileExists(writeAttempt)

        check c.ctl("daemon", "stop", "--wait").code == 0
        check d.stopped == 0
        check hostsGone()
