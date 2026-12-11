## Unit and end-to-end tests for Basecamp Migration Phase 0B `ui_bridge`
## (`basecamp_bridge` + `basecamp_inspector`, `ui_bridge.cddl`; BC-C1, BC-C2,
## BC-C5, BC-C10).

import std/[monotimes, os, strutils, times]
import unittest2
import results
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/[accept, outcome]
import logos_sdk_common/pins
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/testing/[specdata, testdirs]
import logos_core/durable
from logos_core/authority/scopes import sortSet
import logos_core/transport/io/sock
import
  ../logos_daemon/
    [compose, config, ctlwire, daemon_config_types, session, sessioninit, trustfile]
import ../logos_daemon/ui_bridge/[basecamp_bridge_configuration_types, server, wire]

when defined(posix) or defined(windows):
  import
    logos_core/testing/
      [childbuild, kittree, modulehostbuild, sanitizerenv, shortdir, slowdown]
  import logos_sdk/testing/kitbuild
  import ./support/[bridgebuild, daemonbuild, daemonproc]

suite "ui_bridge.unit: BC-C2 target binding, wire protocol, and compose rules":
  test "BC-C2 validateAppTarget enforces 1:1 <app>_backend binding in bridge mode":
    check validateAppTarget(false, "storage_ui", "storage_ui_backend").isOk
    check validateAppTarget(false, "storage-ui", "storage_ui_backend").isOk
    check validateAppTarget(false, "storage_ui_backend", "storage_ui_backend").isOk
    # Cross-target and arbitrary module routing are refused.
    check validateAppTarget(false, "storage_ui", "delivery_demo_backend").isErr
    check validateAppTarget(false, "storage_ui", "blockchain_module").isErr
    check validateAppTarget(false, "storage_ui", "meter_module").isErr
    # Reserved/system targets are refused in bridge mode.
    for reserved in [
      "logos_capability_authority", "logos_module_loader", "logos_package_manager",
      "lcn_call", "logosctl", "lcn_orchestrator", "basecamp_bridge",
      "basecamp_inspector",
    ]:
      check validateAppTarget(false, reserved, reserved).isErr
      check validateAppTarget(false, "app", reserved).isErr
    # Empty / invalid names are refused.
    check validateAppTarget(false, "", "foo_backend").isErr
    check validateAppTarget(false, "foo/bar", "foo_bar_backend").isErr
    check validateAppTarget(false, "foo", "").isErr
    # Explicit allowed_targets restricts the named app_id strictly 1:1.
    let overrides =
      @[BasecampBridgeAppTarget(app_id: "demo_app", target_module: "meter_module")]
    check validateAppTarget(false, "demo_app", "meter_module", overrides).isOk
    check validateAppTarget(false, "demo_app", "demo_app_backend", overrides).isErr
    check validateAppTarget(false, "other_app", "meter_module", overrides).isErr
    # Inspector mode permits operator targets for basecamp_inspector.
    check validateAppTarget(true, "inspector", "meter_module").isOk
    check validateAppTarget(true, "inspector", "blockchain_module").isOk
    check validateAppTarget(true, "", "meter_module").isErr

  test "ui_bridge.cddl frame codecs roundtrip all client and server message arms":
    var root = newSeq[byte](32)
    root[0] = 0xAB'u8
    let openMsg = LcnUiBridgeClientMsg(
      kind: LcnUiBridgeClientMsgKind.lcn_Ub_open_session,
      arm_lcn_Ub_open_session: LcnUbOpenSession(
        req_id: 1'u64,
        app_id: "storage_ui",
        target_module: "storage_ui_backend",
        expected_contract_root: root,
        allowed_methods: Opt.some(@["status"]),
      ),
    )
    let encClient = LcnUbClientFrame(msg: openMsg).encode.expect("encode client frame")
    let decClient = decodeClientFrame(encClient).expect("decode client frame")
    check decClient.kind == LcnUiBridgeClientMsgKind.lcn_Ub_open_session
    check decClient.arm_lcn_Ub_open_session.app_id == "storage_ui"

    let srvMsg = ubCallComplete(
      42'u64, 0'u8, payload = Opt.some(@[0xA0'u8]), sensitive = Opt.some(true)
    )
    let encSrv = LcnUbServerFrame(msg: srvMsg).encode.expect("encode server frame")
    let decSrv = decodeServerFrame(encSrv).expect("decode server frame")
    check decSrv.kind == LcnUbServerMsgKind.lcn_Ub_call_complete
    check decSrv.arm_lcn_Ub_call_complete.req_id == 42'u64
    check decSrv.arm_lcn_Ub_call_complete.sensitive == Opt.some(true)

  test "compose supports ui_bridge, basecamp_inspector, O3 update_permission_settings rule, and package_manager.readers":
    when defined(posix) or defined(windows):
      let hostExe = getAppFilename().replace("\\", "/")
      let zero32 = "h'" & repeat("00", 32) & "'"
      let fakePath =
        when defined(windows):
          "C:/opt/lib/basecamp_bridge.dll"
        else:
          "/opt/lib/libbasecamp_bridge.so"
      let storePath =
        when defined(windows): "C:/opt/lib/store.dll" else: "/opt/lib/libstore.so"
      let pmPath =
        when defined(windows):
          "C:/opt/lib/pm.dll"
        else:
          "/opt/lib/liblogos_package_manager.so"
      let diag =
        """{
          "format": "logos-core-nim.daemon-config.v1",
          "runtime": {"runtime_instance_id": "rt-ub", "module_host": """" &
        hostExe & """"},
          "policy": {
            "kind": "capability-authority",
            "source": "basecamp-test",
            "rules": [
              {
                "kind": "allow",
                "subject": {"instances": ["logosctl"]},
                "scopes": [{
                  "kind": "runtime-control",
                  "methods": ["update_permission_settings"],
                  "targets": {"modules": ["demo_app_backend"]}
                }]
              }
            ]
          },
          "modules": [
            {
              "instance": "st",
              "module": "storesvc",
              "implementation": {
                "strategy": "hosted_dynamic",
                "placement": "process",
                "artifact": {
                  "id": "storesvc",
                  "local_path": """" &
        storePath & """",
                  "hash": """ & zero32 & """,
                  "hash_suite": "logos.hash-suite.blake3-256"
                }
              }
            }
          ],
          "ui_bridge": {
            "artifact": {
              "id": "basecamp_bridge",
              "local_path": """" &
        fakePath & """",
              "hash": """ & zero32 & """,
              "hash_suite": "logos.hash-suite.blake3-256"
            },
            "inspector": true,
            "auto_start": true
          },
          "package_manager": {
            "state": "pm",
            "artifact": {
              "id": "logos_package_manager",
              "local_path": """" &
        pmPath & """",
              "hash": """ & zero32 & """,
              "hash_suite": "logos.hash-suite.blake3-256"
            },
            "storage": [{"binding": "local", "instance": "st"}],
            "catalog": {"storage": "local", "object": h'636174', "digest": """ &
        zero32 & """},
            "readers": ["basecamp_bridge"]
          }
        }"""
      let bytes = encodeCbor(parseDiag(diag).expect("diag"))
      let s = Session(
        dir: (when defined(windows): "C:/tmp/lcn-ub-test" else: "/tmp/lcn-ub-test")
      )
      let prep = prepareDaemon(s, bytes, TrustFileState(file: floorTrust())).expect(
          "prepareDaemon with ui_bridge + O3 + pm.readers"
        )
      var foundBridge, foundInspector = false
      for m in prep.composition.appConfig.modules:
        if m.instance == UiBridgeInstance:
          foundBridge = true
        if m.instance == UiInspectorInstance:
          foundInspector = true
      check foundBridge
      check foundInspector
      check prep.composition.appConfig.artifact_adoption.isSome
      check UiBridgeInstance in prep.composition.appConfig.artifact_adoption.get
      check UiInspectorInstance in prep.composition.appConfig.artifact_adoption.get

    test "C2: omitted package_manager.readers defaults to lcn_call + basecamp_bridge + basecamp_inspector":
      let zero32 = "h'" & repeat("00", 32) & "'"
      let fakePath =
        when defined(windows):
          "C:/lib/basecamp_bridge.dll"
        else:
          "/lib/libbasecamp_bridge.so"
      let cliPath =
        when defined(windows): "C:/lib/lcn_call.dll" else: "/lib/liblcn_call.so"
      let pmPath =
        when defined(windows): "C:/lib/pm.dll" else: "/lib/liblogos_package_manager.so"
      let storePath = when defined(windows): "C:/lib/store.dll" else: "/lib/libstore.so"
      let hostPath = getAppFilename().replace("\\", "/")
      for insp in [true, false]:
        let diag =
          """{
            "format": "logos-core-nim.daemon-config.v1",
            "runtime": {
              "runtime_instance_id": "00000000-0000-4000-8000-000000000002",
              "module_host": """" &
          hostPath & """"
            },
            "policy": {"kind": "capability-authority", "source": "test", "rules": []},
            "modules": [
              {
                "instance": "st",
                "module": "storesvc",
                "implementation": {
                  "strategy": "hosted_dynamic",
                  "placement": "process",
                  "artifact": {
                    "id": "storesvc",
                    "local_path": """" &
          storePath & """",
                    "hash": """ & zero32 & """,
                    "hash_suite": "logos.hash-suite.blake3-256"
                  }
                }
              }
            ],
            "cli": {
              "artifact": {
                "id": "lcn_call",
                "local_path": """" &
          cliPath & """",
                "hash": """ & zero32 & """,
                "hash_suite": "logos.hash-suite.blake3-256"
              }
            },
            "ui_bridge": {
              "artifact": {
                "id": "basecamp_bridge",
                "local_path": """" &
          fakePath & """",
                "hash": """ & zero32 & """,
                "hash_suite": "logos.hash-suite.blake3-256"
              },
              "inspector": """ &
          (if insp: "true" else: "false") & """
            },
            "package_manager": {
              "state": "pm",
              "artifact": {
                "id": "logos_package_manager",
                "local_path": """" &
          pmPath & """",
                "hash": """ & zero32 & """,
                "hash_suite": "logos.hash-suite.blake3-256"
              },
              "storage": [{"binding": "local", "instance": "st"}],
              "catalog": {"storage": "local", "object": h'636174', "digest": """ &
          zero32 & """}
            }
          }"""
        let bytes = encodeCbor(parseDiag(diag).expect("diag"))
        let s = Session(
          dir: (when defined(windows): "C:/tmp/lcn-ub-test" else: "/tmp/lcn-ub-test")
        )
        let prep = prepareDaemon(s, bytes, TrustFileState(file: floorTrust())).expect(
            "prepareDaemon with omitted package_manager.readers"
          )
        check prep.composition.appConfig.protected_inputs.isSome
        let pis = prep.composition.appConfig.protected_inputs.get
        check pis.len == 1
        let pmInputVal = decodeCbor(pis[0].input).expect("pm_input decodes")
        let readersOpt = pmInputVal.lookup("readers")
        check readersOpt.isSome
        var readerNames: seq[string]
        for item in readersOpt.get.items:
          readerNames.add(item.text)
        check CliInstance in readerNames
        check UiBridgeInstance in readerNames
        if insp:
          check UiInspectorInstance in readerNames
        else:
          check UiInspectorInstance notin readerNames

    test "C1 / BC-C10: wipeClientMsg and wipeServerMsg zero-wipe payload buffers in place":
      var cmsg = LcnUiBridgeClientMsg(
        kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_submit,
        arm_lcn_Ub_call_submit: LcnUbCallSubmit(
          req_id: 1'u64,
          session_id: 2'u64,
          `method`: "store",
          params_cbor: @[0xDE'u8, 0xAD'u8, 0xBE'u8, 0xEF'u8],
          sensitive: Opt.some(true),
        ),
      )
      wipeClientMsg(cmsg)
      check cmsg.arm_lcn_Ub_call_submit.params_cbor.len == 0

      var smsg = ubCallComplete(
        1'u64,
        0'u8,
        payload = Opt.some(@[0xCA'u8, 0xFE'u8]),
        message = Opt.some("secret-msg"),
        detail = Opt.some(@[0xBA'u8, 0xBE'u8]),
        sensitive = Opt.some(true),
      )
      wipeServerMsg(smsg)
      check smsg.arm_lcn_Ub_call_complete.payload_cbor.isNone
      check smsg.arm_lcn_Ub_call_complete.detail.isNone
      check smsg.arm_lcn_Ub_call_complete.message.isNone

when defined(posix) or defined(windows):
  const
    ReadyMs = 120_000 * Slow
    IoTimeoutMs = 30_000 * Slow
    StopMs = 30_000 * Slow

  func hexOf(bytes: openArray[byte]): string =
    for b in bytes:
      result.add(toHex(b, 2).toLowerAscii)

  proc digestOfFile(path: string): seq[byte] =
    let s = readFile(path)
    var b = newSeq[byte](s.len)
    if s.len > 0:
      copyMem(addr b[0], unsafeAddr s[0], s.len)
    @(blake3(b))

  proc sendClient(fd: cint, msg: LcnUiBridgeClientMsg, sensitive = false) =
    writeBridgeClientMsg(fd, msg, IoTimeoutMs, sensitive).expect("write client msg")

  proc recvServer(fd: cint, timeoutMs = IoTimeoutMs): LcnUbServerMsg =
    let raw = readBridgeFrame(fd, timeoutMs).expect("read server frame")
    decodeServerFrame(raw).expect("decode server frame")

  proc ctlCall(sockPath: string, msg: LcnCtlMessage): LcnCtlReply =
    let fd = connectCtl(sockPath, IoTimeoutMs).expect("connect ctl")
    defer:
      discard fdClose(fd)
    let encoded = msg.encode.expect("encode ctl")
    writeFrame(fd, encoded, IoTimeoutMs).expect("write ctl")
    let raw = readFrame(fd, IoTimeoutMs).expect("read ctl")
    # [IMPL] An assignment, not the proc's last expression: with the `defer` above, Nim
    # 2.2.14 (ORC) destroyed the Result that `decode` returned before copying the reply
    # out of `expect`'s `lent` view, and the copy read freed memory (ASan
    # heap-use-after-free, daemon CI 47917511137 and 48144135716;
    # upstream-drafts/ISSUES.md).
    result = LcnCtlReply.decode(raw).expect("decode ctl")

  proc waitSocket(path: string, timeoutMs: int): bool =
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < deadline:
      if entryExists(path):
        let fd = connectBridge(path, 500)
        if fd.isOk:
          discard fdClose(fd.get)
          return true
      sleep(25)
    false

  let
    liveTree = coreKitTreeOf(currentSourcePath())
    dExe = logosdProgram()
    hostExe = moduleHostProgram()
    bridgeArt = bridgeArtifact()
    meterLib = buildKitLibraryIn(liveTree, "meter_impl.nim", "ubmeter")
    meterRoot = @(
      acceptContractSet(mirror("IFC/3.9.1.module.cddl"))
      .expect("meter contract").primary.root
    )
    watchLib = buildKitLibraryIn(liveTree, "watch_impl.nim", "ubwatch")
    watchRoot = @(
      acceptContractSet(readFile(fixtureDir / "watch_module.cddl"))
      .expect("watch contract").primary.root
    )

  when compileOption("mm", "orc"):
    let
      vaultLib = buildKitLibraryIn(liveTree, "vault_impl.nim", "ubvault")
      vaultRoot = @(
        acceptContractSet(readFile(coreKitDir / "vault_module.cddl"))
        .expect("vault contract").primary.root
      )

  proc hostedEntry(
      instance, module: string, root: seq[byte], lib: string, state = ""
  ): LcnAppModule =
    result = LcnAppModule(
      instance: instance,
      module: module,
      primary_contract: Opt.some(SchemaCommitment(schema_root: root)),
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
          artifact: LcnAppArtifact(id: module, local_path: lib, hash: digestOfFile(lib))
        ),
      ),
    )
    if state.len > 0:
      result.state_assignment = Opt.some(state)

  proc allowAccessRule(
      subjects: seq[string],
      root: seq[byte],
      actions: openArray[LcnApActionKind],
      providerInstances: seq[string] = @[],
  ): LcnApRule =
    var acts: seq[LcnApAction]
    for a in actions:
      acts.add(LcnApAction(kind: a))
    sortSet(acts)
    var pa = LcnApProviderAccess(
      contract: LcnApProviderAccessContractChoice(
        kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
        arm_logos_Schema_commitment: SchemaCommitment(schema_root: root),
      ),
      actions: acts,
    )
    if providerInstances.len > 0:
      pa.providers = Opt.some(LcnApSelector(instances: Opt.some(providerInstances)))
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(
        subject: LcnApSubject(instances: Opt.some(subjects)),
        scopes: @[
          LcnApScope(
            kind: LcnApScopeKind.lcn_Ap_provider_access, arm_lcn_Ap_provider_access: pa
          )
        ],
      ),
    )

  template must(cond: untyped) =
    if not (cond):
      checkpoint "FAILED must: " & astToStr(cond)
      fail()
      raise newException(ValueError, "must failed: " & astToStr(cond))

  suite "ui_bridge.e2e: live basecamp_bridge + basecamp_inspector (BC-C1, BC-C2, BC-C10)":
    test "sessions, 1:1 BC-C2 isolation, calls, cancel, subscribe, scoped_event, BC-C10 sensitive, crash session_ended, inspector, and admin_op":
      let root = makeShortBase(
        "lcnub",
        deepest = "/s/run/ep/12345678/logos_basecamp_inspector.sock",
        perCase = true,
      )
      defer:
        try:
          removeDir(root)
        except CatchableError:
          discard
      let s = Session(dir: root / "s")
      var dc = defaultDaemonConfig("assigned-by-init")
      dc.runtime.module_host = Opt.some(hostExe)
      dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dc.runtime.stop_deadline_ms = Opt.some(uint32(5_000 * Slow))
      dc.runtime.shutdown_grace_ms = Opt.some(uint32(5_000 * Slow))
      # [G951] A route's Hello waits core's unscaled 10 s unless configured, and
      # under TSan the first session's went past it (lcncall_live's `HelloMs`).
      dc.transport =
        Opt.some(LcnAppTransport(hello_timeout_ms: Opt.some(uint32(10_000 * Slow))))

      var mods = @[
        hostedEntry("meter-1", "meter_module", meterRoot, meterLib, "meter-1"),
        hostedEntry("watch-1", "watch_module", watchRoot, watchLib),
      ]
      var starts = @["meter-1", "watch-1"]
      var allowedTargets =
        @[LcnDcUiBridgeTarget(app_id: "demo_app", target_module: "meter_module")]

      let bridgeSubs = @[UiBridgeInstance, UiInspectorInstance]
      var rules = @[
        allowAccessRule(@["meter-1"], meterRoot, [LcnApActionKind.Publish_event]),
        allowAccessRule(bridgeSubs, meterRoot, [LcnApActionKind.Discover]),
        allowAccessRule(
          bridgeSubs,
          meterRoot,
          [
            LcnApActionKind.Call, LcnApActionKind.Establish_route,
            LcnApActionKind.Renew_route, LcnApActionKind.Subscribe_event,
          ],
          @["meter-1"],
        ),
        allowAccessRule(bridgeSubs, watchRoot, [LcnApActionKind.Discover]),
        allowAccessRule(
          bridgeSubs,
          watchRoot,
          [
            LcnApActionKind.Call, LcnApActionKind.Establish_route,
            LcnApActionKind.Renew_route, LcnApActionKind.Subscribe_event,
          ],
          @["watch-1"],
        ),
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_inspect,
          arm_lcn_Ap_inspect: LcnApInspect(
            subject: LcnApSubject(instances: Opt.some(bridgeSubs)),
            grants: Opt.some(LcnApTarget(kind: LcnApTargetKind.Issued)),
          ),
        ),
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_issue,
          arm_lcn_Ap_issue: LcnApIssue(
            subject: LcnApSubject(instances: Opt.some(@[UiBridgeInstance])),
            targets: LcnApTarget(
              kind: LcnApTargetKind.lcn_Ap_subject,
              arm_lcn_Ap_subject: LcnApSubject(instances: Opt.some(@["watch-1"])),
            ),
            scopes: @[
              LcnApScope(
                kind: LcnApScopeKind.lcn_Ap_provider_access,
                arm_lcn_Ap_provider_access: LcnApProviderAccess(
                  contract: LcnApProviderAccessContractChoice(
                    kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                    arm_logos_Schema_commitment:
                      SchemaCommitment(schema_root: meterRoot),
                  ),
                  actions: @[LcnApAction(kind: LcnApActionKind.Discover)],
                ),
              )
            ],
          ),
        ),
        LcnApRule(
          kind: LcnApRuleKind.lcn_Ap_revoke,
          arm_lcn_Ap_revoke: LcnApRevoke(
            subject: LcnApSubject(instances: Opt.some(@[UiBridgeInstance])),
            targets: LcnApTarget(
              kind: LcnApTargetKind.lcn_Ap_subject,
              arm_lcn_Ap_subject: LcnApSubject(instances: Opt.some(@["watch-1"])),
            ),
          ),
        ),
      ]

      when compileOption("mm", "orc"):
        mods.add(hostedEntry("vault-1", "vault_module", vaultRoot, vaultLib, "vault-1"))
        starts.add("vault-1")
        allowedTargets.add(
          LcnDcUiBridgeTarget(app_id: "vault_app", target_module: "vault_module")
        )
        rules.add(allowAccessRule(bridgeSubs, vaultRoot, [LcnApActionKind.Discover]))
        rules.add(
          allowAccessRule(
            bridgeSubs,
            vaultRoot,
            [
              LcnApActionKind.Call, LcnApActionKind.Establish_route,
              LcnApActionKind.Renew_route,
            ],
            @["vault-1"],
          )
        )

      sortSet(rules)
      dc.policy.arm_Capability_authority.rules = rules
      dc.modules = Opt.some(mods)
      var orch = dc.orchestration.get(LcnDcOrchestration())
      orch.start = Opt.some(starts)
      dc.orchestration = Opt.some(orch)
      dc.ui_bridge = Opt.some(
        LcnDcUiBridge(
          artifact: Opt.some(bridgeArt),
          inspector: Opt.some(true),
          auto_start: Opt.some(true),
          allowed_targets: Opt.some(allowedTargets),
        )
      )

      let initRes = initSession(s, InitOptions(config: Opt.some(dc), exe: dExe))
      if initRes.isErr:
        checkpoint "initSession failed: " & initRes.error
      must initRes.isOk
      let rtId = initRes.get.runtimeId

      let dChild = spawnChild(dExe, ["--session-dir", s.dir], root, "logosd-ub")
      defer:
        if dChild.alive:
          discard ctlCall(
            s.socketPath(),
            rcMessage(
              LcnCtlMethodKind.Shutdown_runtime,
              LogosNSRuntimeControlShutdownRuntimeRequest().encode.expect("enc"),
            ),
          )
          if waitExit(dChild, StopMs) < 0:
            killChild(dChild)

      let bridgeSock = s.runDir / "basecamp.sock"
      let inspSock = s.runDir / "basecamp-inspector.sock"
      if not waitSocket(s.socketPath(), ReadyMs):
        checkpoint "logosd stderr:\n" & dChild.errText
        fail()
      if not waitSocket(bridgeSock, ReadyMs):
        checkpoint "logosd stderr:\n" & dChild.errText
        fail()
      if not waitSocket(inspSock, ReadyMs):
        checkpoint "logosd stderr:\n" & dChild.errText
        fail()

      # 1. App connection on basecamp.sock
      let appFd = connectBridge(bridgeSock, IoTimeoutMs).expect("connect basecamp.sock")
      defer:
        discard fdClose(appFd)

      # BC-C2: Cross-target open_session refused (demo_app -> watch_module)
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_open_session,
          arm_lcn_Ub_open_session: LcnUbOpenSession(
            req_id: 1'u64,
            app_id: "demo_app",
            target_module: "watch_module",
            expected_contract_root: watchRoot,
          ),
        ),
      )
      let badOpen = recvServer(appFd)
      check badOpen.kind == LcnUbServerMsgKind.lcn_Ub_error
      check badOpen.arm_lcn_Ub_error.code == uint8(ord(ecNotAuthorised))

      # BC-C2: Open authorized 1:1 session demo_app -> meter_module
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_open_session,
          arm_lcn_Ub_open_session: LcnUbOpenSession(
            req_id: 2'u64,
            app_id: "demo_app",
            target_module: "meter_module",
            expected_contract_root: meterRoot,
          ),
        ),
      )
      let opened = recvServer(appFd)
      if opened.kind == LcnUbServerMsgKind.lcn_Ub_error:
        checkpoint "open_session error: " & $opened.arm_lcn_Ub_error.code & " " &
          opened.arm_lcn_Ub_error.message
      must opened.kind == LcnUbServerMsgKind.lcn_Ub_session_opened
      let sessId = opened.arm_lcn_Ub_session_opened.session_id
      check sessId >= 1'u64

      # BC-C2: App connection cannot invoke shell admin_op
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_admin_op,
          arm_lcn_Ub_admin_op: LcnUbAdminOp(
            req_id: 3'u64,
            target: LcnUbAdminOpTargetChoice(
              kind: LcnUbAdminOpTargetChoiceKind.Runtime_control
            ),
            `method`: "list_modules",
            params_cbor: @[0xA0'u8],
          ),
        ),
      )
      let badAdmin = recvServer(appFd)
      check badAdmin.kind == LcnUbServerMsgKind.lcn_Ub_error
      check badAdmin.arm_lcn_Ub_error.code == uint8(ord(ecNotAuthorised))

      # 2. Normal call_submit + call_complete (channel 5 -> label "ch5", value 50)
      let ch5 = encodeCbor(cborMap((cbor("channel"), cbor(5'u64))))
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_submit,
          arm_lcn_Ub_call_submit: LcnUbCallSubmit(
            req_id: 10'u64, session_id: sessId, `method`: "read", params_cbor: ch5
          ),
        ),
      )
      let r10 = recvServer(appFd)
      must r10.kind == LcnUbServerMsgKind.lcn_Ub_call_complete
      check r10.arm_lcn_Ub_call_complete.req_id == 10'u64
      check r10.arm_lcn_Ub_call_complete.code == 0'u8
      let v10 = decodeCbor(r10.arm_lcn_Ub_call_complete.payload_cbor.get).expect("cbor")
      check v10.lookup("label").get.text == "ch5"

      # 3. Subscribe + event_push + unsubscribe
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_subscribe,
          arm_lcn_Ub_subscribe: LcnUbSubscribe(
            req_id: 20'u64, session_id: sessId, event_name: "meter.changed_event"
          ),
        ),
      )
      let subOpen = recvServer(appFd)
      must subOpen.kind == LcnUbServerMsgKind.lcn_Ub_sub_opened
      let subId = subOpen.arm_lcn_Ub_sub_opened.sub_id

      # Trigger channel 15 (publishes meter.changed_event { value: 150 })
      let ch15 = encodeCbor(cborMap((cbor("channel"), cbor(15'u64))))
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_submit,
          arm_lcn_Ub_call_submit: LcnUbCallSubmit(
            req_id: 21'u64, session_id: sessId, `method`: "read", params_cbor: ch15
          ),
        ),
      )
      var sawPush = false
      var sawCall21 = false
      for _ in 0 ..< 10:
        let ev = recvServer(appFd)
        if ev.kind == LcnUbServerMsgKind.lcn_Ub_event_push and
            ev.arm_lcn_Ub_event_push.sub_id == subId:
          let pv = decodeCbor(ev.arm_lcn_Ub_event_push.payload_cbor).expect("ev cbor")
          check pv.lookup("value").get.getUint64.get == 150'u64
          sawPush = true
        elif ev.kind == LcnUbServerMsgKind.lcn_Ub_call_complete and
            ev.arm_lcn_Ub_call_complete.req_id == 21'u64:
          check ev.arm_lcn_Ub_call_complete.code == 0'u8
          sawCall21 = true
        if sawPush and sawCall21:
          break
      check sawPush
      check sawCall21

      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_unsubscribe,
          arm_lcn_Ub_unsubscribe: LcnUbUnsubscribe(req_id: 22'u64, sub_id: subId),
        ),
      )
      let subEnd = recvServer(appFd)
      check subEnd.kind == LcnUbServerMsgKind.lcn_Ub_sub_ended
      check subEnd.arm_lcn_Ub_sub_ended.sub_id == subId

      # 4. Invocation-scoped progress event (channel 17 publishes scoped meter.changed_event
      # and returns caller instance id in label -> verifies basecamp_bridge attribution!)
      let ch17 = encodeCbor(cborMap((cbor("channel"), cbor(17'u64))))
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_submit,
          arm_lcn_Ub_call_submit: LcnUbCallSubmit(
            req_id: 30'u64,
            session_id: sessId,
            `method`: "read",
            params_cbor: ch17,
            scoped_events: Opt.some(@["meter.changed_event"]),
          ),
        ),
      )
      var sawScoped = false
      var sawCall30 = false
      for _ in 0 ..< 10:
        let ev = recvServer(appFd)
        if ev.kind == LcnUbServerMsgKind.lcn_Ub_scoped_event_msg and
            ev.arm_lcn_Ub_scoped_event_msg.req_id == 30'u64:
          check ev.arm_lcn_Ub_scoped_event_msg.event_name == "meter.changed_event"
          sawScoped = true
        elif ev.kind == LcnUbServerMsgKind.lcn_Ub_call_complete and
            ev.arm_lcn_Ub_call_complete.req_id == 30'u64:
          check ev.arm_lcn_Ub_call_complete.code == 0'u8
          let v30 =
            decodeCbor(ev.arm_lcn_Ub_call_complete.payload_cbor.get).expect("v30")
          check UiBridgeInstance in v30.lookup("label").get.text
          sawCall30 = true
        if sawScoped and sawCall30:
          break
      check sawScoped
      check sawCall30

      # 5. call_cancel on held call (channel 27 waits until held file exists, then cancels -> CANCELLED)
      let heldPath = s.modulesDir / "meter-1" / "held"
      if fileExists(heldPath):
        removeFile(heldPath)
      let ch27 = encodeCbor(cborMap((cbor("channel"), cbor(27'u64))))
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_submit,
          arm_lcn_Ub_call_submit: LcnUbCallSubmit(
            req_id: 40'u64, session_id: sessId, `method`: "read", params_cbor: ch27
          ),
        ),
      )
      let heldDeadline = getMonoTime() + initDuration(milliseconds = 15_000 * Slow)
      while not fileExists(heldPath) and getMonoTime() < heldDeadline:
        sleep(20)
      must fileExists(heldPath)
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_cancel,
          arm_lcn_Ub_call_cancel: LcnUbCallCancel(req_id: 41'u64, target_req_id: 40'u64),
        ),
      )
      let cancelRes = recvServer(appFd)
      must cancelRes.kind == LcnUbServerMsgKind.lcn_Ub_call_complete
      check cancelRes.arm_lcn_Ub_call_complete.req_id == 40'u64
      check cancelRes.arm_lcn_Ub_call_complete.code == uint8(ord(ecCancelled))

      # 6. BC-C10 sensitive: true call_submit + marked _sensitive vault_module under ORC
      sendClient(
        appFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_submit,
          arm_lcn_Ub_call_submit: LcnUbCallSubmit(
            req_id: 50'u64,
            session_id: sessId,
            `method`: "read",
            params_cbor: ch5,
            sensitive: Opt.some(true),
          ),
        ),
        sensitive = true,
      )
      let r50 = recvServer(appFd)
      must r50.kind == LcnUbServerMsgKind.lcn_Ub_call_complete
      check r50.arm_lcn_Ub_call_complete.code == 0'u8
      check r50.arm_lcn_Ub_call_complete.sensitive == Opt.some(true)

      when compileOption("mm", "orc"):
        sendClient(
          appFd,
          LcnUiBridgeClientMsg(
            kind: LcnUiBridgeClientMsgKind.lcn_Ub_open_session,
            arm_lcn_Ub_open_session: LcnUbOpenSession(
              req_id: 51'u64,
              app_id: "vault_app",
              target_module: "vault_module",
              expected_contract_root: vaultRoot,
            ),
          ),
        )
        let vOpen = recvServer(appFd)
        must vOpen.kind == LcnUbServerMsgKind.lcn_Ub_session_opened
        let vaultSess = vOpen.arm_lcn_Ub_session_opened.session_id
        let secretBytes =
          @[byte('s'), byte('3'), byte('c'), byte('r'), byte('e'), byte('t')]
        let storeParams = encodeCbor(
          cborMap((cbor("slot"), cbor(1'u64)), (cbor("secret"), cbor(secretBytes)))
        )
        sendClient(
          appFd,
          LcnUiBridgeClientMsg(
            kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_submit,
            arm_lcn_Ub_call_submit: LcnUbCallSubmit(
              req_id: 52'u64,
              session_id: vaultSess,
              `method`: "store",
              params_cbor: storeParams,
              sensitive: Opt.some(true),
            ),
          ),
          sensitive = true,
        )
        let r52 = recvServer(appFd)
        must r52.kind == LcnUbServerMsgKind.lcn_Ub_call_complete
        check r52.arm_lcn_Ub_call_complete.code == 0'u8
        check r52.arm_lcn_Ub_call_complete.sensitive == Opt.some(true)

        let fetchParams = encodeCbor(cborMap((cbor("slot"), cbor(1'u64))))
        sendClient(
          appFd,
          LcnUiBridgeClientMsg(
            kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_submit,
            arm_lcn_Ub_call_submit: LcnUbCallSubmit(
              req_id: 53'u64,
              session_id: vaultSess,
              `method`: "fetch",
              params_cbor: fetchParams,
            ),
          ),
        )
        let r53 = recvServer(appFd)
        must r53.kind == LcnUbServerMsgKind.lcn_Ub_call_complete
        check r53.arm_lcn_Ub_call_complete.code == 0'u8
        # Marked _sensitive response automatically sets sensitive: true even when
        # the caller omitted sensitive on call_submit!
        check r53.arm_lcn_Ub_call_complete.sensitive == Opt.some(true)
        let v53 =
          decodeCbor(r53.arm_lcn_Ub_call_complete.payload_cbor.get).expect("v53")
        check v53.lookup("secret").get.bytes == secretBytes

      # 7. Dedicated basecamp_inspector principal attribution (BC-C2)
      let inspFd = connectBridge(inspSock, IoTimeoutMs).expect("connect inspector sock")
      defer:
        discard fdClose(inspFd)
      sendClient(
        inspFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_open_session,
          arm_lcn_Ub_open_session: LcnUbOpenSession(
            req_id: 60'u64,
            app_id: "inspector",
            target_module: "meter_module",
            expected_contract_root: meterRoot,
          ),
        ),
      )
      let inspOpen = recvServer(inspFd)
      must inspOpen.kind == LcnUbServerMsgKind.lcn_Ub_session_opened
      sendClient(
        inspFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_call_submit,
          arm_lcn_Ub_call_submit: LcnUbCallSubmit(
            req_id: 61'u64,
            session_id: inspOpen.arm_lcn_Ub_session_opened.session_id,
            `method`: "read",
            params_cbor: ch17,
          ),
        ),
      )
      let inspCall = recvServer(inspFd)
      must inspCall.kind == LcnUbServerMsgKind.lcn_Ub_call_complete
      check inspCall.arm_lcn_Ub_call_complete.code == 0'u8
      let vInsp =
        decodeCbor(inspCall.arm_lcn_Ub_call_complete.payload_cbor.get).expect("vInsp")
      check UiInspectorInstance in vInsp.lookup("label").get.text

      # 8. Shell-only admin_op on a separate connection (RC describe_provider + CA list/issue/revoke)
      let adminFd = connectBridge(bridgeSock, IoTimeoutMs).expect("connect admin sock")
      defer:
        discard fdClose(adminFd)
      sendClient(
        adminFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_admin_op,
          arm_lcn_Ub_admin_op: LcnUbAdminOp(
            req_id: 70'u64,
            target: LcnUbAdminOpTargetChoice(
              kind: LcnUbAdminOpTargetChoiceKind.Runtime_control
            ),
            `method`: "list_modules",
            params_cbor: @[0xA0'u8],
          ),
        ),
      )
      let admList = recvServer(adminFd)
      must admList.kind == LcnUbServerMsgKind.lcn_Ub_admin_result
      check admList.arm_lcn_Ub_admin_result.code == 0'u8
      let modsResp = LogosNSRuntimeControlListModulesResponse
        .decode(admList.arm_lcn_Ub_admin_result.payload_cbor.get)
        .expect("decode list_modules")
      var meterProv: Opt[LogosNSRuntimeModuleProviderAddress]
      for m in modsResp.modules:
        if m.instance == Opt.some("meter-1") and m.provider.isSome:
          meterProv = m.provider
      must meterProv.isSome

      # admin_op: describe_provider
      let descReq = LogosNSRuntimeControlDescribeProviderRequest(
        provider: meterProv.get
      ).encode.expect("descReq")
      sendClient(
        adminFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_admin_op,
          arm_lcn_Ub_admin_op: LcnUbAdminOp(
            req_id: 71'u64,
            target: LcnUbAdminOpTargetChoice(
              kind: LcnUbAdminOpTargetChoiceKind.Runtime_control
            ),
            `method`: "describe_provider",
            params_cbor: descReq,
          ),
        ),
      )
      let admDesc = recvServer(adminFd)
      must admDesc.kind == LcnUbServerMsgKind.lcn_Ub_admin_result
      check admDesc.arm_lcn_Ub_admin_result.code == 0'u8
      check admDesc.arm_lcn_Ub_admin_result.payload_cbor.isSome

      # BC-C1: admin_op refuses establish_route / shutdown_runtime
      sendClient(
        adminFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_admin_op,
          arm_lcn_Ub_admin_op: LcnUbAdminOp(
            req_id: 72'u64,
            target: LcnUbAdminOpTargetChoice(
              kind: LcnUbAdminOpTargetChoiceKind.Runtime_control
            ),
            `method`: "establish_route",
            params_cbor: @[0xA0'u8],
          ),
        ),
      )
      let badEst = recvServer(adminFd)
      check badEst.kind == LcnUbServerMsgKind.lcn_Ub_error
      check badEst.arm_lcn_Ub_error.code == uint8(ord(ecNotAuthorised))

      # admin_op: CA issue_grant + list_grants + revoke_grant
      let issueReq = encodeCbor(
        cborMap(
          (
            cbor("consumer"),
            cborMap(
              (cbor("runtime_instance_id"), cbor(rtId)),
              (cbor("module_instance_id"), cbor(UiBridgeInstance)),
            ),
          ),
          (
            cbor("target"),
            cborMap(
              (cbor("runtime_instance_id"), cbor(rtId)),
              (cbor("module_instance_id"), cbor("watch-1")),
            ),
          ),
          (
            cbor("scopes"),
            cborArray(
              cborMap(
                (cbor("kind"), cbor("provider-access")),
                (
                  cbor("contract"),
                  cborMap(
                    (cbor("commitment_model"), cbor(CommitmentModelId)),
                    (cbor("schema_root"), cbor(meterRoot)),
                    (cbor("hash_profile"), cbor(HashProfileId)),
                    (cbor("hash_suite"), cbor(HashSuiteId)),
                  ),
                ),
                (cbor("actions"), cborArray(cbor("discover"))),
              )
            ),
          ),
        )
      )
      sendClient(
        adminFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_admin_op,
          arm_lcn_Ub_admin_op: LcnUbAdminOp(
            req_id: 73'u64,
            target: LcnUbAdminOpTargetChoice(
              kind: LcnUbAdminOpTargetChoiceKind.Capability_authority
            ),
            `method`: "issue_grant",
            params_cbor: issueReq,
          ),
        ),
      )
      let admIssue = recvServer(adminFd)
      must admIssue.kind == LcnUbServerMsgKind.lcn_Ub_admin_result
      check admIssue.arm_lcn_Ub_admin_result.code == 0'u8
      let issuedVal = decodeCbor(admIssue.arm_lcn_Ub_admin_result.payload_cbor.get)
        .expect("issue val")
      must issuedVal.lookup("grant").isSome
      let grantId = issuedVal.lookup("grant").get.lookup("grant_id").get.text
      check grantId.len > 0

      let listGrantsReq = encodeCbor(
        cborMap(
          (
            cbor("consumer"),
            cborMap(
              (cbor("runtime_instance_id"), cbor(rtId)),
              (cbor("module_instance_id"), cbor(UiBridgeInstance)),
            ),
          )
        )
      )
      sendClient(
        adminFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_admin_op,
          arm_lcn_Ub_admin_op: LcnUbAdminOp(
            req_id: 74'u64,
            target: LcnUbAdminOpTargetChoice(
              kind: LcnUbAdminOpTargetChoiceKind.Capability_authority
            ),
            `method`: "list_grants",
            params_cbor: listGrantsReq,
          ),
        ),
      )
      let admLg = recvServer(adminFd)
      must admLg.kind == LcnUbServerMsgKind.lcn_Ub_admin_result
      check admLg.arm_lcn_Ub_admin_result.code == 0'u8

      let revokeReq = encodeCbor(
        cborMap(
          (
            cbor("consumer"),
            cborMap(
              (cbor("runtime_instance_id"), cbor(rtId)),
              (cbor("module_instance_id"), cbor(UiBridgeInstance)),
            ),
          ),
          (cbor("grant_id"), cbor(grantId)),
        )
      )
      sendClient(
        adminFd,
        LcnUiBridgeClientMsg(
          kind: LcnUiBridgeClientMsgKind.lcn_Ub_admin_op,
          arm_lcn_Ub_admin_op: LcnUbAdminOp(
            req_id: 75'u64,
            target: LcnUbAdminOpTargetChoice(
              kind: LcnUbAdminOpTargetChoiceKind.Capability_authority
            ),
            `method`: "revoke_grant",
            params_cbor: revokeReq,
          ),
        ),
      )
      let admRev = recvServer(adminFd)
      must admRev.kind == LcnUbServerMsgKind.lcn_Ub_admin_result
      check admRev.arm_lcn_Ub_admin_result.code == 0'u8

      # 9. Stopping backend module triggers ub_session_ended (viewModuleCrashed in Basecamp)
      let stopMeter = LogosNSRuntimeControlStopModuleRequest(
        module: "meter_module", instance: Opt.some("meter-1")
      ).encode.expect("stopMeter")
      let stopRep =
        ctlCall(s.socketPath(), rcMessage(LcnCtlMethodKind.Stop_module, stopMeter))
      check stopRep.outcome.kind == LcnCtlOutcomeKind.lcn_Ctl_ok
      let endedMsg = recvServer(appFd)
      check endedMsg.kind == LcnUbServerMsgKind.lcn_Ub_session_ended
      check endedMsg.arm_lcn_Ub_session_ended.session_id == sessId
