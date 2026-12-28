## `logos-core-nim.ctl.v1`'s wire (Tier 4b step 4b-6; DECISIONS G296;
## BOOTSTRAP l.395): the frames, their bounds and the codecs, shared by the
## logosctl module and the shell. docs/DAEMON.md §7.
##
## A frame is a 4-byte big-endian length and one deterministic-CBOR value of
## at most `MaxFrameBytes`. The shell sends an `lcn.ctl_message`; the module
## answers each with one `lcn.ctl_reply`. Every wait is bounded by poll(2):
## sockets from `sock.nim` are non-blocking, close-on-exec, and never raise
## SIGPIPE.

{.push raises: [], gcsafe.}

import std/[monotimes, times]
import results
import logos_sdk_common/cbor
import logos_core/transport/io/[peercred, sock]
import ./ctl_types

export results, ctl_types

when defined(posix):
  import std/posix except Stat
elif defined(windows):
  import std/os
  import ./winutil

const
  CtlProtocol* = "logos-core-nim.ctl.v1"
  MaxFrameBytes* = 33_554_432 ## [IMPL] 32 MiB each way: a 16 MiB value and its envelope
  HeaderBytes = 4

type
  FrameErrorKind* = enum
    feEof ## the peer closed before a frame began
    feTimeout ## nothing arrived before the deadline
    fePartial ## a frame began and did not end: closed, or the deadline passed
    feTooLarge ## the length exceeds the bound
    feIo ## a socket error

  FrameError* = object
    kind*: FrameErrorKind
    message*: string

  Peer* = object ## A connected peer's credentials, as provenance.
    uid*: uint32
    pid*: Opt[int32]
    when defined(windows):
      sid*: string

func frameError(kind: FrameErrorKind, message: string): FrameError =
  FrameError(kind: kind, message: message)

func `$`*(e: FrameError): string =
  e.message

proc remaining(deadline: MonoTime): int =
  max(0, int(inMilliseconds(deadline - getMonoTime())))

when defined(posix):
  proc waitFd(fd: cint, events: cshort, deadline: MonoTime): Result[bool, string] =
    ## True when `fd` is ready for `events`, a hang-up or an error; false at
    ## the deadline.
    while true:
      var p = TPollfd(fd: fd, events: events)
      let n = poll(addr p, 1, cint(remaining(deadline)))
      if n > 0:
        return ok(true)
      if n == 0:
        return ok(false)
      if errno != EINTR:
        return err("poll: " & $strerror(errno))

elif defined(windows):
  proc waitFd(fd: cint, writeMode: bool, deadline: MonoTime): Result[bool, string] =
    let (ready, _) = ?winWaitSocket(fd, writeMode, remaining(deadline))
    ok(ready)

proc readExact(
    fd: cint, buf: var openArray[byte], deadline: MonoTime, started: bool
): Result[void, FrameError] =
  ## Fills `buf`. `started` says a frame already began, so a close or a
  ## timeout is partial.
  when defined(posix) or defined(windows):
    var got = 0
    while got < buf.len:
      let n = sockRecv(fd, addr buf[got], csize_t(buf.len - got))
      if n > 0:
        got += int(n)
        continue
      let isEof =
        when defined(windows):
          n == 0 or (n < 0 and cint(-n) == sock.ECONNRESET)
        else:
          n == 0
      if isEof:
        if got == 0 and not started:
          return err(frameError(feEof, "the peer closed the connection"))
        return err(frameError(fePartial, "the peer closed the connection mid-frame"))
      if not wouldBlock(n):
        return err(frameError(feIo, "recv: " & errText(cint(-n))))
      let ready = (
        when defined(posix):
          waitFd(fd, POLLIN, deadline)
        else:
          waitFd(fd, false, deadline)
      ).valueOr:
        return err(frameError(feIo, error))
      if not ready:
        if got == 0 and not started:
          return err(frameError(feTimeout, "no request before the idle timeout"))
        return err(frameError(fePartial, "a partial frame at the timeout"))
    ok()
  else:
    err(frameError(feIo, "unix-stream sockets are not supported on this platform"))

proc readFrame*(
    fd: cint, timeoutMs: int, maxBytes = MaxFrameBytes
): Result[seq[byte], FrameError] =
  ## One frame's value bytes, within `timeoutMs` of the call.
  let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
  var header: array[HeaderBytes, byte]
  ?readExact(fd, header, deadline, false)
  let len =
    (int(header[0]) shl 24) or (int(header[1]) shl 16) or (int(header[2]) shl 8) or
    int(header[3])
  if len > maxBytes:
    return err(
      frameError(
        feTooLarge, "a frame of " & $len & " bytes exceeds " & $maxBytes & " bytes"
      )
    )
  var body = newSeq[byte](len)
  if len > 0:
    ?readExact(fd, body, deadline, true)
  ok(body)

proc writeAll(
    fd: cint, data: openArray[byte], deadline: MonoTime
): Result[void, string] =
  when defined(posix) or defined(windows):
    var sent = 0
    while sent < data.len:
      let n = sockSend(fd, unsafeAddr data[sent], csize_t(data.len - sent))
      if n >= 0:
        sent += int(n)
        continue
      if not wouldBlock(n):
        return err("send: " & errText(cint(-n)))
      let ready =
        when defined(posix):
          ?waitFd(fd, POLLOUT, deadline)
        else:
          ?waitFd(fd, true, deadline)
      if not ready:
        return err("send: the peer did not read before the deadline")
    ok()
  else:
    err("unix-stream sockets are not supported on this platform")

proc writeFrame*(
    fd: cint, value: openArray[byte], timeoutMs: int
): Result[void, string] =
  ## One frame: the length, then `value`.
  if value.len > MaxFrameBytes:
    return
      err("a frame of " & $value.len & " bytes exceeds " & $MaxFrameBytes & " bytes")
  let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
  let n = uint32(value.len)
  let header = [byte(n shr 24), byte(n shr 16), byte(n shr 8), byte(n)]
  ?writeAll(fd, header, deadline)
  writeAll(fd, value, deadline)

# Messages and replies --------------------------------------------------------------

func deploymentOf*(production: bool): LcnCtlDeployment =
  if production:
    LcnCtlDeployment(kind: LcnCtlDeploymentKind.Production)
  else:
    LcnCtlDeployment(kind: LcnCtlDeploymentKind.Non_production)

func isProduction*(d: LcnCtlDeployment): bool =
  d.kind == LcnCtlDeploymentKind.Production

func deploymentText*(d: LcnCtlDeployment): string =
  if d.isProduction: "production" else: "non-production"

func reasonOf*(r: LcnCtlRefusedReasonChoiceKind): string =
  case r
  of LcnCtlRefusedReasonChoiceKind.Busy: "busy"
  of LcnCtlRefusedReasonChoiceKind.Closing: "closing"
  of LcnCtlRefusedReasonChoiceKind.Command: "command"
  of LcnCtlRefusedReasonChoiceKind.Protocol: "protocol"
  of LcnCtlRefusedReasonChoiceKind.Too_large: "too-large"

func methodName*(m: LcnCtlMethodKind): string =
  ## The Runtime Control method's bare name.
  case m
  of LcnCtlMethodKind.Apply_configuration: "apply_configuration"
  of LcnCtlMethodKind.Create_module: "create_module"
  of LcnCtlMethodKind.Get_configuration: "get_configuration"
  of LcnCtlMethodKind.Get_configuration_schema: "get_configuration_schema"
  of LcnCtlMethodKind.Get_configuration_summary: "get_configuration_summary"
  of LcnCtlMethodKind.Get_execution_summary: "get_execution_summary"
  of LcnCtlMethodKind.Get_permission_settings: "get_permission_settings"
  of LcnCtlMethodKind.Get_readiness: "get_readiness"
  of LcnCtlMethodKind.Get_self: "get_self"
  of LcnCtlMethodKind.List_modules: "list_modules"
  of LcnCtlMethodKind.List_provider_exports: "list_provider_exports"
  of LcnCtlMethodKind.List_remote_listeners: "list_remote_listeners"
  of LcnCtlMethodKind.List_routes: "list_routes"
  of LcnCtlMethodKind.Recover_module: "recover_module"
  of LcnCtlMethodKind.Retire_module: "retire_module"
  of LcnCtlMethodKind.Set_provider_export: "set_provider_export"
  of LcnCtlMethodKind.Set_remote_listener: "set_remote_listener"
  of LcnCtlMethodKind.Shutdown_runtime: "shutdown_runtime"
  of LcnCtlMethodKind.Start_module: "start_module"
  of LcnCtlMethodKind.Stop_module: "stop_module"
  of LcnCtlMethodKind.Update_configuration: "update_configuration"
  of LcnCtlMethodKind.Update_permission_settings: "update_permission_settings"

func methodOf*(name: string): Opt[LcnCtlMethodKind] =
  for m in LcnCtlMethodKind:
    if methodName(m) == name:
      return Opt.some(m)
  Opt.none(LcnCtlMethodKind)

func infoMessage*(): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_info_command,
      arm_lcn_Ctl_info_command: LcnCtlInfoCommand(),
    )
  )

func pinMessage*(
    module, package, version: string,
    expectedRoot = Opt.none(seq[byte]),
    placement = Opt.none(LcnCtlPinCommandPlacementChoice),
): LcnCtlMessage =
  ## [5-8; G967 on; G1139; D1-C1] `set-package-pin`: records a durable runtime
  ## package pin before a subsequent `create_module`, with optional approved
  ## manifest root and placement (`"process"` default or `"sandbox"`).
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_pin_command,
      arm_lcn_Ctl_pin_command: LcnCtlPinCommand(
        module: module,
        package: package,
        version: version,
        placement: placement,
        expected_manifest_root: expectedRoot,
      ),
    )
  )

func clearPinMessage*(module: string): LcnCtlMessage =
  ## [G979] `clear-package-pin`: clears a live runtime package pin and removes
  ## it from persisted `state/package-pins.cbor`.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_clear_pin_command,
      arm_lcn_Ctl_clear_pin_command: LcnCtlClearPinCommand(module: module),
    )
  )

func revokeAutoGrantsMessage*(
    instance = Opt.none(string), package = Opt.none(string)
): LcnCtlMessage =
  ## [G979] `revoke-auto-grants`: revokes persisted Option 2 protected grants
  ## for a package/instance during uninstall cleanup.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_revoke_auto_grants_command,
      arm_lcn_Ctl_revoke_auto_grants_command:
        LcnCtlRevokeAutoGrantsCommand(instance: instance, package: package),
    )
  )

func hostStatsMessage*(): LcnCtlMessage =
  ## `host-stats`: OS PID, RSS bytes, and CPU time for live `logos-module-host`
  ## children.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_host_stats_command,
      arm_lcn_Ctl_host_stats_command: LcnCtlHostStatsCommand(),
    )
  )

func viewPairsMessage*(): LcnCtlMessage =
  ## [G975] `view-pairs`: the UI apps' view pairs as this run sees them.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_view_pairs_command,
      arm_lcn_Ctl_view_pairs_command: LcnCtlViewPairsCommand(),
    )
  )

func heldPackagesMessage*(): LcnCtlMessage =
  ## [G1034] `held-packages`: the installed versions a pin or an instance names.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_held_packages_command,
      arm_lcn_Ctl_held_packages_command: LcnCtlHeldPackagesCommand(),
    )
  )

func reloadTrustMessage*(trustCbor: seq[byte]): LcnCtlMessage =
  ## [IMPL-DECISION G966] `reload-package-trust`: online trust reload across
  ## `package_manager` stop -> replaceProtected -> start.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_reload_trust_command,
      arm_lcn_Ctl_reload_trust_command: LcnCtlReloadTrustCommand(trust_cbor: trustCbor),
    )
  )

func reloadCatalogMessage*(storage: string, obj, digest: seq[byte]): LcnCtlMessage =
  ## [IMPL-DECISION G966] `reload-package-catalog`: online refresh of `pm_input.catalog`
  ## across `package_manager` stop -> replaceProtected -> start.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_reload_catalog_command,
      arm_lcn_Ctl_reload_catalog_command:
        LcnCtlReloadCatalogCommand(storage: storage, `object`: obj, digest: digest),
    )
  )

func reloadRemoteTrustMessage*(trustCbor: seq[byte]): LcnCtlMessage =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7; D33] `reload-remote-trust`: online
  ## protected remote trust update via `runtimeUpdateRemoteTrust`.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_reload_remote_trust_command,
      arm_lcn_Ctl_reload_remote_trust_command:
        LcnCtlReloadRemoteTrustCommand(trust_cbor: trustCbor),
    )
  )

func policyShowMessage*(): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_policy_show_command,
      arm_lcn_Ctl_policy_show_command: LcnCtlPolicyShowCommand(),
    )
  )

func policyRevisionMessage*(): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_policy_revision_command,
      arm_lcn_Ctl_policy_revision_command: LcnCtlPolicyRevisionCommand(),
    )
  )

func policyReplaceMessage*(
    rulesCbor: seq[byte],
    decisionValidityMs = Opt.none(uint64),
    remoteUseTtlMs = Opt.none(uint64),
    clearValidity = false,
    clearRemoteUseTtl = false,
    expectedRevision = Opt.none(uint64),
): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_policy_replace_command,
      arm_lcn_Ctl_policy_replace_command: LcnCtlPolicyReplaceCommand(
        rules_cbor: rulesCbor,
        decision_validity_ms: decisionValidityMs,
        remote_use_decision_ttl_ms: remoteUseTtlMs,
        clear_decision_validity: (if clearValidity: Opt.some(true)
        else: Opt.none(bool)),
        clear_remote_use_ttl:
          (if clearRemoteUseTtl: Opt.some(true) else: Opt.none(bool)),
        expected_revision: expectedRevision,
      ),
    )
  )

func policyAddRuleMessage*(ruleCbor: seq[byte]): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_policy_add_rule_command,
      arm_lcn_Ctl_policy_add_rule_command:
        LcnCtlPolicyAddRuleCommand(rule_cbor: ruleCbor),
    )
  )

func policyRemoveRuleMessage*(
    index = Opt.none(uint32), ruleCbor = Opt.none(seq[byte])
): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_policy_remove_rule_command,
      arm_lcn_Ctl_policy_remove_rule_command:
        LcnCtlPolicyRemoveRuleCommand(index: index, rule_cbor: ruleCbor),
    )
  )

func setListenerMessage*(
    addressCbor: seq[byte],
    enabled: bool,
    runtimeControl = Opt.none(bool),
    persist = false,
): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_set_listener_command,
      arm_lcn_Ctl_set_listener_command: LcnCtlSetListenerCommand(
        address_cbor: addressCbor,
        enabled: enabled,
        runtime_control_enabled: runtimeControl,
        persist: persist,
      ),
    )
  )

func setExportMessage*(recordCbor: seq[byte], persist = false): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_set_export_command,
      arm_lcn_Ctl_set_export_command:
        LcnCtlSetExportCommand(record_cbor: recordCbor, persist: persist),
    )
  )

func setOpenAdmissionMessage*(enabled: bool): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_set_open_admission_command,
      arm_lcn_Ctl_set_open_admission_command:
        LcnCtlSetOpenAdmissionCommand(enabled: enabled),
    )
  )

func openAdmissionStatusMessage*(): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_open_admission_status_command,
      arm_lcn_Ctl_open_admission_status_command: LcnCtlOpenAdmissionStatusCommand(),
    )
  )

func remoteTrustShowMessage*(): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_remote_trust_show_command,
      arm_lcn_Ctl_remote_trust_show_command: LcnCtlRemoteTrustShowCommand(),
    )
  )

func packageTrustShowMessage*(): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_package_trust_show_command,
      arm_lcn_Ctl_package_trust_show_command: LcnCtlPackageTrustShowCommand(),
    )
  )

func facadeLsMessage*(): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_facade_ls_command,
      arm_lcn_Ctl_facade_ls_command: LcnCtlFacadeLsCommand(),
    )
  )

func facadeAddMessage*(facadeCbor: seq[byte]): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_facade_add_command,
      arm_lcn_Ctl_facade_add_command: LcnCtlFacadeAddCommand(facade_cbor: facadeCbor),
    )
  )

func facadeRemoveMessage*(provider: string): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_facade_remove_command,
      arm_lcn_Ctl_facade_remove_command: LcnCtlFacadeRemoveCommand(provider: provider),
    )
  )

func remoteNodeLsMessage*(): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_remote_node_ls_command,
      arm_lcn_Ctl_remote_node_ls_command: LcnCtlRemoteNodeLsCommand(),
    )
  )

func remoteNodeAddMessage*(nodeCbor: seq[byte]): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_remote_node_add_command,
      arm_lcn_Ctl_remote_node_add_command:
        LcnCtlRemoteNodeAddCommand(node_cbor: nodeCbor),
    )
  )

func remoteNodeRemoveMessage*(name: string): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_remote_node_remove_command,
      arm_lcn_Ctl_remote_node_remove_command: LcnCtlRemoteNodeRemoveCommand(name: name),
    )
  )

func groupCreateMessage*(groupCbor: seq[byte]): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_group_create_command,
      arm_lcn_Ctl_group_create_command: LcnCtlGroupCreateCommand(group_cbor: groupCbor),
    )
  )

func groupDeleteMessage*(group: string): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_group_delete_command,
      arm_lcn_Ctl_group_delete_command: LcnCtlGroupDeleteCommand(group: group),
    )
  )

func groupSetControlsMessage*(
    group: string, controls: seq[LcnCtlPermissionSetting]
): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_group_set_controls_command,
      arm_lcn_Ctl_group_set_controls_command:
        LcnCtlGroupSetControlsCommand(group: group, controls: controls),
    )
  )

func groupSetRecoveryMessage*(group: string, recoveryCbor: seq[byte]): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_group_set_recovery_command,
      arm_lcn_Ctl_group_set_recovery_command:
        LcnCtlGroupSetRecoveryCommand(group: group, recovery_cbor: recoveryCbor),
    )
  )

func orchestrationShowMessage*(): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_orchestration_show_command,
      arm_lcn_Ctl_orchestration_show_command: LcnCtlOrchestrationShowCommand(),
    )
  )

func orchestrationUpdateMessage*(orchCbor: seq[byte]): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_orchestration_update_command,
      arm_lcn_Ctl_orchestration_update_command:
        LcnCtlOrchestrationUpdateCommand(orchestration_cbor: orchCbor),
    )
  )

func routingSetMessage*(routingCbor: seq[byte]): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_routing_set_command,
      arm_lcn_Ctl_routing_set_command:
        LcnCtlRoutingSetCommand(routing_cbor: routingCbor),
    )
  )

func orderingSetMessage*(orderingCbor: seq[byte]): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_ordering_set_command,
      arm_lcn_Ctl_ordering_set_command:
        LcnCtlOrderingSetCommand(ordering_cbor: orderingCbor),
    )
  )

func stopDeadlineSetMessage*(
    module = Opt.none(string),
    instance = Opt.none(string),
    deadlineMs = Opt.none(uint64),
): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_stop_deadline_set_command,
      arm_lcn_Ctl_stop_deadline_set_command: LcnCtlStopDeadlineSetCommand(
        module: module, instance: instance, deadline_ms: deadlineMs
      ),
    )
  )

func registerDeclarationMessage*(declCbor: seq[byte]): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_register_declaration_command,
      arm_lcn_Ctl_register_declaration_command:
        LcnCtlRegisterDeclarationCommand(declaration_cbor: declCbor),
    )
  )

func configureInstallMessage*(cmd: LcnCtlConfigureInstallCommand): LcnCtlMessage =
  ## [D1-4] `configure-module-install`: ordered host_program -> resource/channels
  ## -> permissions transaction.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_configure_install_command,
      arm_lcn_Ctl_configure_install_command: cmd,
    )
  )

func clearInstallMessage*(module: string, instance = Opt.none(string)): LcnCtlMessage =
  ## [D1-4] `clear-module-install`: reverse permissions -> channels/resource
  ## -> host_program teardown.
  var cmd: LcnCtlClearInstallCommand
  cmd.module = module
  if instance.isSome:
    cmd.instance = Opt.some(instance.get)
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_clear_install_command,
      arm_lcn_Ctl_clear_install_command: cmd,
    )
  )

func installConfigMessage*(module = Opt.none(string)): LcnCtlMessage =
  ## [D1-4] `module-install-config`: inspects durable generic install records.
  var cmd: LcnCtlInstallConfigCommand
  if module.isSome:
    cmd.module = Opt.some(module.get)
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_install_config_command,
      arm_lcn_Ctl_install_config_command: cmd,
    )
  )

func grantProviderAccessMessage*(cmd: LcnCtlGrantProviderAccessCommand): LcnCtlMessage =
  ## [IMPL; SPEC CA §8.1 l.688; GPA-C1] `grant-provider-access`: issues an
  ## owner-authenticated protected grant from one package-backed instance to
  ## another.
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_grant_provider_access_command,
      arm_lcn_Ctl_grant_provider_access_command: cmd,
    )
  )

func admitGroupMemberMessage*(
    group, module: string,
    signer: seq[byte],
    instance = Opt.none(string),
    expectedRoot = Opt.none(seq[byte]),
): LcnCtlMessage =
  ## [D2; G1243] `admit-group-member`: cryptographically verified runtime group admission.
  var cmd: LcnCtlAdmitGroupMemberCommand
  cmd.group = group
  cmd.module = module
  cmd.signer = signer
  if instance.isSome:
    cmd.instance = Opt.some(instance.get)
  if expectedRoot.isSome:
    cmd.expected_manifest_root = Opt.some(expectedRoot.get)
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_admit_group_member_command,
      arm_lcn_Ctl_admit_group_member_command: cmd,
    )
  )

func removeGroupMemberMessage*(
    group, module: string, signer = Opt.none(seq[byte]), stopRemoved = Opt.none(bool)
): LcnCtlMessage =
  ## [D2; G1243] `remove-group-member`: revokes durable runtime group admission.
  var cmd: LcnCtlRemoveGroupMemberCommand
  cmd.group = group
  cmd.module = module
  if signer.isSome:
    cmd.signer = Opt.some(signer.get)
  if stopRemoved.isSome:
    cmd.stop_removed = stopRemoved
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_remove_group_member_command,
      arm_lcn_Ctl_remove_group_member_command: cmd,
    )
  )

func stopGroupMessage*(
    group: string,
    force = Opt.none(bool),
    deadlineMs = Opt.none(uint32),
    startAgain = Opt.none(bool),
): LcnCtlMessage =
  ## [D2; G1244] `stop-group`: ordered non-bootstrap-first teardown of a host group.
  ## [G1474] With `startAgain` its `bootstrap_member` is started once the host has ended.
  var cmd: LcnCtlStopGroupCommand
  cmd.group = group
  if force.isSome:
    cmd.force = force
  if deadlineMs.isSome:
    cmd.deadline_ms = deadlineMs
  if startAgain.isSome:
    cmd.start_again = startAgain
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_stop_group_command,
      arm_lcn_Ctl_stop_group_command: cmd,
    )
  )

func hostGroupsMessage*(group = Opt.none(string)): LcnCtlMessage =
  ## [D2; G1243] `host-groups`: inspects host groups, admissions, liveness, and quarantine.
  var cmd: LcnCtlHostGroupsCommand
  if group.isSome:
    cmd.group = Opt.some(group.get)
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_host_groups_command,
      arm_lcn_Ctl_host_groups_command: cmd,
    )
  )

func clearGroupQuarantineMessage*(
    group: string, instance = Opt.none(string)
): LcnCtlMessage =
  ## [D2; G1246] `clear-group-quarantine`: clears quarantine and resets exhausted state.
  var cmd: LcnCtlClearGroupQuarantineCommand
  cmd.group = group
  if instance.isSome:
    cmd.instance = Opt.some(instance.get)
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_clear_group_quarantine_command,
      arm_lcn_Ctl_clear_group_quarantine_command: cmd,
    )
  )

func rcMessage*(
    m: LcnCtlMethodKind, params: seq[byte], deadlineMs = Opt.none(uint32)
): LcnCtlMessage =
  LcnCtlMessage(
    command: LcnCtlCommand(
      kind: LcnCtlCommandKind.lcn_Ctl_rc_command,
      arm_lcn_Ctl_rc_command: LcnCtlRcCommand(
        `method`: LcnCtlMethod(kind: m), params: params, deadline_ms: deadlineMs
      ),
    )
  )

func okReply*(production: bool, value: Opt[seq[byte]]): LcnCtlReply =
  LcnCtlReply(
    deployment: deploymentOf(production),
    outcome: LcnCtlOutcome(
      kind: LcnCtlOutcomeKind.lcn_Ctl_ok, arm_lcn_Ctl_ok: LcnCtlOk(result: value)
    ),
  )

func rcErrorReply*(
    production: bool, code: uint8, message: Opt[string], detail: Opt[seq[byte]]
): LcnCtlReply =
  LcnCtlReply(
    deployment: deploymentOf(production),
    outcome: LcnCtlOutcome(
      kind: LcnCtlOutcomeKind.lcn_Ctl_rc_error,
      arm_lcn_Ctl_rc_error: LcnCtlRcError(code: code, message: message, detail: detail),
    ),
  )

func refusedReply*(
    production: bool, reason: LcnCtlRefusedReasonChoiceKind, message = ""
): LcnCtlReply =
  LcnCtlReply(
    deployment: deploymentOf(production),
    outcome: LcnCtlOutcome(
      kind: LcnCtlOutcomeKind.lcn_Ctl_refused,
      arm_lcn_Ctl_refused: LcnCtlRefused(
        reason: LcnCtlRefusedReasonChoice(kind: reason),
        message: (if message.len > 0: Opt.some(message)
        else: Opt.none(string)),
      ),
    ),
  )

type MessageError* = object ## Why a frame is not a command the module runs.
  reason*: LcnCtlRefusedReasonChoiceKind ## `protocol` or `command`
  message*: string

proc decodeMessage*(bytes: openArray[byte]): Result[LcnCtlMessage, MessageError] =
  ## [G296] A frame the module accepts: deterministic CBOR naming this
  ## protocol (else `protocol`), and a command of the closed set (else
  ## `command`).
  let v = decodeCbor(bytes).valueOr:
    return err(
      MessageError(reason: LcnCtlRefusedReasonChoiceKind.Protocol, message: error.msg)
    )
  if v.kind != ckMap:
    return err(
      MessageError(
        reason: LcnCtlRefusedReasonChoiceKind.Protocol, message: "not a CBOR map"
      )
    )
  let p = v.lookup("protocol")
  if p.isNone or p.get.kind != ckText or p.get.text != CtlProtocol:
    return err(
      MessageError(
        reason: LcnCtlRefusedReasonChoiceKind.Protocol,
        message: "not a " & CtlProtocol & " message",
      )
    )
  let m = LcnCtlMessage.fromCbor(v).valueOr:
    return
      err(MessageError(reason: LcnCtlRefusedReasonChoiceKind.Command, message: error))
  ok(m)

# The shell's side ------------------------------------------------------------------

proc peerOf*(fd: cint): Result[Peer, string] =
  when defined(posix):
    let c = ?peerCred(fd)
    ok(Peer(uid: c.uid, pid: c.pid))
  elif defined(windows):
    var pid: uint32 = 0
    let r = winPeerPid(fd, addr pid)
    if r < 0:
      return err("peer pid unavailable: " & errText(r))
    let sid = ?winProcessSid(pid)
    ok(Peer(uid: effectiveUid(), pid: Opt.some(int32(pid)), sid: sid))
  else:
    err("peer credentials are not supported on this platform")

proc isSameOwner*(p: Peer): bool =
  ## True iff `p` belongs to this user (POSIX uid; Windows SID + uid).
  when defined(posix):
    p.uid == effectiveUid()
  elif defined(windows):
    if p.uid != effectiveUid():
      return false
    let mine = winSelfSid()
    mine.isOk and p.sid.len > 0 and p.sid == mine.get
  else:
    false

func userText*(p: Peer): string =
  ## Who a refused peer is, for a log: "uid 501", or the SID on Windows.
  when defined(windows):
    "user " & p.sid
  else:
    "uid " & $p.uid

type CredFn* = proc(fd: cint): Result[Peer, string] {.nimcall, gcsafe, raises: [].}
  ## Reads a connected peer's credentials; tests inject another.

when defined(windows):
  proc checkSocketParents*(path: string): Result[void, string] =
    ## No directory above the socket may be one that others can change: they
    ## could put a socket of their own in its place. logosctl checks it before it
    ## speaks, and logosd before it serves there.
    var errBuf: array[256, char]
    if winCheckAncestors(
      cstring(path.parentDir), 1'i32, addr errBuf[0], cint(errBuf.len)
    ) < 0:
      return err(path & ": " & $cast[cstring](addr errBuf[0]))
    ok()

proc connectCtl*(
    path: string, timeoutMs: int, credOf: CredFn = peerOf
): Result[cint, string] =
  ## [K20; P6-11] Connects to the socket at `path` and checks, before anything
  ## is sent, that the listener belongs to this user.
  when defined(posix) or defined(windows):
    if not unixStreamSupported():
      return err("unix-stream is not supported on this OS build")
    if not fitsSunPath(path):
      return err(path & " does not fit sun_path")
    when defined(windows):
      ?checkSocketParents(path)
      var info: WinFileInfo
      let fi = winFileInfo(cstring(path), addr info)
      if fi < 0:
        return err(path & ": " & errText(fi))
      if info.is_af_unix == 0:
        return err(path & " is not a unix-stream socket")
      if info.is_owner_self == 0:
        return err(path & " is owned by another user; nothing was sent")
    let fd = unixSocket()
    if fd < 0:
      return err("socket: " & errText(cint(-fd)))
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    let c = sockConnect(fd, cstring(path))
    if c < 0:
      if -c == sock.EINPROGRESS or wouldBlock(c):
        let ready = (
          when defined(posix):
            waitFd(fd, POLLOUT, deadline)
          else:
            waitFd(fd, true, deadline)
        ).valueOr:
          discard fdClose(fd)
          return err(error)
        let r = connectResult(fd)
        if not ready or r < 0:
          discard fdClose(fd)
          return
            err(path & ": " & (if ready: errText(cint(-r)) else: "connect timed out"))
      else:
        discard fdClose(fd)
        return err(path & ": " & errText(cint(-c)))
    let peer = credOf(fd).valueOr:
      discard fdClose(fd)
      return err(path & ": " & error)
    if not peer.isSameOwner:
      discard fdClose(fd)
      when defined(posix):
        return err(
          path & " is served by uid " & $peer.uid & ", not this user (uid " &
            $effectiveUid() & "); nothing was sent"
        )
      else:
        return
          err(path & " is served by " & peer.userText & ", another; nothing was sent")
    ok(fd)
  else:
    err("logosctl's socket is not supported on this platform")

proc roundTrip*(
    fd: cint, m: LcnCtlMessage, timeoutMs: int
): Result[LcnCtlReply, string] =
  ## One message and its reply. A refusal written as the connection was
  ## accepted (busy, closing) is read even when the write failed.
  let bytes = ?m.encode
  let wrote = writeFrame(fd, bytes, timeoutMs)
  let r = readFrame(fd, if wrote.isOk: timeoutMs else: 1000).valueOr:
    if wrote.isErr:
      return err(wrote.error)
    case error.kind
    of feEof, fePartial:
      return err("the daemon closed the connection")
    of feTimeout:
      return err("no reply within " & $timeoutMs & " ms")
    else:
      return err(error.message)
  LcnCtlReply.decode(r)

proc closeFd*(fd: cint) =
  if fd >= 0:
    discard fdClose(fd)

{.pop.}
