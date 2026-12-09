## basecamp_view's settings, for the host that composes its instances
## (DECISIONS G967 on, G976; tier5-plans/basecamp-per-app-plan.md §2.1, §2.4).
##
## The value is `basecamp_view.settings` (`settings.cddl`), canonical CBOR. It is
## each instance's protected realization input (G400), never a configuration:
## logosd sets it at every start, for `basecamp_shell` from daemon-config
## `ui_views` (`protected_inputs`) and for an app's view instance from the pair
## record (`runtimeReplaceProtectedInput`), with the trust file's designation.
## The instance reads it once, at initialization, and fails without it.

{.push raises: [], gcsafe.}

import results
import ./view_settings_types

export results, view_settings_types

const
  BasecampViewArtifactId* = "basecamp_view"
  ShellSocketName* = "basecamp-shell.sock"
    ## basecamp_shell's, in `run/` or `ui_views.socket_dir`
  ViewsDirName* = "views" ## `run/views/`: the view instances' sockets, `v<pair>.sock`
  MaxViewSettingsBytes* = 16 * 1024
    ## [G976; Fable's basecamp-stage2-points §4] a few KiB: core never frees a
    ## run-time instance's input before logosd restarts

proc encodeSettings*(s: BasecampViewSettings): Result[seq[byte], string] =
  ## Canonical: equal settings give equal bytes (their digest keys the
  ## realization request, G400).
  let bytes = s.encode.valueOr:
    return err("the view settings do not encode: " & error)
  if bytes.len > MaxViewSettingsBytes:
    return err("the view settings exceed " & $MaxViewSettingsBytes & " bytes")
  ok(bytes)

proc decodeSettings*(bytes: openArray[byte]): Result[BasecampViewSettings, string] =
  if bytes.len > MaxViewSettingsBytes:
    return err("the view settings exceed " & $MaxViewSettingsBytes & " bytes")
  BasecampViewSettings.decode(bytes).mapErr(
    proc(e: string): string =
      "the protected input is not basecamp_view.settings: " & e
  )

{.pop.}
