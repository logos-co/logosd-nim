## basecamp_view's configuration, for the host that composes its instances
## (DECISIONS G967 on; tier5-plans/basecamp-per-app-plan.md §2.1, §2.4).
##
## The value is `basecamp_view.settings` (`settings.cddl`): logosd provisions it
## at every start (`provisioned_configuration`), from daemon-config `ui_views`
## for `basecamp_shell` and from the pair record for an app's view instance, and
## the trust file; the instance reads it once, at initialization.

{.push raises: [], gcsafe.}

import results
import logos_sdk_common/contracts/rc_types
import ./basecamp_view_kit

export results, basecamp_view_configuration_types

const
  BasecampViewArtifactId* = "basecamp_view"
  ShellSocketName* = "basecamp-shell.sock"
    ## basecamp_shell's, in `run/` or `ui_views.socket_dir`
  ViewsDirName* = "views" ## `run/views/`: the view instances' sockets, `v<pair>.sock`
  SettingsDocument* = staticRead("settings.cddl")
  SettingsRoot* = "basecamp_view.settings"

proc encodeSettings*(s: BasecampViewSettings): Result[seq[byte], string] =
  encode(s)

proc basecampViewDeclaration*(): Result[seq[byte], string] =
  encode(
    LogosNSModuleConfigurationConfigurationDeclaration(
      schema: LogosNSModuleConfigurationSchemaBinding(
        document: SettingsDocument,
        root: SettingsRoot,
        schema_commitment: LogosNSModuleConfigurationSchemaCommitment(
          schema_root: @(configurationRoots.schemaRoot),
          schema_subtree_root: @(configurationRoots.subtreeRoot),
        ),
      )
    )
  )

{.pop.}
