## The basecamp_bridge instance's configuration, for the host that composes it
## (Basecamp Migration Phase 0B; BC-C1, BC-C2, BC-C10).
##
## The value is `basecamp_bridge.settings` (`settings.cddl`): logosd provisions
## it at every start (`provisioned_configuration`) from daemon-config
## `ui_bridge` and the trust file; the instance reads it once, at
## initialization.

{.push raises: [], gcsafe.}

import results
import logos_sdk_common/contracts/rc_types
import ./basecamp_bridge_kit

export results, basecamp_bridge_configuration_types

const
  BasecampBridgeArtifactId* = "basecamp_bridge"
  BasecampSocketName* = "basecamp.sock"
  BasecampInspectorSocketName* = "basecamp-inspector.sock"
  SettingsDocument* = staticRead("settings.cddl")
  SettingsRoot* = "basecamp_bridge.settings"

proc encodeSettings*(s: BasecampBridgeSettings): Result[seq[byte], string] =
  encode(s)

proc basecampBridgeDeclaration*(): Result[seq[byte], string] =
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
