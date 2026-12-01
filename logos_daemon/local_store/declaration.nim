## The lcn_local_store module's configuration declaration, for Nix packaging and tests.

{.push raises: [], gcsafe.}

import results
import logos_sdk_common/contracts/rc_types
import ./lcn_local_store_kit

export results, lcn_local_store_configuration_types

const
  LocalStoreDocument* = staticRead("lcn_local_store.cddl")
  LocalStoreConfigDocument* = staticRead("lcn_local_store_config.cddl")
  LocalStoreConfigRoot* = "lcn_local_store.configuration"

proc encodeLocalStoreConfig*(c: LcnLocalStoreConfiguration): Result[seq[byte], string] =
  ## Deterministic CBOR of `lcn_local_store.configuration`, checked against its schema.
  encode(c)

proc localStoreDeclaration*(): Result[seq[byte], string] =
  ## [SPEC CONFIGURATION §2] The `configuration_declaration` of `lcn_local_store`:
  ## the schema binding of `lcn_local_store_config.cddl`, no package default.
  encode(
    LogosNSModuleConfigurationConfigurationDeclaration(
      schema: LogosNSModuleConfigurationSchemaBinding(
        document: LocalStoreConfigDocument,
        root: LocalStoreConfigRoot,
        schema_commitment: LogosNSModuleConfigurationSchemaCommitment(
          schema_root: @(configurationRoots.schemaRoot),
          schema_subtree_root: @(configurationRoots.subtreeRoot),
        ),
      )
    )
  )

{.pop.}
