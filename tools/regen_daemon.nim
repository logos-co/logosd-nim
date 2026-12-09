## Rewrites the daemon's committed lcn-gen outputs, from tests/support/genfixtures_daemon.nim:
## logosd's and the CLI's formats (stepW2-X-plan §4 X0.3). Run from the repository root, by
## `nimble regen`; it moves with the daemon (X0.5).

import results
import logos_sdk/codegen/kitgen
import ../tests/support/genfixtures_daemon

proc main() =
  writeFile(daemonConfigTypesPath, generatedDaemonConfigTypes().get)
  echo daemonConfigTypesPath
  writeFile(trustTypesPath, generatedTrustTypes().get)
  echo trustTypesPath
  writeFile(remoteTrustTypesPath, generatedRemoteTrustTypes().get)
  echo remoteTrustTypesPath
  writeFile(remoteExposureTypesPath, generatedRemoteExposureTypes().get)
  echo remoteExposureTypesPath
  writeFile(packagePinsTypesPath, generatedPackagePinsTypes().get)
  echo packagePinsTypesPath
  writeFile(evstoreTypesPath, generatedEvstoreTypes().get)
  echo evstoreTypesPath
  writeFile(ctlTypesPath, generatedCtlTypes().get)
  echo ctlTypesPath
  writeFile(logosctlTypesPath, generatedLogosctlTypes().get)
  echo logosctlTypesPath
  writeFile(logosctlKitPath, generatedLogosctlKit().get)
  echo logosctlKitPath
  writeFile(cliTypesPath, generatedCliTypes().get)
  echo cliTypesPath
  writeFile(lcnCallTypesPath, generatedLcnCallTypes().get)
  echo lcnCallTypesPath
  writeFile(lcnCallConfigTypesPath, generatedLcnCallConfigTypes().get)
  echo lcnCallConfigTypesPath
  writeFile(lcnCallKitPath, generatedLcnCallKit().get)
  echo lcnCallKitPath
  for kind in ExportListKind:
    writeFile(lcnCallExportsPath(kind), generatedLcnCallExports(kind).get)
    echo lcnCallExportsPath(kind)
  writeFile(localStoreTypesPath, generatedLocalStoreTypes().get)
  echo localStoreTypesPath
  writeFile(localStoreConfigTypesPath, generatedLocalStoreConfigTypes().get)
  echo localStoreConfigTypesPath
  writeFile(localStoreKitPath, generatedLocalStoreKit().get)
  echo localStoreKitPath
  for kind in ExportListKind:
    writeFile(localStoreExportsPath(kind), generatedLocalStoreExports(kind).get)
    echo localStoreExportsPath(kind)
  writeFile(uiBridgeTypesPath, generatedUiBridgeTypes().get)
  echo uiBridgeTypesPath
  writeFile(basecampBridgeTypesPath, generatedBasecampBridgeTypes().get)
  echo basecampBridgeTypesPath
  writeFile(basecampBridgeConfigTypesPath, generatedBasecampBridgeConfigTypes().get)
  echo basecampBridgeConfigTypesPath
  writeFile(basecampBridgeKitPath, generatedBasecampBridgeKit().get)
  echo basecampBridgeKitPath
  for kind in ExportListKind:
    writeFile(basecampBridgeExportsPath(kind), generatedBasecampBridgeExports(kind).get)
    echo basecampBridgeExportsPath(kind)
  writeFile(uiViewTypesPath, generatedUiViewTypes().get)
  echo uiViewTypesPath
  writeFile(basecampViewTypesPath, generatedBasecampViewTypes().get)
  echo basecampViewTypesPath
  writeFile(basecampViewConfigTypesPath, generatedBasecampViewConfigTypes().get)
  echo basecampViewConfigTypesPath
  writeFile(basecampViewKitPath, generatedBasecampViewKit().get)
  echo basecampViewKitPath
  for kind in ExportListKind:
    writeFile(basecampViewExportsPath(kind), generatedBasecampViewExports(kind).get)
    echo basecampViewExportsPath(kind)

main()
