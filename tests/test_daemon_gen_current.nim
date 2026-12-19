## lcn-gen's output for the daemon's own formats [D29]: logosd's and the CLI's committed modules
## are current. Core's are in test_gen_current.nim (stepW2-X-plan §4 X0.3).

import std/strutils
import results, unittest2
import logos_sdk_common/pins
from logos_sdk/codegen/kitgen import ExportListKind
import ./support/genfixtures_daemon

suite "daemon.nim-types: the daemon's generated modules (D29)":
  test "the committed lcn-gen output is current (run `nimble regen` if not)":
    check generatedDaemonConfigTypes().get == readFile(daemonConfigTypesPath)
    check generatedTrustTypes().get == readFile(trustTypesPath)
    check generatedRemoteTrustTypes().get == readFile(remoteTrustTypesPath)
    check generatedRemoteExposureTypes().get == readFile(remoteExposureTypesPath)
    check generatedPackagePinsTypes().get == readFile(packagePinsTypesPath)
    check generatedModuleInstallTypes().get == readFile(moduleInstallTypesPath)
    check generatedHostGroupsTypes().get == readFile(hostGroupsTypesPath)
    check generatedViewPairsTypes().get == readFile(viewPairsTypesPath)
    check generatedEvstoreTypes().get == readFile(evstoreTypesPath)
    check generatedCtlTypes().get == readFile(ctlTypesPath)
    check generatedLogosctlTypes().get == readFile(logosctlTypesPath)
    check generatedLogosctlKit().get == readFile(logosctlKitPath)
    check generatedCliTypes().get == readFile(cliTypesPath)
    check generatedLcnCallTypes().get == readFile(lcnCallTypesPath)
    check generatedLcnCallConfigTypes().get == readFile(lcnCallConfigTypesPath)
    check generatedLcnCallKit().get == readFile(lcnCallKitPath)
    for kind in ExportListKind:
      checkpoint lcnCallExportsPath(kind)
      check generatedLcnCallExports(kind).get == readFile(lcnCallExportsPath(kind))
    check generatedLocalStoreTypes().get == readFile(localStoreTypesPath)
    check generatedLocalStoreConfigTypes().get == readFile(localStoreConfigTypesPath)
    check generatedLocalStoreKit().get == readFile(localStoreKitPath)
    for kind in ExportListKind:
      checkpoint localStoreExportsPath(kind)
      check generatedLocalStoreExports(kind).get == readFile(
        localStoreExportsPath(kind)
      )
    check generatedUiViewTypes().get == readFile(uiViewTypesPath)
    check generatedBasecampViewTypes().get == readFile(basecampViewTypesPath)
    check generatedViewSettingsTypes().get == readFile(viewSettingsTypesPath)
    check generatedBasecampViewKit().get == readFile(basecampViewKitPath)
    for kind in ExportListKind:
      checkpoint basecampViewExportsPath(kind)
      check generatedBasecampViewExports(kind).get ==
        readFile(basecampViewExportsPath(kind))

  test "every generated module carries the provisional stamp of the pinned spec":
    let stamp = "PROVISIONAL (spec " & SpecRevision[0 .. 7] & ")"
    for path in [
      daemonConfigTypesPath, trustTypesPath, remoteTrustTypesPath,
      remoteExposureTypesPath, packagePinsTypesPath, moduleInstallTypesPath,
      hostGroupsTypesPath, viewPairsTypesPath, evstoreTypesPath, ctlTypesPath,
      logosctlTypesPath, logosctlKitPath, cliTypesPath, lcnCallTypesPath,
      lcnCallConfigTypesPath, lcnCallKitPath, localStoreTypesPath,
      localStoreConfigTypesPath, localStoreKitPath, uiViewTypesPath,
      basecampViewTypesPath, viewSettingsTypesPath, basecampViewKitPath,
    ]:
      checkpoint path
      check stamp in readFile(path)
