## What the two suites of a UI app's cases share, `test_logosd_pkg_ui` and
## `test_logosd_pkg_ui_pairs`, included after `pkgselcase` in their
## `when defined(posix) or defined(windows)` block: the modules both use, a UI
## app's packages and catalog, and the view host.

import ../../logos_daemon/ui_views/[pairs, ui_view_types, uiresource, wire]
import logos_core/transport/io/sock
import ./viewbuild
when defined(posix):
  from std/posix import nil

let
  uiMeta = encodeCbor(
    cborMap(
      (cbor("schema"), cbor(UiAppMetaSchema)),
      (cbor("display_name"), cbor("UI Meter")),
      (cbor("backend_module"), cbor("meter_module")),
      (cbor("main_qml"), cbor("Main.qml")),
      (cbor("app_id"), cbor("logos.uimeter")),
    )
  )
  uiMeter100 = buildModuleLgx(
    "logos.uimeter",
    "1.0.0",
    "meter_module",
    "meter",
    meterBytes,
    meterRoot,
    "org1",
    orgKey1,
    extra = @[
      (UiAppMetaId, "data", "ui/basecamp-app.cbor", uiMeta),
      ("qml-main", "resource", "ui/qml/Main.qml", bytesOf("import QtQuick\nItem {}\n")),
    ],
  )
  uiPlug100 = buildModuleLgx(
    "logos.uiplug",
    "1.0.0",
    "watch_module",
    "watch",
    watchBytes,
    watchRoot,
    "org1",
    orgKey1,
    extra = @[
      (
        UiAppMetaId,
        "data",
        "ui/basecamp-app.cbor",
        encodeCbor(
          cborMap(
            (cbor("schema"), cbor(UiAppMetaSchema)),
            (cbor("backend_module"), cbor("watch_module")),
          )
        ),
      ),
      (
        "qml-dir",
        "resource",
        "ui/qml/qmldir",
        bytesOf("module UiPlug\nplugin uiplug\n"),
      ),
    ],
  )
  uiObjects =
    baseObjects & @[("uimeter-1.0.0", uiMeter100), ("uiplug-1.0.0", uiPlug100)]
  uiCatalog = catalogBytes(
    [
      entryOf("logos.meter", "1.0.0", locator = "fetch-fake/state/meter-1.0.0"),
      entryOf("logos.uimeter", "1.0.0", locator = "fetch-fake/state/uimeter-1.0.0"),
      entryOf("logos.uiplug", "1.0.0", locator = "fetch-fake/state/uiplug-1.0.0"),
    ]
  )
  viewArt = viewArtifact()
