## libbasecamp_bridge for `test_ui_bridge` (Basecamp Migration Phase 0B;
## BC-C1, BC-C2, BC-C10): built once per test process via `buildKitLibraryIn`
## with its own `NimMain` prefix and export list.

import std/os
import logos_sdk_common/crypto/blake3
import logos_sdk/testing/kitbuild
import ../../logos_daemon/daemon_config_types
import ./daemontree

export kitbuild

var built: string

const hooks: seq[string] =
  when defined(lcnTestHooks):
    @["lcnTestHooks"]
  else:
    @[]

proc bridgeLibrary*(): string =
  if built.len > 0:
    return built
  let given = getEnv("LCN_BRIDGE_LIBRARY")
  built =
    if given.len > 0 and fileExists(given):
      absolutePath(given)
    else:
      buildKitLibraryIn(
        KitTree(
          sources: @[daemonSrcDir],
          generated: @[daemonSrcDir / "logos_daemon" / "ui_bridge"],
          build: daemonDir / "build" / "bridge-lib",
        ),
        "basecamp_bridge.nim",
        "basecamp_bridge",
        exports = "basecamp_bridge",
        defines = hooks,
      )
  built

proc bridgeArtifact*(path = bridgeLibrary()): LcnAppArtifact =
  var h: Blake3Hasher
  h.init()
  let bytes =
    try:
      readFile(path)
    except IOError as e:
      raiseAssert path & ": " & e.msg
  h.update(bytes.toOpenArrayByte(0, bytes.high))
  LcnAppArtifact(id: "basecamp_bridge", local_path: path, hash: @(h.finish()))
