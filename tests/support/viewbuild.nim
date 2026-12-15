## libbasecamp_view for `test_ui_views` (DECISIONS G967 on): built once per test
## process via `buildKitLibraryIn` with its own `NimMain` prefix and export list.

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

proc viewLibrary*(): string =
  if built.len > 0:
    return built
  let given = getEnv("LCN_VIEW_LIBRARY")
  built =
    if given.len > 0 and fileExists(given):
      absolutePath(given)
    else:
      buildKitLibraryIn(
        KitTree(
          sources: @[daemonSrcDir],
          generated: @[daemonSrcDir / "logos_daemon" / "ui_views"],
          build: daemonDir / "build" / "view-lib",
        ),
        "basecamp_view.nim",
        "basecamp_view",
        exports = "basecamp_view",
        defines = hooks,
      )
  built

proc viewArtifact*(path = viewLibrary()): LcnAppArtifact =
  var h: Blake3Hasher
  h.init()
  let bytes =
    try:
      readFile(path)
    except IOError as e:
      raiseAssert path & ": " & e.msg
  h.update(bytes.toOpenArrayByte(0, bytes.high))
  LcnAppArtifact(id: "basecamp_view", local_path: path, hash: @(h.finish()))
