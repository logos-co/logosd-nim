## The daemon's source tree, for the daemon's suites that scan it or build from it (stepW2-X-plan
## §4 X0.3, X0.5, X0.8) [G690]: the directory that holds `logos_daemon/` and the daemon's
## programs. In the daemon's own repository that is the root (option (c), no `srcDir`).

import std/[os, strutils]
import logos_sdk_common/testing/testdirs

const
  daemonDir* = currentSourcePath().parentDir.parentDir.parentDir
    ## The daemon's repository root. Holds `docs/`, `logos_daemon/`, the programs, and `build/`.
  daemonSrcDir* = block:
    ## The directory that holds `logos_daemon/` and the programs (the repository root).
    doAssert fileExists(hostPath(daemonDir / "logosd.nim")),
      "no logosd.nim in " & daemonDir
    daemonDir

proc daemonSources*(): seq[string] =
  ## Every file of the daemon's sources, as `walkDirRec` gives it: `logos_daemon/` and the
  ## programs beside it. Not all of `daemonSrcDir`, which in the daemon's own repository is
  ## its root, with its suites and builds.
  for f in walkDirRec(daemonSrcDir / "logos_daemon"):
    result.add f
  for kind, f in walkDir(daemonSrcDir):
    if kind == pcFile and f.endsWith(".nim"):
      result.add f
  doAssert result.len > 0, "no daemon sources in " & daemonSrcDir
