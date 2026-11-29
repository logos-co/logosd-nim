## The daemon's source tree, for the daemon's suites that scan it or build from it (stepW2-X-plan
## §4 X0.3, X0.5, X0.8) [G690]: the directory that holds `logos_daemon/` and the daemon's
## programs, found from this file's own location in either layout. In the monorepo that is
## `daemon/src`; in the daemon's own repository it is the root (option (c), no `srcDir`). Both
## are tried, as the SDK's `specdata` and `lcn_gen` try theirs (G459): the one place the
## daemon's suites probe a layout. The `src` arm goes after the lift.

import std/[os, strutils]
import logos_sdk/testing/testdirs

const
  daemonDir* = currentSourcePath().parentDir.parentDir.parentDir
    ## The daemon's directory: `daemon/` in the monorepo, the root of its own repository. It
    ## holds the daemon's `docs/` and its suites' `build/`.
  daemonSrcDir* = block:
    ## The directory that holds `logos_daemon/` and the programs, wherever the daemon is.
    var found = ""
    for dir in [daemonDir / "src", daemonDir]:
      if found.len == 0 and fileExists(hostPath(dir / "logosd.nim")):
        found = dir
    doAssert found.len > 0, "no logosd.nim in " & daemonDir & " or its src/"
    found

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
