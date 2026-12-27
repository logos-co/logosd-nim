# Package

version = "0.7.0"
author = "Logos Core Team"
description = "The Logos Core daemon and its shell: logosd, logosctl and the key holder"
license = "MIT OR Apache-2.0"
# [IMPL] No repository installs the daemon (stepW2-X-plan §3.3): the list is for uniformity. No
# srcDir (option (c)): the sources sit at the root, so the list names the package and the
# programs.
installDirs = @["logos_daemon"]
installFiles = @[
  "logosd.nim", "logosctl.nim", "lcn_call.nim", "basecamp_view.nim",
  "lcn_local_store.nim", "logos_keyholder.nim", "own_rules_reader.nim",
]
# The Module Host lands beside logosd, where its default lookup finds it, and so does the
# key holder (DECISIONS G410), which `remote.key_holder` names; core's remote program
# (DECISIONS G411) too.
bin = @["logosd", "logosctl", "logos_keyholder"]

when (NimbleMajor, NimbleMinor) < (0, 26):
  {.error: "logos_daemon needs Nimble >= 0.26".}

# Dependencies (DECISIONS G341, G433, G434, G950)
#
# The SDK and core by their addresses, one minor version each (stepW2-X-plan §3.3, §6; G434, G457),
# and Nim by its range, as the SDK's; lint-packaging checks that core's lock lies inside them.
#
# [G950] Every third-party package the daemon's lock holds is required exactly, as core requires it
# (logos_core.nimble), and before the SDK and core, although the daemon's own sources import only
# results. Nimble caches each download under the version range of the first requirement that names
# it. When its discovery follows a range first (the SDK's chronos range, then chronos's own `>=`
# ranges), the lock it writes records the newest tag's commit in that range under the pinned
# version, and tools/ci/lock_check.py fails by the order Nimble happened to take (CI run
# 47349634081: bearssl 0.2.13 at v0.3.1's commit, httputils 0.5.1 at v0.6.0's). Named exactly here
# first, as core names them, no range comes first. results and unittest2 are pinned too, although
# their newest tags are the versions pinned today, so that the next tag of either cannot bring it
# back; nothing the daemon installs imports unittest2. zlib and boringssl are not named: only core
# requires them, and exactly.

requires "nim >= 2.2.14 & < 2.3.0"
requires "results == 0.5.1"
requires "unittest2 == 0.3.0"
requires "stew == 0.5.2"
requires "httputils == 0.5.1"
requires "bearssl == 0.2.13"
requires "chronos == 4.4.1"
requires "https://github.com/logos-co/logos-sdk-common >= 0.2.0 & < 0.3.0"
requires "https://github.com/logos-co/logos-sdk-nim >= 0.3.0 & < 0.4.0"
# [IMPL; D32; Q-A; G1247] Core v0.7.0+ with shared-module-host overlay and G1248 helpers.
requires "https://github.com/logos-co/logos-core-nim >= 0.7.0 & < 0.8.0"

import std/[algorithm, os, strutils]

proc shardOf(spec: string): (int, int) =
  if spec.len == 0:
    return (1, 1)
  let parts = spec.split('/')
  var k, n = 0
  if parts.len == 2:
    try:
      k = parseInt(parts[0])
      n = parseInt(parts[1])
    except ValueError:
      discard
  if n < 1 or k < 1 or k > n:
    echo "LCN_SHARD must be k/n with 1 <= k <= n, got '" & spec & "'"
    quit(QuitFailure)
  (k, n)

proc suiteMinutes(suite: string): float =
  ## [IMPL] What `suite` takes on this system in CI, its build included, by
  ## tools/ci/suite-minutes.txt; 5 for one the file lacks.
  const column =
    when defined(windows):
      3
    elif defined(macosx):
      2
    else:
      1
  for line in readFile("tools/ci/suite-minutes.txt").splitLines:
    let fields = line.splitWhitespace
    if fields.len == 4 and fields[0] == suite:
      return parseFloat(fields[column])
  5.0

proc cutShards(
    suites: seq[string], n: int
): seq[tuple[minutes: float, suites: seq[string]]] =
  ## [IMPL] `suites` in `n` shards, as nix/ci-layout.nix cuts CI's groups: the longest first,
  ## each to the shard with the least so far. Every shard works the same cut out, so each suite
  ## is in exactly one; a missing or stale time only makes it less even.
  var longest: seq[(float, string)]
  for suite in suites:
    longest.add (-suiteMinutes(suite), suite)
  longest.sort()
  result.setLen(n)
  var placed = 0
  for (minutes, suite) in longest:
    var least = 0
    for i in 1 ..< n:
      if result[i].minutes < result[least].minutes:
        least = i
    result[least].minutes -= minutes
    result[least].suites.add suite
    inc placed
  doAssert placed == suites.len
  for shard in result.mitems:
    shard.suites.sort()

proc checkInstalls() =
  # [DECISIONS G436] Nimble 0.26.2 checks none of nimble.lock's checksums (draft #191), so every
  # install nimble.paths names is first compared with the lock's.
  exec "nim r --hints:off tools/check_installs.nim"

before build:
  if dirExists(thisDir() / "nimbledeps") and
      fileExists(thisDir() / "tools" / "check_installs.nim"):
    checkInstalls()

proc runSuites(flags, outDir: string, sanitizer = false) =
  ## Every suite of the shard runs, whatever failed before it, and the task ends with the list of
  ## those that did: one failing suite hides no other (a suite that does not compile included).
  checkInstalls()
  var suites: seq[string]
  for file in listFiles("tests"):
    let name = file.extractFilename
    if name.startsWith("test_") and name.endsWith(".nim"):
      suites.add name.changeFileExt("")
  let (k, n) = shardOf(getEnv("LCN_SHARD"))
  let shard = cutShards(suites, n)[k - 1]
  if n > 1:
    echo "Shard " & $k & "/" & $n & ", " & $shard.suites.len & " of " & $suites.len &
      " suites, about " & $int(shard.minutes) & " minutes: " & shard.suites.join(", ")
  var ran = 0
  var failed: seq[string]
  for suite in shard.suites:
    let command =
      "nim c -r " & flags & " --outdir:build/tests/" & outDir & " tests/" & suite &
      ".nim"
    inc ran
    try:
      if sanitizer:
        exec "bash tools/sanitizer/reports.sh run --suite " & suite &
          " --dir build/tests/" & outDir & "/sanitizer-reports/" & suite & " -- " &
          command
      else:
        exec command
    except OSError: # what `exec` raises for a non-zero exit
      failed.add suite
  if failed.len > 0:
    echo $failed.len & " of " & $ran & " suites failed: " & failed.join(", ")
    quit(QuitFailure)
  echo "All " & $ran & " suites passed"

task test, "Run every daemon test suite under --mm:orc":
  runSuites("--mm:orc", "orc")

task test_release, "Run every daemon test suite under --mm:orc -d:release":
  runSuites("--mm:orc -d:release", "orc-release")

task test_refc, "Run every daemon test suite under --mm:refc":
  runSuites("--mm:refc", "refc")

task test_asan, "Run every daemon test suite under AddressSanitizer and UBSan":
  runSuites("--mm:orc -d:asan", "asan", sanitizer = true)

task test_tsan, "Run every daemon test suite under ThreadSanitizer":
  runSuites("--mm:orc -d:tsan", "tsan", sanitizer = true)

task test_msan, "Run every daemon test suite under MemorySanitizer (clang on Linux)":
  runSuites("--mm:orc -d:msan", "msan", sanitizer = true)

task build_lcn_call, "Build liblcn_call under build/lib/ (stepW2-X-plan §3.3)":
  checkInstalls()
  let dir = "build/lib/orc" & (if defined(release): "-release" else: "")
  mkDir(dir)
  let lib =
    when defined(windows):
      "lcn_call.dll"
    elif defined(macosx):
      "liblcn_call.dylib"
    else:
      "liblcn_call.so"
  let srcRoot = if fileExists("lcn_call.nim"): "." else: "src"
  let linkFlags =
    when defined(windows):
      ""
    elif defined(macosx):
      " --passL:-Wl,-exported_symbols_list," & srcRoot &
        "/logos_daemon/cli/lcn_call_kit.exports --passL:-Wl,-install_name,@rpath/" & lib
    else:
      " --passL:-Wl,--version-script=" & srcRoot & "/logos_daemon/cli/lcn_call_kit.map"
  exec "nim c --hints:off --mm:orc -d:noSignalHandler --app:lib" &
    " --nimMainPrefix:liblcn_call" & (if defined(release): " -d:release" else: "") &
    linkFlags & " --nimcache:" & dir & "/nimcache-lcn_call -o:" & dir & "/" & lib & " " &
    srcRoot & "/lcn_call.nim"

task build_lcn_local_store, "Build liblcn_local_store under build/lib/":
  checkInstalls()
  let dir = "build/lib/orc" & (if defined(release): "-release" else: "")
  mkDir(dir)
  let lib =
    when defined(windows):
      "lcn_local_store.dll"
    elif defined(macosx):
      "liblcn_local_store.dylib"
    else:
      "liblcn_local_store.so"
  let srcRoot = if fileExists("lcn_local_store.nim"): "." else: "src"
  let linkFlags =
    when defined(windows):
      ""
    elif defined(macosx):
      " --passL:-Wl,-exported_symbols_list," & srcRoot &
        "/logos_daemon/local_store/lcn_local_store_kit.exports --passL:-Wl,-install_name,@rpath/" &
        lib
    else:
      " --passL:-Wl,--version-script=" & srcRoot &
        "/logos_daemon/local_store/lcn_local_store_kit.map"
  exec "nim c --hints:off --mm:orc -d:noSignalHandler --app:lib" &
    " --nimMainPrefix:liblcn_local_store" & (
    if defined(release): " -d:release" else: ""
  ) & linkFlags & " --nimcache:" & dir & "/nimcache-lcn_local_store -o:" & dir & "/" &
    lib & " " & srcRoot & "/lcn_local_store.nim"

task regen, "Rewrite the committed daemon lcn-gen outputs":
  exec "nim r --hints:off --outdir:build/tools tools/regen_daemon.nim"
