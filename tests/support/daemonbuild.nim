## logosd and logosctl for `test_logosd` (Tier 4b step 4b-6; plan §4.4):
## built once per test process with the suite's memory manager, mode and
## sanitizer (`childbuild.buildChild`). logosd is a test build
## (`-d:lcnTestHooks`: the Loader-loss and delay cases select its hooks);
## logosctl has no hooks, and a link to that logosd beside it is the one its
## `daemon start` runs (G560), as the flake's logosctl package has.
## `LCN_LOGOSD` and `LCN_LOGOSCTL` may name prebuilt binaries (`logosd-smoke`
## only).
##
## The key holder has two builds [IMPL] (G410's test hook):
## - `keyholderProgram`, with no hooks: the holder logosd starts in
##   `test_remote_tls` and `test_remote_lifecycle`, and every holder
##   `test_remote_signing` starts itself but one;
## - `keyholderHookedProgram`, with `-d:lcnTestHooks`: only the holder
##   `test_remote_signing`'s key-holder mode case starts with
##   `LCN_TEST_HOLDER_LIMIT_FROZEN=1`, for its exact burst.

import std/os
import logos_core/testing/childbuild

when defined(posix):
  import std/posix
elif defined(windows):
  import ../../logos_daemon/winutil

var builtD, builtCtl, linkedCtl, builtHolder, builtHookedHolder, builtReader: string

proc logosdProgram*(): string =
  if builtD.len > 0:
    return builtD
  let given = getEnv("LCN_LOGOSD")
  builtD =
    if given.len > 0 and fileExists(given):
      absolutePath(given)
    else:
      buildChild("logosd.nim", "logosd", "logosd", @["lcnTestHooks"])
  builtD

proc linkLogosd(ctl: string): string =
  ## [G560] `logosd` beside `ctl`, a link (or copy on Windows, where standard
  ## accounts may lack symlink privilege) to this suite's logosd, replaced
  ## atomically: suites of other modes build their own directories.
  when defined(posix):
    let link = ctl.parentDir / "logosd"
    let fresh = link & ".tmp-" & $getCurrentProcessId()
    discard unlink(cstring(fresh))
    doAssert symlink(cstring(logosdProgram()), cstring(fresh)) == 0,
      "linking logosd: " & osErrorMsg(osLastError())
    moveFile(fresh, link) # rename(2): the link itself, replacing the old one
  elif defined(windows):
    let dst = ctl.parentDir / "logosd.exe"
    let fresh = dst & ".tmp-" & $getCurrentProcessId()
    copyFile(logosdProgram(), fresh)
    winProtectPath(fresh).expect("a protected copy") # as `buildChild` protects its own
    moveFile(fresh, dst)
  ctl

# [IMPL] On Windows logosctl keeps no stack trace, whose bookkeeping at every call goes
# through MinGW's emulated thread-local storage there: a start, most of which is reading
# the contracts, takes 0.6 s without it and 2.3 s with it, and a suite makes hundreds.
# Assertions and run-time checks are as in the other builds.
const LogosctlSwitches: seq[string] =
  when defined(windows):
    @["--stackTrace:off", "--lineTrace:off"]
  else:
    @[]

proc givenLogosctl(): string =
  ## The prebuilt one `LCN_LOGOSCTL` names, or "".
  let given = getEnv("LCN_LOGOSCTL")
  if given.len > 0 and fileExists(given):
    absolutePath(given)
  else:
    ""

proc logosctlAlone*(): string =
  ## [IMPL] logosctl for a suite that has no use for a logosd: building one only to put
  ## it beside logosctl was over a quarter of test_ctl_options' time under refc.
  if builtCtl.len == 0:
    builtCtl = givenLogosctl()
    if builtCtl.len == 0:
      builtCtl =
        buildChild("logosctl.nim", "logosctl", "logosctl", extra = LogosctlSwitches)
  builtCtl

proc logosctlProgram*(): string =
  if linkedCtl.len == 0:
    linkedCtl = logosctlAlone()
    if givenLogosctl().len == 0:
      linkedCtl = linkLogosd(linkedCtl)
  linkedCtl

proc ownRulesReaderProgram*(): string =
  ## [G1429] `own-rules-reader`, no hooks. `LCN_OWN_RULES_READER` may name a built one.
  if builtReader.len == 0:
    let given = getEnv("LCN_OWN_RULES_READER")
    builtReader =
      if given.len > 0 and fileExists(given):
        absolutePath(given)
      else:
        buildChild("own_rules_reader.nim", "own-rules-reader", "own-rules-reader")
  builtReader

proc keyholderProgram*(): string =
  ## [G410, Tier 5 step 5-7a-1] `logos_keyholder`, a program logosd starts:
  ## no hooks, as packaged (`test_remote_tls`, `test_remote_lifecycle`, and
  ## `test_remote_signing`'s holders but the burst's).
  if builtHolder.len == 0:
    builtHolder =
      buildChild("logos_keyholder.nim", "logos_keyholder", "logos_keyholder")
  builtHolder

proc keyholderHookedProgram*(): string =
  ## [G410] `logos_keyholder` with its test hook (the frozen limit clock,
  ## `logos_daemon/keyholder.nim`), in a build directory of its own: only for the
  ## holder `test_remote_signing`'s key-holder mode case starts with
  ## `LCN_TEST_HOLDER_LIMIT_FROZEN=1`.
  if builtHookedHolder.len == 0:
    builtHookedHolder = buildChild(
      "logos_keyholder.nim",
      "logos_keyholder",
      "logos_keyholder-hooks",
      @["lcnTestHooks"],
    )
  builtHookedHolder
