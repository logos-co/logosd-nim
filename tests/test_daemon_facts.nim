## G569's pins on the daemon's side (DECISIONS G569, G685; stepW2-X-plan §11 step 3, X0.9; Fable's
## check of X0.9-tools §4): the declaration facts of logosd's five system records as compose builds
## them, the bytes a retained logosd store compares at each start. Core's `test_system_facts` pins
## how core encodes them and the inputs core owns.
##
## - **The records:** the orchestrator, `logosctl` and the Capability Authority are
##   `direct_static`, so their `factBytes` are pinned (RUNTIME l.1319-1322). `lcn_call` and
##   `package_manager` are `hosted_dynamic` and listed in `artifact_adoption`, so their
##   `adoptionBytes` are (G505).
## - **The configurations:** from compose (`compose.nim`), the choices that feed a fact are the
##   policy's kind (with `capability-authority` the authority is composed), whether an `lcn_call`
##   artifact is known (`cli.artifact`, else the companion library), whether there is a
##   `package_manager` section, and that section's `state`, the one operator value inside a
##   system record's facts. The table is pinned under `capability-authority` with both dynamic
##   instances composed; allow-all gives the same four other records. Every other setting is
##   provisioned or kept beside the record, never a fact, and the last cases show that.
##
## The table is `tests/facts/daemon.tsv`, written only by this suite's `--write`
## (`factpins`).

import std/[os, strutils]
import unittest2
import results
import logos_sdk_common/cbor
from logos_sdk_common/abi/host import AppConfigFormat
import ../logos_daemon/[compose, session, trustfile]
import logos_core/package/trustdoc
from logos_core/runtime/host_config import parseHostConfig
import logos_core/runtime/[records, store]
import logos_core/testing/factpins

when defined(windows):
  from ../logos_daemon/winutil import winProtectPath

const
  TablePath = currentSourcePath().parentDir / "facts" / "daemon.tsv"
  Command = "nim c -r tests/test_daemon_facts.nim --write"
  Title = [
    "G569's pins on the daemon's side (DECISIONS G569, G685): logosd's five system records'",
    "declaration facts as compose builds them. Written only by `" & Command & "`;",
    "rewriting it is a decision, whose commit says what happens to retained sessions and cites G569.",
  ]
  Zero32 = "h'" & repeat("00", 32) & "'"
  Ones32 = "h'" & repeat("11", 32) & "'"
  CaPolicy = """{"kind": "capability-authority", "source": "test", "rules": []}"""
  AllowAll = """{"kind": "allow-all"}"""
when defined(windows):
  const
    StorePath = "C:/opt/storesvc/storesvc.dll"
    CliPath = "C:/opt/lib/lcn_call.dll"
    CliPath2 = "C:/srv/lib/lcn_call.dll"
    PmPath = "C:/opt/pm/logos_package_manager.dll"
    PmPath2 = "C:/srv/pm/logos_package_manager.dll"
    SessionDir = "C:/tmp/lcn-daemon-facts"
      ## never created: compose and the host configuration only read the session's paths
else:
  const
    StorePath = "/opt/storesvc/libstoresvc.so"
    CliPath = "/opt/lib/liblcn_call.so"
    CliPath2 = "/srv/lib/liblcn_call.so"
    PmPath = "/opt/pm/liblogos_package_manager.so"
    PmPath2 = "/srv/pm/liblogos_package_manager.so"
    SessionDir = "/tmp/lcn-daemon-facts"
      ## never created: compose and the host configuration only read the session's paths

const
  StoreModule =
    "{\"instance\": \"st\", \"module\": \"storesvc\", \"implementation\": {\"strategy\": " &
    "\"hosted_dynamic\", \"placement\": \"process\", \"artifact\": {\"id\": \"storesvc\", " &
    "\"local_path\": \"" & StorePath & "\", \"hash\": " & Zero32 &
    ", \"hash_suite\": \"logos.hash-suite.blake3-256\"}}}"

  # [G685] The pinned records, in the table's order, and the bytes each one compares.
  Pinned = [
    (OrchestratorInstance, fkFacts),
    (CtlInstance, fkFacts),
    (AuthorityInstance, fkFacts),
    (CliInstance, fkAdoption),
    (PmInstance, fkAdoption),
  ]

func artifact(id, path: string, hash = Zero32): string =
  "{\"id\": \"" & id & "\", \"local_path\": \"" & path & "\", \"hash\": " & hash &
    ", \"hash_suite\": \"logos.hash-suite.blake3-256\"}"

type Setting = object ## One daemon-config: the pinned one by default.
  policy: string = CaPolicy
  state: string = "pm"
  cliArtifact: string = artifact("lcn_call", CliPath)
  cliExtra: string
  pmArtifact: string = artifact("logos_package_manager", PmPath)
  catalog: string =
    """{"storage": "main", "object": h'636174616c6f67', "digest": """ & Zero32 & "}"
  runtimeExtra: string
  modules: seq[string] = @[StoreModule]
  extra: string
  session: string = SessionDir

proc text(s: Setting): string =
  let hostExe = getAppFilename().replace("\\", "/")
  "{\"format\": \"logos-core-nim.daemon-config.v1\", \"runtime\": {\"runtime_instance_id\": " &
    "\"rt-1\", \"module_host\": \"" & hostExe & "\"" & s.runtimeExtra & "}, \"policy\": " &
    s.policy & ", \"modules\": [" & s.modules.join(", ") & "], \"cli\": {\"artifact\": " &
    s.cliArtifact & s.cliExtra & "}, \"package_manager\": {\"state\": \"" & s.state &
    "\", \"artifact\": " & s.pmArtifact &
    ", \"storage\": [{\"binding\": \"main\", \"instance\": \"st\"}], \"catalog\": " &
    s.catalog & "}" & s.extra & "}"

func trustFor(s: Setting): TrustFileState =
  ## allow-all needs the development switch; the floor otherwise.
  if s.policy == AllowAll:
    TrustFileState(file: LcnPackageTrust(revision: 2, development: true))
  else:
    TrustFileState(file: floorTrust())

proc prepared(s: Setting): Result[Prepared, string] =
  let bytes = encodeCbor(?parseDiag(text(s)))
  prepareDaemon(Session(dir: s.session), bytes, trustFor(s))

proc systemPins(s: Setting): Result[seq[FactPin], string] =
  ## [G685] The pinned records this configuration composes, as the host configuration accepts
  ## them (`parseHostConfig` over compose's bytes, as logosd's start does).
  let p = ?prepared(s)
  let hc = parseHostConfig(AppConfigFormat, p.composition.bytes).valueOr:
    return err(error.message)
  var pins: seq[FactPin]
  for (instance, kind) in Pinned:
    for m in hc.modules:
      if m.instance == instance:
        let bytes =
          if kind == fkFacts:
            factBytes(m.record)
          else:
            adoptionBytes(m.record)
        pins.add(FactPin(name: "daemon." & instance, kind: kind, bytes: bytes))
  ok(pins)

proc pinned(): seq[FactPin] =
  systemPins(Setting()).expect("the pinned configuration")

when defined(windows):
  # `module_host` is this program here, and the host configuration refuses one
  # that others may write: a checkout on another drive inherits just that, so
  # the suite's own program is protected as core's `childbuild` does its children.
  winProtectPath(getAppFilename()).expect("the suite's program protected")

when defined(posix) or defined(windows):
  if writeRequested():
    # [G685] Before any suite: unittest2 would take the flag for a test-name filter.
    writeTable(TablePath, Title, pinned())
    echo "wrote ", TablePath
    quit 0

template posixTest(name: string, body: untyped) =
  test name:
    when defined(posix) or defined(windows):
      body
    else:
      skip()

suite "G569's pins on the daemon's side [IMPL-DECISION G569] [IMPL-DECISION G685]":
  posixTest "the table holds exactly the five system records' facts":
    let pins = pinned()
    check pins.len == Pinned.len
    let found = problems(readFile(TablePath), Title, pins, Command)
    for p in found:
      checkpoint(p)
    check found.len == 0

  posixTest "three static records, whose facts are pinned, and two adopted ones, whose adoption bytes are":
    let p = prepared(Setting()).expect("the pinned configuration")
    let hc = parseHostConfig(AppConfigFormat, p.composition.bytes).expect("accepted")
    for (instance, kind) in Pinned:
      var found = 0
      for m in hc.modules:
        if m.instance == instance:
          inc found
          check (m.record.strategy == stDirectStatic) == (kind == fkFacts)
      check found == 1
    check p.composition.appConfig.artifact_adoption ==
      Opt.some(@[CliInstance, PmInstance])

  posixTest "allow-all composes the same four other records, and no authority":
    let all = pinned()
    var expected: seq[FactPin]
    for p in all:
      if p.name != "daemon." & AuthorityInstance:
        expected.add(p)
    check systemPins(Setting(policy: AllowAll)).expect("allow-all") == expected

  posixTest "package_manager.state is the one operator value in a system record's facts":
    let base = pinned()
    let other = systemPins(Setting(state: "pm_other")).expect("another state")
    check other.len == base.len
    for i in 0 ..< min(base.len, other.len):
      if base[i].name == "daemon." & PmInstance:
        check difference(base[i].bytes, other[i].bytes) ==
          "state_assignment: \"pm\" -> \"pm_other\""
      else:
        check other[i] == base[i]

  posixTest "no other setting changes a system record's facts":
    let base = pinned()
    let settings = [
      ("cli settings", Setting(cliExtra: ", \"workers\": 2, \"streams\": 3")),
      (
        "another lcn_call library",
        Setting(cliArtifact: artifact("lcn_call", CliPath2, Ones32)),
      ),
      (
        "another Package Manager library",
        Setting(pmArtifact: artifact("logos_package_manager", PmPath2, Ones32)),
      ),
      (
        "another catalog",
        Setting(
          catalog:
            """{"storage": "main", "object": h'6f74686572', "digest": """ & Ones32 & "}"
        ),
      ),
      ("runtime deadlines", Setting(runtimeExtra: ", \"startup_deadline_ms\": 7000")),
      (
        "the authority's settings",
        Setting(
          policy:
            """{"kind": "capability-authority", "source": "other", "rules": [], """ &
            """"evaluation_deadline_ms": 900, "recovery": true}"""
        ),
      ),
      (
        "the orchestrator's value",
        Setting(extra: ", \"orchestration\": {\"start\": [\"st\"]}"),
      ),
      (
        "another operator module",
        Setting(modules: @[StoreModule, StoreModule.replace("\"st\"", "\"st2\"")]),
      ),
      ("another session directory", Setting(session: SessionDir & "-2")),
    ]
    for (what, s) in settings:
      checkpoint(what)
      check systemPins(s).expect(what) == base
