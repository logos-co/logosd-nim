## A package's UI resource, read verified from the Package Manager's installed
## store (DECISIONS G977; Fable's basecamp-stage2-points §5.1, option (a)). PM
## l.1182-1183 leaves module-visible access to packaged resources to protected
## deployment configuration, to be documented (DEPLOYMENT.md §15); the Runtime
## handoff carries no artifact table (PM l.1186).
##
## - **The layout** is core's, as core documents it (`pm/store.nim`, G444;
##   `pm/installed.cddl`): `<state_dir>/install/index`, then per record
##   `r/<rid>/m/manifest.cbor`, `m/record.<g>` and `a/<path>`. `rid` is random,
##   so the reader goes through the index. Both files carry `format: 1`, and
##   core's closed decoders refuse any other.
## - **Core's decoders and core's commitment function**: `decodeIndex`,
##   `readRecordFiles` (the record file checked against its signed manifest) and
##   `Manifest.commitment`. No second parser.
## - **The chain:** the approved root (the pin's `expected_manifest_root`) equals
##   the commitment recomputed over `m/manifest.cbor`, under the pinned model,
##   profile and suite; the record's entry for the resource gives its hash, and
##   its kind is not `module-binary`; the file's bytes give that hash. After the
##   create, `checkCreated` compares the instance's handoff with the same root.
## - **Reading:** below the record's directory by descriptor, no link followed,
##   a regular file, a size bound, read once and parsed from that copy.
## - **logosd holds nothing in the store** and never takes its `lock`. The store
##   deletes a retired directory once its own holders are gone, so a removal
##   can take the files away mid-read: a failed read refuses the create.
## - **Native code** in a UI resource is refused (plan §2.5): a `resource`
##   artifact that is a shared library (ELF, Mach-O, PE) or named like one, or
##   a `qmldir` with a `plugin` line.

{.push raises: [], gcsafe.}

import std/[os, strutils]
import results
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_core/package/manifest
import logos_core/pm/[extract, installed, store]

export results

const
  UiAppMetaId* = "basecamp-app-meta" ## the artifact id `mkLogosUiLgxPackage` packs
  UiAppMetaSchema* = "lcn.basecamp_app_meta.v1"
  MaxUiAppMetaBytes* = 64 * 1024
  MaxUiResourceBytes = 64 * 1024 * 1024 ## a resource read for the native-code check
  CommitmentModel = "logos.commitment-model.2026-10"
  HashProfile = "logos.hash-profile.2026-08.choice-index"
  HashSuite = "logos.hash-suite.blake3-256"

type UiApp* = object
  ## What logosd takes from a UI package: the facts the pairing, the native-code
  ## refusal and the consent sheet need.
  package*, version*: string
  backendModule*: string
  displayName*: string
  mainQml*: string

func metaText(v: CborValue, key: string): Result[Opt[string], string] =
  let x = v.lookup(key)
  if x.isNone:
    return ok(Opt.none(string))
  let t = x.get.getText.valueOr:
    return err("the UI resource's " & key & " is not text")
  ok(Opt.some(t))

proc checkUiAppMeta*(
    bytes: openArray[byte], package, module: string
): Result[UiApp, string] =
  ## [G977; plan §2.2, F2] The UI resource names its backend module only as the
  ## module the create makes; its `app_id`, if present, equals the package's
  ## name byte for byte.
  let v = decodeCbor(bytes).valueOr:
    return err("the UI resource is not one Logos deterministic-CBOR value")
  if v.kind != ckMap:
    return err("the UI resource is not a map")
  let schema = ?metaText(v, "schema")
  if schema != Opt.some(UiAppMetaSchema):
    return err("the UI resource is not " & UiAppMetaSchema)
  let backend = ?metaText(v, "backend_module")
  if backend.isNone:
    return err("the UI resource names no backend_module")
  if backend.get != module:
    return err(
      "the UI resource names backend module " & backend.get & ", not " & module &
        ", the module this create makes"
    )
  let appId = ?metaText(v, "app_id")
  if appId.isSome and appId.get != package:
    return err("the UI resource's app_id is not the package's name " & package)
  let displayName = ?metaText(v, "display_name")
  let mainQml = ?metaText(v, "main_qml")
  ok(
    UiApp(
      package: package,
      backendModule: backend.get,
      displayName: displayName.get(package),
      mainQml: mainQml.get(""),
    )
  )

func isNativeCode*(path: string, head: openArray[byte]): bool =
  ## A shared library by its first bytes (ELF, Mach-O thin or fat, PE) or by
  ## its name.
  let lower = path.toLowerAscii
  for ext in [".so", ".dylib", ".dll", ".bundle"]:
    if lower.endsWith(ext):
      return true
  # A versioned shared library: `.so` then only dot-separated numbers
  # (`libfoo.so.1.2`). [Fable's Stage 2 review] Not any name holding
  # `.<ext>.`, which refused `app.bundle.js`; the bytes below still catch a
  # library under another name.
  let at = lower.rfind(".so.")
  if at >= 0:
    let tail = lower[at + 4 .. ^1]
    if tail.len > 0 and tail[0] != '.' and tail[^1] != '.' and
        tail.allCharsInSet({'0' .. '9', '.'}) and ".." notin tail:
      return true
  if head.len >= 4:
    let w = [head[0], head[1], head[2], head[3]]
    if w == [0x7F'u8, 0x45, 0x4C, 0x46]: # ELF
      return true
    for magic in [
      [0xFE'u8, 0xED, 0xFA, 0xCE],
      [0xFE'u8, 0xED, 0xFA, 0xCF],
      [0xCE'u8, 0xFA, 0xED, 0xFE],
      [0xCF'u8, 0xFA, 0xED, 0xFE],
      [0xCA'u8, 0xFE, 0xBA, 0xBE],
      [0xBE'u8, 0xBA, 0xFE, 0xCA],
    ]:
      if w == magic:
        return true
  head.len >= 2 and head[0] == byte('M') and head[1] == byte('Z')

func isQmldir*(path: string): bool =
  ## [Fable's basecamp-apps recheck] A file Qt reads as a `qmldir`: its last
  ## element compared without ASCII case (case-insensitive file systems, the
  ## default on macOS and Windows, open `QMLDIR` for `qmldir`), and without
  ## trailing dots and spaces, which Windows drops from a name.
  var name = path.extractFilename
  while name.len > 0 and name[^1] in {'.', ' '}:
    name.setLen(name.len - 1)
  name.toLowerAscii == "qmldir"

func hasPluginLine*(qmldir: openArray[byte]): bool =
  ## A `qmldir` that loads a native plugin (`plugin`, `optional plugin`).
  var text = newString(qmldir.len)
  for i, b in qmldir:
    text[i] = char(b)
  for raw in text.splitLines:
    let words = raw.strip.splitWhitespace
    if words.len > 0 and (
      words[0] == "plugin" or
      (words[0] == "optional" and words.len > 1 and words[1] == "plugin")
    ):
      return true
  false

when defined(posix) or defined(windows):
  proc indexEntryOf(root, package, version: string): Result[Opt[IndexEntry], string] =
    ## `package@version`'s entry in the installed index under `root`.
    let indexBytes = block:
      let d = openDir(root).valueOr:
        return err("the Package Manager's installed store: " & error)
      defer:
        closeFd(d)
      readBelow(d, IndexName, MaxIndexBytes).valueOr:
        return err("the installed index: " & error.detail)
    let index = decodeIndex(indexBytes).valueOr:
      return err("the installed index: " & error)
    for e in index.records:
      if e.identity.package == package and e.identity.version == version:
        return ok(Opt.some(e))
    ok(Opt.none(IndexEntry))

  proc installedRecordOf*(
      pmStateDir, package, version: string
  ): Result[Opt[InstalledRecord], string] =
    ## [G1034] `package@version`'s record in the Package Manager's installed
    ## store, read checked against its signed manifest; none when the index
    ## does not have it. [G1050; Fable's Stage 2 recheck, addendum 2] Its
    ## manifest commitment and its signer say whose it is: a name and a
    ## version alone do not. A store or a record that cannot be read is an
    ## error, not an answer.
    let root = pmStateDir / InstallDir
    let entry = ?indexEntryOf(root, package, version)
    if entry.isNone:
      return ok(Opt.none(InstalledRecord))
    let (_, f) = readRecordFiles(root, entry.get).valueOr:
      return err(package & "@" & version & ": " & error.detail)
    ok(Opt.some(f.record))

  proc readUiApp*(
      pmStateDir, package, version, module: string, approved: Opt[seq[byte]]
  ): Result[Opt[UiApp], string] =
    ## [G977] `package@version` as installed under the Package Manager's state
    ## directory, checked against the approved manifest root `approved`. None
    ## when it carries no UI resource. A UI app needs an approved root (Fable's
    ## §5.1 condition 5): without one, a package that carries the resource is
    ## refused. Any failure refuses (the caller creates nothing).
    let root = pmStateDir / InstallDir
    let entry = ?indexEntryOf(root, package, version)
    if entry.isNone:
      return err(package & "@" & version & " is not installed")
    let (m, f) = readRecordFiles(root, entry.get).valueOr:
      return err(package & "@" & version & ": " & error.detail)
    let c = m.commitment.valueOr:
      return err(package & "@" & version & "'s manifest: " & error.msg)
    if c.commitmentModel != CommitmentModel or c.hashProfile != HashProfile or
        c.hashSuite != HashSuite:
      return err(
        package & "@" & version &
          "'s manifest commitment uses another model, profile or suite"
      )
    var meta = Opt.none(InstalledArtifact)
    for a in f.record.artifacts:
      if a.id == UiAppMetaId:
        meta = Opt.some(a)
    if meta.isNone:
      return ok(Opt.none(UiApp))
    if approved.isNone:
      return err(
        package & "@" & version & " is a UI app, which needs an approved manifest " &
          "root: give set-package-pin its expected_manifest_root"
      )
    if @(c.valueRoot) != approved.get:
      return err(
        package & "@" & version &
          "'s installed manifest commitment differs from the approved one"
      )
    if meta.get.kind == akModuleBinary:
      return err("the UI resource " & UiAppMetaId & " is a module binary")
    let base = root / RecordsDir / entry.get.rid / ArtifactsDir
    let a = openDir(base).valueOr:
      return err(package & "@" & version & "'s files: " & error)
    defer:
      closeFd(a)
    let bytes = readBelow(a, meta.get.path, MaxUiAppMetaBytes).valueOr:
      return err("the UI resource: " & error.detail)
    var h: Blake3Hasher
    h.init()
    h.update(bytes)
    if @(h.finish()) != @(meta.get.hash):
      return err("the UI resource does not match its signed hash")
    var app = ?checkUiAppMeta(bytes, package, module)
    app.version = version
    # [plan §2.5] Native code in a UI resource is refused.
    for r in f.record.artifacts:
      if r.kind != akResource:
        continue
      let data = readBelow(a, r.path, MaxUiResourceBytes).valueOr:
        return err("the UI resource " & r.id & ": " & error.detail)
      if isNativeCode(r.path, data.toOpenArray(0, min(data.len, 4) - 1)):
        return err(
          "the UI resource " & r.id & " is native code, which a UI app may not carry"
        )
      if r.path.isQmldir and hasPluginLine(data):
        return err("the UI resource " & r.id & " loads a native plugin")
    ok(Opt.some(app))

{.pop.}
