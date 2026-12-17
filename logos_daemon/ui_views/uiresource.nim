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
## - **Native code** is refused in every file the view can reach, whatever its
##   artifact kind (plan §2.5; Fable's view-stub-rule review §1): any artifact
##   but a `module-binary` that is a shared library (ELF, Mach-O, PE) or named
##   like one, and any `qmldir`, a `module-binary` one included, that holds a
##   byte outside ASCII or a `plugin` line. Each file but a `module-binary`
##   that is not a `qmldir` is read whole, at most `MaxUiResourceBytes`.
## - **Compiled QML** (`.qmlc`, `.jsc`, `.mjsc`) is refused by name in every
##   artifact kind (Fable's view-stub-rule review §3): Qt can load it in place
##   of the source beside it and trusts its content.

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
  MaxUiResourceBytes* = 64 * 1024 * 1024
    ## an artifact read for the native-code and `qmldir` checks: a larger one
    ## refuses the create, since its first bytes go unread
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

func foldLongS(name: string): string =
  ## [Fable's review of the qmldir fix §3] The long s (U+017F) as `s`: on
  ## macOS a file named `a.j\u017Fc` opens when a program asks for `a.jsc`.
  ## By Unicode's case folding it is the only character outside ASCII that
  ## folds to a letter of the names below; `qmldir` has no `s`.
  name.replace("\u017F", "s")

func isNativeCode*(path: string, head: openArray[byte]): bool =
  ## A shared library by its first bytes (ELF; Mach-O thin, fat or 64-bit fat,
  ## each in both byte orders; PE) or by its name, without ASCII case and with
  ## the long s read as `s`. The C++ copy of this check planned for
  ## logos-qt-host must keep the same list: a change to one goes into the other.
  let lower = path.foldLongS.toLowerAscii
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
      # [Fable's review of Q1's item 5 plan] FAT_MAGIC_64 and FAT_CIGAM_64
      # (mach-o/fat.h): a fat file whose table has 64-bit offsets and sizes
      # (`lipo -fat64`). dyld loads one under any name.
      [0xCA'u8, 0xFE, 0xBA, 0xBF],
      [0xBF'u8, 0xBA, 0xFE, 0xCA],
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
  ## A `qmldir` that loads a native plugin (`plugin`, `optional plugin`), its
  ## words split at ASCII spaces only: `qmldirProblem` refuses any other byte
  ## first.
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

func hfsIgnoredChar*(path: string): Opt[string] =
  ## [Fable's review of the view-windows branch §3] A character HFS+ ignores in
  ## a name, as `U+XXXX`, if `path` holds one: U+200C to U+200F, U+202A to
  ## U+202E, U+206A to U+206F and U+FEFF. On HFS+ `qml<U+200C>dir` opens as
  ## `qmldir` and `a.js<U+200C>c` as `a.jsc`, past the name checks here; so a
  ## UI app with one in any file name is refused. Matched on the UTF-8 bytes.
  for i in 0 .. path.len - 3:
    let (a, b, c) = (uint8(path[i]), uint8(path[i + 1]), uint8(path[i + 2]))
    var cp = 0
    if a == 0xE2 and b == 0x80 and (c in 0x8C'u8 .. 0x8F'u8 or c in 0xAA'u8 .. 0xAE'u8):
      cp = 0x2000 + int(c - 0x80)
    elif a == 0xE2 and b == 0x81 and c in 0xAA'u8 .. 0xAF'u8:
      cp = 0x2040 + int(c - 0x80)
    elif a == 0xEF and b == 0xBB and c == 0xBF:
      cp = 0xFEFF
    if cp != 0:
      return Opt.some("U+" & toHex(cp, 4))
  Opt.none(string)

func isCompiledQml*(path: string): bool =
  ## [Fable's view-stub-rule review §3] A file Qt's disk cache can load in
  ## place of a QML or JavaScript source beside it, trusting its content:
  ## `.qmlc`, `.jsc`, `.mjsc`. Compared as `isQmldir` compares: without ASCII
  ## case, trailing dots and spaces dropped; and with the long s read as `s`.
  ## Only `QML_DISABLE_DISK_CACHE` in Basecamp's two mains keeps Qt from
  ## loading one today.
  var name = path.extractFilename
  while name.len > 0 and name[^1] in {'.', ' '}:
    name.setLen(name.len - 1)
  let lower = name.foldLongS.toLowerAscii
  for ext in [".qmlc", ".jsc", ".mjsc"]:
    if lower.endsWith(ext):
      return true
  false

func qmldirProblem*(qmldir: openArray[byte]): Opt[string] =
  ## [plan §2.5; Fable's view-stub-rule review §1] Why a `qmldir` is refused, if
  ## it is. Qt reads a `qmldir` as UTF-8 and splits its words at every Unicode
  ## space (`QChar::isSpace`: U+0085, U+00A0, U+2003, U+3000, …), so
  ## `plugin<U+00A0>name` loads a plugin that `hasPluginLine` does not see. A
  ## byte outside ASCII is refused, which leaves one reading: within ASCII,
  ## Qt's spaces are `splitWhitespace`'s (tab, line feed, vertical tab, form
  ## feed, carriage return, space), and Qt ends a line only at a line feed, a
  ## subset of `splitLines`' ends. Then a line that loads a native plugin.
  for b in qmldir:
    if b >= 0x80'u8:
      return Opt.some("holds a byte outside ASCII, which Qt may read as a space")
  if hasPluginLine(qmldir):
    return Opt.some("loads a native plugin")
  Opt.none(string)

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
    # [plan §2.5; Fable's view-stub-rule review §1] The view reaches every file
    # of the package, whatever its artifact kind: native code is refused in
    # all but a `module-binary`, and every `qmldir` is checked, a
    # `module-binary` one included. Compiled QML is refused in any kind, and
    # so is a name the checks would read otherwise than HFS+ does.
    for r in f.record.artifacts:
      let ignored = hfsIgnoredChar(r.path)
      if ignored.isSome:
        return err(
          "the UI app's artifact " & r.id & " (" & $r.kind & ") has " & ignored.get &
            " in its name, which HFS+ ignores in a name (`qml` " & ignored.get &
            " `dir` opens there as `qmldir`)"
        )
      if r.path.isCompiledQml:
        return err(
          "the UI app's artifact " & r.id & " (" & $r.kind &
            ") is compiled QML, which Qt would trust in place of its source"
        )
      let library = r.kind == akModuleBinary
      if library and not r.path.isQmldir:
        continue
      let data = readBelow(a, r.path, MaxUiResourceBytes).valueOr:
        return err("the UI app's artifact " & r.id & ": " & error.detail)
      if not library and isNativeCode(r.path, data.toOpenArray(0, min(data.len, 4) - 1)):
        return err(
          "the UI app's artifact " & r.id & " (" & $r.kind &
            ") is native code, which a UI app may carry only as a module binary"
        )
      if r.path.isQmldir:
        let why = qmldirProblem(data)
        if why.isSome:
          return err("the UI app's qmldir " & r.id & " (" & $r.kind & ") " & why.get)
    ok(Opt.some(app))

{.pop.}
