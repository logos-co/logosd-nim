## Durable generic per-module install records & server-derived packaged
## resource validation (Phase 2 Step D1; G1190-G1197).
##
## - `state/module-install-config.cbor` (mode 0600, `module_install.cddl`):
##   per-module `host_program`, server-derived `resource_folder` +
##   `resource_package`, and canonically sorted `host_channels`.
## - `ModuleInstallManager`: refc-safe shared-heap state holding `installLock`
##   (serializing online configure/clear mutations, acquired after `pinGate`)
##   and a leaf `snapshotLock` (read by `checkPermissionUpdate` without taking
##   `installLock` or `pinGate`).
## - Server-derived resource validation reads the Package Manager's installed
##   store via core's `pm/store.nim` constants (`InstallDir`, `RecordsDir`,
##   `ArtifactsDir` -> `<pmStateDir>/install/r/<rid>/a/<subdir>`), verifies
##   record authenticity (`runsInstalled` / `expected_manifest_root`),
##   segment-exact directory matching, zero `akModuleBinary` artifacts,
##   symlink-free traversal, canonical containment, and signed BLAKE3-256
##   hashes of every matched file.

{.push raises: [], gcsafe.}

import std/[algorithm, locks, os, sequtils, sets, strutils, times]
import results
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/[names, outcome]
from logos_sdk_common/pins import CommitmentModelId, HashProfileId, HashSuiteId
import logos_core/durable
import logos_core/package/manifest
import logos_core/pm/[extract, installed, store]
from logos_core/permissions import ProfileV1, ProfileV2, ProfileV3, isNormalizedAbsPath
from logos_core/runtime/plumbing import InstanceHandoffInfo, isValidHostChannelName
from logos_core/runtime/records import checkPackagePin, PackagePin
import logos_core/runtime/host
import ./[config, module_install_types, session]

when defined(posix):
  import std/posix
elif defined(windows):
  import ./winutil

export results, module_install_types

const
  ModuleInstallConfigFormat* = "logos-core-nim.module-install-config.v1"
  MaxModuleInstallConfigBytes* = 4 * 1024 * 1024

when defined(posix):
  proc cOpenat(
    dirfd: cint, pathname: cstring, flags: cint
  ): cint {.importc: "openat", header: "<fcntl.h>".}

  var
    O_DIRECTORY_VAL {.importc: "O_DIRECTORY", header: "<fcntl.h>".}: cint
    O_NOFOLLOW_VAL {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
    O_CLOEXEC_VAL {.importc: "O_CLOEXEC", header: "<fcntl.h>".}: cint

type
  SharedBuf = object
    data: ptr UncheckedArray[byte]
    len: int

  ModuleInstallManagerObj = object
    installLock: Lock
      ## Serializes online configure/clear/read mutations; taken AFTER `pinGate`,
      ## BEFORE `PinManager.lock`, NEVER inside `checkPermissionUpdate`.
    snapshotLock: Lock
      ## Leaf lock protecting `assignedModsCbor` and `offlineInstsCbor` alone;
      ## never held across I/O or RPC.
    rt: ptr LogosRuntimeHandle
    sessionDir: cstring
    pmStateDir: cstring
    workDir: cstring
    storeDir: cstring
    endpointDir: cstring
    stateRoot: cstring
    profileName: cstring
    allowRuntimePins: bool
    requireHostAssignment: bool
    definedProgramsCbor: SharedBuf
    configuredModulesCbor: SharedBuf
    offlineAssignModsCbor: SharedBuf
    offlineAssignPairsCbor: SharedBuf
    offlineAssignInstsCbor: SharedBuf
    offlineResModsCbor: SharedBuf
    offlineChanKeysCbor: SharedBuf
    assignedModsCbor: SharedBuf

  ModuleInstallManager* = ptr ModuleInstallManagerObj

  DerivedResource* = object
    canonicalPath*: string
    package*: LcnModuleInstallPackage

# Shared memory helpers (refc-safe) -------------------------------------------

proc allocText(s: string): cstring =
  let p = cast[ptr UncheckedArray[char]](allocShared0(s.len + 1))
  if s.len > 0:
    copyMem(p, unsafeAddr s[0], s.len)
  cast[cstring](p)

proc freeText(p: var cstring) =
  if p != nil:
    deallocShared(p)
    p = nil

proc allocBuf(b: openArray[byte]): SharedBuf =
  if b.len > 0:
    result.data = cast[ptr UncheckedArray[byte]](allocShared(b.len))
    copyMem(result.data, unsafeAddr b[0], b.len)
    result.len = b.len

proc bytesOf(b: SharedBuf): seq[byte] =
  result = newSeq[byte](b.len)
  if b.len > 0:
    copyMem(addr result[0], b.data, b.len)

proc freeBuf(b: var SharedBuf) =
  if b.data != nil:
    deallocShared(b.data)
  b = SharedBuf()

proc encodeTextSet(xs: HashSet[string]): seq[byte] =
  var sorted = xs.toSeq
  sorted.sort()
  var items: seq[CborValue]
  for x in sorted:
    items.add(cbor(x))
  encodeCbor(CborValue(kind: ckArray, items: items))

proc decodeTextSet(bytes: openArray[byte]): HashSet[string] =
  if bytes.len == 0:
    return
  let v = decodeCbor(bytes)
  if v.isErr or v.get.kind != ckArray:
    return
  for item in v.get.items:
    if item.kind == ckText:
      result.incl(item.text)

proc nowMs*(): uint64 =
  let t = getTime()
  uint64(toUnix(t) * 1000 + t.nanosecond div 1_000_000)

# Canonical ordering & validation helpers -------------------------------------

func channelKey*(name, module, instance, targetModule, targetInstance: string): string =
  name & "\0" & module & "\0" & instance & "\0" & targetModule & "\0" & targetInstance

func cmpInstallChannel*(a, b: LcnModuleInstallChannel): int =
  let c1 = cmp(a.name, b.name)
  if c1 != 0:
    return c1
  let c2 = cmp(a.target_module, b.target_module)
  if c2 != 0:
    return c2
  let ai = if a.target_instance.isSome: a.target_instance.get else: ""
  let bi = if b.target_instance.isSome: b.target_instance.get else: ""
  cmp(ai, bi)

func validateSubdir*(subdir: string): Result[string, string] =
  ## [D1-3; D1-C4] Normalized relative directory path inside `a/`: non-empty,
  ## no leading/trailing `/`, no `//`, no `.` or `..` segments, no `\`, NUL,
  ## or ASCII control bytes.
  if subdir.len == 0 or subdir.len > 512:
    return err("resource subdir must be 1 to 512 bytes")
  for ch in subdir:
    if ch == '\\' or ord(ch) < 0x20 or ord(ch) == 0x7F:
      return err("resource subdir contains forbidden character")
  if subdir[0] == '/' or subdir[^1] == '/':
    return err(
      "resource subdir must be a normalized relative path without leading or trailing '/'"
    )
  for seg in subdir.split('/'):
    if seg.len == 0 or seg == "." or seg == "..":
      return err("resource subdir contains invalid path segment")
  ok(subdir)

func validateConfigField*(field: string): Result[void, string] =
  ## [D1-3] Top-level CBOR text key name in the instance's schema-typed map.
  if field.len == 0 or field.len > 128:
    return err("resource config_field must be 1 to 128 bytes")
  for ch in field:
    if ord(ch) < 0x21 or ord(ch) > 0x7E:
      return err("resource config_field must be printable ASCII without whitespace")
  ok()

func isRootPath(p: string): bool =
  if p == "/":
    return true
  when defined(windows):
    if p.len == 3 and p[0] in {'A' .. 'Z', 'a' .. 'z'} and p[1] == ':' and p[2] == '\\':
      return true
  false

func checkInstallDoc*(doc: LcnModuleInstallConfig): Result[void, string] =
  if doc.format != ModuleInstallConfigFormat:
    return err("unexpected module install config format " & doc.format)
  for i, e in doc.entries:
    if e.module.isReservedModule or e.module.startsWith(SystemPrefix):
      return err("module install entry names reserved module " & e.module)
    checkModuleName(e.module, system = false).isOkOr:
      return err("module install entry " & e.module & ": " & error)
    if i > 0 and cmp(doc.entries[i - 1].module, e.module) >= 0:
      return err("module install entries are not strictly ascending by module name")
    if e.resource_folder.isSome:
      let rf = e.resource_folder.get
      if not isNormalizedAbsPath(rf) or isRootPath(rf):
        return err(
          "module install entry " & e.module &
            ": resource_folder must be a normalized absolute non-root path"
        )
    if e.resource_package.isSome:
      let rp = e.resource_package.get
      checkPackagePin(PackagePin(package: rp.package, version: rp.version)).isOkOr:
        return err("module install entry " & e.module & " resource_package: " & error)
    if e.host_channels.isSome:
      let chans = e.host_channels.get
      for j, ch in chans:
        if not isValidHostChannelName(ch.name):
          return err(
            "module install entry " & e.module & ": invalid host channel name " & ch.name
          )
        if ch.target_module.isReservedModule or ch.target_module.startsWith(
          SystemPrefix
        ):
          return err(
            "module install entry " & e.module & ": channel targets reserved module " &
              ch.target_module
          )
        checkModuleName(ch.target_module, system = false).isOkOr:
          return
            err("module install entry " & e.module & " channel target_module: " & error)
        if ch.target_instance.isSome and ch.target_instance.get.isReservedInstance:
          return err(
            "module install entry " & e.module & ": channel targets reserved instance " &
              ch.target_instance.get
          )
        if ch.target_module == e.module and ch.target_instance.isNone:
          return err(
            "module install entry " & e.module & ": channel " & ch.name &
              " cannot connect a module to itself"
          )
        if j > 0 and cmpInstallChannel(chans[j - 1], ch) >= 0:
          return err(
            "module install entry " & e.module &
              ": host_channels are not strictly ascending"
          )
  ok()

proc readModuleInstallConfig*(s: Session): Result[LcnModuleInstallConfig, string] =
  ## [D1-2; D1-C3] Reads `state/module-install-config.cbor` (0600, owner-only,
  ## non-symlink); empty revision 0 when absent; fails closed on any error.
  let raw = ?readSessionFile(s.moduleInstallConfigPath, MaxModuleInstallConfigBytes)
  if raw.isNone:
    return ok(
      LcnModuleInstallConfig(
        format: ModuleInstallConfigFormat, revision: 0'u64, entries: @[]
      )
    )
  let v = decodeCbor(raw.get).valueOr:
    return err("module-install-config.cbor is not deterministic CBOR: " & $error)
  let doc = LcnModuleInstallConfig.fromCbor(v).valueOr:
    return err(
      "module-install-config.cbor does not match lcn.module_install_config: " & error
    )
  ?checkInstallDoc(doc)
  ok(doc)

proc writeModuleInstallConfig*(
    s: Session, doc: LcnModuleInstallConfig
): Result[void, string] =
  ## Atomically writes `state/module-install-config.cbor` (mode 0600 + fsync),
  ## canonically sorted by module and host_channels.
  var sorted = doc
  sorted.format = ModuleInstallConfigFormat
  for e in sorted.entries.mitems:
    if e.host_channels.isSome:
      var cs = e.host_channels.get
      if cs.len == 0:
        e.host_channels = Opt.none(seq[LcnModuleInstallChannel])
      else:
        cs.sort(cmpInstallChannel)
        e.host_channels = Opt.some(cs)
  sorted.entries.sort(
    proc(a, b: LcnModuleInstallEntry): int =
      cmp(a.module, b.module)
  )
  ?checkInstallDoc(sorted)
  let bytes = sorted.encode.valueOr:
    return err("module-install-config.cbor does not encode: " & error)
  if bytes.len > MaxModuleInstallConfigBytes:
    return err(
      "module-install-config.cbor would be larger than " & $MaxModuleInstallConfigBytes &
        " bytes"
    )
  ensurePrivateDir(s.stateDir).isOkOr:
    return err("state directory: " & error)
  writeAtomic(s.stateDir, ModuleInstallConfigName, bytes)

proc validateModuleInstallStore*(s: Session): Result[LcnModuleInstallConfig, string] =
  ## Fail-closed validation of `state/module-install-config.cbor` at startup
  ## and before offline `daemon config set`.
  readModuleInstallConfig(s)

# ModuleInstallManager lifecycle & lock-free snapshot -------------------------

proc computeAssignedModules(
    dc: LcnDaemonConfig, doc: LcnModuleInstallConfig
): HashSet[string] =
  if dc.host_program_assignments.isSome:
    for e in dc.host_program_assignments.get:
      if e.instance.isNone:
        result.incl(e.module)
  for e in doc.entries:
    if e.host_program.isSome:
      result.incl(e.module)

proc newModuleInstallManager*(
    s: Session, rt: ptr LogosRuntimeHandle, c: DaemonConfig
): Result[ModuleInstallManager, string] =
  let doc = ?readModuleInstallConfig(s)
  let dc = c.value
  var defProgs = initHashSet[string]()
  if dc.runtime.host_programs.isSome:
    for p in dc.runtime.host_programs.get:
      defProgs.incl(p.name)
  var offMods = initHashSet[string]()
  var offPairs: seq[CborValue]
  var offInsts = initHashSet[string]()
  if dc.host_program_assignments.isSome:
    for e in dc.host_program_assignments.get:
      if e.instance.isSome:
        offInsts.incl(e.instance.get)
      else:
        offMods.incl(e.module)
        offPairs.add(cborArray([cbor(e.module), cbor(e.program)]))
  var offResMods = initHashSet[string]()
  if dc.resource_folders.isSome:
    for e in dc.resource_folders.get:
      if e.instance.isNone:
        offResMods.incl(e.module)
  var offChanKeys = initHashSet[string]()
  if dc.host_channels.isSome:
    for e in dc.host_channels.get:
      let inst = if e.instance.isSome: e.instance.get else: ""
      let tInst = if e.target_instance.isSome: e.target_instance.get else: ""
      offChanKeys.incl(channelKey(e.name, e.module, inst, e.target_module, tInst))
  let profName =
    if dc.permissions.isSome and dc.permissions.get.profile.isSome:
      case dc.permissions.get.profile.get.kind
      of LcnDcPermissionsProfileChoiceKind.Case0: ProfileV1
      of LcnDcPermissionsProfileChoiceKind.Case1: ProfileV2
      of LcnDcPermissionsProfileChoiceKind.Case2: ProfileV3
    else:
      ProfileV1
  let pmDir =
    if c.pm.isSome:
      s.modulesDir / c.pm.get.state
    else:
      ""
  let assigned = computeAssignedModules(dc, doc)
  let mgr = cast[ModuleInstallManager](allocShared0(sizeof(ModuleInstallManagerObj)))
  initLock(mgr.installLock)
  initLock(mgr.snapshotLock)
  mgr.rt = rt
  mgr.sessionDir = allocText(s.dir)
  mgr.pmStateDir = allocText(pmDir)
  mgr.workDir = allocText(s.workDir)
  mgr.storeDir = allocText(s.storeDir)
  mgr.endpointDir = allocText(s.endpointDir)
  mgr.stateRoot = allocText(s.modulesDir)
  mgr.profileName = allocText(profName)
  mgr.allowRuntimePins =
    dc.package_manager.isSome and dc.package_manager.get.allow_runtime_pins.get(false)
  mgr.requireHostAssignment = effectiveRequireHostAssignment(dc)
  mgr.definedProgramsCbor = allocBuf(encodeTextSet(defProgs))
  mgr.configuredModulesCbor = allocBuf(encodeTextSet(configuredModuleNames(dc)))
  mgr.offlineAssignModsCbor = allocBuf(encodeTextSet(offMods))
  mgr.offlineAssignPairsCbor = allocBuf(encodeCbor(cborArray(offPairs)))
  mgr.offlineAssignInstsCbor = allocBuf(encodeTextSet(offInsts))
  mgr.offlineResModsCbor = allocBuf(encodeTextSet(offResMods))
  mgr.offlineChanKeysCbor = allocBuf(encodeTextSet(offChanKeys))
  mgr.assignedModsCbor = allocBuf(encodeTextSet(assigned))
  ok(mgr)

proc freeModuleInstallManager*(mgr: ModuleInstallManager) =
  if mgr == nil:
    return
  freeBuf(mgr.definedProgramsCbor)
  freeBuf(mgr.configuredModulesCbor)
  freeBuf(mgr.offlineAssignModsCbor)
  freeBuf(mgr.offlineAssignPairsCbor)
  freeBuf(mgr.offlineAssignInstsCbor)
  freeBuf(mgr.offlineResModsCbor)
  freeBuf(mgr.offlineChanKeysCbor)
  freeBuf(mgr.assignedModsCbor)
  freeText(mgr.sessionDir)
  freeText(mgr.pmStateDir)
  freeText(mgr.workDir)
  freeText(mgr.storeDir)
  freeText(mgr.endpointDir)
  freeText(mgr.stateRoot)
  freeText(mgr.profileName)
  deinitLock(mgr.snapshotLock)
  deinitLock(mgr.installLock)
  deallocShared(mgr)

proc lockInstall*(mgr: ModuleInstallManager) =
  if mgr != nil:
    acquire(mgr.installLock)

proc unlockInstall*(mgr: ModuleInstallManager) =
  if mgr != nil:
    release(mgr.installLock)

proc rtOf*(mgr: ModuleInstallManager): ptr LogosRuntimeHandle =
  if mgr == nil: nil else: mgr.rt

proc sessionOf*(mgr: ModuleInstallManager): Session =
  if mgr == nil:
    Session()
  else:
    Session(dir: $mgr.sessionDir)

proc allowRuntimePinsOf*(mgr: ModuleInstallManager): bool =
  mgr != nil and mgr.allowRuntimePins

proc profileNameOf*(mgr: ModuleInstallManager): string =
  if mgr == nil:
    ""
  else:
    $mgr.profileName

proc definedProgramsOf*(mgr: ModuleInstallManager): HashSet[string] =
  if mgr != nil:
    decodeTextSet(bytesOf(mgr.definedProgramsCbor))
  else:
    initHashSet[string]()

proc configuredModulesOf*(mgr: ModuleInstallManager): HashSet[string] =
  if mgr != nil:
    decodeTextSet(bytesOf(mgr.configuredModulesCbor))
  else:
    initHashSet[string]()

proc offlineAssignModsOf*(mgr: ModuleInstallManager): HashSet[string] =
  if mgr != nil:
    decodeTextSet(bytesOf(mgr.offlineAssignModsCbor))
  else:
    initHashSet[string]()

proc offlineAssignProgramOf*(mgr: ModuleInstallManager, module: string): Opt[string] =
  if mgr == nil:
    return Opt.none(string)
  let raw = bytesOf(mgr.offlineAssignPairsCbor)
  if raw.len == 0:
    return Opt.none(string)
  let v = decodeCbor(raw)
  if v.isErr or v.get.kind != ckArray:
    return Opt.none(string)
  for item in v.get.items:
    if item.kind == ckArray and item.items.len == 2 and
        item.items[0].getText.get("") == module:
      return Opt.some(item.items[1].getText.get(""))
  Opt.none(string)

proc offlineAssignInstsOf*(mgr: ModuleInstallManager): HashSet[string] =
  if mgr != nil:
    decodeTextSet(bytesOf(mgr.offlineAssignInstsCbor))
  else:
    initHashSet[string]()

proc offlineResModsOf*(mgr: ModuleInstallManager): HashSet[string] =
  if mgr != nil:
    decodeTextSet(bytesOf(mgr.offlineResModsCbor))
  else:
    initHashSet[string]()

proc offlineChanKeysOf*(mgr: ModuleInstallManager): HashSet[string] =
  if mgr != nil:
    decodeTextSet(bytesOf(mgr.offlineChanKeysCbor))
  else:
    initHashSet[string]()

proc refreshAssignedSnapshot*(mgr: ModuleInstallManager, doc: LcnModuleInstallConfig) =
  ## Updates the leaf snapshot read by `checkPermissionUpdate`. Caller holds
  ## `installLock`.
  if mgr == nil:
    return
  var mods = decodeTextSet(bytesOf(mgr.offlineAssignModsCbor))
  for e in doc.entries:
    if e.host_program.isSome:
      mods.incl(e.module)
  let enc = encodeTextSet(mods)
  withLock mgr.snapshotLock:
    freeBuf(mgr.assignedModsCbor)
    mgr.assignedModsCbor = allocBuf(enc)

proc requiresHostAssignment*(mgr: ModuleInstallManager): bool =
  ## Leaf read (no lock inversion).
  mgr != nil and mgr.requireHostAssignment

proc hasHostAssignment*(mgr: ModuleInstallManager, module, instance: string): bool =
  ## [D1-5; D1-C6; D1-C7] Leaf snapshot check for `checkPermissionUpdate`:
  ## never acquires `installLock` or `pinGate`.
  if mgr == nil:
    return false
  var modBytes, instBytes: seq[byte]
  withLock mgr.snapshotLock:
    modBytes = bytesOf(mgr.assignedModsCbor)
    instBytes = bytesOf(mgr.offlineAssignInstsCbor)
  let mods = decodeTextSet(modBytes)
  if module in mods:
    return true
  let insts = decodeTextSet(instBytes)
  instance in insts

proc heldResourcePackages*(
    mgr: ModuleInstallManager
): Result[seq[(string, LcnModuleInstallPackage)], string] =
  ## [D1-C4 #3; G1034] `(module, resource_package)` pairs held by
  ## `state/module-install-config.cbor` so `held-packages` protects their
  ## installed directories from premature `package remove`.
  if mgr == nil:
    return ok(newSeq[(string, LcnModuleInstallPackage)]())
  let doc = ?readModuleInstallConfig(mgr.sessionOf)
  var outPkgs: seq[(string, LcnModuleInstallPackage)]
  for e in doc.entries:
    if e.resource_package.isSome:
      outPkgs.add((e.module, e.resource_package.get))
  ok(outPkgs)

# Server-derived resource validation (D1-3, D1-C4) ----------------------------

proc realPathOf(p: string): Result[string, string] =
  when defined(posix):
    var buf: array[4096, char]
    if realpath(cstring(p), cast[cstring](addr buf[0])) == nil:
      return err("realpath(" & p & "): " & $strerror(errno))
    ok($cast[cstring](addr buf[0]))
  elif defined(windows):
    var fp = ?winFinalPath(p)
    if fp.startsWith("\\\\?\\UNC\\") or fp.startsWith("UNC\\"):
      return err("network UNC path is not allowed: " & p)
    fp.removePrefix("\\\\?\\")
    ok(fp)
  else:
    err("unsupported platform for canonical path resolution")

func samePath(a, b: string): bool =
  when defined(windows):
    a.replace('/', '\\').toLowerAscii == b.replace('/', '\\').toLowerAscii
  else:
    a == b

func withinDir(path, root: string): bool =
  if root.len == 0:
    return false
  if path == root:
    return true
  when defined(windows):
    let p = path.replace('\\', '/')
    let r = root.replace('\\', '/')
    if p == r:
      return true
    let prefix =
      if r.endsWith("/"):
        r
      else:
        r & "/"
    p.toLowerAscii.startsWith(prefix.toLowerAscii)
  else:
    let prefix =
      if root.endsWith("/"):
        root
      else:
        root & "/"
    path.startsWith(prefix)

when defined(posix):
  proc verifySubdirDirsNoFollow(
      aDirFd: cint, normSubdir: string
  ): Result[void, string] =
    ## Walks every component of `normSubdir` under `aDirFd` with
    ## `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` so no symlink component can slip
    ## past.
    var cur = aDirFd
    var owned = false
    defer:
      if owned and cur >= 0:
        discard posix.close(cur)
    for seg in normSubdir.split('/'):
      let next = cOpenat(
        cur,
        cstring(seg),
        O_RDONLY or O_DIRECTORY_VAL or O_NOFOLLOW_VAL or O_CLOEXEC_VAL,
      )
      if next < 0:
        return err(
          "resource subdir component " & seg & " is not a real non-symlink directory: " &
            $strerror(errno)
        )
      if owned:
        discard posix.close(cur)
      cur = next
      owned = true
    ok()

  proc verifyArtifactHashStreaming(
      aDirFd: cint, relPath: string, expected: Digest
  ): Result[void, string] =
    ## Opens `relPath` below `aDirFd` without following symlinks at any segment,
    ## checks `S_ISREG`, and verifies its streaming BLAKE3-256 hash matches
    ## `expected`.
    let parts = relPath.split('/')
    if parts.len == 0:
      return err("empty artifact path")
    var cur = aDirFd
    var owned = false
    defer:
      if owned and cur >= 0:
        discard posix.close(cur)
    for i in 0 ..< parts.len - 1:
      let seg = parts[i]
      if seg.len == 0 or seg == "." or seg == "..":
        return err("invalid artifact path segment in " & relPath)
      let next = cOpenat(
        cur,
        cstring(seg),
        O_RDONLY or O_DIRECTORY_VAL or O_NOFOLLOW_VAL or O_CLOEXEC_VAL,
      )
      if next < 0:
        return err(
          "artifact directory " & relPath & " failed no-follow open: " & $strerror(
            errno
          )
        )
      if owned:
        discard posix.close(cur)
      cur = next
      owned = true
    let leaf = parts[^1]
    let fd = cOpenat(cur, cstring(leaf), O_RDONLY or O_NOFOLLOW_VAL or O_CLOEXEC_VAL)
    if fd < 0:
      return err("artifact " & relPath & " failed no-follow open: " & $strerror(errno))
    defer:
      discard posix.close(fd)
    var st: Stat
    if fstat(fd, st) != 0:
      return err("artifact " & relPath & ": fstat failed: " & $strerror(errno))
    if not S_ISREG(st.st_mode):
      return err("artifact " & relPath & " is not a regular file")
    var hasher: Blake3Hasher
    hasher.init()
    var buf: array[65536, byte]
    while true:
      let n = posix.read(fd, addr buf[0], buf.len)
      if n < 0:
        if errno == EINTR:
          continue
        return err("artifact " & relPath & " read failed: " & $strerror(errno))
      if n == 0:
        break
      hasher.update(buf.toOpenArray(0, int(n) - 1))
    let got = hasher.finish()
    if @(got) != @(expected):
      return err("artifact " & relPath & " does not match its signed BLAKE3-256 hash")
    ok()

elif defined(windows):
  proc verifySubdirDirsNoFollowWin(aDirPath, normSubdir: string): Result[void, string] =
    ## [P6-C5] Walks `aDirPath` and EVERY intermediate/leaf segment of
    ## `normSubdir` on Windows rejecting `FILE_ATTRIBUTE_REPARSE_POINT` via
    ## `GetFileAttributesW` + `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT |
    ## FILE_FLAG_BACKUP_SEMANTICS)` + `GetFileInformationByHandleEx(FileBasicInfo)`.
    ?winCheckNoReparseDir(aDirPath)
    var cur = aDirPath
    for seg in normSubdir.split('/'):
      if seg.len == 0 or seg == "." or seg == "..":
        return err("invalid resource subdir segment: " & seg)
      cur = cur / seg
      winCheckNoReparseDir(cur).isOkOr:
        return err(
          "resource subdir component " & seg & " is not a real non-reparse directory: " &
            error
        )
    ok()

  proc verifyArtifactHashStreamingWin(
      aDirPath, canonADir, relPath: string, expected: Digest
  ): Result[void, string] =
    ## [P6-C5] Walks EVERY intermediate directory segment of `relPath` rejecting
    ## `FILE_ATTRIBUTE_REPARSE_POINT`, opens the leaf without following reparse
    ## points, checks `GetFinalPathNameByHandleW` against `canonADir / relPath`,
    ## and streams BLAKE3-256 in 64 KiB chunks (no arbitrary file-size cap).
    let parts = relPath.split('/')
    if parts.len == 0:
      return err("empty artifact path")
    var cur = aDirPath
    for i in 0 ..< parts.len - 1:
      let seg = parts[i]
      if seg.len == 0 or seg == "." or seg == ".." or '\\' in seg:
        return err("invalid artifact path segment in " & relPath)
      cur = cur / seg
      winCheckNoReparseDir(cur).isOkOr:
        return
          err("artifact directory " & relPath & " failed no-reparse check: " & error)
    let leaf = parts[^1]
    if leaf.len == 0 or leaf == "." or leaf == ".." or '\\' in leaf:
      return err("invalid artifact leaf segment in " & relPath)
    let h = winOpenRegularNoReparse(cur / leaf).valueOr:
      return err("artifact " & relPath & " failed no-reparse open: " & error)
    defer:
      winCloseFileHandle(h)
    let finalFile = winFinalPathOfHandle(h).valueOr:
      return err("artifact " & relPath & " final path check failed: " & error)
    let expectedFile = (canonADir / relPath.replace('/', '\\')).normalizedPath
    if not samePath(finalFile, expectedFile):
      return err(
        "artifact " & relPath &
          " escaped its package artifact root (canonical path mismatch)"
      )
    var hasher: Blake3Hasher
    hasher.init()
    var buf: array[65536, byte]
    while true:
      let got = winReadRaw(h, addr buf[0], buf.len).valueOr:
        return err("artifact " & relPath & " read failed: Windows error " & $error)
      if got == 0:
        break
      hasher.update(buf.toOpenArray(0, got - 1))
    let gotHash = hasher.finish()
    if @(gotHash) != @(expected):
      return err("artifact " & relPath & " does not match its signed BLAKE3-256 hash")
    ok()

func matchesHandoffRecord(h: InstanceHandoffInfo, r: InstalledRecord): bool =
  ## [G1050; D1-C4] Exact manifest commitment + signer equality.
  let a = h.manifestCommitment
  let b = r.commitment
  a.commitmentModel == b.commitmentModel and a.hashProfile == b.hashProfile and
    a.hashSuite == b.hashSuite and a.schemaRoot == b.schemaRoot and
    a.schemaSubtreeRoot == b.schemaSubtreeRoot and a.valueRoot == b.valueRoot and
    h.signerProfile == r.signer.profile and h.signerPublicKey == @(r.signer.key)

proc deriveResourceFolder*(
    mgr: ModuleInstallManager,
    module, package, version: string,
    expectedRoot: Opt[seq[byte]],
    handoff: Opt[InstanceHandoffInfo],
    subdir: string,
): Result[DerivedResource, string] =
  ## [D1-3; D1-C1; D1-C4] Derives and verifies `<pmStateDir>/install/r/<rid>/a/<subdir>`
  ## strictly from the Package Manager's verified `InstalledRecord`.
  when defined(posix) or defined(windows):
    if mgr == nil:
      return err("module install manager is not available")
    let pmStateDir = $mgr.pmStateDir
    if pmStateDir.len == 0:
      return err("package_manager is not configured in this session")
    let normSubdir = ?validateSubdir(subdir)
    let root = pmStateDir / InstallDir
    let indexBytes = block:
      let d = openDir(root).valueOr:
        return err("the Package Manager's installed store: " & error)
      defer:
        closeFd(d)
      readBelow(d, IndexName, MaxIndexBytes).valueOr:
        return err("the installed index: " & error.detail)
    let index = decodeIndex(indexBytes).valueOr:
      return err("the installed index: " & error)
    var foundEntry = Opt.none(IndexEntry)
    for e in index.records:
      if e.identity.package == package and e.identity.version == version:
        foundEntry = Opt.some(e)
        break
    if foundEntry.isNone:
      return err(package & "@" & version & " is not installed")
    let entry = foundEntry.get
    let (m, recFile) = readRecordFiles(root, entry).valueOr:
      return err(package & "@" & version & ": " & error.detail)
    let record = recFile.record
    # 1. Verify `module` is declared in `record.modules`.
    var declaresModule = false
    for md in record.modules:
      if md.module == module:
        declaresModule = true
        break
    if not declaresModule:
      return err(package & "@" & version & " does not declare module " & module)
    # 2. Authenticate manifest commitment & signer (G1050; D1-C4 #1).
    let c = m.commitment.valueOr:
      return err(package & "@" & version & "'s manifest commitment: " & error.msg)
    if c.commitmentModel != CommitmentModelId or c.hashProfile != HashProfileId or
        c.hashSuite != HashSuiteId:
      return err(
        package & "@" & version &
          "'s manifest commitment uses another model, profile or suite"
      )
    if handoff.isSome:
      let h = handoff.get
      if not h.resolved:
        return err("instance " & h.instance & "'s handoff is not verified yet")
      if h.module != module:
        return err("instance " & h.instance & " is not an instance of " & module)
      if not matchesHandoffRecord(h, record):
        return err(
          "the installed " & package & "@" & version & " does not match instance " &
            h.instance & "'s verified handoff (manifest commitment or signer mismatch)"
        )
      if expectedRoot.isSome and (
        @(record.commitment.valueRoot) != expectedRoot.get or
        @(c.valueRoot) != expectedRoot.get
      ):
        return err(
          package & "@" & version &
            "'s installed manifest commitment differs from the approved one"
        )
    else:
      if expectedRoot.isNone:
        return err(
          "resource binding without --instance requires a package pin with " &
            "expected_manifest_root"
        )
      if @(record.commitment.valueRoot) != expectedRoot.get or
          @(c.valueRoot) != expectedRoot.get:
        return err(
          package & "@" & version &
            "'s installed manifest commitment differs from the approved one"
        )
    # 3. Path-segment-exact matching, >= 1 non-binary, 0 akModuleBinary (D1-C4 #2).
    let segPrefix = normSubdir & "/"
    var matched: seq[InstalledArtifact]
    for a in record.artifacts:
      if a.path == normSubdir:
        return err(
          "resource subdir " & normSubdir & " names a file artifact, not a directory"
        )
      if a.path.startsWith(segPrefix):
        if a.kind == akModuleBinary:
          return err(
            "resource subdir " & normSubdir & " contains module-binary artifact " & a.id
          )
        matched.add(a)
    if matched.len == 0:
      return err(
        "resource subdir " & normSubdir & " contains no non-binary artifacts in " &
          package & "@" & version
      )
    # 4. Symlink-free walk + canonical prefix & containment check + BLAKE3 hash check.
    let aDirPath = root / RecordsDir / entry.rid / ArtifactsDir
    let aDir = openDir(aDirPath).valueOr:
      return err(package & "@" & version & "'s artifact directory: " & error)
    defer:
      closeFd(aDir)
    when defined(posix):
      ?verifySubdirDirsNoFollow(aDir, normSubdir)
    elif defined(windows):
      ?verifySubdirDirsNoFollowWin(aDirPath, normSubdir)
    let canonADir = ?realPathOf(aDirPath)
    let canonTarget = ?realPathOf(aDirPath / normSubdir)
    let expectedCanon =
      when defined(windows):
        (canonADir / normSubdir.replace('/', '\\')).normalizedPath
      else:
        (canonADir / normSubdir).normalizedPath
    if not samePath(canonTarget, expectedCanon):
      return err(
        "resource subdir " & normSubdir &
          " escaped its package artifact root (canonical path mismatch)"
      )
    if not isNormalizedAbsPath(canonTarget) or isRootPath(canonTarget):
      return err("derived resource path is not a normalized absolute non-root path")
    let canonWork = realPathOf($mgr.workDir).get($mgr.workDir)
    let canonStore = realPathOf($mgr.storeDir).get($mgr.storeDir)
    let canonEp = realPathOf($mgr.endpointDir).get($mgr.endpointDir)
    let canonStateRoot = realPathOf($mgr.stateRoot).get($mgr.stateRoot)
    let canonPmState = realPathOf(pmStateDir).get(pmStateDir)
    if withinDir(canonTarget, canonWork) or withinDir(canonWork, canonTarget):
      return err("derived resource folder overlaps work_dir")
    if withinDir(canonTarget, canonStore) or withinDir(canonStore, canonTarget):
      return err("derived resource folder overlaps store_dir")
    if withinDir(canonTarget, canonEp) or withinDir(canonEp, canonTarget):
      return err("derived resource folder overlaps endpoint_dir")
    if withinDir(canonTarget, canonStateRoot) or withinDir(canonStateRoot, canonTarget):
      let expectedArtifactsRoot = (
        canonPmState / InstallDir / RecordsDir / entry.rid / ArtifactsDir
      ).normalizedPath
      var validRid = entry.rid.len == 32
      for ch in entry.rid:
        if ch notin {'0' .. '9', 'a' .. 'f'}:
          validRid = false
      if not (
        validRid and withinDir(canonTarget, canonStateRoot) and
        not samePath(canonTarget, canonStateRoot) and
        withinDir(canonTarget, expectedArtifactsRoot) and
        not samePath(canonTarget, expectedArtifactsRoot)
      ):
        return
          err("derived resource folder overlaps state_root outside package artifacts")
    for a in matched:
      when defined(posix):
        ?verifyArtifactHashStreaming(aDir, a.path, a.hash)
      elif defined(windows):
        ?verifyArtifactHashStreamingWin(aDirPath, canonADir, a.path, a.hash)
    ok(
      DerivedResource(
        canonicalPath: canonTarget,
        package: LcnModuleInstallPackage(package: package, version: version),
      )
    )
  else:
    err("packaged resource validation is not supported on this platform")

{.pop.}
