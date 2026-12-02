## Read-only local-directory provider of `lcn.storage_fetch` (`lcn_local_store`).
##
## Serves content-addressed objects from `<root>/<64-char-lowercase-hex-blake3>`,
## keyed by a 32-byte BLAKE3-256 digest locator. No external dependencies, no
## network, strictly read-only.

{.used.}
{.push raises: [], gcsafe.}

import std/os
import ./lcn_local_store_kit

when defined(posix):
  import std/posix
  var O_NOFOLLOW {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
elif defined(windows):
  import std/winlean
  import ../winutil

const
  MaxRead* = 1_048_576'u32
    ## Maximum `read_object` byte count per `STORAGE-FETCH.md` §3 (1 MiB).
  DigestLen* = 32
  HexDigits = "0123456789abcdef"

type LocalStore* = ref object
  root: string

func locatorToHex*(locator: openArray[byte]): Opt[string] =
  ## Encodes a 32-byte digest locator as 64 lowercase hex characters.
  if locator.len != DigestLen:
    return Opt.none(string)
  var hex = newString(DigestLen * 2)
  for i, b in locator:
    hex[i * 2] = HexDigits[int(b shr 4)]
    hex[i * 2 + 1] = HexDigits[int(b and 0x0F'u8)]
  Opt.some(hex)

func isHex64(name: string): bool =
  if name.len != DigestLen * 2:
    return false
  for c in name:
    if c notin {'0' .. '9', 'a' .. 'f'}:
      return false
  true

func failed(
    code: LcnNSStorageFetchFailureCodeChoiceKind, detail: string
): LcnNSStorageFetchFailure =
  LcnNSStorageFetchFailure(
    code: LcnNSStorageFetchFailureCodeChoice(kind: code), detail: Opt.some(detail)
  )

proc initModule(
    _: type LocalStore, init: ModuleInit, config: LcnLocalStoreConfiguration
): Result[LocalStore, InvocationFailure] =
  discard init
  let root = config.root
  if root.len == 0 or '\0' in root or not isAbsolute(root):
    return err(moduleError("root must be an absolute path"))
  when defined(posix):
    var st: Stat
    if stat(cstring(root), st) != 0 or not S_ISDIR(st.st_mode):
      return err(moduleError("root must be an existing directory"))
  else:
    if not dirExists(root):
      return err(moduleError("root must be an existing directory"))
  ok(LocalStore(root: root))

proc status(
    m: LocalStore, request: LcnLocalStoreStatusRequest
): Result[LcnLocalStoreStatusResponse, InvocationFailure] =
  discard request
  var count = 0'u64
  try:
    for kind, name in walkDir(m.root, relative = true):
      if kind == pcFile and isHex64(name):
        when defined(posix):
          var st: Stat
          if lstat(cstring(m.root / name), st) == 0 and S_ISREG(st.st_mode):
            inc count
        elif defined(windows):
          let opened = winOpenRegularRead(m.root / name)
          if opened.isOk:
            discard closeHandle(opened.get[0])
            inc count
        else:
          inc count
  except OSError:
    return err(moduleError("root directory is not readable"))
  ok(LcnLocalStoreStatusResponse(root: m.root, objects: count))

proc fetch_readiness(
    m: LocalStore, request: LcnNSStorageFetchFetchReadinessRequest
): Result[LcnNSStorageFetchFetchReadinessResponse, InvocationFailure] =
  discard m
  discard request
  ok(
    LcnNSStorageFetchFetchReadinessResponse(
      readiness: LcnNSStorageFetchReadiness(kind: LcnNSStorageFetchReadinessKind.Ready)
    )
  )

proc stat_object(
    m: LocalStore, request: LcnNSStorageFetchStatObjectRequest
): Result[LcnNSStorageFetchStatObjectResponse, InvocationFailure] =
  type
    K = LcnNSStorageFetchStatObjectResponseKind
    C = LcnNSStorageFetchFailureCodeChoiceKind

  template refuse(e: LcnNSStorageFetchFailure): untyped =
    return ok(
      LcnNSStorageFetchStatObjectResponse(
        kind: K.Map_failure,
        arm_Map_failure: LcnNSStorageFetchStatObjectResponseARMapFailureMap(failure: e),
      )
    )

  let hexOpt = locatorToHex(request.`object`)
  if hexOpt.isNone:
    refuse(failed(C.Invalid_locator, "expected 32-byte digest locator"))
  let path = m.root / hexOpt.get
  when defined(posix):
    var st: Stat
    if lstat(cstring(path), st) != 0:
      refuse(failed(C.Unavailable, "object not found"))
    if not S_ISREG(st.st_mode) or st.st_size < 0:
      refuse(failed(C.Unavailable, "object is not a regular file"))
    let size = uint64(st.st_size)
  elif defined(windows):
    let opened = winOpenRegularRead(path).valueOr:
      if error == "not-regular":
        refuse(failed(C.Unavailable, "object is not a regular file"))
      refuse(failed(C.Unavailable, "object not found"))
    discard closeHandle(opened[0])
    let size = opened[1]
  else:
    if symlinkExists(path):
      refuse(failed(C.Unavailable, "object is not a regular file"))
    let info =
      try:
        getFileInfo(path, followSymlink = false)
      except OSError:
        refuse(failed(C.Unavailable, "object not found"))
    if info.kind != pcFile or info.size < 0:
      refuse(failed(C.Unavailable, "object is not a regular file"))
    let size = uint64(info.size)
  ok(
    LcnNSStorageFetchStatObjectResponse(
      kind: K.Map_size,
      arm_Map_size: LcnNSStorageFetchStatObjectResponseARMapSizeMap(size: size),
    )
  )

proc read_object(
    m: LocalStore, request: LcnNSStorageFetchReadObjectRequest
): Result[LcnNSStorageFetchReadObjectResponse, InvocationFailure] =
  type
    K = LcnNSStorageFetchReadObjectResponseKind
    C = LcnNSStorageFetchFailureCodeChoiceKind

  template refuse(e: LcnNSStorageFetchFailure): untyped =
    return ok(
      LcnNSStorageFetchReadObjectResponse(
        kind: K.Map_failure,
        arm_Map_failure: LcnNSStorageFetchReadObjectResponseARMapFailureMap(failure: e),
      )
    )

  # Order of checks per STORAGE-FETCH.md §3: length, locator, availability, range.
  if request.length == 0 or request.length > MaxRead:
    refuse(failed(C.Invalid_length, "length must be 1 to 1048576"))
  let hexOpt = locatorToHex(request.`object`)
  if hexOpt.isNone:
    refuse(failed(C.Invalid_locator, "expected 32-byte digest locator"))
  let path = m.root / hexOpt.get
  when defined(posix):
    let fd = posix.open(cstring(path), O_RDONLY or O_NOFOLLOW or O_NONBLOCK)
    if fd < 0:
      if errno == ELOOP:
        refuse(failed(C.Unavailable, "object is not a regular file"))
      refuse(failed(C.Unavailable, "object not found"))
    defer:
      discard posix.close(fd)
    var st: Stat
    if fstat(fd, st) != 0 or not S_ISREG(st.st_mode) or st.st_size < 0:
      refuse(failed(C.Unavailable, "object is not a regular file"))
    let size = uint64(st.st_size)
    if request.offset > size:
      refuse(failed(C.Out_of_range, "offset is past the object's end"))
    let toRead = int(min(uint64(request.length), size - request.offset))
    var data = newSeq[byte](toRead)
    var done = 0
    while done < toRead:
      let r =
        pread(fd, addr data[done], toRead - done, Off(request.offset + uint64(done)))
      if r < 0:
        if errno == EINTR:
          continue
        refuse(failed(C.Unavailable, "object read failed"))
      if r == 0:
        refuse(failed(C.Unavailable, "object truncated during read"))
      done += int(r)
  elif defined(windows):
    let (h, size) = winOpenRegularRead(path).valueOr:
      if error == "not-regular":
        refuse(failed(C.Unavailable, "object is not a regular file"))
      refuse(failed(C.Unavailable, "object not found"))
    defer:
      discard closeHandle(h)
    if request.offset > size:
      refuse(failed(C.Out_of_range, "offset is past the object's end"))
    let toRead = int(min(uint64(request.length), size - request.offset))
    var data = newSeq[byte](toRead)
    var done = 0
    while done < toRead:
      let r = winReadAt(
        h, request.offset + uint64(done), addr data[done], toRead - done
      ).valueOr:
        refuse(failed(C.Unavailable, "object read failed"))
      if r == 0:
        refuse(failed(C.Unavailable, "object truncated during read"))
      done += r
  else:
    if symlinkExists(path):
      refuse(failed(C.Unavailable, "object is not a regular file"))
    let info =
      try:
        getFileInfo(path, followSymlink = false)
      except OSError:
        refuse(failed(C.Unavailable, "object not found"))
    if info.kind != pcFile or info.size < 0:
      refuse(failed(C.Unavailable, "object is not a regular file"))
    let size = uint64(info.size)
    if request.offset > size:
      refuse(failed(C.Out_of_range, "offset is past the object's end"))
    let toRead = int(min(uint64(request.length), size - request.offset))
    var data = newSeq[byte](toRead)
    if toRead > 0:
      try:
        var f = open(path, fmRead)
        defer:
          f.close()
        f.setFilePos(int64(request.offset))
        if f.readBytes(data, 0, toRead) != toRead:
          refuse(failed(C.Unavailable, "object truncated during read"))
      except IOError, OSError:
        refuse(failed(C.Unavailable, "object read failed"))
  ok(
    LcnNSStorageFetchReadObjectResponse(
      kind: K.Map_data,
      arm_Map_data: LcnNSStorageFetchReadObjectResponseARMapDataMap(data: data),
    )
  )

exportLcnLocalStore(LocalStore)

{.pop.}
