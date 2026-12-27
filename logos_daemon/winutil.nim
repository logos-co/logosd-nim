## Windows OS helpers shared across logosd, logosctl, logos_keyholder, lcn_call
## and lcn_local_store (M12 Stage 4B). Single site for Win32 FFI bindings not
## provided by `std/winlean` or `logos_core/transport/io/sock`.
##
## NOTE: `winProcessSid` (`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` ->
## `TokenUser`) is used strictly outside `logos_core/transport/io/` for the
## daemon's own `logosctl.sock` and `lcn_call.sock` peer checks (where callers
## are independent user processes).

{.push raises: [], gcsafe.}

when defined(windows):
  import std/[monotimes, os, strutils, times, winlean]
  import results
  import logos_core/transport/io/sock except OsError

  export results

  const
    WIN_INVALID_FILE_ATTRIBUTES* = -1'i32
    WIN_FILE_ATTRIBUTE_READONLY* = 0x0000_0001'i32
    WIN_FILE_ATTRIBUTE_DIRECTORY* = 0x0000_0010'i32
    WIN_FILE_ATTRIBUTE_REPARSE_POINT* = 0x0000_0400'i32
    WIN_FILE_FLAG_OPEN_REPARSE_POINT* = 0x0020_0000'i32
    WIN_FILE_BASIC_INFO_CLASS* = 0'i32
    WIN_FILE_READ_ATTRIBUTES* = 0x0080'u32
    WIN_FILE_TYPE_DISK* = 1'u32
    WIN_DELETE* = 0x0001_0000'i32
    WIN_PROCESS_TERMINATE* = 0x0001'i32
    WIN_PROCESS_QUERY_LIMITED_INFORMATION* = 0x1000'i32
    WIN_TOKEN_QUERY* = 0x0008'i32
    WIN_TOKEN_USER* = 1'i32
    WIN_STILL_ACTIVE* = 259'i32
    WIN_STD_INPUT_HANDLE* = -10'i32
    WIN_STD_OUTPUT_HANDLE* = -11'i32
    WIN_STD_ERROR_HANDLE* = -12'i32
    WIN_ERROR_BROKEN_PIPE* = 109'u32
    WIN_ERROR_NO_DATA* = 232'u32
    WIN_ERROR_FILE_NOT_FOUND* = 2'u32
    WIN_ERROR_PATH_NOT_FOUND* = 3'u32
    WIN_ERROR_SHARING_VIOLATION* = 32'u32
    WIN_WAIT_OBJECT_0* = 0'u32
    WIN_WAIT_TIMEOUT* = 0x0000_0102'u32
    WIN_WAIT_TWO_TIMEOUT* = -1 ## `winWaitTwoHandles`: neither handle was set in time
    WIN_WAIT_TWO_FAILED* = -2 ## `winWaitTwoHandles`: the wait itself failed
    WIN_INFINITE* = -1'i32
    WIN_CTRL_C_EVENT* = 0'u32
    WIN_CTRL_BREAK_EVENT* = 1'u32
    WIN_CTRL_CLOSE_EVENT* = 2'u32
    WIN_CTRL_LOGOFF_EVENT* = 5'u32
    WIN_CTRL_SHUTDOWN_EVENT* = 6'u32
    WIN_CREATE_NEW_PROCESS_GROUP* = 0x0000_0200'u32
    WIN_CREATE_NO_WINDOW* = 0x0800_0000'u32 ## a console of its own, with no window
    WIN_FD_READ* = 0x01'i32
    WIN_FD_WRITE* = 0x02'i32
    WIN_FD_ACCEPT* = 0x08'i32
    WIN_FD_CLOSE* = 0x20'i32

  type
    WinCtrlHandler* = proc(ctrlType: uint32): WINBOOL {.stdcall.}

    WinSidAndAttrs = object
      sid: pointer
      attributes: DWORD

    WinTokenUserInfo = object
      user: WinSidAndAttrs

    WinAclSizeInfo = object
      aceCount: DWORD
      aclBytesInUse: DWORD
      aclBytesFree: DWORD

    WinAceHeader = object
      aceType: byte
      aceFlags: byte
      aceSize: uint16

    WinAccessAllowedAce = object
      header: WinAceHeader
      mask: DWORD
      sidStart: DWORD

    WinOverlapped = object
      internal: uint
      internalHigh: uint
      offset: DWORD
      offsetHigh: DWORD
      hEvent: Handle

    WinFileBasicInfo* = object
      creationTime*: int64
      lastAccessTime*: int64
      lastWriteTime*: int64
      changeTime*: int64
      fileAttributes*: DWORD

  const
    WIN_SE_FILE_OBJECT = 1'i32
    WIN_OWNER_SECURITY_INFORMATION = 0x0000_0001'u32
    WIN_DACL_SECURITY_INFORMATION = 0x0000_0004'u32
    WIN_ACL_SIZE_INFORMATION = 2'i32
    WIN_ACCESS_ALLOWED_ACE_TYPE = 0'u8
    WIN_ACCESS_DENIED_ACE_TYPE = 1'u8
    TrustedOwners = [
      "S-1-5-18", # SYSTEM
      "S-1-5-32-544", # BUILTIN\Administrators
      "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        # NT SERVICE\TrustedInstaller
    ]

  proc cGetNamedSecurityInfoW(
    pObjectName: WideCString,
    objectType: int32,
    secInfo: DWORD,
    ppsidOwner, ppsidGroup: ptr pointer,
    ppDacl, ppSacl: ptr pointer,
    ppSecDesc: ptr pointer,
  ): DWORD {.stdcall, dynlib: "advapi32", importc: "GetNamedSecurityInfoW".}

  proc cGetAclInformation(
    pAcl: pointer, pAclInfo: pointer, nLength: DWORD, infoClass: int32
  ): WINBOOL {.stdcall, dynlib: "advapi32", importc: "GetAclInformation".}

  proc cGetAce(
    pAcl: pointer, dwAceIndex: DWORD, pAce: ptr pointer
  ): WINBOOL {.stdcall, dynlib: "advapi32", importc: "GetAce".}

  proc cSetConsoleCtrlHandler(
    handler: WinCtrlHandler, add: WINBOOL
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "SetConsoleCtrlHandler".}

  proc cGenerateConsoleCtrlEvent(
    dwCtrlEvent: uint32, dwProcessGroupId: uint32
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "GenerateConsoleCtrlEvent".}

  proc cSetFilePointerEx(
    hFile: Handle, distance: int64, newPos: ptr int64, moveMethod: DWORD
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "SetFilePointerEx".}

  proc cGetProcessId(
    hProcess: Handle
  ): DWORD {.stdcall, dynlib: "kernel32", importc: "GetProcessId".}

  proc cPeekNamedPipe(
    hNamedPipe: Handle,
    lpBuffer: pointer,
    nBufferSize: DWORD,
    lpBytesRead: ptr DWORD,
    lpTotalBytesAvail: ptr DWORD,
    lpBytesLeftThisMessage: ptr DWORD,
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "PeekNamedPipe".}

  proc cOpenProcessToken(
    processHandle: Handle, desiredAccess: DWORD, tokenHandle: ptr Handle
  ): WINBOOL {.stdcall, dynlib: "advapi32", importc: "OpenProcessToken".}

  proc cGetTokenInformation(
    tokenHandle: Handle,
    tokenInfoClass: int32,
    tokenInfo: pointer,
    tokenInfoLen: DWORD,
    returnLen: ptr DWORD,
  ): WINBOOL {.stdcall, dynlib: "advapi32", importc: "GetTokenInformation".}

  proc cConvertSidToStringSidA(
    sid: pointer, strSid: ptr cstring
  ): WINBOOL {.stdcall, dynlib: "advapi32", importc: "ConvertSidToStringSidA".}

  proc cSddlToDescriptorA(
    sddl: cstring, revision: DWORD, sd: ptr pointer, size: ptr DWORD
  ): WINBOOL {.
    stdcall,
    dynlib: "advapi32",
    importc: "ConvertStringSecurityDescriptorToSecurityDescriptorA"
  .}

  proc cGetFinalPathNameByHandleW(
    h: Handle, buf: ptr Utf16Char, n: DWORD, flags: DWORD
  ): DWORD {.stdcall, dynlib: "kernel32", importc: "GetFinalPathNameByHandleW".}

  proc cLocalFree(
    hMem: pointer
  ): pointer {.stdcall, dynlib: "kernel32", importc: "LocalFree".}

  proc cCreateEventW(
    lpEventAttributes: pointer,
    bManualReset: WINBOOL,
    bInitialState: WINBOOL,
    lpName: WideCString,
  ): Handle {.stdcall, dynlib: "kernel32", importc: "CreateEventW".}

  proc cOpenEventW(
    dwDesiredAccess: DWORD, bInheritHandle: WINBOOL, lpName: WideCString
  ): Handle {.stdcall, dynlib: "kernel32", importc: "OpenEventW".}

  proc cGetFileType(
    hFile: Handle
  ): DWORD {.stdcall, dynlib: "kernel32", importc: "GetFileType".}

  proc cGetFileInformationByHandleEx(
    hFile: Handle, fileInfoClass: int32, lpFileInformation: pointer, dwBufferSize: DWORD
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "GetFileInformationByHandleEx".}

  proc cGetCurrentThread(): Handle {.
    stdcall, dynlib: "kernel32", importc: "GetCurrentThread"
  .}

  proc cDuplicateHandle(
    hSourceProcessHandle, hSourceHandle, hTargetProcessHandle: Handle,
    lpTargetHandle: ptr Handle,
    dwDesiredAccess: DWORD,
    bInheritHandle: WINBOOL,
    dwOptions: DWORD,
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "DuplicateHandle".}

  proc cCancelSynchronousIo(
    hThread: Handle
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "CancelSynchronousIo".}

  proc winIsPipeHandle*(h: Handle): bool =
    h != 0 and h != INVALID_HANDLE_VALUE and cGetFileType(h) == 3'i32 # FILE_TYPE_PIPE

  proc winDupCurrentThread*(): Handle =
    var outH: Handle = 0
    let p = getCurrentProcess()
    if cDuplicateHandle(p, cGetCurrentThread(), p, addr outH, 0, 0, 2'i32) == 0:
      return 0
    outH

  proc winCancelSyncIo*(hThread: Handle) =
    if hThread != 0 and hThread != INVALID_HANDLE_VALUE:
      discard cCancelSynchronousIo(hThread)

  proc winCreateNamedEvent*(name: string): uint =
    uint(cCreateEventW(nil, 0, 0, newWideCString(name)))

  proc winPulseNamedEvent*(name: string): bool =
    let h = cOpenEventW(DWORD(0x0002'u32), 0, newWideCString(name))
    if h == 0:
      return false
    result = winSetEvent(uint(h)) == 0
    discard closeHandle(h)

  proc winSignalDaemon*(pid: int): bool =
    ## Signals a test-hooked `logosd.exe` cleanly via its per-PID session-local
    ## event (without broadcasting `CTRL_BREAK_EVENT` to child Module Hosts).
    if pid <= 0:
      return false
    winPulseNamedEvent("Local\\lcn_logosd_ctrl_" & $pid)

  proc setConsoleCtrlHandler*(handler: WinCtrlHandler, add = true): bool =
    cSetConsoleCtrlHandler(handler, if add: 1 else: 0) != 0

  proc winGenerateCtrlBreak*(pid: int): bool =
    cGenerateConsoleCtrlEvent(WIN_CTRL_BREAK_EVENT, uint32(pid)) != 0

  proc terminateCurrentProcess*(code: int) {.noreturn.} =
    discard terminateProcess(getCurrentProcess(), code)
    quit(code)

  proc winGetProcessId*(h: uint): uint32 =
    uint32(cGetProcessId(Handle(h)))

  proc winProcessAlive*(pid: int): bool =
    if pid <= 0 or pid > int(high(int32)):
      return false
    let h = openProcess(DWORD(WIN_PROCESS_QUERY_LIMITED_INFORMATION), 0, DWORD(pid))
    if h == 0 or h == INVALID_HANDLE_VALUE:
      # Access denied means another user's live process owns that pid.
      return getLastError() == 5'i32
    defer:
      discard closeHandle(h)
    var code: int32 = 0
    if getExitCodeProcess(h, code) == 0:
      return false
    code == WIN_STILL_ACTIVE

  proc winOpenToWait*(pid: int): uint =
    ## A handle that is set once process `pid` ended, whoever gets its pid then;
    ## 0 when it cannot be opened, as when it has ended.
    let h = openProcess(SYNCHRONIZE, 0, DWORD(pid))
    if h == INVALID_HANDLE_VALUE:
      return 0
    uint(h)

  proc winSelfSid*(): Result[string, string] =
    var buf: array[256, char]
    let r = winSelfSidRaw(addr buf[0], cint(buf.len))
    if r < 0:
      return err("cannot query current user SID: " & errText(r))
    ok($cast[cstring](addr buf[0]))

  proc winProcessSid*(pid: uint32): Result[string, string] =
    ## Queries the token user SID of `pid` using `PROCESS_QUERY_LIMITED_INFORMATION`.
    ## Strictly outside `logos_core/transport/io/`.
    let hProc = openProcess(DWORD(WIN_PROCESS_QUERY_LIMITED_INFORMATION), 0, DWORD(pid))
    if hProc == 0 or hProc == INVALID_HANDLE_VALUE:
      return
        err("cannot open peer process " & $pid & ": Windows error " & $getLastError())
    defer:
      discard closeHandle(hProc)
    var hTok: Handle = 0
    if cOpenProcessToken(hProc, DWORD(WIN_TOKEN_QUERY), addr hTok) == 0:
      return err("cannot open peer token: Windows error " & $getLastError())
    defer:
      discard closeHandle(hTok)
    var needed: DWORD = 0
    discard cGetTokenInformation(hTok, WIN_TOKEN_USER, nil, 0, addr needed)
    if needed == 0 or needed > 65_536:
      return err("cannot query peer token user: Windows error " & $getLastError())
    var buf = newSeq[byte](int(needed))
    if cGetTokenInformation(hTok, WIN_TOKEN_USER, addr buf[0], needed, addr needed) == 0:
      return err("cannot read peer token user: Windows error " & $getLastError())
    let tu = cast[ptr WinTokenUserInfo](addr buf[0])
    var sidCStr: cstring = nil
    if cConvertSidToStringSidA(tu.user.sid, addr sidCStr) == 0 or sidCStr == nil:
      return err("cannot format peer SID: Windows error " & $getLastError())
    let res = $sidCStr
    discard cLocalFree(cast[pointer](sidCStr))
    ok(res)

  proc winWaitHandle*(h: uint, timeoutMs: int): uint32 =
    uint32(waitForSingleObject(Handle(h), int32(timeoutMs)))

  proc winWaitTwoHandles*(h0, h1: uint, timeoutMs: int): int =
    ## Waits for `h0` or `h1`. Returns `0` for `h0`, `1` for `h1`,
    ## `WIN_WAIT_TWO_TIMEOUT` when neither was set within `timeoutMs`, and
    ## `WIN_WAIT_TWO_FAILED` when the wait itself failed. Both are negative, so
    ## a caller that ends on `< 0` treats them alike. [IMPL; v0.6.1 review H2]
    ## A caller with a finite timeout tells them apart.
    var hs: WOHandleArray
    hs[0] = Handle(h0)
    hs[1] = Handle(h1)
    let ms =
      if timeoutMs < 0:
        DWORD(-1'i32)
      else:
        DWORD(timeoutMs)
    let w = uint32(waitForMultipleObjects(2, addr hs, 0, ms))
    if w == WIN_WAIT_OBJECT_0:
      return 0
    if w == WIN_WAIT_OBJECT_0 + 1'u32:
      return 1
    if w == WIN_WAIT_TIMEOUT:
      return WIN_WAIT_TWO_TIMEOUT
    WIN_WAIT_TWO_FAILED

  proc winCreateManualEvent*(): uint =
    ## An event that stays set, for every waiter: `winCreateEvent`'s wakes one. 0: none.
    uint(createEvent(nil, 1, 0, nil))

  proc winIsSet*(ev: uint): bool =
    ## Whether a manual-reset event is set; false for no event.
    ev != 0 and winWaitHandle(ev, 0) == WIN_WAIT_OBJECT_0

  proc winEntryExists*(path: string): bool =
    if path.len == 0:
      return false
    getFileAttributesW(newWideCString(path)) != WIN_INVALID_FILE_ATTRIBUTES

  proc winEntry*(path: string): Result[bool, uint32] =
    ## [G1429] Whether `path` is there; the error where Windows says neither.
    let wpath = newWideCString(path)
    if getFileAttributesW(wpath) != WIN_INVALID_FILE_ATTRIBUTES:
      return ok(true)
    let e = uint32(getLastError())
    if e == WIN_ERROR_FILE_NOT_FOUND:
      ok(false)
    else:
      err(e)

  proc winLinkAbove*(dir: string): Opt[string] =
    ## [G1429] The first junction or symbolic link above `dir`, from the drive down.
    for up in dir.parentDirs(fromRoot = true, inclusive = false):
      let attrs = getFileAttributesW(newWideCString(up))
      if attrs != WIN_INVALID_FILE_ATTRIBUTES and
          (attrs and WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0:
        return Opt.some(up.normalizePathEnd)

  proc winClearReadOnly(path: string, attrs: int32) =
    if (attrs and WIN_FILE_ATTRIBUTE_READONLY) != 0:
      discard setFileAttributesW(
        newWideCString(path), attrs and (not WIN_FILE_ATTRIBUTE_READONLY)
      )

  proc winRemoveTreeNoFollow*(path: string): Result[void, string] =
    ## Removes `path` without traversing any reparse point (junction or symlink),
    ## clearing read-only attributes where needed.
    let wpath = newWideCString(path)
    let attrs = getFileAttributesW(wpath)
    if attrs == WIN_INVALID_FILE_ATTRIBUTES:
      let e = uint32(getLastError())
      if e == WIN_ERROR_FILE_NOT_FOUND or e == WIN_ERROR_PATH_NOT_FOUND:
        return ok()
      return err("cannot inspect " & path & ": Windows error " & $e)
    winClearReadOnly(path, attrs)
    if (attrs and WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0:
      if (attrs and WIN_FILE_ATTRIBUTE_DIRECTORY) != 0:
        if removeDirectoryW(wpath) == 0:
          let e = uint32(getLastError())
          if e != WIN_ERROR_FILE_NOT_FOUND and e != WIN_ERROR_PATH_NOT_FOUND:
            return err("cannot remove reparse dir " & path & ": Windows error " & $e)
      else:
        if deleteFileW(wpath) == 0:
          let e = uint32(getLastError())
          if e != WIN_ERROR_FILE_NOT_FOUND and e != WIN_ERROR_PATH_NOT_FOUND:
            return err("cannot remove reparse file " & path & ": Windows error " & $e)
      return ok()
    if (attrs and WIN_FILE_ATTRIBUTE_DIRECTORY) == 0:
      if deleteFileW(wpath) == 0:
        let e = uint32(getLastError())
        if e != WIN_ERROR_FILE_NOT_FOUND and e != WIN_ERROR_PATH_NOT_FOUND:
          return err("cannot remove " & path & ": Windows error " & $e)
      return ok()
    var names: seq[string]
    try:
      for _, name in walkDir(path, relative = true, checkDir = true):
        names.add(name)
    except OSError as e:
      return err("cannot list " & path & ": " & e.msg)
    for n in names:
      ?winRemoveTreeNoFollow(path / n)
    if removeDirectoryW(wpath) == 0:
      let e = uint32(getLastError())
      if e != WIN_ERROR_FILE_NOT_FOUND and e != WIN_ERROR_PATH_NOT_FOUND:
        return err("cannot remove directory " & path & ": Windows error " & $e)
    ok()

  proc winFinalPath*(path: string): Result[string, string] =
    var buf: array[4096, char]
    let n = winFinalPathRaw(cstring(path), addr buf[0], cint(buf.len))
    if n < 0:
      return err(path & ": " & errText(n))
    var s = newString(n)
    if n > 0:
      copyMem(addr s[0], addr buf[0], n)
    ok(s)

  proc winResolvedPath*(path: string): Result[string, string] =
    ## `winFinalPath` through a link at the last component too, as `realpath`.
    let h = createFileW(
      newWideCString(path),
      0,
      FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE,
      nil,
      OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err(path & ": Windows error " & $getLastError())
    defer:
      discard closeHandle(h)
    var buf: array[4096, Utf16Char]
    let n = cGetFinalPathNameByHandleW(h, addr buf[0], DWORD(buf.len), 0)
    if n <= 0 or n >= buf.len:
      return err(path & ": Windows error " & $getLastError())
    var s = $cast[WideCString](addr buf[0])
    s.removePrefix("\\\\?\\")
    ok(s)

  proc winProtectPath*(path: string, isDir = false): Result[void, string] =
    ## Sets a protected self-only DACL on `path` (`sock.winProtectPath`).
    var errBuf: array[256, char]
    let r = sock.winProtectPath(
      cstring(path), if isDir: 1'i32 else: 0'i32, addr errBuf[0], cint(errBuf.len)
    )
    if r < 0:
      return err($cast[cstring](addr errBuf[0]))
    ok()

  proc winDaclSelfOnly*(path: string): bool =
    ## True iff `path`'s non-null DACL grants access only to the current user SID
    ## (allowing ACEs inherited from a protected self-only parent directory).
    let selfSid = winSelfSid().valueOr:
      return false
    var pDacl: pointer = nil
    var pSd: pointer = nil
    if cGetNamedSecurityInfoW(
      newWideCString(path),
      WIN_SE_FILE_OBJECT,
      DWORD(WIN_DACL_SECURITY_INFORMATION),
      nil,
      nil,
      addr pDacl,
      nil,
      addr pSd,
    ) != 0:
      return false
    defer:
      if pSd != nil:
        discard cLocalFree(pSd)
    if pDacl == nil:
      return false
    var asi: WinAclSizeInfo
    if cGetAclInformation(
      pDacl, addr asi, DWORD(sizeof(WinAclSizeInfo)), WIN_ACL_SIZE_INFORMATION
    ) == 0:
      return false
    var sawSelf = false
    for i in 0'u32 ..< uint32(asi.aceCount):
      var acePtr: pointer = nil
      if cGetAce(pDacl, DWORD(i), addr acePtr) == 0 or acePtr == nil:
        return false
      let hdr = cast[ptr WinAceHeader](acePtr)
      if hdr.aceType == WIN_ACCESS_ALLOWED_ACE_TYPE:
        let aa = cast[ptr WinAccessAllowedAce](acePtr)
        var sidStr: cstring = nil
        if cConvertSidToStringSidA(addr aa.sidStart, addr sidStr) == 0 or sidStr == nil:
          return false
        let s = $sidStr
        discard cLocalFree(cast[pointer](sidStr))
        if s == selfSid:
          sawSelf = true
        else:
          return false
      elif hdr.aceType != WIN_ACCESS_DENIED_ACE_TYPE:
        return false # a conditional or object entry may grant someone else
    sawSelf

  proc winOwnerTrusted*(path: string): bool =
    ## [IMPL; as core's G742] Whether `path` is owned by this user or by SYSTEM,
    ## Administrators or TrustedInstaller, which have every right anyway: an
    ## elevated process' files belong to Administrators. Any other owner may
    ## change the DACL at any time.
    let selfSid = winSelfSid().valueOr:
      return false
    var pOwner: pointer = nil
    var pSd: pointer = nil
    if cGetNamedSecurityInfoW(
      newWideCString(path),
      WIN_SE_FILE_OBJECT,
      DWORD(WIN_OWNER_SECURITY_INFORMATION),
      addr pOwner,
      nil,
      nil,
      nil,
      addr pSd,
    ) != 0:
      return false
    defer:
      if pSd != nil:
        discard cLocalFree(pSd)
    if pOwner == nil:
      return false
    var sidStr: cstring = nil
    if cConvertSidToStringSidA(pOwner, addr sidStr) == 0 or sidStr == nil:
      return false
    let owner = $sidStr
    discard cLocalFree(cast[pointer](sidStr))
    owner == selfSid or owner in TrustedOwners

  proc winCheckSelfOnlyFile*(path: string): Result[bool, string] =
    ## Verifies `path` is a regular non-reparse file that nobody else owns
    ## (`winOwnerTrusted`), with a self-only DACL (never following links).
    ## `ok(false)` when absent.
    var info: WinFileInfo
    let r = winFileInfo(cstring(path), addr info)
    if r < 0:
      if cint(-r) == sock.ENOENT:
        return ok(false)
      return err(path & " cannot be read: " & errText(r))
    if info.is_reparse != 0 or info.is_dir != 0:
      return err(path & " is not a regular file")
    if not winOwnerTrusted(path):
      return err(path & " is owned by another user")
    # Not `info.dacl_protected_self_only`: core 0.5.0 passes over a conditional entry.
    if not winDaclSelfOnly(path):
      return err(path & " is accessible to group or other")
    ok(true)

  proc winWriteHandleTruncate*(h: Handle, text: string): bool =
    var newPos: int64 = 0
    if cSetFilePointerEx(h, 0, addr newPos, 0) == 0:
      return false
    var off = 0
    while off < text.len:
      var written: int32 = 0
      if writeFile(h, unsafeAddr text[off], int32(text.len - off), addr written, nil) ==
          0:
        return false
      off += int(written)
    discard setEndOfFile(h)
    true

  proc winReadUnlockedTail*(
      path: string, offset: int64, maxBytes: int
  ): Result[string, string] =
    ## Reads up to `maxBytes` starting at `offset` from `path` with full share
    ## modes, bypassing any mandatory Windows byte-range lock on bytes `< offset`.
    let h = createFileW(
      newWideCString(path),
      GENERIC_READ,
      FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE,
      nil,
      OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err("cannot open " & path)
    defer:
      discard closeHandle(h)
    var newPos: int64 = 0
    if cSetFilePointerEx(h, offset, addr newPos, 0) == 0:
      return err("cannot seek " & path)
    var buf = newString(maxBytes + 1)
    var got: int32 = 0
    if readFile(h, addr buf[0], int32(maxBytes + 1), addr got, nil) == 0:
      return err("cannot read " & path)
    if int(got) > maxBytes:
      return err("record too large")
    buf.setLen(int(got))
    ok(buf)

  proc winOverwriteRegularNoReparse*(path: string, n: int) =
    if n <= 0:
      return
    let h = createFileW(
      newWideCString(path),
      GENERIC_WRITE,
      0,
      nil,
      OPEN_EXISTING,
      WIN_FILE_FLAG_OPEN_REPARSE_POINT,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return
    defer:
      discard closeHandle(h)
    var info: BY_HANDLE_FILE_INFORMATION
    if getFileInformationByHandle(h, addr info) == 0:
      return
    if (info.dwFileAttributes and WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0 or
        (info.dwFileAttributes and WIN_FILE_ATTRIBUTE_DIRECTORY) != 0:
      return
    var zeros = newSeq[byte](n)
    var off = 0
    while off < zeros.len:
      var written: int32 = 0
      if writeFile(h, addr zeros[off], int32(zeros.len - off), addr written, nil) == 0:
        break
      off += int(written)
    discard flushFileBuffers(h)

  proc winOpenRegularRead*(path: string): Result[(Handle, uint64), string] =
    ## Opens `path` for read without following a reparse point at the leaf,
    ## refusing reparse points and directories.
    let h = createFileW(
      newWideCString(path),
      GENERIC_READ,
      FILE_SHARE_READ,
      nil,
      OPEN_EXISTING,
      WIN_FILE_FLAG_OPEN_REPARSE_POINT,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err("not-found")
    var info: BY_HANDLE_FILE_INFORMATION
    if getFileInformationByHandle(h, addr info) == 0:
      discard closeHandle(h)
      return err("not-regular")
    if (info.dwFileAttributes and WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0 or
        (info.dwFileAttributes and WIN_FILE_ATTRIBUTE_DIRECTORY) != 0:
      discard closeHandle(h)
      return err("not-regular")
    let size = (uint64(info.nFileSizeHigh) shl 32) or uint64(info.nFileSizeLow)
    ok((h, size))

  proc winReadAt*(
      h: Handle, offset: uint64, dst: pointer, n: int
  ): Result[int, string] =
    ## Positioned read (like POSIX `pread`) using `OVERLAPPED` offset.
    if n <= 0:
      return ok(0)
    var ov = WinOverlapped(
      offset: DWORD(offset and 0xFFFF_FFFF'u64), offsetHigh: DWORD(offset shr 32)
    )
    var got: int32 = 0
    if readFile(h, dst, int32(n), addr got, addr ov) == 0:
      let e = uint32(getLastError())
      if e == 38'u32: # ERROR_HANDLE_EOF
        return ok(0)
      return err("Windows error " & $e)
    ok(int(got))

  proc winOpenExclWrite*(
      path: string, inherit = false, shareDelete = false
  ): Result[Handle, string] =
    ## A new file of this user's only, from its creation (`winProtectPath`'s
    ## DACL). `shareDelete`: it can be renamed while open.
    let sddl = "D:P(A;;FA;;;" & ?winSelfSid() & ")"
    var sd: pointer = nil
    if cSddlToDescriptorA(cstring(sddl), 1, addr sd, nil) == 0:
      return err("cannot make " & path & ": Windows error " & $getLastError())
    defer:
      discard cLocalFree(sd)
    var sa = SECURITY_ATTRIBUTES(
      nLength: int32(sizeof(SECURITY_ATTRIBUTES)),
      lpSecurityDescriptor: sd,
      bInheritHandle: if inherit: 1 else: 0,
    )
    let h = createFileW(
      newWideCString(path),
      GENERIC_WRITE,
      if shareDelete:
        FILE_SHARE_READ or FILE_SHARE_DELETE
      else:
        FILE_SHARE_READ,
      addr sa,
      CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      let e = getLastError()
      if e == 80'i32: # ERROR_FILE_EXISTS
        return err("cannot make " & path & ": file exists")
      return err("cannot make " & path & ": Windows error " & $e)
    var errBuf: array[256, char]
    if winProtectPath(cstring(path), 0'i32, addr errBuf[0], cint(errBuf.len)) < 0:
      discard closeHandle(h)
      discard winDeleteFile(cstring(path))
      return err("cannot protect " & path & ": " & $cast[cstring](addr errBuf[0]))
    ok(h)

  proc winOpenNullRead*(inherit = true): Result[Handle, string] =
    var sa = SECURITY_ATTRIBUTES(
      nLength: int32(sizeof(SECURITY_ATTRIBUTES)),
      lpSecurityDescriptor: nil,
      bInheritHandle: if inherit: 1 else: 0,
    )
    let h = createFileW(
      newWideCString("NUL"),
      GENERIC_READ,
      FILE_SHARE_READ or FILE_SHARE_WRITE,
      addr sa,
      OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err("cannot open NUL: Windows error " & $getLastError())
    ok(h)

  proc winOpenReadFile*(path: string): Result[Handle, string] =
    let h = createFileW(
      newWideCString(path),
      GENERIC_READ,
      FILE_SHARE_READ,
      nil,
      OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err(path & ": Windows error " & $getLastError())
    ok(h)

  proc winStdHandle*(stdId: int32): Handle =
    getStdHandle(stdId)

  proc winIsTty*(stdId: int32): bool =
    let h = getStdHandle(stdId)
    if h == 0 or h == INVALID_HANDLE_VALUE:
      return false
    var mode: DWORD = 0
    getConsoleMode(h, addr mode) != 0

  proc winWriteRaw*(h: Handle, p: pointer, n: int): Result[int, uint32] =
    if n <= 0:
      return ok(0)
    var written: int32 = 0
    if writeFile(h, p, int32(n), addr written, nil) == 0:
      return err(uint32(getLastError()))
    ok(int(written))

  proc winReadRaw*(h: Handle, p: pointer, n: int): Result[int, uint32] =
    if n <= 0:
      return ok(0)
    var got: int32 = 0
    if readFile(h, p, int32(n), addr got, nil) == 0:
      let e = uint32(getLastError())
      if e == WIN_ERROR_BROKEN_PIPE:
        return ok(0)
      return err(e)
    ok(int(got))

  const ConsoleCancelMs = 1_000
    ## [IMPL] How long a console read that gave nothing waits for Ctrl+C's
    ## handler, which comes after the read (0.4 to 0.6 ms on winvm.lan). An end
    ## typed with Ctrl+Z takes this much longer.

  proc winReadCancelable*(
      h: Handle, p: pointer, n: int, cancelEv: uint
  ): Result[int, uint32] =
    ## Reads up to `n` bytes from `h`. If `cancelEv != 0` and `h` is a pipe,
    ## polls with `PeekNamedPipe` so `cancelEv` interrupts a blocked pipe read
    ## (returning `ok(-1)` when cancelled). Ctrl+C ends a console's `ReadFile`
    ## with success, no bytes and no last error, as Ctrl+Z does: only `cancelEv`,
    ## set by the handler a moment later, tells them apart.
    if n <= 0:
      return ok(0)
    if cancelEv != 0:
      while true:
        if winWaitHandle(cancelEv, 0) == WIN_WAIT_OBJECT_0:
          return ok(-1)
        var avail: DWORD = 0
        if cPeekNamedPipe(h, nil, 0, nil, addr avail, nil) == 0:
          let e = uint32(getLastError())
          if e == WIN_ERROR_BROKEN_PIPE:
            return ok(0)
          # Not a pipe (e.g. regular file, console): fall through to blocking ReadFile.
          break
        if avail > 0:
          return winReadRaw(h, p, min(n, int(avail)))
        if winWaitHandle(cancelEv, 10) == WIN_WAIT_OBJECT_0:
          return ok(-1)
    let got = winReadRaw(h, p, n)
    if cancelEv != 0 and got.isOk and got.get == 0:
      var mode: DWORD = 0
      if getConsoleMode(h, addr mode) != 0 and
          winWaitHandle(cancelEv, ConsoleCancelMs) == WIN_WAIT_OBJECT_0:
        return ok(-1)
    got

  proc winWriteAllHandle*(h: Handle, p: pointer, n: int): Result[void, uint32] =
    var off = 0
    while off < n:
      let dst = cast[pointer](cast[uint](p) + uint(off))
      let w = ?winWriteRaw(h, dst, n - off)
      if w <= 0:
        return err(WIN_ERROR_BROKEN_PIPE)
      off += w
    ok()

  proc winWaitSocket*(
      fd: cint, writeMode: bool, timeoutMs: int, wakeEv: uint = 0, stopEv: uint = 0
  ): Result[(bool, bool), string] =
    ## Polls one AF_UNIX socket (plus optional `wakeEv`) using `winPollSockets`.
    ## Returns `(socketReady, wakeSignaled)`. `stopEv`, a manual-reset event, ends
    ## the wait too and is in neither: the caller asks it (`winIsSet`).
    if stopEv != 0:
      let (ready, woken) = ?winWaitSocket(fd, writeMode, 0, wakeEv)
      if ready or woken or timeoutMs == 0 or winIsSet(stopEv):
        return ok((ready, woken))
      if fd < 0 or wakeEv == 0:
        # `winPollSockets` waits for one event beside the socket.
        if fd < 0 and wakeEv != 0:
          return ok((false, winWaitTwoHandles(wakeEv, stopEv, timeoutMs) == 0))
        let (r, _) = ?winWaitSocket(fd, writeMode, timeoutMs, stopEv)
        return ok((r, false))
      let ev = winCreateEvent()
      if ev == 0:
        return err("CreateEvent failed")
      defer:
        discard winCloseHandle(ev)
      let mask = (if writeMode: WIN_FD_WRITE else: WIN_FD_READ) or WIN_FD_CLOSE
      let es = winEventSelect(fd, ev, mask) # what is ready already sets `ev` too
      if es < 0:
        return err("WSAEventSelect: " & errText(es))
      var hs: WOHandleArray
      hs[0] = Handle(wakeEv)
      hs[1] = Handle(ev)
      hs[2] = Handle(stopEv)
      let w = uint32(
        waitForMultipleObjects(
          3,
          addr hs,
          0,
          if timeoutMs < 0:
            DWORD(-1'i32)
          else:
            DWORD(timeoutMs),
        )
      )
      discard winEventSelect(fd, 0'u, 0'i32)
      if w > WIN_WAIT_OBJECT_0 + 2'u32 and w != WIN_WAIT_TIMEOUT:
        return err("WaitForMultipleObjects failed")
      let (now, _) = ?winWaitSocket(fd, writeMode, 0)
      return ok((now, w == WIN_WAIT_OBJECT_0))
    var sockArr: array[1, cint] = [fd]
    var readyOut: array[1, uint8] = [0'u8]
    var wakeOut: cint = 0
    let nfds = if fd >= 0: 1'i32 else: 0'i32
    let pFds =
      if nfds > 0:
        addr sockArr[0]
      else:
        nil
    let pReady =
      if nfds > 0:
        addr readyOut[0]
      else:
        nil
    let r = winPollSockets(
      wakeEv,
      pFds,
      nfds,
      if writeMode: 1'i32 else: 0'i32,
      cint(timeoutMs),
      pReady,
      addr wakeOut,
    )
    if r < 0:
      return err("poll: " & errText(r))
    ok((readyOut[0] != 0'u8, wakeOut != 0'i32))

  proc winGracefulClose*(fd: cint, waitMs = 500) =
    ## Sends FIN (`SD_SEND`) and drains peer input briefly before `closesocket`,
    ## preventing `afunix.sys` from sending an abortive RST that discards unread
    ## refusal bytes on the client when unread request bytes remain buffered.
    if fd < 0:
      return
    discard shutdownWrite(fd)
    var buf: array[512, byte]
    let until = getMonoTime() + initDuration(milliseconds = waitMs)
    while true:
      let left = int(inMilliseconds(until - getMonoTime()))
      if left <= 0:
        break
      let r = sockRecv(fd, addr buf[0], csize_t(buf.len))
      if r == 0:
        break
      if r > 0:
        continue
      if not wouldBlock(r):
        break
      if winWaitSocket(fd, false, left).isErr:
        break
    discard fdClose(fd)

  proc winQuoteArg*(arg: string): string =
    ## Quotes one argument per Windows `CommandLineToArgvW` rules.
    if arg.len > 0 and arg.find({' ', '\t', '"'}) < 0:
      return arg
    result = "\""
    var backslashes = 0
    for c in arg:
      if c == '\\':
        inc backslashes
      elif c == '"':
        for _ in 0 ..< backslashes * 2 + 1:
          result.add('\\')
        result.add('"')
        backslashes = 0
      else:
        for _ in 0 ..< backslashes:
          result.add('\\')
        backslashes = 0
        result.add(c)
    for _ in 0 ..< backslashes * 2:
      result.add('\\')
    result.add('"')

  proc winTerminatePid*(pid: int, exitCode = 1'i32): bool =
    ## Force-terminates process `pid` via `TerminateProcess`.
    if pid <= 0 or pid > int(high(int32)):
      return false
    let h = openProcess(DWORD(WIN_PROCESS_TERMINATE), 0, DWORD(pid))
    if h == 0 or h == INVALID_HANDLE_VALUE:
      return false
    defer:
      discard closeHandle(h)
    terminateProcess(h, exitCode) != 0

  proc winCloseFileHandle*(h: Handle) =
    if h != 0 and h != INVALID_HANDLE_VALUE:
      discard closeHandle(h)

  proc winFinalPathOfHandle*(h: Handle): Result[string, string] =
    ## Resolves the normalized DOS final path for an already-open Win32 handle,
    ## stripping `\\?\` and rejecting network UNC paths.
    var buf: array[4096, Utf16Char]
    let n = cGetFinalPathNameByHandleW(h, addr buf[0], DWORD(buf.len), 0)
    if n == 0 or n >= DWORD(buf.len):
      return err("GetFinalPathNameByHandleW failed: Windows error " & $getLastError())
    var s = $cast[WideCString](addr buf[0])
    if s.startsWith("\\\\?\\UNC\\") or s.startsWith("\\\\"):
      if s.startsWith("\\\\?\\") and not s.startsWith("\\\\?\\UNC\\"):
        s.removePrefix("\\\\?\\")
      else:
        return err("network UNC path is not allowed")
    ok(s)

  proc winCheckNoReparseDir*(path: string): Result[void, string] =
    ## [P6-C5] Verifies `path` is a real non-reparse directory using BOTH
    ## `GetFileAttributesW` and `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT |
    ## FILE_FLAG_BACKUP_SEMANTICS)` + `GetFileInformationByHandleEx(FileBasicInfo)`,
    ## rejecting NTFS symlinks, junctions, and mount points fail-closed.
    let wpath = newWideCString(path)
    let attrs = getFileAttributesW(wpath)
    if attrs == WIN_INVALID_FILE_ATTRIBUTES:
      return err(path & ": Windows error " & $getLastError())
    if (attrs and WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0:
      return err(path & " is a reparse point (symlink or junction)")
    if (attrs and WIN_FILE_ATTRIBUTE_DIRECTORY) == 0:
      return err(path & " is not a directory")
    let h = createFileW(
      wpath,
      DWORD(WIN_FILE_READ_ATTRIBUTES),
      FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE,
      nil,
      OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS or WIN_FILE_FLAG_OPEN_REPARSE_POINT,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err("cannot open directory " & path & ": Windows error " & $getLastError())
    defer:
      discard closeHandle(h)
    var basic: WinFileBasicInfo
    if cGetFileInformationByHandleEx(
      h, WIN_FILE_BASIC_INFO_CLASS, addr basic, DWORD(sizeof(WinFileBasicInfo))
    ) == 0:
      return err(
        "GetFileInformationByHandleEx(FileBasicInfo) failed for " & path &
          ": Windows error " & $getLastError()
      )
    let hAttrs = int32(basic.fileAttributes)
    if (hAttrs and WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0:
      return err(path & " is a reparse point (symlink or junction)")
    if (hAttrs and WIN_FILE_ATTRIBUTE_DIRECTORY) == 0:
      return err(path & " is not a directory")
    ok()

  proc winOpenRegularNoReparse*(path: string): Result[Handle, string] =
    ## [P6-C5] Opens `path` for streaming read using `GetFileAttributesW` +
    ## `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` +
    ## `GetFileInformationByHandleEx(FileBasicInfo)` + `FILE_TYPE_DISK`,
    ## rejecting reparse points, directories, and non-disk handles fail-closed.
    let wpath = newWideCString(path)
    let attrs = getFileAttributesW(wpath)
    if attrs == WIN_INVALID_FILE_ATTRIBUTES:
      return err(path & ": Windows error " & $getLastError())
    if (attrs and WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0:
      return err(path & " is a reparse point (symlink)")
    if (attrs and WIN_FILE_ATTRIBUTE_DIRECTORY) != 0:
      return err(path & " is a directory, not a regular file")
    let h = createFileW(
      wpath, GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING,
      WIN_FILE_FLAG_OPEN_REPARSE_POINT, 0,
    )
    if h == INVALID_HANDLE_VALUE:
      return err("cannot open " & path & ": Windows error " & $getLastError())
    var basic: WinFileBasicInfo
    if cGetFileInformationByHandleEx(
      h, WIN_FILE_BASIC_INFO_CLASS, addr basic, DWORD(sizeof(WinFileBasicInfo))
    ) == 0:
      let e = getLastError()
      discard closeHandle(h)
      return err(
        "GetFileInformationByHandleEx(FileBasicInfo) failed for " & path &
          ": Windows error " & $e
      )
    let hAttrs = int32(basic.fileAttributes)
    if (hAttrs and WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0:
      discard closeHandle(h)
      return err(path & " is a reparse point (symlink)")
    if (hAttrs and WIN_FILE_ATTRIBUTE_DIRECTORY) != 0:
      discard closeHandle(h)
      return err(path & " is a directory, not a regular file")
    if cGetFileType(h) != DWORD(WIN_FILE_TYPE_DISK):
      discard closeHandle(h)
      return err(path & " is not a disk regular file")
    ok(h)

  proc winHeldOpen*(path: string, replacing = false): bool =
    ## [G1429] Whether another program has `path` open in a way that refuses a read of it,
    ## or its replacement: for the words of an error that has come already.
    let h = createFileW(
      newWideCString(path),
      if replacing: WIN_DELETE else: GENERIC_READ,
      if replacing:
        FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE
      else:
        FILE_SHARE_READ,
      nil,
      OPEN_EXISTING,
      WIN_FILE_FLAG_OPEN_REPARSE_POINT,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      return uint32(getLastError()) == WIN_ERROR_SHARING_VIOLATION
    discard closeHandle(h)
    false

  proc winQuoteCmdLine*(args: openArray[string]): string =
    var parts: seq[string]
    for a in args:
      parts.add(winQuoteArg(a))
    parts.join(" ")

{.pop.}
