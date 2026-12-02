## Another process of this user, read through the operating system, for
## `test_daemon_start` (DECISIONS G560): the environment it started with, its
## working directory, whether it is still alive. `/proc` on Linux; on macOS
## `sysctl(KERN_PROCARGS2)` and `proc_pidinfo`.

import std/strutils

when defined(posix):
  import std/posix
elif defined(windows):
  import ../../logos_daemon/winutil

when defined(linux):
  import std/os

when defined(macosx):
  proc cSysctl(
    name: ptr cint,
    namelen: cuint,
    oldp: pointer,
    oldlenp: ptr csize_t,
    newp: pointer,
    newlen: csize_t,
  ): cint {.importc: "sysctl", header: "<sys/sysctl.h>".}

  type
    VnodeInfoPath {.importc: "struct vnode_info_path", header: "<sys/proc_info.h>".} = object
      vip_path: array[1024, char]

    ProcVnodePathInfo {.
      importc: "struct proc_vnodepathinfo", header: "<sys/proc_info.h>"
    .} = object
      pvi_cdir: VnodeInfoPath

  proc procPidInfo(
    pid: cint, flavor: cint, arg: uint64, buffer: pointer, size: cint
  ): cint {.importc: "proc_pidinfo", header: "<libproc.h>".}

  const
    CtlKern = 1
    KernProcargs2 = 49
    ProcPidVnodePathInfo = 9

proc processEnv*(pid: int): seq[string] =
  ## `NAME=value` for each variable of `pid`'s environment as it started.
  when defined(linux):
    for e in readFile("/proc/" & $pid & "/environ").split('\0'):
      if e.len > 0:
        result.add(e)
  elif defined(macosx):
    # The buffer: argc, the program's path and its padding, argc arguments,
    # then the environment up to an empty string.
    var mib = [cint(CtlKern), cint(KernProcargs2), cint(pid)]
    var size: csize_t = 0
    doAssert cSysctl(addr mib[0], 3, nil, addr size, nil, 0) == 0,
      "KERN_PROCARGS2 size: " & $strerror(errno)
    var buf = newString(int(size))
    doAssert cSysctl(addr mib[0], 3, addr buf[0], addr size, nil, 0) == 0,
      "KERN_PROCARGS2: " & $strerror(errno)
    buf.setLen(int(size))
    var argc: cint
    copyMem(addr argc, addr buf[0], sizeof(cint))
    var i = sizeof(cint)
    while i < buf.len and buf[i] != '\0':
      inc i
    while i < buf.len and buf[i] == '\0':
      inc i
    var n = 0
    while i < buf.len and n < int(argc):
      while i < buf.len and buf[i] != '\0':
        inc i
      inc i
      inc n
    while i < buf.len:
      let start = i
      while i < buf.len and buf[i] != '\0':
        inc i
      if i == start:
        break
      result.add(buf[start ..< i])
      inc i

proc processCwd*(pid: int): string =
  ## `pid`'s working directory.
  when defined(linux):
    expandSymlink("/proc/" & $pid & "/cwd")
  elif defined(macosx):
    var info: ProcVnodePathInfo
    let n = procPidInfo(
      cint(pid), ProcPidVnodePathInfo, 0, addr info, cint(sizeof(ProcVnodePathInfo))
    )
    doAssert n == cint(sizeof(ProcVnodePathInfo)),
      "PROC_PIDVNODEPATHINFO: " & $strerror(errno)
    $cast[cstring](addr info.pvi_cdir.vip_path[0])

proc processLives*(pid: int): bool =
  ## Whether `pid` runs: a zombie does not. A process this one did not start
  ## is reaped by whoever adopted it, which in a build sandbox may be late.
  when defined(posix):
    if kill(Pid(pid), 0) != 0 and errno == ESRCH:
      return false
    when defined(linux):
      try:
        let stat = readFile("/proc/" & $pid & "/stat")
        let at = stat.rfind(')')
        if at >= 0 and at + 2 < stat.len and stat[at + 2] == 'Z':
          return false
      except IOError:
        return false
    true
  elif defined(windows):
    winProcessAlive(pid)
  else:
    false

proc processStatus*(pid: int, field: string): string =
  ## Linux: a field of `/proc/<pid>/status` (`SigIgn`, `SigBlk`, `Umask`),
  ## its value trimmed; "" elsewhere or when absent.
  when defined(linux):
    try:
      for line in readFile("/proc/" & $pid & "/status").splitLines:
        if line.startsWith(field & ":"):
          return line[field.len + 1 .. ^1].strip
    except IOError:
      discard
  ""

proc signalSet*(hex: string): set[0 .. 63] =
  ## A `/proc` signal mask: bit n-1 for signal n.
  var bits: uint64
  try:
    bits = fromHex[uint64](hex)
  except ValueError:
    return {}
  for n in 1 .. 64:
    if (bits and (1'u64 shl (n - 1))) != 0:
      result.incl(n - 1)
