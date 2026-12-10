## OS-level process resource metrics for live supervised `logos-module-host`
## children of `logosd` (Basecamp Migration Phase 0B; `logosctl host-stats`).
##
## Cross-platform guarded:
## - macOS: `proc_listchildpids`, `proc_pidpath`, `proc_pidinfo(PROC_PIDTASKINFO)`,
##   and `mach_timebase_info`.
## - Linux: `/proc/<pid>/stat`, `/proc/<pid>/statm`, and `/proc/<pid>/cmdline`.
## - Windows: Toolhelp snapshot + `K32GetProcessMemoryInfo` + `GetProcessTimes`.

{.push raises: [], gcsafe.}

import std/[algorithm, strutils]
import ./ctl_types

when defined(linux) or defined(windows):
  import std/os # windows: getCurrentProcessId, which winlean lacks

when defined(posix):
  import std/posix

when defined(macosx):
  type
    ProcTaskInfo {.importc: "struct proc_taskinfo", header: "<sys/proc_info.h>".} = object
      pti_resident_size {.importc.}: uint64
      pti_total_user {.importc.}: uint64
      pti_total_system {.importc.}: uint64

    MachTimebaseInfo {.
      importc: "struct mach_timebase_info", header: "<mach/mach_time.h>"
    .} = object
      numer {.importc.}: uint32
      denom {.importc.}: uint32

  proc cProcListChildPids(
    ppid: cint, buffer: pointer, buffersize: cint
  ): cint {.importc: "proc_listchildpids", header: "<libproc.h>".}

  proc cProcPidInfo(
    pid: cint, flavor: cint, arg: uint64, buffer: pointer, buffersize: cint
  ): cint {.importc: "proc_pidinfo", header: "<libproc.h>".}

  proc cProcPidPath(
    pid: cint, buffer: pointer, buffersize: uint32
  ): cint {.importc: "proc_pidpath", header: "<libproc.h>".}

  proc cMachTimebaseInfo(
    info: ptr MachTimebaseInfo
  ): cint {.importc: "mach_timebase_info", header: "<mach/mach_time.h>".}

  const
    ProcPidTaskInfoFlavor = cint(4)
    ProcPidPathInfoMaxSize = 4096

  func ticksToMs(ticks: uint64, numer, denom: uint64): uint64 =
    if denom == 0'u64:
      return 0'u64
    let ns = (ticks div denom) * numer + ((ticks mod denom) * numer) div denom
    ns div 1_000_000'u64
elif defined(windows):
  import std/winlean

  const
    TH32CS_SNAPPROCESS = 0x00000002'u32
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000'u32
    MAX_PATH_WIN = 260

  type
    ProcessEntry32A {.bycopy.} = object
      dwSize: uint32
      cntUsage: uint32
      th32ProcessID: uint32
      th32DefaultHeapID: uint
      th32ModuleID: uint32
      cntThreads: uint32
      th32ParentProcessID: uint32
      pcPriClassBase: int32
      dwFlags: uint32
      szExeFile: array[MAX_PATH_WIN, char]

    ProcessMemoryCounters {.bycopy.} = object
      cb: uint32
      PageFaultCount: uint32
      PeakWorkingSetSize: csize_t
      WorkingSetSize: csize_t
      QuotaPeakPagedPoolUsage: csize_t
      QuotaPagedPoolUsage: csize_t
      QuotaPeakNonPagedPoolUsage: csize_t
      QuotaNonPagedPoolUsage: csize_t
      PagefileUsage: csize_t
      PeakPagefileUsage: csize_t

  proc winCreateToolhelp32Snapshot(
    dwFlags, th32ProcessID: uint32
  ): Handle {.stdcall, dynlib: "kernel32", importc: "CreateToolhelp32Snapshot".}

  proc winProcess32First(
    hSnapshot: Handle, lppe: ptr ProcessEntry32A
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "Process32First".}

  proc winProcess32Next(
    hSnapshot: Handle, lppe: ptr ProcessEntry32A
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "Process32Next".}

  proc winOpenProcess(
    dwDesiredAccess: uint32, bInheritHandle: WINBOOL, dwProcessId: uint32
  ): Handle {.stdcall, dynlib: "kernel32", importc: "OpenProcess".}

  proc winK32GetProcessMemoryInfo(
    process: Handle, ppsmemCounters: ptr ProcessMemoryCounters, cb: uint32
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "K32GetProcessMemoryInfo".}

  proc winGetProcessTimes(
    hProcess: Handle, lpCreationTime, lpExitTime, lpKernelTime, lpUserTime: ptr FILETIME
  ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "GetProcessTimes".}

  func filetimeToU64(ft: FILETIME): uint64 =
    (uint64(ft.dwHighDateTime) shl 32) or uint64(ft.dwLowDateTime)

func isModuleHostName(pathOrCmd: string): bool =
  let low = pathOrCmd.toLowerAscii()
  "logos-module-host" in low

proc collectHostStats*(): LcnCtlHostStatsResult =
  ## Collects PID, RSS bytes, and CPU time (ms) for all live direct
  ## `logos-module-host` child processes of this `logosd` process.
  when defined(macosx):
    let myPid = getpid()
    result.daemon_pid = uint32(myPid)
    var tb: MachTimebaseInfo
    discard cMachTimebaseInfo(addr tb)
    let numer =
      if tb.numer == 0'u32:
        1'u64
      else:
        uint64(tb.numer)
    let denom =
      if tb.denom == 0'u32:
        1'u64
      else:
        uint64(tb.denom)
    let nPids = cProcListChildPids(cint(myPid), nil, 0)
    if nPids <= 0:
      return
    let count = int(nPids) + 16
    var pids = newSeq[cint](count)
    let got =
      cProcListChildPids(cint(myPid), addr pids[0], cint(pids.len * sizeof(cint)))
    if got <= 0:
      return
    let actual = min(pids.len, int(got))
    var pathBuf: array[ProcPidPathInfoMaxSize, char]
    for i in 0 ..< actual:
      let pid = pids[i]
      if pid <= 0:
        continue
      zeroMem(addr pathBuf[0], pathBuf.len)
      let pLen = cProcPidPath(pid, addr pathBuf[0], uint32(pathBuf.len))
      if pLen <= 0:
        continue
      let exePath = $cast[cstring](addr pathBuf[0])
      if not isModuleHostName(exePath):
        continue
      var ti: ProcTaskInfo
      let r = cProcPidInfo(
        pid, ProcPidTaskInfoFlavor, 0'u64, addr ti, cint(sizeof(ProcTaskInfo))
      )
      if r == cint(sizeof(ProcTaskInfo)):
        let cpuMs = ticksToMs(ti.pti_total_user + ti.pti_total_system, numer, denom)
        result.hosts.add(
          LcnCtlHostStatEntry(
            pid: uint32(pid), rss_bytes: ti.pti_resident_size, cpu_time_ms: cpuMs
          )
        )
  elif defined(linux):
    let myPid = int(getpid())
    result.daemon_pid = uint32(myPid)
    let pageSizeRaw = sysconf(SC_PAGESIZE)
    let pageSize =
      if pageSizeRaw > 0:
        uint64(pageSizeRaw)
      else:
        4096'u64
    let clkTckRaw = sysconf(SC_CLK_TCK)
    let clkTck =
      if clkTckRaw > 0:
        uint64(clkTckRaw)
      else:
        100'u64
    try:
      for kind, entry in walkDir("/proc", relative = true):
        if kind != pcDir or entry.len == 0:
          continue
        var isNumeric = true
        for ch in entry:
          if ch notin {'0' .. '9'}:
            isNumeric = false
            break
        if not isNumeric:
          continue
        var pidNum = 0
        try:
          pidNum = parseInt(entry)
        except ValueError:
          continue
        if pidNum <= 0 or pidNum == myPid:
          continue
        var statText = ""
        try:
          statText = readFile("/proc/" & entry & "/stat")
        except IOError, OSError:
          continue
        let rparen = statText.rfind(')')
        if rparen < 0 or rparen + 2 >= statText.len:
          continue
        let fields = statText[rparen + 2 .. ^1].strip().splitWhitespace()
        # fields[0]=state, fields[1]=ppid, fields[11]=utime, fields[12]=stime, fields[21]=rss
        if fields.len < 22:
          continue
        if fields[0] == "Z":
          continue
        var ppid = -1
        try:
          ppid = parseInt(fields[1])
        except ValueError:
          continue
        if ppid != myPid:
          continue
        var cmdOk = false
        try:
          let cmdline = readFile("/proc/" & entry & "/cmdline")
          if isModuleHostName(cmdline):
            cmdOk = true
        except IOError, OSError:
          discard
        if not cmdOk:
          try:
            if isModuleHostName(expandSymlink("/proc/" & entry & "/exe")):
              cmdOk = true
          except IOError, OSError:
            discard
        if not cmdOk:
          continue
        var utime, stime, rssPages = 0'u64
        try:
          utime = parseBiggestUInt(fields[11])
          stime = parseBiggestUInt(fields[12])
          rssPages = parseBiggestUInt(fields[21])
        except ValueError:
          continue
        # Prefer /proc/<pid>/statm resident pages if readable.
        try:
          let statm = readFile("/proc/" & entry & "/statm").strip().splitWhitespace()
          if statm.len >= 2:
            rssPages = parseBiggestUInt(statm[1])
        except IOError, OSError, ValueError:
          discard
        let rssBytes = rssPages * pageSize
        let cpuMs = ((utime + stime) * 1000'u64) div clkTck
        result.hosts.add(
          LcnCtlHostStatEntry(
            pid: uint32(pidNum), rss_bytes: rssBytes, cpu_time_ms: cpuMs
          )
        )
    except OSError:
      discard
  elif defined(windows):
    let myPid = uint32(getCurrentProcessId())
    result.daemon_pid = myPid
    let snap = winCreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0'u32)
    if snap == INVALID_HANDLE_VALUE:
      return
    defer:
      discard closeHandle(snap)
    var pe: ProcessEntry32A
    pe.dwSize = uint32(sizeof(ProcessEntry32A))
    if winProcess32First(snap, addr pe) != 0:
      while true:
        if pe.th32ParentProcessID == myPid:
          let exe = $cast[cstring](addr pe.szExeFile[0])
          if isModuleHostName(exe):
            let h =
              winOpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pe.th32ProcessID)
            if h != 0:
              var rss = 0'u64
              var cpuMs = 0'u64
              var pmc: ProcessMemoryCounters
              pmc.cb = uint32(sizeof(ProcessMemoryCounters))
              if winK32GetProcessMemoryInfo(h, addr pmc, pmc.cb) != 0:
                rss = uint64(pmc.WorkingSetSize)
              var ct, et, kt, ut: FILETIME
              if winGetProcessTimes(h, addr ct, addr et, addr kt, addr ut) != 0:
                cpuMs = (filetimeToU64(kt) + filetimeToU64(ut)) div 10_000'u64
              discard closeHandle(h)
              result.hosts.add(
                LcnCtlHostStatEntry(
                  pid: pe.th32ProcessID, rss_bytes: rss, cpu_time_ms: cpuMs
                )
              )
        if winProcess32Next(snap, addr pe) == 0:
          break
  else:
    result.daemon_pid = 0'u32

  result.hosts.sort(
    proc(a, b: LcnCtlHostStatEntry): int =
      cmp(a.pid, b.pid)
  )

{.pop.}
