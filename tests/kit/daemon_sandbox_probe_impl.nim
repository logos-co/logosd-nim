## A native `beacon_module` library for `tests/test_daemon_sandbox.nim` (Track B):
## during `_MODULE_init`, reads `<state_dir>/sandbox.cmd` and writes one result
## line per command to `<state_dir>/sandbox.out`:
##   rc-perms              -> calls Runtime Control `get_execution_permissions`
##   read <path>           -> opens and reads up to 256 bytes from `<path>`
##   write <path> <text>   -> creates/truncates `<path>` and writes `<text>`
##   unix-connect <path>   -> attempts `connect(AF_UNIX)` to `<path>`

{.used.}
import std/[os, strutils]
import logos_sdk_common/abi/types
import logos_sdk/testing/generated/beacon_module_kit

when defined(posix):
  import std/posix

func hexBytes(p: ptr UncheckedArray[uint8], n: csize_t): string =
  const Digits = "0123456789abcdef"
  result = newString(int(n) * 2)
  for i in 0 ..< int(n):
    let b = p[i]
    result[i * 2] = Digits[int(b shr 4)]
    result[i * 2 + 1] = Digits[int(b and 0x0F)]

when defined(posix):
  proc tryRead(path: string): string =
    let fd = posix.open(cstring(path), O_RDONLY)
    if fd < 0:
      return "read err errno=" & $errno
    defer:
      discard posix.close(fd)
    var buf: array[256, char]
    let n = posix.read(fd, addr buf[0], buf.len)
    if n < 0:
      return "read err errno=" & $errno
    var s = newString(n)
    for i in 0 ..< n:
      s[i] = buf[i]
    "read ok " & s.strip

  proc tryWrite(path, payload: string): string =
    let fd = posix.open(cstring(path), O_CREAT or O_WRONLY or O_TRUNC, Mode(0o600))
    if fd < 0:
      return "write err errno=" & $errno
    defer:
      discard posix.close(fd)
    if payload.len > 0:
      let n = posix.write(fd, unsafeAddr payload[0], payload.len)
      if n < 0:
        return "write err errno=" & $errno
    "write ok"

  proc tryUnixConnect(path: string): string =
    let sock = posix.socket(AF_UNIX, SOCK_STREAM, 0)
    if cint(sock) < 0:
      return "unix-connect err errno=" & $errno
    defer:
      discard posix.close(cint(sock))
    var sa: Sockaddr_un
    sa.sun_family = TSa_Family(AF_UNIX)
    let limit = min(path.len, sa.sun_path.len - 1)
    for i in 0 ..< limit:
      sa.sun_path[i] = path[i]
    if posix.connect(sock, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) != 0:
      return "unix-connect err errno=" & $errno
    "unix-connect ok"

type DaemonSandboxProbe* = ref object

proc initModule(
    _: type DaemonSandboxProbe, init: ModuleInit
): Result[DaemonSandboxProbe, InvocationFailure] =
  if init.stateDir.isSome:
    let dir = init.stateDir.get
    var cmds: seq[string]
    try:
      cmds = readFile(dir / "sandbox.cmd").splitLines
    except IOError, OSError:
      discard
    var lines: seq[string]
    for raw in cmds:
      let line = raw.strip
      if line.len == 0:
        continue
      let parts = line.splitWhitespace
      let cmd = parts[0]
      case cmd
      of "rc-perms":
        let rc = init.services.runtimeControl
        if rc == nil:
          lines.add("rc-perms err nil")
        else:
          var outBuf: ptr UncheckedArray[uint8]
          var outLen: csize_t
          let empty = [0xA0'u8]
          let r = rc.vtable.call(
            rc,
            "get_execution_permissions",
            cast[ptr UncheckedArray[uint8]](unsafeAddr empty[0]),
            1,
            addr outBuf,
            addr outLen,
          )
          if int64(r.code) == 0:
            lines.add("rc-perms ok " & hexBytes(outBuf, outLen))
            rc.vtable.releaseResponse(rc, outBuf, outLen)
          else:
            lines.add("rc-perms err code=" & $int64(r.code))
      of "read":
        let path =
          if parts.len > 1:
            parts[1]
          else:
            ""
        when defined(posix):
          lines.add(tryRead(path))
        else:
          try:
            lines.add("read ok " & readFile(path).strip)
          except IOError, OSError:
            lines.add("read err")
      of "write":
        let path =
          if parts.len > 1:
            parts[1]
          else:
            ""
        let payload =
          if parts.len > 2:
            parts[2]
          else:
            "x"
        when defined(posix):
          lines.add(tryWrite(path, payload))
        else:
          try:
            writeFile(path, payload)
            lines.add("write ok")
          except IOError, OSError:
            lines.add("write err")
      of "unix-connect":
        let path =
          if parts.len > 1:
            parts[1]
          else:
            ""
        when defined(posix):
          lines.add(tryUnixConnect(path))
        else:
          lines.add("unix-connect skip")
      else:
        lines.add(cmd & " unknown")
    try:
      writeFile(dir / "sandbox.out", lines.join("\n") & "\n")
    except IOError, OSError:
      discard
  ok(DaemonSandboxProbe())

exportBeaconModule(DaemonSandboxProbe)
