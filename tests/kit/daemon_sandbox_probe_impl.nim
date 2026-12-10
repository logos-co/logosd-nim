## A native `beacon_module` library for `tests/test_daemon_sandbox.nim` (Track B):
## during `_MODULE_init`, reads `<state_dir>/sandbox.cmd` and writes one result
## line per command to `<state_dir>/sandbox.out`:
##   rc-perms              -> calls Runtime Control `get_execution_permissions`
##   read <path>           -> opens and reads up to 256 bytes from `<path>`
##   write <path> <text>   -> creates/truncates `<path>` and writes `<text>`
##   unix-connect <path>   -> attempts `connect(AF_UNIX)` to `<path>`
##   route <label> <root> <schema> <access> <method> <params>
##                         -> opens a `single` route to the contract `root`, with
##                            the materialize schema response `schema` and the
##                            encoded route access `access`, and calls `method`
##                            with the request `params` (all hex): `<label> open
##                            err <code>`, `<label> call err <code>` or `<label>
##                            call ok <response hex>` (G988's live case)

{.used.}
import std/[os, strutils]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/base/hex
import logos_sdk_common/contracts/rc_types
import logos_sdk/kit/routes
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

proc routeLine(services: ModuleServices, parts: seq[string]): string =
  ## [G988] The `route` command: what an instance's own binding gets from the
  ## Runtime and the provider, with no grant of the probe's own.
  if parts.len != 7:
    return "route bad-args"
  let label = parts[1]
  let rootB = hex.fromHex(parts[2]).valueOr:
    return label & " bad-root"
  let schema = hex.fromHex(parts[3]).valueOr:
    return label & " bad-schema"
  let accessB = hex.fromHex(parts[4]).valueOr:
    return label & " bad-access"
  let params = hex.fromHex(parts[6]).valueOr:
    return label & " bad-params"
  var root: ContractRoot
  if rootB.len != root.len or params.len == 0:
    return label & " bad-args"
  for i in 0 ..< root.len:
    root[i] = rootB[i]
  let access = LogosNSRuntimeControlRouteAccess.decode(accessB).valueOr:
    return label & " bad-access"
  let set = newRouteSet(services).valueOr:
    return label & " set err " & $error.code
  defer:
    discard set.close()
  let opened = set.openRoute(root, schema, access = access).valueOr:
    return label & " open err " & $error.code
  if opened.routes.len != 1:
    return label & " open routes " & $opened.routes.len
  let h = opened.routes[0].handle.valueOr:
    return label & " open err " & $error.code
  let raw = h.raw
  var buf: ptr UncheckedArray[uint8] = nil
  var blen: csize_t = 0
  let r = raw.vtable.call(
    raw,
    cstring(parts[5]),
    cast[ptr UncheckedArray[uint8]](unsafeAddr params[0]),
    csize_t(params.len),
    addr buf,
    addr blen,
  )
  let checked = checkOutcome(r, bufferShape(buf, blen))
  if checked.isErr:
    if transfersBuffer(r, buf):
      raw.vtable.releaseResponse(raw, buf, blen)
    return label & " call err " & $checked.error.code
  var bytes = newSeq[byte](int(blen))
  if blen > 0:
    copyMem(addr bytes[0], buf, int(blen))
  raw.vtable.releaseResponse(raw, buf, blen)
  label & " call ok " & hex.toHex(bytes)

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
      of "route":
        lines.add(routeLine(init.services, parts))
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
