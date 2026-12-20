## Unit and end-to-end tests for Logos Basecamp's per-app views (DECISIONS G967
## on; tier5-plans/basecamp-per-app-plan.md §2): the relay module `basecamp_view`,
## its wire `logos-core-nim.ui-view.v1` (`ui_view.cddl`), its settings, and
## daemon-config `ui_views`, which composes `basecamp_shell`. The view-instance
## shape (pairing, files) is driven end to end with pairing (S2-4).

import
  std/[algorithm, monotimes, os, random, sequtils, strutils, tables, tempfiles, times]
import unittest2
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/[accept, outcome]
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/testing/specdata
from logos_core/authority/scopes import sortSet, caContractInfo
import logos_core/runtime/authz
from logos_core/runtime/authscopes import evaluateRequest, AuthorityModule
from logos_core/runtime/plumbing import InstanceHandoffInfo
from logos_core/permissions import
  profileV1, profileV2, PermissionSetting, HostAmbient, HostAmbientConstraints, FsRead,
  FsWrite, NetListen, NetOutbound, ProcessSpawn, Resources
from logos_sdk_common/hash/hashinput import Digest
import logos_sdk_common/base/clock
import logos_core/durable
from logos_core/runtime/protinput import
  ProtectedInputName, removeProtectedInput, writeProtectedInput
import logos_core/transport/io/sock
import
  ../logos_daemon/
    [compose, config, ctlwire, daemon_config_types, session, sessioninit, trustfile]
from ../logos_daemon/packagepins import viewGrantScopes, AutoGrantSource
from logos_core/pm/contractset import pmContractSet
import logos_sdk_common/contracts/generated/lcn_storage_fetch_root
import
  ../logos_daemon/ui_views/
    [files, pairs, server, ui_view_types, uiresource, viewsettings, wire]

when defined(posix):
  import std/posix
  # Its `root`, `access` and `subject` would hide this file's locals of those names.
  import logos_core/testing/authfixture except root, access, subject
  import ../logos_daemon/cli/fdpass

when defined(windows):
  from ../logos_daemon/winutil import winProtectPath
  # `module_host` is this program in `daemonDiag`: protected, as in test_daemon_config.
  winProtectPath(getAppFilename()).expect("the suite's program protected")

when defined(posix) or defined(windows):
  import
    logos_core/testing/
      [childbuild, kittree, modulehostbuild, sanitizerenv, shortdir, slowdown]
  import logos_sdk/testing/kitbuild
  import logos_sdk_common/testing/testdirs
  import ./support/[daemonbuild, daemonproc, testbounds, viewbuild]

func root32(b: byte): seq[byte] =
  result = newSeq[byte](32)
  result[0] = b

proc clientBytes(m: LcnUvClientMsg): seq[byte] =
  uiViewSchema()
    .encodeChecked("lcn.uv_client_frame", toCbor(LcnUvClientFrame(msg: m)))
    .expect("encode client frame")

proc serverBytes(m: LcnUvServerMsg): seq[byte] =
  uiViewSchema()
    .encodeChecked("lcn.uv_server_frame", toCbor(LcnUvServerFrame(msg: m)))
    .expect("encode server frame")

func helloMsg(view: bool): LcnUvClientMsg =
  LcnUvClientMsg(
    kind: LcnUvClientMsgKind.lcn_Uv_hello,
    arm_lcn_Uv_hello: LcnUvHello(
      role: LcnUvHelloRoleChoice(
        kind:
          (if view: LcnUvHelloRoleChoiceKind.View else: LcnUvHelloRoleChoiceKind.Shell)
      )
    ),
  )

func callMsg(
    reqId: uint64,
    meth: string,
    params: seq[byte],
    target = Opt.none(uint8),
    scoped = Opt.none(seq[string]),
    sensitive = Opt.none(bool),
    timeoutMs = Opt.none(uint64),
): LcnUvClientMsg =
  LcnUvClientMsg(
    kind: LcnUvClientMsgKind.lcn_Uv_call,
    arm_lcn_Uv_call: LcnUvCall(
      req_id: reqId,
      target: target,
      `method`: meth,
      params_cbor: params,
      scoped_events: scoped,
      sensitive: sensitive,
      timeout_ms: timeoutMs,
    ),
  )

func subscribeMsg(
    reqId: uint64, event: string, target = Opt.none(uint8)
): LcnUvClientMsg =
  LcnUvClientMsg(
    kind: LcnUvClientMsgKind.lcn_Uv_subscribe,
    arm_lcn_Uv_subscribe:
      LcnUvSubscribe(req_id: reqId, target: target, event_name: event),
  )

func unsubscribeMsg(reqId, subId: uint64): LcnUvClientMsg =
  LcnUvClientMsg(
    kind: LcnUvClientMsgKind.lcn_Uv_unsubscribe,
    arm_lcn_Uv_unsubscribe: LcnUvUnsubscribe(req_id: reqId, sub_id: subId),
  )

func cancelMsg(reqId, targetReqId: uint64): LcnUvClientMsg =
  LcnUvClientMsg(
    kind: LcnUvClientMsgKind.lcn_Uv_cancel,
    arm_lcn_Uv_cancel: LcnUvCancel(req_id: reqId, target_req_id: targetReqId),
  )

func mkTarget(name, instance: string, root: seq[byte]): BasecampViewTarget =
  BasecampViewTarget(name: name, instance: instance, contract_root: root)

func settingsOf(
    view: bool, targets: seq[BasecampViewTarget], idle = 30_000'u32
): BasecampViewSettings =
  BasecampViewSettings(
    socket: "/tmp/x.sock",
    shape: BasecampViewSettingsShapeChoice(
      kind: (
        if view: BasecampViewSettingsShapeChoiceKind.View
        else: BasecampViewSettingsShapeChoiceKind.Shell
      )
    ),
    deployment: BasecampViewSettingsDeploymentChoice(
      kind: BasecampViewSettingsDeploymentChoiceKind.Non_production
    ),
    targets: targets,
    idle_timeout_ms: idle,
  )

suite "ui_views.unit: the wire, the settings, the files":
  test "ui_view.cddl: every client and server arm round-trips":
    let clients = @[
      helloMsg(true),
      helloMsg(false),
      callMsg(
        1,
        "read",
        @[0xA0'u8],
        Opt.some(2'u8),
        Opt.some(@["meter.changed_event"]),
        Opt.some(true),
      ),
      cancelMsg(2, 1),
      subscribeMsg(3, "meter.changed_event", Opt.some(0'u8)),
      unsubscribeMsg(4, 7),
      LcnUvClientMsg(
        kind: LcnUvClientMsgKind.lcn_Uv_read,
        arm_lcn_Uv_read: LcnUvRead(req_id: 5, file_id: 1, offset: 10, length: 4096),
      ),
      LcnUvClientMsg(
        kind: LcnUvClientMsgKind.lcn_Uv_file, arm_lcn_Uv_file: LcnUvFile(req_id: 6)
      ),
      LcnUvClientMsg(
        kind: LcnUvClientMsgKind.lcn_Uv_close_file,
        arm_lcn_Uv_close_file: LcnUvCloseFile(req_id: 7, file_id: 1),
      ),
      # [G1051] a file to write, with and without max_bytes, and a write
      LcnUvClientMsg(
        kind: LcnUvClientMsgKind.lcn_Uv_file,
        arm_lcn_Uv_file: LcnUvFile(
          req_id: 8, write: Opt.some(LcnUvFileWrite(max_bytes: Opt.some(4096'u64)))
        ),
      ),
      LcnUvClientMsg(
        kind: LcnUvClientMsgKind.lcn_Uv_file,
        arm_lcn_Uv_file: LcnUvFile(req_id: 9, write: Opt.some(LcnUvFileWrite())),
      ),
      LcnUvClientMsg(
        kind: LcnUvClientMsgKind.lcn_Uv_write,
        arm_lcn_Uv_write: LcnUvWrite(
          req_id: 10, file_id: 2, data: @[1'u8, 2, 3], sensitive: Opt.some(true)
        ),
      ),
    ]
    for m in clients:
      checkpoint $m.kind
      let back = decodeClientFrame(clientBytes(m)).expect("decode client frame")
      check back.kind == m.kind
      check clientBytes(back) == clientBytes(m)
    let servers = @[
      uvReady(
        false,
        "m-1a2b-3",
        @[LcnUvTargetInfo(name: "package_manager", contract_root: root32(1))],
      ),
      uvCallComplete(
        1, 0, Opt.some(@[0xA0'u8]), Opt.some("m"), Opt.some(@[1'u8]), Opt.some(true)
      ),
      uvScopedEvent(1, "meter.changed_event", @[0xA0'u8]),
      uvSubOpened(3, 9),
      uvEventPush(9, @[0xA0'u8]),
      uvSubEnded(9, 0, Opt.some("unsubscribed")),
      uvRouteEnded(Opt.some(1'u8), uint8(ord(ecTransport)), Opt.some("gone")),
      uvReadResult(5, 0, Opt.some(@[1'u8, 2, 3])),
      uvFileOpened(6, 1, 1234),
      uvWriteResult(10, 0, Opt.some(3'u64)),
      uvFileClosed(12, 2, Opt.some(3'u64), failed = true),
      uvFileClosed(13, 3, Opt.some(0'u64)),
      uvWriteResult(
        11, uint8(ord(ecModule)), Opt.some(3'u64), Opt.some("pwrite: File too large")
      ),
      LcnUvServerMsg(
        kind: LcnUvServerMsgKind.lcn_Uv_file_closed,
        arm_lcn_Uv_file_closed: LcnUvFileClosed(req_id: 7, file_id: 1),
      ),
      uvError(0, uint8(ord(ecInvalidParams)), "no"),
    ]
    for m in servers:
      checkpoint $m.kind
      let back = decodeServerFrame(serverBytes(m)).expect("decode server frame")
      check back.kind == m.kind
      check serverBytes(back) == serverBytes(m)

  test "a frame of another protocol, or not a map, is refused":
    var v = toCbor(LcnUvClientFrame(msg: helloMsg(true)))
    for e in v.entries.mitems:
      if e[0].text == "protocol":
        e[1] = cbor("logos-core-nim.ui-bridge.v1")
    check decodeClientFrame(encodeCbor(v)).isErr
    check decodeClientFrame(encodeCbor(cbor(7'u64))).isErr
    check decodeServerFrame(encodeCbor(cborArray(cbor("ready")))).isErr
    check decodeClientFrame(newSeq[byte]()).isErr

  test "wipeServerMsg and wipeClientMsg empty what a sensitive call carried":
    var s = uvCallComplete(
      1, 0, Opt.some(@[0xCA'u8, 0xFE]), Opt.some("secret"), Opt.some(@[0xBA'u8, 0xBE])
    )
    wipeServerMsg(s)
    let cc = s.arm_lcn_Uv_call_complete
    check cc.payload_cbor.isNone or cc.payload_cbor.get.len == 0
    check cc.message.isNone or cc.message.get.len == 0
    check cc.detail.isNone or cc.detail.get.len == 0
    var r = uvReadResult(2, 0, Opt.some(@[1'u8, 2, 3]))
    wipeServerMsg(r)
    check r.arm_lcn_Uv_read_result.data.isNone or
      r.arm_lcn_Uv_read_result.data.get.len == 0
    var c = callMsg(1, "store", @[0xDE'u8, 0xAD, 0xBE, 0xEF])
    wipeClientMsg(c)
    check c.arm_lcn_Uv_call.params_cbor.len == 0
    # [G1051; Q7] A flagged write's data is wiped; an unflagged one's is the
    # relay's frame only (the control).
    proc writeOf(sensitive: bool): LcnUvClientMsg =
      LcnUvClientMsg(
        kind: LcnUvClientMsgKind.lcn_Uv_write,
        arm_lcn_Uv_write: LcnUvWrite(
          req_id: 3,
          file_id: 1,
          data: @[0xDE'u8, 0xAD],
          sensitive: (if sensitive: Opt.some(true) else: Opt.none(bool)),
        ),
      )

    var w = writeOf(true)
    wipeClientMsg(w)
    check w.arm_lcn_Uv_write.data.len == 0
    var plain = writeOf(false)
    wipeClientMsg(plain)
    check plain.arm_lcn_Uv_write.data == @[0xDE'u8, 0xAD]

  test "hostile bytes: random and mutated frames never break the decoders":
    var rng = initRand(0x5EED_0967)
    var seeds: seq[seq[byte]]
    for m in [
      helloMsg(false),
      callMsg(1, "read", @[0xA1'u8, 0x61, 0x63, 0x05], Opt.some(0'u8)),
      subscribeMsg(2, "meter.changed_event"),
      unsubscribeMsg(3, 4),
      cancelMsg(5, 1),
    ]:
      seeds.add(clientBytes(m))
    var accepted = 0
    for i in 0 ..< 4000:
      var b: seq[byte]
      if i mod 2 == 0:
        b = newSeq[byte](rng.rand(0 .. 96))
        for x in b.mitems:
          x = byte(rng.rand(255))
      else:
        b = seeds[rng.rand(seeds.high)]
        case rng.rand(2)
        of 0:
          for _ in 0 .. rng.rand(3):
            b[rng.rand(b.high)] = byte(rng.rand(255))
        of 1:
          b.setLen(rng.rand(b.high))
        else:
          b.add(byte(rng.rand(255)))
      let c = decodeClientFrame(b)
      let s = decodeServerFrame(b)
      if c.isOk:
        inc accepted
        # What decodes is a valid message, and encodes back.
        check uiViewSchema()
          .encodeChecked("lcn.uv_client_frame", toCbor(LcnUvClientFrame(msg: c.get))).isOk
      check s.isErr or c.isErr
    checkpoint "accepted " & $accepted & " of 4000"

  test "[Fable's Stage 2 review, fix 7] a text the relay sends: valid UTF-8, at most the wire's 512 bytes":
    check wireText("short") == "short"
    check wireText("") == ""
    var accented = ""
    for _ in 0 ..< 400:
      accented.add("\xC3\xA9") # é, two bytes
    let w = wireText(accented)
    check w.len == 512 # cut between two characters
    check isValidUtf8(w.toOpenArrayByte(0, w.high))
    var odd = "x"
    odd.add(accented)
    let w2 = wireText(odd)
    check w2.len == 511 # not inside the 256th é
    check isValidUtf8(w2.toOpenArrayByte(0, w2.high))
    check wireText("a\xFFb") == "(the message was not valid UTF-8)"
    check wireText("\xED\xA0\x80") == "(the message was not valid UTF-8)" # a surrogate
    var long = ""
    for _ in 0 ..< 600:
      long.add('x')
    check wireText(long).len == 512
    check wireText(long, 100).len == 100

  test "checkSettings: one target for a view, 1 to 16 for the shell, roots of 32 bytes":
    let a = mkTarget("a", "a-1", root32(1))
    let b = mkTarget("b", "b-1", root32(2))
    check checkSettings(settingsOf(true, @[a])).isOk
    check checkSettings(settingsOf(true, @[])).isErr
    check checkSettings(settingsOf(true, @[a, b])).isErr
    check checkSettings(settingsOf(false, @[a, b])).isOk
    check checkSettings(settingsOf(false, @[])).isErr
    var many: seq[BasecampViewTarget]
    for i in 0 .. 16:
      many.add(mkTarget("t" & $i, "i" & $i, root32(byte(i))))
    check checkSettings(settingsOf(false, many)).isErr
    check checkSettings(settingsOf(false, many[0 .. 15])).isOk
    check checkSettings(settingsOf(false, @[a, mkTarget("a", "c-1", root32(3))])).isErr
    check checkSettings(settingsOf(true, @[mkTarget("a", "a-1", newSeq[byte](31))])).isErr
    var bad = a
    bad.methods = Opt.some(@[root32(4), newSeq[byte](33)])
    check checkSettings(settingsOf(true, @[bad])).isErr
    check checkSettings(settingsOf(true, @[a], idle = 99)).isErr
    check checkSettings(settingsOf(true, @[a], idle = 600_001)).isErr

  when defined(posix):
    test "files: a regular file opened for reading, read at an offset":
      let dir = getTempDir() / ("lcnuvf-" & $getCurrentProcessId())
      createDir(dir)
      defer:
        removeDir(dir)
      let p = dir / "f.bin"
      writeFile(p, "0123456789")
      let rfd = posix.open(cstring(p), O_RDONLY)
      check rfd >= 0
      defer:
        discard posix.close(rfd)
      check readableFileSize(rfd).get == 10'u64
      check readAt(rfd, 2, 4).get == @[byte('2'), byte('3'), byte('4'), byte('5')]
      check readAt(rfd, 8, 10).get == @[byte('8'), byte('9')]
      check readAt(rfd, 50, 10).get.len == 0
      check readAt(rfd, uint64(high(int64)) + 1, 1).isErr
      # Offset plus length past any file (G974 rule 7).
      check readAt(rfd, uint64(high(int64)) - 2, 4).isErr
      # Opened for writing, or for reading and writing: refused (rule 3).
      for mode in [O_WRONLY, O_RDWR]:
        let wfd = posix.open(cstring(p), mode)
        check wfd >= 0
        check readableFileSize(wfd).isErr
        discard posix.close(wfd)
      let dfd = posix.open(cstring(dir), O_RDONLY)
      check dfd >= 0
      check readableFileSize(dfd).isErr
      discard posix.close(dfd)

    test "[G1051; Fable's F11 conditions 2 and 3, W1] a file to write: new, empty, one name, write-only, whatever its mode; appended at the given offset":
      let dir = getTempDir() / ("lcnuvw-" & $getCurrentProcessId())
      createDir(dir)
      defer:
        removeDir(dir)
      proc made(name: string, mode: int, flags = O_WRONLY or O_CREAT or O_EXCL): cint =
        ## A new file, created with `mode` in the open and set to it (the
        ## umask may take bits off), opened with `flags`.
        let path = dir / name
        let fd = posix.open(cstring(path), flags, Mode(mode))
        doAssert fd >= 0, path
        doAssert posix.chmod(cstring(path), Mode(mode)) == 0
        fd

      # The control: what the shell sends, O_CREAT | O_EXCL with 0600 in the
      # open, write-only; and an owner write-only file.
      let good = made("good", 0o600)
      check writableFileCheck(good).isOk
      let wo = made("wo", 0o200)
      check writableFileCheck(wo).isOk
      discard posix.close(wo)
      # [Fable's W1] Group or other bits: accepted. Who else may read the
      # file is the shell's rule, in its open; a volume without modes shows
      # such bits on every file.
      for (name, mode) in [("g", 0o640), ("o", 0o604), ("gw", 0o620), ("ow", 0o602)]:
        let fd = made(name, mode)
        checkpoint name
        check writableFileCheck(fd).isOk
        discard posix.close(fd)
      # Read-only, or read and write: refused (the view host never reads it).
      for (name, flags) in [("ro", O_RDONLY or O_CREAT), ("rw", O_RDWR or O_CREAT)]:
        let fd = made(name, 0o600, flags)
        checkpoint name
        check writableFileCheck(fd).error.contains("not opened write-only")
        discard posix.close(fd)
      # Not empty: refused.
      let full = made("full", 0o600)
      var x = byte('x')
      check posix.write(full, addr x, 1) == 1
      check writableFileCheck(full).error.contains("not empty")
      discard posix.close(full)
      # A second name: refused; the control, the same file with one name.
      let linked = made("linked", 0o600)
      check posix.link(cstring(dir / "linked"), cstring(dir / "linked2")) == 0
      check writableFileCheck(linked).error.contains("2 names")
      check posix.unlink(cstring(dir / "linked2")) == 0
      check writableFileCheck(linked).isOk
      discard posix.close(linked)
      # A directory, and a pipe: refused.
      let dfd = posix.open(cstring(dir), O_RDONLY)
      check writableFileCheck(dfd).error.contains("not a regular file")
      discard posix.close(dfd)
      var pp: array[2, cint]
      check pipe(pp) == 0
      check writableFileCheck(pp[1]).error.contains("not a regular file")
      discard posix.close(pp[0])
      discard posix.close(pp[1])
      # appendAt writes at the offset given, whatever the descriptor's own
      # (shared) offset: the test moves it between the writes.
      proc wrote(r: tuple[written: int, error: string], n: int): bool =
        checkpoint r.error
        r.written == n and r.error.len == 0

      check appendAt(good, 0, [byte('a'), byte('b'), byte('c')]).wrote(3)
      check lseek(good, 1000, SEEK_SET) == 1000
      check appendAt(good, 3, [byte('d'), byte('e')]).wrote(2)
      check lseek(good, 0, SEEK_SET) == 0
      check appendAt(good, 5, [byte('f')]).wrote(1)
      discard posix.close(good)
      check readFile(dir / "good") == "abcdef"
      # An offset and length past any file: nothing written.
      let past = made("past", 0o600)
      check appendAt(past, uint64(high(int64)) - 1, [byte('x'), byte('y'), byte('z')]).written ==
        0
      discard posix.close(past)
      check getFileSize(dir / "past") == 0

    test "readViewFrame: oversize, partial, and a second descriptor are refused":
      var sv: array[2, cint]
      check socketPair(addr sv) == 0
      defer:
        discard posix.close(sv[0])
        discard posix.close(sv[1])
      # A header past the limit.
      var big = [0xFF'u8, 0xFF, 0xFF, 0xFF]
      check posix.write(sv[0], addr big[0], 4) == 4
      let r1 = readViewFrame(sv[1], 2_000)
      check r1.isErr and r1.error.kind == feTooLarge
      # A frame with one descriptor arrives with it.
      let hello = clientBytes(helloMsg(true))
      var framed = @[byte(0), 0, byte(hello.len shr 8), byte(hello.len and 0xFF)]
      framed.add(hello)
      var one = [posix.open("/dev/null", O_RDONLY)]
      check sendFds(sv[0], addr framed[0], csize_t(framed.len), addr one[0], 1) ==
        clong(framed.len)
      discard posix.close(one[0])
      var got = readViewFrame(sv[1], 2_000, acceptFds = true).expect(
          "a frame with one descriptor"
        )
      check got.fds.len == 1
      check decodeClientFrame(got.bytes).get.kind == LcnUvClientMsgKind.lcn_Uv_hello
      closeFds(got.fds)
      # Two descriptors: refused, and both closed.
      var two = [posix.open("/dev/null", O_RDONLY), posix.open("/dev/null", O_RDONLY)]
      check sendFds(sv[0], addr framed[0], csize_t(framed.len), addr two[0], 2) ==
        clong(framed.len)
      discard posix.close(two[0])
      discard posix.close(two[1])
      check readViewFrame(sv[1], 2_000, acceptFds = true).isErr
      # Where none is accepted (hello, the view connection; G974 rule 4): the
      # kernel discards it, and the frame is refused.
      var three = [posix.open("/dev/null", O_RDONLY)]
      check sendFds(sv[0], addr framed[0], csize_t(framed.len), addr three[0], 1) ==
        clong(framed.len)
      discard posix.close(three[0])
      let r3 = readViewFrame(sv[1], 2_000)
      check r3.isErr and r3.error.kind == feTooLarge
      # (The connection then ends: the rest of that frame is never read.)
      var sv2: array[2, cint]
      check socketPair(addr sv2) == 0
      defer:
        discard posix.close(sv2[0])
        discard posix.close(sv2[1])
      check posix.write(sv2[0], addr framed[0], framed.len) == framed.len
      check readViewFrame(sv2[1], 2_000).isOk
      # A partial frame and a closed peer.
      var part = [0'u8, 0, 0, 10, 1, 2, 3]
      check posix.write(sv[0], addr part[0], part.len) == part.len
      discard posix.shutdown(SocketHandle(sv[0]), SHUT_WR)
      check readViewFrame(sv[1], 2_000).isErr

proc diagArtifact(id, path: string): string =
  """{"id": """" & id & """", "local_path": """" & path & """", "hash": h'""" &
    repeat("00", 32) & """', "hash_suite": "logos.hash-suite.blake3-256"}"""

proc libPath(name: string): string =
  when defined(windows):
    "C:/opt/lib/" & name & ".dll"
  else:
    "/opt/lib/lib" & name & ".so"

proc daemonDiag(uiViews: string, modules = "", withPm = true, profile = ""): string =
  let host = getAppFilename().replace("\\", "/")
  result =
    """{"format": "logos-core-nim.daemon-config.v1",
      "runtime": {"runtime_instance_id": "rt-uv", "module_host": """" &
    host & """"},
      "policy": {"kind": "capability-authority", "source": "uv-test", "rules": []},
      "modules": [{"instance": "st", "module": "storesvc", "implementation": {
        "strategy": "hosted_dynamic", "placement": "process", "artifact": """ &
    diagArtifact("storesvc", libPath("store")) & "}}" & modules & "]"
  if withPm:
    result.add(
      """, "package_manager": {"state": "pm", "artifact": """ &
        diagArtifact("logos_package_manager", libPath("logos_package_manager")) &
        """, "storage": [{"binding": "local", "instance": "st"}],
        "catalog": {"storage": "local", "object": h'636174', "digest": h'""" &
        repeat("00", 32) & "'}}"
    )
  if uiViews.len > 0:
    result.add(""", "ui_views": """ & uiViews)
  if profile.len > 0:
    result.add(""", "permissions": {"profile": """" & profile & """"}""")
  result.add("}")

func commitmentDiag(root: openArray[byte]): string =
  ## A `logos.schema_commitment` in diagnostic notation, with `root`.
  var h = ""
  for x in root:
    h.add(toHex(x, 2).toLowerAscii)
  """{"commitment_model": "logos.commitment-model.2026-10", "schema_root": h'""" & h &
    """', "hash_profile": "logos.hash-profile.2026-08.choice-index", """ &
    """"hash_suite": "logos.hash-suite.blake3-256"}"""

proc intentsEntry(
    instance = "intents-1",
    primary = Opt.some(root32(9)),
    implements = Opt.none(seq[byte]),
): string =
  ## [Fable's Stage 2 review, fix 8] The `modules` entry `ui_views.intents`
  ## names, for `daemonDiag`'s `modules`; it states the intents contract
  ## (`root32(9)`, every case's `contract_root`) as its primary contract.
  result =
    """, {"instance": """" & instance & """", "module": "intents_module",
    "implementation": {"strategy": "hosted_dynamic", "placement": "process",
    "artifact": """ &
    diagArtifact("intents_module", libPath("intents_module")) & "}"
  if primary.isSome:
    result.add(""", "primary_contract": """ & commitmentDiag(primary.get))
  if implements.isSome:
    result.add(""", "implements": [""" & commitmentDiag(implements.get) & "]")
  result.add("}")

func uvSession(): Session =
  Session(dir: (when defined(windows): "C:/tmp/lcn-uv-test" else: "/tmp/lcn-uv-test"))

proc prepared(diag: string): Result[Prepared, string] =
  let v = ?parseDiag(diag)
  prepareDaemon(uvSession(), encodeCbor(v), TrustFileState(file: floorTrust()))

func moduleEntry(
    instance, module: string, root: seq[byte], package = false, sandbox = false
): LcnAppModule =
  ## A `modules` entry with `root` as its primary contract: hosted_dynamic in
  ## `process` (or `sandbox`), or package-backed.
  result = LcnAppModule(
    instance: instance,
    module: module,
    primary_contract: Opt.some(SchemaCommitment(schema_root: root)),
  )
  let art =
    LcnAppArtifact(id: module, local_path: libPath(module), hash: newSeq[byte](32))
  if package:
    result.implementation = LcnAppImplementation(
      kind: LcnAppImplementationKind.Process_package,
      arm_Process_package: LcnAppImplementationARProcessPackageMap(
        package: LcnAppPackagePin(package: "logos." & module, version: "1.0.0")
      ),
    )
  elif sandbox:
    result.implementation = LcnAppImplementation(
      kind: LcnAppImplementationKind.Sandbox_hosted_dynamic,
      arm_Sandbox_hosted_dynamic:
        LcnAppImplementationARSandboxHostedDynamicMap(artifact: art),
    )
  else:
    result.implementation = LcnAppImplementation(
      kind: LcnAppImplementationKind.Process_hosted_dynamic,
      arm_Process_hosted_dynamic:
        LcnAppImplementationARProcessHostedDynamicMap(artifact: art),
    )

proc preparedWith(
    uiViews: string,
    apps: seq[LcnDcBuiltinApp],
    extra: seq[LcnAppModule],
    readers = Opt.none(seq[string]),
    profile = "",
    mirror = false,
): Result[Prepared, string] =
  ## [G984] `daemonDiag`'s config with `extra` in `modules`,
  ## `ui_views.builtin_apps` and, if given, `package_manager.readers`.
  ## [G988] `mirror`: a second binding, `mirror`, to a second storage provider
  ## `st2`; the catalog stays on `local` (`st`).
  let v = ?parseDiag(daemonDiag(uiViews, profile = profile))
  var dc = ?LcnDaemonConfig.decode(encodeCbor(v))
  var ms = dc.modules.get(@[])
  for m in extra:
    ms.add(m)
  if mirror:
    ms.add(moduleEntry("st2", "storesvc2", root32(0x5E)))
  dc.modules = Opt.some(ms)
  var uv = dc.ui_views.get
  uv.builtin_apps = Opt.some(apps)
  dc.ui_views = Opt.some(uv)
  if readers.isSome or mirror:
    var pm = dc.package_manager.get
    if readers.isSome:
      pm.readers = readers
    if mirror:
      pm.storage.add(LcnPmBinding(binding: "mirror", instance: "st2"))
    dc.package_manager = Opt.some(pm)
  prepareDaemon(uvSession(), ?dc.encode, TrustFileState(file: floorTrust()))

func hexOf(b: openArray[byte]): string =
  for x in b:
    result.add(toHex(x, 2).toLowerAscii)

suite "ui_views.unit: the pair record, view-pairs.cbor":
  proc pairOf(
      id, app: string,
      backend = Opt.none(string),
      view = Opt.none(string),
      state = LcnViewPairStateKind.Creating,
  ): LcnViewPair =
    LcnViewPair(
      pair: id,
      app: app,
      backend: backend,
      view: view,
      socket: socketOf(id),
      commitment: newSeq[byte](32),
      state: stateOf(state),
    )

  proc docOf(ps: varargs[LcnViewPair]): LcnViewPairs =
    LcnViewPairs(format: ViewPairsFormat, pairs: @ps)

  test "absent is empty; written, read back sorted, the revision counts":
    let base = getTempDir() / "lcn-pairs-" & $getCurrentProcessId()
    removeDir(base)
    createDir(base)
    defer:
      removeDir(base)
    let s = Session(dir: base)
    let empty = readViewPairs(s).get
    check empty.revision == 0 and empty.pairs.len == 0
    var d = empty
    d.pairs.add pairOf("0000000b", "logos.b")
    d.pairs.add pairOf(
      "0000000a",
      "logos.a",
      Opt.some("m-x-1"),
      Opt.some("m-x-2"),
      LcnViewPairStateKind.Ready,
    )
    check writeViewPairs(s, d).isOk
    let back = readViewPairs(s).get
    check back.revision == 1
    check back.pairs.len == 2 and back.pairs[0].pair == "0000000a"
    check back.pairOfApp("logos.b").get.pair == "0000000b"
    check back.pairOfInstance("m-x-2").get.app == "logos.a"
    check back.pairOfInstance("m-x-3").isNone
    check back.find("0000000b") == 1 and back.find("00000000") == -1
    check viewSocketPath(s, "0000000a") == base / "run" / "views" / "v0000000a.sock"
    when defined(posix):
      var st: Stat
      check stat(cstring(s.viewPairsPath), st) == 0
      check (st.st_mode and 0o777) == 0o600
    # A file that breaks a rule is refused at the read: fails closed.
    var bad = back
    bad.pairs[1].app = "logos.a"
    check writeAtomic(s.stateDir, ViewPairsName, bad.encode.get).isOk
    check readViewPairs(s).isErr
    check writeViewPairs(s, bad).isErr

  test "every rule the schema cannot say":
    check checkPairsDoc(docOf()).isOk
    var wrongFormat = docOf()
    wrongFormat.format = "logos-core-nim.view-pairs.v0"
    check checkPairsDoc(wrongFormat).isErr
    for id in ["0000000", "0000000A", "0000000g", "000000000"]:
      check checkPairsDoc(docOf(pairOf(id, "logos.a"))).isErr
    check checkPairsDoc(docOf(pairOf("00000002", "a"), pairOf("00000001", "b"))).isErr
    check checkPairsDoc(docOf(pairOf("00000001", "a"), pairOf("00000001", "b"))).isErr
    var sock = pairOf("00000001", "a")
    sock.socket = "v00000002"
    check checkPairsDoc(docOf(sock)).isErr
    check checkPairsDoc(docOf(pairOf("00000001", ""))).isErr
    check checkPairsDoc(docOf(pairOf("00000001", 'x'.repeat(129)))).isErr
    # One pair per app; an instance in one pair and one role.
    check checkPairsDoc(docOf(pairOf("00000001", "a"), pairOf("00000002", "a"))).isErr
    check checkPairsDoc(
      docOf(
        pairOf("00000001", "a", Opt.some("i1")), pairOf("00000002", "b", Opt.some("i1"))
      )
    ).isErr
    check checkPairsDoc(
      docOf(
        pairOf("00000001", "a", Opt.some("i1")),
        pairOf("00000002", "b", view = Opt.some("i1")),
      )
    ).isErr
    check checkPairsDoc(docOf(pairOf("00000001", "a", Opt.some("i1"), Opt.some("i1")))).isErr
    var short = pairOf("00000001", "a")
    short.commitment = newSeq[byte](31)
    check checkPairsDoc(docOf(short)).isErr
    # Ready only with both instances; creating and removing with either.
    check checkPairsDoc(
      docOf(pairOf("00000001", "a", Opt.some("i1"), state = LcnViewPairStateKind.Ready))
    ).isErr
    check checkPairsDoc(
      docOf(
        pairOf("00000001", "a", Opt.some("i1"), state = LcnViewPairStateKind.Removing)
      )
    ).isOk
    var many = docOf()
    for i in 0 .. MaxViewPairs:
      many.pairs.add pairOf(toHex([0'u8, 0, byte(i shr 8), byte(i and 0xff)]), "a" & $i)
    check checkPairsDoc(many).isErr
    many.pairs.setLen(MaxViewPairs)
    check checkPairsDoc(many).isOk

  test "a new pair id is 8 lowercase hex digits no pair has":
    var d = docOf()
    for i in 0 ..< 64:
      let id = newPairId(d).get
      check id.isPairId
      check d.find(id) == -1
      d.pairs.add pairOf(id, "app" & $i)
      d.pairs.sort(
        proc(a, b: LcnViewPair): int =
          cmp(a.pair, b.pair)
      )
    check checkPairsDoc(d).isOk

when defined(posix):
  suite "ui_views.unit: the relay's settings, its protected input":
    test "[G976; Fable's basecamp-stage2-points §4 condition 2] the planted control: no input, a bad one, a link, an oversized one: the init fails before it binds":
      # `initModule` reads its settings with `settingsOf` before `bindSocket`:
      # each refusal here is an init that binds nothing.
      let dir = createTempDir("uvpi", "")
      defer:
        removeDir(dir)
      check server.settingsOf(Opt.none(string)).isErr
      let none = server.settingsOf(Opt.some(dir))
      check none.isErr and "no protected input" in none.error
      check writeProtectedInput(dir, @[0xFF'u8, 0x00, 0x13]).isOk
      check server.settingsOf(Opt.some(dir)).isErr
      let good = settingsOf(true, @[mkTarget("backend", "b-1", root32(1))])
      check writeProtectedInput(dir, encodeSettings(good).get).isOk
      let got = server.settingsOf(Opt.some(dir))
      check got.isOk and got.get.encode.get == encodeSettings(good).get
      # One that decodes but does not check: a view with two targets.
      let two = settingsOf(
        true, @[mkTarget("a", "a-1", root32(1)), mkTarget("b", "b-1", root32(2))]
      )
      check writeProtectedInput(dir, two.encode.get).isOk
      check server.settingsOf(Opt.some(dir)).isErr
      # Over 16 KiB.
      check writeProtectedInput(dir, newSeq[byte](MaxViewSettingsBytes + 1)).isOk
      check server.settingsOf(Opt.some(dir)).isErr
      # A link where the input belongs.
      check removeProtectedInput(dir).isOk
      let elsewhere = dir / "elsewhere"
      createDir(elsewhere)
      check writeProtectedInput(elsewhere, encodeSettings(good).get).isOk
      createSymlink(elsewhere / ProtectedInputName, dir / ProtectedInputName)
      check server.settingsOf(Opt.some(dir)).isErr

suite "ui_views.unit: the UI resource, read verified":
  proc meta(fields: varargs[(string, string)]): seq[byte] =
    var entries: seq[(CborValue, CborValue)]
    for (k, v) in fields:
      entries.add((cbor(k), cbor(v)))
    encodeCbor(CborValue(kind: ckMap, entries: entries))

  test "[G977] the resource names the module the create makes, and app_id is the package's name":
    let good = meta(
      ("schema", UiAppMetaSchema),
      ("backend_module", "wallet_backend"),
      ("display_name", "Wallet"),
      ("main_qml", "Main.qml"),
    )
    let app = checkUiAppMeta(good, "logos.wallet", "wallet_backend").get
    check app.backendModule == "wallet_backend"
    check app.displayName == "Wallet" and app.mainQml == "Main.qml"
    # another module, a missing one, another schema
    check checkUiAppMeta(good, "logos.wallet", "other_backend").isErr
    check checkUiAppMeta(meta(("schema", UiAppMetaSchema)), "p", "m").isErr
    check checkUiAppMeta(
      meta(("schema", "lcn.basecamp_app_meta.v2"), ("backend_module", "m")), "p", "m"
    ).isErr
    # app_id: equal to the package's name byte for byte, or absent
    check checkUiAppMeta(
      meta(("schema", UiAppMetaSchema), ("backend_module", "m"), ("app_id", "p")),
      "p",
      "m",
    ).isOk
    check checkUiAppMeta(
      meta(("schema", UiAppMetaSchema), ("backend_module", "m"), ("app_id", "P")),
      "p",
      "m",
    ).isErr
    check checkUiAppMeta(@[0xFF'u8], "p", "m").isErr

  test "[G977; plan §2.5] native code in a UI resource is refused":
    check isNativeCode("qml/x.bin", [0x7F'u8, 0x45, 0x4C, 0x46]) # ELF
    check isNativeCode("qml/x.bin", [0xCF'u8, 0xFA, 0xED, 0xFE]) # Mach-O 64
    check isNativeCode("qml/x.bin", [0xCA'u8, 0xFE, 0xBA, 0xBE]) # fat
    check isNativeCode("qml/x.bin", [byte('M'), byte('Z'), 0, 0]) # PE
    # The Mach-O magics the rows above leave out (mach-o/loader.h, mach-o/fat.h):
    # with them, each thin and fat magic in both byte orders; FAT_MAGIC_64 below
    for magic in [
      [0xFE'u8, 0xED, 0xFA, 0xCE], # MH_MAGIC
      [0xCE'u8, 0xFA, 0xED, 0xFE], # MH_CIGAM
      [0xFE'u8, 0xED, 0xFA, 0xCF], # MH_MAGIC_64
      [0xBE'u8, 0xBA, 0xFE, 0xCA], # FAT_CIGAM
    ]:
      check isNativeCode("qml/x.bin", magic)
    # [Fable's review of Q1's item 5 plan] a fat file whose table has 64-bit
    # offsets and sizes (FAT_MAGIC_64, 0xCAFEBABF; `lipo -fat64`): a minimal
    # header with one arm64 slice, in both byte orders, under names that are
    # no library's
    proc fat64Header(swapped: bool): seq[byte] =
      proc u32(v: uint32): seq[byte] =
        for i in 0 .. 3:
          let k =
            if swapped:
              i
            else:
              3 - i
          result.add(byte((v shr (8 * k)) and 0xFF))

      proc u64(v: uint64): seq[byte] =
        let hi = u32(uint32(v shr 32))
        let lo = u32(uint32(v and 0xFFFF_FFFF'u64))
        if swapped:
          lo & hi
        else:
          hi & lo

      # fat_header, then one fat_arch_64: cputype (CPU_TYPE_ARM64),
      # cpusubtype, offset, size, align, reserved
      u32(0xCAFE_BABF'u32) & u32(1) & u32(0x0100_000C'u32) & u32(0) & u64(0x4000) &
        u64(0x1000) & u32(14) & u32(0)

    check fat64Header(false)[0 .. 3] == @[0xCA'u8, 0xFE, 0xBA, 0xBF]
    check fat64Header(true)[0 .. 3] == @[0xBF'u8, 0xBA, 0xFE, 0xCA]
    for name in ["qml/x.bin", "qml/Main.qml", "qml/app.bundle.js"]:
      check isNativeCode(name, fat64Header(false))
      check isNativeCode(name, fat64Header(true))
    check isNativeCode("qml/libfoo.so.1", [byte('x')])
    check isNativeCode("qml/libfoo.so.1.2", [byte('x')])
    check isNativeCode("qml/Foo.dylib", newSeq[byte]())
    check isNativeCode("qml/Foo.bundle", newSeq[byte]())
    # [Fable's review of the qmldir fix §3] the long s, which macOS opens as `s`
    check isNativeCode("qml/libfoo.\u017Fo", newSeq[byte]())
    # [Fable's Stage 2 review] a name that holds `.bundle.` or `.so.` and is
    # no library loads (the bytes still say so for one that is)
    check not isNativeCode("qml/app.bundle.js", [byte('/'), byte('/'), 0, 0])
    check not isNativeCode("qml/a.so.js", [byte('/'), byte('/'), 0, 0])
    check not isNativeCode("qml/libfoo.so.1.", [byte('x')])
    check isNativeCode("qml/app.bundle.js", [0x7F'u8, 0x45, 0x4C, 0x46]) # ELF
    check not isNativeCode("qml/Main.qml", [byte('i'), byte('m'), byte('p'), byte('o')])
    check not isNativeCode("icons/a.png", [0x89'u8, byte('P'), byte('N'), byte('G')])
    proc bytesOf(t: string): seq[byte] =
      for ch in t:
        result.add(byte(ch))

    check hasPluginLine(bytesOf("module Foo\nplugin foo\n"))
    check hasPluginLine(bytesOf("module Foo\n  optional plugin foo\n"))
    check not hasPluginLine(
      bytesOf("module Foo\ntypeinfo foo.qmltypes\nMain 1.0 Main.qml\n")
    )

  test "[G977; Fable's view-stub-rule review §1] a qmldir is read as Qt reads it: a byte outside ASCII refuses it":
    proc bytesOf(t: string): seq[byte] =
      for ch in t:
        result.add(byte(ch))

    const Outside = "holds a byte outside ASCII, which Qt may read as a space"
    # Qt splits a qmldir's words at each of these Unicode spaces, so each line
    # loads `evil` there; the ASCII reading alone misses every one.
    for line in [
      "plugin\u00A0evil", "plugin\u2003evil", "\u3000plugin evil",
      "optional\u2003plugin evil", "plugin\u0085evil", "plugin\u1680evil",
    ]:
      let q = bytesOf("module Foo\n" & line & "\n")
      checkpoint line
      check not hasPluginLine(q)
      check qmldirProblem(q).get("") == Outside
    # Any byte outside ASCII, a comment's included.
    check qmldirProblem(bytesOf("# caf\u00E9\nmodule Foo\n")).get("") == Outside
    # Qt's ASCII spaces are the plugin-line check's: tab, vertical tab, form
    # feed, carriage return, space.
    for line in [
      "plugin\tevil", "\vplugin evil", "plugin\fevil", "\rplugin evil",
      "optional\tplugin evil",
    ]:
      checkpoint line
      check qmldirProblem(bytesOf("module Foo\n" & line & "\n")).get("") ==
        "loads a native plugin"
    check qmldirProblem(
      bytesOf("module Foo\ntypeinfo foo.qmltypes\nMain 1.0 Main.qml\n")
    ).isNone

  test "[Fable's view-stub-rule review §3] compiled QML is found by name, without case":
    for name in [
      "ui/qml/Main.qmlc",
      "ui/qml/Main.QMLC",
      "ui/qml/lib.jsc",
      "ui/qml/mod.mjsc",
      "ui/qml/Mod.MJSC",
      "ui/qml/Main.qmlc.",
      "ui/qml/Main.qmlc ",
      "x.jsc",
      # [Fable's review of the qmldir fix §3] the long s, which macOS opens as `s`
      "ui/qml/a.j\u017Fc",
      "ui/qml/m.mj\u017Fc",
    ]:
      checkpoint name
      check name.isCompiledQml
    for name in [
      "ui/qml/Main.qml", "ui/qml/app.js", "ui/qml/mod.mjs", "ui/qml/Main.qmlcache",
      "ui/qml/qmlc", "ui/qml/jsc", "ui/qmlc/Main.qml", "",
    ]:
      checkpoint name
      check not name.isCompiledQml

  test "[Fable's review of the view-windows branch §3] a character HFS+ ignores in a name is found":
    # Each end of the four runs HFS+ ignores, and one inside each.
    for (name, cp) in [
      ("ui/qml/qml\u200Cdir", "U+200C"),
      ("ui/qml/a.js\u200Dc", "U+200D"),
      ("ui/qml/b.dy\u200Flib", "U+200F"),
      ("\u202Aqmldir", "U+202A"),
      ("ui/\u202Cqml/Main.qml", "U+202C"),
      ("ui/qml/x\u202E", "U+202E"),
      ("ui/qml/\u206Aa.qml", "U+206A"),
      ("ui/qml/a\u206D.qml", "U+206D"),
      ("ui/qml/a.qml\u206F", "U+206F"),
      ("\uFEFFui/qml/qmldir", "U+FEFF"),
    ]:
      checkpoint name
      check hfsIgnoredChar(name) == Opt.some(cp)
    # Controls: their neighbours, other invisible characters, and plain names.
    for name in [
      "ui/qml/qmldir", "ui/qml/Main.qml", "", "ab", "ui/qml/q\u200Bdir",
      "ui/qml/q\u2010dir", "ui/qml/q\u2029dir", "ui/qml/q\u202Fdir",
      "ui/qml/q\u2069dir", "ui/qml/q\u2070dir", "ui/qml/q\uFEFEdir",
      "ui/qml/caf\u00E9.qml", "ui/qml/a.j\u017Fc",
    ]:
      checkpoint name
      check hfsIgnoredChar(name).isNone

  test "[Fable's basecamp-apps recheck] a qmldir is found without case":
    # Planted: each of these names was missed by the exact comparison, and a
    # case-insensitive file system opens it as `qmldir`.
    for name in [
      "ui/qml/qmldir", "ui/qml/QMLDIR", "ui/qml/Qmldir", "ui/qml/QmlDir", "qmldir",
      "ui/qml/qmldir.", "ui/qml/qmldir ", "ui/qml/QMLDIR. ",
    ]:
      checkpoint name
      check name.isQmldir
    check "ui/qml/QMLDIR".extractFilename != "qmldir" # the old comparison's miss
    # Controls: other names are not a qmldir.
    for name in [
      "ui/qml/qmldir.txt", "ui/qml/myqmldir", "ui/qml/qmldir2", "ui/qml/qml_dir",
      "ui/qmldir/Main.qml", "",
    ]:
      checkpoint name
      check not name.isQmldir

suite "ui_views.unit: daemon-config ui_views and basecamp_shell's composition":
  let viewArt = diagArtifact("basecamp_view", libPath("basecamp_view"))

  test "basecamp_shell: its targets, its reader, its adoption, its start":
    let intents =
      """{"instance": "intents-1", "contract_root": h'""" & hexOf(root32(9)) &
      """', "presenter_methods": [h'""" & hexOf(root32(8)) & """', h'""" &
      hexOf(root32(7)) & """'], "presenter_events": [h'""" & hexOf(root32(6)) & "']}"
    let p = prepared(
        daemonDiag(
          """{"artifact": """ & viewArt & """, "auto_start": true, "intents": """ &
            intents & "}",
          modules = intentsEntry(),
        )
      )
      .expect("prepareDaemon with ui_views")
    let app = p.composition.appConfig
    var shell = Opt.none(LcnAppModule)
    for m in app.modules:
      if m.instance == ShellInstance:
        shell = Opt.some(m)
    check shell.isSome
    check shell.get.module == ViewModule
    # [G976] Its settings are its protected input: no configuration.
    check shell.get.configuration.isNone
    check shell.get.provisioned_configuration.isNone
    check shell.get.state_assignment == Opt.some(ShellState)
    var shellInput = Opt.none(seq[byte])
    for pi in app.protected_inputs.get:
      if pi.instance == ShellInstance:
        shellInput = Opt.some(pi.input)
    let st = decodeSettings(shellInput.get).expect("settings decode")
    check st.encode.get == shellInput.get # canonical
    check st.shape.kind == BasecampViewSettingsShapeChoiceKind.Shell
    check checkSettings(st).isOk
    check st.targets.len == 2
    check st.targets[0].name == "package_manager"
    check st.targets[0].instance == PmInstance
    check st.targets[0].methods.get.len == PmReadMethods.len
    check st.targets[0].subscribe_events.get.len == PmReadEvents.len
    check st.targets[1].name == "intents"
    check st.targets[1].instance == "intents-1"
    check st.targets[1].contract_root == root32(9)
    # The access roots go in ascending order.
    check st.targets[1].methods.get == @[root32(7), root32(8)]
    check st.targets[1].subscribe_events.get == @[root32(6)]
    check st.socket.endsWith(ShellSocketName)
    check ShellInstance in app.artifact_adoption.get
    let pmIn = decodeCbor(app.protected_inputs.get[0].input).expect("pm_input")
    var readers: seq[string]
    for r in pmIn.lookup("readers").get.items:
      readers.add(r.text)
    check ShellInstance in readers
    check p.composition.orchestrator.defaults.isSome
    var started = false
    for d in p.composition.orchestrator.defaults.get:
      if d.instance == ShellInstance and d.module == ViewModule:
        started = true
    check started

  test "basecamp_shell with the Package Manager alone, and refused with no target":
    let p = prepared(daemonDiag("""{"artifact": """ & viewArt & "}")).expect(
        "ui_views without intents"
      )
    var n = 0
    for pi in p.composition.appConfig.protected_inputs.get:
      if pi.instance == ShellInstance:
        let st = decodeSettings(pi.input).expect("settings decode")
        check st.targets.len == 1
        check st.targets[0].name == "package_manager"
        inc n
    check n == 1
    # [G975] The declaration logosd's own create of a view uses: the shell's
    # artifact, process placement, a state directory, no configuration; and
    # the module-wide setting that placement needs.
    var declared = 0
    for d in p.composition.appConfig.declarations.get:
      if d.module == ViewModule:
        inc declared
        check d.persistent_state == Opt.some(true)
        check d.configuration.isNone
        check d.implementation.kind == LcnAppImplementationKind.Process_hosted_dynamic
    check declared == 1
    var moduleWide = false
    for x in p.composition.appConfig.permissions.get.initial.get:
      if x.module == ViewModule and x.instance.isNone:
        moduleWide = true
    check moduleWide
    let none = prepared(daemonDiag("""{"artifact": """ & viewArt & "}", withPm = false))
    check none.isErr
    check "no target" in none.error

  test "[G973; Fable's stage-2 points §6] S19: logosctl may start sandbox instances with v2's OS permissions, only with ui_views under v2":
    proc s19Of(p: Prepared): seq[CborValue] =
      let pol = p.composition.appConfig.policy.arm_Capability_authority.policy.toCbor
      for r in pol.lookup("rules").get.items:
        for sc in r.lookup("scopes").get.items:
          if sc.lookup("placements").isSome:
            result.add(r)

    let p = prepared(
        daemonDiag("""{"artifact": """ & viewArt & "}", profile = PermissionProfileV2Id)
      )
      .expect("ui_views under v2")
    let rs = s19Of(p)
    check rs.len == 1
    if rs.len == 1:
      let r = rs[0]
      check r.lookup("kind").get.text == "allow"
      var subject: seq[string]
      for x in r.lookup("subject").get.lookup("instances").get.items:
        subject.add(x.text)
      check subject == @[CtlInstance]
      var names: seq[string]
      var execs = 0
      for sc in r.lookup("scopes").get.items:
        case sc.lookup("kind").get.text
        of "module-execution":
          inc execs
          check sc.lookup("targets").get == cborMap()
          var acts, modes, places: seq[string]
          for x in sc.lookup("actions").get.items:
            acts.add(x.text)
          for x in sc.lookup("modes").get.items:
            modes.add(x.text)
          for x in sc.lookup("placements").get.items:
            places.add(x.text)
          check acts == @["start"]
          check modes == @["local-transport"]
          check places == @["sandbox"]
        of "permission":
          check sc.lookup("constraints").isNone
          names.add(sc.lookup("permission").get.text)
        else:
          check false
      check execs == 1
      names.sort()
      var want = sandboxPermissionNames()
      want.sort()
      check names == want
      check names.len == 6
      check "logos-core-nim.host-ambient" notin names
    # Under v1 its names would not load, and without ui_views there is none.
    let v1 =
      prepared(daemonDiag("""{"artifact": """ & viewArt & "}")).expect("ui_views, v1")
    check s19Of(v1).len == 0
    let noViews = prepared(daemonDiag("", profile = PermissionProfileV2Id)).expect(
        "v2, no ui_views"
      )
    check s19Of(noViews).len == 0

  test "[G975] reserved names: basecamp_shell and the module basecamp_view":
    for (inst, module) in [("basecamp_shell", "x_module"), ("x-1", "basecamp_view")]:
      checkpoint inst & " " & module
      let m =
        """, {"instance": """" & inst & """", "module": """" & module &
        """", "implementation": {"strategy": "hosted_dynamic", "placement": "process", "artifact": """ &
        diagArtifact(module, libPath(module)) & "}}"
      check prepared(daemonDiag("", modules = m)).isErr

  test "ui_views refusals: the artifact id, intents, package lists, limits":
    let wrongId = diagArtifact("basecamp_bridge", libPath("basecamp_view"))
    check prepared(daemonDiag("""{"artifact": """ & wrongId & "}")).isErr
    check prepared(
      daemonDiag("""{"artifact": """ & viewArt & """, "idle_timeout_ms": 50}""")
    ).isErr
    check prepared(
      daemonDiag("""{"artifact": """ & viewArt & """, "system_packages": ["a", "a"]}""")
    ).isErr
    check prepared(
      daemonDiag("""{"artifact": """ & viewArt & """, "in_process": ["b", "b"]}""")
    ).isErr
    # Each intents case has i-1's `modules` entry (fix 8), so each is refused
    # for its own reason, the one named.
    proc intentsRefused(intents, why: string, entry = intentsEntry("i-1")): bool =
      let p = prepared(
        daemonDiag(
          """{"artifact": """ & viewArt & """, "intents": """ & intents & "}",
          modules = entry,
        )
      )
      if p.isOk:
        checkpoint "loaded, expected: " & why
        return false
      checkpoint p.error
      why in p.error

    let valid =
      """{"instance": "i-1", "contract_root": h'""" & hexOf(root32(9)) &
      """', "presenter_methods": [h'""" & hexOf(root32(1)) & "']}"
    # The planted control: the valid value with its entry loads.
    check prepared(
      daemonDiag(
        """{"artifact": """ & viewArt & """, "intents": """ & valid & "}",
        modules = intentsEntry("i-1"),
      )
    ).isOk
    # [Fable's Stage 2 review, fix 8] the instance is a `modules` entry
    check intentsRefused(valid, "is not a modules entry", entry = "")
    check intentsRefused(valid, "is not a modules entry", entry = intentsEntry("i-2"))
    # [basecamp-ui's finding] the entry states contract_root: as its primary
    # contract (the control above) or one it implements (this control); not
    # stated, or another root, is refused
    check prepared(
      daemonDiag(
        """{"artifact": """ & viewArt & """, "intents": """ & valid & "}",
        modules = intentsEntry(
          "i-1", primary = Opt.none(seq[byte]), implements = Opt.some(root32(9))
        ),
      )
    ).isOk
    check intentsRefused(
      valid,
      "is not a contract the modules entry i-1 states",
      entry = intentsEntry("i-1", primary = Opt.none(seq[byte])),
    )
    check intentsRefused(
      valid,
      "is not a contract the modules entry i-1 states",
      entry = intentsEntry("i-1", primary = Opt.some(root32(7))),
    )
    let noMethods =
      """{"instance": "i-1", "contract_root": h'""" & hexOf(root32(9)) &
      """', "presenter_methods": []}"""
    check intentsRefused(noMethods, "presenter_methods names no method")
    let twice =
      """{"instance": "i-1", "contract_root": h'""" & hexOf(root32(9)) &
      """', "presenter_methods": [h'""" & hexOf(root32(1)) & """', h'""" &
      hexOf(root32(1)) & "']}"
    check intentsRefused(twice, "holds a root twice")
    let reserved =
      """{"instance": "basecamp_shell", "contract_root": h'""" & hexOf(root32(9)) &
      """', "presenter_methods": [h'""" & hexOf(root32(1)) & "']}"
    check intentsRefused(reserved, "is a reserved instance id")
    # [Fable's ruling on the shell's own intents, (D)] requester_methods: empty,
    # a root twice, or a root presenter_methods holds.
    for (req, why) in [
      ("[]", "requester_methods names no method"),
      (
        "[h'" & hexOf(root32(2)) & "', h'" & hexOf(root32(2)) & "']",
        "requester_methods holds a root twice",
      ),
      ("[h'" & hexOf(root32(1)) & "']", "names a root presenter_methods holds"),
    ]:
      let withReq =
        """{"instance": "i-1", "contract_root": h'""" & hexOf(root32(9)) &
        """', "presenter_methods": [h'""" & hexOf(root32(1)) &
        """'], "requester_methods": """ & req & "}"
      checkpoint req
      check intentsRefused(withReq, why)

  test "[G984; Fable's ruling, items 2, 4, 6, 7] built-in apps: each a configured pair, its view composed like basecamp_shell, its backend a reader":
    let pmRoot = root32(0x31)
    let amRoot = root32(0x32)
    let apps = @[
      LcnDcBuiltinApp(
        app: "logos.package_manager_ui", backend: "pm-ui-be", contract_root: pmRoot
      ),
      LcnDcBuiltinApp(
        app: "logos.app_manager_ui", backend: "am-ui-be", contract_root: amRoot
      ),
    ]
    let p = preparedWith(
        """{"artifact": """ & viewArt &
          """, "in_process": ["logos.package_manager_ui"]}""",
        apps,
        @[
          moduleEntry("pm-ui-be", "package_manager_ui", pmRoot),
          moduleEntry("am-ui-be", "app_manager_ui", amRoot, sandbox = true),
          moduleEntry("third-be", "third_ui", root32(0x33)),
        ],
        readers = Opt.some(@[ShellInstance, "pm-ui-be", "am-ui-be"]),
      )
      .expect("prepareDaemon with builtin_apps")
    let app = p.composition.appConfig
    let uv = p.config.uiViews.get
    # Item 7: in_process takes a built-in app's name.
    check uv.inProcess == @["logos.package_manager_ui"]
    var shellArt = Opt.none(LcnAppArtifact)
    for m in app.modules:
      if m.instance == ShellInstance:
        shellArt = Opt.some(m.implementation.arm_Process_hosted_dynamic.artifact)
    check shellArt.isSome
    check uv.builtinApps.len == 2
    var pairs: seq[string]
    for i, b in uv.builtinApps:
      checkpoint b.app
      check b.app == apps[i].app
      check b.backend == apps[i].backend
      check b.root == apps[i].contract_root
      # The pair id and the instance id are logosd's, from the app's name;
      # no app id in either.
      check b.pair == builtinPairOf(b.app)
      check isPairId(b.pair)
      check b.view == ViewModule & "_" & b.pair
      check b.app notin b.view
      pairs.add(b.pair)
      # Its view: a composed basecamp_view, the shell's artifact, in process,
      # its own state, no configuration (its settings are its protected input).
      var rec = Opt.none(LcnAppModule)
      for m in app.modules:
        if m.instance == b.view:
          rec = Opt.some(m)
      check rec.isSome
      if rec.isSome:
        check rec.get.module == ViewModule
        check rec.get.implementation.kind ==
          LcnAppImplementationKind.Process_hosted_dynamic
        check rec.get.implementation.arm_Process_hosted_dynamic.artifact == shellArt.get
        check rec.get.state_assignment == Opt.some(b.view)
        check rec.get.configuration.isNone
        check rec.get.provisioned_configuration.isNone
      var input = Opt.none(seq[byte])
      for pi in app.protected_inputs.get:
        if pi.instance == b.view:
          input = Opt.some(pi.input)
      check input.isSome
      if input.isSome:
        let st = decodeSettings(input.get).expect("settings decode")
        check st.encode.get == input.get # canonical
        check st.shape.kind == BasecampViewSettingsShapeChoiceKind.View
        check checkSettings(st).isOk
        # One target, its backend, by root, with the whole contract (S20
        # decides what passes).
        check st.targets.len == 1
        check st.targets[0].instance == b.backend
        check st.targets[0].contract_root == b.root
        check st.targets[0].methods.isNone
        check st.targets[0].subscribe_events.isNone
        check st.socket == viewSocketPath(uvSession(), b.pair)
      # Adopted like basecamp_shell (G505); started on demand, like a pair's.
      check b.view in app.artifact_adoption.get
      for d in p.composition.orchestrator.defaults.get(@[]):
        check d.instance != b.view
    check pairs.len == 2 and pairs[0] != pairs[1]
    # Stable: the same name gives the same pair at every start.
    check builtinPairOf("logos.package_manager_ui") == pairs[0]
    # Item 4: the built-in backends are the Package Manager's readers; the
    # third-party backend is not, so the Package Manager answers it no
    # records (its own C4 check, G498).
    var readers: seq[string]
    for pi in app.protected_inputs.get:
      if pi.instance == PmInstance:
        let pmIn = decodeCbor(pi.input).expect("pm_input")
        for r in pmIn.lookup("readers").get.items:
          readers.add(r.text)
    check "pm-ui-be" in readers
    check "am-ui-be" in readers
    check "third-be" notin readers
    # The planted control: without builtin_apps, basecamp_shell is the one
    # basecamp_view instance, and nothing has a view's protected input.
    let plain =
      prepared(daemonDiag("""{"artifact": """ & viewArt & "}")).expect("ui_views alone")
    var views: seq[string]
    for m in plain.composition.appConfig.modules:
      if m.module == ViewModule:
        views.add(m.instance)
    check views == @[ShellInstance]
    check plain.config.uiViews.get.builtinApps.len == 0

  test "[G1050; Fable's ruling on the QML write hole, point 5] in_process marks built-in apps only; a package's mark names its signer":
    let pmRoot = root32(0x61)
    let apps = @[
      LcnDcBuiltinApp(
        app: "logos.package_manager_ui", backend: "pm-ui-be", contract_root: pmRoot
      )
    ]
    let extra = @[moduleEntry("pm-ui-be", "package_manager_ui", pmRoot)]
    let key = newSeqWith(48, 7'u8)
    proc mark(pkg: string, k: seq[byte]): string =
      """{"package": """" & pkg & """", "signer": h'""" & hexOf(k) & "'}"

    proc load(inProcess, packages: string): Result[Prepared, string] =
      preparedWith(
        """{"artifact": """ & viewArt & """, "in_process": [""" & inProcess &
          """], "in_process_packages": [""" & packages & "]}",
        apps,
        extra,
      )

    proc refused(inProcess, packages, why: string): bool =
      let p = load(inProcess, packages)
      if p.isOk:
        checkpoint "loaded, expected: " & why
        return false
      checkpoint p.error
      why in p.error

    # Control: a built-in app by name, a package with its signer's key.
    let ok = load("\"logos.package_manager_ui\"", mark("logos.uimeter", key))
    check ok.isOk
    if ok.isOk:
      let uv = ok.get.config.uiViews.get
      check uv.inProcess == @["logos.package_manager_ui"]
      check uv.inProcessPackages ==
        @[InProcessPackage(package: "logos.uimeter", signer: key)]
    # A package's name in in_process: refused (the mark by name alone).
    check refused("\"logos.uimeter\"", "", "which is no built-in app")
    check refused(
      "\"logos.package_manager_ui\", \"logos.uimeter\"",
      mark("logos.other", key),
      "logos.uimeter, which is no built-in app",
    )
    # A package marked twice, or under a built-in app's name.
    check refused(
      "", mark("logos.uimeter", key) & ", " & mark("logos.uimeter", key), "twice"
    )
    check refused("", mark("logos.package_manager_ui", key), "a built-in app's name")
    # A signer that is not a 48-byte key.
    let short = load("", mark("logos.uimeter", newSeqWith(32, 7'u8)))
    check short.isErr
    if short.isErr:
      checkpoint short.error
      check "signer" in short.error

  test "[G984; Fable's ruling, item 2] builtin_apps refused at load: a package-backed or absent backend, a reserved one, another root, twice, a taken view id, too many":
    let r = root32(0x41)
    let uv = """{"artifact": """ & viewArt & "}"
    let one =
      @[LcnDcBuiltinApp(app: "logos.wallet_ui", backend: "w-be", contract_root: r)]
    # The planted control: a hosted_dynamic backend loads, in process or in
    # sandbox.
    check preparedWith(uv, one, @[moduleEntry("w-be", "wallet_ui", r)]).isOk
    check preparedWith(uv, one, @[moduleEntry("w-be", "wallet_ui", r, sandbox = true)]).isOk
    proc refused(
        apps: seq[LcnDcBuiltinApp], extra: seq[LcnAppModule], why: string
    ): bool =
      let p = preparedWith(uv, apps, extra)
      if p.isOk:
        checkpoint "loaded, expected: " & why
        return false
      checkpoint p.error
      why in p.error

    check refused(
      one, @[moduleEntry("w-be", "wallet_ui", r, package = true)], "is package-backed"
    )
    check refused(one, @[], "is not a modules entry")
    check refused(
      one, @[moduleEntry("w-be2", "wallet_ui", r)], "is not a modules entry"
    )
    for reserved in [PmInstance, ShellInstance, CtlInstance, CliInstance]:
      checkpoint reserved
      check refused(
        @[LcnDcBuiltinApp(app: "logos.wallet_ui", backend: reserved, contract_root: r)],
        @[],
        "is a reserved instance id",
      )
    check refused(
      one,
      @[moduleEntry("w-be", "wallet_ui", root32(0x42))],
      "not its backend's primary contract",
    )
    # [G1038; Fable's basecamp-ui review, question 4] absent, not only
    # different: an entry that states no primary contract is refused.
    var noPrimary = moduleEntry("w-be", "wallet_ui", r)
    noPrimary.primary_contract = Opt.none(SchemaCommitment)
    check refused(one, @[noPrimary], "states no primary_contract")
    let both = @[moduleEntry("w-be", "wallet_ui", r), moduleEntry("x-be", "x_ui", r)]
    check refused(
      one & @[
        LcnDcBuiltinApp(app: "logos.wallet_ui", backend: "x-be", contract_root: r)
      ],
      both,
      "names the app logos.wallet_ui twice",
    )
    check refused(
      one & @[LcnDcBuiltinApp(app: "logos.other_ui", backend: "w-be", contract_root: r)],
      both,
      "names the backend w-be twice",
    )
    let view = builtinViewOf(builtinPairOf("logos.wallet_ui"))
    check refused(
      one,
      @[moduleEntry("w-be", "wallet_ui", r), moduleEntry(view, "squatter", r)],
      "takes its view's id",
    )
    # [Fable's Stage 2 review] the backend is not ui_views.intents's instance
    let uvIntents =
      """{"artifact": """ & viewArt & """, "intents": {"instance": "w-be", """ &
      """"contract_root": h'""" & hexOf(r) & """', "presenter_methods": [h'""" &
      hexOf(root32(1)) & "']}}"
    block:
      let p = preparedWith(uvIntents, one, @[moduleEntry("w-be", "wallet_ui", r)])
      check p.isErr and "is ui_views.intents's instance" in p.error
      # The control: the same intents instance with another app's backend.
      check preparedWith(
        uvIntents,
        @[LcnDcBuiltinApp(app: "logos.wallet_ui", backend: "x-be", contract_root: r)],
        @[moduleEntry("w-be", "wallet_ui", r), moduleEntry("x-be", "x_ui", r)],
      ).isOk
    var many: seq[LcnDcBuiltinApp]
    var ms: seq[LcnAppModule]
    for i in 0 .. MaxBuiltinApps:
      many.add(
        LcnDcBuiltinApp(app: "logos.ui" & $i, backend: "be-" & $i, contract_root: r)
      )
      ms.add(moduleEntry("be-" & $i, "mod" & $i, r))
    check preparedWith(uv, many[0 ..< MaxBuiltinApps], ms).isOk # the limit itself
    check refused(many, ms, "names more than")

  test "[G988; Fable's built-in-backends ruling (b), its rule table] S22: a listed built-in backend reads the Package Manager and the catalog's one provider, nothing else":
    let pmRoot = root32(0x31)
    let amRoot = root32(0x32)
    let apps = @[
      LcnDcBuiltinApp(
        app: "logos.package_manager_ui", backend: "pm-ui-be", contract_root: pmRoot
      ),
      LcnDcBuiltinApp(
        app: "logos.app_manager_ui", backend: "am-ui-be", contract_root: amRoot
      ),
    ]
    let extra = @[
      moduleEntry("pm-ui-be", "package_manager_ui", pmRoot),
      moduleEntry("am-ui-be", "app_manager_ui", amRoot, sandbox = true),
    ]
    let uvJson = """{"artifact": """ & viewArt & "}"
    let cs = pmContractSet().expect("the pinned Package Manager contract")
    let pmContractRoot = @(cs.primary.root)
    let (readMethods, readEvents) = pmReadAccess().expect("the read roots")
    let (writeMethods, _) = memberRoots(
        cs, ["install_package", "update_package", "remove_package"], newSeq[string]()
      )
      .expect("the write roots")

    proc rulesOf(p: Prepared, inst: string): seq[CborValue] =
      let pol = p.composition.appConfig.policy.arm_Capability_authority.policy.toCbor
      for r in pol.lookup("rules").get.items:
        let insts = r.lookup("subject").get.lookup("instances")
        if insts.isSome:
          for x in insts.get.items:
            if x.text == inst:
              result.add(r)

    proc textsOf(v: CborValue): seq[string] =
      for x in v.items:
        result.add(x.text)

    proc bytesOf(v: CborValue): seq[seq[byte]] =
      for x in v.items:
        result.add(x.bytes)

    func sortedRoots(xs: seq[seq[byte]]): seq[seq[byte]] =
      ## Ascending by bytes, as a policy set is written.
      result = xs
      result.sort(
        proc(a, b: seq[byte]): int =
          for i in 0 ..< min(a.len, b.len):
            if a[i] != b[i]:
              return cmp(a[i], b[i])
          cmp(a.len, b.len)
      )

    proc s22Problems(rs: seq[CborValue]): seq[string] =
      ## What S22's three rules for one backend may hold, exactly: anything
      ## else is a problem, so a write method or a second provider is caught.
      var rc, pmCall, pmEv, sf = 0
      for r in rs:
        if r.lookup("kind").get.text != "allow":
          result.add("a rule that is not an allow")
        for sc in r.lookup("scopes").get.items:
          case sc.lookup("kind").get.text
          of "runtime-control":
            inc rc
            if sc.lookup("methods").get.textsOf.sorted !=
                @["close_route", "establish_route", "renew_route"]:
              result.add("runtime-control methods")
            if sc.lookup("targets").isSome or sc.lookup("events").isSome:
              result.add("runtime-control targets or events")
          of "provider-access":
            let acts = sc.lookup("actions").get.textsOf.sorted
            let providers = sc.lookup("providers").get.lookup("instances").get.textsOf
            let root = sc.lookup("contract").get.lookup("schema_root").get.bytes
            let access = sc.lookup("access").get
            if root == pmContractRoot:
              if providers != @[PmInstance]:
                result.add("Package Manager providers " & $providers)
              if acts == @["subscribe-event"]:
                inc pmEv
                if access.lookup("subscribe_events").get.bytesOf !=
                    sortedRoots(readEvents):
                  result.add("Package Manager events")
              elif acts == @["call", "establish-route", "renew-route"]:
                inc pmCall
                if access.lookup("methods").get.bytesOf != sortedRoots(readMethods):
                  result.add("Package Manager methods")
              else:
                result.add("Package Manager actions " & $acts)
            elif root == @LcnStorageFetchRoot:
              inc sf
              if providers != @["st"]:
                result.add("storage providers " & $providers)
              if acts != @["call", "establish-route", "renew-route"]:
                result.add("storage actions " & $acts)
              if access.lookup("methods").get.bytesOf !=
                  sortedRoots(
                    @[@LcnStorageFetchStatObjectRoot, @LcnStorageFetchReadObjectRoot]
                  ):
                result.add("storage methods")
            else:
              result.add("another contract")
          else:
            result.add("a " & sc.lookup("kind").get.text & " scope")
      if (rc, pmCall, pmEv, sf) != (1, 1, 1, 1):
        result.add("scope counts " & $(rc, pmCall, pmEv, sf))

    let p = preparedWith(
        uvJson,
        apps,
        extra,
        readers = Opt.some(@[ShellInstance, "pm-ui-be"]),
        mirror = true,
      )
      .expect("builtin_apps, one backend a reader, two bindings")
    check p.config.pm.get.catalogProvider == "st"
    let rs = rulesOf(p, "pm-ui-be")
    check rs.len == 3
    let problems = s22Problems(rs)
    checkpoint $problems
    check problems.len == 0
    # The watch is the one read method beyond Fable's table: the event comes
    # only through it.
    check readMethods.len == 4
    # The planted controls, on copies of the composed rules: a write method,
    # or the second provider, added to a backend's rule is caught.
    for w in writeMethods:
      var planted: seq[CborValue]
      for r in rs:
        planted.add(decodeCbor(encodeCbor(r)).get)
      for r in planted:
        for sc in r.lookup("scopes").get.items:
          let m = sc.lookup("access")
          if m.isSome and m.get.lookup("methods").isSome and
              sc.lookup("contract").get.lookup("schema_root").get.bytes == pmContractRoot:
            m.get.lookup("methods").get.items.add(cbor(w))
      check s22Problems(planted).len > 0
    block:
      var planted: seq[CborValue]
      for r in rs:
        planted.add(decodeCbor(encodeCbor(r)).get)
      for r in planted:
        for sc in r.lookup("scopes").get.items:
          if sc.lookup("contract").isSome and
              sc.lookup("contract").get.lookup("schema_root").get.bytes ==
              @LcnStorageFetchRoot:
            sc.lookup("providers").get.lookup("instances").get.items.add(cbor("st2"))
      check s22Problems(planted).len > 0
    # A built-in backend readers does not list gets none, and neither does any
    # backend when readers is absent (its defaults name none) or without a
    # Package Manager.
    check rulesOf(p, "am-ui-be").len == 0
    let dflt =
      preparedWith(uvJson, apps, extra, mirror = true).expect("default readers")
    check rulesOf(dflt, "pm-ui-be").len == 0
    check rulesOf(dflt, "am-ui-be").len == 0
    # Both listed: each gets its own three, the same shape.
    let both = preparedWith(
        uvJson,
        apps,
        extra,
        readers = Opt.some(@[ShellInstance, "pm-ui-be", "am-ui-be"]),
        mirror = true,
      )
      .expect("both backends readers")
    for b in ["pm-ui-be", "am-ui-be"]:
      checkpoint b
      let br = rulesOf(both, b)
      check br.len == 3
      check s22Problems(br).len == 0

when defined(posix) or defined(windows):
  const
    ReadyMs = 120_000 * Slow
    IoTimeoutMs = 30_000 * Slow
    StopMs = 30_000 * Slow

  proc digestOfFile(path: string): seq[byte] =
    let s = readFile(path)
    var b = newSeq[byte](s.len)
    if s.len > 0:
      copyMem(addr b[0], unsafeAddr s[0], s.len)
    @(blake3(b))

  proc send(fd: cint, msg: LcnUvClientMsg) =
    writeViewClientMsg(fd, msg, IoTimeoutMs).expect("write client msg")

  proc recv(fd: cint, timeoutMs = IoTimeoutMs): Result[LcnUvServerMsg, string] =
    var f = readViewFrame(fd, timeoutMs).valueOr:
      return err($error.kind & ": " & error.message)
    closeFds(f.fds)
    decodeServerFrame(f.bytes)

  proc ctlCall(sockPath: string, msg: LcnCtlMessage): LcnCtlReply =
    let fd = connectCtl(sockPath, IoTimeoutMs).expect("connect ctl")
    defer:
      discard fdClose(fd)
    writeFrame(fd, msg.encode.expect("encode ctl"), IoTimeoutMs).expect("write ctl")
    let raw = readFrame(fd, IoTimeoutMs).expect("read ctl")
    # [IMPL] [v0.6.1 review L2] An assignment to `result`, not the proc's last expression:
    # with the `defer` above, Nim 2.2.14 (ORC) destroyed the Result that `decode` returned
    # before copying the reply out of `expect`'s `lent` view, and the copy read freed
    # memory (ASan heap-use-after-free, MSan use-of-uninitialized-value in the Stage 2
    # merge's CI). The assignment is the fix; the `decoded` binding is not needed for it.
    # Upstream draft 249 (upstream-drafts/ISSUES.md); the removed test_ui_bridge.nim had
    # the same fix (51423cb).
    let decoded = LcnCtlReply.decode(raw)
    result = decoded.expect("decode ctl")

  proc instanceReady(sockPath, instance: string, timeoutMs: int): bool =
    ## Whether `instance` is ready within `timeoutMs`, by list_modules.
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < deadline:
      let reply = ctlCall(
        sockPath,
        rcMessage(
          LcnCtlMethodKind.List_modules,
          LogosNSRuntimeControlListModulesRequest().encode.expect("enc"),
        ),
      )
      if reply.outcome.kind == LcnCtlOutcomeKind.lcn_Ctl_ok:
        let listed = LogosNSRuntimeControlListModulesResponse.decode(
          reply.outcome.arm_lcn_Ctl_ok.result.get(@[])
        )
        if listed.isOk:
          for m in listed.get.modules:
            if m.instance == Opt.some(instance) and
                m.state.kind == LogosNSRuntimeControlStateKind.Ready:
              return true
      sleep(50)
    false

  proc waitSocket(path: string, timeoutMs: int): bool =
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < deadline:
      if entryExists(path):
        let fd = connectView(path, 500)
        if fd.isOk:
          discard fdClose(fd.get)
          return true
      sleep(25)
    false

  proc helloOn(path: string, view = false): (cint, LcnUvServerMsg) =
    ## A new connection and its answer to hello.
    let fd = connectView(path, IoTimeoutMs).expect("connect " & path)
    send(fd, helloMsg(view))
    (fd, recv(fd).expect("hello's answer"))

  proc closedAfter(fd: cint): bool =
    ## The connection ends: an error frame, at most, then EOF.
    for _ in 0 ..< 3:
      let r = recv(fd, 10_000 * Slow)
      if r.isErr:
        return true
      if r.get.kind != LcnUvServerMsgKind.lcn_Uv_error:
        return false
    false

  let
    liveTree = coreKitTreeOf(currentSourcePath())
    dExe = logosdProgram()
    hostExe = moduleHostProgram()
    viewArt = viewArtifact()
    meterLib = buildKitLibraryIn(liveTree, "meter_impl.nim", "uvmeter")
    uvMeterLib = buildKitLibraryIn(liveTree, "uv_meter_impl.nim", "uvmeterx")
      ## the channels the live shell case uses, and 40 (fix 3)
    meterSet = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).expect("meter")
    meterRoot = @(meterSet.primary.root)
    (meterMethods, meterEvents) =
      memberRoots(meterSet, ["read"], ["meter.changed_event"]).expect("meter roots")
    ledgerSkips = kitMm == "refc" or (defined(msan) and otherMm == "refc")
      ## [G277] a refc logosd refuses every route to a contract that marks a
      ## payload, as the ledger's `seal` does; [G342] a refc library is built
      ## without the sanitizer (as test_logosd's ledger)
    ledgerLib =
      if ledgerSkips:
        ""
      else:
        buildKitLibraryIn(
          liveTree, "ledger_lib.nim", "uvledger", otherMm, exports = "ledger_module"
        )
    ledgerSet = acceptContractSet(readFile(fixtureDir / "ledger_module.cddl")).expect(
        "the ledger_module contract set"
      )
    ledgerRoot = @(ledgerSet.primary.root)
    (ledgerMethods, ledgerEvents) = memberRoots(
        ledgerSet, ["post", "seal"], ["ledger.posted_event"]
      )
      .expect("ledger roots")

  proc hostedEntry(
      instance, module: string, root: seq[byte], lib: string
  ): LcnAppModule =
    LcnAppModule(
      instance: instance,
      module: module,
      primary_contract: Opt.some(SchemaCommitment(schema_root: root)),
      state_assignment: Opt.some(instance),
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
          artifact: LcnAppArtifact(id: module, local_path: lib, hash: digestOfFile(lib))
        ),
      ),
    )

  proc publishRule(
      subjects: seq[string], root: seq[byte]
  ): daemon_config_types.LcnApRule =
    daemon_config_types.LcnApRule(
      kind: daemon_config_types.LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: daemon_config_types.LcnApAllow(
        subject: daemon_config_types.LcnApSubject(instances: Opt.some(subjects)),
        scopes: @[
          daemon_config_types.LcnApScope(
            kind: daemon_config_types.LcnApScopeKind.lcn_Ap_provider_access,
            arm_lcn_Ap_provider_access: daemon_config_types.LcnApProviderAccess(
              contract: daemon_config_types.LcnApProviderAccessContractChoice(
                kind:
                  daemon_config_types.LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
                arm_logos_Schema_commitment: SchemaCommitment(schema_root: root),
              ),
              actions: @[
                daemon_config_types.LcnApAction(
                  kind: daemon_config_types.LcnApActionKind.Publish_event
                )
              ],
            ),
          )
        ],
      ),
    )

  template must(cond: untyped) =
    if not (cond):
      checkpoint "FAILED must: " & astToStr(cond)
      fail()
      raise newException(ValueError, "must failed: " & astToStr(cond))

  suite "ui_views.e2e: basecamp_shell in a live logosd":
    test "hello and roles, routes by root to the granted instance, calls, events, cancel, hostile frames":
      let root =
        makeShortBase("lcnuv", deepest = "/s/run/basecamp-shell.sock", perCase = true)
      defer:
        try:
          removeDir(root)
        except CatchableError:
          discard
      let s = Session(dir: root / "s")
      var dc = defaultDaemonConfig("assigned-by-init")
      dc.runtime.module_host = Opt.some(hostExe)
      dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
      dc.runtime.stop_deadline_ms = Opt.some(uint32(5_000 * Slow))
      dc.runtime.shutdown_grace_ms = Opt.some(uint32(5_000 * Slow))
      dc.withTestBounds() # [G951] the bridge's live case: past 10 s under TSan
      # Two providers of one contract: the shell's grant names meter-1 only, and a
      # route by root alone reaches it (engine.establish's per-candidate check).
      dc.modules = Opt.some(
        @[
          hostedEntry("meter-1", "meter_module", meterRoot, uvMeterLib),
          hostedEntry("meter-2", "meter_module", meterRoot, uvMeterLib),
        ]
      )
      var orch = dc.orchestration.get(LcnDcOrchestration())
      orch.start = Opt.some(@["meter-1", "meter-2"])
      dc.orchestration = Opt.some(orch)
      var rules = @[publishRule(@["meter-1", "meter-2"], meterRoot)]
      sortSet(rules)
      dc.policy.arm_Capability_authority.rules = rules
      dc.ui_views = Opt.some(
        LcnDcUiViews(
          artifact: Opt.some(viewArt),
          auto_start: Opt.some(true),
          intents: Opt.some(
            LcnDcUiViewsIntents(
              instance: "meter-1",
              contract_root: meterRoot,
              presenter_methods: meterMethods,
              presenter_events: Opt.some(meterEvents),
            )
          ),
        )
      )
      let initRes = initSession(s, InitOptions(config: Opt.some(dc), exe: dExe))
      if initRes.isErr:
        checkpoint "initSession failed: " & initRes.error
      must initRes.isOk

      let dChild = spawnChild(dExe, ["--session-dir", s.dir], root, "logosd-uv")
      defer:
        if dChild.alive:
          discard ctlCall(
            s.socketPath(),
            rcMessage(
              LcnCtlMethodKind.Shutdown_runtime,
              LogosNSRuntimeControlShutdownRuntimeRequest().encode.expect("enc"),
            ),
          )
          if waitExit(dChild, StopMs) < 0:
            killChild(dChild)
      let shellSock = s.runDir / ShellSocketName
      if not waitSocket(s.socketPath(), ReadyMs) or not waitSocket(shellSock, ReadyMs):
        checkpoint "logosd stderr:\n" & dChild.errText
        fail()
      # Wait for both meter instances to reach ready (as the ledger-1 case below does),
      # or r10 can race meter-1's startup under `-d:release` and answer not ready.
      if not instanceReady(s.socketPath(), "meter-1", ReadyMs) or
          not instanceReady(s.socketPath(), "meter-2", ReadyMs):
        checkpoint "logosd stderr:\n" & dChild.errText
        fail()

      # A view role on basecamp_shell is refused.
      block:
        let (fd, ans) = helloOn(shellSock, view = true)
        defer:
          discard fdClose(fd)
        check ans.kind == LcnUvServerMsgKind.lcn_Uv_error
        check ans.arm_lcn_Uv_error.code == uint8(ord(ecInvalidParams))
      # A first frame other than hello is refused, and so is garbage.
      block:
        let fd = connectView(shellSock, IoTimeoutMs).expect("connect")
        defer:
          discard fdClose(fd)
        send(
          fd, callMsg(1, "read", encodeCbor(cborMap((cbor("channel"), cbor(5'u64)))))
        )
        check closedAfter(fd)
      block:
        let fd = connectView(shellSock, IoTimeoutMs).expect("connect")
        defer:
          discard fdClose(fd)
        check writeViewFrame(fd, @[0xFF'u8, 0x00, 0x13], IoTimeoutMs).isOk
        check closedAfter(fd)
      block:
        let fd = connectView(shellSock, IoTimeoutMs).expect("connect")
        defer:
          discard fdClose(fd)
        var huge = [0x7F'u8, 0xFF, 0xFF, 0xFF]
        check sockSend(fd, addr huge[0], csize_t(huge.len)) == clong(huge.len)
        check closedAfter(fd)

      # The shell's connection.
      let (fd, ready) = helloOn(shellSock)
      defer:
        discard fdClose(fd)
      must ready.kind == LcnUvServerMsgKind.lcn_Uv_ready
      check ready.arm_lcn_Uv_ready.role.kind == LcnUvReadyRoleChoiceKind.Shell
      # [G975] its own id, for the shell to compare with the pair's view
      check ready.arm_lcn_Uv_ready.instance == ShellInstance
      must ready.arm_lcn_Uv_ready.targets.len == 1
      check ready.arm_lcn_Uv_ready.targets[0].name == "intents"
      check ready.arm_lcn_Uv_ready.targets[0].contract_root == meterRoot

      # A second shell connection is refused while this one is open.
      block:
        let (fd2, ans) = helloOn(shellSock)
        defer:
          discard fdClose(fd2)
        check ans.kind == LcnUvServerMsgKind.lcn_Uv_error
        check ans.arm_lcn_Uv_error.code == uint8(ord(ecNotReady))

      let t0 = Opt.some(0'u8)
      # A call reaches meter-1, the granted provider: channel 20 reads the
      # instance's own state directory.
      send(
        fd,
        callMsg(10, "read", encodeCbor(cborMap((cbor("channel"), cbor(20'u64)))), t0),
      )
      let r10 = recv(fd).expect("r10")
      must r10.kind == LcnUvServerMsgKind.lcn_Uv_call_complete
      if r10.arm_lcn_Uv_call_complete.code != 0:
        checkpoint "r10: " & $r10.arm_lcn_Uv_call_complete.code & " " &
          r10.arm_lcn_Uv_call_complete.message.get("")
      must r10.arm_lcn_Uv_call_complete.code == 0'u8
      let v10 = decodeCbor(r10.arm_lcn_Uv_call_complete.payload_cbor.get).expect("v10")
      check v10.lookup("label").get.text == "meter-1"
      # The caller is basecamp_shell (channel 17).
      send(
        fd,
        callMsg(
          11,
          "read",
          encodeCbor(cborMap((cbor("channel"), cbor(17'u64)))),
          t0,
          Opt.some(@["meter.changed_event"]),
        ),
      )
      var sawScoped, saw11 = false
      for _ in 0 ..< 6:
        let ev = recv(fd).expect("r11")
        if ev.kind == LcnUvServerMsgKind.lcn_Uv_scoped_event_msg:
          check ev.arm_lcn_Uv_scoped_event_msg.req_id == 11'u64
          sawScoped = true
        elif ev.kind == LcnUvServerMsgKind.lcn_Uv_call_complete:
          check ev.arm_lcn_Uv_call_complete.req_id == 11'u64
          check ev.arm_lcn_Uv_call_complete.code == 0'u8
          let v = decodeCbor(ev.arm_lcn_Uv_call_complete.payload_cbor.get).expect("v11")
          check v.lookup("label").get.text == ShellInstance
          saw11 = true
        if sawScoped and saw11:
          break
      check sawScoped
      check saw11
      # [Fable's Stage 2 review, fix 2] A call names at most 16 scoped events,
      # none twice; the connection stays.
      let ch5 = encodeCbor(cborMap((cbor("channel"), cbor(5'u64))))
      var seventeen: seq[string]
      for _ in 0 .. 16:
        seventeen.add("meter.changed_event")
      send(fd, callMsg(14, "read", ch5, t0, Opt.some(seventeen)))
      let r14 = recv(fd).expect("r14")
      must r14.kind == LcnUvServerMsgKind.lcn_Uv_error
      checkpoint r14.arm_lcn_Uv_error.message
      check r14.arm_lcn_Uv_error.req_id == 14'u64
      check "at most 16 scoped events" in r14.arm_lcn_Uv_error.message
      send(
        fd,
        callMsg(
          15, "read", ch5, t0, Opt.some(@["meter.changed_event", "meter.changed_event"])
        ),
      )
      let r15 = recv(fd).expect("r15")
      must r15.kind == LcnUvServerMsgKind.lcn_Uv_error
      checkpoint r15.arm_lcn_Uv_error.message
      check "is named twice" in r15.arm_lcn_Uv_error.message
      # [fix 3] A call's scoped events go on past 1024 while the client reads:
      # channel 40 publishes two bursts of 520, each under the bound. A scoped
      # publication took about 25 ms here (the publish path, not the relay),
      # so the call asks the relay's longest deadline.
      send(
        fd,
        callMsg(
          16,
          "read",
          encodeCbor(cborMap((cbor("channel"), cbor(40'u64)))),
          t0,
          Opt.some(@["meter.changed_event"]),
          timeoutMs = Opt.some(300_000'u64),
        ),
      )
      var scoped16 = 0
      var done16 = false
      while not done16:
        let ev = recv(fd, 120_000 * Slow).valueOr:
          checkpoint "r16: " & error
          break
        if ev.kind == LcnUvServerMsgKind.lcn_Uv_scoped_event_msg and
            ev.arm_lcn_Uv_scoped_event_msg.req_id == 16'u64:
          inc scoped16
        elif ev.kind == LcnUvServerMsgKind.lcn_Uv_call_complete and
            ev.arm_lcn_Uv_call_complete.req_id == 16'u64:
          check ev.arm_lcn_Uv_call_complete.code == 0'u8
          if ev.arm_lcn_Uv_call_complete.payload_cbor.isSome:
            let v16 =
              decodeCbor(ev.arm_lcn_Uv_call_complete.payload_cbor.get).expect("v16")
            checkpoint "r16: " & toDiag(v16)
            # The module's callback took all 1040 publications.
            let took = v16.lookup("reading").get.lookup("value").get
            check took.kind == ckUint and took.uint == 1040'u64
          done16 = true
      # Events the completion overtook, if any.
      while scoped16 < 1040:
        let ev = recv(fd, 2_000 * Slow).valueOr:
          break
        if ev.kind == LcnUvServerMsgKind.lcn_Uv_scoped_event_msg and
            ev.arm_lcn_Uv_scoped_event_msg.req_id == 16'u64:
          inc scoped16
      check done16
      checkpoint "scoped events of call 16: " & $scoped16
      check scoped16 == 1040
      # A method the surface does not have, and a target index past the list.
      send(fd, callMsg(12, "write", @[0xA0'u8], t0))
      let r12 = recv(fd).expect("r12")
      check r12.kind in
        {LcnUvServerMsgKind.lcn_Uv_call_complete, LcnUvServerMsgKind.lcn_Uv_error}
      if r12.kind == LcnUvServerMsgKind.lcn_Uv_call_complete:
        check r12.arm_lcn_Uv_call_complete.code != 0'u8
      send(fd, callMsg(13, "read", @[0xA0'u8], Opt.some(3'u8)))
      let r13 = recv(fd).expect("r13")
      check r13.kind == LcnUvServerMsgKind.lcn_Uv_error or (
        r13.kind == LcnUvServerMsgKind.lcn_Uv_call_complete and
        r13.arm_lcn_Uv_call_complete.code != 0'u8
      )

      # Subscribe, a push, unsubscribe.
      send(fd, subscribeMsg(20, "meter.changed_event", t0))
      let so = recv(fd).expect("sub_opened")
      if so.kind == LcnUvServerMsgKind.lcn_Uv_error:
        checkpoint "subscribe: " & so.arm_lcn_Uv_error.message
      must so.kind == LcnUvServerMsgKind.lcn_Uv_sub_opened
      let subId = so.arm_lcn_Uv_sub_opened.sub_id
      send(
        fd,
        callMsg(21, "read", encodeCbor(cborMap((cbor("channel"), cbor(15'u64)))), t0),
      )
      var sawPush, saw21 = false
      for _ in 0 ..< 6:
        let ev = recv(fd).expect("r21")
        if ev.kind == LcnUvServerMsgKind.lcn_Uv_event_push and
            ev.arm_lcn_Uv_event_push.sub_id == subId:
          sawPush = true
        elif ev.kind == LcnUvServerMsgKind.lcn_Uv_call_complete:
          check ev.arm_lcn_Uv_call_complete.code == 0'u8
          saw21 = true
        if sawPush and saw21:
          break
      check sawPush
      check saw21
      send(fd, unsubscribeMsg(22, subId))
      let se = recv(fd).expect("sub_ended")
      check se.kind == LcnUvServerMsgKind.lcn_Uv_sub_ended
      check se.arm_lcn_Uv_sub_ended.sub_id == subId

      # Cancel a held call (channel 27 answers CANCELLED once it sees it).
      let heldPath = s.modulesDir / "meter-1" / "held"
      if fileExists(heldPath):
        removeFile(heldPath)
      send(
        fd,
        callMsg(30, "read", encodeCbor(cborMap((cbor("channel"), cbor(27'u64)))), t0),
      )
      let heldBy = getMonoTime() + initDuration(milliseconds = 15_000 * Slow)
      while not fileExists(heldPath) and getMonoTime() < heldBy:
        sleep(20)
      must fileExists(heldPath)
      send(fd, cancelMsg(31, 30))
      let r30 = recv(fd).expect("r30")
      must r30.kind == LcnUvServerMsgKind.lcn_Uv_call_complete
      check r30.arm_lcn_Uv_call_complete.req_id == 30'u64
      check r30.arm_lcn_Uv_call_complete.code == uint8(ord(ecCancelled))

      # [Fable's Stage 2 review] With no Package Manager composed, a client still
      # may not retire basecamp_shell: the refusal is keyed on ui_views.
      block:
        let reply = ctlCall(
          s.socketPath(),
          rcMessage(
            LcnCtlMethodKind.Retire_module,
            rc_types.LogosNSRuntimeControlRetireModuleRequest(
              target: rc_types.LogosNSRuntimeModuleInstanceAddress(
                module_instance_id: ShellInstance, runtime_instance_id: "rt"
              ),
              expected_execution_revision: 1,
            ).encode.expect("enc"),
          ),
        )
        must reply.outcome.kind == LcnCtlOutcomeKind.lcn_Ctl_rc_error
        checkpoint reply.outcome.arm_lcn_Ctl_rc_error.message.get("")
        check reply.outcome.arm_lcn_Ctl_rc_error.code == uint8(ord(ecNotAuthorised))
        check "logosd's own" in reply.outcome.arm_lcn_Ctl_rc_error.message.get("")

      # A frame other than hello after hello, with the connection kept: a second
      # hello is refused and ends it; the role is free again afterwards.
      send(fd, helloMsg(false))
      check closedAfter(fd)
      block:
        let (fd3, again) = helloOn(shellSock)
        defer:
          discard fdClose(fd3)
        must again.kind == LcnUvServerMsgKind.lcn_Uv_ready
        # [Fable's v0.6.2 review §1.2] A pause longer than the Windows relay's
        # 100 ms wait leaves the connection open (v0.6.1 review H2, fault 2): a
        # call after it is answered.
        sleep(300)
        send(
          fd3,
          callMsg(40, "read", encodeCbor(cborMap((cbor("channel"), cbor(20'u64)))), t0),
        )
        let r40 = recv(fd3).expect("r40")
        must r40.kind == LcnUvServerMsgKind.lcn_Uv_call_complete
        check r40.arm_lcn_Uv_call_complete.req_id == 40'u64
        check r40.arm_lcn_Uv_call_complete.code == 0'u8
      # Once the client closes, the role is free again: the relay sees the
      # connection's end (on Windows, by its look at the socket on every pass).
      # The close and the next hello race, so a refusal is retried.
      var reopened = false
      let reopenBy = getMonoTime() + initDuration(milliseconds = 10_000 * Slow)
      while not reopened and getMonoTime() < reopenBy:
        let (fd4, ans) = helloOn(shellSock)
        discard fdClose(fd4)
        if ans.kind == LcnUvServerMsgKind.lcn_Uv_ready:
          reopened = true
        else:
          checkpoint "a hello after the close: " & $ans.kind
          sleep(50)
      check reopened

    test "[G1052; Fable's QML design addendum, F14] S6: a call to a marked method must come flagged; one that does not is refused before any call":
      if ledgerSkips:
        skip()
      else:
        # basecamp_shell's target is the ledger (`ledger_module.cddl`), whose
        # `seal` marks its request and its response, and whose `post` marks
        # nothing.
        let root =
          makeShortBase("lcnuv", deepest = "/s/run/basecamp-shell.sock", perCase = true)
        defer:
          try:
            removeDir(root)
          except CatchableError:
            discard
        let s = Session(dir: root / "s")
        var dc = defaultDaemonConfig("assigned-by-init")
        dc.runtime.module_host = Opt.some(hostExe)
        dc.runtime.module_host_env = Opt.some(@SanitizerEnv)
        dc.runtime.stop_deadline_ms = Opt.some(uint32(5_000 * Slow))
        dc.runtime.shutdown_grace_ms = Opt.some(uint32(5_000 * Slow))
        dc.withTestBounds() # [G951] as in the views' other live case
        dc.modules =
          Opt.some(@[hostedEntry("ledger-1", "ledger_module", ledgerRoot, ledgerLib)])
        var orch = dc.orchestration.get(LcnDcOrchestration())
        orch.start = Opt.some(@["ledger-1"])
        dc.orchestration = Opt.some(orch)
        dc.policy.arm_Capability_authority.rules =
          @[publishRule(@["ledger-1"], ledgerRoot)]
        dc.ui_views = Opt.some(
          LcnDcUiViews(
            artifact: Opt.some(viewArt),
            auto_start: Opt.some(true),
            intents: Opt.some(
              LcnDcUiViewsIntents(
                instance: "ledger-1",
                contract_root: ledgerRoot,
                presenter_methods: ledgerMethods,
                presenter_events: Opt.some(ledgerEvents),
              )
            ),
          )
        )
        let initRes = initSession(s, InitOptions(config: Opt.some(dc), exe: dExe))
        if initRes.isErr:
          checkpoint "initSession failed: " & initRes.error
        must initRes.isOk
        let dChild = spawnChild(dExe, ["--session-dir", s.dir], root, "logosd-uv-s6")
        defer:
          if dChild.alive:
            discard ctlCall(
              s.socketPath(),
              rcMessage(
                LcnCtlMethodKind.Shutdown_runtime,
                LogosNSRuntimeControlShutdownRuntimeRequest().encode.expect("enc"),
              ),
            )
            if waitExit(dChild, StopMs) < 0:
              killChild(dChild)
        let shellSock = s.runDir / ShellSocketName
        if not waitSocket(s.socketPath(), ReadyMs) or not waitSocket(shellSock, ReadyMs):
          checkpoint "logosd stderr:\n" & dChild.errText
          fail()
        # [IMPL; v0.6.1 review L5] The relay reads a method's marks from the
        # surface it describes once the route is open, so a call refused for its
        # marks still needs ledger-1 ready: wait for it, or the first call races
        # its start and comes back not ready.
        if not instanceReady(s.socketPath(), "ledger-1", ReadyMs):
          checkpoint "logosd stderr:\n" & dChild.errText
          fail()
        let (fd, ready) = helloOn(shellSock)
        defer:
          discard fdClose(fd)
        must ready.kind == LcnUvServerMsgKind.lcn_Uv_ready
        must ready.arm_lcn_Uv_ready.targets.len == 1
        check ready.arm_lcn_Uv_ready.targets[0].contract_root == ledgerRoot
        let t0 = Opt.some(0'u8)
        let secret = @[1'u8, 2, 3]
        let sealParams = encodeCbor(cborMap((cbor("secret"), cbor(secret))))

        proc refused(req: uint64): bool =
          let r = recv(fd).expect("the answer to " & $req)
          if r.kind != LcnUvServerMsgKind.lcn_Uv_error:
            checkpoint "not an error frame: " & $r.kind
            return false
          checkpoint r.arm_lcn_Uv_error.message
          r.arm_lcn_Uv_error.req_id == req and
            r.arm_lcn_Uv_error.code == uint8(ord(ecInvalidParams)) and
            "is marked sensitive; its call must come flagged" in
            r.arm_lcn_Uv_error.message

        # Unflagged, and flagged false: refused before any call.
        send(fd, callMsg(1, "seal", sealParams, t0))
        check refused(1)
        send(fd, callMsg(2, "seal", sealParams, t0, sensitive = Opt.some(false)))
        check refused(2)
        # The control: flagged, the call is made and answers.
        send(fd, callMsg(3, "seal", sealParams, t0, sensitive = Opt.some(true)))
        let r3 = recv(fd).expect("r3")
        must r3.kind == LcnUvServerMsgKind.lcn_Uv_call_complete
        checkpoint r3.arm_lcn_Uv_call_complete.message.get("")
        must r3.arm_lcn_Uv_call_complete.code == 0'u8
        check r3.arm_lcn_Uv_call_complete.sensitive.get(false)
        let v3 = decodeCbor(r3.arm_lcn_Uv_call_complete.payload_cbor.get).expect("v3")
        check v3.lookup("sealed").get.bytes == @[3'u8 xor 0x5A, 2 xor 0x5A, 1 xor 0x5A]
        # The control: a method that marks nothing, unflagged, is called.
        send(
          fd,
          callMsg(
            4,
            "post",
            encodeCbor(cborMap((cbor("key"), cbor("k")), (cbor("amount"), cbor(5'u64)))),
            t0,
          ),
        )
        let r4 = recv(fd).expect("r4")
        must r4.kind == LcnUvServerMsgKind.lcn_Uv_call_complete
        checkpoint r4.arm_lcn_Uv_call_complete.message.get("")
        check r4.arm_lcn_Uv_call_complete.code == 0'u8
        let v4 = decodeCbor(r4.arm_lcn_Uv_call_complete.payload_cbor.get).expect("v4")
        check v4.lookup("total").get.uint == 5'u64
        # The connection stayed through both refusals: r3 and r4 came on it.

when defined(posix):
  suite "ui_views.unit: one app's view reaches its own app's backend alone":
    # [G975; brief Stage 2; per-app plan §3, the logosd unit tests] Two UI
    # apps' backends, A (a-be, provider p-a, contract ca) and B (b-be, p-b,
    # cb), and A's view instance v-a holding the grant issueViewGrant issues
    # (viewGrantScopes). The policy is the one compose builds with ui_views
    # and a Package Manager (S1 to S18). The Capability Authority decides each
    # request in the form the Runtime asks it.
    const RtUv = "rt-uv"
    let viewArt = diagArtifact("basecamp_view", libPath("basecamp_view"))

    type CaEnv = object
      facts: SharedFacts
      clock: clock.Clock
      sink: ChannelSink
      a: Authority
      dir: string

    proc openCa(
        views = true,
        v2 = false,
        builtins: seq[LcnDcBuiltinApp] = @[],
        extra: seq[LcnAppModule] = @[],
        diag = "",
        readers = Opt.none(seq[string]),
        mirror = false,
    ): CaEnv =
      ## The composed policy: with ui_views or without, under profile v1 or
      ## v2; with built-in apps (G984), their backends in `extra`, `readers`
      ## and a second storage binding (`mirror`, G988); or `diag`'s.
      let p =
        if diag.len > 0:
          prepared(diag).expect("the composed policy of diag")
        elif builtins.len > 0:
          preparedWith(
            """{"artifact": """ & viewArt & "}",
            builtins,
            extra,
            readers = readers,
            mirror = mirror,
          )
            .expect("the composed policy with builtin_apps")
        else:
          prepared(
            daemonDiag(
              (if views: """{"artifact": """ & viewArt & "}" else: ""),
              profile = (if v2: PermissionProfileV2Id else: ""),
            )
          )
            .expect("the composed policy")
      let app = p.composition.appConfig
      doAssert app.policy.kind == LcnAppPolicyKind.Capability_authority
      let policy = app.policy.arm_Capability_authority.policy
      result.dir = createTempDir("lcn-uv-", "-ca")
      let dir = result.dir / "authority"
      privateDir(dir)
      result.facts = newSharedFacts(RtUv)
      result.clock = newTestClock()
      result.sink = newChannelSink()
      result.a = openTest(
        dir,
        policy.encode.get,
        result.facts,
        result.clock,
        result.sink.sink,
        runtimeId = RtUv,
        profile = (if v2: profileV2 else: profileV1),
      )

    proc closeCa(e: var CaEnv) =
      closeAuthority(e.a)
      freeChannelSink(e.sink)
      freeClock(e.clock)
      removeDir(e.dir)
      freeSharedFacts(e.facts)

    proc allows(e: CaEnv, q: AuthzRequest): bool =
      let req = evaluateRequest(q, RtUv).expect("an evaluate request")
      let r = e.a.evaluate(systemCaller(), req)
      if r.kind != LogosNSCapabilityAuthorityEvaluateResponseKind.Map_decision:
        let e = r.arm_Map_error.error
        raiseAssert "not a decision: " & $e.code.kind & " " & e.message.get("")
      r.arm_Map_decision.decision.result.kind ==
        LogosNSCapabilityAuthorityDecisionResultKind.Allow

    func digestOf(x: byte): Digest =
      for i in 0 ..< result.len:
        result[i] = x

    test "[G975] A's view: A's backend by its grant; B's backend, Runtime Control's lifecycle and lists, and the Capability Authority's methods refused":
      var e = openCa()
      let modOf = proc(i: string): string =
        case i
        of "a-be": "appa"
        of "b-be": "appb"
        of AuthorityInstance: AuthorityModule
        else: ViewModule
      for i in ["v-a", ShellInstance, "a-be", "b-be", AuthorityInstance]:
        check e.facts.putInstance(i, InstanceFacts(module: modOf(i))).isOk
      check e.facts.putProvider("p-a", "a-be").isOk
      check e.facts.putProvider("p-b", "b-be").isOk
      check e.facts.putProvider("p-ca", AuthorityInstance).isOk
      let ca = digestOf(0xA1)
      let cb = digestOf(0xB2)
      let decl = root32(0x11)
      let scopes = viewGrantScopes(
          RtUv,
          InstanceHandoffInfo(
            instance: "a-be",
            module: "appa",
            providerId: "p-a",
            primaryContract: Opt.some(ca),
          ),
        )
        .expect("A's view grant")
      check e.a.issueProtected(AutoGrantSource, address("v-a", RtUv), scopes).isOk

      proc pReq(
          action: AuthzAction,
          operation, consumer, provider: string,
          contract: Digest,
          declaration: seq[byte] = @[],
      ): AuthzRequest =
        AuthzRequest(
          action: action,
          operation: operation,
          consumer: consumer,
          target: provider,
          provider: provider,
          route: "route-1",
          module: (if provider == "p-a": "appa" else: "appb"),
          contract: @contract,
          declaration: declaration,
        )

      # A's view reaches A's backend: its grant, and S16's route methods.
      check e.allows(pReq(aaCall, "m", "v-a", "p-a", ca, decl))
      check e.allows(pReq(aaRoute, "establish_route", "v-a", "p-a", ca))
      check e.allows(pReq(aaRoute, "renew_route", "v-a", "p-a", ca))
      check e.allows(pReq(aaSubscribeEvent, "ev", "v-a", "p-a", ca, decl))
      check e.allows(pReq(aaDiscover, "describe_provider", "v-a", "p-a", ca))
      # As the engine asks them: establish_route names no route; renew_route
      # and close_route name theirs (get_self asks no policy).
      for (m, route) in [
        ("establish_route", ""), ("renew_route", "route-1"), ("close_route", "route-1")
      ]:
        checkpoint m
        check e.allows(
          AuthzRequest(
            action: aaRuntimeControl,
            operation: m,
            consumer: "v-a",
            target: route,
            route: route,
          )
        )
      # Not B's backend: not B's contract, and not A's contract at B's provider.
      for c in [cb, ca]:
        checkpoint (if c == ca: "A's contract at p-b" else: "B's contract")
        check not e.allows(pReq(aaCall, "m", "v-a", "p-b", c, decl))
        check not e.allows(pReq(aaRoute, "establish_route", "v-a", "p-b", c))
        check not e.allows(pReq(aaRoute, "renew_route", "v-a", "p-b", c))
        check not e.allows(pReq(aaSubscribeEvent, "ev", "v-a", "p-b", c, decl))
      check not e.allows(pReq(aaDiscover, "describe_provider", "v-a", "p-b", cb))
      # describe_provider's own check (the provider, by selector): A's alone.
      for (p, m) in [("p-a", "appa"), ("p-b", "appb")]:
        check e.allows(
          AuthzRequest(
            action: aaObserve,
            operation: "describe_provider",
            consumer: "v-a",
            target: p,
            provider: p,
            providerSelector: true,
            module: m,
          )
        ) == (p == "p-a")
      # No admin operation, for A's view or for basecamp_shell.
      let caInfo = caContractInfo()
      for consumer in ["v-a", ShellInstance]:
        checkpoint consumer
        for op in [
          "start_module", "stop_module", "recover_module", "retire_module",
          "update_configuration", "apply_configuration", "update_permission_settings",
        ]:
          for t in ["a-be", "b-be", "v-a", ShellInstance, AuthorityInstance]:
            checkpoint op & " " & t
            check not e.allows(
              AuthzRequest(
                action: aaLifecycle,
                operation: op,
                consumer: consumer,
                target: t,
                instance: t,
                module: modOf(t),
              )
            )
        for m in ["appa", "appb", ViewModule]:
          check not e.allows(
            AuthzRequest(
              action: aaLifecycle,
              operation: "create_module",
              consumer: consumer,
              module: m,
            )
          )
        for op in ["list_modules", "list_routes", "list_remote_listeners"]:
          check not e.allows(
            AuthzRequest(
              action: aaObserve, operation: op, consumer: consumer, filters: true
            )
          )
        check not e.allows(
          AuthzRequest(
            action: aaRuntimeControl, operation: "shutdown_runtime", consumer: consumer
          )
        )
        for t in ["a-be", "b-be"]:
          check not e.allows(
            AuthzRequest(
              action: aaExecute,
              operation: "start_module",
              consumer: consumer,
              target: t,
              instance: t,
              module: modOf(t),
            )
          )
        # The Capability Authority: no route, call or description.
        for name in ["issue_grant", "revoke_grant", "list_grants", "evaluate"]:
          checkpoint name
          let root = caInfo.methods[name]
          let access =
            LogosNSRuntimeControlRouteAccess(methods: Opt.some(@[root])).encode.get
          for (action, op, d, acc) in [
            (aaRoute, "establish_route", newSeq[byte](), access),
            (aaCall, name, root, newSeq[byte]()),
          ]:
            check not e.allows(
              AuthzRequest(
                action: action,
                operation: op,
                consumer: consumer,
                target: "p-ca",
                provider: "p-ca",
                route: "route-ca",
                module: AuthorityModule,
                contract: caInfo.commitment.schema_root,
                declaration: d,
                access: acc,
              )
            )
        check not e.allows(
          AuthzRequest(
            action: aaDiscover,
            operation: "describe_provider",
            consumer: consumer,
            target: "p-ca",
            provider: "p-ca",
            module: AuthorityModule,
            contract: caInfo.commitment.schema_root,
          )
        )
      e.closeCa()

    test "[G984; Fable's ruling, item 3] a built-in app's view reaches its own backend alone, by its composition rule (S20), with no grant":
      let ca = digestOf(0xA1)
      let cb = digestOf(0xB2)
      let decl = root32(0x11)
      let view = builtinViewOf(builtinPairOf("logos.appa"))
      var e = openCa(
        builtins =
          @[LcnDcBuiltinApp(app: "logos.appa", backend: "a-be", contract_root: @ca)],
        extra = @[moduleEntry("a-be", "appa", @ca), moduleEntry("b-be", "appb", @cb)],
      )
      let modOf = proc(i: string): string =
        case i
        of "a-be": "appa"
        of "b-be": "appb"
        of AuthorityInstance: AuthorityModule
        else: ViewModule
      # v-x: a basecamp_view instance that no rule names and no grant holds.
      for i in [view, "v-x", ShellInstance, "a-be", "b-be", AuthorityInstance]:
        check e.facts.putInstance(i, InstanceFacts(module: modOf(i))).isOk
      check e.facts.putProvider("p-a", "a-be").isOk
      check e.facts.putProvider("p-b", "b-be").isOk
      check e.facts.putProvider("p-ca", AuthorityInstance).isOk

      proc pReq(
          action: AuthzAction,
          operation, consumer, provider: string,
          contract: Digest,
          declaration: seq[byte] = @[],
      ): AuthzRequest =
        AuthzRequest(
          action: action,
          operation: operation,
          consumer: consumer,
          target: provider,
          provider: provider,
          route: "route-1",
          module: (if provider == "p-a": "appa" else: "appb"),
          contract: @contract,
          declaration: declaration,
        )

      # The built-in view reaches its backend: S20 and S16, no grant issued.
      # The planted control: v-x, the same module with no rule, is refused
      # every one of them.
      for (consumer, allowed) in [(view, true), ("v-x", false)]:
        checkpoint consumer
        check e.allows(pReq(aaCall, "m", consumer, "p-a", ca, decl)) == allowed
        check e.allows(pReq(aaRoute, "establish_route", consumer, "p-a", ca)) == allowed
        check e.allows(pReq(aaRoute, "renew_route", consumer, "p-a", ca)) == allowed
        check e.allows(pReq(aaSubscribeEvent, "ev", consumer, "p-a", ca, decl)) ==
          allowed
        check e.allows(pReq(aaDiscover, "describe_provider", consumer, "p-a", ca)) ==
          allowed
        check e.allows(
          AuthzRequest(
            action: aaObserve,
            operation: "describe_provider",
            consumer: consumer,
            target: "p-a",
            provider: "p-a",
            providerSelector: true,
            module: "appa",
          )
        ) == allowed
      for (m, route) in [
        ("establish_route", ""), ("renew_route", "route-1"), ("close_route", "route-1")
      ]:
        checkpoint m
        check e.allows(
          AuthzRequest(
            action: aaRuntimeControl,
            operation: m,
            consumer: view,
            target: route,
            route: route,
          )
        )
      # Not the other backend: not its contract, and not A's contract there.
      for c in [cb, ca]:
        checkpoint (if c == ca: "A's contract at p-b" else: "B's contract")
        check not e.allows(pReq(aaCall, "m", view, "p-b", c, decl))
        check not e.allows(pReq(aaRoute, "establish_route", view, "p-b", c))
        check not e.allows(pReq(aaRoute, "renew_route", view, "p-b", c))
        check not e.allows(pReq(aaSubscribeEvent, "ev", view, "p-b", c, decl))
      check not e.allows(pReq(aaDiscover, "describe_provider", view, "p-b", cb))
      check not e.allows(
        AuthzRequest(
          action: aaObserve,
          operation: "describe_provider",
          consumer: view,
          target: "p-b",
          provider: "p-b",
          providerSelector: true,
          module: "appb",
        )
      )
      # No admin operation.
      for op in [
        "start_module", "stop_module", "recover_module", "retire_module",
        "update_configuration", "apply_configuration", "update_permission_settings",
      ]:
        for t in ["a-be", "b-be", view, ShellInstance, AuthorityInstance]:
          checkpoint op & " " & t
          check not e.allows(
            AuthzRequest(
              action: aaLifecycle,
              operation: op,
              consumer: view,
              target: t,
              instance: t,
              module: modOf(t),
            )
          )
      for m in ["appa", "appb", ViewModule]:
        check not e.allows(
          AuthzRequest(
            action: aaLifecycle, operation: "create_module", consumer: view, module: m
          )
        )
      for op in ["list_modules", "list_routes", "list_remote_listeners"]:
        check not e.allows(
          AuthzRequest(action: aaObserve, operation: op, consumer: view, filters: true)
        )
      e.closeCa()

    test "[G988; Fable's built-in-backends ruling (b)] S22 as the Capability Authority decides it: a listed built-in backend reads the Package Manager and the catalog's provider; no write, no other provider":
      let pmRoot = digestOf(0x31)
      let amRoot = digestOf(0x32)
      let apps = @[
        LcnDcBuiltinApp(
          app: "logos.package_manager_ui", backend: "pm-ui-be", contract_root: @pmRoot
        ),
        LcnDcBuiltinApp(
          app: "logos.app_manager_ui", backend: "am-ui-be", contract_root: @amRoot
        ),
      ]
      let extra = @[
        moduleEntry("pm-ui-be", "package_manager_ui", @pmRoot),
        moduleEntry("am-ui-be", "app_manager_ui", @amRoot),
      ]
      let cs = pmContractSet().expect("the pinned Package Manager contract")
      var pmc: Digest
      for i in 0 ..< 32:
        pmc[i] = cs.primary.root[i]
      var sfc: Digest
      for i in 0 ..< 32:
        sfc[i] = LcnStorageFetchRoot[i]
      let (reads, readEvents) = pmReadAccess().expect("the read roots")
      let (writes, _) = memberRoots(
          cs,
          ["install_package", "update_package", "remove_package", "get_runtime_handoff"],
          newSeq[string](),
        )
        .expect("the other roots")
      let (_, progress) = memberRoots(
          cs, newSeq[string](), ["operation_progress_event"]
        )
        .expect("operation_progress")
      # pm-ui-be listed; am-ui-be a built-in backend readers does not list.
      var e = openCa(
        builtins = apps,
        extra = extra,
        readers = Opt.some(@[ShellInstance, "pm-ui-be"]),
        mirror = true,
      )
      # The planted control for pm-ui-be: the same deployment with readers
      # absent, whose defaults name no backend.
      var dflt = openCa(builtins = apps, extra = extra, mirror = true)
      let modOf = proc(i: string): string =
        case i
        of "pm-ui-be": "package_manager_ui"
        of "am-ui-be": "app_manager_ui"
        of PmInstance: PmModule
        of "st": "storesvc"
        of "st2": "storesvc2"
        else: ViewModule
      for env in [e, dflt]:
        for i in ["pm-ui-be", "am-ui-be", PmInstance, "st", "st2"]:
          check env.facts.putInstance(i, InstanceFacts(module: modOf(i))).isOk
        check env.facts.putProvider("p-pm", PmInstance).isOk
        check env.facts.putProvider("p-st", "st").isOk
        check env.facts.putProvider("p-st2", "st2").isOk

      proc pReq(
          action: AuthzAction,
          operation, consumer, provider: string,
          contract: Digest,
          declaration: seq[byte] = @[],
      ): AuthzRequest =
        AuthzRequest(
          action: action,
          operation: operation,
          consumer: consumer,
          target: provider,
          provider: provider,
          route: "route-1",
          module: (
            case provider
            of "p-pm": PmModule
            of "p-st": "storesvc"
            else: "storesvc2"
          ),
          contract: @contract,
          declaration: declaration,
        )

      func byteSorted(xs: seq[seq[byte]]): seq[seq[byte]] =
        result = xs
        result.sort(
          proc(a, b: seq[byte]): int =
            for i in 0 ..< min(a.len, b.len):
              if a[i] != b[i]:
                return cmp(a[i], b[i])
            cmp(a.len, b.len)
        )

      # The access a route's establishment asks, as a client's would.
      let pmAccess =
        LogosNSRuntimeControlRouteAccess(
          methods: Opt.some(byteSorted(reads)),
          subscribe_events: Opt.some(byteSorted(readEvents)),
        ).encode.get
      let sfAccess =
        LogosNSRuntimeControlRouteAccess(
          methods: Opt.some(
            byteSorted(
              @[@LcnStorageFetchStatObjectRoot, @LcnStorageFetchReadObjectRoot]
            )
          )
        ).encode.get
      # Asking more: a write method on the Package Manager's route, or
      # fetch_readiness on the storage route.
      let pmWider =
        LogosNSRuntimeControlRouteAccess(
          methods: Opt.some(byteSorted(reads & @[writes[0]]))
        ).encode.get
      let sfWider =
        LogosNSRuntimeControlRouteAccess(
          methods: Opt.some(
            byteSorted(
              @[
                @LcnStorageFetchStatObjectRoot,
                @LcnStorageFetchReadObjectRoot,
                @LcnStorageFetchFetchReadinessRoot,
              ]
            )
          )
        ).encode.get

      proc routeReq(
          op, consumer, provider: string, contract: Digest, access: seq[byte]
      ): AuthzRequest =
        result = pReq(aaRoute, op, consumer, provider, contract)
        result.access = access

      proc rcReq(consumer, m: string): AuthzRequest =
        let route = (if m == "establish_route": "" else: "route-1")
        AuthzRequest(
          action: aaRuntimeControl,
          operation: m,
          consumer: consumer,
          target: route,
          route: route,
        )

      for (env, consumer, allowed) in [
        (e, "pm-ui-be", true), (e, "am-ui-be", false), (dflt, "pm-ui-be", false)
      ]:
        checkpoint consumer & (if allowed: " (listed)" else: " (not listed)")
        # The reads, the watch included, and their event.
        for m in reads:
          check env.allows(pReq(aaCall, "m", consumer, "p-pm", pmc, m)) == allowed
        for op in ["establish_route", "renew_route"]:
          checkpoint op
          check env.allows(routeReq(op, consumer, "p-pm", pmc, pmAccess)) == allowed
          check not env.allows(routeReq(op, consumer, "p-pm", pmc, pmWider))
        for ev in readEvents:
          check env.allows(pReq(aaSubscribeEvent, "ev", consumer, "p-pm", pmc, ev)) ==
            allowed
        # The catalog's provider: stat_object and read_object.
        for m in [@LcnStorageFetchStatObjectRoot, @LcnStorageFetchReadObjectRoot]:
          check env.allows(pReq(aaCall, "m", consumer, "p-st", sfc, m)) == allowed
        for op in ["establish_route", "renew_route"]:
          checkpoint op
          check env.allows(routeReq(op, consumer, "p-st", sfc, sfAccess)) == allowed
          check not env.allows(routeReq(op, consumer, "p-st", sfc, sfWider))
        for m in ["establish_route", "renew_route", "close_route"]:
          checkpoint m
          check env.allows(rcReq(consumer, m)) == allowed
        # Never, listed or not: the operations and the handoff, operation
        # progress, fetch_readiness, the other binding's provider, discovery,
        # Runtime Control's lists and descriptions, and any lifecycle.
        for m in writes:
          check not env.allows(pReq(aaCall, "m", consumer, "p-pm", pmc, m))
        for ev in progress:
          check not env.allows(pReq(aaSubscribeEvent, "ev", consumer, "p-pm", pmc, ev))
        check not env.allows(
          pReq(aaCall, "m", consumer, "p-st", sfc, @LcnStorageFetchFetchReadinessRoot)
        )
        for m in [@LcnStorageFetchStatObjectRoot, @LcnStorageFetchReadObjectRoot]:
          check not env.allows(pReq(aaCall, "m", consumer, "p-st2", sfc, m))
        check not env.allows(
          routeReq("establish_route", consumer, "p-st2", sfc, sfAccess)
        )
        check not env.allows(
          pReq(aaDiscover, "describe_provider", consumer, "p-pm", pmc)
        )
        check not env.allows(
          pReq(aaDiscover, "describe_provider", consumer, "p-st", sfc)
        )
        for op in ["list_modules", "list_routes"]:
          check not env.allows(
            AuthzRequest(
              action: aaObserve, operation: op, consumer: consumer, filters: true
            )
          )
        for op in ["start_module", "stop_module", "retire_module"]:
          for t in [PmInstance, "st"]:
            check not env.allows(
              AuthzRequest(
                action: aaLifecycle,
                operation: op,
                consumer: consumer,
                target: t,
                instance: t,
                module: modOf(t),
              )
            )
      # [Fable's S22 addendum, condition 5] basecamp_shell, a reader that is no
      # built-in backend: the Package Manager's reads (its own rule) and nothing
      # on the storage contract. The read is the planted control.
      check e.facts.putInstance(ShellInstance, InstanceFacts(module: ViewModule)).isOk
      check e.allows(pReq(aaCall, "m", ShellInstance, "p-pm", pmc, reads[0]))
      for m in [
        @LcnStorageFetchStatObjectRoot,
        @LcnStorageFetchReadObjectRoot,
        @LcnStorageFetchFetchReadinessRoot,
      ]:
        check not e.allows(pReq(aaCall, "m", ShellInstance, "p-st", sfc, m))
      for op in ["establish_route", "renew_route"]:
        check not e.allows(routeReq(op, ShellInstance, "p-st", sfc, sfAccess))
      e.closeCa()
      dflt.closeCa()

    test "[G985; Fable's built-in-backends ruling, intents settings, condition 1] S21: logosctl may not reconfigure the intents_module instance ui_views.intents names":
      let entry = intentsEntry()
      let intents =
        """{"instance": "intents-1", "contract_root": h'""" & hexOf(root32(9)) &
        """', "presenter_methods": [h'""" & hexOf(root32(8)) & "']}"
      var on = openCa(
        diag = daemonDiag(
          """{"artifact": """ & viewArt & """, "intents": """ & intents & "}",
          modules = entry,
        )
      )
      # The planted control: the same deployment without ui_views.intents.
      var off =
        openCa(diag = daemonDiag("""{"artifact": """ & viewArt & "}", modules = entry))
      proc putFacts(e: CaEnv) =
        for (i, m) in [
          (CtlInstance, CtlModule), ("intents-1", "intents_module"), ("st", "storesvc")
        ]:
          check e.facts.putInstance(i, InstanceFacts(module: m)).isOk

      on.putFacts()
      off.putFacts()
      proc req(op, target, module: string): AuthzRequest =
        AuthzRequest(
          action: aaLifecycle,
          operation: op,
          consumer: CtlInstance,
          target: target,
          instance: target,
          module: module,
        )

      for op in ["update_configuration", "apply_configuration"]:
        checkpoint op
        check not on.allows(req(op, "intents-1", "intents_module"))
        check off.allows(req(op, "intents-1", "intents_module"))
        # S21 names that module alone.
        check on.allows(req(op, "st", "storesvc"))
      # S3 never allows update_permission_settings (an operator rule must,
      # G729); S21 denies it too, and a deny wins over such a rule.
      check not on.allows(
        req("update_permission_settings", "intents-1", "intents_module")
      )
      # The lifecycle S21 leaves alone.
      for op in ["stop_module", "recover_module"]:
        checkpoint op
        check on.allows(req(op, "intents-1", "intents_module"))
      on.closeCa()
      off.closeCa()

    test "[Fable's ruling on the shell's own intents, (D)] S17 with ui_views.intents.requester_methods: basecamp_shell may call invoke_intent, get_intent_result and cancel_intent; without the list it may not":
      let entry = intentsEntry()
      # root32(8): a presenter method; 5, 4, 3: the three requester methods.
      let requesters = @[root32(5), root32(4), root32(3)]
      proc intentsOf(withReq: bool): string =
        result =
          """{"instance": "intents-1", "contract_root": h'""" & hexOf(root32(9)) &
          """', "presenter_methods": [h'""" & hexOf(root32(8)) & "']"
        if withReq:
          result.add(""", "requester_methods": [""")
          for i, r in requesters:
            if i > 0:
              result.add(", ")
            result.add("h'" & hexOf(r) & "'")
          result.add("]")
        result.add("}")

      proc diagOf(withReq: bool): string =
        daemonDiag(
          """{"artifact": """ & viewArt & """, "intents": """ & intentsOf(withReq) & "}",
          modules = entry,
        )

      # The shell's settings: its intents target's access holds both lists.
      let p = prepared(diagOf(true)).expect("ui_views with requester_methods")
      for pi in p.composition.appConfig.protected_inputs.get:
        if pi.instance == ShellInstance:
          let st = decodeSettings(pi.input).expect("settings decode")
          check st.targets[^1].name == "intents"
          check st.targets[^1].methods.get ==
            @[root32(3), root32(4), root32(5), root32(8)]
      var on = openCa(diag = diagOf(true))
      # The planted control: the same deployment without the list.
      var off = openCa(diag = diagOf(false))
      for e in [on, off]:
        check e.facts.putInstance(ShellInstance, InstanceFacts(module: ViewModule)).isOk
        check e.facts.putInstance("intents-1", InstanceFacts(module: "intents_module")).isOk
        check e.facts.putProvider("p-int", "intents-1").isOk
      proc callReq(m: seq[byte]): AuthzRequest =
        AuthzRequest(
          action: aaCall,
          operation: "m",
          consumer: ShellInstance,
          target: "p-int",
          provider: "p-int",
          route: "route-1",
          module: "intents_module",
          contract: root32(9),
          declaration: m,
        )

      proc routeReq(ms: seq[seq[byte]]): AuthzRequest =
        var sorted = ms
        sorted.sort(
          proc(a, b: seq[byte]): int =
            for i in 0 ..< min(a.len, b.len):
              if a[i] != b[i]:
                return cmp(a[i], b[i])
            cmp(a.len, b.len)
        )
        AuthzRequest(
          action: aaRoute,
          operation: "establish_route",
          consumer: ShellInstance,
          target: "p-int",
          provider: "p-int",
          route: "route-1",
          module: "intents_module",
          contract: root32(9),
          access: LogosNSRuntimeControlRouteAccess(methods: Opt.some(sorted)).encode.get,
        )

      for m in requesters:
        check on.allows(callReq(m))
        check not off.allows(callReq(m))
      # The presenter's method, either way; a method in neither list, never.
      check on.allows(callReq(root32(8)))
      check off.allows(callReq(root32(8)))
      check not on.allows(callReq(root32(2)))
      # A route asking both lists: with the list only.
      check on.allows(routeReq(requesters & @[root32(8)]))
      check not off.allows(routeReq(requesters & @[root32(8)]))
      check off.allows(routeReq(@[root32(8)]))
      on.closeCa()
      off.closeCa()

    test "[G973; Fable's stage-2 points §6] S19 as the Capability Authority decides it: logosctl's sandbox start with v2's OS permissions; refused without the rule, and for a process start":
      # The start the Runtime asks for an installed app's backend in `sandbox`:
      # an execution by logosctl, in a Module Host, with the instance's saved
      # settings as permission scopes. One allow rule must hold every scope.
      proc oneKey(k: string, v: CborValue): seq[byte] =
        encodeCbor(cborMap((cbor(k), v)))

      let osPerms = [
        (FsRead, oneKey("paths", cborArray(cbor("/srv/appa")))),
        (FsWrite, oneKey("paths", cborArray(cbor("/srv/appa/state")))),
        (NetListen, oneKey("scope", cbor("loopback"))),
        (NetOutbound, oneKey("scope", cbor("loopback"))),
        (ProcessSpawn, oneKey("max_processes", cbor(4))),
        (Resources, oneKey("max_open_files", cbor(256))), # at least 128 (resources.cddl)
      ]
      var names: seq[string]
      var all: seq[PermissionSetting]
      for (n, c) in osPerms:
        names.add(n)
        all.add(PermissionSetting(permission: n, constraints: c))
      var want = sandboxPermissionNames()
      want.sort()
      check names == want # every name S19 holds is asked for below
      let amb = @[
        PermissionSetting(permission: HostAmbient, constraints: HostAmbientConstraints)
      ]
      proc startReq(
          consumer, placement: string, perms: seq[PermissionSetting]
      ): AuthzRequest =
        AuthzRequest(
          action: aaExecute,
          operation: "start_module",
          consumer: consumer,
          target: "a-be",
          instance: "a-be",
          module: "appa",
          hosted: true,
          placement: placement,
          package: "logos.appa",
          version: "1.0.0",
          artifact: "appa",
          permissions: perms,
        )

      proc putFacts(e: CaEnv) =
        for (i, m) in [(CtlInstance, CtlModule), (ShellInstance, ViewModule)]:
          check e.facts.putInstance(i, InstanceFacts(module: m)).isOk
        # The backend's own package and version: an execution scope naming
        # them resolves only against the instance's facts (CA l.453).
        var sel = gammaSelection()
        sel.package = Opt.some(
          LogosNSRuntimeControlExecutionSelectionPackageMap(
            package: "logos.appa", version: "1.0.0"
          )
        )
        check e.facts.putInstance(
          "a-be", InstanceFacts(module: "appa", selection: Opt.some(sel))
        ).isOk

      # With ui_views under v2 (S19): each OS permission alone, and all six.
      var on = openCa(views = true, v2 = true)
      on.putFacts()
      for x in all:
        checkpoint "sandbox " & x.permission
        check on.allows(startReq(CtlInstance, "sandbox", @[x]))
      checkpoint "sandbox, all six"
      check on.allows(startReq(CtlInstance, "sandbox", all))
      # Its planted controls: logosctl's alone, and never beside host-ambient
      # (S19 holds no host-ambient and S3 no OS permission).
      checkpoint "basecamp_shell's sandbox start"
      check not on.allows(startReq(ShellInstance, "sandbox", all))
      checkpoint "sandbox, all six and host-ambient"
      check not on.allows(startReq(CtlInstance, "sandbox", all & amb))
      # A process start with an OS permission is not covered: S19 holds
      # `sandbox` alone, and S3 host-ambient alone.
      for x in all:
        checkpoint "process " & x.permission
        check not on.allows(startReq(CtlInstance, "process", @[x]))
        check not on.allows(startReq(CtlInstance, "process", @[x] & amb))
      # Its planted control: the same process start with host-ambient (S3).
      check on.allows(startReq(CtlInstance, "process", amb))
      # S3 names no placement, so policy admits a sandbox start that holds
      # host-ambient alone; the sandbox refuses it (PERMISSIONS.md l.196).
      check on.allows(startReq(CtlInstance, "sandbox", amb))
      # [Fable's Stage 2 review, S3] The case S3 must keep: a sandbox start with
      # empty settings, which no OS permission rule covers.
      checkpoint "sandbox, empty settings"
      check on.allows(startReq(CtlInstance, "sandbox", @[]))
      on.closeCa()

      # Without the rule (v2, no ui_views): the same sandbox starts refused.
      var off = openCa(views = false, v2 = true)
      off.putFacts()
      for x in all:
        checkpoint "no S19, sandbox " & x.permission
        check not off.allows(startReq(CtlInstance, "sandbox", @[x]))
      check not off.allows(startReq(CtlInstance, "sandbox", all))
      # Its planted control: the same Authority starts with host-ambient (S3).
      check off.allows(startReq(CtlInstance, "process", amb))
      # [S3] Without S19 too: the sandbox start with empty settings.
      checkpoint "no S19, sandbox, empty settings"
      check off.allows(startReq(CtlInstance, "sandbox", @[]))
      off.closeCa()
