## logosd's remote trust input and its continuity mark (Tier 5 step 5-7a-1;
## DECISIONS G408, G299, G324; RUNTIME §9.3.7 l.2590-2682; docs/DAEMON.md
## §6a). In-process: the CDDL and its derivation from the mirror, the start
## table, the enrollment rules, the loader report, the writers and the
## snapshot. As processes: logosd's start with and without `remote.enabled`,
## and `logosctl remote trust` under the session lock.

when defined(posix) or defined(windows):
  import std/[json, os, sequtils, strutils, times]
  import unittest2
  import logos_sdk_common/cbor
  import
    ../logos_daemon/[
      config, credential, daemon_config_types, evkey, remotetrust, session, sessioninit
    ]
  import logos_core/runtime/evidence
  import logos_core/transport/tls/[mldsa65, x509]
  from logos_core/durable import ensurePrivateDir, removeIfPresent, writeAtomic
  import
    ./support/[daemonbuild, daemonproc, genfixtures_daemon, testbounds],
    logos_core/testing/[shortdir, slowdown]
  from logos_sdk/testing/kitbuild import kitVariant
  import logos_sdk_common/testing/specdata

  when defined(posix):
    import std/posix
  elif defined(windows):
    import std/osproc
    import ../logos_daemon/winutil

  const
    IdA = "0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a01"
    IdB = "5d2e8c71-3a4b-4e6f-9a1b-2c3d4e5f6a02"
    IdC = "9e8d7c6b-5a49-4382-b170-6f5e4d3c2b03"
    Quic = "logos.remote.quic"
    Ku = "critical,digitalSignature"
    ReadyMs = 120_000 * Slow
    StopMs = 60_000 * Slow

  type Peer = object
    id: string
    key: MlDsa65Key
    cert: seq[byte]
    spki: seq[byte]

  proc newPeer(id: string, keyUsage = Ku, extendedKeyUsage = ""): Peer =
    let now = getTime().toUnix()
    let key = newMlDsa65Key().get
    let cert = key.selfSignedCertificate(
      CertificateOptions(
        commonName: id,
        notBefore: now - 3600,
        notAfter: now + 365 * 86400,
        keyUsage: keyUsage,
        extendedKeyUsage: extendedKeyUsage,
      )
    ).get
    Peer(id: id, key: key, cert: cert, spki: key.spkiDer().get)

  proc free(p: Peer) =
    ## The key is in BoringSSL's memory, which only `free` releases.
    p.key.free()

  proc textOf(b: openArray[byte]): string =
    ## The bytes as a string, copied (a cast would alias the seq's payload).
    result = newString(b.len)
    if b.len > 0:
      copyMem(addr result[0], unsafeAddr b[0], b.len)

  proc anchor(p: Peer): LcnRemoteAnchor =
    LcnRemoteAnchor(id: anchorIdOf(p.cert), certificate: p.cert)

  proc active(
      p: Peer, revision: uint64, keys: seq[seq[byte]] = @[], profile = TlsTcpProfile
  ): Enrollment =
    activeRecord(
      p.id,
      profile,
      revision,
      anchorIdOf(p.cert),
      (if keys.len > 0: keys else: @[p.spki]),
    ).get

  proc revoked(p: Peer, revision: uint64): Enrollment =
    revokedRecord(p.id, TlsTcpProfile, revision).get

  let
    a = newPeer(IdA)
    b = newPeer(IdB)
    c3 = newPeer(IdC)

  let work =
    currentSourcePath().parentDir.parentDir / "build" / "remote-trust" / kitVariant
  removeDir(work)
  createDir(work)
  var sessions = 0

  proc newSession(): Session =
    inc sessions
    result = Session(dir: work / ("s" & $sessions))
    check createLayout(result).isOk

  proc put(
      s: Session,
      revision: uint64,
      anchors: seq[LcnRemoteAnchor],
      records: seq[Enrollment],
  ) =
    check writeRemoteTrustFile(
      s, LcnRemoteTrust(revision: revision, anchors: anchors, enrollments: records)
    ).isOk

  proc markText(s: Session): string =
    try:
      readFile(s.remoteTrustMarkPath)
    except IOError:
      ""

  proc started(s: Session): RemoteStart =
    let r = establishRemoteTrust(s)
    if r.isErr:
      checkpoint(r.error)
      fail()
      return
    r.get

  proc refused(s: Session, part: string): bool =
    ## The start is refused naming `part`, and the mark is left as it was.
    let before = markText(s)
    let r = establishRemoteTrust(s)
    if r.isOk:
      checkpoint("the start was accepted")
      return false
    if part notin r.error:
      checkpoint(r.error)
      return false
    markText(s) == before

  suite "remote.trust: the input, the mark and the start table [IMPL-DECISION G408]":
    test "[IMPL-DECISION G408] the input's CDDL is closed; its records are RUNTIME's §9.3.7 schema, generated from the mirror, and one written by hand reads unchanged":
      let extra = parseDiag(
        """{"format": "logos-core-nim.remote-trust.v2", "revision": 1, "anchors": [], "enrollments": [], "nodes": []}"""
      ).get
      check decodeRemoteTrust(encodeCbor(extra)).isErr
      # Pre-513c8faa v1 format fails closed (Owner A3).
      let legacyV1 = parseDiag(
        """{"format": "logos-core-nim.remote-trust.v1", "revision": 1, "anchors": [], "enrollments": []}"""
      ).get
      check decodeRemoteTrust(encodeCbor(legacyV1)).isErr
      # The records' rules are the mirror's text with only the names changed.
      let mirrored = enrollmentRules(mirror(remoteEnrollmentMirror))
      check remoteTrustDocuments()[0].endsWith(mirrored)
      check "logos.runtime_trust." notin mirrored
      # A record as another implementation writes it, in diagnostic notation.
      let hand = parseDiag(
        "{\"runtime_instance_id\": \"" & IdA &
          "\", \"profile\": \"logos.remote.tls-tcp\", \"revision\": 3, \"status\": \"active\", " &
          "\"trust_anchor\": h'0102', \"subject_public_keys\": [h'" & anchorName(a.spki) &
          "']}"
      ).get
      let bytes = encodeCbor(hand)
      let rec = Enrollment.decode(bytes).expect("a published record")
      check rec.encode.get == bytes
      check keyOf(rec) == EnrollmentKey(runtime: IdA, profile: TlsTcpProfile)
      check revisionOf(rec) == 3 and keysOf(rec) == @[a.spki]
      # Unknown fields are refused in a record too (the schema is closed).
      let more = parseDiag(
        "{\"runtime_instance_id\": \"" & IdA &
          "\", \"profile\": \"logos.remote.tls-tcp\", \"revision\": 3, \"status\": \"revoked\", \"note\": 1}"
      ).get
      check Enrollment.decode(encodeCbor(more)).isErr

    test "[SPEC CA §3.4; owner, 2026-12-23] what a live change asks the authority, for every state in force, and nothing when only an anchor changes":
      proc held(records: varargs[Enrollment]): seq[KeyState] =
        markKeys(LcnRemoteTrustMark(revision: 1, enrollments: @records)).expect(
          "a mark"
        )

      proc asks(now: seq[KeyState], records: varargs[Enrollment]): seq[string] =
        let f = LcnRemoteTrust(revision: 2, anchors: @[a.anchor], enrollments: @records)
        for q in trustQuestions(f, now).expect("questions"):
          check q.key == keyOf(records[0]) or records.len > 1
          result.add($q.ask)

      let none: seq[KeyState] = @[]
      let two = held(a.active(2), a.active(2, @[b.spki]))
      # The table of the fix brief, row by row.
      check asks(none, a.active(1)) == @["provision"]
      check asks(none, a.revoked(1)) == @["revoke"]
      check asks(held(a.active(1)), a.active(2)) == @["refresh"]
      check asks(held(a.active(1)), a.revoked(2)) == @["revoke"]
      check asks(held(a.revoked(1)), a.active(2)) == @["provision"]
      check asks(held(a.revoked(1)), a.revoked(2)) == @["revoke"]
      check asks(two, a.active(3)) == @["provision"]
      check asks(two, a.revoked(3)) == @["revoke"]
      check asks(held(a.active(1)), a.active(1)).len == 0
      check asks(two, a.active(2)).len == 0
      # A key the record in force does not hold: alone, or as an overlap.
      let both = @[a.spki, b.spki]
      check asks(held(a.active(1)), a.active(2, @[b.spki])) == @["refresh", "provision"]
      check asks(held(a.active(1)), a.active(2, both)) == @["refresh", "provision"]
      check asks(held(a.active(1, both)), a.active(2, @[b.spki])) == @["refresh"]
      check asks(held(a.active(1, both)), a.active(2, @[b.spki, a.spki])) == @[
        "refresh"
      ]
      # Another anchor id, the same key.
      let moved =
        activeRecord(a.id, TlsTcpProfile, 2, anchorIdOf(b.cert), @[a.spki]).get
      check asks(held(a.active(1)), moved) == @["refresh"]
      # The other profile is another record, and other Runtimes are asked for
      # each by itself.
      check asks(held(a.active(1)), a.active(1, profile = TlsOpenTcpProfile)) ==
        @["provision"]
      check asks(held(a.active(1)), a.active(1), b.active(1)) == @["provision"]
      check asks(held(a.active(1), b.active(1)), a.active(2), b.revoked(2)) ==
        @["refresh", "revoke"]
      # Another record at the revision in force makes a conflict, which trusts
      # nobody; it is asked for as what it holds.
      check asks(held(a.active(1)), a.active(1, @[b.spki])) == @["refresh", "provision"]

    test "[RUN-0497] [RUN-0498] [RUN-0499] [RUN-0500] [IMPL-DECISION G299] [IMPL-DECISION G408] every row of the start table, with the mark unchanged where the start is refused; a withdrawal by a higher revision; mark loss, init and reestablish":
      let s = newSession()
      # No mark: refused, whatever the file.
      s.put(1, @[], @[])
      check s.refused("not established")
      check markText(s) == ""
      check removeIfPresent(s.remoteTrustPath).isOk
      # init: an empty input at revision 1 and its mark.
      check initRemoteTrust(s).isOk
      check initRemoteTrust(s).error.contains("exists")
      var st = s.started
      check st.accepted.revision == 1 and not st.advance
      # A higher revision: the mark moves before use.
      s.put(2, @[a.anchor], @[a.active(1)])
      st = s.started
      check st.advance and st.accepted.revision == 2
      let mark2 = markText(s)
      let m = readRemoteMark(s).get.get
      check m.revision == 2 and m.anchors == @[a.anchor] and m.enrollments.len == 1
      # The same revision with other contents, and a lower revision: refused.
      s.put(2, @[], @[a.active(1)])
      check s.refused("other contents")
      s.put(1, @[a.anchor], @[a.active(1)])
      check s.refused("rollback")
      # The identical replay: accepted, and nothing is written.
      s.put(2, @[a.anchor], @[a.active(1)])
      st = s.started
      check not st.advance and markText(s) == mark2
      # A higher revision with the same set is allowed (l.2673-2676).
      s.put(3, @[a.anchor], @[a.active(1)])
      check s.started.advance
      # Withdrawal: a higher revision whose set omits the anchor (l.2677); the
      # record that names it is held and reported.
      s.put(4, @[], @[a.active(1)])
      st = s.started
      check st.accepted.anchors.len == 0
      check st.report.anyIt(it.contains("is not in the anchor set"))
      check st.snapshot.anchorCount == 0
      check st.snapshot.record(IdA).get.status == rsActive
      # Mark loss (l.2680-2682): refused until re-established; init refuses to
      # roll back over the file.
      check removeIfPresent(s.remoteTrustMarkPath).isOk
      check s.refused("not established")
      check initRemoteTrust(s).isErr
      check reestablishRemote(s, 3).error.contains("revision 4, not 3")
      check markText(s) == ""
      check reestablishRemote(s, 4).isOk
      st = s.started
      check not st.advance and st.accepted.revision == 4
      # init also refuses when only the mark is left.
      check removeIfPresent(s.remoteTrustPath).isOk
      check initRemoteTrust(s).error.contains("reestablish")
      check s.refused("there is no")

    test "[RUN-0494] [IMPL-DECISION G408] [DECISIONS G417] the enrollment rules per key: a higher revision replaces, a stale record refuses the whole start, a conflict rejects that identity while the start goes on, an omitted key refuses the start, and revoked supersedes; each key whose state the start changes is one enrollment-start event":
      let s = newSession()
      check initRemoteTrust(s).isOk
      let anchors = @[a.anchor, b.anchor]
      proc key(id: string, profile = TlsTcpProfile): string =
        "Runtime " & id & " (" & profile & ")"

      s.put(2, anchors, @[a.active(1), b.active(1)])
      var st = s.started
      check st.snapshot.record(IdA).get.revision == 1
      # [G417] Each key the start accepts, in key order.
      check st.events ==
        @[
          "accepted: " & key(IdA) & " at revision 1",
          "accepted: " & key(IdB) & " at revision 1",
        ]
      # A replay moves nothing and says nothing.
      st = s.started
      check not st.advance and st.events.len == 0
      s.put(3, anchors, @[a.active(2), b.active(1)])
      st = s.started
      check st.snapshot.record(IdA).get.revision == 2
      check st.events == @["accepted: " & key(IdA) & " at revision 2"]
      # Stale: refused as a whole, though B's record is fine.
      s.put(4, anchors, @[a.active(1), b.active(1)])
      check s.refused("stale record")
      # A conflict: another record of A at revision 2. The start goes on; A is
      # rejected, B stays usable.
      let other = a.active(2, @[a.spki, c3.spki])
      s.put(4, anchors, @[other, b.active(1)])
      st = s.started
      check st.conflicts.len == 1 and st.conflicts[0].contains("Runtime " & IdA)
      check st.events ==
        @[
          "conflict: " & key(IdA) &
            " at revision 2, 2 records: that identity is rejected"
        ]
      check st.snapshot.record(IdA).get.status == rsConflicting
      check c3.spki in st.snapshot.record(IdA).get.spkis
      check st.snapshot.record(IdB).get.status == rsActive
      check readRemoteMark(s).get.get.enrollments.len == 3
      # The conflict holds across a replay and a higher file revision that
      # carries one of its records; neither is a new event.
      check s.started.snapshot.record(IdA).get.status == rsConflicting
      s.put(5, anchors, @[a.active(2), b.active(1)])
      st = s.started
      check st.advance and st.events.len == 0
      check st.snapshot.record(IdA).get.status == rsConflicting
      # A higher revision for the key resolves it.
      s.put(6, anchors, @[a.active(3), b.active(1)])
      st = s.started
      check st.conflicts.len == 0 and st.snapshot.record(IdA).get.status == rsActive
      check st.events == @["accepted: " & key(IdA) & " at revision 3"]
      # A key the mark holds that the file omits refuses the start.
      s.put(7, anchors, @[a.active(3)])
      check s.refused("omits Runtime " & IdB)
      # Revoked supersedes lower revisions and admits no session (l.2655).
      s.put(7, anchors, @[a.active(3), b.revoked(2)])
      st = s.started
      check st.snapshot.record(IdB).get.status == rsRevoked
      check st.events == @["revoked: " & key(IdB) & " at revision 2"]
      s.put(8, anchors, @[a.active(3), b.active(1)])
      check s.refused("stale record")
      # Another profile's record is a key of its own; the snapshot has none of it.
      s.put(8, anchors, @[a.active(3), a.active(1, profile = Quic), b.revoked(2)])
      st = s.started
      check st.accepted.keys.len == 3
      check st.events == @["accepted: " & key(IdA, Quic) & " at revision 1"]
      check st.snapshot.recordCount == 2

    test "[RUN-0869] [RUN-0493] [IMPL-DECISION G408] only the session's own protected files carry enrollment and trust: a file group or other may access, a link, or a change between a start's two reads is refused":
      let s = newSession()
      check initRemoteTrust(s).isOk
      when defined(posix):
        check chmod(cstring(s.remoteTrustPath), 0o644) == 0
        check checkedRemoteTrust(s).error.contains("group or other")
        check chmod(cstring(s.remoteTrustPath), 0o600) == 0
        check chmod(cstring(s.remoteTrustMarkPath), 0o640) == 0
        check s.refused("group or other")
        check chmod(cstring(s.remoteTrustMarkPath), 0o600) == 0
        let moved = s.dir / "elsewhere.cbor"
        moveFile(s.remoteTrustPath, moved)
        createSymlink(moved, s.remoteTrustPath)
        check checkedRemoteTrust(s).error.contains("not a regular file")
        check removeIfPresent(s.remoteTrustPath).isOk
        moveFile(moved, s.remoteTrustPath)
      elif defined(windows):
        for (path, isMark) in [
          (s.remoteTrustPath, false), (s.remoteTrustMarkPath, true)
        ]:
          checkpoint(path)
          let (output, rc) =
            execCmdEx("icacls " & quoteShell(path) & " /grant *S-1-5-32-545:R")
          checkpoint(output)
          check rc == 0
          if isMark:
            check s.refused("group or other")
          else:
            check checkedRemoteTrust(s).error.contains("group or other")
          check winProtectPath(path).isOk
        check checkedRemoteTrust(s).isOk
        # A conditional entry may let others in as well, whatever its condition.
        let self = winSelfSid().expect("this user's SID")
        # [IMPL] Windows PowerShell 5.1 on its own modules only: under pwsh (CI's
        # shell) it inherits PowerShell 7's PSModulePath, whose
        # Microsoft.PowerShell.Security it cannot load (Get-Acl, Set-Acl).
        let (aclOut, aclRc) = execCmdEx(
          "powershell -NoProfile -Command \"$env:PSModulePath = $PSHOME + '\\Modules'; " &
            "$a = Get-Acl -LiteralPath '" & s.remoteTrustPath &
            "'; $a.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;" & self &
            ")(XA;;FR;;;BU;(Member_of {SID(BU)}))', 'Access'); Set-Acl -LiteralPath '" &
            s.remoteTrustPath & "' $a\""
        )
        checkpoint(aclOut)
        check aclRc == 0
        check checkedRemoteTrust(s).error.contains("group or other")
        check winProtectPath(s.remoteTrustPath).isOk
        check checkedRemoteTrust(s).isOk
        # The owner may change the DACL: this user, SYSTEM, Administrators or
        # TrustedInstaller [as core's G742], and LocalService (S-1-5-19) is another.
        for (owner, other) in [
          ("S-1-5-19", true),
          ("S-1-5-18", false),
          ("S-1-5-32-544", false),
          (self, false),
        ]:
          let (output, rc) = execCmdEx(
            "icacls " & quoteShell(s.remoteTrustPath) & " /setowner *" & owner
          )
          if rc != 0: # only an elevated shell may give a file away
            echo "not elevated, so no file of another owner: ", output.strip
            break
          checkpoint(owner)
          if other:
            check checkedRemoteTrust(s).error.contains("owned by another user")
          else:
            check checkedRemoteTrust(s).isOk
        let moved = s.dir / "elsewhere.cbor"
        moveFile(s.remoteTrustPath, moved)
        createSymlink(moved, s.remoteTrustPath)
        check checkedRemoteTrust(s).error.contains("not a regular file")
        check removeIfPresent(s.remoteTrustPath).isOk
        moveFile(moved, s.remoteTrustPath)
      let first = checkedRemoteTrust(s).get
      s.put(2, @[a.anchor], @[a.active(1)])
      check confirmRemoteTrust(s, Opt.some(first.digest)).error.contains(
        "changed since the first read"
      )
      # A record must name a lowercase UUIDv4 Runtime (l.2592).
      let upper = activeRecord(
        IdA.toUpperAscii, TlsTcpProfile, 1, anchorIdOf(a.cert), [a.spki]
      ).get
      s.put(2, @[a.anchor], @[upper])
      check s.refused("UUID version 4")
      s.put(2, @[a.anchor], @[a.active(1), a.active(2)])
      check s.refused("two records")

    test "[IMPL-DECISION G324] [IMPL-DECISION G408] the loader report: an anchor whose key a record does not hold, a key no anchor can match, and an anchor that cannot be a direct anchor or that no record names":
      let serverOnly = newPeer(IdC, extendedKeyUsage = "serverAuth")
      let noSign = newPeer(IdC, keyUsage = "critical,keyEncipherment")
      let unused = newPeer(IdB)
      let anchors =
        @[a.anchor, b.anchor, serverOnly.anchor, noSign.anchor, unused.anchor]
      let keys = @[
        KeyState(
          key: EnrollmentKey(runtime: IdA, profile: TlsTcpProfile),
          records: @[a.active(1, @[a.spki, c3.spki])],
        ),
        KeyState(
          key: EnrollmentKey(runtime: IdB, profile: TlsTcpProfile),
          records:
            @[activeRecord(IdB, TlsTcpProfile, 1, anchorIdOf(b.cert), [c3.spki]).get],
        ),
      ]
      let report = remoteReport(anchors, keys)
      check report.anyIt(it.contains("Runtime " & IdA) and it.contains("other key"))
      check report.anyIt(
        it.contains("Runtime " & IdB) and it.contains("not among its keys")
      )
      let sid = anchorName(anchorIdOf(serverOnly.cert))
      check report.anyIt(
        it.startsWith("anchor " & sid) and it.contains("lacks clientAuth")
      )
      let nid = anchorName(anchorIdOf(noSign.cert))
      check report.anyIt(
        it.startsWith("anchor " & nid) and
          it.contains("does not permit digital signatures")
      )
      check report.anyIt(
        it ==
          "anchor " & anchorName(anchorIdOf(unused.cert)) & ": no active record names it"
      )
      check not report.anyIt(it.startsWith("anchor " & anchorName(anchorIdOf(a.cert))))
      # anchor add refuses case 3 up front.
      check LcnRemoteTrust().withRemoteAnchor(serverOnly.anchor).error.contains(
        "cannot be a direct anchor"
      )
      check LcnRemoteTrust()
        .withRemoteAnchor(LcnRemoteAnchor(id: @[1'u8], certificate: @[1'u8, 2, 3])).isErr
      for p in [serverOnly, noSign, unused]:
        p.free()

    test "[IMPL-DECISION G408] the writers: each change is written as revision + 1 only when it changes something and logosd would accept it; refusals write nothing":
      let s = newSession()
      check initRemoteTrust(s).isOk
      proc commit(next: Result[LcnRemoteTrust, string]): Result[RemoteChange, string] =
        let cur = readRemoteTrust(s).get.get
        commitRemoteTrust(s, cur, ?next)

      proc file(): LcnRemoteTrust =
        readRemoteTrust(s).get.get.file

      var ch = commit(file().withRemoteAnchor(a.anchor)).get
      check ch.changed and ch.state.file.revision == 2
      check ch.report.anyIt(it.contains("no active record names it"))
      check not commit(file().withRemoteAnchor(a.anchor)).get.changed
      check commit(
        file().withRemoteAnchor(
          LcnRemoteAnchor(id: anchorIdOf(a.cert), certificate: b.cert)
        )
      ).error
        .contains("another certificate")
      check commit(file().withoutRemoteAnchor(anchorIdOf(b.cert))).error.contains(
        "no anchor"
      )
      ch = commit(file().withEnrollment(a.active(1))).get
      check ch.changed and ch.state.file.revision == 3 and ch.report.len == 0
      check not commit(file().withEnrollment(a.active(1))).get.changed
      check commit(file().withEnrollment(a.active(1, @[a.spki, b.spki]))).error.contains(
        "needs revision 2"
      )
      check commit(file().withEnrollment(a.active(0))).error.contains(
        "below the revision"
      )
      check commit(file().withEnrollment(a.active(2, @[a.spki, b.spki]))).get.changed
      ch = commit(file().withRevocation(IdA, TlsTcpProfile)).get
      check ch.changed and revisionOf(ch.state.file.enrollments[0]) == 3
      check not ch.state.file.enrollments[0].active
      check not commit(file().withRevocation(IdA, TlsTcpProfile)).get.changed
      check commit(file().withRevocation(IdB, TlsTcpProfile)).error.contains(
        "no record"
      )
      # A peer file: its record must name the anchor it comes with.
      var peer = LcnRemotePeer(anchor: b.anchor, enrollment: b.active(1))
      check commit(file().withPeer(peer)).get.changed
      peer.anchor = c3.anchor
      check commit(file().withPeer(peer)).error.contains("names anchor")
      # A file the mark would refuse is never written: here, a mark already
      # past the revision the writer would write.
      check s.started.accepted.revision == 6
      var m = readRemoteMark(s).get.get
      m.revision = 9
      check writeAtomic(s.stateDir, RemoteTrustMarkName, m.encode.get).isOk
      let before = readFile(s.remoteTrustPath)
      check commit(file().withoutRemoteAnchor(anchorIdOf(a.cert))).error.contains(
        "rollback"
      )
      check readFile(s.remoteTrustPath) == before

    test "[IMPL-DECISION I99] [IMPL-DECISION G408] the snapshot: every anchor by its hex id at the set's revision, the tls-tcp keys only, a conflict holding every key either record names":
      let anchors = @[
        HeldAnchor(id: anchorIdOf(a.cert), certificate: a.cert),
        HeldAnchor(id: anchorIdOf(b.cert), certificate: b.cert),
      ]
      let held = @[
        HeldKey(
          records: @[
            HeldRecord(
              runtime: IdA,
              profile: TlsTcpProfile,
              revision: 2,
              status: hsActive,
              anchor: anchorIdOf(a.cert),
              keys: @[a.spki],
            ),
            HeldRecord(
              runtime: IdA,
              profile: TlsTcpProfile,
              revision: 2,
              status: hsActive,
              anchor: anchorIdOf(a.cert),
              keys: @[a.spki, c3.spki],
            ),
          ]
        ),
        HeldKey(
          records: @[
            HeldRecord(
              runtime: IdB,
              profile: TlsTcpProfile,
              revision: 1,
              status: hsActive,
              anchor: anchorIdOf(b.cert),
              keys: @[b.spki],
            )
          ]
        ),
        HeldKey(
          records:
            @[HeldRecord(runtime: IdC, profile: Quic, revision: 1, status: hsRevoked)]
        ),
      ]
      let snap = buildSnapshot(7, anchors, held).get
      check snap.anchorRevision == 7 and snap.anchorCount == 2
      check snap.anchor(anchorName(anchorIdOf(b.cert))).get == b.cert
      check snap.recordCount == 2 and snap.record(IdC).isNone
      let conflict = snap.record(IdA).get
      check conflict.status == rsConflicting and conflict.spkis == @[a.spki, c3.spki]
      check snap.holdersOf(c3.spki).len == 1
      let one = snap.record(IdB).get
      check one.status == rsActive and one.anchor == anchorName(anchorIdOf(b.cert))
      check anchorName([0x0a'u8, 0xff]) == "0aff"

    test "[IMPL-DECISION G409] [D33] the TLS credential: an ML-DSA-65 key and a self-signed ML-DSA-65 certificate that can be a direct anchor, its peer file, and rotation as a cutover the next start takes up, also after a crash":
      let s = newSession()
      check newCredential(s, "not-a-uuid").isErr
      let c = newCredential(s, IdA).get
      # The one algorithm the tls-tcp and open.tls-tcp profiles of this
      # implementation offer and accept: ML-DSA-65 (TRANSPORT §8.4).
      check directAnchorProblems(c.certificate).len == 0
      let x = parseCertificate(c.certificate).get
      check X509_get_signature_nid(x) == NID_ML_DSA_65.cint
      X509_free(x)
      let info = readCertificate(c.certificate).get
      check info.keyIsMlDsa65 and info.sigIsMlDsa65
      check info.hasKeyUsage and info.digitalSignature and not info.hasExtKeyUsage
      check info.notAfter - info.notBefore >= int64(DefaultValidityDays) * 86400
      for name in [KeyName, CertName, PeerName]:
        when defined(posix):
          check getFilePermissions(s.credentialDir / name) == {fpUserRead, fpUserWrite}
        elif defined(windows):
          let chk = winCheckSelfOnlyFile(s.credentialDir / name)
          check chk.isOk and chk.get
      check c.peer.anchor.id == anchorIdOf(c.certificate) and
        c.anchorId == c.peer.anchor.id
      check c.peer.enrollment.active and revisionOf(c.peer.enrollment) == 1
      check keyOf(c.peer.enrollment).runtime == IdA
      check keyOf(c.peer.enrollment).profile == TlsTcpProfile
      check keysOf(c.peer.enrollment) == @[c.spki]
      check c.certificateSha256.len == 32
      # The peer file is what `remote trust import` takes on a peer.
      let peerBytes = readFile(c.peerFile)
      let peer = decodePeer(peerBytes.toOpenArrayByte(0, peerBytes.high)).get
      check LcnRemoteTrust(revision: 1).withPeer(peer).get.enrollments.len == 1
      let k = loadCredentialKey(s.credentialDir).get
      check k.spkiDer.get == c.spki
      k.free()
      check newCredential(s, IdA).error.contains("rotate")
      check rotateCredential(s, IdB).isErr
      let n = rotateCredential(s, IdA).get
      check n.revisionOf == 2 and n.spki != c.spki and n.anchorId != c.anchorId
      check keysOf(n.peer.enrollment) == @[n.spki]
      check rotateCredential(s, IdA).error.contains("pending")
      check currentCredential(s).get.get.revisionOf == 1
      check pendingCredential(s).get.get.revisionOf == 2
      check takeUpCredential(s).get
      check currentCredential(s).get.get.spki == n.spki
      check pendingCredential(s).get.isNone
      check not takeUpCredential(s).get
      # A crash between the two renames: the next start finishes the move.
      discard rotateCredential(s, IdA).get
      moveDir(s.credentialDir, s.remoteDir / OldCredentialName)
      check takeUpCredential(s).get
      check currentCredential(s).get.get.revisionOf == 3
      check not dirExists(s.remoteDir / OldCredentialName)
      # A crash after the second rename: the old credential is removed.
      createDir(s.remoteDir / OldCredentialName)
      check not takeUpCredential(s).get
      check not dirExists(s.remoteDir / OldCredentialName)
      # Protected files only: a key others may read, a link, a key that is not
      # the certificate's.
      let keyFile = s.credentialDir / KeyName
      when defined(posix):
        setFilePermissions(keyFile, {fpUserRead, fpUserWrite, fpGroupRead})
        check loadCredentialKey(s.credentialDir).error.contains("group or other")
        check currentCredential(s).isErr
        setFilePermissions(keyFile, {fpUserRead, fpUserWrite})
      elif defined(windows):
        let (_, rc) =
          execCmdEx("icacls " & quoteShell(keyFile) & " /grant *S-1-5-32-545:R")
        check rc == 0
        check loadCredentialKey(s.credentialDir).error.contains("group or other")
        check currentCredential(s).isErr
        check winProtectPath(keyFile).isOk
      let saved = readFile(keyFile)
      let other = newMlDsa65Key().get
      check writeAtomic(s.credentialDir, KeyName, other.toPkcs8.get).isOk
      other.free()
      check loadCredentialKey(s.credentialDir).error.contains("is not the key of")
      check writeAtomic(s.credentialDir, KeyName, saved.toOpenArrayByte(0, saved.high)).isOk
      let loaded = loadCredentialKey(s.credentialDir)
      check loaded.isOk
      if loaded.isOk:
        loaded.get.free()
      moveFile(keyFile, s.dir / "key.p8")
      createSymlink(s.dir / "key.p8", keyFile)
      check loadCredentialKey(s.credentialDir).error.contains("not a regular file")

    test "[PKG-0435] [IMPL-DECISION G409] the TLS key and the call-evidence key: each loader refuses the other's file, by shape and by path":
      let s = newSession()
      discard newCredential(s, IdA).get
      let ev = createEvidenceKey(s.keysDir, IdA).get
      let tlsKey = s.credentialDir / KeyName
      # The evidence loader takes 96 bytes of SLH-DSA beside their binding: not
      # the TLS key.
      check loadEvidenceKey(tlsKey).isErr
      check checkEvidenceKey(tlsKey, ev.binding.kid, IdA).isErr
      # The TLS loader takes one PKCS#8 P-256 key at its own path: not the
      # evidence key's bytes there, and not a link to the evidence key.
      let evBytes = readFile(ev.keyFile)
      check writeAtomic(
        s.credentialDir, KeyName, evBytes.toOpenArrayByte(0, evBytes.high)
      ).isOk
      check loadCredentialKey(s.credentialDir).error.contains("PKCS#8")
      removeFile(tlsKey)
      createSymlink(ev.keyFile, tlsKey)
      check loadCredentialKey(s.credentialDir).error.contains("not a regular file")
      # And the evidence key stays the evidence key's.
      check checkEvidenceKey(ev.keyFile, ev.binding.kid, IdA).isOk

  # As processes ---------------------------------------------------------------------------

  let
    dExe = logosdProgram()
    ctlExe = logosctlProgram()

  var cases = 0

  type Case = object
    dir: string
    s: Session

  proc newCase(): Case =
    inc cases
    result.dir =
      makeShortBase("lrt" & $cases, deepest = "/s/run/logosctl.sock", perCase = true)
    result.s = Session(dir: result.dir / "s")

  proc ctl(c: Case, args: varargs[string]): Ran =
    runOnce(
      ctlExe,
      @["--session-dir", c.s.dir, "--text"] & @args,
      c.dir,
      timeoutMs = 120_000 * Slow,
    )

  proc ctlJson(c: Case, args: varargs[string]): JsonNode =
    let r = runOnce(
      ctlExe,
      @["--session-dir", c.s.dir, "--json"] & @args,
      c.dir,
      timeoutMs = 120_000 * Slow,
    )
    try:
      parseJson(r.stdout)
    except CatchableError:
      checkpoint("not JSON: " & r.stdout & r.stderr)
      newJNull()

  proc initRemote(c: Case, enabled: bool): Ran =
    var dc = defaultDaemonConfig("assigned-by-init")
    if enabled:
      dc.remote = Opt.some(LcnDcRemote(enabled: true))
    dc.withTestBounds() # [G951] the Hello, and the authority's evaluations
    let path = c.dir / "config.cbor"
    writeFile(path, textOf(dc.encode.expect("an encoding")))
    c.ctl("init", "--config", "@" & path)

  proc start(c: Case): Child =
    spawnChild(dExe, ["--session-dir", c.s.dir], c.dir, "logosd")

  proc ready(c: Case, d: Child): bool =
    ## The socket answers `status`, or the daemon ended.
    for _ in 0 ..< ReadyMs div 20:
      if not d.alive:
        return false
      if entryExists(c.s.socketPath) and c.ctl("status").code == 0:
        return true
      sleep(20)
    false

  proc runs(c: Case): (bool, string) =
    ## logosd starts and answers, then stops cleanly; its log.
    let d = c.start()
    let up = c.ready(d)
    let code = stopChild(d, StopMs)
    (up and code == 0, d.errText)

  proc refusedStart(c: Case): (bool, string) =
    let d = c.start()
    (waitExit(d, ReadyMs) == 1, d.errText)

  suite "remote.trust: logosd and logosctl [IMPL-DECISION G408]":
    teardown:
      # Leaves daemonproc's list of children empty before the program ends:
      # under orc its exit procedure would free it a second time
      # (build/scratch/upstream/ISSUES.md 194).
      killAll()
      # The case's directories: kept if it failed (`shortdir`).
      endCaseBases(testStatusIMPL == TestStatus.FAILED)

    test "[IMPL-DECISION G407] [IMPL-DECISION G408] [DECISIONS G417] [RUN-0500] logosd reads no remote input without remote.enabled; with it, a start without a mark is refused until remote trust init, a stale record refuses the start and a conflict is logged while the start goes on; each key the start accepts, revokes or finds in conflict is logged":
      let c = newCase()
      check c.initRemote(false).code == 0
      var (ok1, log1) = c.runs()
      check ok1
      check not dirExists(c.s.remoteDir) and not fileExists(c.s.remoteTrustMarkPath)
      check "remote trust" notin log1
      c.s.dir.removeDir
      check c.initRemote(true).code == 0
      var (no, log2) = c.refusedStart()
      check no and "remote trust init" in log2
      let made = c.ctl("remote", "trust", "init")
      check made.code == 0 and AppliesAtNextStart in made.stdout
      # [G409] and a TLS credential.
      var (noKey, logK) = c.refusedStart()
      check noKey and "logosctl remote credential new" in logK
      check c.ctl("remote", "credential", "new").code == 0
      var (ok2, log3) = c.runs()
      check ok2 and "remote trust: revision 1, 0 anchors, 0 enrollment keys" in log3
      check "enrollment revision 1, signed by logosd" in log3
      # [G417] No enrollment key, no enrollment-start event.
      check "remote enrollment" notin log3
      # An accepted record is logged.
      c.s.put(2, @[a.anchor], @[a.active(1)])
      let (okA, logA) = c.runs()
      check okA
      check "remote enrollment accepted: Runtime " & IdA & " (" & TlsTcpProfile &
        ") at revision 1" in logA
      # A conflict: logged, and the start goes on.
      c.s.put(3, @[a.anchor], @[a.active(1, @[a.spki, b.spki])])
      let (ok3, log4) = c.runs()
      check ok3
      check "remote-trust-report: Runtime " & IdA & " (" & TlsTcpProfile &
        ") has 2 conflicting records" in log4
      check "remote enrollment conflict: Runtime " & IdA & " (" & TlsTcpProfile &
        ") at revision 1, 2 records: that identity is rejected" in log4
      # A revocation at a higher revision resolves it, and is logged.
      c.s.put(4, @[a.anchor], @[a.revoked(2)])
      let (okR, logR) = c.runs()
      check okR
      check "remote enrollment revoked: Runtime " & IdA & " (" & TlsTcpProfile &
        ") at revision 2" in logR
      # A stale record refuses the start, naming it.
      c.s.put(5, @[a.anchor], @[a.active(0)])
      let (stale, log5) = c.refusedStart()
      check stale and "stale record" in log5
      if not (ok1 and ok2 and okA and ok3 and okR and stale and noKey):
        checkpoint(log1 & log2 & logK & log3 & logA & log4 & logR & log5)

    test "[IMPL-DECISION G408] logosctl remote trust: offline changes say they apply at the next start and revoke that the restart closes the connections; --offline writers and init are refused while logosd runs; show gives the input, the mark and the report":
      let c = newCase()
      check c.initRemote(true).code == 0
      check c.ctl("remote", "trust", "init").code == 0
      check c.ctl("remote", "credential", "new").code == 0
      let certPath = c.dir / "a.der"
      writeFile(certPath, textOf(a.cert))
      let d = c.start()
      check c.ready(d)
      let busy = c.ctl("remote", "trust", "anchor", "add", certPath, "--offline")
      check busy.code == 1 and SessionBusy in busy.stderr
      let busyInit = c.ctl("remote", "trust", "init")
      check busyInit.code == 1 and SessionBusy in busyInit.stderr
      check c.ctl("remote", "trust", "show").code == 0
      check stopChild(d, StopMs) == 0
      let id = anchorName(anchorIdOf(a.cert))
      var r = c.ctl("remote", "trust", "anchor", "add", certPath)
      check r.code == 0
      check r.stdout.contains(
        "remote trust revision 2: anchor " & id & " added; " & AppliesAtNextStart
      )
      check r.stdout.contains(
        "remote-trust-report: anchor " & id & ": no active record names it"
      )
      r = c.ctl("remote", "trust", "anchor", "add", certPath)
      check r.code == 0 and "nothing was written" in r.stdout
      let recPath = c.dir / "a.cbor"
      writeFile(recPath, textOf(a.active(1).encode.get))
      r = c.ctl("remote", "trust", "enroll", "add", "@" & recPath)
      check r.code == 0 and AppliesAtNextStart in r.stdout
      check "remote-trust-report" notin r.stdout
      let peerPath = c.dir / "b.cbor"
      writeFile(
        peerPath,
        textOf(LcnRemotePeer(anchor: b.anchor, enrollment: b.active(1)).encode.get),
      )
      r = c.ctl("remote", "trust", "import", "@" & peerPath)
      check r.code == 0 and "remote trust revision 4" in r.stdout
      r = c.ctl("remote", "trust", "enroll", "revoke", IdB, "--profile", "tls-tcp")
      check r.code == 0 and AppliesAtNextStart in r.stdout and RevokeCloses in r.stdout
      check c.ctl("remote", "trust", "enroll", "add", "@" & recPath).code == 0
      let bad = c.ctl("remote", "trust", "enroll", "add", "@" & certPath)
      check bad.code == 1
      let j = c.ctlJson("remote", "trust", "show")
      check j{"result", "revision"}.getInt == 5
      check j{"result", "mark", "revision"}.getInt == 1
      check j{"result", "continuity"}.getStr ==
        "accepted at the next start (a higher revision)"
      check j{"result", "enrollments"}.len == 2
      check j{"result", "anchors"}[0]{"problems"}.len == 0
      let (ok, log) = c.runs()
      check ok and
        "remote trust: revision 5, 2 anchors, 2 enrollment keys (a higher revision: the mark moved)" in
        log
      if not ok:
        checkpoint(log)

    test "[RUN-0498] [IMPL-DECISION G408] the mark is durable before the revision is used: logosd killed once it says the mark moved, the next start replays that revision and writes nothing":
      let c = newCase()
      check c.initRemote(true).code == 0
      check c.ctl("remote", "trust", "init").code == 0
      check c.ctl("remote", "credential", "new").code == 0
      check c.runs()[0]
      c.s.put(2, @[a.anchor], @[a.active(1)])
      let moved =
        "remote trust: revision 2, 1 anchors, 1 enrollment keys (a higher revision: the mark moved)"
      let d = c.start()
      var seen = false
      for _ in 0 ..< ReadyMs div 10:
        if moved in d.errText:
          seen = true
          break
        if not d.alive:
          break
        sleep(10)
      # SIGKILL: no stop, no exit procedure, nothing written after the line.
      d.killChild()
      check seen
      let m = readRemoteMark(c.s).get.get
      check m.revision == 2 and m.anchors == @[a.anchor] and m.enrollments.len == 1
      let before = markText(c.s)
      let (ok, log) = c.runs()
      check ok and "remote trust: revision 2, 1 anchors, 1 enrollment keys" in log
      check "the mark moved" notin log
      check markText(c.s) == before
      if not (seen and ok):
        checkpoint(d.errText & log)

    test "[IMPL-DECISION G409] logosctl remote credential: new, show and rotate offline, refused while logosd runs; the peer file imports on a peer; the next start takes the rotation up":
      let c = newCase()
      check c.initRemote(true).code == 0
      check c.ctl("remote", "trust", "init").code == 0
      let made = c.ctl("remote", "credential", "new")
      check made.code == 0
      check "enrolled at revision 1" in made.stdout
      check "remote trust import @peer.cbor" in made.stdout
      check c.ctl("remote", "credential", "new").code == 1
      var j = c.ctlJson("remote", "credential", "show")
      check j{"result", "credential", "revision"}.getInt == 1
      check j{"result", "pending"}.kind == JNull
      let peerFile = j{"result", "credential", "peer_file"}.getStr
      let runtime = j{"result", "credential", "runtime"}.getStr
      check runtime.len == 36
      let sha = j{"result", "credential", "certificate_sha256"}.getStr
      check sha.len == 64
      let d = c.start()
      check c.ready(d)
      let busy = c.ctl("remote", "credential", "rotate")
      check busy.code == 1 and SessionBusy in busy.stderr
      check stopChild(d, StopMs) == 0
      let rot = c.ctl("remote", "credential", "rotate")
      check rot.code == 0
      check "enrolled at revision 2 with the new key alone" in rot.stdout
      check "cutover" in rot.stdout
      check c.ctl("remote", "credential", "rotate").code == 1
      j = c.ctlJson("remote", "credential", "show")
      check j{"result", "credential", "revision"}.getInt == 1
      check j{"result", "pending", "revision"}.getInt == 2
      # A peer imports this Runtime's anchor and record from the peer file.
      let p = newCase()
      check p.initRemote(true).code == 0
      check p.ctl("remote", "trust", "init").code == 0
      let imp = p.ctl("remote", "trust", "import", "@" & peerFile)
      check imp.code == 0 and "remote trust revision 2" in imp.stdout
      # The next start takes the rotation up.
      let (ok, log) = c.runs()
      check ok and "the rotation is taken up" in log
      check "enrollment revision 2, signed by logosd" in log
      j = c.ctlJson("remote", "credential", "show")
      check j{"result", "credential", "revision"}.getInt == 2
      check j{"result", "pending"}.kind == JNull
      check j{"result", "credential", "certificate_sha256"}.getStr != sha
      if not ok:
        checkpoint(log)

    test "[IMPL-DECISION G418] logosctl remote trust import --node NAME --address ADDR: paired flags, writes trust then daemon-config, partial failure keeps trust":
      let c = newCase()
      check c.initRemote(true).code == 0
      check c.ctl("remote", "trust", "init").code == 0
      check c.ctl("remote", "credential", "new").code == 0
      let peerPath = c.dir / "b.cbor"
      writeFile(
        peerPath,
        textOf(LcnRemotePeer(anchor: b.anchor, enrollment: b.active(1)).encode.get),
      )
      # Paired flags required; nothing written on misuse.
      let onlyNode =
        c.ctl("remote", "trust", "import", "@" & peerPath, "--node", "peer-b")
      check onlyNode.code == 1 and "--node" in onlyNode.stderr and
        "--address" in onlyNode.stderr
      let onlyAddr = c.ctl(
        "remote", "trust", "import", "@" & peerPath, "--address", "127.0.0.1:7443"
      )
      check onlyAddr.code == 1 and "--node" in onlyAddr.stderr and
        "--address" in onlyAddr.stderr
      let badName = c.ctl(
        "remote",
        "trust",
        "import",
        "@" & peerPath,
        "--node",
        "local",
        "--address",
        "127.0.0.1:7443",
      )
      check badName.code == 1 and "reserved" in badName.stderr
      let badAddr = c.ctl(
        "remote",
        "trust",
        "import",
        "@" & peerPath,
        "--node",
        "peer-b",
        "--address",
        "127.0.0.1:0",
      )
      check badAddr.code == 1 and "1..65535" in badAddr.stderr
      check readRemoteTrust(c.s).get.get.file.revision == 1

      # Happy path: trust revision advances AND daemon-config gains remote.nodes entry.
      let okImp = c.ctlJson(
        "remote",
        "trust",
        "import",
        "@" & peerPath,
        "--node",
        "peer-b",
        "--address",
        "127.0.0.1:7443",
      )
      check okImp{"status"}.getStr == "ok"
      check okImp{"result", "revision"}.getInt == 2
      check okImp{"result", "node", "name"}.getStr == "peer-b"
      check okImp{"result", "node", "runtime"}.getStr == IdB
      check okImp{"result", "node", "host"}.getStr == "127.0.0.1"
      check okImp{"result", "node", "port"}.getInt == 7443
      let (dcAfter, _) = readDaemonConfig(c.s).get
      check dcAfter.remote.get.nodes.isSome and dcAfter.remote.get.nodes.get.len == 1
      check dcAfter.remote.get.nodes.get[0].name == "peer-b"
      check dcAfter.remote.get.nodes.get[0].endpoint.runtime_instance_id == Opt.some(
        IdB
      )

      # Partial failure (second write fails because duplicate node name "peer-b"):
      # first write (trust.cbor) STILL commits (rev 3) and error says node entry is missing
      # and how to add it via daemon config set.
      let peerCPath = c.dir / "c.cbor"
      writeFile(
        peerCPath,
        textOf(LcnRemotePeer(anchor: c3.anchor, enrollment: c3.active(1)).encode.get),
      )
      let partial = c.ctl(
        "remote",
        "trust",
        "import",
        "@" & peerCPath,
        "--node",
        "peer-b",
        "--address",
        "127.0.0.1:7444",
      )
      check partial.code == 1
      check "remote trust import succeeded (revision 3)" in partial.stderr
      check "missing from daemon-config" in partial.stderr
      check "daemon config set" in partial.stderr
      let rtAfter = readRemoteTrust(c.s).get.get.file
      check rtAfter.revision == 3
      check rtAfter.enrollments.anyIt(keyOf(it).runtime == IdC)
      # daemon-config still has only peer-b.
      let (dcStill, _) = readDaemonConfig(c.s).get
      check dcStill.remote.get.nodes.get.len == 1

    test "[Owner A3] [D33] pre-513c8faa P-256 credentials/keys and v1 remote/trust.cbor are rejected fail-closed by readCredential, loadCredentialKey, directAnchorProblems, logosctl and logosd":
      # Generate a classical P-256 key and self-signed ECDSA-SHA256 certificate
      # via BoringSSL (works in both hooked and non-hooked builds).
      let pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC.cint, nil)
      check pctx != nil
      defer:
        EVP_PKEY_CTX_free(pctx)
      var pkey: ptr EVP_PKEY = nil
      check EVP_PKEY_keygen_init(pctx) == 1
      check EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) == 1
      check EVP_PKEY_keygen(pctx, addr pkey) == 1
      defer:
        EVP_PKEY_free(pkey)
      let p8Info = EVP_PKEY2PKCS8(pkey)
      check p8Info != nil
      defer:
        PKCS8_PRIV_KEY_INFO_free(p8Info)
      let p8Len = i2d_PKCS8_PRIV_KEY_INFO(p8Info, nil)
      check p8Len > 0
      var p256Pkcs8 = newSeq[byte](p8Len)
      var p8Ptr = addr p256Pkcs8[0]
      check i2d_PKCS8_PRIV_KEY_INFO(p8Info, addr p8Ptr) == p8Len
      let x = X509_new()
      check x != nil
      defer:
        X509_free(x)
      check X509_set_version(x, 2) == 1
      check ASN1_INTEGER_set(X509_get_serialNumber(x), 1) == 1
      check X509_gmtime_adj(X509_get_notBefore(x), -60) != nil
      check X509_gmtime_adj(X509_get_notAfter(x), 86400) != nil
      check X509_set_pubkey(x, pkey) == 1
      let subj = X509_get_subject_name(x)
      check X509_NAME_add_entry_by_txt(
        subj, "CN", MbstringAsc.cint, cast[ptr uint8](cstring(IdA)), -1, -1, 0
      ) == 1
      check X509_set_issuer_name(x, subj) == 1
      check X509_sign(x, pkey, EVP_sha256()) > 0
      let certLen = i2d_X509(x, nil)
      check certLen > 0
      var p256Cert = newSeq[byte](certLen)
      var cPtr = addr p256Cert[0]
      check i2d_X509(x, addr cPtr) == certLen

      # 1. Core ML-DSA-65 parsers and directAnchorProblems reject P-256 fail-closed.
      check fromPkcs8(p256Pkcs8).isErr
      let probs = directAnchorProblems(p256Cert)
      check probs.anyIt("not an ML-DSA-65 key" in it)
      check probs.anyIt("not signed with ML-DSA-65" in it)

      # 2. Credential dir holding a P-256 key/cert fails closed in readCredential,
      #    loadCredentialKey, logosctl remote credential show, and logosd startup.
      let c = newCase()
      var dc = defaultDaemonConfig("assigned-by-init")
      dc.remote = Opt.some(LcnDcRemote(enabled: true))
      let cfgPath = c.dir / "cfg-p256.cbor"
      writeFile(cfgPath, textOf(dc.encode.get))
      check c.ctl("init", "--config", "@" & cfgPath).code == 0
      check c.ctl("remote", "trust", "init").code == 0
      let (curDc, _) = readDaemonConfig(c.s).get
      let rid = curDc.runtime.runtime_instance_id
      check ensurePrivateDir(c.s.credentialDir).isOk
      let p256Spki = certificateSpki(p256Cert).get
      let p256Id = anchorIdOf(p256Cert)
      let p256Rec = activeRecord(rid, TlsTcpProfile, 1, p256Id, [p256Spki]).get
      let p256Peer = LcnRemotePeer(
        anchor: LcnRemoteAnchor(id: p256Id, certificate: p256Cert), enrollment: p256Rec
      )
      check writeAtomic(c.s.credentialDir, KeyName, p256Pkcs8).isOk
      check writeAtomic(c.s.credentialDir, CertName, p256Cert).isOk
      check writeAtomic(c.s.credentialDir, PeerName, p256Peer.encode.get).isOk
      let rc = readCredential(c.s.credentialDir)
      check rc.isErr and "ML-DSA-65" in rc.error
      let lk = loadCredentialKey(c.s.credentialDir)
      check lk.isErr and "ML-DSA-65" in lk.error
      let showBad = c.ctl("remote", "credential", "show")
      check showBad.code != 0 and "ML-DSA-65" in (showBad.stdout & showBad.stderr)
      let dBad = runOnce(dExe, @["--session-dir", c.s.dir], c.dir, timeoutMs = 60_000)
      check dBad.code == 1 and "ML-DSA-65" in (dBad.stdout & dBad.stderr)

      # 3. Replacing remote/trust.cbor with pre-513c8faa remote-trust.v1 fails closed.
      let c2 = newCase()
      check c2.ctl("init", "--config", "@" & cfgPath).code == 0
      check c2.ctl("remote", "trust", "init").code == 0
      check c2.ctl("remote", "credential", "new").code == 0
      let v1Trust = encodeCbor(
        parseDiag(
          """{"format": "logos-core-nim.remote-trust.v1", "revision": 2, "anchors": [], "enrollments": []}"""
        ).get
      )
      check writeAtomic(c2.s.remoteDir, TrustName, v1Trust).isOk
      let dV1 = runOnce(dExe, @["--session-dir", c2.s.dir], c2.dir, timeoutMs = 60_000)
      check dV1.code == 1 and "not a remote trust input" in (dV1.stdout & dV1.stderr)

  # The fixtures' keys, which only `free` releases.
  for p in [a, b, c3]:
    p.free()
