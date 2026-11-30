## INTERFACE §3.8: the daemon's own formats survive the reverse mapping. S -> C -> S′ over logosd's
## configuration, trust, evidence store and control socket formats and the CLI's, the seven that
## test_rmap_system.nim held until stepW2-X-plan §4 X0.3. The round trip is that suite's, copied:
## the daemon reads no core test file.

import std/sequtils
import unittest2
import logos_sdk_common/iface/[accept, cinput, cmap, rmap]
import logos_sdk_common/hash/hashinput
from ./support/genfixtures_daemon import
  cliPrimary, ctlPrimary, daemonConfigDocument, evstorePrimary, lcnCallPrimary,
  logosctlPrimary, trustPrimary

const deviceTarget = defined(android) or defined(ios)
  ## The contracts are read from the source tree, which a device does not have.

func roots(r: Reconstruction): seq[Digest] =
  if r.primary.isSome:
    result.add(r.primary.get.contract.root)
  for d in r.interfaces:
    result.add(d.contract.root)
  for d in r.supporting:
    result.add(d.contract.root)

proc roundTrip(
    primary: string,
    ifaces: openArray[string] = [],
    supp: openArray[string] = [],
    system = false,
): bool =
  ## [SPEC INTERFACE §3.8] S -> C -> S′: the same roots and binding, and `H′`
  ## equal to the header S generated.
  let s = acceptContractSet(primary, ifaces, supp, AcceptOptions(system: system))
  if s.isErr:
    checkpoint s.error
    return false
  let cs = s.get.cSchemaSet
  let h = contractHeader(cs).get
  var o = RmapOptions(system: system)
  # [SPEC INTERFACE §3.2 l.2245] The subject is input: S's module, else its
  # primary document's namespace.
  if cs.module.isSome:
    o.module = cs.module.get
  else:
    o.subject = s.get.primary.model.namespace
  let r = reconstruct(@[HeaderSource(name: "h.h", text: h)], o)
  if r.isErr:
    checkpoint $r.error
    checkpoint h
    return false
  let want =
    @[s.get.primary.root] & s.get.interfaces.mapIt(it.root) &
    s.get.supporting.mapIt(it.root)
  result = r.get.roots == want and r.get.module == cs.module and r.get.header == h
  if not result:
    checkpoint "H:\n" & h & "\nH′:\n" & r.get.header

suite "daemon.c-reverse: round trips of the daemon's formats (INTERFACE §3.8; G158)":
  test "T7.1 [IFC-0356] [IFC-0357] [IFC-0368] [IFC-0381] [IFC-0389] [IFC-0393] [IMPL-DECISION G158] S -> C -> S′ over the daemon's configuration, trust, evidence store, control socket and launcher formats":
    when deviceTarget:
      skip()
    else:
      for (name, primary) in [
        ("daemon configuration", daemonConfigDocument()),
        ("trust", readFile(trustPrimary)),
        ("evidence store", readFile(evstorePrimary)),
        ("ctl", readFile(ctlPrimary)),
        ("logosctl", readFile(logosctlPrimary)),
        ("cli", readFile(cliPrimary)),
        ("lcn-call", readFile(lcnCallPrimary)),
      ]:
        checkpoint name
        check roundTrip(primary)
