## The contract files of the builder suites (`test_ctl_builders`,
## `test_ctl_options`): an interface, a module that implements it, a document the
## module extends it with, a configuration, the `.lcnbd` of all four, and two
## files in place of module libraries.

import std/[os, strutils, tempfiles]
import results
import logos_sdk_common/base/hex
import logos_sdk_common/codegen/describe
import logos_sdk_common/iface/accept

const
  IfaceCddl* = """
_interface = "acme.iface"

acme.iface.ping_request = {}
acme.iface.ping_response = { ok: bool }
acme.iface.pinged_event = { seq: uint64 }
"""

  ConfigCddl* = """
acme_mod.files_cfg = {
  ? import_roots: [* tstr .size (1..256)],
  ? export_roots: [* tstr .size (1..256)],
}

acme_mod.configuration = {
  log_level: "debug" / "info" / "warn",
  port: uint16,
  ? files: acme_mod.files_cfg,
}
"""

proc makePrimaryCddl(ifaceRootHex: string): string =
  """
_module = "acme_mod"
_implements = [h'""" & ifaceRootHex & """']

acme_mod.balance_request = { account: tstr .size (1..64) }
acme_mod.balance_response = { amount: uint64 }
acme_mod.info_request = {}
acme_mod.info_response = { height: uint64 }
acme_mod.transfer_request = { to: tstr .size (1..64), amount: uint64 }
acme_mod.transfer_response = { tx_id: tstr .size (1..128) }
acme_mod.block_added_event = { height: uint64 }
"""

proc makeExtendsCddl(ifaceRootHex: string): string =
  """
_module = "acme_mod"
_implements = [h'""" & ifaceRootHex & """']

acme_mod.balance_request = { account: tstr .size (1..64) }
acme_mod.balance_response = { amount: uint64 }
acme_mod.info_request = {}
acme_mod.info_response = { height: uint64 }
"""

proc writeTextFile*(path, text: string) =
  writeFile(path, text)

proc writeRawFile*(path: string, bytes: openArray[byte]) =
  var s = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr s[0], unsafeAddr bytes[0], bytes.len)
  writeFile(path, s)

proc makeTestFixtureDir*(): string =
  let dir = createTempDir("lcn-ctl-builders-", "")
  let ifacePath = dir / "iface.cddl"
  writeTextFile(ifacePath, IfaceCddl)
  let ifaceSet = acceptContractSet(IfaceCddl, [], [], AcceptOptions(byOwnName: true))
    .expect("iface accept")
  let ifaceRootHex = toHex(ifaceSet.primary.root).toLowerAscii
  let primarySrc = makePrimaryCddl(ifaceRootHex)
  let extendsSrc = makeExtendsCddl(ifaceRootHex)
  writeTextFile(dir / "primary.cddl", primarySrc)
  writeTextFile(dir / "extends.cddl", extendsSrc)
  writeTextFile(dir / "config.cddl", ConfigCddl)

  # Build a real .lcnbd containing primary + implements + extends + configuration!
  let binding = acceptBinding(
      "acme_mod",
      Opt.some(primarySrc),
      @[IfaceCddl],
      @[],
      AcceptOptions(byOwnName: true),
      @[extendsSrc],
    )
    .expect("acceptBinding")
  let cfgSet = acceptContractSet(ConfigCddl, [], [], AcceptOptions()).expect("cfgSet")
  let desc = Described(
    primary: binding.primary,
    interfaces: binding.interfaces,
    supporting: binding.supporting,
    extends: binding.extends,
    module: Opt.some("acme_mod"),
    configuration: Opt.some(
      DescribedConfiguration(set: cfgSet, root: "acme_mod.configuration", live: true)
    ),
  )
  let lcnbdBytes = describe(desc).expect("describe .lcnbd")
  writeRawFile(dir / "acme_mod.lcnbd", lcnbdBytes)

  # Fake module shared library (valid non-empty file for in-process BLAKE3 hashing)
  writeTextFile(dir / "libacme_mod.so", "fake-acme-module-library-bytes-v1")
  writeTextFile(dir / "libstorage_mod.so", "fake-storage-module-library-bytes-v1")
  dir
