## Writes lcn_local_store's `configuration-declaration.cbor` for Nix packaging.
## Usage: local_store_decl <output.cbor>

import std/os
import results
import ../logos_daemon/local_store/declaration

proc main() =
  if paramCount() != 1:
    quit("usage: local_store_decl <output.cbor>", 2)
  let bytes = localStoreDeclaration().valueOr:
    quit("localStoreDeclaration failed: " & error, 1)
  var text = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr text[0], unsafeAddr bytes[0], bytes.len)
  writeFile(paramStr(1), text)

main()
