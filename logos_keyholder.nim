## `logos_keyholder`: the key holder of logosd's `remote.signing = "key-holder"`
## (Tier 5 step 5-7a-1; DECISIONS G410). logosd starts it; run any other way
## it exits 2.

import logos_core/coredumps
import ./logos_daemon/keyholder

guardCoreDumps("logos_keyholder") # [G795] before the key; it has no switch
runKeyHolder()
