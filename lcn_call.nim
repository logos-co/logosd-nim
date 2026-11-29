## liblcn_call: the CLI module's library (Tier 5 step N-2; DECISIONS G343).
## Built `--app:lib`; logosd composes it as the `hosted_dynamic` instance
## `lcn_call`, and the Module Host loads it. docs/DAEMON.md §7a.

import ./logos_daemon/cli/server
