## [G951] The route Hello's bound in logosd's test sessions. Core's Hello waits
## an unscaled 10 s unless `transport.hello_timeout_ms` says otherwise, and under
## a sanitizer on a loaded host a route's Hello went past it: test_ui_bridge's
## live case (daemon CI, 2026-12-11), and test_logosd's G289 case, whose
## `logosctl call` answered TRANSPORT_ERROR "the Hello exchange failed or timed
## out". Every suite whose sessions open routes to a Module Host's provider, or
## from `lcn_call`, sets it here. `support/lcncall_live` keeps its own, longer
## bound (`HelloMs`).

import results
import logos_core/testing/slowdown
import ../../logos_daemon/daemon_config_types

const HelloBoundMs* = 10_000 * Slow
  ## core's 10 s, scaled as the suites' other bounds are

proc withHelloBound*(dc: var LcnDaemonConfig) =
  ## `transport.hello_timeout_ms` is `HelloBoundMs`; the rest of `transport`
  ## stays as it is.
  var t = dc.transport.get(LcnAppTransport())
  t.hello_timeout_ms = Opt.some(uint32(HelloBoundMs))
  dc.transport = Opt.some(t)
