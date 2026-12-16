## The bounds core leaves unscaled, scaled for logosd's test sessions as the
## suites' other bounds are (`Slow`).
##
## - [G951] A route's Hello waits core's 10 s unless `transport.hello_timeout_ms`
##   says otherwise. Under a sanitizer on a loaded host a route's Hello went past
##   it: in test_ui_bridge's live case (daemon CI, 2026-12-11), and in
##   test_logosd's G289 case, whose `logosctl call` answered TRANSPORT_ERROR "the
##   Hello exchange failed or timed out".
## - A Capability Authority evaluation waits core's 5 s
##   (`DefaultEvaluationDeadline`) unless the policy's `evaluation_deadline_ms`
##   says otherwise. One that does not finish in time fails, and the request is
##   answered NOT_AUTHORISED as a deny would be (TL-04). Under TSan, on one CPU
##   beside busy loops, the first evaluations after a restarted logosd bound its
##   authority went past it. Core's own suites raise it too (test_hosted and
##   test_host_authority 60 s, test_host_orchestrator 10 s).
##
## Every suite whose sessions open routes to a Module Host's provider, or from
## `lcn_call`, sets them here. `support/lcncall_live` keeps its own, longer Hello
## bound (`HelloMs`).

import results
import logos_core/testing/slowdown
import ../../logos_daemon/daemon_config_types

const
  HelloBoundMs* = 10_000 * Slow ## core's 10 s Hello, scaled
  EvaluationDeadlineMs* = 5_000 * Slow
    ## core's 5 s evaluation deadline, scaled; at most 60 000 ms and below the
    ## 120 s startup deadline, as the host configuration requires
static:
  doAssert EvaluationDeadlineMs <= 60_000 and EvaluationDeadlineMs < 120_000

proc withTestBounds*(dc: var LcnDaemonConfig) =
  ## `transport.hello_timeout_ms` is `HelloBoundMs`, the rest of `transport` as it
  ## is; under a capability-authority policy, `evaluation_deadline_ms` is
  ## `EvaluationDeadlineMs`. Call it after the policy's kind is chosen: a policy
  ## replaced afterwards has core's 5 s again.
  var t = dc.transport.get(LcnAppTransport())
  t.hello_timeout_ms = Opt.some(uint32(HelloBoundMs))
  dc.transport = Opt.some(t)
  if dc.policy.kind == LcnDcPolicyKind.Capability_authority:
    dc.policy.arm_Capability_authority.evaluation_deadline_ms =
      Opt.some(uint32(EvaluationDeadlineMs))
