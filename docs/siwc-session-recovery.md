# SIWC session recovery (503/409)

## Obsolete owner routes

Migration candidate selection accepts an enabled, model-compatible SIWC route
even when the old session used native Codex or BPS. SIWC does not inherit the old
owner's exact group cohort or require native OAuth's workspace ID. API-key scope,
account health/quota, model permissions, session authorization and ownership
generation checks still apply. The switch is committed atomically before use.

The database now accepts native/BPS -> SIWC and SIWC -> SIWC account transitions.
A cross-route switch requires a fresh outbound identity epoch. Migration does
not silently send SIWC state back to native/BPS. SIWC epochs partition local
identity mappings by local account ID; this partition is not an upstream header.
The input is preserved. Unresolved continuation handles or unsupported opaque
context still need a usable full replay; migration cannot invent missing input.

## Conversation admission

Explicit WS/auto conversations wait before acquiring an SIWC child execution
lease. Same-conversation waiters therefore do not consume the child's inference
concurrency or refresh its credentials while queued. Different conversations
remain independent. Heuristic prefix affinity retains overflow behavior, and
explicit HTTP mode retains its existing behavior.

Admission uses the existing connection-wait timeout and returns 409 if the
conversation remains occupied. It does not parallelize one stateful socket,
replay requests, or raise concurrency limits. Existing outer account scheduling
reservations and limits remain in force; not every capacity 503 is eliminated.

Per-conversation entries are removed after their final owner/waiter leaves.
Cancellation, timeout, EOF, body close and executor shutdown release admission.
Monitoring includes these waiters. Timeout diagnostics use
`lookup_source=conversation_admission` and retain the current connection holder's
audit when available; request bodies and raw identity values are not retained.

## WS liveness and progress

Wire silence remains limited to five minutes. Received Ping/Pong frames count
as wire activity, but do not extend the separate fifteen-minute data-frame
deadline. Each delivered data frame restarts that progress budget. A single
timer implements both checks; no extra timer or worker per received frame.
The guard runs while reading upstream, not while blocked writing downstream.
Long reasoning with no data for fifteen minutes will be interrupted. Active
generation with periodic data is not limited to fifteen minutes in total.

Tests use local mock servers and cover migration commit/rollback, old owner
deletion, preserved input and filters, admission cancellation/timeout/shutdown,
independent conversations, and heartbeat-only stalls releasing execution slots.
