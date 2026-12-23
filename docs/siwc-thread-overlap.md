# Native thread overlap and 409 admission

The account 61 incident at 2026-10-14 14:08:35 UTC had a live ordinary
Responses request holding the thread gate. A different request with 93 input
items arrived while the 90-item request was still streaming. The waiter reached
its 60-second admission deadline; the holder completed about three seconds later.
The bound agent had spare capacity. This case did not involve compaction.

## Change

For a native session-graph thread, a contended request may bypass the thread
gate if its envelope is demonstrably different and its input is self-contained:

- No explicit `previous_response_id`, conversation reference, item reference,
  or explicit compaction trigger.
- Function/custom tool outputs have matching preceding calls in that input.
- Inline built-in history (including `web_search_call`) and unknown item types
  do not by themselves block branching. This check identifies dependencies,
  not supported upstream schemas; items are sent unchanged and upstream remains
  responsible for validating them. Explicit references and orphan tool results
  still retain the serialized path.
- A matching supplied idempotency key or missing envelope hashes retains the
  serialized path. Equal edge hashes now trigger an on-demand SHA-256 comparison
  of the full envelopes; different middle content can branch. Equal full hashes
  remain serialized and are never used to fabricate/replay a response.

The socket pool atomically allocates an overflow connection if the original
connection is still active. Normal agent selection, authorization, concurrency
limits, pool limits and idle eviction remain in effect. This does not multiplex
two unfinished responses on one WebSocket. Account/cache affinity is preserved;
the branch sends its supplied history rather than inheriting the active socket's
latest response. An idle original socket can still use validated prefix reuse.

Both direct execution and the selected-account admission path support this
decision. The selected path passes a temporary reference to the original input.
While a native holder is active, its gate retains an immutable view for lazy
comparison, without copying history. The first digest or admission release drops
the view. No full hashing occurs for uncontended requests; the holder is hashed
at most once. Classification occurs only on contention after cheap checks.
The dependency scan borrows immutable bytes for the duration of the call,
collects relevant envelope/item fields in one pass at each level, and allocates
a tool-pair map only when calls occur. It does not copy the full history or
retain borrowed strings after returning. It still has linear scan cost; it is
not a constant-time check or an extra scan on every uncontended request.

## Validation

`TestSIWCNativeThreadFullInputOverlap` uses a local WebSocket upstream that keeps
emitting data for the first request. The queue timeout is shortened to one second
for the regression. Before the change, the second request reproduced
`session_connection_busy`; after the change it completes while the first is still
active. Tests cover the selected-account path, unchanged input/cache/agent,
separate sockets, cancellation isolation, and the connection pool limit.

Guard tests retain serial admission for explicit previous-response dependencies,
identical envelopes and orphan tool results. Existing thread isolation and
continuation tests remain relevant. No live credentials or RT refresh are used.

## Diagnostics and limits

The admission decision records `independent_full_input`. If an overflow socket
is allocated, its queue diagnostic has
`lookup_source: thread_full_input_branch` and `scope_kind: thread_overflow`.
These are administrator diagnostics, not public response fields.

`connection_queue.branch_decision` explains why a request did or did not branch.
`reason` identifies identical bodies, explicit previous-response/conversation
dependencies, unsupported identity/scope, same idempotency key, an orphan tool
output, or invalid input structure. `input_index` identifies a problematic top-level
item without logging its content. `body_comparison` distinguishes different edge
hashes, different full bodies, equal full bodies and unavailable comparisons;
full hashes are only present when an equal edge hash required that comparison.

The 2026-10-15 residual sample had a 10-second configured queue deadline, seven
representatives with equal edge hashes, and one different-input child request.
No sampled holder had canceled or observed a terminal event. This patch does not
evict live holders, change configured queue deadlines, or share partially emitted
streams between duplicate callers. Existing cancellation and inactivity cleanup
remain in force; changing a running deployment's 10-second setting to 60 seconds
requires updating that deployment's settings.

This addresses the reproduced over-serialization path, not every 409. Explicit
continuations, duplicate/ambiguous requests and real capacity constraints can
still wait or fail. Overlap can cost an extra handshake and full-history transfer;
it does not guarantee upstream prompt-cache hits. Local mock validation does not
prove the deployed upstream will accept every production payload; check the new
branch diagnostics and actual responses after deployment.

## Search-history follow-up (2026-10-15)

The account-8 usage export contains `web_search_call` history. The former
allowlist rejected this as `unknown_input_type`, reproduced locally. The export
does not include the exact failing waiter/holder bodies, so this establishes a
matching code defect, not proof that every grouped production 409 has that cause.
Local overlap tests now cover search history through direct and selected
admission, plus future inline item types, without removing history items.

Targeted tests passed (`siwc-overlap-search-20261015-tests.txt` in the workspace
reports directory). On a Ryzen 7 5800H with GOMAXPROCS=2, the synthetic dependency
scan benchmark measured about 1.00 ms for 1 MiB and 10.01 ms for 10 MiB, 336 B/op
and 2 allocations for its four-item input. The previous copying implementation
measured 1.54/15.73 ms and approximately 1/10 MiB allocated. These are local
microbenchmarks, not end-to-end throughput guarantees.

The mature-account fixtures now explicitly represent previously used grants;
separate first-use tests cover the pending warmup cap and persistent deadline.
The integrated pre-push validation on 2026-10-15 passed `go test ./... -count=1
-timeout 10m` and `go vet ./...`, including the overlap and warmup regressions.
