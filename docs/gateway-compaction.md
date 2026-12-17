# SW native Responses compaction

An ordinary SW Responses request preserves the caller's `context_management` rules. An explicit downstream compact request or a direct `compaction_trigger` requests server-side compaction on the same SW account's regular Responses endpoint. The adapter removes direct trigger items and normalizes the trigger threshold. The upstream signs the encrypted checkpoint. The gateway retains the complete item, including its original ID and extension fields.

## Trigger threshold

Use **Settings → Codex → Transport → SIWC compaction trigger threshold**.
The single settings field `siwc_compaction_fallback_tokens` accepts integers
from 1,000 to 2,147,483,647. The default and cleared value on this branch
are 1,000, preserving the previous trigger on existing installations.

For explicit compaction, a valid caller-specified `compact_threshold` of at
least 1,000 takes precedence. If the rule or value is absent, null or blank,
the first HTTP or WebSocket request uses the setting directly. A setting
change applies to the next explicit operation. A replay or transport fallback
within that operation uses the same snapshot. Invalid explicit values and
duplicate rules are rejected. The setting controls when to trigger compaction.
The upstream service decides how much history to retain.

Diagnostics under `upstream.siwc.adaptation` record `compact_threshold` and
`compact_threshold_source` (`client` or `fallback_setting`). No previous-turn
percentage or additional usage-measurement request is involved.

## Isolated acknowledgement and recovery

SW can continue inference after it produces a checkpoint. For an explicit
maintenance turn only, the gateway selects low reasoning effort, appends
a temporary instruction and forces a request-local function with an empty
argument schema. Hosted search is omitted from the root tools on this turn.
Historical input and the caller's declarations remain available for replay.
The gateway never executes the acknowledgement. It recognizes only a completed
call with the matching private name, a call ID and empty arguments. The
private function, instructions, arguments and response echoes are excluded
from public events and cached history.

Two narrowly scoped recoveries stay on the same account, authorization and
admission. Both require verified complete history and no business activity.
A refused, canceled, ambiguous or interrupted operation cannot qualify.

- A successful upstream terminal containing the private acknowledgement
  without a checkpoint and a verified input count above 1,000 allows one
  correction to 1,000. This applies only when the configured value is higher.
  A client threshold is preserved. A request already at 1,000 does not
  repeat after a missing checkpoint.
- A confirmed `response.incomplete` with `max_messages` after a checkpoint
  and transient reasoning allows one fresh maintenance request with the
  original input and only the acknowledgement instruction. It preserves
  client thresholds and uses 1,000 for gateway thresholds. It can follow
  the first correction and can never trigger another retry. The incomplete
  checkpoint is discarded.

An internal retry does not start a second public response. Only a new
successful result is installed, with its own upstream usage. The provider
may meter internal attempts. The gateway records failed work separately.
Look for `compaction_control=forced_ack_v2` and `compact_threshold_source`
under `upstream.siwc.adaptation`. During recovery, the source may change to
`ack_floor` or `message_limit_floor`. The `upstream.compaction_result` object
tracks checkpoint timing, the number of protected tail items, recovery
usage and whether message-limit recovery was used.

## Checkpoint delivery

One maintenance response can contain multiple checkpoints. The gateway reconciles completed items and the terminal output by index, and publishes exactly one added/done pair for the last valid checkpoint after a successful terminal response. Usage remains the actual upstream usage. A missing item, conflicting index, interrupted stream, refusal, or unsafe tail prevents history replacement. Short explicit requests that do not cross the threshold can return `siwc_compaction_missing`. An ordinary turn without a checkpoint remains successful.

A client can send the checkpoint item and new messages in a different session, or continue using its verified, owner-scoped response history. The last checkpoint and the following business items form the replay suffix. Explicitly projected responses cannot reuse the upstream socket's unprojected previous-response state. The encrypted-input setting preserves upstream item-local IDs and ciphertext when switching accounts or registrations, while request authentication and transport ownership use the selected account. Upstream acceptance depends on the target model and authorization.

If the checkpoint is followed by completed assistant text or paired tool
calls and results, sever retains the complete suffix in an owner-bound
`c2c:window1:` envelope. The existing limits of 128 tail items and 1 MiB
apply. The checkpoint and suffix must resume under the original verified
account and grant. The same checks apply after recovery. A caller using
the response ID receives the same history as a caller returning the
encrypted item.

When a subsequent WebSocket request declares hosted search, the gateway
can reopen the upstream socket under the original lease before sending
the restored history and original search options. This transition is
recorded as `post_compaction_search`. Existing HTTP affinity and search-first
HTTP selection are preserved. The gateway never retires the only live
prefix to perform this transition. Text-only turns can still reuse the
previous socket.

## Reading historical gateway checkpoints

Previously deployed versions issued `c2c:v1:` AES-GCM envelopes containing a text summary. Continue to supply the original envelope in `input`. The gateway validates caller scope and opens it using the dedicated key derived from `codex_turn_state_secret`. All serving instances need the original shared database/master key. A verified explicit legacy checkpoint supersedes an accompanying old response handle. Official opaque compaction values are consumed by the upstream. New SW compaction does not seal local summaries.

HTTP, SSE, downstream WS and Codex CLI use the same explicit checkpoint contract. Use real upstream usage, replay quality, terminal latency and cancellation measurements when comparing large tool or image histories. A successful checkpoint alone does not establish a reduction in billed tokens.
