# Gateway summary compaction

Explicit compaction on the SIWC route uses one ordinary summary request, with
tools disabled and low reasoning effort. It removes the automatic
`context_management` control and the direct `compaction_trigger`. Ordinary
inference and other upstream compaction implementations are unchanged.

This replaces an observed failure mode: automatic compaction could produce
multiple completed compaction items, or stall for several minutes on image-heavy
history. Increasing the timeout did not resolve it. Do not restore the automatic
mode or publish preliminary compaction items as a shortcut.

The request retains history, images and historical tool results. Only an actual
successful upstream terminal response with a nonempty text summary may create a
checkpoint. The public stream emits one compaction added/done pair and one
completed response, retaining the actual upstream usage. Failed, incomplete,
refused, canceled or malformed results do not replace history.

`c2c:v1:` is a gateway-owned AES-GCM envelope, not a native upstream ciphertext.
Its dedicated key is derived from the random master in `codex_turn_state_secret`;
the authenticated data includes the API credential/verified-user scope. Restore
happens before native upstream affinity resolution, so gateway checkpoints can
move between eligible accounts. Native opaque checkpoints keep their existing
affinity rules. Response-ID history caches retain the restored summary, and a
projected WS response cannot reuse its unprojected upstream previous-response ID.
When a request includes an authenticated gateway checkpoint, its explicit replay
replaces the preceding context: an accompanying `previous_response_id` is removed
before routing. All supplied messages and tool items are preserved. This avoids
depending on an expired old response cache, duplicating ancestry, or pinning the
checkpoint to its previous account. A request carrying only a response ID still
requires its owner-scoped history cache; it cannot recover missing context from
an ID alone.

All serving instances must run this version and share the database/master key.
Back up that database with normal service backups. Restart, log cleanup and
administrator password changes do not invalidate checkpoints. Rolling back to
an older server does not add support for this envelope. Restoring a checkpoint
does not need a database lookup or an additional model request. Ordinary turns
reuse the existing ingress compaction flag and add no body scan or allocation.

Validation includes HTTP/SSE/WS, the standalone compact endpoint, continuation
by history or response ID, changed credentials, cancellation, tampering, verified
NewAPI user isolation, database reopen and shared-key handles. The opt-in
`TestGatewayCompactionCLILiveServer` exposes a loopback-only test handler for a
real CLI and forwards synthetic model traffic to an explicitly configured test
gateway. It takes credentials only from environment variables, does not change
the user's CLI configuration, and must never be enabled in production.
