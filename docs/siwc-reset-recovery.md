# SIWC reset-credit recovery and warmup

New Codex and SIWC accounts default to `skip_warm_tier=false`. Explicit import
values and existing account settings remain unchanged. The account health-tier
switch is separate from SIWC recovery warmup: transient 403 recovery caps only
the affected child when its own five-minute success rate, including that failure,
is below 75%. Account-wide quota recovery caps every child independently.
Both use the existing warmup concurrency/duration settings (defaults 3 / 30
minutes). A child's first admission after recovery starts its own timer. The
warmup cap does not demote selection priority or exceed a lower original limit.
Setting `skip_warm_tier=true` cannot bypass recovery warmup. Natural cooldown
expiry, confirmed reset recovery and manual usage-cooldown clearing arm warmup.
Both the single-account Reset Status button and batch Reset Status endpoint rearm
every child, even when the account is healthy. They leave the timer pending until
the next admission; clearing the usage cache does not remove child warmup.

New authorizations also begin pending warmup. First admission starts the same
configured duration and uses the same per-child concurrency cap. Importing,
listing, and credential refresh do not start the clock. Each child's lifecycle
is persisted separately from usage logs and editable settings: clearing logs,
reloads and service restarts cannot erase usage history or extend the deadline.
An elapsed deadline remains elapsed after restart. Lifecycle writes happen only
when arming or starting warmup, not on ordinary request completions.

Re-enabling a disabled parent arms all its children; re-enabling one child arms
only that child. Single and batch parent edits save pending warmup in the same
transaction as the enabled flag, so unloaded accounts and restarts cannot skip
it. Runtime enable and dispatch reconciliation apply the cap before opening the
parent gate. Repeated enable requests preserve the current timer, and parent
edits never enable an individually disabled child. Existing streams can finish;
the configured warmup cap applies to new admissions, with each timer starting
on that child's next admission.

Restoring a persisted account cooldown at startup or during a scheduler outbox
reload is a read of an existing restriction, not another rejection. It restores
the cooldown without rearming children, changing their warmup revision, or
resetting an active deadline. Only a new runtime recovery transition may arm
warmup; the existing cooldown remains enforced.

The five-minute success counters are process-local and reset on restart. This
does not imply first use and does not itself arm warmup. Under the existing 403
rule, a new eligible 403 with no completed samples is 0 successes out of 1 request
and can still arm that child. Established parents with 9 or 30 children retain
their saved first-use lifecycle and full child capacity when no new failure occurs.

Old authorizations are migrated as having unknown prior usage, not as never used.
No inference is made from empty logs or zero request counters. Consequently an
upgrade does not put the existing pool into first-use warmup; administrators can
explicitly reset status to rearm it. New children added to an existing parent
start independently and do not rearm their siblings.

A native quota query alone cannot immediately release an app-specific
`siwc_usage_limit`. A rejection uses an explicit upstream reset or the latest
reset among exhausted quota windows as before. If neither provides a deadline,
the nearest future reset among valid 5-hour and 7-day observations is used even
when both percentages are below 100%. For example, a 99% short window resetting
in one hour and a 15% weekly window resetting in several days resume at the
short-window boundary through the existing cooldown expiry path.

Ordinary quota refreshes keep an established fallback deadline stable instead of
moving it to the next rolling window. They can also fill a legacy unknown
deadline with a newly observed boundary. An exhausted window with no known reset
retains the existing protection; missing, invalid and expired boundaries do not
invent a deadline. The change adds no probes or background requests and only
compares the two stored windows when processing rejection/refresh state.

Manual and automatic reset-card consumption now share this recovery sequence:

1. Capture the SIWC rejection generation before sending consume.
2. Require a successful consume response with `windows_reset > 0`.
3. Retain that confirmation while refreshing quota.
4. Require fresh valid quota windows, all below 100%, and no newer rejection.
5. Clear the old runtime, cache and database cooldown and update scheduling.

New upstream requests returning rejections advance the generation even if their timestamps or reset
deadlines are identical. They invalidate pending recovery. Authentication,
eligibility, banned-account states and other cooldown reasons are not cleared.

`usage_refreshed` means a fresh quota snapshot was obtained, not just that the
probe returned. Failed, skipped or empty probes report false. The UI distinguishes
successful card consumption from unconfirmed quota and does not suggest consuming
another card. Cooldown-release logs are emitted only when a state was cleared.

A confirmed reset still pending after the first query gets one follow-up query
after one second (two attempts total, sharing the existing 30-second deadline).
This also covers an immediate successful query that still returns old exhausted
quota. It never consumes another card. New rejection evidence or a disabled/auth
failure state stops follow-up probes. If both queries cannot confirm recovery,
a later successful WHAM refresh can finish recovery
in the same process. Pending reset evidence is runtime-only: restarting before
confirmation loses it and deliberately retains the SIWC pause. A successful
manual SIWC connection test can then establish availability; do not consume a
second card just to clear local state. Once recovery completes, the database
cooldown is cleared and does not return on restart.

Regression coverage includes known/unknown deadlines, stale/missing/exhausted
windows, failed consume/probe, later refresh, new rejections, persistence/cache
cleanup, resumed admission and 403 warmup with import skipping enabled. Tests use
local substitutes and do not consume real reset cards or refresh credentials.

## Intermittent recovery regression

The executor and gateway can observe the same upstream quota failure. Previously,
each observation advanced the rejection generation. A reset completed between the
two could therefore be invalidated or the recovered account paused again. A
per-lease atomic marker now applies that failure only once. A different request's
rejection still advances the generation. HTTP, SSE and WS preserve the lease
through response handling; app-specific stream quota errors do not lose their
lease when native quota headers are discarded.

Local regression tests failed before the change for duplicate failure handling,
old quota on the first query and a transient first query error. They cover both
automatic consume sources (`auto`, `auto_7d`), one card consumption with two quota
queries, actual mock HTTP/SSE/WS responses, newer failure preservation, and each
child's warmup cap/timer. These reproduce possible causes of intermittent recovery;
without the affected account's event trace they do not identify which happened in
production. Quota that remains exhausted or a genuinely new upstream rejection
continues to pause the account.
