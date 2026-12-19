# Fresh request admission interval

The scheduling setting **并发间隔** is disabled by default. Its interval defaults
to 1000ms and accepts 1–60000ms. Settings are persisted before publishing; a failed
database write leaves the running policy unchanged.

Existing server-side session bindings bypass the interval. A client supplying a
new session ID alone does not create an exemption. New requests skip accounts whose
interval has not elapsed and continue selecting another eligible account. If all
eligible identities are in their interval, return immediately without waiting.
Health, quota, concurrency, warmup and same-thread execution rules still apply.

SIWC tracks the interval per registration, not per parent account. Existing
session/previous-response/parent-agent bindings bypass that registration's interval.
New admissions reserve a slot atomically at registration selection; an admission
race also fails immediately instead of creating a 30-second agent queue.
HTTP transport retries and WS handshakes/frames add no second pacing queue.

There are no interval timers, goroutines, FIFO queues or storage calls on admission.
Gates are allocated lazily per identity. Disabled checks allocate nothing. Existing
sessions neither consume nor extend the interval, and idle time earns no burst
credits. Changing the interval takes effect on the next selection; disabling then
re-enabling starts a fresh epoch. Clocks are local to each process and reset after
restart; they are not a distributed/global RPM limit.

Tests cover legacy/indexed/shadow selectors with lazy mode on/off, sticky bypass,
100 concurrent fresh requests across 16 accounts, per-registration selection,
fail-fast exhaustion, hot updates, HTTP/WS reuse and transport switching.
