package proxy

import (
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestUsageTimingRetainsPreparationOutsideAttempt(t *testing.T) {
	c := promptSessionLimitTestContext("")
	start := time.Now().Add(-time.Second)
	usageRequestDiagnosticState(c).StartedAt = start
	emitResponsesPhaseTimings(c, "gpt-6.1-sol", 1024, start, start.Add(10*time.Millisecond), start.Add(20*time.Millisecond), start.Add(30*time.Millisecond))
	input := &database.UsageLogInput{StatusCode: 200, DurationMs: 100, AttemptIndex: 1}
	populateUsageRequestDiagnostics(c, input)
	require.GreaterOrEqual(t, gjson.Get(input.RequestDiagnostics, "handler_elapsed_ms").Int(), int64(1000))
	require.GreaterOrEqual(t, gjson.Get(input.RequestDiagnostics, "outside_attempt_ms").Int(), int64(900))
	require.EqualValues(t, 10, gjson.Get(input.RequestDiagnostics, "preparation_timing.body_read_ms").Int())
	require.GreaterOrEqual(t, gjson.Get(input.RequestDiagnostics, "preparation_timing.schedule_ms").Int(), int64(970))
	require.Equal(t, 100, input.DurationMs, "existing attempt duration must retain its meaning")
}

func TestRequestLogIDsRedactsUnrecognizedValues(t *testing.T) {
	c := promptSessionLimitTestContext("")
	c.Request.Header.Set("X-Oneapi-Request-Id", "sk-do-not-copy-to-logs")
	_, forwarded := RequestLogIDs(c)
	require.NotEmpty(t, forwarded)
	require.NotContains(t, forwarded, "do-not-copy")
	const id = "202611170107307254906908268d9d6LyPe1vKC"
	c.Request.Header.Set("X-Oneapi-Request-Id", id)
	_, forwarded = RequestLogIDs(c)
	require.Equal(t, id, forwarded)
}
