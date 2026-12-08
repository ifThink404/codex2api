package proxy

import (
	"net/http"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSafetyBufferingLifecycleTopLevelBoolean(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"type":"response.completed","response":{},"safety_buffering":false}`, "false"},
		{`{"type":"response.completed","response":{},"safety_buffering":true}`, "true"},
		{`{"type":"response.completed","response":{"safety_buffering":false,"output":[{"text":"safety_buffering:false"}]}}`, "missing"},
		{`{"type":"response.completed","response":{},"safety_buffering":"false"}`, "invalid"},
		{`{"type":"response.completed","response":{},"safety_buffering":null}`, "invalid"},
		{`{"type":"response.created","response":{},"safety_buffering":false}`, "false"},
		{`{"type":"response.in_progress","response":{},"safety_buffering":false}`, "false"},
		{`{"type":"response.output_text.delta","delta":"safety_buffering:false"}`, ""},
	} {
		t.Run(tc.body, func(t *testing.T) {
			c, _, h := upstreamErrorDiagnosticTestContext(t)
			attachUpstreamTrace(c, h.store)
			account := &auth.Account{DBID: 17}
			beginUpstreamTrace(c.Request.Context(), account, "", true)
			observer := UpstreamTransportObserver(c.Request.Context())
			observer.ResponseHeaders(101, http.Header{"Safety-Buffering": {"false"}}, true)
			observer.Event([]byte(tc.body))
			input := &database.UsageLogInput{AccountID: 17}
			populateUpstreamTrace(c, input)
			require.Equal(t, tc.want, input.SafetyBufferingStatus)
			input = &database.UsageLogInput{AccountID: 17}
			snapshotUpstreamTrace(c.Request.Context()).apply(input)
			require.Equal(t, tc.want, input.SafetyBufferingStatus)
			beginUpstreamTrace(c.Request.Context(), account, "", false)
			observer.Event([]byte(`{"type":"response.completed","safety_buffering":false}`))
			require.Empty(t, snapshotUpstreamTrace(c.Request.Context()).Transport.SafetyBufferingStatus, "late frames must not contaminate the next attempt")
		})
	}
}

func TestSafetyBufferingCreatedSurvivesMissingLaterFields(t *testing.T) {
	c, _, h := upstreamErrorDiagnosticTestContext(t)
	attachUpstreamTrace(c, h.store)
	beginUpstreamTrace(c.Request.Context(), &auth.Account{DBID: 17}, "", false)
	observer := UpstreamTransportObserver(c.Request.Context())
	observer.event("response.created", []byte(`{"response":{},"safety_buffering":false}`))
	observer.Event([]byte(`{"type":"response.in_progress","response":{}}`))
	observer.Event([]byte(`{"type":"response.completed","response":{"safety_buffering":true}}`))
	input := &database.UsageLogInput{AccountID: 17}
	populateUpstreamTrace(c, input)
	require.Equal(t, "false", input.SafetyBufferingStatus)
	observer.Event([]byte(`{"type":"response.completed","response":{},"safety_buffering":true}`))
	input = &database.UsageLogInput{AccountID: 17}
	populateUpstreamTrace(c, input)
	require.Equal(t, "true", input.SafetyBufferingStatus, "an explicit later value remains authoritative")
}
