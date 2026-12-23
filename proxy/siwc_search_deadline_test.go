package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCSearchProgressBudget(t *testing.T) {
	for _, scenario := range []struct {
		kind     string
		status   int
		deadline string
	}{
		{"progress", 200, ""},
		{"heartbeats", 504, "first_content"},
		{"empty-delta", 504, "first_content"},
		{"stalled", 504, "idle"},
		{"wall", 504, "total"},
		{"parent", 504, ""},
		{"broken", 598, ""},
	} {
		t.Run(scenario.kind, func(t *testing.T) {
			h, e, a, _ := siwcTestHandler(t)
			e.searchLimits = siwcSearchLimits{first: 450 * time.Millisecond, idle: 300 * time.Millisecond, total: 1200 * time.Millisecond}
			var count atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				count.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				r.Body.Close()
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_search\"}}\n\n")
				for i := 0; i < 30; i++ {
					ev := `{"type":"response.output_text.delta","delta":"searching"}`
					switch scenario.kind {
					case "progress":
						if i == 6 {
							fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_search\",\"status\":\"completed\",\"output\":%s,\"usage\":{\"input_tokens\":12,\"output_tokens\":3}}}\n\n", siwcSearchTestOutput)
							return
						}
					case "heartbeats":
						ev = `{"type":"ping"}`
					case "empty-delta":
						ev = `{"type":"response.output_text.delta","delta":""}`
					case "stalled":
						if i > 0 {
							ev = `{"type":"response.in_progress","response":{"id":"resp_search"}}`
						}
					case "broken":
						return
					}
					fmt.Fprintf(w, "data: %s\n\n", ev)
					w.(http.Flusher).Flush()
					select {
					case <-r.Context().Done():
						return
					case <-time.After(90 * time.Millisecond):
					}
				}
			}))
			defer server.Close()
			e.endpoint = server.URL
			e.client = func(string) (*http.Client, error) { return server.Client(), nil }
			c, w := siwcSearchTestContext(siwcSearchTestBody)
			if scenario.kind == "parent" {
				ctx, cancel := context.WithTimeout(c.Request.Context(), 150*time.Millisecond)
				defer cancel()
				c.Request = c.Request.WithContext(ctx)
			}
			start := time.Now()
			h.CodexAlphaSearchHandler(c)
			elapsed := time.Since(start)
			require.Equal(t, scenario.status, w.Code, w.Body.String())
			require.EqualValues(t, 1, count.Load())
			require.Zero(t, a.ActiveRequests)
			require.Less(t, elapsed, 2200*time.Millisecond)
			trace := snapshotUpstreamTrace(c.Request.Context()).Transport
			require.NotNil(t, trace)
			require.NotNil(t, trace.SIWC)
			progress := trace.SIWC.SearchProgress
			require.NotNil(t, progress)
			require.Equal(t, scenario.deadline, progress.Deadline)
			if w.Code == 504 {
				require.Equal(t, "false", w.Header().Get("X-Should-Retry"))
				require.NotContains(t, w.Body.String(), "searching")
			}
			switch scenario.kind {
			case "progress":
				require.Contains(t, w.Body.String(), "https://openai.com/")
				require.Greater(t, elapsed, e.searchLimits.first)
				require.NotNil(t, progress.TerminalMS)
				require.NotNil(t, progress.FirstMS)
				require.Greater(t, *progress.LastMS, *progress.FirstMS)
			case "heartbeats", "empty-delta":
				require.Nil(t, progress.FirstMS)
			case "wall":
				require.GreaterOrEqual(t, elapsed, e.searchLimits.total)
			case "stalled":
				require.NotNil(t, progress.FirstMS)
			case "parent":
				require.Less(t, elapsed, e.searchLimits.first)
			}
		})
	}
}

func TestSIWCSearchCancellationAndDeadlineRaces(t *testing.T) {
	cfg := (siwcSearchLimits{}).defaults()
	require.Equal(t, 2*time.Minute, cfg.first)
	require.Equal(t, 2*time.Minute, cfg.idle)
	require.Equal(t, 5*time.Minute, cfg.total)
	for range 50 {
		parent, cancel := context.WithCancel(t.Context())
		ctx, clock := newSIWCSearchDeadline(parent, siwcSearchLimits{first: time.Second, idle: time.Second, total: 2 * time.Second})
		done := make(chan struct{})
		go func() {
			for i := 0; i < 20; i++ {
				clock.observe("response.web_search_call.searching", []byte(`{"item_id":"ws"}`))
			}
			close(done)
		}()
		cancel()
		clock.finish(ctx)
		clock.cancel(nil)
		<-done
		require.ErrorIs(t, context.Cause(ctx), context.Canceled)
	}
}
