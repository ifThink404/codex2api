package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCAlphaSearchDeadline(t *testing.T) {
	for _, tc := range []struct {
		name        string
		parent, max time.Duration
	}{
		{"normal", 0, 5 * time.Minute},
		{"shorter_parent", 40 * time.Second, 40 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, a, m := siwcTestHandler(t)
			m.output = json.RawMessage(siwcSearchTestOutput)
			c, w := siwcSearchTestContext(siwcSearchTestBody)
			if tc.parent > 0 {
				ctx, cancel := context.WithTimeout(c.Request.Context(), tc.parent)
				defer cancel()
				c.Request = c.Request.WithContext(ctx)
			}
			credentials := e.credentials
			var remaining time.Duration
			e.credentials = func(ctx context.Context, a *auth.Account, token string) (*auth.SIWCCredentials, int64, error) {
				deadline, _ := ctx.Deadline()
				remaining = time.Until(deadline)
				return credentials(ctx, a, token)
			}
			h.serveSIWCAlphaSearch(c, a, []byte(siwcSearchTestBody), requestSessionIdentity{})
			require.Equal(t, 200, w.Code, w.Body.String())
			require.LessOrEqual(t, remaining, tc.max)
			require.Greater(t, remaining, tc.max-5*time.Second)
			require.Len(t, m.snapshot(), 1)
			require.NoError(t, c.Request.Context().Err())
		})
	}
}

func TestSIWCAlphaSearchDeadlineStopsStalledHTTP(t *testing.T) {
	for _, stage := range []string{"headers", "events", "continuous_progress"} {
		t.Run(stage, func(t *testing.T) {
			h, e, a, _ := siwcTestHandler(t)
			a.SIWCTransport = "http"
			var hits atomic.Int32
			released := make(chan struct{}, 1)
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				if stage == "events" {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"r\"}}\n\n")
					w.(http.Flusher).Flush()
				}
				if stage == "continuous_progress" {
					w.Header().Set("Content-Type", "text/event-stream")
					ticker := time.NewTicker(25 * time.Millisecond)
					defer ticker.Stop()
					for range 80 {
						select {
						case <-r.Context().Done():
							released <- struct{}{}
							return
						case <-ticker.C:
							_, _ = io.WriteString(w, "data: {\"type\":\"response.web_search_call.searching\",\"item_id\":\"ws\"}\n\n")
							w.(http.Flusher).Flush()
						}
					}
					return
				}
				select {
				case <-r.Context().Done():
					released <- struct{}{}
				case <-time.After(3 * time.Second):
				}
			}))
			defer peer.Close()
			e.client = func(string) (*http.Client, error) { return peer.Client(), nil }
			e.endpoint = peer.URL
			if stage == "continuous_progress" {
				e.streamDataTimeout = 300 * time.Millisecond
			} else {
				e.streamIdleTimeout = 300 * time.Millisecond
			}
			c, w := siwcSearchTestContext(siwcSearchTestBody)
			start := time.Now()
			h.CodexAlphaSearchHandler(c)
			require.Less(t, time.Since(start), 1500*time.Millisecond)
			require.NoError(t, c.Request.Context().Err())
			require.Equal(t, http.StatusGatewayTimeout, w.Code, w.Body.String())
			require.Equal(t, "upstream_search_timeout", gjson.GetBytes(w.Body.Bytes(), "error.code").Str)
			require.Equal(t, "false", w.Header().Get("X-Should-Retry"))
			trace := snapshotUpstreamTrace(c.Request.Context()).Transport
			require.NotNil(t, trace)
			require.NotNil(t, trace.SIWC)
			require.NotNil(t, trace.SIWC.SearchProgress)
			require.Equal(t, "transport", trace.SIWC.SearchProgress.Deadline)
			require.EqualValues(t, 1, hits.Load())
			require.Zero(t, a.ActiveRequests)
			select {
			case <-released:
			case <-time.After(time.Second):
				t.Fatal("search did not release the upstream exchange")
			}
		})
	}
}

func TestSIWCAlphaSearchDeadlineOutcome(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
	}{
		{"search_deadline", http.StatusGatewayTimeout}, {"client_left", 499},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, a, m := siwcTestHandler(t)
			c, w := siwcSearchTestContext(siwcSearchTestBody)
			ctx, cancel := context.WithCancel(c.Request.Context())
			defer cancel()
			c.Request = c.Request.WithContext(ctx)
			e.streamIdleTimeout = 50 * time.Millisecond
			e.credentials = func(ctx context.Context, _ *auth.Account, _ string) (*auth.SIWCCredentials, int64, error) {
				if tc.code == 499 {
					cancel()
				}
				select {
				case <-ctx.Done():
					return nil, 0, ctx.Err()
				case <-time.After(time.Second):
					return nil, 0, context.DeadlineExceeded
				}
			}
			h.serveSIWCAlphaSearch(c, a, []byte(siwcSearchTestBody), requestSessionIdentity{})
			require.Equal(t, tc.code, c.Writer.Status())
			if tc.code == logStatusClientClosed {
				require.Empty(t, w.Body.String())
				require.ErrorIs(t, c.Request.Context().Err(), context.Canceled)
			}
			require.Empty(t, m.snapshot())
			if tc.code == http.StatusGatewayTimeout {
				require.Equal(t, tc.code, w.Code)
				require.Equal(t, "upstream_search_timeout", gjson.GetBytes(w.Body.Bytes(), "error.code").Str)
				require.Equal(t, "false", w.Header().Get("X-Should-Retry"))
				require.NoError(t, c.Request.Context().Err())
			}
		})
	}
}
