package proxy

import (
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSIWCWarmupDrainsEightLiveRequestsAndSpillsOverDespiteStorageFailure(t *testing.T) {
	previous := CurrentRuntimeSettings()
	auth.SetSIWCWarmupSettings(3, 10)
	t.Cleanup(func() { auth.SetSIWCWarmupSettings(previous.SIWCWarmupConcurrency, previous.SIWCWarmupMinutes) })
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "warmup.db")
			e, a, mock, db := siwcMultiRuntimeAtPath(t, path, 8)
			e.store.SetSchedulerEngine("indexed")
			require.NoError(t, db.PatchSIWCAgent(t.Context(), a.ID(), "agent-1", map[string]interface{}{"enabled": false}))
			require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), a.ID()))
			other := spilloverOtherAccount(t, e, db)
			a.SIWCTransport, other.SIWCTransport = transport, transport
			h := NewHandler(e.store, db, nil, nil)
			c := selectedAdmissionContext(t, e, "next-root", "next-leaf")
			c.Request = c.Request.WithContext(auth.WithSIWCCapacitySpillover(c.Request.Context()))
			policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(c.Request.Context(), "causality-owner", "next-root", "")
			// Selection succeeds before the runtime warmup cap changes.
			selected := e.store.TakePreferredAccountWithDispatch(a.ID(), 101, nil, nil, policy)
			require.Same(t, a, selected)

			var live []*http.Response
			for i := range 8 {
				session := fmt.Sprintf("live-%d", i)
				ctx := auth.WithSIWCImmediateAdmission(auth.WithSIWCRegistration(causalityContext(t, session, session), "agent-0"))
				response, err := e.execute(ctx, a, []byte(siwcTestBody("", session)), "", "causality-owner", session)
				require.NoError(t, err)
				require.Equal(t, 200, response.StatusCode)
				live = append(live, response)
				t.Cleanup(func() { response.Body.Close() })
			}
			// Fail only warmup persistence; transport and normal database work
			// continue. This must never turn a model response into a storage error.
			sqlDB, err := sql.Open("sqlite", path)
			require.NoError(t, err)
			defer sqlDB.Close()
			_, err = sqlDB.ExecContext(t.Context(), `CREATE TRIGGER reject_warmup BEFORE UPDATE OF warmup_pending ON siwc_accounts BEGIN SELECT RAISE(ABORT, 'mock warmup outage'); END`)
			require.NoError(t, err)
			auth.SIWCAgentFromContext(live[0].Request.Context()).WarmupAfterForbidden()
			rows, _ := a.SIWCAgentSnapshots()
			require.Equal(t, 3, rows[0].Limit)
			require.Equal(t, 8, rows[0].Inflight, "all existing streams must survive the 8-to-3 cap change")
			url, guard := "", auth.SessionAffinityGuard{}
			body := []byte(siwcTestBody("", "new request must finish on another account"))
			started := time.Now()
			finish, err := h.prepareSIWCCapacityAdmission(c, &selected, &url, &guard, "next-root", body, "gpt-6-astra", 101, nil, nil, policy)
			require.NoError(t, err)
			defer finish()
			defer e.store.Release(selected)
			require.Same(t, other, selected)
			response, err := e.execute(c.Request.Context(), selected, body, url, "causality-owner", "next-root")
			require.NoError(t, err)
			live = append(live, response)
			t.Cleanup(func() { response.Body.Close() })
			for _, response := range live {
				require.Equal(t, 200, response.StatusCode)
				data, err := io.ReadAll(response.Body)
				require.NoError(t, err)
				require.NoError(t, response.Body.Close())
				require.Contains(t, string(data), "response.completed")
				require.NotContains(t, string(data), "response.failed")
				require.NotContains(t, string(data), "mock warmup outage")
			}
			diagnostic := snapshotUpstreamTrace(c.Request.Context()).Transport.CapacityAdmission
			require.Equal(t, 2, diagnostic.Attempts)
			require.Equal(t, "acquired", diagnostic.Result)
			require.Len(t, mock.snapshot(), 9, "no extra model retry or replay of running requests")
			rows, _ = a.SIWCAgentSnapshots()
			require.Zero(t, rows[0].Inflight)
			t.Logf("transport=%s cap=8->3 live_completed=8 new_request_rotated=1 completed_total=9 upstream_calls=9 elapsed=%s warmup_storage=failed", transport, time.Since(started).Round(time.Millisecond))
		})
	}
}
