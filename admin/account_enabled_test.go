package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestSIWCReenableStartsDurableWarmup(t *testing.T) {
	for _, mode := range []string{"single", "batch", "child", "single_unloaded", "batch_unloaded"} {
		t.Run(mode, func(t *testing.T) {
			h, r, parentID := siwcAccountRowsFixture(t)
			r.POST("/accounts/batch-update", h.BatchUpdateAccounts)
			action := func(enabled bool) {
				t.Helper()
				method, path, body := "PATCH", fmt.Sprintf("/accounts/%d/enabled", parentID), fmt.Sprintf(`{"enabled":%t}`, enabled)
				if strings.HasPrefix(mode, "batch") {
					method, path, body = "POST", "/accounts/batch-update", fmt.Sprintf(`{"ids":[%d],"enabled":%t}`, parentID, enabled)
				} else if mode == "child" {
					path = "/registrations/row-agent-0/agent"
				}
				w := agentRowsRequest(r, method, path, body)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			}
			action(false)
			if strings.HasSuffix(mode, "_unloaded") {
				h.store.RemoveAccount(parentID)
				require.Nil(t, h.store.FindByID(parentID))
			}
			action(true)
			a := h.store.FindByID(parentID)
			require.NotNil(t, a)
			rows, _ := a.SIWCAgentSnapshots()
			saved, err := h.db.ListSIWCAgents(t.Context(), parentID)
			require.NoError(t, err)
			for i, row := range rows {
				wantWarm := mode != "child" || row.ID == "row-agent-0"
				require.Equal(t, wantWarm, row.WarmupPending, row.ID)
				require.Equal(t, wantWarm, saved[i].Warmup.Pending, "enable must persist warmup before publishing availability")
				require.True(t, row.WarmupUntil.IsZero())
			}
			// Loading after restart must retain pending warmup, including accounts
			// that were absent from the runtime pool when enabled.
			restarted := auth.NewStore(h.db, nil, &database.SystemSettings{MaxConcurrency: 5})
			t.Cleanup(restarted.Stop)
			require.NoError(t, restarted.LoadAccountByID(t.Context(), parentID))
			restored, _ := restarted.FindByID(parentID).SIWCAgentSnapshots()
			require.Equal(t, rows[0].WarmupPending, restored[0].WarmupPending)

			ctx := auth.WithSIWCImmediateAdmission(auth.WithSIWCRegistration(t.Context(), "row-agent-0"))
			for i := 0; i < 3; i++ {
				lease, err := h.store.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprint(i), "", "model")
				require.NoError(t, err)
				t.Cleanup(lease.Close)
			}
			_, err = h.store.AcquireSIWCAgent(ctx, a, "owner", "over-cap", "", "model")
			require.ErrorIs(t, err, auth.ErrSIWCAgentBusy)
			rows, _ = a.SIWCAgentSnapshots()
			require.False(t, rows[0].WarmupPending)
			require.WithinDuration(t, time.Now().Add(30*time.Minute), rows[0].WarmupUntil, time.Second)
			// Admission applies the cap immediately and persists asynchronously.
			// Compare repeated enable against the committed first-use state, not
			// against the earlier pending row while that write is still in flight.
			require.Eventually(t, func() bool {
				state, err := h.db.GetSIWCAgentWarmup(t.Context(), parentID, "row-agent-0")
				return err == nil && !state.Pending && state.UntilMS == rows[0].WarmupUntil.UnixMilli()
			}, time.Second, time.Millisecond)
			before, err := h.db.ListSIWCAgents(t.Context(), parentID)
			require.NoError(t, err)
			action(true)
			after, err := h.db.ListSIWCAgents(t.Context(), parentID)
			require.NoError(t, err)
			for i := range before {
				require.Equal(t, before[i].Warmup, after[i].Warmup, "repeated enable must not reset an active timer or rewrite pending siblings")
			}
		})
	}
}

func TestToggleAccountEnabledImmediatelySchedulesOnlyEnabledEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	ctx := context.Background()
	credentials := func(baseURL string) map[string]interface{} {
		return map[string]interface{}{
			"upstream_type": auth.UpstreamOpenAIResponses,
			"base_url":      baseURL,
			"api_key":       "sk-test",
			"models":        []string{"gpt-5.6"},
		}
	}

	disabledID, err := db.InsertOpenAIResponsesAccount(ctx, "disabled", credentials("https://disabled.example"), "")
	if err != nil {
		t.Fatalf("InsertOpenAIResponsesAccount(disabled): %v", err)
	}
	enabledID, err := db.InsertOpenAIResponsesAccount(ctx, "to-enable", credentials("https://healthy.example"), "")
	if err != nil {
		t.Fatalf("InsertOpenAIResponsesAccount(to-enable): %v", err)
	}
	for _, id := range []int64{disabledID, enabledID} {
		if err := db.SetAccountEnabled(ctx, id, false); err != nil {
			t.Fatalf("SetAccountEnabled(%d, false): %v", id, err)
		}
	}

	store := auth.NewStore(db, nil, &database.SystemSettings{
		MaxConcurrency:       1,
		FastSchedulerEnabled: true,
	})
	if err := store.Init(ctx); err != nil {
		t.Fatalf("Store.Init: %v", err)
	}
	if got := store.Next(); got != nil {
		store.Release(got)
		t.Fatalf("Next() before enable = account %d, want nil", got.ID())
	}

	handler := &Handler{db: db, store: store}
	recorder := httptest.NewRecorder()
	requestContext, _ := gin.CreateTestContext(recorder)
	requestContext.Params = gin.Params{{Key: "id", Value: fmt.Sprintf("%d", enabledID)}}
	requestContext.Request = httptest.NewRequest(
		http.MethodPatch,
		fmt.Sprintf("/api/admin/accounts/%d/enabled", enabledID),
		strings.NewReader(`{"enabled":true}`),
	)
	requestContext.Request.Header.Set("Content-Type", "application/json")
	handler.ToggleAccountEnabled(requestContext)
	if recorder.Code != http.StatusOK {
		t.Fatalf("ToggleAccountEnabled status = %d, body=%s", recorder.Code, recorder.Body.String())
	}

	got := store.Next()
	if got == nil {
		t.Fatal("Next() returned nil immediately after enabling the healthy endpoint")
	}
	defer store.Release(got)
	if got.ID() != enabledID {
		t.Fatalf("Next() = account %d, want newly enabled account %d", got.ID(), enabledID)
	}
}

func TestBatchEnableLoadsEndpointMissingFromRuntimePool(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	ctx := context.Background()
	accountID, err := db.InsertOpenAIResponsesAccount(ctx, "batch-enable", map[string]interface{}{
		"upstream_type": auth.UpstreamOpenAIResponses,
		"base_url":      "https://healthy.example",
		"api_key":       "sk-test",
		"models":        []string{"gpt-5.6"},
	}, "")
	if err != nil {
		t.Fatalf("InsertOpenAIResponsesAccount: %v", err)
	}
	if err := db.SetAccountEnabled(ctx, accountID, false); err != nil {
		t.Fatalf("SetAccountEnabled(false): %v", err)
	}

	store := auth.NewStore(db, nil, &database.SystemSettings{
		MaxConcurrency:       1,
		FastSchedulerEnabled: true,
	})
	handler := &Handler{db: db, store: store}
	recorder := httptest.NewRecorder()
	requestContext, _ := gin.CreateTestContext(recorder)
	requestContext.Request = httptest.NewRequest(
		http.MethodPost,
		"/api/admin/accounts/batch-update",
		strings.NewReader(fmt.Sprintf(`{"ids":[%d],"enabled":true}`, accountID)),
	)
	requestContext.Request.Header.Set("Content-Type", "application/json")
	handler.BatchUpdateAccounts(requestContext)
	if recorder.Code != http.StatusOK {
		t.Fatalf("BatchUpdateAccounts status = %d, body=%s", recorder.Code, recorder.Body.String())
	}

	got := store.Next()
	if got == nil {
		t.Fatal("Next() returned nil after batch-enabling an endpoint absent from the runtime pool")
	}
	defer store.Release(got)
	if got.ID() != accountID {
		t.Fatalf("Next() = account %d, want batch-enabled account %d", got.ID(), accountID)
	}
}
