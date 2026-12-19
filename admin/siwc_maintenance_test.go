package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCOnlyOfficialUsageStopsBeforeUpstreamAndKeepsNativeQuery(t *testing.T) {
	h, r, id := siwcAccountRowsFixture(t)
	r.GET("/accounts/:id/wham-daily-usage", h.GetAccountWhamDailyUsage)
	a := h.store.FindByID(id)
	require.NotEmpty(t, a.SIWCAccessToken)
	require.Empty(t, a.GetAccessToken())
	var calls int
	h.queryWhamDailyUsage = func(ctx context.Context, a *auth.Account, proxyURL, start, end string) (*proxy.WhamDailyUsageResponse, *http.Response, error) {
		calls++
		require.Equal(t, "native-codex-token", a.GetAccessToken())
		return &proxy.WhamDailyUsageResponse{}, nil, nil
	}
	h.queryWhamDailyTokenBreakdown = func(ctx context.Context, a *auth.Account, proxyURL, start, end string) (*proxy.WhamDailyTokenBreakdownResponse, *http.Response, error) {
		require.Equal(t, "native-codex-token", a.GetAccessToken())
		return &proxy.WhamDailyTokenBreakdownResponse{}, nil, nil
	}
	w := agentRowsRequest(r, "GET", fmt.Sprintf("/accounts/%d/wham-daily-usage?refresh=1", id), "")
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "尚未配置 Codex OAuth")
	require.NotContains(t, w.Body.String(), "codex_at")
	require.Zero(t, calls)
	require.False(t, whamDailyUsageBackfillEligible(a))
	_, err := h.syncWhamDailyUsage(t.Context(), a)
	require.ErrorIs(t, err, errSIWCMissingCodexOAuth)
	require.Zero(t, calls)
	// Adding native credentials restores the existing query, independently of
	// the SIWC inference switch and SIWC AT contents.
	require.NoError(t, h.db.UpdateCredentials(t.Context(), id, map[string]interface{}{"access_token": "native-codex-token", "refresh_token": "native-rt"}))
	require.NoError(t, h.store.ReloadSIWCAccount(t.Context(), id))
	require.True(t, whamDailyUsageBackfillEligible(a))
	w = agentRowsRequest(r, "GET", fmt.Sprintf("/accounts/%d/wham-daily-usage?refresh=1", id), "")
	require.Equal(t, 200, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "refresh_error")
	require.Equal(t, 1, calls)
	require.NotEqual(t, a.SIWCAccessToken, a.GetAccessToken())
}

func TestSIWCReset401RefreshRotatesOnlyNativeGrant(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	ctx := t.Context()
	require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]interface{}{"access_token": "native-old-at", "refresh_token": "native-old-rt", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}))
	revisions := make(map[string]int64)
	for _, registration := range []string{"row-agent-0", "row-agent-1"} {
		record, err := h.db.GetSIWCRecord(ctx, registration)
		require.NoError(t, err)
		claimed, err := h.db.ClaimSIWCRecord(ctx, registration, record.Revision)
		require.NoError(t, err)
		fields := record.Credentials
		fields["reauthorization_required"] = true // refreshing SIWC here would fail locally
		require.NoError(t, h.db.SaveSIWCRecord(ctx, claimed, fields, record.ProxyURL))
		require.NoError(t, h.db.ReleaseSIWCRecord(ctx, claimed))
		next, err := h.db.GetSIWCRecord(ctx, registration)
		require.NoError(t, err)
		revisions[registration] = next.Revision
	}
	require.NoError(t, h.store.ReloadSIWCAccount(ctx, id))
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		require.NoError(t, r.ParseForm())
		require.Equal(t, "native-old-rt", r.Form.Get("refresh_token"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"native-new-at","refresh_token":"native-new-rt","expires_in":3600}`))
	}))
	defer server.Close()
	previous := auth.ResinRequestDecorator
	auth.ResinRequestDecorator = func(string, string) string { return server.URL }
	defer func() { auth.ResinRequestDecorator = previous }()
	require.NoError(t, h.refreshAccountForReset(ctx, id))
	require.Equal(t, 1, calls)
	require.Equal(t, "native-new-at", h.store.FindByID(id).GetAccessToken())
	for registration, revision := range revisions {
		record, err := h.db.GetSIWCRecord(ctx, registration)
		require.NoError(t, err)
		require.Equal(t, revision, record.Revision)
		require.Equal(t, "rt-"+registration, record.Credentials["refresh_token"])
	}
}
