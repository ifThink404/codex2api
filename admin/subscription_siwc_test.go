package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSubscriptionRefreshSIWCUsesOnlyIndependentCodexCredential(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		require.Equal(t, "Bearer native-codex-only", r.Header.Get("Authorization"))
		_, _ = fmt.Fprintf(w, `{"active_until":%q,"will_renew":true}`, time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339))
	}))
	defer server.Close()
	defer proxy.SetSubscriptionsURLForTest(server.URL)()
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	defer store.Stop()
	store.SetProxyURL(server.URL)
	a := &auth.Account{DBID: 85, PlanType: "plus", Status: auth.StatusReady, UpstreamType: auth.UpstreamSIWC, SIWCAccessToken: "never-send-siwc", SIWCRegistrationID: "child", SIWCEnabled: true, AccountID: subscriptionTestWorkspaceUUID}
	store.AddAccount(a)
	h := &Handler{store: store}
	w, body := runSubscriptionRefresh(t, h, "85")
	require.Equal(t, 200, w.Code)
	require.Equal(t, "unsupported", body["outcome"])
	require.Contains(t, body["error"], "Codex")
	require.Zero(t, calls.Load())
	a.Mu().Lock()
	a.AccessToken = "native-codex-only"
	a.Mu().Unlock()
	w, body = runSubscriptionRefresh(t, h, "85")
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, "updated", body["outcome"])
	require.EqualValues(t, 1, calls.Load())
	require.True(t, a.SIWCEnabled, "query must not switch model routing")
}
