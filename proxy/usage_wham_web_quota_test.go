package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestQueryWhamUsageWithWebQuotaHeadersAndErrors(t *testing.T) {
	var gotAuth, gotAccountID, gotUA, gotReferer, gotOriginator, gotVersion string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAccountID = r.Header.Get("chatgpt-account-id")
		gotUA = r.Header.Get("User-Agent")
		gotReferer = r.Header.Get("Referer")
		gotOriginator = r.Header.Get("Originator")
		gotVersion = r.Header.Get("Version")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"plan_type":"plus","account_id":"ws-web-1","rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":23.5,"limit_window_seconds":18000,"reset_at":1999999000},"secondary_window":{"used_percent":41,"limit_window_seconds":604800,"reset_at":1999999900}},"credits":{"has_credits":false,"unlimited":false,"balance":"0"}}`)
	}))
	t.Cleanup(server.Close)

	now := time.Now().UTC()
	off := false
	acc := &auth.Account{
		DBID:            99,
		UpstreamType:    auth.UpstreamSIWC,
		SIWCEnabled:     true,
		SIWCGranted:     true,
		SIWCAccessToken: "sw-only-at",
		CodexNative:     &off,
	}

	_, _, err := queryWhamUsageWithURL(context.Background(), acc, "", server.URL)
	require.ErrorIs(t, err, ErrWebQuotaMissing)

	acc.SetWebQuotaCredentials(&auth.WebQuotaCredentials{
		Type:        auth.WebQuotaCredentialType,
		AccessToken: "expired-web-at",
		AccountID:   "ws-web-1",
		ExpiresAt:   now.Add(30 * time.Second),
	})
	_, _, err = queryWhamUsageWithURL(context.Background(), acc, "", server.URL)
	require.ErrorIs(t, err, ErrWebQuotaExpired)
	require.Empty(t, gotAuth, "expired web AT must not be sent upstream")

	acc.SetWebQuotaCredentials(&auth.WebQuotaCredentials{
		Type:        auth.WebQuotaCredentialType,
		AccessToken: "valid-web-at",
		AccountID:   "ws-web-1",
		PlanType:    "plus",
		ExpiresAt:   now.Add(24 * time.Hour),
	})
	usage, resp, err := queryWhamUsageWithURL(context.Background(), acc, "", server.URL)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "Bearer valid-web-at", gotAuth)
	require.Equal(t, "ws-web-1", gotAccountID)
	require.Equal(t, whamWebBrowserUserAgent, gotUA)
	require.True(t, strings.Contains(gotUA, "Mozilla/5.0"))
	require.Equal(t, "https://chatgpt.com/codex/settings/usage", gotReferer)
	require.Empty(t, gotOriginator, "Codex Originator header must not be sent for web AT")
	require.Empty(t, gotVersion, "Codex Version header must not be sent for web AT")
	require.Equal(t, "plus", usage.PlanType)
	require.InDelta(t, 23.5, usage.RateLimit.PrimaryWindow.UsedPercent, 0.001)
	require.InDelta(t, 41, usage.RateLimit.SecondaryWindow.UsedPercent, 0.001)
	require.False(t, acc.HasCodexOAuth())
}
