package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSIWCCredentialsNeverFallbackIntoCodexMaintenance(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		require.Equal(t, "Bearer native-codex-token", r.Header.Get("Authorization"))
		require.NotContains(t, r.Header.Get("Authorization"), "siwc-secret")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[],"models":[],"subscriptions":[]}`))
	}))
	defer server.Close()
	subscriptionRestore := SetSubscriptionsURLForTest(server.URL)
	defer subscriptionRestore()
	previousSearch, previousInviteEligibility, previousInviteTracking := codexAlphaSearchURLForTest, codexInviteEligibilityURLForTest, codexInviteTrackingURLForTest
	codexAlphaSearchURLForTest, codexInviteEligibilityURLForTest, codexInviteTrackingURLForTest = server.URL, server.URL, server.URL
	defer func() {
		codexAlphaSearchURLForTest, codexInviteEligibilityURLForTest, codexInviteTrackingURLForTest = previousSearch, previousInviteEligibility, previousInviteTracking
	}()
	a := &auth.Account{DBID: 291010, UpstreamType: auth.UpstreamSIWC, SIWCRegistrationID: "registration", SIWCAccessToken: "siwc-secret", SIWCEnabled: true, SIWCGranted: true, AccountID: "workspace-native"}
	closeResponse := func(r *http.Response) {
		if r != nil && r.Body != nil {
			_ = r.Body.Close()
		}
	}
	queries := []struct {
		name string
		call func(context.Context) error
	}{
		{"quota", func(ctx context.Context) error {
			_, r, err := queryWhamUsageWithURL(ctx, a, "", server.URL)
			closeResponse(r)
			return err
		}},
		{"daily usage", func(ctx context.Context) error {
			_, r, err := queryWhamDailyUsageWithURL(ctx, a, "", server.URL, "2026-10-01", "2026-10-10")
			closeResponse(r)
			return err
		}},
		{"model usage breakdown", func(ctx context.Context) error {
			_, r, err := queryWhamDailyTokenBreakdownWithURL(ctx, a, "", server.URL, "2026-10-01", "2026-10-10")
			closeResponse(r)
			return err
		}},
		{"reset credits", func(ctx context.Context) error {
			_, r, err := queryWhamResetCreditsWithURL(ctx, a, "", server.URL)
			closeResponse(r)
			return err
		}},
		{"consume reset credit", func(ctx context.Context) error {
			_, r, err := consumeResetCreditWithURL(ctx, a, "", server.URL, "synthetic-reset")
			closeResponse(r)
			return err
		}},
		{"subscription", func(ctx context.Context) error { _, err := QueryChatGPTSubscription(ctx, a, server.URL); return err }},
		{"Codex model catalog", func(ctx context.Context) error {
			_, err := fetchCodexModelsManifestWithURL(ctx, a, "", server.URL, "", "")
			return err
		}},
		{"Codex search", func(ctx context.Context) error {
			_, err := ForwardCodexAlphaSearch(ctx, a, "", []byte(`{"query":"synthetic"}`), nil, nil, "")
			return err
		}},
		{"invite eligibility", func(ctx context.Context) error { _, err := QueryCodexInviteEligibility(ctx, a, "", "", ""); return err }},
		{"invite tracking", func(ctx context.Context) error { _, err := QueryCodexInviteTracking(ctx, a, "", "", "", 1); return err }},
	}
	for _, query := range queries {
		t.Run(query.name, func(t *testing.T) {
			a.AccessToken, a.RefreshToken = "", ""
			before := requests.Load()
			require.Error(t, query.call(t.Context()))
			require.Equal(t, before, requests.Load(), "SIWC-only must stop before HTTP")
			a.RefreshToken = "native-rt-only"
			require.Error(t, query.call(t.Context()))
			require.Equal(t, before, requests.Load(), "missing native AT cannot fall back to SIWC AT")
			a.AccessToken = "native-codex-token"
			ctx := t.Context()
			if query.name == "Codex search" {
				// Search performs inference, so having a quota token is not
				// permission to use it for a production SW request.
				require.Error(t, query.call(ctx))
				require.Equal(t, before, requests.Load())
				var err error
				ctx, err = WithCodexTestMode(ctx, "codex")
				require.NoError(t, err)
			}
			// Payload parsing is not under test: every endpoint receives a small
			// generic JSON response, but must send exactly one native credential.
			_ = query.call(ctx)
			require.Equal(t, before+1, requests.Load())
		})
	}
}
