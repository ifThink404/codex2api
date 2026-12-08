package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestModelProxyHTTPActualEgressAndMaintenanceIsolation(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	var directCalls, proxyCalls, subscriptionCalls atomic.Int32
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directCalls.Add(1)
		_, _ = io.WriteString(w, `{"id":"synthetic","output":[]}`)
	}))
	defer direct.Close()
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.True(t, r.URL.IsAbs(), "proxy requests must use absolute URLs")
		if r.URL.Path == "/subscriptions" {
			subscriptionCalls.Add(1)
			_, _ = fmt.Fprintf(w, `{"active_until":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
			return
		}
		proxyCalls.Add(1)
		_, _ = io.WriteString(w, `{"id":"synthetic","output":[]}`)
	}))
	defer gateway.Close()
	account := &auth.Account{DBID: 994711, UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: direct.URL, APIKey: "synthetic", ProxyURL: gateway.URL}
	defer recyclePooledClient(account, gateway.URL)
	defer recyclePooledClient(account, "")
	body := []byte(`{"model":"synthetic","input":"local routing test"}`)
	for index, disabled := range []bool{false, true, false} {
		UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.ModelProxyDisabled = disabled; return s })
		resp, err := ExecuteOpenAIResponsesRequest(t.Context(), account, body, "", nil)
		require.NoError(t, err)
		require.Equal(t, 200, resp.StatusCode)
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		if index == 1 {
			require.EqualValues(t, 1, directCalls.Load())
			require.EqualValues(t, 1, proxyCalls.Load(), "direct inference cannot reuse the previous proxy client")
			defer SetSubscriptionsURLForTest(direct.URL + "/subscriptions")()
			native := &auth.Account{DBID: 994712, AccessToken: "native-only", AccountID: testWorkspaceUUID}
			_, err := QueryChatGPTSubscription(t.Context(), native, gateway.URL)
			require.NoError(t, err)
			require.EqualValues(t, 1, subscriptionCalls.Load(), "subscription queries must still use the configured proxy")
		}
	}
	require.EqualValues(t, 2, proxyCalls.Load())
	require.EqualValues(t, 1, directCalls.Load())
}

func TestModelProxyResinPolicyDoesNotChangeMaintenance(t *testing.T) {
	previous, previousResin := CurrentRuntimeSettings(), GetResinConfig()
	t.Cleanup(func() { ApplyRuntimeSettings(previous); SetResinConfig(previousResin) })
	SetResinConfig(&ResinConfig{BaseURL: "http://resin.test:8080", PlatformName: "synthetic"})
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.ModelProxyDisabled = true; return s })
	require.False(t, IsModelResinEnabled())
	require.True(t, IsResinEnabled())
	target, _, viaResin := resinMaintenanceTarget(&auth.Account{DBID: 994713}, ChatGPTSubscriptionsURL)
	require.True(t, viaResin)
	require.Contains(t, target, "resin.test:8080")
}
