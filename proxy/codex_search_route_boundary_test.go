package proxy

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestAlphaSearchAuxiliaryModelCannotOverrideRoute(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if got := gjson.GetBytes(readUpstreamRequestBody(r), "model").String(); got != "gpt-6-astra" {
			t.Errorf("search model changed to %q", got)
		}
		_, _ = w.Write([]byte(`{"output":[]}`))
	}))
	t.Cleanup(upstream.Close)
	previousURL := codexAlphaSearchURLForTest
	codexAlphaSearchURLForTest = upstream.URL
	t.Cleanup(func() { codexAlphaSearchURLForTest = previousURL })
	for _, tc := range []struct {
		name    string
		account *auth.Account
		allowed bool
	}{
		{"native_internal_search_model", &auth.Account{DBID: 971181, AccessToken: "synthetic-native", CodexNativeModels: []string{"gpt-5.6-sol"}}, true},
		{"native_disabled", &auth.Account{DBID: 971182, AccessToken: "synthetic-native", CodexNative: new(false)}, false},
		{"active_sw_with_native_token", &auth.Account{DBID: 971183, AccessToken: "synthetic-native", UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, CodexNative: new(true)}, false},
		{"bps_only", &auth.Account{DBID: 971184, AccessToken: "synthetic-native", CodexBPS: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := calls.Load()
			response, err := ForwardCodexAlphaSearch(t.Context(), tc.account, "", []byte(`{"model":"gpt-6-astra","commands":{"search_query":[{"q":"synthetic"}]}}`), nil, nil, "")
			if tc.allowed {
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, response.StatusCode)
				require.Equal(t, before+1, calls.Load())
			} else {
				require.Error(t, err)
				require.Nil(t, response)
				require.Equal(t, before, calls.Load(), "a search model cannot authorize a different route")
			}
		})
	}
}

func BenchmarkCodexFinalRouteAdmission(b *testing.B) {
	account := &auth.Account{DBID: 971185, AccessToken: "synthetic-native"}
	ctx, _, err := beginCodexExecution(b.Context(), account, "gpt-6-astra")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := validateCodexExecutionRoute(ctx, account, "native", "gpt-6-astra"); err != nil {
			b.Fatal(err)
		}
	}
}
