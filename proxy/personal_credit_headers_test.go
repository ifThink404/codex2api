package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func personalCreditHeaderFixture(t *testing.T) *auth.Account {
	t.Helper()
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	policy, resin := auth.CurrentProxyPurposePolicy(), GetResinConfig()
	t.Cleanup(func() { auth.SetProxyPurposePolicy(policy); SetResinConfig(resin) })
	p := policy
	p.PersonalCredits = false
	auth.SetProxyPurposePolicy(p)
	SetResinConfig(nil)
	return &auth.Account{DBID: -94015, AccessToken: "synthetic", AccountID: testWorkspaceUUID}
}

func TestPersonalCreditChallengeHeadersReuseWithinOperation(t *testing.T) {
	a := personalCreditHeaderFixture(t)
	var profiles []string
	enabled := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer synthetic", r.Header.Get("Authorization"))
		require.Equal(t, testWorkspaceUUID, r.Header.Get("ChatGPT-Account-ID"))
		if r.Header.Get("Origin") == "" {
			profiles = append(profiles, "codex:"+r.Method)
			w.WriteHeader(403)
			fmt.Fprint(w, `<html><script>window._cf_chl_opt={cType:'managed'}</script></html>`)
			return
		}
		profiles = append(profiles, "browser:"+r.Method)
		require.Equal(t, "https://chatgpt.com", r.Header.Get("Origin"))
		require.Equal(t, "https://chatgpt.com/", r.Header.Get("Referer"))
		require.Equal(t, subscriptionsBrowserUserAgent, r.Header.Get("User-Agent"))
		require.Empty(t, r.Header.Get("Originator"), "do not mix CLI and browser identities")
		if r.Method == http.MethodPatch {
			enabled = true
			w.WriteHeader(204)
			return
		}
		fmt.Fprintf(w, `{"settings":{"%s":%v}}`, personalCreditsFeature, enabled)
	}))
	defer server.Close()
	ctx := PersonalCreditsOperationContext(t.Context())
	got, status, err := personalCreditsSettingAt(ctx, a, "", false, server.URL)
	require.NoError(t, err)
	require.Equal(t, 200, status)
	require.False(t, got)
	_, status, err = personalCreditsSettingAt(ctx, a, "", true, server.URL)
	require.NoError(t, err)
	require.Equal(t, 204, status)
	got, _, err = personalCreditsSettingAt(ctx, a, "", false, server.URL)
	require.NoError(t, err)
	require.True(t, got)
	require.Equal(t, []string{"codex:GET", "browser:GET", "browser:PATCH", "browser:GET"}, profiles)
	client := getMaintenanceClient(a, "", maintenancePurposePersonalCredits, true)
	require.IsType(t, &utlsRoundTripper{}, client.Transport, "force Chrome even when global transport is standard")
	_, _, err = personalCreditsSettingAt(PersonalCreditsOperationContext(t.Context()), a, "", false, server.URL)
	require.NoError(t, err)
	require.Equal(t, []string{"codex:GET", "browser:GET"}, profiles[4:], "header evidence must not leak to another action")
}

func TestPersonalCreditHeaderFallbackOnlyForConfirmedChallenge(t *testing.T) {
	a := personalCreditHeaderFixture(t)
	for _, tc := range []struct {
		name, body       string
		status, attempts int
	}{
		{"cf_script", `<html><script>window._cf_chl_opt={}</script></html>`, 403, 2},
		{"cf_text", `<html>Enable JavaScript and cookies to continue</html>`, 403, 2},
		{"permission", `{"error":{"code":"permission_denied","message":"Insufficient permission"}}`, 403, 1},
		{"plain_html", `<html>Forbidden</html>`, 403, 1},
		{"expired", `{"error":"expired"}`, 401, 1},
		{"overloaded", `temporarily overloaded`, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, patch := range []bool{false, true} {
				calls := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				}))
				_, status, err := personalCreditsSettingAt(t.Context(), a, "", patch, server.URL)
				server.Close()
				require.Equal(t, tc.status, status)
				var failure *PersonalCreditError
				require.ErrorAs(t, err, &failure)
				require.Equal(t, tc.attempts, calls)
				require.Equal(t, tc.attempts, failure.Diagnostic.HeaderAttempts)
				require.Equal(t, codexTransportModeUTLSChrome, failure.Diagnostic.TLSProfile)
				require.NotEmpty(t, failure.Diagnostic.UpstreamBody)
				if tc.attempts == 2 {
					require.Equal(t, "browser", failure.Diagnostic.HeaderProfile)
				}
			}
		})
	}
}
