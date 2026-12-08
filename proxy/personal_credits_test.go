package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestPersonalCreditSettingsWireAndRedirect(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	policy, resin := auth.CurrentProxyPurposePolicy(), GetResinConfig()
	t.Cleanup(func() { auth.SetProxyPurposePolicy(policy); SetResinConfig(resin) })
	p := policy
	p.PersonalCredits = false
	auth.SetProxyPurposePolicy(p)
	SetResinConfig(nil)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		require.Equal(t, "Bearer synthetic", r.Header.Get("Authorization"))
		require.Equal(t, testWorkspaceUUID, r.Header.Get("ChatGPT-Account-ID"))
		if r.Method == http.MethodPatch {
			require.Equal(t, "true", r.URL.Query().Get("value"))
			require.Equal(t, personalCreditsFeature, r.URL.Query().Get("feature"))
			w.WriteHeader(204)
			return
		}
		fmt.Fprintf(w, `{"settings":{"%s":true}}`, personalCreditsFeature)
	}))
	defer server.Close()
	a := &auth.Account{AccessToken: "synthetic", AccountID: testWorkspaceUUID}
	enabled, status, err := personalCreditsSettingAt(t.Context(), a, "", false, server.URL)
	require.NoError(t, err)
	require.True(t, enabled)
	require.Equal(t, 200, status)
	_, status, err = personalCreditsSettingAt(t.Context(), a, "", true, server.URL)
	require.NoError(t, err)
	require.Equal(t, 204, status)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, server.URL, 302) }))
	defer redirect.Close()
	_, status, err = personalCreditsSettingAt(t.Context(), a, "", false, redirect.URL)
	require.Error(t, err)
	require.Equal(t, 302, status)
	require.EqualValues(t, 2, calls.Load())
}
func TestPersonalCreditSettingsRejectMissingOrNonBooleanPermission(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	policy, resin := auth.CurrentProxyPurposePolicy(), GetResinConfig()
	t.Cleanup(func() { auth.SetProxyPurposePolicy(policy); SetResinConfig(resin) })
	p := policy
	p.PersonalCredits = false
	auth.SetProxyPurposePolicy(p)
	SetResinConfig(nil)
	for _, body := range []string{`{}`, `{"settings":{"can_consume_personal_credits_chatpass":"true"}}`, `{"settings":{"can_consume_personal_credits_chatpass":null}}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		_, _, err := personalCreditsSettingAt(t.Context(), &auth.Account{AccessToken: "synthetic", AccountID: testWorkspaceUUID}, "", false, server.URL)
		server.Close()
		require.Error(t, err)
	}
}

func TestPersonalCreditsIndependentProxyPurposeAndDisabledPoolDirect(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	policy, resin := auth.CurrentProxyPurposePolicy(), GetResinConfig()
	t.Cleanup(func() { auth.SetProxyPurposePolicy(policy); SetResinConfig(resin) })
	SetResinConfig(nil)
	var normalCalls, localCalls, directCalls atomic.Int32
	reply := func(w http.ResponseWriter) { fmt.Fprintf(w, `{"settings":{"%s":true}}`, personalCreditsFeature) }
	normal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { normalCalls.Add(1); reply(w) }))
	defer normal.Close()
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { localCalls.Add(1); reply(w) }))
	defer local.Close()
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { directCalls.Add(1); reply(w) }))
	defer direct.Close()
	a := &auth.Account{AccessToken: "synthetic", AccountID: testWorkspaceUUID}
	store, db, _, _ := localProxyFixture(t, normal.URL, local.URL, a)
	p := policy
	p.PersonalCredits = true
	p.Usage = false
	auth.SetProxyPurposePolicy(p)
	enabled, _, err := personalCreditsSettingAt(t.Context(), a, normal.URL, false, direct.URL)
	require.NoError(t, err)
	require.True(t, enabled)
	require.EqualValues(t, 1, normalCalls.Load())
	p.PersonalCredits = false
	p.Usage = true
	auth.SetProxyPurposePolicy(p)
	enabled, _, err = personalCreditsSettingAt(t.Context(), a, normal.URL, false, direct.URL)
	require.NoError(t, err)
	require.True(t, enabled)
	require.EqualValues(t, 1, localCalls.Load())
	require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), false))
	require.NoError(t, store.ReloadLocalProxyPool())
	enabled, _, err = personalCreditsSettingAt(t.Context(), a, normal.URL, false, direct.URL)
	require.NoError(t, err)
	require.True(t, enabled)
	require.EqualValues(t, 1, directCalls.Load())
	require.EqualValues(t, 1, localCalls.Load())
	require.EqualValues(t, 1, normalCalls.Load())
}

func TestPersonalCreditFailureEvidenceIsBoundedAndRedacted(t *testing.T) {
	a := &auth.Account{AccessToken: "synthetic-token-must-not-leak", AccountID: testWorkspaceUUID}
	route := "socks5://private-user:private-password@127.0.0.1:1080"
	response := &http.Response{StatusCode: 403, Header: http.Header{"Content-Type": []string{"application/json"}, "X-Request-Id": []string{"request-test"}}}
	body := []byte(`{"error":{"code":"permission_denied","message":"Bearer synthetic-token-must-not-leak via socks5://private-user:private-password@127.0.0.1:1080; permission denied"},"access_token":"ignored-token-field"}`)
	err := personalCreditFailure(a, route, false, true, response, body, nil)
	var failure *PersonalCreditError
	require.ErrorAs(t, err, &failure)
	require.Equal(t, "enable", failure.Diagnostic.Stage)
	require.Equal(t, "socks5", failure.Diagnostic.ProxyScheme)
	require.Equal(t, "127.0.0.1:1080", failure.Diagnostic.ProxyHost)
	require.Equal(t, "permission_denied", failure.Diagnostic.UpstreamCode)
	require.Equal(t, "request-test", failure.Diagnostic.RequestID)
	raw, marshalErr := json.Marshal(failure.Diagnostic)
	require.NoError(t, marshalErr)
	for _, secret := range []string{a.AccessToken, "private-user", "private-password", "ignored-token-field"} {
		require.NotContains(t, string(raw), secret)
	}
	response.Header.Set("Content-Type", "text/html")
	response.Header.Set("CF-Mitigated", "challenge")
	err = personalCreditFailure(a, route, false, false, response, []byte("<html>Just a moment cf-chl- private-response-body</html>"), nil)
	require.ErrorAs(t, err, &failure)
	require.Equal(t, "challenge", failure.Diagnostic.Kind)
	require.Empty(t, failure.Diagnostic.UpstreamMessage)
	require.NotContains(t, err.Error(), "private-response-body")
}
func TestPersonalCreditHTTP403HasTypedEvidence(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	old := auth.CurrentProxyPurposePolicy()
	defer auth.SetProxyPurposePolicy(old)
	p := old
	p.PersonalCredits = false
	auth.SetProxyPurposePolicy(p)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(403)
		fmt.Fprint(w, `{"detail":{"code":"permission_denied","message":"Insufficient permission for this account"}}`)
	}))
	defer server.Close()
	_, status, err := personalCreditsSettingAt(t.Context(), &auth.Account{AccessToken: "synthetic", AccountID: testWorkspaceUUID}, "", false, server.URL)
	require.Equal(t, 403, status)
	var failure *PersonalCreditError
	require.ErrorAs(t, err, &failure)
	require.Equal(t, "permission_denied", failure.Diagnostic.UpstreamCode)
	require.Contains(t, err.Error(), "Insufficient permission")
	require.Contains(t, failure.Diagnostic.UpstreamBody, "Insufficient permission")
}

func TestPersonalCreditOriginalErrorBodyRedactionAndBounds(t *testing.T) {
	a := &auth.Account{AccessToken: "private-actual-token", AccountID: testWorkspaceUUID}
	response := &http.Response{StatusCode: 403, Header: http.Header{"Content-Type": []string{"application/json"}}}
	body := []byte(`{"error":{"message":"Permission denied for this workspace","details":[{"reason":"Original upstream reason","request_number":12345678901234567890,"access_\u0074oken":"escaped-secret","Cookie":"cookie-secret","nested":{"password":"password-secret"}}]},"note":"private-actual-token"}`)
	err := personalCreditFailure(a, "", false, false, response, body, nil)
	var failure *PersonalCreditError
	require.ErrorAs(t, err, &failure)
	require.Contains(t, failure.Diagnostic.UpstreamBody, "Original upstream reason")
	require.Contains(t, failure.Diagnostic.UpstreamBody, "12345678901234567890")
	for _, secret := range []string{"escaped-secret", "cookie-secret", "password-secret", a.AccessToken} {
		require.NotContains(t, failure.Diagnostic.UpstreamBody, secret)
	}
	require.False(t, failure.Diagnostic.BodyTruncated)

	response.Header.Set("Content-Type", "text/html")
	err = personalCreditFailure(a, "", false, false, response, []byte(`<html><h1>Forbidden</h1><script>alert(1)</script><p>private-actual-token</p></html>`), nil)
	require.ErrorAs(t, err, &failure)
	require.Contains(t, failure.Diagnostic.UpstreamBody, "<h1>Forbidden</h1>")
	require.NotContains(t, failure.Diagnostic.UpstreamBody, a.AccessToken)

	// Incomplete JSON still masks escaped credential names before persistence.
	body = []byte(`{"access_\u0074oken":"truncated-secret","message":"` + strings.Repeat("long reason ", 1000))
	err = personalCreditFailure(a, "", false, false, response, body, nil)
	require.ErrorAs(t, err, &failure)
	require.True(t, failure.Diagnostic.BodyTruncated)
	require.LessOrEqual(t, len(failure.Diagnostic.UpstreamBody), personalCreditErrorBodyLimit)
	require.NotContains(t, failure.Diagnostic.UpstreamBody, "truncated-secret")
}
