package proxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/sjson"
)

// Deterministically publishes the same grant state that a completed credential
// refresh publishes, exactly between the executor's route resolutions. It does
// not change route flags, request content, or the values returned by Context.
type swGrantPublicationContext struct {
	context.Context
	account *auth.Account
	reads   atomic.Int32
	publish func()
}

func (c *swGrantPublicationContext) Value(key any) any {
	if _, ok := key.(codexRouteRequestKey); ok && c.reads.Add(1) == 2 {
		if c.publish != nil {
			c.publish()
			return c.Context.Value(key)
		}
		c.account.Mu().Lock()
		c.account.SIWCGranted = true
		c.account.Mu().Unlock()
	}
	return c.Context.Value(key)
}

func TestSWIsolationNativeHTTPRouteBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                                                      string
		legacy, granted, mismatch, auto, pinned, publish, compact bool
		wantNative                                                int
	}{
		{name: "sw_only_ready", granted: true},
		{name: "sw_only_unavailable"},
		{name: "sw_only_model_mismatch", granted: true, mismatch: true},
		{name: "legacy_missing_native_switch_unavailable", legacy: true, wantNative: 0},
		{name: "legacy_missing_native_switch_model_mismatch", legacy: true, granted: true, mismatch: true, wantNative: 0},
		{name: "legacy_existing_sw_session_blocks_native", legacy: true, pinned: true},
		{name: "manual_auto_keeps_sw_when_unavailable", legacy: true, auto: true},
		{name: "grant_recovers_between_route_reads", publish: true, wantNative: 0},
		{name: "pinned_sw_grant_recovers_between_route_reads", publish: true, pinned: true, wantNative: 0},
		{name: "compact_grant_recovers_between_route_reads", publish: true, compact: true, wantNative: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CODEX_OUTBOUND_SESSION_MODE", "account")
			t.Setenv("CODEX_TRANSPORT_MODE", "standard")
			t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
			h := newWindowAuthorizationHandler(t)
			off := false
			a := &auth.Account{DBID: 119711, AccessToken: "synthetic-native-token", AccountID: accountIdentitySampleAccount, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: tc.granted, CodexNative: &off, SIWCAccessToken: "synthetic-sw-token"}
			if tc.legacy {
				a.CodexNative = nil
			}
			if tc.mismatch {
				a.SIWCModels = []string{"not-this-model"}
			}
			nativeCalls := 0
			installClaudeBoundaryTransport(t, a, func(r *http.Request) (*http.Response, error) {
				nativeCalls++
				assert.Equal(t, "Bearer synthetic-native-token", r.Header.Get("Authorization"))
				assert.Equal(t, "chatgpt.com", r.URL.Host)
				assert.Contains(t, r.URL.Path, "/backend-api/codex/responses")
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"id":"resp_audit","output":[]}`)), Request: r}, nil
			})
			headers, body := accountIdentityFixture(t, false, true)
			body, err := sjson.SetBytes(body, "model", "gpt-6.1-sol")
			require.NoError(t, err)
			ctx := WithCodexIdentityStore(t.Context(), h.db)
			if tc.auto {
				ctx, err = WithCodexTestMode(ctx, "auto")
				require.NoError(t, err)
			}
			if tc.pinned {
				record := database.SessionContinuityRecord{AccountID: a.ID(), UpstreamMode: "siwc"}
				key := hashRiskIdentity("audit-pinned-root")
				record, err = h.db.CommitSessionContinuity(t.Context(), key, record)
				require.NoError(t, err)
				ctx = context.WithValue(ctx, sessionOutboundEpochContextKey{}, &sessionOutboundEpoch{handler: h, key: key, record: record})
			}
			var interleaving *swGrantPublicationContext
			if tc.publish {
				interleaving = &swGrantPublicationContext{Context: ctx, account: a}
				ctx = interleaving
			}
			var response *http.Response
			if tc.compact {
				response, err = ExecuteCompactRequest(ctx, a, body, "audit-session", "", "audit-key", nil, headers)
			} else {
				response, err = ExecuteRequest(ctx, a, body, "audit-session", "", "audit-key", nil, headers, false)
			}
			if response != nil && response.Body != nil {
				require.NoError(t, response.Body.Close())
			}
			assert.Equal(t, tc.wantNative, nativeCalls, "unexpected native HTTP dispatch: err=%v", err)
			if tc.wantNative > 0 {
				require.NoError(t, err)
			} else {
				require.Error(t, err, "SW has no executor binding in this isolation test, so it must stop locally")
			}
			if interleaving != nil {
				assert.Equal(t, int32(1), interleaving.reads.Load())
				assert.False(t, *a.CodexNative, "the native switch remained OFF throughout")
			}
			t.Logf("native_http_requests=%d native_switch_missing=%v grant_recovery_interleaving=%v result_error=%v", nativeCalls, tc.legacy, tc.publish, err)
		})
	}
}

func TestSWIsolationExpiredChildPoolRecoveryHTTPBoundary(t *testing.T) {
	t.Setenv("CODEX_OUTBOUND_SESSION_MODE", "account")
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
	e, account, sw, db := siwcMultiRuntime(t)
	require.NoError(t, db.UpdateCredentials(t.Context(), account.ID(), map[string]interface{}{"access_token": "synthetic-native-token", "account_id": accountIdentitySampleAccount, "codex_native_enabled": false}))
	updateExpiry := func(id string, expiry time.Time) {
		r, err := db.GetSIWCRecord(t.Context(), id)
		require.NoError(t, err)
		r, err = db.ClaimSIWCRecord(t.Context(), id, r.Revision)
		require.NoError(t, err)
		credential, err := auth.SIWCCredentialsFromRecord(r)
		require.NoError(t, err)
		credential.ExpiresAt = expiry
		fields, err := auth.SIWCCredentialFields(credential)
		require.NoError(t, err)
		require.NoError(t, db.SaveSIWCRecord(t.Context(), r, fields, r.ProxyURL))
		require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), account.ID()))
	}
	for _, id := range []string{"agent-0", "agent-1"} {
		updateExpiry(id, time.Now().Add(-time.Minute))
	}
	require.False(t, account.SIWCSupportsModel("gpt-6-astra"))
	require.False(t, account.CodexRouteAllows("native", "gpt-6-astra", false))
	nativeCalls := 0
	installClaudeBoundaryTransport(t, account, func(r *http.Request) (*http.Response, error) {
		nativeCalls++
		assert.Equal(t, "https://chatgpt.com/backend-api/codex/responses", r.URL.String())
		assert.Equal(t, "Bearer synthetic-native-token", r.Header.Get("Authorization"))
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"output":[]}`)), Request: r}, nil
	})
	base := WithCodexIdentityStore(t.Context(), db)
	base = context.WithValue(base, siwcBindingKey{}, &siwcRequestBinding{executor: e, owner: "audit-owner", session: "audit-session", stream: true})
	ctx := &swGrantPublicationContext{Context: base, account: account, publish: func() { updateExpiry("agent-0", time.Now().Add(time.Hour)) }}
	headers, body := accountIdentityFixture(t, false, true)
	body, err := sjson.SetBytes(body, "model", "gpt-6-astra")
	require.NoError(t, err)
	response, err := ExecuteRequest(ctx, account, body, "audit-session", "", "audit-key", nil, headers, false)
	require.Error(t, err)
	require.Nil(t, response)
	require.Zero(t, nativeCalls)
	require.Empty(t, sw.snapshot())
	// On a fresh attempt the recovered child is selected only on SW.
	response, err = ExecuteRequest(ctx, account, body, "audit-session", "", "audit-key", nil, headers, false)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	assert.Zero(t, nativeCalls)
	assert.Len(t, sw.snapshot(), 1)
	assert.False(t, *account.CodexNative)
	t.Logf("real_child_pool_refresh: native_http_requests=%d sw_requests=%d native_enabled=%v", nativeCalls, len(sw.snapshot()), *account.CodexNative)
}

func TestSWIsolationQuotaResetDoesNotEnableNativeRoute(t *testing.T) {
	e, account, _, _ := siwcMultiRuntime(t)
	require.True(t, RequestUsesSIWC(t.Context(), account, "gpt-6-astra"))
	e.store.MarkSIWCUsageLimited(account, time.Now().Add(time.Hour))
	checkpoint := account.CaptureSIWCUsageReset()
	require.True(t, RequestUsesSIWC(t.Context(), account, "gpt-6-astra"), "quota pause itself must not choose a different route")
	started := time.Now()
	account.SetUsageSnapshot7dAt(1, time.Now().Add(24*time.Hour), 7*24*3600, started)
	require.True(t, e.store.RecoverSIWCUsageAfterReset(account, checkpoint, started))
	require.True(t, RequestUsesSIWC(t.Context(), account, "gpt-6-astra"))
	require.False(t, account.CodexRouteAllows("native", "gpt-6-astra", false))
	t.Log("quota pause and confirmed quota recovery both keep the SW route; neither enables native")
}
