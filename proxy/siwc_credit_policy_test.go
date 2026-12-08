package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestPersonalCreditPermissionDisableWire(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	policy, resin := auth.CurrentProxyPurposePolicy(), GetResinConfig()
	t.Cleanup(func() { auth.SetProxyPurposePolicy(policy); SetResinConfig(resin) })
	p := policy
	p.PersonalCredits = false
	auth.SetProxyPurposePolicy(p)
	SetResinConfig(nil)
	var methods []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		require.Equal(t, "Bearer synthetic", r.Header.Get("Authorization"))
		if r.Method == http.MethodPatch {
			require.Equal(t, "false", r.URL.Query().Get("value"))
			require.Equal(t, personalCreditsFeature, r.URL.Query().Get("feature"))
			w.WriteHeader(204)
			return
		}
		fmt.Fprint(w, `{"settings":{"can_consume_personal_credits_chatpass":false}}`)
	}))
	defer server.Close()
	a := &auth.Account{AccessToken: "synthetic", AccountID: testWorkspaceUUID}
	off := false
	_, status, err := personalCreditsPermissionAt(t.Context(), a, "", &off, server.URL)
	require.NoError(t, err)
	require.Equal(t, 204, status)
	enabled, _, err := personalCreditsPermissionAt(t.Context(), a, "", nil, server.URL)
	require.NoError(t, err)
	require.False(t, enabled)
	require.Equal(t, []string{"PATCH", "GET"}, methods)
}

func TestSIWCCreditConditionNeverWaitsForPermissionConfirmation(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			e, a, mock, _ := siwcMultiRuntime(t)
			a.SIWCTransport = transport
			yes := true
			e.store.ApplyAccountCredit(a.ID(), &yes, &yes)
			e.store.SetSIWCCreditPolicy(database.SIWCCreditPolicyConfig{RequireFullQuota: true})
			a.SetUsageSnapshot5h(20, time.Now().Add(time.Hour))
			body := siwcTestBody("", "synthetic prompt")
			resp, err := e.execute(context.Background(), a, []byte(body), "", "owner", "session")
			require.NoError(t, err)
			require.Equal(t, 200, resp.StatusCode)
			drainSIWCTestResponse(t, resp)
			require.Len(t, mock.snapshot(), 1)
			a.SetUsageSnapshot5h(100, time.Now().Add(time.Hour))
			resp, err = e.execute(t.Context(), a, []byte(body), "", "owner", "next-session")
			require.NoError(t, err)
			drainSIWCTestResponse(t, resp)
			require.Len(t, mock.snapshot(), 2)
		})
	}
}

func drainSIWCTestResponse(t *testing.T, resp *http.Response) {
	t.Helper()
	defer resp.Body.Close()
	require.NoError(t, ReadSSEStreamWithEvent(resp.Body, func(_ string, _ []byte) bool { return true }))
}
