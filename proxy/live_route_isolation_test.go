package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestLiveRejectsNonNativeRoutesBeforeHTTPAndSideband(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Location", "/backend-api/codex/rtc_route_test")
		_, _ = w.Write([]byte("v=0\r\n"))
	}))
	t.Cleanup(upstream.Close)
	previousURL := liveCallsURLForTest
	liveCallsURLForTest = upstream.URL
	t.Cleanup(func() { liveCallsURLForTest = previousURL })
	var dials atomic.Int32
	previousDial := liveSidebandDialForTest
	liveSidebandDialForTest = func(context.Context, *liveCallRecord, http.Header) (*websocket.Conn, error) {
		dials.Add(1)
		return nil, errors.New("synthetic dial stop")
	}
	t.Cleanup(func() { liveSidebandDialForTest = previousDial })
	for _, tc := range []struct {
		name    string
		account *auth.Account
	}{
		{"sw_with_retained_native_token", &auth.Account{DBID: 971187, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, AccessToken: "synthetic-native", CodexNative: new(true)}},
		{"native_disabled", &auth.Account{DBID: 971188, AccessToken: "synthetic-native", CodexNative: new(false)}},
		{"bps_only", &auth.Account{DBID: 971189, AccessToken: "synthetic-native", CodexBPS: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1})
			t.Cleanup(store.Stop)
			store.AddAccount(tc.account)
			h := NewHandler(store, nil, nil, nil)
			request := &liveCallRequest{SDP: "v=0", Session: json.RawMessage(`{"model":"gpt-live"}`)}
			before := calls.Load()
			response, _, _, _, err := h.createUpstreamLiveCall(t.Context(), tc.account, request, "synthetic-attestation", nil, "")
			require.Error(t, err)
			require.Nil(t, response)
			require.Equal(t, before, calls.Load(), "Live must not use another route's retained credential")
			require.False(t, liveAccountFilter(tc.account))
			ciphertext, err := encryptLiveAttestation("synthetic-attestation", h.liveAttestationSecret())
			require.NoError(t, err)
			record := &liveCallRecord{CallID: "rtc_route_test", CallHash: "synthetic-live", AccountID: tc.account.ID(), AttestationCiphertext: ciphertext, AttestationSource: "account_or_server"}
			headers, err := h.liveSidebandHeaders(t.Context(), record)
			require.Error(t, err)
			require.Nil(t, headers)
			beforeDial := dials.Load()
			_, err = h.dialLiveSideband(t.Context(), record)
			require.Error(t, err)
			require.Equal(t, beforeDial, dials.Load())
			// An explicit configuration change back to native restores both
			// user-requested paths, without weakening the denied-route checks.
			tc.account.SIWCEnabled, tc.account.CodexBPS, tc.account.CodexNative = false, false, new(true)
			response, _, _, _, err = h.createUpstreamLiveCall(t.Context(), tc.account, request, "synthetic-attestation", nil, "")
			require.NoError(t, err)
			require.NotNil(t, response)
			require.Equal(t, before+1, calls.Load())
			_, err = h.dialLiveSideband(t.Context(), record)
			require.EqualError(t, err, "synthetic dial stop")
			require.Equal(t, beforeDial+1, dials.Load())
		})
	}
}
