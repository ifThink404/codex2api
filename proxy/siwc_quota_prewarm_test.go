package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestModelQuotaPreservesIdleSocketAndSkipsColdHandshake(t *testing.T) {
	h, row, _ := newModelQuotaTestHandler(t, 1, "", true)
	exec, account, mock := siwcTestRuntime(t)
	account.SIWCTransport = "auto"
	do := func(e *siwcExecutor, a *auth.Account) error {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		state := &apiKeyModelRequestQuota{db: h.db, keyID: row.ID, requestID: NewUpstreamSessionUUID(), rules: row.Limits.ModelRequestLimits}
		ctx = context.WithValue(ctx, apiKeyModelRequestContextKey{}, state)
		resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "hello")), "proxy-a", "local-quota-fixture", "session-a")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, err = io.Copy(io.Discard, resp.Body)
		require.Equal(t, 200, resp.StatusCode)
		return err
	}
	check := func(phase string, m *siwcMock, handshakes int64, sends int) {
		t.Helper()
		t.Logf("%s handshakes=%d inference_frames=%d", phase, m.handshakes.Load(), len(m.snapshot()))
		require.Equal(t, handshakes, m.handshakes.Load())
		require.Len(t, m.snapshot(), sends)
	}
	require.NoError(t, do(exec, account))
	check("first allowed", mock, 1, 1)
	err := do(exec, account)
	require.NotNil(t, apiKeyModelRequestError(err))
	require.Equal(t, 429, apiKeyModelRequestError(err).status)
	check("denied on warm pool", mock, 1, 1)
	cold, coldAccount, coldMock := siwcTestRuntime(t)
	coldAccount.SIWCTransport = "auto"
	err = do(cold, coldAccount)
	require.NotNil(t, apiKeyModelRequestError(err))
	require.Equal(t, 429, apiKeyModelRequestError(err).status)
	check("denied on cold pool", coldMock, 0, 0)
	row.Limits.ModelRequestLimits[0].MaxRequests = 3
	require.NoError(t, h.db.UpdateAPIKeyLimits(t.Context(), row.ID, row.Limits))
	require.NoError(t, do(exec, account))
	check("next allowed on original pool", mock, 1, 2)
	require.NoError(t, do(exec, account))
	check("control: two allowed in succession", mock, 1, 3)
}

func TestPrewarmPreservesTransportOperation(t *testing.T) {
	for _, tc := range []struct {
		name string
		bps  bool
	}{{"native_http", false}, {"bps", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CODEX_OUTBOUND_SESSION_MODE", "account")
			t.Setenv("CODEX_TRANSPORT_MODE", "standard")
			db, err := database.New("sqlite", filepath.Join(t.TempDir(), "local.db"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			acc := &auth.Account{DBID: 1695, AccountID: accountIdentitySampleAccount, AccessToken: "test-access", CodexBPS: tc.bps, CodexInstallationID: "account-device", PlanType: "pro"}
			var requests int
			var field, path string
			installClaudeBoundaryTransport(t, acc, func(r *http.Request) (*http.Response, error) {
				requests++
				raw, e := io.ReadAll(r.Body)
				require.NoError(t, e)
				field = gjson.GetBytes(raw, "generate").Raw
				path = r.URL.Path
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"id":"response-test","model":"gpt-6-astra","output":[]}`)), Request: r}, nil
			})
			headers, body := accountIdentityFixture(t, false, true)
			body, err = sjson.SetBytes(body, "generate", false)
			require.NoError(t, err)
			c := transportTestContext()
			attachUserAgentAudit(c)
			ctx := WithCodexIdentityStore(c.Request.Context(), db)
			resp, err := ExecuteRequest(ctx, acc, body, "cache", "", "test-key", nil, headers, tc.bps)
			if resp != nil {
				_ = resp.Body.Close()
			}
			t.Logf("prewarm %s requests=%d path=%q generate=%q error_present=%v", tc.name, requests, path, field, err != nil)
			require.Error(t, err)
			require.Zero(t, requests)
			if tc.bps {
				require.ErrorIs(t, err, errBPSPrewarmUnsupported)
				body, err = sjson.DeleteBytes(body, "generate")
				require.NoError(t, err)
				resp, err = ExecuteRequest(ctx, acc, body, "cache", "", "test-key", nil, headers, true)
				require.NoError(t, err)
				if resp != nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				require.Equal(t, 1, requests)
			}
		})
	}
	for _, mode := range []string{"ws", "http"} {
		t.Run("sw_"+mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			body, err := sjson.Set(siwcTestBody("", "hello"), "generate", false)
			require.NoError(t, err)
			siwcTestCall(t, e, a, t.Name(), body)
			seen := m.snapshot()
			require.Len(t, seen, 1)
			field := gjson.GetBytes(seen[0].Body, "generate").Raw
			t.Logf("prewarm sw_%s requests=%d generate=%q", mode, len(seen), field)
			require.Equal(t, "false", field)
		})
	}
}

func TestBPSPrewarmKeepsDownstreamSocketUsable(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	h, row, router := newModelQuotaTestHandler(t, 3, "", true)
	account := h.store.Accounts()[0]
	account.Mu().Lock()
	account.CodexBPS, account.AccountID = true, accountIdentitySampleAccount
	account.Mu().Unlock()
	var sent atomic.Int32
	installClaudeBoundaryTransport(t, account, func(r *http.Request) (*http.Response, error) {
		sent.Add(1)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(modelQuotaSSE)), Request: r}, nil
	})
	server := httptest.NewServer(router)
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Authorization": {"Bearer " + modelQuotaTestKey}})
	require.NoError(t, err)
	defer conn.Close()
	for turn, frame := range []string{`{"type":"response.create","model":"gpt-6-astra","input":"hi","generate":false}`, `{"type":"response.create","model":"gpt-6-astra","input":"hi"}`} {
		require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(frame)))
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		for {
			_, data, err := conn.ReadMessage()
			require.NoError(t, err)
			kind := gjson.GetBytes(data, "type").String()
			if kind == "error" {
				require.Zero(t, turn, string(data))
				require.Equal(t, "invalid_request", gjson.GetBytes(data, "error.code").String(), string(data))
				break
			}
			if kind == "response.completed" {
				require.Equal(t, 1, turn)
				break
			}
		}
		require.EqualValues(t, turn, sent.Load())
		usage, err := h.db.GetAPIKeyModelRequestUsage(t.Context(), row.ID, row.Limits.ModelRequestLimits, time.Now())
		require.NoError(t, err)
		require.Len(t, usage, 1)
		require.EqualValues(t, turn, usage[0].Used)
	}
}
