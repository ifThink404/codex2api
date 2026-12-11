package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func siwcMultiRuntime(t *testing.T, concurrency ...int) (*siwcExecutor, *auth.Account, *siwcMock, *database.DB) {
	t.Helper()
	return siwcMultiRuntimeAtPath(t, filepath.Join(t.TempDir(), "multi.db"), concurrency...)
}

func siwcMultiRuntimeAtPath(t *testing.T, path string, concurrency ...int) (*siwcExecutor, *auth.Account, *siwcMock, *database.DB) {
	t.Helper()
	e, _, mock := siwcTestRuntime(t)
	db, err := database.New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	var accountID int64
	for i := 0; i < 2; i++ {
		id := fmt.Sprint("agent-", i)
		v := &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_" + id, Subject: "subject", Email: "same@example.test", AccessToken: "at-" + id, RefreshToken: "rt-" + id, ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
		fields, err := auth.SIWCCredentialFields(v)
		require.NoError(t, err)
		_, accountID, _, err = db.SaveNewSIWCAuthorization(context.Background(), &database.SIWCRecord{ID: id, ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, accountID)
		require.NoError(t, err)
		// These routing/capacity fixtures represent already-used authorizations.
		_, err = db.SaveSIWCAgentWarmup(t.Context(), accountID, id, database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli()})
		require.NoError(t, err)
	}
	limit := 4
	if len(concurrency) > 0 {
		limit = concurrency[0]
	}
	s := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: limit})
	t.Cleanup(s.Stop)
	require.NoError(t, s.LoadAccountByID(context.Background(), accountID))
	e.store = s
	e.credentials = s.SIWCAccountCredentialsAfterRejection
	return e, s.FindByID(accountID), mock, db
}

func TestSIWCDisabledManualTestUsesHTTPAndCurrentParentProxy(t *testing.T) {
	for _, mode := range []string{"http", "ws", "auto"} {
		t.Run(mode, func(t *testing.T) {
			e, a, _, db := siwcMultiRuntime(t)
			for _, id := range []string{"agent-0", "agent-1"} {
				require.NoError(t, db.PatchSIWCAgent(t.Context(), a.ID(), id, map[string]interface{}{"enabled": false}))
			}
			require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), a.ID()))
			e.store.ApplyAccountEnabled(a.ID(), false)
			a.SIWCTransport = mode
			e.endpoint = "http://siwc-proxy-target.invalid/v1/responses"
			e.client = newSIWCExecutor(nil).client // real proxy transport, no injected direct client
			if mode == "auto" {
				e.maxPayload = 128
			}
			firstProxy, secondProxy := &siwcMock{}, &siwcMock{}
			for _, mock := range []*siwcMock{firstProxy, secondProxy} {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "siwc-proxy-target.invalid", r.Host)
					mock.ServeHTTP(w, r)
				}))
				defer server.Close()
				e.store.ApplyAccountProxyURL(a.ID(), server.URL)
				ctx := context.WithValue(auth.WithSIWCManualTest(auth.WithSIWCRegistration(t.Context(), "agent-1")), siwcAccountTestKey{}, true)
				resp, err := e.execute(ctx, a, []byte(siwcTestBody("", strings.Repeat("proxy test ", 64))), e.store.ResolveProxyForAccount(a), t.Name(), "manual-proxy-test")
				require.NoError(t, err)
				data, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				require.Contains(t, string(data), "response.completed")
				requests := mock.snapshot()
				require.Len(t, requests, 1)
				require.Equal(t, "Bearer at-agent-1", requests[0].Header.Get("Authorization"))
				require.Equal(t, "http", requests[0].Transport)
				assertSIWCMinimalSessionIdentity(t, requests[0].Body, requests[0].Header)
				require.Zero(t, mock.handshakes.Load())
				require.Equal(t, mode, a.SIWCTransport, "tests must not change inference configuration")
			}
			require.Len(t, firstProxy.snapshot(), 1, "changing parent proxy must not reuse the old route")
			_, err := e.execute(t.Context(), a, []byte(siwcTestBody("", "normal request")), e.store.ResolveProxyForAccount(a), t.Name(), "normal")
			require.ErrorContains(t, err, "siwc_agent_unavailable")
			require.Len(t, secondProxy.snapshot(), 1, "normal dispatch remains paused")
			e.close()
			rows, waiting := a.SIWCAgentSnapshots()
			require.Zero(t, waiting)
			for _, row := range rows {
				require.False(t, row.Enabled)
				require.Zero(t, row.Inflight)
			}
		})
	}
}

func TestSIWCMultiAgentContinuationPreservesFilesAndNamespace(t *testing.T) {
	e, a, m, db := siwcMultiRuntime(t)
	owner := t.Name()
	body := `{"model":"gpt-6-astra","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":"read attachments"},{"type":"input_image","image_url":"data:image/png;base64,eA=="},{"type":"input_file","filename":"doc.pdf","file_data":"data:application/pdf;base64,eA=="}]},{"type":"function_call","call_id":"call-a","name":"js","namespace":"functions","arguments":"{}"},{"type":"function_call_output","call_id":"call-a","output":"done"}]}`
	first := siwcTestCall(t, e, a, owner, body)
	second := siwcTestCall(t, e, a, owner, siwcTestBody(first, "continue"))
	requests := m.snapshot()
	require.Equal(t, requests[0].Connection, requests[1].Connection)
	require.Equal(t, "Bearer at-agent-0", requests[1].Header.Get("Authorization"))
	require.Len(t, gjson.GetBytes(requests[1].Body, "input").Array(), 1)
	// Disable the bound grant. Restore portable history on a separate identity.
	require.NoError(t, db.UpdateSIWCAgent(context.Background(), a.ID(), "agent-0", database.SIWCAgentSettings{Enabled: false}))
	require.NoError(t, e.store.ReloadSIWCAccount(context.Background(), a.ID()))
	siwcTestCall(t, e, a, owner, siwcTestBody(second, "after switch"))
	requests = m.snapshot()
	last := requests[2]
	require.Equal(t, "Bearer at-agent-1", last.Header.Get("Authorization"))
	require.NotEqual(t, requests[0].Connection, last.Connection)
	require.False(t, gjson.GetBytes(last.Body, "previous_response_id").Exists())
	require.Contains(t, string(last.Body), "doc.pdf")
	require.Contains(t, string(last.Body), "data:image/png")
	require.Contains(t, string(last.Body), `"namespace":"functions"`)
	require.Contains(t, string(last.Body), `"call_id":"call-a"`)
	rows, _ := a.SIWCAgentSnapshots()
	for _, r := range rows {
		require.Zero(t, r.Inflight, "idle WS must not occupy execution slots")
	}
}

func TestSIWCMultiAgentFullInputSwitchDropsOpaqueIdentity(t *testing.T) {
	e, a, m, db := siwcMultiRuntime(t)
	owner := t.Name()
	siwcTestCall(t, e, a, owner, siwcTestBody("", "start"))
	require.NoError(t, db.UpdateSIWCAgent(context.Background(), a.ID(), "agent-0", database.SIWCAgentSettings{Enabled: false}))
	require.NoError(t, e.store.ReloadSIWCAccount(context.Background(), a.ID()))
	body := `{"model":"gpt-6-astra","stream":true,"input":[{"type":"reasoning","encrypted_content":"old-client-secret","summary":[]},{"role":"user","content":"continue"}]}`
	ctx := context.WithValue(context.Background(), siwcBindingKey{}, &siwcRequestBinding{owner: owner})
	resp, err := e.execute(ctx, a, []byte(body), "", owner, "session-a")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	resp.Body.Close()
	last := m.snapshot()[1]
	require.NotContains(t, string(last.Body), "old-client-secret")
}

func TestSIWCMultiAgentHTTPLeaseLivesUntilEOFAndAuthFailureIsScoped(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	a.SIWCTransport = "http"
	resp, err := e.execute(context.Background(), a, []byte(siwcTestBody("", "first")), "", t.Name(), "session")
	require.NoError(t, err)
	rows, _ := a.SIWCAgentSnapshots()
	total := 0
	for _, r := range rows {
		total += r.Inflight
	}
	require.Equal(t, 1, total)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	resp.Body.Close()
	rows, _ = a.SIWCAgentSnapshots()
	for _, r := range rows {
		require.Zero(t, r.Inflight)
	}
	// A 401 for one registration must not reach parent auto-clean handling.
	e.client = func(string) (*http.Client, error) { return &http.Client{Transport: siwcAgentRejectTransport{}}, nil }
	resp, err = e.execute(context.Background(), a, []byte(siwcTestBody("", "rejected")), "", t.Name(), "session")
	require.NoError(t, err)
	require.Equal(t, 401, resp.StatusCode)
	defer resp.Body.Close()
	require.True(t, auth.SIWCAgentCredentialRejected(resp.Request.Context()))
	h := &Handler{store: e.store}
	h.applyCooldownForModel(a, 401, []byte(`{"error":{"code":"invalid_token"}}`), resp, "gpt-6-astra")
	require.Equal(t, auth.StatusReady, a.Status)
	require.True(t, a.SIWCSupportsModel("gpt-6-astra"))
	require.Zero(t, a.Disabled)
	raw, _ := json.Marshal(rows)
	require.NotContains(t, string(raw), "at-agent")
	require.NotContains(t, string(raw), "oaiapp_")
}

type siwcAgentRejectTransport struct{}

func (siwcAgentRejectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 401, Header: make(http.Header), Body: io.NopCloser(&fixedSIWCBody{}), Request: r}, nil
}

type fixedSIWCBody struct{ done bool }

func (b *fixedSIWCBody) Read(p []byte) (int, error) {
	if b.done {
		return 0, io.EOF
	}
	b.done = true
	return copy(p, `{"error":{"code":"invalid_token"}}`), nil
}

func TestOrderedAgentRouteChangesActualHTTPProxy(t *testing.T) {
	e, a, _, db := siwcMultiRuntime(t)
	a.SIWCTransport = "http"
	e.endpoint = "http://ordered-route-target.invalid/v1/responses"
	e.client = newSIWCExecutor(nil).client
	first, second := &siwcMock{}, &siwcMock{}
	p1 := httptest.NewServer(first)
	defer p1.Close()
	p2 := httptest.NewServer(second)
	defer p2.Close()
	e.store.ApplyAccountProxyURL(a.ID(), p1.URL)
	ctx := auth.WithSIWCRegistration(t.Context(), "agent-0")
	run := func() {
		t.Helper()
		resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "route test")), p1.URL, t.Name(), "fixed-session")
		require.NoError(t, err)
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Contains(t, string(data), "response.completed")
	}
	o := database.SIWCRouteOrder{Enabled: true, Lines: []database.SIWCRouteLine{{ID: "line-jp", Name: "Tokyo", URL: p2.URL, Enabled: true}, {ID: "primary", Enabled: true}}}
	require.NoError(t, db.SaveSIWCRouteOrder(ctx, o))
	require.NoError(t, e.store.ReloadSIWCRouteOrder(ctx))
	run()
	require.Len(t, second.snapshot(), 1)
	require.Empty(t, first.snapshot())
	o.Revision = 1
	o.Lines[0], o.Lines[1] = o.Lines[1], o.Lines[0]
	require.NoError(t, db.SaveSIWCRouteOrder(ctx, o))
	require.NoError(t, e.store.ReloadSIWCRouteOrder(ctx))
	run()
	require.Len(t, first.snapshot(), 1)
	require.Len(t, second.snapshot(), 1)
	require.Equal(t, first.snapshot()[0].Header.Get("Authorization"), second.snapshot()[0].Header.Get("Authorization"))
}
