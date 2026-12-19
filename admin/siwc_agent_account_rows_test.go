package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func siwcAccountRowsFixture(t *testing.T) (*Handler, *gin.Engine, int64) {
	t.Helper()
	db := newTestAdminDB(t)
	ctx := context.Background()
	var parentID int64
	for i := 0; i < 2; i++ {
		id := fmt.Sprintf("row-agent-%d", i)
		credentials := &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_" + id, Subject: "same-subject", Email: "same@example.test", AccessToken: "at-" + id, RefreshToken: "rt-" + id, ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
		fields, err := auth.SIWCCredentialFields(credentials)
		require.NoError(t, err)
		_, parentID, _, err = db.SaveNewSIWCAuthorization(ctx, &database.SIWCRecord{ID: id, ClientID: credentials.ClientID, Subject: credentials.Subject, Credentials: fields}, parentID)
		require.NoError(t, err)
		// Most row tests exercise existing, fully warmed accounts.
		_, err = db.SaveSIWCAgentWarmup(ctx, parentID, id, database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli()})
		require.NoError(t, err)
	}
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 5, TestModel: "gpt-6-astra"})
	t.Cleanup(store.Stop)
	require.NoError(t, store.LoadAccountByID(ctx, parentID))
	h := &Handler{db: db, store: store}
	r := gin.New()
	r.GET("/accounts/:id/test", h.TestConnection)
	r.PATCH("/accounts/:id/enabled", h.ToggleAccountEnabled)
	r.GET("/siwc/accounts/:account_id/agents", h.ListSIWCAgents)
	r.PATCH("/registrations/:id/agent", h.UpdateSIWCAgent)
	r.POST("/registrations/:id/test", h.TestSIWCAgent)
	return h, r, parentID
}

func agentRowsRequest(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w
}

func TestSIWCAgentUsesStandardTestDiagnosticsWithSelectedRegistration(t *testing.T) {
	h, r, parentID := siwcAccountRowsFixture(t)
	var chosen string
	h.executeSIWCTest = func(ctx context.Context, a *auth.Account, payload []byte, proxyURL string) (*http.Response, error) {
		lease, err := h.store.AcquireSIWCAgent(ctx, a, "test", "", "", "gpt-6-astra")
		require.NoError(t, err)
		chosen = lease.RegistrationID
		lease.Close()
		stream := "data: {\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}\n\n" +
			"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-child\",\"model\":\"gpt-6-astra\",\"status\":\"completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":2,\"total_tokens\":12}}}\n\n"
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
	}
	w := agentRowsRequest(r, "GET", fmt.Sprintf("/accounts/%d/test?model=gpt-6-astra&test_mode=auto&siwc_registration_id=row-agent-1", parentID), "")
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, "row-agent-1", chosen, "must not choose the default/sibling grant")
	require.Contains(t, w.Body.String(), `"type":"test_complete"`)
	require.Contains(t, w.Body.String(), `"codex_diagnostics"`)
	require.Contains(t, w.Body.String(), `"response_id":"resp-child"`)
	require.Contains(t, w.Body.String(), `"input_tokens":10`)
	rows, _ := h.store.FindByID(parentID).SIWCAgentSnapshots()
	require.Zero(t, rows[0].Requests5m)
	require.Equal(t, 1, rows[1].Requests5m)
}

func TestSIWCAgentTestRejectsInvalidTargetWithoutCallingSiblingOrCodex(t *testing.T) {
	h, r, parentID := siwcAccountRowsFixture(t)
	h.executeSIWCTest = func(context.Context, *auth.Account, []byte, string) (*http.Response, error) {
		t.Fatal("invalid targeted test must fail before upstream execution")
		return nil, nil
	}
	ctx := context.Background()
	foreignID, err := h.db.InsertAccountWithCredentials(ctx, "foreign", map[string]interface{}{"email": "foreign@example.test", "access_token": "unused-native-token"}, "")
	require.NoError(t, err)
	require.NoError(t, h.store.LoadAccountByID(ctx, foreignID))
	for _, query := range []string{
		fmt.Sprintf("/accounts/%d/test?siwc_registration_id=missing", parentID),
		fmt.Sprintf("/accounts/%d/test?siwc_registration_id=row-agent-1", foreignID),
		fmt.Sprintf("/accounts/%d/test?siwc_registration_id=row-agent-1&test_mode=codex", parentID),
		fmt.Sprintf("/accounts/%d/test?siwc_registration_id=row-agent-1&test_mode=bps", parentID),
	} {
		w := agentRowsRequest(r, "GET", query, "")
		require.Equal(t, 400, w.Code, w.Body.String())
	}
	path := fmt.Sprintf("/accounts/%d/test?siwc_registration_id=row-agent-1&model=gpt-6-astra", parentID)
	require.NoError(t, h.db.PatchSIWCAgent(ctx, parentID, "row-agent-1", map[string]interface{}{"allowed_models": []string{"only-child-model"}}))
	require.NoError(t, h.store.ReloadSIWCAccount(ctx, parentID))
	w := agentRowsRequest(r, "GET", path, "")
	require.Equal(t, 400, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "所选智能体不支持")
	require.NoError(t, h.db.PatchSIWCAgent(ctx, parentID, "row-agent-1", map[string]interface{}{"enabled": false}))
	require.NoError(t, h.store.ReloadSIWCAccount(ctx, parentID))
	w = agentRowsRequest(r, "GET", path, "")
	require.Equal(t, 400, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "所选智能体不支持")
	h.store.ApplyAccountEnabled(parentID, false)
	w = agentRowsRequest(r, "GET", path, "")
	require.Equal(t, 400, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "所选智能体不支持", "manual tests still enforce model scope while paused")
}

func TestSIWCManualTestsAllowDisabledParentAndChildrenWithoutEnabling(t *testing.T) {
	h, r, parentID := siwcAccountRowsFixture(t)
	ctx := context.Background()
	for _, id := range []string{"row-agent-0", "row-agent-1"} {
		require.NoError(t, h.db.PatchSIWCAgent(ctx, parentID, id, map[string]interface{}{"enabled": false}))
	}
	require.NoError(t, h.db.SetAccountEnabled(ctx, parentID, false))
	require.NoError(t, h.store.ReloadSIWCAccount(ctx, parentID))
	a := h.store.FindByID(parentID)
	h.store.ApplyAccountEnabled(parentID, false)
	var chosen string
	wantProxy := "http://parent-current.example:8080"
	require.NoError(t, h.db.SetAccountProxyURLs(ctx, map[int64]string{parentID: wantProxy}))
	h.store.ApplyAccountProxyURL(parentID, wantProxy)
	h.executeSIWCTest = func(ctx context.Context, account *auth.Account, body []byte, proxyURL string) (*http.Response, error) {
		require.Equal(t, wantProxy, proxyURL)
		require.EqualValues(t, 1, atomic.LoadInt32(&account.DispatchPaused))
		lease, err := h.store.AcquireSIWCAgent(ctx, account, "manual-test", "", "", "gpt-6-astra")
		require.NoError(t, err)
		chosen = lease.RegistrationID
		// Another request does not inherit the test's exception while it runs.
		_, normalErr := h.store.AcquireSIWCAgent(context.Background(), account, "public", "", "", "gpt-6-astra")
		require.ErrorContains(t, normalErr, "parent account is disabled")
		lease.Close()
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader("data: {\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-disabled-test\",\"status\":\"completed\",\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n"))}, nil
	}
	for _, query := range []string{"test_mode=auto", "test_mode=siwc", "test_mode=siwc&siwc_registration_id=row-agent-1"} {
		w := agentRowsRequest(r, "GET", fmt.Sprintf("/accounts/%d/test?model=gpt-6-astra&%s", parentID, query), "")
		require.Equal(t, 200, w.Code, w.Body.String())
		require.Contains(t, w.Body.String(), `"success":true`, w.Body.String())
		if strings.Contains(query, "siwc_registration_id") {
			require.Equal(t, "row-agent-1", chosen)
		}
	}
	w := agentRowsRequest(r, "POST", "/registrations/row-agent-1/test", `{"model":"gpt-6-astra"}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"status":"success"`)
	require.Equal(t, "row-agent-1", chosen)
	batchCtx, err := proxy.WithCodexTestMode(ctx, "auto")
	require.NoError(t, err)
	status, message := h.runSingleBatchTest(batchCtx, a)
	require.Equal(t, "success", status, message)
	require.EqualValues(t, 1, atomic.LoadInt32(&a.DispatchPaused))
	row, err := h.db.GetAccountByID(ctx, parentID)
	require.NoError(t, err)
	require.False(t, row.Enabled)
	agents, err := h.db.ListSIWCAgents(ctx, parentID)
	require.NoError(t, err)
	for _, child := range agents {
		require.False(t, child.Settings.Enabled)
	}
	rows, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	for _, child := range rows {
		require.Zero(t, child.Inflight)
		require.False(t, child.Enabled)
	}
	require.False(t, a.SIWCSupportsModel("gpt-6-astra"))
}

func TestSIWCParentGatePreservesIndependentChildPreferences(t *testing.T) {
	h, r, parentID := siwcAccountRowsFixture(t)
	ctx := context.Background()
	patch := func(path, body string) {
		w := agentRowsRequest(r, "PATCH", path, body)
		require.Equal(t, 200, w.Code, w.Body.String())
	}
	parentPath := fmt.Sprintf("/accounts/%d/enabled", parentID)
	patch("/registrations/row-agent-0/agent", `{"enabled":false}`)
	patch(parentPath, `{"enabled":false}`)
	patch("/registrations/row-agent-0/agent", `{"enabled":true}`)
	patch("/registrations/row-agent-1/agent", `{"enabled":false}`)
	a := h.store.FindByID(parentID)
	require.Equal(t, int32(1), atomic.LoadInt32(&a.DispatchPaused), "enabling a child cannot enable its parent")
	row, err := h.db.GetAccountByID(ctx, parentID)
	require.NoError(t, err)
	require.False(t, row.Enabled)
	_, err = h.store.AcquireSIWCAgent(ctx, a, "", "", "", "gpt-6-astra")
	require.ErrorContains(t, err, "parent account is disabled")
	w := agentRowsRequest(r, "GET", fmt.Sprintf("/siwc/accounts/%d/agents", parentID), "")
	require.Equal(t, 200, w.Code, w.Body.String())
	var snapshot struct {
		AccountEnabled bool                     `json:"account_enabled"`
		Agents         []auth.SIWCAgentSnapshot `json:"agents"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &snapshot))
	require.False(t, snapshot.AccountEnabled)
	require.True(t, snapshot.Agents[0].Enabled)
	require.False(t, snapshot.Agents[1].Enabled)
	patch(parentPath, `{"enabled":true}`)
	lease, err := h.store.AcquireSIWCAgent(ctx, a, "", "", "", "gpt-6-astra")
	require.NoError(t, err)
	defer lease.Close()
	require.Equal(t, "row-agent-0", lease.RegistrationID)
	_, err = h.store.AcquireSIWCAgent(auth.WithSIWCRegistration(ctx, "row-agent-1"), a, "", "", "", "gpt-6-astra")
	require.Error(t, err, "a child kept disabled must not be revived with the parent")
	require.True(t, a.UsesSIWCInference())
	require.False(t, a.CodexBPSEnabled())
}
