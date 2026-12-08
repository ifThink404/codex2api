package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

const accountHealthSuccessFrame = `{"type":"response.completed","response":{"id":"resp_health","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":1,"output_tokens":1}}}`

func serveAccountHealthSuccess(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprintf(w, "data: %s\n\n", accountHealthSuccessFrame)
}

func healthRequest(t *testing.T, h *Handler, path, model string, owner *auth.Account) (*httptest.ResponseRecorder, string) {
	t.Helper()
	body := fmt.Sprintf(`{"model":%q,"input":"hello"}`, model)
	if path == "/v1/messages" || path == "/v1/chat/completions" {
		body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hello"}],"max_tokens":16}`, model)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("Authorization", "Bearer health-fixture-caller")
	c.Request.Header.Set("Session-Id", DeriveStableSessionUUIDv7(t.Name()))
	key := capacityAwareSessionAffinityKey(h.resolveRequestSessionIdentityForContext(c, []byte(body)), 0)
	if owner != nil {
		h.store.BindSessionAffinity(key, owner, "")
	}
	switch path {
	case "/v1/responses":
		h.Responses(c)
	case "/v1/responses/compact":
		h.ResponsesCompact(c)
	case "/v1/chat/completions":
		h.ChatCompletions(c)
	case "/v1/messages":
		h.Messages(c)
	default:
		t.Fatalf("unknown entry point %s", path)
	}
	return w, key
}

func configureNativeHealthTest(t *testing.T, policy database.ContinuousRetryPolicy) {
	t.Helper()
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := DefaultRuntimeSettings()
	settings.CodexForceWebsocket = false
	settings.ContinuousRetryPolicy = policy
	ApplyRuntimeSettings(settings)
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
}

func TestNativeHandlerUnauthorizedScope(t *testing.T) {
	configureNativeHealthTest(t, database.ContinuousRetryPolicy{})
	for _, path := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages", "/v1/responses/compact"} {
		for _, code := range []string{"missing_scope", "invalid_token"} {
			t.Run(path+"/"+code, func(t *testing.T) {
				var calls atomic.Int32
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprintf(w, `{"error":{"code":%q,"message":"authorization denied"}}`, code)
				}))
				t.Cleanup(upstream.Close)
				store, owner := newContinuousRetryLocalNativeStore(t, upstream.URL)
				store.SetFastSchedulerEnabled(true)
				store.SetAutoCleanUnauthorized(false)
				store.SetMaxRetries(0)
				h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
				tier := owner.GetHealthTier()
				w, key := healthRequest(t, h, path, "gpt-5.5", owner)
				require.EqualValues(t, 1, calls.Load(), w.Body.String())
				require.GreaterOrEqual(t, w.Code, 400)
				id, bound := store.SessionAffinityAccountID(key)
				if code == "missing_scope" {
					require.Equal(t, tier, owner.GetHealthTier())
					require.Zero(t, owner.FailureStreak)
					require.Zero(t, atomic.LoadInt32(&owner.Disabled))
					require.Empty(t, owner.GetCooldownReason())
					require.True(t, bound)
					require.Equal(t, owner.ID(), id)
					pick := store.Next()
					require.Same(t, owner, pick)
					store.Release(pick)
				} else {
					require.Equal(t, string(auth.HealthTierBanned), owner.GetHealthTier())
					require.Positive(t, owner.FailureStreak)
					require.NotZero(t, atomic.LoadInt32(&owner.Disabled))
					require.Equal(t, "unauthorized", owner.GetCooldownReason())
					require.False(t, bound)
					require.Nil(t, store.Next())
				}
			})
		}
	}
}

func TestNativeAccountHealthCloudflareChallenge(t *testing.T) {
	configureNativeHealthTest(t, database.ContinuousRetryPolicy{Enabled: true, CatchAll: true})
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		for _, withHeader := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/header=%t", status, withHeader), func(t *testing.T) {
				var calls atomic.Int32
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					calls.Add(1)
					if withHeader {
						w.Header().Set("Cf-Mitigated", "challenge")
					}
					w.WriteHeader(status)
					if !withHeader {
						io.WriteString(w, cfChallengeBody)
					}
				}))
				t.Cleanup(upstream.Close)
				store, owner := newContinuousRetryLocalNativeStore(t, upstream.URL)
				h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
				tier := owner.GetHealthTier()
				w, key := healthRequest(t, h, "/v1/responses", "gpt-5.5", owner)
				require.GreaterOrEqual(t, w.Code, 400)
				require.EqualValues(t, 1, calls.Load())
				require.Equal(t, tier, owner.GetHealthTier())
				require.Zero(t, owner.FailureStreak)
				require.False(t, owner.HasActiveCooldown())
				require.Empty(t, owner.ActiveModelCooldowns())
				id, bound := store.SessionAffinityAccountID(key)
				require.True(t, bound)
				require.Equal(t, owner.ID(), id)
			})
		}
	}
}

func TestSIWCHandlerChildUnauthorizedKeepsParentSchedulable(t *testing.T) {
	configureNativeHealthTest(t, database.ContinuousRetryPolicy{})
	for _, path := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
		t.Run(path, func(t *testing.T) {
			e, parent, mock, db := siwcMultiRuntime(t)
			e.store.SetFastSchedulerEnabled(true)
			e.store.SetMaxRetries(0)
			parent.SIWCTransport = "http"
			tokens := make(chan string, 4)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				token := r.Header.Get("Authorization")
				tokens <- token
				if token == "Bearer at-agent-0" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					io.WriteString(w, `{"error":{"code":"invalid_token"}}`)
					return
				}
				mock.ServeHTTP(w, r)
			}))
			t.Cleanup(upstream.Close)
			e.endpoint = upstream.URL
			h := NewHandler(e.store, db, &config.Config{AllowAnonymousV1: true}, nil)
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			first, key := healthRequest(t, h, path, "gpt-6-astra", parent)
			require.Len(t, tokens, 1, first.Body.String())
			require.Equal(t, "Bearer at-agent-0", <-tokens)
			require.GreaterOrEqual(t, first.Code, 400)
			require.NotEqual(t, string(auth.HealthTierBanned), parent.GetHealthTier())
			require.Zero(t, parent.FailureStreak)
			require.Zero(t, atomic.LoadInt32(&parent.Disabled))
			require.Empty(t, parent.GetCooldownReason())
			id, bound := e.store.SessionAffinityAccountID(key)
			require.True(t, bound)
			require.Equal(t, parent.ID(), id)
			children, _ := parent.SIWCAgentSnapshots()
			require.Len(t, children, 2)
			require.Equal(t, "reauthorization_required", children[0].Status)
			require.Equal(t, "ready", children[1].Status)
			selected := e.store.Next()
			require.Same(t, parent, selected)
			e.store.Release(selected)
			recovery, _ := healthRequest(t, h, path, "gpt-6-astra", nil)
			require.Equal(t, http.StatusOK, recovery.Code, recovery.Body.String())
			require.Len(t, tokens, 1)
			require.Equal(t, "Bearer at-agent-1", <-tokens)
		})
	}
}

func TestNativeHandlerPolicyRefusalSendsOnceAndPreservesOwner(t *testing.T) {
	configureNativeHealthTest(t, database.ContinuousRetryPolicy{Enabled: true, CatchAll: true})
	for _, tc := range []struct {
		path, code, event string
		status            int
	}{
		{"/v1/responses", "cyber_policy", "", 500},
		{"/v1/chat/completions", "bio_policy", "", 403},
		{"/v1/messages", "invalid_prompt", "", 500},
		{"/v1/responses/compact", "content_policy_violation", "", 500},
		{"/v1/responses", "content_policy_violation", "response.failed", 500},
		{"/v1/chat/completions", "cyber_policy", "error", 403},
		{"/v1/messages", "bio_policy", "response.failed", 500},
	} {
		t.Run(tc.path+"/"+tc.code+"/"+tc.event, func(t *testing.T) {
			tokens := make(chan string, 8)
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tokens <- r.Header.Get("Authorization")
				if calls.Add(1) > 1 {
					serveAccountHealthSuccess(w)
					return
				}
				message := "request blocked"
				if tc.code == "invalid_prompt" {
					message = "Your prompt was flagged as potentially violating our usage policy."
				}
				denial := fmt.Sprintf(`{"code":%q,"message":%q}`, tc.code, message)
				if tc.event == "" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					fmt.Fprintf(w, `{"error":%s}`, denial)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				if tc.event == "error" {
					fmt.Fprintf(w, "data: {\"type\":\"error\",\"status\":%d,\"error\":%s}\n\n", tc.status, denial)
				} else {
					fmt.Fprintf(w, "data: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"status_code\":%d,\"error\":%s}}\n\n", tc.status, denial)
				}
			}))
			t.Cleanup(upstream.Close)
			store, owner := newContinuousRetryLocalNativeStore(t, upstream.URL)
			sibling := &auth.Account{DBID: 2, AccountID: "other-account", AccessToken: "other-access", PlanType: "pro"}
			store.AddAccount(sibling)
			store.SetTransportRetryPolicy("rotate")
			store.SetMaxRetries(2)
			store.SetRetryIntervalMS(0)
			h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
			ownerTier, siblingTier := owner.GetHealthTier(), sibling.GetHealthTier()
			w, key := healthRequest(t, h, tc.path, "gpt-5.5", owner)
			require.EqualValues(t, 1, calls.Load(), w.Body.String())
			require.Len(t, tokens, 1)
			require.Equal(t, "Bearer test-access", <-tokens)
			require.GreaterOrEqual(t, w.Code, 400, w.Body.String())
			require.Zero(t, owner.FailureStreak)
			require.True(t, owner.LastFailureAt.IsZero())
			require.Equal(t, ownerTier, owner.GetHealthTier())
			require.Equal(t, siblingTier, sibling.GetHealthTier())
			require.Zero(t, sibling.FailureStreak)
			require.Empty(t, owner.ActiveModelCooldowns())
			require.Empty(t, owner.GetCooldownReason())
			id, bound := store.SessionAffinityAccountID(key)
			require.True(t, bound)
			require.Equal(t, owner.ID(), id)
		})
	}
}

func TestInferenceWorkspaceDenialEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		linked     bool
	}{
		{"error code", `{"error":{"code":"deactivated_workspace"}}`, true},
		{"detail type", `{"detail":{"type":"deactivated_workspace"}}`, true},
		{"top-level code", `{"code":"deactivated_workspace"}`, true},
		{"quoted prompt", `{"error":{"message":"input contained deactivated_workspace","code":"forbidden"}}`, false},
		{"unrelated field", `{"input":{"code":"deactivated_workspace"}}`, false},
		{"partial", `{"error":{"code":"deactivated_workspace"},"detail":`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := auth.NewStore(nil, nil, nil)
			defer store.Stop()
			owner := &auth.Account{DBID: 1, AccountID: "workspace", AccessToken: "owner"}
			sibling := &auth.Account{DBID: 2, AccountID: "workspace", AccessToken: "sibling"}
			store.AddAccounts([]*auth.Account{owner, sibling})
			h := &Handler{store: store}
			require.Equal(t, tc.linked, IsDeactivatedWorkspaceError([]byte(tc.body)))
			h.applyCooldownForModel(owner, 402, []byte(tc.body), &http.Response{StatusCode: 402}, "gpt-5.5")
			require.Equal(t, tc.linked, sibling.RuntimeStatus() == "error")
		})
	}
}

func TestInferenceModelEntitlementEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		cool       bool
	}{
		{"entitlement code", `{"error":{"code":"model_access_denied","model":"gpt-5.5"}}`, true},
		{"entitlement type", `{"error":{"type":"model_not_entitled"}}`, true},
		{"exact provider message", `{"detail":"The 'gpt-5.5' model is not supported when using Codex with a ChatGPT account."}`, true},
		{"relay provider message", `{"error":{"message":"unknown provider for model gpt-5.5"}}`, true},
		{"other model", `{"error":{"message":"unknown provider for model gpt-4.1"}}`, false},
		{"named model in denial", `{"error":{"code":"model_access_denied","message":"Your account does not have access to the model gpt-4.1."}}`, false},
		{"conflicting model", `{"error":{"code":"unsupported_model","model":"gpt-5.5","message":"unknown provider for model gpt-4.1"}}`, false},
		{"unrelated field", `{"error":{"message":"invalid format"},"input":{"code":"unsupported_model","model":"gpt-5.5"}}`, false},
		{"quoted prompt", `{"error":{"message":"Invalid content: unknown provider for model gpt-5.5"}}`, false},
		{"partial", `{"error":{"code":"unsupported_model","model":"gpt-5.5"},"input":`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := auth.NewStore(nil, nil, nil)
			defer store.Stop()
			owner := &auth.Account{DBID: 1, AccessToken: "owner"}
			store.AddAccount(owner)
			h := &Handler{store: store}
			resp := &http.Response{StatusCode: http.StatusBadRequest, Header: make(http.Header)}
			general, rate := 0, 0
			retry, d, _ := h.assessUpstreamHTTPFailure(owner, resp, []byte(tc.body), "gpt-5.5", &general, &rate, 2, 2, true, database.ContinuousRetryPolicy{})
			require.Equal(t, tc.cool, retry)
			if d.reportAccount {
				h.reportUpstreamHTTPFailure(owner, resp, []byte(tc.body), "gpt-5.5", 0)
			}
			require.Equal(t, tc.cool, owner.ModelCooldownRemaining("gpt-5.5") > 0)
			require.Zero(t, owner.ModelCooldownRemaining("gpt-4.1"))
		})
	}
	payload := []byte(`{"type":"response.failed","response":{"status_code":400,"model":"gpt-4.1","error":{"code":"unsupported_model"}}}`)
	outcome := classifyUpstreamStreamFailure(payload, &http.Response{StatusCode: 200}, "gpt-5.5")
	require.True(t, outcome.accountNeutral)
	require.False(t, outcome.penalize)
	require.False(t, continuousRetryStreamFailureSelected(outcome, payload, "response.failed", database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}))
}

func TestMessagesSticky429UsesExhaustedWindowHeaders(t *testing.T) {
	configureNativeHealthTest(t, database.ContinuousRetryPolicy{})
	settings := CurrentRuntimeSettings()
	settings.RateLimitRetryPolicy = database.RateLimitRetrySticky
	ApplyRuntimeSettings(settings)
	for _, tc := range []struct {
		name, used, second string
		exhausted          bool
	}{
		{"exhausted", "100", "Bearer other-access", true},
		{"burst", "15", "Bearer test-access", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRootlessPassiveModelTestHandler(t)
			h.store.SetMaxRateLimitRetries(1)
			h.store.SetRetryIntervalMS(0)
			const model = "gpt-5.6-sol"
			owner := &auth.Account{DBID: 17, AccountID: "account-a", AccessToken: "test-access", PlanType: "pro", Models: []string{model}, SchedulerPriority: 100}
			other := &auth.Account{DBID: 18, AccountID: "account-b", AccessToken: "other-access", PlanType: "pro", Models: []string{model}, SchedulerPriority: 1}
			h.store.AddAccounts([]*auth.Account{owner, other})
			var tokens []string
			respond := func(r *http.Request) (*http.Response, error) {
				tokens = append(tokens, r.Header.Get("Authorization"))
				if len(tokens) == 1 {
					header := make(http.Header)
					header.Set("X-Codex-Primary-Used-Percent", tc.used)
					header.Set("X-Codex-Primary-Window-Minutes", "300")
					header.Set("X-Codex-Primary-Reset-After-Seconds", "900")
					return &http.Response{StatusCode: http.StatusTooManyRequests, Header: header, Body: io.NopCloser(strings.NewReader(`{"error":{"code":"rate_limit_exceeded"}}`)), Request: r}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader("data: " + accountHealthSuccessFrame + "\n\n")), Request: r}, nil
			}
			installClaudeBoundaryTransport(t, owner, respond)
			installClaudeBoundaryTransport(t, other, respond)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"hello"}],"max_tokens":16}`))
			c.Set(contextAPIKeyID, int64(101))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 101})
			h.Messages(c)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Equal(t, []string{"Bearer test-access", tc.second}, tokens)
			require.Equal(t, tc.exhausted, owner.InLimitedState())
		})
	}
}

func TestBoundedUpstreamErrorPreservesStatusAndRetryAfter(t *testing.T) {
	input := strings.NewReader(strings.Repeat("x", 2*upstreamErrorBodyReadMaxBytes))
	resp := &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{"Retry-After": {"17"}}, Body: io.NopCloser(input)}
	require.False(t, isCodexAccessRestrictedResponse(resp))
	require.Equal(t, upstreamErrorBodyReadMaxBytes, input.Len())
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Len(t, body, upstreamErrorBodyReadMaxBytes)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Equal(t, "17", resp.Header.Get("Retry-After"))

	configureNativeHealthTest(t, database.ContinuousRetryPolicy{})
	for _, path := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages", "/v1/responses/compact"} {
		t.Run(path, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Retry-After", "17")
				w.WriteHeader(http.StatusTooManyRequests)
				io.WriteString(w, strings.Repeat("x", upstreamErrorBodyReadMaxBytes+512))
			}))
			t.Cleanup(server.Close)
			store, owner := newContinuousRetryLocalNativeStore(t, server.URL)
			store.SetMaxRateLimitRetries(0)
			h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
			w, _ := healthRequest(t, h, path, "gpt-5.5", owner)
			require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
			require.Equal(t, "17", w.Header().Get("Retry-After"))
		})
	}
}

func TestSIWCPolicyRefusalKeepsChildHealthAndSkipsTokenRepair(t *testing.T) {
	configureNativeHealthTest(t, database.ContinuousRetryPolicy{Enabled: true, CatchAll: true})
	e, account, _, db := siwcMultiRuntime(t)
	account.SIWCTransport = "http"
	var sends, refreshes atomic.Int32
	credentials := e.credentials
	e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
		if rejected != "" {
			refreshes.Add(1)
		}
		return credentials(ctx, a, rejected)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sends.Add(1) > 1 {
			serveAccountHealthSuccess(w)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":{"code":"content_policy_violation","message":"token has expired"}}`)
	}))
	t.Cleanup(server.Close)
	e.endpoint = server.URL
	e.store.SetMaxRetries(2)
	h := NewHandler(e.store, db, &config.Config{AllowAnonymousV1: true}, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	w, key := healthRequest(t, h, "/v1/responses", "gpt-6-astra", account)
	require.GreaterOrEqual(t, w.Code, 400)
	require.EqualValues(t, 1, sends.Load())
	require.Zero(t, refreshes.Load())
	require.Zero(t, account.FailureStreak)
	id, bound := e.store.SessionAffinityAccountID(key)
	require.True(t, bound)
	require.Equal(t, account.ID(), id)
	children, _ := account.SIWCAgentSnapshots()
	require.Len(t, children, 2)
	for _, child := range children {
		require.Equal(t, "ready", child.Status)
		require.Zero(t, child.Requests5m)
		require.Zero(t, child.Successes5m)
	}
}
