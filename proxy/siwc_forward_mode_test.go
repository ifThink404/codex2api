package proxy

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCForwardModeResponses(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	for _, mode := range []string{"off", "stateless", "all"} {
		for _, stable := range []bool{false, true} {
			name := mode + "/unidentified"
			if stable {
				name = mode + "/identified"
			}
			t.Run(name, func(t *testing.T) {
				settings := previous
				settings.SIWCForwardMode = mode
				ApplyRuntimeSettings(settings)
				h, _, account, mock := siwcTestHandler(t)
				account.SIWCTransport = "http"
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(`{"model":"gpt-6-astra","input":[{"role":"user","content":"unchanged business text SIWC < & >"}],"stream":true}`))
				if stable {
					c.Request.Header.Set("Session-Id", "test-client-session")
				}
				h.Responses(c)
				require.Equal(t, 200, w.Code, w.Body.String())
				require.Contains(t, w.Body.String(), "response.completed")
				seen := mock.snapshot()
				require.Len(t, seen, 1)
				fast := mode == "all" || mode == "stateless" && !stable
				require.Equal(t, fast, siwcFastForward(c.Request.Context()))
				require.Equal(t, !fast, gjson.GetBytes(seen[0].Body, "prompt_cache_key").Exists(), "forwarding must not invent a cache/session key")
				require.Contains(t, string(seen[0].Body), "unchanged business text SIWC")
				require.Zero(t, account.ActiveRequests)
			})
		}
	}
}

func TestSIWCForwardModeDoesNotPreemptOtherProviders(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.SIWCForwardMode = "all"
	ApplyRuntimeSettings(settings)
	h, _, _, _ := siwcTestHandler(t)
	h.store.AddAccount(&auth.Account{DBID: 12345, Status: auth.StatusReady, AccessToken: "test", Models: []string{"gpt-6-astra"}})
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Set(contextAPIKeyID, int64(7))
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	require.False(t, h.bindSIWCForwardMode(c, []byte(`{"model":"gpt-6-astra","input":"hello"}`)))
}

func TestSIWCForwardModeRetainsHybridAccountRouting(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.SIWCForwardMode = "all"
	ApplyRuntimeSettings(settings)
	h, _, account, _ := siwcTestHandler(t)
	account.AccessToken = "native-route-credential"
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Set(contextAPIKeyID, int64(7))
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	// A retained quota credential alone no longer enables native inference.
	require.True(t, h.bindSIWCForwardMode(c, []byte(`{"model":"gpt-6-astra","input":"hello"}`)))
	account.CodexNative = new(true)
	require.False(t, h.bindSIWCForwardMode(c, []byte(`{"model":"gpt-6-astra","input":"hello"}`)))
}

func TestSIWCForwardModeCompatibilityAndPrivacy(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	for _, mode := range []string{"stateless", "all"} {
		t.Run(mode, func(t *testing.T) {
			settings := previous
			settings.SIWCForwardMode = mode
			ApplyRuntimeSettings(settings)
			for _, test := range []struct {
				name string
				run  func(*testing.T)
			}{
				{"ResponsesAndChat", TestSIWCHandlerResponsesAndChat},
				{"OwnerContinuation", TestSIWCHandlerHTTPPreviousIDKeepsOwner},
				{"MixedProviderScope", TestSIWCMixedPoolKeepsModelAndGroupScope},
				{"QuotaState", TestSIWCQuotaFailurePreservesWeeklyPauseAcrossHandler},
				{"WebsocketContinuation", TestSIWCHandlerDownstreamWebsocketTwoRounds},
				{"ToolProtocol", TestSIWCChatEnvelopePublicResponses},
				{"AgentTaskPayload", TestSIWCAgentTaskPayloadHandler},
				{"AgentUnknownCipher", TestSIWCAgentUnknownCipherIsExplicitMissingContext},
				{"AgentOldHistory", TestSIWCAgentOldCipherHandlerContinuation},
				{"Compaction", TestSIWCCompactionAcrossPublicEndpointsAndContinuation},
				{"SuccessPrivacy", TestSIWCPrivacyHTTPAndWSHandlerResponses},
				{"ReasoningCompatibility", TestSIWCSolNoneEffortDefaultsLowAcrossPublicAPIs},
				{"HTTPPrivacy", TestSIWCClientPrivacyHTTPFailures},
				{"StreamPrivacy", TestSIWCClientPrivacyStreamFailures},
				{"WebsocketPrivacy", TestSIWCClientPrivacyDownstreamWebsocket},
				{"ProtocolPrivacy", TestSIWCClientPrivacyProtocolEndpoints},
				{"LocalErrorPrivacy", TestSIWCLocalErrorsWithoutSubscriptionKeepAdminCause},
				{"FinalErrorPrivacy", TestSIWCPrivateErrorsHandlerFinalResponse},
				{"OrdinaryErrorsAndBusinessText", TestSIWCPrivateErrorFilterPreservesBusinessContentAndOtherErrors},
			} {
				t.Run(test.name, test.run)
			}
		})
	}
}

func TestSIWCForwardModeSignedRootExcludesStateless(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	for _, mode := range []string{"stateless", "all"} {
		t.Run(mode, func(t *testing.T) {
			settings := previous
			settings.SIWCForwardMode = mode
			ApplyRuntimeSettings(settings)
			h, _, _, _ := siwcTestHandler(t)
			config := h.store.GetPromptFilterConfig()
			config.Advanced.NewAPI.Enabled = true
			h.store.SetPromptFilterConfig(config)
			body := []byte(`{"model":"gpt-6-astra","input":"signed root"}`)
			c, _ := signedRootlessPassiveModelContext(t, "POST", "/v1/responses", body, newAPIPolicyMeta{
				RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionResolved,
				RootSessionFingerprint: promptSessionTestFingerprint("signed-root"),
				RootSessionRelation:    newAPIPolicyRootSessionRelationRoot, ThreadSource: "user", RequestKind: "turn",
			})
			setIngressRequestBodyIfAbsent(c, body)
			h.bindSIWCForwardMode(c, body)
			h.primeNewAPIPolicyContext(c, body)
			identity := h.resolveRequestSessionIdentityForContext(c, body)
			require.True(t, identity.stableIdentity)
			require.Equal(t, mode == "all", siwcFastForward(c.Request.Context()))
		})
	}
}

func TestSIWCForwardModeSnapshotAndProviderBoundary(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.SIWCForwardMode = "stateless"
	ApplyRuntimeSettings(settings)
	h, _, account, _ := siwcTestHandler(t)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Set(contextAPIKeyID, int64(7))
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	body := []byte(`{"model":"gpt-6-astra","input":"original body"}`)
	require.True(t, h.bindSIWCForwardMode(c, body))
	settings.SIWCForwardMode = "all"
	ApplyRuntimeSettings(settings)
	require.False(t, siwcForwardForIdentity(c.Request.Context(), requestSessionIdentity{stableIdentity: true}))
	other := &auth.Account{DBID: 12345, Status: auth.StatusReady, Models: []string{"gpt-6-astra"}}
	h.store.AddAccount(other)
	filter := h.applyUpstreamChannelFilter(c, "gpt-6-astra", nil)
	require.True(t, filter(account))
	require.False(t, filter(other))
	_, valid := siwcForwardObjectView(c.Request.Context(), body)
	require.True(t, valid)
	modified := append([]byte(nil), body[:len(body)-1]...)
	_, valid = siwcForwardObjectView(c.Request.Context(), modified)
	require.False(t, valid, "a rewritten buffer must be validated independently")
}

func TestSIWCForwardModePreservesRelatedRequestIdentity(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	c.Request.Header.Set("Idempotency-Key", "related-request")
	var previousControls []byte
	var previousID string
	for _, text := range []string{"first tool result", "different tool result"} {
		body := []byte(`{"model":"gpt-6-astra","input":[{"type":"function_call_output","call_id":"call_1","output":"` + text + `"}]}`)
		controls, valid := siwcForwardProjection(body)
		require.True(t, valid)
		if previousControls != nil {
			require.Equal(t, string(previousControls), string(controls), "routing projections intentionally omit tool output")
		}
		want := relatedSessionLogicalRequestID(c, body, verifiedNewAPIPolicyContext{}, false)
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcForwardKey{}, &siwcForwardState{source: body, controls: controls}))
		got := relatedSessionLogicalRequestID(c, controls, verifiedNewAPIPolicyContext{}, false)
		require.Equal(t, want, got, "lease accounting must retain the original content identity")
		require.NotEqual(t, previousID, got)
		previousControls, previousID = controls, got
	}
}

func TestSIWCForwardModeKeepsAmbiguousEnvelopesOnCheckedPath(t *testing.T) {
	ctx := context.WithValue(t.Context(), siwcForwardModeKey{}, "all")
	for _, body := range []string{
		`{"model":"allowed","model":"other","input":"x"}`,
		`{"model":"allowed","mo\u0064el":"other","input":"x"}`,
		`{"model":"allowed","input":[]`,
	} {
		require.False(t, siwcForwardBodyEligible(ctx, requestSessionIdentity{}, []byte(body)))
	}
	require.True(t, siwcForwardBodyEligible(ctx, requestSessionIdentity{}, []byte(`{"model":"allowed","input":[]}`)))
}
