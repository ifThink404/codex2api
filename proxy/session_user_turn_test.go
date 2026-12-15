package proxy

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/sjson"
)

const sessionOnlyInstallation = "39393939-3939-4939-8939-393939393939"

func userTurnSessionFixture(session string) (http.Header, []byte) {
	turn := fmt.Sprintf(`{"session_id":%q,"installation_id":%q,"thread_source":"user","request_kind":"turn"}`, session, sessionOnlyInstallation)
	headers := http.Header{}
	headers.Set(codexTurnMetadataHeader, turn)
	body := fmt.Sprintf(`{"model":"gpt-6-astra","input":"hello","client_metadata":{"x-codex-installation-id":%q,"x-codex-turn-metadata":%q}}`, sessionOnlyInstallation, turn)
	return headers, []byte(body)
}

func TestUserTurnWithOnlySessionMetadata(t *testing.T) {
	h, _ := accountRoutingTestHandler(t, "native")
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	for _, relaxed := range []bool{false, true} {
		t.Run(fmt.Sprintf("relaxed_%v", relaxed), func(t *testing.T) {
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = relaxed; return s })
			for _, tc := range []struct {
				name, field, value string
				admitted           bool
			}{
				{"plain_turn", "", "", true},
				{"body_only", "omit_header", "", true},
				{"header_only", "omit_body_metadata", "", true},
				{"same_session_header", "Session-Id", testRootSessionA, true},
				{"parent", "parent_thread_id", testIntermediate, false},
				{"fork", "forked_from_thread_id", testRootSessionB, false},
				{"subagent", "X-OpenAI-Subagent", "guardian", false},
				{"source_conflict", "thread_source", "guardian", false},
				{"kind_conflict", "request_kind", "compaction", false},
				{"background_turn", "set_source", "memory_consolidation", false},
				{"prewarm", "set_kind", "prewarm", false},
				{"compaction", "set_kind", "compaction", false},
				{"missing_source", "omit_label", "thread_source", false},
				{"missing_kind", "omit_label", "request_kind", false},
				{"opaque_window", "window_id", testOpaqueWindow, false},
				{"mismatching_header", "Session-Id", testRootSessionB, false},
				{"mismatching_roots", "session_id", testRootSessionB, false},
				{"invalid_uuid", "invalid_uuid", "bad-id", false},
				{"nil_uuid", "invalid_uuid", "00000000-0000-0000-0000-000000000000", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					headers, body := userTurnSessionFixture(testRootSessionA)
					var err error
					switch tc.field {
					case "":
					case "omit_header":
						headers.Del(codexTurnMetadataHeader)
					case "omit_body_metadata":
						body, err = sjson.DeleteBytes(body, "client_metadata")
					case "omit_label", "set_source", "set_kind":
						turn := headers.Get(codexTurnMetadataHeader)
						switch tc.field {
						case "omit_label":
							turn, err = sjson.Delete(turn, tc.value)
						case "set_source":
							turn, err = sjson.Set(turn, "thread_source", tc.value)
						case "set_kind":
							turn, err = sjson.Set(turn, "request_kind", tc.value)
						}
						require.NoError(t, err)
						headers.Set(codexTurnMetadataHeader, turn)
						body, err = sjson.SetBytes(body, "client_metadata.x-codex-turn-metadata", turn)
					case "Session-Id", "X-OpenAI-Subagent":
						headers.Set(tc.field, tc.value)
					case "invalid_uuid":
						headers, body = userTurnSessionFixture(tc.value)
					default:
						body, err = sjson.SetBytes(body, "client_metadata."+tc.field, tc.value)
					}
					require.NoError(t, err)
					c, _ := accountRoutingTestRequest(body)
					c.Request.Header = headers
					captureUsageRequestIngress(c, body)
					id := h.resolveRequestSessionIdentityForContext(c, body)
					root := h.resolveRequestRootSessionIdentityForContext(c, body)
					if !tc.admitted {
						require.Equal(t, accountRoutingConflict, id.accountRouting())
						require.NotNil(t, h.waitForBackgroundRootAccount(c, id, body))
						return
					}
					require.Nil(t, h.waitForBackgroundRootAccount(c, id, body))
					require.Equal(t, accountRoutingIndependent, id.accountRouting())
					require.Equal(t, testRootSessionA, id.explicitUpstreamID)
					require.Equal(t, testRootSessionA, id.upstreamSeed)
					require.Equal(t, testRootSessionA, id.affinityID)
					require.False(t, root.nativeRoot)
					require.False(t, id.ownsRootBinding)
					require.False(t, id.relatedToRoot)
					require.False(t, id.requiresRootAccount)
					require.False(t, id.bypassWindowAccounting)
					require.False(t, h.passiveInternalModelsAllowed(c))
				})
			}
		})
	}
}

func TestUserTurnSessionOnlyWithPreparedBody(t *testing.T) {
	h, _ := accountRoutingTestHandler(t, "native")
	_, raw := userTurnSessionFixture(testRootSessionA)
	base, err := sjson.SetBytes(raw, "input", "")
	require.NoError(t, err)
	for _, size := range []int{1024, responseProjectionMinBytes - 1, responseProjectionMinBytes, responseProjectionMinBytes + 1, 64 << 10} {
		t.Run(fmt.Sprintf("%d_bytes", size), func(t *testing.T) {
			body, err := sjson.SetBytes(base, "input", strings.Repeat("x", size-len(base)))
			require.NoError(t, err)
			require.Len(t, body, size)
			c, _ := accountRoutingTestRequest(body)
			captureUsageRequestIngress(c, body)
			finish := beginResponsesIngressRead(c, body)
			defer finish()
			require.Equal(t, len(body) >= responseProjectionMinBytes, requestEnvelopeScope(c, body) != nil)

			id := h.resolveRequestSessionIdentityForContext(c, body)
			require.Equal(t, accountRoutingIndependent, id.accountRouting())
			require.Equal(t, testRootSessionA, id.explicitUpstreamID)
			require.Equal(t, testRootSessionA, id.affinityID)
			require.False(t, id.ownsRootBinding)
		})
	}
}

func TestUserTurnSessionAffinityAndLocks(t *testing.T) {
	h, _ := accountRoutingTestHandler(t, "native")
	resolve := func(key int64, session string, complete, deviceLock bool) (string, string) {
		headers, body := userTurnSessionFixture(session)
		if !deviceLock {
			var err error
			body, err = sjson.DeleteBytes(body, "client_metadata.x-codex-installation-id")
			require.NoError(t, err)
		}
		if complete {
			headers.Set("Thread-Id", session)
		}
		c, _ := accountRoutingTestRequest(body)
		c.Set(contextAPIKeyID, key)
		c.Request.Header = headers
		captureUsageRequestIngress(c, body)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		lock, ok := promptConversationLockFallbackIdentity(c)
		require.True(t, ok)
		require.Equal(t, session, identity.upstreamSeed)
		return capacityAwareSessionAffinityKey(identity, key), lock.LockKey
	}
	affinity, lock := resolve(101, testRootSessionA, false, false)
	for _, complete := range []bool{false, true} {
		sameAffinity, sameLock := resolve(101, testRootSessionA, complete, false)
		require.Equal(t, affinity, sameAffinity)
		require.Equal(t, lock, sameLock)
	}
	for _, other := range []struct {
		key     int64
		session string
	}{{102, testRootSessionA}, {101, testRootSessionB}} {
		otherAffinity, otherLock := resolve(other.key, other.session, false, false)
		require.NotEqual(t, affinity, otherAffinity)
		require.NotEqual(t, lock, otherLock)
	}
	// Requests that already used an installation-scoped lock must keep honoring it.
	incumbent, ok := promptConversationLockFallbackIdentityForSession(101, sessionOnlyInstallation)
	require.True(t, ok)
	for _, complete := range []bool{false, true} {
		sameAffinity, oldLock := resolve(101, testRootSessionA, complete, true)
		require.Equal(t, affinity, sameAffinity)
		require.Equal(t, incumbent.LockKey, oldLock)
	}
}

func TestUserTurnSessionKeepsSignedRootChecks(t *testing.T) {
	h := promptSessionLimitVerifiedTestHandler(t)
	for _, signed := range []string{testRootSessionA, testRootSessionB} {
		c := promptSessionLimitVerifiedRootUserContext(promptSessionTestFingerprint("leaf"), newAPIRootSessionFingerprint("newapi", "42", signed))
		headers, body := userTurnSessionFixture(testRootSessionA)
		c.Request.Header.Set(codexTurnMetadataHeader, headers.Get(codexTurnMetadataHeader))
		root := h.resolveRequestRootSessionIdentityForContext(c, body)
		require.True(t, root.conflict)
		require.False(t, root.stable)
		require.NotEqual(t, testRootSessionA, h.resolveRequestSessionIdentityForContext(c, body).explicitUpstreamID)
	}
	c := promptSessionLimitTestContext("")
	headers, body := userTurnSessionFixture(testRootSessionA)
	c.Request.Header = headers
	c.Request.Header.Set("X-NewAPI-Signature", "invalid-test-signature")
	status, _ := h.cachedNewAPIPolicyAuditState(c)
	require.Equal(t, "verification_failed", status)
	identity := h.resolveRequestSessionIdentityForContext(c, body)
	require.Equal(t, accountRoutingConflict, identity.accountRouting())
	require.NotEqual(t, testRootSessionA, identity.explicitUpstreamID)
}

func TestUserTurnSessionKeepsDedicatedAffinityLocal(t *testing.T) {
	h, _ := accountRoutingTestHandler(t, "native")
	headers, body := userTurnSessionFixture(testRootSessionA)
	headers.Set(downstreamAffinityHeader, "local-routing")
	c, _ := accountRoutingTestRequest(body)
	c.Request.Header = headers
	id := h.resolveRequestSessionIdentityForContext(c, body)
	require.Equal(t, accountRoutingIndependent, id.accountRouting())
	require.Equal(t, resolveDownstreamAffinityID(headers), id.affinityID)
	require.Equal(t, testRootSessionA, id.upstreamSeed)
}

func TestUserTurnSessionForwardModeAtIngress(t *testing.T) {
	h, _, _, _ := siwcTestHandler(t)
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	for _, mode := range []string{"stateless", "all"} {
		for _, carrier := range []string{"header_and_body", "body_only"} {
			t.Run(mode+"/"+carrier, func(t *testing.T) {
				settings := previous
				settings.SIWCForwardMode = mode
				ApplyRuntimeSettings(settings)
				headers, body := userTurnSessionFixture(testRootSessionA)
				if carrier == "body_only" {
					headers.Del(codexTurnMetadataHeader)
				}
				c, _ := accountRoutingTestRequest(body)
				c.Set(contextAPIKeyID, int64(7))
				c.Request.Header = headers
				require.Equal(t, mode == "all", h.bindSIWCForwardMode(c, body))
				id := h.resolveRequestSessionIdentityForContext(c, body)
				require.Equal(t, testRootSessionA, id.explicitUpstreamID)
				require.Equal(t, mode == "all", siwcFastForward(c.Request.Context()))
			})
		}
	}
}

func TestUserTurnSessionReachesNativeUpstream(t *testing.T) {
	var upstream siwcMock
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstream.record("http", 0, readUpstreamRequestBody(r), r.Header)
		stickyFailureSuccess(w)
	}))
	t.Cleanup(server.Close)
	priorResin := GetResinConfig()
	t.Cleanup(func() { SetResinConfig(priorResin) })
	SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "test"})
	_, _, router := newModelQuotaTestHandler(t, 10, server.URL, true)
	for index, stream := range []bool{false, true} {
		headers, body := userTurnSessionFixture(testRootSessionA)
		body, err := sjson.SetBytes(body, "stream", stream)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
		req.Header = headers
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+modelQuotaTestKey)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		sent := upstream.snapshot()
		require.Len(t, sent, index+1)
		require.Contains(t, string(sent[index].Body), "hello")
		require.Contains(t, w.Body.String(), "resp_")
	}
}

var benchUserTurnRoot requestRootSessionIdentity

func BenchmarkUserTurnSessionResolution(b *testing.B) {
	for _, complete := range []bool{false, true} {
		name := "session_only"
		headers, body := userTurnSessionFixture(testRootSessionA)
		if complete {
			name = "complete"
			headers.Set("Thread-Id", testRootSessionA)
		}
		for _, size := range []int{1 << 10, 1 << 20} {
			payload, err := sjson.SetBytes(body, "input", strings.Repeat("x", size))
			if err != nil {
				b.Fatal(err)
			}
			signals := collectCodexSessionGraphSignals(headers, payload)
			b.Run(fmt.Sprintf("%s/%dKiB/collected", name, size>>10), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					benchUserTurnRoot = resolveRequestRootSessionIdentityFromSignals(headers, payload, signals)
				}
			})
			b.Run(fmt.Sprintf("%s/%dKiB/with_parse", name, size>>10), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					benchUserTurnRoot = resolveRequestRootSessionIdentity(headers, payload)
				}
			})
		}
	}
}

func BenchmarkUserTurnSessionPreflight(b *testing.B) {
	h, _, _, _ := siwcTestHandler(b)
	for _, complete := range []bool{false, true} {
		name := "session_only"
		headers, small := userTurnSessionFixture(testRootSessionA)
		headers.Set("Authorization", "Bearer local-benchmark-key")
		if complete {
			name = "complete"
			headers.Set("Thread-Id", testRootSessionA)
		}
		for _, size := range []int{1 << 10, 1 << 20} {
			body, err := sjson.SetBytes(small, "input", strings.Repeat("x", size))
			if err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("%s/%dKiB", name, size>>10), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					c, _ := accountRoutingTestRequest(body)
					c.Request.Header = headers
					id := h.resolveRequestSessionIdentityForContext(c, body)
					if id.affinityID == "" {
						b.Fatal("missing local affinity")
					}
				}
			})
		}
	}
}
