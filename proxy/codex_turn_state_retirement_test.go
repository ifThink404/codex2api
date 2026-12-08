package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Diagnostic fixture only. invalid_turn_state below is a hypothetical provider
// rejection, not a code observed in the user's production export.
func TestTurnStateRetirementHTTPKeepsClientAlias(t *testing.T) {
	const stateA = "fixture-upstream-state-a"
	const stateB = "fixture-upstream-state-b"
	type result struct {
		Scenario              string   `json:"scenario"`
		Statuses              []int    `json:"statuses"`
		SentStates            []string `json:"sent_states"`
		Attempts              []int    `json:"attempts_per_request"`
		OldAliasFollowsLatest bool     `json:"old_alias_follows_latest"`
	}
	var results []result
	for _, retire := range []bool{false, true} {
		name := "successfully_rotate_without_retirement"
		if retire {
			name = "rotate_then_explicitly_retire_a"
		}
		t.Run(name, func(t *testing.T) {
			h, account, _, _ := failoverTestSetup(t, true)
			t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
			h.store.SetMaxRetries(0)
			h.store.SetMaxRateLimitRetries(0)
			settings := CurrentRuntimeSettings()
			settings.CodexForceWebsocket = false
			settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
			ApplyRuntimeSettings(settings)
			oldResin := GetResinConfig()
			t.Cleanup(func() { SetResinConfig(oldResin) })
			type wire struct {
				state string
				call  int
			}
			seen := make(chan wire, 32)
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				call := int(calls.Add(1))
				state := r.Header.Get(codexTurnStateHeader)
				if state == "" {
					state = gjson.GetBytes(body, "client_metadata.x-codex-turn-state").String()
				}
				seen <- wire{state, call}
				next := stateB
				if call == 1 {
					next = stateA
				}
				w.Header().Set(codexTurnStateHeader, next)
				if retire && call >= 2 && state == stateA {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, `{"error":{"code":"invalid_turn_state","type":"invalid_request_error","param":"x-codex-turn-state","message":"Fixture: state A is retired; use state B."}}`)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = fmt.Fprintf(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp-fixture-%d\"}}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-fixture-%d\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n", call, call)
			}))
			t.Cleanup(upstream.Close)
			SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "local-turn-state-audit"})
			root, turn := uuid.Must(uuid.NewV7()).String(), uuid.Must(uuid.NewV7()).String()
			_, body := failoverTestRequest(t, h)
			body = bytes.ReplaceAll(body, []byte(continuityTestThread), []byte(root))
			body, _ = sjson.SetBytes(body, "stream", true)
			body, _ = sjson.SetBytes(body, "client_metadata.x-codex-turn-metadata.turn_id", turn)
			probe, _ := newTurnStateTestContext(t)
			probe.Set(contextAPIKeyID, int64(101))
			probe.Request.Header.Set("Authorization", "Bearer test-user-key")
			identity := h.resolveRequestSessionIdentityForContext(probe, body)
			key := capacityAwareSessionAffinityKey(identity, 101)
			_, err := h.db.CommitSessionContinuity(t.Context(), hashRiskIdentity(key), database.SessionContinuityRecord{AccountID: account.ID(), ThreadID: root, NumberKnown: true, LastSeen: time.Now()})
			require.NoError(t, err)
			h.store.BindSessionAffinity(key, account, "")
			var aliasA string
			res := result{Scenario: name}
			for step := 0; step < 5; step++ {
				token := aliasA
				// The client deliberately retains its very first alias for every request.
				writer := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(writer)
				c.Set(contextAPIKeyID, int64(101))
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
				c.Request.Header.Set("Authorization", "Bearer test-user-key")
				c.Request.Header.Set(codexTurnMetadataHeader, gjson.GetBytes(body, "client_metadata.x-codex-turn-metadata").Raw)
				if token != "" {
					c.Request.Header.Set(codexTurnStateHeader, token)
				}
				before := calls.Load()
				h.Responses(c)
				res.Statuses = append(res.Statuses, writer.Code)
				res.Attempts = append(res.Attempts, int(calls.Load()-before))
				require.EqualValues(t, 1, calls.Load()-before, "fixture should make one upstream attempt per request")
				got := <-seen
				res.SentStates = append(res.SentStates, got.state)
				want := http.StatusOK
				if retire && step == 1 {
					want = http.StatusBadRequest
				}
				require.Equal(t, want, writer.Code, "step=%d response=%s", step, writer.Body.String())
				if step == 0 {
					alias := writer.Result().Header.Get(codexTurnStateHeader)
					require.True(t, h.db.IsManagedCodexTurnStateAlias(alias))
					aliasA = alias
				}
			}
			require.Equal(t, []string{"", stateA, stateB, stateB, stateB}, res.SentStates)
			a, found, err := h.db.ReadCodexTurnState(t.Context(), aliasA)
			require.NoError(t, err)
			require.True(t, found)
			res.OldAliasFollowsLatest = a.Real == stateB
			require.True(t, res.OldAliasFollowsLatest)
			results = append(results, res)
		})
	}
	for _, result := range results {
		t.Logf("%s: statuses=%v attempts=%v", result.Scenario, result.Statuses, result.Attempts)
	}
}
