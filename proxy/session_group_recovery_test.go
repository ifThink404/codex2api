package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestGroupRemovalMigratesToSWAndCleansOldContext(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, history := range []string{"previous_missing", "full_encrypted", "references", "encrypted_only", "encrypted_only_preserved"} {
			t.Run(transport+"/"+history, func(t *testing.T) {
				h, old, target, key := failoverTestSetup(t, true)
				compactionRecoverySettings(t, true)
				keepCipher := history == "encrypted_only_preserved"
				if keepCipher {
					setCipherPolicy(t, true)
				}
				e, template, mock := siwcTestRuntime(t)
				target.UpstreamType = auth.UpstreamSIWC
				target.SIWCEnabled, target.SIWCGranted = true, true
				target.SIWCAccessToken, target.SIWCRegistrationID = template.SIWCAccessToken, template.SIWCRegistrationID
				target.SIWCExpiresAt, target.SIWCTransport = template.SIWCExpiresAt, transport
				h.store.SetAPIKeyAllowedGroups(101, []int64{10})
				require.True(t, h.store.ApplyAccountGroups(old.ID(), []int64{10, 20}))
				require.True(t, h.store.ApplyAccountGroups(target.ID(), []int64{10}))
				require.True(t, h.store.APIKeyAllowsAccount(101, old))
				// An administrator removes only the group's membership; the
				// account remains healthy and available to the other group.
				require.True(t, h.store.ApplyAccountGroups(old.ID(), []int64{20}))
				require.False(t, h.store.APIKeyAllowsAccount(101, old))
				c, body := failoverTestRequest(t, h)
				c.Set(contextAPIKeyID, int64(101))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 101, AllowedGroupIDs: []int64{10}})
				input := `[{"role":"user","content":"CURRENT_TASK"},{"type":"reasoning","encrypted_content":"OLD_REASONING"},{"type":"compaction","encrypted_content":"OLD_SUMMARY"},{"type":"agent_message","encrypted_content":"OLD_AGENT","content":[{"type":"input_text","text":"READABLE_AGENT"}]}]`
				switch history {
				case "previous_missing":
					body, _ = sjson.SetBytes(body, "previous_response_id", "unavailable-old-response")
				case "references":
					input = `[{"type":"item_reference","id":"old-message"},{"role":"user","content":"CURRENT_TASK"}]`
				case "encrypted_only", "encrypted_only_preserved":
					input = `[{"type":"compaction","encrypted_content":"OLD_SUMMARY"}]`
				}
				body, _ = sjson.SetRawBytes(body, "input", []byte(input))
				body, _ = sjson.SetBytes(body, "model", "gpt-5.6-sol")
				c.Set(ingressRequestBodyContextKey, body)
				require.Nil(t, h.configureSessionModelAffinity(c, requestSessionIdentity{stableIdentity: true}, key, "gpt-5.6-sol", "gpt-5.6-sol", false, body))
				diagnostic := usageRequestDiagnosticState(c).AccountFailover
				require.Equal(t, "api_key_scope_mismatch", diagnostic.TriggerReason)
				selected, _, handled := h.takeSessionAccountFailover(c.Request.Context(), key, 101, nil, codexRouteAccountFilter(c, nil), auth.DispatchPolicyStandard)
				require.True(t, handled)
				if history == "encrypted_only" {
					require.Nil(t, selected)
					require.Equal(t, "missing_request_context", diagnostic.BlockReason)
					require.Empty(t, mock.snapshot())
					record, found, err := h.db.ReadSessionContinuity(t.Context(), hashRiskIdentity(key))
					require.NoError(t, err)
					require.True(t, found)
					require.Equal(t, old.ID(), record.AccountID)
					return
				}
				require.Same(t, target, selected, "%+v", diagnostic)
				defer h.store.Release(selected)
				record, found, err := h.db.ReadSessionContinuity(t.Context(), hashRiskIdentity(key))
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, keepCipher, record.PreserveRestartInput)
				require.Equal(t, target.ID(), record.AccountID)
				require.Equal(t, "siwc", record.UpstreamMode)
				require.False(t, h.store.APIKeyAllowsAccount(101, old))
				mock.output = json.RawMessage(`[{"type":"reasoning","encrypted_content":"NEW_ACCOUNT_REASONING"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]`)
				owner := responseCacheOwnerForRequest(c, 101)
				binding := &siwcRequestBinding{executor: e, owner: owner, session: key, stream: true}
				ctx := context.WithValue(c.Request.Context(), siwcBindingKey{}, binding)
				resp, err := ExecuteSIWCRequest(ctx, selected, body, "")
				require.NoError(t, err)
				var responseID string
				err = ReadSSEStreamWithEvent(resp.Body, func(_ string, event []byte) bool {
					if gjson.GetBytes(event, "type").String() == "response.completed" {
						responseID = gjson.GetBytes(event, "response.id").String()
					}
					return true
				})
				resp.Body.Close()
				require.NoError(t, err)
				require.NotEmpty(t, responseID)
				require.Len(t, mock.snapshot(), 1)
				wire := string(mock.snapshot()[0].Body)
				if keepCipher {
					require.JSONEq(t, input, gjson.Get(wire, "input").Raw)
					return
				}
				for _, removed := range []string{"OLD_REASONING", "OLD_SUMMARY", "OLD_AGENT", "old-message", "unavailable-old-response"} {
					require.NotContains(t, wire, removed)
				}
				require.Contains(t, wire, "CURRENT_TASK")
				require.NotContains(t, wire, missingSessionHistoryNotice)
				// Resume the persisted migration with a fresh request/binding.
				// Current-grant cached ciphertext is valid and must be retained.
				next, _ := failoverTestRequest(t, h)
				next.Set(contextAPIKeyID, int64(101))
				record.PreserveRestartInput = true // Legacy persisted SW migration.
				h.attachSessionOutboundEpoch(next, hashRiskIdentity(key), record)
				require.False(t, PreserveSessionInput(next.Request.Context()))
				nextBody := []byte(fmt.Sprintf(`{"model":"gpt-5.6-sol","previous_response_id":%q,"input":[{"role":"user","content":"NEXT_TASK"}]}`, responseID))
				require.Nil(t, h.validateMigratedSessionContext(next, nextBody, record, key))
				binding = &siwcRequestBinding{executor: e, owner: owner, session: key, stream: true}
				nextCtx := context.WithValue(next.Request.Context(), siwcBindingKey{}, binding)
				resp, err = ExecuteSIWCRequest(nextCtx, target, nextBody, "")
				require.NoError(t, err)
				err = ReadSSEStreamWithEvent(resp.Body, func(string, []byte) bool { return true })
				resp.Body.Close()
				require.NoError(t, err)
				require.Len(t, mock.snapshot(), 2)
				nextWire := mock.snapshot()[1].Body
				require.Contains(t, string(nextWire), "NEXT_TASK")
				if !gjson.GetBytes(nextWire, "previous_response_id").Exists() {
					require.Contains(t, string(nextWire), "NEW_ACCOUNT_REASONING")
				}
				// Complete-history callers also retain current-grant ciphertext,
				// without restoring anything from another account or grant.
				full := []byte(`{"model":"gpt-5.6-sol","input":[{"type":"reasoning","encrypted_content":"NEW_ACCOUNT_REASONING"},{"type":"reasoning","encrypted_content":"OLD_REASONING"},{"role":"user","content":"FULL_REPLAY_TASK"}]}`)
				resp, err = ExecuteSIWCRequest(nextCtx, target, full, "")
				require.NoError(t, err)
				err = ReadSSEStreamWithEvent(resp.Body, func(string, []byte) bool { return true })
				resp.Body.Close()
				require.NoError(t, err)
				require.Len(t, mock.snapshot(), 3)
				wire = string(mock.snapshot()[2].Body)
				require.Contains(t, wire, "NEW_ACCOUNT_REASONING")
				require.Contains(t, wire, "FULL_REPLAY_TASK")
				require.NotContains(t, wire, "OLD_REASONING")
			})
		}
	}
}

func TestSWMigrationProofsIsolateKeyAccountGrantAndGeneration(t *testing.T) {
	h, _, target, key := failoverTestSetup(t, true)
	c, _ := failoverTestRequest(t, h)
	record := database.SessionContinuityRecord{AccountID: target.ID(), UpstreamMode: "siwc", FailoverCount: 1, LossyContextRestart: true}
	h.attachSessionOutboundEpoch(c, hashRiskIdentity(key), record)
	ctx := c.Request.Context()
	event := []byte(`{"type":"response.completed","response":{"id":"r","output":[{"type":"reasoning","encrypted_content":"new-cipher"}]}}`)
	rememberSIWCMigratedOutputTokens(ctx, "caller-a", target.ID(), "grant-a", event)
	require.True(t, siwcMigrationTokenVerifier(ctx, "caller-a", target.ID(), "grant-a", nil)("encrypted_content", "new-cipher"))
	for _, mismatch := range []string{"caller", "account", "grant", "generation", "root"} {
		t.Run(mismatch, func(t *testing.T) {
			scopeCtx, owner, accountID, grant := ctx, "caller-a", target.ID(), "grant-a"
			switch mismatch {
			case "caller":
				owner = "caller-b"
			case "account":
				accountID++
			case "grant":
				grant = "grant-b"
			case "generation", "root":
				epoch := *outboundEpochFromContext(ctx)
				if mismatch == "generation" {
					epoch.record.FailoverCount++
				} else {
					epoch.key = "another-root"
				}
				scopeCtx = context.WithValue(ctx, sessionOutboundEpochContextKey{}, &epoch)
			}
			known := siwcMigrationTokenVerifier(scopeCtx, owner, accountID, grant, nil)
			require.True(t, known == nil || !known("encrypted_content", "new-cipher"))
		})
	}
	// Nothing supplied as input is added to the proof cache.
	require.False(t, siwcMigrationTokenVerifier(ctx, "caller-a", target.ID(), "grant-a", nil)("encrypted_content", "client-supplied-cipher"))
}

func TestSWLegacyPreserveFlagRespectsCurrentPolicy(t *testing.T) {
	for _, mode := range []string{"siwc", "native", "bps"} {
		for _, relaxed := range []bool{false, true} {
			for _, preserve := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/relaxed=%t/preserve=%t", mode, relaxed, preserve), func(t *testing.T) {
					compactionRecoverySettings(t, relaxed)
					UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexSessionFailoverPreserveInput = preserve; return s })
					record := database.SessionContinuityRecord{UpstreamMode: mode, LossyContextRestart: true, PreserveRestartInput: true}
					require.Equal(t, mode != "siwc" || !relaxed || preserve, effectiveSessionRestartPreserveInput(record))
				})
			}
		}
	}
}

func TestRelaxedRestartEmptyContextRequiresRemovedState(t *testing.T) {
	compactionRecoverySettings(t, true)
	for _, body := range []string{`{"input":[]}`, `{"input":""}`, `{"input":[42]}`, `{"input":{}}`} {
		_, _, _, err := cleanSessionRestartContextForPolicy(nil, []byte(body), nil, false)
		require.Error(t, err, body)
	}
	for _, preserve := range []bool{false, true} {
		out, _, _, err := cleanSessionRestartContextForPolicy(nil, []byte(`{"previous_response_id":"old-response","input":[]}`), nil, preserve)
		if preserve {
			require.Error(t, err)
		} else {
			require.NoError(t, err)
			require.Contains(t, string(out), missingSessionHistoryNotice)
			require.NotContains(t, string(out), "old-response")
		}
	}
}
