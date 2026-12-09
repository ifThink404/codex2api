package proxy

import (
	"context"
	"fmt"
	"io"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const siwcMigrationHistory = `[
{"type":"reasoning","id":"old-reasoning-id","encrypted_content":"old-reasoning-cipher"},
{"type":"compaction","id":"old-compaction-id","encrypted_content":"old-compaction-cipher"},
{"type":"agent_message","id":"old-agent-id","author":"/root","recipient":"/root/child","content":[{"type":"input_text","text":"READABLE_DELEGATED_TASK"},{"type":"encrypted_content","encrypted_content":"old-agent-cipher"}]},
{"type":"function_call","id":"old-call-id","call_id":"paired-call","name":"work","arguments":"{\"n\":9007199254740993123}"},
{"type":"function_call_output","id":"old-result-id","call_id":"paired-call","output":[{"type":"input_text","text":"READABLE_TOOL_RESULT"},{"type":"encrypted_content","encrypted_content":"old-tool-cipher"}]},
{"type":"function_call_output","output":{"encrypted_content":"ordinary-business-data","n":9007199254740993123}},
{"role":"user","content":"CURRENT_TASK"}
]`

func assertSIWCMigratedWire(t *testing.T, body []byte) {
	t.Helper()
	for _, removed := range []string{"old-reasoning-cipher", "old-compaction-cipher", "old-agent-cipher", "old-tool-cipher", "old-reasoning-id", "old-compaction-id", "old-agent-id", "old-call-id", "old-result-id", "old-turn-state", "old-conversation", "previous_response_id", missingEncryptedMessage, missingEncryptedToolOutput} {
		require.NotContains(t, string(body), removed)
	}
	for _, retained := range []string{"READABLE_DELEGATED_TASK", "READABLE_TOOL_RESULT", "CURRENT_TASK", "paired-call", "ordinary-business-data", "9007199254740993123"} {
		require.Contains(t, string(body), retained)
	}
}

func TestSIWCMigrationRetainsOnlySuppliedContent(t *testing.T) {
	const caller = `{"role":"user","content":"Earlier conversation history is unavailable. Use only the readable context provided in this request. If the current task is missing, ask for it instead of inventing it."}`
	for _, item := range []string{
		`{"type":"agent_message","encrypted_content":"opaque"}`,
		`{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":"opaque"}]}`,
	} {
		body := []byte(`{"input":[` + item + "," + caller + `]}`)
		input, err := siwcInputItems(body)
		require.NoError(t, err)
		_, kept, _, err := siwcPortableHistory(t.Context(), body, input)
		require.NoError(t, err)
		require.Len(t, kept, 1)
		require.JSONEq(t, caller, string(kept[0]))
	}

	for _, kind := range []string{"function_call_output", "custom_tool_call_output"} {
		callType := "function_call"
		if kind == "custom_tool_call_output" {
			callType = "custom_tool_call"
		}
		body := []byte(fmt.Sprintf(`{"input":[{"type":%q,"call_id":"c","name":"read"},{"type":%q,"call_id":"c","encrypted_content":"opaque"},%s]}`, callType, kind, caller))
		input, err := siwcInputItems(body)
		require.NoError(t, err)
		_, _, _, err = siwcPortableHistory(t.Context(), body, input)
		require.Error(t, err, "an unreadable result cannot become an empty successful result")
	}
}

func TestSIWCCachedHistoryCipherIsolationAcrossAccountAndRegistration(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, change := range []string{"none", "account", "registration"} {
			t.Run(mode+"/"+change, func(t *testing.T) {
				e, a, mock := siwcTestRuntime(t)
				a.SIWCTransport = mode
				e.credentials = func(_ context.Context, selected *auth.Account, _ string) (*auth.SIWCCredentials, int64, error) {
					return &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_test", Subject: fmt.Sprint(selected.ID()) + selected.SIWCRegistrationID, AccessToken: "mock-token", Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}, 1, nil
				}
				ctx := ensureTransportTrace(t.Context())
				credential, _, err := e.credentials(ctx, a, "")
				require.NoError(t, err)
				items, err := siwcInputItems([]byte(`{"input":` + siwcMigrationHistory + `}`))
				require.NoError(t, err)
				_, _, err = siwcCacheCompleted(ctx, t.Name(), a.ID(), credential.OwnerID(), items, siwcHistoryTestEvent("old-response"), nil)
				require.NoError(t, err)
				switch change {
				case "account":
					a.DBID++
				case "registration":
					a.SIWCRegistrationID = "new-registration"
				}
				body := []byte(`{"model":"gpt-6-astra","stream":true,"previous_response_id":"old-response","conversation":"old-conversation","client_metadata":{"x-codex-turn-state":"old-turn-state"},"input":"CONTINUE_CURRENT_TASK"}`)
				// A detached child has a preview cleanup, but its current grant's
				// already accepted cache must still authorize its own ciphertext.
				ctx = context.WithValue(ctx, relaxedAccountFallbackKey{}, &relaxedAccountFallback{Cleanup: &database.SessionContextCleanup{Removed: map[string]int{"reasoning": 1}, EncryptedContext: &database.SessionEncryptedContextCleanup{OmittedParts: 2}}})
				resp, err := e.execute(ctx, a, body, "proxy-a", t.Name(), "session-a")
				require.NoError(t, err)
				result, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				require.Contains(t, string(result), "response.completed")
				require.Len(t, mock.snapshot(), 1)
				wire := mock.snapshot()[0].Body
				if change == "none" {
					require.Contains(t, string(wire), "old-tool-cipher", "valid same-registration ciphertext must not be discarded")
					require.Contains(t, string(wire), "old-compaction-cipher")
				} else {
					assertSIWCMigratedWire(t, wire)
					diag := snapshotUpstreamTrace(ctx).Transport.SIWC
					require.True(t, diag.AccountChanged)
					require.NotNil(t, diag.ContextCleanup)
					require.Equal(t, 2, diag.ContextCleanup.EncryptedContext.OmittedParts)
				}
			})
		}
	}
}

func TestSIWCAgentSwitchFullReplayStripsEveryCipherFamily(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, mock, db := siwcMultiRuntime(t)
			a.SIWCTransport = mode
			owner := t.Name()
			siwcTestCall(t, e, a, owner, siwcTestBody("", "start"))
			require.NoError(t, db.UpdateSIWCAgent(t.Context(), a.ID(), "agent-0", database.SIWCAgentSettings{Enabled: false}))
			require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), a.ID()))
			a.SIWCTransport = mode // Reload restores the persisted transport setting.
			ctx := ensureTransportTrace(context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{owner: owner}))
			body := []byte(`{"model":"gpt-6-astra","stream":true,"conversation":"old-conversation","client_metadata":{"x-codex-turn-state":"old-turn-state"},"input":` + siwcMigrationHistory + `}`)
			resp, err := e.execute(ctx, a, body, "", owner, "session-a")
			require.NoError(t, err)
			result, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Contains(t, string(result), "response.completed")
			seen := mock.snapshot()
			require.Len(t, seen, 2)
			require.Equal(t, "Bearer at-agent-0", seen[0].Header.Get("Authorization"))
			require.Equal(t, "Bearer at-agent-1", seen[1].Header.Get("Authorization"))
			require.Equal(t, mode, seen[1].Transport)
			assertSIWCMigratedWire(t, seen[1].Body)
			require.Empty(t, seen[1].Header.Get("X-Codex-Turn-State"))
			require.True(t, snapshotUpstreamTrace(ctx).Transport.SIWC.Agent.Changed)
			require.False(t, gjson.GetBytes(seen[1].Body, "conversation").Exists())
		})
	}
}
