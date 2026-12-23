package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const compactTailMessage = `{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"preserve-tail-1"}]}`
const compactTailCall = `{"type":"function_call","status":"completed","call_id":"call_test","name":"lookup","arguments":"{\"value\":9007199254740993}"}`
const compactTailResult = `{"type":"function_call_output","call_id":"call_test","output":"preserve-tool-result"}`
const compactAckParts = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":" {"},{"type":"output_text","text":"}\n"}]}`

// Simulate a checkpoint issued before the explicit-trigger migration.
// Current upstreams must never mint a new window from mixed output.
func legacySWCheckpoint(t *testing.T, h *Handler, e *siwcExecutor, a *auth.Account) string {
	t.Helper()
	v, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	payload, err := json.Marshal(siwcCompactedWindow{
		siwcWindowOwner: siwcWindowOwner{AccountID: a.ID(), Credential: v.OwnerID()},
		Items:           []json.RawMessage{json.RawMessage(siwcTestCompactItem), json.RawMessage(compactTailMessage), json.RawMessage(compactTailCall), json.RawMessage(compactTailResult)},
	})
	require.NoError(t, err)
	sealed, err := h.db.SealCompactionWindow(responseCacheOwner(7), payload)
	require.NoError(t, err)
	return fmt.Sprintf(`{"type":"compaction","id":"cmp_official","encrypted_content":%q,"extension":9007199254740993}`, sealed)
}

func TestSIWCCompactionWindowEndToEnd(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, endpoint := range []string{"compact", "stream", "json"} {

			t.Run(mode+"/"+endpoint, func(t *testing.T) {
				h, e, a, up := siwcTestHandler(t)
				a.SIWCTransport = mode
				setCipherPolicy(t, true)
				a.Models = []string{"gpt-6.1-sol"}
				up.emptyTerminalOutput.Store(endpoint != "json")
				up.output = json.RawMessage("[" + strings.Join([]string{siwcTestCompactItem, compactTailMessage, compactTailCall, compactTailResult, compactAckParts}, ",") + "]")
				call := func(key int64, path, body string) *httptest.ResponseRecorder {
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, key)
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: key})
					c.Request = httptest.NewRequest("POST", path, strings.NewReader(body))
					c.Request.Header.Set("Session-Id", "session-compact-window")
					if path == "/v1/responses/compact" {
						h.ResponsesCompact(c)
					} else {
						h.Responses(c)
					}
					return w
				}
				path := "/v1/responses"
				body := fmt.Sprintf(`{"model":"gpt-6.1-sol","input":[{"role":"user","content":"old-history"},{"type":"compaction_trigger"}],"stream":%t}`, endpoint == "stream")
				if endpoint == "compact" {
					path += "/compact"
					body = `{"model":"gpt-6.1-sol","input":[{"role":"user","content":"old-history"}]}`
				}
				result := call(7, path, body)
				response := result.Body.Bytes()
				require.NotContains(t, string(response), "preserve-tail-1")
				require.NotContains(t, string(response), "preserve-tool-result")
				require.NotContains(t, string(response), "native-checkpoint")
				require.NotContains(t, string(response), "response.completed")
				require.NotContains(t, string(response), "response.output_item.done")
				require.NotContains(t, string(response), database.GatewayCompactionWindowPrefix)
				require.True(t, result.Code >= 400 || (endpoint == "stream" && bytes.Contains(response, []byte("error"))), string(response))
				require.Len(t, up.snapshot(), 1)
				item := legacySWCheckpoint(t, h, e, a)
				up.mu.Lock()
				up.output = nil
				up.mu.Unlock()
				up.emptyTerminalOutput.Store(false)
				continuation := fmt.Sprintf(`{"model":"gpt-6.1-sol","stream":true,"input":[%s,{"role":"user","content":"continue-tail"}]}`, item)
				rejected := call(6, "/v1/responses", continuation)
				require.GreaterOrEqual(t, rejected.Code, 400, rejected.Body.String())
				require.Len(t, up.snapshot(), 1)
				ok := call(7, "/v1/responses", continuation)
				require.Equal(t, 200, ok.Code, ok.Body.String())
				require.Contains(t, ok.Body.String(), "response.completed")
				requests := up.snapshot()
				require.Len(t, requests, 2)
				sent := string(requests[1].Body)
				require.NotContains(t, sent, database.GatewayCompactionWindowPrefix)
				require.NotContains(t, sent, "old-history")
				pos := -1
				for _, value := range []string{"native-checkpoint", "preserve-tail-1", "9007199254740993", "preserve-tool-result", "continue-tail"} {
					if value != "9007199254740993" {
						require.Equal(t, 1, strings.Count(sent, value), sent)
					}
					at := strings.Index(sent, value)
					if value == "9007199254740993" {
						at = strings.LastIndex(sent, value)
					}
					require.Greater(t, at, pos, sent)
					pos = at
				}
				require.Zero(t, a.ActiveRequests)
			})
		}
	}
}

func TestSIWCCompactionWindowSafety(t *testing.T) {
	db := siwcCompactionTestCodec(t)
	ctx := context.WithValue(t.Context(), siwcCompactionRequestKey{}, true)
	for _, tail := range []string{
		compactTailCall, compactTailResult, compactTailResult + "," + compactTailCall,
		compactTailCall + "," + strings.Replace(compactTailResult, "call_test", "wrong", 1),
		compactTailCall + "," + compactTailResult + "," + compactTailResult,
		strings.Replace(compactTailMessage, "completed", "in_progress", 1),
		strings.Replace(compactTailMessage, "assistant", "developer", 1),
		`{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"private"}]}`,
		`{"type":"function_call","name":"unsafe"}`,
	} {
		p := newSIWCCompactionProjection(ctx)
		data := []byte(`{"type":"response.completed","response":{"status":"completed","output":[` + siwcTestCompactItem + "," + tail + `]}}`)
		_, _, err := p.project(data)
		require.Error(t, err, tail)
		require.True(t, TransportReplayBlocked(err))
		require.Empty(t, p.prefix)
		var items []json.RawMessage
		require.NoError(t, json.Unmarshal([]byte("["+tail+"]"), &items))
		require.False(t, validSIWCCompactionTail(items))
	}
	plain := siwcCompactedWindow{siwcWindowOwner: siwcWindowOwner{AccountID: 7, Credential: "owner-A"}, Items: []json.RawMessage{json.RawMessage(siwcTestCompactItem), json.RawMessage(compactTailMessage)}}
	payload, err := json.Marshal(plain)
	require.NoError(t, err)
	sealed, err := db.SealCompactionWindow("a", payload)
	require.NoError(t, err)
	window, err := openSIWCWindow(db, "a", sealed)
	require.NoError(t, err)
	require.Equal(t, plain, window)
	_, err = openSIWCWindow(db, "b", sealed)
	require.Error(t, err)
	_, err = db.OpenGatewayCompactionSummary("a", sealed)
	require.Error(t, err)
	for _, invalid := range []string{sealed + "a", sealed[:len(sealed)-4], sealed + "\n"} {
		_, err = openSIWCWindow(db, "a", invalid)
		require.Error(t, err)
		raw := json.RawMessage(fmt.Sprintf(`{"type":"compaction","encrypted_content":%q}`, invalid))
		_, _, _, err = restoreGatewayCompactionItemsWithRecovery(db, "a", []json.RawMessage{raw}, true)
		require.Error(t, err)
	}
	_, err = db.SealCompactionWindow("a", make([]byte, database.GatewayCompactionMaxWindow+1))
	require.Error(t, err)
}

func TestSIWCCompactionSparseTerminal(t *testing.T) {
	for _, scenario := range []string{"missing_array", "null_array", "invalid_array", "split_ack", "missing_item", "partial", "no_checkpoint", "nested"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.WithValue(t.Context(), siwcCompactionRequestKey{}, true)
			p := newSIWCCompactionProjection(ctx)
			done := func(i int, item string) {
				_, _, err := p.project([]byte(fmt.Sprintf(`{"type":"response.output_item.done","output_index":%d,"item":%s}`, i, item)))
				require.NoError(t, err)
			}
			if scenario != "no_checkpoint" && scenario != "nested" {
				done(0, siwcTestCompactItem)
			}
			switch scenario {
			case "split_ack":
				done(1, compactAckParts)
			case "missing_item":
				done(2, compactAckParts)
			case "partial":
				_, _, _ = p.project([]byte(`{"type":"response.output_item.added","output_index":1,"item":{"type":"message"}}`))
			case "nested":
				done(0, `{"type":"function_call_output","output":`+siwcTestCompactItem+`}`)
			}
			output := ""
			switch scenario {
			case "null_array":
				output = `,"output":null`
			case "invalid_array":
				output = `,"output":{}`
			}
			data, emit, err := p.project([]byte(`{"type":"response.completed","response":{"id":"resp_valid","status":"completed"` + output + `}}`))
			if scenario == "missing_array" || scenario == "null_array" {
				require.NoError(t, err)
				require.True(t, emit)
				require.JSONEq(t, siwcTestCompactOutput, gjson.GetBytes(data, "response.output").Raw)
				require.Len(t, p.prefix, 2)
			} else {
				require.Error(t, err)
				require.True(t, TransportReplayBlocked(err))
				require.False(t, emit)
				require.Empty(t, p.prefix)
			}
		})
	}
}

func TestSIWCCompactionChangedGrantDeniedBeforeSend(t *testing.T) {
	h, e, a, up := siwcTestHandler(t)
	a.SIWCTransport = "http"
	item := legacySWCheckpoint(t, h, e, a)
	before := e.credentials
	e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
		grant, revision, err := before(ctx, a, rejected)
		if err == nil {
			copyGrant := *grant
			copyGrant.ClientID = "other-grant"
			grant = &copyGrant
		}
		return grant, revision, err
	}
	code, reply := sendEncryptedSWTurn(h, []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":false,"input":[%s,{"role":"user","content":"next"}]}`, item)))
	require.Equal(t, 400, code, string(reply))
	require.NotContains(t, string(reply), "preserve-tail-1")
	require.Empty(t, up.snapshot())
	require.Zero(t, a.ActiveRequests)
}

func TestSIWCCompactionMissingIsTerminalUnderCatchAll(t *testing.T) {
	err := errSIWCCompactionMissing
	policy := database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}
	var attempt int
	require.False(t, shouldRetryRequestError(err, &attempt, 5, policy))
	outcome := classifyStreamOutcome(nil, err, nil, false)
	require.False(t, shouldTransparentRetryStreamWithBudgets(outcome, &attempt, &attempt, 5, 5, false, nil, nil, policy))
	require.Zero(t, attempt)
	c, w := siwcSearchTestContext("{}")
	ErrorToGinResponse(c, err)
	require.Equal(t, 502, w.Code, w.Body.String())
	require.Equal(t, "false", w.Header().Get("X-Should-Retry"))
	require.NotContains(t, w.Body.String(), "siwc_")
}
