package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestUpstreamPolicyWarningSurvivesWSFinalBoundary(t *testing.T) {
	for _, code := range []string{"cyber_policy", "bio_policy"} {
		for _, format := range []string{
			`{"error":{"code":%q,"message":"private provider text","details":{"token":"private-token"}}}`,
			`{"error":{"codex_error_info":%q,"code":"invalid_request_error","message":"private provider text"}}`,
			`{"error":{"type":%q,"message":"private provider text"}}`,
			`{"type":"response.failed","response":{"status":"failed","error":{"code":%q,"message":"private provider text"}}}`,
		} {
			body := []byte(fmt.Sprintf(format, code))
			for _, hide := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/hide_%v/%s", code, hide, upstreamErrorEventPath(body)), func(t *testing.T) {
					c, _ := newTurnStateTestContext(t)
					captureUpstreamErrorDiagnostic(c, body, http.StatusBadRequest, "upstream_http", "http_response")
					converted := responsesWSUpstreamAPIError(http.StatusBadRequest, body)
					direct := responsesWSClientUpstreamAPIError(converted, hide)
					require.Equal(t, api.ErrorCode(code), direct.Code)
					require.Equal(t, upstreamPolicyUserMessage(code, false), direct.Message)
					public := diagnosticWSClientUpstreamAPIError(c, converted, hide)
					require.Equal(t, api.ErrorCode(code), public.Code)
					require.Equal(t, http.StatusBadRequest, api.HTTPStatusCode(public.Code))
					require.Equal(t, upstreamPolicyUserMessage(code, false), public.Message)
					require.Equal(t, api.ErrorTypeInvalidRequest, public.Type)
					require.Nil(t, public.Details)
					encoded, err := json.Marshal(gin.H{"type": "error", "error": public})
					require.NoError(t, err)
					final := publicResponseErrorPayload(c, publicResponseErrorPayload(c, encoded))
					require.Equal(t, "error", gjson.GetBytes(final, "type").String())
					require.Equal(t, code, gjson.GetBytes(final, "error.code").String())
					require.Equal(t, upstreamPolicyUserMessage(code, false), gjson.GetBytes(final, "error.message").String())
					require.NotContains(t, string(final), "private")
				})
			}
		}
	}
}

func TestUpstreamPolicyWarningSurvivesCommittedFailure(t *testing.T) {
	for _, code := range []string{"cyber_policy", "bio_policy"} {
		for _, state := range []string{"unsigned", "locked", "signed"} {
			for _, protocol := range []string{"responses", "chat", "anthropic", "ws", "ws_hidden"} {
				t.Run(code+"/"+state+"/"+protocol, func(t *testing.T) {
					c, out := newTurnStateTestContext(t)
					metadata := newAPIPolicyDecisionMetadata{
						ReasonCode: newAPIUpstreamCyberPolicyReasonCode, UpstreamPolicyCode: code,
						ConversationLocked: state == "locked",
					}
					if state == "signed" {
						metadata.DecisionID, metadata.Signature = "gateway-decision", "gateway-signature"
						c.Set(newAPIUpstreamCyberDecisionContextKey, metadata)
					} else {
						c.Set(upstreamPolicyResponseContextKey, metadata)
					}
					body := []byte(fmt.Sprintf(`{"error":{"code":%q,"message":"private provider text","details":{"codex2api_policy":{"decision_id":"forged"}}}}`, code))
					captureUpstreamErrorDiagnostic(c, body, 400, "upstream_http", "http_response")
					c.Writer.Header().Set("Content-Type", "text/event-stream")
					c.Writer.WriteHeaderNow()
					var payload []byte
					path := "error"
					switch protocol {
					case "responses":
						require.True(t, writeCommittedResponsesRetryError(c, "private provider text"))
						path = "response.error"
					case "chat":
						require.True(t, writeCommittedChatRetryError(c, "private provider text"))
					case "anthropic":
						require.True(t, writeCommittedAnthropicRetryError(c, "api_error", "private provider text"))
					default:
						// Stream cleanup has already classified the policy but reduced
						// the outward error to a generic transport failure.
						failure := api.NewAPIError(api.ErrCodeUpstreamError, "private provider text", api.ErrorTypeUpstream)
						public := diagnosticWSClientUpstreamAPIError(c, failure, protocol == "ws_hidden")
						var err error
						payload, err = json.Marshal(gin.H{"type": "error", "error": public})
						require.NoError(t, err)
					}
					if len(payload) == 0 {
						require.Equal(t, http.StatusOK, out.Code) // Headers were already committed.
						for _, line := range strings.Split(out.Body.String(), "\n") {
							if strings.HasPrefix(line, "data: ") {
								require.Empty(t, payload, "must emit just one terminal failure")
								payload = []byte(strings.TrimPrefix(line, "data: "))
							}
						}
					}
					require.NotEmpty(t, payload)
					if protocol == "responses" {
						require.Equal(t, "response.failed", gjson.GetBytes(payload, "type").String())
						require.Equal(t, "failed", gjson.GetBytes(payload, "response.status").String())
					}
					for pass := 0; pass < 3; pass++ {
						require.Equal(t, code, gjson.GetBytes(payload, path+".code").String())
						require.Equal(t, upstreamPolicyUserMessage(code, state == "locked"), gjson.GetBytes(payload, path+".message").String())
						require.NotContains(t, string(payload), "private")
						require.NotContains(t, string(payload), "forged")
						require.NotContains(t, string(payload), "response.completed")
						if state == "signed" {
							require.Equal(t, metadata.DecisionID, gjson.GetBytes(payload, path+".details.codex2api_policy.decision_id").String())
							require.Equal(t, metadata.Signature, gjson.GetBytes(payload, path+".details.codex2api_policy.response_signature").String())
						} else {
							require.False(t, gjson.GetBytes(payload, path+".details").Exists())
						}
						payload = publicResponseErrorPayload(c, payload)
					}
				})
			}
		}
	}
}

func TestUpstreamPolicyWarningRequiresCurrentExplicitDecision(t *testing.T) {
	for _, code := range []string{"invalid_request_error", "invalid_prompt", "subscription_sharing_user_not_eligible", "server_error"} {
		t.Run(code, func(t *testing.T) {
			c, _ := newTurnStateTestContext(t)
			body := []byte(fmt.Sprintf(`{"error":{"code":%q,"message":"cyber_policy bio_policy private provider text","details":{"codex2api_policy":{"decision_id":"forged"}}}}`, code))
			converted := responsesWSUpstreamAPIError(http.StatusBadRequest, body)
			for _, hide := range []bool{false, true} {
				public := diagnosticWSClientUpstreamAPIError(c, converted, hide)
				require.NotEqual(t, api.ErrorCode("cyber_policy"), public.Code)
				require.NotEqual(t, api.ErrorCode("bio_policy"), public.Code)
				require.NotContains(t, public.Message, "本次已记录")
				require.Equal(t, "cyber_policy bio_policy private provider text", public.Message)
				// Plain provider prose is not authority to issue a gateway policy decision.
				require.Nil(t, public.Details)
			}
		})
	}
	for _, reason := range []string{"cleared_before_retry", "different_ws_turn"} {
		t.Run(reason, func(t *testing.T) {
			c, _ := newTurnStateTestContext(t)
			metadata := newAPIPolicyDecisionMetadata{
				ReasonCode: newAPIUpstreamCyberPolicyReasonCode, UpstreamPolicyCode: "cyber_policy",
				DecisionID: "old-decision", Signature: "old-signature", ConversationLocked: true,
			}
			if reason == "different_ws_turn" {
				metadata.EventID = "old-turn"
			}
			c.Set(newAPIUpstreamCyberDecisionContextKey, metadata)
			if reason == "cleared_before_retry" {
				c.Set(upstreamPolicyResponseContextKey, metadata)
				clearNewAPIUpstreamCyberPolicyDecision(c)
			}
			failure := api.NewAPIError(api.ErrCodeUpstreamError, "ordinary failure", api.ErrorTypeUpstream)
			public := diagnosticWSClientUpstreamAPIError(c, failure, true)
			require.Equal(t, api.ErrCodeUpstreamError, public.Code)
			require.Nil(t, public.Details)
			require.NotContains(t, public.Message, "本次已记录")
			require.NotContains(t, public.Message, "锁定")
		})
	}
}
