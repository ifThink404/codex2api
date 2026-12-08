package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCHandlerIgnoresLargeOutputTokenLimits(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, stream := range []bool{false, true} {
			for _, field := range []string{"max_output_tokens", "max_completion_tokens", "max_tokens"} {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", mode, stream, field), func(t *testing.T) {
					h, _, account, upstream := siwcTestHandler(t)
					account.SIWCTransport = mode
					account.Models = []string{"gpt-6.1-sol"}
					chat := field != "max_output_tokens"
					endpoint := "/v1/responses"
					body := fmt.Sprintf(`{"model":"gpt-6.1-sol","input":"hello","stream":%t,%q:262144}`, stream, field)
					if chat {
						endpoint = "/v1/chat/completions"
						body = fmt.Sprintf(`{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"hello"}],"stream":%t,%q:262144}`, stream, field)
					}
					recorder := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(recorder)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					if chat {
						h.ChatCompletions(c)
					} else {
						h.Responses(c)
					}
					require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
					require.Contains(t, recorder.Body.String(), "ok")
					requests := upstream.snapshot()
					require.Len(t, requests, 1, "optional unsupported limits must not cause retries")
					require.Equal(t, mode, requests[0].Transport)
					for _, key := range []string{"max_output_tokens", "max_completion_tokens", "max_tokens"} {
						require.False(t, gjson.GetBytes(requests[0].Body, key).Exists(), key)
					}
				})
			}
		}
	}
}

func TestOutputTokenLimitAdaptationIsRouteSpecific(t *testing.T) {
	chat := []byte(`{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"hello"}],"max_tokens":262144,"max_completion_tokens":524288}`)
	codexChat, err := TranslateRequest(chat)
	require.NoError(t, err)
	nativeChat, err := TranslateChatToResponsesForGrok(chat)
	require.NoError(t, err)
	require.Equal(t, int64(524288), gjson.GetBytes(nativeChat, "max_output_tokens").Int(), "supported routes retain the newer alias and its limit")

	responses := []byte(`{"model":"gpt-6.1-sol","input":[{"role":"user","content":[{"type":"input_text","text":"hello"}]}],"max_output_tokens":262144,"max_tokens":524288,"max_completion_tokens":1048576,"tools":[{"type":"function","name":"example","parameters":{"type":"object","properties":{"max_output_tokens":{"type":"integer","maximum":262144}}}}]}`)
	codexResponses, _ := PrepareResponsesBody(responses)
	for _, body := range [][]byte{codexChat, codexResponses} {
		for _, key := range []string{"max_output_tokens", "max_tokens", "max_completion_tokens"} {
			require.False(t, gjson.GetBytes(body, key).Exists(), key)
		}
	}
	require.Equal(t, "integer", gjson.GetBytes(codexResponses, "tools.0.parameters.properties.max_output_tokens.type").String(), "tool property names are not request controls")
	nativeResponses := PrepareOpenAIResponsesBody(responses)
	require.Equal(t, int64(262144), gjson.GetBytes(nativeResponses, "max_output_tokens").Int(), "native API output limits are retained")
	for _, ws := range []bool{false, true} {
		body, _, err := prepareSIWCRequest(responses, ws)
		require.NoError(t, err)
		for _, key := range []string{"max_output_tokens", "max_tokens", "max_completion_tokens"} {
			require.False(t, gjson.GetBytes(body, key).Exists(), key)
		}
		require.Equal(t, int64(262144), gjson.GetBytes(body, "input.0.tools.0.parameters.properties.max_output_tokens.maximum").Int(), "tool schema properties are not request controls")
	}
}
