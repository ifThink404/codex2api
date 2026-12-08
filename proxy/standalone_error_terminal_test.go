package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestStandaloneInputErrorKeepsStatusWithoutRetry(t *testing.T) {
	for _, endpoint := range []string{"/v1/chat/completions", "/v1/responses"} {
		for _, stream := range []bool{false, true} {
			for _, namedEvent := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/stream=%t/named=%t", endpoint, stream, namedEvent), func(t *testing.T) {
					handler, calls := newChatStreamServeTestHandler(t, func(w http.ResponseWriter) {
						_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_input_error\"}}\n\n")
						payload := `{"type":"error","error":{"code":"context_length_exceeded","type":"invalid_request_error","message":"Input exceeds context window."}}`
						if namedEvent {
							_, _ = io.WriteString(w, "event: error\n")
							payload = `{"error":{"code":"context_length_exceeded","type":"invalid_request_error","message":"Input exceeds context window."}}`
						}
						_, _ = io.WriteString(w, "data: "+payload+"\n\n")
					})
					body := fmt.Sprintf(`{"model":"gpt-5.5","stream":%t,"input":"hello","messages":[{"role":"user","content":"hello"}]}`, stream)
					recorder := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(recorder)
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					if endpoint == "/v1/responses" {
						handler.Responses(c)
					} else {
						handler.ChatCompletions(c)
					}
					require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
					require.Contains(t, recorder.Body.String(), "context_length_exceeded")
					require.NotContains(t, recorder.Body.String(), "upstream_stream_break")
					require.EqualValues(t, 1, calls.Load())
				})
			}
		}
	}
}
