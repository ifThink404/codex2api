package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/internal/upstreamprivacy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func swLocalPrivacyContext(t *testing.T, committed bool) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	if committed {
		c.Header("Content-Type", "text/event-stream")
		_, err := c.Writer.WriteString(": heartbeat\n\n")
		require.NoError(t, err)
		c.Writer.Flush()
	}
	return c, w
}

func swLocalPrivacyPayload(t *testing.T, w *httptest.ResponseRecorder, committed bool) []byte {
	t.Helper()
	data := w.Body.Bytes()
	if committed {
		require.Equal(t, http.StatusOK, w.Code, "a committed stream keeps its HTTP status")
		var events [][]byte
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "data: ") {
				events = append(events, []byte(strings.TrimPrefix(line, "data: ")))
			}
		}
		require.Len(t, events, 1, "one complete terminal event")
		require.True(t, strings.HasSuffix(string(data), "\n\n"))
		data = events[0]
	}
	require.True(t, gjson.ValidBytes(data), string(data))
	require.False(t, upstreamprivacy.PrivateErrorValue(gjson.ParseBytes(data), 0), string(data))
	return data
}

func TestSWPrivacySessionErrorWriters(t *testing.T) {
	for _, writer := range []struct {
		name     string
		run      func(*gin.Context, *api.APIError)
		failover bool
	}{
		{"model_responses", func(c *gin.Context, e *api.APIError) { sendSessionModelError(c, e, continuousRetryProtocolResponses) }, false},
		{"model_chat", func(c *gin.Context, e *api.APIError) { sendSessionModelError(c, e, continuousRetryProtocolChat) }, false},
		{"model_messages", func(c *gin.Context, e *api.APIError) { sendSessionModelError(c, e, continuousRetryProtocolAnthropic) }, false},
		{"failover_responses", func(c *gin.Context, e *api.APIError) { sendSessionFailoverUnavailable(c, true, false) }, true},
		{"failover_chat", func(c *gin.Context, e *api.APIError) { sendSessionFailoverUnavailable(c, true, true) }, true},
	} {
		for _, kind := range []string{"private_code", "private_message", "private_fields", "ordinary", "overloaded"} {
			for _, committed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/stream=%t", writer.name, kind, committed), func(t *testing.T) {
					c, w := swLocalPrivacyContext(t, committed)
					failure := api.NewAPIError(api.ErrCodeServiceUnavailable, "Field tools[2].name is required", api.ErrorTypeServer)
					switch kind {
					case "private_code":
						failure.Code = "siwc_response_context_unavailable"
					case "private_message":
						failure.Message = "SIWC temporarily unavailable; retry later"
					case "private_fields":
						failure.Type = "sWiC_error"
						failure.Param = new("chatpass_v2.authorization")
						failure.Details = gin.H{"retryable": true, "nested": []any{gin.H{"required_route": "siwc", "cause": `\u0053ubscription-sharing unavailable`}}}
					case "overloaded":
						failure.Message = "The upstream service is temporarily overloaded. Please try again in 30s"
					}
					original, err := json.Marshal(failure)
					require.NoError(t, err)
					observed := false
					api.SetErrorObserver(c, func(_ *gin.Context, _ int, e *api.APIError) { observed = true; require.Same(t, failure, e) })
					if writer.failover {
						c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), sessionAccountFailoverContextKey{}, &sessionAccountFailoverPlan{Failure: failure}))
					}
					writer.run(c, failure)
					require.True(t, observed)
					data := swLocalPrivacyPayload(t, w, committed)
					if !committed {
						wantStatus := http.StatusBadRequest
						if writer.failover {
							wantStatus = api.HTTPStatusCode(failure.Code)
						}
						require.Equal(t, wantStatus, w.Code)
						if writer.failover && kind == "private_fields" {
							require.Equal(t, "true", w.Header().Get("X-Should-Retry"))
						}
					}
					if kind == "ordinary" || kind == "overloaded" {
						require.Contains(t, string(data), failure.Message)
					}
					after, err := json.Marshal(failure)
					require.NoError(t, err)
					require.Equal(t, original, after, "administrator diagnostic remains unchanged")
				})
			}
		}
	}
}

func TestSWPrivacyIdentityErrorWriters(t *testing.T) {
	for _, protocol := range []continuousRetryHTTPProtocol{continuousRetryProtocolResponses, continuousRetryProtocolChat, continuousRetryProtocolAnthropic} {
		for _, committed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v/stream=%t", protocol, committed), func(t *testing.T) {
				c, w := swLocalPrivacyContext(t, committed)
				failure := &Error{Code: "codex_session_identity_unavailable", Type: ErrorTypeInvalidRequest, HTTPStatus: 400, Message: "SIWC identity unavailable; retry later"}
				api.SetErrorObserver(c, func(_ *gin.Context, _ int, e *api.APIError) { require.Equal(t, failure.Message, e.Message) })
				require.True(t, sendCodexLocalRequestError(c, failure, protocol))
				swLocalPrivacyPayload(t, w, committed)
				require.Contains(t, failure.Message, "SIWC")
			})
		}
	}
}

func TestSWPrivacyCommittedMessagesErrorType(t *testing.T) {
	c, w := swLocalPrivacyContext(t, true)
	const message = "The upstream service is temporarily overloaded. Please try again in 30s"
	require.True(t, writeCommittedAnthropicRetryError(c, "SWIC_stream_error", message))
	data := swLocalPrivacyPayload(t, w, true)
	require.Contains(t, string(data), message)
}

func TestSWPrivacyImageErrorWriters(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
	}{
		{"structured", newImageResponseFailedError([]byte(`{"type":"response.failed","response":{"error":{"code":"siwc_unsupported_capability","type":"SWIC_error","message":"SIWC generation unavailable; retry later"}}}`))},
		{"private_message", errors.New(`chatpass_v2 failed: \u0053ubscription-sharing unavailable`)},
		{"ordinary", errors.New("Field tools[2].name is required")},
		{"overloaded", errors.New("The upstream service is temporarily overloaded. Please try again in 30s")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := imageErrorResponseBody(tc.failure)
			c, w := swLocalPrivacyContext(t, true)
			writeImageStreamErrorEvent(c, tc.failure)
			data := swLocalPrivacyPayload(t, w, true)
			if tc.name == "ordinary" || tc.name == "overloaded" {
				require.Equal(t, tc.failure.Error(), gjson.GetBytes(data, "error.message").String())
			}
			c, w = swLocalPrivacyContext(t, false)
			status, payload := publicImageErrorResponse(tc.failure)
			c.JSON(status, payload)
			data = swLocalPrivacyPayload(t, w, false)
			require.Equal(t, imageErrorStatusCode(tc.failure), w.Code)
			if tc.name == "ordinary" || tc.name == "overloaded" {
				require.Equal(t, tc.failure.Error(), gjson.GetBytes(data, "error.message").String())
			}
			require.Equal(t, original, imageErrorResponseBody(tc.failure), "internal retry classification and administrator cause stay raw")
		})
	}
}

func TestSWPrivacyImageStreamFailureAfterOutput(t *testing.T) {
	c, w := swLocalPrivacyContext(t, false)
	const partial = `data: {"type":"response.image_generation_call.partial_image","partial_image_b64":"U0lXQyBpbWFnZQ==","partial_image_index":0}` + "\n\n"
	const failure = `data: {"type":"response.failed","response":{"error":{"code":"siwc_response_context_unavailable","message":"SIWC image context unavailable; retry later"}}}` + "\n\n"
	h := &Handler{}
	_, _, _, _, wrote, err := h.streamImagesResponse(c, strings.NewReader(partial+failure), "b64_json", "image_generation", "gpt-image-2", time.Now(), imageUpscalePlan{})
	require.True(t, wrote)
	require.ErrorContains(t, err, "SIWC", "administrator cause stays raw")
	require.Contains(t, w.Body.String(), "U0lXQyBpbWFnZQ==", "image bytes stay intact")
	require.NotContains(t, w.Body.String(), "SIWC")
	require.Contains(t, w.Body.String(), "event: error\n")
	require.Equal(t, http.StatusOK, w.Code)
}
