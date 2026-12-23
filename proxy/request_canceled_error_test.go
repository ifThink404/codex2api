package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestCanceledQueuedRequestDoesNotBecomeInternalError(t *testing.T) {
	for _, committed := range []bool{false, true} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		ctx, cancel := context.WithCancel(context.Background())
		c.Request = httptest.NewRequest("POST", "/v1/responses", nil).WithContext(ctx)
		status := 0
		code := api.ErrorCode("")
		api.SetErrorObserver(c, func(_ *gin.Context, got int, err *api.APIError) { status, code = got, err.Code })
		if committed {
			_, _ = c.Writer.WriteString("data: pending\n\n")
		}
		cancel()
		ErrorToGinResponse(c, fmt.Errorf("acquire SIWC connection: %w", context.Canceled))
		require.Equal(t, 499, status)
		require.Equal(t, api.ErrorCode("request_canceled"), code)
		if committed {
			require.Equal(t, "data: pending\n\n", w.Body.String())
		} else {
			require.Equal(t, 499, w.Code)
			require.Equal(t, "request_canceled", gjson.GetBytes(w.Body.Bytes(), "error.code").String())
		}
	}
}

func TestCanceledQueuedRequestAfterSSEKeepalive(t *testing.T) {
	for _, protocol := range []string{"responses", "chat", "anthropic"} {
		t.Run(protocol, func(t *testing.T) {
			h := newServiceErrorTestHandler(t)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.Request = httptest.NewRequest("POST", "/v1/responses", nil).WithContext(ctx)
			finish := h.beginServiceErrorAudit(c)
			stop := installContinuousRetrySSEKeepalive(c, true, "text/event-stream")
			defer stop()
			keepalive, ok := continuousRetryKeepaliveForContext(c.Request.Context()).(*requestContinuousRetryKeepalive)
			require.True(t, ok)
			keepalive.Activate()
			keepalive.last = time.Time{}
			require.NoError(t, keepalive.Keepalive())
			before := w.Body.String()
			cancel()
			switch protocol {
			case "responses":
				require.True(t, writeCommittedResponsesRetryError(c, "context canceled"))
			case "chat":
				require.True(t, writeCommittedChatRetryError(c, "context canceled"))
			case "anthropic":
				require.True(t, writeCommittedAnthropicRetryError(c, "api_error", "context canceled"))
			}
			finish()
			require.Equal(t, before, w.Body.String(), "closed downstream must not receive another error frame")
			page := serviceErrorTestPage(t, h)
			require.Len(t, page.Items, 1)
			require.Equal(t, 499, page.Items[0].StatusCode)
			require.Equal(t, "request_canceled", page.Items[0].Code)
			require.Equal(t, "dispatch", page.Items[0].Stage)
			require.Equal(t, "downstream", gjson.GetBytes(page.Items[0].UpstreamInfo, "error_source").String())
			require.Equal(t, "request_canceled", gjson.GetBytes(page.Items[0].UpstreamInfo, "error_stage").String())
		})
	}
}

func TestCanceledRequestDoesNotRewriteOtherFailures(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		cancelCause error
	}{
		{name: "upstream canceled but client alive", err: context.Canceled},
		{name: "upstream error", err: errors.New("upstream failed"), cancelCause: context.Canceled},
		{name: "gateway retry deadline", err: context.Canceled, cancelCause: errContinuousRetryDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			if tc.cancelCause != nil {
				cancel(tc.cancelCause)
			}
			c.Request = httptest.NewRequest("POST", "/v1/responses", nil).WithContext(ctx)
			require.False(t, writeCanceledRequestError(c, tc.err))
			require.Empty(t, w.Body.String())
		})
	}
}
