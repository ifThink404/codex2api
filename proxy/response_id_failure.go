package proxy

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// Output or tool work may have reached a consumer. No upstream identifiers,
// even conflicting ones, belong in the public error.
const responseIDFailureCode = "upstream_response_id_invalid"

func responseIDFailureAPIError() *api.APIError {
	return api.NewAPIErrorWithDetails(responseIDFailureCode,
		"Upstream response ID missing or inconsistent. The request may already have run. Do not replay automatically.",
		api.ErrorTypeUpstream, gin.H{"retryable": false, "replay_blocked": true})
}

// A previously committed heartbeat requires a stream terminal, not a second
// HTTP response. The shared writer also arbitrates the retry deadline.
func writeResponseIDFailure(c *gin.Context) {
	failure := responseIDFailureAPIError()
	if writeCommittedResponsesError(c, failure.Message, failure, http.StatusBadGateway) {
		return
	}
	c.Header("X-Should-Retry", "false")
	c.Header("Content-Type", "application/json; charset=utf-8")
	api.SendErrorWithStatus(c, failure, http.StatusBadGateway)
}

func writeResponsesReadFailure(w *streamFlushWriter, cause error) error {
	if !errors.Is(cause, errResponseStreamID) {
		return writeResponsesStreamBreakEvent(w)
	}
	payload, err := json.Marshal(gin.H{
		"type": "response.failed",
		"response": gin.H{
			"status": "failed", "created_at": time.Now().Unix(),
			"error": responseIDFailureAPIError(),
		},
	})
	if err != nil {
		return err
	}
	_, err = writeResponsesSSEData(w, nil, payload, false, false)
	return err
}

func writeResponseIDFailureWS(c *gin.Context, conn *websocket.Conn) error {
	if !claimContinuousRetrySuccessContext(c.Request.Context()) {
		return errResponsesWSClientGone
	}
	failure := responseIDFailureAPIError()
	_ = writeAuditedResponsesWSErrorWithStatus(c, conn, failure, http.StatusBadGateway, 0)
	return newResponsesWSCloseError(websocket.CloseInternalServerErr, failure.Message, failure, true)
}
