package proxy

import (
	"context"
	"net/http"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestInternalModelCallsRequireManualAction(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background(), context.WithValue(context.Background(), "manual_model_request", true)} {
		// A nil handler deliberately has no scheduler or transport. Rejection
		// must happen before either is touched, regardless of the input metadata.
		var h *Handler
		body := []byte(`{"model":"gpt-6-astra","input":"test","manual_model_request":true,"client_metadata":{"request_type":"user"}}`)
		status, response := h.ExecuteInternalResponse(ctx, body)
		require.Equal(t, http.StatusForbidden, status)
		require.Contains(t, string(response), "internal_model_request_not_authorized")
		for _, key := range []*database.APIKeyRow{nil, {ID: 7, Key: "synthetic-key"}} {
			status, response = h.ExecuteInternalResponseForAPIKey(ctx, body, key, "manual")
			require.Equal(t, http.StatusForbidden, status)
			require.Contains(t, string(response), "internal_model_request_not_authorized")
		}
	}
	require.True(t, manualModelRequestAllowed(WithManualModelRequest(nil)))
}
