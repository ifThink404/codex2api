package proxy

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestPromptLockFailureDiagnosticReachesUsageAndServiceErrors(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	finish := h.beginServiceErrorAudit(c)
	h.relaxedPromptLockLookup(c, "cyber", "record_identity", context.DeadlineExceeded)
	want := usageRequestDiagnosticState(c).SessionLockChecks
	raw, err := json.Marshal(usageRequestDiagnosticState(c))
	require.NoError(t, err)
	require.Equal(t, "storage_timeout", gjson.GetBytes(raw, "session_lock_checks.0.cause").String())
	api.SendError(c, promptLockLineageError(context.DeadlineExceeded))
	finish()
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	require.Equal(t, want, page.Items[0].SessionLockChecks)
}
