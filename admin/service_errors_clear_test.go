package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestServiceErrorClearAdmin(t *testing.T) {
	db := newTestAdminDB(t)
	require.True(t, db.EnqueueServiceError(database.ServiceErrorEvent{ID: "clear-old", CreatedAt: time.Now().Add(-time.Second), StatusCode: 503, Stage: "dispatch"}))
	require.Eventually(t, func() bool { return db.ServiceErrorCollectorStats().Pending == 0 }, 5*time.Second, 10*time.Millisecond)
	h := &Handler{db: db}
	r := gin.New()
	r.DELETE("/errors", h.ClearServiceErrorLogs)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/errors", nil))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"deleted":1`)
	page, err := db.ListServiceErrors(t.Context(), database.ServiceErrorFilter{Start: time.Now().Add(-time.Hour), End: time.Now()})
	require.NoError(t, err)
	require.Empty(t, page.Items)
	// The real registered endpoint retains administrator authentication.
	r = gin.New()
	h.RegisterRoutes(r)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/admin/ops/service-errors", nil))
	require.Contains(t, []int{http.StatusUnauthorized, http.StatusServiceUnavailable}, w.Code)
}
