package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestBillingHistoryRepairReportIsBoundedAndAdminOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{db: newTestAdminDB(t)}
	r := gin.New()
	r.GET("/report", h.GetBillingHistoryRepairReport)
	for _, suffix := range []string{"", "?status=needs_review&account_id=42", "?limit=500&offset=100000"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/report"+suffix, nil))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.JSONEq(t, `{"records":[],"pending_windows":0,"has_more":false}`, w.Body.String())
	}
	for _, suffix := range []string{"?account_id=-1", "?limit=501", "?limit=0", "?offset=100001", "?status=invalid", "?account_id=abc", "?offset=-1"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/report"+suffix, nil))
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	}
	r = gin.New()
	h.RegisterRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/admin/accounts/billing-history-repairs", nil))
	require.Contains(t, []int{http.StatusUnauthorized, http.StatusServiceUnavailable}, w.Code, "repair audit must remain private to admins")
}
