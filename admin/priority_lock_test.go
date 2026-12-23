package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAccountPriorityUIOnlyIgnoresExternalPriorityChanges(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, codexIDs, _ := newPagedAccountsHandler(t)
	router := gin.New()
	router.POST("/accounts/batch-update", handler.BatchUpdateAccounts)
	router.PATCH("/accounts/:id/scheduler", handler.UpdateAccountScheduler)
	id := codexIDs[0]

	send := func(method, path, body string, fromUI bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if fromUI {
			req.Header.Set(adminUIClientHeader, adminUIClientValue)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	priority := func() int64 {
		t.Helper()
		row, err := handler.db.GetAccountByID(context.Background(), id)
		require.NoError(t, err)
		v, _ := row.GetCredentialInt64("scheduler_priority")
		return v
	}
	batch := func(p int64, extra string) string {
		return fmt.Sprintf(`{"ids":[%d],"scheduler_priority":%d%s}`, id, p, extra)
	}

	// Off: any caller may change the priority, as before.
	w := send("POST", "/accounts/batch-update", batch(5, ""), false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, int64(5), priority())

	handler.store.SetAccountPriorityUIOnly(true)

	// On: an external batch update is answered with success but ignored.
	w = send("POST", "/accounts/batch-update", batch(2, ""), false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "ignored_priority")
	require.Equal(t, int64(5), priority())

	// Other fields in the same external request still apply.
	w = send("POST", "/accounts/batch-update", batch(2, `,"dispatch_count_limit":7`), false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, int64(5), priority())
	row, err := handler.db.GetAccountByID(context.Background(), id)
	require.NoError(t, err)
	limit, _ := row.GetCredentialInt64("dispatch_count_limit")
	require.Equal(t, int64(7), limit)

	// The single-account endpoint is covered too.
	w = send("PATCH", fmt.Sprintf("/accounts/%d/scheduler", id), `{"scheduler_priority":3}`, false)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, int64(5), priority())

	// The admin UI can still change it.
	w = send("POST", "/accounts/batch-update", batch(1, ""), true)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, int64(1), priority())
	w = send("PATCH", fmt.Sprintf("/accounts/%d/scheduler", id), `{"scheduler_priority":4}`, true)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, int64(4), priority())
}
