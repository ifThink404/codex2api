package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestModelPricingBillingToggleAndValidation(t *testing.T) {
	previous := database.LongContextBillingEnabled()
	t.Cleanup(func() { database.SetLongContextBillingEnabled(previous) })
	h, _, _ := newPagedAccountsHandler(t)
	router := gin.New()
	router.GET("/pricing", h.ListModelPricing)
	router.PUT("/pricing/billing", h.UpdateModelPricingBilling)
	for _, enabled := range []bool{false, true} {
		payload, err := json.Marshal(gin.H{"long_context_billing_enabled": enabled})
		require.NoError(t, err)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/pricing/billing", strings.NewReader(string(payload))))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Equal(t, enabled, database.LongContextBillingEnabled())
		settings, err := h.db.GetSystemSettings(t.Context())
		require.NoError(t, err)
		require.Equal(t, enabled, database.LongContextBillingEnabledFromSettings(settings))
		w = httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/pricing", nil))
		require.Equal(t, http.StatusOK, w.Code)
		var response struct {
			Enabled *bool `json:"long_context_billing_enabled"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
		require.NotNil(t, response.Enabled)
		require.Equal(t, enabled, *response.Enabled)
	}
	for _, body := range []string{"{}", "null", `{"long_context_billing_enabled":null}`, `{"long_context_billing_enabled":"false"}`, `{"long_context_billing_enabled":0}`, "{"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/pricing/billing", strings.NewReader(body)))
		require.Equal(t, http.StatusBadRequest, w.Code, body)
		require.True(t, database.LongContextBillingEnabled(), "invalid inputs cannot change billing")
	}
}
