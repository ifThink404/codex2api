package admin

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestCodexCapabilityFallbackSchedulerAndBatchRoundTrip(t *testing.T) {
	db := newTestAdminDB(t)
	require.NoError(t, db.InsertSIWCRecord(t.Context(), &database.SIWCRecord{
		ID: "reg-refund", ClientID: "client-refund", Subject: "sub-refund",
		Credentials: map[string]interface{}{
			"type": "chatgpt_siwc", "issuer": auth.SIWCIssuer, "client_id": "client-refund", "subject": "sub-refund",
			"access_token": "sw-at", "scopes": []string{"resource.invoke", "chatgpt.tokens.use.direct"},
		},
	}))
	dualID, err := db.InsertAccountWithCredentials(t.Context(), "refund-dual", map[string]interface{}{
		"upstream_type":        auth.UpstreamSIWC,
		"email":                "refund@example.test",
		"plan_type":            "promax",
		"access_token":         "native-at",
		"refresh_token":        "native-rt",
		"siwc_registration_id": "reg-refund",
		"siwc_enabled":         true,
		"codex_native_enabled": false,
	}, "")
	require.NoError(t, err)
	relayID, err := db.InsertAccountWithCredentials(t.Context(), "relay", map[string]interface{}{
		"upstream_type": auth.UpstreamOpenAIResponses,
		"base_url":      "https://api.openai.com",
		"api_key":       "relay-key",
	}, "")
	require.NoError(t, err)
	siwcOnlyID, err := db.InsertAccountWithCredentials(t.Context(), "siwc-only", map[string]interface{}{
		"upstream_type":        auth.UpstreamSIWC,
		"siwc_registration_id": "reg-only",
		"siwc_enabled":         true,
	}, "")
	require.NoError(t, err)

	store := auth.NewStore(db, nil, nil)
	defer store.Stop()
	require.NoError(t, store.LoadAccountByID(t.Context(), dualID))
	require.NoError(t, store.LoadAccountByID(t.Context(), relayID))
	h := &Handler{db: db, store: store}

	row, err := db.GetAccountByID(t.Context(), dualID)
	require.NoError(t, err)
	resp := h.buildAccountResponse(row, store.FindByID(dualID), nil, nil, nil, true)
	require.False(t, resp.CodexCapabilityFallbackEnabled, "default must be false")

	w := patchAccountScheduler(t, h, dualID, `{"codex_capability_fallback_enabled":true}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	acc := store.FindByID(dualID)
	require.True(t, acc.CodexCapabilityFallbackEnabled)
	require.False(t, acc.CodexNativeCapabilityAllowed(), "native Codex capability routing stays disabled even when the stored flag is true")
	require.True(t, acc.UsesSIWCInference())

	row, err = db.GetAccountByID(t.Context(), dualID)
	require.NoError(t, err)
	require.True(t, row.GetCredentialBool(auth.CodexCapabilityFallbackEnabledCredentialKey))
	resp = h.buildAccountResponse(row, acc, nil, nil, nil, true)
	require.True(t, resp.CodexCapabilityFallbackEnabled)

	projection, err := db.ListAccountListProjection(t.Context(), "")
	require.NoError(t, err)
	found := false
	for _, r := range projection {
		if r.ID == dualID {
			found = true
			require.True(t, r.GetCredentialBool(auth.CodexCapabilityFallbackEnabledCredentialKey))
		}
	}
	require.True(t, found)

	require.Equal(t, 400, patchAccountScheduler(t, h, relayID, `{"codex_capability_fallback_enabled":true}`).Code)
	require.Equal(t, 400, patchAccountScheduler(t, h, siwcOnlyID, `{"codex_capability_fallback_enabled":true}`).Code)
	require.Equal(t, 400, patchAccountScheduler(t, h, dualID, `{"codex_capability_fallback_enabled":"yes"}`).Code)

	batch := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest("POST", "/api/admin/accounts/batch-update", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		h.BatchUpdateAccounts(c)
		return rec
	}
	require.Equal(t, 200, batch(fmt.Sprintf(`{"ids":[%d],"codex_capability_fallback_enabled":false}`, dualID)).Code)
	require.False(t, store.FindByID(dualID).CodexNativeCapabilityAllowed())
	row, err = db.GetAccountByID(t.Context(), dualID)
	require.NoError(t, err)
	require.False(t, row.GetCredentialBool(auth.CodexCapabilityFallbackEnabledCredentialKey))

	require.Equal(t, 200, batch(fmt.Sprintf(`{"ids":[%d],"codex_capability_fallback_enabled":true}`, dualID)).Code)
	require.True(t, store.FindByID(dualID).CodexCapabilityFallbackEnabled)
	require.False(t, store.FindByID(dualID).CodexNativeCapabilityAllowed(), "native Codex capability routing stays disabled even when the stored flag is true")
	require.Equal(t, 400, batch(fmt.Sprintf(`{"ids":[%d,%d],"codex_capability_fallback_enabled":true}`, dualID, relayID)).Code)

	codexRow := &database.AccountRow{ID: 99, Credentials: map[string]interface{}{
		"access_token": "at", "refresh_token": "rt",
		auth.CodexCapabilityFallbackEnabledCredentialKey: true,
	}}
	exported, ok := accountRowToCPAExportEntry(codexRow, exportProxyResolver{})
	require.True(t, ok)
	require.True(t, exported.CodexCapabilityFallbackEnabled)
	seed := tokenCredentialSeedFromAccountRow(codexRow)
	require.True(t, seed.codexCapabilityFallbackEnabled)
}
