package admin

import (
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"net/http"
	"testing"
)

func TestProxyPurposeSettingsPreserveModelSwitchAndPartialUpdates(t *testing.T) {
	old := auth.CurrentProxyPurposePolicy()
	defer auth.SetProxyPurposePolicy(old)
	db := newTestAdminDB(t)
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2, ModelProxyDisabled: true})
	defer store.Stop()
	h := &Handler{db: db, store: store}
	r := gin.New()
	r.GET("/policy", h.GetProxyPurposePolicy)
	r.PUT("/policy", h.UpdateProxyPurposePolicy)
	initial, err := db.GetProxyPurposePolicy(t.Context())
	require.NoError(t, err)
	require.Equal(t, database.DefaultProxyPurposePolicy(), initial)
	w := agentRowsRequest(r, http.MethodPut, "/policy", `{"siwc_refresh":false}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.False(t, store.ModelProxyEnabled())
	w = agentRowsRequest(r, http.MethodPut, "/policy", `{"usage":false}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	saved, err := db.GetProxyPurposePolicy(t.Context())
	require.NoError(t, err)
	require.False(t, saved.SIWCRefresh)
	require.False(t, saved.Usage)
	require.True(t, saved.NativeRefresh)
	require.True(t, saved.Models)
	require.True(t, saved.Subscription)
	require.Equal(t, saved, auth.CurrentProxyPurposePolicy())
	require.True(t, saved.PersonalCredits, "usage changes do not change personal-credit egress")
	w = agentRowsRequest(r, http.MethodPut, "/policy", `{"personal_credits":false,"usage":true}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	saved, err = db.GetProxyPurposePolicy(t.Context())
	require.NoError(t, err)
	require.False(t, saved.PersonalCredits)
	require.True(t, saved.Usage)

	w = agentRowsRequest(r, http.MethodPut, "/policy", `{"subscription":"false"}`)
	require.Equal(t, 400, w.Code)
	after, err := db.GetProxyPurposePolicy(t.Context())
	require.NoError(t, err)
	require.Equal(t, saved, after)
}
