package admin

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCUnknownSessionSettingsAPI(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	h, db, path := newImagesSettingsHandler(t)
	for _, tc := range []struct {
		patch          string
		status, rounds int
		enabled        bool
	}{
		{"", 200, 100, false},
		{`{"siwc_unknown_session_enabled":true,"siwc_unknown_session_rounds":3}`, 200, 3, true},
		{`{"site_name":"Unknown session settings"}`, 200, 3, true},
		{`{"siwc_unknown_session_rounds":null}`, 200, 3, true},
		{`{"siwc_unknown_session_rounds":0}`, 400, 3, true},
		{`{"siwc_unknown_session_rounds":-1}`, 400, 3, true},
		{`{"siwc_unknown_session_rounds":1000001}`, 400, 3, true},
		{`{"siwc_unknown_session_rounds":1.5}`, 400, 3, true},
		{`{"siwc_unknown_session_enabled":false,"siwc_unknown_session_rounds":100}`, 200, 100, false},
	} {
		t.Run(tc.patch, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			if tc.patch == "" {
				c.Request = httptest.NewRequest(http.MethodGet, "/api/admin/settings", nil)
				h.GetSettings(c)
			} else {
				c.Request = httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(tc.patch))
				c.Request.Header.Set("Content-Type", "application/json")
				h.UpdateSettings(c)
			}
			require.Equal(t, tc.status, w.Code, w.Body.String())
			if tc.status == 200 {
				require.EqualValues(t, tc.rounds, gjson.Get(w.Body.String(), "siwc_unknown_session_rounds").Int())
				require.Equal(t, tc.enabled, gjson.Get(w.Body.String(), "siwc_unknown_session_enabled").Bool())
			}
			saved, err := db.GetSystemSettings(t.Context())
			require.NoError(t, err)
			require.Equal(t, tc.rounds, saved.SIWCUnknownSessionRounds)
			require.Equal(t, tc.enabled, saved.SIWCUnknownSessionEnabled)
			require.Equal(t, tc.rounds, proxy.CurrentRuntimeSettings().SIWCUnknownSessionRounds)
			require.Equal(t, tc.enabled, proxy.CurrentRuntimeSettings().SIWCUnknownSessionEnabled)
		})
	}
	// A failed save cannot enable rewriting live requests.
	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(`CREATE TRIGGER reject_unknown_session BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'forced settings write failure'); END`)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(`{"siwc_unknown_session_enabled":true}`))
	c.Request.Header.Set("Content-Type", "application/json")
	h.UpdateSettings(c)
	require.Equal(t, 500, w.Code)
	require.False(t, proxy.CurrentRuntimeSettings().SIWCUnknownSessionEnabled)
}
