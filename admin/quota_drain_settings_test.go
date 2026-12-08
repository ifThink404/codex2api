package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestQuotaDrainSettingsAPI(t *testing.T) {
	h, db, _ := newImagesSettingsHandler(t)
	for _, tc := range []struct {
		patch      string
		status     int
		threshold  float64
		priority   int64
		idleEscape int
	}{
		{"", 200, 0, 1, 180},
		{`{"quota_drain_7d_threshold":94,"quota_drain_priority":1,"quota_drain_idle_escape_seconds":180}`, 200, 94, 1, 180},
		{`{"site_name":"Preserve quota drain"}`, 200, 94, 1, 180},
		{`{"quota_drain_7d_threshold":49}`, 400, 94, 1, 180},
		{`{"quota_drain_7d_threshold":100}`, 400, 94, 1, 180},
		{`{"quota_drain_7d_threshold":-1}`, 400, 94, 1, 180},
		{`{"quota_drain_priority":101}`, 400, 94, 1, 180},
		{`{"quota_drain_priority":-101}`, 400, 94, 1, 180},
		{`{"quota_drain_idle_escape_seconds":-1}`, 400, 94, 1, 180},
		{`{"quota_drain_idle_escape_seconds":3601}`, 400, 94, 1, 180},
		{`{"quota_drain_7d_threshold":95.5,"quota_drain_priority":2,"quota_drain_idle_escape_seconds":120}`, 200, 95.5, 2, 120},
		{`{"quota_drain_7d_threshold":0,"quota_drain_idle_escape_seconds":0}`, 200, 0, 2, 0},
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
				require.InDelta(t, tc.threshold, gjson.Get(w.Body.String(), "quota_drain_7d_threshold").Float(), 1e-6)
				require.Equal(t, tc.priority, gjson.Get(w.Body.String(), "quota_drain_priority").Int())
				require.EqualValues(t, tc.idleEscape, gjson.Get(w.Body.String(), "quota_drain_idle_escape_seconds").Int())
			}
			saved, err := db.GetSystemSettings(t.Context())
			require.NoError(t, err)
			require.InDelta(t, tc.threshold, saved.QuotaDrain7dThreshold, 1e-6)
			require.Equal(t, tc.priority, saved.QuotaDrainPriority)
			require.Equal(t, tc.idleEscape, saved.QuotaDrainIdleEscapeSeconds)
			require.InDelta(t, tc.threshold, h.store.GetQuotaDrain7dThreshold(), 1e-6)
			require.Equal(t, tc.priority, h.store.GetQuotaDrainPriority())
			require.Equal(t, tc.idleEscape, h.store.GetQuotaDrainIdleEscapeSeconds())
		})
	}
}
