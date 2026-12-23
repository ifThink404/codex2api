package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCQuotaPauseSurvivesFailedOrEmptyUsageQuery(t *testing.T) {
	for _, status := range []int{200, 401, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			h, _, id := siwcAccountRowsFixture(t)
			a := h.store.FindByID(id)
			a.AccessToken = "native-quota-test-token"
			h.store.MarkSIWCUsageLimited(a, time.Time{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				fmt.Fprint(w, `{}`)
			}))
			t.Cleanup(server.Close)
			t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL))
			_ = h.ProbeUsageSnapshot(t.Context(), a)
			require.True(t, a.SIWCUsageLimited())
			require.False(t, a.IsAvailable())
			require.Equal(t, "usage_limited", a.RuntimeStatus())
			row, err := h.db.GetAccountByID(t.Context(), id)
			require.NoError(t, err)
			view := h.buildAccountResponse(row, a, nil, nil, nil, true)
			require.Equal(t, "usage_limited", view.Status)
			require.Equal(t, auth.SIWCUsageLimitCooldownReason, view.CooldownReason)
			require.NotEmpty(t, view.CooldownUntil)
			parsed, err := time.Parse(time.RFC3339, view.CooldownUntil)
			require.NoError(t, err)
			require.WithinDuration(t, time.Now().Add(5*time.Hour), parsed, 5*time.Second)
			withoutRuntime := h.buildAccountResponse(row, nil, nil, nil, nil, true)
			require.Equal(t, "usage_limited", withoutRuntime.Status)

			require.NoError(t, h.db.SetCooldown(t.Context(), id, auth.SIWCUsageLimitCooldownReason, time.Time{}))
			legacyRow, err := h.db.GetAccountByID(t.Context(), id)
			require.NoError(t, err)
			legacyView := h.buildAccountResponse(legacyRow, nil, nil, nil, nil, true)
			require.NotEqual(t, "usage_limited", legacyView.Status)
			require.Empty(t, legacyView.CooldownReason)
		})
	}
}
