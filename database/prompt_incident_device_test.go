package database

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCYBDeviceGrouping(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "audit.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("requires isolated PostgreSQL")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			defer db.Close()
			now := time.Now().UTC().Truncate(time.Second)
			model := fmt.Sprintf("fixture-%d", time.Now().UnixNano())
			key, other := strings.Repeat("a", 64), strings.Repeat("b", 64)
			for n, row := range []struct{ dev, req, user, status string }{
				{key, "req1", "u1", "original"}, {key, "req1", "u1", "original"}, {key, "req2", "u2", "observed"}, {key, "req3", "u2", "original"},
				{other, "req4", "u1", "original"}, {other, "req5", "", "rewritten"}, {"", "req6", "", "missing"}, {"", "req7", "", ""},
				{key, "ignored-bio", "u1", "original"}, {key, "old", "u1", "original"},
			} {
				incident, candidate, evidence := promptPolicyTestInputs(fmt.Sprintf("%s-%d", model, n))
				incident.Model = model
				incident.RequestCorrelationID = row.req
				incident.ObservedAt = now.Add(time.Duration(n) * time.Second)
				incident.NewAPIPolicyStatus = "verified"
				incident.NewAPIPlatform = "platform"
				incident.NewAPIUserID = row.user
				incident.SessionHash = row.req
				incident.PromptIncidentDevice = PromptIncidentDevice{DeviceKey: row.dev, DeviceStatus: row.status}
				if n == 8 {
					incident.UpstreamErrorCode = "bio_policy"
				}
				if n == 9 {
					incident.ObservedAt = now.Add(-48 * time.Hour)
				}
				require.NoError(t, db.PersistPromptPolicyIncident(t.Context(), incident, candidate, evidence))
			}
			q := PromptPolicyIncidentQuery{PageSize: 1, Page: 1, Model: model, DeviceFrom: now.Add(-time.Hour), DeviceUntil: now.Add(time.Minute)}
			page, err := db.ListPromptDeviceGroups(t.Context(), q)
			require.NoError(t, err)
			require.Equal(t, 2, page.Total)
			require.Equal(t, 1, page.Repeated)
			require.Equal(t, 7, page.Requests)
			require.Equal(t, 4, page.GroupableRequests)
			require.Equal(t, 3, page.UnresolvedEvents)
			require.Len(t, page.Groups, 1)
			group := page.Groups[0]
			require.Equal(t, key, group.Key)
			require.Equal(t, "observed", group.SourceStatus)
			require.Equal(t, 3, group.Requests)
			require.Equal(t, 2, group.VerifiedUsers)
			require.Equal(t, 3, group.Sessions)
			require.True(t, group.FirstSeen.Equal(now))
			require.True(t, group.LastSeen.Equal(now.Add(3*time.Second)))
			q.Page = 2
			page, err = db.ListPromptDeviceGroups(t.Context(), q)
			require.NoError(t, err)
			require.Equal(t, other, page.Groups[0].Key)
			require.Equal(t, "original", page.Groups[0].SourceStatus)
			q.Page = 3
			page, err = db.ListPromptDeviceGroups(t.Context(), q)
			require.NoError(t, err)
			require.Empty(t, page.Groups)
			require.Equal(t, 7, page.Requests)
			q.Page, q.PageSize = 1, 20
			q.DeviceKey = key
			rows, total, err := db.ListPromptPolicyIncidentsPage(t.Context(), q)
			require.NoError(t, err)
			require.Equal(t, 4, total)
			require.Equal(t, key, rows[0].DeviceKey)
			q.DeviceKey = ""
			q.DeviceUnresolved = true
			rows, total, err = db.ListPromptPolicyIncidentsPage(t.Context(), q)
			require.NoError(t, err)
			require.Equal(t, 3, total)
			require.Len(t, rows, 3)
		})
	}
}
