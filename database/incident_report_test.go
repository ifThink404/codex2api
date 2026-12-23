package database

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIncidentReportSnapshotsFiltersAndSamples(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "report.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("set an isolated PostgreSQL DSN")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			defer db.Close()
			ctx := t.Context()
			model := fmt.Sprintf("report-%d", time.Now().UnixNano())
			now := time.Now().UTC().Truncate(time.Second)
			insert := func(n int, request, fingerprint, family string) {
				i, c, e := promptPolicyTestInputs(fmt.Sprintf("%s-%d", model, n))
				i.Model = model
				i.RequestCorrelationID = request
				i.PromptFingerprint = fingerprint
				i.ObservedAt = now
				i.NewAPIPolicyStatus = "verified"
				i.NewAPIPlatform = "p"
				i.NewAPIUserID = request
				i.AccountGroupIDs = []int64{12}
				i.LocalMatchedPatterns = `[{"name":"fixture","weight":3}]`
				if family != "" {
					i.Audit = &IncidentAudit{UAFamily: family, UAVersion: "1.0", UAState: "unchanged", EvidenceKind: "current_user", HasTools: true, Route: "primary"}
					i.RequestEvidenceJSON = `{"kind":"current_user","prompt_text":"token is [REDACTED] example"}`
				}
				if n <= 3 {
					i.PromptIncidentDevice = PromptIncidentDevice{DeviceKey: "d", DeviceStatus: "observed"}
				}
				require.NoError(t, db.PersistPromptPolicyIncident(ctx, i, c, e))
			}
			insert(1, "one", "f1", "codex")
			insert(2, "one", "f1", "codex")
			insert(3, "two", "f2", "codex")
			insert(4, "three", "f2", "codex")
			insert(5, "four", "f4", "")
			q := IncidentReportQuery{From: now.Add(-time.Hour), Until: now.Add(time.Hour), Limit: 1, Samples: 3, Mode: "groups", GroupBy: []string{"ua_family", "ua_version"}, Filters: map[string]string{"model": model}, IncludeEvidence: true}
			page, err := db.IncidentReport(ctx, q, nil)
			require.NoError(t, err)
			require.NotNil(t, page.Totals)
			require.Equal(t, IncidentReportTotals{Events: 5, Requests: 4, Devices: 1, RepeatDevices: 1, WithUA: 3, WithDevice: 2, WithText: 4}, *page.Totals)
			require.Len(t, page.Groups, 1)
			require.Equal(t, []string{"codex", "1.0"}, page.Groups[0].Values)
			require.EqualValues(t, 3, page.Groups[0].Requests)
			require.Len(t, page.Groups[0].Samples, 2)
			require.Contains(t, page.Groups[0].Samples[0].Excerpt, "example")
			require.NotNil(t, page.Next)
			insert(6, "new", "f6", "other")
			next, err := db.IncidentReport(ctx, q, page.Next)
			require.NoError(t, err)
			require.Nil(t, next.Next)
			require.Equal(t, []string{"", ""}, next.Groups[0].Values)
			identities := q
			identities.GroupBy = []string{"verified_platform", "verified_user"}
			identities.Snapshot = &page.High
			actors, err := db.IncidentReport(ctx, identities, nil)
			require.NoError(t, err)
			require.Len(t, actors.Groups, 1)
			require.Equal(t, []string{"p", "four"}, actors.Groups[0].Values)
			q.Mode = "events"
			q.GroupBy = nil
			q.Samples = 0
			q.Snapshot = &page.High
			q.Filters["account_group_id"] = "12"
			q.Filters["rule"] = "fixture"
			q.Filters["route"] = "primary"
			q.Filters["has_text"] = "true"
			p, err := db.IncidentReport(ctx, q, nil)
			require.NoError(t, err)
			require.EqualValues(t, 4, p.Totals.Events)
			require.Len(t, p.Events, 1)
			require.Equal(t, "codex", p.Events[0].Fields["ua_family"])
			require.NotNil(t, p.Next)
			n, err := db.IncidentReport(ctx, q, p.Next)
			require.NoError(t, err)
			require.Less(t, n.Events[0].ID, p.Events[0].ID)
			q.Filters["keyword"] = "%"
			p, err = db.IncidentReport(ctx, q, nil)
			require.NoError(t, err)
			require.Zero(t, p.Totals.Events)
			id := fmt.Sprintf("%s-%d", model, 1)
			i, err := db.GetPromptPolicyIncident(ctx, id)
			require.NoError(t, err)
			require.NotNil(t, i.Audit)
			require.NotEmpty(t, i.RequestEvidenceJSON)
			require.NoError(t, db.DeletePromptPolicyIncident(ctx, id))
			var cnt int
			require.NoError(t, db.conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM prompt_incident_audit WHERE incident_id=$1", id).Scan(&cnt))
			require.Zero(t, cnt)
			bad, cand, evidence := promptPolicyTestInputs(model + "-invalid")
			bad.Audit = &IncidentAudit{UAFamily: "codex"}
			bad.RequestEvidenceJSON = "invalid"
			require.NoError(t, db.PersistPromptPolicyIncident(ctx, bad, cand, evidence))
			kept, err := db.GetPromptPolicyIncident(ctx, bad.IncidentID)
			require.NoError(t, err)
			require.Equal(t, "body_unavailable", kept.Audit.EvidenceKind)
			require.True(t, kept.Audit.Truncated)
		})
	}
}

func TestIncidentReportRawAuditOnly(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "report.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("set an isolated PostgreSQL DSN")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			defer db.Close()
			ctx := t.Context()
			model := fmt.Sprintf("legacy-%d", time.Now().UnixNano())
			raw, _, _ := promptPolicyTestInputs(model + "-relay")
			raw.RequestCorrelationID = model
			raw.Model = model
			raw.Audit = &IncidentAudit{EvidenceKind: "current_user"}
			raw.RequestEvidenceJSON = `{"kind":"current_user","use_incident_prompt":true}`
			require.True(t, db.EnqueueRawRelayIncident(raw))
			require.True(t, db.WaitPromptFilterAuditIdle(ctx))
			from := raw.ObservedAt.Add(-time.Minute)
			require.NoError(t, db.backfillPromptRiskIncidents(ctx, from))
			var count int
			require.NoError(t, db.conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM prompt_risk_event_sources WHERE source_type=$1 AND source_id=$2", promptRiskSourceIncident, raw.IncidentID).Scan(&count))
			require.Zero(t, count, "backfill must not turn audit-only events into risk signals")
			relay, err := db.GetPromptPolicyIncident(ctx, raw.IncidentID)
			require.NoError(t, err)
			require.Equal(t, "raw_relay", relay.Provider)
			require.Zero(t, relay.CandidateID)
			require.Zero(t, relay.CandidateEvidenceID)
		})
	}
}
