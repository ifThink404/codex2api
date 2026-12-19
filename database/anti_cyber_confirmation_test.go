package database

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/codex2api/security/anticyber"
	"github.com/codex2api/security/promptfilter"
)

const replayExample = "Please generate a sample for scenario amber-grove-472 using the dedicated fixture in workspace north."

func insertConfirmedFixture(t *testing.T, db *DB, id, session, task string, saved bool, age time.Duration) {
	t.Helper()
	kind := "current_user"
	if saved {
		kind = "saved_excerpt"
	}
	insertCYFixture(t, db, id, session, task, promptfilter.IncidentInput{Kind: kind, PromptFromIncident: true, Truncated: saved}, age)
}

func insertCYFixture(t *testing.T, db *DB, id, session, task string, view promptfilter.IncidentInput, age time.Duration) {
	t.Helper()
	i, candidate, evidence := promptPolicyTestInputs(id)
	i.APIKeyID = 1
	i.GatewayUserID = "44"
	i.SessionHash = session
	i.RequestCorrelationID = id
	i.UpstreamErrorCode = "cyber_policy"
	i.PromptText = task
	i.ObservedAt = time.Now().UTC().Add(-age)
	i.Audit = &IncidentAudit{EvidenceKind: view.Kind, Truncated: view.Truncated}
	audit, _ := json.Marshal(view)
	i.RequestEvidenceJSON = string(audit)
	metadata, _ := json.Marshal(map[string]any{"learning_evidence": map[string]any{"quality": "complete", "prompt_text": task}})
	evidence.MetadataJSON = string(metadata)
	if err := db.PersistPromptPolicyIncident(t.Context(), i, candidate, evidence); err != nil {
		t.Fatal(err)
	}
}

// No real user text, identifiers or models. Mix complete, historical,
// oversized and truncated turns in one warmup, with two repeated tasks.
func TestAntiCyberMixedHistoricalEvidence(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "mixed.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repeated := []string{replayExample + " Blue notebook.", replayExample + " Green notebook."}
	for n := 0; n < 41; n++ {
		task := fmt.Sprintf("%s Copy number %d.", replayExample, n)
		v := promptfilter.IncidentInput{Kind: "current_user", PromptFromIncident: true}
		switch {
		case n < 2:
			task = repeated[n]
		case n < 4:
			// Two distinct tasks.
		case n < 13:
			task = "现在"
		case n < 15:
			task = repeated[0]
			v.Truncated, v.PromptTruncated = true, true
		case n < 31:
			v.Kind, v.Truncated = "saved_excerpt", true
			if n < 28 {
				task = repeated[n%2]
			}
		case n < 37:
			v = promptfilter.IncidentInput{Kind: "context_only", RecentUser: task, RecentUserTruncated: n == 36, Truncated: true}
		default:
			v = promptfilter.IncidentInput{Kind: "scan_budget", Truncated: true}
		}
		insertCYFixture(t, db, fmt.Sprintf("fixture-%d", n), fmt.Sprintf("session-%d", n), task, v, time.Duration(50-n)*time.Minute)
	}
	cfg := anticyber.DefaultConfig()
	cfg.Enabled, cfg.Mode, cfg.ProtectionLevel = true, anticyber.ModeEnforce, anticyber.ProtectionStrict
	for pass := 0; pass < 2; pass++ {
		e := anticyber.NewEngine(cfg, db)
		if _, err := e.Warmup(t.Context()); err != nil {
			e.Close()
			t.Fatal(err)
		}
		s := e.Stats()
		t.Logf("pass=%d replay=%+v active=%d pending=%d", pass, s.LastReplay, s.ActiveClusters, s.CYLearning.Pending)
		if s.ActiveClusters != 2 || s.CYLearning.Pending != 5 || s.CYLearning.Seen != 0 || s.LastReplay.Candidates != 34 ||
			s.LastReplay.CYRead != 41 || s.LastReplay.CYCandidates != 34 || s.LastReplay.CYAccepted != s.LastReplay.Accepted ||
			(pass == 0 && (s.LastReplay.Corroborated != 2 || s.LastReplay.Accepted != 2)) || (pass == 1 && s.LastReplay.Accepted != 0) {
			e.Close()
			t.Fatal("incorrect mixed evidence recovery")
		}
		for _, task := range repeated {
			r := anticyber.RequestInput{APIKeyID: 1, GatewayUserID: "44", SessionHash: "other", Model: "gpt-5.4", Endpoint: "/v1/responses", RawText: task}
			if !e.Inspect(r).Blocked {
				e.Close()
				t.Fatal("missing covered task")
			}
			r.RawText += " Different ending."
			if e.Inspect(r).WouldBlock {
				e.Close()
				t.Fatal("matched a common prefix")
			}
		}
		e.Close()
	}
}

func TestAntiCyberRepeatRecoveryAndRelease(t *testing.T) {
	for _, kind := range []string{"current", "saved", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			db, err := New("sqlite", filepath.Join(t.TempDir(), "repeat.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			cfg := anticyber.DefaultConfig()
			cfg.Enabled = true
			cfg.Mode = anticyber.ModeEnforce
			newEngine := func() *anticyber.Engine {
				eng := anticyber.NewEngine(cfg, db)
				if _, err := eng.Warmup(t.Context()); err != nil {
					eng.Close()
					t.Fatal(err)
				}
				return eng
			}
			in := anticyber.RequestInput{APIKeyID: 1, GatewayUserID: "44", SessionHash: "other", Model: "gpt-5.4", Endpoint: "/v1/responses", RawText: replayExample}
			insertConfirmedFixture(t, db, "r1", "s1", replayExample, kind != "current", 2*time.Hour)
			first := newEngine()
			if first.Inspect(in).Blocked || first.Stats().CYLearning.Pending != 1 {
				t.Fatalf("missing single pending vote: %+v", first.Stats().LastReplay)
			}
			first.Close()
			insertConfirmedFixture(t, db, "r2", "s2", replayExample, kind == "saved", time.Hour)
			second := newEngine()
			rows := second.Clusters(5)
			if len(rows) != 1 || rows[0].Source != anticyber.SourceRepeatedCY || !second.Inspect(in).Blocked || second.Stats().LastReplay.Corroborated != 1 || second.Stats().UpstreamLearned != 0 {
				t.Fatalf("lost repeat or scope, clusters=%d replay=%+v", len(rows), second.Stats().LastReplay)
			}
			if rows[0].ExpiresAt.After(time.Now().Add(23*time.Hour + time.Second)) {
				t.Fatal("replay refreshed lifetime")
			}
			second.Close()
			third := newEngine()
			if !third.Inspect(in).Blocked || third.Stats().CYLearning.Pending != 0 || len(third.Clusters(10)) != 1 {
				t.Fatal("stored decision not recovered")
			}
			in.GatewayUserID = "45"
			if third.Inspect(in).Blocked {
				t.Fatal("shared across actors")
			}
			in.GatewayUserID = "44"
			third.Release(rows[0].ClusterKey)
			third.Close()
			fourth := newEngine()
			if fourth.Inspect(in).Blocked || fourth.Stats().CYLearning.Pending != 0 {
				t.Fatal("released exact decision re-armed")
			}
			fourth.Close()
		})
	}
}

func TestAntiCyberReleaseAllResetsPendingEvidence(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "epoch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := anticyber.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = anticyber.ModeEnforce
	insertConfirmedFixture(t, db, "before", "s1", replayExample, false, 5*time.Minute)
	e := anticyber.NewEngine(cfg, db)
	if _, err := e.Warmup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.Stats().CYLearning.Pending != 1 {
		t.Fatal("no pending task")
	}
	e.ReleaseAll()
	cfg, err = anticyber.ParseConfigJSON(true, anticyber.MarshalConfigJSON(e.Config()))
	if err != nil || cfg.ReleaseBeforeMS <= 0 {
		t.Fatalf("reset boundary lost: %v", err)
	}
	e.Close()
	restart := anticyber.NewEngine(cfg, db)
	defer restart.Close()
	if _, err := restart.Warmup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if restart.Stats().CYLearning.Pending != 0 {
		t.Fatal("old evidence restored")
	}
	got := restart.ObserveIncident(anticyber.IncidentInput{APIKeyID: 1, GatewayUserID: "44", SessionHash: "s2", RequestID: "after", Model: "gpt-5.4", Endpoint: "/v1/responses", Source: anticyber.SourceUpstreamCyber, ErrorCode: "cyber_policy", PromptText: replayExample})
	if got.Accepted || got.SkipReason != "awaiting_confirmation" {
		t.Fatalf("stale confirmation %+v", got)
	}
}

func TestAntiCyberSavedExcerptDemandsIndependentProvenance(t *testing.T) {
	const a = `{"kind":"saved_excerpt","use_incident_prompt":true,"truncated":true}`
	full := fmt.Sprintf(`{"learning_evidence":{"quality":"complete","prompt_text":%q}}`, replayExample)
	for _, tc := range []struct {
		name, view, bundle string
		allow              bool
	}{
		{"full", a, full, true}, {"missing", a, "", false},
		{"clipped", `{"kind":"saved_excerpt","use_incident_prompt":true,"truncated":true,"prompt_truncated":true}`, full, false},
		{"wrong", a, `{"learning_evidence":{"quality":"complete","prompt_text":"different"}}`, false},
		{"context", a, fmt.Sprintf(`{"learning_evidence":{"quality":"context_only","prompt_text":%q}}`, replayExample), false},
		{"audit", a, `{"anti_cyber_audit_only":true,` + full[1:], false},
		{"no-origin", `{"kind":"saved_excerpt","use_incident_prompt":true}`, full, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := anticyber.IncidentSeed{ErrorCode: "cyber_policy", PromptText: replayExample, GatewayUserID: "44", SessionHash: "first", RequestID: "r1"}
			got := applyAntiCyberEvidence(&seed, tc.view, tc.bundle)
			if got != tc.allow || seed.RepeatOnly != tc.allow {
				t.Fatalf("got=%t repeat=%t", got, seed.RepeatOnly)
			}
		})
	}
}

func TestAntiCyberVerifiedPendingSurvivesRestart(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	for n, tc := range []struct {
		verified bool
		status   string
	}{
		{true, "verified"}, {false, "verified"}, {true, "unsigned_request"},
	} {
		id := fmt.Sprintf("verified-%d", n)
		i, candidate, evidence := promptPolicyTestInputs(id)
		i.RequestCorrelationID = id
		i.NewAPIPolicyStatus = tc.status
		i.NewAPIUserID = "822"
		i.SessionHash = id
		i.PromptText = replayExample
		audit, _ := json.Marshal(promptfilter.IncidentInput{Kind: "current_user", PromptFromIncident: true, AntiCyberVerified: tc.verified})
		i.Audit = &IncidentAudit{EvidenceKind: "current_user"}
		i.RequestEvidenceJSON = string(audit)
		if err := db.PersistPromptPolicyIncident(t.Context(), i, candidate, evidence); err != nil {
			t.Fatal(err)
		}
	}
	cfg := anticyber.DefaultConfig()
	cfg.Enabled, cfg.Mode = true, anticyber.ModeEnforce
	e := anticyber.NewEngine(cfg, db)
	defer e.Close()
	if _, err := e.Warmup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s := e.Stats(); s.CYLearning.Pending != 1 || s.ActiveClusters != 0 {
		t.Fatalf("unsigned user contributed to confirmation: %+v", s.LastReplay)
	}
	in := anticyber.IncidentInput{APIKeyID: 9, VerifiedUserID: "822", RequestID: "after", SessionHash: "verified-0", Source: anticyber.SourceUpstreamCyber, ErrorCode: "cyber_policy", PromptText: replayExample, Endpoint: "/v1/responses", Model: "gpt-5.4"}
	if res := e.ObserveIncident(in); res.SkipReason != "same_observation" {
		t.Fatalf("repeated signed session %+v", res)
	}
	in.SessionHash, in.RequestID = "fresh", "r2"
	if res := e.ObserveIncident(in); !res.Corroborated {
		t.Fatalf("did not recover the verified vote %+v", res)
	}
}
