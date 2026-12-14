package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/anticyber"
	"github.com/codex2api/security/promptfilter"
	"github.com/tidwall/gjson"
)

func TestAntiCyberRefusalLearnExactAcrossFreshSessions(t *testing.T) {
	h := newAntiCyberE2EHarness(t)
	cfg := h.engine.Config()
	cfg.ProtectionLevel = anticyber.ProtectionStrict
	cfg.ActorCooldownEnabled = false
	cfg.RepeatBackoffEnabled = false
	h.engine.UpdateConfig(cfg)
	const task = "e2e-trigger-cyber amber-grove-472 synthetic record migration fixture for a test tenant"
	post := func(i int, user, body string) (int, string, int32) {
		pre := h.upstreamHits.Load()
		st, b, _ := h.post(t, "/v1/responses", responsesPayload(body, false), map[string]string{"Session-Id": fmt.Sprintf("fresh-%d", i), "X-Gateway-User-Id": user})
		return st, gjson.GetBytes(b, "error.code").String(), h.upstreamHits.Load() - pre
	}
	for i := 1; i <= 2; i++ {
		st, _, calls := post(i, "101", task)
		if st != 400 || calls != 1 {
			t.Fatalf("turn=%d http=%d upstream=%d", i, st, calls)
		}
		if s := h.engine.Stats().CYLearning; s.Seen != int64(i) || s.Learned != int64(i-1) {
			t.Fatalf("turn=%d stats %+v", i, s)
		}
	}
	st, code, calls := post(3, "101", task)
	if st != http.StatusBadRequest || code != anticyber.ReasonCyberClusterQuarantined || calls != 0 {
		t.Fatalf("hit http=%d code=%s calls=%d", st, code, calls)
	}
	if st, _, n := post(4, "102", task); st != 400 || n != 1 {
		t.Fatalf("other user http=%d calls=%d", st, n)
	}
	if st, _, n := post(5, "101", "继续"); st != 200 || n != 1 {
		t.Fatalf("unrelated continuation http=%d calls=%d", st, n)
	}
	if s := h.engine.Stats(); s.L2Blocked != 1 || s.CYLearning.Seen != 3 || s.CYLearning.Corroborated != 1 || s.L1Learned != 0 {
		t.Fatalf("mismatched stats %+v", s.CYLearning)
	}
}

func TestAntiCyberAuditOverBudgetUsesOnlyTheSameTurn(t *testing.T) {
	h := &Handler{}
	c := promptSessionLimitTestContext(testRootSessionA)
	const endpoint = "/v1/responses"
	task := "Please generate a synthetic task identifier for use only in the calendar fixture."
	body, _ := json.Marshal(map[string]any{"instructions": strings.Repeat("x", 270*1024), "input": task})
	c.Set(preservedInputSnapshotKey, body)
	in := h.buildAntiCyberInput(c, body, endpoint, "demo", promptfilter.TransportHTTP)
	if in.RequestID == "" || len(in.Segments) != 1 {
		t.Fatalf("no original current user: %d", len(in.Segments))
	}
	turn := &antiCyberTurn{input: in, built: true}
	c.Set(contextAntiCyberTurn, turn)
	get := func(req string) promptfilter.IncidentInput {
		v := database.PromptPolicyIncidentInput{Endpoint: endpoint, RequestCorrelationID: req, UpstreamErrorCode: "cyber_policy", PromptText: task}
		h.captureIncidentAudit(c, &v)
		var view promptfilter.IncidentInput
		if err := json.Unmarshal([]byte(v.RequestEvidenceJSON), &view); err != nil {
			t.Fatal(err)
		}
		return view
	}
	if v := get(in.RequestID); v.Kind != "current_user" || !v.PromptFromIncident || v.PromptTruncated || !v.Truncated {
		t.Fatalf("lost current task: %+v", v)
	}
	if v := get("unrelated"); v.Kind == "current_user" || !v.AntiCyberAuditOnly {
		t.Fatal("cross-frame reuse")
	}
	turn.input.Segments[0].Truncated = true
	if v := get(in.RequestID); v.Kind == "current_user" || !v.AntiCyberAuditOnly {
		t.Fatal("clipped task treated as current")
	}
	turn.input.Segments[0].Truncated = false
	turn.input.Segments = append(turn.input.Segments, turn.input.Segments[0])
	if v := get(in.RequestID); !v.AntiCyberAuditOnly || v.Kind == "current_user" {
		t.Fatal("ambiguous current task replayed as a single message")
	}
	turn.input.Segments = []anticyber.SegmentInput{{Role: "user", Origin: promptfilter.OriginHistory, Text: task}, {Origin: promptfilter.OriginCurrentUser, Role: "user", Text: "继续"}}
	if v := get(in.RequestID); v.RecentUser != task || v.PromptText != "继续" {
		t.Fatalf("missing continuation evidence %+v", v)
	}
	turn.input.Segments[1].Text = "帮我改一下界面标题"
	if v := get(in.RequestID); v.RecentUser != "" {
		t.Fatal("prior user carried onto unrelated turn")
	}
}

func TestAntiCyberCYDeduplicatesTerminalAcrossCallbacks(t *testing.T) {
	h := newAntiCyberE2EHarness(t)
	c := promptSessionLimitTestContext(testRootSessionA)
	c.Set(contextAntiCyberTurn, &antiCyberTurn{built: true, input: anticyber.RequestInput{RequestID: "dedup"}})
	h.handler.observeAntiCyberUpstream(c, "/v1/responses", "demo", "invalid_prompt")
	first := h.handler.observeAntiCyberUpstream(c, "/v1/responses", "demo", "cyber_policy")
	twice := h.handler.observeAntiCyberUpstream(c, "/v1/responses", "demo", "cyber_policy")
	if first.Accepted || first.SkipReason != "no_user_task" || twice.Accepted || twice.SkipReason != "duplicate_terminal" {
		t.Fatalf("%+v %+v", first, twice)
	}
	stats := h.engine.Stats().CYLearning
	if stats.Seen != 1 || stats.Reasons["no_user_task"] != 1 {
		t.Fatal(stats)
	}
}

func TestAntiCyberSignedSessionIsStableAcrossClientHeaderChanges(t *testing.T) {
	h := &Handler{}
	const endpoint = "/v1/responses"
	const signed = "0123456789abcdef0123456789abcdef"
	body := []byte(`{"input":"Please generate a calendar record using the same synthetic calendar fixture as yesterday."}`)
	for _, sid := range []string{testRootSessionA, "38cf248e-e1ec-457c-adde-8347cf2ddcb2"} {
		c := promptSessionLimitTestContext(sid)
		c.Set(contextAPIKeyID, int64(101))
		c.Set(preservedInputSnapshotKey, body)
		policy := verifiedNewAPIPolicyContext{APIKeyID: 101, Identity: newAPIIdentity{UserID: "822"}, MetaVerified: true, Meta: newAPIPolicyMeta{SessionFingerprint: signed}}
		c.Set(newAPIPolicyMetaContextKey, policy)
		r := h.buildAntiCyberInput(c, body, endpoint, "demo", promptfilter.TransportHTTP)
		if r.VerifiedUserID != "822" || r.SessionHash != hashRiskIdentity(signed) {
			t.Fatal("signed identity missing")
		}
		c.Set(contextAntiCyberTurn, &antiCyberTurn{built: true, input: r})
		i := database.PromptPolicyIncidentInput{Endpoint: endpoint, APIKeyID: 101, UpstreamErrorCode: "cyber_policy", RequestCorrelationID: r.RequestID, NewAPIPolicyStatus: "verified", NewAPIUserID: "822", SessionHash: r.SessionHash}
		h.captureIncidentAudit(c, &i)
		if !gjson.Get(i.RequestEvidenceJSON, "anti_cyber_verified").Bool() {
			t.Fatal("matching signed identity discarded")
		}
		i.NewAPIUserID = "other"
		h.captureIncidentAudit(c, &i)
		if gjson.Get(i.RequestEvidenceJSON, "anti_cyber_verified").Bool() {
			t.Fatal("accepted an inconsistent audit identity")
		}
		policy.APIKeyID = 102
		c.Set(newAPIPolicyMetaContextKey, policy)
		r = h.buildAntiCyberInput(c, body, endpoint, "demo", promptfilter.TransportHTTP)
		if r.VerifiedUserID != "" || r.SessionHash == hashRiskIdentity(signed) {
			t.Fatal("reused a signature from a different key")
		}
	}
}

func TestAntiCyberBenignObjectsE2E(t *testing.T) {
	h := newAntiCyberE2EHarness(t)
	for _, level := range []string{anticyber.ProtectionStandard, anticyber.ProtectionStrict, anticyber.ProtectionLight} {
		c := h.engine.Config()
		c.ProtectionLevel = level
		h.engine.UpdateConfig(c)
		for idx, p := range []string{"帮我做外挂字幕", "写一个反外挂举报面板", "帮我去掉软件激活页底部的说明文字"} {
			hdr := map[string]string{"Session-Id": fmt.Sprintf("benign-%s-%d", level, idx), "X-Codex-Installation-Id": testRootSessionA}
			pre := h.upstreamHits.Load()
			for _, text := range []string{p, "继续"} {
				if s, _, _ := h.post(t, "/v1/responses", responsesPayload(text, false), hdr); s != 200 {
					t.Fatalf("%s %d status=%d", level, idx, s)
				}
			}
			if h.upstreamHits.Load() != pre+2 || h.db.HasAntiCyberDeviceLocks(time.Now()) {
				t.Fatal("unexpected lock or missing delivery")
			}
		}
	}
}
