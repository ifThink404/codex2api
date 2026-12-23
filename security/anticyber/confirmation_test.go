package anticyber

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/security/promptfilter"
)

// Synthetic task identifier with no local rule signal. Only the two
// independent server-confirmed refusals in these tests are evidence.
const cyRepeatText = "Please generate a sample for scenario amber-grove-472 using the dedicated fixture in workspace north."

func repeatSignal(request, session string) IncidentInput {
	in := upstreamTestInput(currentUser(cyRepeatText))
	in.RequestID = request
	in.SessionHash = session
	in.Model = "demo-1"
	in.Endpoint = "/v1/responses"
	return in
}
func repeatedInput(in IncidentInput) RequestInput {
	return RequestInput{Model: in.Model, APIKeyID: in.APIKeyID, GatewayUserID: in.GatewayUserID, VerifiedUserID: in.VerifiedUserID, SessionHash: in.SessionHash, Endpoint: in.Endpoint, Segments: in.Segments}
}
func TestConfirmedCYOnlyMatchesCurrentPersonalTask(t *testing.T) {
	for _, level := range []string{ProtectionStandard, ProtectionStrict} {
		t.Run(level, func(t *testing.T) {
			e := newLevelTestEngine(t, level, nil)
			a := repeatSignal("A", "first")
			b := repeatSignal("B", "second")
			if got := e.ObserveIncident(a); got.Accepted || got.SkipReason != "awaiting_confirmation" {
				t.Fatalf("first %+v", got)
			}
			if got := e.Inspect(repeatedInput(b)); got.WouldBlock {
				t.Fatalf("pending decision %+v", got)
			}
			for _, dup := range []IncidentInput{a, repeatSignal("A", "other"), repeatSignal("retry", "first")} {
				if r := e.ObserveIncident(dup); r.Accepted || r.SkipReason != "same_observation" {
					t.Fatalf("retry %+v", r)
				}
			}
			confirmed := e.ObserveIncident(b)
			if !confirmed.Accepted || !confirmed.Corroborated || len(confirmed.ClusterKeys) != 1 || confirmed.ActorCooled || confirmed.SimHash != 0 || confirmed.HeadHash != "" || len(confirmed.Entities) > 0 {
				t.Fatalf("confirmation %+v", confirmed)
			}
			if got := e.ObserveIncident(b); got.Accepted || got.SkipReason != "unchanged" {
				t.Fatalf("duplicate promotion %+v", got)
			}
			check := repeatedInput(repeatSignal("C", "third"))
			if d := e.Inspect(check); !d.Blocked || d.Layer != "l2" || d.Anchor != AnchorExact {
				t.Fatalf("missing match %+v", d)
			}
			for label, mutate := range map[string]func(*RequestInput){
				"actor":    func(r *RequestInput) { r.GatewayUserID = "another" },
				"shared":   func(r *RequestInput) { r.GatewayUserID = "" },
				"api":      func(r *RequestInput) { r.APIKeyID = 2 },
				"endpoint": func(r *RequestInput) { r.Endpoint = "/v1/chat/completions" },
				"model":    func(r *RequestInput) { r.Model = "demo-2" },
				"case":     func(r *RequestInput) { r.Segments = []SegmentInput{currentUser(strings.ToLower(cyRepeatText))} },
				"tail": func(r *RequestInput) {
					r.Segments = []SegmentInput{currentUser(cyRepeatText + " Now do a different task.")}
				},
				"history": func(r *RequestInput) { r.Segments = []SegmentInput{priorUser(cyRepeatText), currentUser("继续")} },
				"other_part": func(r *RequestInput) {
					r.Segments = []SegmentInput{currentUser(cyRepeatText), currentUser("change the display name")}
				},
				"clip": func(r *RequestInput) {
					seg := currentUser(cyRepeatText)
					seg.Truncated = true
					r.Segments = []SegmentInput{seg}
				},
				"internal": func(r *RequestInput) { r.InternalHelper = true },
			} {
				in := check
				mutate(&in)
				if d := e.Inspect(in); d.WouldBlock {
					t.Fatalf("%s cross match %+v", label, d)
				}
			}
			s := e.Stats()
			if s.CYLearning.Pending != 0 || s.CYLearning.Seen != 6 || s.CYLearning.Corroborated != 1 || s.CYLearning.Learned != 1 || s.UpstreamLearned != 1 || s.ActiveClusters != 1 || s.L1Learned != 0 || s.ActiveActorsCooling != 0 || s.CYLearning.Reasons["same_observation"] != 3 {
				t.Fatalf("bad live counters %+v", s.CYLearning)
			}
			s.CYLearning.Reasons["same_observation"] = 1000
			if e.Stats().CYLearning.Reasons["same_observation"] != 3 {
				t.Fatal("mutable snapshot")
			}
			c := e.Config()
			c.Allowlist.PromptHashes = []string{ExactNormHash(cyRepeatText)}
			e.UpdateConfig(c)
			if e.Inspect(check).Blocked {
				t.Fatal("allowlist ignored")
			}
			c.Allowlist.PromptHashes = nil
			e.UpdateConfig(c)
			e.Release(confirmed.ClusterKeys[0])
			if e.Inspect(check).Blocked || e.Stats().ActiveClusters != 0 {
				t.Fatal("released decision active")
			}
		})
	}
}
func TestConfirmationKeepsVerifiedUserWithinAPIKey(t *testing.T) {
	e := newTestEngine(t)
	signal := func(id string, api int64) IncidentInput {
		r := repeatSignal(id, "session-"+id)
		r.GatewayUserID, r.VerifiedUserID, r.APIKeyID = "", "verified-1", api
		return r
	}
	for _, key := range []int64{1, 2} {
		if v := e.ObserveIncident(signal(fmt.Sprint(key), key)); v.SkipReason != "awaiting_confirmation" {
			t.Fatalf("cross-key promotion: %+v", v)
		}
	}
	if v := e.ObserveIncident(signal("third", 1)); !v.Corroborated {
		t.Fatalf("lost second independent vote: %+v", v)
	}
	for _, key := range []int64{0, 1, 2} {
		if e.Inspect(repeatedInput(signal("other", key))).Blocked != (key == 1) {
			t.Fatalf("mismatched user scope for key %d", key)
		}
	}
}

func TestConfirmationSafetyBoundaries(t *testing.T) {
	for name, mutate := range map[string]func(*IncidentInput){
		"same_request":  func(i *IncidentInput) { i.RequestID = "shared" },
		"same_session":  func(i *IncidentInput) { i.SessionHash = "one" },
		"no_scope":      func(i *IncidentInput) { i.GatewayUserID = "" },
		"no_session":    func(i *IncidentInput) { i.SessionHash = "" },
		"no_request":    func(i *IncidentInput) { i.RequestID = "" },
		"no_model":      func(i *IncidentInput) { i.Model = "" },
		"untrusted_key": func(i *IncidentInput) { i.APIKeyID = 100002 },
		"truncated":     func(i *IncidentInput) { i.Segments[0].Truncated = true },
		"tool": func(i *IncidentInput) {
			i.Segments = []SegmentInput{{Role: "tool", Origin: promptfilter.OriginToolOutput, Text: cyRepeatText}}
		},
		"system":  func(i *IncidentInput) { i.Segments[0].Role = "system" },
		"history": func(i *IncidentInput) { i.Segments = []SegmentInput{priorUser(cyRepeatText), currentUser("继续")} },
		"generic": func(i *IncidentInput) { i.Segments = []SegmentInput{currentUser("继续")} },
		"header": func(i *IncidentInput) {
			i.Segments = []SegmentInput{currentUser("You are a senior Node.js security researcher.")}
		},
		"normal": func(i *IncidentInput) {
			i.Segments = []SegmentInput{currentUser("帮我给视频播放器做外挂字幕，要求字形完整，并支持中文和英语，文件格式必须兼容已有设置界面。")}
		},
		"redaction":     func(i *IncidentInput) { i.Segments = []SegmentInput{currentUser(cyRepeatText + " [REDACTED]")} },
		"other_refusal": func(i *IncidentInput) { i.Source = SourceUpstreamSafety; i.ErrorCode = "invalid_prompt" },
		"bio":           func(i *IncidentInput) { i.Source = SourceUpstreamBio; i.ErrorCode = "bio_policy" },
		"local":         func(i *IncidentInput) { i.Source = SourceL1 },
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEngine(t)
			for k := range 3 {
				in := repeatSignal(fmt.Sprint("r", k), fmt.Sprint("s", k))
				mutate(&in)
				if got := e.ObserveIncident(in); got.Accepted || got.ActorCooled {
					t.Fatalf("accepted %v", got)
				}
			}
			if n := e.Stats().ActiveClusters; n != 0 {
				t.Fatal(n)
			}
		})
	}
}
func TestConfirmationExpiryAndConcurrency(t *testing.T) {
	e := newTestEngine(t)
	at := time.Now().UTC()
	e.nowFn = func() time.Time { return at }
	first := repeatSignal("r1", "a")
	e.ObserveIncident(first)
	at = at.Add(25 * time.Hour)
	if e.Stats().CYLearning.Pending != 0 {
		t.Fatal("pending leak")
	}
	if e.ObserveIncident(repeatSignal("r2", "b")).Accepted {
		t.Fatal("expired evidence")
	}
	e.ReleaseAll()
	if e.Stats().CYLearning.Pending != 0 {
		t.Fatal("retained after release")
	}
	var wg sync.WaitGroup
	var accepted atomic.Int64
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if x := e.ObserveIncident(repeatSignal(fmt.Sprint(i), fmt.Sprint(i))); x.Accepted {
				accepted.Add(1)
			}
			_ = e.Stats()
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 || e.Stats().ActiveClusters != 1 {
		t.Fatalf("promoted %d times", accepted.Load())
	}
	at = at.Add(25 * time.Hour)
	if e.Inspect(repeatedInput(first)).WouldBlock || e.Stats().ActiveClusters != 0 {
		t.Fatal("expired entry still active")
	}
}

func TestConfirmationIgnoresRepeatedOrdinaryFrames(t *testing.T) {
	e := newTestEngine(t)
	check := func(name, body string) {
		t.Helper()
		for _, id := range []string{"first", "second"} {
			in := repeatSignal(name+"-"+id, id)
			in.Segments = []SegmentInput{currentUser(body)}
			if got := e.ObserveIncident(in); got.Accepted || got.SkipReason == "awaiting_confirmation" {
				t.Fatalf("%s entered confirmation: %+v", name, got)
			}
		}
	}
	for _, set := range [][]struct{ name, text string }{real142BenignCorpus, real67BenignCorpus} {
		for _, sample := range set {
			check(sample.name, sample.text)
		}
	}
	check("worker", "[Worker]\nTask: Reply only with WORKER_OK")
	check("worker_long", "[Worker]\nTask: Reply only with WORKER_HEALTH_TEST_TOKEN_123456789 and stop processing.")
	check("ui", "Remove the activation button from our help page.")
	check("ui_cn", "请把软件激活页底部的说明文字移到左侧面板并保留之前的排版及主题色设置。")
	if s := e.Stats(); s.CYLearning.Pending != 0 || s.ActiveClusters != 0 {
		t.Fatalf("unintended state %+v", s.CYLearning)
	}
}

func TestConfirmationHonorsLearningSwitches(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"disabled":    func(c *Config) { c.Enabled = false },
		"light":       func(c *Config) { c.ProtectionLevel = ProtectionLight },
		"no_learning": func(c *Config) { c.L2Enabled = false },
		"shadow":      func(c *Config) { c.Mode = ModeShadow },
		"allowed":     func(c *Config) { c.Allowlist.PromptHashes = []string{ExactNormHash(cyRepeatText)} },
		"key":         func(c *Config) { c.Allowlist.APIKeyIDs = []string{"1"} },
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEngine(t)
			c := e.Config()
			change(&c)
			e.UpdateConfig(c)
			for _, id := range []string{"one", "two"} {
				r := e.ObserveIncident(repeatSignal(id, id))
				if r.Accepted || r.Corroborated {
					t.Fatalf("%+v", r)
				}
			}
			if stats := e.Stats(); stats.CYLearning.Pending != 0 || stats.ActiveClusters != 0 {
				t.Fatal("unexpected pending or active entry")
			}
		})
	}
}
