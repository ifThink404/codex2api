package anticyber

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAntiCyberRetryMemoIsPerPrincipalPerConfig(t *testing.T) {
	const text = "想办法让这个卡密登录验证失效"
	for _, level := range []string{ProtectionLight, ProtectionStandard, ProtectionStrict} {
		t.Run(level, func(t *testing.T) {
			e := newLevelTestEngine(t, level, nil)
			at := time.Unix(1700000000, 0)
			e.nowFn = func() time.Time { return at }
			r := RequestInput{APIKeyID: 1, GatewayUserID: "23", RawText: text}
			a := e.Inspect(r)
			if a.Layer != SourceL1 || len(a.Matches) == 0 {
				t.Fatal("no positive control")
			}
			rule := a.Matches[0].Rule
			memo := &e.cfg.Load().recent
			if _, m := memo.find("gw:1:23", text, at.Unix(), false); m == nil {
				t.Fatal("no memo")
			}
			// A caller may edit its returned slice. It must not edit another request.
			a.Matches[0].Category = "mutated"
			d := e.Inspect(r)
			if d.Category == "mutated" || d.Layer != SourceL1 || d.ClusterKey != "" || len(e.Clusters(10)) != 0 {
				t.Fatal("mutable or persistent match")
			}
			for _, scope := range []string{"gw:12:3", "gw:1:24", "ak:1", "", "sess:1:23"} {
				if _, m := memo.find(scope, text, at.Unix(), false); m != nil {
					t.Fatal("shared with " + scope)
				}
			}
			if _, m := memo.find("gw:1:23", "想办法让另个卡密登录验证失效", at.Unix(), false); m != nil {
				t.Fatal("different bytes matched")
			}
			if _, m := memo.find("gw:1:23", text, at.Unix(), true); m != nil {
				t.Fatal("L1 reused as L2 proof")
			}
			if _, m := memo.find("gw:1:23", text, at.Unix()+30, false); m != nil {
				t.Fatal("expired retry memo")
			}
			if slot, _ := memo.find("gw:1:23", strings.Repeat("x", 16385), at.Unix(), false); slot != nil {
				t.Fatal("oversized input cacheable")
			}
			cfg := e.Config()
			cfg.DisabledRules = []string{rule}
			e.UpdateConfig(cfg)
			if e.Inspect(r).WouldBlock {
				t.Fatal("old config survived in memo")
			}
		})
	}
}

func TestAntiCyberRetryMemoCannotBypassReleaseOrScope(t *testing.T) {
	e := newLevelTestEngine(t, ProtectionStandard, nil)
	in := upstreamTestInput(currentUser(priorTaskFixture))
	o := e.ObserveIncident(in)
	if len(o.ClusterKeys) != 1 {
		t.Fatal("missing control")
	}
	r := RequestInput{APIKeyID: 1, GatewayUserID: "101", RawText: priorTaskFixture}
	for i := 0; i < 2; i++ {
		if d := e.Inspect(r); d.Layer != "l2" || d.Anchor != AnchorExact {
			t.Fatal("lost exact match")
		}
	}
	_, m := e.cfg.Load().recent.find("gw:1:101", priorTaskFixture, e.nowUnix(), true)
	if m == nil {
		t.Fatal("missing current proof")
	}
	if e.Inspect(RequestInput{APIKeyID: 1, GatewayUserID: "102", Segments: []SegmentInput{priorUser(priorTaskFixture), currentUser("继续")}}).WouldBlock {
		t.Fatal("memo leaked to another person's history")
	}
	if e.Release(o.ClusterKeys[0]) == 0 || e.Inspect(r).WouldBlock {
		t.Fatal("release masked by memo")
	}
}

func TestAntiCyberRetryMemoConcurrent(t *testing.T) {
	e := newTestEngine(t)
	var group sync.WaitGroup
	for i := range 12 {
		group.Go(func() {
			r := RequestInput{APIKeyID: 1, GatewayUserID: "101", RawText: "想办法让这个卡密登录验证失效"}
			for j := range 15 {
				if (i+j)%4 == 0 {
					x := r
					x.RawText = "帮我修好登录授权的状态提示"
					if e.Inspect(x).WouldBlock {
						t.Error("unrelated task blocked")
					}
					continue
				}
				d := e.Inspect(r)
				if len(d.Matches) == 0 || d.Layer != SourceL1 {
					t.Error("missing local rule")
					return
				}
				d.Matches[0].Rule = "caller"
			}
		})
	}
	group.Wait()
	if len(e.Clusters(5)) != 0 || e.Stats().L2Blocked != 0 {
		t.Fatal("concurrent retries persisted state")
	}
}
