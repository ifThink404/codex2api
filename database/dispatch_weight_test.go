package database

import "testing"

func TestDispatchWeightPolicyRoundTrip(t *testing.T) {
	def := ParseDispatchWeightPolicy("")
	if def.MinWeight != DefaultDispatchMinWeight || def.PlanBias != DefaultDispatchPlanBias || len(def.UsageRules) != 1 {
		t.Fatalf("default = %+v", def)
	}
	p := DispatchWeightPolicy{MinWeight: 5, PlanBias: 30, UsageRules: []DispatchUsageRule{{Window: "5h", Threshold: 70, Multiplier: 0.5}}}
	if got := ParseDispatchWeightPolicy(p.Encode()); got.Encode() != p.Encode() {
		t.Fatalf("round trip = %s, want %s", got.Encode(), p.Encode())
	}
	if got := ParseDispatchWeightPolicy(`{"min_weight":0}`); got.MinWeight != DefaultDispatchMinWeight {
		t.Fatalf("invalid stored policy should fall back to default, got %+v", got)
	}
}

func TestDispatchWeightPolicyValidate(t *testing.T) {
	base := DefaultDispatchWeightPolicy()
	cases := map[string]func(p *DispatchWeightPolicy){
		"min weight": func(p *DispatchWeightPolicy) { p.MinWeight = 0 },
		"plan bias":  func(p *DispatchWeightPolicy) { p.PlanBias = 20000 },
		"window":     func(p *DispatchWeightPolicy) { p.UsageRules[0].Window = "1d" },
		"threshold":  func(p *DispatchWeightPolicy) { p.UsageRules[0].Threshold = 120 },
		"multiplier": func(p *DispatchWeightPolicy) { p.UsageRules[0].Multiplier = -1 },
	}
	for name, mutate := range cases {
		p := base
		p.UsageRules = append([]DispatchUsageRule{}, base.UsageRules...)
		mutate(&p)
		if p.Validate() == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}
	if base.Validate() != nil {
		t.Fatal("default policy must validate")
	}
}

func TestDispatchUsageMultiplier(t *testing.T) {
	p := DispatchWeightPolicy{UsageRules: []DispatchUsageRule{
		{Window: "7d", Threshold: 90, Multiplier: 0.3},
		{Window: "7d", Threshold: 70, Multiplier: 0.8},
	}}
	for _, c := range []struct {
		usage float64
		valid bool
		want  float64
	}{{50, true, 1}, {75, true, 0.8}, {95, true, 0.3}, {95, false, 1}} {
		if got := p.UsageMultiplier(0, false, c.usage, c.valid); got != c.want {
			t.Fatalf("usage %v valid %v: got %v want %v", c.usage, c.valid, got, c.want)
		}
	}
}

func TestDispatchUsageMultiplierZeroThreshold(t *testing.T) {
	p := DispatchWeightPolicy{MinWeight: 10, UsageRules: []DispatchUsageRule{
		{Window: "7d", Threshold: 0, Multiplier: 3},
		{Window: "7d", Threshold: 1, Multiplier: 1},
		{Window: "7d", Threshold: 90, Multiplier: 0.2},
	}}
	if err := p.Validate(); err != nil {
		t.Fatalf("a 0%% threshold must be valid: %v", err)
	}
	for _, c := range []struct {
		usage float64
		valid bool
		want  float64
	}{{0, true, 3}, {0, false, 3}, {0.5, true, 3}, {1, true, 1}, {40, true, 1}, {95, true, 0.2}} {
		if got := p.UsageMultiplier(0, false, c.usage, c.valid); got != c.want {
			t.Fatalf("usage %v valid %v: got %v want %v", c.usage, c.valid, got, c.want)
		}
	}
	p.UsageRules[0].Threshold = -1
	if p.Validate() == nil {
		t.Fatal("a negative threshold must be rejected")
	}
}
