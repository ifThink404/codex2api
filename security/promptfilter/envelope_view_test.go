package promptfilter

import (
	"fmt"
	"strings"
	"testing"
)

func TestEnvelopeViewDuplicateFunctionKeepsNestedPath(t *testing.T) {
	for _, prefix := range []string{`"type":"function_call"`, `"role":"assistant"`} {
		for _, pad := range []int{0, 640, 34000} {
			body := []byte(`{"input":[{` + prefix + `,"function":{},"function":{"arguments":"second argument"},"extra":"` + strings.Repeat("x", pad) + `"}]}`)
			env := BuildEnvelope(body, "/v1/responses", "gpt-6-astra", TransportHTTP, 8192)
			clear(body)
			found := 0
			for _, seg := range env.Segments {
				if seg.Origin == OriginToolArguments && seg.Text == "second argument" {
					found++
				}
			}
			if found != 1 {
				t.Fatalf("duplicate function size=%d argument count=%d", pad, found)
			}
		}
	}
}

func TestEnvelopeViewOwnsBoundedFields(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Advanced.Guard = DefaultGuardConfig()
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
		field := "input"
		if endpoint != "/v1/responses" {
			field = "messages"
		}
		body := []byte(`{"instructions":"review","model":"gpt-6-astra","` + field + `":[{"type":"future_item","text":"ignored"},{"role":"assistant","content":"` + strings.Repeat("a", 64<<10) + `"},{"role":"user","content":"review tables"},{"role":"user","content":"继续"}]}`)
		cy, g := BuildInspectionEnvelopes(body, endpoint, "", TransportHTTP, 8192, cfg)
		view := g.Build(body, endpoint, "", "gpt-6-astra", TransportHTTP, cfg)
		preview, direct := UsageUserPreview(body)
		fingerprint := func() string { return fmt.Sprintf("%#v/%#v/%s/%t", cy, view, preview, direct) }
		want := fingerprint()
		clear(body)
		if fingerprint() != want {
			t.Fatal("a projection retained mutable input for " + endpoint)
		}
	}
}
