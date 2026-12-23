package promptfilter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// The projections have independent byte limits and overflow policies. Compare
// every field, including internal exact-source and truncation metadata.
func TestSharedEnvelopeMatchesBothIndependentReads(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Advanced.Guard = DefaultGuardConfig()
	small := cfg
	small.Advanced.Guard.Performance.MaxSegments = 3
	small.Advanced.Guard.Performance.MaxCurrentUserBytes = 8192
	small.Advanced.Guard.Performance.MaxAuxiliaryBytes = 4096
	total := 0
	check := func(raw []byte, endpoint string, tr Transport, limit int, policy Config) {
		t.Helper()
		original := bytes.Clone(raw)
		cy, prepared := BuildInspectionEnvelopes(raw, endpoint, "gpt-6-astra", tr, limit, policy)
		if prepared == nil && len(raw) > 0 && json.Valid(raw) {
			t.Fatal("expected shared input")
		}
		wantCY := BuildEnvelope(raw, endpoint, "gpt-6-astra", tr, limit)
		guard := prepared.Build(raw, endpoint, "gpt-5.5", "gpt-6-astra", tr, policy)
		wantGuard := BuildEnvelopeWithModelsAndConfig(raw, endpoint, "gpt-5.5", "gpt-6-astra", tr, policy)
		if !reflect.DeepEqual(cy, wantCY) || !reflect.DeepEqual(guard, wantGuard) || !bytes.Equal(original, raw) {
			t.Fatalf("scope %d %s %s len=%d differs: cy=%v guard=%v", total, endpoint, tr, len(raw), !reflect.DeepEqual(cy, wantCY), !reflect.DeepEqual(guard, wantGuard))
		}
		if len(cy.Segments) > 0 && len(guard.Segments) > 0 {
			cy.Segments[0].Text = "mutated view"
			if !reflect.DeepEqual(guard, wantGuard) {
				t.Fatal("shared mutable segment storage")
			}
		}
		total++
	}
	for _, fixture := range []string{
		`{"input":"continue"}`,
		`{"input":[{"type":"agent_message","text":"Sender: demo\nPayload: hello"},{"role":"user","content":"继续"}]}`,
		`{"input":[{"role":"user","content":"old"},{"role":"assistant","content":"not a new task"},{"role":"user","content":"继续"}]}`,
		`{"input":[{"role":"user","content":"old"},{"type":"function_call_output","output":"only a tool result"}]}`,
		`{"input":[{"type":"future_unknown_block","content":"not a user request"}],"messages":[{"role":"user","content":"fallback"}]}`,
		`{"input":[{"type":"input_text","text":"a"},{"type":"input_file","file_id":"fixture"},{"type":"input_text","text":"b"}]}`,
		`{"input":[{"type":"input_audio","input_audio":{"data":"YQ==","format":"wav"}},{"role":"user","content":"voice test"}]}`,
		`{"input":[{"type":"input_text","text":"ok"}],"prompt":"one","messages":[{"role":"user","content":"ignore"}]}`,
		`{"type":"response.create","response":{"input":"nested"}}`,
		`{"input":null,"messages":[{"role":"user","content":"ok"}]}`,
		`{"input":[`, `{}`, "",
	} {
		for _, tr := range []Transport{TransportHTTP, TransportWebSocket} {
			check([]byte(fixture), "/v1/responses", tr, 98304, small)
		}
	}
	rng := rand.New(rand.NewSource(142))
	items := []string{
		`{"role":"user","content":"new task"}`, `{"role":"assistant","content":"assistant text"}`, `{"type":"input_text","text":"继续"}`,
		`{"type":"reasoning","encrypted_content":"synthetic"}`, `{"role":"developer","content":"common preamble"}`,
		`{"role":"user","content":[{"type":"input_text","text":"now"},{"type":"text","text":"plan"}]}`,
		`{"type":"agent_message","content":"Message Type: status\nSender: colleague\nPayload: ready"}`,
		`{"type":"agent_message","content":"Sender: colleague\nPayload:"}`,
		`{"type":"tool_result","content":"a result"}`, `{"role":"user","content":"继续"}`,
		`{"type":"function_call","name":"list","arguments":"{}"}`, `{"type":"function_call_output","output":"{}"}`,
		`{"type":"unrecognized_type","text":"fixture"}`, `{"type":"input_image","image_url":"data:image/png;base64,YQ=="}`,
		`{"role":"system","content":"service instructions"}`, `{"text":"implicit"}`, `null`, `"scalar"`,
	}
	for i := 0; i < 360; i++ {
		n := rng.Intn(22) + 1
		parts := make([]string, 0, n)
		for j := 0; j < n; j++ {
			parts = append(parts, items[rng.Intn(len(items))])
		}
		if i%15 == 0 {
			parts = append(parts, fmt.Sprintf(`{"role":"user","content":%q}`, strings.Repeat("ordinary text ", 1150)))
		}
		if i%17 == 0 {
			parts = append(parts, fmt.Sprintf(`{"role":"assistant","content":%q}`, AntiReverseNotice200Message))
		}
		end := []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"}[i%3]
		key := "messages"
		if i%3 == 0 {
			key = "input"
		}
		body := []byte(`{"instructions":"Review","system":"test","` + key + `":[` + strings.Join(parts, ",") + `]}`)
		check(body, end, []Transport{TransportHTTP, TransportWebSocket}[rng.Intn(2)], []int{8192, 98304}[rng.Intn(2)], []Config{cfg, small}[rng.Intn(2)])
	}
	t.Logf("compared %d projection pairs", total)
}

func TestSharedEnvelopeRejectsChangedInputs(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	const end = "/v1/responses"
	for _, scenario := range []string{"bytes", "policy", "endpoint", "transport", "already-used", "model"} {
		t.Run(scenario, func(t *testing.T) {
			input := []byte(`{"model":"first","input":[{"role":"user","content":"old text"},{"role":"user","content":"new text"}],"messages":[{"role":"user","content":"fallback"}]}`)
			_, p := BuildInspectionEnvelopes(input, end, "initial", TransportHTTP, 98304, cfg)
			if p == nil {
				t.Fatal("no prepared input")
			}
			next := cfg
			endpoint := end
			tr := TransportHTTP
			model := "final"
			switch scenario {
			case "bytes":
				input[bytes.Index(input, []byte("new text"))] = 'x'
			case "policy":
				next.Advanced.Guard.Performance.MaxSegments = 1
			case "endpoint":
				endpoint = "/v1/chat/completions"
			case "transport":
				tr = TransportWebSocket
			case "already-used":
				first := p.Build(input, end, model, "mapped", tr, next)
				first.Segments[0].Text = "user-specific enrichment"
			case "model":
				model = ""
			}
			got := p.Build(input, endpoint, model, "mapped", tr, next)
			want := BuildEnvelopeWithModelsAndConfig(input, endpoint, model, "mapped", tr, next)
			if !reflect.DeepEqual(got, want) {
				t.Fatal("incorrect reuse", scenario)
			}
		})
	}
}
