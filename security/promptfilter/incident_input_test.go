package promptfilter

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestIncidentInputAttributesOnlyThisRequestsUserText(t *testing.T) {
	for _, tc := range []struct{ name, endpoint, body, kind, prompt, recent, context string }{
		{"direct", "/v1/responses", `{"input":"帮我看一下构建结果"}`, "current_user", "帮我看一下构建结果", "", ""},
		{"brief continuation", "/v1/responses", `{"input":[{"role":"user","content":"整理编译结果"},{"role":"assistant","content":"好的"},{"role":"user","content":"继续"}]}`, "current_user", "继续", "整理编译结果", ""},
		{"multipart text", "/v1/responses", `{"input":[{"type":"input_text","text":"第一行"},{"type":"input_text","text":"第二行"}]}`, "current_user", "第一行\n第二行", "", ""},
		{"chat", "/v1/chat/completions", `{"messages":[{"role":"system","content":"private template"},{"role":"user","content":"old message"},{"role":"assistant","content":"done"},{"role":"user","content":"current message"}]}`, "current_user", "current message", "", ""},
		{"tool continuation", "/v1/responses", `{"input":[{"role":"user","content":"分析构建"},{"type":"function_call_output","output":"build passed"}]}`, "context_only", "", "分析构建", "build passed"},
		{"messages tool", "/v1/messages", `{"messages":[{"role":"user","content":"检查测试"},{"role":"assistant","content":[{"type":"tool_use","input":{"task":"build"}}]},{"role":"user","content":[{"type":"tool_result","content":"tests passed"}]}]}`, "context_only", "", "检查测试", "tests passed"},
		{"compact summary", "/v1/responses/compact", `{"input":[{"type":"compaction","summary":"已完成构建","encrypted_content":"private ciphertext"}]}`, "context_only", "", "", "已完成构建"},
		{"assistant replay", "/v1/responses", `{"input":[{"role":"assistant","content":"previous reply"}]}`, "context_only", "", "", "previous reply"},
		{"reference only", "/v1/responses", `{"previous_response_id":"previous-private-value","input":[]}`, "no_text_with_reference", "", "", ""},
		{"opaque", "/v1/responses", `{"input":[{"type":"reasoning","encrypted_content":"private ciphertext"},{"type":"input_image","image_url":"data:image/png;base64,abcdef"}]}`, "no_readable_text", "", "", ""},
		{"missing data", "/v1/responses", "", "body_unavailable", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := ReadIncidentInput(tc.body, tc.endpoint)
			if v.Kind != tc.kind || v.PromptText != tc.prompt || v.RecentUser != tc.recent {
				t.Fatalf("input = %#v", v)
			}
			if tc.context != "" && (len(v.Context) == 0 || v.Context[len(v.Context)-1].Text != tc.context) {
				t.Fatalf("context = %#v", v.Context)
			}
			body := string(v.BoundedJSON())
			for _, secret := range []string{"private template", "previous-private-value", "private ciphertext", "base64,abcdef"} {
				if strings.Contains(body, secret) {
					t.Fatalf("unexpected content %q", secret)
				}
			}
		})
	}
}

func TestIncidentInputRedactionAndEncodedBudget(t *testing.T) {
	const secret = "private-fixture-value"
	args, _ := json.Marshal(map[string]any{"headers": map[string]string{"Authorization": "Bearer " + secret, "Cookie": "sid=" + secret}, "encrypted_content": secret, "proxy": "socks5://example:" + secret + "@127.0.0.1:8080", "example": "data:image/png;base64,QUJDREVGRw=="})
	body, _ := json.Marshal(map[string]any{"input": []any{
		map[string]any{"type": "function_call", "arguments": string(args)},
		map[string]any{"role": "user", "content": "请检查\n" + strings.Repeat("<🙂&", 10000)},
	}})
	view := ReadIncidentInput(string(body), "/v1/responses")
	encoded := view.BoundedJSON()
	if !view.Truncated || !json.Valid(encoded) || !utf8.Valid(encoded) || len(encoded) > 24*1024 || len(view.Context) != 1 || !strings.Contains(view.Context[0].Text, "[REDACTED]") {
		t.Fatalf("expected a bounded redacted excerpt, bytes=%d", len(encoded))
	}
	if strings.Contains(string(encoded), secret) || strings.Contains(string(encoded), "QUJDREVGRw") {
		t.Fatal("credential or media saved")
	}
}

func BenchmarkIncidentInputLongToolContinuation(b *testing.B) {
	items := strings.Repeat(`{"role":"assistant","content":"`+strings.Repeat("x", 1024)+`"},`, 120)
	body := `{"input":[{"role":"user","content":"check the build"},` + items + `{"type":"function_call_output","output":"build passed"}]}`
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		v := ReadIncidentInput(body, "/v1/responses")
		if v.RecentUser == "" || len(v.Context) != 1 {
			b.Fatal("lost request evidence")
		}
	}
}

func TestIncidentRecentUserProvenance(t *testing.T) {
	for _, tc := range []struct{ name, body, latest string }{
		{"continuation", `{"input":[{"role":"user","content":"older"},{"role":"user","content":"nearest"},{"role":"assistant","content":"reply"},{"role":"user","content":"继续"}]}`, "nearest"},
		{"tool", `{"input":[{"role":"user","content":"nearest"},{"type":"function_call_output","output":"tool"}]}`, "nearest"},
		{"empty_nearer_frame", `{"input":[{"role":"user","content":"older"},{"role":"user","content":[{"type":"input_image","image_url":"image"}]},{"role":"user","content":"继续"}]}`, ""},
		{"non_user", `{"input":[{"role":"system","content":"hidden"},{"role":"developer","content":"hidden"},{"role":"assistant","content":"hidden"},{"role":"user","content":"继续"}]}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := ReadIncidentInput(tc.body, "/v1/responses")
			if v.RecentUser != tc.latest {
				t.Fatalf("audit got %q", v.RecentUser)
			}
			env := BuildEnvelope([]byte(tc.body), "/v1/responses", "gpt", TransportHTTP, 98304)
			var found []string
			for _, s := range env.Segments {
				if s.RecentUser {
					found = append(found, s.Text)
				}
			}
			if strings.Join(found, "\n") != tc.latest {
				t.Fatalf("runtime provenance %v", found)
			}
		})
	}
	v := ReadIncidentInput(`{"input":[{"role":"user","content":"`+strings.Repeat("x", 2200)+`"},{"role":"user","content":"继续"}]}`, "/v1/responses")
	if !v.RecentUserTruncated || !v.Truncated || v.PromptTruncated {
		t.Fatalf("history truncation not distinguished")
	}
}
