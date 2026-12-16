package promptfilter

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEnvelopeLargeBinaryAttachmentBlocksSkipTraversalAndKeepSmallRefs(t *testing.T) {
	_ = BuildEnvelope([]byte(`{"input":"warmup"}`), "/v1/responses", "gpt-6.3-astra", TransportHTTP, DefaultMaxTextLength)
	blob20MB := strings.Repeat("QUFBQUFB", (20<<20)/8)
	question := "请总结这些附件的主要内容。"

	cases := []struct {
		name     string
		endpoint string
		part     string
	}{
		{
			name:     "responses input_audio data",
			endpoint: "/v1/responses",
			part:     `{"type":"input_audio","input_audio":{"data":"` + blob20MB + `","format":"wav"}}`,
		},
		{
			name:     "responses audio_url data uri",
			endpoint: "/v1/responses",
			part:     `{"type":"input_audio","audio_url":"data:audio/wav;base64,` + blob20MB + `"}`,
		},
		{
			name:     "responses input_file file_data",
			endpoint: "/v1/responses",
			part:     `{"type":"input_file","filename":"big.bin","file_data":"` + blob20MB + `"}`,
		},
		{
			name:     "responses input_image data uri",
			endpoint: "/v1/responses",
			part:     `{"type":"input_image","image_url":"data:image/png;base64,` + blob20MB + `"}`,
		},
		{
			name:     "responses computer_screenshot bare base64",
			endpoint: "/v1/responses",
			part:     `{"type":"computer_screenshot","file":"` + blob20MB + `"}`,
		},
		{
			name:     "messages image source base64",
			endpoint: "/v1/messages",
			part:     `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + blob20MB + `"}}`,
		},
		{
			name:     "messages document source base64",
			endpoint: "/v1/messages",
			part:     `{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"` + blob20MB + `"}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			textType := "input_text"
			if tc.endpoint == "/v1/messages" {
				textType = "text"
			}
			body := []byte(`{"model":"gpt-6.3-astra","messages":[{"role":"user","content":[` +
				tc.part +
				`,{"type":"input_file","file_id":"file_small_ok"}` +
				`,{"type":"input_audio","audio_url":"https://cdn.example.test/small.wav"}` +
				`,{"type":"` + textType + `","text":"` + question + `"}]}],` +
				`"input":[{"role":"user","content":[` +
				tc.part +
				`,{"type":"input_file","file_id":"file_small_ok"}` +
				`,{"type":"input_audio","audio_url":"https://cdn.example.test/small.wav"}` +
				`,{"type":"input_text","text":"` + question + `"}]}]}`)

			runtime.GC()
			start := time.Now()
			env := BuildEnvelope(body, tc.endpoint, "gpt-6.3-astra", TransportHTTP, DefaultMaxTextLength)
			elapsed := time.Since(start)
			if elapsed > 20*time.Millisecond {
				t.Fatalf("BuildEnvelope on 2x20MB binary attachments took %v, want < 20ms", elapsed)
			}
			if env.AdapterUnclassified || env.Truncated {
				t.Fatalf("unexpected envelope flags: %+v", env)
			}
			assertEnvelopeContains(t, env, OriginCurrentUser, question)
			assertEnvelopeContains(t, env, OriginAttachmentRefs, "file_small_ok")
			assertEnvelopeContains(t, env, OriginAttachmentRefs, "https://cdn.example.test/small.wav")
			for _, seg := range env.Segments {
				if strings.Contains(seg.Text, blob20MB[:64]) || strings.HasPrefix(seg.Text, "data:") {
					t.Fatalf("binary payload leaked into %s segment (len=%d)", seg.Origin, len(seg.Text))
				}
			}
		})
	}
}

func TestBuildAntiCyberEnvelopeSkipsAuxiliaryAndLargeToolOutputs(t *testing.T) {
	tool50MB := strings.Repeat(`2026-12-16T10:00:00Z INFO [worker] normal tool output line 0123456789 status=ok elapsed_ms=12 path=/internal/app.go\n`, (50<<20)/119)
	audio20MB := strings.Repeat("QUFBQUFB", (20<<20)/8)
	body := []byte(`{"model":"gpt-6.3-astra","instructions":"developer instructions","input":[` +
		`{"role":"system","content":"system prompt"},` +
		`{"role":"developer","content":"developer message"},` +
		`{"role":"user","content":"上一条用户问题"},` +
		`{"role":"assistant","content":"assistant replay"},` +
		`{"type":"reasoning","summary":[{"type":"summary_text","text":"reasoning"}]},` +
		`{"type":"function_call","call_id":"c1","arguments":"{\"cmd\":\"ls\"}"},` +
		`{"type":"function_call_output","call_id":"c1","output":"` + tool50MB + `"},` +
		`{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"` + audio20MB + `","format":"wav"}},{"type":"input_file","file_id":"file_ref"},{"type":"input_text","text":"当前用户问题"}]}` +
		`]}`)

	start := time.Now()
	env := BuildAntiCyberEnvelope(body, "/v1/responses", "gpt-6.3-astra", TransportHTTP, 98304)
	elapsed := time.Since(start)
	if elapsed > 20*time.Millisecond {
		t.Fatalf("BuildAntiCyberEnvelope on 70MB aux payload took %v, want < 20ms", elapsed)
	}
	var current, recent []string
	for _, seg := range env.Segments {
		switch seg.Origin {
		case OriginCurrentUser:
			current = append(current, seg.Text)
		case OriginHistory:
			if seg.Role == "user" && seg.RecentUser {
				recent = append(recent, seg.Text)
			}
		default:
			t.Fatalf("anti-cyber envelope emitted auxiliary origin %s role=%s", seg.Origin, seg.Role)
		}
	}
	if len(current) != 1 || current[0] != "当前用户问题" {
		t.Fatalf("current user = %#v, want current prompt only", current)
	}
	if len(recent) != 1 || recent[0] != "上一条用户问题" {
		t.Fatalf("recent user = %#v, want nearest previous user", recent)
	}
}

func TestBuildAntiCyberEnvelopeChatAndMessagesSkipSystemAndTools(t *testing.T) {
	chatBody := []byte(`{"model":"gpt-6.3-astra","messages":[` +
		`{"role":"system","content":"sys"},` +
		`{"role":"user","content":"old user"},` +
		`{"role":"assistant","content":"old assistant","tool_calls":[{"function":{"arguments":"{}"}}]},` +
		`{"role":"tool","content":"tool output"},` +
		`{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.test/a.png"}},{"type":"text","text":"new user"}]}]}`)
	env := BuildAntiCyberEnvelope(chatBody, "/v1/chat/completions", "gpt-6.3-astra", TransportHTTP, 98304)
	if len(env.Segments) != 2 || env.Segments[0].Origin != OriginHistory || !env.Segments[0].RecentUser || env.Segments[1].Origin != OriginCurrentUser || env.Segments[1].Text != "new user" {
		t.Fatalf("chat anti-cyber segments = %+v", env.Segments)
	}
}

func TestBuildAntiCyberEnvelopeMatchesAuxiliaryTruncation(t *testing.T) {
	logLine := "2026-12-15T20:01:02Z INFO [worker] job=1827 step=compile status=200 elapsed_ms=13 path=/internal/engine/build.go\n"
	escaped96K := strings.Repeat(logLine, 900)
	base64_96K := "data:image/png;base64," + strings.Repeat("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", 1000)
	nearLimit := strings.Repeat("b", 97000)
	overLimit := strings.Repeat("c", 99000)
	unicode25K := strings.Repeat("A", 25000)
	noticePadded := AntiReverseNotice200Message + "\n保留这一句用户上下文 " + strings.Repeat("log ", 25000)

	mkBody := func(fillers ...string) []byte {
		parts := []string{`{"role":"user","content":"first question"}`}
		for _, f := range fillers {
			b, _ := jsonMarshalString(f)
			parts = append(parts, `{"type":"function_call_output","call_id":"c1","output":"`+f+`"}`, `{"role":"assistant","content":"checking"}`)
			_ = b
		}
		parts = append(parts, `{"role":"user","content":"recent user question"}`, `{"role":"user","content":"继续"}`)
		return []byte(`{"model":"gpt-6.3-astra","input":[` + strings.Join(parts, ",") + `]}`)
	}

	var bodies [][]byte
	for _, f := range []string{escaped96K, base64_96K, nearLimit, overLimit, unicode25K, noticePadded} {
		b, _ := jsonMarshalString(f)
		small, _ := jsonMarshalString(escaped96K[:8000])
		bodies = append(bodies, []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":"q1"},{"type":"function_call_output","call_id":"c1","output":"`+b+`"},{"role":"assistant","content":"ok"},{"role":"user","content":"q2"},{"type":"function_call_output","call_id":"c2","output":"`+small+`"},{"role":"user","content":"继续"}]}`))
		bodies = append(bodies, mkBody(f))
	}
	for _, extra := range []int{120, 125, 130} {
		items := []string{`{"role":"user","content":"q1"}`}
		for j := 0; j < extra; j++ {
			items = append(items, `{"role":"developer","content":"small instruction"}`, `{"role":"system","content":"small system"}`)
		}
		items = append(items, `{"role":"user","content":"继续"}`)
		bodies = append(bodies, []byte(`{"model":"gpt-6.3-astra","input":[`+strings.Join(items, ",")+`]}`))
	}

	for i, body := range bodies {
		want := BuildEnvelope(body, "/v1/responses", "gpt-6.3-astra", TransportHTTP, 98304)
		got := BuildAntiCyberEnvelope(body, "/v1/responses", "gpt-6.3-astra", TransportHTTP, 98304)
		if got.AuxiliaryTruncated != want.AuxiliaryTruncated || got.CurrentUserTruncated != want.CurrentUserTruncated {
			t.Fatalf("case %d truncation mismatch: got aux=%v cur=%v, want aux=%v cur=%v", i, got.AuxiliaryTruncated, got.CurrentUserTruncated, want.AuxiliaryTruncated, want.CurrentUserTruncated)
		}
	}
}

func jsonMarshalString(s string) (string, error) {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return r.Replace(s), nil
}
