package promptfilter

import (
	"strings"
	"testing"
	"time"
)

func TestEnvelopeInlineAudioSkipsBase64AndKeepsQuestion(t *testing.T) {
	audioB64 := strings.Repeat("QUFBQUFB", 1<<20/8+1)[:1<<20]
	question := "请按顺序列出音频里的短音和长音数量以及高低音。"

	responsesBody := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,` + audioB64 + `"},{"type":"input_text","text":"` + question + `"}]}]}`)
	start := time.Now()
	env := BuildEnvelope(responsesBody, "/v1/responses", "gpt-6.3-astra", TransportHTTP, DefaultMaxTextLength)
	elapsed := time.Since(start)
	if elapsed > 100*time.Millisecond {
		t.Fatalf("envelope build on 1MB inline audio took %v, want < 100ms", elapsed)
	}
	if env.Truncated || env.CurrentUserTruncated || env.AuxiliaryTruncated {
		t.Fatalf("inline audio must not consume text scan budgets: %+v", env)
	}
	if env.AdapterUnclassified {
		t.Fatalf("input_audio must be recognized, got unclassified=%v", env.AdapterUnclassifiedTypes)
	}
	assertEnvelopeContains(t, env, OriginCurrentUser, question)
	for _, seg := range env.Segments {
		if strings.Contains(seg.Text, audioB64[:64]) || strings.HasPrefix(seg.Text, "data:") {
			t.Fatalf("base64 inline audio leaked into segment origin=%s len=%d", seg.Origin, len(seg.Text))
		}
	}
	if got := ExtractText(responsesBody, "/v1/responses", DefaultMaxTextLength); got != question {
		t.Fatalf("ExtractText = %q, want %q", got, question)
	}

	chatBody := []byte(`{"model":"gpt-6.3-astra","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"` + audioB64 + `","format":"wav"}},{"type":"text","text":"` + question + `"}]}]}`)
	chatEnv := BuildEnvelope(chatBody, "/v1/chat/completions", "gpt-6.3-astra", TransportHTTP, DefaultMaxTextLength)
	if chatEnv.AdapterUnclassified || chatEnv.Truncated {
		t.Fatalf("chat audio envelope unexpected flags: %+v", chatEnv)
	}
	assertEnvelopeContains(t, chatEnv, OriginCurrentUser, question)
	for _, seg := range chatEnv.Segments {
		if strings.Contains(seg.Text, audioB64[:64]) {
			t.Fatalf("chat base64 leaked into segment origin=%s len=%d", seg.Origin, len(seg.Text))
		}
	}

	topLevelBody := []byte(`{"model":"gpt-6.3-astra","input":[{"type":"input_audio","audio_url":"data:audio/wav;base64,` + audioB64 + `"},{"type":"input_text","text":"` + question + `"}]}`)
	topEnv := BuildEnvelope(topLevelBody, "/v1/responses", "gpt-6.3-astra", TransportHTTP, DefaultMaxTextLength)
	if topEnv.AdapterUnclassified {
		t.Fatalf("top-level input_audio must be recognized: %+v", topEnv.AdapterUnclassifiedTypes)
	}
	assertEnvelopeContains(t, topEnv, OriginCurrentUser, question)
}

func TestEnvelopeExternalAudioURLRecordedAsAttachmentRef(t *testing.T) {
	body := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_audio","audio_url":"https://cdn.example.test/clip.wav"},{"type":"input_text","text":" summarize audio"}]}]}`)
	env := BuildEnvelope(body, "/v1/responses", "gpt-6.3-astra", TransportHTTP, DefaultMaxTextLength)
	assertEnvelopeContains(t, env, OriginAttachmentRefs, "https://cdn.example.test/clip.wav")
	assertEnvelopeContains(t, env, OriginCurrentUser, "summarize audio")

	preview, ok := UsageUserPreview([]byte(`{"input":[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg=="},{"type":"input_text","text":"听一下这段音频"}]}]}`))
	if !ok || preview != "听一下这段音频" {
		t.Fatalf("UsageUserPreview audio+text = %q, %v", preview, ok)
	}
	previewOnly, ok := UsageUserPreview([]byte(`{"input":[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg=="}]}]}`))
	if !ok || previewOnly != "图片或附件消息" {
		t.Fatalf("UsageUserPreview audio-only = %q, %v", previewOnly, ok)
	}
}
