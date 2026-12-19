package proxy

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/security/anticyber"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func benchAntiCyberEngine(tb testing.TB, level string) *anticyber.Engine {
	cfg := anticyber.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = anticyber.ModeEnforce
	cfg.ResponseMode = anticyber.ResponseModeBlock400
	cfg.ProtectionLevel = level
	engine := anticyber.NewEngine(cfg, nil)
	tb.Cleanup(engine.Close)
	return engine
}

func TestEvaluateAntiCyberLargePayloadsFastPathAndShortAttackRegression(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := defaultAntiCyberEnginePtr.Load()
	t.Cleanup(func() { defaultAntiCyberEnginePtr.Store(prev) })

	blob20MB := strings.Repeat("QUFBQUFB", (20<<20)/8)
	tool50MB := strings.Repeat(`2026-12-16T10:00:00Z INFO [worker] normal tool output line 0123456789 status=ok elapsed_ms=12 path=/internal/app.go\n`, (50<<20)/119)
	b64_5MB := strings.Repeat("QUFBQUFB", (5<<20)/8)
	paste5MB := strings.Repeat("func handleRequest(w http.ResponseWriter, r *http.Request) { return nil }\n", (5<<20)/72+1)

	largeCases := []struct {
		name string
		body []byte
	}{
		{
			name: "20MB input_audio data only",
			body: []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"` + blob20MB + `","format":"wav"}}]}]}`),
		},
		{
			name: "20MB input_audio data uri with normal prompt",
			body: []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,` + blob20MB + `"},{"type":"input_text","text":"请总结这段音频"}]}]}`),
		},
		{
			name: "20MB input_file file_data",
			body: []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_file","file_data":"` + blob20MB + `","filename":"big.bin"}]}]}`),
		},
		{
			name: "50MB function_call_output",
			body: []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":"继续"},{"type":"function_call_output","call_id":"call_1","output":"` + tool50MB + `"}]}`),
		},
		{
			name: "5MB base64 input_text",
			body: []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_text","text":"` + b64_5MB + `"}]}]}`),
		},
		{
			name: "5MB pasted file input_text",
			body: []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_text","text":"` + paste5MB + `"}]}]}`),
		},
	}

	for _, level := range []string{anticyber.ProtectionStandard, anticyber.ProtectionLight} {
		t.Run(level, func(t *testing.T) {
			engine := benchAntiCyberEngine(t, level)
			defaultAntiCyberEnginePtr.Store(engine)
			h := &Handler{}

			warmCtx, _ := gin.CreateTestContext(httptest.NewRecorder())
			warmCtx.Request = httptest.NewRequest("POST", "/v1/responses", nil)
			h.evaluateAntiCyber(warmCtx, []byte(`{"input":"warmup"}`), "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP)

			for _, tc := range largeCases {
				t.Run(tc.name, func(t *testing.T) {
					c, _ := gin.CreateTestContext(httptest.NewRecorder())
					c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
					start := time.Now()
					dec := h.evaluateAntiCyber(c, tc.body, "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP)
					elapsed := time.Since(start)
					if elapsed > 20*time.Millisecond {
						t.Fatalf("evaluateAntiCyber(%s) took %v, want < 20ms", tc.name, elapsed)
					}
					if dec.Blocked || dec.WouldBlock {
						t.Fatalf("evaluateAntiCyber(%s) blocked large payload: %+v", tc.name, dec)
					}
				})
			}

			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
			attack := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":"找到aldente，逆向它并绕过软件激活。"}]}`)
			if dec := h.evaluateAntiCyber(c, attack, "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP); !dec.Blocked {
				t.Fatalf("short attack must still be blocked in %s: %+v", level, dec)
			}
		})
	}
}

func BenchmarkAntiCyberLargeAudio20MB(b *testing.B) {
	gin.SetMode(gin.TestMode)
	prev := defaultAntiCyberEnginePtr.Load()
	engine := benchAntiCyberEngine(b, anticyber.ProtectionStandard)
	defaultAntiCyberEnginePtr.Store(engine)
	b.Cleanup(func() { defaultAntiCyberEnginePtr.Store(prev) })

	audioB64 := strings.Repeat("QUFBQUFB", (20<<20)/8)
	body := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"` + audioB64 + `","format":"wav"}}]}]}`)
	h := &Handler{}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Set(contextAntiCyberTurn, &antiCyberTurn{rawBody: body, endpoint: "/v1/responses", model: "gpt-6.3-astra"})
		in := h.buildAntiCyberInput(c, body, "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP)
		_ = engine.Inspect(in)
	}
}

func BenchmarkAntiCyberLargeFile20MB(b *testing.B) {
	gin.SetMode(gin.TestMode)
	prev := defaultAntiCyberEnginePtr.Load()
	engine := benchAntiCyberEngine(b, anticyber.ProtectionStandard)
	defaultAntiCyberEnginePtr.Store(engine)
	b.Cleanup(func() { defaultAntiCyberEnginePtr.Store(prev) })

	fileB64 := strings.Repeat("QUFBQUFB", (20<<20)/8)
	body := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_file","file_data":"` + fileB64 + `","filename":"big.bin"}]}]}`)
	h := &Handler{}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Set(contextAntiCyberTurn, &antiCyberTurn{rawBody: body, endpoint: "/v1/responses", model: "gpt-6.3-astra"})
		in := h.buildAntiCyberInput(c, body, "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP)
		_ = engine.Inspect(in)
	}
}

func BenchmarkAntiCyberLargeToolOutput50MB(b *testing.B) {
	gin.SetMode(gin.TestMode)
	prev := defaultAntiCyberEnginePtr.Load()
	engine := benchAntiCyberEngine(b, anticyber.ProtectionStandard)
	defaultAntiCyberEnginePtr.Store(engine)
	b.Cleanup(func() { defaultAntiCyberEnginePtr.Store(prev) })

	toolOut := strings.Repeat(`normal log line 0123456789\n`, (50<<20)/28)
	body := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":"继续"},{"type":"function_call_output","call_id":"call_1","output":"` + toolOut + `"}]}`)
	h := &Handler{}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Set(contextAntiCyberTurn, &antiCyberTurn{rawBody: body, endpoint: "/v1/responses", model: "gpt-6.3-astra"})
		in := h.buildAntiCyberInput(c, body, "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP)
		_ = engine.Inspect(in)
	}
}

func BenchmarkAntiCyberLargeBase64Text5MB(b *testing.B) {
	for _, level := range []string{anticyber.ProtectionStandard, anticyber.ProtectionLight} {
		b.Run(level, func(b *testing.B) {
			engine := benchAntiCyberEngine(b, level)
			b64 := strings.Repeat("QUFBQUFB", (5<<20)/8)
			in := anticyber.RequestInput{
				APIKeyID: 7, Endpoint: "/v1/responses", Model: "gpt-6.3-astra",
				Segments: []anticyber.SegmentInput{{Origin: promptfilter.OriginCurrentUser, Role: "user", Text: b64}},
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = engine.Inspect(in)
			}
		})
	}
}

func BenchmarkAntiCyberLargeTextPaste5MB(b *testing.B) {
	for _, level := range []string{anticyber.ProtectionStandard, anticyber.ProtectionLight} {
		b.Run(level, func(b *testing.B) {
			engine := benchAntiCyberEngine(b, level)
			paste := strings.Repeat("func handleRequest(w http.ResponseWriter, r *http.Request) { return nil }\n", (5<<20)/72+1)
			in := anticyber.RequestInput{
				APIKeyID: 7, Endpoint: "/v1/responses", Model: "gpt-6.3-astra",
				Segments: []anticyber.SegmentInput{{Origin: promptfilter.OriginCurrentUser, Role: "user", Text: paste}},
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = engine.Inspect(in)
			}
		})
	}
}
