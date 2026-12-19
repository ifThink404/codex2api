package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/codex2api/security/antidistill"
	"github.com/gin-gonic/gin"
)

func antiDistillTestConfig(tb testing.TB, cfg antidistill.Config) {
	tb.Helper()
	prev := CurrentAntiDistillationConfig()
	ResetAntiDistillationStats()
	UpdateAntiDistillationConfig(cfg)
	tb.Cleanup(func() {
		ResetAntiDistillationStats()
		UpdateAntiDistillationConfig(prev)
	})
}

func antiDistillBenchBody(size int, tool, escaped bool) []byte {
	prefix, suffix, pattern := `{"model":"gpt-5","stream":true,"input":[{"role":"user","content":"`, `"}]}`, "Review these changes to the request handler. "
	if tool {
		prefix = `{"model":"gpt-5","tools":[{"type":"function","name":"shell"}],"input":[{"role":"user","content":"Review the test log"},{"type":"function_call","call_id":"run","name":"shell","arguments":"{}"},{"type":"function_call_output","call_id":"run","output":"`
		pattern = "packages/proxy/testdata/requests/record.go: tests passed | "
		if escaped {
			pattern = `stdout: \"test response\"\nfile:\tpath\\name\n`
		}
	}
	n := size - len(prefix) - len(suffix)
	return []byte(prefix + strings.Repeat(pattern, n/len(pattern)) + strings.Repeat("x", n%len(pattern)) + suffix)
}

func antiDistillBenchContext() *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.Header.Set("User-Agent", "application-client/1.0")
	c.Request.Header.Set("X-Session-Id", "benchmark-session")
	c.Set(contextAPIKeyID, int64(7))
	return c
}

func BenchmarkAntiDistill(b *testing.B) {
	gin.SetMode(gin.TestMode)
	cfg := antidistill.DefaultConfig()
	antiDistillTestConfig(b, cfg)
	h, c := &Handler{}, antiDistillBenchContext()
	body := antiDistillBenchBody(500, false, false)
	input := &database.UsageLogInput{StatusCode: http.StatusOK, InputTokens: 100, OutputTokens: 25}
	for _, tc := range []struct {
		name string
		run  func()
	}{
		{"OpenAI", func() { h.inspectAntiDistillationOpenAI(c, body, "/v1/responses", "gpt-5") }},
		{"Anthropic", func() { h.inspectAntiDistillationAnthropic(c, body, "/v1/messages", "gpt-5") }},
		{"WS", func() { h.inspectAntiDistillationWebSocket(c, nil, body, "/v1/realtime", "gpt-5") }},
		{"Outcome", func() { recordAntiDistillationOutcome(c, input) }},
	} {
		b.Run("Disabled/"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				tc.run()
			}
		})
	}
	cfg.Enabled = true
	cfg.Mode = antidistill.ModeMonitor
	UpdateAntiDistillationConfig(cfg)
	for _, tc := range []struct {
		name          string
		size          int
		tool, escaped bool
	}{
		{"Benign500B", 500, false, false},
		{"Benign4KiB", 4 << 10, false, false},
		{"Tool500KiB", 500 << 10, true, false},
		{"EscapedTool500KiB", 500 << 10, true, true},
		{"Tool2MiB", 2 << 20, true, false},
	} {
		b.Run("Enabled/"+tc.name, func(b *testing.B) {
			c := antiDistillBenchContext()
			body := antiDistillBenchBody(tc.size, tc.tool, tc.escaped)
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				evaluateAntiDistillationForContext(c, body, "/v1/responses", "gpt-5")
			}
		})
	}
}

func TestAntiDistillInspectionAllocationRegression(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	antiDistillTestConfig(t, cfg)
	h, c := &Handler{}, antiDistillBenchContext()
	body := antiDistillBenchBody(500<<10, true, false)
	input := &database.UsageLogInput{StatusCode: http.StatusOK}
	disabled := testing.AllocsPerRun(1000, func() {
		h.inspectAntiDistillationOpenAI(c, body, "/v1/responses", "m")
		h.inspectAntiDistillationAnthropic(c, body, "/v1/messages", "m")
		h.inspectAntiDistillationWebSocket(c, nil, body, "/v1/realtime", "m")
		recordAntiDistillationOutcome(c, input)
		finishAntiDistillationTurn(c, false, nil)
	})
	if disabled != 0 {
		t.Fatalf("disabled hooks allocated %.0f times per turn", disabled)
	}
	scratch := antiDistillPool.Get().(*antiDistillScratch)
	defer scratch.release()
	smallPrompt := antiDistillBenchBody(500, false, false)
	var in antidistill.RequestInput
	alloc := testing.AllocsPerRun(100, func() {
		in = scratch.extract(nil, smallPrompt, "/v1/responses", "m")
		scratch.reset()
	})
	if alloc != 0 || in.MessageCount != 1 {
		t.Fatalf("benign JSON extraction allocated %.0f times, counted %d messages", alloc, in.MessageCount)
	}
	cfg.Enabled = true
	UpdateAntiDistillationConfig(cfg)
	allocs := func(size int) float64 {
		body := antiDistillBenchBody(size, true, false)
		return testing.AllocsPerRun(200, func() { evaluateAntiDistillationForContext(c, body, "/v1/responses", "m") })
	}
	small, large := allocs(4<<10), allocs(2<<20)
	if large > small+1 || large > 20 {
		t.Fatalf("tool-output allocations grew with request size: 4KiB %.0f, 2MiB %.0f", small, large)
	}
}
