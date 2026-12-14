package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/security"
	"github.com/codex2api/security/antidistill"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Test callers retain extracted text and digests past the pool lease.
func extractAntiDistillInput(c *gin.Context, raw []byte, endpoint, model string) antidistill.RequestInput {
	s := antiDistillPool.Get().(*antiDistillScratch)
	defer s.release()
	in := s.extract(c, raw, endpoint, model)
	in.PromptText, in.PromptHash, in.SystemPromptHash = strings.Clone(in.PromptText), strings.Clone(in.PromptHash), strings.Clone(in.SystemPromptHash)
	return in
}

func TestAntiDistillationOpenAIAndAnthropicInspectToggle(t *testing.T) {
	prev := CurrentAntiDistillationConfig()
	t.Cleanup(func() {
		ResetAntiDistillationStats()
		UpdateAntiDistillationConfig(prev)
	})
	ResetAntiDistillationStats()

	h := &Handler{}
	gin.SetMode(gin.TestMode)

	makeCtx := func(ua, body string) (*gin.Context, *httptest.ResponseRecorder) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		c.Request.Header.Set("User-Agent", ua)
		c.Request.RemoteAddr = "172.70.214.66:12345"
		c.Set(contextAPIKeyID, int64(3))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 3, Name: "normal"})
		return c, w
	}

	body := `{"model":"gpt-6.2-sol","input":[{"role":"user","content":"Solve this reasoning benchmark."}]}`

	// 1. Disabled by default -> passes through even for known harvester UA.
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = false
	UpdateAntiDistillationConfig(cfg)
	c1, w1 := makeCtx("e1a-minimal-footprint/1.0", body)
	require.False(t, h.inspectAntiDistillationOpenAI(c1, []byte(body), "/v1/responses", "gpt-6.2-sol"))
	require.Equal(t, http.StatusOK, w1.Code)

	// 2. Enabled in monitor mode -> flags in stats, does NOT block.
	cfg.Enabled = true
	cfg.Mode = antidistill.ModeMonitor
	UpdateAntiDistillationConfig(cfg)
	c2, w2 := makeCtx("e1a-minimal-footprint/1.0", body)
	require.False(t, h.inspectAntiDistillationOpenAI(c2, []byte(body), "/v1/responses", "gpt-6.2-sol"))
	require.Equal(t, http.StatusOK, w2.Code)
	require.Equal(t, int64(1), AntiDistillationStats().TotalFlagged)
	require.Equal(t, int64(0), AntiDistillationStats().TotalBlocked)

	// 3. Switched to block mode -> blocks OpenAI & Anthropic with clean neutral error (zero internal words).
	cfg.Mode = antidistill.ModeBlock
	UpdateAntiDistillationConfig(cfg)
	c3, w3 := makeCtx("e1a-minimal-footprint/1.0", body)
	require.True(t, h.inspectAntiDistillationOpenAI(c3, []byte(body), "/v1/responses", "gpt-6.2-sol"))
	require.Equal(t, http.StatusTooManyRequests, w3.Code)
	require.Equal(t, "distillation_blocked", gjson.Get(w3.Body.String(), "error.code").String())
	require.NotContains(t, strings.ToLower(w3.Body.String()), "siwc")

	c4, w4 := makeCtx("e1a-minimal-footprint/1.0", `{"model":"gpt-6.2-sol","messages":[{"role":"user","content":"hello"}]}`)
	require.True(t, h.inspectAntiDistillationAnthropic(c4, []byte(`{"model":"gpt-6.2-sol","messages":[{"role":"user","content":"hello"}]}`), "/v1/messages", "gpt-6.2-sol"))
	require.Equal(t, http.StatusTooManyRequests, w4.Code)
	require.Equal(t, "rate_limit_error", gjson.Get(w4.Body.String(), "error.type").String())

	// 4. Legitimate Codex Desktop on exact same IP & API key passes cleanly.
	c5, _ := makeCtx("Codex Desktop/0.171.0-alpha.13 (Mac OS 26.6.2; arm64)", `{"model":"gpt-6.2-sol","tools":[{"type":"function","name":"exec"}],"prompt_cache_key":"sess-1","input":[{"role":"user","content":"fix bug"},{"role":"assistant","content":"ok"},{"role":"user","content":"run tests"}]}`)
	require.False(t, h.inspectAntiDistillationOpenAI(c5, []byte(`{"model":"gpt-6.2-sol","tools":[{"type":"function","name":"exec"}],"prompt_cache_key":"sess-1","input":[{"role":"user","content":"fix bug"},{"role":"assistant","content":"ok"},{"role":"user","content":"run tests"}]}`), "/v1/responses", "gpt-6.2-sol"))

	// 5. Turning switch OFF immediately unblocks even previously quarantined actors.
	cfg.Enabled = false
	UpdateAntiDistillationConfig(cfg)
	c6, _ := makeCtx("e1a-minimal-footprint/1.0", body)
	require.False(t, h.inspectAntiDistillationOpenAI(c6, []byte(body), "/v1/responses", "gpt-6.2-sol"))
}

func TestAntiDistillationLongIdenticalInstructionsNeverCollideHash(t *testing.T) {
	prev := CurrentAntiDistillationConfig()
	t.Cleanup(func() {
		ResetAntiDistillationStats()
		UpdateAntiDistillationConfig(prev)
	})
	ResetAntiDistillationStats()

	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = antidistill.ModeBlock
	UpdateAntiDistillationConfig(cfg)

	h := &Handler{}
	gin.SetMode(gin.TestMode)

	// Simulate a 12KB shared Codex system prompt in `instructions`.
	longInstructions := strings.Repeat("You are Codex, an expert software engineering assistant. ", 220)
	require.Greater(t, len(longInstructions), 10000)

	seenHashes := make(map[string]struct{})
	for i := 0; i < 6; i++ {
		body := `{"model":"gpt-6.2-sol","instructions":"` + longInstructions + `","tools":[{"type":"function","name":"shell"}],"input":[{"role":"user","content":"Implement feature number ` + string(rune('A'+i)) + ` with full tests and edge cases."}]}`
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		c.Request.Header.Set("User-Agent", "Codex Desktop/0.171.0-alpha.13 (Windows 10.0.26200; x86_64)")
		c.Request.RemoteAddr = "162.158.63.10:44321"
		c.Set(contextAPIKeyID, int64(3))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 3, Name: "normal"})

		in := extractAntiDistillInput(c, []byte(body), "/v1/responses", "gpt-6.2-sol")
		require.NotEmpty(t, in.PromptHash)
		seenHashes[in.PromptHash] = struct{}{}
		require.NotContains(t, in.PromptText, "You are Codex")

		blocked := h.inspectAntiDistillationOpenAI(c, []byte(body), "/v1/responses", "gpt-6.2-sol")
		require.False(t, blocked, "request %d with distinct user prompt must never collide on shared instructions", i)
	}
	require.Len(t, seenHashes, 6, "6 distinct user prompts must produce 6 distinct PromptHashes")
}

func TestAntiDistillProtocolExtraction(t *testing.T) {
	for _, tc := range []struct{ endpoint, body, effort, session string }{
		{"/v1/responses", `{"stream":true,"input":"one two three","tools":[{}],"reasoning":{"effort":"xhigh"},"previous_response_id":"resp_a","include":["message.output_text.logprobs"],"instructions":"system text","n":2}`, "xhigh", "resp_a"},
		{"/v1/chat/completions", `{"messages":[{"role":"developer","content":"system text"},{"role":"user","content":[{"type":"text","text":"one two three"}]}],"reasoning_effort":"high","tools":[{}],"logprobs":2,"top_logprobs":5,"stream":true,"n":2,"conversation":{"id":"conv"}}`, "high", "conv"},
		{"/v1/messages", `{"messages":[{"role":"user","content":[{"type":"text","text":"one two three"}]}],"system":[{"type":"text","text":"system text"}],"output_config":{"effort":"max"},"tools":[{}],"stream":true,"n":2,"logprobs":true,"top_logprobs":5,"prompt_cache_key":"cache"}`, "max", "cache"},
	} {
		t.Run(tc.endpoint, func(t *testing.T) {
			in := extractAntiDistillInput(nil, []byte(tc.body), tc.endpoint, "model")
			require.Equal(t, tc.effort, in.ReasoningEffort)
			require.True(t, in.Stream && in.HasTools && in.HasSessionAnchor && in.Logprobs)
			require.Equal(t, tc.session, in.SessionID)
			require.Equal(t, 5, in.TopLogprobs)
			require.Equal(t, 2, in.SampleN)
			require.Equal(t, 1, in.MessageCount)
			require.Equal(t, "one two three", in.PromptText)
			require.Equal(t, len(in.PromptText), in.PromptBytes)
			require.Len(t, in.PromptHash, 24)
			require.Len(t, in.SystemPromptHash, 24)
			require.Positive(t, in.SystemPromptBytes)
		})
	}
	in := extractAntiDistillInput(nil, []byte(`{"input":"x","tools":[   ],"output_config":{"effort":"ultra"},"include":["other"],"logprobs":false,"top_logprobs":2}`), "/v1/responses", "")
	require.False(t, in.HasTools || in.Logprobs || in.HasSessionAnchor)
	require.Equal(t, "ultra", in.ReasoningEffort)
	require.Equal(t, 2, in.TopLogprobs)
	for _, bad := range []string{"", "[", `{"input":"oops"`, `{"input":"\z"}`} {
		require.Empty(t, extractAntiDistillInput(nil, []byte(bad), "/v1/responses", "").PromptHash)
	}
}

func FuzzAntiDistillExtract(f *testing.F) {
	for _, seed := range []string{
		"", "{", `{"input":[{"role":"user","content":"a"}`, `{"input":"unterminated`,
		`{"input":"trailing\`, `{"input":"\u12`, `{"input":"\z"}`, `{"input":"\uqqqq"}`, `{"input":,"include":[,}`,
		"\xff\x00\x80", `{"input":"first","input":["second"],"instructions":"a","instructions":"b"}`,
		`{"input":[{"role":"user","content":` + strings.Repeat(`[{"content":`, 256) + `"text"` + strings.Repeat("}]", 256) + "}]}",
		`{"input":"` + strings.Repeat(`\"`, 20<<10) + `\`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, endpoint := range []string{"/v1/responses", "/v1/messages", "/v1/chat/completions"} {
			in := extractAntiDistillInput(nil, raw, endpoint, "test")
			require.Equal(t, endpoint, in.Endpoint)
			require.LessOrEqual(t, len(in.PromptText), antiDistillPromptSampleMax)
			require.GreaterOrEqual(t, in.PromptBytes, 0)
			require.GreaterOrEqual(t, in.MessageCount, 0)
		}
	})
}

func TestAntiDistillFullSystemPromptHash(t *testing.T) {
	head, tail := strings.Repeat("guide ", 1000), strings.Repeat("tail ", 1200)
	user := strings.Repeat("Review these observations about the landscape in the chapter. ", 5)
	for _, tc := range []struct{ endpoint, template string }{
		{"/v1/responses", `{"instructions":"%s","input":%q}`},
		{"/v1/messages", `{"system":[{"type":"text","text":"%s"}],"messages":[{"role":"user","content":%q}]}`},
		{"/v1/chat/completions", `{"messages":[{"role":"developer","content":"%s"},{"role":"user","content":%q}]}`},
	} {
		t.Run(tc.endpoint, func(t *testing.T) {
			parse := func(mid string) antidistill.RequestInput {
				body := []byte(fmt.Sprintf(tc.template, head+mid+tail, user))
				return extractAntiDistillInput(nil, body, tc.endpoint, "model")
			}
			first, other := parse("a"), parse("b")
			require.NotEqual(t, first.SystemPromptHash, other.SystemPromptHash)
			require.Equal(t, first.SystemPromptHash, parse(`\u0061`).SystemPromptHash)
			cfg := antidistill.DefaultConfig()
			cfg.Enabled = true
			e := antidistill.NewEngine(cfg)
			for _, in := range []antidistill.RequestInput{first, first, other, other} {
				d, h := e.BeginTurn(in)
				require.False(t, d.Flagged)
				e.FinishTurn(h, antidistill.TurnOutcome{Delivered: true, HasUsage: true, PromptTokens: 50, CompletionTokens: 10})
			}
			d, _ := e.BeginTurn(first)
			require.True(t, d.Blocked)
			require.Equal(t, "prompt", d.QuarantineScope)
		})
	}
	for _, history := range []string{
		`{"role":"tool","content":"result"}`,
		`{"role":"user","content":[{"type":"tool_result","content":"result"}]}`,
		`{"role":"user","content":"` + strings.Repeat("real prior conversation context ", 10) + `"},{"role":"assistant","content":"b"},{"role":"user","content":"c"}`,
	} {
		body := fmt.Sprintf(`{"instructions":%q,"system":%q,"input":[{"role":"developer","content":%q},%s]}`, head, head, tail, history)
		require.Empty(t, extractAntiDistillInput(nil, []byte(body), "/v1/responses", "model").SystemPromptHash)
	}
}

func TestAntiDistillTrustedNginxForwarding(t *testing.T) {
	for _, tc := range []struct {
		name, client, marker string
		lines                []string
		shared               bool
	}{
		{"direct client", "203.0.113.55", "", []string{"203.0.113.55"}, false},
		{"bridge peer", "172.19.0.2", "", nil, true},
		{"single CDN client", "104.22.1.5", "", []string{"104.22.1.5"}, true},
		{"bridge hop", "203.0.113.55", "", []string{"203.0.113.55, 172.19.0.1"}, true},
		{"CDN hop", "203.0.113.55", "", []string{"203.0.113.55, 104.22.1.5"}, true},
		{"separate header lines", "198.51.100.12", "", []string{"203.0.113.55", "198.51.100.12"}, true},
		{"Cloudflare header", "203.0.113.55", "CF-Connecting-IP", []string{"203.0.113.55"}, true},
		{"Via header", "203.0.113.55", "Via", []string{"203.0.113.55"}, true},
		{"Forwarded header", "203.0.113.55", "Forwarded", []string{"203.0.113.55"}, true},
		{"True-Client-IP header", "203.0.113.55", "True-Client-IP", []string{"203.0.113.55"}, true},
		{"Envoy header", "203.0.113.55", "X-Envoy-External-Address", []string{"203.0.113.55"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := antidistill.DefaultConfig()
			cfg.Enabled = true
			// Explicit strict behavior makes the direct-vs-shared distinction observable.
			cfg.BaseRules["stateless_burst_scraping"] = antidistill.BaseRule{Mode: antidistill.RuleQuarantine, Weight: 45}
			e := antidistill.NewEngine(cfg)
			r := gin.New()
			require.NoError(t, r.SetTrustedProxies([]string{"172.19.0.0/16", "104.22.0.0/16"}))
			r.POST("/v1/responses", func(c *gin.Context) {
				in := antiDistillContextInput(c, c.Request.URL.Path, "model")
				require.Equal(t, tc.client, in.ClientIP)
				require.Equal(t, "172.19.0.2", in.PeerIP)
				require.Equal(t, tc.lines, in.ForwardedHops)
				require.Equal(t, tc.marker != "", in.ViaSharedProxy)
				in.MessageCount = 1
				for i := range 9 {
					in.PromptText = fmt.Sprintf("Review section %d", i)
					d, h := e.BeginTurn(in)
					require.Equal(t, !tc.shared && i == 8, d.Blocked)
					e.FinishTurn(h, antidistill.TurnOutcome{Delivered: true, HasUsage: true, PromptTokens: 180, CompletionTokens: 1200})
				}
			})
			req := httptest.NewRequest("POST", "/v1/responses", nil)
			req.RemoteAddr = "172.19.0.2:8000"
			req.Header.Set("User-Agent", "Codex Desktop/1")
			for _, line := range tc.lines {
				req.Header.Add("X-Forwarded-For", line)
			}
			if tc.marker != "" {
				req.Header.Set(tc.marker, "203.0.113.55")
			}
			r.ServeHTTP(httptest.NewRecorder(), req)
		})
	}
}

func TestAntiDistillCanonicalFullPromptAndAttachments(t *testing.T) {
	parse := func(s string) antidistill.RequestInput {
		return extractAntiDistillInput(nil, []byte(s), "/v1/responses", "m")
	}
	a := parse(`{"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hello \u4e16\u754c \uD83D\uDE03 \n\t\\\/\""}]}]}`)
	b := parse(`{"in\u0070ut":[{"content": [ {"text":"hello 世界 😃 \n\t\\/\u0022","type":"input_text"} ], "role":"user","type":"message"}]}`)
	require.Equal(t, "hello 世界 😃 \n\t\\/\"", a.PromptText)
	require.Equal(t, a.PromptText, b.PromptText)
	require.Equal(t, a.PromptHash, b.PromptHash)
	require.Equal(t, antidistill.PromptSimHash(a.PromptText), b.PromptSimHash)
	prefix := strings.Repeat("plan the next step. ", 300)
	long := parse(fmt.Sprintf(`{"input":[{"role":"user","content":%q},{"role":"user","content":"\u8bf7 \u6d4b\u8bd5"}]}`, prefix))
	want := prefix + "\n请 测试"
	require.Equal(t, want[:4096], long.PromptText)
	require.Equal(t, len(prefix)+len("请 测试"), long.PromptBytes)
	require.Equal(t, antidistill.PromptSimHash(want), long.PromptSimHash)
	different := parse(fmt.Sprintf(`{"input":[{"role":"user","content":%q},{"role":"user","content":"a different ending"}]}`, prefix))
	require.NotEqual(t, long.PromptHash, different.PromptHash)
	for _, kind := range []string{"image_url", "input_image", "input_file", "image", "document", "audio", "input_audio", "file"} {
		withAttachment := func(id string) antidistill.RequestInput {
			return parse(fmt.Sprintf(`{"input":[{"role":"user","content":[{"type":"input_text","text":"same caption"},{"type":%q,"source":{"data":%q}}]}]}`, kind, id))
		}
		// Difference occurs strictly inside the attachment, outside either sampled edge.
		blob := strings.Repeat("A", 5000)
		x, y := withAttachment(blob+"1"+blob), withAttachment(blob+"2"+blob)
		require.True(t, x.HasAttachments, kind)
		require.Equal(t, "same caption", x.PromptText)
		require.NotEqual(t, x.PromptHash, y.PromptHash, kind)
	}
	system := func(s string) string {
		return parse(fmt.Sprintf(`{"input":"fixed","instructions":%q}`, s)).SystemPromptHash
	}
	boilerplate := strings.Repeat("template ", 2000)
	require.NotEqual(t, system(boilerplate+"task A"), system(boilerplate+"task B"))
	require.NotEqual(t, system("leading task "+boilerplate), system(boilerplate))
	require.NotEqual(t, system(boilerplate), system(boilerplate+"template "))
}

func TestAntiDistillAllToolOutputsAndSessionAnchors(t *testing.T) {
	for _, kind := range []string{"function_call_output", "custom_tool_call_output", "tool_result", "local_shell_call_output", "computer_call_output", "mcp_call", "apply_patch_call_output", "tool_search_output", "tool_call_output", "shell_call_output", "tool_search_call_output", "mcp_tool_call_output"} {
		body := fmt.Sprintf(`{"input":[{"role":"user","content":"review"},{"output":"do not sample this","type":%q},{"role":"assistant","content":"ok"},{"role":"user","content":"continue"}],"tools":[{}]}`, kind)
		in := extractAntiDistillInput(nil, []byte(body), "/v1/responses", "model")
		require.True(t, in.HasToolOutputs, kind)
		require.Equal(t, 4, in.MessageCount)
		require.Equal(t, "review\ncontinue", in.PromptText)
	}
	body := []byte(`{"messages":[{"role":"user","content":[{"type":"tool_result","content":[{"type":"image","source":{"data":"opaque"}},{"type":"text","text":"tool output"}]},{"type":"text","text":"check this"}]}]}`)
	in := extractAntiDistillInput(nil, body, "/v1/messages", "")
	require.True(t, in.HasToolOutputs && in.HasAttachments)
	require.Equal(t, "check this", in.PromptText)
	c := antiDistillBenchContext()
	for _, header := range []string{"X-Session-Id", "Session_id", "Session-Id", "Conversation_id", "Conversation-Id", "OpenAI-Session-ID", "X-Session-Affinity"} {
		c.Request.Header = http.Header{}
		c.Request.Header.Set(header, "header-session")
		in := extractAntiDistillInput(c, []byte(`{"input":"hi","prompt_cache_key":"fallback"}`), "/v1/responses", "")
		require.True(t, in.HasSessionAnchor, header)
		require.Equal(t, "header-session", in.SessionID, header)
	}
	c.Request.Header = http.Header{"Idempotency-Key": {"unrelated"}}
	require.False(t, extractAntiDistillInput(c, body, "/v1/messages", "").HasSessionAnchor)

	// prompt_cache_key alone sets SessionFromCacheKeyOnly=true, while headers/conversation/previous_response_id are strong anchors.
	c.Request.Header = http.Header{}
	pckOnly := extractAntiDistillInput(c, []byte(`{"input":[{"role":"system","content":"rules"},{"role":"user","content":"solve x"}],"prompt_cache_key":"one-shot-rand"}`), "/v1/responses", "gpt-6.2-sol")
	require.True(t, pckOnly.HasSessionAnchor)
	require.True(t, pckOnly.SessionFromCacheKeyOnly)
	require.Equal(t, "one-shot-rand", pckOnly.SessionID)
	require.Equal(t, 1, pckOnly.MessageCount)
	require.False(t, pckOnly.HasAssistantTurn)

	// B2: client-supplied conversation and Session-Id header are weak anchors until proven by server root or cache hits.
	withConv := extractAntiDistillInput(c, []byte(`{"input":[{"role":"user","content":"`+strings.Repeat("real turn 1 context ", 15)+`"},{"role":"assistant","content":"reply 1"},{"role":"user","content":"turn 2"}],"conversation":"conv-1","prompt_cache_key":"cache-1"}`), "/v1/responses", "gpt-6.2-sol")
	require.True(t, withConv.HasSessionAnchor)
	require.True(t, withConv.SessionFromCacheKeyOnly)
	require.Equal(t, "conv-1", withConv.SessionID)
	require.Equal(t, 3, withConv.MessageCount)
	require.True(t, withConv.HasAssistantTurn)

	c.Request.Header = http.Header{"Session-Id": {"hdr-1"}}
	withHdr := extractAntiDistillInput(c, []byte(`{"input":"hi","prompt_cache_key":"cache-1"}`), "/v1/responses", "gpt-6.2-sol")
	require.True(t, withHdr.HasSessionAnchor)
	require.True(t, withHdr.SessionFromCacheKeyOnly)
	require.Equal(t, "hdr-1", withHdr.SessionID)
}

func TestAntiDistillEscapedQuoteBoundaries(t *testing.T) {
	random := rand.New(rand.NewSource(17))
	for i := 0; i < 100; i++ {
		text := make([]byte, 47<<10)
		const alphabet = "abcde \"\\\n\t"
		for j := range text {
			text[j] = alphabet[random.Intn(len(alphabet))]
		}
		str, err := json.Marshal(string(text))
		require.NoError(t, err)
		raw := append([]byte(strings.Repeat(" ", i%8)), str...)
		raw = append(raw, ',', '"', '"')
		require.Equal(t, i%8+len(str), antiDistillLongStringEnd(raw, i%8))
	}
}

func TestAntiDistillGatewayHeaderUsesAuthenticatedKey(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	cfg.GatewayUserKeyIDs = []string{"7"}
	antiDistillTestConfig(t, cfg)
	const header = "X-Gateway-User-Id"
	const body = `{"model":"m","input":"hello"}`
	for _, tc := range []struct {
		name   string
		values []string
		want   int64
	}{
		{"valid", []string{"42"}, 42},
		{"http whitespace", []string{" 42\t"}, 42},
		{"missing", nil, 0},
		{"empty", []string{""}, 0},
		{"zero", []string{"0"}, 0},
		{"plus sign", []string{"+42"}, 0},
		{"leading zero", []string{"042"}, 0},
		{"comma list", []string{"42, 42"}, 0},
		{"duplicate header", []string{"42", "42"}, 0},
		{"nondecimal", []string{"0xff"}, 0},
		{"overflow", []string{"9223372036854775808"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := antiDistillBenchContext()
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7, Name: "relay"})
			for _, value := range tc.values {
				c.Request.Header.Add(header, value)
			}
			in := antiDistillContextInput(c, "/v1/responses", "m")
			require.Equal(t, tc.want, in.GatewayUserID)
			require.False(t, in.UserIDVerified)
			dec := evaluateAntiDistillationForContext(c, []byte(body), "/v1/responses", "m")
			if tc.want > 0 {
				require.Equal(t, "k7|gw:42", dec.ActorKey)
			} else {
				require.Equal(t, antidistill.BuildActorKey(7, "", in.ClientIP, in.UserAgent), dec.ActorKey)
			}
			finishAntiDistillationTurn(c, false, nil)
		})
	}
	t.Run("no authenticated row", func(t *testing.T) {
		c := antiDistillBenchContext()
		c.Request.Header.Set(header, "42")
		require.Zero(t, antiDistillContextInput(c, "/v1/responses", "m").GatewayUserID)
	})
	t.Run("unselected key with same name", func(t *testing.T) {
		c := antiDistillBenchContext()
		c.Set(contextAPIKeyID, int64(8))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 8, Name: "relay"})
		c.Request.Header.Set(header, "42")
		in := antiDistillContextInput(c, "/v1/responses", "m")
		dec := evaluateAntiDistillationForContext(c, []byte(body), "/v1/responses", "m")
		require.Equal(t, antidistill.BuildActorKey(8, "", in.ClientIP, in.UserAgent), dec.ActorKey)
		finishAntiDistillationTurn(c, false, nil)
	})
	t.Run("websocket turns use the handshake header", func(t *testing.T) {
		c := antiDistillBenchContext()
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		c.Request.Header.Set(header, "42")
		for range 2 {
			dec, stream := evaluateAntiDistillationInternal(c, []byte(`{"type":"response.create","model":"m","input":"hi","x-gateway-user-id":"99"}`), "/v1/responses", "m", true)
			require.True(t, stream)
			require.Equal(t, "k7|gw:42", dec.ActorKey)
			finishAntiDistillationTurn(c, true, nil)
		}
	})
}

func TestAntiDistillVerifiedIdentityAndInternalClassification(t *testing.T) {
	handler := newWindowAuthorizationHandler(t)
	body := promptLockForkBody(continuityTestThread, "")
	meta := promptLockForkMeta(continuityTestThread, "")
	c, _ := signedPromptLockContext(t, http.MethodPost, "/v1/responses", body, meta)
	in := extractAntiDistillInput(c, body, "/v1/responses", "m")
	require.False(t, in.UserIDVerified)
	require.Empty(t, in.VerifiedUserID)
	handler.primeNewAPIPolicyContext(c, body)
	in = extractAntiDistillInput(c, body, "/v1/responses", "m")
	require.True(t, in.UserIDVerified)
	require.Equal(t, "42", in.VerifiedUserID)
	spoof, _ := signedPromptLockContext(t, http.MethodPost, "/v1/responses", body, meta)
	spoof.Request.Header.Set("X-NewAPI-User-Id", "attacker-selected")
	spoof.Request.Header.Set("X-Codex-Thread-Source", "guardian_review")
	handler.primeNewAPIPolicyContext(spoof, body)
	in = extractAntiDistillInput(spoof, body, "/v1/responses", "m")
	require.False(t, in.UserIDVerified || in.IsInternalHelper)
	require.Empty(t, in.VerifiedUserID)
	require.Empty(t, in.RequestClass)
	for _, tc := range []struct{ source, subagent, kind, class string }{
		{"guardian_review", "guardian", "turn", "guardian_review"},
		{"subagent", "thread_spawn", "turn", "thread_spawn"},
		{"", "", "compaction", "compaction"},
	} {
		setPassiveInternalAuthorization(c, true)
		c.Set(usageRequestDiagnosticsContextKey, &usageRequestDiagnostics{Resolved: &usageRequestResolution{ThreadSource: tc.source, SubagentKind: tc.subagent, RequestKind: tc.kind}})
		in = extractAntiDistillInput(c, body, "/v1/responses", "m")
		require.True(t, in.IsInternalHelper)
		require.Equal(t, tc.class, in.RequestClass)
	}
	spoof.Set("prompt_intelligence_internal", true)
	require.True(t, extractAntiDistillInput(spoof, body, "/v1/responses", "m").IsInternalHelper)
}

func antiDistillHTTP(router http.Handler, path, ua string, body []byte, encoding string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+modelQuotaTestKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", ua)
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestAntiDistillBlocksEveryHTTPRouteBeforeDispatch(t *testing.T) {
	var sent atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent.Add(1); w.WriteHeader(418) }))
	defer server.Close()
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	antiDistillTestConfig(t, cfg)
	for _, raw := range []bool{false, true} {
		t.Run(fmt.Sprintf("raw=%t", raw), func(t *testing.T) {
			h, _, router := newModelQuotaTestHandler(t, 100, server.URL, false)
			if raw {
				addRawRelayTestAccount(h, server.URL)
			}
			for _, status := range []int{400, 403, 429} {
				cfg.BlockStatusCode = status
				UpdateAntiDistillationConfig(cfg)
				for _, tc := range []struct{ path, body string }{
					{"/v1/responses", `{"model":"gpt-6-astra","input":"reply"}`},
					{"/v1/chat/completions", `{"model":"gpt-6-astra","messages":[{"role":"user","content":"reply"}]}`},
					{"/v1/messages", `{"model":"gpt-6-astra","max_tokens":10,"messages":[{"role":"user","content":"reply"}]}`},
					{"/v1/responses/compact", `{"model":"gpt-6-astra","input":[{"role":"user","content":"compact"}]}`},
					{"/v1/responses", `{"model":"gpt-6-astra","stream":false,"input":[{"type":"compaction_trigger"}]}`},
				} {
					before := AntiDistillationStats().TotalChecked
					w := antiDistillHTTP(router, tc.path, "evalplus/1", []byte(tc.body), "")
					require.Equal(t, status, w.Code, "%s: %s", tc.path, w.Body.String())
					require.Equal(t, "distillation_blocked", gjson.Get(w.Body.String(), "error.code").Str)
					require.Equal(t, antidistill.DefaultBlockMessage, gjson.Get(w.Body.String(), "error.message").Str)
					switch status {
					case 429:
						require.NotEmpty(t, w.Header().Get("Retry-After"))
						require.Equal(t, "rate_limit_error", gjson.Get(w.Body.String(), "error.type").Str)
					case 403:
						require.Empty(t, w.Header().Get("Retry-After"))
						require.Equal(t, "permission_error", gjson.Get(w.Body.String(), "error.type").Str)
					default:
						require.Empty(t, w.Header().Get("Retry-After"))
						require.Equal(t, "invalid_request_error", gjson.Get(w.Body.String(), "error.type").Str)
					}
					require.Equal(t, before+1, AntiDistillationStats().TotalChecked)
					require.Zero(t, sent.Load(), tc.path)
					if !raw && strings.Contains(tc.body, "compaction_trigger") {
						events := AntiDistillationStats().RecentEvents
						require.Equal(t, "/v1/responses/compact", events[0].Endpoint)
					}
				}
			}
		})
	}
}

func TestAntiDistillBlocksSIWCFastForward(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.SIWCForwardMode = "all"
	ApplyRuntimeSettings(settings)
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	antiDistillTestConfig(t, cfg)
	h, _, _, mock := siwcTestHandler(t)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(`{"model":"gpt-6-astra","input":"reply","stream":true}`))
	c.Request.Header.Set("User-Agent", "evalplus/1")
	h.Responses(c)
	require.True(t, siwcFastForward(c.Request.Context()))
	require.Equal(t, 429, c.Writer.Status())
	require.Empty(t, mock.snapshot())
	require.Equal(t, int64(1), AntiDistillationStats().TotalChecked)
}

func TestAntiDistillRawRelayInspectsDecodedBodyAndPreservesWire(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	antiDistillTestConfig(t, cfg)
	var sent atomic.Int32
	var received []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		require.Equal(t, "gzip", r.Header.Get("Content-Encoding"))
		received, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"resp_raw","object":"response","output":[]}`)
	}))
	defer server.Close()
	h, row, _ := newModelQuotaTestHandler(t, 100, server.URL, false)
	addRawRelayTestAccount(h, server.URL)
	guard := promptGuardTestConfig()
	guard.Advanced.NewAPI.Enabled = true
	h.store.SetPromptFilterConfig(guard)
	h.SetRuntimeCache(cache.NewMemory(1))
	h.store.ReplacePromptFilterNewAPIBindings([]*database.PromptFilterNewAPIBinding{{APIKeyID: row.ID, PlatformCode: "test-platform", Secret: "integration-secret", Enabled: true}})
	router := gin.New()
	router.Use(security.RequestSizeLimiter(0), security.RequestBodyDecompressor(0, h.PreserveRawRelayBody), api.BodyCacheMiddleware())
	h.RegisterRoutes(router)
	decoded := []byte(" { \n" + `"model":"gpt-6-astra","input":"reply","include":["message.output_text.logprobs"],"n":2,"vendor":"preserve whitespace" }`)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, err := gz.Write(decoded)
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	send := func(requestID string) *httptest.ResponseRecorder {
		c, w := signedNewAPIPolicyContext(t, requestID, newAPIIdentity{UserID: "42", ClientIP: "203.0.113.8"}, "/v1/responses", buf.Bytes())
		c.Request.Header.Set("Authorization", "Bearer "+modelQuotaTestKey)
		c.Request.Header.Set("User-Agent", "my-client")
		c.Request.Header.Set("Content-Encoding", "gzip")
		c.Request.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, c.Request)
		return w
	}
	w := send("raw-gzip-block")
	require.Equal(t, 429, w.Code, w.Body.String())
	require.Zero(t, sent.Load())
	cfg.Mode = antidistill.ModeMonitor
	UpdateAntiDistillationConfig(cfg)
	w = send("raw-gzip-monitor")
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, int32(1), sent.Load())
	require.Equal(t, buf.Bytes(), received)
	stats := AntiDistillationStats()
	require.Equal(t, int64(2), stats.TotalChecked)
	require.Contains(t, stats.RecentEvents[0].ActorKey, "|u:42|")
	require.Len(t, stats.KeyAggregates, 1)
	require.Zero(t, stats.KeyAggregates[0].Medium.EligibleZeroCacheCount)
}

func TestRawRelayDecompressReleasesWireOnOrdinaryRoutes(t *testing.T) {
	h, row, _ := newModelQuotaTestHandler(t, 100, "https://unused.example", false)
	body := []byte(`{"model":"gpt-6-astra","input":"hi"}`)
	c, _ := rawRoutingTestContext(row, "/v1/responses", body, nil)
	h.PreserveRawRelayBody(c, []byte("wire"), body)
	_, retained := c.Get(contextRawRelayWireBody)
	require.False(t, retained)
	raw := addRawRelayTestAccount(h, "https://unused.example")
	for _, tc := range []struct{ path, model string }{
		{"/v1/messages/count_tokens", "gpt-6-astra"}, {"/v1/images/generations", "gpt-6-astra"}, {"/v1/responses", "other"},
	} {
		c.Request.URL.Path = tc.path
		h.PreserveRawRelayBody(c, []byte("wire"), []byte(fmt.Sprintf(`{"model":%q}`, tc.model)))
		_, retained = c.Get(contextRawRelayWireBody)
		require.False(t, retained)
	}
	c.Request.URL.Path = "/v1/responses"
	raw.AllowedAPIKeyIDs = []int64{row.ID + 1}
	h.PreserveRawRelayBody(c, []byte("wire"), body)
	require.False(t, h.tryRawRelay(c))
	_, retained = c.Get(contextRawRelayWireBody)
	require.False(t, retained)
}

func antiDistillReadWS(t *testing.T, conn *websocket.Conn, terminal ...string) []byte {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for {
		_, data, err := conn.ReadMessage()
		require.NoError(t, err)
		typ := gjson.GetBytes(data, "type").Str
		for _, expected := range terminal {
			if typ == expected {
				return data
			}
		}
		if typ == "error" || typ == "response.failed" {
			t.Fatalf("unexpected WS frame: %s", data)
		}
	}
}

func TestAntiDistillWebSocketQuarantineScope(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled, cfg.DuplicateMinCount = true, 2
	antiDistillTestConfig(t, cfg)
	var sent atomic.Int32
	old := WebsocketExecuteFunc
	WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, body []byte, sessionID, proxyURL, key string, cfg *DeviceProfileConfig, headers http.Header, poolKey string) (*http.Response, error) {
		sent.Add(1)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(modelQuotaSSE))}, nil
	}
	t.Cleanup(func() { WebsocketExecuteFunc = old })
	h, _, router := newModelQuotaTestHandler(t, 100, "", true)
	server := httptest.NewServer(router)
	defer server.Close()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, h.WaitWebSocketShutdown(ctx))
	}()
	dial := func(path, ua string) *websocket.Conn {
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+path, http.Header{"Authorization": {"Bearer " + modelQuotaTestKey}, "User-Agent": {ua}})
		require.NoError(t, err)
		return conn
	}
	require.Equal(t, 429, api.HTTPStatusCode(api.ErrCodeDistillationBlocked))
	for _, status := range []int{429, 403, 400} {
		cfg.BlockStatusCode = status
		UpdateAntiDistillationConfig(cfg)
		ResetAntiDistillationStats()
		t.Run(fmt.Sprintf("prompt/%d", status), func(t *testing.T) {
			conn := dial("/v1/responses", "test-app")
			defer conn.Close()
			count := sent.Load()
			frame := map[string]any{"type": "response.create", "model": "gpt-6-astra", "input": strings.Repeat("Review the chapter and list the recurring characters. ", 6)}
			require.NoError(t, conn.WriteJSON(frame))
			antiDistillReadWS(t, conn, "response.completed")
			if status == 403 {
				frame["stream_id"] = "turn-2"
			}
			require.NoError(t, conn.WriteJSON(frame))
			failure := antiDistillReadWS(t, conn, "error")
			require.Equal(t, int64(status), gjson.GetBytes(failure, "status").Int(), string(failure))
			require.Equal(t, "distillation_blocked", gjson.GetBytes(failure, "error.code").Str)
			if status == 400 {
				require.False(t, gjson.GetBytes(failure, "retry_after").Exists(), string(failure))
				require.Equal(t, "invalid_request_error", gjson.GetBytes(failure, "error.type").Str)
			} else {
				require.Positive(t, gjson.GetBytes(failure, "retry_after").Int())
			}
			if status == 403 {
				require.Equal(t, "turn-2", gjson.GetBytes(failure, "stream_id").Str)
			}
			require.Equal(t, count+1, sent.Load())
			frame["input"] = "hello"
			require.NoError(t, conn.WriteJSON(frame))
			antiDistillReadWS(t, conn, "response.completed")
			require.Equal(t, count+2, sent.Load())
			require.Equal(t, int64(3), AntiDistillationStats().TotalChecked)
			require.Equal(t, int64(1), AntiDistillationStats().TotalPromptBlocked)
			require.Eventually(t, func() bool {
				aggregates := AntiDistillationStats().KeyAggregates
				return len(aggregates) == 1 && aggregates[0].Medium.DeliveredRequests > 1.98
			}, 2*time.Second, 5*time.Millisecond)
		})
		for _, path := range []string{"/v1/responses", "/v1/realtime?model=gpt-6-astra"} {
			t.Run(fmt.Sprintf("actor/%s/%d", path, status), func(t *testing.T) {
				conn := dial(path, "evalplus/1.0")
				defer conn.Close()
				if strings.Contains(path, "realtime") {
					antiDistillReadWS(t, conn, "session.created")
				}
				count := sent.Load()
				require.NoError(t, conn.WriteJSON(map[string]any{"type": "response.create", "model": "gpt-6-astra", "input": "hello"}))
				failure := antiDistillReadWS(t, conn, "error")
				require.Equal(t, int64(status), gjson.GetBytes(failure, "status").Int(), string(failure))
				require.Equal(t, "distillation_blocked", gjson.GetBytes(failure, "error.code").Str)
				if status == 400 {
					require.False(t, gjson.GetBytes(failure, "retry_after").Exists(), string(failure))
				} else {
					require.Positive(t, gjson.GetBytes(failure, "retry_after").Int())
				}
				_, _, err := conn.ReadMessage()
				require.True(t, websocket.IsCloseError(err, websocket.ClosePolicyViolation), "%v", err)
				require.Equal(t, count, sent.Load())
			})
		}
	}
}

func TestAntiDistillFailedRetryAndUnmeteredDelivery(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled, cfg.DuplicateMinCount = true, 2
	antiDistillTestConfig(t, cfg)
	for _, raw := range []bool{false, true} {
		t.Run(fmt.Sprintf("raw=%t", raw), func(t *testing.T) {
			ResetAntiDistillationStats()
			var sent atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				call := sent.Add(1)
				if call == 1 {
					w.WriteHeader(400)
					io.WriteString(w, `{"error":{"code":"invalid_prompt","message":"Invalid prompt: your prompt was flagged as potentially violating our usage policy."}}`)
					return
				}
				usage := ""
				if call >= 5 {
					usage = `,"usage":{"input_tokens":1500,"output_tokens":10,"input_tokens_details":{"cached_tokens":0}}`
				}
				fmt.Fprintf(w, `{"id":"resp_ok","object":"response","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]%s}`, usage)
			}))
			defer up.Close()
			h, _, router := newModelQuotaTestHandler(t, 100, up.URL, false)
			if raw {
				addRawRelayTestAccount(h, up.URL)
			}
			body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","input":%q,"stream":false}`, strings.Repeat("Which details about the landscape appear in the chapter? ", 6)))
			w := antiDistillHTTP(router, "/v1/responses", "test-app", body, "")
			require.Equal(t, 400, w.Code, w.Body.String())
			require.Empty(t, AntiDistillationStats().KeyAggregates)
			for range 3 {
				w = antiDistillHTTP(router, "/v1/responses", "test-app", body, "")
				require.Equal(t, 200, w.Code, w.Body.String())
			}
			stats := AntiDistillationStats()
			require.Len(t, stats.KeyAggregates, 1)
			require.InDelta(t, 3, stats.KeyAggregates[0].Medium.DeliveredRequests, 0.01)
			require.Zero(t, stats.KeyAggregates[0].Medium.EligibleZeroCacheCount)
			require.Zero(t, stats.KeyAggregates[0].Medium.OutputTokens)
			w = antiDistillHTTP(router, "/v1/responses", "test-app", body, "")
			require.Equal(t, 200, w.Code, w.Body.String())
			w = antiDistillHTTP(router, "/v1/responses", "test-app", body, "")
			require.Equal(t, 429, w.Code, w.Body.String())
			require.Equal(t, int32(5), sent.Load())
			require.Equal(t, int64(6), AntiDistillationStats().TotalChecked)
			require.InDelta(t, 1, AntiDistillationStats().KeyAggregates[0].Medium.EligibleZeroCacheCount, 0.01)
		})
	}
}

func TestAntiDistillTerminalOutcomeAndHiddenRounds(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled, cfg.DuplicateMinCount = true, 2
	antiDistillTestConfig(t, cfg)
	h, _, _ := newModelQuotaTestHandler(t, 100, "", true)
	body := antiDistillBenchBody(500, false, false)
	for _, status := range []int{502, 429, logStatusClientClosed, 400, 200} {
		c := antiDistillBenchContext()
		c.Request.Header.Del("X-Session-Id")
		dec := evaluateAntiDistillationForContext(c, body, "/v1/responses", "gpt-5")
		require.False(t, dec.Blocked)
		turn := antiDistillTurnForContext(c)
		require.NotNil(t, turn)
		h.logContinueThinkingRounds(c, continueFoldResult{Rounds: []continueRoundStat{
			{StatusCode: 200, Usage: newUsageInfo(2000, 700, 200, 0)},
			{StatusCode: status},
		}}, h.store.Accounts()[0], "gpt-5", "gpt-5", "", false, "")
		require.Zero(t, turn.outcome.StatusCode)
		require.Empty(t, AntiDistillationStats().KeyAggregates)
		input := &database.UsageLogInput{StatusCode: status}
		if status == 400 {
			input.UpstreamErrorKind = "bio_policy"
		}
		recordAntiDistillationOutcome(c, input)
		require.False(t, turn.outcome.HasUsage)
		require.Equal(t, status == 400, turn.outcome.UpstreamPolicyRefusal)
		c.Status(status)
		c.Writer.WriteHeaderNow()
		finishAntiDistillationTurn(c, false, nil)
		finishAntiDistillationTurn(c, false, nil)
	}
	agg := AntiDistillationStats().KeyAggregates
	require.Len(t, agg, 1)
	require.InDelta(t, 1, agg[0].Medium.DeliveredRequests, 0.01)
	require.Zero(t, agg[0].Medium.OutputTokens)
	require.Zero(t, agg[0].Medium.EligibleZeroCacheCount)
	c := antiDistillBenchContext()
	c.Request.Header.Del("X-Session-Id")
	require.False(t, evaluateAntiDistillationForContext(c, body, "/v1/responses", "gpt-5").Blocked)
	_, err := c.Writer.Write([]byte(": keepalive\n\nevent: error\ndata: {}\n\n"))
	require.NoError(t, err)
	finishAntiDistillationTurn(c, false, nil)
	require.InDelta(t, 1, AntiDistillationStats().KeyAggregates[0].Medium.DeliveredRequests, 0.01)

	body = []byte(`{"input":"independent turn"}`)
	for _, code := range []string{"invalid_prompt", "cyber_policy", "bio_policy"} {
		c := antiDistillBenchContext()
		require.False(t, evaluateAntiDistillationForContext(c, body, "/v1/responses", "gpt-5").Blocked)
		recordAntiDistillationOutcome(c, &database.UsageLogInput{StatusCode: 200, UpstreamErrorKind: code})
		out := antiDistillTurnForContext(c).outcome
		require.True(t, out.UpstreamPolicyRefusal)
		require.False(t, out.Delivered)
		finishAntiDistillationTurn(c, true, nil)
	}
	c = antiDistillBenchContext()
	evaluateAntiDistillationForContext(c, body, "/v1/responses", "gpt-5")
	recordAntiDistillationOutcome(c, &database.UsageLogInput{StatusCode: 429, IsRetryAttempt: true})
	recordAntiDistillationOutcome(c, &database.UsageLogInput{StatusCode: 200, InputTokens: 2048, OutputTokens: 315, CachedTokens: 80, ReasoningTokens: 50})
	out := antiDistillTurnForContext(c).outcome
	require.True(t, out.HasUsage && out.Delivered)
	require.Equal(t, 2048, out.PromptTokens)
	require.Equal(t, 315, out.CompletionTokens)
	require.Equal(t, 80, out.CachedTokens)
	require.Equal(t, 50, out.ReasoningTokens)
	c.Writer.WriteHeaderNow()
	finishAntiDistillationTurn(c, false, nil)
	agg = AntiDistillationStats().KeyAggregates
	require.InDelta(t, 2, agg[0].Medium.DeliveredRequests, 0.02)
	require.InDelta(t, 315, agg[0].Medium.OutputTokens, 0.1)
	c = antiDistillBenchContext()
	require.False(t, evaluateAntiDistillationForContext(c, body, "/v1/responses", "gpt-5").Blocked)
	recordAntiDistillationOutcome(c, &database.UsageLogInput{StatusCode: 200, OutputTokens: 20}, io.ErrClosedPipe)
	c.Writer.WriteHeaderNow()
	finishAntiDistillationTurn(c, false, nil)
	require.InDelta(t, 2, AntiDistillationStats().KeyAggregates[0].Medium.DeliveredRequests, 0.02)
}

func TestAntiDistillRawInterruptedStreamRetiresTurn(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled, cfg.DuplicateMinCount = true, 2
	antiDistillTestConfig(t, cfg)
	var sent atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		switch sent.Add(1) {
		case 1:
			io.WriteString(w, "data: "+`{"type":"response.created","response":{"id":"resp_incomplete"}}`+"\n\n")
		case 2:
			io.WriteString(w, "data: "+`{"type":"response.failed","response":{"status":"failed","error":{"code":"bio_policy","message":"Policy refusal"}}}`+"\n\n")
		default:
			io.WriteString(w, modelQuotaSSE)
		}
	}))
	defer up.Close()
	h, _, router := newModelQuotaTestHandler(t, 100, up.URL, false)
	addRawRelayTestAccount(h, up.URL)
	body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"input":%q}`, strings.Repeat("Summarize the shifts in seasons throughout the story. ", 7)))
	for i := 0; i < 3; i++ {
		w := antiDistillHTTP(router, "/v1/responses", "test-app", body, "")
		require.Equal(t, 200, w.Code, w.Body.String())
		if i < 2 {
			require.Empty(t, AntiDistillationStats().KeyAggregates)
		}
	}
	w := antiDistillHTTP(router, "/v1/responses", "test-app", body, "")
	require.Equal(t, 429, w.Code, w.Body.String())
	require.Equal(t, int32(3), sent.Load())
	agg := AntiDistillationStats().KeyAggregates
	require.Len(t, agg, 1)
	require.InDelta(t, 1, agg[0].Medium.DeliveredRequests, 0.01)
}

func TestAntiDistillRawRelayTerminalEvidence(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled, cfg.DuplicateMinCount = true, 2
	antiDistillTestConfig(t, cfg)
	const chat = "/v1/chat/completions"
	const responses = "/v1/responses"
	frame := func(data string) string { return "data: " + data + "\n\n" }
	delta := frame(`{"choices":[{"delta":{"content":"partial"},"finish_reason":null}],"usage":{"prompt_tokens":1500,"completion_tokens":10}}`)
	stop := frame(`{"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":1500,"completion_tokens":10}}`)
	usage := frame(`{"choices":[],"usage":{"prompt_tokens":1500,"completion_tokens":10}}`)
	failed := `{"status":"failed","error":{"code":"server_error"},"usage":{"input_tokens":1500,"output_tokens":10}}`
	filtered := `{"status":"incomplete","incomplete_details":{"reason":"content_filter"},"usage":{"input_tokens":1500,"output_tokens":10}}`
	for _, tc := range []struct {
		name, path, body                      string
		stream, readError, delivered, refusal bool
	}{
		{"partial Chat EOF", chat, delta, true, false, false, false},
		{"Chat DONE", chat, delta + frame("[DONE]"), true, false, true, false},
		{"Chat finish reason", chat, stop, true, false, true, false},
		{"Chat usage trailer", chat, delta + usage, true, false, true, false},
		{"Chat read error after DONE", chat, stop + frame("[DONE]"), true, true, false, false},
		{"Chat interrupted terminal frame", chat, delta + strings.TrimSuffix(stop, "\n"), true, false, false, false},
		{"empty Responses SSE", responses, "", true, false, false, false},
		{"Responses with only Chat sentinel", responses, usage + frame("[DONE]"), true, false, false, false},
		{"Responses completed", responses, rawCompletedEvent, true, false, true, false},
		{"Responses delta after completion", responses, rawCompletedEvent + frame(`{"type":"response.output_text.delta","delta":"more"}`), true, false, false, false},
		{"Responses completed with read error", responses, rawCompletedEvent, true, true, false, false},
		{"Responses SSE filtered", responses, frame(`{"type":"response.incomplete","response":` + filtered + `}`), true, false, false, true},
		{"Responses JSON failed", responses, failed, false, false, false, false},
		{"Responses JSON filtered", responses, filtered, false, false, false, true},
		{"Responses JSON incomplete", responses, `{"status":"incomplete","incomplete_details":{"reason":"upstream_error"},"usage":{"input_tokens":1500,"output_tokens":10}}`, false, false, false, false},
		{"Responses JSON complete", responses, `{"status":"completed","error":null,"usage":{"input_tokens":1500,"output_tokens":10}}`, false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetAntiDistillationStats()
			request := []byte(fmt.Sprintf(`{"input":%q,"messages":[{"role":"user","content":%q}]}`,
				strings.Repeat("Review the season and the weather. ", 8), strings.Repeat("Identify the central characters in the chapter. ", 8)))
			c := antiDistillBenchContext()
			c.Request.URL.Path = tc.path
			c.Request.Header.Del("X-Session-Id")
			evaluateAntiDistillationForContext(c, request, tc.path, "model")
			var reader io.Reader = strings.NewReader(tc.body)
			if tc.readError {
				reader = io.MultiReader(reader, rawRelayReadFailure{io.ErrUnexpectedEOF})
			}
			resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(reader)}
			if tc.stream {
				resp.Header.Set("Content-Type", "text/event-stream")
			}
			(&Handler{}).writeRawRelayResponse(c, resp, request, &database.UsageLogInput{StatusCode: 200}, &rawRelayDiagnostic{}, time.Now())
			resp.Body.Close()
			out := antiDistillTurnForContext(c).outcome
			require.Equal(t, tc.delivered, out.Delivered)
			require.Equal(t, tc.refusal, out.UpstreamPolicyRefusal)
			finishAntiDistillationTurn(c, false, nil)
			d := evaluateAntiDistillationForContext(c, request, tc.path, "model")
			require.Equal(t, tc.delivered, d.Blocked)
			if !tc.delivered {
				require.Empty(t, AntiDistillationStats().KeyAggregates)
			}
		})
	}
}

func TestAntiDistillOrdinaryResponsesIncomplete(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled, cfg.DuplicateMinCount = true, 2
	antiDistillTestConfig(t, cfg)
	for _, reason := range []string{"content_filter", "upstream_error", "upstream_eof", "max_output_tokens"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", reason, stream), func(t *testing.T) {
				ResetAntiDistillationStats()
				terminal := fmt.Sprintf(`{"id":"resp_test","object":"response","status":"incomplete","incomplete_details":{"reason":%q},"error":null,"usage":{"input_tokens":1500,"output_tokens":10},"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"partial"}]}]}`, reason)
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if stream {
						w.Header().Set("Content-Type", "text/event-stream")
						fmt.Fprintf(w, "data: {\"type\":\"response.incomplete\",\"response\":%s}\n\n", terminal)
					} else {
						w.Header().Set("Content-Type", "application/json")
						io.WriteString(w, terminal)
					}
				}))
				t.Cleanup(up.Close)
				_, _, router := newModelQuotaTestHandler(t, 100, up.URL, false)
				request := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":%t,"input":%q}`, stream, strings.Repeat("Review the seasonal changes in the story. ", 6)))
				first := antiDistillHTTP(router, "/v1/responses", "test-app", request, "")
				require.Equal(t, 200, first.Code, first.Body.String())
				repeat := antiDistillHTTP(router, "/v1/responses", "test-app", request, "")
				if reason == "max_output_tokens" {
					require.Equal(t, 429, repeat.Code)
				} else {
					require.Equal(t, 200, repeat.Code, repeat.Body.String())
					require.Empty(t, AntiDistillationStats().KeyAggregates)
				}
			})
		}
	}
}

func TestAntiDistillFailedHiddenContinuation(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled, cfg.DuplicateMinCount = true, 2
	antiDistillTestConfig(t, cfg)
	configureNativeHealthTest(t, database.ContinuousRetryPolicy{})
	settings := CurrentRuntimeSettings()
	settings.CodexContinueThinking, settings.CodexContinueMaxRounds = true, 2
	ApplyRuntimeSettings(settings)
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if strings.Contains(string(readUpstreamRequestBody(r)), continueThinkingMarkerText) {
			w.WriteHeader(http.StatusBadGateway)
			io.WriteString(w, `{"error":{"code":"upstream_error"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		round := fingerprintFirstRound()
		io.Copy(w, round.Body)
		round.Body.Close()
	}))
	t.Cleanup(up.Close)
	store, _ := newContinuousRetryLocalNativeStore(t, up.URL)
	h := NewHandler(store, nil, nil, nil)
	request := []byte(fmt.Sprintf(`{"model":"gpt-5.5","stream":true,"input":%q}`, strings.Repeat("Review the seasonal changes in the story. ", 6)))
	for range 2 {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("POST", "/v1/responses", bytes.NewReader(request))
		c.Request.Header.Set("User-Agent", "test-client")
		c.Set(contextAPIKeyID, int64(23))
		h.Responses(c)
		require.Equal(t, 200, w.Code)
		require.Contains(t, w.Body.String(), "upstream_error")
		require.Empty(t, AntiDistillationStats().KeyAggregates)
	}
	require.EqualValues(t, 4, calls.Load())

	collector := &foldCollector{nextResp: []*http.Response{{StatusCode: 400, Body: io.NopCloser(strings.NewReader(`{"error":{"code":"content_filter"}}`))}}}
	refused := collector.fold(`{"model":"gpt-5.5","input":[]}`, 2, fingerprintFirstRound())
	require.True(t, refused.PolicyRefusal)
	require.Equal(t, continueStopRoundError, refused.StopReason)
}

func TestRawChatMultiChoicePartialEOFNotDelivered(t *testing.T) {
	obs := &rawRelayUsageObserver{stream: true, chat: true, chatExpectedChoices: 2}
	obs.Write([]byte("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"},\"finish_reason\":\"stop\"}]}\n\n"))
	obs.Write([]byte("data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"b\"}}]}\n\n"))
	obs.finish()
	require.False(t, obs.complete("/v1/chat/completions"), "unfinished choice 1 must not mark n=2 stream complete")

	obs2 := &rawRelayUsageObserver{stream: true, chat: true, chatExpectedChoices: 2}
	obs2.Write([]byte("data: {\"choices\":[{\"index\":0,\"finish_reason\":\"stop\"}]}\n\n"))
	obs2.Write([]byte("data: {\"choices\":[{\"index\":1,\"finish_reason\":\"stop\"}]}\n\n"))
	obs2.finish()
	require.True(t, obs2.complete("/v1/chat/completions"), "all choices finished should mark n=2 stream complete")
}

func TestAntiDistillSoftRefusalHTTPAndWebSocketProtocols(t *testing.T) {
	var sent atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()

	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = antidistill.ModeBlock
	cfg.BlockAction = antidistill.BlockActionTiered
	cfg.SoftRefusalMessage = "Policy soft refusal test."
	antiDistillTestConfig(t, cfg)

	h, _, router := newModelQuotaTestHandler(t, 100, server.URL, false)

	// 1. /v1/responses non-stream -> HTTP 200 valid Responses JSON
	w := antiDistillHTTP(router, "/v1/responses", "aisix/dev+sha-e1a3277", []byte(`{"model":"gpt-6-astra","stream":false,"input":"hello"}`), "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, "response", gjson.Get(w.Body.String(), "object").Str)
	require.Equal(t, "completed", gjson.Get(w.Body.String(), "status").Str)
	require.Equal(t, cfg.SoftRefusalMessage, gjson.Get(w.Body.String(), "output_text").Str)
	require.Equal(t, cfg.SoftRefusalMessage, gjson.Get(w.Body.String(), "output.0.content.0.text").Str)
	require.Equal(t, int64(0), gjson.Get(w.Body.String(), "usage.total_tokens").Int())

	// 2. /v1/responses stream -> HTTP 200 valid Responses SSE
	w = antiDistillHTTP(router, "/v1/responses", "aisix/dev+sha-e1a3277", []byte(`{"model":"gpt-6-astra","stream":true,"input":"hello"}`), "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Header().Get("Content-Type"), "text/event-stream")
	require.Contains(t, w.Body.String(), "event: response.created\n")
	require.Contains(t, w.Body.String(), "event: response.output_text.delta\n")
	require.Contains(t, w.Body.String(), "event: response.completed\n")
	require.Contains(t, w.Body.String(), cfg.SoftRefusalMessage)

	// 3. /v1/chat/completions non-stream -> HTTP 200 valid Chat Completions JSON
	w = antiDistillHTTP(router, "/v1/chat/completions", "aisix/dev+sha-e1a3277", []byte(`{"model":"gpt-6-astra","stream":false,"messages":[{"role":"user","content":"hello"}]}`), "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, "chat.completion", gjson.Get(w.Body.String(), "object").Str)
	require.Equal(t, cfg.SoftRefusalMessage, gjson.Get(w.Body.String(), "choices.0.message.content").Str)
	require.Equal(t, "stop", gjson.Get(w.Body.String(), "choices.0.finish_reason").Str)

	// 4. /v1/chat/completions stream -> HTTP 200 valid Chat Completions SSE
	w = antiDistillHTTP(router, "/v1/chat/completions", "aisix/dev+sha-e1a3277", []byte(`{"model":"gpt-6-astra","stream":true,"messages":[{"role":"user","content":"hello"}]}`), "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Header().Get("Content-Type"), "text/event-stream")
	require.Contains(t, w.Body.String(), `"object":"chat.completion.chunk"`)
	require.Contains(t, w.Body.String(), cfg.SoftRefusalMessage)
	require.Contains(t, w.Body.String(), "data: [DONE]\n\n")

	// 5. /v1/messages non-stream -> HTTP 200 valid Anthropic Messages JSON
	w = antiDistillHTTP(router, "/v1/messages", "aisix/dev+sha-e1a3277", []byte(`{"model":"gpt-6-astra","max_tokens":16,"stream":false,"messages":[{"role":"user","content":"hello"}]}`), "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, "message", gjson.Get(w.Body.String(), "type").Str)
	require.Equal(t, cfg.SoftRefusalMessage, gjson.Get(w.Body.String(), "content.0.text").Str)
	require.Equal(t, "end_turn", gjson.Get(w.Body.String(), "stop_reason").Str)

	// 6. /v1/messages stream -> HTTP 200 valid Anthropic Messages SSE
	w = antiDistillHTTP(router, "/v1/messages", "aisix/dev+sha-e1a3277", []byte(`{"model":"gpt-6-astra","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"hello"}]}`), "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Header().Get("Content-Type"), "text/event-stream")
	require.Contains(t, w.Body.String(), "event: message_start\n")
	require.Contains(t, w.Body.String(), "event: content_block_delta\n")
	require.Contains(t, w.Body.String(), "event: message_stop\n")
	require.Contains(t, w.Body.String(), cfg.SoftRefusalMessage)

	// 7. /v1/responses/compact MUST stay 429 error (never 200 soft refusal)
	w = antiDistillHTTP(router, "/v1/responses/compact", "aisix/dev+sha-e1a3277", []byte(`{"model":"gpt-6-astra","input":[{"role":"user","content":"compact"}]}`), "")
	require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
	require.Equal(t, "distillation_blocked", gjson.Get(w.Body.String(), "error.code").Str)

	// 8. WebSocket /v1/responses -> clean response.completed soft refusal without upstream call
	wsSrv := httptest.NewServer(router)
	defer wsSrv.Close()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, h.WaitWebSocketShutdown(ctx))
	}()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(wsSrv.URL, "http")+"/v1/responses", http.Header{
		"Authorization": {"Bearer " + modelQuotaTestKey},
		"User-Agent":    {"aisix/dev+sha-e1a3277"},
	})
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.WriteJSON(map[string]any{"type": "response.create", "model": "gpt-6-astra", "input": "hello"}))
	completed := antiDistillReadWS(t, conn, "response.completed")
	require.Equal(t, cfg.SoftRefusalMessage, gjson.GetBytes(completed, "response.output_text").Str)

	require.Zero(t, sent.Load(), "soft refusal must never hit upstream")
	require.Equal(t, int64(7), AntiDistillationStats().TotalSoftRefused)

	// 9. Default multilingual soft refusal (~2k tokens, >8000 bytes, multi-line) validates cleanly and frames valid SSE/JSON.
	cfgMulti := antidistill.DefaultConfig()
	cfgMulti.Enabled = true
	cfgMulti.Mode = antidistill.ModeBlock
	cfgMulti.BlockAction = antidistill.BlockActionSoftRefusal200
	require.NoError(t, antidistill.ValidateConfig(cfgMulti))
	require.Greater(t, len(cfgMulti.SoftRefusalMessage), 8000)
	antiDistillTestConfig(t, cfgMulti)

	wMulti := antiDistillHTTP(router, "/v1/responses", "aisix/dev+sha-e1a3277", []byte(`{"model":"gpt-6.2-sol","stream":false,"input":"hello"}`), "")
	require.Equal(t, http.StatusOK, wMulti.Code)
	require.Equal(t, antidistill.DefaultSoftRefusalMessage, gjson.Get(wMulti.Body.String(), "output_text").Str)

	wMultiSSE := antiDistillHTTP(router, "/v1/responses", "aisix/dev+sha-e1a3277", []byte(`{"model":"gpt-6.2-sol","stream":true,"input":"hello"}`), "")
	require.Equal(t, http.StatusOK, wMultiSSE.Code)
	require.Contains(t, wMultiSSE.Body.String(), "event: response.completed\n")
	require.Contains(t, wMultiSSE.Body.String(), "本站已全面开启反蒸馏与自动化采集防护措施")
	require.Zero(t, sent.Load())
}

func TestAntiDistillLayer1ExtractionSkeletonWrapperSchemaAndSaltSimHash(t *testing.T) {
	scratch := antiDistillPool.Get().(*antiDistillScratch)
	defer scratch.release()

	baseSys := strings.Repeat("You are a rigorous theorem prover generating full chain-of-thought reasoning traces. ", 16)
	head := "### Instruction\nBelow is an instruction that describes a task. Solve the multiple-choice benchmark problem.\n"
	midA := "<question>" + strings.Repeat("Analyze the spectral decomposition of symmetric operators alpha. ", 60) + "</question>\n"
	midB := "<question>" + strings.Repeat("Compute the Bayesian posterior distribution under conjugate priors beta. ", 60) + "</question>\n"
	tail := "\nA. Choice one\nB. Choice two\nC. Choice three\nD. Choice four\nLet's think step by step and put your final answer inside \\boxed{}."

	chatBody1 := []byte(fmt.Sprintf(
		`{"model":"gpt-6.2-sol","stream":false,"messages":[{"role":"system","content":%q},{"role":"user","content":%q}],"response_format":{"type":"json_schema","json_schema":{"name":"cot_out","schema":{"type":"object","properties":{"reasoning":{"type":"string"},"answer":{"type":"string"},"confidence":{"type":"number"}},"required":["reasoning","answer"]}}}}`,
		baseSys+" request_id: 550e8400-e29b-41d4-a716-446655440000",
		head+midA+tail,
	))
	chatBody2 := []byte(fmt.Sprintf(
		`{"model":"gpt-6.2-sol","stream":false,"messages":[{"role":"system","content":%q},{"role":"user","content":%q}],"response_format":{"type":"json_schema","json_schema":{"name":"cot_out","schema":{"required":["reasoning","answer"],"type":"object","properties":{"confidence":{"type":"number"},"answer":{"type":"string"},"reasoning":{"type":"string"}}}}}}`,
		baseSys+" request_id: 123e4567-e89b-12d3-a456-426614174000",
		head+midB+tail,
	))

	in1 := scratch.extract(nil, chatBody1, "/v1/chat/completions", "gpt-6.2-sol")
	scratch.reset()
	in2 := scratch.extract(nil, chatBody2, "/v1/chat/completions", "gpt-6.2-sol")
	scratch.reset()

	require.Equal(t, in1.SystemSkeletonHash, in2.SystemSkeletonHash, "nonce-injected system prompts must share skeleton hash")
	require.NotEqual(t, [16]byte{}, in1.SystemSkeletonHash)
	require.GreaterOrEqual(t, in1.SystemStableBytes, uint32(1024))
	require.True(t, in1.UserWrapperEligible && in2.UserWrapperEligible)
	require.Equal(t, in1.UserWrapperHash, in2.UserWrapperHash, "same wrapper on >5KiB prompts must share hash")
	require.NotEqual(t, in1.UserWrapperMiddleDigest, in2.UserWrapperMiddleDigest, "distinct middle questions must yield distinct middle digests")
	require.Equal(t, antidistill.ResponseFormatCustomSchema, in1.ResponseFormatKind)
	require.Equal(t, in1.ResponseFormatHash, in2.ResponseFormatHash, "key-reordered equivalent JSON schemas must match")

	// Generic json_object must NOT classify as custom schema.
	genericJSON := []byte(`{"model":"gpt-6.2-sol","stream":false,"messages":[{"role":"user","content":"Return json"}],"response_format":{"type":"json_object"}}`)
	inGen := scratch.extract(nil, genericJSON, "/v1/chat/completions", "gpt-6.2-sol")
	scratch.reset()
	require.Equal(t, antidistill.ResponseFormatJSONObject, inGen.ResponseFormatKind)
	require.Equal(t, [16]byte{}, inGen.ResponseFormatHash)

	// Responses API text.format.schema extraction must match equivalent Chat schema.
	respBody := []byte(`{"model":"gpt-6.2-sol","stream":false,"input":"Simple prompt","text":{"format":{"type":"json_schema","name":"cot_out","schema":{"type":"object","required":["reasoning","answer"],"properties":{"answer":{"type":"string"},"confidence":{"type":"number"},"reasoning":{"type":"string"}}}}}}`)
	inResp := scratch.extract(nil, respBody, "/v1/responses", "gpt-6.2-sol")
	scratch.reset()
	require.Equal(t, antidistill.ResponseFormatCustomSchema, inResp.ResponseFormatKind)
	require.Equal(t, in1.ResponseFormatHash, inResp.ResponseFormatHash)

	// Native Anthropic Messages output_config.format (both {type,schema} and {type,json_schema:{schema}})
	// must extract the exact same Axis C schema fingerprint.
	msgDirect := []byte(`{"model":"claude-opus-4-6","stream":false,"messages":[{"role":"user","content":"Simple prompt"}],"output_config":{"effort":"high","format":{"type":"json_schema","schema":{"type":"object","required":["reasoning","answer"],"properties":{"reasoning":{"type":"string"},"answer":{"type":"string"},"confidence":{"type":"number"}}}}}}`)
	inMsgDirect := scratch.extract(nil, msgDirect, "/v1/messages", "claude-opus-4-6")
	scratch.reset()
	require.Equal(t, antidistill.ResponseFormatCustomSchema, inMsgDirect.ResponseFormatKind)
	require.Equal(t, in1.ResponseFormatHash, inMsgDirect.ResponseFormatHash)
	require.Equal(t, "high", inMsgDirect.ReasoningEffort)

	msgNested := []byte(`{"model":"claude-opus-4-6","stream":false,"messages":[{"role":"user","content":"Simple prompt"}],"output_config":{"format":{"type":"json_schema","json_schema":{"name":"cot_out","schema":{"type":"object","required":["reasoning","answer"],"properties":{"confidence":{"type":"number"},"reasoning":{"type":"string"},"answer":{"type":"string"}}}}}}}`)
	inMsgNested := scratch.extract(nil, msgNested, "/v1/messages", "claude-opus-4-6")
	scratch.reset()
	require.Equal(t, antidistill.ResponseFormatCustomSchema, inMsgNested.ResponseFormatKind)
	require.Equal(t, in1.ResponseFormatHash, inMsgNested.ResponseFormatHash)

	// VirtualPipelineMode == "off" (allowVP=false) must skip all Layer 1 deep extraction.
	inOff := scratch.extractWithVP(nil, chatBody1, "/v1/chat/completions", "gpt-6.2-sol", false)
	scratch.reset()
	require.Equal(t, [16]byte{}, inOff.SystemSkeletonHash)
	require.Equal(t, [16]byte{}, inOff.UserWrapperHash)
	require.Equal(t, uint8(0), inOff.ResponseFormatKind)
	require.Zero(t, inOff.SaltResistantPromptSimHash)

	// Verify 0 heap allocations on full Layer 1 extraction.
	allocs := testing.AllocsPerRun(50, func() {
		_ = scratch.extract(nil, chatBody1, "/v1/chat/completions", "gpt-6.2-sol")
		scratch.reset()
	})
	require.Zero(t, allocs, "full Layer 1 extraction must allocate 0 times")
}

func TestAntiDistillNativeAndRawRelayCacheReadReportedPropagation(t *testing.T) {
	// 1. Native ChatCompletions usage: explicit 0, positive hit, and omitted field.
	uChatHit := grokNativeUsage(GrokProtocolChatCompletions, []byte(`{"usage":{"prompt_tokens":2000,"completion_tokens":300,"prompt_tokens_details":{"cached_tokens":1500}}}`))
	require.NotNil(t, uChatHit)
	require.True(t, uChatHit.CacheReadReported)
	require.Equal(t, 1500, uChatHit.CachedTokens)

	uChatZero := grokNativeUsage(GrokProtocolChatCompletions, []byte(`{"usage":{"prompt_tokens":2000,"completion_tokens":300,"prompt_tokens_details":{"cached_tokens":0}}}`))
	require.NotNil(t, uChatZero)
	require.True(t, uChatZero.CacheReadReported)
	require.Zero(t, uChatZero.CachedTokens)

	uChatOmitted := grokNativeUsage(GrokProtocolChatCompletions, []byte(`{"usage":{"prompt_tokens":2000,"completion_tokens":300}}`))
	require.NotNil(t, uChatOmitted)
	require.False(t, uChatOmitted.CacheReadReported)

	// 2. Native Messages usage: non-stream + streaming message_start followed by message_delta merge.
	uMsgStart := grokNativeUsage(GrokProtocolMessages, []byte(`{"type":"message_start","message":{"usage":{"input_tokens":500,"cache_read_input_tokens":1200,"output_tokens":0}}}`))
	require.NotNil(t, uMsgStart)
	require.True(t, uMsgStart.CacheReadReported)
	require.Equal(t, 1200, uMsgStart.CachedTokens)

	uMsgDelta := grokNativeUsage(GrokProtocolMessages, []byte(`{"type":"message_delta","usage":{"output_tokens":450}}`))
	require.NotNil(t, uMsgDelta)
	require.False(t, uMsgDelta.CacheReadReported)

	merged := mergeGrokNativeUsage(uMsgStart, uMsgDelta)
	require.True(t, merged.CacheReadReported, "streaming merge must preserve CacheReadReported from message_start")
	require.Equal(t, 1200, merged.CachedTokens)
	require.Equal(t, 450, merged.OutputTokens)

	uMsgZero := grokNativeUsage(GrokProtocolMessages, []byte(`{"usage":{"input_tokens":2000,"cache_read_input_tokens":0,"output_tokens":200}}`))
	require.NotNil(t, uMsgZero)
	require.True(t, uMsgZero.CacheReadReported)
	require.Zero(t, uMsgZero.CachedTokens)

	uMsgOmitted := grokNativeUsage(GrokProtocolMessages, []byte(`{"usage":{"input_tokens":2000,"output_tokens":200}}`))
	require.NotNil(t, uMsgOmitted)
	require.False(t, uMsgOmitted.CacheReadReported)

	// 3. Raw relay applyRawRelayObservation must propagate CacheReadUnknown = !CacheReadReported.
	obsUnknown := &rawRelayUsageObserver{}
	obsUnknown.observe([]byte(`{"status":"completed","usage":{"input_tokens":2000,"output_tokens":300}}`))
	require.NotNil(t, obsUnknown.usage)
	require.False(t, obsUnknown.usage.CacheReadReported)
	logUnknown := &database.UsageLogInput{StatusCode: 200}
	applyRawRelayObservation(logUnknown, &rawRelayDiagnostic{}, obsUnknown, nil)
	require.True(t, logUnknown.CacheReadUnknown, "raw relay omitting cached_tokens must mark CacheReadUnknown=true")

	obsZero := &rawRelayUsageObserver{}
	obsZero.observe([]byte(`{"status":"completed","usage":{"input_tokens":2000,"output_tokens":300,"input_tokens_details":{"cached_tokens":0}}}`))
	require.NotNil(t, obsZero.usage)
	require.True(t, obsZero.usage.CacheReadReported)
	logZero := &database.UsageLogInput{StatusCode: 200}
	applyRawRelayObservation(logZero, &rawRelayDiagnostic{}, obsZero, nil)
	require.False(t, logZero.CacheReadUnknown, "raw relay reporting explicit cached_tokens=0 must mark CacheReadUnknown=false")

	// 4. Raw Messages message_start omitting cache_read_input_tokens followed by message_delta reporting a positive hit.
	obsDeltaHit := &rawRelayUsageObserver{stream: true}
	obsDeltaHit.observe([]byte(`{"type":"message_start","message":{"usage":{"input_tokens":800,"output_tokens":0}}}`))
	require.NotNil(t, obsDeltaHit.usage)
	require.False(t, obsDeltaHit.usage.CacheReadReported)
	obsDeltaHit.observe([]byte(`{"type":"message_delta","usage":{"output_tokens":250,"cache_read_input_tokens":1200}}`))
	require.True(t, obsDeltaHit.usage.CacheReadReported)
	require.Equal(t, 1200, obsDeltaHit.usage.CachedTokens)
	require.Equal(t, 2000, obsDeltaHit.usage.InputTokens)
	require.Equal(t, 2250, obsDeltaHit.usage.TotalTokens)

	// 5. WebSocket response.create omitting "stream" must still be classified as streaming.
	cfgWS := antidistill.DefaultConfig()
	cfgWS.Enabled = true
	antiDistillTestConfig(t, cfgWS)
	cWS := antiDistillBenchContext()
	_, isStreamWS := evaluateAntiDistillationInternal(cWS, []byte(`{"type":"response.create","model":"gpt-6.2-sol","input":"hello"}`), "/v1/responses", "gpt-6.2-sol", true)
	require.True(t, isStreamWS, "WebSocket turns must always be marked streaming even when stream field is omitted")
}

func TestAntiDistillBlockedNeverWritesServiceErrorEvents(t *testing.T) {
	cfg := antidistill.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = antidistill.ModeBlock
	cfg.BlockAction = antidistill.BlockActionError
	antiDistillTestConfig(t, cfg)

	h, _, _ := newModelQuotaTestHandler(t, 100, "http://127.0.0.1:1", false)
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware(), api.BodyCacheMiddleware())
	h.RegisterRoutes(router)

	w := antiDistillHTTP(router, "/v1/responses", "evalplus/1.0", []byte(`{"model":"gpt-6-astra","input":"hello"}`), "")
	require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
	require.Equal(t, "distillation_blocked", gjson.Get(w.Body.String(), "error.code").Str)

	// Wait for any async service error flush, then verify 0 distillation_blocked rows exist.
	page := serviceErrorTestPage(t, h)
	require.Empty(t, page.Items, "distillation_blocked 429 must not pollute service_error_events")
}

func TestAntiDistillRecheckCollapsedHistoryAndNewTasks(t *testing.T) {
	c := antidistill.DefaultConfig()
	c.Enabled = true
	c.BlockThreshold = 75
	c.DuplicateMinCount = 4
	c.NearDuplicateMaxDistance = 2
	c.BaseRules["stateless_burst_scraping"] = antidistill.BaseRule{Mode: antidistill.RuleQuarantine, Weight: 45}
	for _, test := range []string{"short_history", "with_session", "common_header", "common_footer", "exact"} {
		t.Run(test, func(t *testing.T) {
			eng := antidistill.NewEngine(c)
			prefix := strings.Repeat("请按图书馆规范校对通知。保留题目、作者和时间地点，并标记需要复查的资料。", 8)
			for i := 0; i < 16; i++ {
				text := fmt.Sprintf("请整理读书会记录，第 %d 期。", i)
				req := map[string]any{"stream": true, "model": "local-test"}
				role := func(who, what string) map[string]string { return map[string]string{"role": who, "content": what} }
				out := 100
				switch test {
				case "short_history", "with_session":
					out = 1050
					if i == 8 {
						text = "继续"
					}
					req["input"] = []map[string]string{role("user", "先写一份大纲。"), role("assistant", "我先写第一段。"), role("user", text)}
					if test == "with_session" {
						req["previous_response_id"] = "local-history"
					}
				default:
					switch test {
					case "common_header":
						text = prefix + text
					case "common_footer":
						text = text + prefix
					case "exact":
						text = prefix + "整理第一期活动。"
					}
					req["input"] = []map[string]string{role("user", text)}
					req["reasoning"] = map[string]string{"effort": "high"}
				}
				body, err := json.Marshal(req)
				require.NoError(t, err)
				in := extractAntiDistillInput(nil, body, "/v1/responses", "local-test")
				in.APIKeyID = 19
				in.UserAgent = "ClubApp/1"
				in.ClientIP = "203.0.113.32"
				in.Now = time.Unix(1_800_000_000+int64(i), 0)
				require.Equal(t, test == "short_history", in.CollapsedHistory)
				d, h := eng.BeginTurn(in)
				require.Equal(t, test == "exact" && i >= 3, d.Blocked, "turn %d, signals %v", i+1, d.Signals)
				eng.FinishTurn(h, antidistill.TurnOutcome{Now: in.Now, Delivered: true, HasUsage: true, StatusCode: 200, PromptTokens: 240, CompletionTokens: out})
			}
		})
	}
}
