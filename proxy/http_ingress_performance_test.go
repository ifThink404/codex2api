package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func ingressBenchmarkBody(shape string) []byte {
	text := strings.Repeat("ordinary request text ", (4<<20)/22)
	input := []any{map[string]any{"role": "user", "content": text}}
	if shape != "long_opening" {
		if shape == "escaped_history" {
			text = strings.Repeat("if (a < b) { return \"文字\"; }\n", (4<<20)/32)
		}
		input = []any{
			map[string]any{"role": "user", "content": "Review the attached source."},
			map[string]any{"type": "function_call", "name": "read_file", "call_id": "call_1", "arguments": "{}"},
			map[string]any{"type": "function_call_output", "call_id": "call_1", "output": text},
			map[string]any{"role": "user", "content": "Continue."},
		}
	}
	body, _ := json.Marshal(map[string]any{"model": "gpt-6-astra", "stream": true, "input": input})
	return body
}

// Include ingress validation, session inference, scheduling, both body
// translations, the actual upstream HTTP executor and final SSE handling.
// Authentication is pre-resolved and the upstream returns in memory, so neither
// external auth/Redis/network latency nor model generation is measured here.
func BenchmarkHTTPResponsesIngress(b *testing.B) {
	identified := os.Getenv("CODEX_BENCH_SIWC_SESSION_ID") == "1"
	if mode := os.Getenv("CODEX_BENCH_SIWC_FORWARD_MODE"); mode != "" {
		previous := CurrentRuntimeSettings()
		current := previous
		current.SIWCForwardMode = mode
		ApplyRuntimeSettings(current)
		b.Cleanup(func() { ApplyRuntimeSettings(previous) })
	}
	for _, shape := range []string{"long_opening", "tool_history", "escaped_history"} {
		b.Run(shape, func(b *testing.B) {
			config := defaultResponseCacheConfig()
			config.maxBytes, config.maxEntries = 16<<20, 16
			resetResponseCacheStateForTest(config)
			b.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
			h, executor, account, _ := siwcTestHandler(b)
			account.SIWCTransport = "http"
			var requests, responses atomic.Uint64
			client := &http.Client{Transport: diagnosticRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.Body == nil || req.Method != http.MethodPost {
					return nil, fmt.Errorf("benchmark expected HTTP inference, got %s", req.Method)
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
				id := fmt.Sprintf("resp_ingress_%d", responses.Add(1))
				var stream strings.Builder
				for range 32 {
					stream.WriteString("data: {\"type\":\"response.output_text.delta\",\"delta\":\"sample output\"}\n\n")
				}
				fmt.Fprintf(&stream, "data: {\"type\":\"response.completed\",\"response\":{\"id\":%q,\"status\":\"completed\",\"model\":\"gpt-6-astra\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"sample output\"}]}],\"usage\":{\"input_tokens\":100,\"output_tokens\":32}}}\n\n", id)
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream.String())), Request: req}, nil
			})}
			executor.client = func(string) (*http.Client, error) { return client, nil }
			base := ingressBenchmarkBody(shape)
			b.SetBytes(int64(len(base)))
			b.ReportAllocs()
			b.ResetTimer()
			cpuBefore := responseCacheBenchmarkCPU()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					// Unique independent requests, with no stable session header and
					// no cache hit that could mask repeated request preparation.
					requestID := requests.Add(1)
					body := fmt.Appendf(nil, `{"instructions":"request-%d",`, requestID)
					body = append(body, base[1:]...)
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
					if identified {
						c.Request.Header.Set("Session-Id", fmt.Sprintf("bench-session-%d", requestID))
					}
					h.Responses(c)
					if w.Code != 200 || !strings.Contains(w.Body.String(), `"type":"response.completed"`) {
						b.Errorf("HTTP %d: %s", w.Code, w.Body.String())
						return
					}
				}
			})
			cpuAfter := responseCacheBenchmarkCPU()
			b.StopTimer()
			if cpuAfter > cpuBefore {
				b.ReportMetric(float64(cpuAfter-cpuBefore)/float64(b.N), "process-cpu-ns/op")
			}
			if responses.Load() != uint64(b.N) {
				b.Fatalf("expected one upstream request per input: got %d, want %d", responses.Load(), b.N)
			}
		})
	}
}
