package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/cache"
)

// Synthetic, local-only measurements. These are not a replay of production traffic.
func BenchmarkCPUAnalysisSIWCRequest(b *testing.B) {
	for _, shape := range []string{"text_history", "tool_history", "text_delta_full_history"} {
		items := make([]json.RawMessage, 0, 128)
		for i := 0; i < 128; i++ {
			var item any
			if shape == "tool_history" {
				if i%2 == 0 {
					item = map[string]any{"type": "function_call", "call_id": fmt.Sprintf("call_%d", i/2), "name": "read_file", "arguments": "{}"}
				} else {
					item = map[string]any{"type": "function_call_output", "call_id": fmt.Sprintf("call_%d", i/2), "output": strings.Repeat("x", 16<<10)}
				}
			} else {
				role, kind := "user", "input_text"
				if i%2 == 1 {
					role, kind = "assistant", "output_text"
				}
				item = map[string]any{"type": "message", "role": role, "content": []any{map[string]any{"type": kind, "text": strings.Repeat("x", 8<<10)}}}
			}
			raw, err := json.Marshal(item)
			if err != nil {
				b.Fatal(err)
			}
			items = append(items, raw)
		}
		root := map[string]any{"model": "gpt-6.1-sol", "input": items, "store": false}
		var history [][]json.RawMessage
		if shape == "tool_history" {
			root["tools"] = []any{map[string]any{"type": "function", "name": "read_file", "description": "Read a file", "parameters": map[string]any{"type": "object", "properties": map[string]any{}}}}
		}
		if shape == "text_delta_full_history" {
			root["input"] = []json.RawMessage{json.RawMessage(`{"type":"message","role":"user","content":[{"type":"input_text","text":"continue"}]}`)}
			root["previous_response_id"] = "resp_previous"
			history = [][]json.RawMessage{items}
		}
		raw, err := json.Marshal(root)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(shape, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			for b.Loop() {
				_, _, err := prepareSIWCRequest(raw, true, history...)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func siwcCPUPipelineFixture(b *testing.B) ([]byte, []json.RawMessage) {
	b.Helper()
	items := make([]json.RawMessage, 0, 128)
	// Code and escaped tool output are deliberately different from repeated
	// plain text; they exercise the production sample's allocation hotspots.
	for i := range 64 {
		call, _ := json.Marshal(map[string]any{"type": "function_call", "call_id": fmt.Sprintf("call_%d", i), "name": "read_file", "arguments": `{"path":"src/app.go"}`})
		result, _ := json.Marshal(map[string]any{"type": "function_call_output", "call_id": fmt.Sprintf("call_%d", i), "output": strings.Repeat("if (a < b && b > 0) { return \"测试\"; }\n", 400)})
		items = append(items, call, result)
	}
	raw, err := json.Marshal(map[string]any{
		"model": "gpt-6.1-sol", "input": items,
		"client_metadata": map[string]string{"session_id": "cpu-bench-session", "thread_id": "cpu-bench-thread"},
		"tools":           []any{map[string]any{"type": "function", "name": "read_file", "description": "Read a file", "parameters": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}}}},
	})
	if err != nil {
		b.Fatal(err)
	}
	return raw, items
}

// This covers local request processing before network I/O. It is not a claim
// about whole-process CPU: production also has streaming, scheduling and cache
// writes. Keep the same fixture and stages when comparing revisions.
func BenchmarkSIWCCPURequestPipeline(b *testing.B) {
	raw, _ := siwcCPUPipelineFixture(b)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	ctx := context.Background()
	for b.Loop() {
		_ = collectCodexSessionGraphSignals(nil, raw)
		body, _ := rewriteRequestTurnState(raw, nil, func(value, _ string) string { return value })
		body, _ = PrepareResponsesWebSocketBody(body)
		full, items, _, _, _, err := siwcExpandHistory(ctx, "bench-owner", body, 1, "bench-credential")
		if err != nil {
			b.Fatal(err)
		}
		wire, err := siwcBodyWithInput(full, items, "")
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err = prepareSIWCRequest(wire, true, items); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSIWCCPUStages(b *testing.B) {
	raw, items := siwcCPUPipelineFixture(b)
	stages := map[string]func() error{
		"ingress_diagnostics": func() error { _, _ = diagnoseRequestProtocol(raw, nil, "/v1/responses"); return nil },
		"session_metadata":    func() error { _ = collectCodexSessionGraphSignals(nil, raw); return nil },
		"turn_state": func() error {
			_, _ = rewriteRequestTurnState(raw, nil, func(value, _ string) string { return value })
			return nil
		},
		"common_preparation": func() error { _, _ = PrepareResponsesWebSocketBody(raw); return nil },
		"history": func() error {
			_, _, _, _, _, err := siwcExpandHistory(context.Background(), "bench-owner", raw, 1, "bench-credential")
			return err
		},
		"wire_body":           func() error { _, err := siwcBodyWithInput(raw, items, ""); return err },
		"cache_normalization": func() error { _, err := cache.NormalizeResponseContextItems(items); return err },
	}
	for name, stage := range stages {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			for b.Loop() {
				if err := stage(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSIWCCPUAffinity(b *testing.B) {
	responseAffinityLocal.Lock()
	previous := responseAffinityLocal.entries
	responseAffinityLocal.entries = make(map[string]responseAccountAffinity, 100000)
	for i := range 100000 {
		responseAffinityLocal.entries[fmt.Sprint(i)] = responseAccountAffinity{AccountID: 1, Owner: "bench-owner", ExpiresAt: time.Now().Add(time.Hour)}
	}
	responseAffinityLocal.Unlock()
	b.Cleanup(func() {
		responseAffinityLocal.Lock()
		responseAffinityLocal.entries = previous
		responseAffinityLocal.Unlock()
	})
	var h *Handler
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		h.recordResponseAccountAffinity("bench-owner", "resp-bench", 1, "", "gpt-6.1-sol", "siwc")
	}
}
