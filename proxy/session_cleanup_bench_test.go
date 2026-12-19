package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Fixed local fixtures: no model calls, credentials or production cache.
// The migration path includes its final wire body, not just the tree walker.
func BenchmarkSessionMigrationPayloads(b *testing.B) {
	for _, mib := range []int{1, 4, 12} {
		for _, shape := range []string{"plain", "encrypted_history", "encrypted_tool"} {
			text := strings.Repeat("x", mib<<20)
			items := []any{map[string]any{"role": "user", "content": text}}
			if shape == "encrypted_history" {
				items = append(items, map[string]any{"type": "reasoning", "encrypted_content": "old-reasoning"}, map[string]any{"type": "agent_message", "content": []any{map[string]any{"type": "encrypted_content", "encrypted_content": "old-agent"}}})
			}
			if shape == "encrypted_tool" {
				items = []any{map[string]any{"type": "function_call_output", "output": text, "encrypted_content": "old-tool"}, map[string]any{"role": "user", "content": "continue the readable task"}}
			}
			body, _ := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "input": items})
			input, err := siwcInputItems(body)
			if err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("%dMiB/%s", mib, shape), func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				for b.Loop() {
					if _, _, _, err := siwcPortableHistory(context.Background(), body, input); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
