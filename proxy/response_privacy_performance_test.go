package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/codex2api/auth"
)

func privacyPerformanceEvents() map[string][]byte {
	events := map[string][]byte{
		"text_delta": []byte(`{"type":"response.output_text.delta","sequence_number":17,"response_id":"resp_benchmark","item_id":"msg_benchmark","output_index":0,"content_index":0,"delta":"Here is the next part of the answer."}`),
		"tool_delta": []byte(`{"type":"response.function_call_arguments.delta","sequence_number":18,"response_id":"resp_benchmark","item_id":"fc_benchmark","output_index":0,"delta":"{\"query\":\"cache performance\"}"}`),
	}
	for _, size := range []struct {
		name string
		n    int
	}{{"completed_32KiB", 32 * 1024}, {"completed_512KiB", 512 * 1024}} {
		text, _ := json.Marshal(strings.Repeat("plain output text. ", size.n/19+1))
		events[size.name] = []byte(`{"type":"response.completed","sequence_number":2000,"response":{"id":"resp_benchmark","object":"response","status":"completed","model":"gpt-test","output":[{"type":"message","id":"msg_benchmark","role":"assistant","status":"completed","content":[{"type":"output_text","text":` + string(text) + `,"annotations":[]}]}],"usage":{"input_tokens":100000,"input_tokens_details":{"cached_tokens":95000},"output_tokens":8000,"total_tokens":108000}}}`)
	}
	// Also exercise rebuilding a large envelope, not just the no-change path.
	events["completed_private_512KiB"] = bytes.Replace(events["completed_512KiB"], []byte(`"model":"gpt-test"`), []byte(`"model":"gpt-test","session_id":"private-session","metadata":{"account_id":"private-account","error":{"code":"server_error","message":"private diagnostic"}}`), 1)
	return events
}

// Exercise the real SIWC public projection and Responses SSE writer together.
// It deliberately includes normal deltas and large terminal envelopes, with no
// network, database or upstream model time folded into the processing cost.
func BenchmarkResponsePrivacyPipeline(b *testing.B) {
	ctx := siwcPrivacyContext(context.Background(), "benchmark-owner")
	account := &auth.Account{DBID: 1}
	for name, event := range privacyPerformanceEvents() {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(event)))
			b.RunParallel(func(pb *testing.PB) {
				writer := &streamFlushWriter{writer: io.Discard}
				var pending bytes.Buffer
				for pb.Next() {
					public, err := siwcPublicEvent(ctx, account, event)
					if err != nil {
						b.Error(err)
						return
					}
					if _, err := writeResponsesSSEData(writer, &pending, public, false, false); err != nil {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}
