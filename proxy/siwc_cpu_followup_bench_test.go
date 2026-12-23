package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// Keep these inputs stable when comparing the remaining ingress scans with
// 095f1e95. They measure local CPU work, not network or whole-process CPU.
func BenchmarkSIWCCPURemainingScans(b *testing.B) {
	body, items := siwcCPUPipelineFixture(b)
	metadataLast := bytes.Replace(body, []byte(`"client_metadata":{"session_id":"cpu-bench-session","thread_id":"cpu-bench-thread"},`), nil, 1)
	metadataLast = append(metadataLast[:len(metadataLast)-1], []byte(`,"client_metadata":{"session_id":"cpu-bench-session","thread_id":"cpu-bench-thread"}}`)...)
	file := []byte(`{"role":"user","content":[{"type":"input_file","file_data":"` + strings.Repeat(`\/`, 1<<20) + `"}]}`)
	for _, tc := range []struct {
		name string
		run  func()
	}{
		{"image_capabilities", func() { _ = stripResponsesImageGenerationCapabilities(body) }},
		{"attachments_tool_history", func() { _ = siwcAttachmentTransfer(items, len(items)/2, true) }},
		{"attachments_large_file", func() { _ = siwcCountItemAttachments(file) }},
		{"session_metadata_first", func() { _ = collectCodexSessionGraphSignals(nil, body) }},
		{"session_metadata_last", func() { _ = collectCodexSessionGraphSignals(nil, metadataLast) }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				tc.run()
			}
		})
	}
	// Make a malformed fixture an immediate benchmark error rather than a
	// misleadingly cheap measurement of a rejected input.
	if !json.Valid(body) || !json.Valid(metadataLast) || !json.Valid(file) {
		b.Fatal("invalid benchmark fixture")
	}
}

func BenchmarkSIWCCPUImageCapabilityPaths(b *testing.B) {
	body, items := siwcCPUPipelineFixture(b)
	for _, tc := range []struct {
		name, tools string
	}{
		{"additional_function", `[{"type":"function","name":"keep","parameters":{"type":"object"}}]`},
		{"additional_image", `[{"type":"image_generation"},{"type":"function","name":"keep"}]`},
		{"top_image", `[{"type":"image_generation"},{"type":"function","name":"keep"}]`},
	} {
		var root map[string]json.RawMessage
		if err := json.Unmarshal(body, &root); err != nil {
			b.Fatal(err)
		}
		if tc.name == "top_image" {
			root["tools"] = json.RawMessage(tc.tools)
		} else {
			expanded := append([]json.RawMessage{json.RawMessage(`{"type":"additional_tools","tools":` + tc.tools + `}`)}, items...)
			root["input"], _ = json.Marshal(expanded)
		}
		raw, err := json.Marshal(root)
		if err != nil {
			b.Fatal(err)
		}
		for _, variant := range []struct {
			name string
			run  func([]byte) []byte
		}{
			{"before", stripResponsesImageGenerationCapabilitiesFull},
			{"after", stripResponsesImageGenerationCapabilities},
		} {
			b.Run(tc.name+"/"+variant.name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					_ = variant.run(raw)
				}
			})
		}
	}
}
