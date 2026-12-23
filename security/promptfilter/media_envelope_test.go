package promptfilter

import (
	"fmt"
	"strings"
	"testing"
)

func TestTypedMediaEnvelopeIsolatesBinaryAndRetainsText(t *testing.T) {
	data := strings.Repeat("QUFB", 256<<10)
	for _, kind := range []string{"audio", "video"} {
		url := "data:" + kind + "/mp4;base64," + data
		for i, pattern := range []string{
			`{"type":"input_%[1]s","%[1]s_url":"%[2]s"}`,
			`{"type":"%[1]s_url","%[1]s_url":{"url":"%[2]s"}}`,
			`{"type":"%[1]s","data":"%[3]s","format":"mp4"}`,
			`{"type":"input_%[1]s","input_%[1]s":{"data":"%[3]s","format":"mp4"}}`,
		} {
			item := fmt.Sprintf(pattern, kind, url, data)
			for _, tc := range []struct{ route, body string }{
				{"/v1/responses", `{"input":[{"role":"user","content":[` + item + `,{"type":"input_text","text":"keep the caption"}]}]}`},
				{"/v1/responses", `{"input":[` + item + `,{"type":"input_text","text":"keep the caption"}]}`},
				{"/v1/chat/completions", `{"messages":[{"role":"user","content":[` + item + `,{"type":"text","text":"keep the caption"}]}]}`},
			} {
				raw := []byte(tc.body)
				env := BuildEnvelope(raw, tc.route, "gpt-6.3-astra", TransportHTTP, 98304)
				if env.AdapterUnclassified || env.Truncated {
					t.Fatalf("misclassified %s %d %s", kind, i, tc.route)
				}
				assertEnvelopeContains(t, env, OriginCurrentUser, "keep the caption")
				for _, seg := range env.Segments {
					if len(seg.Text) > 100 || strings.Contains(seg.Text, data[:64]) || strings.Contains(seg.Text, "data:") {
						t.Fatal("binary data entered text scan")
					}
				}
				if tc.route == "/v1/responses" {
					if text, ok := UsageUserPreview(raw); !ok || text != "keep the caption" {
						t.Fatalf("wrong preview type %s shape %d", kind, i)
					}
				}
			}
		}
	}
}
