package promptfilter

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func benchNormalCodeJSON100KB() string {
	chunk := "func handleRequest(w http.ResponseWriter, r *http.Request) {\n\titems := loadItems(r.Context())\n\tif err := json.NewEncoder(w).Encode(map[string]any{\"status\": \"ok\", \"latency_ms\": 18, \"path\": r.URL.Path}); err != nil {\n\t\tlog.Printf(\"encode failed: %v\", err)\n\t}\n}\n"
	raw := strings.Repeat(chunk, 500)
	payload, _ := json.Marshal(map[string]string{"code": raw})
	out := string(payload)
	if len(out) > 100*1024 {
		out = out[:100*1024]
	}
	return out
}

func BenchmarkStripSystemNotice(b *testing.B) {
	normal := benchNormalCodeJSON100KB()
	echoed := normal[:len(normal)/2] + "\n" + AntiReverseNotice200Message + "\n" + normal[len(normal)/2:]
	reverseCode := strings.Repeat("items.reverse(); upstream { server 127.0.0.1:8080; } // reverse proxy\n", 1500)[:100*1024]
	b.Run("NormalCodeJSON100KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(normal)))
		for i := 0; i < b.N; i++ {
			if got := StripSystemNotice(normal); got != normal {
				b.Fatal("normal text modified")
			}
		}
	})
	b.Run("BenignReverseProxy100KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(reverseCode)))
		for i := 0; i < b.N; i++ {
			if got := StripSystemNotice(reverseCode); got != reverseCode {
				b.Fatal("benign reverse code modified")
			}
		}
	})
	b.Run("NoticeEcho100KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(echoed)))
		for i := 0; i < b.N; i++ {
			if got := StripSystemNotice(echoed); strings.Contains(got, "反逆向监控") {
				b.Fatal("notice not stripped")
			}
		}
	})
}

func benchLargePayload(size int, kind string) string {
	var b strings.Builder
	b.Grow(size + len(AntiReverseNotice200Message) + 128)
	switch kind {
	case "Base64":
		const chunk = "iVBORw0KGgoAAAANSUhEUgAAactrevFACTaW52ZXJzZUFjdGl2YXRpb24="
		for b.Len() < size {
			b.WriteString(chunk)
		}
	case "CodeLogActRev":
		const chunk = "2026-12-16T00:00:01Z INFO module=activation action=review status=active fact=ok rev=42 latency_ms=18\n" +
			"func activateReview(items []Item) error { return factCheck(items, activeConn) } // review active action\n"
		for b.Len() < size {
			b.WriteString(chunk)
		}
	case "SingleLineJSONArray":
		b.WriteString(`[{"id":1,"action":"review","active":true,"rev":"v1"}`)
		for b.Len() < size {
			b.WriteString(`,{"id":2,"action":"activate","active":false,"rev":"prev","msg":"routine check ok"}`)
		}
		b.WriteByte(']')
	case "NoticeEchoLog":
		const chunk = "2026-12-16T00:00:01Z INFO request completed action=activate review=passed status=ok latency_ms=21\n"
		half := size / 2
		for b.Len() < half {
			b.WriteString(chunk)
		}
		b.WriteByte('\n')
		b.WriteString(AntiReverseNotice200Message)
		b.WriteByte('\n')
		for b.Len() < size {
			b.WriteString(chunk)
		}
	}
	return b.String()[:size]
}

func BenchmarkStripSystemNoticeLarge(b *testing.B) {
	for _, sizeMB := range []int{20, 50} {
		for _, kind := range []string{"Base64", "CodeLogActRev", "SingleLineJSONArray", "NoticeEchoLog"} {
			payload := benchLargePayload(sizeMB*1024*1024, kind)
			b.Run(fmt.Sprintf("%s%dMB", kind, sizeMB), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(payload)))
				for i := 0; i < b.N; i++ {
					got := StripSystemNotice(payload)
					if kind == "NoticeEchoLog" {
						if strings.Contains(got, "反逆向监控") || strings.Contains(got, "Anti-Reverse-Engineering") {
							b.Fatal("notice not stripped from large echo")
						}
					} else if got != payload {
						b.Fatal("benign large payload modified")
					}
				}
			})
		}
	}
}
