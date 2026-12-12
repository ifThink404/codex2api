package promptfilter

import (
	"encoding/json"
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
