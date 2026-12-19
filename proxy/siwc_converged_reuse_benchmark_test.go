package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/codex2api/internal/codextransport"
)

// Exercise real local TLS/WS handshakes; the allocator is in memory so this
// measures connection churn rather than SQLite or an external model service.
func BenchmarkSIWCConvergedTLSRequests(b *testing.B) {
	for _, size := range []int{4 << 10, 64 << 10} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			unknownSessionSettings(b, true, 50)
			config := defaultResponseCacheConfig()
			config.maxEntries, config.maxBytes = 64, 16<<20
			resetResponseCacheStateForTest(config)
			b.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
			e, a, mock := siwcTestRuntime(b)
			mock.recordLimit = 1
			server := httptest.NewTLSServer(mock)
			b.Cleanup(func() { e.close(); server.Close() })
			e.endpoint, e.client = server.URL, nil
			client, err := e.transportClient("", true)
			if err != nil {
				b.Fatal(err)
			}
			transport, err := codextransport.New(codextransport.Options{HTTP1Only: true,
				RootCAs:  server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
				WrapDial: func(d codextransport.DialFunc) codextransport.DialFunc { return siwcCancellableDial(d) }})
			if err != nil {
				b.Fatal(err)
			}
			measured := client.Transport.(*siwcMeasuredTransport)
			measured.entry.base.CloseIdleConnections()
			measured.base, measured.entry.base = transport, transport
			iteration := 0
			e.nextUnknownSession = func(context.Context, string, int, ...string) (database.SIWCUnknownSession, error) {
				iteration++
				return database.SIWCUnknownSession{SessionID: fmt.Sprintf("batch-%d", (iteration-1)/50), Iteration: (iteration-1)%50 + 1, RoundLimit: 50}, nil
			}
			body := []byte(siwcTestBody("", strings.Repeat("x", size)))
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			b.ResetTimer()
			cpuBefore := responseCacheBenchmarkCPU()
			for i := range b.N {
				session := fmt.Sprintf("synthetic-%d", i)
				ctx := unknownSessionContext(context.Background(), e, "benchmark-owner", session, "mock-registration", "unknown")
				response, err := e.execute(ctx, a, body, "", "benchmark-owner", session)
				if err != nil {
					b.Fatal(err)
				}
				_, err = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				if err != nil {
					b.Fatal(err)
				}
			}
			cpuAfter := responseCacheBenchmarkCPU()
			b.StopTimer()
			b.ReportMetric(float64(mock.handshakes.Load())/float64(b.N), "handshakes/op")
			if cpuAfter > cpuBefore {
				b.ReportMetric(float64(cpuAfter-cpuBefore)/float64(b.N), "process-cpu-ns/op")
			}
		})
	}
}
