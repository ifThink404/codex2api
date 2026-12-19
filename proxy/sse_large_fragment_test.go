package proxy

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type sseFragmentReader struct {
	io.Reader
	size int
}

func (r sseFragmentReader) Read(p []byte) (int, error) { return r.Reader.Read(p[:min(len(p), r.size)]) }

func TestReadSSELargeFragmentedAndMultiline(t *testing.T) {
	large := strings.Repeat("中文x", 300000)
	wire := "event: large\r\ndata: " + large + "\r\ndata: tail\r\n\r\n: comment\r\nevent: small\r\ndata: after\r\n\r\ndata: final"
	for _, chunk := range []int{31, 4093, 65536} {
		t.Run(fmt.Sprint(chunk), func(t *testing.T) {
			var events, data []string
			err := ReadSSEStreamWithEvent(sseFragmentReader{strings.NewReader(wire), chunk}, func(event string, b []byte) bool {
				events = append(events, event)
				data = append(data, string(b))
				return true
			})
			require.NoError(t, err)
			require.Equal(t, []string{"large", "small", ""}, events)
			require.Equal(t, []string{large + "\ntail", "after", "final"}, data)
		})
	}
}

func BenchmarkReadSSELargeEvent(b *testing.B) {
	data := []byte("data: " + strings.Repeat("x", 2<<20) + "\n\n")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := ReadSSEStream(bytes.NewReader(data), func(value []byte) bool { return len(value) > 0 }); err != nil {
			b.Fatal(err)
		}
	}
}
