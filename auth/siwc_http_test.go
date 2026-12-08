package auth

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"
)

func TestSIWCOpenClawResponseEncodingsAreBounded(t *testing.T) {
	source := bytes.Repeat([]byte(`{"scope":"openid email"}`), 100)
	for _, kind := range []string{"gzip", "deflate", "raw-deflate", "br", "zstd"} {
		t.Run(kind, func(t *testing.T) {
			var b bytes.Buffer
			var writer io.WriteCloser
			switch kind {
			case "gzip":
				writer = gzip.NewWriter(&b)
			case "deflate":
				writer = zlib.NewWriter(&b)
			case "raw-deflate":
				writer, _ = flate.NewWriter(&b, flate.DefaultCompression)
			case "br":
				writer = brotli.NewWriter(&b)
			case "zstd":
				writer, _ = zstd.NewWriter(&b)
			}
			_, err := writer.Write(source)
			require.NoError(t, err)
			require.NoError(t, writer.Close())
			encoding := kind
			if kind == "raw-deflate" {
				encoding = "deflate"
			}
			response := func() *http.Response {
				return &http.Response{Header: http.Header{"Content-Encoding": {encoding}}, Body: io.NopCloser(bytes.NewReader(b.Bytes()))}
			}
			got, err := readSIWCResponse(response(), int64(len(source)))
			require.NoError(t, err)
			require.Equal(t, source, got)
			_, err = readSIWCResponse(response(), int64(len(source)-1))
			require.Error(t, err, "expanded size cannot evade limit")
		})
	}
}
