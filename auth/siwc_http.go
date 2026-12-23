package auth

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// OpenClaw's Undici 8.11.2 advertises these encodings on HTTPS. Bound both
// compressed and expanded data instead of advertising codecs we cannot read.
func readSIWCResponse(resp *http.Response, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("invalid SIWC response size")
	}
	encodings := strings.Split(resp.Header.Get("Content-Encoding"), ",")
	for i := len(encodings) - 1; i >= 0; i-- {
		var r io.Reader
		var closeReader func()
		switch strings.ToLower(strings.TrimSpace(encodings[i])) {
		case "", "identity":
			continue
		case "gzip":
			v, e := gzip.NewReader(bytes.NewReader(b))
			if e != nil {
				return nil, errors.New("invalid SIWC gzip response")
			}
			r = v
			closeReader = func() { _ = v.Close() }
		case "deflate":
			v, e := zlib.NewReader(bytes.NewReader(b))
			if e != nil {
				v = flate.NewReader(bytes.NewReader(b))
			}
			r = v
			closeReader = func() { _ = v.Close() }
		case "br":
			r = brotli.NewReader(bytes.NewReader(b))
		case "zstd":
			v, e := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderMaxMemory(32<<20))
			if e != nil {
				return nil, errors.New("invalid SIWC zstd response")
			}
			r = v
			closeReader = v.Close
		default:
			return nil, errors.New("unsupported SIWC response encoding")
		}
		b, err = io.ReadAll(io.LimitReader(r, limit+1))
		if closeReader != nil {
			closeReader()
		}
		if err != nil || int64(len(b)) > limit {
			return nil, errors.New("invalid SIWC decoded response size")
		}
	}
	return b, nil
}
