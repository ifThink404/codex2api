package security

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestFramedOversizePreservesTruncatedStatus(t *testing.T) {
	old := requestBodyConfiguredMiB.Load()
	t.Cleanup(func() { requestBodyConfiguredMiB.Store(old) })
	SetRequestBodyLimitMiB(1)
	router := gin.New()
	router.Use(RequestSizeLimiter(0))
	router.POST("/v1/responses", func(c *gin.Context) { c.Status(http.StatusOK) })
	server := httptest.NewServer(WithHTTPBodyFraming(router))
	t.Cleanup(server.Close)
	const limit = 1 << 20
	for _, tc := range []struct{ declared, actual, status int }{
		{limit - 1, limit - 1, 200}, {limit, limit, 200}, {limit + 1, limit + 1, 413}, {limit + 2, limit, 400},
	} {
		conn, err := net.Dial("tcp", server.Listener.Addr().String())
		require.NoError(t, err)
		func() {
			defer conn.Close()
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			_, err := fmt.Fprintf(conn, "POST /v1/responses HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", tc.declared)
			require.NoError(t, err)
			_, err = io.Copy(conn, bytes.NewReader(bytes.Repeat([]byte("x"), tc.actual)))
			require.NoError(t, err)
			require.NoError(t, conn.(*net.TCPConn).CloseWrite())
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, tc.status, resp.StatusCode)
		}()
	}
	// A replacement reader supplied by middleware may legitimately end early.
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewBufferString("one"))
	req.ContentLength = limit + 2
	result, tooLarge, err := readLimitedIngressBody(req, limit)
	require.NoError(t, err)
	require.False(t, tooLarge)
	require.Equal(t, "one", string(result))
}

func BenchmarkHTTP1OversizedBody(b *testing.B) {
	const limit = 1 << 20
	payload := make([]byte, limit+1)
	for _, framed := range []bool{false, true} {
		b.Run(fmt.Sprintf("verified_framing_%t", framed), func(b *testing.B) {
			r := bytes.NewReader(payload)
			req := httptest.NewRequest(http.MethodPost, "/v1/responses", r)
			if framed {
				req = req.WithContext(context.WithValue(req.Context(), framedHTTPBodyKey{}, framedHTTPBody{req.Body, req.ContentLength}))
			}
			b.ReportAllocs()
			for b.Loop() {
				r.Reset(payload)
				_, large, err := readLimitedIngressBody(req, limit)
				if err != nil || !large {
					b.Fatal("unexpected size verdict", err)
				}
			}
		})
	}
}

func TestDynamicRequestBodyLimit(t *testing.T) {
	old := requestBodyConfiguredMiB.Load()
	t.Cleanup(func() { requestBodyConfiguredMiB.Store(old) })
	r := gin.New()
	r.Use(RequestSizeLimiter(0), RequestBodyDecompressor(0))
	r.POST("/v1/responses", func(c *gin.Context) { c.Status(http.StatusOK) })
	payload := bytes.Repeat([]byte("x"), (1<<20)+1)
	for _, mib := range []int{1, 2, 1} {
		SetRequestBodyLimitMiB(mib)
		for _, encoding := range []string{"", "gzip", "zstd", "br", "deflate"} {
			body := payload
			switch encoding {
			case "gzip":
				body = gzipCompress(t, payload)
			case "zstd":
				body = zstdCompress(t, payload)
			case "br":
				body = brotliCompress(t, payload)
			case "deflate":
				body = zlibCompress(t, payload)
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
			req.ContentLength = -1 // cannot rely on Content-Length for chunked requests
			req.Header.Set("Content-Encoding", encoding)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			want := http.StatusOK
			if mib == 1 {
				want = http.StatusRequestEntityTooLarge
			}
			require.Equal(t, want, w.Code, "limit=%d encoding=%s body=%s", mib, encoding, w.Body.String())
		}
	}
}

func TestRequestBodyLimitSnapshotAndImportIsolation(t *testing.T) {
	old := requestBodyConfiguredMiB.Load()
	t.Cleanup(func() { requestBodyConfiguredMiB.Store(old) })
	SetRequestBodyLimitMiB(2)
	r := gin.New()
	r.Use(RequestSizeLimiter(0))
	r.Use(func(c *gin.Context) { SetRequestBodyLimitMiB(1); c.Next() })
	r.Use(RequestBodyDecompressor(0))
	r.POST("/v1/responses", func(c *gin.Context) {
		require.Equal(t, 2<<20, RequestBodyLimit(c))
		c.Status(200)
	})
	payload := bytes.Repeat([]byte("x"), (1<<20)+1)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(gzipCompress(t, payload)))
	req.Header.Set("Content-Encoding", "gzip")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, 200, w.Code, w.Body.String())
	// A low inference limit must not break existing bulk account imports.
	r.POST("/api/admin/accounts/import", func(c *gin.Context) {
		body, err := c.GetRawData()
		require.NoError(t, err)
		require.Equal(t, payload, body)
		c.Status(200)
	})
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/admin/accounts/import", bytes.NewReader(payload)))
	require.Equal(t, 200, w.Code)
}
