package security

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync/atomic"

	"github.com/codex2api/internal/requestprep"
)

// Bound speculative allocations for requests that announce a large body and
// then stall. A busy reader falls back immediately to streaming-sized chunks.
const declaredBodyReadBudget = 64 << 20

var reservedBodyReads atomic.Int64

type framedHTTPBodyKey struct{}
type framedHTTPBody struct {
	reader io.ReadCloser
	length int64
}

// Observe the original net/http framing before middleware can replace the
// body (for example after decompression). HTTP/1 fixed-length bodies report
// unexpected EOF on truncation, so a short read still gets the original 400.
func WithHTTPBodyFraming(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.ContentLength > int64(MaxRequestBodySize()) && r.ProtoMajor == 1 &&
			len(r.TransferEncoding) == 0 && r.Context().Value(http.ServerContextKey) != nil {
			switch r.URL.Path {
			case "/v1/responses", "/responses", "/backend-api/codex/responses",
				"/v1/chat/completions", "/chat/completions", "/v1/messages", "/messages":
				body := framedHTTPBody{r.Body, r.ContentLength}
				r = r.WithContext(context.WithValue(r.Context(), framedHTTPBodyKey{}, body))
			}
		}
		next.ServeHTTP(w, r)
	})
}

func readLimitedIngressBody(r *http.Request, limit int64) ([]byte, bool, error) {
	reader := io.LimitReader(r.Body, limit+1)
	if r.ContentLength > limit {
		original, ok := r.Context().Value(framedHTTPBodyKey{}).(framedHTTPBody)
		if ok && original.length == r.ContentLength && original.reader == r.Body {
			n, err := io.Copy(io.Discard, reader)
			if err == nil && n <= limit {
				err = io.ErrUnexpectedEOF
			}
			return nil, n > limit, err
		}
	}
	body, err := ReadRequestBodyFor(r.Context(), reader, min(r.ContentLength, limit))
	return body, int64(len(body)) > limit, err
}

// ReadRequestBody uses Content-Length only as a sizing hint. The caller's
// reader enforces its own limit. Always read to EOF, including when the length
// is wrong, and propagate transport errors even if the stated length was met.
func ReadRequestBody(r io.Reader, length int64) ([]byte, error) {
	if length < 64<<10 || length >= declaredBodyReadBudget {
		return io.ReadAll(r)
	}
	size := length + 1
	if reservedBodyReads.Add(size) > declaredBodyReadBudget {
		reservedBodyReads.Add(-size)
		return io.ReadAll(r)
	}
	defer reservedBodyReads.Add(-size)

	// A length header or a single byte must not allocate an entire body.
	const prefixSize = 4 << 10
	prefix, err := io.ReadAll(io.LimitReader(r, prefixSize))
	if err != nil || len(prefix) < prefixSize {
		return prefix, err
	}
	body := make([]byte, size)
	n := copy(body, prefix)
	for n < len(body) {
		read, err := r.Read(body[n:])
		n += read
		if err != nil {
			if err == io.EOF {
				err = nil
			}
			if int64(n) < length {
				// A truncated or misdeclared body must not keep the speculative
				// buffer alive after its reservation is released.
				return bytes.Clone(body[:n]), err
			}
			return body[:n], err
		}
	}
	// A longer actual body is still subject to the outer limit. Preserve the
	// excess byte so RequestSizeLimiter can return its existing 413 response.
	tail, err := io.ReadAll(r)
	return append(body, tail...), err
}

func ReadRequestBodyFor(ctx context.Context, r io.Reader, length int64) ([]byte, error) {
	if !requestprep.Optimized(ctx) {
		return io.ReadAll(r)
	}
	return ReadRequestBody(r, length)
}
