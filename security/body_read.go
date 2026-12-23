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
	if length < 8<<10 || length >= declaredBodyReadBudget {
		return io.ReadAll(r)
	}
	// Do not let stalled headers reserve space before receiving a real
	// prefix. Preserve an error returned together with the final prefix byte.
	const prefixSize = 4 << 10
	prefix := make([]byte, prefixSize)
	n := 0
	for n < prefixSize {
		count, err := r.Read(prefix[n:])
		n += count
		if err != nil {
			if err == io.EOF {
				err = nil
			}
			return prefix[:n], err
		}
	}
	size := length + 1
	remaining := size - int64(n)
	if reservedBodyReads.Add(remaining) > declaredBodyReadBudget {
		reservedBodyReads.Add(-remaining)
		return readSaturatedBody(prefix, r)
	}
	defer func() { reservedBodyReads.Add(-remaining) }()
	body := make([]byte, size)
	copy(body, prefix)
	for n < len(body) {
		read, err := r.Read(body[n:])
		n += read
		// Charge only speculative space. Amortize atomic writes over large
		// reads, and release the last byte even on a late transport error.
		if received := remaining - (size - int64(n)); received >= 128<<10 {
			reservedBodyReads.Add(-received)
			remaining -= received
		}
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

// Keep a small, bounded supply of cleared intermediate pages for the
// saturated path. A slow sender cannot force a header-sized allocation.
// The returned bytes never alias an intermediate page.
const bodyReadPageSize = 32 << 10

var bodyReadPages = make(chan *[bodyReadPageSize]byte, (4<<20)/bodyReadPageSize)

func readSaturatedBody(prefix []byte, r io.Reader) ([]byte, error) {
	total := len(prefix)
	var pages []*[bodyReadPageSize]byte
	var err error
	for err == nil {
		var page *[bodyReadPageSize]byte
		select {
		case page = <-bodyReadPages:
		default:
			page = new([bodyReadPageSize]byte)
		}
		pages = append(pages, page)
		filled := 0
		for filled < len(page) && err == nil {
			var n int
			n, err = r.Read(page[filled:])
			filled += n
		}
		total += filled
	}
	result := make([]byte, total)
	start := copy(result, prefix)
	for _, page := range pages {
		start += copy(result[start:], page[:])
		clear(page[:])
		select {
		case bodyReadPages <- page:
		default:
		}
	}
	if err == io.EOF {
		err = nil
	}
	return result, err
}
