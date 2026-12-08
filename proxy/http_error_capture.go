package proxy

import (
	"io"

	"github.com/gin-gonic/gin"
)

// Request-local and never serialized. Retain only a small prefix before the
// public privacy filter discards a provider's plain-text/HTML error body.
type httpErrorCapture struct {
	status        int
	declaredBytes int64
	bytesRead     int
	prefix        []byte
	readError     string
	filtered      bool
}

func (observer *TransportObserver) captureHTTPError(data []byte, declared int64, err error) {
	observer.update(func(d *UpstreamTransportDiagnostic) {
		capture := observer.attempt.httpError
		if capture == nil {
			capture = &httpErrorCapture{status: d.HTTPStatus, declaredBytes: declared}
			observer.attempt.httpError = capture
		}
		capture.bytesRead += len(data)
		capture.prefix = append(capture.prefix, data[:min(len(data), 8192-len(capture.prefix))]...)
		if err != nil && err != io.EOF {
			capture.readError = err.Error()
		}
	})
}

func (observer *TransportObserver) filteredHTTPError() {
	observer.update(func(_ *UpstreamTransportDiagnostic) {
		if capture := observer.attempt.httpError; capture != nil {
			capture.filtered = true
		}
	})
}

func capturedHTTPError(c *gin.Context, status int) *httpErrorCapture {
	if c == nil || c.Request == nil {
		return nil
	}
	audit := upstreamTraceFromContext(c.Request.Context())
	if audit == nil {
		return nil
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	if audit.current == nil || audit.current.httpError == nil || audit.current.httpError.status != status {
		return nil
	}
	value := *audit.current.httpError
	value.prefix = append([]byte(nil), value.prefix...)
	return &value
}

func capturedErrorResponseInfo(c *gin.Context, body []byte, found bool, capture *httpErrorCapture) *upstreamErrorResponseDiagnostic {
	info := upstreamErrorResponseInfo(body, found)
	if capture != nil {
		info.BodyBytes = capture.bytesRead
		if capture.declaredBytes >= 0 {
			info.DeclaredBodyBytes = &capture.declaredBytes
		}
		info.ReadError = upstreamErrorSafeMessage(c, capture.readError)
		info.Truncated = capture.bytesRead > len(capture.prefix)
		info.PrivacyFiltered = capture.filtered
	}
	return info
}

// Include the credential actually selected for this attempt, including a
// child SIWC agent whose token differs from its parent's mirror credential.
func (observer *TransportObserver) redactSecret(value string) {
	if value == "" {
		return
	}
	observer.update(func(_ *UpstreamTransportDiagnostic) {
		observer.attempt.headerSecrets = append(observer.attempt.headerSecrets, value)
	})
}
