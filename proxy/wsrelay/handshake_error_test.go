package wsrelay

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestFormatDialHandshakeErrorIncludesStatusAndJSONBody(t *testing.T) {
	body := `{"error":{"message":"Your account has been deactivated","type":"invalid_request_error","code":"account_deactivated"}}`
	resp := &http.Response{
		StatusCode: http.StatusForbidden,
		Header: http.Header{
			"Cf-Ray":       []string{"abc123-SJC"},
			"X-Request-Id": []string{"req_test_1"},
		},
		Body: io.NopCloser(strings.NewReader(body)),
	}

	err := formatDialHandshakeError(websocket.ErrBadHandshake, resp)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	for _, want := range []string{
		"websocket handshake failed",
		"bad handshake",
		"HTTP 403",
		"Forbidden",
		"Cf-Ray=abc123-SJC",
		"X-Request-Id=req_test_1",
		`"message":"Your account has been deactivated"`,
		`"type":"invalid_request_error"`,
		`"code":"account_deactivated"`,
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error %q missing %q", msg, want)
		}
	}
	// 前缀与 JSON body 分行，方便前端 pretty-print。
	if !strings.Contains(msg, ":\n{") {
		t.Fatalf("expected newline before JSON body, got %q", msg)
	}

	// body 应可再次读取（回填 NopCloser）。
	again, _ := io.ReadAll(resp.Body)
	if string(again) != body {
		t.Fatalf("body not restored: %q", again)
	}
}

func TestFormatDialHandshakeErrorTokenExpiredJSON(t *testing.T) {
	body := `{"error":{"message":"Provided authentication token is expired. Please try signing in again.","type":"invalid_request_error","param":null,"code":"token_expired"}}`
	resp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header:     http.Header{"Cf-Ray": []string{"a193c1ed3ac42eae-LAX"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
	err := formatDialHandshakeError(websocket.ErrBadHandshake, resp)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "HTTP 401") {
		t.Fatalf("missing status: %q", msg)
	}
	if !strings.Contains(msg, `"code":"token_expired"`) {
		t.Fatalf("missing raw json field: %q", msg)
	}
	if !strings.Contains(msg, `"message":"Provided authentication token is expired. Please try signing in again."`) {
		t.Fatalf("missing message field: %q", msg)
	}
}

func TestFormatDialHandshakeErrorWithoutResponse(t *testing.T) {
	err := formatDialHandshakeError(errors.New("dial tcp timeout"), nil)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "websocket handshake failed") || !strings.Contains(msg, "dial tcp timeout") {
		t.Fatalf("unexpected: %q", msg)
	}
	if strings.Contains(msg, "HTTP") {
		t.Fatalf("should not invent HTTP status: %q", msg)
	}
}

func TestReadHTTPErrorBodyPreservesJSON(t *testing.T) {
	resp := &http.Response{
		Body: io.NopCloser(strings.NewReader(`{"error": {"code": "token_expired", "message": "expired"}}`)),
	}
	got := readHTTPErrorBody(resp)
	if !strings.Contains(got, `"code":"token_expired"`) || !strings.Contains(got, `"message":"expired"`) {
		t.Fatalf("unexpected body: %q", got)
	}
}

func TestFormatDialHandshakeErrorReturnsTypedError(t *testing.T) {
	body := `{"error":{"message":"Provided authentication token is expired.","type":"invalid_request_error","code":"token_expired"}}`
	resp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header:     http.Header{"Cf-Ray": []string{"ray-1"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
	err := formatDialHandshakeError(websocket.ErrBadHandshake, resp)

	var hs *HandshakeHTTPError
	if !errors.As(err, &hs) {
		t.Fatalf("expected *HandshakeHTTPError, got %T", err)
	}
	if hs.StatusCode != http.StatusUnauthorized {
		t.Fatalf("StatusCode = %d, want 401", hs.StatusCode)
	}
	if !strings.Contains(hs.Body, `"code":"token_expired"`) {
		t.Fatalf("Body missing raw json: %q", hs.Body)
	}
	if hs.Header.Get("Cf-Ray") != "ray-1" {
		t.Fatalf("Header not preserved: %v", hs.Header)
	}
}

func TestHandshakeUnauthorizedHTTPResponse(t *testing.T) {
	makeErr := func(status int, body string) error {
		resp := &http.Response{
			StatusCode: status,
			Header: http.Header{
				"Retry-After":  []string{"7"},
				"X-Request-Id": []string{"req-1"},
			},
			Body: io.NopCloser(strings.NewReader(body)),
		}
		return formatDialHandshakeError(websocket.ErrBadHandshake, resp)
	}

	t.Run("401 converts to real-status response with raw body", func(t *testing.T) {
		body := `{"error":{"message":"token expired","code":"token_expired"}}`
		resp, ok := handshakeAccountErrorHTTPResponse(makeErr(http.StatusUnauthorized, body))
		if !ok {
			t.Fatal("expected conversion for 401")
		}
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("StatusCode = %d, want 401", resp.StatusCode)
		}
		got, _ := io.ReadAll(resp.Body)
		// body 必须是可直接 gjson 解析的上游原始错误体（供 missing_scope 特判
		// 与 usage log 错误消息提取），不能带 "websocket handshake failed" 前缀。
		// 断言结构字段，避免依赖格式或空白。
		if !json.Valid(got) {
			t.Fatalf("body is not valid json: %q", got)
		}
		if !strings.Contains(string(got), `"code":"token_expired"`) || !strings.Contains(string(got), `"message":"token expired"`) {
			t.Fatalf("body missing upstream error fields: %q", got)
		}
		if resp.Header.Get("X-Request-Id") != "req-1" {
			t.Fatalf("header not preserved: %v", resp.Header)
		}
	})

	t.Run("402 deactivated workspace converts with parseable body", func(t *testing.T) {
		resp, ok := handshakeAccountErrorHTTPResponse(makeErr(http.StatusPaymentRequired, `{"detail":{"code":"deactivated_workspace"}}`))
		if !ok {
			t.Fatal("expected conversion for 402")
		}
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Fatalf("StatusCode = %d, want 402", resp.StatusCode)
		}
		got, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(got), `"deactivated_workspace"`) {
			t.Fatalf("body missing workspace code: %q", got)
		}
	})

	t.Run("429 converts with retry-after and parseable body", func(t *testing.T) {
		resp, ok := handshakeAccountErrorHTTPResponse(makeErr(http.StatusTooManyRequests, `{"error":{"code":"rate_limit_exceeded"}}`))
		if !ok {
			t.Fatal("expected conversion for 429")
		}
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("StatusCode = %d, want 429", resp.StatusCode)
		}
		if resp.Header.Get("Retry-After") != "7" {
			t.Fatalf("Retry-After not preserved: %v", resp.Header)
		}
		got, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(got), `"rate_limit_exceeded"`) {
			t.Fatalf("body missing rate-limit code: %q", got)
		}
	})

	t.Run("403 retains structured evidence and headers", func(t *testing.T) {
		for _, code := range []string{"account_deactivated", "unusual_activity", "cyber_policy"} {
			body := `{"error":{"message":"` + strings.Repeat("x", 2500) + `","code":"` + code + `"}}`
			resp, ok := handshakeAccountErrorHTTPResponse(makeErr(http.StatusForbidden, body))
			if !ok || resp.StatusCode != 403 || resp.Header.Get("Retry-After") != "7" {
				t.Fatalf("403 conversion = %+v, %t", resp, ok)
			}
			got, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(got) != body {
				t.Fatalf("bounded JSON lost provider evidence: %s", got)
			}
		}
	})
	t.Run("503 keeps transport error semantics", func(t *testing.T) {
		if _, ok := handshakeAccountErrorHTTPResponse(makeErr(http.StatusServiceUnavailable, `{"error":{"message":"x"}}`)); ok {
			t.Fatal("503 should not convert")
		}
	})
	t.Run("503 cloudflare edge challenge routes through account-neutral HTTP handler", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Header:     http.Header{"Cf-Mitigated": []string{"challenge"}},
			Body:       io.NopCloser(strings.NewReader("<html>cf_chl_opt</html>")),
		}
		got, ok := handshakeAccountErrorHTTPResponse(formatDialHandshakeError(websocket.ErrBadHandshake, resp))
		if !ok || got.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("503 edge challenge conversion = %+v, %t", got, ok)
		}
		got.Body.Close()
	})

	t.Run("plain errors pass through", func(t *testing.T) {
		if _, ok := handshakeAccountErrorHTTPResponse(errors.New("dial tcp timeout")); ok {
			t.Fatal("plain error should not convert")
		}
		if _, ok := handshakeAccountErrorHTTPResponse(formatDialHandshakeError(errors.New("dial tcp timeout"), nil)); ok {
			t.Fatal("no-response handshake error should not convert")
		}
	})
}
