package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/codex2api/auth"
	"github.com/codex2api/security"
	"html"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const personalCreditErrorBodyLimit = 8 << 10

// Admin-only bounded, redacted error response. No request headers or model content.
type PersonalCreditDiagnostic struct {
	Stage               string `json:"stage"`
	HTTPStatus          int    `json:"http_status,omitempty"`
	Kind                string `json:"kind"`
	Egress              string `json:"egress"`
	ProxyScheme         string `json:"proxy_scheme,omitempty"`
	ProxyHost           string `json:"proxy_host,omitempty"`
	ContentType         string `json:"content_type,omitempty"`
	RequestID           string `json:"request_id,omitempty"`
	UpstreamCode        string `json:"upstream_code,omitempty"`
	UpstreamMessage     string `json:"upstream_message,omitempty"`
	UpstreamBody        string `json:"upstream_body,omitempty"`
	BodyTruncated       bool   `json:"body_truncated,omitempty"`
	HeaderProfile       string `json:"header_profile,omitempty"`
	TLSProfile          string `json:"tls_profile,omitempty"`
	HeaderAttempts      int    `json:"header_attempts,omitempty"`
	CredentialKind      string `json:"credential_kind"`
	AccountIDOverridden bool   `json:"account_id_overridden,omitempty"`
}
type PersonalCreditError struct{ Diagnostic PersonalCreditDiagnostic }

func (e *PersonalCreditError) Error() string { return PersonalCreditFailureMessage(e.Diagnostic) }
func PersonalCreditFailureMessage(d PersonalCreditDiagnostic) string {
	stage := map[string]string{"query": "查询积分许可", "enable": "开启积分许可", "disable": "关闭积分许可", "verify": "回读确认积分许可"}[d.Stage]
	if stage == "" {
		stage = "积分许可请求"
	}
	reason := map[string]string{"challenge": "网站防护验证拦截，尚不能判定为授权失效", "html_rejection": "上游返回网页拒绝页面", "authentication": "上游拒绝了当前授权", "network": "网络连接失败，请核对代理协议与出口", "timeout": "连接或响应超时", "connection_reset": "连接被重置，请核对代理协议与出口", "invalid_response": "响应缺少有效的积分许可字段", "http_rejection": "上游拒绝请求"}[d.Kind]
	message := stage + "失败"
	if d.HTTPStatus > 0 {
		message += fmt.Sprintf("（HTTP %d）", d.HTTPStatus)
	}
	if reason != "" {
		message += "：" + reason
	}
	if d.UpstreamCode != "" {
		message += " [" + d.UpstreamCode + "]"
	}
	if d.UpstreamMessage != "" {
		message += "；" + d.UpstreamMessage
	}
	return message
}
func personalCreditFailure(a *auth.Account, route string, viaResin, enable bool, resp *http.Response, body []byte, networkErr error) error {
	d := PersonalCreditDiagnostic{Stage: "query", Kind: "http_rejection", Egress: "direct", CredentialKind: "unknown"}
	if enable {
		d.Stage = "enable"
	}
	if u, err := url.Parse(route); err == nil && u.Host != "" {
		d.Egress = "proxy"
		d.ProxyScheme = u.Scheme
		d.ProxyHost = u.Host
	}
	if viaResin {
		d.Egress = "resin"
		d.ProxyScheme = ""
		d.ProxyHost = ""
	}
	token := ""
	if a != nil {
		token = a.GetAccessToken()
		d.AccountIDOverridden = a.AccountIDOverridden()
		if parts := strings.Split(token, "."); len(parts) == 3 && len(parts[1]) <= 16384 {
			if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
				var claims map[string]json.RawMessage
				if json.Unmarshal(raw, &claims) == nil {
					var authorization map[string]json.RawMessage
					_ = json.Unmarshal(claims["https://api.openai.com/auth"], &authorization)
					if len(authorization["chatgpt_account_id"]) > 0 {
						d.CredentialKind = "codex_oauth"
					} else if len(authorization["encrypted_auth_metadata"]) > 0 {
						d.CredentialKind = "delegated"
					}
				}
			}
		}
	}
	safe := func(text string, limit int) string {
		if token != "" {
			text = strings.ReplaceAll(text, token, "[redacted]")
		}
		if route != "" {
			text = strings.ReplaceAll(text, route, "[proxy]")
		}
		if u, err := url.Parse(route); err == nil && u.User != nil {
			if password, ok := u.User.Password(); ok && password != "" {
				text = strings.ReplaceAll(text, password, "[redacted]")
			}
			if name := u.User.Username(); name != "" {
				text = strings.ReplaceAll(text, name, "[redacted]")
			}
		}
		return security.SafeTruncate(security.MaskSensitiveData(text), limit)
	}
	if networkErr != nil {
		d.Kind = "network"
		var timeout net.Error
		if errors.Is(networkErr, context.DeadlineExceeded) || (errors.As(networkErr, &timeout) && timeout.Timeout()) {
			d.Kind = "timeout"
		} else if strings.Contains(strings.ToLower(networkErr.Error()), "reset") {
			d.Kind = "connection_reset"
		}
		return &PersonalCreditError{d}
	}
	if resp != nil {
		d.HTTPStatus = resp.StatusCode
		d.ContentType = safe(resp.Header.Get("Content-Type"), 100)
		requestID := resp.Header.Get("X-Request-ID")
		if requestID == "" {
			requestID = resp.Header.Get("CF-Ray")
		}
		d.RequestID = safe(requestID, 128)
		if resp.StatusCode == 401 {
			d.Kind = "authentication"
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			d.UpstreamBody, d.BodyTruncated = personalCreditErrorBody(body, safe)
		}
	}
	var parsed map[string]json.RawMessage
	if json.Unmarshal(body, &parsed) == nil {
		envelope := parsed
		for _, key := range []string{"error", "detail"} {
			if raw := parsed[key]; len(raw) > 0 {
				var object map[string]json.RawMessage
				if json.Unmarshal(raw, &object) == nil && object != nil {
					envelope = object
					break
				}
				var message string
				if json.Unmarshal(raw, &message) == nil {
					d.UpstreamMessage = safe(message, 400)
				}
			}
		}
		for key, target := range map[string]*string{"code": &d.UpstreamCode, "message": &d.UpstreamMessage} {
			var value string
			if json.Unmarshal(envelope[key], &value) == nil {
				*target = safe(value, 400)
			}
		}
		d.UpstreamCode = security.SafeTruncate(d.UpstreamCode, 80)
	} else {
		lower := strings.ToLower(string(body))
		if strings.Contains(lower, "<html") || strings.Contains(lower, "<!doctype html") {
			d.Kind = "html_rejection"
		}
		if strings.Contains(lower, "cf-chl-") || strings.Contains(lower, "_cf_chl_opt") || strings.Contains(lower, "enable javascript and cookies to continue") || strings.Contains(lower, "just a moment") {
			d.Kind = "challenge"
		}
	}
	if resp != nil && strings.EqualFold(resp.Header.Get("CF-Mitigated"), "challenge") {
		d.Kind = "challenge"
	}
	if resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		d.Kind = "invalid_response"
		d.UpstreamCode = ""
		d.UpstreamMessage = ""
	}
	return &PersonalCreditError{d}
}

var personalCreditSensitiveText = regexp.MustCompile(`(?i)((?:authorization|proxy-authorization|cookie|set-cookie|session[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']?)[^\r\n"'<>]+`)
var personalCreditUnicodeEscape = regexp.MustCompile(`\\u[0-9a-fA-F]{4}`)

// Called only for failed setting requests. Preserve upstream details and error
// wording, while removing nested credentials, including Unicode-escaped keys.
func personalCreditErrorBody(body []byte, safe func(string, int) string) (string, bool) {
	truncated := len(body) > personalCreditErrorBodyLimit
	if truncated {
		body = body[:personalCreditErrorBodyLimit]
	}
	clean := func(s string) string {
		s = personalCreditSensitiveText.ReplaceAllString(s, "${1}[redacted]")
		return safe(s, personalCreditErrorBodyLimit)
	}
	var parsed interface{}
	text := ""
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.UseNumber()
	if json.Valid(body) && decoder.Decode(&parsed) == nil {
		var scrub func(interface{}) interface{}
		scrub = func(value interface{}) interface{} {
			switch v := value.(type) {
			case map[string]interface{}:
				for key, item := range v {
					name := strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(key))
					switch name {
					case "authorization", "proxyauthorization", "cookie", "setcookie", "accesstoken", "refreshtoken", "idtoken", "sessiontoken", "apikey", "password", "secret", "clientsecret":
						v[key] = "[redacted]"
					default:
						v[key] = scrub(item)
					}
				}
			case []interface{}:
				for i := range v {
					v[i] = scrub(v[i])
				}
			case string:
				return clean(v)
			}
			return value
		}
		redacted, _ := json.MarshalIndent(scrub(parsed), "", "  ")
		text = string(redacted)
	} else {
		// HTML is shown as text only; decode entities before credential masking.
		decoded := personalCreditUnicodeEscape.ReplaceAllStringFunc(string(body), func(s string) string {
			value, err := strconv.Unquote(`"` + s + `"`)
			if err != nil {
				return s
			}
			return value
		})
		text = clean(html.UnescapeString(decoded))
	}
	if len(text) > personalCreditErrorBodyLimit {
		truncated = true
		text = text[:personalCreditErrorBodyLimit]
		for !utf8.ValidString(text) && len(text) > 0 {
			text = text[:len(text)-1]
		}
	}
	return text, truncated
}
