package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/codex2api/security/promptfilter"
	"github.com/tidwall/gjson"
	"golang.org/x/net/http/httpguts"
)

// ResponseHeaderPreview is an administrator-only diagnostic copy. Set-Cookie is
// intentionally visible; request credentials and other sensitive headers stay redacted.
// Each group is bounded after JSON encoding: 16 KiB for a manual test, 4 KiB for logs.
type ResponseHeaderPreview struct {
	Headers []ResponseHeaderEntry `json:"headers"`
	Omitted bool                  `json:"omitted,omitempty"`
}

type ResponseHeaderEntry struct {
	Name       string                  `json:"name"`
	Value      string                  `json:"value"`
	Redacted   bool                    `json:"redacted,omitempty"`
	Truncated  bool                    `json:"truncated,omitempty"`
	ValueHash  string                  `json:"value_hash,omitempty"`
	ValueBytes int                     `json:"value_bytes,omitempty"`
	Cookies    []ResponseCookiePreview `json:"cookies,omitempty"`
}

type ResponseCookiePreview struct {
	Name       string `json:"name"`
	ValueHash  string `json:"value_hash"`
	ValueBytes int    `json:"value_bytes"`
}

func responseHeaderFingerprint(values []string) string {
	digest := sha256.New()
	for i, value := range values {
		if i > 0 {
			_, _ = io.WriteString(digest, "\n")
		}
		_, _ = io.WriteString(digest, value)
	}
	return hex.EncodeToString(digest.Sum(nil)[:8])
}

// CaptureResponseHeaderPreview returns an immutable snapshot. Repeated metadata
// updates replace the same header without mutating a previous attempt's snapshot.
func CaptureResponseHeaderPreview(previous *ResponseHeaderPreview, headers http.Header, usageLog bool, redact func(string) string) *ResponseHeaderPreview {
	return captureResponseHeaderPreview(previous, headers, usageLog, false, redact)
}

func browserDiagnosticHeader(name string) bool {
	switch name {
	case "cookie", "set-cookie", "content-security-policy", "content-security-policy-report-only",
		"strict-transport-security", "permissions-policy", "referrer-policy", "x-content-type-options",
		"x-frame-options", "x-xss-protection", "report-to", "reporting-endpoints", "nel":
		return true
	}
	return strings.HasPrefix(name, "access-control-") || strings.HasPrefix(name, "cross-origin-")
}

func captureResponseHeaderPreview(previous *ResponseHeaderPreview, headers http.Header, usageLog, compact bool, redact func(string) string) *ResponseHeaderPreview {
	if len(headers) == 0 {
		return previous
	}
	maxHeaders, maxValue, budget := 128, 2048, 16<<10
	if usageLog {
		maxHeaders, maxValue, budget = 64, 256, 4<<10
	}
	result := &ResponseHeaderPreview{}
	entries := make(map[string]ResponseHeaderEntry)
	if previous != nil {
		result.Omitted = previous.Omitted
		for _, entry := range previous.Headers {
			if compact && browserDiagnosticHeader(entry.Name) {
				result.Omitted = true
				continue
			}
			entries[entry.Name] = entry
		}
	}
	grouped := make(http.Header, len(headers))
	originalKeys := make([]string, 0, len(headers))
	for key := range headers {
		if compact && browserDiagnosticHeader(strings.ToLower(key)) {
			result.Omitted = true
			continue
		}
		originalKeys = append(originalKeys, key)
	}
	sort.Strings(originalKeys)
	for _, key := range originalKeys {
		name := strings.ToLower(key)
		grouped[name] = append(grouped[name], headers[key]...)
	}
	keys := make([]string, 0, len(grouped))
	for name := range grouped {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, key := range keys {
		name := strings.ToLower(key)
		if len(name) > 256 {
			result.Omitted = true
			continue
		}
		// A single metadata frame may contain both canonical and lowercase keys.
		values := grouped[key]
		rawSize := max(0, len(values)-1)
		for _, value := range values {
			rawSize += len(value)
		}
		entry := ResponseHeaderEntry{Name: name}
		valueLimit := maxValue
		switch {
		case name == "set-cookie":
			// The administrator explicitly needs cookie values and attributes.
			// Keep the existing bounded log envelope and comparison fingerprints.
			cookieLimit := 32
			if usageLog {
				cookieLimit = 8
			}
			valueLimit = 2048
			_, entry.Cookies, _ = responseCookieNames(name, values, cookieLimit)
			entry.Value, entry.Truncated = boundedResponseHeaderValues(values, valueLimit)
		case name == "cookie":
			cookieLimit := 32
			if usageLog {
				cookieLimit = 8
			}
			entry.Value, entry.Cookies, entry.Truncated = responseCookieNames(name, values, cookieLimit)
			entry.Redacted = true
		case responseHeaderSensitive(name, usageLog):
			entry.Value, entry.Redacted = "[REDACTED]", true
		case rawSize > 8192:
			// Do not truncate raw secrets before redaction: a cut token could
			// otherwise survive the exact-value sanitizer.
			entry.Value, entry.Truncated = "[OMITTED: oversized value]", true
		default:
			raw := strings.Join(values, "\n")
			value := raw
			if redact != nil {
				value = redact(value)
			}
			value = promptfilter.RedactSensitive(responseHeaderURLCredentials.ReplaceAllString(value, "${1}[REDACTED]@"))
			entry.Value, entry.Redacted = value, value != raw
		}
		if len(entry.Value) > valueLimit {
			entry.Value = boundedHeaderText(entry.Value, valueLimit)
			entry.Truncated = true
		}
		if entry.Redacted || entry.Truncated || name == "set-cookie" {
			entry.ValueHash, entry.ValueBytes = responseHeaderFingerprint(values), rawSize
		}
		entries[name] = entry
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	// Reserve space for the envelope and an omission flag.
	used := 48
	for _, name := range names {
		entry := entries[name]
		encoded, _ := json.Marshal(entry)
		if len(result.Headers) >= maxHeaders || used+len(encoded)+1 > budget {
			result.Omitted = true
			continue
		}
		result.Headers = append(result.Headers, entry)
		used += len(encoded) + 1
	}
	return result
}

// Bound before joining so an oversized upstream cookie cannot allocate its full
// value merely to build an administrator preview.
func boundedResponseHeaderValues(values []string, limit int) (string, bool) {
	var out strings.Builder
	for i, value := range values {
		if i > 0 {
			out.WriteByte('\n')
		}
		remaining := max(0, limit+1-out.Len())
		out.WriteString(value[:min(len(value), remaining)])
		if out.Len() > limit {
			return boundedHeaderText(out.String(), limit), true
		}
	}
	return out.String(), false
}

func boundedHeaderText(value string, limit int) string {
	end := min(len(value), max(0, limit-3))
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end] + "..."
}

var responseHeaderNameNormalizer = strings.NewReplacer("-", "", "_", "")
var responseHeaderURLCredentials = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^\s/]+@`)

func responseHeaderSensitive(name string, usageLog bool) bool {
	normalized := responseHeaderNameNormalizer.Replace(name)
	for _, marker := range []string{"authorization", "cookie", "apikey", "secret", "password", "credential", "attestation", "signature", "sessionkey"} {
		if strings.Contains(normalized, marker) {
			// This header is an error code, not a bearer credential.
			return name != "x-openai-authorization-error"
		}
	}
	if strings.HasSuffix(normalized, "token") || strings.Contains(normalized, "accesstoken") || strings.Contains(normalized, "refreshtoken") {
		return true
	}
	switch normalized {
	case "xerrorjson", "authenticationinfo", "proxyauthenticationinfo", "chatgptaccountid",
		"openaiorganization", "openaiproject", "oaideviceid", "xdeviceid", "sessionid", "xsessionid",
		"xcodexturnmetadata":
		return true
	case "xcodexturnstate":
		return usageLog // Keep the existing explicit administrator test preview.
	}
	return false
}

// Preserve names and value fingerprints independently of cookie attributes.
// Cookie request headers use the redacted text; Set-Cookie uses the hashes only.
func responseCookieNames(header string, values []string, limit int) (string, []ResponseCookiePreview, bool) {
	var names []string
	var cookies []ResponseCookiePreview
	truncated := false
	add := func(part string) {
		if len(names) >= limit {
			truncated = true
			return
		}
		name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || name == "" || len(name) > 128 || !httpguts.ValidHeaderFieldName(name) {
			return
		}
		for _, ch := range name {
			if ch < 33 || ch > 126 {
				return
			}
		}
		names = append(names, name+"=[REDACTED]")
		value = strings.Trim(value, "\"")
		cookies = append(cookies, ResponseCookiePreview{Name: name, ValueHash: responseHeaderFingerprint([]string{value}), ValueBytes: len(value)})
	}
	for _, value := range values {
		if header == "set-cookie" {
			first, _, _ := strings.Cut(value, ";")
			add(first)
		} else {
			for part := range strings.SplitSeq(value, ";") {
				add(part)
			}
		}
	}
	if len(names) == 0 {
		return "[REDACTED]", nil, truncated
	}
	return strings.Join(names, "\n"), cookies, truncated
}

func captureUsageResponseHeaders(previous *ResponseHeaderPreview, headers http.Header, secrets []string, compact ...bool) *ResponseHeaderPreview {
	return captureResponseHeaderPreview(previous, headers, true, len(compact) != 0 && compact[0], func(value string) string {
		for _, secret := range secrets {
			if secret == "" {
				continue
			}
			if len(secret) >= 8 {
				value = strings.ReplaceAll(value, secret, "[REDACTED]")
			} else if value == secret {
				value = "[REDACTED]"
			}
		}
		return value
	})
}

// ResponseMetadata observes the original metadata before an adapter removes
// private fields from the client-facing stream. Ordinary text frames do no work.
func (observer *TransportObserver) ResponseMetadata(payload []byte) {
	if observer == nil {
		return
	}
	observer.observeResponseMetadata(gjson.GetBytes(payload, "type").String(), payload)
}

func (observer *TransportObserver) observeResponseMetadata(kind string, payload []byte) {
	if observer == nil {
		return
	}
	switch kind {
	case "codex.response.metadata", "response.metadata", "responsesapi.response.metadata":
		headers := ResponseMetadataHeaders(gjson.GetBytes(payload, "headers"))
		observer.update(func(diagnostic *UpstreamTransportDiagnostic) {
			diagnostic.MetadataResponseHeaders = captureUsageResponseHeaders(diagnostic.MetadataResponseHeaders, headers, observer.attempt.headerSecrets, observer.audit.compactDetails())
		})
	}
}

// ResponseMetadataHeaders preserves repeated values in WS/SSE metadata frames,
// notably multiple Set-Cookie lines. Other JSON types are not header values.
func ResponseMetadataHeaders(node gjson.Result) http.Header {
	if !node.IsObject() {
		return nil
	}
	headers := make(http.Header)
	node.ForEach(func(key, value gjson.Result) bool {
		if value.Type == gjson.String {
			headers.Add(key.String(), value.String())
		} else if value.IsArray() {
			value.ForEach(func(_, item gjson.Result) bool {
				if item.Type == gjson.String {
					headers.Add(key.String(), item.String())
				}
				return true
			})
		}
		return true
	})
	return headers
}
