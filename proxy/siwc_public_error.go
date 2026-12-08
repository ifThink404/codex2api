package proxy

import (
	"strings"

	"github.com/codex2api/internal/upstreamprivacy"
	"github.com/tidwall/gjson"
)

// SIWC admission errors identify the subscription route and its credentials.
// Match only protocol error fields, never user text or tool results. Prefixes
// also cover new provider codes without accidentally publishing them later.
func isPrivateSIWCErrorCode(code string) bool {
	code = strings.ToLower(strings.TrimSpace(code))
	return strings.HasPrefix(code, "subscription_sharing_") ||
		strings.HasPrefix(code, "chatpass_v2_") ||
		strings.HasPrefix(code, "siwc_")
}

func hasPrivateSIWCError(body []byte, fallbackCode string) bool {
	if isPrivateSIWCErrorCode(fallbackCode) {
		return true
	}
	root := gjson.ParseBytes(body)
	for _, path := range []string{"error", "response.error", "response.status_details.error", "detail", ""} {
		value := root
		if path != "" {
			value = root.Get(path)
		}
		if value.IsObject() && (isPrivateSIWCErrorCode(value.Get("code").String()) || isPrivateSIWCErrorCode(value.Get("type").String())) {
			return true
		}
	}
	return false
}

// Broader redaction belongs only at the public boundary; do not use message
// markers to change retry or account-health classification.
func hasPrivateSIWCPublicError(body []byte, fallbackCode string) bool {
	if isPrivateSIWCErrorCode(fallbackCode) || containsPrivateSIWCMarker(fallbackCode) {
		return true
	}
	root := gjson.ParseBytes(body)
	for _, path := range []string{"error", "response.error", "response.status_details.error", "detail", ""} {
		value := root
		if path != "" {
			value = root.Get(path)
		}
		if path != "" && value.Type == gjson.String && containsPrivateSIWCMarker(value.String()) {
			return true
		}
		if !value.IsObject() || path == "" && !value.Get("message").Exists() && !value.Get("code").Exists() && !value.Get("error_code").Exists() {
			continue
		}
		if isPrivateSIWCErrorCode(value.Get("code").String()) || isPrivateSIWCErrorCode(value.Get("type").String()) || containsPrivateSIWCMarker(value.Raw) {
			return true
		}
		if strings.Contains(value.Raw, `\u`) && hasEscapedPrivateSIWCMarker(value, 0) {
			return true
		}
	}
	return !root.IsObject() && !root.IsArray() && containsPrivateSIWCMarker(string(body))
}

func hasEscapedPrivateSIWCMarker(value gjson.Result, depth int) bool {
	return upstreamprivacy.PrivateErrorValue(value, depth)
}

// Error fields only: avoid a lowercase allocation or scanning successful model
// text. Private route names remain private even without "subscription".
func containsPrivateSIWCMarker(value string) bool {
	return upstreamprivacy.PrivateErrorRoute(value)
}
