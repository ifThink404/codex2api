package proxy

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

const (
	siwcEdgeWASMWSFailure     = "edge_wasm_ws_upgrade"
	siwcWSRecoveryUnavailable = "ws_recovery_unavailable"
)

// Only the failed SIWC Upgrade can attest this shape before header filtering.
// It leaves the denial in force and excludes it from credential health.
func siwcEdgeWASMUpgradeRejected(resp *http.Response, endpoint string) bool {
	if resp == nil || resp.StatusCode != http.StatusForbidden || resp.Body == nil || resp.ContentLength != 0 ||
		len(resp.TransferEncoding) != 0 || len(resp.Trailer) != 0 || resp.Uncompressed {
		return false
	}
	req := resp.Request
	if req == nil || req.Method != http.MethodGet || req.URL == nil || req.URL.String() != endpoint ||
		!strings.EqualFold(req.Header.Get("Connection"), "Upgrade") || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return false
	}
	h := resp.Header
	single := func(key string) string {
		if values := h.Values(key); len(values) == 1 {
			return strings.TrimSpace(values[0])
		}
		return ""
	}
	if !strings.Contains(strings.ToLower(single("Server")), "cloudflare") || single("Cf-Ray") == "" ||
		!strings.EqualFold(single("X-OpenAI-Proxy-Wasm"), "v0.1") || single("Content-Length") != "0" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(single("Content-Type"))
	if err != nil || mediaType != "text/plain" {
		return false
	}
	for name, values := range h {
		name = strings.ToLower(name)
		switch name {
		case "trailer":
			for _, value := range values {
				if strings.TrimSpace(value) != "" {
					return false
				}
			}
		case "transfer-encoding", "content-encoding", "cf-mitigated",
			"www-authenticate", "proxy-authenticate", "retry-after", "retry-after-ms", "content-location", "location":
			return false
		}
		upstreamPolicy := (strings.HasPrefix(name, "x-") || strings.HasPrefix(name, "openai-") || strings.HasPrefix(name, "cf-")) && strings.Contains(name, "policy")
		if strings.Contains(name, "error") || strings.Contains(name, "quota") || strings.Contains(name, "challenge") ||
			strings.Contains(name, "ratelimit") || strings.Contains(name, "rate-limit") || strings.Contains(name, "blocked") || strings.Contains(name, "json") ||
			upstreamPolicy || strings.HasPrefix(name, "cf-chl-") || strings.HasPrefix(name, "x-codex-primary-") || strings.HasPrefix(name, "x-codex-secondary-") {
			return false
		}
	}
	// coder/websocket has already buffered the failed handshake. Peek at one
	// byte and return it to the existing reader, preserving its Close method.
	var first [1]byte
	n, readErr := resp.Body.Read(first[:])
	if n != 0 {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(first[:n]), resp.Body), resp.Body}
	}
	return n == 0 && readErr == io.EOF
}

func keepAccountAvailableAfterHTTPError(status int, body []byte) bool {
	return auth.KeepAccountsAvailableOnUnknownErrors() && transientForbidden(status, body)
}

// A parent may also serve native requests. Only an executor-attested SIWC
// attempt delegates ordinary 403 recovery to its child authorization.
func isSIWCChildTransientForbidden(resp *http.Response, status int, body []byte) bool {
	return status == http.StatusForbidden && SIWCResponseDiagnostic(resp) != nil && transientForbidden(status, body)
}

func transientForbidden(status int, body []byte) bool {
	if status != http.StatusForbidden {
		return false
	}
	if providerErrorHasMarker(body, "account_deactivated") || IsDeactivatedWorkspaceError(body) || IsAgentRuntimeDeletedError(body) || IsGrokPermanentDenialError(body) || IsUsageLimitReachedError(body) || hasPrivateSIWCError(body, "") {
		return false
	}
	for _, path := range []string{"error.code", "code", "response.error.code"} {
		switch transportFailureCodeCategory(gjson.GetBytes(body, path).String()) {
		case "authentication", "credential_expired", "account_disabled", "identity_verification_required", "usage_limit_exhausted", "quota_exhausted":
			return false
		}
	}
	return true
}

// The explicit 403 switch takes precedence over bounded and continuous retries.
func forbiddenRetryDisabled(status int) bool {
	return status == http.StatusForbidden && CurrentRuntimeSettings().ForbiddenRetryDisabled
}

func forbiddenRequestRetryDisabled(err error) bool {
	status, _, ok := continuousRetryHTTPErrorDetails(err)
	return ok && forbiddenRetryDisabled(status)
}

// Read only complete provider error envelopes. In particular, gjson can extract
// fields from a truncated document, which is insufficient evidence for a ban.
func providerErrorObject(body []byte) gjson.Result {
	if !gjson.ValidBytes(body) {
		return gjson.Result{}
	}
	root := gjson.ParseBytes(body)
	if !root.IsObject() {
		return gjson.Result{}
	}
	for _, path := range []string{"error", "response.error", "response.status_details.error", "detail"} {
		if err := root.Get(path); err.IsObject() {
			return err
		}
	}
	return root
}

func providerErrorHasMarker(body []byte, marker string) bool {
	err := providerErrorObject(body)
	for _, field := range []string{"code", "type"} {
		value := err.Get(field)
		if value.Type == gjson.String && strings.EqualFold(strings.TrimSpace(value.Str), marker) {
			return true
		}
	}
	return false
}

func IsDeactivatedWorkspaceError(body []byte) bool {
	return providerErrorHasMarker(body, "deactivated_workspace")
}

func isMissingScopeUnauthorized(body []byte) bool {
	return providerErrorHasMarker(body, "missing_scope")
}

func childCredentialRejected(resp *http.Response) bool {
	return resp != nil && resp.Request != nil && auth.SIWCAgentCredentialRejected(resp.Request.Context())
}

// ScopedUnauthorized reports whether the 401 belongs to an operation or an
// executor-attested child grant. Neither is a parent credential failure.
func ScopedUnauthorized(resp *http.Response, body []byte) bool {
	return resp != nil && resp.StatusCode == http.StatusUnauthorized &&
		(isMissingScopeUnauthorized(body) || childCredentialRejected(resp))
}

// Provider entitlement messages are matched in full. Validation prose
// quoting one of these messages cannot put an unrelated model on cooldown.
var codexUnsupportedModelMessage = regexp.MustCompile(`(?i)^(?:the ['"]([a-z0-9][a-z0-9._:/-]*)['"]|this) model is not supported when using codex(?: with a chatgpt account)?\.?$`)
var codexNamedAccessDenialMessage = regexp.MustCompile(`(?i)^(?:(?:the|this) (?:account|workspace)|your (?:account|workspace)|you) (?:does not|do not) have access to (?:the )?model ['"]?([a-z0-9][a-z0-9._:/-]*?)['"]?\.?$`)
var codexUnknownProviderMessage = regexp.MustCompile(`(?i)^unknown provider for model(?: ['"]?([a-z0-9][a-z0-9._:/-]*?)['"]?)?\.?$`)

// codexModelEntitlement returns the model named by a provider denial, if any.
func codexModelEntitlement(body []byte) (string, bool) {
	err := providerErrorObject(body)
	if !err.IsObject() {
		return "", false
	}
	denied := false
	for _, field := range []string{"code", "type"} {
		switch strings.ToLower(strings.TrimSpace(err.Get(field).Str)) {
		case "model_not_supported", "unsupported_model", "model_not_available", "model_access_denied", "model_not_entitled":
			denied = true
		}
	}
	message := err.Get("message")
	if !message.Exists() {
		message = err.Get("detail") // Codex also returns {"detail":"The '...' model ..."}.
	}
	model := strings.TrimSpace(err.Get("model").Str)
	if message.Type == gjson.String {
		for _, pattern := range []*regexp.Regexp{codexUnsupportedModelMessage, codexUnknownProviderMessage, codexNamedAccessDenialMessage} {
			match := pattern.FindStringSubmatch(strings.TrimSpace(message.Str))
			if len(match) == 0 {
				continue
			}
			denied = true
			if match[1] != "" {
				if model != "" && !strings.EqualFold(model, match[1]) {
					return "", false
				}
				model = match[1]
			}
			break
		}
	}
	if !denied {
		return "", false
	}
	// An outer provider envelope can identify the model separately from error.
	for _, field := range []string{"model", "response.model"} {
		if value := gjson.GetBytes(body, field); value.Type == gjson.String && value.Str != "" {
			if model != "" && !strings.EqualFold(model, value.Str) {
				return "", false
			}
			model = value.Str
		}
	}
	return model, true
}

// IsCodexModelUnsupportedError is also used by administrative model probes.
func IsCodexModelUnsupportedError(body []byte) bool {
	return isCodexModelUnsupportedError(body)
}

func isCodexModelUnsupportedError(body []byte) bool {
	_, denied := codexModelEntitlement(body)
	return denied
}

func codexUnsupportedModelFromBody(body []byte) string {
	model, _ := codexModelEntitlement(body)
	return model
}

// accountNeutralFailure identifies failures whose scope is narrower than the
// selected account. A child rejection can be retried using a healthy sibling.
func accountNeutralFailure(status int, body []byte, resp *http.Response, model string) string {
	switch status {
	case http.StatusUnauthorized:
		if isMissingScopeUnauthorized(body) {
			return "missing_scope"
		}
		if childCredentialRejected(resp) {
			return "siwc_child_unauthorized"
		}
	case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		if status == http.StatusForbidden && len(body) == 0 {
			if info := SIWCResponseDiagnostic(resp); info != nil {
				if info.recoveryUnavailable {
					return siwcWSRecoveryUnavailable
				}
				if info.edgeWASMWSRejection {
					return siwcEdgeWASMWSFailure
				}
			}
		}
		if upstreamEdgeChallenge(status, body, resp) {
			return "edge_challenge"
		}
		if status == http.StatusForbidden && providerErrorHasMarker(body, "unusual_activity") {
			return "unusual_activity"
		}
	case http.StatusBadRequest:
		if model != "" {
			if denied, ok := codexModelEntitlement(body); ok && denied != "" && !strings.EqualFold(denied, model) {
				return "model_mismatch"
			}
		}
	}
	return ""
}

func upstreamEdgeChallenge(status int, body []byte, resp *http.Response) bool {
	if resp == nil {
		return isCloudflareChallenge(status, body)
	}
	if reader, ok := resp.Body.(*responsePrivacyBody); ok && reader.edgeChallenge {
		return true
	}
	return isCloudflareChallenge(status, body, resp.Header)
}

// IsUpstreamEdgeChallenge reports whether an HTTP status, body, and headers
// represent a Cloudflare/edge challenge (403, 429, or 503) rather than an
// account credential or quota failure.
func IsUpstreamEdgeChallenge(status int, body []byte, header http.Header) bool {
	return isCloudflareChallenge(status, body, header)
}
