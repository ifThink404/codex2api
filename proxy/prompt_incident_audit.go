package proxy

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/anticyber"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

var incidentUAProduct = regexp.MustCompile(`(?i)(codex[ _-]desktop|codex_cli_rs|codex-cli|codex_vscode|codex|claude-code|claude-cli|openai-node|openai-python|python-requests|curl|postmanruntime|edg|chrome|chromium|firefox|version|mozilla)/([0-9a-z.+_-]{1,64})`)

func incidentAuditLabel(s string, limit int) string {
	text, _ := promptfilter.IncidentExcerpt(s, limit)
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, text)
}
func (h *Handler) captureIncidentAudit(c *gin.Context, i *database.PromptPolicyIncidentInput) {
	view := incidentRequestInput(c, i.Endpoint)
	turn := antiCyberTurnForContext(c)
	if turn != nil && turn.built && (turn.blocked || turn.input.InternalHelper ||
		i.RequestCorrelationID == "" || i.RequestCorrelationID != turn.input.RequestID) {
		view.AntiCyberAuditOnly = true
	}
	// The small audit reader can exhaust its budget on tools or old history
	// even when the guard already extracted a complete current message.
	// Use only the same turn, never the previous WebSocket frame.
	if turn != nil && turn.built && !view.AntiCyberAuditOnly && i.UpstreamErrorCode == "cyber_policy" {
		// Replay can reuse the existing New API user column only when the
		// live guard independently saw the same signed identity and session.
		view.AntiCyberVerified = i.NewAPIUserID != "" && i.NewAPIUserID == turn.input.VerifiedUserID &&
			i.APIKeyID == turn.input.APIKeyID && i.SessionHash != "" && i.SessionHash == turn.input.SessionHash &&
			(i.NewAPIPolicyStatus == "verified" || i.NewAPIPolicyStatus == "signed_response")
		if view.Kind == "scan_budget" {
			recoverCyberAudit(&view, turn.input.Segments)
		} else if (view.Kind == "current_user" || view.Kind == "context_only") && view.RecentUser != "" &&
			!view.PromptTruncated && !view.RecentUserTruncated && (view.PromptText == "" || promptfilter.IsContinuationOnly(view.PromptText)) {
			// Truncation of an unrelated tool output can make BuildEnvelope
			// omit the linked message. Trust the reader's explicit user slot.
			found := false
			for _, seg := range turn.input.Segments {
				if seg.Origin == promptfilter.OriginHistory || seg.Truncated {
					found = true
					break
				}
			}
			if !found {
				turn.input.Segments = append(turn.input.Segments, anticyber.SegmentInput{Origin: promptfilter.OriginHistory, Role: "user", Text: view.RecentUser})
			}
		}
	}
	h.fillIncidentAudit(c, i, view)
}

func recoverCyberAudit(view *promptfilter.IncidentInput, segments []anticyber.SegmentInput) {
	var current, previous string
	for _, s := range segments {
		if s.Role != "user" || s.Truncated {
			view.AntiCyberAuditOnly = true
			return
		}
		switch s.Origin {
		case promptfilter.OriginCurrentUser:
			if current != "" {
				// Do not turn one part into a complete task.
				view.AntiCyberAuditOnly = true
				return
			}
			current = strings.TrimSpace(s.Text)
		case promptfilter.OriginHistory:
			if previous != "" {
				view.AntiCyberAuditOnly = true
				return
			}
			previous = s.Text
		default:
			view.AntiCyberAuditOnly = true
			return
		}
	}
	if current != "" {
		view.Kind = "current_user"
		view.PromptText, view.PromptTruncated = promptfilter.IncidentExcerpt(current, 12*1024)
		if view.PromptTruncated || !promptfilter.IsContinuationOnly(current) {
			return
		}
	}
	if previous != "" {
		view.RecentUser, view.RecentUserTruncated = promptfilter.IncidentExcerpt(previous, 2048)
		if current == "" {
			view.Kind = "context_only"
		}
	}
}

func (h *Handler) fillIncidentAudit(c *gin.Context, i *database.PromptPolicyIncidentInput, view promptfilter.IncidentInput) {
	if view.Kind == "scan_budget" && i.PromptText != "" {
		// New rows with no verified full task remain audit-only. Only legacy
		// excerpts need the tightly scoped corroboration fallback on replay.
		view.AntiCyberAuditOnly = true
		view.Kind = "saved_excerpt"
		view.PromptFromIncident = true
	}
	if view.PromptText != "" && view.PromptText == i.PromptText {
		view.PromptText = ""
		view.PromptFromIncident = true
	}
	view.AntiCyberAuditOnly = view.AntiCyberAuditOnly || !CurrentAntiCyberConfig().AllowsIncidentReplay()
	i.RequestEvidenceJSON = string(view.BoundedJSON())
	a := &database.IncidentAudit{UASource: "http_header", UAState: "unknown", RequestType: "unknown", EvidenceKind: view.Kind, HasTools: len(view.Tools) > 0, Truncated: view.Truncated}
	for _, segment := range view.Context {
		if segment.Origin == promptfilter.OriginToolArguments || segment.Origin == promptfilter.OriginToolOutput {
			a.HasTools = true
		}
	}
	i.Audit = a
	if c.Request == nil {
		return
	}
	if isResponsesWebSocketUpgradeRequest(c.Request) {
		a.UASource = "ws_handshake"
	}
	raw := c.GetHeader("User-Agent")
	a.ClientUA = incidentAuditLabel(raw, maxUsageLogUserAgentLength)
	a.ClientUATruncated = len(raw) > maxUsageLogUserAgentLength
	if len(c.Request.Header.Values("User-Agent")) > 1 {
		a.ClientUA = ""
		a.UASource = "ambiguous"
	}
	a.Originator = incidentAuditLabel(c.GetHeader("Originator"), 96)
	if a.ClientUA != "" {
		a.UAFamily = "other"
		priority := 0
		for _, m := range incidentUAProduct.FindAllStringSubmatch(a.ClientUA, 16) {
			family := strings.ReplaceAll(strings.ToLower(m[1]), " ", "_")
			rank := 4
			switch family {
			case "mozilla":
				rank = 1
			case "version":
				if !strings.Contains(strings.ToLower(a.ClientUA), "safari/") {
					continue
				}
				family = "safari"
				rank = 2
			case "chrome", "chromium", "firefox":
				rank = 2
			case "edg":
				family = "edge"
				rank = 3
			}
			if rank > priority {
				a.UAFamily = family
				a.UAVersion = m[2]
				priority = rank
			}
		}
		l := strings.ToLower(a.ClientUA)
		switch {
		case strings.Contains(l, "windows"):
			a.OS = "Windows"
		case strings.Contains(l, "android"):
			a.OS = "Android"
		case strings.Contains(l, "iphone") || strings.Contains(l, "ipad"):
			a.OS = "iOS"
		case strings.Contains(l, "mac os") || strings.Contains(l, "darwin") || strings.Contains(l, "macos"):
			a.OS = "macOS"
		case strings.Contains(l, "linux"):
			a.OS = "Linux"
		}
	}
	if up, ok := upstreamUserAgentAudit(c.Request.Context()); ok {
		a.UpstreamUA = incidentAuditLabel(up, maxUsageLogUserAgentLength)
		a.UpstreamUATruncated = len(up) >= maxUsageLogUserAgentLength
		if a.UASource != "ambiguous" {
			a.UAState = "unchanged"
			if a.UpstreamUATruncated || a.ClientUATruncated {
				a.UAState = "unknown"
			}
			if up != normalizeUsageLogUserAgent(raw) {
				a.UAState = "rewritten"
			}
		}
	}
	if v, _ := c.Get(usageRequestDiagnosticsContextKey); v != nil {
		if s, ok := v.(*usageRequestDiagnostics); ok && s != nil {
			a.RequestType = classifyUsageRequestType(s.Resolved, s.Dispatch, strings.HasSuffix(i.Endpoint, "/compact"), "")
			if s.Resolved != nil {
				a.ThreadSource = incidentAuditLabel(s.Resolved.ThreadSource, 96)
				if s.Resolved.SubagentKind != "" || s.Resolved.ThreadSource == "subagent" {
					a.RequestType = "subagent"
				}
			}
		}
	}
	if state := promptRequestSecurityState(c); state != nil && state.configReady && state.configOwner == h {
		a.RuleVersion = promptPolicyRuleVersion(state.config)
	}
	s := snapshotUpstreamTrace(c.Request.Context())
	if s.accountID != i.AccountID || s.Transport == nil {
		return
	}
	t := s.Transport
	a.UpstreamRequestID = incidentAuditLabel(s.UpstreamRequestID, 128)
	a.EgressKind = incidentAuditLabel(t.EgressKind, 64)
	a.PublicIPStatus = incidentAuditLabel(t.PublicEgressIPStatus, 64)
	a.ProxyNode = incidentAuditLabel(firstNonEmptyString(t.ProxyEndpoint, t.ProxyName), 192)
	if t.ProxyID > 0 {
		a.ProxyID = t.ProxyID
		if a.ProxyNode == "" {
			a.ProxyNode = strconv.FormatInt(t.ProxyID, 10)
		}
	}
	if t.SIWC != nil && t.SIWC.Agent != nil {
		a.Registration = incidentAuditLabel(t.SIWC.Agent.RegistrationID, 128)
	} else if t.CapacityAdmission != nil && t.CapacityAdmission.Agent != nil {
		a.Registration = incidentAuditLabel(t.CapacityAdmission.Agent.RegistrationID, 128)
	}
	if h.store != nil && a.Registration != "" {
		if account := h.store.FindByID(i.AccountID); account != nil {
			a.Route = account.SIWCIncidentRouteGroup(a.Registration)
		}
	}
}

func (h *Handler) auditRawRelayObservation(c *gin.Context, u *database.UsageLogInput, d *rawRelayDiagnostic, o *rawRelayUsageObserver, body []byte) {
	applyRawRelayObservation(u, d, o, body)
	if !o.cyberRefusal || (u.StatusCode < 400 && d.StreamOutcome != "failed" && o.responseStatus != "failed") || h.db == nil {
		return
	}
	a := h.capturePromptFilterAuditContext(c)
	r := h.capturePromptPolicyRoutingSnapshot(u.AccountID, a.APIKeyID)
	view := promptfilter.ReadIncidentInput(borrowedJSONString(body), u.Endpoint)
	transport := "http"
	if o.stream {
		transport = "sse"
	}
	i := database.PromptPolicyIncidentInput{IncidentID: uuid.NewString(), RequestCorrelationID: ensurePromptPolicyRequestCorrelationID(c), ObservedAt: time.Now().UTC(), AttemptIndex: u.AttemptIndex, StatusCode: u.StatusCode,
		Transport: transport, Endpoint: u.Endpoint, Protocol: string(promptfilter.ProtocolForEndpoint(u.Endpoint)), Provider: "raw_relay", Model: u.Model, AccountID: u.AccountID, AccountName: r.AccountName, AccountPlatform: r.AccountPlatform,
		AccountGroupIDs: r.AccountGroupIDs, AccountGroupNames: r.AccountGroupNames, APIKeyID: a.APIKeyID, APIKeyName: a.APIKeyName, APIKeyMasked: a.APIKeyMasked, APIKeyAllowedGroupIDs: r.APIKeyAllowedGroupIDs, APIKeyAllowedGroupNames: r.APIKeyAllowedGroupNames,
		NewAPIPolicyStatus: a.NewAPIPolicyStatus, NewAPIPlatform: a.NewAPIPlatform, NewAPIUserID: a.NewAPIUserID, SessionHash: a.SessionHash, UpstreamErrorCode: "cyber_policy",
		UpstreamError: incidentAuditLabel(o.errorMessage, 8192), LocalEvaluationState: database.PromptPolicyEvaluationNotRun, PromptText: view.PromptText, PromptAvailable: view.PromptText != ""}
	i.PromptFingerprint = promptfilter.PromptEvidenceFingerprint(view.PromptText)
	i.PromptPreview, _ = promptfilter.IncidentExcerpt(view.PromptText, 2000)
	i.PromptIncidentDevice = promptIncidentDevice(c, a.APIKeyID)
	h.fillIncidentAudit(c, &i, view)
	u.UpstreamErrorKind = "cyber_policy"
	if h.db.EnqueueRawRelayIncident(i) {
		u.PromptPolicyIncidentID = i.IncidentID
	}
}
