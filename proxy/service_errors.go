package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const serviceErrorContextKey = "service_error_audit"

type serviceErrorAudit struct {
	started             time.Time
	recorded            atomic.Bool
	sessionRecorded     atomic.Bool
	autoLockFinished    atomic.Bool
	autoLockSettings    database.SessionAutoLockSettings
	finalUsageStatus    int
	finalUsageMessage   string
	finalUsageRequestID string
	finalUsageErrorKind string
	finalUsageStream    bool
	finalUsageAttempt   int
	streamAuditFinished atomic.Bool
	responseStatus      int
	responseError       *api.APIError
	observedStatus      int
	observedError       *api.APIError
	usageMu             sync.Mutex
	usageStatus         int
	usageError          string
	usageSucceeded      bool
	activityLease       *database.SessionActivityLease
	activityStarted     bool
	authenticated       bool
	websocket           bool
	apiKeyID            int64
	apiKeyName          string
}

type serviceErrorResponseWriter struct {
	gin.ResponseWriter
	mu   sync.Mutex
	body []byte
}

func (writer *serviceErrorResponseWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

// The audit wrapper adds a layer above Gin. Its promoted Flush method drops
// transport errors, so expose FlushError explicitly to the stream writer.
func (writer *serviceErrorResponseWriter) FlushError() error {
	if flusher, ok := writer.ResponseWriter.(interface{ FlushError() error }); ok {
		return flusher.FlushError()
	}
	writer.ResponseWriter.WriteHeaderNow()
	if wrapper, ok := writer.ResponseWriter.(interface{ Unwrap() http.ResponseWriter }); ok {
		return http.NewResponseController(wrapper.Unwrap()).Flush()
	}
	writer.ResponseWriter.Flush()
	return nil
}

func (writer *serviceErrorResponseWriter) capture(payload []byte) {
	if writer.Status() < 400 {
		return
	}
	writer.mu.Lock()
	defer writer.mu.Unlock()
	remaining := 8192 - len(writer.body)
	if remaining > 0 {
		writer.body = append(writer.body, payload[:min(remaining, len(payload))]...)
	}
}

func (writer *serviceErrorResponseWriter) Write(payload []byte) (int, error) {
	written, err := writer.ResponseWriter.Write(payload)
	writer.capture(payload[:written])
	return written, err
}

func (writer *serviceErrorResponseWriter) WriteString(payload string) (int, error) {
	written, err := writer.ResponseWriter.WriteString(payload)
	if writer.Status() >= 400 {
		writer.capture([]byte(payload[:min(written, 8192)]))
	}
	return written, err
}

func serviceErrorAuditForRequest(ctx *gin.Context) *serviceErrorAudit {
	if ctx == nil {
		return nil
	}
	value, _ := ctx.Get(serviceErrorContextKey)
	state, _ := value.(*serviceErrorAudit)
	return state
}

func resetServiceErrorFrame(ctx *gin.Context) {
	ctx.Set(upstreamErrorDiagnosticKey, nil)
	if previous := serviceErrorAuditForRequest(ctx); previous != nil {
		ctx.Set(serviceErrorContextKey, &serviceErrorAudit{
			started: time.Now(), authenticated: previous.authenticated, websocket: true,
			apiKeyID: previous.apiKeyID, apiKeyName: previous.apiKeyName,
		})
	}
	ctx.Set("x-model", "")
	ctx.Set(usageRequestDiagnosticsContextKey, nil)
	ctx.Set(sessionOperationsContextKey, nil)
}

func (handler *Handler) beginServiceErrorAudit(ctx *gin.Context) func() {
	if handler == nil || handler.db == nil || serviceErrorAuditForRequest(ctx) != nil {
		return func() {}
	}
	ctx.Set(serviceErrorContextKey, &serviceErrorAudit{started: time.Now()})
	api.SetErrorObserver(ctx, handler.recordObservedError)
	writer := &serviceErrorResponseWriter{ResponseWriter: ctx.Writer}
	ctx.Writer = writer
	return func() {
		defer handler.finishSessionAutoLock(ctx)
		defer handler.finishSessionActivity(ctx)
		handler.finishStreamErrorAudit(ctx)
		state := serviceErrorAuditForRequest(ctx)
		if writer.Status() < 400 || writer.Status() > 599 || state.websocket {
			handler.finishSessionErrorAudit(ctx)
			return
		}
		writer.mu.Lock()
		body := append([]byte(nil), writer.body...)
		writer.mu.Unlock()
		message, code, errorType := "Service request rejected", fmt.Sprintf("http_%d", writer.Status()), "server_error"
		if writer.Status() < 500 {
			errorType = string(api.ErrorTypeInvalidRequest)
		}
		switch writer.Status() {
		case http.StatusUnauthorized:
			errorType = string(api.ErrorTypeAuthentication)
		case http.StatusForbidden:
			errorType = string(api.ErrorTypePermission)
		case http.StatusNotFound:
			errorType = string(api.ErrorTypeNotFound)
		case http.StatusTooManyRequests:
			errorType = string(api.ErrorTypeRateLimit)
		}
		if gjson.ValidBytes(body) {
			parsed := gjson.ParseBytes(body)
			for _, fields := range []gjson.Result{parsed, parsed.Get("error")} {
				if value := fields.Get("message"); value.Type == gjson.String && value.String() != "" {
					message = value.String()
				}
				if value := fields.Get("code"); value.Type == gjson.String && value.String() != "" {
					code = value.String()
				}
				if value := fields.Get("type"); value.Type == gjson.String && value.String() != "" {
					errorType = value.String()
				}
			}
			if failure := parsed.Get("error"); failure.Type == gjson.String && failure.String() != "" {
				message = failure.String()
			}
		}
		failure := api.NewAPIError(api.ErrorCode(code), message, api.ErrorType(errorType))
		sessionFailure := failure
		if original := parseSessionErrorMessage(string(body), false); original != nil {
			sessionFailure = original
		}
		state.usageMu.Lock()
		state.responseStatus, state.responseError = writer.Status(), sessionFailure
		state.usageMu.Unlock()
		handler.recordSessionError(ctx, writer.Status(), sessionFailure)
		if writer.Status() == http.StatusInternalServerError || code == overloadErrorCode {
			handler.finishSessionErrorAudit(ctx)
		}
		if !state.recorded.Load() && snapshotUpstreamTrace(ctx.Request.Context()).accountID == 0 && failure.Code != api.ErrCodeDistillationBlocked {
			handler.recordServiceError(ctx, writer.Status(), failure)
		}
	}
}

func (handler *Handler) ServiceErrorMiddleware() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		path := ctx.Request.URL.Path
		collect := strings.HasPrefix(path, "/v1/") || strings.HasPrefix(path, "/v1beta/") || strings.HasPrefix(path, "/backend-api/codex/")
		for _, prefix := range []string{"/responses", "/chat/completions", "/messages", "/images/", "/videos/", "/realtime", "/models", "/alpha/search", "/live"} {
			if path == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")+"/") {
				collect = true
				break
			}
		}
		if !collect {
			ctx.Next()
			return
		}
		handler.attachUsageTrace(ctx)
		finish := handler.beginServiceErrorAudit(ctx)
		defer func() {
			if panicValue := recover(); panicValue != nil {
				api.ObserveError(ctx, http.StatusInternalServerError, api.NewAPIError(api.ErrCodeServerError, "Service handler panic", api.ErrorTypeServer))
				panic(panicValue)
			}
			finish()
		}()
		ctx.Next()
	}
}

func serviceErrorIsUpstream(apiError *api.APIError) bool {
	code := strings.ToLower(string(apiError.Code))
	if connectionServiceErrorCode(code) {
		return false
	}
	return apiError.Type == api.ErrorTypeUpstream || strings.HasPrefix(code, "upstream_") ||
		strings.HasPrefix(code, "account_pool_") || code == "server_is_overloaded" || code == "slow_down" ||
		code == "usage_limit_reached" || code == "insufficient_quota"
}

func serviceErrorStage(state *serviceErrorAudit, status int, code string) string {
	switch {
	case connectionServiceErrorCode(code):
		return "connection"
	case status == logStatusClientClosed && code == "request_canceled":
		return "dispatch"
	case code == "codex_dispatch_bps_upload_retry_unavailable":
		return "dispatch"
	case status == http.StatusTooManyRequests:
		return "rate_limit"
	case !state.authenticated && (status == http.StatusUnauthorized || status == http.StatusForbidden || code == "service_unavailable"):
		return "authentication"
	case strings.Contains(code, "root") || strings.Contains(code, "naming"):
		return "root_binding"
	case strings.Contains(code, "window") || strings.Contains(code, "session") || strings.Contains(code, "sticky"):
		return "window"
	case strings.Contains(code, "policy") || strings.Contains(code, "prompt") || strings.Contains(code, "newapi"):
		return "policy"
	case code == "service_unavailable" || code == "no_available_account" || strings.HasPrefix(code, "codex_dispatch"):
		return "dispatch"
	case status < 500:
		return "validation"
	default:
		return "internal"
	}
}

func serviceErrorSafeText(ctx *gin.Context, value string, limit int) string {
	if value == "" {
		return ""
	}
	value = security.SafeTruncate(value, 8192)
	if secret := ctx.GetString("apiKey"); secret != "" {
		value = strings.ReplaceAll(value, secret, "[REDACTED]")
	}
	if ctx.Request != nil {
		if secret := strings.TrimSpace(strings.TrimPrefix(downstreamAuthorizationHeader(ctx.Request), "Bearer ")); secret != "" {
			value = strings.ReplaceAll(value, secret, "[REDACTED]")
		}
	}
	return strings.Clone(security.SafeTruncate(security.MaskSensitiveData(value), limit))
}

func (handler *Handler) recordServiceError(ctx *gin.Context, status int, apiError *api.APIError) {
	handler.recordServiceErrorEvent(ctx, status, apiError, nil)
}

func (handler *Handler) recordServiceErrorEvent(ctx *gin.Context, status int, apiError *api.APIError, stream *streamErrorRecord) {
	handler.recordServiceErrorEventWithUpstream(ctx, status, apiError, stream, false)
}

// recordUpstreamRequestServiceError closes the observability gap for terminal
// upstream transport failures (for example a WebSocket close 1011 during
// read_initial) that return a 500 without writing usage_logs or stream audit
// rows. state.recorded keeps at-most-once semantics across all recorders.
func (handler *Handler) recordUpstreamRequestServiceError(ctx *gin.Context, err error) {
	if handler == nil || handler.db == nil || ctx == nil || ctx.Request == nil || err == nil {
		return
	}
	state := serviceErrorAuditForRequest(ctx)
	if state == nil || state.recorded.Load() {
		return
	}
	trace := snapshotUpstreamTrace(ctx.Request.Context())
	// Scope this recorder to WebSocket transport failures: HTTP and BPS upload
	// attempts already write usage_logs, and recording them here would double
	// count them in service_error_events.
	if trace.accountID == 0 || trace.Transport == nil || trace.Transport.ErrorSource == "" {
		return
	}
	if trace.Transport.Transport != "websocket" && trace.Transport.ErrorSource != "upstream_ws" {
		return
	}
	status := http.StatusInternalServerError
	var projected *Error
	if errors.As(err, &projected) && projected.HTTPStatus >= 400 && projected.HTTPStatus <= 599 {
		status = projected.HTTPStatus
	}
	code := api.ErrorCode("upstream_transport_error")
	if TransportReplayBlocked(err) {
		code = "upstream_delivery_unconfirmed"
	}
	apiError := api.NewAPIError(code, serviceErrorSafeText(ctx, err.Error(), 1024), api.ErrorTypeServer)
	handler.recordServiceErrorEventWithUpstream(ctx, status, apiError, nil, true)
}

func (handler *Handler) recordServiceErrorEventWithUpstream(ctx *gin.Context, status int, apiError *api.APIError, stream *streamErrorRecord, allowUpstream bool) {
	state := serviceErrorAuditForRequest(ctx)
	if state == nil || handler.db == nil || apiError == nil || apiError.Code == api.ErrCodeDistillationBlocked || status < 400 || status > 599 || !allowUpstream && stream == nil && serviceErrorIsUpstream(apiError) || !state.recorded.CompareAndSwap(false, true) {
		return
	}
	if status == http.StatusServiceUnavailable && apiError.Code == api.ErrCodeServiceUnavailable && apiError.Message == parentLockUnavailableMessage {
		deliveryTotals.parentLock503.Add(1)
	}
	trace := snapshotUpstreamTrace(ctx.Request.Context())
	requestID := trace.RequestID
	if requestID == "" {
		requestID = NewUpstreamSessionUUID()
	}
	transport := "http"
	if state.websocket {
		transport = "websocket"
	} else if strings.Contains(ctx.Writer.Header().Get("Content-Type"), "text/event-stream") {
		transport = "sse"
	}
	endpoint := ctx.FullPath()
	if endpoint == "" {
		endpoint = ctx.Request.URL.Path
	}
	event := database.ServiceErrorEvent{
		ID: NewUpstreamSessionUUID(), CreatedAt: time.Now().UTC(), RequestID: requestID,
		StatusCode: status, Code: diagnosticLabel(string(apiError.Code)), ErrorType: diagnosticLabel(string(apiError.Type)),
		Message: serviceErrorSafeText(ctx, apiError.Message, 2048), Stage: serviceErrorStage(state, status, string(apiError.Code)),
		Method: ctx.Request.Method, Endpoint: serviceErrorSafeText(ctx, endpoint, 256), Transport: transport,
		Model: diagnosticLabel(ctx.GetString("x-model")), DurationMs: time.Since(state.started).Milliseconds(),
		APIKeyID: state.apiKeyID, APIKeyName: serviceErrorSafeText(ctx, state.apiKeyName, 160), RequestType: "unknown",
	}
	if stream != nil {
		event.Stage, event.StatusSource = "stream", stream.statusSource
		if connectionServiceErrorCode(event.Code) {
			event.Stage = "connection"
		}
		event.HTTPStatus, event.AttemptIndex = ctx.Writer.Status(), stream.attempt
		if stream.requestID != "" {
			event.RequestID = stream.requestID
		}
	}
	var incoming map[string]map[string]string
	upstream := trace.Transport
	if upstream == nil {
		upstream = &UpstreamTransportDiagnostic{Transport: "not_started", EgressKind: "unknown", PublicEgressIPStatus: "not_observed", SendPhase: "before_payload", ErrorSource: "gateway", ErrorStage: event.Stage}
	}
	if stream != nil && status == logStatusClientClosed {
		// Keep any upstream failure intact; delivery evidence can coexist with it.
		if upstream.ErrorSource == "" {
			upstream.ErrorSource, upstream.ErrorStage = "downstream", "stream_delivery"
		}
	} else if status == logStatusClientClosed && apiError.Code == "request_canceled" {
		upstream.ErrorSource, upstream.ErrorStage = "downstream", "request_canceled"
	} else if upstream.ErrorSource == "" {
		upstream.ErrorSource, upstream.ErrorStage = "gateway", event.Stage
	}
	annotateResponseMappingFailure(upstream, responseMappingDiagnostics(ctx.Request.Context()), status)
	upstream.IdentityClaim = trace.IdentityClaim
	if upstream.SIWC != nil {
		if f := upstream.SIWC.Adaptation.AgentTaskFailure; f != nil && f.Reason == "strict_history" && f.group != "" {
			event.DiagnosticCause = "agent_task:strict_history:" + f.group
		}
	}
	if event.DiagnosticCause == "" && upstream.ErrorSource == "upstream_ws" && upstream.ErrorStage != "" {
		cause := "upstream_ws:" + safeDiagnosticToken(upstream.ErrorStage)
		if upstream.CloseCode != 0 {
			cause += ":" + strconv.Itoa(upstream.CloseCode)
		}
		event.DiagnosticCause = cause
	}
	event.UpstreamInfo = []byte(serviceErrorTransportDiagnosticJSON(upstream))
	event.TurnState = turnStateDiagnostic(ctx.Request.Context())
	event.ResponseIdentity = responseIdentityDiagnostic(ctx.Request.Context())
	event.ResponseMapping = responseMappingDiagnostics(ctx.Request.Context())
	if value, exists := ctx.Get(usageRequestDiagnosticsContextKey); exists {
		if diagnostics, ok := value.(*usageRequestDiagnostics); ok && diagnostics != nil {
			incoming = diagnostics.Incoming
			event.SearchInput = diagnostics.SearchInput
			event.SessionIDPrefix = diagnostics.SessionIDPrefix
			event.RootAccountID = diagnostics.RootAccountID
			if diagnostics.ToolProtocol != nil {
				event.ToolProtocol, _ = json.Marshal(diagnostics.ToolProtocol)
			}
			event.AccountFailover = diagnostics.AccountFailover
			if diagnostics.CompactionRecovery != nil {
				event.CompactionRecovery, _ = json.Marshal(diagnostics.CompactionRecovery)
			}
			event.PromptSafety = diagnostics.PromptSafety
			event.SessionLockChecks = append([]database.SessionLockCheckDiagnostic(nil), diagnostics.SessionLockChecks...)
			if event.AccountFailover == nil && diagnostics.Continuity != nil {
				event.AccountFailover = diagnostics.Continuity.AccountFailover
			}
			event.NewAPIRequestID, event.ScopeHash = diagnostics.NewAPIRequestID, diagnostics.Recent.Scope
			event.RootAccountLookup, event.RootAccountWait, event.RootAccountWaitMs = diagnostics.RootAccountLookup, diagnostics.RootAccountWait, diagnostics.RootAccountWaitMillis
			event.BackgroundWindowWait = diagnostics.BackgroundWindowWait
			event.RootBindingWait = diagnostics.RootBindingWait
			if diagnostics.RelaxedFallback != nil {
				// Bounded structured diagnostics; no request bodies, tokens or raw
				// parent identifiers. A missing root and a known fallback differ.
				event.RelaxedAccountFallback, _ = json.Marshal(diagnostics.RelaxedFallback)
				if len(event.RelaxedAccountFallback) > 8192 {
					bounded := *diagnostics.RelaxedFallback
					bounded.Cleanup = nil
					event.RelaxedAccountFallback, _ = json.Marshal(&bounded)
				}
			}
			if resolved := diagnostics.Resolved; resolved != nil {
				event.ThreadSource, event.RequestKind, event.SubagentKind = resolved.ThreadSource, resolved.RequestKind, resolved.SubagentKind
				event.AccountRouting, event.ThreadSourceStatus = resolved.AccountRouting, resolved.ThreadSourceStatus
				event.RootFingerprint = resolved.RootFingerprint
				switch {
				case resolved.RequestKind == "compaction":
					event.RequestType = "compaction"
				case resolved.Passive && resolved.Related:
					event.RequestType = "related_internal"
				case resolved.Passive:
					event.RequestType = "independent_internal"
				case resolved.ThreadSource == "user":
					event.RequestType = "user"
				}
			}
			for _, source := range []string{"turn_metadata_header", "client_metadata.x-codex-turn-metadata", "client_metadata", "headers"} {
				metadata := diagnostics.Incoming[source]
				if event.ThreadID == "" {
					event.ThreadID = firstNonEmptyString(metadata["thread_id"], metadata["Thread-Id"])
				}
				if event.WindowID == "" {
					event.WindowID = firstNonEmptyString(metadata["window_id"], metadata["x-codex-window-id"], metadata["X-Codex-Window-Id"])
				}
			}
		}
	}
	if incoming == nil {
		incoming = map[string]map[string]string{"headers": captureUsageDiagnosticHeaders(ctx)}
		if metadata := ctx.GetHeader(codexTurnMetadataHeader); metadata != "" && len(metadata) <= 16384 {
			incoming["turn_metadata_header"] = diagnosticMetadata(gjson.Parse(metadata))
		}
	}
	event.ClientInfo = usageDiagnosticClientInfo(incoming)
	if status == http.StatusRequestEntityTooLarge {
		if event.ClientInfo == nil {
			event.ClientInfo = make(map[string]string)
		}
		if ctx.Request.ContentLength > 0 {
			event.ClientInfo["request_body.content_length"] = strconv.FormatInt(ctx.Request.ContentLength, 10)
		}
		event.ClientInfo["request_body.limit_bytes"] = strconv.Itoa(security.RequestBodyLimit(ctx))
		if encoding := strings.TrimSpace(ctx.GetHeader("Content-Encoding")); encoding != "" {
			event.ClientInfo["request_body.content_encoding"] = diagnosticLabel(encoding)
		}
		// The ingress size limiter runs before authentication. Resolve the key
		// only on the 413 path so oversized requests become attributable
		// without adding any work to accepted requests.
		if event.APIKeyID == 0 && handler != nil {
			if key := strings.TrimSpace(strings.TrimPrefix(security.SanitizeInput(downstreamAuthorizationHeader(ctx.Request)), "Bearer ")); key != "" {
				if row, ok, err := handler.resolveAPIKey(key); err == nil && ok && row != nil {
					event.APIKeyID = row.ID
					event.APIKeyName = serviceErrorSafeText(ctx, row.Name, 160)
				}
			}
		}
	}
	if event.Code == "codex_session_identity_conflict" {
		if value, exists := ctx.Get(usageRequestDiagnosticsContextKey); exists {
			if diagnostics, ok := value.(*usageRequestDiagnostics); ok {
				event.ClientInfo = appendSessionConflictDiagnostic(event.ClientInfo, diagnostics)
			}
		}
	}
	if endpoint == "/v1/session-windows" {
		event.WindowControl = windowControlDiagnostic(ctx)
		if operation := ctx.GetString(windowControlOperationContextKey); operation != "" {
			if event.ClientInfo == nil {
				event.ClientInfo = make(map[string]string)
			}
			event.ClientInfo["window_control.operation"] = operation
		}
	}
	value, _ := ctx.Get(newAPIPolicyMetaContextKey)
	frameDiagnostics, _ := ctx.Get(usageRequestDiagnosticsContextKey)
	if policy, valid := value.(verifiedNewAPIPolicyContext); valid && policy.MetaVerified && (!state.websocket || frameDiagnostics != nil) {
		event.NewAPIRequestID = diagnosticRequestID(policy.Identity.RequestID)
		event.NewAPIIdentityVerified = true
		event.NewAPIUserID = serviceErrorSafeText(ctx, policy.Identity.UserID, 160)
		event.NewAPIUserName = serviceErrorSafeText(ctx, policy.Meta.UserName, 160)
		if policy.Meta.InstallationID != "" {
			event.ClientInfo["signed_newapi.installation_id"] = diagnosticIdentifier(policy.Meta.InstallationID)
		}
	} else if event.NewAPIRequestID == "" {
		event.NewAPIRequestID = forwardedRequestID(ctx)
	}
	if event.ThreadID == "" {
		event.ThreadID = diagnosticIdentifier(ctx.GetHeader("Thread-Id"))
	}
	if event.WindowID == "" {
		event.WindowID = diagnosticIdentifier(ctx.GetHeader("X-Codex-Window-Id"))
	}
	if event.ThreadSource == "" {
		if metadata := ctx.GetHeader("X-Codex-Turn-Metadata"); len(metadata) <= 16384 {
			parsed := gjson.Parse(metadata)
			event.ThreadSource = diagnosticLabel(parsed.Get("thread_source").String())
			event.RequestKind = diagnosticLabel(parsed.Get("request_kind").String())
			event.SubagentKind = diagnosticLabel(parsed.Get("subagent_kind").String())
		}
	}
	if selection := selectionTraceForRequest(ctx); selection != nil {
		event.CandidateRejections = selection.Snapshot().Reasons
		event.DispatchSelection, _ = json.Marshal(dispatchSelectionSnapshot(ctx))
	}
	if endpoint == "/v1/session-windows" {
		event.RequestType, event.RequestKind = "gateway_internal", "window_control"
	}
	if event.SearchInput != nil {
		event.DiagnosticVersion = 1
		if event.SearchInput.Action == "rejected" {
			event.DiagnosticCause = "search_input:" + safeDiagnosticToken(event.SearchInput.Reason) + ":" + safeDiagnosticToken(event.SearchInput.ItemType)
		}
	}
	handler.db.EnqueueServiceError(event)
}
