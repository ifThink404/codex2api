package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

type siwcSearchRejection string

const (
	siwcSearchUnavailable      siwcSearchRejection = "unsupported_web_search"
	siwcImageSearchUnavailable siwcSearchRejection = "unsupported_image_search"
)

// Both transports and an expired-token rebuild share the last applied change.
// The full-tool rejection subsumes the image-only rejection.
type siwcSearchRecovery struct {
	WebSearchRecovery         siwcSearchRejection       `json:"web_search_recovery,omitempty"`
	WebSearchRecoveryAttempts int                       `json:"web_search_recovery_attempts,omitempty"`
	Native                    *siwcNativeSearchRecovery `json:"native_search_recovery,omitempty"`
}

func (d *siwcRequestAdaptation) canRecoverSearch(ctx context.Context) bool {
	return d.hostedWebSearch && (d.Native != nil || d.WebSearchRecovery != siwcSearchUnavailable) && ctx.Err() == nil && !isSIWCStandaloneSearch(ctx)
}

// Published trace snapshots retain this pointer; replace it on changes.
type siwcNativeSearchRecovery struct {
	credentialOwner  string                   // Original grant for a subsequent token-expiry rebuild.
	FirstError       *upstreamErrorDiagnostic `json:"first_error"`
	PoolKeyHash      string                   `json:"first_pool_key_hash,omitempty"`
	ConnectionReused bool                     `json:"first_connection_reused,omitempty"`
	TransportRetry   string                   `json:"transport_retry,omitempty"`
	TextOnly         bool                     `json:"text_only,omitempty"`
}

func (d *siwcContinuationDiagnostic) persistSearch(ctx context.Context) {
	if state, _ := ctx.Value(siwcAttemptStateKey{}).(*siwcAttemptState); state != nil {
		state.searchRecovery = d.Adaptation.siwcSearchRecovery
	}
	recordSIWCTransport(ctx, *d)
}

// Called only after matching the exact allowlisted pre-inference validation
// error. Keep the upstream cause separate from any public gateway error.
func (d *siwcContinuationDiagnostic) observeNativeSearchRejection(ctx context.Context, reason siwcSearchRejection, payload []byte, httpStatus int, credentialOwner string) {
	d.Adaptation.WebSearchRecovery = reason
	if d.Adaptation.Native == nil {
		trace := snapshotUpstreamTrace(ctx)
		failure := providerErrorObject(payload)
		detail := &upstreamErrorDiagnostic{
			Message: upstreamErrorSafeMessage(nil, failure.Get("message").String()),
			Code:    failure.Get("code").String(), Type: failure.Get("type").String(), Param: failure.Get("param").String(),
			Source: "upstream", Stage: "search_validation", Transport: d.Transport,
			HTTPStatus: httpStatus, GatewayRequestID: trace.RequestID, IssuedAt: time.Now().Unix(),
		}
		if trace.Transport != nil {
			detail.UpstreamRequestID = safeDiagnosticToken(trace.Transport.UpstreamRequestID)
			detail.HandshakeStatus = trace.Transport.HandshakeStatus
		}
		initial := &siwcNativeSearchRecovery{FirstError: detail, ConnectionReused: d.ConnectionReused, credentialOwner: credentialOwner}
		if ws := siwcWebsocketSnapshot(ctx); ws != nil && d.Transport == "websocket" {
			initial.PoolKeyHash = ws.PoolKeyHash
		}
		d.Adaptation.Native = initial
		encoded, _ := json.Marshal(initial)
		log.Printf("siwc_search_rejection %s", encoded)
	}
	d.persistSearch(ctx)
}

func (d *siwcContinuationDiagnostic) recordNativeSearchRetry(ctx context.Context, transport string) {
	recovery := *d.Adaptation.Native
	if transport == "" {
		recovery.TextOnly = true
	} else {
		recovery.TransportRetry = transport
	}
	d.Adaptation.Native = &recovery
	d.Adaptation.WebSearchRecoveryAttempts++
	d.persistSearch(ctx)
}

// A grant refresh cannot authorize loss of conversation history or replay
// under a different grant. Surface the search failure before sending again.
func siwcUnverifiedSearchContinuation() (*http.Response, error) {
	const body = `{"error":{"type":"invalid_request_error","code":"web_search_unavailable","param":"tools","message":"Web search cannot be retried with the original authorization and complete conversation history. Supply the full input to start another request."}}`
	return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{"Content-Type": {"application/json"}},
		ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
}

func setSIWCSearchErrorResponse(resp *http.Response, payload []byte, reason siwcSearchRejection) {
	failure := providerErrorObject(payload)
	code := failure.Get("code").String()
	if reason == siwcSearchUnavailable {
		code = "web_search_unavailable"
	}
	body, _ := json.Marshal(map[string]any{"error": map[string]string{
		"type": failure.Get("type").String(), "code": code,
		"message": upstreamErrorSafeMessage(nil, failure.Get("message").String()), "param": failure.Get("param").String(),
	}})
	resp.StatusCode = http.StatusBadRequest
	resp.Header.Del("Content-Length")
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Type", "application/json")
	resp.ContentLength = int64(len(body))
	resp.Body = io.NopCloser(bytes.NewReader(body))
}

func (d *siwcContinuationDiagnostic) nextSearchFrame(ctx context.Context, body []byte, reason siwcSearchRejection, maxBytes int) []byte {
	if reason == "" || ctx.Err() != nil {
		return nil
	}
	native := d.Adaptation.Native
	if native != nil {
		if reason != siwcImageSearchUnavailable || native.TextOnly {
			return nil
		}
	} else if previous := d.Adaptation.WebSearchRecovery; previous != "" && (previous != siwcImageSearchUnavailable || reason != siwcSearchUnavailable) {
		return nil
	}
	fix := repairSIWCSearchFrame(body, reason, native != nil)
	if fix == nil || (maxBytes > 0 && len(fix.frame) > maxBytes) || ctx.Err() != nil {
		return nil
	}
	d.Adaptation.applySearchRepair(fix)
	d.SentBytes, d.SentItems = len(fix.frame), fix.inputItems
	if native != nil {
		d.recordNativeSearchRetry(ctx, "")
	} else {
		d.Adaptation.WebSearchRecovery = reason
		d.Adaptation.WebSearchRecoveryAttempts++
		if state, _ := ctx.Value(siwcAttemptStateKey{}).(*siwcAttemptState); state != nil {
			state.searchRecovery = d.Adaptation.siwcSearchRecovery
		}
	}
	return fix.frame
}

// Only an explicit parameter rejection before inference can authorize another send.
func siwcSearchRejectionFrom(payload []byte) siwcSearchRejection {
	err := providerErrorObject(payload)
	if err.Get("type").String() != "invalid_request_error" || err.Get("code").String() != "unsupported_parameter" {
		return ""
	}
	// A completed or failed Response may contain the same nested error after
	// model work. Only a request-validation error is evidence for a replay.
	root := gjson.ParseBytes(payload)
	if strings.HasPrefix(root.Get("type").Str, "response.") || root.Get("object").Str == "response" ||
		root.Get("response").IsObject() || root.Get("usage").IsObject() || root.Get("output").IsArray() {
		return ""
	}
	if status := root.Get("status"); status.Exists() && status.Int() != http.StatusBadRequest {
		return ""
	}
	if isHardStopUpstreamPolicy(payload) {
		return ""
	}
	message := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(err.Get("message").String())), ".")
	switch err.Get("param").String() {
	case "tools":
		if quoted, ok := strings.CutPrefix(message, "the '"); ok {
			if kind, matched := strings.CutSuffix(quoted, "' tool is not available for this request"); matched && isHostedWebSearchType(kind) {
				return siwcSearchUnavailable
			}
		}
	case "tools.search_content_types":
		if message == "image web search is not supported for this request" {
			return siwcImageSearchUnavailable
		}
	}
	return ""
}

type siwcSearchReadFailure struct{ cause error }

func (f siwcSearchReadFailure) Read([]byte) (int, error) { return 0, f.cause }

// Peek below the event observer. Replay every consumed byte, including any
// bufio read-ahead, unless the caller accepts the repair and closes this body.
func siwcHTTPSearchRejection(resp *http.Response) siwcSearchRejection {
	reason, _ := inspectSIWCHTTPSearchRejection(resp)
	return reason
}

func inspectSIWCHTTPSearchRejection(resp *http.Response) (siwcSearchRejection, []byte) {
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusBadRequest {
		return "", nil
	}
	stream := strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	if !stream && resp.StatusCode != http.StatusBadRequest {
		return "", nil
	}
	const limit = 64 << 10
	source := &resp.Body
	if traced, ok := resp.Body.(*tracedResponseBody); ok {
		source = &traced.ReadCloser
	}
	original := *source
	var prefix bytes.Buffer
	reader := io.TeeReader(io.LimitReader(original, limit+1), &prefix)
	var reason siwcSearchRejection
	var payload []byte
	var err error
	if stream {
		preamble := 0
		err = ReadSSEStreamWithEvent(reader, func(_ string, data []byte) bool {
			switch gjson.GetBytes(data, "type").String() {
			case "codex.response.metadata", "codex.rate_limits":
				preamble++
				return preamble < 16
			case "error":
				payload = data
				reason = siwcSearchRejectionFrom(data)
			}
			return false
		})
	} else {
		_, err = io.Copy(io.Discard, reader)
	}
	// Some HTTP 400 replies carry JSON under an SSE Content-Type.
	if reason == "" && resp.StatusCode == http.StatusBadRequest && err == nil && prefix.Len() <= limit && gjson.ValidBytes(prefix.Bytes()) {
		payload = prefix.Bytes()
		reason = siwcSearchRejectionFrom(payload)
	}
	var tail io.Reader = original
	if err != nil {
		tail = siwcSearchReadFailure{err}
	}
	*source = &chainedReadCloser{Reader: io.MultiReader(bytes.NewReader(prefix.Bytes()), tail), closers: []io.Closer{original}}
	if err != nil || prefix.Len() > limit {
		return "", nil
	}
	return reason, payload
}

type siwcSearchRepair struct {
	rejection      siwcSearchRejection
	retained       map[string]bool
	frame          []byte
	inputItems     int
	inputChanged   bool
	preserveHosted bool
	imageOnly      bool
}

func (d *siwcRequestAdaptation) applySearchRepair(fix *siwcSearchRepair) {
	d.hostedWebSearch = len(fix.retained) > 0
	d.sentItems = fix.inputItems
	d.searchInputChanged = d.searchInputChanged || fix.inputChanged
}

func omitSearchArrayValue(raw json.RawMessage, value string) (json.RawMessage, bool) {
	if responseJSONKind(raw) != '[' {
		return raw, false
	}
	items := responseArrayView(raw)
	kept := items[:0]
	for _, item := range items {
		if entry := gjson.ParseBytes(item); entry.Type != gjson.String || entry.Str != value {
			kept = append(kept, item)
		}
	}
	if len(kept) == len(items) {
		return raw, false
	}
	return marshalResponseArray(kept), true
}

func omitSIWCSearchSources(root map[string]json.RawMessage) {
	rest, changed := omitSearchArrayValue(root["include"], "web_search_call.action.sources")
	if !changed {
		return
	}
	if bytes.Equal(rest, []byte("[]")) {
		delete(root, "include")
	} else {
		root["include"] = rest
	}
}

// Only inspect protocol declarations. User text, historical tool calls,
// results and function schemas can contain identical strings.
func (fix *siwcSearchRepair) tools(raw json.RawMessage, depth int) (kept []json.RawMessage, changed bool) {
	if responseJSONKind(raw) != '[' {
		return nil, false
	}
	for _, tool := range responseArrayView(raw) {
		kind := siwcInputField(tool, "type", true).String()
		switch {
		case isHostedWebSearchType(kind):
			if fix.rejection == siwcSearchUnavailable {
				changed = true
				continue
			}
			obj, _ := siwcValidatedObjectView(tool)
			requested := obj["search_content_types"]
			if fix.preserveHosted && len(requested) != 0 && string(requested) != "null" && !gjson.GetBytes(requested, `#(=="text")`).Exists() {
				fix.imageOnly = true
				continue
			}
			types, dirty := omitSearchArrayValue(requested, "image")
			if len(types) == 0 {
				// Restrict the server default only after it rejected image search.
				types, dirty = json.RawMessage(`["text"]`), true
			}
			if dirty {
				changed = true
				if bytes.Equal(types, []byte("[]")) {
					continue
				}
				obj["search_content_types"] = types
				tool = marshalResponseObject(obj)
			}
			fix.retained[kind] = true
		case kind == "namespace" && depth < 16:
			obj, _ := siwcValidatedObjectView(tool)
			if nested, dirty := fix.tools(obj["tools"], depth+1); dirty {
				changed = true
				if len(nested) == 0 {
					continue
				}
				obj["tools"] = marshalResponseArray(nested)
				tool = marshalResponseObject(obj)
			}
		}
		kept = append(kept, tool)
	}
	return kept, changed
}

func (fix *siwcSearchRepair) choice(root map[string]json.RawMessage, hasTools bool) bool {
	choice := gjson.ParseBytes(root["tool_choice"])
	kind := choice.Get("type").String()
	if choice.Type == gjson.String {
		kind = choice.Str
	}
	if kind == "required" {
		return hasTools
	}
	if isHostedWebSearchType(kind) {
		return fix.retained[kind]
	}
	if kind != "allowed_tools" {
		return true
	}
	var allowed []json.RawMessage
	removed := false
	for _, tool := range choice.Get("tools").Array() {
		k := tool.Get("type").String()
		if isHostedWebSearchType(k) && !fix.retained[k] {
			removed = true
			continue
		}
		allowed = append(allowed, json.RawMessage(tool.Raw))
	}
	if !removed {
		return true
	}
	if len(allowed) == 0 {
		if choice.Get("mode").String() == "required" {
			return false
		}
		root["tool_choice"] = json.RawMessage(`"none"`)
		return true
	}
	obj, _ := siwcValidatedObjectView(root["tool_choice"])
	obj["tools"] = marshalResponseArray(allowed)
	root["tool_choice"] = marshalResponseObject(obj)
	return true
}

// This frame has already passed account adaptation. Only rebuild it on a
// proven rejection and a material change, leaving caller and cache input intact.
func repairSIWCRejectedSearch(body []byte, reason siwcSearchRejection) *siwcSearchRepair {
	return repairSIWCSearchFrame(body, reason, false)
}

func repairSIWCSearchFrame(body []byte, reason siwcSearchRejection, preserveHosted bool) *siwcSearchRepair {
	if reason != siwcImageSearchUnavailable && reason != siwcSearchUnavailable {
		return nil
	}
	root, ok := siwcValidatedObjectView(body)
	if !ok || responseJSONKind(root["input"]) != '[' {
		return nil
	}
	fix := siwcSearchRepair{rejection: reason, retained: make(map[string]bool), preserveHosted: preserveHosted}
	tools, changed := fix.tools(root["tools"], 0)
	if changed {
		if len(tools) == 0 {
			delete(root, "tools")
		} else {
			root["tools"] = marshalResponseArray(tools)
		}
	}
	hasTools := len(tools) > 0
	input := responseArrayView(root["input"])
	kept := input[:0]
	for _, item := range input {
		if siwcInputField(item, "type", true).String() == "additional_tools" {
			obj, _ := siwcValidatedObjectView(item)
			declarations, dirty := fix.tools(obj["tools"], 0)
			hasTools = hasTools || len(declarations) > 0
			if dirty {
				changed = true
				fix.inputChanged = true
				if len(declarations) == 0 {
					continue
				}
				obj["tools"] = marshalResponseArray(declarations)
				item = marshalResponseObject(obj)
			}
		}
		kept = append(kept, item)
	}
	if !changed || fix.imageOnly || !fix.choice(root, hasTools) {
		return nil
	}
	if len(fix.retained) == 0 {
		omitSIWCSearchSources(root)
	}
	fix.inputItems = len(kept)
	fix.frame = (&siwcPreparedRequest{fields: root, input: kept}).marshal()
	return &fix
}
