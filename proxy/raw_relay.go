package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type rawRelayDiagnostic struct {
	Enabled             bool             `json:"enabled"`
	RequestBytes        int              `json:"request_bytes"`
	ResponseBytes       int64            `json:"response_bytes"`
	UsageSource         string           `json:"usage_source"`
	ResponseError       string           `json:"response_error,omitempty"`
	StreamOutcome       string           `json:"stream_outcome,omitempty"`
	StreamEnd           string           `json:"stream_end,omitempty"`
	TerminalEvent       string           `json:"terminal_event,omitempty"`
	ResponseStatus      string           `json:"response_status,omitempty"`
	IncompleteReason    string           `json:"incomplete_reason,omitempty"`
	TerminalError       string           `json:"terminal_error,omitempty"`
	ReadError           *rawRelayIOError `json:"read_error,omitempty"`
	WriteError          *rawRelayIOError `json:"write_error,omitempty"`
	RequestContextError string           `json:"request_context_error,omitempty"`
	ClientCanceled      bool             `json:"client_canceled"`
	RetryAccountID      int64            `json:"retry_account_id,omitempty"`
}

const contextRawRelayWireBody = "raw_relay_wire_body"

type rawRelayWireBody struct {
	data     []byte
	encoding []string
}

// PreserveRawRelayBody runs only after successful decompression. The saved
// slice borrows the ingress buffer until the raw route takes ownership.
func (h *Handler) PreserveRawRelayBody(c *gin.Context, wire, decoded []byte) {
	if h.store == nil || c.Request.Method != http.MethodPost {
		return
	}
	path := strings.TrimPrefix(c.Request.URL.Path, "/v1")
	switch path {
	case "/responses", "/responses/compact", "/chat/completions", "/messages":
	default:
		if path != "/backend-api/codex/responses" && !strings.HasPrefix(path, "/backend-api/codex/responses/") {
			return
		}
	}
	var model string
	for _, account := range h.store.Accounts() {
		if !account.OpenAIRawPassthroughEnabled() {
			continue
		}
		if model == "" {
			model = strings.TrimSpace(gjson.GetBytes(decoded, "model").String())
			if model == "" {
				return
			}
		}
		if account.SupportsOpenAIResponsesModel(model) {
			c.Set(contextRawRelayWireBody, rawRelayWireBody{wire, c.Request.Header.Values("Content-Encoding")})
			return
		}
	}
}

// The HTTP handlers call this only after tryRawRelay declined the original
// model. A later alias/effort mapping must not route a transformed request to
// an account whose administrator opted into raw transport.
func excludeRawRelayAccountsFilter(filter auth.AccountFilter, trace *auth.SelectionTrace) auth.AccountFilter {
	return func(account *auth.Account) bool {
		if account == nil {
			return false
		}
		if account.OpenAIRawPassthroughEnabled() {
			if trace != nil {
				trace.RejectAccount(account.ID(), "model_or_provider_mismatch")
			}
			return false
		}
		return filter == nil || filter(account)
	}
}

// An explicitly configured raw API route is selected before Codex validation or
// translation within Key scope and, in strict mode, fingerprint/Chat groups.
// Existing native owners and native pools take precedence. API failover retains
// protocol compatibility and preserves raw request bytes.
func (h *Handler) tryRawRelay(c *gin.Context) bool {
	saved, preserved := c.Get(contextRawRelayWireBody)
	if preserved {
		c.Delete(contextRawRelayWireBody)
	}
	if h.store == nil || c.Request.Method != http.MethodPost {
		return false
	}
	var rawAccounts []*auth.Account
	keyID := requestAPIKeyID(c)
	for _, account := range h.store.Accounts() {
		if account.OpenAIRawPassthroughEnabled() && account.AllowsAPIKey(keyID) && h.store.APIKeyAllowsAccount(keyID, account) {
			rawAccounts = append(rawAccounts, account)
		}
	}
	if len(rawAccounts) == 0 {
		return false
	}
	started := time.Now()
	body, ok := rawRequestBodyFromContext(c)
	if !ok {
		var err error
		body, err = io.ReadAll(io.LimitReader(c.Request.Body, int64(security.RequestBodyLimit(c))+1))
		if err != nil {
			api.SendError(c, requestBodyReadAPIError(err))
			return true
		}
		setRawRequestBody(c, body)
	}
	if len(body) > security.RequestBodyLimit(c) {
		api.SendErrorWithStatus(c, api.NewAPIError(api.ErrCodeInvalidRequest, "Request body is too large", api.ErrorTypeInvalidRequest), http.StatusRequestEntityTooLarge)
		return true
	}
	routingBody := body
	wire := rawRelayWireBody{data: body, encoding: c.Request.Header.Values("Content-Encoding")}
	if preserved {
		wire = saved.(rawRelayWireBody)
	} else if c.GetBool("raw_body_decompressed") {
		// Raw passthrough was enabled after decompression already consumed the
		// compressed wire bytes and stripped Content-Encoding. Keep this in-flight
		// request on the ordinary route instead of forwarding decoded bytes as raw.
		return false
	} else if strings.EqualFold(strings.TrimSpace(c.GetHeader("Content-Encoding")), "gzip") {
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			api.SendError(c, requestBodyReadAPIError(err))
			return true
		}
		routingBody, err = io.ReadAll(io.LimitReader(reader, int64(security.RequestBodyLimit(c))+1))
		reader.Close()
		if err != nil || len(routingBody) > security.RequestBodyLimit(c) {
			api.SendError(c, api.NewAPIError(api.ErrCodeInvalidRequest, "Invalid or oversized compressed request", api.ErrorTypeInvalidRequest))
			return true
		}
	}
	model := strings.TrimSpace(gjson.GetBytes(routingBody, "model").String())
	eligible := map[int64]bool{}
	for _, account := range rawAccounts {
		if account.SupportsOpenAIResponsesModel(model) {
			eligible[account.ID()] = true
		}
	}
	// A unique routing model is necessary to enforce the caller's model policy.
	modelFields := 0
	gjson.ParseBytes(routingBody).ForEach(func(key, value gjson.Result) bool {
		if key.String() == "model" {
			modelFields++
		}
		return true
	})
	if !gjson.ValidBytes(routingBody) || !gjson.ParseBytes(routingBody).IsObject() || modelFields != 1 || gjson.GetBytes(routingBody, "model").Type != gjson.String {
		if len(eligible) == 0 {
			return false
		}
		api.SendError(c, api.NewAPIError(api.ErrCodeInvalidRequest, "Exactly one model field is required for routing", api.ErrorTypeInvalidRequest))
		return true
	}
	// Verify signatures against the original bytes, then inspect the decoded
	// copy for routing only. No Codex normalization or identity rewriting runs.
	captureGroupRoutingIngress(c, routingBody)
	h.primeNewAPIPolicyContext(c, wire.data)
	if preserved {
		// Verification caches the body by reference. Keep only the verified
		// identity if the ordinary handler ultimately owns this route.
		if value, ok := c.Get(promptRequestSecurityContextKey); ok {
			if state := value.(*promptRequestSecurityContext); sameRequestBodyBuffer(state.digestBody, wire.data) {
				state.digestBody, state.digestReady = nil, false
			}
		}
	}
	identity, root, signed, status := h.resolveRequestSessionRoutingIdentity(c, routingBody, resolveRequestSessionIdentity(c.Request.Header, routingBody))
	h.prepareChatGroupRouting(c, identity)
	beginDispatchSelection(c)
	groupFilter := applyAffinityGroupRouting(c, identity, nil)
	owner, affinityKey, ownsRoute, blocked := h.rawRelayRouteOwner(c, identity, model, groupFilter)
	matchedGroup := false
	for _, account := range rawAccounts {
		if eligible[account.ID()] && (groupFilter == nil || groupFilter(account)) {
			matchedGroup = true
			break
		}
	}
	// An unrelated group's raw account must not preempt the ordinary handler.
	// A failed bound-owner lookup is different: keep the route fail-closed.
	groupRouting := usageRequestDiagnosticState(c).GroupRouting
	if !matchedGroup && owner == nil && !blocked && (groupRouting == nil || !groupRouting.blocked) {
		return false
	}
	if groupRouting != nil && groupRouting.blocked {
		api.SendErrorWithStatus(c, api.NewAPIError(api.ErrCodeServiceUnavailable, "Raw API route owner is unavailable", api.ErrorTypeServer), http.StatusServiceUnavailable)
		return true
	}
	if !ownsRoute {
		return false
	}
	if blocked {
		api.SendErrorWithStatus(c, api.NewAPIError(api.ErrCodeServiceUnavailable, "Raw API route owner is unavailable", api.ErrorTypeServer), http.StatusServiceUnavailable)
		return true
	}
	diagnostic := &rawRelayDiagnostic{Enabled: true, RequestBytes: len(wire.data), UsageSource: "not_observed"}
	state := usageRequestDiagnosticState(c)
	state.StartedAt, state.RawPassthrough = started, diagnostic
	setIngressRequestBodyIfAbsent(c, wire.data)
	cacheTrustedRequestedModel(c, model)
	c.Set("x-model", model)
	h.captureUsageRequestResolution(c, routingBody, identity, root, signed, status)
	h.recordUsageAuthorization(c, "dispatch")
	// Signature verification used the original wire bytes. Admission sees the
	// validated, decoded routing view, and forwarding still uses the wire body.
	endpoint := c.Request.URL.Path
	if strings.HasSuffix(endpoint, "/messages") {
		if h.inspectAntiCyberAnthropic(c, routingBody, endpoint, model) {
			return true
		}
		if h.inspectAntiDistillationAnthropic(c, routingBody, endpoint, model) {
			return true
		}
	} else {
		if h.inspectAntiCyberOpenAI(c, routingBody, endpoint, model) {
			return true
		}
		if h.inspectAntiDistillationOpenAI(c, routingBody, endpoint, model) {
			return true
		}
	}
	defer finishAntiCyberTurn(c)
	defer finishAntiDistillationTurn(c, false, nil)
	if h.enforceAPIKeyLimitsAndReply(c, model) {
		return true
	}
	release, admitted := h.acquireAPIKeyConcurrency(c)
	if !admitted {
		return true
	}
	if release != nil {
		defer release()
	}
	defer h.ReleaseAPIKeyScopeConcurrency(c)
	filter := auth.AccountFilter(func(account *auth.Account) bool {
		return account != nil && account.SupportsOpenAIResponsesModel(model) && account.OpenAIRawPassthroughEnabled() && (groupFilter == nil || groupFilter(account))
	})
	filter = h.applyUpstreamChannelFilter(c, model, filter)
	filter = h.withRequestModelCooldownFilter(c, model, filter)
	filter = h.applyScopeBudgetFilter(c, filter)
	h.dispatchRawRelay(c, wire, routingBody, model, owner, affinityKey, filter)
	return true
}

func (h *Handler) writeRawRelayResponse(c *gin.Context, resp *http.Response, routingBody []byte, input *database.UsageLogInput, diagnostic *rawRelayDiagnostic, started time.Time) {
	if err := prepareRawRelayResponsePrivacy(resp); err != nil {
		diagnostic.finishStream(c, &rawRelayUsageObserver{}, err, nil, c.Request.Context().Err())
		input.StatusCode, input.ErrorMessage = http.StatusBadGateway, diagnostic.ResponseError
		api.SendErrorWithStatus(c, api.NewAPIError(api.ErrCodeServiceUnavailable, "Unable to read upstream response", api.ErrorTypeServer), http.StatusBadGateway)
		return
	}
	for name, values := range rawRelayResponseHeaders(resp.Header) {
		c.Writer.Header()[name] = append([]string(nil), values...)
	}
	for name := range rawRelayResponseTrailers(resp) {
		c.Writer.Header().Add("Trailer", name)
	}
	c.Status(resp.StatusCode)
	c.Writer.WriteHeaderNow()
	isChat := strings.HasSuffix(c.Request.URL.Path, "/chat/completions")
	expectedChoices := 1
	if isChat {
		if n := int(gjson.GetBytes(routingBody, "n").Int()); n > 1 {
			expectedChoices = n
		}
	}
	observer := &rawRelayUsageObserver{
		stream:              strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream"),
		encoding:            strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))),
		chat:                isChat,
		chatExpectedChoices: expectedChoices,
	}
	buffer := make([]byte, 32*1024)
	var bodyReadErr, bodyWriteErr error
	for {
		n, readErr := resp.Body.Read(buffer)
		bodyReadErr = readErr
		if n > 0 {
			if diagnostic.ResponseBytes == 0 {
				input.FirstTokenMs = int(time.Since(started).Milliseconds())
			}
			written, writeErr := c.Writer.Write(buffer[:n])
			if writeErr == nil && written < n {
				writeErr = io.ErrShortWrite
			}
			diagnostic.ResponseBytes += int64(written)
			observer.Write(buffer[:written])
			if observer.stream {
				c.Writer.Flush()
			}
			if writeErr != nil {
				bodyWriteErr = writeErr
				break
			}
		}
		if readErr != nil {
			break
		}
	}
	requestContextErr := c.Request.Context().Err()
	observer.finish()
	diagnostic.finishStream(c, observer, bodyReadErr, bodyWriteErr, requestContextErr)
	for name, values := range rawRelayResponseTrailers(resp) {
		c.Writer.Header()[http.TrailerPrefix+name] = append([]string(nil), values...)
	}
	h.auditRawRelayObservation(c, input, diagnostic, observer, routingBody)
	// Raw delivery keeps the provider HTTP status, even for a 200 stream
	// that ended with an error or EOF before its Responses terminal event.
	if defaultAntiDistillEngine.Enabled() {
		if turn := antiDistillTurnForContext(c); turn != nil {
			turn.providerFailed = bodyReadErr != io.EOF || bodyWriteErr != nil || requestContextErr != nil || !observer.complete(c.Request.URL.Path)
			turn.policyRefusal = observer.policyRefusal || observer.incompleteReason == "content_filter"
		}
		recordAntiDistillationOutcome(c, input, bodyWriteErr)
	}
}

func applyRawRelayObservation(input *database.UsageLogInput, diagnostic *rawRelayDiagnostic, observer *rawRelayUsageObserver, routingBody []byte) {
	if observer.usage != nil {
		u := observer.usage
		input.InputTokens, input.OutputTokens, input.CachedTokens = u.InputTokens, u.OutputTokens, u.CachedTokens
		input.CacheReadUnknown = !u.CacheReadReported
		input.PromptTokens, input.CompletionTokens, input.TotalTokens = u.PromptTokens, u.CompletionTokens, u.TotalTokens
		input.ReasoningTokens = u.ReasoningTokens
		input.CacheWrite5mTokens, input.CacheWrite1hTokens = u.CacheWrite5mTokens, u.CacheWrite1hTokens
		diagnostic.UsageSource = "upstream"
	} else if observer.disabled {
		diagnostic.UsageSource = "observation_limit_or_encoding"
	}
	input.UpstreamResponseModel = observer.model
	tiers := resolveUsageServiceTiers(observer.tier, gjson.GetBytes(routingBody, "service_tier").String())
	input.ServiceTier, input.RequestedServiceTier, input.ActualServiceTier, input.BillingServiceTier = tiers.ServiceTier, tiers.RequestedServiceTier, tiers.ActualServiceTier, tiers.BillingServiceTier
	if input.StatusCode >= 400 {
		input.ErrorMessage = observer.errorMessage
		if input.ErrorMessage == "" {
			input.ErrorMessage = fmt.Sprintf("Upstream HTTP %d", input.StatusCode)
		}
	}
	if diagnostic.ResponseError != "" {
		input.ErrorMessage = diagnostic.ResponseError
	}
}

func rawRelayClient(account *auth.Account, proxyURL string) (*http.Client, error) {
	key := "raw-api:" + clientPoolKey(account, proxyURL, codexTransportModeStandard)
	if value, ok := clientPool.Load(key); ok {
		entry := value.(*poolEntry)
		entry.touch()
		return entry.client, nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 5 * time.Minute
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport.DialContext = dialer.DialContext
	if err := auth.ConfigureTransportProxy(transport, proxyURL, dialer); err != nil {
		return nil, fmt.Errorf("invalid proxy configuration")
	}
	entry := &poolEntry{createdAt: time.Now().UnixNano(), client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	entry.touch()
	if value, loaded := clientPool.LoadOrStore(key, entry); loaded {
		transport.CloseIdleConnections()
		return value.(*poolEntry).client, nil
	}
	return entry.client, nil
}

func rawRelayResponseHeaders(source http.Header) http.Header {
	headers := rawRelayHopHeaders(source)
	for name := range headers {
		if rawRelayPrivateHeader(name) {
			delete(headers, name)
		}
	}
	return headers
}

// Requests retain the original forwarding contract. Downstream privacy must
// never strip client identity or custom headers from the upstream request.
func rawRelayHopHeaders(source http.Header) http.Header {
	headers := source.Clone()
	for _, value := range source.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			headers.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		headers.Del(name)
	}
	return headers
}

func rawRelayRequestHeaders(source http.Header, account *auth.Account, credential string) http.Header {
	headers := rawRelayHopHeaders(source)
	for name := range headers {
		lower := strings.ToLower(name)
		if lower == "x-real-ip" || strings.HasPrefix(lower, "x-newapi-") || strings.HasPrefix(lower, "x-codex2api-") || strings.HasPrefix(lower, "x-forwarded-") {
			delete(headers, name)
		}
	}
	for _, name := range []string{"Authorization", "X-Api-Key", "Api-Key", "Cookie", "Forwarded", "Content-Length", "Host"} {
		headers.Del(name)
	}
	account.Mu().RLock()
	for name, value := range account.CustomHeaders {
		headers.Set(name, value)
	}
	account.Mu().RUnlock()
	headers = rawRelayHopHeaders(headers)
	headers.Set("Authorization", "Bearer "+credential)
	if _, ok := headers["User-Agent"]; !ok {
		headers["User-Agent"] = []string{""}
	}
	return headers
}

// Observe a bounded copy; never reconstruct, suppress or inject response bytes.
type rawRelayUsageObserver struct {
	cyberRefusal                                    bool
	stream, disabled, discardLine                   bool
	pending                                         []byte
	usage                                           *UsageInfo
	encoding                                        string
	compressed                                      []byte
	model, tier, errorMessage                       string
	policyRefusal                                   bool
	chat, chatTerminal                              bool
	chatExpectedChoices                             int
	chatSeenChoices                                 map[int]struct{}
	chatFinishedChoices                             map[int]struct{}
	eventName                                       string
	eventData                                       []byte
	discardEvent                                    bool
	sawResponses                                    bool
	lastResponsesEventCompleted                     bool
	terminalEvent, responseStatus, incompleteReason string
}

func (o *rawRelayUsageObserver) complete(endpoint string) bool {
	if o.disabled || o.discardEvent || o.discardLine || len(o.eventData) > 0 {
		return false
	}
	if !o.stream {
		return len(o.pending) != 0 && (o.responseStatus == "" || o.responseStatus == "completed")
	}
	if o.responseStatus != "" && o.responseStatus != "completed" {
		return false
	}
	switch {
	case o.chat:
		return o.terminalEvent == "[DONE]" || o.chatTerminal
	case strings.HasSuffix(endpoint, "/messages"):
		return o.terminalEvent == "message_stop"
	default:
		return o.terminalEvent == "response.completed" && o.lastResponsesEventCompleted
	}
}

func (o *rawRelayUsageObserver) Write(data []byte) {
	if o.disabled {
		return
	}
	if o.encoding != "" && o.encoding != "identity" {
		if o.encoding != "gzip" || len(o.compressed)+len(data) > 4<<20 {
			o.disabled = true
			o.compressed = nil
			return
		}
		o.compressed = append(o.compressed, data...)
		return
	}
	if !o.stream {
		if len(o.pending)+len(data) > 4<<20 {
			o.disabled = true
			o.pending = nil
			return
		}
		o.pending = append(o.pending, data...)
		return
	}
	for len(data) > 0 {
		at := bytes.IndexByte(data, '\n')
		chunk := data
		if at >= 0 {
			chunk = data[:at]
		}
		if !o.discardLine {
			if len(o.pending)+len(chunk) > 4<<20 {
				o.pending = nil
				o.discardLine = true
				o.discardEvent = true
				o.eventData = nil
			} else {
				o.pending = append(o.pending, chunk...)
			}
		}
		if at < 0 {
			return
		}
		if !o.discardLine {
			o.observeSSELine(bytes.TrimSuffix(o.pending, []byte{'\r'}))
		}
		o.pending = nil
		o.discardLine = false
		data = data[at+1:]
	}
}

func (o *rawRelayUsageObserver) finish() {
	if o.disabled || o.discardLine {
		return
	}
	if o.encoding == "gzip" {
		reader, err := gzip.NewReader(bytes.NewReader(o.compressed))
		if err != nil {
			o.disabled = true
			return
		}
		decoded, err := io.ReadAll(io.LimitReader(reader, (4<<20)+1))
		reader.Close()
		o.compressed = nil
		if err != nil || len(decoded) > 4<<20 {
			o.disabled = true
			return
		}
		o.encoding = ""
		o.Write(decoded)
	}
	if !o.stream {
		if !gjson.ValidBytes(o.pending) || !gjson.ParseBytes(o.pending).IsObject() {
			o.disabled = true
			return
		}
		o.observe(o.pending)
		return
	}
	// EOF does not dispatch an unterminated SSE event. Usage can still be
	// observed, but an incomplete frame must never prove successful delivery.
	if len(o.pending) > 0 {
		o.observeSSELine(bytes.TrimSuffix(o.pending, []byte{'\r'}))
	}
	if !o.discardEvent && gjson.ValidBytes(o.eventData) {
		o.observe(o.eventData)
	}
}

func (o *rawRelayUsageObserver) observe(body []byte) {
	root := gjson.ParseBytes(body)
	meta := root
	if response := root.Get("response"); response.IsObject() {
		meta = response
	} else if message := root.Get("message"); message.IsObject() {
		meta = message
	}
	if model := meta.Get("model"); model.Type == gjson.String {
		o.model = model.String()
	}
	if tier := meta.Get("service_tier"); tier.Type == gjson.String {
		o.tier = tier.String()
	}
	if !o.stream {
		o.responseStatus = meta.Get("status").Str
		o.incompleteReason = meta.Get("incomplete_details.reason").Str
		if meta.Get("error").Type != gjson.Null {
			o.responseStatus = "failed"
		}
	}
	if defaultAntiDistillEngine.Enabled() {
		if failure := meta.Get("error"); failure.IsObject() {
			o.policyRefusal = o.policyRefusal || antiDistillPolicyRefusal(failure.Get("code").Str) ||
				antiDistillPolicyRefusal(failure.Get("type").Str) || antiDistillPolicyRefusal(failure.Get("codex_error_info").Str)
		}
	}
	if failure := meta.Get("error"); failure.IsObject() {
		if !o.cyberRefusal {
			o.cyberRefusal = upstreamCyberPolicyCode([]byte(failure.Raw)) == "cyber_policy"
		}
		if message := failure.Get("message"); message.Type == gjson.String {
			o.errorMessage = security.SafeTruncate(message.String(), 4096)
		}
	}
	usage := gjson.GetBytes(body, "usage")
	if !usage.IsObject() {
		usage = gjson.GetBytes(body, "response.usage")
	}
	if !usage.IsObject() {
		usage = gjson.GetBytes(body, "message.usage")
	}
	if !usage.IsObject() {
		return
	}
	if usage.Get("prompt_tokens").Exists() {
		cachedField := usage.Get("prompt_tokens_details.cached_tokens")
		o.usage = newUsageInfo(int(usage.Get("prompt_tokens").Int()), int(usage.Get("completion_tokens").Int()), int(usage.Get("completion_tokens_details.reasoning_tokens").Int()), int(cachedField.Int()))
		o.usage.CacheReadReported = cachedField.Exists() && cachedField.Type == gjson.Number && cachedField.Int() >= 0
	} else if gjson.GetBytes(body, "type").String() == "message_delta" && o.usage != nil {
		// Anthropic deltas report cumulative output without repeating input usage,
		// though some upstream relays may first report cache_read_input_tokens here.
		if value := usage.Get("output_tokens"); value.Exists() {
			o.usage.OutputTokens = int(value.Int())
			o.usage.CompletionTokens = o.usage.OutputTokens
			o.usage.TotalTokens = o.usage.InputTokens + o.usage.OutputTokens
		}
		if cached := usage.Get("cache_read_input_tokens"); cached.Exists() && cached.Type == gjson.Number && cached.Int() >= 0 {
			cVal := int(cached.Int())
			o.usage.CacheReadReported = true
			if cVal > o.usage.CachedTokens {
				delta := cVal - o.usage.CachedTokens
				o.usage.CachedTokens = cVal
				o.usage.InputTokens += delta
				o.usage.PromptTokens = o.usage.InputTokens
				o.usage.TotalTokens = o.usage.InputTokens + o.usage.OutputTokens
			}
		}
	} else {
		o.usage = extractUsageFromResult(usage)
		if cached := usage.Get("cache_read_input_tokens"); cached.Exists() || usage.Get("cache_creation_input_tokens").Exists() {
			o.usage.CachedTokens = int(cached.Int())
			if cached.Exists() && cached.Type == gjson.Number && cached.Int() >= 0 {
				o.usage.CacheReadReported = true
			}
			o.usage.CacheWriteTokens = int(usage.Get("cache_creation_input_tokens").Int())
			o.usage.CacheWrite1hTokens = int(usage.Get("cache_creation.ephemeral_1h_input_tokens").Int())
			o.usage.CacheWrite5mTokens = max(0, o.usage.CacheWriteTokens-o.usage.CacheWrite1hTokens)
			o.usage.InputTokens += o.usage.CachedTokens + o.usage.CacheWriteTokens
			o.usage.PromptTokens = o.usage.InputTokens
			o.usage.TotalTokens = o.usage.InputTokens + o.usage.OutputTokens
		}
	}
}
