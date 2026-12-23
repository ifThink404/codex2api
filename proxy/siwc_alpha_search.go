package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type siwcAlphaSearchState struct {
	mu      sync.Mutex
	failure *streamOutcome
}

func siwcAlphaSearchStateFrom(ctx context.Context) *siwcAlphaSearchState {
	state, _ := ctx.Value(siwcStandaloneSearchKey{}).(*siwcAlphaSearchState)
	return state
}

// Capture the real error before the normal SIWC privacy boundary replaces
// private admission codes. The public response keeps the actual HTTP status.
func (s *siwcAlphaSearchState) observe(event []byte) {
	switch gjson.GetBytes(event, "type").String() {
	case "error", "response.failed":
		outcome := classifyResponseFailedOutcome(event)
		s.mu.Lock()
		s.failure = &outcome
		s.mu.Unlock()
	}
}

func (s *siwcAlphaSearchState) failureSnapshot() *streamOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failure
}

type siwcSearchResult struct {
	Type   string `json:"type"`
	RefID  string `json:"ref_id"`
	URL    string `json:"url"`
	Title  string `json:"title"`
	Domain string `json:"domain"`
}

type siwcSearchResponse struct {
	Output          string             `json:"output"`
	EncryptedOutput *string            `json:"encrypted_output"`
	Results         []siwcSearchResult `json:"results"`
}

var siwcSearchCitation = regexp.MustCompile(`cite[^]*`)

// Codex accepts output text and a null encrypted_output. Return only observed
// source URLs; URL-valued references work in subsequent open/find operations
// without sharing an upstream's connection-local turn0searchN identifiers.
func projectSIWCSearchOutput(items []json.RawMessage, searchCompleted bool) (*siwcSearchResponse, error) {
	result := &siwcSearchResponse{Results: []siwcSearchResult{}}
	var text strings.Builder
	seen := map[string]bool{}
	addSource := func(source gjson.Result) {
		address := source.Get("url").String()
		u, valid := siwcSearchURL(address)
		if !valid || seen[address] || len(result.Results) >= 100 {
			return
		}
		seen[address] = true
		title := source.Get("title").String()
		if title == "" {
			title = u.Hostname()
		}
		result.Results = append(result.Results, siwcSearchResult{Type: "text_result", RefID: address, URL: address, Title: title, Domain: u.Hostname()})
	}
	for _, raw := range items {
		item := gjson.ParseBytes(raw)
		switch item.Get("type").String() {
		case "web_search_call":
			if item.Get("status").String() == "completed" {
				searchCompleted = true
			}
			for _, source := range item.Get("action.sources").Array() {
				addSource(source)
			}
		case "message":
			for _, part := range item.Get("content").Array() {
				if part.Get("type").String() != "output_text" {
					continue
				}
				if text.Len() > 0 {
					text.WriteByte('\n')
				}
				text.WriteString(part.Get("text").String())
				for _, annotation := range part.Get("annotations").Array() {
					if annotation.Get("type").String() == "url_citation" {
						addSource(annotation)
					}
				}
			}
		}
	}
	if !searchCompleted {
		return nil, &Error{HTTPStatus: http.StatusBadGateway, Type: ErrorTypeUpstreamError, Code: "search_not_executed", Message: "The upstream response did not complete a web search"}
	}
	result.Output = strings.TrimSpace(siwcSearchCitation.ReplaceAllString(text.String(), ""))
	for i, source := range result.Results {
		if i == 0 {
			result.Output += "\n\nSources (use the URL as ref_id for open/find):\n"
		}
		result.Output += source.Title + "\n" + source.URL + "\n"
	}
	if strings.TrimSpace(result.Output) == "" {
		return nil, &Error{HTTPStatus: http.StatusBadGateway, Type: ErrorTypeUpstreamError, Code: "search_output_missing", Message: "The upstream search completed without result text"}
	}
	return result, nil
}

func (h *Handler) serveSIWCAlphaSearch(c *gin.Context, account *auth.Account, raw []byte, identity requestSessionIdentity) {
	var diagnostic database.SearchInputDiagnostic
	bindEncryptedInputPolicy(c, raw)
	body, err := prepareSIWCAlphaSearchWithPolicy(raw, &diagnostic, requestEncryptedInputPolicy(c.Request.Context()))
	if err != nil {
		if diagnostic.Reason == "" {
			diagnostic.Reason, diagnostic.Action, diagnostic.ItemType = "invalid_search_options", "rejected", "request"
		}
		usageRequestDiagnosticState(c).SearchInput = &diagnostic
		ErrorToGinResponse(c, err)
		return
	}
	if diagnostic.OpaquePartsOmitted > 0 {
		usageRequestDiagnosticState(c).SearchInput = &diagnostic
	}
	model := gjson.GetBytes(body, "model").String()
	c.Set("x-model", model)
	cacheTrustedRequestedModel(c, model)
	proxyURL, usable := h.store.ResolveUsableModelProxyForAccount(account)
	if !usable {
		api.SendError(c, api.ErrServiceUnavailable)
		return
	}
	state := &siwcAlphaSearchState{}
	executor := h.siwcExecutor()
	// Standalone search buffers its result. Limit the whole exchange, including
	// header wait and continuous progress, to one transport budget. Keep the
	// shorter first-content, idle and total limits configured for search.
	requestContext := ensureTransportTrace(c.Request.Context())
	budget := min(executor.upstreamIdleTimeout(), executor.upstreamDataTimeout())
	transportCtx, cancel := context.WithTimeoutCause(requestContext, budget, errSearchTransport)
	ctx, deadline := newSIWCSearchDeadline(transportCtx, executor.searchLimits)
	defer cancel()
	defer deadline.cancel(nil)
	ctx = context.WithValue(ctx, siwcStandaloneSearchKey{}, state)
	ctx = auth.WithSIWCParentSession(ctx, identity.affinityID != "")
	c.Request = c.Request.WithContext(ctx)
	started := time.Now()
	usage := &database.UsageLogInput{AccountID: account.ID(), Endpoint: "/v1/alpha/search", InboundEndpoint: c.Request.URL.Path, UpstreamEndpoint: siwcResponsesURL, Model: model, EffectiveModel: model, Stream: false, ReasoningEffort: extractReasoningEffort(body)}
	defer func() {
		// Emit the trace under the original request context. A search
		// deadline must not look like downstream cancellation to the logger.
		c.Request = c.Request.WithContext(requestContext)
		usage.DurationMs = int(time.Since(started).Milliseconds())
		if usage.StatusCode == 0 {
			usage.StatusCode = c.Writer.Status()
		}
		if h.db != nil {
			h.logUsageForRequest(c, usage)
		}
	}()
	defer deadline.finish(ctx)
	fail := func(failure error) {
		var structured *Error
		reason := searchDeadlineReason(ctx)
		switch {
		case reason != "" || ctx.Err() == context.DeadlineExceeded:
			code := "upstream_search_timeout"
			if reason != "" && reason != "transport" && (reason != "total" || deadline.limits.total < budget) {
				code = "search_" + reason + "_timeout"
			}
			structured = &Error{HTTPStatus: http.StatusGatewayTimeout, Type: ErrorTypeUpstreamError, Code: code, Message: "Upstream search timed out", Cause: context.Cause(ctx)}
			usage.UpstreamErrorKind = code
			c.Header("X-Should-Retry", "false")
		case ctx.Err() == context.Canceled:
			usage.StatusCode, usage.ErrorMessage = logStatusClientClosed, "Client disconnected"
			UpstreamTransportObserver(ctx).Failure("downstream", "request_canceled", 0)
			c.Status(logStatusClientClosed)
			return
		case !errors.As(failure, &structured):
			structured = &Error{HTTPStatus: 598, Type: ErrorTypeUpstreamError, Code: ErrorCodeUpstreamStreamBreak, Message: "Upstream search transport was interrupted", Cause: failure}
		}
		usage.StatusCode = structured.HTTPStatus
		usage.ErrorMessage = structured.Message
		ErrorToGinResponse(c, structured)
	}
	response, err := executor.execute(ctx, account, body, proxyURL, responseCacheOwnerForRequest(c, requestAPIKeyID(c)), identity.affinityID)
	if err != nil {
		fail(err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		failure, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if readErr != nil || ctx.Err() != nil || len(failure) > 1<<20 {
			fail(io.ErrUnexpectedEOF)
			return
		}
		usage.StatusCode, usage.ErrorMessage = response.StatusCode, "Upstream search request failed"
		captureUpstreamErrorDiagnostic(c, failure, response.StatusCode, "upstream_http", "alpha_search")
		publishUpstreamErrorHeader(c)
		if retryAfter := response.Header.Get("Retry-After"); retryAfter != "" {
			c.Header("Retry-After", retryAfter)
		}
		c.JSON(response.StatusCode, gin.H{"error": normalizePublicUpstreamAPIError(c, failure, response.StatusCode, ErrorCodeUpstreamError)})
		return
	}
	collector := newResponseOutputCollector()
	var output []json.RawMessage
	limited := &io.LimitedReader{R: response.Body, N: 8 << 20}
	completed, searchCompleted := false, false
	incomplete := false
	err = ReadSSEStreamWithEvent(limited, func(_ string, event []byte) bool {
		collector.Add(event)
		kind := responseEventType(event)
		deadline.observe(kind, event)
		if kind == "response.web_search_call.completed" {
			searchCompleted = true
		}
		if usage.FirstTokenMs == 0 && isFirstTokenPayload(event) {
			usage.FirstTokenMs = int(time.Since(started).Milliseconds())
		}
		if siwcTerminal(kind) {
			if tokens := extractUsage(event); tokens != nil {
				usage.InputTokens, usage.OutputTokens, usage.CachedTokens = tokens.InputTokens, tokens.OutputTokens, tokens.CachedTokens
				usage.CacheReadUnknown = !tokens.CacheReadReported
				usage.PromptTokens, usage.CompletionTokens, usage.TotalTokens = tokens.PromptTokens, tokens.CompletionTokens, tokens.TotalTokens
				usage.ReasoningTokens = tokens.ReasoningTokens
			}
			tiers := resolveUsageServiceTiers(gjson.GetBytes(event, "response.service_tier").String(), "")
			usage.ServiceTier, usage.ActualServiceTier, usage.BillingServiceTier = tiers.ServiceTier, tiers.ActualServiceTier, tiers.BillingServiceTier
			completed = kind == "response.completed"
			incomplete = kind == "response.incomplete"
			if completed {
				// The executor restores item-done outputs when the terminal
				// event is sparse. Full terminal-only responses work as well.
				_ = json.Unmarshal([]byte(gjson.GetBytes(event, "response.output").Raw), &output)
			}
			return false
		}
		return true
	})
	if ctx.Err() != nil {
		fail(context.Cause(ctx))
		return
	}
	if failure := state.failureSnapshot(); failure != nil {
		usage.StatusCode, usage.ErrorMessage, usage.UpstreamErrorKind = failure.logStatusCode, failure.failureMessage, failure.failureKind
		captureUpstreamErrorDiagnostic(c, failure.failurePayload, 0, "upstream_sse", "alpha_search")
		publishUpstreamErrorHeader(c)
		c.JSON(failure.logStatusCode, gin.H{"error": normalizePublicUpstreamAPIError(c, failure.failurePayload, failure.logStatusCode, ErrorCodeUpstreamError)})
		return
	}
	if incomplete {
		fail(&Error{HTTPStatus: http.StatusBadGateway, Type: ErrorTypeUpstreamError, Code: "search_incomplete", Message: "The upstream search ended with an incomplete response"})
		return
	}
	if err != nil || !completed || limited.N <= 0 {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		fail(err)
		return
	}
	if len(output) == 0 {
		output = collector.Items()
	}
	result, err := projectSIWCSearchOutput(output, searchCompleted)
	if err != nil {
		fail(err)
		return
	}
	usage.StatusCode = http.StatusOK
	c.JSON(http.StatusOK, result)
}
