package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"log"
	"math/bits"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/codex2api/security/antidistill"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

const (
	contextAntiDistillTurn         = "anti_distillation_turn"
	contextAntiDistillBlockedScope = "anti_distillation_blocked_scope"
	antiDistillPromptSampleMax     = 4096
)

func RequestAntiDistillBlockedScope(c *gin.Context) string {
	if c == nil {
		return ""
	}
	return c.GetString(contextAntiDistillBlockedScope)
}

// vpBlindSample rate-limits the blind-spot diagnostic to one line per 500.
var vpBlindSample atomic.Uint64
var vpLearningSample atomic.Uint64

func init() { setEvidenceShadowObserversLocked() }

func setEvidenceShadowObserversLocked() {
	serving := servingEvidenceEngineLocked()
	for _, engine := range []*antidistill.Engine{defaultAntiDistillEngine, repairedEvidenceEngine} {
		label := "AntiDistillEvidenceShadow"
		if serving == engine {
			label = "AntiDistillShadow"
		}
		engine.SetShadowObserver(func(ev antidistill.ShadowEvent) {
			log.Printf("[%s] stage=%s axis=%s pipe=%q key=%d model=%q endpoint=%q comp=0x%x n=%d distinct=%d elig=%d zero=%d hit=%d mid=%d short=%d unk=%d avg_in=%d avg_out=%d avg_reason=%d burst60=%d would_block=%t mixed_veto=%t score=%d/%d scored=%t correlation_id=%s group_id=%s policy_id=%s ready_transition=%t",
				label, ev.Stage, ev.Axis, ev.PipeTag, ev.APIKeyID, ev.Model, ev.Endpoint, ev.CompositeMask,
				ev.N, ev.Distinct, ev.Eligible, ev.EligibleZero, ev.EligibleHit, ev.MidTotal, ev.ShortTotal, ev.UnknownCache,
				ev.AvgIn, ev.AvgOut, ev.AvgReason, ev.Burst60, ev.WouldBlock, ev.MixedVeto, ev.Score, ev.ScoreLimit, ev.Scored, ev.CorrelationID, ev.GroupID, ev.PolicyID, ev.ReadyTransition)
		})
	}
}

func CurrentAntiDistillationConfig() antidistill.Config { return defaultAntiDistillEngine.Config() }
func antiDistillAPIError(dec antidistill.Decision) *api.APIError {
	// The error type follows the status so clients classify it the same way:
	// a 400 must not look like a rate limit, or they would retry it.
	errType := api.ErrorTypeRateLimit
	switch dec.BlockStatusCode {
	case http.StatusForbidden:
		errType = api.ErrorTypePermission
	case http.StatusBadRequest:
		errType = api.ErrorTypeInvalidRequest
	}
	return api.NewAPIError(api.ErrCodeDistillationBlocked, dec.BlockMessage, errType)
}

func setAntiDistillRetryAfter(c *gin.Context, dec antidistill.Decision) {
	if dec.BlockStatusCode == http.StatusTooManyRequests && dec.RetryAfterSeconds > 0 {
		c.Header("Retry-After", strconv.Itoa(dec.RetryAfterSeconds))
	}
}

func (h *Handler) inspectAntiDistillationOpenAI(c *gin.Context, rawBody []byte, endpoint, model string) bool {
	dec, stream := evaluateAntiDistillationWithStream(c, rawBody, endpoint, model)
	if dec.Blocked {
		if dec.SoftRefusal && !strings.HasSuffix(strings.TrimRight(endpoint, "/"), "/responses/compact") {
			writeAntiDistillOpenAISoftRefusal(c, endpoint, model, stream, dec.SoftRefusalMessage)
			return true
		}
		setAntiDistillRetryAfter(c, dec)
		api.SendErrorWithStatus(c, antiDistillAPIError(dec), dec.BlockStatusCode)
	}
	return dec.Blocked
}

func (h *Handler) inspectAntiDistillationAnthropic(c *gin.Context, rawBody []byte, endpoint, model string) bool {
	dec, stream := evaluateAntiDistillationWithStream(c, rawBody, endpoint, model)
	if dec.Blocked {
		if dec.SoftRefusal {
			writeAntiDistillAnthropicSoftRefusal(c, model, stream, dec.SoftRefusalMessage)
			return true
		}
		setAntiDistillRetryAfter(c, dec)
		failure := antiDistillAPIError(dec)
		sendAnthropicError(c, dec.BlockStatusCode, string(failure.Type), failure.Message, failure.Code)
	}
	return dec.Blocked
}

func (h *Handler) inspectAntiDistillationWebSocket(c *gin.Context, conn *websocket.Conn, rawBody []byte, endpoint, model string) (blocked bool, err error) {
	dec, _ := evaluateAntiDistillationInternal(c, rawBody, endpoint, model, true)
	if !dec.Blocked {
		return false, nil
	}
	if dec.SoftRefusal {
		return true, writeAntiDistillWebSocketSoftRefusal(c, conn, model, dec.SoftRefusalMessage)
	}
	retryAfter := dec.RetryAfterSeconds
	if dec.BlockStatusCode == http.StatusBadRequest {
		retryAfter = 0 // a 400 tells the client to stop, not to come back later
	}
	err = writeAuditedResponsesWSErrorWithStatus(c, conn, antiDistillAPIError(dec), dec.BlockStatusCode, retryAfter)
	if err == nil && dec.QuarantineScope == "actor" {
		err = newResponsesWSCloseError(websocket.ClosePolicyViolation, "request rejected", nil)
	}
	return true, err
}

// RequestAntiDistillCorrelationID identifies only this process and logical turn.
// Client WebSocket turns are evaluated separately inside an upgraded connection.
func RequestAntiDistillCorrelationID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	value, _ := c.Get("anti_distillation_correlation")
	if turn, ok := value.(*antiDistillTurn); ok {
		return turn.correlationID
	}
	return ""
}

type antiDistillTurn struct {
	correlationID                 string
	engine                        *antidistill.Engine
	comparisonHandle              antidistill.TurnHandle
	sampled                       bool
	policyID                      string
	handle                        antidistill.TurnHandle
	outcome                       antidistill.TurnOutcome
	providerFailed, policyRefusal bool
}

func evaluateAntiDistillationForContext(c *gin.Context, rawBody []byte, endpoint, model string) antidistill.Decision {
	dec, _ := evaluateAntiDistillationWithStream(c, rawBody, endpoint, model)
	return dec
}

func evaluateAntiDistillationWithStream(c *gin.Context, rawBody []byte, endpoint, model string) (antidistill.Decision, bool) {
	return evaluateAntiDistillationInternal(c, rawBody, endpoint, model, false)
}

func evaluateAntiDistillationInternal(c *gin.Context, rawBody []byte, endpoint, model string, forceStream bool) (antidistill.Decision, bool) {
	if !defaultAntiDistillEngine.Enabled() {
		return antidistill.Decision{}, false
	}
	scratch := antiDistillPool.Get().(*antiDistillScratch)
	defer scratch.release()
	in := scratch.extractWithVP(c, rawBody, endpoint, model, defaultAntiDistillEngine.VirtualPipelineActive())
	if forceStream {
		in.Stream = true
	}
	dec, turn := pairedEvidence(in, forceStream)
	if c != nil {
		turn.correlationID = dec.CorrelationID
		c.Set("anti_distillation_correlation", &turn)
		if turn.handle.ActorKey != "" || turn.comparisonHandle.ActorKey != "" {
			sampled := dec.Flagged && !dec.RepeatedObservation || vpLearningSample.Add(1)%500 == 1
			turn.sampled, turn.policyID = sampled, dec.PolicyID
			c.Set(contextAntiDistillTurn, &turn)
			if sampled {
				log.Printf("[AntiDistillLearning] stage=entry correlation_id=%s policy_id=%s group_id=%s stream=%t bare=%t verified=%t", dec.CorrelationID, dec.PolicyID, dec.GroupID, in.Stream, dec.BareStateless, dec.Verified)
			}
		}
	}
	if c != nil && dec.Blocked {
		scope := dec.QuarantineScope
		if scope == "" {
			scope = "unscoped"
		}
		if dec.SoftRefusal {
			scope += ":soft200"
		}
		c.Set(contextAntiDistillBlockedScope, scope)
	}
	// A bare-stateless request that produces no pipeline is invisible to the
	// layer meant to judge shared-relay traffic, and nothing else reports it.
	// Sample it so an operator can see which axis input is missing.
	if dec.BareStateless && dec.VPAxes == 0 && !dec.Flagged && vpBlindSample.Add(1)%500 == 1 {
		log.Printf("[AntiDistillBlind] endpoint=%q model=%q stream=%t msgs=%d effort=%q ck_only=%t sys_bytes=%d sys=%q key=%d ua=%q",
			endpoint, model, in.Stream, in.MessageCount, in.ReasoningEffort, dec.CacheKeyOnly,
			dec.VPSystemBytes, dec.VPSystemFlags, in.APIKeyID, in.UserAgent)
	}
	if dec.Flagged && !dec.RepeatedObservation {
		action := antidistill.ModeMonitor
		if dec.Blocked {
			action = antidistill.ModeBlock
		}
		log.Printf("[AntiDistill] decision_id=%s action=%s soft_refusal=%t scope=%q score=%d threshold=%d endpoint=%q model=%q stream=%t tools=%t msgs=%d effort=%q bare=%t trusted=%t gw=%t shared=%t verified=%t ck_only=%t anchor=%t thread_src=%q axis=%q pipe=%q shadow=%q key=%d key_name=%q ip=%q ua=%q prompt_hash=%q near_dup=%t signals=%q correlation_id=%s group_id=%s policy_id=%s identity_source=%s observation_only=%t tool_output=%t collapsed=%t",
			dec.DecisionID, action, dec.SoftRefusal, dec.QuarantineScope, dec.Score, dec.Threshold, endpoint, model,
			in.Stream, in.HasTools, in.MessageCount, in.ReasoningEffort,
			dec.BareStateless, dec.Trusted, dec.Gateway, dec.Shared, dec.Verified, dec.CacheKeyOnly,
			// A conversation anchor and a resolved thread source are the traits
			// that exonerate a pipeline, so an operator auditing a block needs
			// to see whether this request carried them.
			in.SessionID != "" && !in.SessionFromCacheKeyOnly, in.ThreadSource,
			dec.PipelineAxis, dec.PipelineTag, dec.ShadowTag,
			in.APIKeyID, in.APIKeyName, in.ClientIP, in.UserAgent, dec.PromptHash, dec.NearDuplicate, dec.Signals, dec.CorrelationID, dec.GroupID, dec.PolicyID, dec.IdentitySource, dec.ObservationOnly, in.HasToolOutputs, in.CollapsedHistory)
	}
	return dec, in.Stream
}

func antiDistillTurnForContext(c *gin.Context) *antiDistillTurn {
	if c == nil {
		return nil
	}
	value, _ := c.Get(contextAntiDistillTurn)
	turn, _ := value.(*antiDistillTurn)
	return turn
}

func antiDistillPolicyRefusal(code string) bool {
	switch code {
	case "cyber_policy", "bio_policy", "invalid_prompt", "safety_policy", "content_filter", "content_policy_violation":
		return true
	}
	return false
}

// Only the final attempt can establish delivery. A retry can select another
// provider with a different wire protocol or exit before receiving any reply.
func resetAntiDistillAttempt(c *gin.Context) {
	if defaultAntiDistillEngine.Enabled() {
		if turn := antiDistillTurnForContext(c); turn != nil {
			turn.outcome = antidistill.TurnOutcome{}
			turn.providerFailed, turn.policyRefusal = false, false
		}
	}
}

func observeAntiDistillResponsesTerminal(c *gin.Context, event string, payload gjson.Result) {
	if !defaultAntiDistillEngine.Enabled() || !isResponsesTerminalEvent(event) {
		return
	}
	if turn := antiDistillTurnForContext(c); turn != nil {
		turn.providerFailed, turn.policyRefusal = antiDistillResponseFailure(event, payload.Get("response"))
	}
}

func observeAntiDistillResponseBody(c *gin.Context, body []byte) {
	if defaultAntiDistillEngine.Enabled() {
		if turn := antiDistillTurnForContext(c); turn != nil {
			turn.providerFailed, turn.policyRefusal = antiDistillResponseFailure("", gjson.ParseBytes(body))
		}
	}
}

func antiDistillResponseFailure(event string, response gjson.Result) (failed, refusal bool) {
	reason := response.Get("incomplete_details.reason").Str
	if reason == "content_filter" {
		return true, true
	}
	if failure := response.Get("error"); failure.Type != gjson.Null {
		return true, antiDistillPolicyRefusal(failure.Get("code").Str) || antiDistillPolicyRefusal(failure.Get("type").Str) ||
			antiDistillPolicyRefusal(failure.Get("codex_error_info").Str)
	}
	status := response.Get("status").Str
	if event == "response.failed" || status == "failed" {
		return true, false
	}
	if event == "response.incomplete" || status == "incomplete" {
		// A normal output-token limit can deliver a metered, truncated response.
		return reason != "max_output_tokens", false
	}
	return !response.IsObject() || status != "" && status != "completed", false
}

// Usage rows can describe intermediate attempts. Save the latest result and let
// the handler's exit decide delivery after its final downstream write.
func recordAntiDistillationOutcome(c *gin.Context, input *database.UsageLogInput, downstreamWriteErr ...error) {
	if !defaultAntiDistillEngine.Enabled() {
		return
	}
	turn := antiDistillTurnForContext(c)
	if turn == nil || input == nil {
		return
	}
	prompt, completion := input.PromptTokens, input.CompletionTokens
	if prompt == 0 {
		prompt = input.InputTokens
	}
	if completion == 0 {
		completion = input.OutputTokens
	}
	refusal := turn.policyRefusal || antiDistillPolicyRefusal(input.UpstreamErrorKind)
	delivered := input.StatusCode >= 200 && input.StatusCode < 300 && input.ErrorMessage == "" && !turn.providerFailed && !refusal
	status := input.StatusCode
	if len(downstreamWriteErr) > 0 && downstreamWriteErr[0] != nil {
		status, delivered = logStatusClientClosed, false
	}
	turn.outcome = antidistill.TurnOutcome{
		Delivered: delivered, StatusCode: status, UpstreamPolicyRefusal: refusal,
		HasUsage:         prompt > 0 || completion > 0 || input.CachedTokens > 0 || input.ReasoningTokens > 0,
		CacheReadUnknown: input.CacheReadUnknown,
		PromptTokens:     prompt, CompletionTokens: completion, CachedTokens: input.CachedTokens, ReasoningTokens: input.ReasoningTokens,
	}
}

func finishAntiDistillationTurn(c *gin.Context, websocketTurn bool, turnErr error) {
	if !defaultAntiDistillEngine.Enabled() {
		return
	}
	turn := antiDistillTurnForContext(c)
	if turn == nil {
		return
	}
	c.Delete(contextAntiDistillTurn)
	out := turn.outcome
	out.UpstreamPolicyRefusal = out.UpstreamPolicyRefusal || turn.policyRefusal
	if !websocketTurn && c.Writer != nil {
		status := c.Writer.Status()
		if status >= 400 || out.StatusCode == 0 {
			out.StatusCode = status
			// A keepalive may already have committed HTTP 200 before failure.
			out.Delivered = false
		}
		if !c.Writer.Written() || len(c.Errors) != 0 {
			out.Delivered = false
		}
	}
	if turnErr != nil {
		out.Delivered = false
	}
	if errors.Is(turnErr, errResponsesWSClientGone) || c.Request != nil && c.Request.Context().Err() != nil {
		out.Delivered = false
		if out.StatusCode < 400 {
			out.StatusCode = logStatusClientClosed
		}
	}
	if !out.Delivered {
		if audit := serviceErrorAuditForRequest(c); audit != nil {
			audit.usageMu.Lock()
			if audit.observedError != nil {
				out.UpstreamPolicyRefusal = out.UpstreamPolicyRefusal || antiDistillPolicyRefusal(string(audit.observedError.Code))
				if out.StatusCode < 400 {
					out.StatusCode = audit.observedStatus
				}
			}
			audit.usageMu.Unlock()
		}
		if diag := currentUpstreamErrorDiagnostic(c); diag != nil {
			out.UpstreamPolicyRefusal = out.UpstreamPolicyRefusal || antiDistillPolicyRefusal(diag.diagnostic.Code)
		}
		out.UpstreamPolicyRefusal = out.UpstreamPolicyRefusal || promptSafetyDiagnostic(c) != nil || publicUpstreamPolicyAPIError(c, "") != nil
		// Failed streams may carry estimated billing tokens. The detector only
		// consumes reported usage from delivered turns.
		out.HasUsage = false
	}
	turn.engine.FinishTurn(turn.handle, out)
	if turn.comparisonHandle.ActorKey != "" {
		repairedEvidenceEngine.FinishTurn(turn.comparisonHandle, out)
	}
	if turn.sampled {
		log.Printf("[AntiDistillLearning] stage=outcome correlation_id=%s policy_id=%s delivered=%t metered=%t policy_refusal=%t", turn.correlationID, turn.policyID, out.Delivered, out.HasUsage, out.UpstreamPolicyRefusal)
	}
}

// The gateway plugin sends NewAPI's positive decimal user number. Treat
// ambiguous or malformed values the same as a missing header.
func antiDistillGatewayUserID(headers http.Header) int64 {
	values := headers.Values("X-Gateway-User-Id")
	if len(values) != 1 {
		return 0
	}
	value := strings.Trim(values[0], " \t")
	if len(value) == 0 || len(value) > 19 || value[0] < '1' || value[0] > '9' {
		return 0
	}
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0
	}
	return id
}

// Only the identity verifier publishes the typed tenant contexts. The
// unsigned gateway number is a separate candidate for anti-distillation
// grouping, gated on the authenticated key by the engine.
func antiDistillContextInput(c *gin.Context, endpoint, model string) antidistill.RequestInput {
	in := antidistill.RequestInput{Endpoint: endpoint, Model: model}
	if strings.HasSuffix(strings.TrimRight(endpoint, "/"), "/responses/compact") {
		in.RequestClass = "compaction"
	}
	if c == nil {
		return in
	}
	in.APIKeyID = requestAPIKeyID(c)
	row, _ := c.Get(contextAPIKeyRow)
	if key, ok := row.(*database.APIKeyRow); ok && key != nil {
		if in.APIKeyID == 0 {
			in.APIKeyID = key.ID
		}
		in.APIKeyName = key.Name
		if key.ID > 0 && key.ID == in.APIKeyID && c.Request != nil {
			in.GatewayUserID = antiDistillGatewayUserID(c.Request.Header)
		}
	}
	if in.APIKeyName == "" {
		in.APIKeyName = c.GetString(contextAPIKeyName)
		if in.APIKeyName == "" {
			in.APIKeyName = c.GetString("api_key_name")
		}
	}
	if c.Request != nil {
		in.ClientIP, in.UserAgent = c.ClientIP(), c.Request.UserAgent()
		in.PeerIP = c.RemoteIP()
		in.ForwardedHops = c.Request.Header.Values("X-Forwarded-For")
		for _, header := range [...]string{"CF-Connecting-IP", "True-Client-IP", "X-Envoy-External-Address", "Via", "Forwarded"} {
			if len(c.Request.Header.Values(header)) > 0 {
				in.ViaSharedProxy = true
				break
			}
		}
		for _, header := range [...]string{"Session-Id", "Session_id", "Conversation-Id", "Conversation_id", "X-Session-ID", "OpenAI-Session-ID", "X-Session-Affinity"} {
			if id := strings.TrimSpace(c.GetHeader(header)); id != "" {
				in.SessionID = id
				// B2: Client-supplied session headers are unverified weak anchors
				// until proven by server-confirmed root resolution or cache hits.
				in.SessionFromCacheKeyOnly = true
				break
			}
		}
	}
	value, _ := c.Get(newAPIIdentityContextKey)
	if verified, ok := value.(verifiedNewAPIIdentityContext); ok {
		in.VerifiedUserID = verified.Identity.UserID
	}
	value, _ = c.Get(newAPIPolicyMetaContextKey)
	if policy, ok := value.(verifiedNewAPIPolicyContext); ok && policy.MetaVerified {
		in.VerifiedUserID = policy.Identity.UserID
	}
	if in.VerifiedUserID == "" && c.Request != nil {
		in.VerifiedUserID = verifiedTransportUser(c.Request.Context())
	}
	in.UserIDVerified = in.VerifiedUserID != ""
	in.IsInternalHelper = c.GetBool("prompt_intelligence_internal") || passiveInternalRequestAuthorized(c)
	if meta, ok := cachedRequestCompactionMeta(c); ok && meta.ProtocolTriggered {
		in.RequestClass = "compaction"
	}
	value, _ = c.Get(usageRequestDiagnosticsContextKey)
	if state, ok := value.(*usageRequestDiagnostics); ok && state != nil && state.Resolved != nil {
		root := state.Resolved
		if root.RootState == "resolved" && (root.IdentitySource == "native_graph" || root.IdentitySource == "signed_newapi") && root.RootID != "" {
			in.SessionID = root.RootID
			in.SessionFromCacheKeyOnly = false
		}
		in.ThreadSource = root.ThreadSource
		if in.IsInternalHelper {
			switch {
			case root.ThreadSource == "guardian_review":
				in.RequestClass = "guardian_review"
			case root.SubagentKind == "thread_spawn":
				in.RequestClass = "thread_spawn"
			case root.RequestKind == "compaction":
				in.RequestClass = "compaction"
			}
		}
	}
	in.HasSessionAnchor = in.SessionID != ""
	return in
}

// antiDistillCursor traverses protocol containers in place. In particular,
// input arrays and message objects are entered directly. A large output string
// is skipped once, even when its type or the tools declaration follows it.
type antiDistillCursor struct {
	raw []byte
	pos int
}

func (r *antiDistillCursor) peek() byte {
	r.pos = responseSkipSpace(r.raw, r.pos)
	if r.pos >= len(r.raw) {
		return 0
	}
	return r.raw[r.pos]
}

func (r *antiDistillCursor) take(ch byte) bool {
	if r.peek() != ch {
		return false
	}
	r.pos++
	return true
}

func (r *antiDistillCursor) value() []byte {
	start := responseSkipSpace(r.raw, r.pos)
	if start >= len(r.raw) {
		return nil
	}
	var end int
	if r.raw[start] == '"' && len(r.raw)-start >= 32<<10 {
		end = antiDistillLongStringEnd(r.raw, start)
	} else {
		end = responseValueEnd(r.raw, start)
	}
	if end <= start {
		r.pos = len(r.raw)
		return nil
	}
	r.pos = end
	return r.raw[start:end]
}

// Logs containing thousands of escaped quotes make repeated IndexByte calls
// expensive. Skip quotes preceded by exactly one slash eight bytes at a time.
// Runs of two or more slashes still need a parity check at the candidate.
func antiDistillLongStringEnd(raw []byte, start int) int {
	first := bytes.IndexByte(raw[start+1:], '"')
	if first < 0 {
		return len(raw)
	}
	first += start + 1
	if raw[first-1] != '\\' {
		return first + 1
	}
	const ones = uint64(0x0101010101010101)
	const low = ones * 0x7f
	matches := func(word uint64, ch byte) uint64 {
		x := word ^ (ones * uint64(ch))
		return ^(((x & low) + low) | x | low)
	}
	closes := func(i int) bool {
		j := i - 1
		for j > start && raw[j] == '\\' {
			j--
		}
		return (i-1-j)%2 == 0
	}
	if closes(first) {
		return first + 1
	}
	i := first + 1
	// The first candidate is escaped: its preceding slash occupies byte 6
	// of the preceding virtual word. Its own quote occupies byte 7.
	previous := uint64(0x0080000000000000)
	for ; len(raw)-i >= 8; i += 8 {
		word := binary.LittleEndian.Uint64(raw[i:])
		slashes := matches(word, '\\')
		preceding := (slashes << 8) | (previous >> 56)
		twoBack := (slashes << 16) | (previous >> 48)
		candidates := matches(word, '"') & (^preceding | twoBack)
		for candidates != 0 {
			pos := i + bits.TrailingZeros64(candidates)/8
			if closes(pos) {
				return pos + 1
			}
			candidates &= candidates - 1
		}
		previous = slashes
	}
	for ; i < len(raw); i++ {
		if raw[i] == '"' && closes(i) {
			return i + 1
		}
	}
	return len(raw)
}

func (r *antiDistillCursor) key() (string, bool) {
	r.take(',')
	if r.peek() != '"' {
		return "", false
	}
	name := antiDistillString(r.value())
	return name, r.take(':')
}

// Views of ingress and scratch bytes are immutable through synchronous
// BeginTurn. The engine copies actor metadata and stores binary fingerprints.
func antiDistillView(b []byte) string { return unsafe.String(unsafe.SliceData(b), len(b)) }

func antiDistillString(raw []byte) string {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return ""
	}
	if b := raw[1 : len(raw)-1]; bytes.IndexByte(b, '\\') < 0 {
		return antiDistillView(b)
	}
	// Control strings are usually small and unescaped. Prompt strings use the
	// streaming decoder so an escaped prompt never allocates its decoded size.
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

func antiDistillMember(raw []byte, name string) []byte {
	r := antiDistillCursor{raw: raw}
	if !r.take('{') {
		return nil
	}
	for {
		key, ok := r.key()
		if !ok {
			return nil
		}
		value := r.value()
		if key == name {
			return value
		}
	}
}

func antiDistillInt(raw []byte) int {
	n, _ := strconv.Atoi(antiDistillView(raw))
	return n
}

type antiDistillMessage struct {
	raw, content, output, args, text []byte
	kind, role                       string
}

func readAntiDistillMessage(r *antiDistillCursor) (m antiDistillMessage) {
	start := responseSkipSpace(r.raw, r.pos)
	if !r.take('{') {
		m.raw = r.value()
		if len(m.raw) > 0 && m.raw[0] == '"' {
			m.role, m.content = "user", m.raw
		}
		return m
	}
	for {
		key, ok := r.key()
		if !ok {
			break
		}
		value := r.value()
		switch key {
		case "type":
			m.kind = antiDistillString(value)
		case "role":
			m.role = antiDistillString(value)
		case "content":
			m.content = value
		case "output":
			m.output = value
		case "arguments":
			m.args = value
		case "text", "input_text":
			m.text = value
		}
	}
	r.take('}')
	m.raw = r.raw[start:r.pos]
	return m
}

func antiDistillToolOutput(kind string) bool {
	switch kind {
	case "tool_result", "computer_call_output", "mcp_call", "mcp_call_output":
		return true
	}
	return isCodexToolCallOutputType(kind)
}

func antiDistillAttachment(kind string) bool {
	switch kind {
	case "image_url", "input_image", "input_file", "file", "image", "document", "audio", "input_audio", "audio_url", "video", "input_video", "video_url":
		return true
	}
	return false
}

type antiDistillField struct {
	name string
	raw  []byte
}

type antiDistillScratch struct {
	prompt, system, schemaSHA hash.Hash
	sim                       antidistill.SimHashBuilder
	sysSkeleton               antidistill.SkeletonBuilder
	userWrapper               antidistill.WrapperBuilder
	saltSim                   antidistill.SaltResistantSimHashBuilder
	sample                    [antiDistillPromptSampleMax]byte
	decoded                   [1024]byte
	frame                     [9]byte
	sum                       [sha256.Size]byte
	promptHex, systemHex      [24]byte
	n                         int
	systemBytes               int
	hasSystem                 bool
	invalidEscape             bool
	deepLayer1                bool
	systemMessages            [][]byte
	fields                    []antiDistillField
	schemaFields              [128]antiDistillField
	schemaFieldCount          int
	schemaProps               [16]string
	schemaPropCount           int
	schemaHasStructure        bool
	schemaMemberCount         int
	schemaFailed              bool
	first                     [4]antiDistillMessage
	pending                   int
}

var antiDistillPool = sync.Pool{New: func() any {
	s := &antiDistillScratch{
		prompt:         sha256.New(),
		system:         sha256.New(),
		schemaSHA:      sha256.New(),
		fields:         make([]antiDistillField, 0, 32),
		systemMessages: make([][]byte, 0, 4),
	}
	s.sysSkeleton.Init()
	s.userWrapper.Init()
	return s
}}

func (s *antiDistillScratch) release() {
	s.reset()
	antiDistillPool.Put(s)
}

func (s *antiDistillScratch) reset() {
	s.prompt.Reset()
	s.system.Reset()
	s.schemaSHA.Reset()
	s.sim.Reset()
	s.sysSkeleton.Reset()
	s.userWrapper.Reset()
	s.saltSim.Reset()
	clear(s.first[:])
	clear(s.sample[:s.n])
	clear(s.decoded[:])
	clear(s.schemaFields[:s.schemaFieldCount])
	clear(s.schemaProps[:s.schemaPropCount])
	s.n, s.systemBytes, s.pending, s.hasSystem, s.invalidEscape, s.deepLayer1 = 0, 0, 0, false, false, false
	s.schemaFieldCount, s.schemaPropCount, s.schemaMemberCount = 0, 0, 0
	s.schemaHasStructure, s.schemaFailed = false, false
	clear(s.systemMessages)
	s.systemMessages = s.systemMessages[:0]
	if cap(s.systemMessages) > 256 {
		s.systemMessages = nil
	}
	if cap(s.fields) > 256 {
		s.fields = nil
	}
}

// The caller validates the envelope and owns scratch through BeginTurn.
func (s *antiDistillScratch) extract(c *gin.Context, rawBody []byte, endpoint, model string) antidistill.RequestInput {
	return s.extractWithVP(c, rawBody, endpoint, model, true)
}

func (s *antiDistillScratch) extractWithVP(c *gin.Context, rawBody []byte, endpoint, model string, allowVP bool) antidistill.RequestInput {
	in := antiDistillContextInput(c, endpoint, model)
	r := antiDistillCursor{raw: rawBody}
	if !r.take('{') {
		return in
	}
	conversationField := "input"
	if strings.HasSuffix(endpoint, "/messages") || strings.HasSuffix(endpoint, "/chat/completions") {
		conversationField = "messages"
	}
	var conversationSeen, includeLogprobs bool
	var instructions, system, responseFormatRaw, textFormatRaw, outputConfigFormatRaw []byte
	var cacheKey, conversation, previous, reasoning, flatEffort, outputEffort string
	for {
		key, ok := r.key()
		if !ok {
			break
		}
		if key == conversationField && !conversationSeen {
			s.readConversation(&r, &in)
			conversationSeen = true
			continue
		}
		value := r.value()
		switch key {
		case "stream":
			in.Stream = antiDistillView(value) == "true"
		case "tools":
			tools := antiDistillCursor{raw: value}
			in.HasTools = tools.take('[') && tools.peek() != ']'
		case "previous_response_id":
			previous = antiDistillString(value)
		case "conversation":
			if len(value) != 0 && value[0] == '{' {
				value = antiDistillMember(value, "id")
			}
			conversation = antiDistillString(value)
		case "prompt_cache_key":
			cacheKey = antiDistillString(value)
		case "reasoning":
			reasoning = antiDistillString(antiDistillMember(value, "effort"))
		case "reasoning_effort":
			flatEffort = antiDistillString(value)
		case "output_config":
			outputEffort = antiDistillString(antiDistillMember(value, "effort"))
			outputConfigFormatRaw = antiDistillMember(value, "format")
		case "n":
			in.SampleN = antiDistillInt(value)
		case "logprobs":
			in.Logprobs = antiDistillView(value) == "true" || antiDistillInt(value) > 0
		case "top_logprobs":
			in.TopLogprobs = antiDistillInt(value)
		case "include":
			list := antiDistillCursor{raw: value}
			if list.take('[') {
				for list.peek() != ']' && list.peek() != 0 {
					if antiDistillString(list.value()) == "message.output_text.logprobs" {
						includeLogprobs = true
						break
					}
					list.take(',')
				}
			}
		case "instructions":
			instructions = value
		case "system":
			system = value
		case "response_format":
			responseFormatRaw = value
		case "text":
			textFormatRaw = value
		}
	}
	if !r.take('}') || r.peek() != 0 {
		return antiDistillContextInput(c, endpoint, model)
	}
	if includeLogprobs {
		in.Logprobs, in.TopLogprobs = true, max(in.TopLogprobs, 5)
	}
	// B2: previous_response_id is a strong session anchor; client-supplied body
	// conversation / prompt_cache_key are weak anchors until proven by cache hits.
	if prev := strings.TrimSpace(previous); prev != "" && (in.SessionID == "" || in.SessionFromCacheKeyOnly) {
		in.SessionID = prev
		in.SessionFromCacheKeyOnly = false
	}
	if in.SessionID == "" {
		if id := strings.TrimSpace(conversation); id != "" {
			in.SessionID = id
			in.SessionFromCacheKeyOnly = true
		}
	}
	if in.SessionID == "" {
		if id := strings.TrimSpace(cacheKey); id != "" {
			in.SessionID = id
			in.SessionFromCacheKeyOnly = true
		}
	}
	in.HasSessionAnchor = in.SessionID != ""
	for _, effort := range [...]string{reasoning, flatEffort, outputEffort} {
		if in.ReasoningEffort == "" {
			in.ReasoningEffort = strings.TrimSpace(effort)
		}
	}
	strongSession := in.HasSessionAnchor && !in.SessionFromCacheKeyOnly
	// B3: Penetrate fake multi-turn placeholder shells such as
	// [user:"hi", assistant:"ok", user:"<real distillation prompt>"]:
	// when MessageCount <= 4, no tool outputs, no strong session, and all
	// preceding messages sum to < 256 bytes, treat the final user message as a
	// single bare turn for fingerprinting, SimHash, and Layer 1 extraction.
	if in.MessageCount > 1 && in.MessageCount <= len(s.first) && !in.HasToolOutputs && !strongSession && s.pending == in.MessageCount {
		last := s.first[s.pending-1]
		lastIsUser := last.role == "user" || (last.role == "" && (last.kind == "message" || last.kind == "input_text"))
		if lastIsUser && !antiDistillAttachment(last.kind) {
			priorBytes := 0
			hasPriorAttachment := false
			for i := 0; i < s.pending-1; i++ {
				pm := s.first[i]
				if antiDistillAttachment(pm.kind) {
					hasPriorAttachment = true
					break
				}
				priorBytes += len(pm.content) + len(pm.text)
			}
			if !hasPriorAttachment && priorBytes < 256 {
				in.CollapsedHistory = in.HasAssistantTurn && in.MessageCount >= 3
				s.first[0] = last
				s.pending = 1
				in.MessageCount = 1
				in.HasAssistantTurn = false
			}
		}
	}
	interactive := in.MessageCount > 2 || in.HasToolOutputs || in.HasTools && in.HasSessionAnchor
	s.deepLayer1 = allowVP && !interactive && !in.HasTools && !in.HasToolOutputs && !in.HasAssistantTurn && !strongSession && !in.UserIDVerified && !in.IsInternalHelper && in.RequestClass != "compaction"
	s.flushMessages(&in, interactive)
	// Late nested tool outputs or attachments invalidate Layer 1 extraction completely.
	if in.HasToolOutputs || in.HasAttachments {
		s.deepLayer1 = false
	}
	// Nested tool results can be discovered while flushing the last message.
	// Hash the complete instruction sequence only after the turn is classified.
	if in.MessageCount <= 2 && !in.HasToolOutputs {
		for _, value := range s.systemMessages {
			s.hashSystem(value)
			if s.deepLayer1 {
				s.sysSkeleton.WriteFieldTag("s")
				s.feedSystemSkeleton(value, 0)
			}
		}
		s.hashSystem(instructions)
		if s.deepLayer1 && len(instructions) > 0 {
			s.sysSkeleton.WriteFieldTag("i")
			s.feedSystemSkeleton(instructions, 0)
		}
		s.hashSystem(system)
		if s.deepLayer1 && len(system) > 0 {
			s.sysSkeleton.WriteFieldTag("y")
			s.feedSystemSkeleton(system, 0)
		}
		if s.hasSystem {
			in.SystemPromptHash = s.digest(s.system, s.systemHex[:])
			in.SystemPromptBytes = s.systemBytes
		}
	}
	if s.invalidEscape {
		return antiDistillContextInput(c, endpoint, model)
	}
	if in.MessageCount > 0 {
		in.PromptHash = s.digest(s.prompt, s.promptHex[:])
		if !interactive && !in.HasToolOutputs && !in.HasAttachments {
			in.PromptSimHash = s.sim.Sum64()
		}
	}
	if s.deepLayer1 && in.MessageCount > 0 {
		if s.hasSystem {
			in.SystemSkeletonHash, in.SystemSimHash, in.SystemStableBytes, in.SystemStableTokens, in.SystemSkeletonGeneric, in.SystemSkeletonOversize = s.sysSkeleton.Finalize()
		}
		wRes := s.userWrapper.Finalize()
		in.UserWrapperHash = wRes.Hash
		in.UserWrapperMiddleDigest = wRes.MiddleDigest
		in.UserWrapperMask = wRes.WrapperMask
		in.UserWrapperVetoMask = wRes.VetoMask
		in.UserWrapperFamilyCount = wRes.FamilyCount
		in.UserWrapperOversize = wRes.Oversize
		in.UserWrapperPrefixHash = wRes.PrefixHash
		in.UserWrapperEligible = wRes.Eligible
		if !s.saltSim.Oversize {
			in.SaltResistantPromptSimHash = s.saltSim.Sum64()
			in.SaltResistantValidBytes = s.saltSim.ValidBytes
			in.SaltResistantValidTokens = s.saltSim.ValidTokens
		}
		s.extractResponseFormat(&in, responseFormatRaw, textFormatRaw, outputConfigFormatRaw)
	}
	in.PromptText = antiDistillView(s.sample[:s.n])
	return in
}

func (s *antiDistillScratch) readConversation(r *antiDistillCursor, in *antidistill.RequestInput) {
	if !r.take('[') {
		if m := readAntiDistillMessage(r); m.role == "user" {
			s.addMessage(in, m)
		}
		return
	}
	for r.peek() != ']' && r.peek() != 0 {
		start := r.pos
		m := readAntiDistillMessage(r)
		if r.pos <= start {
			break
		}
		s.addMessage(in, m)
		r.take(',')
	}
	r.take(']')
}

func (s *antiDistillScratch) addMessage(in *antidistill.RequestInput, m antiDistillMessage) {
	if m.role == "system" || m.role == "developer" {
		if !in.HasToolOutputs && in.MessageCount <= 2 {
			s.systemMessages = append(s.systemMessages, m.content)
		}
		return
	}
	in.MessageCount++
	if m.role == "assistant" {
		in.HasAssistantTurn = true
	}
	in.HasToolOutputs = in.HasToolOutputs || m.role == "tool" || m.role == "function" || antiDistillToolOutput(m.kind)
	if m.kind == "compaction_trigger" {
		in.RequestClass = "compaction"
	}
	// Buffer at most two views, regardless of key order. Upon seeing an output
	// or a third message we know this history cannot be eligible for Best-of-N.
	if !in.HasToolOutputs && in.MessageCount <= len(s.first) {
		s.first[s.pending] = m
		s.pending++
		return
	}
	s.flushMessages(in, true)
	s.processMessage(in, m, true)
}

func (s *antiDistillScratch) flushMessages(in *antidistill.RequestInput, interactive bool) {
	for _, m := range s.first[:s.pending] {
		s.processMessage(in, m, interactive)
	}
	s.pending = 0
}

func (s *antiDistillScratch) processMessage(in *antidistill.RequestInput, m antiDistillMessage, interactive bool) {
	user := m.role == "user" || m.role == "" && (m.kind == "message" || m.kind == "input_text")
	tool := m.role == "tool" || m.role == "function" || antiDistillToolOutput(m.kind)
	in.HasAttachments = in.HasAttachments || antiDistillAttachment(m.kind)
	s.observeContent(in, m.content, user && !tool, interactive, 0)
	interactive = interactive || in.HasToolOutputs
	s.observeText(in, m.text, user && !tool, interactive)
	s.observeContent(in, m.output, false, interactive, 0)
	s.observeText(in, m.args, false, interactive)
	// Attachments in a fresh prompt are hashed in full, including opaque file
	// IDs, URLs and encoded data. A shared caption cannot erase their identity.
	freshAttachment := in.HasAttachments && in.MessageCount <= 2 && !in.HasToolOutputs
	if interactive && !freshAttachment && len(m.raw) > 5<<10 {
		s.bounded(s.prompt, m.raw, 4<<10, 1<<10)
	} else {
		s.hashJSON(s.prompt, m.raw, 0)
	}
}

func (s *antiDistillScratch) observeContent(in *antidistill.RequestInput, raw []byte, user, interactive bool, depth int) {
	if len(raw) == 0 || depth > 32 {
		return
	}
	if raw[0] == '"' {
		s.observeText(in, raw, user, interactive)
		return
	}
	r := antiDistillCursor{raw: raw}
	if r.take('[') {
		for r.peek() != ']' && r.peek() != 0 {
			before := r.pos
			s.observePart(in, readAntiDistillMessage(&r), user, interactive || in.HasToolOutputs, depth)
			if r.pos <= before {
				break
			}
			r.take(',')
		}
	} else if r.peek() == '{' {
		s.observePart(in, readAntiDistillMessage(&r), user, interactive, depth)
	}
}

func (s *antiDistillScratch) observePart(in *antidistill.RequestInput, m antiDistillMessage, user, interactive bool, depth int) {
	tool := antiDistillToolOutput(m.kind)
	in.HasToolOutputs = in.HasToolOutputs || tool
	in.HasAttachments = in.HasAttachments || antiDistillAttachment(m.kind)
	s.observeText(in, m.text, user && !tool, interactive || tool)
	s.observeContent(in, m.content, user && !tool, interactive || tool, depth+1)
}

func (s *antiDistillScratch) observeText(in *antidistill.RequestInput, raw []byte, user, interactive bool) {
	if len(raw) < 3 || raw[0] != '"' {
		return
	}
	data := raw[1 : len(raw)-1]
	if !user {
		if interactive || bytes.IndexByte(data, '\\') < 0 {
			in.PromptBytes += len(data)
		} else {
			s.decode(data, func(chunk []byte) { in.PromptBytes += len(chunk) })
		}
		return
	}
	if s.n > 0 && s.n < len(s.sample) {
		s.sample[s.n] = '\n'
		s.n++
	}
	if interactive {
		// Only markers need decoded user text for excluded interactive turns.
		// A valid JSON escape consumes at most six input bytes per output byte.
		in.PromptBytes += len(data)
		data = data[:min(len(data), 6*(len(s.sample)-s.n))]
	}
	s.decode(data, func(chunk []byte) {
		s.n += copy(s.sample[s.n:], chunk)
		if !interactive {
			in.PromptBytes += len(chunk)
			s.sim.Write(chunk)
			if s.deepLayer1 {
				_, _ = s.userWrapper.Write(chunk)
				_, _ = s.saltSim.Write(chunk)
			}
		}
	})
	if !interactive {
		s.sim.Separate()
		if s.deepLayer1 {
			s.userWrapper.Separate()
			s.saltSim.Separate()
		}
	}
}

// A trailing length and type tag frames each canonical value unambiguously,
// including text containing NUL, nested arrays, and objects with permuted keys.
func (s *antiDistillScratch) tag(h hash.Hash, kind byte, size int) {
	binary.LittleEndian.PutUint64(s.frame[:8], uint64(size))
	s.frame[8] = kind
	h.Write(s.frame[:])
}

func (s *antiDistillScratch) bounded(h hash.Hash, raw []byte, head, tail int) {
	if len(raw) <= head+tail {
		h.Write(raw)
	} else {
		h.Write(raw[:head])
		h.Write(raw[len(raw)-tail:])
	}
	s.tag(h, 'B', len(raw))
}

func (s *antiDistillScratch) hashSystem(raw []byte) {
	if len(raw) == 0 || antiDistillView(raw) == "null" || antiDistillView(raw) == "\"\"" {
		return
	}
	s.hasSystem = true
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		s.systemBytes += len(raw) - 2
	} else {
		s.systemBytes += len(raw)
	}
	s.hashJSON(s.system, raw, 0)
}

// feedSystemSkeleton decodes system/developer/instructions/Anthropic system blocks
// directly into SkeletonBuilder with zero heap allocations.
func (s *antiDistillScratch) feedSystemSkeleton(raw []byte, depth int) {
	if len(raw) == 0 || depth > 8 || s.sysSkeleton.Oversize {
		return
	}
	if raw[0] == '"' && len(raw) >= 2 {
		s.decode(raw[1:len(raw)-1], func(chunk []byte) {
			_, _ = s.sysSkeleton.Write(chunk)
		})
		s.sysSkeleton.Separate()
		return
	}
	r := antiDistillCursor{raw: raw}
	if r.take('[') {
		for r.peek() != ']' && r.peek() != 0 && !s.sysSkeleton.Oversize {
			before := r.pos
			s.feedSystemSkeleton(r.value(), depth+1)
			if r.pos <= before {
				break
			}
			r.take(',')
		}
		return
	}
	if r.take('{') {
		for !s.sysSkeleton.Oversize {
			key, ok := r.key()
			if !ok {
				break
			}
			val := r.value()
			if key == "text" || key == "content" {
				s.feedSystemSkeleton(val, depth+1)
			}
		}
	}
}

const maxResponseFormatSchemaBytes = 8 << 10

// extractResponseFormat inspects response_format (Chat), text.format (Responses),
// or output_config.format (Anthropic Messages) using fixed scratch buffers (zero
// heap allocations) to fingerprint custom JSON schemas for Layer 1 Axis C while
// excluding generic json_object modes.
func (s *antiDistillScratch) extractResponseFormat(in *antidistill.RequestInput, responseFormatRaw, textFormatRaw, outputConfigFormatRaw []byte) {
	var fmtObj []byte
	var formatKind uint8 // 0=chat response_format, 1=responses text.format, 2=messages output_config.format
	if len(responseFormatRaw) > 0 && responseFormatRaw[0] == '{' {
		fmtObj = responseFormatRaw
		formatKind = 0
	} else if len(textFormatRaw) > 0 && textFormatRaw[0] == '{' {
		if inner := antiDistillMember(textFormatRaw, "format"); len(inner) > 0 && inner[0] == '{' {
			fmtObj = inner
			formatKind = 1
		}
	} else if len(outputConfigFormatRaw) > 0 && outputConfigFormatRaw[0] == '{' {
		fmtObj = outputConfigFormatRaw
		formatKind = 2
	}
	if len(fmtObj) == 0 {
		return
	}
	typ := antiDistillString(antiDistillMember(fmtObj, "type"))
	switch typ {
	case "json_object":
		in.ResponseFormatKind = antidistill.ResponseFormatJSONObject
		return
	case "json_schema":
	default:
		return
	}
	var schemaRaw []byte
	switch formatKind {
	case 1:
		schemaRaw = antiDistillMember(fmtObj, "schema")
	case 2:
		// Anthropic Messages output_config.format accepts both {type,schema} and {type,json_schema:{schema}}.
		schemaRaw = antiDistillMember(fmtObj, "schema")
		if len(schemaRaw) == 0 || schemaRaw[0] != '{' {
			if js := antiDistillMember(fmtObj, "json_schema"); len(js) > 0 && js[0] == '{' {
				schemaRaw = antiDistillMember(js, "schema")
			}
		}
	default:
		if js := antiDistillMember(fmtObj, "json_schema"); len(js) > 0 && js[0] == '{' {
			schemaRaw = antiDistillMember(js, "schema")
		}
	}
	if len(schemaRaw) == 0 || schemaRaw[0] != '{' {
		return
	}
	if len(schemaRaw) > maxResponseFormatSchemaBytes {
		// The cap bounds cost, not judgement. Returning no identity let a
		// caller drop this axis by padding the schema, and raising the cap
		// only moves that line. Identify the prefix that was read instead,
		// tagged apart so a truncated schema can never collide with one small
		// enough to walk structurally.
		s.schemaSHA.Reset()
		s.frame[0], s.frame[1] = 0x01, 'T'
		_, _ = s.schemaSHA.Write(s.frame[:2])
		_, _ = s.schemaSHA.Write(schemaRaw[:maxResponseFormatSchemaBytes])
		sum := s.schemaSHA.Sum(s.sum[:0])
		in.ResponseFormatKind = antidistill.ResponseFormatCustomSchema
		copy(in.ResponseFormatHash[:], sum[:16])
		return
	}
	s.schemaSHA.Reset()
	s.schemaFieldCount, s.schemaPropCount, s.schemaMemberCount = 0, 0, 0
	s.schemaHasStructure, s.schemaFailed = false, false
	s.frame[0], s.frame[1] = 0x01, 'C'
	_, _ = s.schemaSHA.Write(s.frame[:2])
	s.hashSchemaJSON(schemaRaw, 0, false)
	if s.schemaFailed || s.schemaPropCount < 3 || !s.schemaHasStructure {
		return
	}
	sum := s.schemaSHA.Sum(s.sum[:0])
	in.ResponseFormatKind = antidistill.ResponseFormatCustomSchema
	copy(in.ResponseFormatHash[:], sum[:16])
}

func (s *antiDistillScratch) recordSchemaProperty(name string) {
	if name == "" {
		return
	}
	for i := 0; i < s.schemaPropCount; i++ {
		if s.schemaProps[i] == name {
			return
		}
	}
	if s.schemaPropCount < len(s.schemaProps) {
		s.schemaProps[s.schemaPropCount] = name
		s.schemaPropCount++
	}
}

func (s *antiDistillScratch) hashSchemaJSON(raw []byte, depth int, insideProperties bool) {
	if len(raw) == 0 || s.schemaFailed {
		return
	}
	if depth > 12 {
		s.schemaFailed = true
		return
	}
	r := antiDistillCursor{raw: raw}
	switch {
	case raw[0] == '"' && len(raw) >= 2:
		n := 0
		s.decode(raw[1:len(raw)-1], func(chunk []byte) { _, _ = s.schemaSHA.Write(chunk); n += len(chunk) })
		s.tag(s.schemaSHA, 's', n)
	case r.take('['):
		count := 0
		for r.peek() != ']' && r.peek() != 0 && !s.schemaFailed {
			s.schemaMemberCount++
			if s.schemaMemberCount > 128 {
				s.schemaFailed = true
				return
			}
			s.hashSchemaJSON(r.value(), depth+1, false)
			count++
			r.take(',')
		}
		s.tag(s.schemaSHA, '[', count)
	case r.take('{'):
		base := s.schemaFieldCount
		for !s.schemaFailed {
			key, ok := r.key()
			if !ok {
				break
			}
			s.schemaMemberCount++
			if s.schemaMemberCount > 128 || s.schemaFieldCount >= len(s.schemaFields) {
				s.schemaFailed = true
				return
			}
			val := r.value()
			s.schemaFields[s.schemaFieldCount] = antiDistillField{name: key, raw: val}
			s.schemaFieldCount++
		}
		if s.schemaFailed {
			return
		}
		fields := s.schemaFields[base:s.schemaFieldCount]
		// In-place insertion sort over small fixed slice (0 allocs).
		for i := 1; i < len(fields); i++ {
			cur := fields[i]
			j := i - 1
			for j >= 0 && fields[j].name > cur.name {
				fields[j+1] = fields[j]
				j--
			}
			fields[j+1] = cur
		}
		for i, field := range fields {
			if i > 0 && fields[i-1].name == field.name {
				// Reject duplicate keys in schema object.
				s.schemaFailed = true
				return
			}
			if insideProperties {
				s.recordSchemaProperty(field.name)
				if depth >= 2 {
					s.schemaHasStructure = true
				}
			}
			if field.name == "required" || field.name == "enum" || field.name == "items" {
				s.schemaHasStructure = true
			}
			_, _ = s.schemaSHA.Write(unsafe.Slice(unsafe.StringData(field.name), len(field.name)))
			s.tag(s.schemaSHA, 'k', len(field.name))
			s.hashSchemaJSON(field.raw, depth+1, field.name == "properties")
		}
		s.tag(s.schemaSHA, '{', len(fields))
		clear(s.schemaFields[base:s.schemaFieldCount])
		s.schemaFieldCount = base
	default:
		_, _ = s.schemaSHA.Write(raw)
		s.tag(s.schemaSHA, 'v', len(raw))
	}
}

func (s *antiDistillScratch) digest(h hash.Hash, dst []byte) string {
	hex.Encode(dst, h.Sum(s.sum[:0])[:12])
	return antiDistillView(dst)
}

func (s *antiDistillScratch) hashJSON(h hash.Hash, raw []byte, depth int) {
	if len(raw) == 0 {
		return
	}
	r := antiDistillCursor{raw: raw}
	switch {
	case raw[0] == '"' && len(raw) >= 2:
		n := 0
		s.decode(raw[1:len(raw)-1], func(chunk []byte) { h.Write(chunk); n += len(chunk) })
		s.tag(h, 's', n)
	case depth < 32 && r.take('['):
		count := 0
		for r.peek() != ']' && r.peek() != 0 {
			s.hashJSON(h, r.value(), depth+1)
			count++
			r.take(',')
		}
		s.tag(h, '[', count)
	case depth < 32 && r.take('{'):
		base := len(s.fields)
		for {
			key, ok := r.key()
			if !ok {
				break
			}
			s.fields = append(s.fields, antiDistillField{key, r.value()})
		}
		fields := s.fields[base:]
		slices.SortStableFunc(fields, func(a, b antiDistillField) int { return strings.Compare(a.name, b.name) })
		for _, field := range fields {
			h.Write(unsafe.Slice(unsafe.StringData(field.name), len(field.name)))
			s.tag(h, 'k', len(field.name))
			s.hashJSON(h, field.raw, depth+1)
		}
		s.tag(h, '{', len(fields))
		clear(s.fields[base:])
		s.fields = s.fields[:base]
	default:
		h.Write(raw)
		s.tag(h, 'v', len(raw))
	}
}

// Decode a JSON string interior in bounded chunks. The common unescaped path
// passes the original bytes straight through. Scratch also handles surrogate
// pairs and the bounded user sample ending in the middle of an escape.
func (s *antiDistillScratch) decode(data []byte, emit func([]byte)) {
	slash := bytes.IndexByte(data, '\\')
	if slash < 0 {
		emit(data)
		return
	}
	emit(data[:slash])
	data = data[slash:]
	n := 0
	for len(data) > 0 {
		if len(s.decoded)-n < utf8.UTFMax {
			emit(s.decoded[:n])
			n = 0
		}
		if data[0] != '\\' {
			end := bytes.IndexByte(data, '\\')
			if end < 0 {
				end = len(data)
			}
			if end > len(s.decoded)-n {
				emit(s.decoded[:n])
				emit(data[:end])
				n = 0
			} else {
				n += copy(s.decoded[n:], data[:end])
			}
			data = data[end:]
			continue
		}
		if len(data) < 2 {
			break
		}
		ch := data[1]
		data = data[2:]
		switch ch {
		case '"', '\\', '/':
		case 'b':
			ch = '\b'
		case 'f':
			ch = '\f'
		case 'n':
			ch = '\n'
		case 'r':
			ch = '\r'
		case 't':
			ch = '\t'
		case 'u':
			if len(data) < 4 {
				data = nil
				continue
			}
			code, err := strconv.ParseUint(antiDistillView(data[:4]), 16, 16)
			if err != nil {
				s.invalidEscape = true
				return
			}
			data = data[4:]
			r := rune(code)
			if utf16.IsSurrogate(r) {
				pair := utf8.RuneError
				if len(data) >= 6 && data[0] == '\\' && data[1] == 'u' {
					next, _ := strconv.ParseUint(antiDistillView(data[2:6]), 16, 16)
					pair = utf16.DecodeRune(r, rune(next))
					if pair != utf8.RuneError {
						data = data[6:]
					}
				}
				r = pair
			}
			n += utf8.EncodeRune(s.decoded[n:], r)
			continue
		default:
			s.invalidEscape = true
			return
		}
		s.decoded[n] = ch
		n++
	}
	if n > 0 {
		emit(s.decoded[:n])
	}
}
