package promptfilter

import (
	"crypto/sha256"
	"strings"

	"github.com/tidwall/gjson"
)

// PreparedGuard belongs to one in-progress request/frame. It carries only
// the bounded Guard projection, never an audit decision or a user identity.
// Each consumer owns independent truncation, priority and exact-text state.
type PreparedGuard struct {
	digest    [sha256.Size]byte
	endpoint  string
	transport Transport
	limits    envelopeBudget
	view      RequestEnvelope
}

func newEnvelopeBuilder(env *RequestEnvelope, b envelopeBudget) envelopeBuilder {
	return envelopeBuilder{
		envelope:         env,
		maxSegments:      b.maxSegments,
		currentUserBytes: b.currentUserBytes,
		auxiliaryBytes:   b.auxiliaryBytes,
		scanChunkBytes:   b.scanChunkBytes,
		scanOverlapBytes: b.scanOverlapBytes,
		priorityScanner:  b.priorityScanner,
		exactEngine:      b.exactEngine,
		exactCapture:     b.exactEngine != nil,
		exactSourceOK:    b.exactEngine != nil,
		antiCyberOnly:    b.antiCyberOnly,
	}
}

// BuildInspectionEnvelopes walks JSON and strips fixed service notices once.
// The anti-cyber projection cannot stand in for the Guard's potentially
// different segment limits, configured patterns or exact overflow text.
func BuildInspectionEnvelopes(body []byte, endpoint, model string, transport Transport, maxBytes int, cfg Config) (RequestEnvelope, *PreparedGuard) {
	protocol := ProtocolForEndpoint(endpoint)
	if len(body) == 0 || (protocol != ProtocolResponses && protocol != ProtocolChat && protocol != ProtocolMessages) {
		return BuildEnvelope(body, endpoint, model, transport, maxBytes), nil
	}
	budget := guardBudget(cfg)
	if budget.exactEngine == nil {
		return BuildEnvelope(body, endpoint, model, transport, maxBytes), nil
	}
	g := &PreparedGuard{digest: sha256.Sum256(body), endpoint: endpoint, transport: transport, limits: budget}
	partner := newEnvelopeBuilder(&g.view, budget)
	env := buildEnvelopePair(body, endpoint, model, "", transport, defaultBudget(maxBytes), &partner)
	if partner.envelope.Protocol == ProtocolUnknown || partner.envelope.Protocol == "" {
		return env, nil
	}
	partner.finalize()
	return env, g
}

// Build resolves the final Guard model metadata after normal identity and
// policy checks. Reject a changed body even if the same byte slice was edited
// in place. A policy change or other mismatch uses the ordinary parser.
func (g *PreparedGuard) Build(body []byte, endpoint, requestedModel, effectiveModel string, transport Transport, cfg Config) RequestEnvelope {
	if g == nil {
		return BuildEnvelopeWithModelsAndConfig(body, endpoint, requestedModel, effectiveModel, transport, cfg)
	}
	b := guardBudget(cfg)
	if g.endpoint != endpoint || g.transport != transport || !sameGuardLimits(b, g.limits) || g.digest != sha256.Sum256(body) {
		*g = PreparedGuard{}
		return buildEnvelopeWithBudget(body, endpoint, requestedModel, effectiveModel, transport, b)
	}
	v := g.view
	// Consume the view once. Enrichment can mutate segment metadata later.
	*g = PreparedGuard{}
	requestedModel = strings.TrimSpace(requestedModel)
	if requestedModel == "" && gjson.ValidBytes(body) {
		requestedModel = strings.TrimSpace(gjson.GetBytes(body, "model").String())
	}
	if transport != TransportWebSocket {
		transport = TransportHTTP
	}
	v.Endpoint = strings.TrimSpace(endpoint)
	v.Protocol = ProtocolForEndpoint(endpoint)
	v.Transport = transport
	v.RequestedModel = requestedModel
	v.EffectiveModel = strings.TrimSpace(effectiveModel)
	v.ModelFamily = ResolveModelFamily(requestedModel, effectiveModel)
	if text, ok := closedApprovalReassessmentSurface(body, requestedModel); ok {
		v.approvalSurfaceOK = true
		collapseApprovalCurrentUser(&v, text)
	}
	return v
}

func sameGuardLimits(a, b envelopeBudget) bool {
	return a.exactEngine != nil && a.exactEngine == b.exactEngine && a.maxSegments == b.maxSegments &&
		a.currentUserBytes == b.currentUserBytes && a.auxiliaryBytes == b.auxiliaryBytes &&
		a.scanChunkBytes == b.scanChunkBytes && a.scanOverlapBytes == b.scanOverlapBytes
}
