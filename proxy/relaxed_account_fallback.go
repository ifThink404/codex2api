package proxy

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type relaxedAccountFallbackKey struct{}

const stickyPassiveAffinityPrefix = "passive-session:"

// A detached child owns a private scheduling key, never its missing parent's
// key. A coherent unlinked thread can reuse that process-local fallback across
// turns, but cannot establish a persistent parent root or borrow a root lease.
type relaxedAccountFallback struct {
	Reason          string                          `json:"reason"`
	ParentAccountID int64                           `json:"parent_account_id,omitempty"`
	RequiredRoute   string                          `json:"required_route,omitempty"`
	AccountID       int64                           `json:"account_id,omitempty"`
	Temporary       bool                            `json:"temporary"`
	StickySession   bool                            `json:"sticky_session,omitempty"`
	ContextReused   bool                            `json:"context_reused,omitempty"`
	Cleanup         *database.SessionContextCleanup `json:"context_cleanup,omitempty"`
	ParentLookup    string                          `json:"parent_lookup,omitempty"`
	Preflight       string                          `json:"context_preflight,omitempty"`
	PreflightOwner  int64                           `json:"preflight_account_id,omitempty"`
	handler         *Handler
	preflightBody   []byte // Immutable replay view; no additional history copy.
	key             string
	preserveInput   bool
	references      []string
	accounts        map[int64]bool
	generation      uint64
}

func relaxedAccountFallbackFromContext(ctx context.Context) *relaxedAccountFallback {
	if ctx == nil {
		return nil
	}
	state, _ := ctx.Value(relaxedAccountFallbackKey{}).(*relaxedAccountFallback)
	return state
}

// An unowned background request cannot establish a native route from account
// priority or a failed SW admission. Respect the same Key and split groups as
// dispatch, before model support, capacity, or credential health are applied.
func (h *Handler) passiveRequiresSIWC(c *gin.Context, identity requestSessionIdentity, ownerID int64, mode string) bool {
	if nativeCapabilityActiveForRequest(c.Request.Context()) {
		return false
	}
	if mode != "" {
		return mode == "siwc"
	}
	if ownerID > 0 {
		if owner := h.store.FindByID(ownerID); owner != nil {
			return owner.IsSIWC() && owner.UsesSIWCInference()
		}
	}
	if codexRouteFloor(c.Request.Context()) != "" {
		return false
	}
	var groups auth.AccountFilter
	if row := apiKeyRowFromContext(c); row != nil && len(row.Limits.NoAffinityGroupIDs) > 0 && !CurrentRuntimeSettings().CodexForkAccountFallbackEnabled {
		groups = applyInitialAffinityGroupRouting(c, identity, nil)
	}
	return h.store.HasConfiguredSIWCForAPIKey(requestAPIKeyID(c), groups)
}

func (h *Handler) bindPassiveSWRoute(c *gin.Context, identity requestSessionIdentity, ownerID int64, mode string) {
	if h.passiveRequiresSIWC(c, identity, ownerID, mode) && requiredCodexRoute(c.Request.Context()) != "siwc" {
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), codexRequiredRouteKey{}, "siwc"))
	}
}

// A child may have an older binding of its own. A proven SW parent still
// constrains the transport; looking up its route never changes either binding.
func (h *Handler) bindPassiveParentRoute(c *gin.Context, identity requestSessionIdentity) (int64, string, error) {
	parent := identity.passiveParentAffinityID
	if parent == "" || parent == identity.affinityID {
		return 0, "", nil
	}
	key := sessionAffinityKey(parent, requestAPIKeyID(c))
	entry, found, err := h.readSessionContinuity(c.Request.Context(), hashRiskIdentity(key))
	if err != nil {
		return 0, "", err
	}
	id, mode := entry.Record.AccountID, entry.Record.UpstreamMode
	if !found {
		id, _ = h.store.LiveSessionAccountID(key, time.Now())
		mode = ""
	}
	if id > 0 {
		h.bindPassiveSWRoute(c, identity, id, mode)
	}
	return id, mode, nil
}

func (h *Handler) configureRelaxedAccountFallback(c *gin.Context, body []byte, identity requestSessionIdentity, root requestRootSessionIdentity, waitReason ...string) requestSessionIdentity {
	// Use the existing persisted switch so upgrades retain the administrator's
	// choice. Conflicting identity and explicit window tickets remain strict.
	if !CurrentRuntimeSettings().CodexForkAccountFallbackEnabled || (!identity.requiresRootAccount && identity.accountRouting() != accountRoutingRoot) || identity.routingMetadataConflict || root.conflict || root.classificationConflicted() || h.store == nil || windowGrantForRequest(c) != nil || c.Request.Context().Err() != nil {
		return identity
	}
	// A structurally validated compaction may omit thread_source. It can use
	// ordinary scheduling in relaxed mode, without gaining passive-model or
	// user-window exemptions. Unknown requests still require classification.
	missingSourceCompaction := root.nativeRoot && root.stable && root.requestKind == "compaction" && strings.TrimSpace(root.subagentKind) == ""
	if strings.TrimSpace(root.threadSource) == "" && !passiveInternalRequestAuthorized(c) && !missingSourceCompaction {
		return identity
	}
	path := c.Request.URL.Path
	if !strings.HasSuffix(path, "/responses") && !strings.HasSuffix(path, "/responses/compact") && !strings.HasSuffix(path, "/chat/completions") && !strings.HasSuffix(path, "/messages") {
		return identity
	}
	status, policy := h.cachedNewAPIPolicyAuditState(c)
	verified := (status == "verified" || status == "signed_response") && policy.MetaVerified
	if !verified && !root.nativeRoot {
		// A bare, unverified non-user label is not authorization to create an
		// independent background request outside user-window accounting.
		return identity
	}
	if policy.MetaVerified && strings.TrimSpace(policy.Meta.WindowGrant) != "" {
		// Ticket validation runs after identity resolution on HTTP ingress.
		// Do not temporarily detach before that authorization is checked.
		return identity
	}
	parentID, mode, reason := int64(0), "", "passive_parent_missing"
	parentLookup := "missing"
	afterWait := len(waitReason) == 1 && waitReason[0] != ""
	if identity.stableIdentity && identity.affinityID != "" {
		// A fork reports its own session_id and its parent's forked_from ID.
		// Check both before detaching; ordinary root lookup only sees the fork.
		candidates := []string{identity.affinityID}
		if root.related && identity.forkSourceAffinityID != "" && identity.forkSourceAffinityID != identity.affinityID {
			candidates = append(candidates, identity.forkSourceAffinityID)
		}
		// Newer children may report their own session_id and their immediate
		// parent separately. Consult a known, caller-scoped parent only after
		// the child's existing owner; never create a root from this hint.
		parentCandidate := identity.passiveParentAffinityID
		if parentCandidate != "" && parentCandidate != identity.forkSourceAffinityID {
			candidates = append(candidates, parentCandidate)
		}
		for _, candidate := range candidates {
			key := sessionAffinityKey(candidate, requestAPIKeyID(c))
			entry, found, err := h.readSessionContinuity(c.Request.Context(), hashRiskIdentity(key))
			if err != nil {
				return identity // A failed owner lookup is not a missing parent.
			}
			if found {
				parentID, mode = entry.Record.AccountID, entry.Record.UpstreamMode
				parentLookup = "persistent"
			} else {
				parentID, _ = h.store.LiveSessionAccountID(key, time.Now())
				if parentID > 0 {
					parentLookup = "live_binding"
				}
			}
			if parentID > 0 {
				recordUsageRootAccount(c, parentID, true)
				if candidate == parentCandidate {
					parentLookup = "parent_thread_" + parentLookup
				}
			}
			if parent := h.store.FindByID(parentID); parent != nil && !afterWait {
				h.bindBPSUploadRequest(c, body, strings.HasSuffix(path, "/compact"))
				model := gjson.GetBytes(body, "model").String()
				failure := h.sessionOwnerFailure(c, parent, key, dispatchPolicyForModel(model), codexRouteRequest{Model: model, Auxiliary: true}, mode)
				capacityFull := failure == "" && relaxedSIWCParentAtCapacity(c, parent, candidate, root.related, body, mode)
				if failure == "" && !capacityFull {
					if candidate != identity.affinityID {
						// Routing follows the proven source account/agent. The child
						// graph and accounting identity remain independent.
						identity.affinityID = candidate
						identity.relatedToRoot, identity.protectedRelatedLease = true, true
						identity.ownsRootBinding, identity.bypassWindowAccounting = false, false
					}
					return identity
				}
				reason = "passive_parent_" + strings.TrimPrefix(failure, "account_")
				if capacityFull {
					reason = relaxedSIWCCapacityReason
				}
				if failure == "account_session_capacity_full" {
					reason = "passive_parent_capacity_full"
				}
			}
			// An existing child owner, even temporarily unavailable, wins over
			// lineage. Do not silently move an established child to another root.
			if found || parentID != 0 {
				break
			}
		}
	}
	if afterWait {
		reason = waitReason[0]
	}
	state := &relaxedAccountFallback{Reason: reason, ParentAccountID: parentID, ParentLookup: parentLookup, handler: h, Temporary: true, preserveInput: preserveEncryptedItems(c.Request.Context()), accounts: make(map[int64]bool)}
	state.references = sortedCodexParentReferences(sessionFailoverRequestHeaders(c), body)
	seed := passiveFallbackSessionSeed(c, body, identity, root, policy, verified)
	if root.related && (afterWait || reason == "passive_parent_capacity_full" || reason == relaxedSIWCCapacityReason) {
		// Capacity overflow remains request-local. A paused, exhausted or
		// unavailable parent instead needs a stable, caller-scoped child fallback
		// across turns. The parent lookup above still wins once it recovers.
		seed = ""
	}
	if seed != "" {
		// A passive thread without an available parent may select an account, but
		// its next tool call/turn must not choose afresh. Keep this fallback in a
		// separate process-local namespace; it never claims a real parent's key.
		state.StickySession = true
		identity.affinityID = stickyPassiveAffinityPrefix + hashRiskIdentity(identity.unlinkedFallbackScope+"\x00"+seed)
	} else {
		identity.affinityID = "temporary-passive:" + NewUpstreamSessionUUID()
	}
	identity.stableIdentity, identity.relatedToRoot, identity.ownsRootBinding = false, false, false
	identity.requiresRootAccount, identity.protectedRelatedLease, identity.bypassWindowAccounting = false, false, false
	identity.unlinkedFallbackOnly, identity.forkSourceAffinityID, identity.apiRelayCapacityKey = false, "", ""
	state.key = capacityAwareSessionAffinityKey(identity, requestAPIKeyID(c))
	// Retain the proven inference family independently of the old root epoch.
	// Detaching/replaying history must never turn a SW child into a native call.
	if epoch := outboundEpochFromContext(c.Request.Context()); epoch != nil && (epoch.record.UpstreamMode == "siwc" || mode == "" && epoch.record.AccountID == parentID) {
		mode = epoch.record.UpstreamMode
	}
	h.bindPassiveSWRoute(c, identity, parentID, mode)
	ctx := context.WithValue(c.Request.Context(), relaxedAccountFallbackKey{}, state)
	if mode == "bps" {
		ctx = context.WithValue(ctx, codexRouteFloorKey{}, "bps")
	}
	state.RequiredRoute = requiredCodexRoute(ctx)
	c.Request = c.Request.WithContext(ctx)
	c.Set(relatedSessionObservationContextKey, nil)
	usageRequestDiagnosticState(c).RelaxedFallback = state
	return identity
}

// A missing parent permits scheduling, not a new random session on every turn.
// Related children need an exact leaf so siblings never claim one fallback.
// This soft affinity cannot establish a root or override an unresolved signer.
func passiveFallbackSessionSeed(c *gin.Context, body []byte, identity requestSessionIdentity, root requestRootSessionIdentity, policy verifiedNewAPIPolicyContext, verified bool) string {
	if !root.stable || root.conflict || !identity.stableIdentity || identity.affinityID == "" {
		return ""
	}
	if !root.related {
		return identity.affinityID
	}
	if verified && policy.Meta.SessionFingerprint != "" && policy.Meta.SessionFingerprint != root.fingerprint {
		// Prefer the signed exact leaf consistently, even when raw metadata is
		// present on one ingress hop but omitted on the next.
		return identity.affinityID + "\x00signed-leaf:" + policy.Meta.SessionFingerprint
	}
	metadata := readSessionGraphBodyMetadata(body)
	signals := collectCodexSessionGraphMetadata(c.Request.Header, metadata)
	if isResponsesWebSocketUpgradeRequest(c.Request) && isRootSessionWebSocketFrame(body) {
		frame := collectCodexSessionGraphMetadata(nil, metadata)
		if len(frame.threads)+len(frame.windows) > 0 {
			signals = frame
		}
	}
	leaf, conflict := oneSessionGraphValue(signals.threads)
	window, windowConflict := resolveSessionGraphWindow(signals.windows)
	if leaf == "" {
		leaf = window
	} else if window != "" && leaf != window {
		conflict = true
	}
	if signals.malformed || conflict || windowConflict {
		return ""
	}
	if leaf == "" || len(leaf) > 256 || strings.ContainsAny(leaf, "\r\n\x00") {
		return ""
	}
	return identity.affinityID + "\x00thread:" + leaf
}

func (h *Handler) cleanupRelaxedAccountFallback(c *gin.Context) {
	state := relaxedAccountFallbackFromContext(c.Request.Context())
	if state == nil {
		// Keepalive/deadline defers restore their ingress context before this
		// cleanup. A fallback created during a retry only exists in the newer
		// context, but its request-owned diagnostic still holds the lease keys.
		state = usageRequestDiagnosticState(c).RelaxedFallback
	}
	if state == nil || state.StickySession {
		return
	}
	for id := range state.accounts {
		h.store.UnbindSessionAffinity(state.key, id)
	}
}

func prepareRelaxedAccountContext(c *gin.Context, body []byte) *api.APIError {
	state := relaxedAccountFallbackFromContext(c.Request.Context())
	if state == nil {
		return nil
	}
	var failure *api.APIError
	body, failure = sessionReplayBody(c, body)
	if failure != nil {
		return failure
	}
	var known sessionContextTokenVerifier
	state.Preflight, state.PreflightOwner = "checked", 0
	state.preflightBody = nil
	if h := state.handler; state.StickySession && h != nil && h.store != nil {
		if accountID, found := h.store.SessionAffinityAccountID(state.key); found {
			if account := h.store.FindByID(accountID); account != nil && !account.IsRelayStyle() {
				info := codexRouteRequestInfo(c.Request.Context())
				mode := selectCodexRoute(account, info.Model, codexBindingRouteFloor(c.Request.Context()), info.Auxiliary)
				// SW proofs are registration-scoped and belong to its executor.
				if mode != "" && mode != "siwc" && codexRouteMeetsRequirement(c.Request.Context(), mode) {
					record := database.SessionContinuityRecord{AccountID: accountID, UpstreamMode: mode, FailoverCount: 1, OutboundWindowReset: true}
					epoch := &sessionOutboundEpoch{handler: h, key: hashRiskIdentity(state.key), record: record, temporary: true, owner: responseCacheOwnerForRequest(c, requestAPIKeyID(c)), upstreamAccount: account.EffectiveAccountID()}
					var cancel context.CancelFunc
					known, cancel = epoch.restartContextVerifier(c.Request.Context())
					defer cancel()
					state.PreflightOwner = accountID
					state.preflightBody = body
				}
			}
		}
	}
	// Selection and outbound preparation still revalidate the actual owner.
	// This preview only avoids rejecting a sticky owner's own returned cipher.
	_, _, report, err := cleanSessionRestartContextForPolicy(sessionFailoverRequestHeaders(c), body, known, state.preserveInput)
	state.Cleanup = report
	if err != nil {
		state.Preflight = "context_required"
		if failure := sessionToolPreservationAPIError(err, report); failure != nil {
			return failure
		}
		return api.NewAPIError("codex_session_restart_context_required", err.Error(), api.ErrorTypeInvalidRequest)
	}
	if known != nil {
		state.Preflight = "existing_owner_checked"
	}
	return nil
}

func (h *Handler) commitRelaxedAccountFallback(c *gin.Context, account *auth.Account, state *relaxedAccountFallback) *api.APIError {
	if account == nil || account.IsRelayStyle() {
		return sessionContinuityError("ownership_unavailable")
	}
	info := codexRouteRequestInfo(c.Request.Context())
	floor := codexBindingRouteFloor(c.Request.Context())
	mode := selectCodexRoute(account, info.Model, floor, info.Auxiliary)
	if info.NativeCapability && account.CodexNativeCapabilityAllowed() {
		if !account.CodexNativeCapabilityEligible(time.Now()) {
			return sessionModelUnavailableError(c)
		}
		mode = "native"
	}
	if mode == "" || !codexRouteMeetsRequirement(c.Request.Context(), mode) {
		return sessionModelUnavailableError(c)
	}
	if mode == "siwc" && state.preflightBody != nil {
		// This executor does not use native restart preparation. A preview
		// proof from a native/BPS owner must not authorize another SW grant.
		_, _, report, err := cleanSessionRestartContextForPolicy(sessionFailoverRequestHeaders(c), state.preflightBody, nil, state.preserveInput)
		state.Cleanup = report
		if err != nil {
			state.Preflight = "selected_route_context_required"
			if failure := sessionToolPreservationAPIError(err, report); failure != nil {
				return failure
			}
			return api.NewAPIError("codex_session_restart_context_required", err.Error(), api.ErrorTypeInvalidRequest)
		}
	}
	if state.StickySession {
		// Account and route are part of the provenance scope. Keep the segment
		// stable across requests, including a retry that first chose another account.
		state.generation = 1
	} else if state.AccountID != account.ID() || state.generation == 0 {
		state.generation++
	}
	state.AccountID = account.ID()
	state.accounts[account.ID()] = true
	// This executable segment is request-local: protocol aliases can round-trip,
	// but no persistent root ownership or window-number record may be written.
	record := database.SessionContinuityRecord{AccountID: account.ID(), UpstreamMode: mode, FailoverCount: state.generation, OutboundWindowReset: true}
	epoch := &sessionOutboundEpoch{handler: h, key: hashRiskIdentity(state.key), record: record, temporary: true, owner: responseCacheOwnerForRequest(c, requestAPIKeyID(c)), upstreamAccount: account.EffectiveAccountID()}
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), sessionOutboundEpochContextKey{}, epoch))
	usageRequestDiagnosticState(c).UpstreamRoute = &codexRouteDiagnostic{Mode: mode, AccountID: account.ID(), Generation: state.generation}
	return nil
}

func prepareRelaxedAccountOutbound(ctx context.Context, body []byte, headers http.Header) ([]byte, http.Header, error) {
	state := relaxedAccountFallbackFromContext(ctx)
	if state == nil {
		return body, headers, nil
	}
	state.ContextReused = false
	var known sessionContextTokenVerifier
	if epoch := outboundEpochFromContext(ctx); state.StickySession && epoch != nil {
		var cancel context.CancelFunc
		var verify sessionContextTokenVerifier
		verify, cancel = epoch.restartContextVerifier(ctx)
		defer cancel()
		known = func(kind, value string) bool {
			ok := verify(kind, value)
			state.ContextReused = state.ContextReused || ok
			return ok
		}
	}
	cleaned, outgoing, report, err := cleanSessionRestartContextForPolicy(headers, body, known, state.preserveInput)
	state.Cleanup = report
	if err != nil {
		return nil, nil, err
	}
	return detachForkParentOutbound(cleaned, outgoing, state.references)
}
