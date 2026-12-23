package proxy

import (
	"context"
	"strings"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const sessionModelUnavailableMessage = "当前对话无法继续使用所选模型。请选择其他可用模型继续当前任务；如需使用所选模型，请新建对话后重试。"
const sessionModelGuidanceKey = "session_model_guidance"

func sessionModelUnavailableError(c *gin.Context) *api.APIError {
	message := sessionModelUnavailableMessage
	if value, ok := c.Get(sessionModelGuidanceKey); ok {
		if guidance, ok := value.(func() string); ok {
			message = guidance()
		}
	}
	if !c.Writer.Written() {
		c.Header("X-Should-Retry", "false")
	}
	return api.NewAPIError(api.ErrCodeSessionModelUnavailable, message, api.ErrorTypeInvalidRequest)
}

func sessionModelErrorForRequest(requestContext *gin.Context) *api.APIError {
	if selectionTraceForRequest(requestContext).SessionModelDenied() {
		return sessionModelUnavailableError(requestContext)
	}
	return nil
}

func (handler *Handler) configureSessionModelAffinity(requestContext *gin.Context, identity requestSessionIdentity, key, originalModel, effectiveModel string, compact bool, bodies ...[]byte) (apiError *api.APIError) {
	related := backgroundAccountMatchFromContext(requestContext.Request.Context()) != nil
	if _, ok := auth.RelatedSessionRootKey(key); ok {
		related = true
	}
	var detectBody []byte
	if len(bodies) > 0 {
		detectBody = bodies[0]
		related = related || codexRouteIsAuxiliary(requestContext, siwcForwardControls(requestContext, bodies[0]))
	}
	bindNativeCapabilityRequest(handler, requestContext, originalModel, effectiveModel, detectBody, related || compact)
	nativeCapActive := nativeCapabilityActiveForRequest(requestContext.Request.Context())
	if len(bodies) > 0 && !siwcFastForward(requestContext.Request.Context()) {
		handler.bindBPSUploadRequest(requestContext, bodies[0], compact)
	}
	// Forks copy history into a new root. Preserve a known BPS origin even when
	// both paths on the inherited account support the fork's requested model.
	if !nativeCapActive && identity.forkSourceAffinityID != "" {
		sourceKey := sessionAffinityKey(identity.forkSourceAffinityID, requestAPIKeyID(requestContext))
		if sourceKey != "" && sourceKey != key {
			entry, found, err := handler.readSessionContinuity(requestContext.Request.Context(), hashRiskIdentity(sourceKey))
			if err != nil {
				return sessionContinuityError("ownership_unavailable")
			}
			if found && entry.Record.UpstreamMode == "bps" {
				requestContext.Request = requestContext.Request.WithContext(context.WithValue(requestContext.Request.Context(), codexRouteFloorKey{}, "bps"))
			}
			if found && entry.Record.UpstreamMode == "siwc" {
				requestContext.Request = requestContext.Request.WithContext(context.WithValue(requestContext.Request.Context(), codexRequiredRouteKey{}, "siwc"))
			}
		}
	}
	if !nativeCapActive && identity.passiveParentAffinityID != "" && requiredCodexRoute(requestContext.Request.Context()) != "siwc" {
		if fallback := relaxedAccountFallbackFromContext(requestContext.Request.Context()); fallback == nil || fallback.ParentAccountID > 0 {
			if _, _, err := handler.bindPassiveParentRoute(requestContext, identity); err != nil {
				return sessionContinuityError("ownership_unavailable")
			}
		}
	}
	// Evaluate after selection rejects the bound owner, including a restored
	// failover owner. Never recommend a model from an unrelated pool account.
	publicModel := originalModel
	if requested := preparationField(requestContext, ingressRequestBody(requestContext, nil), "model"); requested.Type == gjson.String {
		publicModel = requested.String()
	}
	requestContext.Set(sessionModelGuidanceKey, func() string {
		return handler.sessionModelGuidance(requestContext, key, publicModel, effectiveModel, compact)
	})
	if _, exists := requestContext.Get(preservedInputSnapshotKey); !exists && len(bodies) > 0 {
		requestContext.Set(preservedInputSnapshotKey, bodies[0])
	}
	if apiRelaySessionExempt(requestContext) {
		requestContext.Set(sessionContinuityContextKey, nil)
		handler.attachSessionOutboundEpoch(requestContext, "", database.SessionContinuityRecord{})
		return nil
	}
	if blocked := handler.sessionBlacklistError(requestContext); blocked != nil {
		return blocked
	}
	if relaxedAccountFallbackFromContext(requestContext.Request.Context()) != nil {
		requestContext.Set(sessionContinuityContextKey, nil)
		handler.attachSessionOutboundEpoch(requestContext, "", database.SessionContinuityRecord{})
		if len(bodies) > 0 {
			return prepareRelaxedAccountContext(requestContext, bodies[0])
		}
		return nil
	}
	defer func() {
		if apiError != nil && !requestContext.Writer.Written() {
			if details, ok := apiError.Details.(gin.H); ok && details["retryable"] == true {
				requestContext.Header("X-Should-Retry", "true")
			}
		}
		if apiError != nil && handler.db != nil && len(bodies) > 0 && (usageRequestDiagnosticState(requestContext).Continuity != nil || usageRequestDiagnosticState(requestContext).BackgroundAccountMatch != nil || usageRequestDiagnosticState(requestContext).AccountFailover != nil) {
			handler.logUsageForRequest(requestContext, &database.UsageLogInput{Endpoint: requestContext.Request.URL.Path, Model: originalModel, EffectiveModel: effectiveModel, StatusCode: api.HTTPStatusCode(apiError.Code), ErrorMessage: apiError.Message, Stream: gjson.GetBytes(bodies[0], "stream").Bool(), Compact: compact})
		}
	}()
	if len(bodies) > 0 {
		if failoverError := handler.restoreMigratedSessionOwner(requestContext, key, bodies[0]); failoverError != nil {
			return failoverError
		}
		if continuityError := handler.prepareSessionContinuity(requestContext, identity, key, bodies[0]); continuityError != nil {
			return continuityError
		}
	}
	if !identity.stableIdentity || identity.unlinkedFallbackOnly || strings.TrimSpace(key) == "" || identity.bypassWindowAccounting {
		return nil
	}
	if handler.passiveInternalModelsAllowed(requestContext) && !identity.ownsRootBinding {
		return nil
	}
	trace := selectionTraceForRequest(requestContext)
	trace.SetSessionModelFilter(sessionModelSupportFilter(originalModel, effectiveModel, compact))
	if owner := trace.PinnedAccount(); owner > 0 {
		if nativeCapActive {
			// Only temporary native execution may skip the primary account.
			// An unavailable owner still needs the checked migration below.
			if state := continuityRequest(requestContext); state == nil || state.NativeCapabilityExcursion {
				if ownerAcc := handler.store.FindByID(owner); ownerAcc == nil || !ownerAcc.CodexNativeCapabilityEligible(time.Now()) {
					return nil
				}
			}
		}
		if len(bodies) > 0 {
			pending, failoverError := handler.prepareSessionAccountFailover(requestContext, key, bodies[0], dispatchPolicyForModel(effectiveModel))
			if failoverError != nil || pending {
				return failoverError
			}
		}
		if !trace.CheckSessionModel(handler.store.FindByID(owner)) {
			return sessionModelUnavailableError(requestContext)
		}
		return handler.pinnedSessionCapacityError(requestContext, key)
	}
	if accountID, found := handler.store.LiveSessionAccountID(key, time.Now()); found {
		if nativeCapActive {
			if acc := handler.store.FindByID(accountID); acc == nil || !acc.CodexNativeCapabilityEligible(time.Now()) {
				return nil
			}
		}
		if !trace.CheckSessionModel(handler.store.FindByID(accountID)) {
			recordUsageRootAccount(requestContext, accountID, true)
			return sessionModelUnavailableError(requestContext)
		}
	}
	return nil
}

func sessionModelSupportFilter(originalModel, effectiveModel string, compact bool) auth.AccountFilter {
	candidates := []string{originalModel, effectiveModel}
	var compactCandidates []compactMappingCandidate
	if compact {
		compactCandidates = compactMappingCandidates(originalModel, effectiveModel)
	}
	return func(account *auth.Account) bool {
		if account == nil {
			return false
		}
		if account.IsAntigravityAPI() {
			_, supported := antigravityResolvePublicModelForAccount(account, effectiveModel)
			return supported
		}
		if !compact && account.CodexRouteAllows("siwc", originalModel, false) {
			return true
		}
		if !account.IsRelayStyle() {
			return account.SupportsCodexModel(effectiveModel) && selectCodexRoute(account, effectiveModel, "", compact) != ""
		}
		routedModel, mapped := resolveAccountModelMappingForCandidates(account, candidates...)
		if compact {
			routedModel, mapped = resolveAccountCompactModelMappingForCandidates(account, compactCandidates)
		}
		if !mapped || routedModel == "" {
			routedModel = effectiveModel
		}
		if account.IsClaudeOAuth() {
			return claudeAccountSupportsModel(account, routedModel)
		}
		if account.IsGrokAPI() {
			return account.GrokChannelSupportsModel(routedModel)
		}
		return account.SupportsOpenAIResponsesModel(routedModel)
	}
}
