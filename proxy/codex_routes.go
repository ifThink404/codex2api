package proxy

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type codexRouteRequestKey struct{}
type codexRouteRequest struct {
	Model                  string
	Auxiliary              bool
	NativeCapability       bool
	NativeCapabilityReason string
}
type codexRouteFloorKey struct{}

// A restarted segment authenticates opaque references against its new epoch
// before sending. Old BPS provenance no longer pins that cleaned segment.
func codexRouteFloor(ctx context.Context) string {
	if required := requiredCodexRoute(ctx); required != "" {
		return required
	}
	if epoch := outboundEpochFromContext(ctx); epoch != nil && epoch.record.OutboundWindowReset && epoch.record.LossyContextRestart && !epoch.record.PreserveRestartInput {
		return ""
	}
	floor, _ := ctx.Value(codexRouteFloorKey{}).(string)
	if floor == "siwc" && nativeCapabilityActiveForRequest(ctx) {
		return ""
	}
	return floor
}

func codexRouteMigrationPending(ctx context.Context) bool {
	plan, _ := ctx.Value(sessionAccountFailoverContextKey{}).(*sessionAccountFailoverPlan)
	return plan != nil && plan.Diagnostic != nil && plan.Diagnostic.Result == "pending" && plan.Diagnostic.Phase == "before_switch"
}

// Local diagnostics only; never embedded in the request body or headers.
type codexRouteDiagnostic struct {
	Mode       string `json:"mode"`
	AccountID  int64  `json:"account_id"`
	Generation uint64 `json:"generation"`
}

func normalizedCodexRoute(mode string) string {
	if mode == "" {
		return "native"
	}
	return mode
}

func codexRouteRequestInfo(ctx context.Context, models ...string) codexRouteRequest {
	if ctx == nil {
		ctx = context.Background()
	}
	info, _ := ctx.Value(codexRouteRequestKey{}).(codexRouteRequest)
	if len(models) > 0 && models[0] != "" {
		info.Model = models[0]
	}
	info.Auxiliary = info.Auxiliary || backgroundAccountMatchFromContext(ctx) != nil
	return info
}

// Applied after passive model authorization, so auxiliary requests can inherit
// the parent's route without being constrained by the main-turn model lists.
func codexRouteAccountFilter(c *gin.Context, next auth.AccountFilter) auth.AccountFilter {
	window, hasWindow := c.Request.Context().Value(siwcWindowOwnerKey{}).(siwcWindowOwner)
	return func(account *auth.Account) bool {
		if hasWindow && (account == nil || account.ID() != window.AccountID || !requestUsesSIWC(c.Request.Context(), account, codexRouteRequestInfo(c.Request.Context()).Model)) {
			return false
		}
		ctx := c.Request.Context()
		info := codexRouteRequestInfo(ctx)
		prior := codexRouteFloor(ctx)
		if epoch := outboundEpochFromContext(ctx); epoch != nil && (epoch.record.UpstreamMode == "bps" || epoch.record.UpstreamMode == "siwc") {
			prior = epoch.record.UpstreamMode
		}
		if required := requiredCodexRoute(ctx); required != "" {
			prior = required
		}
		if account == nil {
			return false
		}
		if info.NativeCapability {
			if account.CodexNativeCapabilityAllowed() {
				if account.IsRelayStyle() || !account.CodexNativeCapabilityEligible(time.Now()) || !account.SupportsCodexModel(info.Model) {
					selectionTraceForRequest(c).RejectAccount(account.ID(), "native_capability_unavailable")
					return false
				}
				return next == nil || next(account)
			}
			if nativeCapabilityPoolAvailableFromContext(ctx) {
				selectionTraceForRequest(c).RejectAccount(account.ID(), "native_capability_not_allowed")
				return false
			}
		}
		if prior == "siwc" && !account.IsSIWC() && !codexRouteMigrationPending(ctx) {
			return false
		}
		if fallback := relaxedAccountFallbackFromContext(ctx); fallback != nil {
			// A full bound SIWC registration does not make its healthy siblings
			// unusable. A detached capacity overflow has a new scheduling key.
			allowSibling := fallback.Reason == relaxedSIWCCapacityReason && account.IsSIWC()
			if account.IsRelayStyle() || account.ID() == fallback.ParentAccountID && !allowSibling {
				return false
			}
		}
		if !forkFallbackAccountFilter(ctx, account) {
			return false
		}
		if account.IsRelayStyle() {
			return requiredCodexRoute(ctx) == "" && prior != "bps" && (next == nil || next(account))
		}
		mode := selectCodexRoute(account, info.Model, prior, info.Auxiliary)
		if codexRouteMigrationPending(ctx) {
			mode = selectCodexFailoverRouteForContext(ctx, account, info.Model, prior, info.Auxiliary)
		}
		if mode == "" || !codexRouteMeetsRequirement(ctx, mode) {
			selectionTraceForRequest(c).Reject("upstream_route_unavailable")
			return false
		}
		if bpsUploadCooldownForRequest(ctx, account, mode) {
			selectionTraceForRequest(c).RejectAccount(account.ID(), bpsUploadCooldownReason)
			return false
		}
		return next == nil || next(account)
	}
}

// Direct WS callers must obey the same route boundary as the HTTP dispatcher.
func ValidateCodexNativeRoute(ctx context.Context, account *auth.Account, body []byte) error {
	return validateCodexExecutionRoute(ctx, account, "native", gjson.GetBytes(body, "model").String())
}

func selectCodexRoute(account *auth.Account, model, prior string, auxiliary bool) string {
	if prior == "siwc" {
		if account.CodexRouteAllows("siwc", model, auxiliary) {
			return "siwc"
		}
		return ""
	}
	if account != nil && account.IsSIWC() && account.UsesSIWCInference() {
		if prior == "" && account.CodexRouteAllows("siwc", model, auxiliary) {
			return "siwc"
		}
		return ""
	}
	prior = normalizedCodexRoute(prior)
	if prior == "bps" {
		if account.CodexRouteAllows("bps", model, auxiliary) {
			return "bps"
		}
		return ""
	}
	if prior != "native" {
		return ""
	}
	if account.CodexRouteAllows("native", model, auxiliary) {
		return "native"
	}
	if account.CodexRouteAllows("bps", model, auxiliary) {
		return "bps"
	}
	return ""
}

// Only candidate selection inside a serialized migration may cross back from
// BPS. Execution still requires a committed epoch and never silently reroutes.
func selectCodexFailoverRoute(account *auth.Account, model, prior string, auxiliary bool) string {
	// Only an explicit migration may adopt SIWC from an obsolete native/BPS
	// route. Execution still requires the committed epoch and key permissions.
	if account != nil && account.CodexRouteAllows("siwc", model, auxiliary) {
		return "siwc"
	}
	mode := selectCodexRoute(account, model, prior, auxiliary)
	if mode == "" && prior == "bps" && account.CodexRouteAllows("native", model, auxiliary) {
		return "native"
	}
	return mode
}

func codexRouteUnavailable(mode string) error {
	message := "当前账号的请求路径已关闭或不支持所选模型，请启用禁用换号功能并配置可用路径，或新开对话。"
	if mode == "bps" {
		message = "当前会话没有可用的 BPS 路径或所选模型未配置；请开启换号或宽松模式，并配置可用的 BPS 或 Codex 路径。路径切换会重建出站身份并清理旧路径状态。"
	}
	return &Error{Code: "codex_upstream_route_unavailable", Type: ErrorTypeInvalidRequest, HTTPStatus: http.StatusBadRequest, Message: message}
}

func codexRequestRouteMode(ctx context.Context, account *auth.Account, models ...string) (mode string, routeErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	defer func() {
		if routeErr == nil && !codexRouteMeetsRequirement(ctx, mode) {
			mode, routeErr = "", codexRouteUnavailable(requiredCodexRoute(ctx))
		}
	}()
	// A manual auto test follows the configured route even when every child
	// is paused. Do not turn an unavailable SIWC scheduler into a Codex probe.
	if mode, _ := ctx.Value(codexTestModeKey{}).(string); mode == "auto" && account != nil && account.IsSIWC() && account.UsesSIWCInference() {
		return "siwc", nil
	}
	if mode, _ := ctx.Value(codexTestModeKey{}).(string); mode != "" && mode != "auto" {
		if err := ValidateCodexTestMode(ctx, account); err != nil {
			return "", err
		}
		if mode == "bps" || mode == "siwc" {
			return mode, nil
		}
		return "native", nil
	}
	if account == nil || account.IsRelayStyle() {
		return "native", nil
	}
	info := codexRouteRequestInfo(ctx, models...)
	if info.NativeCapability && account.CodexNativeCapabilityAllowed() {
		if account.CodexNativeCapabilityEligible(time.Now()) {
			return "native", nil
		}
		return "", codexRouteUnavailable("native")
	}
	prior := ""
	if epoch := outboundEpochFromContext(ctx); epoch != nil && epoch.record.AccountID > 0 {
		prior = normalizedCodexRoute(epoch.record.UpstreamMode)
	} else if s, _ := ctx.Value(protocolIdentityKey{}).(*responseIdentitySession); s != nil && s.root != "" {
		entry, found, err := s.handler.readSessionContinuity(ctx, s.rootKey)
		if err != nil {
			return "", codexAccountIdentityError("无法确认会话的上游请求模式，请稍后重试。")
		}
		if found {
			prior = normalizedCodexRoute(entry.Record.UpstreamMode)
		}
	}
	floor := codexRouteFloor(ctx)
	if floor == "bps" && prior == "native" {
		return "", codexRouteUnavailable("bps")
	}
	if prior != "" {
		// Existing roots migrate only through the serialized failover transaction.
		if account.CodexInferenceRouteAllows(prior, info.Model, info.Auxiliary) {
			return prior, nil
		}
		return "", codexRouteUnavailable(prior)
	}
	mode = selectCodexRoute(account, info.Model, floor, info.Auxiliary)
	if mode == "" {
		return "", codexRouteUnavailable(floor)
	}
	return mode, nil
}

// SIWC is an account inference route. Credential source alone must not divert
// quota requests, native/BPS routes or their lifecycle into the public API.
func requestUsesSIWC(ctx context.Context, account *auth.Account, model string) bool {
	if account == nil || !account.IsSIWC() {
		return false
	}
	mode, err := codexRequestRouteMode(ctx, account, model)
	return err == nil && mode == "siwc"
}

// RequestUsesSIWC lets management probes follow the same route decision as
// normal inference, including an explicit administrator test override.
func RequestUsesSIWC(ctx context.Context, account *auth.Account, model string) bool {
	return requestUsesSIWC(ctx, account, model)
}

func isRelayInference(ctx context.Context, account *auth.Account, model string) bool {
	return account != nil && (account.IsRelayStyle() || requestUsesSIWC(ctx, account, model))
}

func codexRouteFailureForRequest(ctx context.Context, account *auth.Account) string {
	if account == nil || account.IsRelayStyle() {
		return ""
	}
	epoch := outboundEpochFromContext(ctx)
	if epoch == nil || epoch.record.AccountID != account.ID() {
		return ""
	}
	info := codexRouteRequestInfo(ctx)
	mode := normalizedCodexRoute(epoch.record.UpstreamMode)
	if info.NativeCapability && mode == "native" && account.CodexNativeCapabilityAllowed() {
		if !account.CodexNativeCapabilityEligible(time.Now()) {
			return "native_capability_unavailable"
		}
		return ""
	}
	if codexRouteFloor(ctx) == "bps" && mode != "bps" {
		return "upstream_route_requires_bps"
	}
	if !account.CodexInferenceRouteAllows(mode, "", true) {
		return "upstream_route_disabled"
	}
	if !account.CodexInferenceRouteAllows(mode, info.Model, info.Auxiliary) {
		return "upstream_route_model_unavailable"
	}
	return ""
}

func codexRouteIsAuxiliary(c *gin.Context, body []byte) bool {
	if !ginResponseParser(c) {
		meta := diagnosticMetadataObject(gjson.GetBytes(body, "client_metadata.x-codex-turn-metadata"))
		return strings.EqualFold(strings.TrimSpace(meta.Get("request_kind").String()), "compaction") || requestBodyHasCompactionTrigger(body)
	}
	var metadata gjson.Result
	if s := requestEnvelopeScope(c, body); s != nil && s.fields != nil && !s.duplicates {
		metadata = gjson.GetBytes(s.fields["client_metadata"], "x-codex-turn-metadata")
	} else if facts := responseFrameFactsFor(c, body); facts != nil {
		metadata = gjson.GetBytes(facts.fields["client_metadata"], "x-codex-turn-metadata")
	} else {
		metadata = gjson.GetBytes(body, "client_metadata.x-codex-turn-metadata")
	}
	meta := diagnosticMetadataObject(metadata)
	kind := strings.ToLower(meta.Get("request_kind").String())
	return kind == "compaction" || requestCompactionMetaForBody(c, body).ProtocolTriggered
}
