package proxy

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/codex2api/auth"
)

type codexRequiredRouteKey struct{}
type codexExecutionRouteKey struct{}

type codexExecutionRoute struct {
	accountID int64
	mode      string
}

// WithCodexInferenceRoute is for trusted internal callers, never client metadata.
// Unlike opaque-history provenance, this constraint survives lossy restarts.
func WithCodexInferenceRoute(ctx context.Context, mode string) (context.Context, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "siwc" && mode != "native" && mode != "bps" {
		return ctx, fmt.Errorf("请明确选择模型请求路径")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if prior := requiredCodexRoute(ctx); prior != "" && prior != mode {
		return ctx, codexRouteUnavailable(prior)
	}
	return context.WithValue(ctx, codexRequiredRouteKey{}, mode), nil
}

func requiredCodexRoute(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	mode, _ := ctx.Value(codexRequiredRouteKey{}).(string)
	if mode == "siwc" && nativeCapabilityActiveForRequest(ctx) {
		return ""
	}
	return mode
}

func codexRouteMeetsRequirement(ctx context.Context, mode string) bool {
	required := requiredCodexRoute(ctx)
	return required == "" || mode == required
}

// A decision belongs to one selected account and one execution attempt. Do not
// resolve again after credentials recover or after a transport fallback.
func beginCodexExecution(ctx context.Context, account *auth.Account, model string) (context.Context, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if account == nil || account.IsRelayStyle() {
		return ctx, "", ErrNoAvailableAccount()
	}
	mode, err := codexRequestRouteMode(ctx, account, model)
	if owner, ok := ctx.Value(siwcWindowOwnerKey{}).(siwcWindowOwner); ok && (mode != "siwc" || owner.AccountID != account.ID()) {
		return ctx, "", codexRouteUnavailable("siwc")
	}
	if err != nil {
		return ctx, "", err
	}
	if !codexRouteMeetsRequirement(ctx, mode) {
		return ctx, "", codexRouteUnavailable(mode)
	}
	ctx = context.WithValue(ctx, codexExecutionRouteKey{}, codexExecutionRoute{accountID: account.ID(), mode: mode})
	if mode == "native" && codexRouteRequestInfo(ctx).NativeCapability && account.CodexNativeCapabilityAllowed() {
		if diag := nativeCapabilityDiagnosticFromContext(ctx); diag != nil {
			diag.executed.Store(true)
		}
	}
	return ctx, mode, nil
}

// Direct WS callers also need an attempt snapshot before they acquire a socket.
func PrepareCodexNativeExecution(ctx context.Context, account *auth.Account, model string) (context.Context, error) {
	if ctx != nil {
		if _, ok := ctx.Value(codexExecutionRouteKey{}).(codexExecutionRoute); ok {
			return ctx, validateCodexExecutionRoute(ctx, account, "native", model)
		}
	}
	ctx, mode, err := beginCodexExecution(ctx, account, model)
	if err != nil {
		return ctx, err
	}
	if mode != "native" {
		return ctx, codexRouteUnavailable(mode)
	}
	return ctx, validateCodexExecutionRoute(ctx, account, "native", model)
}

func codexBindingRouteFloor(ctx context.Context) string {
	if required := requiredCodexRoute(ctx); required != "" {
		return required
	}
	floor, _ := ctx.Value(codexRouteFloorKey{}).(string)
	return floor
}

func selectCodexFailoverRouteForContext(ctx context.Context, account *auth.Account, model, prior string, auxiliary bool) string {
	mode := selectCodexFailoverRoute(account, model, prior, auxiliary)
	// Only the existing account whose administrator disabled SW can adopt its
	// explicitly configured new route. Resource exhaustion cannot authorize this.
	if mode == "" && prior == "siwc" && account != nil && !account.UsesSIWCInference() {
		if epoch := outboundEpochFromContext(ctx); epoch != nil && epoch.record.AccountID == account.ID() {
			mode = selectCodexRoute(account, model, "", auxiliary)
		}
	}
	if !codexRouteMeetsRequirement(ctx, mode) {
		return ""
	}
	return mode
}

// The final send admission uses only memory. A changed route must stop this
// attempt, not reinterpret it as permission to use another credential family.
func validateCodexExecutionRoute(ctx context.Context, account *auth.Account, mode, model string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if account == nil || account.IsRelayStyle() || !codexRouteMeetsRequirement(ctx, mode) {
		return codexRouteUnavailable(mode)
	}
	if decision, ok := ctx.Value(codexExecutionRouteKey{}).(codexExecutionRoute); ok {
		if decision.accountID != account.ID() || decision.mode != mode {
			return codexRouteUnavailable(mode)
		}
	} else {
		actual, err := codexRequestRouteMode(ctx, account, model)
		if err != nil {
			return err
		}
		if actual != mode {
			return codexRouteUnavailable(mode)
		}
	}
	if override, _ := ctx.Value(codexTestModeKey{}).(string); override != "" && override != "auto" {
		if override == "codex" {
			override = "native"
		}
		if override != mode {
			return codexRouteUnavailable(mode)
		}
		return ValidateCodexTestMode(ctx, account)
	}
	info := codexRouteRequestInfo(ctx, model)
	if info.NativeCapability && mode == "native" && account.CodexNativeCapabilityAllowed() {
		if !account.CodexNativeCapabilityEligible(time.Now()) {
			return codexRouteUnavailable(mode)
		}
		return nil
	}
	if !account.CodexInferenceRouteAllows(mode, model, info.Auxiliary) {
		return codexRouteUnavailable(mode)
	}
	return nil
}
