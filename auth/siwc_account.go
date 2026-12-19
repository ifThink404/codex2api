package auth

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

const (
	UpstreamSIWC                  = "siwc"
	SIWCRegistrationCredentialKey = "siwc_registration_id"
	SIWCEnabledCredentialKey      = "siwc_enabled"
	SIWCModelsCredentialKey       = "siwc_models"
	SIWCTransportCredentialKey    = "siwc_transport"
	SIWCUsageProbeAtKey           = "siwc_usage_probe_at"
	SIWCUsageProbeErrorKey        = "siwc_usage_probe_error"
)

func (a *Account) MarkSIWCUsageObservation(at time.Time) {
	if a != nil && a.IsSIWC() {
		a.ApplyUsageObservation(at, func() {})
	}
}

func (a *Account) isSIWCLocked() bool {
	return strings.EqualFold(strings.TrimSpace(a.UpstreamType), UpstreamSIWC)
}
func (a *Account) IsSIWC() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.isSIWCLocked()
}

// HasConfiguredSIWCForAPIKey includes paused and exhausted accounts in the configured scope.
// Looking at availability here would let an outage authorize a native call.
func (s *Store) HasConfiguredSIWCForAPIKey(keyID int64, groupFilter AccountFilter) bool {
	for _, account := range s.accountSnapshotAccounts() {
		if account == nil {
			continue
		}
		account.mu.RLock()
		configured := account.isSIWCLocked() && account.SIWCEnabled
		account.mu.RUnlock()
		if configured && s.accountAllowedForAPIKey(account, keyID) && (groupFilter == nil || groupFilter(account)) {
			return true
		}
	}
	return false
}

func normalizeSIWCTransport(v string) string {
	switch v {
	case "http", "ws":
		return v
	default:
		return "auto"
	}
}

func (a *Account) SIWCConfig() (registrationID, transport string, enabled bool, models []string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.SIWCRegistrationID, normalizeSIWCTransport(a.SIWCTransport), a.SIWCEnabled, append([]string(nil), a.SIWCModels...)
}

func (a *Account) SIWCSupportsModel(model string) bool {
	if a == nil {
		return false
	}
	_, _, enabled, _ := a.SIWCConfig()
	return enabled && a.SIWCModelConfigured(model)
}

func (a *Account) SIWCModelConfigured(model string) bool {
	return a.siwcModelConfigured(model, false)
}

// Manual tests may inspect disabled registrations without making them eligible
// for normal dispatch. Model scope, catalog and credential checks still apply.
func (a *Account) SIWCTestModelConfigured(model string) bool {
	return a.siwcModelConfigured(model, true)
}

func (a *Account) siwcModelConfigured(model string, manualTest bool) bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.isSIWCLocked() || (a.siwcAgents == nil && !a.SIWCGranted) {
		return false
	}
	if !routeModelMatches(a.SIWCModels, model) {
		return false
	}
	if a.siwcAgents != nil {
		return a.siwcAgents.availableForRequest(model, false, 1, manualTest)
	}
	if model == "" || len(a.Models) == 0 {
		return true
	}
	// The synchronized catalog is authoritative. A configured scope narrows it,
	// never grants access to models not returned for this registration.
	for _, available := range a.Models {
		if strings.EqualFold(available, model) {
			return true
		}
	}
	return false
}

func (a *Account) applySIWCCredentialLocked(v *SIWCCredentials, revision int64) bool {
	// Never publish a SIWC token into the Codex OAuth credential slot.
	granted := v.PlanUsageEnabled() && !v.ReauthorizationRequired
	if a.SIWCRevision == revision && a.SIWCAccessToken == v.AccessToken && a.SIWCExpiresAt.Equal(v.ExpiresAt) &&
		a.SIWCGranted == granted && (a.Email != "" || v.Email == "") && a.PlanType != "siwc" {
		return false
	}
	a.SIWCAccessToken = v.AccessToken
	a.SIWCExpiresAt = v.ExpiresAt
	if a.Email == "" {
		a.Email = v.Email
	}
	if a.PlanType == "siwc" {
		a.PlanType = ""
	}
	a.SIWCGranted = granted
	a.SIWCRevision = revision
	return true
}

// SIWCAccountCredentials reloads the shared registration on each dispatch, so a
// rotation in another instance cannot leave this process using its stale AT.
func (s *Store) SIWCAccountCredentials(ctx context.Context, a *Account, force bool) (*SIWCCredentials, int64, error) {
	rejected := ""
	if force && a != nil {
		a.mu.RLock()
		rejected = a.SIWCAccessToken
		a.mu.RUnlock()
	}
	return s.SIWCAccountCredentialsAfterRejection(ctx, a, rejected)
}

func (s *Store) SIWCAccountCredentialsAfterRejection(ctx context.Context, a *Account, rejected string) (*SIWCCredentials, int64, error) {
	if a != nil && a.removed.Load() {
		return nil, 0, errors.New("account is no longer available")
	}
	if a == nil || !a.IsSIWC() {
		return nil, 0, errors.New("not a SIWC account")
	}
	a.mu.RLock()
	id := a.SIWCRegistrationID
	a.mu.RUnlock()
	lease := SIWCAgentFromContext(ctx)
	if lease != nil {
		id = lease.RegistrationID
	} else if chosen, _ := ctx.Value(siwcRegistrationKey{}).(string); chosen != "" {
		id = chosen
	}
	proxy, pinned := ctx.Value(siwcRequestProxyKey{}).(string)
	// A model request may have already stripped its proxy for direct inference.
	// That must not override the independently enabled credential-refresh route.
	if !pinned || !s.ModelProxyEnabled() {
		proxy = s.ResolveProxyForAccount(a)
	}
	routes := s.ResolveSIWCAgentProxyRoutes(ctx, a, proxy)
	var routeErr error
	proxy, routeErr = routes.PurposeURL(ProxySIWCRefresh)
	service := NewSIWCService(s.db)
	// Keep first connections independent. Releasing a group of cold requests
	// together starts TLS handshakes before earlier sessions can be resumed.
	if lease != nil && lease.reusedBinding && rejected == "" && !manualCredentialRefresh(ctx) {
		service.dispatchReads = &s.siwcDispatchReads
	}
	service.LocalProxyURL = routes.Local.URL
	service.ResolvedProxyURL = &proxy
	// An explicitly cleared account proxy means the resolved global/direct
	// route, not the proxy saved at the time of OAuth registration.
	factory := s.siwcClientFactory
	if factory == nil {
		factory = NewSIWCClient
	}
	service.NewClient = func(string) (*SIWCClient, error) {
		if routeErr != nil {
			return nil, routeErr
		}
		return factory(proxy)
	}
	v, revision, err := service.Valid(ctx, id, proxy, rejected)
	pool := a.siwcPool()
	changed := false
	if pool != nil {
		changed = pool.updateCredential(id, v, revision, err)
	} else if err != nil && ctx.Err() == nil {
		var upstream *SIWCUpstreamError
		if errors.As(err, &upstream) && siwcGrantInvalid(upstream.Code) {
			a.mu.Lock()
			a.SIWCGranted = false
			a.mu.Unlock()
		}
	}
	if err != nil {
		if changed {
			s.siwcAgentChanged(a)
		}
		return nil, 0, err
	}
	a.mu.Lock()
	if id == a.SIWCRegistrationID && revision >= a.SIWCRevision && a.applySIWCCredentialLocked(v, revision) {
		changed = true
	}
	if !changed && pool != nil {
		a.mu.Unlock()
		return v, revision, nil
	}
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()
	s.fastSchedulerUpdate(a)
	return v, revision, nil
}

// ReloadSIWCAccount updates configuration in place, preserving active requests
// and buffered slot counters. Replacing the Account pointer would strand them.
func (s *Store) ReloadSIWCAccount(ctx context.Context, id int64) error {
	a := s.FindByID(id)
	if a == nil {
		return s.LoadAccountByID(ctx, id)
	}
	a.siwcAdminMu.Lock()
	defer a.siwcAdminMu.Unlock()
	return s.reloadSIWCAccountLocked(ctx, id, a)
}

func (s *Store) reloadSIWCAccountLocked(ctx context.Context, id int64, a *Account) error {
	row, err := s.db.GetAccountByID(ctx, id)
	if err != nil {
		return err
	}
	if row.GetCredential("upstream_type") != UpstreamSIWC {
		return errors.New("not a SIWC account")
	}
	var v *SIWCCredentials
	var revision int64
	if registrationID := row.GetCredential(SIWCRegistrationCredentialKey); registrationID != "" {
		r, err := s.db.GetSIWCRecord(ctx, registrationID)
		if err != nil {
			return err
		}
		v, err = SIWCCredentialsFromRecord(r)
		if err != nil {
			return err
		}
		revision = r.Revision
	}
	agents, err := s.db.ListSIWCAgents(ctx, id)
	if err != nil {
		return err
	}
	if err := s.prepareSIWCProxyGroups(ctx, id, agents); err != nil {
		return err
	}
	installationID := row.GetCredential(database.CodexInstallationIDCredentialKey)
	if installationID == "" && (row.GetCredential("access_token") != "" || row.GetCredential("refresh_token") != "" || row.GetCredential("session_token") != "") {
		installationID, err = s.db.EnsureCodexInstallationID(ctx, id)
		if err != nil {
			return err
		}
	}
	a.mu.Lock()
	a.UpstreamType = UpstreamSIWC
	a.CodexInstallationID = installationID
	a.SIWCRegistrationID = row.GetCredential(SIWCRegistrationCredentialKey)
	a.SIWCEnabled = row.GetCredentialBool(SIWCEnabledCredentialKey)
	a.siwcTestAuthorizationError = row.GetCredential(SIWCTestAuthorizationErrorKey)
	a.siwcTestFailureKind = NormalizeSIWCTestFailureKind(row.GetCredential(SIWCTestFailureKindKey), a.siwcTestAuthorizationError)
	a.SIWCModels = row.GetCredentialStringSlice(SIWCModelsCredentialKey)
	a.SIWCTransport = normalizeSIWCTransport(row.GetCredential(SIWCTransportCredentialKey))
	a.CodexNative = CodexNativeEnabledFromRow(row)
	a.CodexCapabilityFallbackEnabled = row.GetCredentialBool(CodexCapabilityFallbackEnabledCredentialKey)
	a.CodexBPS = row.GetCredentialBool(CodexBPSEnabledCredentialKey)
	a.CodexNativeModels = row.GetCredentialStringSlice(CodexNativeModelsCredentialKey)
	a.CodexBPSModels = row.GetCredentialStringSlice(CodexBPSModelsCredentialKey)
	a.Models = normalizeModelList(row.GetCredentialStringSlice("models"))
	a.ProxyURL = strings.TrimSpace(row.ProxyURL)
	// OAuth reauthorization may have added or replaced the independent native
	// credentials while retaining the SIWC registration.
	a.AccessToken = row.GetCredential("access_token")
	a.RefreshToken = row.GetCredential("refresh_token")
	a.SessionToken = row.GetCredential("session_token")
	a.ExpiresAt = parseOAuthCredentialExpiry(row.GetCredential("expires_at"))
	if !a.subscriptionSyncInFlight {
		a.subscriptionMeta = SubscriptionMetaFromCredentials(row.GetCredential)
		a.SubscriptionExpiresAt = parseSubscriptionTime(row.GetCredential("subscription_expires_at"))
	}
	if value := row.GetCredential("account_id"); value != "" {
		a.AccountID = value
	}
	if value := row.GetCredential("plan_type"); value != "" {
		a.PlanType = value
	}
	if value := row.GetCredential("email"); value != "" {
		a.Email = value
	}
	if v != nil {
		a.applySIWCCredentialLocked(v, revision)
	} else {
		a.SIWCAccessToken, a.SIWCRevision, a.SIWCGranted = "", 0, false
		a.SIWCExpiresAt = time.Time{}
	}
	a.setWebQuotaCredentialsLocked(WebQuotaCredentialsFromRow(row))
	a.hydrateSIWCQuotaLocked(row)
	if a.siwcAgents == nil {
		a.siwcAgents = newSIWCAgentPool()
	}
	s.configureSIWCWarmup(a)
	inheritLegacySIWCCatalog(row, agents)
	a.siwcAgents.merge(agents, a.SIWCRegistrationID)
	a.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	a.mu.Unlock()
	s.fastSchedulerUpdate(a)
	s.notifySchedulerAvailability()
	return nil
}

func siwcRuntimeConfigDiffers(a *Account, row *database.AccountRow) bool {
	if a == nil || row == nil || row.GetCredential("upstream_type") != UpstreamSIWC {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.SIWCEnabled != row.GetCredentialBool(SIWCEnabledCredentialKey) ||
		a.SIWCRegistrationID != row.GetCredential(SIWCRegistrationCredentialKey) ||
		a.AccessToken != row.GetCredential("access_token") ||
		a.RefreshToken != row.GetCredential("refresh_token") ||
		(a.CodexNative != nil && *a.CodexNative != CodexNativeEnabledValue(row)) ||
		a.CodexCapabilityFallbackEnabled != row.GetCredentialBool(CodexCapabilityFallbackEnabledCredentialKey) ||
		a.CodexBPS != row.GetCredentialBool(CodexBPSEnabledCredentialKey) ||
		normalizeSIWCTransport(a.SIWCTransport) != normalizeSIWCTransport(row.GetCredential(SIWCTransportCredentialKey)) ||
		!stringSliceEqual(a.SIWCModels, row.GetCredentialStringSlice(SIWCModelsCredentialKey)) ||
		!stringSliceEqual(a.CodexNativeModels, row.GetCredentialStringSlice(CodexNativeModelsCredentialKey)) ||
		!stringSliceEqual(a.CodexBPSModels, row.GetCredentialStringSlice(CodexBPSModelsCredentialKey)) ||
		!stringSliceEqual(a.Models, normalizeModelList(row.GetCredentialStringSlice("models"))) ||
		a.ProxyURL != strings.TrimSpace(row.ProxyURL) ||
		!webQuotaCredentialsEqual(a.webQuota, WebQuotaCredentialsFromRow(row))
}

// SIWCSettingsFromRow is safe to expose in management summaries: no tokens.
func SIWCSettingsFromRow(row *database.AccountRow) map[string]interface{} {
	return map[string]interface{}{"account_id": row.ID, "inference_enabled": row.GetCredentialBool(SIWCEnabledCredentialKey), "models": row.GetCredentialStringSlice("models"), "allowed_models": row.GetCredentialStringSlice(SIWCModelsCredentialKey), "transport": normalizeSIWCTransport(row.GetCredential(SIWCTransportCredentialKey)), "model_catalog_updated_at": row.GetCredential("siwc_models_updated_at")}
}
