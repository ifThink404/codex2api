package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"

	"github.com/codex2api/auth"
)

const personalCreditsFeature = "can_consume_personal_credits_chatpass"

type personalCreditProfileKey struct{}

// PersonalCreditsOperationContext shares a successful header profile across
// query/enable/verify in one admin action, never across accounts or restarts.
func PersonalCreditsOperationContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, personalCreditProfileKey{}, new(atomic.Int32))
}

// PersonalCreditsSetting preserves the original query/enable API.
func PersonalCreditsSetting(ctx context.Context, account *auth.Account, proxyURL string, enable bool) (bool, int, error) {
	return personalCreditsSettingAt(ctx, account, proxyURL, enable, "https://chatgpt.com")
}

func personalCreditsSettingAt(ctx context.Context, account *auth.Account, proxyURL string, enable bool, origin string) (bool, int, error) {
	var desired *bool
	if enable {
		desired = &enable
	}
	return personalCreditsPermissionAt(ctx, account, proxyURL, desired, origin)
}

// PersonalCreditsPermission queries when desired is nil, otherwise writes the
// requested permission. A successful PATCH alone never confirms persistence.
func PersonalCreditsPermission(ctx context.Context, account *auth.Account, proxyURL string, desired *bool) (bool, int, error) {
	return personalCreditsPermissionAt(ctx, account, proxyURL, desired, "https://chatgpt.com")
}

func personalCreditsPermissionAt(ctx context.Context, account *auth.Account, proxyURL string, desired *bool, origin string) (bool, int, error) {
	profile := subscriptionHeadersCodex
	state, _ := ctx.Value(personalCreditProfileKey{}).(*atomic.Int32)
	if state != nil {
		profile = subscriptionHeaderProfile(state.Load())
	}
	enabled, status, err := personalCreditsPermissionWithProfile(ctx, account, proxyURL, desired, origin, profile)
	var failure *PersonalCreditError
	// A confirmed challenge page was rejected before the settings handler. Never
	// retry a JSON permission refusal, ambiguous delivery failure, or cancellation.
	if profile == subscriptionHeadersCodex && status == http.StatusForbidden && ctx.Err() == nil && errors.As(err, &failure) && failure.Diagnostic.Kind == "challenge" {
		profile = subscriptionHeadersBrowser
		enabled, status, err = personalCreditsPermissionWithProfile(ctx, account, proxyURL, desired, origin, profile)
		if errors.As(err, &failure) {
			failure.Diagnostic.HeaderAttempts = 2
		}
	}
	if err == nil && state != nil {
		state.Store(int32(profile))
	}
	return enabled, status, err
}

func personalCreditsSettingWithProfile(ctx context.Context, account *auth.Account, proxyURL string, enable bool, origin string, profile subscriptionHeaderProfile) (bool, int, error) {
	var desired *bool
	if enable {
		desired = &enable
	}
	return personalCreditsPermissionWithProfile(ctx, account, proxyURL, desired, origin, profile)
}

func personalCreditsPermissionWithProfile(ctx context.Context, account *auth.Account, proxyURL string, desired *bool, origin string, profile subscriptionHeaderProfile) (bool, int, error) {
	if account == nil || !account.HasCodexOAuth() || account.GetAccessToken() == "" || account.EffectiveAccountID() == "" {
		return false, 0, fmt.Errorf("缺少可用的 Codex 授权或账号标识")
	}
	method, path := http.MethodGet, "/backend-api/settings/user"
	if desired != nil {
		method, path = http.MethodPatch, "/backend-api/settings/account_user_setting?feature="+personalCreditsFeature+"&value="+strconv.FormatBool(*desired)
	}
	target, resinClient, viaResin := purposeMaintenanceTarget(auth.ProxyPersonalCredits, account, origin+path)
	proxyURL = auth.PurposeProxyURL(auth.ProxyPersonalCredits, proxyURL, account)
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return false, 0, fmt.Errorf("无法创建积分设置请求")
	}
	req.Header.Set("Authorization", "Bearer "+account.GetAccessToken())
	req.Header.Set("ChatGPT-Account-ID", account.EffectiveAccountID())
	applySubscriptionHeaders(req, account, profile)
	var client http.Client
	if viaResin {
		req.Header.Set("X-Resin-Account", ResinAccountID(account))
		client = *resinClient
	} else {
		client = *getMaintenanceClient(account, proxyURL, maintenancePurposePersonalCredits, true)
	}
	route := &personalCreditRoute{proxy: proxyURL}
	req = req.WithContext(context.WithValue(req.Context(), personalCreditRouteKey{}, route))
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	proxyURL = route.proxy
	fail := func(resp *http.Response, body []byte, err error) error {
		failure := personalCreditFailure(account, proxyURL, viaResin, desired != nil, resp, body, err).(*PersonalCreditError)
		if desired != nil && !*desired {
			failure.Diagnostic.Stage = "disable"
		}
		failure.Diagnostic.HeaderProfile = profile.String()
		failure.Diagnostic.HeaderAttempts = 1
		failure.Diagnostic.TLSProfile = codexTransportModeUTLSChrome
		if viaResin {
			failure.Diagnostic.TLSProfile = "resin_managed"
		}
		return failure
	}
	if err != nil {
		return false, 0, fail(nil, nil, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, personalCreditErrorBodyLimit+1))
		return false, resp.StatusCode, fail(resp, body, nil)
	}
	// PATCH responses may be empty: only the subsequent GET attests persistence.
	if desired != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return false, resp.StatusCode, nil
	}
	var body struct {
		Settings map[string]json.RawMessage `json:"settings"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil {
		return false, resp.StatusCode, fail(resp, nil, nil)
	}
	raw, ok := body.Settings[personalCreditsFeature]
	if !ok || (string(raw) != "true" && string(raw) != "false") {
		return false, resp.StatusCode, fail(resp, nil, nil)
	}
	return string(raw) == "true", resp.StatusCode, nil
}
