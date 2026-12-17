package admin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const personalCreditStateKey = "personal_credit_permission"

type personalCreditState struct {
	Diagnostic *proxy.PersonalCreditDiagnostic `json:"diagnostic,omitempty"`
	Status     string                          `json:"status"`
	CheckedAt  string                          `json:"checked_at,omitempty"`
	Error      string                          `json:"error,omitempty"`
	Scope      string                          `json:"scope,omitempty"`
	Operation  string                          `json:"operation,omitempty"`
}
type personalCreditsController struct {
	once  sync.Once
	slots chan struct{}
	locks [64]chan struct{}
	mu    sync.Mutex
	memo  map[string]personalCreditState
}

func personalCreditsTarget(row *database.AccountRow) bool {
	return row != nil && database.IsCodexCreditAccount(row) && (row.GetCredentialBool("siwc_enabled") || row.GetCredential("siwc_registration_id") != "" || strings.EqualFold(row.GetCredential("upstream_type"), "siwc"))
}

// Bind persisted evidence to the actual account/user, never to the rotating AT.
func personalCreditScope(row *database.AccountRow) string {
	subject := ""
	parts := strings.Split(row.GetCredential("access_token"), ".")
	if len(parts) == 3 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var claims struct {
				Sub string `json:"sub"`
			}
			_ = json.Unmarshal(raw, &claims)
			subject = claims.Sub
		}
	}
	if subject == "" {
		subject = row.GetCredential("user_id")
	}
	if subject == "" && row.GetCredential("access_token") != "" {
		tokenHash := sha256.Sum256([]byte(row.GetCredential("access_token")))
		subject = hex.EncodeToString(tokenHash[:])
	}
	accountID := row.GetCredential("account_id")
	for key, value := range row.GetCredentialStringMap("custom_headers") {
		if strings.EqualFold(key, "chatgpt-account-id") {
			accountID = value
		}
	}

	if accountID == "" {
		accountID = fmt.Sprintf("local:%d", row.ID)
	}
	sum := sha256.Sum256([]byte(accountID + "\x00" + subject))
	return hex.EncodeToString(sum[:])
}
func personalCreditStateForRow(row *database.AccountRow) *personalCreditState {
	if !personalCreditsTarget(row) {
		return nil
	}
	raw := strings.TrimSpace(row.GetCredential(personalCreditStateKey))
	if raw == "" {
		return &personalCreditState{Status: "unknown"}
	}
	state := personalCreditState{Status: "unknown"}
	if json.Unmarshal([]byte(raw), &state) != nil || state.Scope != personalCreditScope(row) {
		return &personalCreditState{Status: "unknown"}
	}
	switch state.Status {
	case "enabled", "disabled", "failed":
	default:
		state.Status = "unknown"
	}
	return &state
}
func (h *Handler) persistPersonalCredits(ctx context.Context, id int64, state personalCreditState) error {
	raw, _ := json.Marshal(state)
	// Persist even when the browser cancels after a PATCH; no detached network calls.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := h.db.UpdateCredentials(saveCtx, id, map[string]interface{}{personalCreditStateKey: string(raw)}); err != nil {
		return fmt.Errorf("无法保存积分许可状态，请刷新确认")
	}
	h.invalidateAccountSnapshotCaches()
	return nil
}

// Only explicit administrator actions may call this function. All passive
// consumers read personalCreditStateForRow without probing the upstream.
func (h *Handler) syncPersonalCreditPermission(ctx context.Context, id int64, force bool, desired *bool) (personalCreditState, error) {
	row, err := h.db.GetAccountByID(ctx, id)
	if err != nil || !personalCreditsTarget(row) {
		return personalCreditState{}, fmt.Errorf("该账号不支持此积分许可设置")
	}
	scope := personalCreditScope(row)
	h.personalCredits.once.Do(func() {
		h.personalCredits.slots = make(chan struct{}, 3)
		h.personalCredits.memo = make(map[string]personalCreditState)
		for i := range h.personalCredits.locks {
			h.personalCredits.locks[i] = make(chan struct{}, 1)
		}
	})
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ctx = proxy.PersonalCreditsOperationContext(ctx)
	stripe := h.personalCredits.locks[int(scope[0]+scope[1])%len(h.personalCredits.locks)]
	select {
	case stripe <- struct{}{}:
		defer func() { <-stripe }()
	case <-ctx.Done():
		return personalCreditState{}, fmt.Errorf("积分设置操作已取消或等待超时")
	}
	// Redis deployments share upstream account permissions across processes.
	// Serialize the complete read/write/verify operation, never model requests.
	if h.cache != nil && h.cache.SharedAcrossInstances() {
		owner := uuid.NewString()
		for {
			acquired, leaseErr := h.cache.AcquireLease(ctx, "personal-credit-permission", scope, owner, time.Minute)
			if leaseErr != nil {
				return personalCreditState{}, fmt.Errorf("积分设置协调失败，请稍后重试")
			}
			if acquired {
				break
			}
			select {
			case <-ctx.Done():
				return personalCreditState{}, fmt.Errorf("积分设置正在由其他实例处理，请稍后重试")
			case <-time.After(250 * time.Millisecond):
			}
		}
		defer func() {
			releaseCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer stop()
			_ = h.cache.ReleaseLease(releaseCtx, "personal-credit-permission", scope, owner)
		}()
	}
	row, err = h.db.GetAccountByID(ctx, id)
	if err != nil || !personalCreditsTarget(row) {
		return personalCreditState{}, fmt.Errorf("账号不存在")
	}
	if personalCreditScope(row) != scope {
		return personalCreditState{}, fmt.Errorf("账号身份已改变，请重试")
	}
	state := *personalCreditStateForRow(row)
	persisted := state
	h.personalCredits.mu.Lock()
	memo, known := h.personalCredits.memo[scope]
	h.personalCredits.mu.Unlock()
	if known && (state.CheckedAt == "" || memo.CheckedAt > state.CheckedAt) {
		state = memo
	}
	targetStatus := "enabled"
	if desired != nil && !*desired {
		targetStatus = "disabled"
	}
	if !force && (state.Status == targetStatus || state.Status == "failed") {
		if state != persisted {
			if err := h.persistPersonalCredits(ctx, id, state); err != nil {
				return state, err
			}
		}
		if state.Status == "failed" {
			return state, fmt.Errorf("上次设置失败，请手动重试：%s", state.Error)
		}
		return state, nil
	}
	select {
	case h.personalCredits.slots <- struct{}{}:
		defer func() { <-h.personalCredits.slots }()
	case <-ctx.Done():
		return state, fmt.Errorf("积分设置操作已取消或等待超时")
	}
	state = personalCreditState{Status: "failed", Scope: scope, CheckedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	state.Operation = "query"
	if desired != nil {
		state.Operation = "disable"
		if *desired {
			state.Operation = "enable"
		}
	}
	runErr := func() error {
		if h.store == nil {
			return fmt.Errorf("账号池尚未就绪")
		}
		account := h.store.FindByID(id)
		if account == nil || !account.HasCodexOAuth() {
			return fmt.Errorf("需要先补充主账号的 Codex 授权")
		}
		refreshed := false
		request := func(value *bool, stage string) (bool, error) {
			for {
				account = h.store.FindByID(id)
				if account == nil {
					return false, fmt.Errorf("账号尚未加载")
				}
				proxyURL, usable := h.store.ResolveUsablePurposeProxyForAccount(account, auth.ProxyPersonalCredits)
				if !usable {
					return false, fmt.Errorf("维护请求代理不可用，请检查出口配置")
				}
				token, accountID := account.GetAccessToken(), account.EffectiveAccountID()
				fn := h.personalCreditsPermissionRequest
				if fn == nil {
					fn = proxy.PersonalCreditsPermission
					if h.personalCreditsRequest != nil && (value == nil || *value) {
						fn = func(ctx context.Context, a *auth.Account, route string, v *bool) (bool, int, error) {
							return h.personalCreditsRequest(ctx, a, route, v != nil && *v)
						}
					}
				}
				enabled, status, err := fn(ctx, account, proxyURL, value)
				if status == 401 && !refreshed {
					refreshed = true
					if h.refreshAccountForReset(ctx, id) != nil {
						return false, fmt.Errorf("Codex 授权刷新失败，请重新授权")
					}
					continue
				}
				if err != nil {
					var failure *proxy.PersonalCreditError
					if errors.As(err, &failure) {
						diagnostic := failure.Diagnostic
						diagnostic.Stage = stage
						state.Diagnostic = &diagnostic
						return false, errors.New(proxy.PersonalCreditFailureMessage(diagnostic))
					}
					state.Diagnostic = &proxy.PersonalCreditDiagnostic{Stage: stage, HTTPStatus: status, Kind: "unknown", Egress: "unknown", CredentialKind: "unknown"}
					if status > 0 && (status < 200 || status >= 300) {
						return false, fmt.Errorf("积分设置接口返回 HTTP %d", status)
					}
					if status >= 200 && status < 300 {
						return false, fmt.Errorf("上游响应缺少有效的积分许可，无法确认状态")
					}
					return false, fmt.Errorf("积分设置请求失败，请检查授权、网络出口及响应格式")
				}
				// Evidence belongs to the credential used for this successful read,
				// including a native credential obtained by the one allowed refresh.
				if value == nil {
					state.Scope = personalCreditScope(&database.AccountRow{ID: id, Credentials: map[string]interface{}{"account_id": accountID, "access_token": token, "user_id": row.GetCredential("user_id")}})
				}
				return enabled, nil
			}
		}
		if account.GetAccessToken() == "" {
			if h.refreshAccountForReset(ctx, id) != nil {
				return fmt.Errorf("Codex 授权刷新失败，请重新授权")
			}
			refreshed = true
		}
		enabled, err := request(nil, "query")
		if err != nil {
			return err
		}
		if desired != nil && enabled != *desired {
			state.Operation = "disable"
			if *desired {
				state.Operation = "enable"
			}
			if _, err = request(desired, state.Operation); err != nil {
				return err
			}
			enabled, err = request(nil, "verify")
			if err != nil {
				return err
			}
			if enabled != *desired {
				state.Diagnostic = &proxy.PersonalCreditDiagnostic{Stage: "verify", Kind: "permission_mismatch", HTTPStatus: 200}
				return fmt.Errorf("上游回读与目标不一致，尚未确认生效，请手动重试")
			}
		}
		state.Status = "disabled"
		if enabled {
			state.Status = "enabled"
		}
		return nil
	}()
	state.CheckedAt = time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	if runErr != nil {
		state.Error = runErr.Error()
	}
	if err := h.persistPersonalCredits(ctx, id, state); err != nil {
		return state, err
	}
	h.personalCredits.mu.Lock()
	if len(h.personalCredits.memo) >= 1024 {
		clear(h.personalCredits.memo)
	}
	h.personalCredits.memo[state.Scope] = state
	h.personalCredits.mu.Unlock()
	return state, runErr
}
func (h *Handler) PersonalCreditsAction(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	var req struct {
		Action string `json:"action"`
	}
	if err != nil || c.ShouldBindJSON(&req) != nil || (req.Action != "enable" && req.Action != "disable" && req.Action != "refresh") {
		writeError(c, 400, "请选择手动开启、关闭或刷新状态")
		return
	}
	if req.Action == "disable" {
		row, readErr := h.db.GetAccountByID(c.Request.Context(), id)
		if readErr != nil || !personalCreditsTarget(row) {
			writeError(c, 400, "该账号不支持此积分许可设置")
			return
		}
		// Explicitly disabling upstream spending also disables local fallback,
		// including when the manual upstream operation fails.
		value := false
		if _, err := h.db.BatchUpdateAccountMetadata(c.Request.Context(), []int64{id}, database.BatchAccountMetadataUpdate{CreditEnabled: optionalBoolFromPtr(&value), CreditSkipUsageWindow: optionalBoolFromPtr(&value)}); err != nil {
			writeError(c, 500, "关闭本地自动积分失败，未修改上游许可")
			return
		}
		h.store.ApplyAccountCredit(id, &value, &value)
		h.invalidateAccountSnapshotCaches()
	}
	var desired *bool
	if req.Action != "refresh" {
		v := req.Action == "enable"
		desired = &v
	}
	state, err := h.syncPersonalCreditPermission(c.Request.Context(), id, true, desired)
	if err != nil {
		c.JSON(409, gin.H{"error": err.Error(), "personal_credits": state})
		return
	}
	if req.Action == "enable" {
		value := true
		_, err = h.db.BatchUpdateAccountMetadata(c.Request.Context(), []int64{id}, database.BatchAccountMetadataUpdate{CreditEnabled: optionalBoolFromPtr(&value), CreditSkipUsageWindow: optionalBoolFromPtr(&value)})
		if err != nil {
			writeError(c, 500, "上游已开启，本地设置保存失败，请重试")
			return
		}
		h.store.ApplyAccountCredit(id, &value, &value)
		if a := h.store.FindByID(id); a != nil {
			h.store.ReleaseUsageWindowCooldownForCredits(a)
		}
		h.invalidateAccountSnapshotCaches()
	}
	c.JSON(200, gin.H{"personal_credits": state})
}
