package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/codex2api/database"
	"time"
)

type manualCredentialRefreshKey struct{}

// Only explicit administrator actions set this; forced 401 recovery does not.
func WithManualCredentialRefresh(ctx context.Context) context.Context {
	return context.WithValue(ctx, manualCredentialRefreshKey{}, true)
}
func manualCredentialRefresh(ctx context.Context) bool {
	v, _ := ctx.Value(manualCredentialRefreshKey{}).(bool)
	return v
}
func credentialRefreshScope(family string, parts ...string) string {
	raw, _ := json.Marshal(parts)
	sum := sha256.Sum256(raw)
	return family + ":" + hex.EncodeToString(sum[:])
}

func refreshFailureReason(err error) (string, bool) {
	var upstream *SIWCUpstreamError
	if errors.As(err, &upstream) && siwcGrantInvalid(upstream.Code) {
		return "authorization_invalid", true
	}
	if isNonRetryable(err) {
		return "authorization_invalid", true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "refresh_cancelled_or_timed_out", false
	}
	return "refresh_failed", false
}

func recordRefreshFailure(db *database.DB, scope string, err error) {
	if db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, terminal := refreshFailureReason(err)
	_ = db.SetCredentialRefreshRetry(ctx, scope, time.Now().Add(credentialRefreshRetryInterval), terminal)
}

const credentialRefreshAhead = 10 * time.Minute
const credentialRefreshRetryInterval = time.Minute

// Called under the native OAuth family lease. Temporary failures delay the next
// attempt; they never exhaust a lifetime budget. Only a rejected authorization
// needs manual recovery. SIWC keeps its own persisted retry time in its record.
func (s *Store) refreshNativeCredentials(ctx context.Context, a *Account, rt, st, proxy, resinID string) (*TokenData, *AccountInfo, error) {
	rtOnly, _ := ctx.Value(accessDeniedRTOnlyKey{}).(bool)
	if rtOnly && rt == "" {
		return nil, nil, errors.New("主账号未提供 Codex refresh_token")
	}
	if rt == "" && st == "" {
		return nil, nil, errors.New("refresh_token 为空，且未提供 session_token")
	}
	proxy = PurposeProxyURL(ProxyNativeRefresh, proxy, a)
	scope := credentialRefreshScope("codex", rt, st)
	if s.db == nil {
		return nil, nil, errors.New("授权刷新状态存储不可用")
	}
	if !manualCredentialRefresh(ctx) {
		retryAt, terminal, err := s.db.CredentialRefreshRetry(ctx, scope)
		if err != nil {
			return nil, nil, err
		}
		if terminal {
			return nil, nil, errors.New("授权凭据已被上游拒绝，请更新凭据或手动刷新")
		}
		if time.Now().Before(retryAt) {
			return nil, nil, errors.New("凭据刷新暂时失败，等待一分钟后自动重试")
		}
	}
	var td *TokenData
	var info *AccountInfo
	var err error
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if rt != "" {
		td, info, err = RefreshAccessToken(ctx, rt, proxy, resinID)
	}
	if !rtOnly && st != "" && (rt == "" || err != nil) {
		if cancelled := ctx.Err(); cancelled != nil {
			if err == nil {
				err = cancelled
			}
		} else {
			td, info, err = RefreshWithSessionToken(ctx, st, proxy, resinID)
		}
	}
	if err != nil {
		recordRefreshFailure(s.db, scope, err)
	}
	return td, info, err
}
