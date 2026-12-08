package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Caller holds mu. Each authorization keeps its own expiry; maintenance wakes
// for the earlier refreshable credential, regardless of the inference route.
func (a *Account) credentialRefreshExpiryLocked() time.Time {
	if !a.isSIWCLocked() {
		return a.ExpiresAt
	}
	expiry := a.SIWCExpiresAt
	if a.siwcAgents != nil {
		expiry = a.siwcAgents.expiry()
	}
	if (a.RefreshToken != "" || a.SessionToken != "") && (expiry.IsZero() || a.ExpiresAt.Before(expiry)) {
		expiry = a.ExpiresAt
	}
	return expiry
}

func (a *Account) HasCodexOAuth() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	kind := strings.ToLower(strings.TrimSpace(a.UpstreamType))
	return (kind == "" || kind == "codex" || kind == UpstreamSIWC) &&
		(a.AccessToken != "" || a.RefreshToken != "" || a.SessionToken != "")
}

func (a *Account) UsesSIWCInference() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.SIWCEnabled
}

func (s *Store) refreshSIWCAndCodexCredentials(ctx context.Context, a *Account, force bool) error {
	a.mu.RLock()
	nativeDue := (a.RefreshToken != "" || a.SessionToken != "") && (force || time.Until(a.ExpiresAt) < credentialRefreshAhead)
	siwcDue := a.SIWCRegistrationID != "" && (force || a.siwcAgents != nil || time.Until(a.SIWCExpiresAt) < siwcRefreshAhead)
	a.mu.RUnlock()
	var tasks []func() error
	if nativeDue {
		tasks = append(tasks, func() error {
			if err := s.refreshProviderAccountWithOptions(ctx, a, force); err != nil {
				return fmt.Errorf("Codex OAuth: %w", err)
			}
			return nil
		})
	}
	if siwcDue {
		tasks = append(tasks, func() error {
			if err := s.refreshSIWCAgents(ctx, a, force); err != nil {
				return fmt.Errorf("SIWC: %w", err)
			}
			return nil
		})
	}
	// Each grant has its own refresh lock and token owner. A slow or rejected
	// optional grant must not consume the active grant's entire refresh timeout.
	errs := make([]error, len(tasks))
	var wg sync.WaitGroup
	for i, task := range tasks {
		wg.Add(1)
		go func(i int, task func() error) { defer wg.Done(); errs[i] = task() }(i, task)
	}
	wg.Wait()
	return errors.Join(errs...)
}

// RefreshAccountCredential selects a credential family without changing the
// inference route or refreshing the other family's rotating refresh token.
func (s *Store) RefreshAccountCredential(ctx context.Context, id int64, mode string) error {
	a := s.FindByID(id)
	if a == nil {
		return fmt.Errorf("账号 %d 不存在", id)
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "siwc":
		if !a.IsSIWC() {
			return errors.New("此账号未配置 SIWC 授权")
		}
		return s.refreshSIWCAgents(ctx, a, true)
	case "codex":
		if a.IsRelayStyle() || !a.HasCodexOAuth() {
			return errors.New("此账号未配置 Codex OAuth 授权")
		}
		return s.refreshProviderAccountWithOptions(ctx, a, true)
	case "", "auto":
		return s.RefreshSingle(ctx, id)
	default:
		return errors.New("刷新类型无效，请选择 Codex 或 SIWC")
	}
}
