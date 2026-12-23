package auth

import (
	"context"
	"strings"
)

const SIWCTestAuthorizationErrorKey = "siwc_test_authorization_error"
const SIWCTestAuthorizationFailed = "siwc_authorization_failed"
const SIWCTestFailureKindKey = "siwc_test_failure_kind"
const SIWCTestFailureAuthorization = "authorization"
const SIWCTestFailureUnavailable = "unavailable"

// Old records only kept a bounded diagnostic message. Recognize their explicit
// eligibility evidence without consulting the last test, which survives resets.
func NormalizeSIWCTestFailureKind(kind, message string) string {
	if message == "" {
		return ""
	}
	if kind == SIWCTestFailureAuthorization || kind == SIWCTestFailureUnavailable {
		return kind
	}
	lower := strings.ToLower(message)
	if strings.Contains(lower, "subscription_sharing_user_not_eligible") || strings.Contains(lower, "not eligible for subscription sharing") {
		return SIWCTestFailureUnavailable
	}
	return SIWCTestFailureAuthorization
}

func SIWCTestFailureRuntimeStatus(kind, message string) string {
	switch NormalizeSIWCTestFailureKind(kind, message) {
	case SIWCTestFailureUnavailable:
		// Keep the existing admin wire value for clients using the old filter.
		return SIWCTestAuthorizationFailed
	case SIWCTestFailureAuthorization:
		return "unauthorized"
	default:
		return ""
	}
}

func (a *Account) SIWCTestFailureState() (message, kind string) {
	if a == nil {
		return "", ""
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.siwcTestAuthorizationError, NormalizeSIWCTestFailureKind(a.siwcTestFailureKind, a.siwcTestAuthorizationError)
}

// An explicit failed authorization test is an operator-visible route fence,
// independent of temporary cooldowns and the historical last-test result.
func (a *Account) SIWCTestAuthorizationError() string {
	if a == nil {
		return ""
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.siwcTestAuthorizationError
}

func (s *Store) ApplySIWCTestAuthorizationError(a *Account, message string) {
	s.ApplySIWCTestFailure(a, message, "")
}

func (s *Store) ApplySIWCTestFailure(a *Account, message, kind string) {
	if s == nil || a == nil {
		return
	}
	a.mu.Lock()
	a.siwcTestAuthorizationError = message
	a.siwcTestFailureKind = NormalizeSIWCTestFailureKind(kind, message)
	a.mu.Unlock()
	s.siwcAgentChanged(a)
}

// Only an explicit reset or a successful SW test clears this fence. Credential
// refresh, quota polling and successful native/BPS tests must leave it intact.
func (s *Store) ResetSIWCTestAuthorization(ctx context.Context, a *Account) error {
	if a == nil || a.SIWCTestAuthorizationError() == "" {
		return nil
	}
	if s.db != nil {
		if err := s.db.UpdateCredentials(ctx, a.ID(), map[string]interface{}{SIWCTestAuthorizationErrorKey: "", SIWCTestFailureKindKey: ""}); err != nil {
			return err
		}
	}
	s.ApplySIWCTestAuthorizationError(a, "")
	return nil
}
