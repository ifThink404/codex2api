package auth

import "context"

func (s *Store) ClaimSubscriptionImportCheck(ctx context.Context, a *Account) bool {
	if s == nil || s.db == nil || a == nil || a.IsClaudeOAuth() || a.IsRelayStyle() || a.IsCodexAgentIdentity() {
		return false
	}
	claimed, err := s.db.ClaimSubscriptionImportCheck(ctx, a.ID())
	return err == nil && claimed
}
