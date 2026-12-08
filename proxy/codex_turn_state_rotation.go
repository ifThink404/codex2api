package proxy

import (
	"context"
	"strconv"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
)

type turnStateUpdateInfo struct {
	version int64
	result  string
}

func (s *turnStateSession) captureVersion(ctx context.Context, account *auth.Account) {
	if s.handler == nil || s.handler.db == nil {
		return
	}
	generation := uint64(0)
	if epoch := outboundEpochFromContext(ctx); epoch != nil {
		generation = epoch.record.FailoverCount
	}
	binding := database.CodexTurnStateBinding{Scope: s.scope, RootKey: s.rootKey, AccountID: account.ID(), AccountHash: turnStateAccountHash(account), Generation: generation}
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	s.mu.Lock()
	_, captured := s.current[binding]
	known := s.currentStateLocked(binding).Alias != ""
	s.mu.Unlock()
	if captured || known {
		return // Token-bearing requests already loaded their version at ingress.
	}
	lookup, cancel := context.WithTimeout(ctx, time.Second)
	version, err := s.handler.db.ReadCodexTurnStateVersion(lookup, binding)
	cancel()
	s.mu.Lock()
	if s.current == nil {
		s.current = make(map[database.CodexTurnStateBinding]database.CodexTurnStateRecord)
	}
	s.current[binding] = database.CodexTurnStateRecord{CodexTurnStateBinding: binding, Version: version}
	if err != nil {
		if s.stale == nil {
			s.stale = make(map[database.CodexTurnStateBinding]bool)
		}
		s.stale[binding] = true // No trustworthy baseline: omit optional state, never overwrite a head.
	}
	s.mu.Unlock()
	if err != nil {
		s.log("snapshot_unavailable", "outbound", "", "", binding.AccountID, binding.Generation, nil, turnStateUpdateInfo{result: "failed"})
	}
}

// incoming is immutable: request snapshots still prove what was originally
// restored. current holds subsequent response updates for this request's retry.
func (s *turnStateSession) currentStateLocked(binding database.CodexTurnStateBinding) database.CodexTurnStateRecord {
	if current, ok := s.current[binding]; ok {
		return current
	}
	var current database.CodexTurnStateRecord
	for _, incoming := range s.incoming {
		if incoming.CodexTurnStateBinding == binding && (current.Alias == "" || incoming.Version > current.Version || incoming.Version == current.Version && incoming.CreatedAt.After(current.CreatedAt)) {
			current = incoming
		}
	}
	return current
}

func (s *turnStateSession) outboundState(original database.CodexTurnStateRecord, value string) (database.CodexTurnStateRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.currentStateLocked(original.CodexTurnStateBinding)
	previousBinding, sent := s.sentValues[value]
	matched := value == original.Real || value == original.Alias || current.Real != "" && value == current.Real || sent && previousBinding == original.CodexTurnStateBinding
	if matched && current.Real != "" && len(s.sentValues) < 32 {
		if s.sentValues == nil {
			s.sentValues = make(map[string]database.CodexTurnStateBinding)
		}
		s.sentValues[current.Real] = original.CodexTurnStateBinding
	}
	return current, matched
}

func (s *turnStateSession) startAttempt(ctx context.Context, attempt *usageTurnStateObservation) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	s.mu.Lock()
	retry := s.activeAttempt != nil
	s.activeAttempt = attempt
	if retry {
		s.issued = make(map[string]database.CodexTurnStateRecord)
	}
	s.stale = nil
	var refresh map[database.CodexTurnStateBinding]database.CodexTurnStateRecord
	if retry && len(s.incoming) > 0 {
		refresh = make(map[database.CodexTurnStateBinding]database.CodexTurnStateRecord)
		for _, record := range s.incoming {
			if record.Kind == "" {
				refresh[record.CodexTurnStateBinding] = s.currentStateLocked(record.CodexTurnStateBinding)
			}
		}
	}
	if retry {
		for binding, record := range s.current {
			if record.Alias == "" {
				delete(s.current, binding)
			} else if record.Kind == "" {
				if refresh == nil {
					refresh = make(map[database.CodexTurnStateBinding]database.CodexTurnStateRecord)
				}
				refresh[binding] = record
			}
		}
	}
	s.mu.Unlock()
	// Only retries refresh a second time; the ordinary request already read its
	// alias and current version at ingress. Never hold a shared scheduler lock.
	for binding, previous := range refresh {
		lookup, cancel := context.WithTimeout(ctx, time.Second)
		record, found, err := s.handler.db.ReadCodexTurnState(lookup, previous.Alias)
		cancel()
		if err != nil || !found || record.CodexTurnStateBinding != binding {
			record = previous
			record.Real = "" // Optional state cannot fall back to a stale/expired value.
		}
		s.mu.Lock()
		if s.current == nil {
			s.current = make(map[database.CodexTurnStateBinding]database.CodexTurnStateRecord)
		}
		s.current[binding] = record
		s.mu.Unlock()
	}
}

func (s *turnStateSession) issueCurrent(ctx context.Context, account *auth.Account, binding database.CodexTurnStateBinding, real, carrier string) (string, error) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	attempt, _ := ctx.Value(usageTurnStateKey{}).(*usageTurnStateObservation)
	key := codexIdentityDigest("turn-state-current-v1", binding.Scope, binding.RootKey, strconv.FormatInt(binding.AccountID, 10), binding.AccountHash, strconv.FormatUint(binding.Generation, 10), real)
	s.mu.Lock()
	if s.activeAttempt != nil && attempt != s.activeAttempt {
		s.mu.Unlock()
		s.log("ignored_stale_attempt", carrier, "", real, binding.AccountID, binding.Generation, nil)
		return "", nil
	}
	cached, seen := s.issued[key]
	base := s.currentStateLocked(binding)
	stale := s.stale[binding]
	s.mu.Unlock()
	if seen {
		s.log("issued", carrier, cached.Alias, real, binding.AccountID, binding.Generation, &cached.ExpiresAt, turnStateUpdateInfo{base.Version, "unchanged"})
		return cached.Alias, nil
	}
	status := "unchanged"
	newAlias := base.Alias == ""
	started := time.Now()
	var err error
	if stale {
		status = "skipped_stale"
	} else if newAlias || real != base.Real || time.Until(base.ExpiresAt) <= 24*time.Hour {
		saving, cancel := context.WithTimeout(ctx, responseMappingTimeout)
		defer cancel()
		if newAlias {
			version := base.Version
			base, err = s.handler.db.IssueCodexTurnState(saving, binding, real)
			base.Version = version
		}
		if err == nil {
			base, status, err = s.handler.db.AdvanceCodexTurnState(saving, base, real)
		}
	}
	if err != nil {
		s.log("issue_failed", carrier, "", real, binding.AccountID, binding.Generation, nil, turnStateUpdateInfo{base.Version, "failed"})
		return "", responseMappingFailure(ctx, "turn_state_write", err, started)
	}
	s.mu.Lock()
	if s.current == nil {
		s.current = make(map[database.CodexTurnStateBinding]database.CodexTurnStateRecord)
	}
	s.current[binding] = base
	if status == "skipped_stale" {
		if s.stale == nil {
			s.stale = make(map[database.CodexTurnStateBinding]bool)
		}
		s.stale[binding] = true
	}
	if len(s.issued) < 32 {
		if s.issued == nil {
			s.issued = make(map[string]database.CodexTurnStateRecord)
		}
		s.issued[key] = base
	}
	s.mu.Unlock()
	if status == "updated" {
		recordSessionTurnState(ctx, account, real)
	}
	s.log("issued", carrier, base.Alias, real, binding.AccountID, binding.Generation, &base.ExpiresAt, turnStateUpdateInfo{base.Version, status})
	return base.Alias, nil
}
