package proxy

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const promptLockLineageCacheNamespace = "prompt-lock-lineage"
const promptManualLockCacheNamespace = "prompt-manual-lock-fallback"

// Routing fallback must not turn an unavailable optional lineage lookup into
// a confirmed lock. Explicit locks, conflicting lineage and ticket admission
// remain authoritative. Only storage availability failures may be relaxed.
func (h *Handler) relaxedPromptLockLookup(c *gin.Context, kind, stage string, err error) bool {
	if err == nil {
		return false
	}
	cause := "storage_error"
	transient := false
	switch {
	case errors.Is(err, database.ErrSessionLineageConflict):
		cause = "lineage_conflict"
	case errors.Is(err, context.DeadlineExceeded):
		cause, transient = "storage_timeout", true
	case errors.Is(err, context.Canceled):
		cause, transient = "lookup_canceled", true
	case errors.Is(err, sql.ErrConnDone), errors.Is(err, driver.ErrBadConn):
		cause, transient = "storage_unavailable", true
	default:
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "database is closed") || strings.Contains(message, "database is locked") || strings.Contains(message, "database is busy") || strings.Contains(message, "connection is closed") {
			cause, transient = "storage_unavailable", true
		}
		var state interface{ SQLState() string }
		if errors.As(err, &state) {
			code := state.SQLState()
			if strings.HasPrefix(code, "08") || strings.HasPrefix(code, "53") || code == "40001" || code == "40P01" || code == "57014" || code == "57P01" {
				cause, transient = "storage_unavailable", true
			}
		}
	}
	relaxed := transient && c != nil && c.Request != nil && c.Request.Context().Err() == nil &&
		CurrentRuntimeSettings().CodexForkAccountFallbackEnabled && windowGrantForRequest(c) == nil
	if c != nil {
		_, policy := h.cachedNewAPIPolicyAuditState(c)
		if policy.MetaVerified && strings.TrimSpace(policy.Meta.WindowGrant) != "" {
			relaxed = false
		}
		diagnostic := database.SessionLockCheckDiagnostic{Kind: kind, Stage: stage, Cause: cause, Result: "blocked"}
		if relaxed {
			diagnostic.Result = "relaxed_fallback"
		}
		state := usageRequestDiagnosticState(c)
		if len(state.SessionLockChecks) < 8 {
			state.SessionLockChecks = append(state.SessionLockChecks, diagnostic)
		}
	}
	return relaxed
}

func promptLockLineageCacheKey(sessionKey, parentKey, kind string) string {
	return sessionOperationKey("policy-lineage", kind, sessionKey, parentKey)
}

func (h *Handler) rememberPromptLockLineage(ctx context.Context, key string, keys []string) {
	if h.cache == nil || len(keys) == 0 || len(keys) > 4096 {
		return
	}
	raw, err := json.Marshal(keys)
	if err == nil {
		_ = h.cache.SetRuntime(ctx, promptLockLineageCacheNamespace, key, raw, 5*time.Minute)
	}
}

// Cached identities only add keys to check. They never cache an unlocked
// decision, and each actual lock is still checked separately.
func (h *Handler) fallbackPromptLockLineage(c *gin.Context, key string, direct []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(direct))
	add := func(keys []string) {
		for _, value := range keys {
			if value != "" && !seen[value] && len(result) < 4096 {
				seen[value] = true
				result = append(result, value)
			}
		}
	}
	add(direct)
	if h.cache != nil {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 250*time.Millisecond)
		defer cancel()
		if raw, found, err := h.cache.GetRuntime(ctx, promptLockLineageCacheNamespace, key); err == nil && found {
			var keys []string
			if json.Unmarshal(raw, &keys) == nil {
				add(keys)
			}
		}
	}
	return result
}

func (h *Handler) cachedPromptLineageLock(ctx context.Context, key string, ttl time.Duration) *database.PromptConversationLock {
	if h.cache != nil {
		ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		if raw, found, err := h.cache.GetRuntime(ctx, database.PromptConversationLockCacheNamespace, key); err == nil && found {
			var lock database.PromptConversationLock
			if json.Unmarshal(raw, &lock) == nil && lock.LockKey == key && lock.Status == database.PromptConversationLockStatusActive && !promptConversationLockExpired(&lock, ttl) {
				return &lock
			}
		}
	}
	return nil
}

// Manual unlocks are read from the database first. A short-lived positive
// snapshot is used only while that read fails, never to delay a known unlock.
func (h *Handler) promptManualLockWithFallback(ctx context.Context, platform, user, key string) (*database.PromptManualWindowLock, error) {
	lock, err := h.db.GetActivePromptUserWindowLock(ctx, platform, user, key, time.Now().UTC())
	if h.cache == nil {
		return lock, err
	}
	cacheKey := sessionOperationKey("manual-lock", platform, user, key)
	if err == nil {
		if raw, encodeErr := json.Marshal(lock); encodeErr == nil {
			_ = h.cache.SetRuntime(ctx, promptManualLockCacheNamespace, cacheKey, raw, min(time.Minute, time.Until(lock.ExpiresAt)))
		}
		return lock, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		_ = h.cache.DeleteRuntime(ctx, promptManualLockCacheNamespace, cacheKey)
		return nil, err
	}
	// The database deadline may already have elapsed. Bound the independent
	// cache read, retaining request values without extending database work.
	lookup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 250*time.Millisecond)
	defer cancel()
	if raw, found, cacheErr := h.cache.GetRuntime(lookup, promptManualLockCacheNamespace, cacheKey); cacheErr == nil && found {
		var cached database.PromptManualWindowLock
		if json.Unmarshal(raw, &cached) == nil && cached.Platform == platform && cached.NewAPIUserID == user && cached.SessionHash == key && cached.UnlockedAt == nil && cached.ExpiresAt.After(time.Now()) {
			return &cached, nil
		}
	}
	return nil, err
}
