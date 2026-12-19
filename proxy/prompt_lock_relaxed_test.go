package proxy

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func unavailablePromptLockDatabase(t *testing.T, h *Handler) {
	t.Helper()
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "unavailable.db"))
	require.NoError(t, err)
	require.NoError(t, db.Close())
	h.db = db
}

func TestPromptLockStorageFailureHonorsRelaxedMode(t *testing.T) {
	for _, relaxed := range []bool{false, true} {
		t.Run(map[bool]string{false: "strict", true: "relaxed"}[relaxed], func(t *testing.T) {
			previous := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(previous) })
			next := previous
			next.CodexForkAccountFallbackEnabled = relaxed
			ApplyRuntimeSettings(next)
			h := newWindowAuthorizationHandler(t)
			cfg := h.store.GetPromptFilterConfig()
			cfg.Advanced.Enforcement.ConversationLockEnabled = true
			h.store.SetPromptFilterConfig(cfg)
			body := promptLockForkBody(promptLockForkSession, continuityTestThread)
			request, _ := signedPromptLockContext(t, http.MethodPost, "/v1/responses", body, promptLockForkMeta(promptLockForkSession, continuityTestThread))
			setIngressRequestBodyIfAbsent(request, body)
			unavailablePromptLockDatabase(t, h)
			_, locked, failure := h.requestPromptConversationLock(request, cfg, body, body, "/v1/responses", "gpt-6.1-sol")
			require.False(t, locked)
			if relaxed {
				require.Nil(t, failure, "unavailable lineage storage must not reject relaxed routing")
				require.Nil(t, h.promptManualWindowLockError(request, cfg, body, body))
			} else {
				require.NotNil(t, failure)
				require.Equal(t, api.ErrCodeServiceUnavailable, failure.Code)
				require.NotNil(t, h.promptManualWindowLockError(request, cfg, body, body))
			}
		})
	}
}

func TestRelaxedPromptLockKeepsConfirmedParentLockDuringStorageFailure(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	next := previous
	next.CodexForkAccountFallbackEnabled = true
	ApplyRuntimeSettings(next)
	h := newWindowAuthorizationHandler(t)
	h.SetRuntimeCache(cache.NewMemory(1))
	lockKey := seedLegacyPromptParentLock(t, h)
	healthy := h.db
	body := promptLockForkBody(promptLockForkSession, continuityTestThread)
	for _, state := range []struct{ unavailable, locked bool }{{false, true}, {true, true}, {false, false}, {true, false}} {
		h.db = healthy
		if !state.locked && !state.unavailable {
			_, err := h.db.UnlockPromptConversation(t.Context(), lockKey, "test unlock")
			require.NoError(t, err)
		}
		if state.unavailable {
			unavailablePromptLockDatabase(t, h)
		}
		request, _ := signedPromptLockContext(t, http.MethodPost, "/v1/responses", body, promptLockForkMeta(promptLockForkSession, continuityTestThread))
		setIngressRequestBodyIfAbsent(request, body)
		_, locked, failure := h.requestPromptConversationLock(request, h.promptFilterConfigForRequest(request), body, body, "/v1/responses", "gpt-6.1-sol")
		require.Nil(t, failure)
		require.Equal(t, state.locked, locked, "confirmed parent lock and observed unlock remain enforced; storage unavailable=%t", state.unavailable)
	}
}

func TestRelaxedPromptLockKeepsManualParentLockAndObservedUnlock(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	next := previous
	next.CodexForkAccountFallbackEnabled = true
	ApplyRuntimeSettings(next)
	h := newWindowAuthorizationHandler(t)
	h.SetRuntimeCache(cache.NewMemory(1))
	healthy := h.db
	key := hashRiskIdentity(newAPIRootSessionFingerprint("test-platform", "42", continuityTestThread))
	_, err := h.db.LockPromptUserWindow(t.Context(), "test-platform", "42", key, time.Now(), time.Hour)
	require.NoError(t, err)
	body := promptLockForkBody(promptLockForkSession, continuityTestThread)
	for _, state := range []struct{ unavailable, locked bool }{{false, true}, {true, true}, {false, false}, {true, false}} {
		h.db = healthy
		if !state.locked && !state.unavailable {
			require.NoError(t, h.db.UnlockPromptUserWindow(t.Context(), "test-platform", "42", key, time.Now()))
		}
		if state.unavailable {
			unavailablePromptLockDatabase(t, h)
		}
		request, _ := signedPromptLockContext(t, http.MethodPost, "/v1/responses", body, promptLockForkMeta(promptLockForkSession, continuityTestThread))
		setIngressRequestBodyIfAbsent(request, body)
		failure := h.promptManualWindowLockError(request, h.promptFilterConfigForRequest(request), body, body)
		if state.locked {
			require.NotNil(t, failure)
			require.Equal(t, promptManualWindowLockedCode, failure.Code)
		} else {
			require.Nil(t, failure)
		}
	}
}

func TestRelaxedPromptLockRejectsChangedParent(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	next := previous
	next.CodexForkAccountFallbackEnabled = true
	ApplyRuntimeSettings(next)
	h := newWindowAuthorizationHandler(t)
	for i, parent := range []string{continuityTestThread, accountIdentitySampleRoot} {
		body := promptLockForkBody(promptLockForkSession, parent)
		request, _ := signedPromptLockContext(t, http.MethodPost, "/v1/responses", body, promptLockForkMeta(promptLockForkSession, parent))
		setIngressRequestBodyIfAbsent(request, body)
		policy, verified := h.verifyNewAPIPolicyContext(request, h.promptFilterConfigForRequest(request).Advanced.NewAPI, body)
		require.True(t, verified)
		_, failure := h.promptLockLineageKeys(request, body, policy, verified, "window", hashRiskIdentity(promptLockForkSession))
		if i == 0 {
			require.Nil(t, failure)
		} else {
			require.NotNil(t, failure)
			require.Equal(t, api.ErrorCode("session_lineage_invalid"), failure.Code)
		}
	}
}

func TestRelaxedPromptLockStorageFailureBoundaries(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	next := previous
	next.CodexForkAccountFallbackEnabled = true
	ApplyRuntimeSettings(next)
	h := newWindowAuthorizationHandler(t)
	for _, tc := range []struct {
		name                      string
		err                       error
		ticket, canceled, relaxed bool
	}{
		{name: "lookup deadline", err: context.DeadlineExceeded, relaxed: true},
		{name: "lineage conflict", err: database.ErrSessionLineageConflict},
		{name: "invalid identity", err: errors.New("invalid session policy lock identity")},
		{name: "ticket admission", err: context.DeadlineExceeded, ticket: true},
		{name: "downstream canceled", err: context.Canceled, canceled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := promptLockForkBody(promptLockForkSession, continuityTestThread)
			meta := promptLockForkMeta(promptLockForkSession, continuityTestThread)
			if tc.ticket {
				meta.WindowGrant = "signed-window-ticket"
			}
			request, _ := signedPromptLockContext(t, http.MethodPost, "/v1/responses", body, meta)
			_, verified := h.verifyNewAPIPolicyContext(request, h.promptFilterConfigForRequest(request).Advanced.NewAPI, body)
			require.True(t, verified)
			if tc.canceled {
				ctx, cancel := context.WithCancel(request.Request.Context())
				cancel()
				request.Request = request.Request.WithContext(ctx)
			}
			require.Equal(t, tc.relaxed, h.relaxedPromptLockLookup(request, "window", "resolve_ancestry", tc.err))
			diagnostics := usageRequestDiagnosticState(request).SessionLockChecks
			require.Len(t, diagnostics, 1)
			require.Equal(t, map[bool]string{false: "blocked", true: "relaxed_fallback"}[tc.relaxed], diagnostics[0].Result)
		})
	}
}
