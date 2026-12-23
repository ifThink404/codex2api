package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestPromptRuleParticipationBatchIsAtomicAndPreservesOtherFields(t *testing.T) {
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	settings := defaultBootstrapSettings()
	settings.PromptFilterEnabled, settings.PromptFilterMode, settings.PromptFilterThreshold = true, "block", 50
	settings.PromptFilterCustomPatterns = `[{"name":"untouched_custom","pattern":"custom_probe_98765","weight":30,"enabled":false}]`
	var selected, other promptfilter.BuiltinPatternOverride
	disabled := []string{}
	for _, rule := range promptfilter.BuiltinPatternConfigs() {
		if rule.Name == "generic_exploit" {
			selected = promptfilter.BuiltinPatternFields(rule)
		} else {
			disabled = append(disabled, rule.Name)
			if other.Name == "" {
				other = promptfilter.BuiltinPatternFields(rule)
			}
		}
	}
	require.NotEmpty(t, selected.Name)
	selected.Pattern, selected.Category, selected.Weight = "batch_primary_probe_98765", "probe", 75
	selected.AllPatterns = []string{"batch_required_probe"}
	selected.AnyPatterns = []string{"batch_alternative_probe"}
	selected.ExcludePatterns = []string{"batch_exclude_probe"}
	selected.AuthorizationExcludePatterns = []string{"batch_authorization_probe"}
	signalOnly, minimum := true, 1
	selected.SignalOnly, selected.Strict, selected.MinMatches = &signalOnly, true, &minimum
	overrideJSON, _ := json.Marshal([]promptfilter.BuiltinPatternOverride{selected})
	disabledJSON, _ := json.Marshal(disabled)
	settings.PromptFilterDisabledPatterns = string(disabledJSON)
	require.NoError(t, db.UpdateSystemSettings(t.Context(), settings))
	swapped, err := db.CompareAndSwapPromptFilterBuiltinOverrides(t.Context(), "[]", string(overrideJSON))
	require.NoError(t, err)
	require.True(t, swapped)
	settings, err = db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	store := auth.NewStore(db, tc, settings)
	t.Cleanup(store.Stop)
	h := NewHandler(store, db, tc, proxy.NewRateLimiter(settings.GlobalRPM), "admin-secret")
	call := func(value any) *httptest.ResponseRecorder {
		body, err := json.Marshal(value)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPut, "/prompt-filter/rules/participation", bytes.NewReader(body))
		h.UpdatePromptFilterRuleParticipation(c)
		return w
	}
	send := func(mode string, rules ...promptfilter.BuiltinPatternOverride) *httptest.ResponseRecorder {
		return call(map[string]any{"mode": mode, "rules": rules})
	}
	find := func(w *httptest.ResponseRecorder, name string) promptFilterRuleItem {
		var response promptFilterRulesResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
		for _, rule := range response.BuiltinPatterns {
			if rule.Name == name {
				return rule
			}
		}
		t.Fatalf("missing response rule %q", name)
		return promptFilterRuleItem{}
	}
	definition := func(name string) promptfilter.BuiltinPatternOverride {
		for _, rule := range promptfilter.EffectiveBuiltinPatternConfigs(store.GetPromptFilterConfig().BuiltinOverrides) {
			if rule.Name == name {
				return promptfilter.BuiltinPatternFields(rule)
			}
		}
		t.Fatalf("missing runtime rule %q", name)
		return promptfilter.BuiltinPatternOverride{}
	}
	inspect := func() promptfilter.Verdict {
		cfg := store.GetPromptFilterConfig()
		cfg.Advanced.ContextDiscount.Enabled = false
		return promptfilter.InspectText("batch_primary_probe_98765 batch_required_probe batch_alternative_probe", cfg)
	}
	require.Equal(t, promptfilter.ActionBlock, inspect().Action, "legacy strict+signal-only still executes before the batch")
	w := send("audit", selected, other)
	require.Equal(t, 200, w.Code, w.Body.String())
	active := find(w, selected.Name)
	require.True(t, active.Enabled)
	require.True(t, active.SignalOnly)
	require.False(t, active.Strict)
	require.False(t, find(w, other.Name).Enabled, "participation does not enable disabled rules")
	require.Equal(t, selected.Pattern, active.Pattern)
	require.Equal(t, selected.Weight, active.Weight)
	require.Equal(t, selected.AllPatterns, active.AllPatterns)
	require.Equal(t, selected.AnyPatterns, active.AnyPatterns)
	require.Equal(t, selected.ExcludePatterns, active.ExcludePatterns)
	require.Equal(t, selected.AuthorizationExcludePatterns, active.AuthorizationExcludePatterns)
	require.Equal(t, promptfilter.ActionAllow, inspect().Action)
	require.Len(t, inspect().Matched, 1, "audit mode must still retain the matching signal")
	auditSelected, auditOther := definition(selected.Name), definition(other.Name)
	persisted, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, settings.PromptFilterCustomPatterns, persisted.PromptFilterCustomPatterns)
	require.Equal(t, settings.PromptFilterDisabledPatterns, persisted.PromptFilterDisabledPatterns)
	require.Equal(t, settings.PromptFilterThreshold, persisted.PromptFilterThreshold)
	reloaded := auth.NewStore(nil, nil, persisted)
	t.Cleanup(reloaded.Stop)
	require.Equal(t, store.GetPromptFilterConfig().BuiltinOverrides, reloaded.GetPromptFilterConfig().BuiltinOverrides)

	unknown, stale := auditOther, auditOther
	unknown.Name, stale.Pattern = "unknown_builtin_rule", "stale_edit"
	for _, test := range []struct {
		name   string
		mode   string
		rules  []promptfilter.BuiltinPatternOverride
		status int
	}{
		{"unknown_after_valid", "execution", []promptfilter.BuiltinPatternOverride{auditSelected, unknown}, 400},
		{"stale_after_valid", "execution", []promptfilter.BuiltinPatternOverride{auditSelected, stale}, 409},
		{"duplicate", "execution", []promptfilter.BuiltinPatternOverride{auditSelected, auditSelected}, 400},
		{"empty", "audit", nil, 400},
		{"invalid_mode", "enable", []promptfilter.BuiltinPatternOverride{auditSelected}, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := send(test.mode, test.rules...)
			require.Equal(t, test.status, w.Code, w.Body.String())
			after, err := db.GetSystemSettings(t.Context())
			require.NoError(t, err)
			require.Equal(t, persisted.PromptFilterBuiltinOverrides, after.PromptFilterBuiltinOverrides, "a rejected batch must not partially write")
			require.Equal(t, auditSelected, definition(selected.Name))
		})
	}
	require.Equal(t, 400, call(map[string]any{"mode": "audit", "rules": []any{auditSelected}, "enabled": true}).Code)
	w = send("execution", auditSelected, auditOther)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.False(t, find(w, selected.Name).SignalOnly)
	require.False(t, find(w, selected.Name).Strict, "execution does not silently restore a cleared strict flag")
	require.False(t, find(w, other.Name).Enabled)
	require.Equal(t, promptfilter.ActionBlock, inspect().Action, "runtime engine must pick up the batch immediately")
}
