package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestPromptRuleTransferRoundTripAndAtomicValidation(t *testing.T) {
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	settings := defaultBootstrapSettings()
	settings.PromptFilterDisabledPatterns = `["prompt_fake_authorization"]`
	settings.PromptFilterCustomPatterns = `[{"name":"disabled legacy rule","pattern":"[","weight":50,"enabled":false}]`
	require.NoError(t, db.UpdateSystemSettings(t.Context(), settings))
	store := auth.NewStore(db, tc, settings)
	t.Cleanup(store.Stop)
	h := NewHandler(store, db, tc, proxy.NewRateLimiter(settings.GlobalRPM), "admin-secret")
	call := func(method string, body []byte, handler gin.HandlerFunc) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(method, "/prompt-filter/rules", bytes.NewReader(body))
		handler(c)
		return w
	}
	export := func() (promptRuleBundle, string) {
		w := call(http.MethodGet, nil, h.ExportPromptFilterRules)
		require.Equal(t, 200, w.Code, w.Body.String())
		require.NotContains(t, w.Body.String(), "admin-secret")
		require.NotContains(t, w.Body.String(), "api_key")
		var result struct {
			Bundle   promptRuleBundle `json:"bundle"`
			Revision string           `json:"revision"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
		return result.Bundle, result.Revision
	}
	importRules := func(bundle promptRuleBundle, revision string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]any{"bundle": bundle, "expected_revision": revision})
		require.NoError(t, err)
		return call(http.MethodPost, body, h.ImportPromptFilterRules)
	}
	original, revision := export()
	require.NotNil(t, original.BuiltinOverrides)
	require.Len(t, original.CustomPatterns, 1)
	// Export/import must preserve disabled legacy rules without enabling them.
	w := importRules(original, revision)
	require.Equal(t, 200, w.Code, w.Body.String())
	roundTrip, revision := export()
	require.Equal(t, original, roundTrip)
	edit := promptfilter.BuiltinPatternFields(promptfilter.BuiltinPatternConfigs()[0])
	edit.Pattern = "transfer_builtin_probe_987654"
	edit.AllPatterns = []string{"required_probe"}
	edit.AnyPatterns = []string{"alternative_alpha", "alternative_beta"}
	edit.ExcludePatterns = []string{"excluded_probe"}
	edit.AuthorizationExcludePatterns = []string{"authorized_probe"}
	minimum, signal := 2, true
	edit.MinMatches, edit.SignalOnly = &minimum, &signal
	enabled := true
	custom := promptfilter.PatternConfig{Name: "transfer custom", Pattern: "transfer_custom_probe_987654", Weight: 70, Enabled: &enabled,
		AllPatterns: []string{"required_probe"}, AnyPatterns: []string{"alternative_alpha", "alternative_beta"},
		ExcludePatterns: []string{"excluded_probe"}, AuthorizationExcludePatterns: []string{"authorized_probe"}, MinMatches: 2}
	next := promptRuleBundle{Format: original.Format, Version: 1, CustomPatterns: []promptfilter.PatternConfig{custom}, BuiltinOverrides: []promptfilter.BuiltinPatternOverride{edit}, DisabledPatterns: []string{edit.Name}}
	w = importRules(next, revision)
	require.Equal(t, 200, w.Code, w.Body.String())
	// All three sets are updated in the runtime snapshot too.
	cfg := store.GetPromptFilterConfig()
	require.Equal(t, next.CustomPatterns, cfg.CustomPatterns)
	require.Equal(t, next.BuiltinOverrides, cfg.BuiltinOverrides)
	require.Equal(t, next.DisabledPatterns, cfg.DisabledPatterns)
	after, newRevision := export()
	require.Equal(t, next, after)
	require.NotEqual(t, revision, newRevision)
	require.Equal(t, 409, importRules(original, revision).Code)

	cases := []struct {
		name   string
		mutate func(*promptRuleBundle)
	}{
		{"version", func(b *promptRuleBundle) { b.Version = 2 }},
		{"missing collection", func(b *promptRuleBundle) { b.CustomPatterns = nil }},
		{"invalid active custom regex", func(b *promptRuleBundle) { b.CustomPatterns[0].Pattern = "[" }},
		{"duplicate custom", func(b *promptRuleBundle) { b.CustomPatterns = append(b.CustomPatterns, b.CustomPatterns[0]) }},
		{"invalid builtin regex", func(b *promptRuleBundle) { b.BuiltinOverrides[0].Pattern = "[" }},
		{"duplicate builtin", func(b *promptRuleBundle) { b.BuiltinOverrides = append(b.BuiltinOverrides, b.BuiltinOverrides[0]) }},
		{"unknown builtin", func(b *promptRuleBundle) { b.BuiltinOverrides[0].Name = "unknown_rule_123" }},
		{"unknown disabled", func(b *promptRuleBundle) { b.DisabledPatterns = []string{"unknown_rule_123"} }},
		{"duplicate disabled", func(b *promptRuleBundle) { b.DisabledPatterns = append(b.DisabledPatterns, b.DisabledPatterns[0]) }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			bad, currentRevision := export()
			test.mutate(&bad)
			w := importRules(bad, currentRevision)
			require.Equal(t, 400, w.Code, w.Body.String())
			unchanged, sameRevision := export()
			require.Equal(t, next, unchanged)
			require.Equal(t, newRevision, sameRevision)
			require.Equal(t, next.CustomPatterns, store.GetPromptFilterConfig().CustomPatterns)
		})
	}
	validBody, _ := json.Marshal(map[string]any{"bundle": next, "expected_revision": newRevision})
	for _, body := range [][]byte{
		append(append([]byte{}, validBody...), []byte(` {}`)...),
		[]byte(strings.Replace(string(validBody), `"version":1`, `"version":1,"unknown":true`, 1)),
		[]byte(`{"padding":"` + strings.Repeat("x", promptRuleTransferLimit) + `"}`),
	} {
		require.Equal(t, 400, call(http.MethodPost, body, h.ImportPromptFilterRules).Code)
	}
	// Direct database CAS verifies any concurrent collection change prevents ALL writes.
	persisted, err := db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	expected := promptRuleSnapshot(persisted)
	for index := range expected {
		stale := expected
		stale[index] = "[]"
		swapped, err := db.CompareAndSwapPromptRules(t.Context(), stale, [3]string{"[]", "[]", "[]"})
		require.NoError(t, err)
		require.False(t, swapped)
	}
	// Restoring a backup and an intentionally empty configuration both work.
	w = importRules(original, newRevision)
	require.Equal(t, 200, w.Code, w.Body.String())
	_, revision = export()
	empty := promptRuleBundle{Format: original.Format, Version: 1, CustomPatterns: []promptfilter.PatternConfig{}, BuiltinOverrides: []promptfilter.BuiltinPatternOverride{}, DisabledPatterns: []string{}}
	w = importRules(empty, revision)
	require.Equal(t, 200, w.Code, w.Body.String())
	after, _ = export()
	require.Equal(t, empty, after)
	persisted, err = db.GetSystemSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, settings.GlobalRPM, persisted.GlobalRPM)
	require.Equal(t, settings.PromptFilterMode, persisted.PromptFilterMode)
}
