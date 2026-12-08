package database

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCCreditPolicyMigratesToOneLocalCondition(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{}`, false},
		{`{"quota_first":true,"auto_credits":true}`, true},
		{`{"quota_first":true,"auto_credits":false}`, true},
		{`{"quota_first":false,"auto_credits":true}`, false},
		{`{"quota_first":true,"require_full_quota":false}`, false},
		{`{"require_full_quota":true}`, true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			var cfg SIWCCreditPolicyConfig
			require.NoError(t, json.Unmarshal([]byte(tc.raw), &cfg))
			require.Equal(t, tc.want, cfg.RequireFullQuota)
			raw, err := json.Marshal(cfg)
			require.NoError(t, err)
			var fields map[string]interface{}
			require.NoError(t, json.Unmarshal(raw, &fields))
			require.Equal(t, map[string]interface{}{"require_full_quota": tc.want}, fields)
		})
	}
}

func TestSIWCCreditPolicyLocalConditionPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credit-condition.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	cfg := SIWCCreditPolicyConfig{RequireFullQuota: true}
	require.NoError(t, db.SaveSIWCCreditPolicy(t.Context(), cfg))
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	loaded, err := db.LoadSIWCCreditPolicy(t.Context())
	require.NoError(t, err)
	require.Equal(t, cfg, loaded)
}
