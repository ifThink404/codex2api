package proxy

import (
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestAPIKeyL1InvalidationAndQuota(t *testing.T) {
	h := &Handler{apiKeyL1: newAPIKeyL1Cache()}
	const key = "fixture"
	row := &database.APIKeyRow{ID: 5, Enabled: true}
	_, before := h.apiKeyL1.Get(key)
	h.apiKeyL1.Set(key, row, before)
	got, _ := h.apiKeyL1.Get(key)
	require.Equal(t, row, got)
	h.InvalidateAPIKeyL1(key)
	h.apiKeyL1.Set(key, row, before)
	got, current := h.apiKeyL1.Get(key)
	require.Nil(t, got)
	row.QuotaLimit = 100
	h.apiKeyL1.Set(key, row, current)
	got, _ = h.apiKeyL1.Get(key)
	require.Nil(t, got)
}
