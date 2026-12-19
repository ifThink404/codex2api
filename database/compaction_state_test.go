package database

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGatewayCompactionPersistentAuthenticatedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	summary := "关键约束：保留 BLUE-ORCHID-47；下一步验证图片和工具结果。"
	state, err := db.SealGatewayCompactionSummary("api-key:7:user:a", summary)
	require.NoError(t, err)
	require.NotContains(t, state, "BLUE-ORCHID")
	other, err := db.SealGatewayCompactionSummary("api-key:7:user:a", summary)
	require.NoError(t, err)
	require.NotEqual(t, state, other, "fresh nonce for each checkpoint")
	second, err := New("sqlite", path)
	require.NoError(t, err)
	got, err := second.OpenGatewayCompactionSummary("api-key:7:user:a", state)
	require.NoError(t, err)
	require.Equal(t, summary, got)
	second.Close()
	db.Close()
	db, err = New("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	got, err = db.OpenGatewayCompactionSummary("api-key:7:user:a", state)
	require.NoError(t, err)
	require.Equal(t, summary, got, "restart must retain checkpoints")
	for _, scope := range []string{"", "api-key:8:user:a", "api-key:7:user:b"} {
		_, err = db.OpenGatewayCompactionSummary(scope, state)
		require.Error(t, err)
	}
	sealed, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(state, GatewayCompactionPrefix))
	require.NoError(t, err)
	for _, index := range []int{0, 12, len(sealed) - 1} {
		bad := append([]byte(nil), sealed...)
		bad[index] ^= 1
		_, err = db.OpenGatewayCompactionSummary("api-key:7:user:a", GatewayCompactionPrefix+base64.RawURLEncoding.EncodeToString(bad))
		require.Error(t, err)
	}
	for _, bad := range []string{"c2c:v2:abc", "c2c:v1:", state[:30], state + "=", "c2c:v1:" + strings.Repeat("a", 200000)} {
		_, err = db.OpenGatewayCompactionSummary("api-key:7:user:a", bad)
		require.Error(t, err)
	}
	for _, bad := range []string{"", " \n", string([]byte{0xff}), strings.Repeat("a", GatewayCompactionMaxSummary+1)} {
		_, err = db.SealGatewayCompactionSummary("api-key:7:user:a", bad)
		require.Error(t, err)
	}
	// File fixtures clone a schema template, including its key. A fresh memory
	// database follows production initialization and generates an independent key.
	foreign, err := New("sqlite", ":memory:")
	require.NoError(t, err)
	defer foreign.Close()
	_, err = foreign.OpenGatewayCompactionSummary("api-key:7:user:a", state)
	require.ErrorIs(t, err, errCompactionState)
	require.Equal(t, "authentication_failed", CompactionStateFailureReason(err))
	for _, tc := range []struct{ owner, token, reason string }{
		{"", "unused", "owner_unavailable"}, {"a", "c2c:v2:abc", "unsupported_version"},
		{"a", "c2c:v1:garbage", "invalid_encoding"}, {"b", state, "authentication_failed"},
	} {
		_, err := db.OpenGatewayCompactionSummary(tc.owner, tc.token)
		require.ErrorIs(t, err, errCompactionState)
		require.Equal(t, tc.reason, CompactionStateFailureReason(err))
		require.Equal(t, errCompactionState.Error(), err.Error())
	}
}

func TestCompactionWindowAuthenticatedRoundTrip(t *testing.T) {
	const owner = "key:5:user:alice"
	path := filepath.Join(t.TempDir(), "checkpoint.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	data := []byte(`{"items":[{"type":"compaction","encrypted_content":"opaque-upstream"},{"type":"message","role":"assistant","content":"synthetic-suffix"}]}`)
	state, err := db.SealCompactionWindow(owner, data)
	require.NoError(t, err)
	require.NotContains(t, state, "synthetic-suffix")
	other, err := db.SealCompactionWindow(owner, data)
	require.NoError(t, err)
	require.NotEqual(t, state, other)
	db.Close()
	db, err = New("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	got, err := db.OpenCompactionWindow(owner, state)
	require.NoError(t, err)
	require.Equal(t, data, got)
	for _, foreign := range []string{"key:5:user:bob", "key:6:user:alice", ""} {
		_, err = db.OpenCompactionWindow(foreign, state)
		require.Error(t, err)
	}
	encrypted, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(state, GatewayCompactionWindowPrefix))
	require.NoError(t, err)
	for _, i := range []int{0, len(encrypted) / 2, len(encrypted) - 1} {
		changed := append([]byte(nil), encrypted...)
		changed[i] ^= 1
		_, err = db.OpenCompactionWindow(owner, GatewayCompactionWindowPrefix+base64.RawURLEncoding.EncodeToString(changed))
		require.Error(t, err)
	}
	_, err = db.OpenGatewayCompactionSummary(owner, state)
	require.Error(t, err)
	_, err = db.OpenGatewayCompactionSummary(owner, strings.Replace(state, GatewayCompactionWindowPrefix, GatewayCompactionPrefix, 1))
	require.Error(t, err)
	// File-based fixtures inherit the same template master key.
	foreignDB, err := New("sqlite", ":memory:")
	require.NoError(t, err)
	defer foreignDB.Close()
	_, err = foreignDB.OpenCompactionWindow(owner, state)
	require.Error(t, err)
}
