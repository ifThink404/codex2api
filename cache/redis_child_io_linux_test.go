//go:build linux

package cache

import (
	"github.com/stretchr/testify/require"
	"os"
	"testing"
)

// Opt in only on a disposable, already delegated subtree. The test never
// creates cgroups or changes the foreground limit.
func TestRedisChildIODelegatedLeaves(t *testing.T) {
	root := os.Getenv("CODEX_TEST_REDIS_CHILD_IO_ROOT")
	if root == "" {
		t.Skip("requires disposable cgroup v2 leaves")
	}
	p := &RedisPersistence{Managed: true, childIOVerified: true, childRoot: root, device: os.Getenv("CODEX_TEST_REDIS_IO_DEVICE")}
	state := p.ChildIO()
	require.True(t, state.Writable)
	require.Equal(t, "max", state.RDB)
	require.Equal(t, "max", state.AOF)
	fg := root + "/foreground/io.max"
	before, e := os.ReadFile(fg)
	require.NoError(t, e)
	rate := int64(128)
	for _, kind := range []string{"rdb", "aof"} {
		require.NoError(t, p.SetChildIOLimit(kind, "max", &rate))
		require.ErrorIs(t, p.SetChildIOLimit(kind, "max", nil), ErrRedisIOLimitConflict)
		require.NoError(t, p.SetChildIOLimit(kind, "134217728", nil))
	}
	require.Error(t, p.SetChildIOLimit("foreground", "max", &rate))
	after, e := os.ReadFile(fg)
	require.NoError(t, e)
	require.Equal(t, before, after)
}
