package cache

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedisPersistenceParameters(t *testing.T) {
	for _, input := range []map[string]string{{"requirepass": "forbidden"}, {"save": "60 4 10"}, {"save": "-1 2"}, {"appendfsync": "sometimes"}, {"auto-aof-rewrite-min-size": "-1"}, {"save": "60\nCONFIG SET"}} {
		_, err := ValidateRedisPersistence(input)
		require.Error(t, err)
	}
	values, err := ValidateRedisPersistence(map[string]string{"save": "", "appendonly": "yes", "auto-aof-rewrite-percentage": "0"})
	require.NoError(t, err)
	require.Contains(t, RedisConfigSnippet(values), `save ""`)
	p := RedisPersistence{ioFile: filepath.Join(t.TempDir(), "io.stat"), device: "8:5"}
	require.NoError(t, os.WriteFile(p.ioFile, []byte("8:0 rbytes=1 wbytes=99999\n8:5 rbytes=193 wbytes=4242\n"), 0600))
	n, ok := p.deviceWritten()
	require.True(t, ok)
	require.EqualValues(t, 4242, n)
}

func TestRedisPersistenceLiveManagement(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
	ctx := context.Background()
	t.Setenv("CODEX_REDIS_MANAGED", "")
	p := NewRedisPersistence(tc)
	t.Cleanup(func() { p.Close() })
	orig, err := p.Runtime(ctx)
	require.NoError(t, err)
	require.Error(t, p.Apply(ctx, map[string]string{"save": ""}))
	t.Setenv("CODEX_REDIS_MANAGED", "1")
	managed := NewRedisPersistence(tc)
	t.Cleanup(func() { managed.Close() })
	require.Equal(t, p.Target, managed.Target)
	onlySave := map[string]string{"save": "3600 1 300 100"}
	t.Cleanup(func() { require.NoError(t, managed.Apply(ctx, map[string]string{"save": orig["save"]})) })
	require.NoError(t, managed.Apply(ctx, onlySave))
	current, err := p.Runtime(ctx)
	require.NoError(t, err)
	require.Equal(t, onlySave["save"], current["save"])
	for k, v := range orig {
		if k != "save" {
			require.Equal(t, v, current[k])
		}
	}
	require.Error(t, managed.Persist(ctx))
	require.True(t, p.Sample(ctx, nil).Available)
}
