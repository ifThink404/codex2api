package proxy

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPassiveContextTokensBoundExpiryAndRecentUse(t *testing.T) {
	var c passiveContextTokenCache
	now := time.Now()
	c.put("recent", now)
	for i := 0; i < passiveContextTokenLimit-1; i++ {
		c.put(fmt.Sprint(i), now)
	}
	require.True(t, c.has("recent", now.Add(time.Minute)))
	c.put("new", now.Add(time.Minute))
	require.Len(t, c.entries, passiveContextTokenLimit)
	require.False(t, c.has("0", now.Add(time.Minute)))
	require.True(t, c.has("recent", now.Add(time.Minute)))
	require.False(t, c.has("new", now.Add(time.Minute+passiveContextTokenTTL)))
}

func BenchmarkPassiveContextTokensHit(b *testing.B) {
	var c passiveContextTokenCache
	key := sessionContextTokenKey("scope", "encrypted_content", "opaque-cipher")
	c.put(key, time.Now())
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			c.has(key, time.Now())
		}
	})
}
