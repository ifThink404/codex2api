package cache

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// Count only the data-plane scripts, excluding the independent stats poller.
type sharedWriteProbe struct {
	probes, commits, payloadBytes atomic.Int64
}

func (p *sharedWriteProbe) DialHook(next redis.DialHook) redis.DialHook { return next }
func (p *sharedWriteProbe) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (p *sharedWriteProbe) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		if cmd.Name() == "evalsha" && len(args) > 3 {
			switch args[1] {
			case sharedContextProbe.Hash():
				p.probes.Add(1)
			case sharedContextCommit.Hash():
				p.commits.Add(1)
				if n, ok := args[2].(int); ok {
					for i := 3 + n + 4; i < len(args); i += 2 {
						if b, ok := args[i].([]byte); ok {
							p.payloadBytes.Add(int64(len(b)))
						}
					}
				}
			}
		}
		return next(ctx, cmd)
	}
}

func TestRedisSharedWarmWriteAndLostBlob(t *testing.T) {
	p := new(sharedWriteProbe)
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0, p)
	ctx := t.Context()
	_, err := sharedContextCommit.Load(ctx, tc.client).Result()
	require.NoError(t, err)
	_, err = sharedContextProbe.Load(ctx, tc.client).Result()
	require.NoError(t, err)
	items := sharedTestItems(96 << 10)
	prep := sharedTestPrepared("owner", items)
	store := func(key string) { require.NoError(t, tc.SetPreparedResponseContext(ctx, key, prep, time.Minute)) }
	store("owner|first")
	require.Positive(t, p.payloadBytes.Load())
	p.probes.Store(0)
	p.commits.Store(0)
	p.payloadBytes.Store(0)
	store("owner|second")
	require.Zero(t, p.probes.Load())
	require.EqualValues(t, 1, p.commits.Load())
	require.Zero(t, p.payloadBytes.Load())
	_, blocks, _, err := prepareSharedContext("owner|first", prep, 1<<20)
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	require.NoError(t, tc.client.Del(ctx, blocks[0].key).Err())
	p.commits.Store(0)
	store("owner|third")
	require.EqualValues(t, 2, p.commits.Load())
	require.EqualValues(t, len(items[0]), p.payloadBytes.Load())
	require.Equal(t, items, sharedRead(t, tc, "owner|third").Items)
	require.Equal(t, ResponseContextReadMiss, sharedRead(t, tc, "other|third").Status)
}

func TestRedisSharedFullBudgetRejectsBeforeBodyUpload(t *testing.T) {
	p := new(sharedWriteProbe)
	tc := sharedRedisTest(t, ResponseContextFormatShared, 90<<10, p)
	prep := sharedTestPrepared("owner", sharedTestItems(64<<10))
	require.NoError(t, tc.SetPreparedResponseContext(t.Context(), "owner|held", prep, time.Minute))
	used := sharedUsed(t, tc)
	full := []json.RawMessage{json.RawMessage(`{"text":"` + strings.Repeat("b", 64<<10) + `"}`)}
	p.probes.Store(0)
	p.commits.Store(0)
	p.payloadBytes.Store(0)
	require.ErrorIs(t, tc.SetPreparedResponseContext(t.Context(), "owner|new", sharedTestPrepared("owner", full), time.Minute), ErrResponseContextBudget)
	require.EqualValues(t, 1, p.commits.Load())
	require.Zero(t, p.payloadBytes.Load())
	require.Zero(t, p.probes.Load())
	require.Equal(t, used, sharedUsed(t, tc))
	require.Equal(t, ResponseContextReadFound, sharedRead(t, tc, "owner|held").Status)
	require.Equal(t, ResponseContextReadMiss, sharedRead(t, tc, "owner|new").Status)
}
