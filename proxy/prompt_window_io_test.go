package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/stretchr/testify/require"
)

type windowIOTestCache struct {
	cache.TokenCache
	entered, release chan struct{}
	once             sync.Once
	write            bool
	writes           atomic.Int64
	failFirst        bool
}

func (c *windowIOTestCache) wait(ctx context.Context, key string) error {
	if key != "slow" {
		return nil
	}
	c.once.Do(func() { close(c.entered) })
	select {
	case <-c.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *windowIOTestCache) GetRuntime(ctx context.Context, ns, key string) (json.RawMessage, bool, error) {
	if ns == cache.PromptSessionLimitRuntimeNamespace && !c.write {
		if err := c.wait(ctx, key); err != nil {
			return nil, false, err
		}
	}
	return c.TokenCache.GetRuntime(ctx, ns, key)
}

func (c *windowIOTestCache) SetRuntime(ctx context.Context, ns, key string, value json.RawMessage, ttl time.Duration) error {
	if ns == cache.PromptSessionLimitRuntimeNamespace && c.write {
		n := c.writes.Add(1)
		if err := c.wait(ctx, key); err != nil {
			return err
		}
		if c.failFirst && n == 1 {
			return errors.New("injected cache failure")
		}
	}
	return c.TokenCache.SetRuntime(ctx, ns, key, value, ttl)
}

func TestPromptWindowPersistCoalescesWithoutLosingUpdates(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("first_write_fails=", fail), func(t *testing.T) {
			backend := &windowIOTestCache{TokenCache: cache.NewMemory(1), entered: make(chan struct{}), release: make(chan struct{}), write: true, failFirst: fail}
			t.Cleanup(func() { _ = backend.Close() })
			now := time.Now()
			h := &Handler{cache: backend, promptSessionLimits: map[string]map[string]time.Time{"slow": {"initial": now.Add(time.Hour)}}}
			var once sync.Once
			unblock := func() { once.Do(func() { close(backend.release) }) }
			defer unblock()
			var wg sync.WaitGroup
			wg.Go(func() { h.persistPromptSessionLimits("slow", now) })
			<-backend.entered
			for i := range 20 {
				h.promptSessionLimitMu.Lock()
				h.promptSessionLimits["slow"][fmt.Sprint(i)] = now.Add(time.Hour)
				h.promptSessionLimitMu.Unlock()
				wg.Go(func() { h.persistPromptSessionLimits("slow", now) })
			}
			require.Eventually(t, func() bool {
				h.promptWindowIO.mu.Lock()
				defer h.promptWindowIO.mu.Unlock()
				return h.promptWindowIO.subjects["slow"].requested.Load() == 21
			}, 200*time.Millisecond, time.Millisecond)
			unblock()
			wg.Wait()
			raw, found, err := backend.GetRuntime(t.Context(), cache.PromptSessionLimitRuntimeNamespace, "slow")
			require.NoError(t, err)
			require.True(t, found)
			var state cache.PromptSessionLimitState
			require.NoError(t, json.Unmarshal(raw, &state))
			require.Len(t, state.Sessions, 21)
			require.EqualValues(t, 2, backend.writes.Load())
			h.promptWindowIO.mu.Lock()
			remaining := len(h.promptWindowIO.subjects)
			h.promptWindowIO.mu.Unlock()
			require.Zero(t, remaining, "completed subjects must not accumulate in the I/O lock registry")
		})
	}
}

func TestPromptWindowIOIsolatesSubjects(t *testing.T) {
	for _, write := range []bool{false, true} {
		t.Run(map[bool]string{false: "load", true: "persist"}[write], func(t *testing.T) {
			backend := &windowIOTestCache{TokenCache: cache.NewMemory(1), entered: make(chan struct{}), release: make(chan struct{}), write: write}
			t.Cleanup(func() { _ = backend.Close() })
			h := &Handler{cache: backend, promptSessionLimits: map[string]map[string]time.Time{"slow": {"root": time.Now().Add(time.Hour)}, "fast": {"root": time.Now().Add(time.Hour)}}}
			h.ensurePromptSessionLimitsLoaded("warm", time.Now())
			var once sync.Once
			unblock := func() { once.Do(func() { close(backend.release) }) }
			defer unblock()
			operation := func(subject string) {
				if write {
					h.persistPromptSessionLimits(subject, time.Now())
				} else {
					h.ensurePromptSessionLimitsLoaded(subject, time.Now())
				}
			}
			done := make(chan struct{})
			go func() { operation("slow"); close(done) }()
			<-backend.entered
			fast := make(chan struct{})
			go func() { operation("fast"); h.ensurePromptSessionLimitsLoaded("warm", time.Now()); close(fast) }()
			blocked := false
			select {
			case <-fast:
			case <-time.After(150 * time.Millisecond):
				blocked = true
			}
			unblock()
			<-done
			<-fast
			require.False(t, blocked, "another subject's cache operation must not hold up this subject")
		})
	}
}
