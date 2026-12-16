package admin

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDisplaySnapshotCoalescesSlowRefreshAfterReaderLeaves(t *testing.T) {
	var s displaySnapshot[int]
	p := displayPolicy{fresh: time.Minute, maxAge: 2 * time.Minute, wait: 20 * time.Millisecond, timeout: 3 * time.Second, retry: time.Second}
	var n atomic.Int64
	release := make(chan struct{})
	load := func(ctx context.Context) (int, error) {
		n.Add(1)
		select {
		case <-release:
			return 42, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			v, state := s.read(t.Context(), "a", p, load)
			if state != displayRefreshing || !v.at.IsZero() {
				t.Errorf("unexpected cold read: %v %s", v, state)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, n.Load())
	close(release)
	p.wait = time.Second
	v, state := s.read(t.Context(), "a", p, load)
	require.Empty(t, state)
	require.Equal(t, 42, v.data)
	for range 20 {
		got, state := s.read(t.Context(), "a", p, load)
		require.Empty(t, state)
		require.Equal(t, v, got)
	}
	require.EqualValues(t, 1, n.Load())
}

func TestDisplaySnapshotNeverPublishesPreviousEpoch(t *testing.T) {
	var s displaySnapshot[int]
	p := displayPolicy{fresh: time.Second, maxAge: time.Minute, wait: time.Second, timeout: 3 * time.Second}
	started, late, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		old, state := s.read(t.Context(), "pre", p, func(ctx context.Context) (int, error) {
			close(started)
			<-ctx.Done()
			<-late
			return 101, nil
		})
		if state != displayUnavailable || !old.at.IsZero() {
			t.Errorf("old epoch got %v / %q", old, state)
		}
	}()
	<-started
	load := func(ctx context.Context) (int, error) { return 202, nil }
	v, state := s.read(t.Context(), "post", p, load)
	close(late)
	<-finished
	require.Empty(t, state)
	require.Equal(t, 202, v.data)
	got, state := s.read(t.Context(), "post", p, load)
	require.Equal(t, v, got)
	require.Empty(t, state)
}

func TestDisplaySnapshotAgeFailureAndCancellation(t *testing.T) {
	var s displaySnapshot[int]
	p := displayPolicy{fresh: time.Second, maxAge: time.Minute, wait: time.Second, timeout: 2 * time.Second, retry: time.Minute}
	var calls atomic.Int64
	fail := func(context.Context) (int, error) { calls.Add(1); return 0, errors.New("synthetic unavailable") }
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, state := s.read(canceled, "old", p, fail)
	require.Equal(t, displayUnavailable, state)
	require.Zero(t, calls.Load())
	for range 15 {
		v, state := s.read(t.Context(), "a", p, fail)
		require.Zero(t, v)
		require.Equal(t, displayUnavailable, state)
	}
	require.EqualValues(t, 1, calls.Load())
	at := time.Now().Add(-40 * time.Second)
	last, state := s.readAt(t.Context(), "b", p, func(context.Context) (displayValue[int], error) { return displayValue[int]{data: 5, at: at}, nil })
	require.Equal(t, displayStale, state)
	require.Equal(t, at, last.at)
	v, state := s.read(t.Context(), "b", p, fail)
	require.Equal(t, displayStale, state)
	require.Equal(t, last, v)
	require.Eventually(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.running == nil }, time.Second, time.Millisecond)
	s.mu.Lock()
	s.last.at = time.Now().Add(-2 * time.Minute)
	s.mu.Unlock()
	v, state = s.read(t.Context(), "b", p, fail)
	require.Zero(t, v)
	require.Equal(t, displayUnavailable, state)
	require.EqualValues(t, 2, calls.Load())
	p.timeout = 5 * time.Millisecond
	v, state = s.read(t.Context(), "deadline", p, func(ctx context.Context) (int, error) { <-ctx.Done(); return 7, nil })
	require.Zero(t, v)
	require.Equal(t, displayUnavailable, state)
}

func TestDisplaySnapshotBacksOffAfterSlowSuccess(t *testing.T) {
	var cache displaySnapshot[int]
	policy := displayPolicy{fresh: time.Second, maxAge: time.Minute, wait: 2 * time.Second, timeout: 3 * time.Second, retry: 2 * time.Second}
	var calls atomic.Int32
	load := func(context.Context) (int, error) {
		calls.Add(1)
		time.Sleep(policy.fresh + 20*time.Millisecond)
		return 8, nil
	}
	v, state := cache.read(t.Context(), "current", policy, load)
	require.Equal(t, displayStale, state)
	require.Equal(t, 8, v.data)
	for range 50 {
		last, status := cache.read(t.Context(), "current", policy, load)
		require.Equal(t, displayStale, status)
		require.Equal(t, v, last)
	}
	cache.mu.Lock()
	active := cache.running != nil
	cache.mu.Unlock()
	require.False(t, active)
	require.Equal(t, int32(1), calls.Load())
}
