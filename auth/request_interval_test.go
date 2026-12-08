package auth

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func intervalTestSettings(t *testing.T, enabled bool, milliseconds int) {
	t.Helper()
	old := requestIntervalPolicyValue.Load()
	SetRequestIntervalSettings(enabled, milliseconds)
	t.Cleanup(func() {
		if old == nil {
			SetRequestIntervalSettings(false, 1000)
		} else {
			SetRequestIntervalSettings(old.duration > 0, int(old.duration/time.Millisecond))
		}
	})
}

func TestRequestIntervalDisabledAllocatesNothing(t *testing.T) {
	intervalTestSettings(t, false, 1000)
	var slot atomic.Pointer[requestIntervalGate]
	now := time.Now()
	require.Zero(t, testing.AllocsPerRun(1000, func() {
		requestIntervalReady(&slot, now)
		reserveRequestInterval(&slot, now)
	}))
	require.Nil(t, slot.Load())
}

func TestRequestIntervalHotUpdateAndNoAccumulatedCredit(t *testing.T) {
	intervalTestSettings(t, true, 1000)
	var slot atomic.Pointer[requestIntervalGate]
	now := time.Now()
	_, ok := reserveRequestInterval(&slot, now)
	require.True(t, ok)
	require.False(t, requestIntervalReady(&slot, now.Add(999*time.Millisecond)))
	require.True(t, requestIntervalReady(&slot, now.Add(time.Second)))
	SetRequestIntervalSettings(true, 2000)
	require.False(t, requestIntervalReady(&slot, now.Add(time.Second)))
	SetRequestIntervalSettings(true, 100)
	require.True(t, requestIntervalReady(&slot, now.Add(time.Second)))
	_, ok = reserveRequestInterval(&slot, now.Add(time.Hour))
	require.True(t, ok)
	_, ok = reserveRequestInterval(&slot, now.Add(time.Hour))
	require.False(t, ok, "idle time must not accumulate burst credits")
	SetRequestIntervalSettings(false, 1000)
	require.True(t, requestIntervalReady(&slot, now))
	SetRequestIntervalSettings(true, 1000)
	_, ok = reserveRequestInterval(&slot, now)
	require.True(t, ok, "re-enabling starts a fresh epoch")
}

func BenchmarkRequestIntervalAdmission(b *testing.B) {
	for _, enabled := range []bool{false, true} {
		name := "disabled"
		if enabled {
			name = "enabled"
		}
		b.Run(name, func(b *testing.B) {
			SetRequestIntervalSettings(enabled, 1000)
			defer SetRequestIntervalSettings(false, 1000)
			var slot atomic.Pointer[requestIntervalGate]
			now := time.Now()
			reserveRequestInterval(&slot, now)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				requestIntervalReady(&slot, now)
			}
		})
	}
}
