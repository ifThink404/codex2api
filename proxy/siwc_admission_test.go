package proxy

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCAdmissionWaitDoesNotOccupyChildSlot(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	first, err := e.execute(ctx, a, []byte(siwcTestBody("", "first")), "", "owner", "same")
	require.NoError(t, err)
	defer first.Body.Close()
	waitCtx, stopWait := context.WithCancel(ctx)
	result := make(chan error, 1)
	go func() {
		r, err := e.execute(waitCtx, a, []byte(siwcTestBody("", "second")), "", "owner", "same")
		if r != nil {
			r.Body.Close()
		}
		result <- err
	}()
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, entry := range e.admissions {
			if entry.users == 2 {
				return true
			}
		}
		return false
	}, time.Second, time.Millisecond)
	rows, waiting := a.SIWCAgentSnapshots()
	active := 0
	for _, row := range rows {
		active += row.Inflight
	}
	require.Equal(t, 1, active, "same-conversation waiter must not consume a child slot")
	require.Zero(t, waiting, "wait must occur before agent acquisition")
	// Another conversation can still execute while the first is blocked writing.
	other, err := e.execute(ctx, a, []byte(siwcTestBody("", "other")), "", "owner", "different")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, other.Body)
	require.NoError(t, err)
	other.Body.Close()
	stopWait()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-ctx.Done():
		t.Fatal("canceled admission did not release")
	}
	_, err = io.Copy(io.Discard, first.Body)
	require.NoError(t, err)
	first.Body.Close()
	require.Eventually(t, func() bool { e.mu.Lock(); defer e.mu.Unlock(); return len(e.admissions) == 0 }, time.Second, time.Millisecond)
}

func TestSIWCAdmissionTimeoutAndShutdownReleaseWaiters(t *testing.T) {
	smallSIWCTransportSettings(t)
	for _, shutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "timeout", true: "shutdown"}[shutdown], func(t *testing.T) {
			e, a, _, _ := siwcMultiRuntime(t)
			_, release, err := e.acquireAdmission(t.Context(), a, "owner", "session", []byte(siwcTestBody("", "one")))
			require.NoError(t, err)
			defer release()
			result := make(chan error, 1)
			go func() {
				_, finish, err := e.acquireAdmission(t.Context(), a, "owner", "session", []byte(siwcTestBody("", "two")))
				finish()
				result <- err
			}()
			require.Eventually(t, func() bool {
				e.mu.Lock()
				defer e.mu.Unlock()
				for _, g := range e.admissions {
					if g.users == 2 {
						return true
					}
				}
				return false
			}, time.Second, time.Millisecond)
			if shutdown {
				e.close()
			}
			select {
			case err := <-result:
				if shutdown {
					require.ErrorContains(t, err, "closed")
				} else {
					require.True(t, isSIWCSessionBusy(err))
				}
			case <-time.After(2 * time.Second):
				t.Fatal("admission stuck")
			}
			release()
			e.mu.Lock()
			require.Empty(t, e.admissions)
			e.mu.Unlock()
		})
	}
}

func TestSIWCHeartbeatCannotExtendDataDeadline(t *testing.T) {
	r := &siwcSocketReader{activity: &siwcSocketActivity{}}
	start := time.Unix(10, 0)
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	remaining := func(ms int) (time.Duration, error) {
		return r.remainingReadTime(start, at(ms), 100*time.Millisecond, 180*time.Millisecond)
	}
	r.activity.lastPingSent.Store(at(90).UnixMilli())
	_, err := remaining(100)
	var idle siwcUpstreamIdleError
	require.ErrorAs(t, err, &idle)
	r.activity.lastPing.Store(at(90).UnixMilli())
	wait, err := remaining(100)
	require.NoError(t, err)
	require.Equal(t, 80*time.Millisecond, wait)
	r.activity.lastPong.Store(at(170).UnixMilli())
	_, err = remaining(180)
	var timeout siwcUpstreamDataTimeoutError
	require.ErrorAs(t, err, &timeout)
}
