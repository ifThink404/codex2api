package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func siwcQueueTraceContext(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, upstreamTraceContextKey{}, &upstreamTraceAudit{requestID: id})
}

func TestSIWCQueueTimeoutIdentifiesHolderWithoutLeakingRequest(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, mock := siwcTestRuntime(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	holderID, waitingID := NewUpstreamSessionUUID(), NewUpstreamSessionUUID()
	holderCtx := siwcQueueTraceContext(ctx, holderID)
	waitingCtx := siwcQueueTraceContext(ctx, waitingID)
	first, err := e.execute(holderCtx, a, []byte(siwcTestBody("", "PRIVATE_PROMPT")), "", "PRIVATE_OWNER", "PRIVATE_SESSION")
	require.NoError(t, err)
	defer first.Body.Close()
	_, err = e.execute(waitingCtx, a, []byte(siwcTestBody("", "second")), "", "PRIVATE_OWNER", "PRIVATE_SESSION")
	require.True(t, isSIWCSessionBusy(err))
	diag := snapshotUpstreamTrace(waitingCtx).Transport.SIWC.ConnectionQueue
	require.NotNil(t, diag)
	require.Equal(t, "timeout", diag.Result)
	require.EqualValues(t, 1000, diag.TimeoutMS)
	require.GreaterOrEqual(t, diag.WaitMS, int64(990))
	require.Equal(t, 2, diag.ActiveRequests)
	require.Equal(t, 1, diag.WaitingRequests)
	require.Equal(t, a.ID(), diag.AccountID)
	require.NotNil(t, diag.InitialHolder)
	require.NotNil(t, diag.Holder)
	require.Equal(t, holderID, diag.InitialHolder.RequestID)
	require.Equal(t, holderID, diag.Holder.RequestID)
	require.NotEqual(t, waitingID, diag.Holder.RequestID)
	require.GreaterOrEqual(t, diag.Holder.HeldMS, diag.WaitMS)
	require.Equal(t, "downstream_write", diag.Holder.Phase)
	require.True(t, diag.Holder.PayloadWritten)
	require.NotEmpty(t, diag.Holder.ConnectionID)
	require.NotNil(t, diag.Holder.Activity.LastDataAgoMS)
	encoded, err := json.Marshal(diag)
	require.NoError(t, err)
	for _, secret := range []string{"PRIVATE_PROMPT", "PRIVATE_OWNER", "PRIVATE_SESSION", "mock-token"} {
		require.NotContains(t, string(encoded), secret)
	}
	require.Len(t, mock.snapshot(), 1, "diagnostics must not replay or send a probe")
	_, err = io.Copy(io.Discard, first.Body)
	require.NoError(t, err)
	require.NoError(t, first.Body.Close())
	require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
	// Published diagnostics must remain intact after release and a later turn.
	nextCtx := siwcQueueTraceContext(ctx, NewUpstreamSessionUUID())
	next, err := e.execute(nextCtx, a, []byte(siwcTestBody("", "next")), "", "PRIVATE_OWNER", "PRIVATE_SESSION")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, next.Body)
	require.NoError(t, err)
	_ = next.Body.Close()
	require.Equal(t, holderID, diag.Holder.RequestID)
	nextDiag := snapshotUpstreamTrace(nextCtx).Transport.SIWC.ConnectionQueue
	require.Equal(t, "acquired", nextDiag.Result)
	require.Nil(t, nextDiag.Holder)
	require.Zero(t, nextDiag.WaitingRequests)
}

func TestSIWCQueueCancellationRecordsAndReleasesWaiter(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	ctx := siwcQueueTraceContext(t.Context(), NewUpstreamSessionUUID())
	first, err := e.execute(ctx, a, []byte(siwcTestBody("", "first")), "", "owner", "session")
	require.NoError(t, err)
	defer first.Body.Close()
	waitCtx, cancel := context.WithCancel(siwcQueueTraceContext(t.Context(), NewUpstreamSessionUUID()))
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := e.execute(waitCtx, a, []byte(siwcTestBody("", "second")), "", "owner", "session")
		done <- err
	}()
	require.Eventually(t, func() bool { return e.performanceSnapshot().WaitingRequests == 1 }, time.Second, time.Millisecond)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("waiter did not cancel")
	}
	diag := snapshotUpstreamTrace(waitCtx).Transport.SIWC.ConnectionQueue
	require.Equal(t, "request_canceled", diag.Result)
	require.NotNil(t, diag.Holder)
	require.Equal(t, snapshotUpstreamTrace(ctx).RequestID, diag.Holder.RequestID)
	require.Zero(t, e.performanceSnapshot().WaitingRequests)
	require.Equal(t, 1, e.performanceSnapshot().ActiveLeases)
}

func TestSIWCQueueHolderSurvivesServiceErrorExport(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, _ := siwcTestRuntime(t)
	h := newServiceErrorTestHandler(t)
	holderID := NewUpstreamSessionUUID()
	ctx, cancel := context.WithTimeout(siwcQueueTraceContext(t.Context(), holderID), 5*time.Second)
	defer cancel()
	first, err := e.execute(ctx, a, []byte(siwcTestBody("", "private input")), "", "owner", "session")
	require.NoError(t, err)
	defer first.Body.Close()
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware())
	router.POST("/v1/responses", func(c *gin.Context) {
		_, err := e.execute(c.Request.Context(), a, []byte(siwcTestBody("", "second")), "", "owner", "session")
		ErrorToGinResponse(c, err)
	})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/responses", nil).WithContext(ctx))
	require.Equal(t, http.StatusConflict, w.Code)
	require.NotContains(t, w.Body.String(), holderID, "internal correlation must not leak into the client error")
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	row := page.Items[0]
	require.Equal(t, "session_connection_busy", row.Code)
	require.Equal(t, "timeout", gjson.GetBytes(row.UpstreamInfo, "siwc.connection_queue.result").String())
	require.Equal(t, holderID, gjson.GetBytes(row.UpstreamInfo, "siwc.connection_queue.holder.request_id").String())
	require.NotEqual(t, holderID, row.RequestID)
	require.Equal(t, "downstream_write", gjson.GetBytes(row.UpstreamInfo, "siwc.connection_queue.holder.phase").String())
	require.NotContains(t, string(row.UpstreamInfo), "private input")
}
