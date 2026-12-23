package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func selectedAdmissionContext(t *testing.T, e *siwcExecutor, root, leaf string) *gin.Context {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx := causalityContext(t, root, leaf)
	ctx.Value(siwcBindingKey{}).(*siwcRequestBinding).executor = e
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil).WithContext(ctx)
	c.Set(contextAPIKeyID, int64(101))
	return c
}

func TestSIWCSelectedAdmissionErrorAfterKeepalive(t *testing.T) {
	for _, protocol := range []continuousRetryHTTPProtocol{continuousRetryProtocolResponses, continuousRetryProtocolChat, continuousRetryProtocolAnthropic} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		c.Writer.Header().Set("Content-Type", "text/event-stream")
		_, err := c.Writer.WriteString(": keepalive\n\n")
		require.NoError(t, err)
		c.Writer.Flush()
		sendSIWCSelectedAdmissionError(c, siwcSessionBusyError(), protocol)
		require.Equal(t, 200, w.Code, "already committed HTTP status must remain unchanged")
		frames := 0
		for _, line := range strings.Split(w.Body.String(), "\n") {
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			frames++
			payload := strings.TrimPrefix(line, "data: ")
			require.True(t, gjson.Valid(payload))
			path := "error.code"
			if protocol == continuousRetryProtocolResponses {
				path = "response.error.code"
			}
			require.Equal(t, siwcSessionBusyCode, gjson.Get(payload, path).String())
		}
		require.Equal(t, 1, frames)
	}
}

func TestSIWCSelectedAdmissionWaitersFreeOuterSlotsAndKeepDiagnostics(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, _, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	e.store.SetSchedulerEngine("indexed")
	limit := int64(2)
	require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
	body := []byte(siwcTestBody("", "full history"))
	holderContext := selectedAdmissionContext(t, e, "root", "same")
	policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(t.Context(), "causality-owner", "root", "")
	first := e.store.NextExcludingWithDispatch(101, nil, nil, policy)
	require.Same(t, a, first)
	defer e.store.Release(first)
	finish, err := h.prepareSIWCSelectedAdmission(holderContext, first, body, "gpt-6-astra", 101, nil, nil, policy)
	require.NoError(t, err)
	defer finish()
	holder, err := e.execute(holderContext.Request.Context(), a, body, "", "causality-owner", "root")
	require.NoError(t, err)
	defer holder.Body.Close()
	const count = 12
	var wg sync.WaitGroup
	results := make(chan error, count)
	contexts := make([]*gin.Context, 0, count)
	for i := 0; i < count; i++ {
		selected := e.store.NextExcludingWithDispatch(101, nil, nil, policy)
		require.Same(t, a, selected, "waiting conversations must not fill the account")
		c := selectedAdmissionContext(t, e, "root", "same")
		contexts = append(contexts, c)
		wg.Add(1)
		go func() {
			defer wg.Done()
			finish, err := h.prepareSIWCSelectedAdmission(c, selected, body, "gpt-6-astra", 101, nil, nil, policy)
			finish()
			results <- err
		}()
		require.Eventually(t, func() bool { return a.GetActiveRequests() == 1 }, 300*time.Millisecond, time.Millisecond)
	}
	_, _, inflight, _ := causalityCounts(e, a)
	require.Equal(t, 1, inflight)
	require.EqualValues(t, 1, a.GetActiveRequests())
	// Spare capacity remains selectable despite 12 queued requests.
	other := e.store.NextExcludingWithDispatch(101, nil, nil, policy)
	require.Same(t, a, other)
	e.store.Release(other)
	wg.Wait()
	close(results)
	for err := range results {
		require.True(t, isSIWCSessionBusy(err), "%v", err)
	}
	for _, c := range contexts {
		d := snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC.ConnectionQueue
		require.NotNil(t, d)
		require.Equal(t, "conversation_admission", d.LookupSource)
		require.Equal(t, "timeout", d.Result)
		require.NotNil(t, d.Holder)
		require.Equal(t, snapshotUpstreamTrace(holderContext.Request.Context()).RequestID, d.Holder.RequestID)
	}
	require.EqualValues(t, 1, a.GetActiveRequests(), "timeout must not release the holder's outer slot")
	holder.Body.Close()
	causalityAssertEmpty(t, e, a)
}

func TestSIWCSelectedAdmissionResumeRechecksAndCountsOnce(t *testing.T) {
	for _, scenario := range []string{"resume", "disabled", "filter_changed", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			smallSIWCTransportSettings(t)
			e, a, _, db := siwcMultiRuntime(t)
			h := NewHandler(e.store, db, nil, nil)
			body := []byte(siwcTestBody("", "full history"))
			c := selectedAdmissionContext(t, e, "root", "same")
			ctx, cancel := context.WithCancel(c.Request.Context())
			defer cancel()
			c.Request = c.Request.WithContext(ctx)
			_, releaseHolder, err := e.acquireAdmission(t.Context(), a, "causality-owner", "same", body)
			require.NoError(t, err)
			defer releaseHolder()
			policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(ctx, "causality-owner", "root", "")
			selected := e.store.NextExcludingWithDispatch(101, nil, nil, policy)
			require.Same(t, a, selected)
			before := a.GetTotalRequests()
			type result struct {
				finish func()
				err    error
			}
			done := make(chan result, 1)
			go func() {
				finish, err := h.prepareSIWCSelectedAdmission(c, selected, body, "gpt-6-astra", 101, nil, func(*auth.Account) bool { return scenario != "filter_changed" }, policy)
				done <- result{finish, err}
			}()
			require.Eventually(t, func() bool { return a.GetActiveRequests() == 0 }, 500*time.Millisecond, time.Millisecond)
			if scenario == "disabled" {
				e.store.ApplyAccountEnabled(a.ID(), false)
			}
			if scenario == "canceled" {
				cancel()
			}
			releaseHolder()
			r := <-done
			defer r.finish()
			if scenario == "resume" {
				require.NoError(t, r.err)
				require.EqualValues(t, 1, a.GetActiveRequests())
				require.Equal(t, before, a.GetTotalRequests(), "resumption is not another dispatch")
				resp, err := e.execute(c.Request.Context(), a, body, "", "causality-owner", "root")
				causalityDrain(t, resp, err)
				e.store.Release(a)
			} else {
				require.Error(t, r.err)
				require.Zero(t, a.GetActiveRequests())
			}
			r.finish()
			causalityAssertEmpty(t, e, a)
		})
	}
}
