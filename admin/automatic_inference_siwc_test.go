package admin

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestAutomaticSIWCResetStaysOnSIWCAndNeverFallsBack(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	a := h.store.FindByID(id)
	calls := 0
	failure := errors.New("simulated SIWC transport failure")
	h.executeUsageProbe = func(ctx context.Context, got *auth.Account, body []byte, _, _, _ string, _ *proxy.DeviceProfileConfig, _ http.Header, _ ...bool) (*http.Response, error) {
		calls++
		require.Same(t, a, got)
		require.True(t, proxy.RequestUsesSIWC(ctx, got, "gpt-6-astra"))
		require.Contains(t, string(body), `"model":"gpt-6-astra"`)
		if calls == 2 {
			return nil, failure
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"))}, nil
	}
	require.NoError(t, h.syncSingleAccountPlanOnReset(t.Context(), a), "SIWC-only account needs no native AT for a reset probe")
	require.ErrorIs(t, h.syncSingleAccountPlanOnReset(t.Context(), a), failure)
	require.Equal(t, 2, calls, "failed SIWC maintenance must not retry using a native executor")
	h.store.ApplyAccountEnabled(id, false)
	require.ErrorIs(t, h.probeUsageViaResponses(t.Context(), a), errAutomaticInferenceDisabled)
	require.Equal(t, 2, calls)
}

func TestAutomaticSIWCQuotaAndImportNeverRunInference(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	a := h.store.FindByID(id)
	h.executeUsageProbe = func(context.Context, *auth.Account, []byte, string, string, string, *proxy.DeviceProfileConfig, http.Header, ...bool) (*http.Response, error) {
		t.Fatal("SIWC quota sampling must not send model traffic")
		return nil, nil
	}
	require.ErrorIs(t, h.ProbeUsageSnapshot(t.Context(), a), errSIWCMissingCodexOAuth)
	h.probeImportedAccountUsage(t.Context(), id, "import")
}
