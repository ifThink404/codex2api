package proxy

import (
	"context"
	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCodexAccessDeniedRefreshHTTPAndWSHandshake(t *testing.T) {
	previous := CurrentRuntimeSettings()
	defer ApplyRuntimeSettings(previous)
	settings := previous
	settings.UnknownAccountErrorProtectionDisabled = false
	ApplyRuntimeSettings(settings)
	for _, mode := range []string{"http", "ws", "protected_handler"} {
		t.Run(mode, func(t *testing.T) {
			e, a, _, db := siwcMultiRuntime(t)
			require.NoError(t, db.UpdateCredentials(t.Context(), a.ID(), map[string]interface{}{"access_token": "parent-at", "refresh_token": "parent-rt", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}))
			require.NoError(t, e.store.LoadAccountByID(t.Context(), a.ID()))
			a = e.store.FindByID(a.ID())
			// LoadAccountByID is an add-if-missing operation, not a credential reload.
			a.AccessToken, a.RefreshToken = "parent-at", "parent-rt"
			var refreshes atomic.Int32
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				refreshes.Add(1)
				require.NoError(t, r.ParseForm())
				require.Equal(t, "parent-rt", r.Form.Get("refresh_token"))
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"parent-refreshed","refresh_token":"parent-rotated","expires_in":3600}`)
			}))
			defer provider.Close()
			old := auth.ResinRequestDecorator
			auth.ResinRequestDecorator = func(string, string) string { return provider.URL }
			defer func() { auth.ResinRequestDecorator = old }()
			body := []byte(`{"detail":{"error_code":"access_denied"}}`)
			if mode == "protected_handler" {
				h := &Handler{store: e.store}
				h.applyCooldownForModel(a, 403, body, nil, "gpt-6-astra")
			} else {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(403)
					_, _ = w.Write(body)
				}))
				defer server.Close()
				e.endpoint = server.URL
				a.SIWCTransport = mode
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				resp, err := e.execute(ctx, a, []byte(`{"model":"gpt-6-astra","input":[{"role":"user","content":"hello"}]}`), "", "owner", "session")
				if resp != nil {
					defer resp.Body.Close()
					require.Equal(t, 403, resp.StatusCode)
					raw, err := io.ReadAll(resp.Body)
					require.NoError(t, err)
					require.JSONEq(t, string(body), string(raw))
				} else {
					status, raw, ok := continuousRetryHTTPErrorDetails(err)
					require.True(t, ok)
					require.Equal(t, 403, status)
					require.JSONEq(t, string(body), string(raw))
				}
			}
			require.Eventually(t, func() bool {
				row, err := db.GetAccountByID(t.Context(), a.ID())
				return err == nil && row.GetCredential("access_token") == "parent-refreshed"
			}, 5*time.Second, 10*time.Millisecond)
			e.observeAgentFailure(t.Context(), a, "", 403, body)
			require.EqualValues(t, 1, refreshes.Load())
		})
	}
}
