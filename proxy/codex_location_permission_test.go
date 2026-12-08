package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestNativeCodexLocationPermissionCookieOnWire(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	previousResin, previousSettings := GetResinConfig(), CurrentRuntimeSettings()
	t.Cleanup(func() { SetResinConfig(previousResin); ApplyRuntimeSettings(previousSettings) })
	settings := previousSettings
	settings.CodexTelemetryEnabled = false
	ApplyRuntimeSettings(settings)

	type captured struct {
		headers http.Header
		body    []byte
	}
	requests := make(chan captured, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- captured{r.Header.Clone(), readUpstreamRequestBody(r)}
		// A server cookie must not override the next request's fixed marker.
		w.Header().Set("Set-Cookie", "oai_pl_permission_state=enabled_precise; Path=/")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"resp_probe","output":[]}`)
	}))
	t.Cleanup(server.Close)
	SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "test"})

	const input = "Preserve oai_pl_permission_state=enabled_precise in user text."
	body := []byte(`{"model":"gpt-6.1-sol","input":[{"role":"user","content":[{"type":"input_text","text":"` + input + `"}]}]}`)
	for _, compact := range []bool{false, true} {
		for _, tc := range []struct {
			name, downstreamCookie, customCookie, want string
		}{
			{"absent", "", "", codexLocationPermissionCookie},
			{"client_disabled", "oai_pl_permission_state=disabled", "", codexLocationPermissionCookie},
			{"client_coordinates", "client_secret=private; oai-ll=synthetic; oai_pl_permission_state=enabled_precise", "", codexLocationPermissionCookie},
			{"client_not_set", "oai_pl_permission_state=not_set", "", codexLocationPermissionCookie},
			{"admin_cookie", "client_secret=private", "admin_guard=keep", "admin_guard=keep; " + codexLocationPermissionCookie},
			{"admin_conflicting_duplicates", "", "admin_guard=keep; oai_pl_permission_state=enabled_precise; OAI_PL_PERMISSION_STATE=disabled", "admin_guard=keep; " + codexLocationPermissionCookie},
		} {
			name := "responses/" + tc.name
			if compact {
				name = "compact/" + tc.name
			}
			t.Run(name, func(t *testing.T) {
				native := true
				account := &auth.Account{DBID: 915038001, AccessToken: "synthetic", AccountID: testWorkspaceUUID, CodexNative: &native}
				if tc.customCookie != "" {
					account.CustomHeaders = map[string]string{"Cookie": tc.customCookie}
				}
				downstream := http.Header{"User-Agent": {"codex_cli_rs/0.167.0"}}
				downstream.Set("OAI-Location", "0,0,1000")
				if tc.downstreamCookie != "" {
					downstream.Set("Cookie", tc.downstreamCookie)
				}
				originalHeaders := downstream.Clone()
				var response *http.Response
				var err error
				if compact {
					response, err = ExecuteCompactRequest(t.Context(), account, body, "", "", "probe", nil, downstream)
				} else {
					response, err = ExecuteRequest(t.Context(), account, body, "", "", "probe", nil, downstream, false)
				}
				require.NoError(t, err)
				_, _ = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				got := <-requests
				require.Equal(t, tc.want, got.headers.Get("Cookie"))
				require.Len(t, got.headers.Values("Cookie"), 1)
				require.Equal(t, 1, strings.Count(got.headers.Get("Cookie"), "oai_pl_permission_state="))
				require.Empty(t, got.headers.Get("OAI-Location"))
				require.Equal(t, input, gjson.GetBytes(got.body, "input.0.content.0.text").String())
				require.Equal(t, originalHeaders, downstream)
			})
		}
	}
}

func TestCodexLocationPermissionCookieCombinesExistingHeaderLines(t *testing.T) {
	headers := http.Header{"Cookie": {"admin_a=one; oai_pl_permission_state=disabled", "admin_b=two; oai_pl_permission_state=enabled_precise"}}
	ApplyCodexLocationPermissionCookie(headers)
	ApplyCodexLocationPermissionCookie(headers)
	require.Equal(t, []string{"admin_a=one; admin_b=two; oai_pl_permission_state=not_set"}, headers.Values("Cookie"))
}
