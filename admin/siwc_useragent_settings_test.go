package admin

import (
	"context"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCUserAgentSettingsPersistReloadAndClear(t *testing.T) {
	h, db, _ := newImagesSettingsHandler(t)
	for _, tc := range []struct {
		patch map[string]any
		want  string
	}{
		{map[string]any{"codex_user_agent_config": `{"siwc_user_agent":"  OpenAI/JS test  ","raw_user_agent":"Native/1","bps_word_user_agent":"Word/1"}`}, "OpenAI/JS test"},
		{map[string]any{"site_name": "SIWC UA test"}, "OpenAI/JS test"},
		{map[string]any{"codex_user_agent_config": `{"siwc_user_agent":"","raw_user_agent":"Native/1","bps_word_user_agent":"Word/1"}`}, ""},
	} {
		resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, tc.patch)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		saved, err := db.GetSystemSettings(context.Background())
		require.NoError(t, err)
		require.Equal(t, tc.want, gjson.Get(saved.CodexUserAgentConfig, "siwc_user_agent").String())
		require.Equal(t, "Native/1", gjson.Get(saved.CodexUserAgentConfig, "raw_user_agent").String())
		require.Equal(t, "Word/1", gjson.Get(saved.CodexUserAgentConfig, "bps_word_user_agent").String())
		require.Equal(t, saved.CodexUserAgentConfig, proxy.CurrentRuntimeSettings().CodexUserAgentConfig)
		proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
		proxy.ApplyRuntimeSettingsFromSystem(saved)
		get := invokeResponseCacheSettingsAdmin(t, h, http.MethodGet, nil)
		require.Equal(t, http.StatusOK, get.Code)
		require.Equal(t, saved.CodexUserAgentConfig, decodeResponseCacheSettingsResponse(t, get).CodexUserAgentConfig)
	}
	before := proxy.CurrentRuntimeSettings().CodexUserAgentConfig
	resp := invokeResponseCacheSettingsAdmin(t, h, http.MethodPut, map[string]any{"codex_user_agent_config": `{"siwc_user_agent":"bad\r\nInjected: yes"}`})
	require.Equal(t, http.StatusBadRequest, resp.Code)
	require.Equal(t, before, proxy.CurrentRuntimeSettings().CodexUserAgentConfig)
	saved, err := db.GetSystemSettings(context.Background())
	require.NoError(t, err)
	require.Equal(t, before, saved.CodexUserAgentConfig)
}
