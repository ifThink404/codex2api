package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSIWCInputAudioPassthroughAndAliases(t *testing.T) {
	validParts := []string{
		`{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg=="}`,
		`{"type":"input_audio","audio_url":"data:audio/x-wav;base64,UklGRg=="}`,
		`{"type":"input_audio","audio_url":"data:audio/mpeg;base64,SUQzAw=="}`,
		`{"type":"input_audio","audio_url":"data:audio/mp3;base64,SUQzAw=="}`,
		`{"type":"input_audio","audio_url":"data:audio/mp4;base64,AAAAIGZ0eXA="}`,
		`{"type":"input_audio","audio_url":"data:audio/m4a;base64,AAAAIGZ0eXA="}`,
		`{"type":"input_audio","audio_url":"data:audio/webm;base64,GkXfow=="}`,
		`{"type":"input_audio","audio_url":"data:audio/ogg;base64,T2dnUw=="}`,
		`{"type":"input_audio","audio_url":"data:audio/pcm;base64,AAAA","format":{"type":"audio/pcm","sample_rate":16000}}`,
		`{"type":"input_audio","audio_url":"https://cdn.example.com/audio/sample.wav"}`,
	}
	for _, model := range []string{"gpt-6.3-astra", "gpt-6.3-astra-high"} {
		for _, ws := range []bool{false, true} {
			for _, part := range validParts {
				body := []byte(fmt.Sprintf(`{"model":%q,"input":[{"role":"user","content":[{"type":"input_text","text":"listen"},%s]}]}`, model, part))
				out, _, err := prepareSIWCRequest(body, ws)
				require.NoError(t, err, "model=%s ws=%t part=%s", model, ws, part)
				require.Equal(t, part, gjson.GetBytes(out, "input.0.content.1").Raw, "canonical part must stay byte-exact")
			}
		}
	}

	topLevel := []byte(`{"model":"gpt-6.3-astra","input":[{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg=="},{"type":"input_text","text":"describe"}]}`)
	out, _, err := prepareSIWCRequest(topLevel, false)
	require.NoError(t, err)
	require.Equal(t, `{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg=="}`, gjson.GetBytes(out, "input.0").Raw)

	alias := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"audio","audio_url":{"url":"data:audio/wav;base64,UklGRg=="}}]}]}`)
	out, _, err = prepareSIWCRequest(alias, false)
	require.NoError(t, err)
	require.Equal(t, "input_audio", gjson.GetBytes(out, "input.0.content.0.type").String())
	require.Equal(t, "data:audio/wav;base64,UklGRg==", gjson.GetBytes(out, "input.0.content.0.audio_url").String())
}

func TestSIWCInputAudioRejectsInvalidMediaAndUnsupportedModels(t *testing.T) {
	cases := []struct {
		name    string
		model   string
		input   string
		wantMsg string
	}{
		{"video-part", "gpt-6.2-astra", `[{"role":"user","content":[{"type":"input_video","video_url":"https://example.com/a.mp4"}]}]`, "gpt-6.3-astra"},
		{"video-alias", "gpt-6.2-astra", `[{"role":"user","content":[{"type":"video","video_url":"https://example.com/a.mp4"}]}]`, "gpt-6.3-astra"},
		{"video-top-level", "gpt-6.2-astra", `[{"type":"input_video","video_url":"https://example.com/a.mp4"}]`, "gpt-6.3-astra"},
		{"empty-audio", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio"}]}]`, "audio_url"},
		{"empty-url", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","audio_url":""}]}]`, "audio_url"},
		{"file-id-only", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","file_id":"file-abc"}]}]`, "不支持 file_id"},
		{"legacy-data-only", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","data":"test"}]}]`, "audio_url"},
		{"bad-base64", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,!!!"}]}]`, "base64"},
		{"empty-base64", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,"}]}]`, "base64"},
		{"missing-base64-marker", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav,UklGRg=="}]}]`, "base64"},
		{"bad-mime", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","audio_url":"data:text/plain;base64,QQ=="}]}]`, "媒体类型"},
		{"http-url", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","audio_url":"http://example.com/a.wav"}]}]`, "https://"},
		{"pcm-missing-rate", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/pcm;base64,AAAA"}]}]`, "sample_rate"},
		{"pcm-bad-rate", "gpt-6.3-astra", `[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/pcm;base64,AAAA","format":{"type":"audio/pcm","sample_rate":1000}}]}]`, "sample_rate"},
		{"unsupported-model-62", "gpt-6.2-astra", `[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg=="}]}]`, "gpt-6.3-astra"},
		{"unsupported-model-61", "gpt-6.1-sol", `[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg=="}]}]`, "gpt-6.3-astra"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, ws := range []bool{false, true} {
				body := []byte(fmt.Sprintf(`{"model":%q,"input":%s}`, tc.model, tc.input))
				_, _, err := prepareSIWCRequest(body, ws)
				require.Error(t, err, "ws=%t", ws)
				require.Contains(t, err.Error(), tc.wantMsg)
				var apiErr *Error
				require.ErrorAs(t, err, &apiErr)
				require.Equal(t, http.StatusBadRequest, apiErr.HTTPStatus)
			}
		})
	}

	toolOutput := []byte(`{"model":"gpt-6.2-astra","input":[{"type":"function_call_output","call_id":"c1","output":"{\"type\":\"input_audio\",\"data\":\"opaque-business\"}"}]}`)
	out, _, err := prepareSIWCRequest(toolOutput, false)
	require.NoError(t, err)
	require.Contains(t, gjson.GetBytes(out, "input.0.output").String(), "opaque-business")
}

func TestChatAudioTranslationFormatsAndErrors(t *testing.T) {
	wavPayload := "UklGRg=="
	mp3Payload := "SUQzAw=="
	cases := []struct {
		part        string
		wantURL     string
		wantPCMRate int64
	}{
		{fmt.Sprintf(`{"type":"input_audio","input_audio":{"data":%q,"format":"wav"}}`, wavPayload), "data:audio/wav;base64," + wavPayload, 0},
		{fmt.Sprintf(`{"type":"input_audio","input_audio":{"data":%q,"format":"mp3"}}`, mp3Payload), "data:audio/mpeg;base64," + mp3Payload, 0},
		{fmt.Sprintf(`{"type":"input_audio","input_audio":{"data":%q,"format":"m4a"}}`, wavPayload), "data:audio/mp4;base64," + wavPayload, 0},
		{fmt.Sprintf(`{"type":"input_audio","input_audio":{"data":%q,"format":"audio/webm"}}`, wavPayload), "data:audio/webm;base64," + wavPayload, 0},
		{fmt.Sprintf(`{"type":"input_audio","input_audio":{"data":%q,"format":"oga"}}`, wavPayload), "data:audio/ogg;base64," + wavPayload, 0},
		{fmt.Sprintf(`{"type":"input_audio","input_audio":{"data":%q,"format":"pcm","sample_rate":16000}}`, wavPayload), "data:audio/pcm;base64," + wavPayload, 16000},
		{`{"type":"input_audio","input_audio":{"data":"data:audio/wav;base64,UklGRg==","format":"wav"}}`, "data:audio/wav;base64,UklGRg==", 0},
		{`{"type":"input_audio","audio_url":"data:audio/mpeg;base64,SUQzAw=="}`, "data:audio/mpeg;base64,SUQzAw==", 0},
		{`{"type":"input_audio","audio_url":{"url":"https://cdn.example.com/a.mp3"}}`, "https://cdn.example.com/a.mp3", 0},
	}
	for _, tc := range cases {
		raw := fmt.Sprintf(`{"model":"gpt-6.3-astra","messages":[{"role":"user","content":[{"type":"text","text":"listen"},%s]}]}`, tc.part)
		got, err := TranslateRequest([]byte(raw))
		require.NoError(t, err, tc.part)
		require.Equal(t, "input_audio", gjson.GetBytes(got, "input.0.content.1.type").String())
		require.Equal(t, tc.wantURL, gjson.GetBytes(got, "input.0.content.1.audio_url").String())
		if tc.wantPCMRate > 0 {
			require.Equal(t, tc.wantPCMRate, gjson.GetBytes(got, "input.0.content.1.format.sample_rate").Int())
		}
	}

	badParts := []string{
		`{"type":"input_audio"}`,
		`{"type":"input_audio","input_audio":{"data":"","format":"wav"}}`,
		`{"type":"input_audio","input_audio":{"data":"UklGRg==","format":"unknown"}}`,
		`{"type":"input_audio","input_audio":{"data":"!!!","format":"wav"}}`,
		`{"type":"input_audio","input_audio":{"data":"AAAA","format":"pcm"}}`,
		`{"type":"input_audio","audio_url":""}`,
	}
	for _, part := range badParts {
		raw := fmt.Sprintf(`{"model":"gpt-6.3-astra","messages":[{"role":"user","content":[{"type":"text","text":"listen"},%s]}]}`, part)
		_, err := TranslateRequest([]byte(raw))
		require.Error(t, err, "must not silently drop invalid audio part: %s", part)
	}
}

func TestAudioEndToEndResponsesAndChatStreamAndNonStream(t *testing.T) {
	const wavB64 = "UklGRkQAAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAACAAATEk5GTw=="
	const mp3B64 = "SUQzBAAAAAAAI1RTU0UAAAAPAAADTGF2ZjU4Ljc2LjEwMAAAAAAAAAAAAAAA"
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
		for _, stream := range []bool{false, true} {
			for _, format := range []string{"wav", "mp3"} {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", endpoint, stream, format), func(t *testing.T) {
					h, _, account, mock := siwcTestHandler(t)
					registerMediaModels(t, h)
					account.Models = []string{"gpt-6.3-astra", "gpt-6.2-astra"}
					mock.transformEvent = func(event []byte) []byte {
						if gjson.GetBytes(event, "type").String() == "response.output_text.delta" {
							event, _ = sjson.SetBytes(event, "delta", "3 short low tones and 1 long high tone")
						}
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							event, _ = sjson.SetBytes(event, "response.usage.input_tokens_details.audio_tokens", 72)
							event, _ = sjson.SetBytes(event, "response.usage.input_tokens", 120)
							event, _ = sjson.SetBytes(event, "response.usage.output_tokens", 9)
							event, _ = sjson.SetBytes(event, "response.output.0.content.0.text", "3 short low tones and 1 long high tone")
						}
						return event
					}

					data := wavB64
					wantMIME := "audio/wav"
					if format == "mp3" {
						data = mp3B64
						wantMIME = "audio/mpeg"
					}
					wantURL := "data:" + wantMIME + ";base64," + data
					var body string
					if endpoint == "/v1/responses" {
						body = fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":%t,"input":[{"role":"user","content":[{"type":"input_text","text":"听音频"},{"type":"input_audio","audio_url":%q}]}]}`, stream, wantURL)
					} else {
						body = fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":%t,"messages":[{"role":"user","content":[{"type":"text","text":"听音频"},{"type":"input_audio","input_audio":{"data":%q,"format":%q}}]}]}`, stream, data, format)
					}

					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					if endpoint == "/v1/responses" {
						h.Responses(c)
					} else {
						h.ChatCompletions(c)
					}
					require.Equal(t, http.StatusOK, w.Code, w.Body.String())

					requests := mock.snapshot()
					require.Len(t, requests, 1)
					require.Equal(t, "input_audio", gjson.GetBytes(requests[0].Body, "input.0.content.1.type").String())
					require.Equal(t, wantURL, gjson.GetBytes(requests[0].Body, "input.0.content.1.audio_url").String())
					require.Contains(t, w.Body.String(), "3 short low tones and 1 long high tone")

					respBody := w.Body.String()
					require.Contains(t, respBody, `"audio_tokens":72`)
					if endpoint == "/v1/chat/completions" {
						require.Contains(t, respBody, `"prompt_tokens_details":{`)
					}

					require.Eventually(t, func() bool {
						h.db.FlushUsageLogs()
						rows, err := h.db.ListRecentUsageLogs(t.Context(), 5)
						return err == nil && len(rows) == 1 && rows[0].InputTokens == 120 && rows[0].OutputTokens == 9
					}, 3*time.Second, 10*time.Millisecond)
				})
			}
		}
	}
}

func TestAudioPublicErrorResponsesAndModelMetadata(t *testing.T) {
	h, _, account, mock := siwcTestHandler(t)
	registerMediaModels(t, h)
	account.Models = []string{"gpt-6.3-astra", "gpt-6.2-astra"}

	invoke := func(endpoint, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
		if endpoint == "/v1/responses" {
			h.Responses(c)
		} else {
			h.ChatCompletions(c)
		}
		return w
	}

	w := invoke("/v1/chat/completions", `{"model":"gpt-6.3-astra","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"","format":"wav"}}]}]}`)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "input_audio")

	w = invoke("/v1/responses", `{"model":"gpt-6.2-astra","input":[{"role":"user","content":[{"type":"input_video","video_url":"https://example.com/v.mp4"}]}]}`)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "gpt-6.3-astra")

	w = invoke("/v1/responses", `{"model":"gpt-6.2-astra","input":[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg=="}]}]}`)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "gpt-6.3-astra")
	require.Empty(t, mock.snapshot())

	wModels := httptest.NewRecorder()
	cModels, _ := gin.CreateTestContext(wModels)
	cModels.Request = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	h.ListModels(cModels)
	require.Equal(t, http.StatusOK, wModels.Code)
	for _, item := range gjson.GetBytes(wModels.Body.Bytes(), "data").Array() {
		if item.Get("id").String() == "gpt-6.3-astra" {
			require.NotContains(t, item.Get("input_modalities").Raw, `"audio"`)
		}
	}
}

func registerMediaModels(t testing.TB, h *Handler) {
	t.Helper()
	require.NoError(t, h.db.UpsertModelRegistryRows(t.Context(), []database.ModelRegistryRow{
		{ID: "gpt-6.3-astra", Enabled: true, Category: ModelCategoryCodex, Source: "manual", APIKeyAuthAvailable: true},
		{ID: "gpt-6.2-astra", Enabled: true, Category: ModelCategoryCodex, Source: "manual", APIKeyAuthAvailable: true},
	}))
}
