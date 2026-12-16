package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestMediaBase64Parity(t *testing.T) {
	rng := rand.New(rand.NewSource(63))
	for n := 0; n < 300; n++ {
		b := make([]byte, n)
		rng.Read(b)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			data := enc.EncodeToString(b)
			require.Equal(t, n != 0, isValidBase64Payload(data))
			if len(data) != 0 {
				i := rng.Intn(len(data))
				for _, bad := range []byte{0, 0xff, ' ', '-', '_', '!', 0x7f, '\n'} {
					require.False(t, isValidBase64Payload(data[:i]+string(bad)+data[i+1:]))
				}
			}
		}
	}
	for _, data := range []string{"a", "A===", "A=A=", "AAAA==", "====", "AA=Z", "=", "B==", "a==A"} {
		require.False(t, isValidBase64Payload(data))
	}
}

func TestMediaAliasesAndInvalidInputs(t *testing.T) {
	const plain = `data:video/mp4;base64,AAAAIGZ0eXA=`
	for _, v := range []struct{ raw, want string }{
		{`{"type":"input_video","video_url":"data:video/mp4;base64,AAAAIGZ0eXA="}`, plain},
		{`{"type":"video_url","video_url":{"url":"data:video/mp4;base64,AAAAIGZ0eXA="}}`, plain},
		{`{"type":"input_video","input_video":{"data":"AAAAIGZ0eXA=","format":"mp4"}}`, plain},
		{`{"type":"video","data":"AAAAIGZ0eXA=","format":"mp4"}`, plain},
		{`{"type":"VIDEO","video_url":"https://media.example.test/clip.MOV?key=ABC%2F"}`, "https://media.example.test/clip.MOV?key=ABC%2F"},
		{`{"type":"input_video","video_url":"data:video/webm;base64,GkXfow=="}`, "data:video/webm;base64,GkXfow=="},
	} {
		for _, ws := range []bool{false, true} {
			for _, row := range []string{v.raw, `{"role":"user","content":[` + v.raw + `]}`} {
				body := []byte(`{"model":"gpt-6.3-astra-high","input":[` + row + `]}`)
				before := bytes.Clone(body)
				wire, _, err := prepareSIWCRequest(body, ws)
				require.NoError(t, err)
				item := gjson.GetBytes(wire, "input.0")
				if item.Get("content").IsArray() {
					item = item.Get("content.0")
				}
				require.Equal(t, "input_video", item.Get("type").Str)
				require.Equal(t, v.want, item.Get("video_url").Str)
				require.False(t, item.Get("input_video").Exists())
				require.Equal(t, before, body)
			}
		}
	}
	for _, v := range []string{
		`{"type":"video_url","video_url":"http://example.test/v.mp4"}`,
		`{"type":"input_video","video_url":"https:///clip.mp4"}`,
		`{"type":"input_video","video_url":{"url":12}}`,
		`{"type":"input_video","video_url":"data:audio/mp4;base64,AAAA"}`,
		`{"type":"input_audio","audio_url":"data:video/mp4;base64,AAAA"}`,
		`{"type":"input_video","input_video":{"data":"AA===","format":"mp4"}}`,
		`{"type":"input_video","input_video":{"data":"AA","format":"wav"}}`,
		`{"type":"audio","input_audio":{"data":57,"format":"wav"}}`,
		`{"type":"video","video_url":"https://example.test/1","data":"AA","format":"mp4"}`,
		`{"type":"video","file_id":"private","video_url":"https://example.test/1"}`,
		`{"type":"input_video","video_url":"data:video/webm;base64,"}`,
		`{"type":"input_video","video_url":"data:video/webm;base64,AA?A"}`,
		`{"type":"input_video","input_video":{"data":"QUFB","format":"unknown"}}`,
	} {
		for _, chat := range []bool{false, true} {
			var err error
			row := `[{"role":"user","content":[{"type":"text","text":"review"},` + v + `]}]`
			if chat {
				_, err = TranslateRequest([]byte(`{"model":"gpt-6.3-astra","messages":` + row + `}`))
			} else {
				_, _, err = prepareSIWCRequest([]byte(`{"model":"gpt-6.3-astra","input":`+row+`}`), true)
			}
			require.Error(t, err, v)
			require.NotContains(t, err.Error(), "example.test")
			require.NotContains(t, err.Error(), "QUFB")
		}
	}
}

func invokeMediaTurn(t *testing.T, h *Handler, chat, stream bool, model, parts string) *httptest.ResponseRecorder {
	t.Helper()
	key, endpoint := "input", "/v1/responses"
	if chat {
		key, endpoint = "messages", "/v1/chat/completions"
	}
	body := fmt.Sprintf(`{"model":%q,"stream":%t,"%s":[{"role":"user","content":[%s]}]}`, model, stream, key, parts)
	require.True(t, json.Valid([]byte(body)))
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	if chat {
		h.ChatCompletions(c)
	} else {
		h.Responses(c)
	}
	return w
}

func TestMediaResponsesAndChatTransportMatrix(t *testing.T) {
	const v = "data:video/mp4;base64,AAAAIGZ0eXA="
	const a = "data:audio/wav;base64,UklGRg=="
	for _, mode := range []string{"http", "ws"} {
		for _, stream := range []bool{false, true} {
			for _, chat := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/stream=%t/chat=%t", mode, stream, chat), func(t *testing.T) {
					h, _, account, mock := siwcTestHandler(t)
					registerMediaModels(t, h)
					account.Models = []string{"gpt-6.3-astra"}
					account.SIWCTransport = mode
					mock.transformEvent = func(event []byte) []byte {
						if gjson.GetBytes(event, "type").Str == "response.completed" {
							event, _ = sjson.SetBytes(event, "response.usage.input_tokens", 120)
							event, _ = sjson.SetBytes(event, "response.usage.total_tokens", 123)
							event, _ = sjson.SetBytes(event, "response.usage.input_tokens_details.video_tokens", 24)
							event, _ = sjson.SetBytes(event, "response.usage.input_tokens_details.audio_tokens", 16)
						}
						return event
					}
					parts := `{"type":"input_video","video_url":"` + v + `"},{"type":"input_text","text":"Order?"},{"type":"audio","audio_url":{"url":"` + a + `"}}`
					if chat {
						parts = `{"type":"video_url","video_url":{"url":"` + v + `"}},{"type":"text","text":"Order?"},{"type":"input_audio","input_audio":{"data":"UklGRg==","format":"wav"}}`
					}
					w := invokeMediaTurn(t, h, chat, stream, "gpt-6.3-astra", parts)
					require.Equal(t, 200, w.Code, w.Body.String())
					rows := mock.snapshot()
					require.Len(t, rows, 1)
					sent := gjson.GetBytes(rows[0].Body, "input.0.content").Array()
					require.Len(t, sent, 3)
					require.Equal(t, v, sent[0].Get("video_url").Str)
					require.Equal(t, "input_video", sent[0].Get("type").Str)
					require.Equal(t, "Order?", sent[1].Get("text").Str)
					require.Equal(t, a, sent[2].Get("audio_url").Str)
					require.Equal(t, "input_audio", sent[2].Get("type").Str)
					require.Contains(t, w.Body.String(), `"video_tokens":24`)
					require.Contains(t, w.Body.String(), `"total_tokens":123`)
					require.Contains(t, w.Body.String(), `"audio_tokens":16`)
					require.NotContains(t, w.Body.String(), "UklGRg")
				})
			}
		}
	}
}

func TestMediaInvalidInputStopsBeforeUpstream(t *testing.T) {
	h, _, account, mock := siwcTestHandler(t)
	registerMediaModels(t, h)
	account.Models = []string{"gpt-6.3-astra", "gpt-6.2-astra"}
	for _, chat := range []bool{false, true} {
		for _, tc := range []struct{ model, part string }{
			{"gpt-6.2-astra", `{"type":"input_video","video_url":"https://media.example.test/v.webm"}`},
			{"gpt-6.3-astra", `{"type":"input_video","video_url":"data:video/mp4;base64,AAAAprivate!"}`},
			{"gpt-6.3-astra", `{"type":"input_audio","audio_url":"data:audio/wav;base64,AAAAprivate!"}`},
		} {
			w := invokeMediaTurn(t, h, chat, true, tc.model, tc.part)
			require.Equal(t, http.StatusBadRequest, w.Code)
			require.NotContains(t, w.Body.String(), "AAAAprivate")
		}
	}
	require.Empty(t, mock.snapshot())
}

func TestMediaUpstreamRejectionNoReplay(t *testing.T) {
	h, exec, account, _ := siwcTestHandler(t)
	registerMediaModels(t, h)
	account.Models = []string{"gpt-6.3-astra"}
	account.SIWCTransport = "http"
	h.store.SetMaxRetries(3)
	var sent atomic.Int64
	exec.client = func(string) (*http.Client, error) {
		return &http.Client{Transport: diagnosticRoundTripper(func(req *http.Request) (*http.Response, error) {
			sent.Add(1)
			defer req.Body.Close()
			b, e := io.ReadAll(req.Body)
			if e != nil || !bytes.Contains(b, []byte("input_video")) {
				return nil, fmt.Errorf("clip not delivered")
			}
			return &http.Response{StatusCode: 400, Request: req, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"Invalid content type input_video","code":"invalid_value","type":"invalid_request_error"}}`))}, nil
		})}, nil
	}
	w := invokeMediaTurn(t, h, false, true, "gpt-6.3-astra", `{"type":"input_video","video_url":"data:video/mp4;base64,AAAAIGZ0eXA="}`)
	require.Equal(t, int64(1), sent.Load())
	require.Equal(t, 400, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "input_video")
}

func BenchmarkInlinedAudioValidation(b *testing.B) {
	raw := make([]byte, 15<<20)
	rand.New(rand.NewSource(635)).Read(raw)
	payload := []byte(`{"type":"input_audio","audio_url":"data:audio/wav;base64,` + base64.StdEncoding.EncodeToString(raw) + `"}`)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		got, changed, err := adaptSIWCMediaPart(payload, "input_audio")
		if err != nil || changed || !sameSIWCForwardBuffer(got, payload) {
			b.Fatal("unexpected rewrite")
		}
	}
}

func TestMediaPCMURLAndRateWithoutDuplicatePayload(t *testing.T) {
	raw := []byte(`{"model":"gpt-6.3-astra","messages":[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/pcm;base64,AAAA","input_audio":{"sample_rate":16000}}]}]}`)
	out, err := TranslateRequest(raw)
	require.NoError(t, err)
	require.EqualValues(t, 16000, gjson.GetBytes(out, "input.0.content.0.format.sample_rate").Int())
}

func TestMediaTopLevelAndAssistantHistory(t *testing.T) {
	for _, family := range []string{"audio", "video"} {
		h, _, a, m := siwcTestHandler(t)
		registerMediaModels(t, h)
		a.Models = []string{"gpt-6.3-astra"}
		a.SIWCTransport = "http"
		data := "data:" + family + "/mp4;base64,AAAAIGZ0eXA="
		raw := fmt.Sprintf(`{"model":"gpt-6.3-astra","input":[{"type":"input_%s","%s_url":%q},{"type":"input_text","text":"Check this clip"}]}`, family, family, data)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(raw))
		h.Responses(c)
		require.Equal(t, 200, w.Code, w.Body.String())
		sent := m.snapshot()
		require.Len(t, sent, 1)
		require.Equal(t, data, gjson.GetBytes(sent[0].Body, "input.0."+family+"_url").Str)
		require.Equal(t, "Check this clip", gjson.GetBytes(sent[0].Body, "input.1.text").Str)
	}
}

func TestMediaValidationRejectsLateCorruption(t *testing.T) {
	large := strings.Repeat("QUFB", 1<<19)
	for _, kind := range []string{"audio", "video"} {
		prefix := `{"type":"input_` + kind + `","` + kind + `_url":"data:` + kind + `/mp4;base64,`
		for _, loc := range []int{0, 4097, len(large) / 2, len(large) - 1} {
			raw := []byte(prefix + large + `"}`)
			raw[len(prefix)+loc] = '!'
			_, _, err := adaptSIWCMediaPart(raw, "input_"+kind)
			require.Error(t, err)
			require.Less(t, len(err.Error()), 300)
		}
	}
}
