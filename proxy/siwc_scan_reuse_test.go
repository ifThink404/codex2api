package proxy

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestBPSUploadBindingIsLazyForUnrelatedRoutes(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	body := []byte(`{"input":[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,` + strings.Repeat("A", 2<<20) + `"}]}]}`)
	h := &Handler{}
	h.bindBPSUploadRequest(c, body, false)
	s := c.Request.Context().Value(bpsUploadRequestKey{}).(*bpsUploadRequest)
	require.False(t, s.partsReady)
	require.Empty(t, s.parts)
	require.False(t, bpsUploadCooldownForRequest(c.Request.Context(), &auth.Account{DBID: 1}, "siwc"))
	require.False(t, s.partsReady, "a non-BPS route must not parse the images")
	s.mu.Lock()
	require.True(t, s.preparePartsLocked())
	part := s.parts[0].Raw
	require.True(t, s.preparePartsLocked())
	require.Equal(t, part, s.parts[0].Raw)
	s.mu.Unlock()
}

func TestSIWCSharedSessionGraphPreservesHTTPAndFrameRules(t *testing.T) {
	for _, websocket := range []bool{false, true} {
		for _, body := range []string{
			`{"input":"text"}`,
			`{"client_metadata":{"session_id":"root","thread_id":"leaf"},"input":"text"}`,
			`{"type":"response.create","client_metadata":{"window_id":"frame-window:0"}}`,
			`{"type":"response.create","response":{"client_metadata":{"session_id":"frame-root","thread_id":"frame-leaf"}}}`,
			`{"type":"response.create","client_metadata":{"thread_id":"x","thread_id":"y"}}`,
			`{"type":"response.create","client_metadata":null}`,
			`{"type":"response.create","input":`,
		} {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
			c.Request.Header.Set("Session-Id", "handshake-root")
			c.Request.Header.Set("Thread-Id", "handshake-thread")
			if websocket {
				c.Request.Method = "GET"
				c.Request.Header.Set("Connection", "Upgrade")
				c.Request.Header.Set("Upgrade", "websocket")
			}
			raw := []byte(body)
			root := collectCodexSessionGraphSignals(c.Request.Header, raw)
			transport, client := root, root
			if websocket && isRootSessionWebSocketFrame(raw) {
				frame := collectCodexSessionGraphSignals(nil, raw)
				if len(frame.threads)+len(frame.windows)+len(frame.metadataRoots) > 0 {
					transport = frame
				}
				if len(frame.threads)+len(frame.metadataRoots) > 0 {
					client = frame
				}
			}
			views := readSIWCSessionGraphViews(c, raw)
			require.Equal(t, root, views.root, body)
			require.Equal(t, transport, views.transport, body)
			require.Equal(t, client, views.client, body)
		}
	}
}

func TestSIWCLargeChatEnvelopeFastPathMatchesLegacy(t *testing.T) {
	text, _ := json.Marshal(strings.Repeat("large opaque \"文字\" <>&\n", 700))
	for _, raw := range []string{
		`{"type":"message","role":"user","content":` + string(text) + `}`,
		`{"type":"function_call_output","call_id":"call_1","output":` + string(text) + `}`,
		`{"type":"function_call","call_id":"call_1","name":"fn","arguments":` + string(text) + `}`,
		`{"type":"function_call","call_id":"call_1","name":"fn","arguments":{"n":1234567890123456789,"text":` + string(text) + `}}`,
		`{"role":"tool","tool_call_id":"call_1","content":` + string(text) + `}`,
		`{"role":"user","content":` + string(text) + `,"tools":[]}`,
		`{"role":"user","content":` + string(text) + `,"tools":null}`,
		`{"role":"user","role":"tool","tool_call_id":"call_1","content":` + string(text) + `}`,
		`{"type":"message","ro\u006ce":"user","content":` + string(text) + `}`,
	} {
		require.True(t, json.Valid([]byte(raw)))
		input := []json.RawMessage{json.RawMessage(raw)}
		var before, after siwcRequestAdaptation
		old, oldErr := siwcChatInput(input, &before)
		got, gotErr := siwcChatInput(input, &after, true)
		require.Equal(t, oldErr == nil, gotErr == nil)
		if oldErr != nil {
			require.Equal(t, oldErr.Error(), gotErr.Error())
		}
		require.Equal(t, old, got)
		require.Equal(t, before, after)
		require.Equal(t, raw, string(input[0]), "borrowed input must remain immutable")
	}
}

func BenchmarkSIWCScanReuse(b *testing.B) {
	body := []byte(`{"input":[{"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,` + strings.Repeat("A", 2<<20) + `"}]}],"client_metadata":{"thread_id":"bench","session_id":"bench"}}`)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	h := &Handler{}
	baseRequest := c.Request
	for _, name := range []string{"media_eager", "media_lazy", "metadata_separate", "metadata_shared"} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				switch name {
				case "media_eager":
					parts := bpsUploadParts(body, nil, false, false)
					for i, part := range parts {
						parts[i] = gjson.Parse(strings.Clone(part.Raw))
						parts[i].Index = part.Index
					}
				case "media_lazy":
					c.Request = baseRequest
					h.bindBPSUploadRequest(c, body, false)
				case "metadata_separate":
					_ = collectCodexSessionGraphSignals(c.Request.Header, body)
					_ = collectCodexSessionGraphSignals(c.Request.Header, body)
				case "metadata_shared":
					_ = readSIWCSessionGraphViews(c, body)
				}
			}
		})
	}
	item := bytes.TrimSpace([]byte(`{"type":"message","role":"user","content":"` + strings.Repeat("A", 2<<20) + `"}`))
	for _, checked := range []bool{false, true} {
		name := "chat_legacy"
		if checked {
			name = "chat_validated_view"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, _ = siwcChatInput([]json.RawMessage{item}, &siwcRequestAdaptation{}, checked)
			}
		})
	}
}
