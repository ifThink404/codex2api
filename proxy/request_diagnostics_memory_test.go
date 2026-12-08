package proxy

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRequestDiagnosticsSharedParseMatchesIndividualResults(t *testing.T) {
	for _, body := range []string{
		`{"input":"hello"}`,
		`{"tool_choice":"auto","tools":[{"type":"namespace","name":"suite","tools":[{"type":"function","name":"lookup"}]}],"input":[{"type":"message","role":"user","content":"private"},{"type":"function_call","name":"lookup","arguments":"private"},{"type":"mcp_call"},{"type":"private-unknown"}]}`,
		`{"text":{"format":{"type":"json_schema"}},"tool_choice":"req\u0075ired","tools":[{"type":"fun\u0063tion","name":"probe"}],"input":[{"type":"mess\u0061ge","role":"user"}]}`,
		`{"client_metadata":{"x-codex-turn-metadata":{"request_kind":"compaction","compaction":{"implementation":"client","trigger":"manual"}}},"input":[{"type":"compaction","encrypted_content":"private"}]}`,
		`{"input":[{"type":"additional_tools","tools":[{"type":"custom","name":"probe"}]}]}`,
		`{"tools":false,"input":null}`,
		`{"tools":[{"type":"function","name":"probe"}],`,
	} {
		input, protocol := diagnoseRequestProtocol([]byte(body), nil, "/v1/responses")
		if !reflect.DeepEqual(input, diagnoseResponsesInput([]byte(body), nil, "/v1/responses")) || !reflect.DeepEqual(protocol, diagnoseToolProtocol([]byte(body))) {
			t.Fatal("sharing the parse changed diagnostics")
		}
		encoded, err := json.Marshal([]any{input, protocol})
		if err != nil || bytes.Contains(encoded, []byte("private")) {
			t.Fatal("diagnostics retained private payload content")
		}
	}
}

func TestRequestDiagnosticsDoNotRetainLargeJSONBackings(t *testing.T) {
	body := []byte(`{"tool_choice":"auto","text":{"format":{"type":"text"}},"tools":[{"type":"function","name":"probe","parameters":{"type":"object"}}],"input":[{"type":"message","role":"user","content":"` + strings.Repeat("x", 2<<20) + `"},{"type":"mcp_call"}]}`)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	retained := make([]any, 0, 24)
	for i := 0; i < 8; i++ {
		input, protocol := diagnoseRequestProtocol(body, nil, "/v1/responses")
		retained = append(retained, input, protocol, summarizeSessionTools(body))
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(retained)
	runtime.KeepAlive(body)
	// Allow ample runtime/background noise; the regression holds >16 MiB.
	if growth := int64(after.HeapAlloc) - int64(before.HeapAlloc); growth > 4<<20 {
		t.Fatalf("small diagnostics retain large JSON strings: %d bytes", growth)
	}
}

func TestBPSMediaBindingDoesNotRetainParsedTextHistory(t *testing.T) {
	body := []byte(`{"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"` + strings.Repeat("x", 2<<20) + `"},{"type":"input_image","image_url":"data:image/png;base64,ZmFrZQ=="}]}]}`)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	contexts := make([]*gin.Context, 8)
	h := &Handler{}
	for i := range contexts {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("POST", "/v1/responses", bytes.NewReader(body))
		h.bindBPSUploadRequest(c, body, false)
		state, _ := c.Request.Context().Value(bpsUploadRequestKey{}).(*bpsUploadRequest)
		if state != nil {
			state.mu.Lock()
			state.preparePartsLocked()
			state.mu.Unlock()
		}
		if state == nil || len(state.parts) != 1 || state.parts[0].Get("image_url").String() != "data:image/png;base64,ZmFrZQ==" || !bytes.Equal(state.body, body) {
			t.Fatal("detaching media changed the upload binding")
		}
		contexts[i] = c
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(contexts)
	runtime.KeepAlive(body)
	if growth := int64(after.HeapAlloc) - int64(before.HeapAlloc); growth > 4<<20 {
		t.Fatalf("media bindings retain extra full-history copies: %d bytes", growth)
	}
}
