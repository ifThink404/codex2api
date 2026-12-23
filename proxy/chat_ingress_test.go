package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestChatIngressDecodedParity(t *testing.T) {
	msg := `{"content":[{"type":"input_audio","input_audio":{"format":"wav","data":"` + strings.Repeat("QUJD", 32768) + `"}},{"type":"text","text":"check"}],"role":"user"}`
	for _, tc := range []struct {
		fields, history string
		direct          bool
	}{
		{"", "", true},
		{`,"serviceTier":"fast","tools":[{"type":"function","function":{"name":"lookup","parameters":{}}}]`, `{"role":"assistant","tool_calls":[{"id":"abc","function":{"name":"lookup","arguments":"{}"}}]},{"role":"tool","content":"ok","tool_call_id":"abc"},`, true},
		{`,"reasoning_effort":"high","service_tier":"default","max_tokens":900,"response_format":{"type":"json_object"}`, `{"role":"system","content":null},{"role":"assistant","content":"ok"},`, true},
		{`,"Model":"alternative"`, "", false},
		{`,"model":"duplicate"`, "", false},
		{"", `{"role":"assistant","Role":"user","content":"different"},`, false},
		{"", `{"role":"user","content":"hi","content":"there"},`, false},
	} {
		raw := []byte(`{"messages":[` + tc.history + msg + `],"model":"gpt-6.3-astra"` + tc.fields + `}`)
		input := bytes.Clone(raw)
		fields, dup := responseObjectView(raw)
		_, ok := decodeLargeChatRequest(raw, fields)
		require.Equal(t, tc.direct, !dup && ok)
		var want openAIRequest
		require.NoError(t, json.Unmarshal(input, &want))
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		release := beginResponsesIngressRead(c, raw)
		got := chatIngressRequest(c, raw)
		require.True(t, reflect.DeepEqual(want, got), "decoded request differs")
		for _, sw := range []bool{false, true} {
			run := func(req openAIRequest) []byte {
				wire, _, err := translateParsedChatRequest(req, sw, buildCodexToolNameMap(collectChatToolNames(req)))
				require.NoError(t, err)
				return wire
			}
			require.True(t, bytes.Equal(run(want), run(got)), "wire changed")
		}
		controls := chatControlBody(c, raw)
		require.Equal(t, extractServiceTier(input), extractServiceTier(controls))
		require.Equal(t, extractReasoningEffort(input), extractReasoningEffort(controls))
		require.True(t, bytes.Equal(raw, input))
		release()
		require.Nil(t, requestEnvelopeScope(c, raw))
	}
}

func FuzzChatIngressDecoding(f *testing.F) {
	for _, part := range []string{`"x"`, `[]`, `["a"]`, `{"a":1}`, `null`, `{"text":"data"}`, `"\ud800"`} {
		f.Add(part)
	}
	pad := strings.Repeat("y", responseProjectionMinBytes)
	f.Fuzz(func(t *testing.T, part string) {
		if len(part) > 3000 || !json.Valid([]byte(part)) {
			t.Skip()
		}
		raw := []byte(`{"messages":[{"role":"assistant","content":` + part + `},{"role":"user","content":"` + pad + `"}],"model":"gpt-6.3-astra"}`)
		var want openAIRequest
		if json.Unmarshal(raw, &want) != nil {
			return
		}
		fields, dup := responseObjectView(raw)
		if dup {
			return
		}
		got, ok := decodeLargeChatRequest(raw, fields)
		if ok && !reflect.DeepEqual(got, want) {
			t.Fatal("decoded request changed")
		}
	})
}
