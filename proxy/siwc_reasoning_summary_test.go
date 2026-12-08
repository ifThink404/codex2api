package proxy

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCReasoningSummaryRepairsMissingEnvelope(t *testing.T) {
	for _, ws := range []bool{false, true} {
		for _, summary := range []string{"", `,"summary":null`} {
			t.Run(fmt.Sprintf("ws=%t/summary=%s", ws, summary), func(t *testing.T) {
				body := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"reasoning","encrypted_content":"opaque-original"` + summary + `},{"role":"user","content":"continue"}]}`)
				out, _, err := prepareSIWCRequest(body, ws)
				require.NoError(t, err)
				require.Equal(t, "[]", gjson.GetBytes(out, "input.0.summary").Raw)
				require.Equal(t, "opaque-original", gjson.GetBytes(out, "input.0.encrypted_content").String())
				require.Len(t, gjson.GetBytes(out, "input").Array(), 2)
				require.NotContains(t, string(body), `"summary":[]`, "source history is immutable")
			})
		}
	}
}

func TestSIWCReasoningSummaryPreservesExistingAndBusinessData(t *testing.T) {
	for _, item := range []string{
		`{"type":"reasoning","summary":[{"type":"summary_text","text":"Existing summary"}],"encrypted_content":"opaque"}`,
		`{"type":"reasoning","summary":[],"encrypted_content":"opaque"}`,
		`{"type":"function_call_output","call_id":"a","output":{"type":"reasoning","encrypted_content":"business","summary":null,"number":9007199254740993123}}`,
		`{"type":"message","role":"user","content":"{\"type\":\"reasoning\"}"}`,
	} {
		out, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6.1-sol","input":[`+item+`]}`), true)
		require.NoError(t, err)
		require.JSONEq(t, item, gjson.GetBytes(out, "input.0").Raw)
	}
}

func TestSIWCReasoningSummarySurvivesFullReplayAndDelta(t *testing.T) {
	e, account, upstream := siwcTestRuntime(t)
	body := `{"model":"gpt-6-astra","input":[{"type":"reasoning","encrypted_content":"opaque-original"},{"role":"user","content":"continue"}]}`
	first := siwcTestCall(t, e, account, t.Name(), body)
	second := siwcTestCall(t, e, account, t.Name(), siwcTestBody(first, "next turn"))
	account.SIWCTransport = "http"
	siwcTestCall(t, e, account, t.Name(), siwcTestBody(second, "HTTP full replay"))
	seen := upstream.snapshot()
	require.Len(t, seen, 3)
	for _, i := range []int{0, 2} {
		require.Equal(t, "[]", gjson.GetBytes(seen[i].Body, "input.0.summary").Raw)
		require.Equal(t, "opaque-original", gjson.GetBytes(seen[i].Body, "input.0.encrypted_content").String())
	}
	require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
	var delta []json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(gjson.GetBytes(seen[1].Body, "input").Raw), &delta))
	require.Len(t, delta, 1, "summary repair must not turn ordinary continuation into full replay")
}
