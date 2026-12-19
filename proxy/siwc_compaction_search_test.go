package proxy

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSWCompactionRestoresHostedSearchOnFreshSocket(t *testing.T) {
	for _, mode := range []string{"ws", "auto"} {
		for _, byID := range []bool{true, false} {
			for _, delayed := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/byID=%t/delayed=%t", mode, byID, delayed), func(t *testing.T) {
					e, a, m := siwcTestRuntime(t)
					a.SIWCTransport = mode
					m.output = json.RawMessage(siwcTestCompactOutput)
					const tools = `[{"type":"web_search","search_content_types":["text","image"],"filters":{"allowed_domains":["example.invalid"]},"external_web_access":false}]`
					first, err := sjson.SetRaw(swMaintenancePayload, "tools", tools)
					require.NoError(t, err)
					id := siwcTestCall(t, e, a, t.Name(), first)
					m.mu.Lock()
					m.output = nil
					m.mu.Unlock()
					prev := id
					if delayed {
						prev = siwcTestCall(t, e, a, t.Name(), siwcTestBody(id, "text-only step"))
						require.Equal(t, m.snapshot()[0].Connection, m.snapshot()[1].Connection)
					}
					next := siwcTestBody(prev, "continue")
					if !byID {
						next, err = sjson.SetRaw(siwcTestBody("", "continue"), "input", "["+siwcTestCompactItem+`,{"role":"user","content":"continue"}]`)
						require.NoError(t, err)
					}
					next, err = sjson.SetRaw(next, "tools", tools)
					require.NoError(t, err)
					follow := siwcTestCall(t, e, a, t.Name(), next)
					seen := m.snapshot()
					require.Len(t, seen, map[bool]int{true: 3, false: 2}[delayed])
					last := seen[len(seen)-1]
					require.NotEqual(t, seen[0].Connection, last.Connection, "some SW sessions pin web capabilities on their first frame")
					require.Equal(t, "ws", last.Transport)
					require.Equal(t, int64(2), m.handshakes.Load())
					require.JSONEq(t, tools, gjson.GetBytes(last.Body, "tools").Raw)
					require.False(t, gjson.GetBytes(last.Body, "previous_response_id").Exists())
					require.Contains(t, string(last.Body), "native-checkpoint")
					require.NotContains(t, string(last.Body), "finish_compaction_")
					if delayed && byID {
						require.Contains(t, string(last.Body), "text-only step")
					}
					again, err := sjson.SetRaw(siwcTestBody(follow, "next"), "tools", tools)
					require.NoError(t, err)
					siwcTestCall(t, e, a, t.Name(), again)
					require.Equal(t, last.Connection, m.snapshot()[len(seen)].Connection)
					require.Equal(t, int64(2), m.handshakes.Load())
				})
			}
		}
	}
}

func TestSWCompactionSearchRotationScope(t *testing.T) {
	for _, tc := range []struct {
		name, tool, format string
		change             bool
	}{
		{"preview", `{"type":"web_search_preview"}`, "", true},
		{"text_only", `{"type":"web_search"}`, "", true},
		{"function_named_search", `{"type":"function","name":"web_search","parameters":{"type":"object"}}`, "", false},
		{"removed_for_json", `{"type":"web_search"}`, "json_object", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			id := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "prepare"))
			m.mu.Lock()
			m.output = json.RawMessage(siwcTestCompactOutput)
			m.mu.Unlock()
			body, _ := sjson.Set(swMaintenancePayload, "previous_response_id", id)
			id = siwcTestCall(t, e, a, t.Name(), body)
			m.mu.Lock()
			m.output = nil
			m.mu.Unlock()
			next, _ := sjson.SetRaw(siwcTestBody(id, "continue"), "tools", "["+tc.tool+"]")
			if tc.format != "" {
				next, _ = sjson.Set(next, "text.format.type", tc.format)
			}
			siwcTestCall(t, e, a, t.Name(), next)
			seen := m.snapshot()
			require.Len(t, seen, 3)
			require.Equal(t, tc.change, seen[2].Connection != seen[1].Connection)
		})
	}
}
