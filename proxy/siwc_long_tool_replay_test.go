package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// The same API key, socket and tools serve two 6.3 Responses turns. The client
// replays the entire input and all tool calls, omitting only status:completed.
// A supplied previous_response_id must not cause that history to appear twice.
func TestSIWCLongToolReplayPrefix(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		count, argumentBytes int
	}{
		{"large_tool_call", 1, 48 << 10}, {"parallel_tools", 12, 32},
	} {
		for _, mode := range []string{"auto", "ws", "http"} {
			for _, explicit := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/previous=%t", tc.name, mode, explicit), func(t *testing.T) {
					e, a, m := siwcTestRuntime(t)
					a.Models = []string{"gpt-6.3-astra"}
					a.SIWCTransport = mode
					input := make([]json.RawMessage, 256)
					for i := range input {
						input[i] = json.RawMessage(fmt.Sprintf(`{"type":"message","role":"user","content":"history-%d-%s"}`, i, strings.Repeat("x", 1024)))
					}
					var calls, replay, results []json.RawMessage
					for i := 0; i < tc.count; i++ {
						arg := fmt.Sprintf(`{"q":"%s"}`, strings.Repeat("x", tc.argumentBytes))
						call := fmt.Sprintf(`{"type":"function_call","status":"completed","name":"lookup","call_id":"c%d","arguments":%q}`, i, arg)
						calls = append(calls, json.RawMessage(call))
						replay = append(replay, json.RawMessage(strings.Replace(call, `"status":"completed",`, "", 1)))
						results = append(results, json.RawMessage(fmt.Sprintf(`{"type":"function_call_output","call_id":"c%d","output":"%s"}`, i, strings.Repeat("z", 8192))))
					}
					m.output, _ = json.Marshal(calls)
					body := func(items []json.RawMessage, id string) string {
						root := map[string]any{"model": "gpt-6.3-astra", "stream": true, "prompt_cache_key": "stable-cache-key", "input": items, "tools": json.RawMessage(siwcStableFlatTools)}
						if id != "" {
							root["previous_response_id"] = id
						}
						raw, _ := json.Marshal(root)
						return string(raw)
					}
					if mode == "auto" {
						e.maxPayload = 300 << 10
					}
					first := siwcTestCall(t, e, a, t.Name(), body(input, ""))
					id := ""
					if explicit {
						id = first
					}
					all := append(append(input, replay...), results...)
					siwcTestCall(t, e, a, t.Name(), body(all, id))
					seen := m.snapshot()
					require.Len(t, seen, 2)
					firstKey := gjson.GetBytes(seen[0].Body, "prompt_cache_key").Str
					require.NotEmpty(t, firstKey)
					second := gjson.ParseBytes(seen[1].Body)
					require.Equal(t, firstKey, second.Get("prompt_cache_key").Str)
					t.Logf("transport=%s first_bytes=%d second_bytes=%d second_items=%d upstream_previous=%t", seen[1].Transport, len(seen[0].Body), len(seen[1].Body), second.Get("input.#").Int(), second.Get("previous_response_id").Exists())
					if mode == "http" {
						require.EqualValues(t, 1+len(all), second.Get("input.#").Int())
						require.Equal(t, "additional_tools", second.Get("input.0.type").Str)
						require.Equal(t, "function_call_output", second.Get(fmt.Sprintf("input.%d.type", len(all))).Str)
					} else {
						require.Equal(t, "ws", seen[1].Transport)
						require.Equal(t, first, second.Get("previous_response_id").Str)
						require.EqualValues(t, len(results), second.Get("input.#").Int())
						for i, item := range second.Get("input").Array() {
							require.JSONEq(t, string(results[i]), item.Raw)
						}
					}
				})
			}
		}
	}
}

func TestSIWCCompletedCallProofBoundaries(t *testing.T) {
	const call = `{"arguments":"{\"n\":9007199254740993}","call_id":"c","name":"x","namespace":"tools","type":"function_call"}`
	const custom = `{"call_id":"cx","input":"a\\b","name":"patch","type":"custom_tool_call"}`
	completed := func(s string) [32]byte {
		return sha256.Sum256([]byte(strings.Replace(s, `,"type":`, `,"status":"completed","type":`, 1)))
	}
	for _, raw := range []string{call, custom} {
		current := []json.RawMessage{json.RawMessage(raw)}
		hashes := [][32]byte{completed(raw)}
		ok, trace := siwcCompareReplayPrefix(current, hashes, nil, true, nil)
		require.True(t, ok)
		require.Equal(t, "matched_equivalent", trace.Reason)
		require.Equal(t, 1, trace.EquivalentItems)
		ok, _ = siwcComparePrefix(current, hashes, nil)
		require.False(t, ok, "an ordinary native or capacity check has no extra evidence")
	}
	for _, change := range [][2]string{
		{"9007199254740993", "9007199254740992"}, {"9007199254740993", " 9007199254740993"},
		{`"c"`, `"other"`}, {`"x"`, `"y"`}, {`"tools"`, `"changed"`},
		{`"type":`, `"status":"incomplete","type":`}, {`"type":`, `"status":null,"type":`},
		{`"type":`, `"extra":true,"type":`},
	} {
		raw := strings.Replace(call, change[0], change[1], 1)
		require.NotEqual(t, call, raw)
		require.False(t, siwcMatchesCompletedCall([]byte(raw), completed(call)))
	}
	for _, raw := range []string{
		strings.Replace(call, `"name":`, `"name":"x","name":`, 1),
		strings.Replace(call, `"name":`, `"id":"id","name":`, 1),
		strings.Replace(call, `"name":`, `"encrypted_content":"opaque","name":`, 1),
		strings.Replace(call, `"name":`, `"encrypted_function_args":[],"name":`, 1),
		strings.Replace(call, `"name":`, `"extra":"preserve","name":`, 1),
		strings.Replace(call, `"name":`, `"meta":{"a":1},"name":`, 1),
		strings.Replace(call, `"type":`, `"status":null,"type":`, 1),
		strings.Replace(call, `"function_call"`, `"function_call_output"`, 1),
		strings.Replace(call, `"arguments"`, `"input"`, 1),
		`{"call_id":"c","name":"x","output":"out","type":"function_call_output"}`,
	} {
		require.False(t, siwcMatchesCompletedCall([]byte(raw), completed(raw)), "unsupported or ambiguous envelope")
	}
	for _, tc := range []struct {
		count, extra int
		want         bool
	}{
		{siwcCallReplayTail, 0, true}, {siwcCallReplayTail + 1, 0, false},
		{2, siwcCallReplayBudget / 2, false}, {1, siwcCallReplayBudget, false},
	} {
		raw := strings.Replace(call, "9007199254740993", strings.Repeat("9", tc.extra), 1)
		var items []json.RawMessage
		var hashes [][32]byte
		for i := 0; i < tc.count; i++ {
			items = append(items, json.RawMessage(raw))
			hashes = append(hashes, completed(raw))
		}
		ok, _ := siwcCompareReplayPrefix(items, hashes, nil, true, nil)
		require.Equal(t, tc.want, ok)
	}
}

func BenchmarkSIWCLongToolReplayCompare(b *testing.B) {
	attachment := json.RawMessage(`{"content":[{"image_url":"data:image/png;base64,` + strings.Repeat("A", 20<<20) + `","type":"input_image"}],"role":"user"}`)
	call := json.RawMessage(`{"arguments":"` + strings.Repeat("q", 48<<10) + `","call_id":"c","name":"lookup","type":"function_call"}`)
	prior := json.RawMessage(strings.Replace(string(call), `,"type":`, `,"status":"completed","type":`, 1))
	for _, tc := range []struct {
		name         string
		item, before json.RawMessage
	}{
		{"tool_48KiB", call, prior}, {"exact_20MiB", attachment, attachment}, {"changed_20MiB", attachment, prior},
	} {
		in := []json.RawMessage{tc.item}
		hashes := siwcItemHashes([]json.RawMessage{tc.before})
		for _, proof := range []bool{false, true} {
			b.Run(fmt.Sprintf("%s/proof=%t", tc.name, proof), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(tc.item)))
				for b.Loop() {
					siwcCompareReplayPrefix(in, hashes, nil, proof, nil, true)
				}
			})
		}
	}
}

func TestSIWCLongToolReplayCommit(t *testing.T) {
	call := json.RawMessage(`{"arguments":"q","call_id":"c","name":"lookup","type":"function_call"}`)
	prior := json.RawMessage(strings.Replace(string(call), `,"type":`, `,"status":"completed","type":`, 1))
	large := json.RawMessage(`{"content":"` + strings.Repeat("A", 2<<20) + `","role":"user"}`)
	current, previous := []json.RawMessage{large}, []json.RawMessage{large}
	for i := 0; i < siwcEvidenceItems; i++ {
		current, previous = append(current, call), append(previous, prior)
	}
	hashes := siwcItemHashes(previous)
	var edits siwcReplayEdits
	matched, diag := siwcCompareReplayPrefix(current, hashes, nil, true, &edits, true)
	require.True(t, matched)
	require.Equal(t, siwcEvidenceItems, diag.EquivalentItems)
	require.Equal(t, siwcEvidenceItems, edits.n)
	require.Equal(t, siwcItemHashes(previous), hashes, "a subsequent scope rejection cannot alter history")
	edits.apply(hashes)
	require.Equal(t, siwcItemHashes(current), hashes)
	matched, _ = siwcCompareReplayPrefix(current, hashes, nil, true, &edits, true)
	require.True(t, matched)
	require.Zero(t, edits.n)
	hashes = siwcItemHashes(previous)
	current[len(current)-1] = json.RawMessage(`{"role":"user","content":"changed"}`)
	matched, _ = siwcCompareReplayPrefix(current, hashes, nil, true, &edits, true)
	require.False(t, matched)
	require.Equal(t, siwcItemHashes(previous), hashes)
}

func BenchmarkSIWCLongToolReplayCommit(b *testing.B) {
	large := json.RawMessage(`{"content":"` + strings.Repeat("A", 20<<20) + `","role":"user"}`)
	call := json.RawMessage(`{"arguments":"` + strings.Repeat("q", 48<<10) + `","call_id":"c","name":"lookup","type":"function_call"}`)
	prior := json.RawMessage(strings.Replace(string(call), `,"type":`, `,"status":"completed","type":`, 1))
	input := []json.RawMessage{large, call}
	initial := siwcItemHashes([]json.RawMessage{large, prior})
	for _, all := range []bool{true, false} {
		b.Run(fmt.Sprintf("rehash_all=%t", all), func(b *testing.B) {
			h := append([][32]byte(nil), initial...)
			b.ReportAllocs()
			b.SetBytes(int64(len(large) + len(call)))
			for b.Loop() {
				copy(h, initial)
				var edits siwcReplayEdits
				if ok, _ := siwcCompareReplayPrefix(input, h, nil, true, &edits, true); !ok {
					b.Fatal("missing equivalent call")
				}
				if all {
					for i := range h {
						h[i] = sha256.Sum256(input[i])
					}
				} else {
					edits.apply(h)
				}
			}
		})
	}
}
