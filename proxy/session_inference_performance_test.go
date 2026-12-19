package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// Frozen compatibility oracles for the routing/cache keys used before this optimization.
func referenceContentSessionSeed(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if gjson.GetBytes(body, "previous_response_id").String() != "" {
		return ""
	}

	h := sha256.New()
	writeField := func(tag, val string) {
		if val == "" {
			return
		}
		h.Write([]byte(tag))
		h.Write([]byte{0})
		h.Write([]byte(val))
		h.Write([]byte{0})
	}

	writeField("instructions", gjson.GetBytes(body, "instructions").String())
	writeContent := func(tag string, content gjson.Result) {
		var compact bytes.Buffer
		if json.Compact(&compact, []byte(content.Raw)) == nil {
			writeField(tag, compact.String())
		}
	}

	firstUserCaptured := false
	scanItems := func(items gjson.Result) {
		systemPrefixOpen := true
		items.ForEach(func(_, item gjson.Result) bool {
			role := item.Get("role").String()
			switch role {
			case "system", "developer":
				if systemPrefixOpen {
					writeContent("system", item.Get("content"))
				}
			case "user":
				systemPrefixOpen = false
				if !firstUserCaptured {
					writeContent("first_user", item.Get("content"))
					firstUserCaptured = true
				}
			default:
				systemPrefixOpen = false
			}
			return true
		})
	}

	// Responses 格式（input 为 string 或数组）优先；回退 Chat Completions 的 messages。
	if input := gjson.GetBytes(body, "input"); input.Exists() {
		if input.Type == gjson.String {
			if s := input.String(); s != "" {
				writeField("first_user", s)
				firstUserCaptured = true
			}
		} else if input.IsArray() {
			scanItems(input)
		}
	} else if msgs := gjson.GetBytes(body, "messages"); msgs.IsArray() {
		scanItems(msgs)
	}

	if !firstUserCaptured {
		return ""
	}
	sum := h.Sum(nil)
	return "content-" + hex.EncodeToString(sum[:16])
}

func referenceConversationAnchor(body []byte) string {
	root := gjson.ParseBytes(body)
	if !root.IsObject() {
		return ""
	}
	hash := sha256.New()
	write := func(tag string, value gjson.Result) bool {
		if !value.Exists() || value.Type == gjson.Null || value.Type == gjson.String && strings.TrimSpace(value.String()) == "" {
			return false
		}
		if value.IsArray() && len(value.Array()) == 0 {
			return false
		}
		var compact bytes.Buffer
		if json.Compact(&compact, []byte(value.Raw)) != nil {
			return false
		}
		hash.Write([]byte(tag))
		hash.Write([]byte{0})
		hash.Write(compact.Bytes())
		hash.Write([]byte{0})
		return true
	}
	write("instructions", root.Get("instructions"))
	items := root.Get("input")
	if !items.Exists() {
		items = root.Get("messages")
	}
	if items.Type == gjson.String {
		if !write("user", items) {
			return ""
		}
		return hex.EncodeToString(hash.Sum(nil))
	}
	if !items.IsArray() {
		return ""
	}
	for _, item := range items.Array() {
		switch item.Get("role").String() {
		case "system", "developer":
			write(item.Get("role").String(), item.Get("content"))
		case "user":
			if !write("user", item.Get("content")) {
				return ""
			}
			return hex.EncodeToString(hash.Sum(nil))
		case "assistant":
			return "" // Truncated history is not a reliable opening.
		default:
			if kind := item.Get("type").String(); kind != "additional_tools" {
				return ""
			}
		}
	}
	return ""
}

func FuzzSessionInferenceCompatibility(f *testing.F) {
	for _, raw := range []string{
		`{"instructions":"policy","input":[{"role":"developer","content":"prefix"},{"role":"user","content":[{"type":"input_text","text":"hi < & > \u2028"}]},{"role":"developer","content":"ignored"}]}`,
		`{"input":"hello"}`, `{"input":null,"messages":[{"role":"user","content":123}]}`,
		`{"input":[{"role":"user"},{"role":"user","content":"second"}]}`,
		`{"instructions":"a","instructions":"b","in\u0070ut":[{"r\u006fle":"user","content":"\ud800"}]}`,
		`{"input":[{"role":"assistant","content":"x"},{"role":"user","content":"first"}]}`,
		`{"input":[{"role":"user","content":[ ]}]}`, `{"input":[{"role":"user","content":null}]}`,
		`{"input":"  "}`, `{"input": [`, `{"input":"unterminated}`, `{}`, `null`,
	} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if got, want := findDownstreamInstallationID(body, 0), referenceFindInstallationID(body, 0); got != want {
			t.Fatalf("installation identity changed for %q: %s != %s", body, got, want)
		}
		wantCompaction := false
		for _, item := range gjson.GetBytes(body, "input").Array() {
			wantCompaction = wantCompaction || gjsonResultIsCompactionHistory(item)
		}
		if got := inferredSessionHasCompaction(body); got != wantCompaction {
			t.Fatalf("compaction classification changed for %q: %t != %t", body, got, wantCompaction)
		}
		if got, want := deriveContentSessionSeed(body), referenceContentSessionSeed(body); got != want {
			t.Fatalf("content seed changed for %q: %s != %s", body, got, want)
		}
		if got, want := inferredConversationAnchor(body), referenceConversationAnchor(body); got != want {
			t.Fatalf("conversation anchor changed for %q: %s != %s", body, got, want)
		}
	})
}

func BenchmarkHTTPConversationInference(b *testing.B) {
	for _, shape := range []string{"long_opening", "tool_history", "escaped_history"} {
		body := ingressBenchmarkBody(shape)
		b.Run(shape, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				deriveContentSessionSeed(body)
				inferredConversationAnchor(body)
				inferredSessionHasCompaction(body)
			}
		})
	}
}

func referenceFindInstallationID(raw []byte, depth int) string {
	if depth > 3 || len(raw) == 0 || !gjson.ValidBytes(raw) {
		return ""
	}
	value := gjson.ParseBytes(raw)
	if value.Type == gjson.String {
		text := strings.TrimSpace(value.String())
		if text == "" || !gjson.Valid(text) {
			return ""
		}
		return referenceFindInstallationID([]byte(text), depth+1)
	}
	if !value.IsObject() {
		return ""
	}
	for _, key := range []string{"x-codex-installation-id", "x_codex_installation_id", "installation_id"} {
		candidate := strings.TrimSpace(value.Get(key).String())
		if candidate != "" && len(candidate) <= 256 && !strings.ContainsAny(candidate, "\r\n\x00") {
			return candidate
		}
	}
	for _, key := range []string{"x-codex-turn-metadata", "x_codex_turn_metadata", "client_metadata", "response.client_metadata"} {
		nested := value.Get(key)
		if nested.Exists() && !nested.IsArray() {
			if candidate := referenceFindInstallationID([]byte(nested.Raw), depth+1); candidate != "" {
				return candidate
			}
		}
	}
	return ""
}

func referenceResponsesInputMayHaveType(body []byte, kinds ...string) bool {
	matches := func(value gjson.Result) bool {
		kind := strings.TrimSpace(value.String())
		for _, candidate := range kinds {
			if strings.EqualFold(kind, candidate) {
				return true
			}
		}
		return false
	}
	if matches(gjson.GetBytes(body, "input.type")) {
		return true
	}
	types := gjson.GetBytes(body, "input.#.type")
	found := false
	if types.IsArray() {
		types.ForEach(func(_, value gjson.Result) bool {
			found = matches(value)
			return !found
		})
	}
	return found
}

func FuzzResponsesInputTypeProjection(f *testing.F) {
	for _, input := range []string{
		`[{"role":"user","content":"opaque compaction_trigger text"}]`,
		`[{"type":"\u0063ompaction_trigger"}]`, `[{"type":" COMPAction "}]`,
		`[{"type":"function_call_output","output":{"type":"compaction"}}]`,
		`[{"type":"message","type":"compaction"}]`,
		`{"#":{"type":"compaction"}}`, `null`, `[{},null,[],"message"]`,
	} {
		f.Add([]byte(input))
	}
	padding := strings.Repeat("x", 32<<10)
	f.Fuzz(func(t *testing.T, input []byte) {
		if !json.Valid(input) {
			return
		}
		body := []byte(`{"padding":"` + padding + `","input":` + string(input) + `}`)
		kinds := []string{"compaction_trigger", "compaction", "context_compaction"}
		if got, want := responsesInputMayHaveType(body, kinds...), referenceResponsesInputMayHaveType(body, kinds...); got != want {
			t.Fatalf("input types changed for %s: %t != %t", input, got, want)
		}
	})
}
