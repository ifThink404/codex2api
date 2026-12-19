package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	swCompactionReasoning = `{"effort":"low"}`
	swCompactionControl   = "forced_ack_v2"
)

func swCompactionInstruction(name string) string {
	return "For this maintenance turn only, immediately call " + name + " with no arguments, without commentary or work. Leave prior tasks pending. Future turns resume normally."
}

// SW keeps generating after automatic compaction. Give the model one legal
// way to end this turn instead of asking it to solve a pending task without
// its tools. A request-level function is not an additional_tools history item.
// It is never executed. A fixed max_output_tokens also truncates checkpoints.
func prepareSWMaintenanceTurn(root map[string]json.RawMessage, diag *siwcRequestAdaptation) error {
	var instructions string
	if raw := root["instructions"]; len(raw) != 0 && json.Unmarshal(raw, &instructions) != nil {
		return siwcInvalid("压缩请求的 instructions 必须为字符串或 null")
	}
	if instructions != "" {
		instructions += "\n\n"
	}
	name := "finish_compaction_" + rand.Text()
	diag.compactionAck, diag.CompactionControl = name, swCompactionControl
	// Search declarations in history are preserved. No search result is
	// expected or required from the isolated maintenance turn itself.
	diag.hostedWebSearch, diag.requireNativeSearch = false, false
	root["instructions"], _ = json.Marshal(instructions + swCompactionInstruction(name))
	// Keep the original tool history and namespaced declarations. Hosted
	// search is never called on this turn; its fixed overhead can inflate
	// input usage above the actual compaction trigger count.
	var tools []json.RawMessage
	if raw := root["tools"]; responseJSONKind(raw) == '[' {
		for _, tool := range responseArrayView(raw) {
			if !isHostedWebSearchType(gjson.GetBytes(tool, "type").Str) {
				tools = append(tools, tool)
			}
		}
	}
	// rand.Text uses a base32 alphabet, safe to embed in a JSON string.
	ack := json.RawMessage(`{"type":"function","name":"` + name + `","description":"End this maintenance turn immediately. Leave prior tasks pending for the next turn.","strict":true,"parameters":{"type":"object","properties":{},"additionalProperties":false}}`)
	root["tools"] = marshalResponseArray(append(tools, ack))
	root["tool_choice"] = json.RawMessage(`{"type":"function","name":"` + name + `"}`)
	root["parallel_tool_calls"] = json.RawMessage("false")
	delete(root, "text")
	delete(root, "max_output_tokens")
	return nil
}

func swCompactionRefusal(item gjson.Result) bool {
	if item.Get("type").Str == "refusal" || item.Get("refusal").Type != gjson.Null {
		return true
	}
	if typ := item.Get("type").Str; typ == "message" || typ == "reasoning" {
		for _, part := range item.Get("content").Array() {
			if part.Get("type").Str == "refusal" || part.Get("refusal").Type != gjson.Null {
				return true
			}
		}
	}
	return false
}

// The caller has verified the exact request-local name and the item type.
// Reject any side effect or payload, including a nested or duplicated field.
func swValidCompactionAck(item gjson.Result, fields map[string]json.RawMessage) bool {
	if item.Get("status").Str != "completed" || strings.TrimSpace(item.Get("call_id").Str) == "" {
		return false
	}
	for k := range fields {
		switch k {
		case "type", "name", "status", "call_id", "arguments":
		case "id":
			if item.Get("id").Type != gjson.String {
				return false
			}
		default:
			return false
		}
	}
	args := item.Get("arguments")
	if args.Type != gjson.String || !json.Valid([]byte(args.Str)) {
		return false
	}
	value := gjson.Parse(args.Str)
	return value.IsObject() && len(value.Map()) == 0
}

// Only the exact low-effort setting sent by this adapter is disposable.
// A changed setting, a nested duplicate or an extra field must not silently
// disappear from the protected window.
func swMaintenanceEffortEcho(fields map[string]json.RawMessage) bool {
	for k, v := range fields {
		switch k {
		case "type", "reasoning":
		case "id":
			if gjson.ParseBytes(v).Type != gjson.String {
				return false
			}
		case "status":
			if gjson.ParseBytes(v).Str != "completed" {
				return false
			}
		default:
			return false
		}
	}
	raw := fields["reasoning"]
	if responseJSONKind(raw) != '{' {
		return false
	}
	effort, duplicate := responseObjectView(raw)
	return !duplicate && len(effort) == 1 && gjson.ParseBytes(effort["effort"]).Str == "low"
}

// Only the outbound adapter can attest that this request was isolated
// from the user's task. A client-provided schema or response echo cannot.
func (a siwcRequestAdaptation) compactionProjection(ctx context.Context) *siwcCompactionProjection {
	p := newSIWCCompactionProjection(ctx)
	if p != nil {
		if a.CompactionMode == "server_auto" && a.CompactionControl == swCompactionControl && a.compactionAck != "" {
			p.isolated, p.ackName = true, a.compactionAck
		}
	}
	return p
}

// Lifecycle frames can echo the instructions and the private function.
// Strip only the controls we added, after shrinking the terminal output.
func removeSWMaintenanceEcho(data []byte, name string) ([]byte, error) {
	var err error
	if gjson.GetBytes(data, "type").Str != "response.completed" && gjson.GetBytes(data, "response.usage").Exists() {
		data, err = sjson.DeleteBytes(data, "response.usage")
		if err != nil {
			return nil, err
		}
	}
	if gjson.GetBytes(data, "response.output_text").Exists() {
		data, err = sjson.DeleteBytes(data, "response.output_text")
		if err != nil {
			return nil, err
		}
	}
	instructions := gjson.GetBytes(data, "response.instructions")
	if instructions.Type == gjson.String {
		suffix := swCompactionInstruction(name)
		if instructions.Str == suffix {
			data, err = sjson.DeleteBytes(data, "response.instructions")
		} else if original, ok := strings.CutSuffix(instructions.Str, "\n\n"+suffix); ok {
			data, err = sjson.SetBytes(data, "response.instructions", original)
		}
		if err != nil {
			return nil, err
		}
	}
	if gjson.GetBytes(data, "response.tool_choice.name").Str == name {
		data, err = sjson.SetBytes(data, "response.tool_choice", "none")
		if err != nil {
			return nil, err
		}
	}
	tools := gjson.GetBytes(data, "response.tools").Array()
	for i := len(tools) - 1; i >= 0; i-- {
		if tools[i].Get("name").Str == name {
			data, err = sjson.DeleteBytes(data, "response.tools."+strconv.Itoa(i))
			if err != nil {
				return nil, err
			}
		}
	}
	return data, nil
}

// A corrected operation may have multiple upstream IDs. Only the ID
// already sent to the caller can be used in the public and cached windows.
// Each physical stream still has its own independent identity checks.
func (p *siwcCompactionProjection) cleanLifecycle(data []byte) ([]byte, error) {
	if p.corrected && p.lifecycleID != "" && gjson.GetBytes(data, "response.id").Exists() {
		var err error
		data, err = sjson.SetBytes(data, "response.id", p.lifecycleID)
		if err != nil {
			return nil, err
		}
	}
	data, err := removeSWMaintenanceEcho(data, p.ackName)
	if err != nil {
		return nil, err
	}
	// A provider error or unexpected echo must not publish a private name.
	if bytes.Contains(data, []byte(p.ackName)) {
		return nil, siwcCompactionResultMissing()
	}
	return data, nil
}
