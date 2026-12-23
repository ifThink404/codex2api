package proxy

import (
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const defaultCodexReasoningEffort = "low"

// Apply at the Codex execution boundary, after configured payload rules. Relay
// passthrough and other providers must retain their own request semantics.
func defaultCodexReasoning(body []byte) []byte {
	for _, path := range []string{"reasoning.effort", "reasoning_effort"} {
		value := gjson.GetBytes(body, path)
		if value.Exists() && value.Type != gjson.Null && (value.Type != gjson.String || strings.TrimSpace(value.String()) != "") {
			return body
		}
	}
	if reasoning := gjson.GetBytes(body, "reasoning"); reasoning.Exists() && reasoning.Type != gjson.Null && !reasoning.IsObject() {
		return body
	}
	updated, err := sjson.SetBytes(body, "reasoning.effort", defaultCodexReasoningEffort)
	if err != nil {
		return body
	}
	return updated
}

func diagnosticReasoningEffort(body []byte) string {
	return knownReasoningEffort(strings.ToLower(strings.TrimSpace(extractReasoningEffort(body))))
}

func knownReasoningEffort(effort string) string {
	switch effort {
	case "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra", "disabled":
		return effort
	default:
		return ""
	}
}

// Codex labels a persistent turn "persistent" but sends "disabled" on the
// wire. The root effort can stay pinned across turns: only a direct
// configuration_update can change it, never text or nested tool results.
func codexTurnReasoningEffort(body []byte, baseline, selected string) string {
	if baseline != "disabled" && selected != "persistent" {
		return baseline
	}
	effective := baseline
	if raw := borrowedJSONString(body); strings.Contains(raw, "configuration_update") {
		gjson.Get(raw, "input").ForEach(func(index, item gjson.Result) bool {
			if index.Type == gjson.Number && item.Get("type").Str == "configuration_update" {
				if effort := knownReasoningEffort(item.Get("reasoning.effort").Str); effort != "" {
					effective = effort
				}
			}
			return true
		})
	}
	if effective == "disabled" && selected == "persistent" {
		return selected
	}
	return effective
}
