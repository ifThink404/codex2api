package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type missingResponseFunctionName struct{ index int64 }

func (e *missingResponseFunctionName) Error() string {
	return invalidFunctionNameError(fmt.Sprintf("input[%d].name", e.index)).Error()
}

// Reuse the existing validation pass. Valid requests return their original
// bytes; only a malformed historical call triggers repair and revalidation.
// Never infer a callable name from the declaration order or another call.
func normalizeResponsesFunctionNames(body []byte) ([]byte, error) {
	return normalizeResponsesFunctionNamesFromFields(body, nil)
}

func normalizeResponsesFunctionNamesFromFields(body []byte, fields map[string]json.RawMessage) ([]byte, error) {
	err := validateResponsesFunctionNamesFromFields(body, fields)
	if err == nil {
		return body, nil
	}
	var missing *missingResponseFunctionName
	if !errors.As(err, &missing) {
		return body, err
	}
	var items []json.RawMessage
	if json.Unmarshal([]byte(gjson.GetBytes(body, "input").Raw), &items) != nil {
		return body, err
	}
	broken := make(map[int]bool)
	brokenIDs, validIDs := make(map[string]bool), make(map[string]bool)
	for i, raw := range items {
		item := gjson.ParseBytes(raw)
		if strings.TrimSpace(item.Get("type").String()) != "function_call" {
			continue
		}
		id := item.Get("call_id").String()
		if strings.TrimSpace(item.Get("name").String()) == "" {
			if fixed, ok := flattenNamedHistoricalFunction(raw); ok {
				items[i] = fixed
			} else {
				broken[i] = true
				if id != "" {
					brokenIDs[id] = true
				}
				continue
			}
		}
		if id != "" {
			validIDs[id] = true
		}
	}
	for i, raw := range items {
		item := gjson.ParseBytes(raw)
		if broken[i] {
			items[i] = incompleteFunctionHistoryMessage("assistant", raw)
			continue
		}
		id := item.Get("call_id").String()
		if item.Get("type").String() == "function_call_output" && brokenIDs[id] && !validIDs[id] {
			// Keep the entire result as quoted history, including structured
			// fields and large numbers. Do not leave a dangling executable pair.
			items[i] = incompleteFunctionHistoryMessage("user", raw)
		}
	}
	input, marshalErr := json.Marshal(items)
	if marshalErr != nil {
		return body, marshalErr
	}
	fixed, setErr := sjson.SetRawBytes(body, "input", input)
	if setErr != nil {
		return body, setErr
	}
	return fixed, ValidateResponsesFunctionNames(fixed)
}

// Accept only an unambiguous Chat-style function envelope on this same item.
// Conflicting or unknown nested fields are preserved in the history fallback.
func flattenNamedHistoricalFunction(raw json.RawMessage) (json.RawMessage, bool) {
	var item, nested map[string]json.RawMessage
	if json.Unmarshal(raw, &item) != nil || json.Unmarshal(item["function"], &nested) != nil {
		return nil, false
	}
	name := gjson.ParseBytes(nested["name"])
	if name.Type != gjson.String || strings.TrimSpace(name.String()) == "" {
		return nil, false
	}
	for key, value := range nested {
		if key != "name" && key != "arguments" && key != "namespace" {
			return nil, false
		}
		if current, exists := item[key]; exists && key != "name" && !bytes.Equal(current, value) {
			return nil, false
		}
	}
	for key, value := range nested {
		item[key] = value
	}
	delete(item, "function")
	fixed, err := json.Marshal(item)
	return fixed, err == nil
}

func incompleteFunctionHistoryMessage(role string, raw json.RawMessage) json.RawMessage {
	message, _ := json.Marshal(map[string]string{"type": "message", "role": role, "content": string(raw)})
	return message
}
