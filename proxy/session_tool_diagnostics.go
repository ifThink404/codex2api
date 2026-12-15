package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/jsonview"
	"github.com/tidwall/gjson"
)

func sessionToolPreservationAPIError(err error, report *database.SessionContextCleanup) *api.APIError {
	failure := codexIdentityRequestError(err)
	if failure == nil || failure.Code != "codex_session_tool_context_lost" {
		return nil
	}
	failure.Details = map[string]any{"retry": "stop", "context_cleanup": report}
	return failure
}

func summarizeSessionTools(body []byte) *database.SessionToolSummary {
	validate := gjson.ValidBytes
	if reuseLargeRequestScans && len(body) >= responseProjectionMinBytes {
		validate = validGJSONEnvelope
	}
	if !validate(body) {
		return nil
	}
	return summarizeSessionToolsFromRoot(sessionContextValue(body))
}

func summarizeSessionToolsFromRoot(root gjson.Result) *database.SessionToolSummary {
	return summarizeSessionToolFields(root, reuseLargeRequestScans && len(root.Raw) >= responseProjectionMinBytes)
}

func summarizeSessionToolFields(root gjson.Result, project bool) *database.SessionToolSummary {
	summary := &database.SessionToolSummary{Choice: "absent"}
	digest := sha256.New()
	write := func(kind string, value gjson.Result) {
		// Decode only declarations, not the conversation. UseNumber preserves large
		// schema numbers and canonical marshaling ignores object key ordering.
		_, _ = digest.Write([]byte(kind))
		_, _ = digest.Write([]byte{0})
		if !value.Exists() {
			_, _ = digest.Write([]byte("absent\x00"))
			return
		}
		decoder := json.NewDecoder(bytes.NewBufferString(value.Raw))
		decoder.UseNumber()
		var parsed any
		if decoder.Decode(&parsed) == nil {
			canonical, _ := json.Marshal(parsed)
			_, _ = digest.Write(canonical)
		}
		_, _ = digest.Write([]byte{0})
	}
	var count func(gjson.Result)
	count = func(tools gjson.Result) {
		for _, tool := range tools.Array() {
			switch tool.Get("type").String() {
			case "namespace":
				summary.Namespaces++
				count(tool.Get("tools"))
			case "function":
				summary.Functions++
			case "custom":
				summary.Custom++
			default:
				summary.Other++
			}
		}
	}
	var tools, choice, input gjson.Result
	if project {
		var fields [3]gjson.Result
		jsonview.Pick(root, fields[:], "tools", "tool_choice", "input")
		tools, choice, input = fields[0], fields[1], fields[2]
	} else {
		tools, choice, input = root.Get("tools"), root.Get("tool_choice"), root.Get("input")
	}
	summary.TopLevel = len(tools.Array())
	write("tools", tools)
	count(tools)
	write("tool_choice", choice)
	if choice.Exists() {
		summary.Choice = "configured"
		switch choice.String() {
		case "auto", "none", "required":
			summary.Choice = strings.Clone(choice.String())
		}
	}
	record := func(item gjson.Result, kind string) {
		switch kind {
		case "additional_tools":
			summary.AdditionalItems++
			write("role", item.Get("role"))
			write("additional_tools", item.Get("tools"))
			count(item.Get("tools"))
		case "tool_search_output":
			summary.SearchOutputItems++
			for _, field := range []string{"execution", "status", "call_id"} {
				write(field, item.Get(field))
			}
			write("tool_search_output", item.Get("tools"))
			count(item.Get("tools"))
		}
	}
	if project && input.IsArray() && len(input.Raw) >= responseProjectionMinBytes {
		// Only direct array members can declare additional or searched tools.
		// The caller supplied a validated envelope. Do not decode scalar values.
		if !jsonview.Visit(input.Raw, func(_ string, raw string, _ int) bool {
			if raw[0] == '{' {
				item := gjson.Parse(raw)
				record(item, jsonview.Field(item, "type").String())
			}
			return true
		}) {
			// Never compare a partial digest after an uncertain boundary.
			return summarizeSessionToolFields(root, false)
		}
	} else {
		input.ForEach(func(_, item gjson.Result) bool {
			record(item, item.Get("type").String())
			return true
		})
	}
	summary.Digest = hex.EncodeToString(digest.Sum(nil))
	return summary
}

func checkSessionToolPreservation(before, after []byte, report *database.SessionContextCleanup) error {
	report.ToolsBefore = summarizeSessionTools(before)
	report.ToolsAfter = summarizeSessionTools(after)
	return checkSessionToolSummary(report)
}

// Used only after the caller validated before and constructed after from
// validated slices. Borrow the bodies for this synchronous summary; retain
// only counts and digests, never the text or an alias into a large request.
func checkValidatedSessionToolPreservation(before, after []byte, report *database.SessionContextCleanup) error {
	report.ToolsBefore = summarizeSessionToolsFromRoot(sessionContextValue(before))
	if sameSIWCForwardBuffer(before, after) {
		copy := *report.ToolsBefore
		report.ToolsAfter = &copy
	} else {
		report.ToolsAfter = summarizeSessionToolsFromRoot(sessionContextValue(after))
	}
	return checkSessionToolSummary(report)
}

func checkSessionToolSummary(report *database.SessionContextCleanup) error {
	if report.ToolsBefore != nil && report.ToolsAfter != nil && *report.ToolsBefore == *report.ToolsAfter {
		report.ToolPreservation = "preserved"
		return nil
	}
	report.ToolPreservation = "lost"
	return &Error{Code: "codex_session_tool_context_lost", Type: ErrorTypeServerError, HTTPStatus: http.StatusInternalServerError, Message: "网关处理会话时工具上下文完整性校验失败，请联系管理员检查诊断。"}
}

func sessionToolsEqual(before, after []byte) bool {
	a, b := summarizeSessionTools(before), summarizeSessionTools(after)
	return a != nil && b != nil && *a == *b
}
