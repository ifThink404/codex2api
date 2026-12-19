package promptfilter

import (
	"bytes"
	"strings"
	"unsafe"

	"github.com/codex2api/internal/jsonview"
	"github.com/tidwall/gjson"
)

func borrowEnvelopeBytes(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func isEnvelopeToolCallType(itemType string) bool {
	switch itemType {
	case "function_call", "tool_call", "local_shell_call", "shell_call", "apply_patch_call",
		"tool_search_call", "custom_tool_call", "mcp_tool_call", "mcp_call", "mcp_list_tools",
		"mcp_approval_request", "mcp_approval_response", "additional_tools", "code_interpreter_call",
		"computer_call", "file_search_call", "image_generation_call", "web_search_call", "tool_use":
		return true
	default:
		return false
	}
}

func isEnvelopeToolOutputType(itemType string) bool {
	switch itemType {
	case "function_call_output", "tool_call_output", "local_shell_call_output", "shell_call_output",
		"apply_patch_call_output", "tool_search_output", "tool_search_call_output", "custom_tool_call_output",
		"mcp_tool_call_output", "computer_call_output", "mcp_call_output", "tool_result":
		return true
	default:
		return false
	}
}

func decodedEdgeWhitespaceUpperBound(lit []byte) int {
	n := 0
	i := 0
	for i < len(lit) {
		c := lit[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' {
			i++
			n++
			continue
		}
		if c == '\\' && i+1 < len(lit) {
			switch lit[i+1] {
			case 'n', 'r', 't', 'f':
				i += 2
				n++
				continue
			case 'u':
				if i+6 <= len(lit) {
					i += 6
					n += 3
					continue
				}
			}
		}
		break
	}
	for j := len(lit); j > i; {
		c := lit[j-1]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' {
			j--
			n++
			continue
		}
		if j-2 >= i && lit[j-2] == '\\' {
			switch lit[j-1] {
			case 'n', 'r', 't', 'f':
				j -= 2
				n++
				continue
			}
		}
		if j-6 >= i && lit[j-6] == '\\' && lit[j-5] == 'u' {
			j -= 6
			n += 3
			continue
		}
		break
	}
	return n
}

func countLiteralEscapes(lit []byte) (slashes int, hasUnicode bool) {
	for idx := 0; idx < len(lit); {
		n := bytes.IndexByte(lit[idx:], '\\')
		if n < 0 {
			break
		}
		idx += n
		slashes++
		if idx+1 < len(lit) && lit[idx+1] == 'u' {
			hasUnicode = true
		}
		idx++
	}
	return slashes, hasUnicode
}

// hugeLiteralExceedsCap proves a multi-MB literal decodes to at least byteCap
// bytes after TrimSpace using only a bounded interior window.
func hugeLiteralExceedsCap(lit []byte, byteCap int) (exceeds bool, hasNoticeCandidate bool) {
	edgeWS := decodedEdgeWhitespaceUpperBound(lit)
	rawEdge := min(len(lit)/4, 6*edgeWS+16)
	mid := lit[rawEdge : len(lit)-rawEdge]
	win := mid
	if len(win) > 4*byteCap {
		start := (len(win) - 4*byteCap) / 2
		win = win[start : start+4*byteCap]
	}
	slashes, hasUnicode := countLiteralEscapes(win)
	winMin := len(win) - slashes - 12
	if hasUnicode {
		winMin = len(win) - 6*slashes - 12
	}
	if winMin < byteCap {
		return false, true
	}
	return true, mayContainSystemNotice(jsonview.Borrow(lit))
}

// estimateSkippedAuxiliary computes conservative segment/byte bounds for an
// omitted auxiliary item without decoding or retaining its payload.
func estimateSkippedAuxiliary(raw []byte, role, itemType string, byteCap int) (minSegs, maxSegs, minBytes, maxBytes int) {
	if len(raw) == 0 {
		return 0, 0, 0, 0
	}
	rawText := jsonview.Borrow(raw)
	rawMember := func(name string) (string, bool) {
		var found string
		ok := false
		if !jsonview.Visit(rawText, func(key, val string, _ int) bool {
			if key == name {
				found, ok = val, true
				return false
			}
			return true
		}) {
			v := gjson.Parse(rawText).Get(name)
			return v.Raw, v.Exists()
		}
		return found, ok
	}
	fieldRaw := func(name string) []byte {
		v, ok := rawMember(name)
		if !ok || v == "" {
			return nil
		}
		s := strings.TrimSpace(v)
		if s == "null" {
			return nil
		}
		return borrowEnvelopeBytes(s)
	}
	if role == "" {
		if itemType == "encrypted_content" {
			return 0, 0, 0, 0
		}
		if isEnvelopeAttachmentBlockType(itemType) || itemType == "compaction_trigger" || itemType == "item_reference" {
			if len(raw) > maxAttachmentReferenceBytes {
				return 0, 0, 0, 0
			}
			return 0, 4, 0, min(len(raw), byteCap)
		}
		if isEnvelopeToolCallType(itemType) {
			if len(raw) <= byteCap {
				return 0, 8, 0, len(raw)
			}
			sum := 0
			for _, name := range []string{"arguments", "function", "input", "action", "query", "tool_calls"} {
				if m := fieldRaw(name); len(m) > 0 {
					if name == "function" {
						var nested string
						if jsonview.Visit(jsonview.Borrow(m), func(k, val string, _ int) bool {
							if k == "arguments" {
								nested = val
								return false
							}
							return true
						}) && nested != "" {
							sum += len(strings.TrimSpace(nested))
						}
					} else {
						sum += len(m)
					}
				}
			}
			return 0, 8, 0, min(sum, byteCap)
		}
		if itemType != "" && !recognizedEnvelopeContentBlockType(itemType) {
			return 0, 0, 0, 0
		}
	}
	var names []string
	switch {
	case role == "tool" || role == "function" || isEnvelopeToolOutputType(itemType):
		names = []string{"output", "content", "text"}
	case itemType == "output_text" || itemType == "refusal" || itemType == "agent_message":
		names = []string{"content", "text", "output"}
	case itemType == "reasoning" || itemType == "summary_text" || itemType == "compaction" || itemType == "context_compaction":
		names = []string{"summary", "content", "text"}
	default:
		names = []string{"content", "text"}
	}
	var member []byte
	for _, name := range names {
		if m := fieldRaw(name); len(m) > 0 {
			member = m
			break
		}
	}
	if len(member) == 0 {
		return 0, 2, 0, 0
	}
	return estimateSkippedMemberBounds(member, byteCap)
}

func estimateSkippedMemberBounds(member []byte, byteCap int) (minSegs, maxSegs, minBytes, maxBytes int) {
	if member[0] == '"' && len(member) >= 2 {
		lit := member[1 : len(member)-1]
		if len(lit) > 16*byteCap {
			if exceeds, noticeCandidate := hugeLiteralExceedsCap(lit, byteCap); exceeds {
				if noticeCandidate {
					return 1, 2, 0, byteCap
				}
				return 1, 2, byteCap, byteCap
			}
		}
		slashes, hasUnicode := countLiteralEscapes(lit)
		decodedMax := len(lit) - slashes
		bMin, bMax := 0, decodedMax
		if slashes == 0 {
			trimmed := bytes.TrimSpace(lit)
			bMin, bMax = len(trimmed), len(trimmed)
			if mayContainSystemNotice(jsonview.Borrow(trimmed)) {
				bMin = 0
			}
		} else {
			decodedMin := decodedMax
			if hasUnicode {
				decodedMin = len(lit) - 6*slashes
			}
			bMin = max(0, decodedMin-decodedEdgeWhitespaceUpperBound(lit))
			if mayContainSystemNotice(jsonview.Borrow(lit)) {
				bMin = 0
			}
		}
		return 1, 2, min(bMin, byteCap), min(bMax, byteCap)
	}
	if member[0] == '[' {
		segs := 1 + bytes.Count(member, []byte(`"text"`)) + bytes.Count(member, []byte(`"output"`)) + bytes.Count(member, []byte(`"summary"`))
		return 0, min(segs, MaxGuardMaxSegments+1), 0, min(len(member), byteCap)
	}
	return 0, 2, 0, min(len(member), byteCap)
}

func (b *envelopeBuilder) recordSkippedAuxiliary(raw []byte, role, itemType string) {
	if !b.antiCyberOnly {
		b.skipOversizedAuxiliary(OriginToolOutput, len(raw))
		return
	}
	byteCap := max(b.currentUserBytes, b.auxiliaryBytes) + 1
	sMin, sMax, bMin, bMax := estimateSkippedAuxiliary(raw, role, itemType, byteCap)
	b.skippedAuxMinSegs += sMin
	b.skippedAuxMaxSegs += sMax
	b.skippedAuxMinBytes += bMin
	b.skippedAuxMaxBytes += bMax
}

func (b *envelopeBuilder) recordSkippedTopLevelResult(result gjson.Result, role string) {
	if !result.Exists() || result.Type == gjson.Null || result.Raw == "" {
		return
	}
	byteCap := max(b.currentUserBytes, b.auxiliaryBytes) + 1
	sMin, sMax, bMin, bMax := estimateSkippedMemberBounds(borrowEnvelopeBytes(strings.TrimSpace(result.Raw)), byteCap)
	b.skippedAuxMinSegs += sMin
	b.skippedAuxMaxSegs += sMax
	b.skippedAuxMinBytes += bMin
	b.skippedAuxMaxBytes += bMax
}

func (b *envelopeBuilder) settleSkippedAuxiliaryBudget() {
	if !b.antiCyberOnly || (b.skippedAuxMaxSegs == 0 && b.skippedAuxMaxBytes == 0) {
		return
	}
	maxAux := max(b.currentUserBytes, b.auxiliaryBytes)
	existingAuxSegs, existingAuxBytes, currentSegs := 0, 0, 0
	for _, seg := range b.envelope.Segments {
		if segmentUsesCurrentUserBudget(seg) {
			currentSegs++
		} else {
			existingAuxSegs++
			existingAuxBytes += min(len(seg.Text), maxAux)
		}
	}
	remainingBytes := maxAux - existingAuxBytes
	remainingSegs := (b.maxSegments - currentSegs) - existingAuxSegs
	if b.skippedAuxMinBytes > remainingBytes || b.skippedAuxMinSegs > remainingSegs {
		b.envelope.Truncated = true
		b.envelope.AuxiliaryTruncated = true
		return
	}
	if b.skippedAuxMaxBytes > remainingBytes || b.skippedAuxMaxSegs > remainingSegs {
		b.envelope.auxBudgetUncertain = true
	}
}
