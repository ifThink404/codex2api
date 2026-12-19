package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"

	"github.com/codex2api/internal/jsonview"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Only body-dependent facts, never a final route decision, model, header,
// credential or decoded payload. The ingress reader owns the single writer;
// retainResponseFrameFacts copies the flags by value for later readers.
type nativeInputFacts struct {
	scanned bool
	audio   bool
	replay  bool
}

type nativeDetectionBody struct {
	raw     []byte
	fields  map[string]json.RawMessage
	input   nativeInputFacts
	ingress *requestEnvelopeReadScope
}

func nativeBodyFor(c *gin.Context, body []byte) nativeDetectionBody {
	v := nativeDetectionBody{raw: body}
	if len(body) < responseProjectionMinBytes || !reuseLargeRequestScans || ginResponseParser(c) == standardResponseParser {
		return v
	}
	if s := requestEnvelopeScope(c, body); s != nil && s.valid && !s.duplicates && s.fields != nil {
		v.fields, v.input, v.ingress = s.fields, s.nativeInput, s
	} else if f := responseFrameFactsFor(c, body); f != nil {
		v.fields, v.input = f.fields, f.nativeInput
	} else if c != nil && c.Request != nil {
		// Fast forwarding switches the active scope to a small controls
		// envelope. Only the original, already validated source may reuse
		// its own facts; never classify an original from controls alone.
		f, _ := c.Request.Context().Value(siwcForwardKey{}).(*siwcForwardState)
		if f != nil && f.fields != nil && sameSIWCForwardBuffer(f.source, body) {
			v.fields, v.input = f.fields, f.nativeInput
		}
	}
	return v
}

// Read scalar controls from the same immutable envelope, or use the old
// first-key reader when the input was rewritten or has duplicate fields.
func (v nativeDetectionBody) field(path string) gjson.Result {
	if v.fields == nil {
		return gjson.Get(borrowedJSONString(v.raw), path)
	}
	key, sub, nested := strings.Cut(path, ".")
	raw := borrowedJSONString(v.fields[key])
	if nested {
		return gjson.Get(raw, sub)
	}
	return gjson.Parse(raw)
}

func (v *nativeDetectionBody) inspect(c *gin.Context) {
	if v.input.scanned {
		return
	}
	if v.fields == nil && len(v.raw) >= responseProjectionMinBytes && reuseLargeRequestScans && ginResponseParser(c) == preparedResponseParser {
		v.fields = scanLargeRequestControls(v.raw, func(key string) bool {
			switch key {
			case "input", "messages", "model", "reasoning", "reasoning_effort", "client_metadata":
				return true
			}
			return false
		})
	}
	if v.fields != nil {
		v.input = inspectNativeInput(v.raw, v.fields)
		if v.ingress != nil {
			v.ingress.nativeInput = v.input
		}
	}
}

// These are the exact direct children used by the protocol, not recursive
// searches. Never decode an unrelated text, tool result or audio payload.
func nativePartFields(raw string, withContent bool) (kind, content string) {
	if len(raw) == 0 || raw[0] != '{' {
		return "", ""
	}
	jsonview.Visit(raw, func(key, value string, _ int) bool {
		switch key {
		case "type":
			if kind == "" {
				kind = value
			}
		case "content":
			if withContent && content == "" {
				content = value
			}
		}
		return kind == "" || (withContent && content == "")
	})
	return kind, content
}

func inspectNativeInput(body []byte, fields map[string]json.RawMessage) nativeInputFacts {
	var audio, escapedAudio, replay bool
	checkType := func(kind string) string {
		if len(kind) == 0 || kind[0] != '"' {
			return ""
		}
		value := strings.ToLower(strings.TrimSpace(gjson.Parse(kind).Str))
		if audioBlockType(value) {
			if strings.Contains(kind, "\\") {
				escapedAudio = true
			} else {
				audio = true
			}
		}
		return value
	}
	for _, key := range [...]string{"input", "messages"} {
		arr := borrowedJSONString(fields[key])
		if len(arr) == 0 || arr[0] != '[' {
			continue
		}
		jsonview.Visit(arr, func(_ string, item string, _ int) bool {
			rawType, content := nativePartFields(item, true)
			kind := checkType(rawType)
			if !audio && !escapedAudio && len(content) > 0 && content[0] == '[' {
				jsonview.Visit(content, func(_ string, part string, _ int) bool {
					typ, _ := nativePartFields(part, false)
					checkType(typ)
					return !audio && !escapedAudio
				})
			}
			if !audio && !replay && key == "input" && (kind == "reasoning" || kind == "configuration_update") {
				p, d := nativeItemEffort(gjson.Parse(item), kind)
				replay = p || d
			}
			return !audio
		})
		if audio {
			break
		}
	}
	// Compatibility with the original literal gates. Only escaped type names
	// can describe audio without spelling "audio" anywhere in the raw JSON.
	if escapedAudio && !audio {
		audio = rawAudioMarker(body)
	}
	if replay {
		replay = rawEffortMarker(body)
	}
	return nativeInputFacts{scanned: true, audio: audio, replay: replay}
}

func rawEffortMarker(body []byte) bool {
	return bytes.Contains(body, []byte("configuration_update")) || bytes.Contains(body, []byte("\"reasoning\""))
}

// Escaped audio discriminators retain the old Unicode-lowercase literal
// gate, including dotted I. Match the single token without copying the body.
func rawAudioMarker(body []byte) bool {
	const marker = "audio"
	if bytes.Contains(body, []byte(marker)) {
		return true
	}
	matched := 0
	for _, r := range borrowedJSONString(body) {
		c := unicode.ToLower(r)
		if c == rune(marker[matched]) {
			matched++
			if matched == len(marker) {
				return true
			}
		} else if c == 'a' {
			matched = 1
		} else {
			matched = 0
		}
	}
	return false
}

func nativeItemEffort(item gjson.Result, kind string) (persistent, disabled bool) {
	switch kind {
	case "configuration_update":
		effort := strings.ToLower(strings.TrimSpace(item.Get("reasoning.effort").Str))
		return effort == "persistent", effort == "disabled"
	case "reasoning":
		effort := strings.ToLower(strings.TrimSpace(item.Get("effort").Str))
		if effort == "" {
			effort = strings.ToLower(strings.TrimSpace(item.Get("reasoning.effort").Str))
		}
		return effort == "disabled" || effort == "persistent", false
	}
	return false, false
}

func maySpellAudio(body []byte) bool {
	return bytes.Contains(body, []byte("au")) || bytes.Contains(body, []byte("Au")) ||
		bytes.Contains(body, []byte("aU")) || bytes.Contains(body, []byte("AU"))
}
