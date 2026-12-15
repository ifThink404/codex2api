package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tidwall/gjson"
)

// One tracker per physical response, never per account, client connection or
// retry loop. In particular, the previous turn's ID is not evidence for this one.
type requireStreamIdentityKey struct{}

type responseStreamIdentity struct {
	id string
}

var errResponseStreamID = errors.New("upstream response ID missing or inconsistent")

// Native compatibility layers also carry partial internal events (folds,
// quota checks and progress frames). Require a complete lifecycle only after
// the actual capability route was selected. A mapped ordinary stream can still
// repair a sparse terminal if it has already established its own response ID.
func (s *responseStreamIdentity) observeMapped(ctx context.Context, kind string, data []byte) ([]byte, error) {
	switch kind {
	case "response.created", "response.in_progress", "response.queued", "response.completed", "response.done", "response.incomplete":
	default:
		return data, nil
	}
	if ctx == nil {
		return data, nil
	}
	strict, _ := ctx.Value(requireStreamIdentityKey{}).(bool)
	if !strict && (responseIdentityFrom(ctx) == nil || s.id == "" && gjson.GetBytes(data, "response.id").Str == "") {
		return data, nil
	}
	return s.observe(ctx, kind, data)
}

func (s *responseStreamIdentity) observe(ctx context.Context, kind string, data []byte) ([]byte, error) {
	terminal := false
	switch kind {
	case "response.created", "response.in_progress", "response.queued":
	case "response.completed", "response.done", "response.incomplete":
		terminal = true
	default:
		return data, nil
	}
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if binding == nil || !binding.nativeSearchResponses {
		return data, nil
	}
	// Only the protocol envelope can mint an ID. Do not consult output items,
	// generated text, headers, previous_response_id or any nested metadata.
	if responseJSONKind(data) != '{' || !gjson.ValidBytes(data) {
		return nil, responseStreamIDFailure(ctx, "invalid_envelope")
	}
	response, duplicate := responseIdentityField(data, "response")
	if duplicate {
		return nil, responseStreamIDFailure(ctx, "ambiguous_envelope")
	}
	if responseJSONKind(response) != '{' {
		if !terminal && len(response) == 0 {
			return data, nil
		}
		return nil, responseStreamIDFailure(ctx, "missing_response")
	}
	value, duplicate := responseIdentityField(response, "id")
	if duplicate {
		return nil, responseStreamIDFailure(ctx, "ambiguous_response")
	}
	id := gjson.Parse(borrowedJSONString(value))
	switch {
	case id.Type == gjson.String && id.Str != "":
		if len(id.Str) > 256 || !utf8.ValidString(id.Str) || strings.IndexFunc(id.Str, invalidResponseIDRune) >= 0 {
			return nil, responseStreamIDFailure(ctx, "invalid_id")
		}
		if s.id != "" && id.Str != s.id {
			return nil, responseStreamIDFailure(ctx, "conflict")
		}
		if s.id == "" {
			s.id = strings.Clone(id.Str)
		}
		return data, nil
	case id.Type != gjson.Null && id.Type != gjson.String:
		return nil, responseStreamIDFailure(ctx, "invalid_type")
	case !terminal:
		return data, nil
	case s.id == "":
		return nil, responseStreamIDFailure(ctx, "missing")
	}
	// Rebuild only on a sparse terminal. Escaped keys must be replaced
	// in place semantically rather than creating a second decoded "id".
	root, _ := responseObjectView(data)
	fields, _ := responseObjectView(response)
	fields["id"], _ = json.Marshal(s.id)
	root["response"] = marshalResponseObject(fields)
	fixed := marshalResponseObject(root)
	recordResponseStreamID(ctx, "restored_from_lifecycle", false)
	return fixed, nil
}

func invalidResponseIDRune(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r) || r == utf8.RuneError
}

func recordResponseStreamID(ctx context.Context, result string, blocked bool) {
	UpstreamTransportObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		delivery := ResponsesStreamDeliveryDiagnostic{UsageSource: "missing", TerminalWrite: "not_seen"}
		if d.StreamDelivery != nil {
			delivery = *d.StreamDelivery
		}
		delivery.ResponseIDResult = result
		d.StreamDelivery = &delivery
		if blocked {
			d.ReplayBlocked = true
		}
	})
}

func responseStreamIDFailure(ctx context.Context, reason string) error {
	recordResponseStreamID(ctx, reason, true)
	return BlockTransportReplay(errResponseStreamID)
}

// Validated objects only. Keep the usual lifecycle envelope on the stack
// and retain duplicate detection for every direct field, including escapes.
// Wide or unusual keys use the standard object reader with identical checks.
func responseIdentityField(raw []byte, name string) ([]byte, bool) {
	var keys [20]string
	var n int
	var field []byte
	for i := responseSkipSpace(raw, 0) + 1; ; {
		i = responseSkipSpace(raw, i)
		if raw[i] == '}' {
			return field, false
		}
		end := responseValueEnd(raw, i)
		key := raw[i+1 : end-1]
		if n == len(keys) || bytes.IndexByte(key, '\\') >= 0 || !utf8.Valid(key) {
			fields, dup := responseObjectView(raw)
			return fields[name], dup
		}
		k := borrowedJSONString(key)
		for _, prev := range keys[:n] {
			if prev == k {
				return nil, true
			}
		}
		keys[n] = k
		n++
		i = responseSkipSpace(raw, responseSkipSpace(raw, end)+1)
		end = responseValueEnd(raw, i)
		if k == name {
			field = raw[i:end]
		}
		i = responseSkipSpace(raw, end)
		if raw[i] == ',' {
			i++
		}
	}
}
