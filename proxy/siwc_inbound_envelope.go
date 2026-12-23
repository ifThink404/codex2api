package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"strings"

	"github.com/tidwall/gjson"
)

// A syntactic view of a single, immutable inbound buffer. No owner, history
// proof, selected account or credential-dependent value is stored here.
type siwcInboundEnvelope struct {
	source      []byte
	fields      map[string]json.RawMessage
	items       []json.RawMessage
	compaction  bool
	addPriority bool
}

func readSIWCInboundEnvelope(ctx context.Context, body []byte) *siwcInboundEnvelope {
	if len(body) < responseProjectionMinBytes || !responseParserFor(ctx) {
		return nil
	}
	raw := bytes.TrimSpace(body)
	if len(raw) == 0 || raw[0] != '{' {
		return nil
	}
	var fields map[string]json.RawMessage
	if slot, _ := ctx.Value(siwcTierViewKey{}).(*siwcTierSlot); slot != nil {
		if view := slot.view.Swap(nil); view != nil && sameSIWCForwardBuffer(view.source, body) {
			fields = view.fields
			siwcTierViewHits.Add(1)
		}
	}
	if fields == nil {
		siwcTierViewFallback.Add(1)
		forward, _ := ctx.Value(siwcForwardKey{}).(*siwcForwardState)
		if (forward == nil || !sameSIWCForwardBuffer(forward.source, body)) && !preparedResponseParser.request(raw) {
			return nil
		}
		var duplicates bool
		fields, duplicates = preparedResponseParser.object(raw)
		if duplicates {
			return nil // Preserve path-specific first/last-key behavior.
		}
	}
	view := &siwcInboundEnvelope{source: body, fields: fields}
	input := fields["input"]
	isTrigger := func(item []byte) bool {
		kind := gjson.Parse(borrowedJSONString(validatedJSONMember(item, "type")))
		return kind.Type == gjson.String && strings.EqualFold(strings.TrimSpace(kind.Str), "compaction_trigger")
	}
	if len(input) != 0 && input[0] == '[' {
		view.items = preparedResponseParser.array(input)
		for _, item := range view.items {
			if isTrigger(item) {
				view.compaction = true
				break
			}
		}
	} else {
		view.compaction = isTrigger(input)
	}
	return view
}

func (v *siwcInboundEnvelope) matches(body []byte) bool {
	return v != nil && sameSIWCForwardBuffer(v.source, body)
}

func (v *siwcInboundEnvelope) value(body []byte, key string) string {
	if v.matches(body) {
		return gjson.ParseBytes(v.fields[key]).String()
	}
	return gjson.GetBytes(body, key).String()
}

func (v *siwcInboundEnvelope) historyInput(ctx context.Context, body []byte) (map[string]json.RawMessage, []json.RawMessage, error) {
	var root map[string]json.RawMessage
	if v.matches(body) {
		root = maps.Clone(v.fields)
		if v.addPriority {
			root["service_tier"] = json.RawMessage(`"priority"`)
		}
		if v.items != nil {
			return root, v.items, nil
		}
	} else {
		var valid bool
		root, valid = siwcForwardObjectView(ctx, body)
		if !valid {
			return nil, nil, siwcInvalid("SIWC 请求必须是 JSON 对象")
		}
	}
	items, err := siwcInputItemsFromRoot(root)
	return root, items, err
}
