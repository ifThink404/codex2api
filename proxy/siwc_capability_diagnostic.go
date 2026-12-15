package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/tidwall/gjson"
)

type siwcCapabilityPart struct {
	Item     int    `json:"item"`
	Index    int    `json:"index"`
	Type     string `json:"type"`
	TypeHash string `json:"type_hash,omitempty"`
}

// Only discriminators and positions from the actual rejected frame are recorded.
// Unknown strings can be caller-controlled; retain their fingerprint only.
type siwcCapabilityDiagnostic struct {
	Items        int                        `json:"items"`
	ItemTypes    map[string]int             `json:"item_types"`
	SpecialItems []responsesInputItemSample `json:"special_items,omitempty"`
	ContentTypes map[string]int             `json:"content_types,omitempty"`
	PartSamples  []siwcCapabilityPart       `json:"part_samples,omitempty"`
}

func siwcCapabilityShape(wire []byte) *siwcCapabilityDiagnostic {
	var shape responsesInputDiagnostic
	d := &siwcCapabilityDiagnostic{ContentTypes: make(map[string]int)}
	input := gjson.Get(borrowedJSONString(wire), "input")
	if !input.IsArray() {
		return d
	}
	input.ForEach(func(_, item gjson.Result) bool {
		index := shape.InputItems
		shape.InputItems++
		shape.recordItemType(item)
		content := item.Get("content")
		if !content.IsArray() {
			return true
		}
		content.ForEach(func(pos, part gjson.Result) bool {
			kind := part.Get("type").Str
			hash := ""
			switch kind {
			case "input_text", "output_text", "input_image", "input_file", "input_audio", "input_video", "encrypted_content", "text", "refusal", "audio", "video":
			default:
				if len(d.PartSamples) < 12 {
					sum := sha256.Sum256([]byte(kind))
					hash = hex.EncodeToString(sum[:12])
				}
				kind = "other"
			}
			if len(d.PartSamples) < 12 && (kind == "other" || d.ContentTypes[kind] == 0) {
				d.PartSamples = append(d.PartSamples, siwcCapabilityPart{Item: index, Index: int(pos.Int()), Type: strings.Clone(kind), TypeHash: hash})
			}
			d.ContentTypes[strings.Clone(kind)]++
			return true
		})
		return true
	})
	d.Items, d.ItemTypes, d.SpecialItems = shape.InputItems, shape.ItemTypes, shape.SpecialItemSamples
	return d
}

func recordSIWCWireRejection(ctx context.Context, observer *TransportObserver, wire, payload []byte) {
	siwcStreamWire{raw: wire}.recordRejection(ctx, observer, payload)
}

func (wire siwcStreamWire) recordRejection(ctx context.Context, observer *TransportObserver, payload []byte) {
	failure := responseFailedErrorBody(payload)
	code := gjson.GetBytes(failure, "error.code")
	if !code.Exists() {
		code = gjson.GetBytes(failure, "code")
	}
	if code.Str == "subscription_sharing_unsupported_capability" {
		if observer != nil {
			d := siwcCapabilityShape(wire.bytes())
			observer.update(func(t *UpstreamTransportDiagnostic) { t.SIWCCapability = d })
		}
		return
	}
	// A transport or quota failure never needs a copy of the sent history.
	if len(wire.inserts) != 0 && !isRejectedEncryptedContentFailure(failure) {
		return
	}
	recordPreservedEncryptedRejection(ctx, wire.bytes(), payload)
}
