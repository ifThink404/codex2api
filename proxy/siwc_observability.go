package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/internal/perfmon"
	"github.com/tidwall/gjson"
)

// Store at most eight small item fingerprints per connection, never raw input.
const siwcEvidenceItems = 8
const siwcEvidenceItemBytes = 16 << 10

var siwcEvidenceFields = [...]string{"type", "role", "status", "content", "summary", "encrypted_content", "name", "namespace", "call_id", "arguments", "input", "output", "phase", "annotations"}

type siwcItemEvidence struct {
	Exact             [32]byte
	Continuation      [32]byte
	ContinuationKnown bool
	Index             int
	Kind              string
	Bytes             int
	Present           uint16
	Limited           bool
	detail            *siwcItemFieldEvidence
}

type siwcItemFieldEvidence struct {
	fields [len(siwcEvidenceFields)][32]byte
	values [len(siwcEvidenceFields)]siwcValueEvidence
}

type siwcPrefixDiagnostic struct {
	Reason            string                `json:"reason"`
	ExpectedItems     int                   `json:"expected_items,omitempty"`
	MatchedItems      int                   `json:"matched_items,omitempty"`
	EquivalentItems   int                   `json:"equivalent_items,omitempty"`
	MismatchIndex     *int                  `json:"mismatch_index,omitempty"`
	ExpectedType      string                `json:"expected_type,omitempty"`
	ActualType        string                `json:"actual_type,omitempty"`
	Fields            []string              `json:"fields,omitempty"`
	FieldDifferences  []siwcFieldDifference `json:"field_differences,omitempty"`
	ExpectedBytes     int                   `json:"expected_item_bytes,omitempty"`
	ActualBytes       int                   `json:"actual_item_bytes,omitempty"`
	DetailsLimited    bool                  `json:"details_limited,omitempty"`
	DetailLimitReason string                `json:"detail_limit_reason,omitempty"`
}

func siwcDiagnosticItemKind(raw []byte) string {
	if len(raw) > siwcEvidenceItemBytes {
		return "large_item"
	}
	switch kind := gjson.GetBytes(raw, "type").String(); kind {
	case "message", "reasoning", "compaction", "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output", "additional_tools", "tool_search_call", "tool_search_output", "item_reference":
		return kind
	case "":
		return "message_implicit"
	default:
		return "other"
	}
}

func siwcFingerprintItem(raw json.RawMessage, index int, compact ...bool) siwcItemEvidence {
	out := siwcItemEvidence{Index: index, Kind: siwcDiagnosticItemKind(raw), Bytes: len(raw)}
	if len(raw) > siwcEvidenceItemBytes {
		out.Limited = true
		return out
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		out.Limited = true
		return out
	}
	out.Exact = sha256.Sum256(raw)
	out.Continuation, out.ContinuationKnown = siwcContinuationFingerprint(raw)
	if len(compact) != 0 && compact[0] {
		return out
	}
	out.detail = &siwcItemFieldEvidence{}
	for i, name := range siwcEvidenceFields {
		if value, ok := fields[name]; ok {
			out.Present |= 1 << i
			out.detail.fields[i] = sha256.Sum256(value)
			out.detail.values[i] = siwcValueFingerprint(value)
		}
	}
	return out
}

func siwcCompletedEvidence(input []json.RawMessage, event []byte, base int, compact ...bool) []siwcItemEvidence {
	output := gjson.GetBytes(event, "response.output")
	compactStart := siwcCompactionOutputStart(output)
	if compactStart >= 0 {
		input, base = nil, 0
	}
	// Select the tail before parsing or hashing. Large output arrays must not
	// increase the number of detailed fingerprints beyond this fixed budget.
	type candidate struct {
		index  int
		input  json.RawMessage
		output string
	}
	var ring [siwcEvidenceItems]candidate
	count := 0
	for i := max(0, len(input)-siwcEvidenceItems); i < len(input); i++ {
		ring[count%siwcEvidenceItems] = candidate{index: base + i, input: input[i]}
		count++
	}
	index := base + len(input)
	output.ForEach(func(key, value gjson.Result) bool {
		if int(key.Int()) < compactStart {
			return true
		}
		ring[count%siwcEvidenceItems] = candidate{index: index, output: value.Raw}
		count++
		index++
		return true
	})
	out := make([]siwcItemEvidence, 0, min(count, siwcEvidenceItems))
	for i := max(0, count-siwcEvidenceItems); i < count; i++ {
		value := ring[i%siwcEvidenceItems]
		item := siwcItemEvidence{Index: value.index, Limited: true, Kind: "large_item", Bytes: len(value.output)}
		if value.input != nil {
			item = siwcFingerprintItem(value.input, value.index, compact...)
		} else if len(value.output) <= siwcEvidenceItemBytes {
			// Match the normalization used when caching output hashes.
			items, err := siwcReplayItems([]json.RawMessage{json.RawMessage(value.output)})
			if err == nil {
				item = siwcFingerprintItem(items[0], value.index, compact...)
			}
		}
		out = append(out, item)
	}
	return out
}

// Byte hashes remain the fast path. Only the bounded evidence tail can prove
// equivalence after a mismatch; incomplete evidence always means full replay.
func siwcComparePrefix(input []json.RawMessage, hashes [][32]byte, evidence []siwcItemEvidence, compact ...bool) (bool, siwcPrefixDiagnostic) {
	span := perfmon.Begin(perfmon.HistoryCompare, int(responseContextLogicalBytes(input)))
	defer span.End()
	d := siwcPrefixDiagnostic{Reason: "prefix_empty", ExpectedItems: len(hashes)}
	if len(hashes) == 0 {
		return false, d
	}
	if len(input) < len(hashes) {
		d.Reason = "prefix_short"
		return false, d
	}
	for i, expected := range hashes {
		if sha256.Sum256(input[i]) == expected {
			d.MatchedItems++
			continue
		}
		mismatch := i // Only a mismatch needs a retained index; matching items stay allocation-free.
		d.Reason, d.MismatchIndex, d.ActualType = "prefix_mismatch", &mismatch, siwcDiagnosticItemKind(input[i])
		d.ActualBytes = len(input[i])
		d.DetailsLimited = true
		d.DetailLimitReason = "outside_evidence_tail"
		for _, before := range evidence {
			if before.Index != i {
				continue
			}
			d.ExpectedType = before.Kind
			d.ExpectedBytes = before.Bytes
			after := siwcFingerprintItem(input[i], i, before.detail == nil || len(compact) != 0 && compact[0])
			if before.Exact == expected && before.ContinuationKnown && after.ContinuationKnown && before.Continuation == after.Continuation {
				d.EquivalentItems++
				d.MatchedItems++
				break
			}
			if before.Limited || after.Limited {
				d.DetailLimitReason = "item_size_or_parse_limit"
				break
			}
			if before.detail == nil || after.detail == nil {
				d.DetailLimitReason = "field_details_not_collected"
				break
			}
			d.DetailsLimited = false
			d.DetailLimitReason = ""
			for j, name := range siwcEvidenceFields {
				if (before.Present^after.Present)&(1<<j) != 0 || before.detail.fields[j] != after.detail.fields[j] {
					if len(d.Fields) == 8 {
						d.DetailsLimited = true
						d.DetailLimitReason = "field_limit"
						break
					}
					d.Fields = append(d.Fields, name)
					d.FieldDifferences = append(d.FieldDifferences, siwcDescribeFieldDifference(name, before.detail.values[j], after.detail.values[j]))
				}
			}
			if len(d.Fields) == 0 {
				d.DetailsLimited = true
				d.DetailLimitReason = "untracked_field_or_item_representation"
			}
			break
		}
		if d.MatchedItems == i+1 {
			// The per-item mismatch explanation is irrelevant after equivalence
			// was proven. A later real mismatch still gets its own diagnostics.
			d = siwcPrefixDiagnostic{ExpectedItems: len(hashes), MatchedItems: d.MatchedItems, EquivalentItems: d.EquivalentItems}
			continue
		}
		return false, d
	}
	d.Reason = "matched"
	if d.EquivalentItems > 0 {
		d.Reason = "matched_equivalent"
	}
	return true, d
}

type siwcTimingDiagnostic struct {
	TransportQueueMS *int64 `json:"transport_queue_ms,omitempty"`
	CredentialsMS    *int64 `json:"credentials_ms,omitempty"`
	HistoryMS        *int64 `json:"history_ms,omitempty"`
	PrefixMS         *int64 `json:"prefix_ms,omitempty"`
	EncodeMS         *int64 `json:"encode_ms,omitempty"`
	AcquireMS        *int64 `json:"acquire_ms,omitempty"`
	HandshakeMS      *int64 `json:"handshake_ms,omitempty"`
	WriteMS          *int64 `json:"write_ms,omitempty"`
	HTTPHeadersMS    *int64 `json:"http_headers_ms,omitempty"`
	PayloadSentMS    *int64 `json:"payload_sent_ms,omitempty"`
	FirstEventMS     *int64 `json:"first_event_ms,omitempty"`
	FirstContentMS   *int64 `json:"first_content_ms,omitempty"`
	FirstEventWaitMS *int64 `json:"first_event_wait_ms,omitempty"`
}

type siwcTimingAudit struct {
	hasFirstContent atomic.Bool
	mu              sync.Mutex
	started         time.Time
	sent            time.Time
	persistent      bool // only set from a fully written, normalized inference request
	data            siwcTimingDiagnostic
	websocket       *siwcWebsocketDiagnostic
	connectionQueue *siwcConnectionQueueDiagnostic
}
type siwcTimingKey struct{}

func withSIWCTiming(ctx context.Context) context.Context {
	if _, ok := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit); ok {
		return ctx
	}
	return context.WithValue(ctx, siwcTimingKey{}, &siwcTimingAudit{started: time.Now()})
}
func siwcTimingSnapshot(ctx context.Context) *siwcTimingDiagnostic {
	a, _ := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit)
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	copy := a.data
	return &copy
}
func updateSIWCTiming(ctx context.Context, update func(*siwcTimingAudit)) {
	a, _ := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit)
	if a == nil {
		return
	}
	a.mu.Lock()
	update(a)
	copy := a.data
	a.mu.Unlock()
	siwcDiagnosticObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		if d.SIWC == nil {
			return
		}
		value := *d.SIWC
		value.Timing = &copy
		d.SIWC = &value
	})
}
func siwcRecordDuration(ctx context.Context, field string, start time.Time) {
	elapsed := time.Since(start).Milliseconds()
	updateSIWCTiming(ctx, func(a *siwcTimingAudit) {
		var slot **int64
		switch field {
		case "transport_queue":
			slot = &a.data.TransportQueueMS
		case "credentials":
			slot = &a.data.CredentialsMS
		case "history":
			slot = &a.data.HistoryMS
		case "prefix":
			slot = &a.data.PrefixMS
		case "encode":
			slot = &a.data.EncodeMS
		case "acquire":
			slot = &a.data.AcquireMS
		case "handshake":
			slot = &a.data.HandshakeMS
		case "write":
			slot = &a.data.WriteMS
		case "http_headers":
			slot = &a.data.HTTPHeadersMS
		default:
			return
		}
		if *slot != nil {
			elapsed += **slot
		}
		*slot = &elapsed
	})
}
func siwcRecordPayloadSent(ctx context.Context, persistent bool) {
	updateSIWCTiming(ctx, func(a *siwcTimingAudit) {
		a.sent = time.Now()
		a.persistent = persistent
		elapsed := time.Since(a.started).Milliseconds()
		a.data.PayloadSentMS = &elapsed
	})
}
func siwcRecordEventTiming(ctx context.Context, event []byte) {
	a, _ := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit)
	if a == nil || a.hasFirstContent.Load() {
		return
	}
	a.mu.Lock()
	eventSeen := a.data.FirstEventMS != nil
	done := eventSeen && a.data.FirstContentMS != nil
	a.mu.Unlock()
	if done {
		return
	}
	content := isFirstTokenResult(gjson.Parse(borrowedJSONString(event)))
	if eventSeen && !content {
		return
	}
	updateSIWCTiming(ctx, func(a *siwcTimingAudit) {
		elapsed := time.Since(a.started).Milliseconds()
		if a.data.FirstEventMS == nil {
			a.data.FirstEventMS = &elapsed
			if !a.sent.IsZero() {
				wait := time.Since(a.sent).Milliseconds()
				a.data.FirstEventWaitMS = &wait
			}
		}
		if content && a.data.FirstContentMS == nil {
			a.data.FirstContentMS = &elapsed
			a.hasFirstContent.Store(true)
		}
	})
}
