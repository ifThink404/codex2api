package proxy

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Only non-negative integer counts reported by the service are usable. In
// particular, never double count cached input, reasoning or image tokens.
func swUsageCount(usage gjson.Result, key string) (int64, bool) {
	v := usage.Get(key)
	if v.Type != gjson.Number {
		return 0, false
	}
	n, err := strconv.ParseInt(v.Raw, 10, 32)
	return n, err == nil && n >= 0
}

// Only bounded recovery can adjust the already validated compaction rule.
func swSetCompactionThreshold(body []byte, a *siwcRequestAdaptation, next int64, source string) ([]byte, error) {
	rules := gjson.Get(borrowedJSONString(body), "context_management")
	for i, r := range rules.Array() {
		if r.Get("type").Str != "compaction" {
			continue
		}
		out, err := sjson.SetBytes(body, "context_management."+strconv.Itoa(i)+".compact_threshold", next)
		if err != nil {
			return nil, err
		}
		if a.CompactionInitialThreshold == 0 {
			a.CompactionInitialThreshold = a.CompactionThreshold
		}
		a.CompactionThreshold = next
		a.CompactionThresholdSource = source
		return out, nil
	}
	return nil, siwcCompactionResultMissing()
}

// SW may return a checkpoint followed by a long sequence of reasoning
// items and an explicit max_messages terminal. Validate the whole result
// before deciding whether to start a fresh, isolated maintenance turn.
// The incomplete checkpoint is never returned, cached or used for replay.
func (p *siwcCompactionProjection) recordMessageLimit(data []byte) {
	r := gjson.GetBytes(data, "response")
	output := r.Get("output")
	if !json.Valid(data) || responseJSONKind(data) != '{' || !r.IsObject() || !r.Get("incomplete_details").IsObject() || r.Get("status").Str != "incomplete" ||
		r.Get("error").Type != gjson.Null || r.Get("refusal").Type != gjson.Null || !output.IsArray() {
		p.diagnostic.Reason = "invalid_terminal_output"
		return
	}
	if _, dup := responseObjectView(data); dup {
		p.diagnostic.Reason = "invalid_terminal_output"
		return
	}
	if _, dup := responseObjectView([]byte(r.Raw)); dup {
		p.diagnostic.Reason = "invalid_terminal_output"
		return
	}
	if _, dup := responseObjectView([]byte(r.Get("incomplete_details").Raw)); dup {
		p.diagnostic.Reason = "invalid_terminal_output"
		return
	}
	for i, item := range output.Array() {
		if item.Get("type").Str == "compaction" {
			p.diagnostic.TerminalCheckpoints++
		}
		p.record(i, item)
	}
	if p.diagnostic.Reason == "" {
		if len(p.pending) != 0 || p.maxIndex+1 != len(p.done) {
			p.diagnostic.Reason = "unfinished_output_item"
			return
		}
		p.diagnostic.Reason = "message_limit"
	}
}

// Never retry a failed transport, an ambiguous operation or a business
// action. At most one acknowledgement correction and one message-limit
// recovery can occur. The second recovery can never start another request.
func (p *siwcCompactionProjection) canCorrect(a siwcRequestAdaptation) bool {
	if p == nil || !p.isolated || p.diagnostic.MessageLimitRecovery || p.lastBusiness >= 0 ||
		len(p.pending) != 0 || p.maxIndex+1 != len(p.done) || p.diagnostic.UndeliveredInput <= 0 {
		return false
	}
	if p.diagnostic.Reason == "message_limit" {
		return p.lastIndex >= 0 && p.lastFinal < 0 && p.summary.Reasoning > 0 && p.diagnostic.UndeliveredOutput > 0
	}
	return !p.corrected && a.CompactionThresholdSource != "client" &&
		a.CompactionThreshold > swMinCompactionThreshold &&
		p.diagnostic.Reason == "no_checkpoint" && p.diagnostic.DoneCheckpoints == 0 && p.diagnostic.TerminalCheckpoints == 0 &&
		p.diagnostic.UndeliveredInput > swMinCompactionThreshold &&
		p.lastIndex < 0 && p.summary.FunctionAcks == 1 &&
		p.summary.FinalAcks == 0 &&
		p.maxIndex == p.lastFinal
}

func (p *siwcCompactionProjection) correctThreshold(ctx context.Context, full []byte, diag *siwcContinuationDiagnostic) ([]byte, error) {
	if ctx.Err() != nil || !diag.swCanReplayCompaction() || !p.canCorrect(diag.Adaptation) || gjson.GetBytes(full, "previous_response_id").Str != "" {
		return nil, siwcCompactionResultMissing()
	}
	measured := p.diagnostic.UndeliveredInput
	// The service's reported input includes tokens that do not advance
	// automatic compaction. This matters especially after an earlier
	// checkpoint. Once a verified private ack proves the normal policy
	// missed, use SW's minimum trigger for this one recovery request.
	// This does not cap the summary length or change future thresholds.
	a := &diag.Adaptation
	limit := p.diagnostic.Reason == "message_limit"
	source := "ack_floor"
	out := full
	var err error
	if limit {
		// The preceding turn had an installable item but kept reasoning
		// about the task. Keep the entire original input, bind only the
		// private function and avoid conflicting per-response instructions.
		// No caller tool is run or exposed to the public stream.
		out, err = sjson.SetBytes(out, "instructions", swCompactionInstruction(a.compactionAck))
		if err != nil {
			return nil, err
		}
		source = "message_limit_floor"
	}
	if a.CompactionThresholdSource != "client" {
		out, err = swSetCompactionThreshold(out, a, swMinCompactionThreshold, source)
		if err != nil {
			return nil, err
		}
	}
	a.CompactionMeasuredTokens = measured
	diag.SentBytes = len(out)
	diag.SentItems = int(gjson.Get(borrowedJSONString(out), "input.#").Int())
	nextProjection := a.compactionProjection(ctx)
	if nextProjection == nil || !nextProjection.isolated {
		return nil, siwcCompactionResultMissing()
	}
	// A fresh attempt must keep the original envelope scope and key. None
	// of the incomplete output, pending slots or unsealed tail can carry over.
	nextProjection.codec, nextProjection.scope, nextProjection.owner = p.codec, p.scope, p.owner
	nextProjection.acceptedAt, nextProjection.sequence = p.acceptedAt, p.sequence
	nextProjection.lifecycleID, nextProjection.corrected = p.lifecycleID, true
	nextProjection.diagnostic.CorrectionInput = p.diagnostic.CorrectionInput + measured
	nextProjection.diagnostic.CorrectionOutput = p.diagnostic.CorrectionOutput + p.diagnostic.UndeliveredOutput
	nextProjection.diagnostic.MessageLimitRecovery = limit
	*p = *nextProjection
	p.publishResult("waiting_for_checkpoint")
	return out, nil
}

// A lossy restart or a changed owner cannot authorize an internal replay.
// A WS delta additionally needs a complete, validated history on this lease.
func (d *siwcContinuationDiagnostic) swCanReplayCompaction() bool {
	return d.HistoryRestart == "" && d.ContextCleanup == nil && !d.AccountChanged &&
		d.OpaqueItemsDropped == 0 && d.Adaptation.OpaqueHistoryOmitted == 0 &&
		d.Adaptation.PastAgentPartsMissing == 0 && d.Adaptation.ToolResultPartsOmitted == 0
}
