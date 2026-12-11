package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

type swUnexecutedTask struct{ index int }

func (t *swUnexecutedTask) Error() string {
	return fmt.Sprintf("input[%d]: %s", t.index, swMissingTask)
}

// The local stream owns no socket or model slot. The outer executor can
// release admission even when the consumer delays reading or closing it.
type swTaskLocalBody struct{ *bytes.Reader }

func (*swTaskLocalBody) Close() error { return nil }

func (t *swUnexecutedTask) response(ctx context.Context, diag siwcContinuationDiagnostic, model, owner string, accountID int64, credentialOwner string, input []json.RawMessage, warmup bool, counters *siwcRoutingCounters) *http.Response {
	id := NewUpstreamSessionUUID()
	now := time.Now().Unix()
	var stream []byte
	add := func(kind string, event gin.H) []byte {
		data, _ := json.Marshal(event)
		stream = append(stream, siwcSSEFrame(kind, data)...)
		return data
	}
	outcome := "task_not_executed"
	if warmup {
		// A native client can send [] with just this ID on its next turn.
		// Advertise an acknowledgement only after retaining the FULL original
		// input in the existing authenticated, bounded replay cache.
		obj := localResponsesObject(id, "", model, "in_progress", "", now, false)
		add("response.created", gin.H{"type": "response.created", "sequence_number": 0, "response": obj})
		obj["status"] = "completed"
		obj["usage"] = gin.H{"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
		event := add("response.completed", gin.H{"type": "response.completed", "sequence_number": 1, "response": obj})
		var retained bool
		_, _, _ = siwcCacheCompletedWithHashes(ctx, owner, accountID, credentialOwner, input, event, nil, false, &retained)
		if retained {
			outcome = "prewarm_skipped"
			counters.agentPrewarmSkipped.Add(1)
		} else {
			stream = nil
		}
	}
	if len(stream) == 0 {
		counters.agentTasksNotExecuted.Add(1)
		for _, event := range localResponsesTextEvents(id, "msg_"+NewUpstreamSessionUUID(), model, t.Error(), now, "", "agent_task_unavailable") {
			add(event.name, event.payload)
		}
	}
	diag.Result, diag.Adaptation.AgentTaskOutcome = outcome, outcome
	recordSIWCTransport(ctx, diag)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: &swTaskLocalBody{bytes.NewReader(stream)}}
}
