package proxy

import (
	"context"
	"strconv"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

type usageTurnStart struct {
	TurnID  string `json:"turn_id"`
	First   *bool  `json:"is_first_request"`
	Preview string `json:"prompt_preview,omitempty"`
	logged  bool
}

func (h *Handler) captureUsageTurnStart(c *gin.Context, body []byte, state *usageRequestDiagnostics) {
	if state.turnStartCaptured || h.db == nil || state.Resolved == nil {
		return
	}
	state.turnStartCaptured = true
	r := state.Resolved
	if r.RootState != "resolved" || r.Passive || r.SubagentKind != "" ||
		(r.ThreadSource != "user" && r.ThreadSource != "") {
		return
	}
	// Use the captured original identities, before outbound identity rewriting.
	thread, turn, started := "", "", ""
	for _, source := range []string{"turn_metadata_header", "client_metadata.x-codex-turn-metadata", "client_metadata"} {
		m := state.Incoming[source]
		for key, target := range map[string]*string{"thread_id": &thread, "turn_id": &turn, "turn_started_at_unix_ms": &started} {
			if value := m[key]; value != "" {
				if *target != "" && *target != value {
					return // Conflicting identity is unknown, never a first turn.
				}
				*target = value
			}
		}
	}
	if !validSessionGraphUUID(thread) || !validSessionGraphUUID(turn) {
		return
	}
	state.TurnStart = &usageTurnStart{TurnID: turn}
	millis, err := strconv.ParseInt(started, 10, 64)
	if err != nil || millis <= 0 || millis > state.StartedAt.Add(time.Minute).UnixMilli() {
		return
	}
	scope := codexIdentityDigest("usage-turn-start-v1", responseCacheOwnerForRequest(c, requestAPIKeyID(c)), thread, turn)
	lookupCtx, cancel := context.WithTimeout(c.Request.Context(), time.Second)
	deadline, _ := lookupCtx.Deadline()
	first, known, err := h.db.LookupUsageTurnStart(lookupCtx, scope, state.CorrelationID, time.UnixMilli(millis))
	remaining := time.Until(deadline)
	cancel()
	if err != nil {
		return
	}
	if known && (first == nil || !*first) {
		state.TurnStart.First = first
		return
	}
	// Routing already classified compaction before account resolution. Reuse
	// those facts rather than restoring the removed full-history diagnostics.
	compaction, _ := cachedRequestCompactionMeta(c)
	preview, direct := "", false
	if r.RequestKind != "compaction" && !compaction.UsageTriggered && !compaction.HasHistory &&
		(state.ResponsesInput == nil || state.ResponsesInput.Mode == "ordinary" || state.ResponsesInput.Mode == "summary") {
		preview, direct = promptfilter.UsageUserPreview(ingressRequestBody(c, body))
	}
	if !known {
		// Charge lookup and election to the original database time budget.
		// Reading a first-turn preview does not consume that budget.
		electionCtx, cancel := context.WithTimeout(c.Request.Context(), remaining)
		first, err = h.db.ElectUsageTurnStart(electionCtx, scope, state.CorrelationID, direct)
		cancel()
		if err != nil {
			return
		}
	}
	state.TurnStart.First = first
	if first != nil && *first {
		state.TurnStart.Preview = preview
	}
}

func populateUsageTurnStart(state *usageRequestDiagnostics, input *database.UsageLogInput) {
	turn := state.TurnStart
	if turn == nil {
		return
	}
	input.TurnID = turn.TurnID
	if turn.First == nil || input.RequestType != "user" {
		return
	}
	first := *turn.First && !turn.logged
	input.IsTurnFirstRequest = &first
	if first {
		input.TurnPromptPreview = turn.Preview
		turn.logged = true // A retry attempt must not duplicate the badge.
	}
}
