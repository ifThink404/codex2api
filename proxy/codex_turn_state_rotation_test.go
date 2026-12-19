package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestTurnStateNewResponseValueUpdatesOldAliasAndRetries(t *testing.T) {
	for _, ws := range []bool{false, true} {
		t.Run(map[bool]string{false: "http_header", true: "ws_frame"}[ws], func(t *testing.T) {
			h := newWindowAuthorizationHandler(t)
			account := &auth.Account{DBID: 71, AccountID: "owner"}
			h.store.AddAccount(account)
			first, _, _ := aliasRequest(t, h, 101, "turn", "", ws)
			state := turnStateSessionFrom(first.Request.Context())
			_, err := h.db.CommitSessionContinuity(t.Context(), state.rootKey, database.SessionContinuityRecord{AccountID: account.ID()})
			require.NoError(t, err)
			alias, err := state.issue(first.Request.Context(), account, "old-upstream-state", "response_header")
			require.NoError(t, err)
			next, body, _ := aliasRequest(t, h, 101, "turn", alias, ws)
			beginUsageTurnStateAttempt(next)
			oldAttempt := next.Request.Context()
			body = normalizeTurnStateIngress(next, body)
			body, headers := PrepareCodexTurnStateOutbound(oldAttempt, account, body, next.Request.Header)
			require.Equal(t, "old-upstream-state", gjson.GetBytes(body, "client_metadata.x-codex-turn-state").String())
			// A genuine upstream header is usable even when its response rejects
			// the old state. This test does not invent a production error matcher.
			response := &http.Response{StatusCode: 400, Header: http.Header{codexTurnStateHeader: {"new-upstream-state"}}, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"old state retired"}}`))}
			require.NoError(t, maskTurnStateResponse(oldAttempt, account, response))
			require.Equal(t, 400, response.StatusCode)
			require.Equal(t, alias, response.Header.Get(codexTurnStateHeader))
			beginUsageTurnStateAttempt(next)
			retryBody, retryHeaders := PrepareCodexTurnStateOutbound(next.Request.Context(), account, body, headers)
			require.Equal(t, "new-upstream-state", gjson.GetBytes(retryBody, "client_metadata.x-codex-turn-state").String())
			if !ws {
				require.Equal(t, "new-upstream-state", retryHeaders.Get(codexTurnStateHeader))
			}
			// A late response from the previous attempt cannot undo the update.
			nextState := turnStateSessionFrom(next.Request.Context())
			ignored, err := nextState.issue(oldAttempt, account, "late-obsolete-state", "response_metadata")
			require.NoError(t, err)
			require.Empty(t, ignored)
			current, found, err := h.db.ReadCodexTurnState(t.Context(), alias)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, "new-upstream-state", current.Real)
			follow, followBody, _ := aliasRequest(t, h, 101, "turn", alias, ws)
			followBody = normalizeTurnStateIngress(follow, followBody)
			require.Equal(t, "new-upstream-state", gjson.GetBytes(followBody, "client_metadata.x-codex-turn-state").String())
		})
	}
}

func TestTurnStateStaleResponseCannotAdoptVersionAndOverwriteAgain(t *testing.T) {
	h := newWindowAuthorizationHandler(t)
	account := &auth.Account{DBID: 71, AccountID: "owner"}
	h.store.AddAccount(account)
	initial, _, _ := aliasRequest(t, h, 101, "turn", "", false)
	state := turnStateSessionFrom(initial.Request.Context())
	_, err := h.db.CommitSessionContinuity(t.Context(), state.rootKey, database.SessionContinuityRecord{AccountID: account.ID()})
	require.NoError(t, err)
	alias, err := state.issue(initial.Request.Context(), account, "initial", "response_header")
	require.NoError(t, err)
	a, _, _ := aliasRequest(t, h, 101, "turn", alias, false)
	b, _, _ := aliasRequest(t, h, 101, "turn", alias, false)
	_, err = turnStateSessionFrom(a.Request.Context()).issue(a.Request.Context(), account, "winner", "response_metadata")
	require.NoError(t, err)
	for _, value := range []string{"late-first-value", "late-second-value"} {
		returned, err := turnStateSessionFrom(b.Request.Context()).issue(b.Request.Context(), account, value, "response_metadata")
		require.NoError(t, err)
		require.Equal(t, alias, returned)
		current, found, err := h.db.ReadCodexTurnState(t.Context(), alias)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, "winner", current.Real)
	}
	for _, event := range turnStateDiagnostic(b.Request.Context()).Events {
		if event.Action == "issued" {
			require.Equal(t, "skipped_stale", event.UpdateResult)
		}
	}
}

func TestTurnStateUnchangedResponseNeedsNoDatabaseWriteOrRead(t *testing.T) {
	h := newWindowAuthorizationHandler(t)
	account := &auth.Account{DBID: 71, AccountID: "owner"}
	h.store.AddAccount(account)
	initial, _, _ := aliasRequest(t, h, 101, "turn", "", false)
	state := turnStateSessionFrom(initial.Request.Context())
	_, err := h.db.CommitSessionContinuity(t.Context(), state.rootKey, database.SessionContinuityRecord{AccountID: account.ID()})
	require.NoError(t, err)
	alias, err := state.issue(initial.Request.Context(), account, "same-state", "response_header")
	require.NoError(t, err)
	next, _, _ := aliasRequest(t, h, 101, "turn", alias, false)
	// An uninitialized DB would fail any mapping query/write; keep fixture
	// cleanup responsible for closing its real database exactly once.
	originalDB := h.db
	h.db = &database.DB{}
	defer func() { h.db = originalDB }()
	for range 3 {
		returned, err := turnStateSessionFrom(next.Request.Context()).issue(next.Request.Context(), account, "same-state", "response_metadata")
		require.NoError(t, err)
		require.Equal(t, alias, returned)
	}
}

func TestTurnStateTokenlessRequestsCaptureVersionBeforeSending(t *testing.T) {
	h := newWindowAuthorizationHandler(t)
	account := &auth.Account{DBID: 71, AccountID: "owner"}
	h.store.AddAccount(account)
	initial, _, _ := aliasRequest(t, h, 101, "turn", "", false)
	state := turnStateSessionFrom(initial.Request.Context())
	_, err := h.db.CommitSessionContinuity(t.Context(), state.rootKey, database.SessionContinuityRecord{AccountID: account.ID()})
	require.NoError(t, err)
	alias, err := state.issue(initial.Request.Context(), account, "initial", "response_header")
	require.NoError(t, err)
	a, bodyA, _ := aliasRequest(t, h, 101, "turn", "", false)
	b, bodyB, _ := aliasRequest(t, h, 101, "turn", "", false)
	for _, request := range []struct {
		ctx  *gin.Context
		body []byte
	}{{a, bodyA}, {b, bodyB}} {
		out, headers := PrepareCodexTurnStateOutbound(request.ctx.Request.Context(), account, request.body, request.ctx.Request.Header)
		require.Empty(t, headers.Get(codexTurnStateHeader))
		require.False(t, gjson.GetBytes(out, "client_metadata.x-codex-turn-state").Exists(), "version snapshot must not inject a token")
	}
	_, err = turnStateSessionFrom(a.Request.Context()).issue(a.Request.Context(), account, "new-state", "response_header")
	require.NoError(t, err)
	_, err = turnStateSessionFrom(b.Request.Context()).issue(b.Request.Context(), account, "late-state", "response_header")
	require.NoError(t, err)
	current, found, err := h.db.ReadCodexTurnState(t.Context(), alias)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "new-state", current.Real)
	c, bodyC, _ := aliasRequest(t, h, 101, "turn", "", false)
	PrepareCodexTurnStateOutbound(c.Request.Context(), account, bodyC, c.Request.Header)
	_, err = turnStateSessionFrom(c.Request.Context()).issue(c.Request.Context(), account, "next-state", "response_header")
	require.NoError(t, err)
	current, found, err = h.db.ReadCodexTurnState(t.Context(), alias)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "next-state", current.Real)
}
