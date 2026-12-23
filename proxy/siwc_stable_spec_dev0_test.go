package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func stableSpecTestText(n int) string {
	return "You are Codex, a coding assistant. Follow every stable repository convention.\n" + strings.Repeat("stable-rule-alpha-beta-gamma ", (n/29)+1)
}

func stableSpecTestContext(enabled bool, keyID int64, session string) (context.Context, *stableSpecTracker) {
	return stableSpecTestContextWithMode(enabled, "", keyID, session)
}

func stableSpecTestContextWithMode(enabled bool, mode string, keyID int64, session string) (context.Context, *stableSpecTracker) {
	tracker := newStableSpecTracker(64, stableSpecEntryTTL)
	binding := &siwcRequestBinding{
		owner:            fmt.Sprintf("key:%d", keyID),
		apiKeyID:         keyID,
		session:          session,
		transportSession: session,
		stableSpecToDev0: enabled,
		stableSpecMode:   mode,
	}
	ctx := context.WithValue(context.Background(), siwcBindingKey{}, binding)
	ctx = context.WithValue(ctx, siwcStableSpecTrackerKey{}, tracker)
	return ctx, tracker
}

func stableSpecTestAccount() *auth.Account {
	return &auth.Account{DBID: 701, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: "reg-stable-spec"}
}

func stableSpecPrepare(t *testing.T, ctx context.Context, account *auth.Account, body string) ([]byte, siwcRequestAdaptation) {
	t.Helper()
	wire, diag, err := prepareSIWCAccountRequestContext(ctx, []byte(body), false, account, &auth.SIWCCredentials{ClientID: "grant", Subject: "sub"}, "key:7")
	require.NoError(t, err)
	return wire, diag
}

func TestStableSpecToDev0ThresholdAndTurnLifecycle(t *testing.T) {
	acc := stableSpecTestAccount()
	ctx, _ := stableSpecTestContext(true, 7, "session-lifecycle")
	shortSpec := strings.Repeat("a", stableSpecMinChars-50)
	longSpec := stableSpecTestText(stableSpecMinChars + 100)
	makeBody := func(instr string) string {
		b, _ := json.Marshal(map[string]any{
			"model": "gpt-6.3-astra", "instructions": instr,
			"input": []any{map[string]any{"role": "user", "content": "doc-v1"}},
			"store": false, "stream": true,
		})
		return string(b)
	}

	// Below threshold never sinks, even after multiple identical turns.
	for i := 0; i < 3; i++ {
		wire, diag := stableSpecPrepare(t, ctx, acc, makeBody(shortSpec))
		require.False(t, diag.StableSpecToDev0)
		require.Equal(t, shortSpec, gjson.GetBytes(wire, "instructions").String())
		require.Equal(t, "user", gjson.GetBytes(wire, "input.0.role").String())
	}

	// Turn 1: record only, keep top-level instructions untouched.
	wire1, diag1 := stableSpecPrepare(t, ctx, acc, makeBody(longSpec))
	require.False(t, diag1.StableSpecToDev0)
	require.Equal(t, longSpec, gjson.GetBytes(wire1, "instructions").String())
	require.Equal(t, "user", gjson.GetBytes(wire1, "input.0.role").String())

	// Turn 2: identical hash -> sink into input[0] developer and omit top-level instructions.
	wire2, diag2 := stableSpecPrepare(t, ctx, acc, makeBody(longSpec))
	require.True(t, diag2.StableSpecToDev0)
	require.False(t, gjson.GetBytes(wire2, "instructions").Exists(), "sunk instructions must be omitted")
	require.Equal(t, "developer", gjson.GetBytes(wire2, "input.0.role").String())
	require.Equal(t, "message", gjson.GetBytes(wire2, "input.0.type").String())
	require.Equal(t, "input_text", gjson.GetBytes(wire2, "input.0.content.0.type").String())
	require.Equal(t, longSpec, gjson.GetBytes(wire2, "input.0.content.0.text").String())
	require.Equal(t, "user", gjson.GetBytes(wire2, "input.1.role").String())
	require.Equal(t, "false", gjson.GetBytes(wire2, "store").Raw)

	// Turn 3: changed instructions -> update record, do NOT sink on the changed turn.
	changedSpec := longSpec + "\nAdditional dynamic rule."
	wire3, diag3 := stableSpecPrepare(t, ctx, acc, makeBody(changedSpec))
	require.False(t, diag3.StableSpecToDev0)
	require.Equal(t, changedSpec, gjson.GetBytes(wire3, "instructions").String())
	require.Equal(t, "user", gjson.GetBytes(wire3, "input.0.role").String())

	// Turn 4: identical to turn 3 -> sink again.
	wire4, diag4 := stableSpecPrepare(t, ctx, acc, makeBody(changedSpec))
	require.True(t, diag4.StableSpecToDev0)
	require.Equal(t, changedSpec, gjson.GetBytes(wire4, "input.0.content.0.text").String())

	// Non-string instructions are ignored safely.
	ctxNonStr, _ := stableSpecTestContext(true, 7, "nonstr")
	_, diagNonStr := stableSpecPrepare(t, ctxNonStr, acc, `{"model":"gpt-6.3-astra","instructions":{"bad":1},"input":"hi"}`)
	require.False(t, diagNonStr.StableSpecToDev0)
}

func TestStableSpecToDev0ScopedByAPIKeyAndSession(t *testing.T) {
	acc := stableSpecTestAccount()
	spec := stableSpecTestText(stableSpecMinChars + 20)
	body := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"input":"hi"}`, spec)

	ctxA1, _ := stableSpecTestContext(true, 7, "sess-1")
	ctxA2, _ := stableSpecTestContext(true, 7, "sess-2")
	ctxB1, _ := stableSpecTestContext(true, 8, "sess-1")
	// Share the same underlying tracker across keys/sessions to prove key partitioning.
	shared := newStableSpecTracker(64, stableSpecEntryTTL)
	runWithShared := func(ctx context.Context) siwcRequestAdaptation {
		ctx = context.WithValue(ctx, siwcStableSpecTrackerKey{}, shared)
		_, diag := stableSpecPrepare(t, ctx, acc, body)
		return diag
	}
	require.False(t, runWithShared(ctxA1).StableSpecToDev0)
	require.False(t, runWithShared(ctxA2).StableSpecToDev0, "different session must be treated as first turn")
	require.False(t, runWithShared(ctxB1).StableSpecToDev0, "different API key must be treated as first turn")
	require.True(t, runWithShared(ctxA1).StableSpecToDev0)
	require.True(t, runWithShared(ctxA2).StableSpecToDev0)
	require.True(t, runWithShared(ctxB1).StableSpecToDev0)
}

func TestStableSpecTrackerLRUCapacityTTLAndConcurrency(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tracker := newStableSpecTracker(3, 10*time.Minute)
	tracker.now = func() time.Time { return now }
	d1 := sha256.Sum256([]byte("spec-1"))

	require.False(t, tracker.confirmStable("s1", d1))
	require.False(t, tracker.confirmStable("s2", d1))
	require.False(t, tracker.confirmStable("s3", d1))
	require.True(t, tracker.confirmStable("s1", d1)) // s1 becomes MRU; s2 is now LRU

	tracker.confirmStable("s4", d1)
	require.Equal(t, 3, tracker.len(), "capacity must stay bounded")
	require.False(t, tracker.confirmStable("s2", d1), "evicted LRU entry s2 must behave as first turn")
	require.True(t, tracker.confirmStable("s1", d1), "s1 remains cached after s4 and s2 insertions")
	require.False(t, tracker.confirmStable("s3", d1), "s3 became LRU and was evicted when s2 re-entered")

	// TTL expiry without sweep: expired entry must not sink on first post-expiry turn.
	now = now.Add(11 * time.Minute)
	// Force a sweep via capacity pressure.
	tracker.confirmStable("s5", d1)
	require.False(t, tracker.confirmStable("s1", d1), "expired s1 must record as first turn")
	require.True(t, tracker.confirmStable("s1", d1), "second post-expiry turn with same hash sinks")

	// Periodic sweep clears expired entries from memory once refreshed entries also expire.
	now = now.Add(11 * time.Minute)
	tracker.confirmStable("trigger-sweep", d1)
	require.Equal(t, 1, tracker.len(), "expired entries must be swept")

	// Concurrency race check.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := fmt.Sprintf("concurrent-%d", id%4)
			for j := 0; j < 50; j++ {
				tracker.confirmStable(key, d1)
			}
		}(i)
	}
	wg.Wait()
	require.LessOrEqual(t, tracker.len(), 3)
}

func TestStableSpecToDev0ToolsOrderAndExistingDeveloperMerge(t *testing.T) {
	acc := stableSpecTestAccount()
	spec := stableSpecTestText(stableSpecMinChars + 30)

	t.Run("tools_keep_additional_tools_at_input0", func(t *testing.T) {
		ctx, _ := stableSpecTestContext(true, 7, "sess-tools")
		body := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"tools":[{"type":"function","name":"read_file","parameters":{"type":"object"}}],"input":[{"role":"user","content":"hello"}]}`, spec)
		stableSpecPrepare(t, ctx, acc, body)
		wire, diag := stableSpecPrepare(t, ctx, acc, body)
		require.True(t, diag.StableSpecToDev0)
		require.Equal(t, "additional_tools", gjson.GetBytes(wire, "input.0.type").String())
		require.Equal(t, "developer", gjson.GetBytes(wire, "input.1.role").String())
		require.Equal(t, spec, gjson.GetBytes(wire, "input.1.content.0.text").String())
		require.Equal(t, "user", gjson.GetBytes(wire, "input.2.role").String())
		require.False(t, gjson.GetBytes(wire, "instructions").Exists())
	})

	for _, role := range []string{"developer", "system"} {
		t.Run("merge_existing_"+role, func(t *testing.T) {
			ctx, _ := stableSpecTestContext(true, 7, "sess-merge-"+role)
			body := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"tools":[{"type":"function","name":"read_file","parameters":{"type":"object"}}],"input":[{"role":%q,"content":[{"type":"input_text","text":"Existing repo rules."}]},{"role":"user","content":"hello"}]}`, spec, role)
			stableSpecPrepare(t, ctx, acc, body)
			wire, diag := stableSpecPrepare(t, ctx, acc, body)
			require.True(t, diag.StableSpecToDev0)
			require.Equal(t, "additional_tools", gjson.GetBytes(wire, "input.0.type").String())
			require.Equal(t, "developer", gjson.GetBytes(wire, "input.1.role").String(), "system must normalize to developer per SIWC convention")
			require.Equal(t, spec+"\n\nExisting repo rules.", gjson.GetBytes(wire, "input.1.content.0.text").String())
			require.Equal(t, "user", gjson.GetBytes(wire, "input.2.role").String())
			require.EqualValues(t, 3, gjson.GetBytes(wire, "input.#").Int(), "must merge into one item, not append a duplicate")
		})
	}

	t.Run("merge_without_tools", func(t *testing.T) {
		ctx, _ := stableSpecTestContext(true, 7, "sess-merge-plain")
		body := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"input":[{"role":"developer","content":"String content item."},{"role":"user","content":"hello"}]}`, spec)
		stableSpecPrepare(t, ctx, acc, body)
		wire, diag := stableSpecPrepare(t, ctx, acc, body)
		require.True(t, diag.StableSpecToDev0)
		require.Equal(t, "developer", gjson.GetBytes(wire, "input.0.role").String())
		require.Equal(t, spec+"\n\nString content item.", gjson.GetBytes(wire, "input.0.content.0.text").String())
	})

	t.Run("plain_string_input", func(t *testing.T) {
		ctx, _ := stableSpecTestContext(true, 7, "sess-string")
		body := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"input":"plain user prompt"}`, spec)
		stableSpecPrepare(t, ctx, acc, body)
		wire, diag := stableSpecPrepare(t, ctx, acc, body)
		require.True(t, diag.StableSpecToDev0)
		require.Equal(t, "developer", gjson.GetBytes(wire, "input.0.role").String())
		require.Equal(t, "user", gjson.GetBytes(wire, "input.1.role").String())
		require.Equal(t, "plain user prompt", gjson.GetBytes(wire, "input.1.content.0.text").String())
	})
}

func TestStableSpecToDev0SkipsCompactionImageBridgeNonSIWCAndLiveDelta(t *testing.T) {
	acc := stableSpecTestAccount()
	spec := stableSpecTestText(stableSpecMinChars + 30)

	t.Run("compaction_skipped", func(t *testing.T) {
		ctx, _ := stableSpecTestContext(true, 7, "sess-compact")
		body := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"input":[{"role":"user","content":"history"},{"type":"compaction_trigger"}]}`, spec)
		for i := 0; i < 3; i++ {
			wire, diag := stableSpecPrepare(t, ctx, acc, body)
			require.False(t, diag.StableSpecToDev0)
			require.Equal(t, spec, gjson.GetBytes(wire, "instructions").String())
		}
	})

	t.Run("image_bridge_skipped", func(t *testing.T) {
		ctx, _ := stableSpecTestContext(true, 7, "sess-img")
		imgSpec := spec + "\n" + codexImageGenerationBridgeMarker + "\nbridge body"
		body := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"input":"hi"}`, imgSpec)
		for i := 0; i < 3; i++ {
			_, diag := stableSpecPrepare(t, ctx, acc, body)
			require.False(t, diag.StableSpecToDev0)
		}
	})

	t.Run("non_siwc_account_skipped", func(t *testing.T) {
		ctx, _ := stableSpecTestContext(true, 7, "sess-nonsiwc")
		body := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"input":"hi"}`, spec)
		nonSIWC := &auth.Account{DBID: 702, UpstreamType: "codex"}
		stableSpecPrepare(t, ctx, nonSIWC, body)
		_, diag := stableSpecPrepare(t, ctx, nonSIWC, body)
		require.False(t, diag.StableSpecToDev0)
	})

	t.Run("live_ws_delta_skipped_portable_replay_executes", func(t *testing.T) {
		ctx, _ := stableSpecTestContext(true, 7, "sess-delta")
		cred := &auth.SIWCCredentials{ClientID: "grant", Subject: "sub"}
		root1 := map[string]json.RawMessage{"model": json.RawMessage(`"gpt-6.3-astra"`), "instructions": json.RawMessage(fmt.Sprintf("%q", spec))}
		_, diag1, err := prepareSIWCExpandedWire(ctx, root1, []json.RawMessage{json.RawMessage(`{"role":"user","content":"turn1"}`)}, "", true, acc, cred, "key:7", nil)
		require.NoError(t, err)
		require.False(t, diag1.StableSpecToDev0)

		rootDelta := map[string]json.RawMessage{"model": json.RawMessage(`"gpt-6.3-astra"`), "instructions": json.RawMessage(fmt.Sprintf("%q", spec))}
		deltaWire, diagDelta, err := prepareSIWCExpandedWire(ctx, rootDelta, []json.RawMessage{json.RawMessage(`{"role":"user","content":"delta-only"}`)}, "resp_prev_123", true, acc, cred, "key:7", nil)
		require.NoError(t, err)
		require.False(t, diagDelta.StableSpecToDev0)
		require.Equal(t, "user", gjson.GetBytes(deltaWire.bytes(), "input.0.role").String())
		require.Equal(t, "resp_prev_123", gjson.GetBytes(deltaWire.bytes(), "previous_response_id").String())

		rootReplay := map[string]json.RawMessage{"model": json.RawMessage(`"gpt-6.3-astra"`), "instructions": json.RawMessage(fmt.Sprintf("%q", spec))}
		replayWire, diagReplay, err := prepareSIWCExpandedWire(ctx, rootReplay, []json.RawMessage{json.RawMessage(`{"role":"user","content":"turn1"}`), json.RawMessage(`{"role":"user","content":"delta-only"}`)}, "", true, acc, cred, "key:7", nil)
		require.NoError(t, err)
		require.True(t, diagReplay.StableSpecToDev0)
		require.Equal(t, "developer", gjson.GetBytes(replayWire.bytes(), "input.0.role").String())
	})
}

func TestStableSpecToDev0DisabledIsZeroChangeAndInboundScanUnchanged(t *testing.T) {
	acc := stableSpecTestAccount()
	spec := stableSpecTestText(stableSpecMinChars + 200)
	rawBody := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"input":[{"role":"user","content":"hello"}],"stream":true}`, spec)
	beforeBytes := []byte(rawBody)

	// Toggle off: multiple turns produce identical bytes with instructions untouched.
	offCtx, _ := stableSpecTestContext(false, 7, "sess-off")
	wireOff1, diagOff1 := stableSpecPrepare(t, offCtx, acc, rawBody)
	wireOff2, diagOff2 := stableSpecPrepare(t, offCtx, acc, rawBody)
	require.False(t, diagOff1.StableSpecToDev0)
	require.False(t, diagOff2.StableSpecToDev0)
	require.Equal(t, string(wireOff1), string(wireOff2))
	require.Equal(t, spec, gjson.GetBytes(wireOff2, "instructions").String())

	// Toggle on through gin.Context -> bindResponseIdentity: inbound scan sees exact original bytes.
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(rawBody))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7, Limits: database.APIKeyLimits{StableSpecToDev0: true}})
	h := &Handler{}
	identity := resolveRequestSessionIdentity(c.Request.Header, beforeBytes)
	h.bindResponseIdentity(c, identity, beforeBytes)
	binding, _ := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
	require.NotNil(t, binding)
	require.True(t, binding.stableSpecToDev0)
	require.Equal(t, int64(7), binding.apiKeyID)

	envBefore := promptfilter.BuildEnvelope(beforeBytes, "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP, promptfilter.DefaultMaxTextLength)
	cyberBefore := promptfilter.BuildAntiCyberEnvelope(beforeBytes, "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP, promptfilter.DefaultMaxTextLength)
	require.Equal(t, beforeBytes, []byte(rawBody), "inbound raw body must remain byte-identical")
	instrSegs := envBefore.SegmentsForOrigin(promptfilter.OriginInstructions)
	require.Len(t, instrSegs, 1)
	require.Equal(t, strings.TrimSpace(spec), strings.TrimSpace(instrSegs[0].Text), "prompt filter must still see top-level instructions before outbound adaptation")

	// Outbound adaptation happens only later on the account-scoped wire.
	ctx := context.WithValue(c.Request.Context(), siwcStableSpecTrackerKey{}, newStableSpecTracker(8, time.Minute))
	stableSpecPrepare(t, ctx, acc, rawBody)
	wireOn2, diagOn2 := stableSpecPrepare(t, ctx, acc, rawBody)
	require.True(t, diagOn2.StableSpecToDev0)
	require.Equal(t, "developer", gjson.GetBytes(wireOn2, "input.0.role").String())
	require.Equal(t, beforeBytes, []byte(rawBody), "caller raw slice must never be mutated")
	envAfter := promptfilter.BuildEnvelope(beforeBytes, "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP, promptfilter.DefaultMaxTextLength)
	cyberAfter := promptfilter.BuildAntiCyberEnvelope(beforeBytes, "/v1/responses", "gpt-6.3-astra", promptfilter.TransportHTTP, promptfilter.DefaultMaxTextLength)
	require.Equal(t, envBefore.Segments, envAfter.Segments, "inbound prompt filter envelope must be unchanged")
	require.Equal(t, cyberBefore.Segments, cyberAfter.Segments, "inbound anti-cyber envelope must be unchanged")
}

func TestSIWCCacheContextDiagnosticsAndExecutorWSIntegration(t *testing.T) {
	spec := stableSpecTestText(stableSpecMinChars + 40)
	wire := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":"short","input":[{"type":"additional_tools","role":"developer","tools":[]},{"role":"developer","content":[{"type":"input_text","text":%q}]},{"role":"user","content":"hi"}]}`, spec)
	d := siwcCacheContext([]byte(wire))
	require.Equal(t, len("short"), d.InstructionsChars)
	require.Equal(t, siwcJSONLiteralRunes(fmt.Sprintf("%q", spec)), d.Dev0Chars, "escaped newline counts as two literal runes in zero-copy mode")

	// Real WS executor: warm -> live WS delta (must skip re-injection) -> HTTP portable replay (sinks).
	e, a, m := siwcTestRuntime(t)
	tracker := newStableSpecTracker(16, time.Minute)
	call := func(prev, userText string) string {
		b, _ := json.Marshal(map[string]any{
			"model": "gpt-6-astra", "instructions": spec, "stream": true,
			"input": []any{map[string]any{"role": "user", "content": userText}},
		})
		if prev != "" {
			s := strings.TrimSuffix(string(b), "}") + fmt.Sprintf(`,"previous_response_id":%q}`, prev)
			b = []byte(s)
		}
		binding := &siwcRequestBinding{executor: e, owner: "key:9", apiKeyID: 9, session: "ws-sess", transportSession: "ws-sess", stableSpecToDev0: true}
		ctx := context.WithValue(context.Background(), siwcBindingKey{}, binding)
		ctx = context.WithValue(ctx, siwcStableSpecTrackerKey{}, tracker)
		resp, err := e.execute(ctx, a, b, "proxy-a", "key:9", "ws-sess")
		require.NoError(t, err)
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		var id string
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "response.completed") {
				id = gjson.Get(line, "response.id").String()
			}
		}
		require.NotEmpty(t, id)
		return id
	}
	first := call("", "first-turn")
	seen1 := m.snapshot()[0].Body
	require.Equal(t, spec, gjson.GetBytes(seen1, "instructions").String(), "turn 1 records only")

	second := call(first, "second-turn")
	seen2 := m.snapshot()[1].Body
	require.Equal(t, "user", gjson.GetBytes(seen2, "input.0.role").String(), "live WS delta must not re-inject dev0")
	require.Equal(t, first, gjson.GetBytes(seen2, "previous_response_id").String())

	a.SIWCTransport = "http"
	call(second, "third-turn")
	seen3 := m.snapshot()[2].Body
	require.Equal(t, "developer", gjson.GetBytes(seen3, "input.0.role").String(), "full portable replay must sink stable spec")
	require.False(t, gjson.GetBytes(seen3, "instructions").Exists())
}

func TestStableSpecToDev0AlwaysModeAndSkipReasons(t *testing.T) {
	acc := stableSpecTestAccount()
	specV1 := stableSpecTestText(stableSpecMinChars + 40)
	specV2 := specV1 + "\nDynamic timestamp 2026-12-24T02:10:00Z"
	makeBody := func(instr string) string {
		b, _ := json.Marshal(map[string]any{
			"model": "gpt-6.3-astra", "instructions": instr,
			"input": []any{map[string]any{"role": "user", "content": "doc"}},
			"store": false, "stream": true,
		})
		return string(b)
	}

	t.Run("always_sinks_turn1_and_changed_turns_without_session_or_tracker", func(t *testing.T) {
		ctx, tracker := stableSpecTestContextWithMode(true, database.StableSpecToDev0ModeAlways, 7, "")
		wire1, diag1 := stableSpecPrepare(t, ctx, acc, makeBody(specV1))
		require.True(t, diag1.StableSpecToDev0)
		require.Equal(t, database.StableSpecToDev0ModeAlways, diag1.StableSpecMode)
		require.Empty(t, diag1.StableSpecSkipReason)
		require.Equal(t, specV1, gjson.GetBytes(wire1, "input.0.content.0.text").String())
		require.False(t, gjson.GetBytes(wire1, "instructions").Exists())

		wire2, diag2 := stableSpecPrepare(t, ctx, acc, makeBody(specV2))
		require.True(t, diag2.StableSpecToDev0, "changed instructions must still sink in always mode")
		require.Empty(t, diag2.StableSpecSkipReason)
		require.Equal(t, specV2, gjson.GetBytes(wire2, "input.0.content.0.text").String())
		require.Equal(t, 0, tracker.len(), "always mode must not write session tracker entries")

		cc := siwcCacheContextWithAdaptation(wire2, diag2)
		require.NotNil(t, cc)
		require.True(t, cc.StableSpecToDev0)
		require.Equal(t, database.StableSpecToDev0ModeAlways, cc.StableSpecMode)
		require.Empty(t, cc.StableSpecSkipReason)
	})

	t.Run("stable_default_mode_requires_session_and_second_identical_turn", func(t *testing.T) {
		ctxNoSess, _ := stableSpecTestContextWithMode(true, "", 7, "")
		_, diagNoSess := stableSpecPrepare(t, ctxNoSess, acc, makeBody(specV1))
		require.False(t, diagNoSess.StableSpecToDev0)
		require.Equal(t, database.StableSpecToDev0ModeStable, diagNoSess.StableSpecMode)
		require.Equal(t, stableSpecSkipNoSession, diagNoSess.StableSpecSkipReason)

		ctx, _ := stableSpecTestContextWithMode(true, "", 7, "sess-stable-default")
		_, diag1 := stableSpecPrepare(t, ctx, acc, makeBody(specV1))
		require.False(t, diag1.StableSpecToDev0)
		require.Equal(t, stableSpecSkipUnconfirmed, diag1.StableSpecSkipReason)
		_, diag2 := stableSpecPrepare(t, ctx, acc, makeBody(specV1))
		require.True(t, diag2.StableSpecToDev0)
		require.Empty(t, diag2.StableSpecSkipReason)
	})

	t.Run("skip_reasons", func(t *testing.T) {
		ctxOff, _ := stableSpecTestContext(false, 7, "s")
		_, dOff := stableSpecPrepare(t, ctxOff, acc, makeBody(specV1))
		require.Equal(t, stableSpecSkipDisabled, dOff.StableSpecSkipReason)
		require.Empty(t, dOff.StableSpecMode)

		ctxOn, _ := stableSpecTestContextWithMode(true, database.StableSpecToDev0ModeAlways, 7, "s")
		_, dShort := stableSpecPrepare(t, ctxOn, acc, makeBody("too short"))
		require.Equal(t, stableSpecSkipShort, dShort.StableSpecSkipReason)
		require.Equal(t, database.StableSpecToDev0ModeAlways, dShort.StableSpecMode)

		_, dMissing := stableSpecPrepare(t, ctxOn, acc, `{"model":"gpt-6.3-astra","input":"hi"}`)
		require.Equal(t, stableSpecSkipMissing, dMissing.StableSpecSkipReason)

		_, dNonStr := stableSpecPrepare(t, ctxOn, acc, `{"model":"gpt-6.3-astra","instructions":{"x":1},"input":"hi"}`)
		require.Equal(t, stableSpecSkipNonString, dNonStr.StableSpecSkipReason)

		_, dImg := stableSpecPrepare(t, ctxOn, acc, makeBody(specV1+"\n"+codexImageGenerationBridgeMarker))
		require.Equal(t, stableSpecSkipImageBridge, dImg.StableSpecSkipReason)

		_, dCompact := stableSpecPrepare(t, ctxOn, acc, fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":%q,"input":[{"type":"compaction_trigger"}]}`, specV1))
		require.Equal(t, stableSpecSkipCompaction, dCompact.StableSpecSkipReason)

		nonSIWC := &auth.Account{DBID: 703, UpstreamType: "codex"}
		_, dNonSIWC := stableSpecPrepare(t, ctxOn, nonSIWC, makeBody(specV1))
		require.Equal(t, stableSpecSkipNonSIWC, dNonSIWC.StableSpecSkipReason)

		deltaCtx := withSIWCLiveContinuationDelta(ctxOn)
		_, dDelta := stableSpecPrepare(t, deltaCtx, acc, makeBody(specV1))
		require.Equal(t, stableSpecSkipWSDelta, dDelta.StableSpecSkipReason)
	})

	t.Run("bind_response_identity_propagates_always_mode_and_executor_skips_live_ws_delta", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(makeBody(specV1)))
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7, Limits: database.APIKeyLimits{StableSpecToDev0: true, StableSpecToDev0Mode: database.StableSpecToDev0ModeAlways}})
		h := &Handler{}
		h.bindResponseIdentity(c, resolveRequestSessionIdentity(c.Request.Header, []byte(makeBody(specV1))), []byte(makeBody(specV1)))
		binding, _ := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
		require.NotNil(t, binding)
		require.Equal(t, database.StableSpecToDev0ModeAlways, binding.stableSpecMode)

		e, a, m := siwcTestRuntime(t)
		binding.executor = e
		binding.owner = "key:7"
		binding.session = "always-ws"
		binding.transportSession = "always-ws"
		ctx := context.WithValue(context.Background(), siwcBindingKey{}, binding)
		call := func(prev, text string) string {
			body := fmt.Sprintf(`{"model":"gpt-6-astra","instructions":%q,"input":[{"role":"user","content":%q}],"stream":true}`, specV1, text)
			if prev != "" {
				body = strings.TrimSuffix(body, "}") + fmt.Sprintf(`,"previous_response_id":%q}`, prev)
			}
			resp, err := e.execute(ctx, a, []byte(body), "proxy-a", "key:7", "always-ws")
			require.NoError(t, err)
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			var id string
			for _, line := range strings.Split(string(raw), "\n") {
				if gjson.Get(line, "type").String() == "response.completed" {
					id = gjson.Get(line, "response.id").String()
				}
			}
			require.NotEmpty(t, id)
			return id
		}
		first := call("", "turn-1")
		require.Equal(t, "developer", gjson.GetBytes(m.snapshot()[0].Body, "input.0.role").String(), "always mode sinks turn 1")
		call(first, "turn-2")
		require.Equal(t, "user", gjson.GetBytes(m.snapshot()[1].Body, "input.0.role").String(), "live WS delta still skips in always mode")
		require.Equal(t, first, gjson.GetBytes(m.snapshot()[1].Body, "previous_response_id").String())
	})
}
