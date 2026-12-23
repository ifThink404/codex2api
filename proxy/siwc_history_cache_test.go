package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func siwcHistoryTestCache(t *testing.T, config responseCacheConfig) {
	t.Helper()
	resetResponseCacheStateForTest(config)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
}

func siwcHistoryTestEvent(id string) []byte {
	return []byte(fmt.Sprintf(`{"type":"response.completed","response":{"id":%q,"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}]}}`, id))
}

func TestSIWCReplayProofOnlyCoversUnchangedLocalBytes(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	ctx := t.Context()
	input := []json.RawMessage{
		json.RawMessage(`{"content":"keep","role":"user","type":"message"}`),
		json.RawMessage(`{"encrypted_content":"private-cipher","type":"reasoning"}`),
		json.RawMessage(`{"id":"private-item","type":"message","x-codex-turn-state":"private-state","content":"ok"}`),
	}
	_, _, err := siwcCacheCompleted(ctx, "owner", 7, "grant", input, siwcHistoryTestEvent("proof"), nil)
	require.NoError(t, err)
	entry := getSIWCHistory(ctx, "owner", "proof")
	require.Len(t, entry.localBlobs, len(input)+2)
	next := []byte(siwcTestBody("proof", "next"))
	for range 2 {
		full, _, restored, changed, _, err := siwcExpandHistory(ctx, "owner", next, 7, "grant")
		require.NoError(t, err)
		require.True(t, restored)
		require.False(t, changed)
		require.Contains(t, string(full), "private-cipher")
		require.NotContains(t, string(full), "private-state")
		require.NotContains(t, string(full), "private-item")
	}
	require.Equal(t, siwcReplayChecked, entry.localBlobs[1].replayState.Load())
	require.Equal(t, siwcReplayChecked, entry.localBlobs[2].replayState.Load())
	require.Equal(t, siwcReplayUnchecked, entry.localBlobs[3].replayState.Load())
	_, err = siwcNormalizeReplayItems([]json.RawMessage{json.RawMessage(`{"type":"item_reference"}`)}, false, entry.localBlobs[1:2], nil, false)
	require.Error(t, err, "a different buffer cannot inherit an earlier check")
	_, _, _, _, _, err = siwcExpandHistory(ctx, "another-owner", next, 7, "grant")
	require.Error(t, err)
	ctx = context.WithValue(ctx, siwcLossyContinuationKey{}, true)
	full, _, _, changed, _, err := siwcExpandHistory(ctx, "owner", next, 8, "other-grant")
	require.NoError(t, err)
	require.True(t, changed)
	require.NotContains(t, string(full), "private-cipher")
	require.Contains(t, string(full), "keep")
}

func TestSIWCSSEFramePreservesEveryLine(t *testing.T) {
	for _, tc := range []struct{ event, data, want string }{
		{"", "", "data: \n\n"},
		{"delta", "{}", "event: delta\ndata: {}\n\n"},
		{"x", "\na\r\n", "event: x\ndata: \ndata: a\r\ndata: \n\n"},
	} {
		require.Equal(t, tc.want, string(siwcSSEFrame(tc.event, []byte(tc.data))))
	}
}

func siwcHistoryDiagnostic(ctx context.Context) siwcContinuationDiagnostic {
	var result siwcContinuationDiagnostic
	UpstreamTransportObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		if d.SIWC != nil {
			result = *d.SIWC
		}
	})
	return result
}

func TestSIWCLongHistoryRemainsComplete(t *testing.T) {
	for _, count := range []int{199, 200, 250, 558} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			siwcHistoryTestCache(t, defaultResponseCacheConfig())
			input := make([]json.RawMessage, count)
			for i := range input {
				input[i] = json.RawMessage(fmt.Sprintf(`{"type":"message","role":"user","content":"message-%d"}`, i))
			}
			input[1] = json.RawMessage(`{"type":"function_call","call_id":"c1","namespace":"tools","name":"js","arguments":"{\"n\":9007199254740993123}"}`)
			input[2] = json.RawMessage(`{"type":"function_call_output","call_id":"c1","output":{"n":9007199254740993123,"value":"<>&"}}`)
			ctx := ensureTransportTrace(context.Background())
			_, _, err := siwcCacheCompleted(ctx, "owner", 7, "registration", input, siwcHistoryTestEvent("long"), nil)
			require.NoError(t, err)
			full, items, restored, changed, dropped, err := siwcExpandHistory(ctx, "owner", []byte(siwcTestBody("long", "next")), 7, "registration")
			require.NoError(t, err)
			require.True(t, restored)
			require.False(t, changed)
			require.Zero(t, dropped)
			require.Len(t, items, count+2)
			for i, item := range input {
				require.JSONEq(t, string(item), string(items[i]))
			}
			require.Equal(t, "9007199254740993123", gjson.GetBytes(items[2], "output.n").Raw)
			require.Equal(t, "tools", gjson.GetBytes(items[1], "namespace").String())
			require.False(t, gjson.GetBytes(full, "previous_response_id").Exists())
			require.Equal(t, "saved", siwcHistoryDiagnostic(ctx).HistoryCache.Result)
		})
	}
}

func TestSIWCLargeHTTPHistoryImmediateContinuation(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	e, a, mock := siwcTestRuntime(t)
	e.maxPayload = 8 << 20 // Exercise HTTP spill/recovery with the original 9 MiB fixture.
	a.SIWCTransport = "auto"
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first WS turn"))
	attachment := `{"role":"user","content":[{"type":"input_file","filename":"report.pdf","file_data":"data:application/pdf;base64,JVBERi0="},{"type":"input_image","detail":"high","image_url":"data:image/png;base64,` + strings.Repeat("A", 9<<20) + `"}]}`
	large := fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[%s],"stream":true}`, first, attachment)
	second := siwcTestCall(t, e, a, t.Name(), large)
	ctx := ensureTransportTrace(context.Background())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody(second, "compare both attachments")), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Contains(t, string(data), "response.completed")
	seen := mock.snapshot()
	require.Len(t, seen, 3)
	require.Equal(t, "ws", seen[0].Transport)
	for _, request := range seen[1:] {
		// The original WS has never received the new 9 MiB image. Its delta is
		// still large, so auto must keep using HTTP, with the complete history.
		require.Equal(t, "http", request.Transport)
		require.False(t, gjson.GetBytes(request.Body, "previous_response_id").Exists())
		require.JSONEq(t, attachment, gjson.GetBytes(request.Body, "input.2").Raw)
	}
	diag := siwcHistoryDiagnostic(ctx)
	require.Equal(t, "hit", diag.HistoryLookup)
	require.Equal(t, "tempfile", diag.HistorySource)
	require.Equal(t, "saved", diag.HistoryCache.Result)
	require.Equal(t, "tempfile", diag.HistoryCache.Local)
	require.True(t, diag.Attachments.FullHistoryKnown)
	require.Equal(t, 1, diag.Attachments.Full.Files)
	require.Equal(t, 1, diag.Attachments.Full.Images)
	require.Equal(t, *diag.Attachments.Full, diag.Attachments.Sent)
	require.Zero(t, *diag.Attachments.Reused)
	require.Greater(t, diag.Attachments.Sent.ImageJSONBytes, int64(9<<20))
	require.LessOrEqual(t, GetResponseCacheStats().Bytes, int64(responseCacheMaxBytes))
	// Explicit WS can override transport, but returning to auto must retain
	// the conversation's HTTP fallback choice.
	a.SIWCTransport = "ws"
	third := siwcTestCall(t, e, a, t.Name(), siwcTestBody(second, "start a WS with complete history"))
	a.SIWCTransport = "auto"
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(third, "small followup"))
	seen = mock.snapshot()
	require.Equal(t, "ws", seen[3].Transport)
	require.Equal(t, "http", seen[4].Transport)
	require.False(t, gjson.GetBytes(seen[4].Body, "previous_response_id").Exists())
	require.Contains(t, string(seen[4].Body), "file_data")
}

type siwcHistorySharedBackend struct {
	cache.TokenCache
	gate, entered chan struct{}
	once          sync.Once
	err           error
}

func (b *siwcHistorySharedBackend) SharedAcrossInstances() bool { return true }
func (b *siwcHistorySharedBackend) SetResponseContext(ctx context.Context, key string, items []json.RawMessage, ttl time.Duration) error {
	if b.entered != nil {
		b.once.Do(func() { close(b.entered) })
	}
	if b.gate != nil {
		select {
		case <-b.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if b.err != nil {
		return b.err
	}
	return b.TokenCache.SetResponseContext(ctx, key, items, ttl)
}

func TestSIWCCompletionWaitsForSharedHistory(t *testing.T) {
	config := defaultResponseCacheConfig()
	config.maxEntryBytes = 1
	siwcHistoryTestCache(t, config)
	backend := &siwcHistorySharedBackend{TokenCache: cache.NewMemory(1), gate: make(chan struct{}), entered: make(chan struct{})}
	defer backend.Close()
	defer func() {
		select {
		case <-backend.gate:
		default:
			close(backend.gate)
		}
	}()
	SetResponseContextCache(backend)
	e, a, _ := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	ctx := ensureTransportTrace(context.Background())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "keep this on another instance")), "", t.Name(), "session")
	require.NoError(t, err)
	defer resp.Body.Close()
	done := make(chan struct{})
	var data []byte
	var readErr error
	go func() { data, readErr = io.ReadAll(resp.Body); close(done) }()
	select {
	case <-backend.entered:
	case <-time.After(time.Second):
		t.Fatal("history write was not attempted")
	}
	select {
	case <-done:
		t.Fatal("completion was exposed before the shared history write finished")
	default:
	}
	close(backend.gate)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("completion remained blocked")
	}
	require.NoError(t, readErr)
	var id string
	require.NoError(t, ReadSSEStreamWithEvent(bytes.NewReader(data), func(_ string, item []byte) bool {
		if gjson.GetBytes(item, "type").String() == "response.completed" {
			id = gjson.GetBytes(item, "response.id").String()
		}
		return true
	}))
	require.NotEmpty(t, id)
	require.Equal(t, "written", siwcHistoryDiagnostic(ctx).HistoryCache.Shared)
	// Emulate a second instance: no L1, spill files or live connection.
	siwcHistorySpill.clear()
	full, _, restored, _, _, err := siwcExpandHistory(ctx, t.Name(), []byte(siwcTestBody(id, "next")), a.ID(), fmt.Sprint(a.ID()))
	require.NoError(t, err)
	require.True(t, restored)
	require.Contains(t, string(full), "keep this on another instance")
	require.Equal(t, "shared", siwcHistoryDiagnostic(ctx).HistorySource)
}

func TestSIWCStorageFailureDoesNotBreakCompletedResponse(t *testing.T) {
	for _, localEnabled := range []bool{true, false} {
		t.Run(fmt.Sprint(localEnabled), func(t *testing.T) {
			config := defaultResponseCacheConfig()
			config.maxEntryBytes = 1
			if !localEnabled {
				config.maxBytes, config.maxEntries = 0, 0
			}
			siwcHistoryTestCache(t, config)
			backend := &siwcHistorySharedBackend{TokenCache: cache.NewMemory(1), err: errors.New("mock storage unavailable")}
			defer backend.Close()
			SetResponseContextCache(backend)
			e, a, _ := siwcTestRuntime(t)
			a.SIWCTransport = "http"
			ctx := ensureTransportTrace(context.Background())
			resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "complete despite cache outage")), "", t.Name(), "session")
			require.NoError(t, err)
			data, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Contains(t, string(data), "response.completed")
			diag := siwcHistoryDiagnostic(ctx).HistoryCache
			require.NotNil(t, diag)
			require.Equal(t, "write_error", diag.Shared)
			if localEnabled {
				require.Equal(t, "saved", diag.Result)
				require.Equal(t, "tempfile", diag.Local)
			} else {
				require.Equal(t, "unavailable", diag.Result)
			}
		})
	}
}

func TestSIWCHistoryOwnershipAndRegistrationIsolationOnDisk(t *testing.T) {
	config := defaultResponseCacheConfig()
	config.maxEntryBytes = 1
	siwcHistoryTestCache(t, config)
	ctx := ensureTransportTrace(context.Background())
	input := []json.RawMessage{
		json.RawMessage(`{"role":"user","content":[{"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="}]}`),
		json.RawMessage(`{"type":"reasoning","encrypted_content":"account-only-reasoning"}`),
		json.RawMessage(`{"type":"function_call","call_id":"js1","namespace":"tools","name":"js","arguments":"{\"n\":9007199254740993123}"}`),
	}
	_, _, err := siwcCacheCompleted(ctx, "one", 7, "registration-a", input, siwcHistoryTestEvent("private"), nil)
	require.NoError(t, err)
	require.Equal(t, "tempfile", siwcHistoryDiagnostic(ctx).HistoryCache.Local)
	_, _, _, _, _, err = siwcExpandHistory(ctx, "another", []byte(siwcTestBody("private", "next")), 7, "registration-a")
	require.Error(t, err, "a response ID cannot disclose another owner's history")
	for _, identity := range []struct {
		account      int64
		registration string
	}{{7, "registration-a"}, {7, "registration-b"}, {8, "registration-a"}} {
		full, _, restored, changed, dropped, err := siwcExpandHistory(ctx, "one", []byte(siwcTestBody("private", "next")), identity.account, identity.registration)
		require.NoError(t, err)
		require.True(t, restored)
		require.Equal(t, identity.account != 7 || identity.registration != "registration-a", changed)
		if changed {
			require.Equal(t, 1, dropped)
			require.NotContains(t, string(full), "account-only-reasoning")
		} else {
			require.Contains(t, string(full), "account-only-reasoning")
		}
		require.Contains(t, string(full), "JVBERi0=")
		require.Contains(t, string(full), "9007199254740993123")
		require.Contains(t, string(full), `"namespace":"tools"`)
	}
}

func TestDeferredSIWCHistoryChecksOwnerAccountAndGrantPerAttempt(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	ctx := ensureTransportTrace(t.Context())
	history := []json.RawMessage{
		json.RawMessage(`{"type":"reasoning","encrypted_content":"first-grant-only"}`),
		json.RawMessage(`{"role":"user","content":"readable"}`),
	}
	_, _, err := siwcCacheCompleted(ctx, "owner", 7, "first", history, siwcHistoryTestEvent("previous"), nil)
	require.NoError(t, err)
	body := []byte(siwcTestBody("previous", strings.Repeat("next ", 8192)))
	for _, who := range []struct {
		owner   string
		account int64
		grant   string
	}{{"owner", 7, "first"}, {"owner", 7, "second"}, {"owner", 8, "first"}, {"foreign", 7, "first"}, {"owner", 7, "first"}} {
		facts := siwcHistoryRequestFacts{deferEncoding: true}
		full, _, restored, changed, _, err := siwcExpandHistory(ctx, who.owner, body, who.account, who.grant, &facts)
		if who.owner != "owner" {
			require.Error(t, err)
			require.Nil(t, facts.expanded)
			continue
		}
		require.NoError(t, err)
		require.True(t, restored)
		sameGrant := who.account == 7 && who.grant == "first"
		require.Equal(t, !sameGrant, changed)
		require.Equal(t, sameGrant, facts.expanded != nil)
		wire := string(facts.fullBody(full))
		require.Equal(t, sameGrant, strings.Contains(wire, "first-grant-only"))
		require.Contains(t, wire, "readable")
	}
}

func TestSIWCShortContinuationUsesIdenticalFullFallback(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	ctx := ensureTransportTrace(t.Context())
	history := []json.RawMessage{json.RawMessage(`{"role":"user","content":"` + strings.Repeat("history", 12000) + `"}`)}
	_, _, err := siwcCacheCompleted(ctx, "owner", 7, "grant", history, siwcHistoryTestEvent("previous"), nil)
	require.NoError(t, err)
	body := []byte(siwcTestBody("previous", "continue"))
	saved := bytes.Clone(body)
	full, wantItems, _, _, _, err := siwcExpandHistory(ctx, "owner", body, 7, "grant")
	require.NoError(t, err)
	facts := siwcHistoryRequestFacts{deferEncoding: true}
	lazy, items, restored, changed, _, err := siwcExpandHistory(ctx, "owner", body, 7, "grant", &facts)
	require.NoError(t, err)
	require.True(t, restored)
	require.False(t, changed)
	require.Nil(t, lazy)
	require.NotNil(t, facts.expanded)
	require.Equal(t, len(full), facts.expanded.wireSize())
	require.Equal(t, wantItems, items)
	require.Equal(t, full, facts.fullBody(lazy))
	require.Equal(t, saved, body)
}

func TestSIWCSpillBoundsExpirationAndCorruption(t *testing.T) {
	config := defaultResponseCacheConfig()
	items := []json.RawMessage{json.RawMessage(`{"text":"private bounded history"}`)}
	size := responseContextLogicalBytes(items) + 16
	spool := &siwcHistorySpillCache{maxBytes: 2 * size, maxEntries: 2}
	defer spool.clear()
	require.NoError(t, spool.put("a", items, config))
	aFile := spool.entries["a"].storage.file
	require.NoError(t, spool.put("b", items, config))
	_, status := spool.get("a", config)
	require.Equal(t, "hit", status)
	require.NoError(t, spool.put("c", items, config))
	_, status = spool.get("b", config)
	require.Equal(t, "miss", status, "least recently used file must be evicted")
	require.LessOrEqual(t, spool.bytes, spool.maxBytes)
	for _, entry := range spool.entries {
		require.Zero(t, entry.storage.memory.Len())
	}
	// Read bounds are checked before allocation, even for damaged file framing.
	_, err := aFile.WriteAt(bytes.Repeat([]byte{255}, 8), 8)
	require.NoError(t, err)
	_, status = spool.get("a", config)
	require.Equal(t, "storage_error", status)
	_, err = aFile.Stat()
	require.Error(t, err)
	_, err = os.Stat(aFile.Name())
	require.ErrorIs(t, err, os.ErrNotExist)
	cFile := spool.entries["c"].storage.file
	spool.cleanup(time.Now().Add(config.ttl + time.Second))
	require.Empty(t, spool.entries)
	require.Zero(t, spool.bytes)
	_, err = cFile.Stat()
	require.Error(t, err)
	_, err = os.Stat(cFile.Name())
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Error(t, spool.put("large", []json.RawMessage{json.RawMessage(`{"text":"` + strings.Repeat("x", int(size*3)) + `"}`)}, config))
}

func TestSIWCLegacyHistoryAndIncompleteMetadata(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	ctx := ensureTransportTrace(context.Background())
	for _, test := range []struct {
		metadata string
		ok       bool
	}{
		{`{"type":"_codex2api_siwc_history_v1","account_id":7,"credential_owner":"registration"}`, true},
		{`{"type":"_codex2api_siwc_history_v1","account_id":7,"credential_owner":"registration","items":2}`, false},
		{`{"type":"message","role":"user","content":"old clipped tail"}`, false},
	} {
		admitResponseCache(responseCacheStoreKey(siwcHistoryOwner("owner"), "old"), []json.RawMessage{json.RawMessage(test.metadata), json.RawMessage(`{"role":"user","content":"history"}`)})
		_, _, _, _, _, err := siwcExpandHistory(ctx, "owner", []byte(siwcTestBody("old", "next")), 7, "registration")
		if test.ok {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
			require.Equal(t, "incomplete_metadata", siwcHistoryDiagnostic(ctx).HistoryLookup)
		}
	}
}

func TestSIWCSharedHistoryWriteHonorsCancellation(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	backend := &siwcHistorySharedBackend{TokenCache: cache.NewMemory(1), gate: make(chan struct{}), entered: make(chan struct{})}
	defer backend.Close()
	SetResponseContextCache(backend)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan siwcHistoryCacheDiagnostic, 1)
	go func() {
		done <- setSIWCHistory(ctx, siwcHistoryOwner("owner"), "cancel", []json.RawMessage{json.RawMessage(`{"type":"message"}`)})
	}()
	select {
	case <-backend.entered:
	case <-time.After(time.Second):
		t.Fatal("backend write did not start")
	}
	cancel()
	select {
	case result := <-done:
		require.Equal(t, "canceled", result.Shared)
	case <-time.After(time.Second):
		t.Fatal("cache write ignored cancellation")
	}
}

func TestSIWCLongHistorySharedRestoreAndLimits(t *testing.T) {
	config := defaultResponseCacheConfig()
	config.maxEntryBytes = 1
	siwcHistoryTestCache(t, config)
	backend := &siwcHistorySharedBackend{TokenCache: cache.NewMemory(1)}
	defer backend.Close()
	SetResponseContextCache(backend)
	ctx := ensureTransportTrace(context.Background())
	input := make([]json.RawMessage, 558)
	for i := range input {
		input[i] = json.RawMessage(fmt.Sprintf(`{"role":"user","content":"turn %d"}`, i))
	}
	_, _, err := siwcCacheCompleted(ctx, "owner", 7, "registration", input, siwcHistoryTestEvent("shared-long"), nil)
	require.NoError(t, err)
	siwcHistorySpill.clear()
	_, items, restored, _, _, err := siwcExpandHistory(ctx, "owner", []byte(siwcTestBody("shared-long", "next")), 7, "registration")
	require.NoError(t, err)
	require.True(t, restored)
	require.Len(t, items, 560, "shared hydration must not apply the generic 200-item suffix")
	require.JSONEq(t, string(input[0]), string(items[0]))
	require.Equal(t, "shared", siwcHistoryDiagnostic(ctx).HistorySource)
	config.reconstructMaxBytes = 10
	configureResponseCacheForTest(config)
	_, _, _, _, _, err = siwcExpandHistory(ctx, "owner", []byte(siwcTestBody("shared-long", "next")), 7, "registration")
	require.Error(t, err, "hot-reduced reconstruction limit must still apply")
	_, _, err = siwcCacheCompleted(ctx, "owner", 7, "registration", input, siwcHistoryTestEvent("limited"), nil)
	require.NoError(t, err, "a cache limit must not change a successful generation to an error")
	require.Equal(t, "reconstruction_limit", siwcHistoryDiagnostic(ctx).HistoryCache.Result)
	require.Empty(t, getResponseCache(siwcHistoryOwner("owner"), "limited"))
	config.reconstructMaxBytes = responseCacheMaxBytes
	configureResponseCacheForTest(config)
	input = make([]json.RawMessage, siwcHistoryMaxItems)
	for i := range input {
		input[i] = json.RawMessage(`{"role":"user","content":"short"}`)
	}
	_, _, err = siwcCacheCompleted(ctx, "owner", 7, "registration", input, siwcHistoryTestEvent("too-many"), nil)
	require.NoError(t, err)
	require.Equal(t, "item_limit", siwcHistoryDiagnostic(ctx).HistoryCache.Result)
	require.Empty(t, getResponseCache(siwcHistoryOwner("owner"), "too-many"))
}
