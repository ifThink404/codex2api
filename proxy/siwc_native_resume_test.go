package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Run with SIWC_TEST_CODEX_BIN=codex. Both services are loopback fixtures.
// Import an isolated rollout into a fresh home so the CLI reads the seeded
// history from disk. The second invocation receives only a normal user prompt.
func TestSIWCNativeResumeWithOpaqueHistory(t *testing.T) {
	bin := os.Getenv("SIWC_TEST_CODEX_BIN")
	if bin == "" {
		t.Skip("set SIWC_TEST_CODEX_BIN to run with a native client")
	}
	for _, withEarlier := range []bool{false, true} {
		t.Run(fmt.Sprintf("earlier_copy=%t", withEarlier), func(t *testing.T) { testNativeResumeAgentHistory(t, bin, withEarlier) })
	}
}

func testNativeResumeAgentHistory(t *testing.T, bin string, withEarlier bool) {
	const earlier = "native earlier delivery 31942"
	const intermediate = "native intervening note 26713"
	h, _, a, up := siwcTestHandler(t)
	a.SIWCTransport = "http"
	setCipherPolicy(t, true)
	const prompt = "Return RESUME_WIRE_OK for the current task."
	const reply = "RESUME_WIRE_OK"
	up.output = json.RawMessage(`[{"type":"message","id":"msg_fixture","role":"assistant","phase":"final_answer","status":"completed","content":[{"type":"output_text","text":"RESUME_WIRE_OK"}]}]`)
	up.emptyTerminalOutput.Store(true)
	up.transformEvent = func(b []byte) []byte {
		if gjson.GetBytes(b, "type").Str == "response.completed" {
			b, _ = sjson.SetBytes(b, "response.usage.total_tokens", 23)
		}
		return b
	}
	var replays atomic.Int32
	router := gin.New()
	router.POST("/v1/responses", func(c *gin.Context) {
		body, err := io.ReadAll(c.Request.Body)
		if err != nil {
			c.AbortWithStatus(500)
			return
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(body))
		if bytes.Contains(body, []byte(prompt)) && bytes.Contains(body, []byte("fixture-opaque")) && (!withEarlier || bytes.Contains(body, []byte(earlier))) {
			replays.Add(1)
		}
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		h.Responses(c)
	})
	srv := httptest.NewServer(router)
	defer srv.Close()
	wd := t.TempDir()
	config := []byte(fmt.Sprintf("model=\"gpt-6-astra\"\nmodel_provider=\"fixture\"\n[model_providers.fixture]\nname=\"fixture\"\nbase_url=%q\nenv_key=\"SIWC_FIXTURE_KEY\"\nwire_api=\"responses\"\nsupports_websockets=false\n", srv.URL+"/v1"))
	run := func(home string, args ...string) string {
		require.NoError(t, os.WriteFile(filepath.Join(home, "config.toml"), config, 0600))
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = wd
		cmd.Env = append(os.Environ(), "CODEX_HOME="+home, "SIWC_FIXTURE_KEY=loopback-only")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		output, err := cmd.Output()
		require.NoError(t, err, stderr.String())
		return string(output)
	}
	seed := t.TempDir()
	run(seed, "exec", "--skip-git-repo-check", "-s", "read-only", "Write a short fixture greeting.")
	files, err := filepath.Glob(filepath.Join(seed, "sessions", "*", "*", "*", "rollout-*.jsonl"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	raw, err := os.ReadFile(files[0])
	require.NoError(t, err)
	var journal bytes.Buffer
	var id string
	var inserted bool
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		rec := gjson.ParseBytes(line)
		if rec.Get("type").Str == "session_meta" {
			id = rec.Get("payload.id").Str
		}
		beforeFinal := rec.Get("type").Str == "response_item" && rec.Get("payload.role").Str == "assistant"
		afterFinal := rec.Get("type").Str == "event_msg" && rec.Get("payload.type").Str == "task_complete"
		if !inserted && (!withEarlier && beforeFinal || withEarlier && afterFinal) {
			records := []string{swFixtureTask}
			if withEarlier {
				note, err := json.Marshal(map[string]any{"type": "message", "role": "assistant", "phase": "commentary", "content": []map[string]string{{"type": "output_text", "text": intermediate}}})
				require.NoError(t, err)
				records = []string{swCopyMessage(t, earlier), string(note), swFixtureTask}
			}
			for _, payload := range records {
				item, err := json.Marshal(map[string]any{"timestamp": rec.Get("timestamp").Str, "type": "response_item", "payload": json.RawMessage(payload)})
				require.NoError(t, err)
				journal.Write(item)
				journal.WriteByte('\n')
			}
			inserted = true
		}
		journal.Write(line)
		journal.WriteByte('\n')
	}
	require.True(t, inserted)
	require.NotEmpty(t, id)
	home := t.TempDir()
	rel, err := filepath.Rel(seed, files[0])
	require.NoError(t, err)
	dest := filepath.Join(home, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(dest), 0700))
	require.NoError(t, os.WriteFile(dest, journal.Bytes(), 0600))
	before := len(up.snapshot())
	require.Equal(t, reply, strings.TrimSpace(run(home, "exec", "resume", "--skip-git-repo-check", id, prompt)))
	require.EqualValues(t, 1, replays.Load(), "client must actually send the opaque item with its new prompt")
	calls := up.snapshot()[before:]
	require.Len(t, calls, 1)
	wire := string(calls[0].Body)
	if withEarlier {
		require.Equal(t, 1, strings.Count(wire, earlier))
		require.Contains(t, wire, intermediate)
		require.Less(t, strings.Index(wire, earlier), strings.Index(wire, intermediate))
		require.Less(t, strings.Index(wire, intermediate), strings.Index(wire, prompt))
	} else {
		require.NotContains(t, wire, swFixtureHeader)
	}
	require.False(t, gjson.Get(wire, `input.#(type=="agent_message")`).Exists())
	require.Contains(t, wire, prompt)
	require.NotContains(t, wire, "fixture-opaque")
	require.NotContains(t, wire, swTaskRedeliveryPrefix)
}
