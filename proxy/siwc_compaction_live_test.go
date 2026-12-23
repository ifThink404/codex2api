package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

// Opt-in, synthetic content only. Never refresh, save or print credentials.
func TestSIWCCompactionLive(t *testing.T) {
	path, proxyURL := os.Getenv("SIWC_COMPACTION_TEST_CREDENTIAL"), os.Getenv("SIWC_COMPACTION_TEST_PROXY")
	if path == "" || proxyURL == "" {
		t.Skip("live compaction credential and proxy not supplied")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read test credential")
	}
	var credential auth.SIWCCredentials
	if json.Unmarshal(raw, &credential) != nil || credential.AccessToken == "" || time.Until(credential.ExpiresAt) < time.Minute {
		t.Fatal("invalid or expired AT; refresh is disabled")
	}
	e := newSIWCExecutor(nil)
	defer e.close()
	e.credentials = func(_ context.Context, _ *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
		if rejected != "" {
			return nil, 0, errors.New("RT refresh disabled for live verification")
		}
		return &credential, 1, nil
	}
	a := &auth.Account{DBID: 91871, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCTransport: "http", SIWCRegistrationID: "local-compaction-verification", Status: auth.StatusReady}
	notes := 120
	if value := os.Getenv("SIWC_COMPACTION_TEST_NOTES"); value != "" {
		count, parseErr := strconv.Atoi(value)
		if parseErr != nil || count < 120 || count > 5000 {
			t.Fatal("live history notes must be between 120 and 5000")
		}
		notes = count
	}
	call := func(t *testing.T, body []byte, session string) []byte {
		t.Helper()
		limit := 2 * time.Minute
		if siwcHasCompactionTrigger(gjson.GetBytes(body, "input")) {
			// A cold checkpoint can exceed an ordinary turn's test deadline.
			limit = siwcUpstreamDataTimeout
		}
		started := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		resp, err := e.execute(ctx, a, body, proxyURL, t.Name(), session)
		if err != nil {
			t.Fatalf("live transport failed (%T); no refresh performed", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			t.Fatalf("live upstream HTTP status %d", resp.StatusCode)
		}
		var completed []byte
		err = ReadSSEStreamWithEvent(resp.Body, func(_ string, event []byte) bool {
			kind := gjson.GetBytes(event, "type").String()
			if kind == "error" || kind == "response.failed" || kind == "response.incomplete" {
				t.Errorf("live terminal %s error_code=%s", kind, gjson.GetBytes(event, "response.error.code").String())
				return false
			}
			if kind == "response.completed" {
				completed = append([]byte(nil), event...)
				t.Logf("completed input_tokens=%d output_tokens=%d cached_tokens=%d", gjson.GetBytes(event, "response.usage.input_tokens").Int(), gjson.GetBytes(event, "response.usage.output_tokens").Int(), gjson.GetBytes(event, "response.usage.input_tokens_details.cached_tokens").Int())
				return false
			}
			return true
		})
		if err != nil || len(completed) == 0 {
			t.Fatalf("live completion missing (read error type %T)", err)
		}
		t.Logf("terminal received after %s", time.Since(started).Round(time.Millisecond))
		return completed
	}
	if !t.Run("ordinary_control", func(t *testing.T) {
		call(t, []byte(`{"model":"gpt-6.1-sol","input":[{"role":"user","content":"Reply with OK only."}],"reasoning":{"effort":"low"}}`), "compaction-control")
	}) {
		t.Fatal("ordinary inference also failed; cannot attribute connectivity failure to compaction")
	}
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			a.SIWCTransport = mode
			session := fmt.Sprintf("compaction-live-%s-%d", mode, time.Now().UnixNano())
			history := "Project recovery code: BLUE-ORCHID-47.\n" + strings.Repeat("Synthetic reference note: this maintenance task is completed.\n", notes)
			request := map[string]any{
				"model": "gpt-6.1-sol", "reasoning": map[string]string{"effort": "low"},
				"input": []any{map[string]string{"role": "developer", "content": "Retain the project recovery code through compaction. When asked, reply with only that code."}, map[string]string{"role": "user", "content": history}, map[string]string{"type": "compaction_trigger"}},
			}
			toolHistory := os.Getenv("SIWC_COMPACTION_TEST_TOOL_HISTORY") == "true"
			if toolHistory {
				request["tools"] = []any{map[string]any{"type": "function", "name": "read_notes", "parameters": map[string]any{"type": "object", "properties": map[string]any{}}}}
				request["input"] = []any{
					map[string]string{"role": "developer", "content": "Retain the recovery code in the tool result. All maintenance steps are already finished."},
					map[string]string{"role": "user", "content": "Read the project notes and remember the recovery code."},
					map[string]string{"type": "function_call", "name": "read_notes", "call_id": "call_notes_1", "arguments": "{}"},
					map[string]string{"type": "function_call_output", "call_id": "call_notes_1", "output": history},
					map[string]string{"type": "compaction_trigger"},
				}
			}
			// Even this short transcript must yield one checkpoint without a threshold.
			body, _ := json.Marshal(request)
			compacted := call(t, body, session)
			output := gjson.GetBytes(compacted, "response.output")
			if siwcCompactionOutputStart(output) < 0 {
				t.Fatal("completed without encrypted compaction")
			}
			for _, item := range output.Array() {
				if item.Get("type").String() != "compaction" {
					t.Fatal("explicit compaction leaked ordinary generation output")
				}
			}
			t.Log("received real encrypted compaction")
			// Replay the upstream item without the old transcript.
			var input []json.RawMessage
			if err := json.Unmarshal([]byte(output.Raw), &input); err != nil || len(input) != 1 {
				t.Fatal("expected a single upstream checkpoint")
			}
			if database.IsGatewayCompactionState(gjson.GetBytes(input[0], "encrypted_content").Str) {
				t.Fatal("expected upstream checkpoint")
			}
			input = append(input, json.RawMessage(`{"role":"user","content":"What is the project recovery code? Reply with only that code."}`))
			next, _ := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "reasoning": map[string]string{"effort": "low"}, "input": input})
			continued := call(t, next, session)
			if !strings.Contains(gjson.GetBytes(continued, "response.output").Raw, "BLUE-ORCHID-47") {
				t.Fatal("compacted continuation did not retain the synthetic recovery code")
			}
			if toolHistory && notes >= 1000 {
				before := gjson.GetBytes(compacted, "response.usage.input_tokens").Int()
				after := gjson.GetBytes(continued, "response.usage.input_tokens").Int()
				if before <= 0 || after <= 0 {
					t.Fatal("missing compaction or replay usage")
				}
				t.Logf("compaction input tokens before=%d after=%d", before, after)
			}
			t.Log("continuation retained synthetic recovery code; RT was not refreshed")
			// Clients also continue by response ID; the gateway must replay its
			// new window with its current tool declarations.
			previous, _ := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "reasoning": map[string]string{"effort": "low"}, "previous_response_id": gjson.GetBytes(compacted, "response.id").String(), "input": []any{map[string]string{"role": "user", "content": "What is the project recovery code? Reply with only the code."}}})
			byID := call(t, previous, session)
			if !strings.Contains(gjson.GetBytes(byID, "response.output").Raw, "BLUE-ORCHID-47") {
				t.Fatal("previous-response continuation lost compacted history")
			}
			if mode == "ws" {
				a.SIWCTransport = "http"
				transitioned := call(t, previous, session)
				if !strings.Contains(gjson.GetBytes(transitioned, "response.output").Raw, "BLUE-ORCHID-47") {
					t.Fatal("WS to HTTP continuation lost compacted history")
				}
			}
			t.Log("previous-response continuation and applicable transport transition verified")
		})
	}
}
