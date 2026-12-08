package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/internal/codextransport"
)

// Opt-in smoke check. Credentials must be supplied through the test process
// environment; no response bodies, headers or credentials are logged.
func TestLiveCodexTransport(t *testing.T) {
	base, key := os.Getenv("CODEX_WIRE_LIVE_URL"), os.Getenv("CODEX_WIRE_LIVE_KEY")
	if base == "" || key == "" {
		t.Skip("live endpoint not configured")
	}
	t.Setenv("CODEX_TRANSPORT_MODE", "")
	endpoint := strings.TrimRight(base, "/") + "/v1/responses"
	body := map[string]any{"model": "gpt-6.1-sol", "input": "Reply only ok.", "reasoning": map[string]string{"effort": "low"}, "max_output_tokens": 1024}
	transport, err := codextransport.New(codextransport.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP_JSON", true: "HTTP_SSE"}[stream], func(t *testing.T) {
			body["stream"] = stream
			data, _ := json.Marshal(body)
			req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(data))
			req.Header.Set("Authorization", "Bearer "+key)
			req.Header.Set("Content-Type", "application/json")
			started := time.Now()
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("HTTP connection failed (%T)", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("HTTP status %d", resp.StatusCode)
			}
			completed := false
			if stream {
				scanner := bufio.NewScanner(io.LimitReader(resp.Body, 8<<20))
				scanner.Buffer(make([]byte, 4096), 1<<20)
				for scanner.Scan() {
					line := scanner.Text()
					if !strings.HasPrefix(line, "data: ") {
						continue
					}
					var event struct{ Type string }
					_ = json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event)
					if event.Type == "error" || event.Type == "response.failed" {
						t.Fatalf("SSE error event")
					}
					if event.Type == "response.completed" {
						completed = true
					}
				}
				if err := scanner.Err(); err != nil {
					t.Fatalf("SSE read failed (%T)", err)
				}
			} else {
				var result struct {
					Status string
					Output []json.RawMessage
				}
				if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&result); err != nil {
					t.Fatal("invalid response JSON")
				}
				completed = result.Status == "completed" && len(result.Output) > 0
			}
			if !completed {
				t.Fatal("response did not complete")
			}
			t.Logf("status=200 protocol=%s completed=true elapsed_ms=%d", resp.Proto, time.Since(started).Milliseconds())
		})
	}
	t.Run("WS_continuation", func(t *testing.T) {
		transport, err := codextransport.New(codextransport.Options{HTTP1Only: true})
		if err != nil {
			t.Fatal(err)
		}
		defer transport.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		options := &ws.DialOptions{HTTPClient: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, HTTPHeader: http.Header{"Authorization": {"Bearer " + key}, "Openai-Beta": {"responses_websockets=2026-02-06"}}}
		ApplyCodexWebsocketProfile(options)
		conn, resp, err := ws.Dial(ctx, endpoint, options)
		if err != nil {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			t.Fatalf("WS handshake failed, status=%d", status)
		}
		defer conn.CloseNow()
		t.Logf("status=101 compression=%q", resp.Header.Get("Sec-WebSocket-Extensions"))
		conn.SetReadLimit(8 << 20)
		previous := ""
		for turn := 0; turn < 2; turn++ {
			request := map[string]any{"type": "response.create", "model": "gpt-6.1-sol", "input": []any{map[string]any{"role": "user", "content": []any{map[string]string{"type": "input_text", "text": "Reply only ok."}}}}, "reasoning": map[string]string{"effort": "low"}, "max_output_tokens": 1024}
			if previous != "" {
				request["previous_response_id"] = previous
			}
			payload, _ := json.Marshal(request)
			started := time.Now()
			if err := conn.Write(ctx, ws.MessageText, payload); err != nil {
				t.Fatal("WS write failed")
			}
			for {
				_, data, err := conn.Read(ctx)
				if err != nil {
					t.Fatalf("WS read failed at turn %d (%T)", turn+1, err)
				}
				var event struct {
					Type     string
					Response struct {
						ID     string
						Status string
					}
				}
				if json.Unmarshal(data, &event) != nil {
					t.Fatal("invalid WS JSON")
				}
				if event.Type == "error" || event.Type == "response.failed" {
					t.Fatalf("WS error event at turn %d", turn+1)
				}
				if event.Type == "response.completed" {
					previous = event.Response.ID
					break
				}
			}
			if previous == "" {
				t.Fatal("WS response ID missing")
			}
			t.Logf("turn=%d completed=true elapsed_ms=%d", turn+1, time.Since(started).Milliseconds())
		}
	})
}
