package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

// Explicit opt-in only. Credentials are read from the caller's local file;
// neither credentials nor proxy addresses are printed or refreshed.
func TestSIWCChatEnvelopeLive(t *testing.T) {
	path, proxyURL := os.Getenv("SIWC_TOOL_TEST_CREDENTIAL"), os.Getenv("SIWC_TOOL_TEST_PROXY")
	if path == "" || proxyURL == "" {
		t.Skip("live credential and proxy not supplied")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read test credential")
	}
	var credential auth.SIWCCredentials
	if json.Unmarshal(raw, &credential) != nil {
		t.Fatal("invalid credential file")
	}
	if credential.AccessToken == "" || time.Until(credential.ExpiresAt) < time.Minute {
		t.Fatal("AT expired or about to expire; refresh is disabled")
	}
	for _, tc := range siwcChatEnvelopeCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newSIWCExecutor(nil)
			defer e.close()
			e.credentials = func(_ context.Context, _ *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
				if rejected != "" {
					return nil, 0, errors.New("RT refresh disabled for live verification")
				}
				return &credential, 1, nil
			}
			a := &auth.Account{DBID: 91871, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCTransport: "ws", SIWCRegistrationID: "local-live-verification", Status: auth.StatusReady}
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			defer cancel()
			resp, err := e.execute(ctx, a, []byte(tc.body), proxyURL, t.Name(), t.Name())
			if err != nil {
				t.Fatalf("live request transport failure (%T)", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("live HTTP status %d", resp.StatusCode)
			}
			completed := false
			err = ReadSSEStreamWithEvent(resp.Body, func(_ string, b []byte) bool {
				kind := gjson.GetBytes(b, "type").String()
				if kind == "error" || kind == "response.failed" {
					t.Errorf("upstream rejected normalized request: %s", kind)
					return false
				}
				if kind == "response.completed" {
					completed = true
					return false
				}
				return true
			})
			if err != nil {
				t.Fatalf("live stream failure (%T)", err)
			}
			if !completed {
				t.Fatal("no response.completed")
			}
			t.Log("normalized request completed through SIWC WebSocket; RT was not refreshed")
		})
	}
}
