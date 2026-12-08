package wsrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestDefaultRustWSCompressionWireAndHundredTurns(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "")
	data, err := os.ReadFile("../../internal/codextransport/testdata/official-codex-0.153.4-ws-compression.json")
	require.NoError(t, err)
	var golden struct {
		Extensions string `json:"websocket_extensions"`
		Flags      byte   `json:"first_frame_flags"`
		Masked     bool   `json:"masked"`
	}
	require.NoError(t, json.Unmarshal(data, &golden))
	require.True(t, golden.Masked)
	previous := proxy.CurrentRuntimeSettings()
	defer proxy.ApplyRuntimeSettings(previous)
	settings := previous
	settings.CodexWSContextTakeover = false
	settings.CodexWSDisableFragmentation = false
	proxy.ApplyRuntimeSettings(settings)
	// A payload whose compressed form exceeds the legacy 16 KiB frame limit.
	large := compressionWindowPayload("profile-wire", 96<<10)
	for _, negotiation := range []string{"", "permessage-deflate", "permessage-deflate; client_no_context_takeover; server_no_context_takeover", "permessage-deflate; client_max_window_bits=10"} {
		t.Run(negotiation, func(t *testing.T) {
			finished := make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				finished <- func() error {
					if r.Header.Get("Sec-WebSocket-Extensions") != golden.Extensions {
						return fmt.Errorf("wrong extension offer")
					}
					peer, buf, err := w.(http.Hijacker).Hijack()
					if err != nil {
						return err
					}
					defer peer.Close()
					peer.SetDeadline(time.Now().Add(12 * time.Second))
					if err := writeWindowHandshake(buf, r, negotiation); err != nil {
						return err
					}
					var dict []byte
					for turn := 0; turn < 100; turn++ {
						first, payload, err := readCompressionFixtureFrame(buf)
						if err != nil {
							return err
						}
						wantFirst := byte(0x82)
						if negotiation != "" {
							wantFirst = (golden.Flags & 0xf0) | 2
						}
						if first != wantFirst {
							return fmt.Errorf("turn %d: frame flags %x, want %x", turn, first, wantFirst)
						}
						if negotiation != "" {
							payload, err = decodeWindowMessage(payload, dict)
							if err != nil {
								return err
							}
						}
						want := large
						if turn%4 == 0 {
							want = []byte{}
						}
						if !bytes.Equal(payload, want) {
							return fmt.Errorf("turn %d payload changed", turn)
						}
						if !strings.Contains(negotiation, "client_no_context_takeover") {
							dict = append(dict, payload...)
							if len(dict) > 32768 {
								dict = dict[len(dict)-32768:]
							}
						}
						if err := writeCompressionFixtureFrame(buf, 0x82, payload); err != nil {
							return err
						}
						if err := buf.Flush(); err != nil {
							return err
						}
					}
					return nil
				}()
			}))
			defer server.Close()
			conn, _, err := dialContextTakeover(context.Background(), &websocket.Dialer{HandshakeTimeout: time.Second}, server.URL, nil)
			require.NoError(t, err)
			defer conn.Close()
			conn.SetReadLimit(1 << 20)
			for turn := 0; turn < 100; turn++ {
				payload := large
				if turn%4 == 0 {
					payload = []byte{}
				}
				require.NoError(t, conn.WriteMessage(websocket.BinaryMessage, payload))
				_, reader, err := conn.NextReader()
				require.NoError(t, err)
				got, err := io.ReadAll(reader)
				require.NoError(t, err)
				require.True(t, bytes.Equal(payload, got))
			}
			require.NoError(t, <-finished)
		})
	}
}
