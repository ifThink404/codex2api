package proxy

import (
	"bytes"
	"context"
	"math/rand"
	"strings"
	"testing"
)

func TestProtocolMarkerParity(t *testing.T) {
	rng := rand.New(rand.NewSource(231))
	for _, p := range []struct {
		marker string
		sep    byte
	}{{"configuration_update", '_'}, {"previous_response_id", '_'}, {portableCompactionEnvelopePrefix, '-'}, {"a_a_a", '_'}, {"", 0}, {"plain", 'x'}} {
		for i := 0; i < 200; i++ {
			data := make([]byte, responseProjectionMinBytes+4096)
			for j := range data {
				data[j] = "abc"[rng.Intn(3)]
			}
			switch i % 6 {
			case 0:
				copy(data, p.marker)
			case 1:
				copy(data[len(data)-len(p.marker):], p.marker)
			case 2:
				copy(data[rng.Intn(len(data)-len(p.marker)):], p.marker)
			case 3:
				for j := 0; j < 200; j++ {
					data[j] = p.sep
				}
				copy(data[len(data)-len(p.marker):], p.marker)
			case 4:
				copy(data[len(data)-len(p.marker)/2:], p.marker)
			case 5:
				for j := 0; j < 31; j++ {
					data[rng.Intn(len(data))] = p.sep
				}
			}
			raw := string(data)
			if hasProtocolMarker(raw, p.marker, p.sep) != strings.Contains(raw, p.marker) {
				t.Fatalf("marker=%q seed=%d", p.marker, i)
			}
		}
	}
}

func TestSWHeaderWaitHintLargeMedia(t *testing.T) {
	media := `{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,` + strings.Repeat("QUFB", responseProjectionMinBytes/2) + `"}]}`
	for _, x := range []struct {
		name, extra, tail string
		on                bool
	}{
		{"ordinary", "", "", false},
		{"disabled", `,"reasoning":{"effort":"disabled"}`, "", true},
		{"flat", `,"reasoning_effort":"disabled"`, "", true},
		{"persistent", `,"client_metadata":{"turn":"persistent"}`, "", true},
		{"previous", `,"previous_response_id":"resp_test"`, "", true},
		{"update", "", `,{"type":"configuration_update","reasoning":{"effort":"disabled"}}`, true},
		{"escaped", "", `,{"type":"configurat\u0069on_update","reasoning":{"effort":"disabled"}}`, true},
		{"long", `,"instructions":"` + strings.Repeat("x", 135<<10) + `","reasoning":{"effort":"disabled"}`, "", true},
	} {
		t.Run(x.name, func(t *testing.T) {
			body := []byte(`{"input":[` + media + x.tail + `]` + x.extra + `}`)
			fields, dup := responseObjectView(body)
			if dup || fields == nil {
				t.Fatal("fixture")
			}
			slot := new(siwcTierSlot)
			view := &siwcTierView{source: body, fields: fields}
			slot.view.Store(view)
			calls := 0
			parent := &requestContinuousRetryKeepalive{write: func() error { calls++; return nil }}
			ctx := context.WithValue(t.Context(), continuousRetryKeepaliveContextKey{}, parent)
			ctx = context.WithValue(ctx, siwcTierViewKey{}, slot)
			out := withSWHeaderKeepalive(ctx, body, false)
			if slot.view.Load() != view {
				t.Fatal("consumed the executor's view")
			}
			wait := continuousRetryKeepaliveForContext(out).(*requestContinuousRetryKeepalive)
			if wait.Active() != x.on {
				t.Fatalf("active=%t want %t", wait.Active(), x.on)
			}
			if x.on {
				if err := wait.write(); err != nil || calls != 0 {
					t.Fatal("premature write")
				}
				siwcRecordPayloadSent(out, false)
				if err := wait.write(); err != nil || calls != 0 {
					t.Fatal("ordinary request heartbeat")
				}
				siwcRecordPayloadSent(out, true)
				if err := wait.write(); err != nil || calls != 1 {
					t.Fatal("missing persistent heartbeat")
				}
			}
			replaced := bytes.Replace(body, []byte(`"input":`), []byte(`"previous_response_id":"resp_next","input":`), 1)
			if !swHeaderWaitHint(ctx, replaced) {
				t.Fatal("changed body used stale controls")
			}
		})
	}
}
