package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestResponseStreamIdentityEvidence(t *testing.T) {
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{nativeSearchResponses: true})
	var tracker responseStreamIdentity
	seen := []byte(`{"type":"response.created","response":{"id":"resp_1","status":"in_progress"}}`)
	out, err := tracker.observe(ctx, "response.created", seen)
	require.NoError(t, err)
	require.Equal(t, seen, out)
	for _, terminal := range []string{`{"type":"response.completed","response":{"output":[{"id":"not_a_response"}],"usage":{"input_tokens":2}}}`, `{"type":"response.incomplete","response":{"id":null}}`, `{"type":"response.done","response":{"id":""}}`} {
		out, err = tracker.observe(ctx, responseEventType([]byte(terminal)), []byte(terminal))
		require.NoError(t, err)
		require.Equal(t, "resp_1", gjson.GetBytes(out, "response.id").Str)
		require.Equal(t, gjson.Get(terminal, "response.output").Raw, gjson.GetBytes(out, "response.output").Raw)
		require.Equal(t, gjson.Get(terminal, "response.usage").Raw, gjson.GetBytes(out, "response.usage").Raw)
		var other responseStreamIdentity
		_, err = other.observe(ctx, responseEventType([]byte(terminal)), []byte(terminal))
		require.ErrorIs(t, err, errResponseStreamID)
		require.True(t, TransportReplayBlocked(err))
	}
	for _, event := range []string{
		`{"type":"response.completed","response":{"id":"resp_2"}}`,
		`{"type":"response.completed","response":{"id":"resp_1","\u0069d":"resp_2"}}`,
		`{"type":"response.completed","response":{"id":"resp_1"},"response":{}}`,
		`{"type":"response.completed","response":{"id":24}}`,
		`{"type":"response.completed","response":{"id":" "}}`,
		`{"type":"response.completed","response":null}`,
		`{"type":"response.completed","response":`,
	} {
		_, err = tracker.observe(ctx, "response.completed", []byte(event))
		require.True(t, errors.Is(err, errResponseStreamID))
		require.True(t, TransportReplayBlocked(err))
		result := classifyStreamOutcome(nil, err, nil, false)
		require.False(t, shouldTransparentRetryStream(result, 0, 10, false, nil, nil))
	}
	delta := []byte(`{"type":"response.output_text.delta","delta":"resp_xyz"}`)
	require.Zero(t, testing.AllocsPerRun(100, func() { _, _ = tracker.observe(ctx, "response.output_text.delta", delta) }))
}

func TestSIWCResponseStreamIdentity(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, mode := range []string{"missing_terminal", "conflict", "absent", "in_progress"} {
			t.Run(transport+"/"+mode, func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = transport
				m.transformEvent = func(b []byte) []byte {
					kind := responseEventType(b)
					if mode == "in_progress" && kind == "response.created" {
						b, _ = sjson.SetBytes(b, "type", "response.in_progress")
					}
					if mode == "conflict" && kind == "response.completed" {
						b, _ = sjson.SetBytes(b, "response.id", "resp_unrelated")
					} else if kind == "response.completed" || mode == "absent" {
						b, _ = sjson.DeleteBytes(b, "response.id")
					}
					return b
				}
				for index := 0; index < 2; index++ {
					ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{executor: e, owner: t.Name(), session: t.Name(), stream: true, nativeSearchResponses: true})
					resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "question")), "proxy-a", t.Name(), t.Name())
					require.NoError(t, err)
					b, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					if mode == "missing_terminal" || mode == "in_progress" {
						require.NoError(t, err)
						require.Contains(t, string(b), `"type":"response.completed"`)
						require.Contains(t, string(b), `"input_tokens":20`)
						id := []string{"resp_siwc_1", "resp_siwc_2"}[index]
						require.Contains(t, string(b), id)
						require.Equal(t, 2, bytes.Count(b, []byte(id)))
					} else {
						require.ErrorIs(t, err, errResponseStreamID)
						require.True(t, TransportReplayBlocked(err))
						require.NotContains(t, string(b), `"type":"response.completed"`)
					}
					require.Len(t, m.snapshot(), index+1)
				}
			})
		}
	}
}

func TestResponseStreamIdentityRetainsOnlyOwnedID(t *testing.T) {
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{nativeSearchResponses: true})
	var tracker responseStreamIdentity
	buf := []byte(`{"type":"response.created","response":{"id":"resp_first"}}`)
	_, err := tracker.observe(ctx, "response.created", buf)
	require.NoError(t, err)
	clear(buf)
	for _, raw := range []string{
		`{"type":"response.completed","response":{"\u0069d":"","usage":{"total_tokens":9007199254740993}}}`,
		`{"type":"response.completed","resp\u006fnse":{"id":null,"usage":{"total_tokens":9007199254740993}}}`,
	} {
		fixed, err := tracker.observe(ctx, "response.completed", []byte(raw))
		require.NoError(t, err)
		require.Equal(t, "resp_first", gjson.GetBytes(fixed, "response.id").Str)
		require.Equal(t, "9007199254740993", gjson.GetBytes(fixed, "response.usage.total_tokens").Raw)
		_, dup := responseObjectView([]byte(gjson.GetBytes(fixed, "response").Raw))
		require.False(t, dup)
	}
	// A new connection attempt has no right to any earlier response ID.
	other := &responseStreamIdentity{}
	_, err = other.observe(ctx, "response.completed", []byte(`{"type":"response.completed","response":{"output":[{"id":"resp_first"}]}}`))
	require.ErrorIs(t, err, errResponseStreamID)
}

func TestResponseIdentityFieldMatchesCheckedView(t *testing.T) {
	for size := 0; size <= 32; size++ {
		labels := make([]string, 0, size)
		for n := 0; n < size; n++ {
			labels = append(labels, fmt.Sprintf(`"k%d":{"nested":[null,"escaped \\\" value",9007199254740993],"id":"decoy"}`, n))
		}
		for _, tail := range []string{`"id":"resp_current"`, `"id":null`, `"id":1,"id":2`, `"id":"a","\u0069d":"b"`, `"other":2`, `"中文":true,"id":{}`, `"\u0069d":"resp_current"`, `"unknown":2,"unknown":2`} {
			input := []byte(" { " + strings.Join(append(labels, tail), " , ") + " } ")
			require.True(t, gjson.ValidBytes(input))
			want, duplicate := responseObjectView(input)
			value, dup := responseIdentityField(input, "id")
			require.Equal(t, duplicate, dup)
			if !dup {
				require.Equal(t, []byte(want["id"]), value)
			}
		}
	}
}

func FuzzResponseIdentityField(f *testing.F) {
	for _, seed := range []string{`{}`, `{"id":"resp_1"}`, `{"id":1,"id":null}`, `{"i\u0064":"abc","a":1}`, `{"id":{"id":"a"},"other":[1,2]}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64<<10 || responseJSONKind(raw) != '{' || !gjson.ValidBytes(raw) {
			return
		}
		want, a := responseObjectView(raw)
		got, b := responseIdentityField(raw, "id")
		if a != b || !a && !bytes.Equal(got, want["id"]) {
			t.Fatalf("identity read differs from checked view")
		}
	})
}
