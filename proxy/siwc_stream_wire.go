package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
)

// The response's Request can remain reachable until the SSE body is closed.
// Drop the upload reference *only* once the transport has read the last byte.
// An early response, a short read or a concurrent Close never truncates input.
// As before, traceHTTPTransport disables automatic replays of a traced POST.
type siwcUploadReader struct{ remaining []byte }

func (r *siwcUploadReader) Read(p []byte) (int, error) {
	if len(r.remaining) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.remaining)
	r.remaining = r.remaining[n:]
	if len(r.remaining) == 0 {
		r.remaining = nil
	}
	return n, nil
}

// The stream already owns the complete immutable history until completion.
// Retain one small copy of the differences for late failure diagnostics.
// No item, identity or header is ever borrowed from another attempt.
type siwcStreamWire struct {
	raw     []byte
	inserts []requestJSONEdit
}

func (w siwcStreamWire) bytes() []byte { return applyRequestJSONEdits(w.raw, w.inserts) }

const siwcStreamWireMinBytes = 128 << 10

func retainSIWCStreamWire(ctx context.Context, wire []byte, input []json.RawMessage, sent int) siwcStreamWire {
	original := siwcStreamWire{raw: wire}
	if len(wire) < siwcStreamWireMinBytes || sent <= 0 || sent > len(input) || !responseParserFor(ctx) {
		return original
	}
	// A WS delta generally sends just the suffix. Account adaptation, tool
	// repair or migration may have changed its positions. Only matching bytes
	// at the exact final wire offsets can be shared. Keep the rest verbatim.
	const maxResidue = 128 << 10
	const prefix = 96
	var edits []requestJSONEdit
	saved, cursor := 0, 0
	// This is a byte splice, not a JSON lookup. A short prefix only locates
	// the next candidate. Check the full value and stop at the first miss
	// instead of searching the same untrusted data for every history item.
	for _, source := range input[len(input)-sent:] {
		if len(source) < 4<<10 {
			continue
		}
		if len(edits) >= 1024 || len(source) > len(wire)-cursor {
			break
		}
		rest := wire[cursor:]
		budget := maxResidue - (cursor - saved)
		offset := bytes.Index(rest[:min(len(rest), budget+prefix)], source[:prefix])
		if offset < 0 || offset+len(source) > len(rest) || !bytes.Equal(source, rest[offset:offset+len(source)]) {
			break
		}
		start := cursor + offset
		cursor = start + len(source)
		edits = append(edits, requestJSONEdit{start: start, end: cursor, value: source})
		saved += len(source)
	}
	// Limit both the copied residue and the number of retained references.
	if saved < len(wire)-len(wire)/4 || len(wire)-saved > maxResidue {
		return original
	}
	out := make([]byte, 0, len(wire)-saved)
	last := 0
	for i, e := range edits {
		out = append(out, wire[last:e.start]...)
		last = e.end
		edits[i].start, edits[i].end = len(out), len(out)
	}
	out = append(out, wire[last:]...)
	return siwcStreamWire{raw: out, inserts: edits}
}
