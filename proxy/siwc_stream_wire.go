package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
)

// The response's Request can remain reachable until the SSE body is closed.
// Drop the upload reference *only* once the transport has read the last byte.
// An early response, a short read or a concurrent Close never truncates input.
// As before, traceHTTPTransport disables automatic replays of a traced POST.
type siwcUploadReader struct {
	remaining []byte
	parts     [][]byte
}

func (r *siwcUploadReader) Read(p []byte) (int, error) {
	if len(r.remaining) == 0 && len(r.parts) == 0 {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) {
		if len(r.remaining) == 0 {
			if len(r.parts) == 0 {
				break
			}
			r.remaining = r.parts[0]
			r.parts[0] = nil
			r.parts = r.parts[1:]
			if len(r.parts) == 0 {
				r.parts = nil
			}
		}
		k := copy(p[n:], r.remaining)
		n += k
		r.remaining = r.remaining[k:]
		if len(r.remaining) == 0 {
			r.remaining = nil
		}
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

func (w siwcStreamWire) httpRequest(ctx context.Context, endpoint string) (*http.Request, error) {
	if len(w.inserts) == 0 && (len(w.raw) < siwcStreamWireMinBytes || !responseParserFor(ctx)) {
		return http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(w.raw))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, w.reader())
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(w.size())
	return req, nil
}

func (w siwcStreamWire) size() int {
	n := len(w.raw)
	for _, e := range w.inserts {
		n += len(e.value) - (e.end - e.start)
	}
	return n
}

// This reader owns its descriptor slice, never the shared byte arrays. It
// releases each reference as the transport consumes it. Error diagnostics
// can still reconstruct exactly the same bytes from the independent wire.
func (w siwcStreamWire) reader() *siwcUploadReader {
	if len(w.inserts) == 0 {
		return &siwcUploadReader{remaining: w.raw}
	}
	parts := make([][]byte, 0, len(w.inserts)*2+1)
	last := 0
	for _, e := range w.inserts {
		if e.start > last {
			parts = append(parts, w.raw[last:e.start])
		}
		parts = append(parts, e.value)
		last = e.end
	}
	if last < len(w.raw) {
		parts = append(parts, w.raw[last:])
	}
	return &siwcUploadReader{parts: parts}
}

// Large HTTP histories usually consist of already retained immutable items.
// Serialize the small remainder with null markers only at known array offsets.
// The markers are private framing data and never go to a transport. Derive
// offsets from the encoder's array, never by looking for delimiters in text.
// The caller supplies only validated, adapted items of this exact attempt.
func splitSIWCHTTPWire(p *siwcPreparedRequest, history []json.RawMessage) (siwcStreamWire, bool) {
	if p == nil || len(history) == 0 || len(history) != len(p.input) {
		return siwcStreamWire{}, false
	}
	var saved, count int
	for i, item := range p.input {
		if len(item) < 4<<10 {
			continue
		}
		if !bytes.Equal(item, history[i]) {
			return siwcStreamWire{}, false
		}
		count++
		saved += len(item) - 4
	}
	if saved < siwcStreamWireMinBytes || count > 1024 {
		return siwcStreamWire{}, false
	}
	total := p.wireSize()
	if total-saved > 128<<10 || saved < total-total/4 {
		return siwcStreamWire{}, false
	}
	items := slices.Clone(p.input)
	for i, item := range items {
		if len(item) >= 4<<10 {
			items[i] = nil
		}
	}
	raw, offset, end := encodeSIWCArrayFrame(nil, p.fields, "input", items)
	edits := make([]requestJSONEdit, 0, count)
	pos := offset + 1
	for i, item := range items {
		if i > 0 {
			pos++
		}
		if item != nil {
			pos += len(item)
			continue
		}
		if len(p.input[i]) >= 4<<10 {
			edits = append(edits, requestJSONEdit{start: pos, end: pos + 4, value: history[i]})
		}
		pos += 4
	}
	w := siwcStreamWire{raw: raw, inserts: edits}
	if pos != end-1 || w.size() != total {
		return siwcStreamWire{}, false
	}
	return w, true
}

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
