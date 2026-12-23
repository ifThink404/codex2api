package proxy

import (
	"crypto/sha256"
	"encoding/json"

	"github.com/tidwall/gjson"
)

// Only a completed hosted search can be echoed with the two runtime
// identifiers omitted. Never retain the search action or encrypted payload.
type siwcSearchEcho struct {
	wire, body, id, turn [sha256.Size]byte
}

func (p *siwcSearchEcho) allows(echo *siwcSearchEcho) bool {
	return p != nil && echo != nil && p.body == echo.body &&
		(echo.id == [sha256.Size]byte{} || echo.id == p.id) &&
		(echo.turn == [sha256.Size]byte{} || echo.turn == p.turn)
}

func siwcWebSearchEcho(raw []byte) *siwcSearchEcho {
	item, ok := siwcBoundedHistoryJSON(raw)
	if !ok {
		return nil
	}
	m, ok := item.(map[string]any)
	if !ok || m["type"] != "web_search_call" || m["status"] != "completed" {
		return nil
	}
	action, hasAction := m["action"].(map[string]any)
	if !hasAction || len(action) == 0 {
		return nil
	}
	var result siwcSearchEcho
	if id, exists := m["id"]; exists {
		s, ok := id.(string)
		if !ok || s == "" {
			return nil
		}
		result.id = sha256.Sum256([]byte(s))
		delete(m, "id")
	}
	if metadata, exists := m["metadata"]; exists {
		meta, ok := metadata.(map[string]any)
		if !ok || len(meta) != 1 {
			return nil
		}
		turn, ok := meta["turn_id"].(string)
		if !ok || turn == "" {
			return nil
		}
		result.turn = sha256.Sum256([]byte(turn))
		delete(m, "metadata")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	result.wire = sha256.Sum256(raw)
	result.body = sha256.Sum256(b)
	return &result
}

// The original server item and its canonical representation without IDs
// have both passed the strict decoder. Exact echoes need no second decode.
func (p *siwcSearchEcho) matchesRaw(raw []byte) bool {
	if p == nil || len(raw) > siwcEvidenceItemBytes {
		return false
	}
	digest := sha256.Sum256(raw)
	return digest == p.wire || digest == p.body || p.allows(siwcWebSearchEcho(raw))
}

// Retain hashes only for search results the server actually delivered.
// Keep their original identifiers through deltas that omit them. A full
// replay, new socket, or checkpoint establishes an independent baseline.
type siwcSearchReceipt struct {
	index int
	proof *siwcSearchEcho
}

type siwcSearchReceipts struct {
	items      []siwcSearchReceipt
	bytes      int
	unverified bool
}

const (
	siwcSearchReceiptLimit = 128
	siwcSearchReceiptBytes = 512 << 10
)

func (r *siwcSearchReceipts) record(index int, result gjson.Result) {
	if r == nil || r.unverified || result.Get("type").Str != "web_search_call" {
		return
	}
	if len(r.items) >= siwcSearchReceiptLimit || len(result.Raw) > siwcEvidenceItemBytes || len(result.Raw) > siwcSearchReceiptBytes-r.bytes {
		r.unverified = true
		return
	}
	proof := siwcWebSearchEcho([]byte(result.Raw))
	if proof == nil {
		r.unverified = true
		return
	}
	r.bytes += len(result.Raw)
	r.items = append(r.items, siwcSearchReceipt{index: index, proof: proof})
}

// siwcNormalizeReplayItems removes item IDs and private metadata. Even a
// byte-for-byte prefix match therefore needs to check the original search
// items. Inspect only known positions, never scan the rest of the request.
func (r *siwcSearchReceipts) matches(facts *siwcHistoryRequestFacts, input []json.RawMessage, lastID string) bool {
	if r.unverified {
		return false
	}
	budget := siwcSearchReceiptBytes
	for _, saved := range r.items {
		i := saved.index
		if i < 0 || i >= len(input) {
			return false
		}
		if i < facts.cachedPrefix {
			// An expanded, authenticated previous ID supplies the prefix
			// itself. The caller only sent a delta in this case.
			if lastID == "" || lastID != facts.previousID {
				return false
			}
			continue
		}
		j := i - facts.cachedPrefix
		if j >= len(facts.originalItems) || len(facts.originalItems[j]) > budget {
			return false
		}
		raw := facts.originalItems[j]
		budget -= len(raw)
		if !saved.proof.matchesRaw(raw) {
			return false
		}
	}
	return true
}
