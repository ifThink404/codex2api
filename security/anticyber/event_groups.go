package anticyber

import (
	"crypto/sha256"
	"encoding/binary"
	"strconv"
	"time"
)

// This in-memory grouping key is never sent to the UI or saved in the DB.
// Do not use the redacted preview: two long tasks often share that prefix.
func eventGroup(req RequestInput, d Decision) [32]byte {
	var empty [32]byte
	if !d.Blocked {
		return empty
	}
	switch d.Layer {
	case SourceConversationLock:
		if d.ClusterKey == "" || d.ClusterKey == "lock:"+d.ReasonCode {
			return empty
		}
	case SourceL1, "l2", SourceDeviceLock, SourceActorCooldown:
		if req.SessionHash == "" || truncatedCurrent(req.Segments) {
			return empty
		}
	default:
		return empty
	}
	h := sha256.New()
	put := func(s string) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(len(s)))
		h.Write(b[:])
		h.Write([]byte(s))
	}
	put(strconv.FormatInt(req.APIKeyID, 10))
	put(req.GatewayUserID)
	put(req.VerifiedUserID)
	put(req.SessionHash)
	put(req.Model)
	put(req.Endpoint)
	put(d.Layer)
	put(d.ReasonCode)
	put(d.Category)
	put(d.Anchor)
	put(d.ClusterKey)
	put(strconv.Itoa(d.StatusCode))
	put(strconv.Itoa(d.Score))
	if d.Layer == SourceL1 || d.Layer == "l2" {
		if len(req.Segments) == 0 {
			if req.RawText == "" {
				return empty
			}
			put(req.RawText)
		} else {
			for _, s := range req.Segments {
				if s.Truncated {
					return empty
				}
				put(string(s.Origin))
				put(s.Role)
				put(s.Text)
			}
		}
	}
	h.Sum(empty[:0])
	return empty
}

// Consecutive retries can be interleaved with unrelated traffic. Grow a
// group only when its own next pair is at most 30 seconds apart.
func (e *Engine) GroupedEvents(limit int) []EventView {
	if limit <= 0 || limit > 256 {
		limit = 100
	}
	events := e.Events(256)
	groups := make(map[[32]byte]int)
	out := make([]EventView, 0, min(limit, len(events)))
	for _, ev := range events {
		if k := ev.group; k != ([32]byte{}) {
			if at, ok := groups[k]; ok {
				row := &out[at]
				gap := row.FirstAt.Sub(ev.CreatedAt)
				if gap >= 0 && gap <= 30*time.Second {
					row.Count++
					first := ev.CreatedAt
					row.FirstAt = &first
					continue
				}
				delete(groups, k)
			}
			if len(out) < limit {
				groups[k] = len(out)
				ev.Count = 1
				first := ev.CreatedAt
				ev.FirstAt = &first
			}
		}
		if len(out) < limit {
			out = append(out, ev)
		}
	}
	return out
}
