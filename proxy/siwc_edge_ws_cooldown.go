package proxy

import (
	"container/list"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type siwcEdgeWSCooldownKey struct {
	accountID int64
	proxy     string
}

func siwcEdgeWSKey(accountID int64, proxy string) siwcEdgeWSCooldownKey {
	return siwcEdgeWSCooldownKey{accountID: accountID, proxy: strings.TrimSpace(proxy)}
}

// A recovered key carries a generation for late callbacks. Healthy readers do
// not contend on the fault-state lock while this short-lived fence is retained.
type siwcEdgeWSIndex struct {
	entry               *siwcEdgeWSCooldownEntry
	recoveredGeneration uint64
	expires             time.Time
}

const siwcWSHandshakeTimeout = 30 * time.Second

type siwcEdgeWSCooldown struct {
	mu                       sync.Mutex
	hasEntries               atomic.Bool
	entries                  sync.Map  // key -> immutable siwcEdgeWSIndex
	order                    list.List // Entries with no active probe, oldest first.
	size, maxEntries         int
	nextID                   uint64
	now                      func() time.Time
	delays                   [3]time.Duration
	streakWindow, staleAfter time.Duration
}

func newSIWCEdgeWSCooldown() siwcEdgeWSCooldown {
	return siwcEdgeWSCooldown{
		now:          time.Now,
		delays:       [3]time.Duration{45 * time.Second, 90 * time.Second, 120 * time.Second},
		streakWindow: 3 * time.Minute,
		staleAfter:   10 * time.Minute,
		maxEntries:   4096,
	}
}

type siwcEdgeWSCooldownEntry struct {
	key                           siwcEdgeWSCooldownKey
	generation, probeID           uint64
	probing                       bool
	lastActive, lastDenial, until time.Time
	streak                        int
	element                       *list.Element
}

// Only a matching physical Upgrade can complete a recovery. A pool lookup is
// advisory and never takes a probe while waiting for a lease or encoding a body.
type siwcEdgeWSDial struct {
	generation, probeID uint64
	cooling             bool
}

// Called under the connection-pool lock. Only an affected key needs to drop
// that lock and repeat its socket lookup. The actual dial checks again.
func (c *siwcEdgeWSCooldown) tracksDenial(key siwcEdgeWSCooldownKey) bool {
	value, ok := c.entries.Load(key)
	return ok && value.(siwcEdgeWSIndex).recoveredGeneration == 0
}

func (c *siwcEdgeWSCooldown) remaining(key siwcEdgeWSCooldownKey) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.entries.Load(key); ok {
		return max(0, v.(siwcEdgeWSIndex).entry.until.Sub(c.now()))
	}
	return 0
}

func (c *siwcEdgeWSCooldown) inspect(key siwcEdgeWSCooldownKey, claim bool) siwcEdgeWSDial {
	if !c.hasEntries.Load() {
		return siwcEdgeWSDial{}
	}
	value, ok := c.entries.Load(key)
	if !ok {
		return siwcEdgeWSDial{}
	}
	index := value.(siwcEdgeWSIndex)
	if index.recoveredGeneration != 0 && c.now().Before(index.expires) {
		return siwcEdgeWSDial{generation: index.recoveredGeneration}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.expireLocked(now)
	v, ok := c.entries.Load(key)
	if !ok {
		return siwcEdgeWSDial{}
	}
	entry := v.(siwcEdgeWSIndex).entry
	dial := siwcEdgeWSDial{generation: entry.generation, cooling: entry.probing || now.Before(entry.until)}
	if claim && entry.streak != 0 && !dial.cooling {
		c.nextID++
		entry.probeID, entry.probing = c.nextID, true
		dial.probeID = entry.probeID
		c.order.Remove(entry.element)
		entry.element = nil
	}
	return dial
}

type siwcEdgeWSOutcome uint8

const (
	siwcWSOtherOutcome siwcEdgeWSOutcome = iota
	siwcWSEdgeDenied
	siwcWSUpgraded
)

func (c *siwcEdgeWSCooldown) finish(key siwcEdgeWSCooldownKey, dial siwcEdgeWSDial, outcome siwcEdgeWSOutcome) {
	if dial.probeID == 0 && outcome != siwcWSEdgeDenied {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.expireLocked(now)
	value, exists := c.entries.Load(key)
	var entry *siwcEdgeWSCooldownEntry
	if !exists {
		if dial.probeID != 0 || dial.cooling || outcome != siwcWSEdgeDenied {
			return
		}
		if c.size >= c.maxEntries {
			oldest := c.order.Front()
			if oldest == nil { // All tracked keys have live probes.
				return
			}
			victim := oldest.Value.(*siwcEdgeWSCooldownEntry)
			if victim.streak == 0 && now.Sub(victim.lastActive) <= siwcWSHandshakeTimeout {
				return
			}
			c.removeLocked(victim)
		}
		entry = &siwcEdgeWSCooldownEntry{key: key}
		c.size++
	} else {
		entry = value.(siwcEdgeWSIndex).entry
		if dial.generation != entry.generation {
			return
		}
		if dial.probeID != 0 {
			if !entry.probing || entry.probeID != dial.probeID {
				return
			}
			entry.probing = false
		} else if entry.streak != 0 {
			return // Concurrent initial denials and compatibility dials share the original cooldown.
		}
	}
	entry.lastActive = now
	if entry.element == nil {
		entry.element = c.order.PushBack(entry)
	} else {
		c.order.MoveToBack(entry.element)
	}
	switch outcome {
	case siwcWSUpgraded:
		// Retain the new generation so late denials cannot reopen a recovered key.
		entry.streak, entry.until = 0, time.Time{}
	case siwcWSEdgeDenied:
		if entry.streak > 0 && now.Sub(entry.lastDenial) <= c.streakWindow {
			entry.streak = min(entry.streak+1, len(c.delays))
		} else {
			entry.streak = 1
		}
		entry.lastDenial, entry.until = now, now.Add(c.delays[entry.streak-1])
	default:
		return // A canceled or failed non-edge handshake only releases its own probe.
	}
	c.nextID++
	entry.generation = c.nextID
	index := siwcEdgeWSIndex{entry: entry}
	if entry.streak == 0 {
		index.recoveredGeneration, index.expires = entry.generation, now.Add(c.staleAfter)
	}
	c.entries.Store(key, index)
	c.hasEntries.Store(true)
}

func (c *siwcEdgeWSCooldown) expireLocked(now time.Time) {
	for el := c.order.Front(); el != nil; el = c.order.Front() {
		entry := el.Value.(*siwcEdgeWSCooldownEntry)
		if now.Sub(entry.lastActive) < c.staleAfter {
			break
		}
		c.removeLocked(entry)
	}
}

func (c *siwcEdgeWSCooldown) removeLocked(entry *siwcEdgeWSCooldownEntry) {
	c.entries.Delete(entry.key)
	c.order.Remove(entry.element)
	c.size--
	if c.size == 0 {
		c.hasEntries.Store(false)
	}
}
