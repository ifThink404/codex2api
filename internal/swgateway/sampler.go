package swgateway

import (
	"context"
	"strings"
	"sync"
	"time"
)

const (
	sampleInterval   = 10 * time.Minute
	tickInterval     = 15 * time.Second
	maxKeys          = 8192
	maxPendingBytes  = 8 << 20
	publishBatchSize = 128
	publishTimeout   = 4 * time.Second
)

type slot struct {
	lastReceived, nextParse time.Time
	pending                 *candidate
	ready                   *Observation
}

type Sampler struct {
	mu           sync.Mutex
	slots        map[Key]*slot
	pendingBytes int
}

func New() *Sampler { return &Sampler{slots: make(map[Key]*slot)} }

// Observe runs only on incoming peer headers. It never decodes a JWT, waits for
// SQL, schedules a timer or inspects response bodies. No-cookie frames do not
// replace an earlier observation. A timestamp orders overlapping HTTP/WS reads.
func (s *Sampler) Observe(key Key, transport string, lines []string, received time.Time) {
	if key.AccountID <= 0 || key.RegistrationID == "" || len(key.RegistrationID) > 256 || received.IsZero() || (transport != "http" && transport != "websocket") {
		return
	}
	c, found := latestCookie(lines)
	if !found {
		return
	}
	c.received, c.transport = received, transport
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.slots[key]
	if entry == nil {
		if len(s.slots) >= maxKeys || s.pendingBytes+c.size() > maxPendingBytes {
			return
		}
		entry = new(slot)
		key.RegistrationID = strings.Clone(key.RegistrationID)
		s.slots[key] = entry
	} else if received.Before(entry.lastReceived) {
		return
	}
	entry.lastReceived = received
	old := entry.pending
	if old != nil {
		s.pendingBytes -= old.size()
		if c.payload == old.payload && c.maxAge == old.maxAge && c.expires == old.expires {
			old.received, old.transport = received, transport
			s.pendingBytes += old.size()
			return
		}
	}
	if s.pendingBytes+c.size() > maxPendingBytes {
		// Supersede the old sample without publishing it as the latest.
		entry.pending = nil
		return
	}
	entry.pending = &candidate{payload: strings.Clone(c.payload), maxAge: strings.Clone(c.maxAge), expires: strings.Clone(c.expires), received: received, transport: transport}
	s.pendingBytes += c.size()
}

// Run drives capture with a single process-local timer. Observations are ready
// even if there is no later model request, admin read or network probe.
func (s *Sampler) Run(ctx context.Context, publish func(context.Context, []Observation) error) {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.cycle(ctx, now, publish)
		}
	}
}

// Only the background loop calls cycle. Parsing, I/O and publishing run outside
// the request mutex. A failed batch retains sanitized results and is retried on
// the next tick, so a partially committed publisher must upsert by ObservedAt.
func (s *Sampler) cycle(ctx context.Context, now time.Time, publish func(context.Context, []Observation) error) {
	s.mu.Lock()
	var keys []Key
	for key, entry := range s.slots {
		if !entry.nextParse.After(now) {
			if entry.pending == nil && entry.ready == nil {
				delete(s.slots, key)
				continue
			}
			keys = append(keys, key)
		} else if entry.ready != nil {
			keys = append(keys, key)
		}
	}
	s.mu.Unlock()
	var results []Observation
	for _, key := range keys {
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		entry := s.slots[key]
		var raw *candidate
		if !entry.nextParse.After(now) && entry.pending != nil {
			raw, entry.pending = entry.pending, nil
			entry.nextParse = now.Add(sampleInterval)
			s.pendingBytes -= raw.size()
		}
		s.mu.Unlock()
		if raw != nil {
			if result, ok := raw.parse(key); ok {
				entry.ready = &result
			}
		}
		if entry.ready != nil {
			results = append(results, *entry.ready)
		}
	}
	// Detach all due raw payloads before any database call, including when
	// publishing fails. Only sanitized observations await retry.
	if len(results) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, tickInterval)
	defer cancel()
	for len(results) > 0 && ctx.Err() == nil {
		n := min(len(results), publishBatchSize)
		if !s.publish(ctx, results[:n], publish) {
			break
		}
		results = results[n:]
	}
}

func (s *Sampler) publish(ctx context.Context, batch []Observation, publish func(context.Context, []Observation) error) bool {
	writeCtx, cancel := context.WithTimeout(ctx, publishTimeout)
	defer cancel()
	if publish(writeCtx, batch) != nil {
		return false
	}
	s.mu.Lock()
	for _, value := range batch {
		s.slots[value.Key].ready = nil
	}
	s.mu.Unlock()
	return true
}
