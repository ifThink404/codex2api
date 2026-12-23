package requestprep

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"log"
	"math"
	"math/bits"
	"sync"
	"time"
)

// Fixed-size five-minute distributions. Millisecond values through 255 are
// exact. Higher values have at most 1/128 relative bucket width.
const bucketCount = 256 + 24*128

type histogram struct {
	count   uint64
	buckets [bucketCount]uint32
}

func bucket(ms int64) int {
	if ms < 0 {
		return 0
	}
	if ms < 256 {
		return int(ms)
	}
	if ms >= 1<<32 {
		return bucketCount - 1
	}
	exp := bits.Len64(uint64(ms)) - 1
	return 256 + (exp-8)*128 + int(ms>>(exp-7)) - 128
}
func bounds(i int) [2]int64 {
	if i < 256 {
		return [2]int64{int64(i), int64(i)}
	}
	n := i - 256
	width := int64(1) << (1 + n/128)
	lo := int64(128+n%128) * width
	if i == bucketCount-1 {
		return [2]int64{lo, math.MaxInt64}
	}
	return [2]int64{lo, lo + width - 1}
}
func (h *histogram) add(ms int64) {
	h.count++
	h.buckets[bucket(ms)]++
}

type distribution struct {
	N   uint64   `json:"n"`
	P95 [2]int64 `json:"p95_ms"`
	P99 [2]int64 `json:"p99_ms"`
	// Optional index delta/count pairs, encoded as unsigned varints. They let
	// the release monitor combine small windows without averaging percentiles.
	Bins []byte `json:"bins,omitempty"`
}

func (h *histogram) summary() distribution {
	s := distribution{N: h.count}
	if h.count == 0 {
		return s
	}
	p95, p99 := (h.count*95+99)/100, (h.count*99+99)/100
	var total uint64
	for i, n := range h.buckets {
		before := total
		total += uint64(n)
		if before < p95 && total >= p95 {
			s.P95 = bounds(i)
		}
		if total >= p99 {
			s.P99 = bounds(i)
			break
		}
	}
	return s
}

type totals struct {
	Formal     uint64 `json:"formal"`
	OK         uint64 `json:"ok"`
	Status429  uint64 `json:"status_429"`
	Status499  uint64 `json:"status_499"`
	Status598  uint64 `json:"status_598"`
	BodyBytes  uint64 `json:"ingress_bytes"`
	FrameBytes uint64 `json:"ws_frame_bytes"`
	// Same inclusive KiB bands as the baseline. HTTP and WS observations
	// each contribute once, using the byte length already known to the caller.
	InputSizes [6]uint64 `json:"input_size_buckets"`
}
type arm struct {
	totals
	prepare, frame, ttft histogram
}
type armReport struct {
	totals
	Preparation      distribution `json:"prepare"`
	FramePreparation distribution `json:"ws_prepare"`
	FirstToken       distribution `json:"first_token"`
}

func (a *arm) report() armReport {
	return armReport{totals: a.totals, Preparation: a.prepare.summary(), FramePreparation: a.frame.summary(), FirstToken: a.ttft.summary()}
}

func (h *histogram) compact() []byte {
	if h.count == 0 {
		return nil
	}
	var data []byte
	last := 0
	for i, n := range h.buckets {
		if n != 0 {
			data = binary.AppendUvarint(data, uint64(i-last))
			data = binary.AppendUvarint(data, uint64(n))
			last = i
		}
	}
	return data
}

// Only emitted by the optional rollout reporter, once per closed window.
func (a *arm) comparableReport() armReport {
	r := a.report()
	r.Preparation.Bins = a.prepare.compact()
	r.FramePreparation.Bins = a.frame.compact()
	r.FirstToken.Bins = a.ttft.compact()
	return r
}

type interval struct {
	start int64
	stage int
	mixed bool
	arms  [3]arm
}
type intervalReport struct {
	Start      int64     `json:"start"`
	End        int64     `json:"end"`
	Stage      int       `json:"percent"`
	Mixed      bool      `json:"mixed_stages"`
	Control    armReport `json:"control"`
	Candidate  armReport `json:"candidate"`
	Unresolved armReport `json:"unresolved"`
}
type measurements struct {
	mu    sync.Mutex
	slots [3]*interval
}

// Caller holds measurements.mu. At most three windows contain data. No request,
// session ID, credential, usage amount, body or free-form label is retained here.
func (m *measurements) active(now int64, d decision) *arm {
	start := now / 300 * 300
	loc := (start / 300) % 3
	s := m.slots[loc]
	if s == nil || s.start != start {
		s = &interval{start: start, stage: d.percent}
		m.slots[loc] = s
	}
	if s.stage != d.percent {
		s.mixed = true
	}
	// At partial rollout, requests without a stable identity always take the
	// old path. Including them in the randomized control skews its workload.
	if !d.known {
		return &s.arms[2]
	}
	if d.optimized {
		return &s.arms[1]
	}
	return &s.arms[0]
}
func selection(ctx context.Context, c *controller) decision {
	if ctx != nil {
		if d, ok := ctx.Value(contextKey{}).(decision); ok {
			return d
		}
	}
	return choose(int(c.percent.Load()), "")
}
func ObservePreparation(ctx context.Context, ms int64, bodyBytes int) {
	observePreparation(ctx, ms, bodyBytes, false)
}

func ObserveFramePreparation(ctx context.Context, ms int64, bodyBytes int) {
	observePreparation(ctx, ms, bodyBytes, true)
}

func observePreparation(ctx context.Context, ms int64, bodyBytes int, frame bool) {
	c := current.Load()
	if c == nil || ms < 0 || bodyBytes < 0 {
		return
	}
	d := selection(ctx, c)
	kib, sizeBand := bodyBytes/1024, 0
	for _, upper := range [...]int{64, 1024, 4096, 8192, 16384} {
		if kib <= upper {
			break
		}
		sizeBand++
	}
	c.stats.mu.Lock()
	a := c.stats.active(time.Now().Unix(), d)
	a.InputSizes[sizeBand]++
	if frame {
		a.FrameBytes += uint64(bodyBytes)
		a.frame.add(ms)
	} else {
		a.BodyBytes += uint64(bodyBytes)
		a.prepare.add(ms)
	}
	c.stats.mu.Unlock()
}

// ObserveTerminal is called once for the same formal terminal recorded by the ledger.
func ObserveTerminal(ctx context.Context, status int, firstTokenMS int64) {
	c := current.Load()
	if c == nil {
		return
	}
	d := selection(ctx, c)
	c.stats.mu.Lock()
	a := c.stats.active(time.Now().Unix(), d)
	a.Formal++
	if status >= 200 && status < 300 {
		a.OK++
		if firstTokenMS > 0 {
			a.ttft.add(firstTokenMS)
		}
	}
	switch status {
	case 429:
		a.Status429++
	case 499:
		a.Status499++
	case 598:
		a.Status598++
	}
	c.stats.mu.Unlock()
}
func (m *measurements) finished(now int64) []*interval {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ready []*interval
	for i, w := range m.slots {
		if w != nil && w.start+300 <= now {
			ready = append(ready, w)
			m.slots[i] = nil
		}
	}
	return ready
}
func (m *measurements) publish(now time.Time) {
	for _, w := range m.finished(now.Unix()) {
		report := intervalReport{
			Start: w.start, End: w.start + 300, Stage: w.stage, Mixed: w.mixed,
			Control: w.arms[0].comparableReport(), Candidate: w.arms[1].comparableReport(), Unresolved: w.arms[2].report(),
		}
		b, err := json.Marshal(report)
		if err == nil {
			log.Printf("[request preparation window] %s", b)
		}
	}
}
