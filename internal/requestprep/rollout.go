// Package requestprep selects the request preparation implementation during a
// staged release. The choice is private to this request and never participates
// in authentication, account selection, cache ownership or upstream headers.
package requestprep

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type controller struct {
	percent atomic.Uint32
	stats   measurements
}

var current atomic.Pointer[controller]

func Configured() bool { return current.Load() != nil }

type contextKey struct{}

type decision struct {
	percent        int
	known          bool
	optimized      bool
	ingressSession string
}

// Start enables an operator-controlled rollout only when a local control file is configured.
// The normal installation uses the optimized implementation with no polling or hashing.
func Start(ctx context.Context, path string) {
	if path == "" {
		return
	}
	c := new(controller)
	readFailed := false
	reload := func() {
		n, err := readPercent(path)
		if err != nil {
			if !readFailed {
				log.Print("[request preparation] rollout percentage unavailable; retaining the last setting")
			}
			readFailed = true
			return
		}
		readFailed = false
		if previous := c.percent.Swap(uint32(n)); previous != uint32(n) {
			log.Printf("[request preparation] rollout changed to %d%%", n)
		}
	}
	reload()
	current.Store(c)
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				c.stats.publish(time.Now())
				return
			case <-tick.C:
				reload()
				c.stats.publish(time.Now())
			}
		}
	}()
}

func readPercent(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 7))
	if err != nil {
		return 0, err
	}
	if len(b) == 7 {
		return 0, errors.New("invalid rollout percentage")
	}
	s := strings.TrimSpace(string(b))
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 100 || strconv.Itoa(n) != s {
		return 0, errors.New("invalid rollout percentage")
	}
	return n, nil
}

func choose(percent int, session string) decision {
	d := decision{percent: percent}
	switch percent {
	case 0:
		d.known = true
	case 100:
		d.known, d.optimized = true, true
	default:
		session = strings.TrimSpace(session)
		if session != "" && len(session) <= 512 {
			sum := sha256.Sum256([]byte(session))
			d.known = true
			d.optimized = binary.BigEndian.Uint32(sum[:4])%100 < uint32(percent)
		}
	}
	return d
}

// Bind starts an HTTP request or a new WebSocket frame. An ambiguous or absent
// Session-Id uses legacy reads until the existing identity resolver finds a stable root.
func Bind(r *http.Request) *http.Request {
	c := current.Load()
	if c == nil || r == nil {
		return r
	}
	p := int(c.percent.Load())
	var session string
	if p > 0 && p < 100 && r.Header.Get("X-NewAPI-Signature") == "" && r.Header.Get("X-Codex-Turn-Metadata") == "" && r.Header.Get("Thread-Id") == "" && r.Header.Get("Thread_id") == "" {
		for _, key := range [...]string{"Session-Id", "Session_id"} {
			for _, value := range r.Header.Values(key) {
				value = strings.TrimSpace(value)
				if value == "" {
					continue
				}
				if len(value) > 512 || session != "" && session != value {
					return r.WithContext(context.WithValue(r.Context(), contextKey{}, choose(p, "")))
				}
				session = value
			}
		}
	}
	d := choose(p, session)
	// Only the account-independent ingress read uses the plain SDK hint. The
	// existing resolver below establishes the cohort for routing and retries.
	d.ingressSession = session
	return r.WithContext(context.WithValue(r.Context(), contextKey{}, d))
}

// BindFrame waits for a coherent frame-local root. Upgrade headers may belong
// to a different thread on the same WebSocket connection.
func BindFrame(r *http.Request) *http.Request {
	c := current.Load()
	if c == nil || r == nil {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), contextKey{}, choose(int(c.percent.Load()), "")))
}

func ResolveRequest(r *http.Request, stableSession string) *http.Request {
	if current.Load() == nil || r == nil || stableSession == "" {
		return r
	}
	if d, ok := r.Context().Value(contextKey{}).(decision); ok && d.known && d.ingressSession == "" {
		return r
	}
	stableSession = strings.TrimSpace(stableSession)
	if stableSession == "" || len(stableSession) > 512 {
		return r
	}
	return r.WithContext(Resolve(r.Context(), stableSession))
}

// Resolve can fill an absent input identity once, before account-dependent work.
// It keeps the threshold snapshotted at ingress if the operator changes stages mid-turn.
func Resolve(ctx context.Context, stableSession string) context.Context {
	c := current.Load()
	if c == nil || ctx == nil {
		return ctx
	}
	d, ok := ctx.Value(contextKey{}).(decision)
	if !ok {
		return context.WithValue(ctx, contextKey{}, choose(int(c.percent.Load()), stableSession))
	}
	if d.known && d.ingressSession == "" || stableSession == "" {
		return ctx
	}
	if d.ingressSession == stableSession {
		d.ingressSession = ""
		return context.WithValue(ctx, contextKey{}, d)
	}
	next := choose(d.percent, stableSession)
	if !next.known {
		return ctx
	}
	return context.WithValue(ctx, contextKey{}, next)
}

func Optimized(ctx context.Context) bool {
	c := current.Load()
	if c == nil {
		return true
	}
	if ctx != nil {
		if d, ok := ctx.Value(contextKey{}).(decision); ok {
			return d.optimized
		}
	}
	return c.percent.Load() == 100
}
