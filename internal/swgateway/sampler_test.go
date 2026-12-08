package swgateway

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var sampleTime = time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
var firstKey = Key{101, "reg-a"}

func cookie(claims string) string {
	return "__oailb=eyJhbGciOiJFUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".c2ln; Path=/; Secure"
}

func gatewayCookie(id int) string {
	return cookie(fmt.Sprintf(`{"host":"chat.gateway.unified-%d.api.openai.com"}`, id))
}

func TestCookieStrictHostAndDeletion(t *testing.T) {
	for _, test := range []struct {
		line, host     string
		number         int
		deleted, valid bool
	}{
		{cookie(`{"host":"Chat.Gateway.Unified-007.API.OpenAI.Com."}`), "chat.gateway.unified-007.api.openai.com", 7, false, true},
		{cookie(`{"nested":{"host":"chat.gateway.unified-1.api.openai.com"}}`), "", 0, false, false},
		{cookie(`{"host":"chat.gateway.unified-19.api.openai.com.evil"}`), "", 0, false, false},
		{cookie(`{"host":"https://chat.gateway.unified-19.api.openai.com"}`), "", 0, false, false},
		{cookie(`{"host":"chat.gateway.unified-1e3.api.openai.com"}`), "", 0, false, false},
		{cookie(`{"host":"chat.gateway.unified-2147483648.api.openai.com"}`), "", 0, false, false},
		{cookie(`{"host":"other","host":"chat.gateway.unified-1.api.openai.com"}`), "", 0, false, false},
		{cookie(`{"host":"chat.gateway.unified-19.api.openai.com","exp":1}`), "", 0, true, true},
		{"__oailb=; Max-Age=0", "", 0, true, true},
		{gatewayCookie(1) + "; Expires=Wed, 01 Jan 2020 12:00:00 GMT; Max-Age=120", "chat.gateway.unified-1.api.openai.com", 1, false, true},
		{"__oailb=; Expires=Wed, 01 Jan 2020 12:00:00 GMT", "", 0, true, true},
		{strings.Replace(gatewayCookie(1), ".c2ln;", ".!x;", 1), "", 0, false, false},
		{"__oailb=" + strings.Repeat("a", maxCookieBytes), "", 0, false, false},
	} {
		c, ok := latestCookie([]string{"unrelated=foo", test.line})
		if !ok {
			t.Fatal("named cookie not noticed")
		}
		c.received, c.transport = sampleTime, "http"
		obs, ok := c.parse(firstKey)
		if ok != test.valid || ok && (obs.Host != test.host || obs.ServerNumber != test.number || obs.Deleted != test.deleted || obs.Key != firstKey || !obs.ObservedAt.Equal(sampleTime)) {
			t.Errorf("got %+v valid=%v want host=%q valid=%v", obs, ok, test.host, test.valid)
		}
	}
	if _, found := latestCookie([]string{"session=" + gatewayCookie(1)}); found {
		t.Fatal("read an unrelated cookie")
	}
}

func TestLatestAtDeadlineNoLaterRequest(t *testing.T) {
	s := New()
	var rows []Observation
	write := func(_ context.Context, b []Observation) error { rows = append(rows, b...); return nil }
	s.Observe(firstKey, "http", []string{gatewayCookie(1)}, sampleTime)
	s.cycle(t.Context(), sampleTime, write)
	s.Observe(firstKey, "http", []string{gatewayCookie(2)}, sampleTime.Add(time.Minute))
	when := sampleTime.Add(2 * time.Minute)
	s.Observe(firstKey, "websocket", []string{gatewayCookie(8), gatewayCookie(3)}, when)
	s.Observe(firstKey, "http", []string{"other=x"}, when.Add(time.Minute))
	s.Observe(firstKey, "http", []string{gatewayCookie(4)}, when.Add(-time.Second))
	s.cycle(t.Context(), sampleTime.Add(9*time.Minute), write)
	if len(rows) != 1 || rows[0].ServerNumber != 1 {
		t.Fatal(rows)
	}
	s.cycle(t.Context(), sampleTime.Add(10*time.Minute), write)
	if len(rows) != 2 || rows[1].ServerNumber != 3 || rows[1].Transport != "websocket" || !rows[1].ObservedAt.Equal(when) {
		t.Fatal(rows)
	}
	if s.pendingBytes != 0 || s.slots[firstKey].pending != nil {
		t.Fatal("retained raw data after parse")
	}
	s.Observe(firstKey, "http", []string{"__oailb=; Max-Age=0"}, sampleTime.Add(11*time.Minute))
	s.cycle(t.Context(), sampleTime.Add(20*time.Minute), write)
	if len(rows) != 3 || !rows[2].Deleted {
		t.Fatal(rows)
	}
	s.cycle(t.Context(), sampleTime.Add(30*time.Minute), write)
	if len(s.slots) != 0 {
		t.Fatal("idle keys not reclaimed")
	}
}

func TestRetrySanitizedBatchesAndIsolation(t *testing.T) {
	s := New()
	for i := 0; i < 2*publishBatchSize+3; i++ {
		s.Observe(Key{int64(i%3 + 1), fmt.Sprint("reg-", i)}, "http", []string{gatewayCookie(i)}, sampleTime)
	}
	s.cycle(t.Context(), sampleTime, func(context.Context, []Observation) error { return errors.New("offline") })
	if s.pendingBytes != 0 {
		t.Fatal("failed writer held raw tokens")
	}
	got := make(map[Key]int)
	s.cycle(t.Context(), sampleTime.Add(tickInterval), func(_ context.Context, b []Observation) error {
		if len(b) > publishBatchSize {
			t.Fatal("oversize batch")
		}
		for _, x := range b {
			got[x.Key] = x.ServerNumber
		}
		return nil
	})
	for i := 0; i < 2*publishBatchSize+3; i++ {
		key := Key{int64(i%3 + 1), fmt.Sprint("reg-", i)}
		if v, ok := got[key]; !ok || v != i {
			t.Fatal(key, v, ok)
		}
	}
}

func TestConcurrentLatestAndBounds(t *testing.T) {
	s := New()
	line := cookie(`{"host":"chat.gateway.unified-1.api.openai.com","extra":"` + strings.Repeat("x", 5000) + `"}`)
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 1800 {
				s.Observe(Key{int64(g + 1), fmt.Sprint(i)}, "http", []string{line}, sampleTime)
				s.Observe(firstKey, "http", []string{gatewayCookie(i)}, sampleTime.Add(time.Duration(i)*time.Second))
			}
		}(g)
	}
	s.cycle(t.Context(), sampleTime, func(context.Context, []Observation) error { return nil })
	wg.Wait()
	if s.pendingBytes > maxPendingBytes || len(s.slots) > maxKeys {
		t.Fatal(s.pendingBytes, len(s.slots))
	}
}

func BenchmarkGatewayObservation(b *testing.B) {
	lines := []string{"another=value; Path=/", gatewayCookie(123) + "; Max-Age=1800"}
	b.Run("no-route-cookie", func(b *testing.B) {
		s := New()
		others := lines[:1]
		b.ReportAllocs()
		for b.Loop() {
			s.Observe(firstKey, "http", others, sampleTime)
		}
	})
	b.Run("repeated-route-cookie", func(b *testing.B) {
		s := New()
		s.Observe(firstKey, "http", lines, sampleTime)
		b.ReportAllocs()
		for b.Loop() {
			s.Observe(firstKey, "http", lines, sampleTime)
		}
	})
	b.Run("parallel-registrations", func(b *testing.B) {
		s := New()
		const registrations = 512
		var keys [registrations]Key
		for i := range keys {
			keys[i] = Key{1, fmt.Sprint(i)}
			s.Observe(keys[i], "websocket", lines, sampleTime)
		}
		var worker atomic.Uint64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			i := int(worker.Add(1) * 37)
			for pb.Next() {
				i = (i + 1) % registrations
				s.Observe(keys[i], "websocket", lines, sampleTime)
			}
		})
	})
	b.Run("decode-due-sample", func(b *testing.B) {
		c, _ := latestCookie(lines)
		c.received, c.transport = sampleTime, "http"
		b.ReportAllocs()
		for b.Loop() {
			if _, ok := c.parse(firstKey); !ok {
				b.Fatal("invalid fixture")
			}
		}
	})
}

func TestPublisherDeadline(t *testing.T) {
	s := New()
	s.Observe(firstKey, "http", []string{gatewayCookie(1)}, sampleTime)
	called := false
	s.cycle(t.Context(), sampleTime, func(ctx context.Context, _ []Observation) error {
		called = true
		end, ok := ctx.Deadline()
		if remaining := time.Until(end); !ok || remaining <= 0 || remaining > publishTimeout {
			t.Fatal("publish timeout was not bounded", remaining)
		}
		return nil
	})
	if !called {
		t.Fatal("sample not published")
	}
}
