package requestprep

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestSessionBucketsRemainNestedAcrossRolloutStages(t *testing.T) {
	stages := []int{0, 1, 5, 25, 50, 100}
	hits := make([]int, len(stages))
	for i := range 20000 {
		id := "session-" + strconv.Itoa(i)
		selected := false
		for j, p := range stages {
			d := choose(p, id)
			if !d.known || selected && !d.optimized {
				t.Fatalf("unstable at stage %d", p)
			}
			selected = d.optimized
			if selected {
				hits[j]++
			}
		}
	}
	for j, n := range hits {
		want := stages[j] * 200
		if n < want-160 || n > want+160 {
			t.Fatalf("unexpected bucket distribution %v", hits)
		}
	}
}

func TestDecisionStaysWithRequestThroughRetriesAndPrivateFrames(t *testing.T) {
	c := new(controller)
	old := current.Swap(c)
	t.Cleanup(func() { current.Store(old) })
	c.percent.Store(25)
	r := httptest.NewRequest("POST", "/v1/responses", nil)
	r.Header.Set("Session-Id", "session-root")
	r.Header.Set("X-Client-Request-Id", "unrelated")
	headers := r.Header.Clone()
	bound := Bind(r)
	wanted := choose(25, "session-root").optimized
	if Optimized(bound.Context()) != wanted || !reflect.DeepEqual(r.Header, headers) || !reflect.DeepEqual(bound.Header, headers) {
		t.Fatal("request headers or assignment changed")
	}
	bound = ResolveRequest(bound, "session-root")
	c.percent.Store(100)
	retry := Resolve(bound.Context(), "different-account-or-exit")
	if Optimized(retry) != wanted {
		t.Fatal("retry changed cohort")
	}
	// A genuine new frame obtains the current stage. Each previously accepted request keeps its own selection.
	if !Optimized(Bind(bound).Context()) {
		t.Fatal("new frame missed the new stage")
	}
	c.percent.Store(1)
	ambiguous := httptest.NewRequest("POST", "/v1/responses", nil)
	ambiguous.Header.Add("Session-Id", "a")
	ambiguous.Header.Add("Session_id", "b")
	in := Bind(ambiguous)
	if Optimized(in.Context()) {
		t.Fatal("ambiguous identity used speculative path")
	}
	c.percent.Store(100)
	for i := range 3000 {
		key := "body-" + strconv.Itoa(i)
		if got := Optimized(Resolve(in.Context(), key)); got != choose(1, key).optimized {
			t.Fatalf("body-only request lost its ingress stage")
		}
	}
	c.percent.Store(0)
	direct := Resolve(context.Background(), "direct-root")
	c.percent.Store(100)
	if Optimized(direct) {
		t.Fatal("direct caller lost its stage")
	}
}

func TestSignedRequestsAndGraphLeavesUseVerifiedRoot(t *testing.T) {
	c := new(controller)
	c.percent.Store(50)
	previous := current.Swap(c)
	t.Cleanup(func() { current.Store(previous) })
	var optimized, control string
	for i := 0; optimized == "" || control == ""; i++ {
		id := "root-" + strconv.Itoa(i)
		if choose(50, id).optimized {
			optimized = id
		} else {
			control = id
		}
	}
	for _, carrier := range []string{"X-NewAPI-Signature", "X-Codex-Turn-Metadata", "Thread-Id", ""} {
		r := httptest.NewRequest("POST", "/v1/responses", nil)
		r.Header.Set("Session-Id", optimized)
		if carrier != "" {
			r.Header.Set(carrier, "placeholder")
		}
		bound := Bind(r)
		if carrier != "" && Optimized(bound.Context()) {
			t.Fatalf("used unresolved %s leaf", carrier)
		}
		resolved := ResolveRequest(bound, control)
		if Optimized(resolved.Context()) || Optimized(Resolve(resolved.Context(), optimized)) {
			t.Fatal("credential switch or header shadowed the verified root")
		}
	}
}

func TestOperatorPercentageBounds(t *testing.T) {
	p := filepath.Join(t.TempDir(), "percentage")
	for _, v := range []string{"0", "1\n", "25\r\n", "100"} {
		if err := os.WriteFile(p, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPercent(p); err != nil {
			t.Fatalf("%q: %v", v, err)
		}
	}
	for _, v := range []string{"", "101", "-1", "-0", "1.5", "+1", "0\n0123456789", "\x001"} {
		if err := os.WriteFile(p, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPercent(p); err == nil {
			t.Fatalf("accepted %q", v)
		}
	}
}

func TestLiveStageChangeKeepsActiveRequestAndFrame(t *testing.T) {
	previous := current.Load()
	t.Cleanup(func() { current.Store(previous) })
	p := filepath.Join(t.TempDir(), "percentage")
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(p+".new", []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(p+".new", p); err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest("POST", "/v1/responses", nil)
	request.Header.Set("Session-Id", "active-root")
	waitForNew := func(want bool) {
		t.Helper()
		end := time.Now().Add(9 * time.Second)
		for {
			if Optimized(Bind(request).Context()) == want {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("new request did not pick up stage (want %t)", want)
			}
			time.Sleep(35 * time.Millisecond)
		}
	}
	Start(t.Context(), p) // A missing file starts in the control cohort.
	controlHTTP, controlFrame := Bind(request), BindFrame(request)
	if Optimized(controlHTTP.Context()) || Optimized(controlFrame.Context()) {
		t.Fatal("invalid initial stage was enabled")
	}
	write("100")
	waitForNew(true)
	activeHTTP, activeFrame := Bind(request), BindFrame(request)
	write("invalid")
	time.Sleep(5300 * time.Millisecond)
	if !Optimized(Bind(request).Context()) {
		t.Fatal("bad update lost the last valid stage")
	}
	write("0")
	waitForNew(false)
	if Optimized(controlHTTP.Context()) || Optimized(ResolveRequest(controlFrame, "frame-root").Context()) ||
		!Optimized(activeHTTP.Context()) || !Optimized(ResolveRequest(activeFrame, "frame-root").Context()) {
		t.Fatal("an active request or frame changed cohort during a stage change")
	}
}

func BenchmarkSessionCohortConfigured(b *testing.B) {
	for _, p := range []int{0, 1, 25, 100} {
		b.Run(strconv.Itoa(p), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = choose(p, "042bd94c-117f-4091-8f8c-ce877edd2af3")
			}
		})
	}
}
