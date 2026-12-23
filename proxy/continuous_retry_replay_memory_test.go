package proxy

import (
	"bytes"
	"github.com/codex2api/internal/perfmon"
	"testing"
)

func TestContinuousRetryReplayReleasesBackingMemoryAfterSpillAndClose(t *testing.T) {
	baseline := perfmon.RetryReplaySnapshot()
	r := newContinuousRetryReplayWithLimits(1<<20, 4<<20)
	defer r.Close()
	data := bytes.Repeat([]byte("x"), 1<<20)
	if _, err := r.Write(data); err != nil {
		t.Fatal(err)
	}
	if r.memory.Cap() < len(data) || perfmon.RetryReplaySnapshot().MemoryBytes < baseline.MemoryBytes+int64(len(data)) {
		t.Fatal("missing buffer accounting")
	}
	if _, err := r.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	if r.memory.Cap() != 0 || perfmon.RetryReplaySnapshot().MemoryBytes != baseline.MemoryBytes {
		t.Fatal("spilled buffer still retains heap")
	}
	var out bytes.Buffer
	if err := r.CommitTo(&out, nil); err != nil {
		t.Fatal(err)
	}
	if out.Len() != len(data)+4 || !bytes.Equal(out.Bytes()[:len(data)], data) {
		t.Fatal("spill corrupted replay")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if got := perfmon.RetryReplaySnapshot(); got != baseline {
		t.Fatalf("replay lease leaked: %+v != %+v", got, baseline)
	}
	r2 := newContinuousRetryReplayWithLimits(1<<20, 4<<20)
	r2.Write(data)
	r2.Close()
	if r2.memory.Cap() != 0 {
		t.Fatal("closed in-memory replay still holds backing array")
	}
}
