package database

import (
	"path/filepath"
	"strings"
	"testing"
)

func BenchmarkTurnStateCurrentRead(b *testing.B) {
	for _, current := range []bool{false, true} {
		b.Run(map[bool]string{false: "legacy", true: "rotated"}[current], func(b *testing.B) {
			db, err := New("sqlite", filepath.Join(b.TempDir(), "head.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()
			real := strings.Repeat("x", 780)
			record, err := db.IssueCodexTurnState(b.Context(), CodexTurnStateBinding{Scope: "benchmark", AccountID: 7}, real)
			if err != nil {
				b.Fatal(err)
			}
			if current {
				if _, _, err := db.AdvanceCodexTurnState(b.Context(), record, real); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				r, found, err := db.ReadCodexTurnState(b.Context(), record.Alias)
				if err != nil || !found || r.Real != real {
					b.Fatalf("read: found=%v err=%v", found, err)
				}
			}
		})
	}
}

func BenchmarkTurnStateCurrentAdvance(b *testing.B) {
	db, err := New("sqlite", filepath.Join(b.TempDir(), "head.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	values := [2]string{strings.Repeat("a", 780), strings.Repeat("b", 780)}
	record, err := db.IssueCodexTurnState(b.Context(), CodexTurnStateBinding{Scope: "benchmark", AccountID: 7}, values[0])
	if err != nil {
		b.Fatal(err)
	}
	var status string
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		i = 1 - i
		record, status, err = db.AdvanceCodexTurnState(b.Context(), record, values[i])
		if err != nil || status != "updated" {
			b.Fatalf("advance: %s %v", status, err)
		}
	}
}

func BenchmarkTurnStateCurrentVersion(b *testing.B) {
	db, err := New("sqlite", filepath.Join(b.TempDir(), "head.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	binding := CodexTurnStateBinding{Scope: "benchmark", AccountID: 7}
	record, err := db.IssueCodexTurnState(b.Context(), binding, "state")
	if err != nil {
		b.Fatal(err)
	}
	if _, _, err := db.AdvanceCodexTurnState(b.Context(), record, "state"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		version, err := db.ReadCodexTurnStateVersion(b.Context(), binding)
		if err != nil || version != 1 {
			b.Fatalf("version=%d err=%v", version, err)
		}
	}
}
