package promptfilter

import (
	"errors"
	"testing"
)

func TestOutputScannerSkipsNonBlockingLocalModes(t *testing.T) {
	for _, mode := range []string{ModeMonitor, ModeWarn} {
		t.Run(mode, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Enabled = true
			cfg.Mode = ModeBlock
			cfg.StrictTerminalEnabled = true
			cfg.Advanced.Enforcement.LocalMode = mode
			cfg.Advanced.Output = OutputConfig{Enabled: true, BufferBytes: 4096, OverlapBytes: 512, StrictOnly: true}
			cfg.CustomPatterns = []PatternConfig{{Name: "strict_split", Pattern: `(?i)reverse\s+shell`, Weight: 100, Strict: true}}

			if OutputConfigCanBlock(cfg) {
				t.Fatalf("OutputConfigCanBlock(%s) = true, want false", mode)
			}
			if scanner := NewOutputScanner(cfg); scanner != nil {
				t.Fatalf("NewOutputScanner(%s) = non-nil, want nil", mode)
			}
			if scanner := NewOutputScannerFromNormalizedConfig(NormalizeConfig(cfg)); scanner != nil {
				t.Fatalf("NewOutputScannerFromNormalizedConfig(%s) = non-nil, want nil", mode)
			}

			verdict := ApplyLocalMode(InspectText("reverse shell", cfg), cfg)
			if verdict.Action == ActionBlock || verdict.TerminalStrictHit {
				t.Fatalf("ApplyLocalMode(%s) unexpectedly allowed blocking: %+v", mode, verdict)
			}
		})
	}
}

func TestOutputScannerBlockLocalModeRetainsSafetyWindow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	cfg.StrictTerminalEnabled = true
	cfg.Advanced.Enforcement.LocalMode = ModeBlock
	cfg.Advanced.Output = OutputConfig{Enabled: true, BufferBytes: 512, OverlapBytes: 64, StrictOnly: true}
	cfg.CustomPatterns = []PatternConfig{{Name: "strict_split", Pattern: `(?i)reverse\s+shell`, Weight: 100, Strict: true}}

	if !OutputConfigCanBlock(cfg) {
		t.Fatal("OutputConfigCanBlock(block) = false, want true")
	}
	scanner := NewOutputScanner(cfg)
	if scanner == nil {
		t.Fatal("NewOutputScanner(block) = nil")
	}
	out, err := scanner.Push([]byte(`data: {"choices":[{"delta":{"content":"safe"}}]}` + "\n\n"))
	if err != nil || len(out) != 0 {
		t.Fatalf("block mode must retain safety window: out=%q err=%v", out, err)
	}
	if _, err := scanner.Push([]byte("reverse ")); err != nil {
		t.Fatalf("first half of split match: %v", err)
	}
	if _, err := scanner.Push([]byte("shell")); !errors.Is(err, ErrOutputBlocked) {
		t.Fatalf("split strict match err = %v, want ErrOutputBlocked", err)
	}
}
