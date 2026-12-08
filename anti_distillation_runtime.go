package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
)

// Keep the persistence workers alive through HTTP and WebSocket drain.
type detectorRuntime struct {
	recovery *proxy.AntiDistillationRecovery
	ranking  bool
	cancel   context.CancelFunc
	done     chan struct{}
	control  *detectorControl
}

func startDetectorRuntime(db *database.DB) (*detectorRuntime, error) {
	if err := proxy.SetAntiDistillationEvidenceMode(os.Getenv("CODEX_ANTIDISTILL_EVIDENCE")); err != nil {
		return nil, err
	}
	namespace := proxy.AntiDistillationNamespace()
	recovery := proxy.NewAntiDistillationRecovery(db, namespace)
	if err := recovery.SetMode(os.Getenv("CODEX_ANTIDISTILL_RECOVERY")); err != nil {
		return nil, err
	}
	ranking := strings.ToLower(strings.TrimSpace(os.Getenv("CODEX_ANTIDISTILL_RANKING")))
	if ranking != "" && ranking != "on" && ranking != "off" {
		return nil, fmt.Errorf("invalid CODEX_ANTIDISTILL_RANKING %q", ranking)
	}

	startup, cancelStartup := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelStartup()
	r := &detectorRuntime{recovery: recovery, ranking: ranking != "off", done: make(chan struct{})}
	if r.ranking {
		if err := proxy.StartAntiDistillationRanking(startup, db, namespace); err != nil {
			return nil, fmt.Errorf("start anti-distillation ranking: %w", err)
		}
	}
	dir := strings.TrimSpace(os.Getenv("CODEX_ANTIDISTILL_CONTROL_DIR"))
	if err := recovery.Startup(startup, dir != ""); err != nil {
		// A damaged snapshot or interrupted handoff must not stop inference.
		// The managed deployer checks the phase before sending this node traffic.
		log.Printf("反蒸馏恢复暂不可用 (%s)", recovery.Status().LastError)
	}
	if dir != "" {
		control, err := startDetectorControl(dir, recovery)
		if err != nil {
			_ = proxy.CloseAntiDistillationRanking(startup)
			return nil, fmt.Errorf("start local handoff control: %w", err)
		}
		r.control = control
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() {
		defer close(r.done)
		recovery.Run(ctx, 5*time.Second)
	}()
	return r, nil
}

func (r *detectorRuntime) stop(ctx context.Context, drained bool) error {
	if r.control != nil {
		r.control.close()
	}
	r.cancel()
	select {
	case <-r.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	var checkpointErr error
	switch r.recovery.Status().Phase {
	case "active", "handoff":
		if drained {
			checkpointErr = r.recovery.Seal(ctx)
		} else {
			checkpointErr = r.recovery.Flush(ctx)
		}
	case "prepared":
		checkpointErr = r.recovery.Flush(ctx)
	}
	return errors.Join(checkpointErr, proxy.CloseAntiDistillationRanking(ctx))
}
