package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestLocalHandoffControlOwnsPrivateSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "ad-ctl-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("CODEX_ANTIDISTILL_CONTROL_DIR", dir)
	r := proxy.NewAntiDistillationRecovery(nil, "test")
	require.NoError(t, r.SetMode("off"))
	controller, err := startDetectorControl(dir, r)
	require.NoError(t, err)
	t.Cleanup(controller.close)
	_, err = startDetectorControl(dir, r)
	require.Error(t, err)
	info, err := os.Stat(filepath.Join(dir, "control.sock"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	var status strings.Builder
	require.NoError(t, runDetectorControl([]string{"status"}, nil, &status))
	require.Contains(t, status.String(), `"phase":"off"`)
	require.NoError(t, runDetectorControl([]string{"begin"}, nil, io.Discard))
	require.Error(t, runDetectorControl([]string{"seal"}, nil, io.Discard))
	require.Error(t, runDetectorControl([]string{"import-legacy", "old"}, strings.NewReader(`{"top_flagged_actors":[]}{}`), io.Discard))
	require.NoError(t, r.Seal(context.Background()))
}
