package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/codex2api/proxy"
	"github.com/codex2api/security/antidistill"
)

type detectorControl struct {
	server   *http.Server
	listener net.Listener
}

// The local control interface is only created in an explicitly configured,
// private directory. These handoff operations are never routed by public HTTP.
func startDetectorControl(dir string, r *proxy.AntiDistillationRecovery) (*detectorControl, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("control directory must be absolute")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("handoff requires a private directory")
	}
	path := filepath.Join(dir, "control.sock")
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("control socket path is occupied")
		}
		connection, dialErr := net.DialTimeout("unix", path, time.Second)
		if dialErr == nil {
			_ = connection.Close()
			return nil, errors.New("another controller is listening in this directory")
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return nil, dialErr
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = l.Close()
		return nil, err
	}
	handler := http.NewServeMux()
	handler.HandleFunc("GET /status", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Status())
	})
	for name, op := range map[string]func(context.Context) error{
		"begin": r.BeginHandoff, "prepare": r.Prepare, "promote": r.Promote,
		"cancel": r.CancelHandoff, "abandon": r.AbandonHandoff,
	} {
		handler.HandleFunc("POST /"+name, func(w http.ResponseWriter, req *http.Request) {
			ctx, cancel := context.WithTimeout(req.Context(), 25*time.Second)
			defer cancel()
			if err := op(ctx); err != nil {
				http.Error(w, "handoff was not applied", http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}
	handler.HandleFunc("POST /import-legacy", func(w http.ResponseWriter, req *http.Request) {
		var b legacySourceRanking
		body := http.MaxBytesReader(w, req.Body, 128<<10)
		if err := decodeControlJSON(body, &b); err != nil || b.Actors == nil || len(b.Actors) > 20 {
			http.Error(w, "invalid legacy snapshot", http.StatusBadRequest)
			return
		}
		if err := proxy.ImportLegacyAntiDistillationRanking(req.Context(), b.Source, b.CapturedAt, b.Actors); err != nil {
			http.Error(w, "legacy snapshot was not imported", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	s := &http.Server{Handler: handler, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096}
	go func() { _ = s.Serve(l) }()
	return &detectorControl{s, l}, nil
}

func (c *detectorControl) close() {
	_ = c.server.Close()
	_ = c.listener.Close()
}

type legacySourceRanking struct {
	Source     string                     `json:"source"`
	CapturedAt time.Time                  `json:"captured_at"`
	Actors     []antidistill.ActorSummary `json:"top_flagged_actors"`
}

func decodeControlJSON(r io.Reader, v any) error {
	d := json.NewDecoder(r)
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(json.RawMessage)) != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func runDetectorControl(args []string, stdin io.Reader, stdout io.Writer) error {
	dir := os.Getenv("CODEX_ANTIDISTILL_CONTROL_DIR")
	if !filepath.IsAbs(dir) || len(args) == 0 {
		return errors.New("local handoff control unavailable or missing command")
	}
	method := http.MethodPost
	var body io.Reader
	switch args[0] {
	case "status":
		method = http.MethodGet
	case "begin", "prepare", "promote", "cancel", "abandon":
	case "import-legacy":
		if len(args) < 2 || len(args) > 3 || strings.TrimSpace(args[1]) == "" || len(args[1]) > 128 {
			return errors.New("import-legacy needs the source image and optional RFC3339 capture time")
		}
		// Discard other settings and diagnostics before forwarding the old
		// server's stats; its full response must never reach the persistent store.
		b := legacySourceRanking{}
		limited := &io.LimitedReader{R: stdin, N: 8 << 20}
		if err := decodeControlJSON(limited, &b); err != nil || limited.N == 0 || b.Actors == nil || len(b.Actors) > 20 {
			return errors.New("invalid or oversized legacy stats JSON")
		}
		b.Source = args[1]
		if len(args) == 3 {
			at, err := time.Parse(time.RFC3339Nano, args[2])
			if err != nil {
				return errors.New("invalid legacy capture time")
			}
			b.CapturedAt = at
		} else if b.CapturedAt.IsZero() {
			b.CapturedAt = time.Now().UTC()
		}
		projected, err := json.Marshal(b)
		if err != nil {
			return errors.New("invalid legacy ranking")
		}
		body = bytes.NewReader(projected)
	default:
		return errors.New("unknown local handoff command")
	}
	if args[0] != "import-legacy" && len(args) != 1 {
		return errors.New("unexpected local handoff arguments")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "control.sock"))
	}, DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	req, err := http.NewRequest(method, "http://localhost/"+args[0], body)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("cannot reach local handoff control")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("handoff %s failed (HTTP %d)", args[0], res.StatusCode)
	}
	if args[0] == "status" {
		_, err = io.Copy(stdout, io.LimitReader(res.Body, 16<<10))
	}
	return err
}
