package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// Opt-in loopback harness for an actual CLI. The local production handler,
// executor, projection, encryption and ingress restoration run unchanged;
// only the transport forwards ordinary synthetic requests to an authorized
// test gateway. Secrets are supplied in memory, never saved or printed.
func TestGatewayCompactionCLILiveServer(t *testing.T) {
	base, key, dir := os.Getenv("COMPACT_TEST_BASE"), os.Getenv("COMPACT_TEST_KEY"), os.Getenv("COMPACT_TEST_HARNESS_DIR")
	if base == "" || key == "" || dir == "" {
		t.Skip("explicit live test configuration not supplied")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: claudeBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		copy := r.Clone(r.Context())
		copy.Header = http.Header{"Authorization": {"Bearer " + key}, "Content-Type": {"application/json"}, "Accept": {"text/event-stream"}}
		return transport.RoundTrip(copy)
	})}
	var mu sync.Mutex
	var h *Handler
	var executor *siwcExecutor
	var db *database.DB
	open := func() {
		if executor != nil {
			executor.close()
		}
		if db != nil {
			require.NoError(t, db.Close())
		}
		var err error
		db, err = database.New("sqlite", filepath.Join(dir, "checkpoint.db"))
		require.NoError(t, err)
		// Idempotent initialization of the synthetic downstream principal.
		for i := 1; i <= 7; i++ {
			_, _ = db.InsertAPIKey(context.Background(), fmt.Sprintf("cli-test-%d", i), fmt.Sprintf("sk-loopback-fixture-%d", i))
		}
		var accountModels = []string{"gpt-6.1-sol", "gpt-6-astra"}
		var e *siwcExecutor
		candidate, e, a, _ := siwcTestHandler(t)
		h = candidate
		h.db = db
		e.compactionCodec = db
		a.Models = accountModels
		a.SIWCTransport = "http"
		e.endpoint = strings.TrimRight(base, "/") + "/v1/responses"
		e.client = func(string) (*http.Client, error) { return client, nil }
		executor = e
	}
	open()
	defer func() { executor.close(); db.Close() }()
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if c.GetHeader("Authorization") != "Bearer temporary-loopback-probe" {
			c.AbortWithStatus(401)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		c.Next()
	})
	router.POST("/v1/responses", func(c *gin.Context) { h.Responses(c) })
	router.GET("/v1/responses", func(c *gin.Context) { h.ResponsesWebSocket(c) })
	router.POST("/v1/responses/compact", func(c *gin.Context) { h.ResponsesCompact(c) })
	router.GET("/v1/models", func(c *gin.Context) {
		c.JSON(200, gin.H{"object": "list", "data": []gin.H{{"id": "gpt-6.1-sol", "object": "model"}}})
	})
	router.POST("/__probe/restart", func(c *gin.Context) {
		open()
		c.JSON(200, gin.H{"reopened_persistent_database": true, "new_executor": true})
	})
	server := httptest.NewServer(router)
	defer server.Close()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ready.txt"), []byte(server.URL), 0600))
	t.Log("loopback harness ready; all compaction uses the modified production code")
	deadline := time.NewTimer(15 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-deadline.C:
			t.Fatal("live harness deadline reached")
		case <-ticker.C:
			if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
				return
			}
		}
	}
}
