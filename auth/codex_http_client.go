package auth

import (
	"github.com/codex2api/internal/codextransport"
	"net/http"
	"strings"
	"time"
)

// Keep OAuth/SW API clients pooled and isolated from unrelated authentication
// adapters. The same cleanup loop closes their idle HTTP/1.1 and HTTP/2 sockets.
func codexAuthClientKey(proxyURL string) string {
	return codextransport.Profile + "|" + strings.TrimSpace(proxyURL)
}

func buildCodexHTTPClientChecked(proxyURL string) (*http.Client, error) {
	key := codexAuthClientKey(proxyURL)
	if value, ok := authClientPool.Load(key); ok {
		entry := value.(*authPoolEntry)
		entry.touch()
		return entry.client, nil
	}
	transport, err := codextransport.New(codextransport.Options{ProxyURL: proxyURL, MaxIdleConns: 20, MaxIdleConnsPerHost: 10, MaxConnsPerHost: 20})
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	entry := &authPoolEntry{client: client}
	entry.touch()
	if value, loaded := authClientPool.LoadOrStore(key, entry); loaded {
		transport.CloseIdleConnections()
		entry = value.(*authPoolEntry)
		entry.touch()
		return entry.client, nil
	}
	return client, nil
}
