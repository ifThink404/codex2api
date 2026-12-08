package auth

import (
	"context"
	"log"
	"strings"
	"time"
)

func (s *Store) autoAssignCodexProxies(ctx context.Context, candidates []string, ids []int64) (map[int64]string, error) {
	if s.db == nil || !s.GetProxyPoolEnabled() {
		return nil, nil
	}
	assigned, err := s.db.AssignUnboundCodexProxies(ctx, candidates, ids)
	if err != nil {
		return nil, err
	}
	for id, url := range assigned {
		s.ApplyAccountProxyURL(id, url)
	}
	if len(assigned) > 0 {
		log.Printf("[proxy-pool] 已固定分配 %d 个账号代理", len(assigned))
	}
	return assigned, nil
}

func (s *Store) assignNewAccountProxies(accounts []*Account) {
	if err := s.ReloadLocalProxyPool(); err != nil {
		log.Printf("[local-proxy-pool] reload failed: %v", err)
	}
	for _, a := range accounts {
		s.hydrateLocalProxyRoute(a)
	}
	if s.db == nil || !s.GetProxyPoolEnabled() {
		return
	}
	ids := make([]int64, 0, len(accounts))
	for _, a := range accounts {
		if a != nil && a.DBID > 0 {
			ids = append(ids, a.DBID)
		}
	}
	if len(ids) == 0 {
		return
	}
	s.proxyPoolReloadMu.Lock()
	defer s.proxyPoolReloadMu.Unlock()
	s.mu.RLock()
	candidates := append([]string(nil), s.proxyPool...)
	s.mu.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.autoAssignCodexProxies(ctx, candidates, ids)
	if err != nil {
		log.Printf("[proxy-pool] 新账号代理分配失败: %v", err)
		return
	}
	// A pool reload can bind the durable row before this older Account snapshot
	// is published. Hydrate existing pins as well as freshly assigned ones.
	assigned, err := s.db.AccountProxyBindings(ctx, ids)
	if err != nil {
		log.Printf("[proxy-pool] 读取固定代理失败: %v", err)
		return
	}
	for _, a := range accounts {
		if a != nil {
			if u, ok := assigned[a.DBID]; ok && u != "" {
				previous := strings.TrimSpace(a.GetProxyURL())
				replaceFailed := s.managedProxyUnavailable(previous)
				a.mu.Lock()
				// A reload may have already persisted the failed pin's replacement.
				// Keep a concurrent explicit edit, but hydrate this older snapshot.
				if current := strings.TrimSpace(a.ProxyURL); current == "" || (current == previous && replaceFailed) {
					a.ProxyURL = u
				}
				a.mu.Unlock()
			}
		}
	}
}

func requiresPersistedCodexProxy(a *Account) bool {
	if a == nil {
		return false
	}
	// Caller holds a.mu. Native maintenance and all SIWC agents share this pin.
	kind := strings.ToLower(strings.TrimSpace(a.UpstreamType))
	return a.DBID > 0 && (kind == "" || kind == "codex" || kind == UpstreamSIWC) && a.APIKey == "" && a.CodexAuthMode != CodexAuthModeAgentIdentity
}
