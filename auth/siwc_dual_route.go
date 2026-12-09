package auth

import (
	"errors"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/codex2api/security"
)

// SIWCSecondaryProxyEnv routes odd-indexed SIWC agents through a second egress
// while index 0 (the primary registration) and even-indexed agents keep the
// account's existing proxy/pool/direct behavior. The URL stays in process
// memory only and is never written to the database.
const SIWCSecondaryProxyEnv = "SIWC_SECONDARY_PROXY_URL"

type siwcSecondaryProxyConfig struct {
	url       string
	hostScope string
	label     string
	secrets   []string
}

var (
	siwcSecondaryProxy     atomic.Pointer[siwcSecondaryProxyConfig]
	siwcSecondaryProxyOnce sync.Once
)

func ensureSIWCSecondaryProxyLoaded() {
	siwcSecondaryProxyOnce.Do(func() {
		if err := setSIWCSecondaryProxyURL(os.Getenv(SIWCSecondaryProxyEnv)); err != nil {
			log.Printf("[SIWC] 第二路线代理配置无效，保持单路线: %s", security.SanitizeLog(err.Error()))
		}
	})
}

// ReloadSIWCSecondaryProxyFromEnv applies SIWC_SECONDARY_PROXY_URL in memory.
// An empty value disables dual-route routing.
func ReloadSIWCSecondaryProxyFromEnv() error {
	return SetSIWCSecondaryProxyURL(os.Getenv(SIWCSecondaryProxyEnv))
}

func SetSIWCSecondaryProxyURL(raw string) error {
	ensureSIWCSecondaryProxyLoaded()
	return setSIWCSecondaryProxyURL(raw)
}

func setSIWCSecondaryProxyURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		siwcSecondaryProxy.Store(nil)
		return nil
	}
	u, err := security.ParseProxyURL(raw)
	if err != nil {
		return errors.New("invalid SIWC secondary proxy URL")
	}
	cfg := &siwcSecondaryProxyConfig{url: raw, hostScope: u.Scheme + "://" + u.Host, secrets: []string{raw}}
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			if encoded := u.User.String(); encoded != "" {
				cfg.secrets = append(cfg.secrets, encoded+"@")
			}
			cfg.secrets = append(cfg.secrets, url.QueryEscape(pw), pw)
		}
	}
	cfg.label = strings.TrimSpace(os.Getenv("SIWC_SECONDARY_PROXY_LABEL"))
	if cfg.label == "" {
		cfg.label = u.Host
	}
	siwcSecondaryProxy.Store(cfg)
	log.Printf("[SIWC] 双路线分流已启用：主智能体与偶数下标保持原线路，奇数下标走第二路线 (%s)", cfg.hostScope)
	return nil
}

func currentSIWCSecondaryProxy() *siwcSecondaryProxyConfig {
	ensureSIWCSecondaryProxyLoaded()
	return siwcSecondaryProxy.Load()
}

func SIWCSecondaryProxyEnabled() bool {
	return currentSIWCSecondaryProxy() != nil
}

// SIWCSecondaryProxyEgress returns scheme://host without userinfo for diagnostics.
func SIWCSecondaryProxyEgress() string {
	if cfg := currentSIWCSecondaryProxy(); cfg != nil {
		return cfg.hostScope
	}
	return ""
}

func currentSIWCSecondaryProxyRoute() (LocalProxyRoute, bool) {
	cfg := currentSIWCSecondaryProxy()
	if cfg == nil {
		return LocalProxyRoute{}, false
	}
	return LocalProxyRoute{
		Enabled: true,
		URL:     cfg.url,
		Label:   cfg.label,
		Usable:  true,
		Reason:  "siwc_secondary_route",
		Manual:  true,
	}, true
}

func redactSIWCSecondaryProxy(text string) string {
	cfg := siwcSecondaryProxy.Load()
	if cfg == nil || text == "" {
		return text
	}
	for _, secret := range cfg.secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	return text
}

func siwcRouteGroup(index int) string {
	if index%2 == 1 {
		return "secondary"
	}
	return "primary"
}

// Index 0 is always the account's primary registration when present; remaining
// agents follow the pool's stable registration order. Even indices stay on the
// original route and odd indices use the secondary route.
func assignSIWCAgentRouteIndices(agents []*siwcAgent, primaryID string) {
	primaryPos := -1
	if primaryID != "" {
		for i, a := range agents {
			if a.id == primaryID {
				primaryPos = i
				break
			}
		}
	}
	if primaryPos < 0 {
		for i, a := range agents {
			a.routeIndex.Store(int32(i))
		}
		return
	}
	agents[primaryPos].routeIndex.Store(0)
	next := int32(1)
	for i, a := range agents {
		if i == primaryPos {
			continue
		}
		a.routeIndex.Store(next)
		next++
	}
}
