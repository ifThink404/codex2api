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

// SIWCSecondaryProxyEnv and SIWCTertiaryProxyEnv spread SIWC agents across
// dedicated egress routes while index 0 (the primary registration) keeps the
// account's existing proxy/pool/direct behavior:
//   - secondary only: index%2==1 uses secondary, even indices keep original.
//   - secondary + tertiary: index%3==1 uses secondary, index%3==2 uses tertiary,
//     and index%3==0 keeps original.
//
// The URLs stay in process memory only and are never written to the database.
const (
	SIWCSecondaryProxyEnv = "SIWC_SECONDARY_PROXY_URL"
	SIWCTertiaryProxyEnv  = "SIWC_TERTIARY_PROXY_URL"
)

type siwcRouteProxyConfig struct {
	group     string
	hostScope string
	label     string
	url       string
	secrets   []string
}

var (
	siwcRouteProxiesOnce sync.Once
	siwcSecondaryProxy   atomic.Pointer[siwcRouteProxyConfig]
	siwcTertiaryProxy    atomic.Pointer[siwcRouteProxyConfig]
)

func ensureSIWCRouteProxiesLoaded() {
	siwcRouteProxiesOnce.Do(func() {
		if err := setSIWCRouteProxyURL(&siwcSecondaryProxy, SIWCSecondaryProxyEnv, "SIWC_SECONDARY_PROXY_LABEL", "secondary", os.Getenv(SIWCSecondaryProxyEnv)); err != nil {
			log.Printf("[SIWC] 第二路线代理配置无效，忽略该路线: %s", security.SanitizeLog(err.Error()))
		}
		if err := setSIWCRouteProxyURL(&siwcTertiaryProxy, SIWCTertiaryProxyEnv, "SIWC_TERTIARY_PROXY_LABEL", "tertiary", os.Getenv(SIWCTertiaryProxyEnv)); err != nil {
			log.Printf("[SIWC] 第三路线代理配置无效，忽略该路线: %s", security.SanitizeLog(err.Error()))
		}
	})
}

// ReloadSIWCSecondaryProxyFromEnv applies SIWC_SECONDARY_PROXY_URL in memory.
// An empty value disables the secondary route.
func ReloadSIWCSecondaryProxyFromEnv() error {
	return SetSIWCSecondaryProxyURL(os.Getenv(SIWCSecondaryProxyEnv))
}

// ReloadSIWCTertiaryProxyFromEnv applies SIWC_TERTIARY_PROXY_URL in memory.
// An empty value disables the tertiary route (falling back to dual-route when
// SIWC_SECONDARY_PROXY_URL is set).
func ReloadSIWCTertiaryProxyFromEnv() error {
	return SetSIWCTertiaryProxyURL(os.Getenv(SIWCTertiaryProxyEnv))
}

func SetSIWCSecondaryProxyURL(raw string) error {
	ensureSIWCRouteProxiesLoaded()
	return setSIWCRouteProxyURL(&siwcSecondaryProxy, SIWCSecondaryProxyEnv, "SIWC_SECONDARY_PROXY_LABEL", "secondary", raw)
}

func SetSIWCTertiaryProxyURL(raw string) error {
	ensureSIWCRouteProxiesLoaded()
	return setSIWCRouteProxyURL(&siwcTertiaryProxy, SIWCTertiaryProxyEnv, "SIWC_TERTIARY_PROXY_LABEL", "tertiary", raw)
}

func setSIWCRouteProxyURL(slot *atomic.Pointer[siwcRouteProxyConfig], envKey, labelEnv, group, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		previous := slot.Swap(nil)
		if previous != nil {
			notifySIWCAgentTransportCleanup("")
		}
		return nil
	}
	u, err := security.ParseProxyURL(raw)
	if err != nil {
		return errors.New("invalid SIWC " + group + " proxy URL")
	}
	cfg := &siwcRouteProxyConfig{group: group, url: raw, hostScope: u.Scheme + "://" + u.Host, secrets: []string{raw}}
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			if encoded := u.User.String(); encoded != "" {
				cfg.secrets = append(cfg.secrets, encoded+"@")
			}
			cfg.secrets = append(cfg.secrets, url.QueryEscape(pw), pw)
		}
	}
	cfg.label = strings.TrimSpace(os.Getenv(labelEnv))
	if cfg.label == "" {
		cfg.label = u.Host
	}
	previous := slot.Swap(cfg)
	if previous != nil && previous.url != cfg.url {
		notifySIWCAgentTransportCleanup("")
	}
	log.Printf("[SIWC] %s 路线代理已启用 (%s): %s", group, envKey, cfg.hostScope)
	return nil
}

func currentSIWCSecondaryProxy() *siwcRouteProxyConfig {
	ensureSIWCRouteProxiesLoaded()
	return siwcSecondaryProxy.Load()
}

func currentSIWCTertiaryProxy() *siwcRouteProxyConfig {
	ensureSIWCRouteProxiesLoaded()
	return siwcTertiaryProxy.Load()
}

func SIWCSecondaryProxyEnabled() bool { return currentSIWCSecondaryProxy() != nil }
func SIWCTertiaryProxyEnabled() bool  { return currentSIWCTertiaryProxy() != nil }
func SIWCMultiRouteEnabled() bool     { return SIWCSecondaryProxyEnabled() || SIWCTertiaryProxyEnabled() }

// SIWCSecondaryProxyEgress returns scheme://host without userinfo for diagnostics.
func SIWCSecondaryProxyEgress() string {
	if cfg := currentSIWCSecondaryProxy(); cfg != nil {
		return cfg.hostScope
	}
	return ""
}

// SIWCTertiaryProxyEgress returns scheme://host without userinfo for diagnostics.
func SIWCTertiaryProxyEgress() string {
	if cfg := currentSIWCTertiaryProxy(); cfg != nil {
		return cfg.hostScope
	}
	return ""
}

func (c *siwcRouteProxyConfig) route() LocalProxyRoute {
	return LocalProxyRoute{
		Enabled: true,
		URL:     c.url,
		Label:   c.label,
		Usable:  true,
		Reason:  "siwc_" + c.group + "_route",
		Manual:  true,
	}
}

// siwcEnvRouteForIndex returns the configured environment egress for a stable
// agent route index. Index 0 always stays on the account's original route.
func siwcEnvRouteForIndex(index int) (LocalProxyRoute, bool) {
	if index <= 0 {
		return LocalProxyRoute{}, false
	}
	secondary := currentSIWCSecondaryProxy()
	tertiary := currentSIWCTertiaryProxy()
	if tertiary != nil {
		switch index % 3 {
		case 1:
			if secondary != nil {
				return secondary.route(), true
			}
		case 2:
			return tertiary.route(), true
		}
		return LocalProxyRoute{}, false
	}
	if secondary != nil && index%2 == 1 {
		return secondary.route(), true
	}
	return LocalProxyRoute{}, false
}

func siwcEnvRouteForGroup(group string) (LocalProxyRoute, bool) {
	switch group {
	case "secondary":
		if cfg := currentSIWCSecondaryProxy(); cfg != nil {
			return cfg.route(), true
		}
	case "tertiary":
		if cfg := currentSIWCTertiaryProxy(); cfg != nil {
			return cfg.route(), true
		}
	}
	return LocalProxyRoute{}, false
}

func redactSIWCRouteProxies(text string) string {
	if text == "" {
		return text
	}
	for _, cfg := range []*siwcRouteProxyConfig{siwcSecondaryProxy.Load(), siwcTertiaryProxy.Load()} {
		if cfg == nil {
			continue
		}
		for _, secret := range cfg.secrets {
			if secret != "" {
				text = strings.ReplaceAll(text, secret, "[redacted]")
			}
		}
	}
	return text
}

func redactSIWCSecondaryProxy(text string) string { return redactSIWCRouteProxies(text) }

func siwcRouteGroup(index int) string {
	if index <= 0 {
		return "primary"
	}
	secondary := currentSIWCSecondaryProxy()
	tertiary := currentSIWCTertiaryProxy()
	if tertiary != nil {
		switch index % 3 {
		case 1:
			if secondary != nil {
				return "secondary"
			}
		case 2:
			return "tertiary"
		}
		return "primary"
	}
	if secondary != nil && index%2 == 1 {
		return "secondary"
	}
	return "primary"
}

// Index 0 is always the account's primary registration when present; remaining
// agents follow the pool's stable registration order. Route selection then maps
// indices across the configured egress routes.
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
