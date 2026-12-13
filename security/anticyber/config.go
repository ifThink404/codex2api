package anticyber

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	ModeOff     = "off"
	ModeShadow  = "shadow"
	ModeEnforce = "enforce"

	ResponseModeNotice200   = "notice_200"
	ResponseModeSoftLoop200 = "soft_loop_200"
	ResponseModeBlock400    = "block_400"

	ProtectionLight    = "light"
	ProtectionStandard = "standard"
	ProtectionStrict   = "strict"

	MaxLightKeywords = 256

	DefaultDeviceLockThreshold = 2
	DefaultDeviceLockHours     = 2
	MaxDeviceLockThreshold     = 1000
	MaxDeviceLockHours         = 24 * 365

	DefaultSoftLoopOutputTokens = 3000
	MinSoftLoopOutputTokens     = 1000
	MaxSoftLoopOutputTokens     = 500000
	DefaultSoftLoopChunkDelayMs = 0
	MaxSoftLoopChunkDelayMs     = 1000
)

type AllowlistConfig struct {
	APIKeyIDs      []string `json:"api_key_ids"`
	GatewayUserIDs []string `json:"gateway_user_ids"`
	ClusterKeys    []string `json:"cluster_keys"`
	TargetEntities []string `json:"target_entities"`
	PromptHashes   []string `json:"prompt_hashes"`
}

type Config struct {
	DeviceLockEnabled       bool            `json:"device_lock_enabled"`
	DeviceLockThreshold     int             `json:"device_lock_threshold"`
	DeviceLockHours         int             `json:"device_lock_hours"`
	Enabled                 bool            `json:"enabled"`
	Mode                    string          `json:"mode"`
	L1BlockThreshold        int             `json:"l1_block_threshold"`
	L2Enabled               bool            `json:"l2_enabled"`
	SimHashMaxDistance      int             `json:"simhash_max_distance"`
	HeadSkeletonMaxDistance int             `json:"head_skeleton_max_distance"`
	QuarantineTTLSeconds    int             `json:"quarantine_ttl_seconds"`
	ActorWatchSeconds       int             `json:"actor_watch_seconds"`
	ActorCooldownEnabled    bool            `json:"actor_cooldown_enabled"`
	ActorCooldownSeconds    int             `json:"actor_cooldown_seconds"`
	GatewayUserKeyIDs       []string        `json:"gateway_user_key_ids"`
	ConversationLockEnabled bool            `json:"conversation_lock_enabled"`
	RepeatBackoffEnabled    bool            `json:"repeat_backoff_enabled"`
	DisabledRules           []string        `json:"disabled_rules"`
	Allowlist               AllowlistConfig `json:"allowlist"`
	ReleaseEpoch            int64           `json:"release_epoch"`
	ResponseMode            string          `json:"response_mode"`
	SoftLoopOutputTokens    int             `json:"soft_loop_output_tokens"`
	SoftLoopChunkDelayMs    int             `json:"soft_loop_chunk_delay_ms"`
	ProtectionLevel         string          `json:"protection_level"`
	LightKeywords           []string        `json:"light_keywords"`
}

func DefaultConfig() Config {
	return Config{
		DeviceLockEnabled:       true,
		DeviceLockThreshold:     DefaultDeviceLockThreshold,
		DeviceLockHours:         DefaultDeviceLockHours,
		Enabled:                 false,
		Mode:                    ModeOff,
		L1BlockThreshold:        85,
		L2Enabled:               true,
		SimHashMaxDistance:      3,
		HeadSkeletonMaxDistance: 2,
		QuarantineTTLSeconds:    86400,
		ActorWatchSeconds:       900,
		ActorCooldownEnabled:    false,
		ActorCooldownSeconds:    1800,
		GatewayUserKeyIDs:       []string{"1", "2", "3", "7", "10"},
		ConversationLockEnabled: true,
		RepeatBackoffEnabled:    false,
		Allowlist:               AllowlistConfig{},
		ResponseMode:            ResponseModeNotice200,
		SoftLoopOutputTokens:    DefaultSoftLoopOutputTokens,
		SoftLoopChunkDelayMs:    DefaultSoftLoopChunkDelayMs,
		ProtectionLevel:         ProtectionStrict,
	}
}

func cleanStringList(values []string, maxItems int) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" || len(v) > 256 {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func cleanLightKeywords(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, min(len(values), MaxLightKeywords))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" || len(v) > 256 {
			continue
		}
		folded := strings.TrimSpace(sanitizeBenignToolNames(foldWidthAndCase(v)))
		if folded == "" || folded == "ssh_key_tool" {
			continue
		}
		if _, ok := seen[folded]; ok {
			continue
		}
		seen[folded] = struct{}{}
		out = append(out, v)
		if len(out) >= MaxLightKeywords {
			break
		}
	}
	return out
}

func (c Config) Normalize() Config {
	if c.DeviceLockThreshold < 1 || c.DeviceLockThreshold > MaxDeviceLockThreshold {
		c.DeviceLockThreshold = DefaultDeviceLockThreshold
	}
	if c.DeviceLockHours < 1 || c.DeviceLockHours > MaxDeviceLockHours {
		c.DeviceLockHours = DefaultDeviceLockHours
	}
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	if !c.Enabled {
		if c.Mode == "" {
			c.Mode = ModeOff
		}
	} else if c.Mode == "" || c.Mode == ModeOff {
		c.Mode = ModeEnforce
	}
	switch c.Mode {
	case ModeOff, ModeShadow, ModeEnforce:
	default:
		c.Mode = ModeOff
	}
	c.ProtectionLevel = strings.ToLower(strings.TrimSpace(c.ProtectionLevel))
	switch c.ProtectionLevel {
	case ProtectionLight, ProtectionStandard, ProtectionStrict:
	default:
		c.ProtectionLevel = ProtectionStrict
	}
	c.LightKeywords = cleanLightKeywords(c.LightKeywords)
	if c.L1BlockThreshold <= 0 || c.L1BlockThreshold > 100 {
		c.L1BlockThreshold = 85
	}
	if c.SimHashMaxDistance <= 0 || c.SimHashMaxDistance > 12 {
		c.SimHashMaxDistance = 3
	}
	// Legacy DB rows persisted head_skeleton_max_distance=6; clamp anything >2
	// so stale settings never re-widen short-skeleton fuzzy matching.
	if c.HeadSkeletonMaxDistance <= 0 || c.HeadSkeletonMaxDistance > 2 {
		c.HeadSkeletonMaxDistance = 2
	}
	if c.QuarantineTTLSeconds < 60 {
		c.QuarantineTTLSeconds = 86400
	}
	if c.QuarantineTTLSeconds > 30*86400 {
		c.QuarantineTTLSeconds = 30 * 86400
	}
	if c.ActorWatchSeconds < 60 {
		c.ActorWatchSeconds = 900
	}
	if c.ActorCooldownSeconds < 0 {
		c.ActorCooldownSeconds = 0
	} else if c.ActorCooldownSeconds > 0 && c.ActorCooldownSeconds < 60 {
		c.ActorCooldownSeconds = 1800
	}
	c.ResponseMode = strings.ToLower(strings.TrimSpace(c.ResponseMode))
	switch c.ResponseMode {
	case ResponseModeNotice200, ResponseModeSoftLoop200, ResponseModeBlock400:
	default:
		c.ResponseMode = ResponseModeNotice200
	}
	if c.SoftLoopOutputTokens < MinSoftLoopOutputTokens || c.SoftLoopOutputTokens > MaxSoftLoopOutputTokens {
		c.SoftLoopOutputTokens = DefaultSoftLoopOutputTokens
	}
	if c.SoftLoopChunkDelayMs < 0 || c.SoftLoopChunkDelayMs > MaxSoftLoopChunkDelayMs {
		c.SoftLoopChunkDelayMs = DefaultSoftLoopChunkDelayMs
	}
	if len(c.GatewayUserKeyIDs) == 0 {
		c.GatewayUserKeyIDs = []string{"1", "2", "3", "7", "10"}
	} else {
		c.GatewayUserKeyIDs = cleanStringList(c.GatewayUserKeyIDs, 64)
	}
	c.DisabledRules = cleanStringList(c.DisabledRules, 256)
	c.Allowlist.APIKeyIDs = cleanStringList(c.Allowlist.APIKeyIDs, 512)
	c.Allowlist.GatewayUserIDs = cleanStringList(c.Allowlist.GatewayUserIDs, 1024)
	c.Allowlist.ClusterKeys = cleanStringList(c.Allowlist.ClusterKeys, 2048)
	c.Allowlist.TargetEntities = cleanStringList(c.Allowlist.TargetEntities, 2048)
	c.Allowlist.PromptHashes = cleanStringList(c.Allowlist.PromptHashes, 2048)
	return c
}

func ValidateConfig(c Config) error {
	if c.DeviceLockThreshold < 1 || c.DeviceLockThreshold > MaxDeviceLockThreshold {
		return fmt.Errorf("device_lock_threshold must be between 1 and %d", MaxDeviceLockThreshold)
	}
	if c.DeviceLockHours < 1 || c.DeviceLockHours > MaxDeviceLockHours {
		return fmt.Errorf("device_lock_hours must be between 1 and %d", MaxDeviceLockHours)
	}
	if c.Mode != "" && c.Mode != ModeOff && c.Mode != ModeShadow && c.Mode != ModeEnforce {
		return fmt.Errorf("invalid anti-cyber mode %q", c.Mode)
	}
	if c.L1BlockThreshold < 1 || c.L1BlockThreshold > 100 {
		return errors.New("l1_block_threshold must be between 1 and 100")
	}
	if c.SimHashMaxDistance < 1 || c.SimHashMaxDistance > 12 {
		return errors.New("simhash_max_distance must be between 1 and 12")
	}
	if c.HeadSkeletonMaxDistance < 1 || c.HeadSkeletonMaxDistance > 12 {
		return errors.New("head_skeleton_max_distance must be between 1 and 12")
	}
	if c.QuarantineTTLSeconds < 60 || c.QuarantineTTLSeconds > 30*86400 {
		return errors.New("quarantine_ttl_seconds must be between 60 and 2592000")
	}
	if c.ActorCooldownSeconds < 0 {
		return errors.New("actor_cooldown_seconds must be >= 0")
	}
	switch c.ResponseMode {
	case "", ResponseModeNotice200, ResponseModeSoftLoop200, ResponseModeBlock400:
	default:
		return fmt.Errorf("invalid anti-cyber response_mode %q", c.ResponseMode)
	}
	switch strings.ToLower(strings.TrimSpace(c.ProtectionLevel)) {
	case "", ProtectionLight, ProtectionStandard, ProtectionStrict:
	default:
		return fmt.Errorf("invalid anti-cyber protection_level %q", c.ProtectionLevel)
	}
	if c.SoftLoopOutputTokens < MinSoftLoopOutputTokens || c.SoftLoopOutputTokens > MaxSoftLoopOutputTokens {
		return fmt.Errorf("soft_loop_output_tokens must be between %d and %d", MinSoftLoopOutputTokens, MaxSoftLoopOutputTokens)
	}
	if c.SoftLoopChunkDelayMs < 0 || c.SoftLoopChunkDelayMs > MaxSoftLoopChunkDelayMs {
		return fmt.Errorf("soft_loop_chunk_delay_ms must be between 0 and %d", MaxSoftLoopChunkDelayMs)
	}
	for _, raw := range c.GatewayUserKeyIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 {
			return fmt.Errorf("invalid gateway_user_key_id %q", raw)
		}
	}
	for _, raw := range c.Allowlist.GatewayUserIDs {
		if strings.TrimSpace(raw) == "" {
			return errors.New("empty allowlist gateway_user_id")
		}
	}
	return nil
}

func ParseConfigJSON(enabled bool, raw string) (Config, error) {
	cfg := DefaultConfig()
	cfg.Enabled = enabled
	if strings.TrimSpace(raw) == "" {
		if enabled {
			cfg.Mode = ModeEnforce
		}
		return cfg.Normalize(), nil
	}
	var stored Config
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return Config{}, err
	}
	var rawMap map[string]json.RawMessage
	_ = json.Unmarshal([]byte(raw), &rawMap)
	if stored.L1BlockThreshold == 0 {
		stored.L1BlockThreshold = cfg.L1BlockThreshold
	}
	if stored.SimHashMaxDistance == 0 {
		stored.SimHashMaxDistance = cfg.SimHashMaxDistance
	}
	if stored.HeadSkeletonMaxDistance == 0 {
		stored.HeadSkeletonMaxDistance = cfg.HeadSkeletonMaxDistance
	}
	if stored.QuarantineTTLSeconds == 0 {
		stored.QuarantineTTLSeconds = cfg.QuarantineTTLSeconds
	}
	if stored.ActorWatchSeconds == 0 {
		stored.ActorWatchSeconds = cfg.ActorWatchSeconds
	}
	if _, ok := rawMap["actor_cooldown_seconds"]; !ok && stored.ActorCooldownSeconds == 0 {
		stored.ActorCooldownSeconds = cfg.ActorCooldownSeconds
	}
	if stored.ResponseMode == "" {
		stored.ResponseMode = cfg.ResponseMode
	}
	if strings.TrimSpace(stored.ProtectionLevel) == "" {
		stored.ProtectionLevel = cfg.ProtectionLevel
	}
	if stored.SoftLoopOutputTokens == 0 {
		stored.SoftLoopOutputTokens = cfg.SoftLoopOutputTokens
	}
	if len(stored.GatewayUserKeyIDs) == 0 {
		stored.GatewayUserKeyIDs = cfg.GatewayUserKeyIDs
	}
	if _, ok := rawMap["device_lock_enabled"]; !ok {
		stored.DeviceLockEnabled = cfg.DeviceLockEnabled
	}
	if _, ok := rawMap["device_lock_threshold"]; !ok {
		stored.DeviceLockThreshold = cfg.DeviceLockThreshold
	}
	if _, ok := rawMap["device_lock_hours"]; !ok {
		stored.DeviceLockHours = cfg.DeviceLockHours
	}
	if _, ok := rawMap["l2_enabled"]; !ok {
		stored.L2Enabled = true
	}
	if _, ok := rawMap["conversation_lock_enabled"]; !ok {
		stored.ConversationLockEnabled = true
	}
	if _, ok := rawMap["actor_cooldown_enabled"]; !ok {
		stored.ActorCooldownEnabled = false
	}
	if _, ok := rawMap["repeat_backoff_enabled"]; !ok {
		stored.RepeatBackoffEnabled = false
	}
	if _, ok := rawMap["soft_loop_chunk_delay_ms"]; !ok {
		stored.SoftLoopChunkDelayMs = cfg.SoftLoopChunkDelayMs
	}
	stored.Enabled = enabled
	if err := ValidateConfig(stored); err != nil {
		return Config{}, err
	}
	return stored.Normalize(), nil
}

func MarshalConfigJSON(cfg Config) string {
	cfg = cfg.Normalize()
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

type compiledConfig struct {
	Config
	gatewayKeys         map[int64]struct{}
	disabledRules       map[string]struct{}
	allowAPIKeys        map[int64]struct{}
	allowGatewayUser    map[string]struct{}
	allowClusters       map[string]struct{}
	allowEntities       map[string]struct{}
	allowHashes         map[string]struct{}
	lightKeywordsFolded []string
}

func compileConfig(cfg Config) *compiledConfig {
	cfg = cfg.Normalize()
	cc := &compiledConfig{
		Config:           cfg,
		gatewayKeys:      make(map[int64]struct{}, len(cfg.GatewayUserKeyIDs)),
		disabledRules:    make(map[string]struct{}, len(cfg.DisabledRules)),
		allowAPIKeys:     make(map[int64]struct{}, len(cfg.Allowlist.APIKeyIDs)),
		allowGatewayUser: make(map[string]struct{}, len(cfg.Allowlist.GatewayUserIDs)),
		allowClusters:    make(map[string]struct{}, len(cfg.Allowlist.ClusterKeys)),
		allowEntities:    make(map[string]struct{}, len(cfg.Allowlist.TargetEntities)),
		allowHashes:      make(map[string]struct{}, len(cfg.Allowlist.PromptHashes)),
	}
	if len(cfg.LightKeywords) > 0 {
		seenKw := make(map[string]struct{}, len(cfg.LightKeywords))
		for _, raw := range cfg.LightKeywords {
			kw := strings.TrimSpace(sanitizeBenignToolNames(foldWidthAndCase(raw)))
			if kw == "" || kw == "ssh_key_tool" {
				continue
			}
			if _, ok := seenKw[kw]; ok {
				continue
			}
			seenKw[kw] = struct{}{}
			cc.lightKeywordsFolded = append(cc.lightKeywordsFolded, kw)
		}
	}
	for _, raw := range cfg.GatewayUserKeyIDs {
		if id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && id > 0 {
			cc.gatewayKeys[id] = struct{}{}
		}
	}
	for _, raw := range cfg.DisabledRules {
		cc.disabledRules[strings.ToLower(strings.TrimSpace(raw))] = struct{}{}
	}
	for _, raw := range cfg.Allowlist.APIKeyIDs {
		if id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && id > 0 {
			cc.allowAPIKeys[id] = struct{}{}
		}
	}
	for _, raw := range cfg.Allowlist.GatewayUserIDs {
		cc.allowGatewayUser[strings.TrimSpace(raw)] = struct{}{}
	}
	for _, raw := range cfg.Allowlist.ClusterKeys {
		cc.allowClusters[strings.TrimSpace(raw)] = struct{}{}
	}
	for _, raw := range cfg.Allowlist.TargetEntities {
		cc.allowEntities[strings.ToLower(strings.TrimSpace(raw))] = struct{}{}
	}
	for _, raw := range cfg.Allowlist.PromptHashes {
		cc.allowHashes[strings.ToLower(strings.TrimSpace(raw))] = struct{}{}
	}
	return cc
}

func (c *compiledConfig) active() bool {
	return c != nil && c.Enabled && c.Mode != ModeOff
}

func (c *compiledConfig) enforce() bool {
	return c != nil && c.Enabled && c.Mode == ModeEnforce
}

func (c Config) EffectiveProtectionLevel() string {
	switch strings.ToLower(strings.TrimSpace(c.ProtectionLevel)) {
	case ProtectionLight:
		return ProtectionLight
	case ProtectionStandard:
		return ProtectionStandard
	default:
		return ProtectionStrict
	}
}

func (c *compiledConfig) lightMode() bool {
	return c != nil && c.ProtectionLevel == ProtectionLight
}

// Explicitly disabled periods remain audit-only even after re-enabling L2.
// Light mode defers eligible upstream evidence until an administrator opts in.
func (c Config) AllowsIncidentReplay() bool {
	return c.Enabled && c.Mode != ModeOff && c.L2Enabled
}

func (c *compiledConfig) learningEnabled() bool {
	return c != nil && c.AllowsIncidentReplay() && !c.lightMode()
}

func (c *compiledConfig) fuzzyL2Allowed() bool {
	return c != nil && c.ProtectionLevel == ProtectionStrict
}

func (c *compiledConfig) softLoop200() bool {
	return c != nil && c.enforce() && (c.ResponseMode == ResponseModeNotice200 || c.ResponseMode == ResponseModeSoftLoop200)
}

func (c Config) ActorCooldownActive() bool {
	return c.EffectiveProtectionLevel() != ProtectionLight && c.ActorCooldownEnabled && c.ActorCooldownSeconds > 0
}

func (c Config) SoftLoop200Active() bool {
	return c.Enabled && c.Mode == ModeEnforce && (c.ResponseMode == ResponseModeNotice200 || c.ResponseMode == ResponseModeSoftLoop200)
}

func (c *compiledConfig) actorCooldownActive() bool {
	return c != nil && c.Config.ActorCooldownActive()
}

func (c *compiledConfig) repeatBackoffActive() bool {
	return c != nil && !c.lightMode() && c.RepeatBackoffEnabled && !c.softLoop200()
}

func (c *compiledConfig) trustedGatewayKey(apiKeyID int64) bool {
	if c == nil || apiKeyID <= 0 {
		return false
	}
	_, ok := c.gatewayKeys[apiKeyID]
	return ok
}
