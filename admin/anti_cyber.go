package admin

import (
	"context"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/proxy"
	"github.com/codex2api/security/anticyber"
	"github.com/gin-gonic/gin"
)

type updateAntiCyberReq struct {
	DeviceLockEnabled       *bool                      `json:"device_lock_enabled"`
	DeviceLockThreshold     *int                       `json:"device_lock_threshold"`
	DeviceLockHours         *int                       `json:"device_lock_hours"`
	Enabled                 *bool                      `json:"enabled"`
	Mode                    *string                    `json:"mode"`
	L1BlockThreshold        *int                       `json:"l1_block_threshold"`
	L2Enabled               *bool                      `json:"l2_enabled"`
	SimHashMaxDistance      *int                       `json:"simhash_max_distance"`
	HeadSkeletonMaxDistance *int                       `json:"head_skeleton_max_distance"`
	QuarantineTTLSeconds    *int                       `json:"quarantine_ttl_seconds"`
	ActorWatchSeconds       *int                       `json:"actor_watch_seconds"`
	ActorCooldownEnabled    *bool                      `json:"actor_cooldown_enabled"`
	ActorCooldownSeconds    *int                       `json:"actor_cooldown_seconds"`
	GatewayUserKeyIDs       *[]string                  `json:"gateway_user_key_ids"`
	ConversationLockEnabled *bool                      `json:"conversation_lock_enabled"`
	RepeatBackoffEnabled    *bool                      `json:"repeat_backoff_enabled"`
	DisabledRules           *[]string                  `json:"disabled_rules"`
	Allowlist               *anticyber.AllowlistConfig `json:"allowlist"`
	ResponseMode            *string                    `json:"response_mode"`
	SoftLoopOutputTokens    *int                       `json:"soft_loop_output_tokens"`
	SoftLoopChunkDelayMs    *int                       `json:"soft_loop_chunk_delay_ms"`
	ProtectionLevel         *string                    `json:"protection_level"`
	LightKeywords           *[]string                  `json:"light_keywords"`
}

func (h *Handler) loadAntiCyberConfig(ctx context.Context) anticyber.Config {
	if h != nil && h.db != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		enabled, raw, err := h.db.GetAntiCyberSettings(ctx)
		if err == nil {
			if cfg, parseErr := anticyber.ParseConfigJSON(enabled, raw); parseErr == nil {
				return cfg
			}
		}
	}
	return proxy.CurrentAntiCyberConfig()
}

func (h *Handler) mutateAntiCyberConfig(ctx context.Context, apply func(*anticyber.Config) error) (anticyber.Config, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var updated anticyber.Config
	applyAndValidate := func(cfg *anticyber.Config) error {
		if err := apply(cfg); err != nil {
			return err
		}
		if err := anticyber.ValidateConfig(*cfg); err != nil {
			return err
		}
		*cfg = cfg.Normalize()
		updated = *cfg
		return nil
	}
	if h != nil && h.db != nil {
		err := h.db.MutateAntiCyberSettings(ctx, func(enabled bool, raw string) (bool, string, error) {
			cfg, err := anticyber.ParseConfigJSON(enabled, raw)
			if err != nil {
				return false, "", err
			}
			if err := applyAndValidate(&cfg); err != nil {
				return false, "", err
			}
			return cfg.Enabled, anticyber.MarshalConfigJSON(cfg), nil
		})
		if err != nil {
			return anticyber.Config{}, err
		}
		proxy.UpdateAntiCyberConfig(updated)
		return updated, nil
	}
	cfg := proxy.CurrentAntiCyberConfig()
	if err := applyAndValidate(&cfg); err != nil {
		return anticyber.Config{}, err
	}
	proxy.UpdateAntiCyberConfig(cfg)
	return cfg, nil
}

func (h *Handler) GetAntiCyberSettings(c *gin.Context) {
	cfg := h.loadAntiCyberConfig(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{
		"enabled": cfg.Enabled,
		"config":  cfg,
		"stats":   proxy.DefaultAntiCyberEngine().Stats(),
	})
}

func (h *Handler) UpdateAntiCyberSettings(c *gin.Context) {
	var req updateAntiCyberReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}
	cfg, err := h.mutateAntiCyberConfig(c.Request.Context(), func(cfg *anticyber.Config) error {
		if req.Mode != nil {
			cfg.Mode = strings.ToLower(strings.TrimSpace(*req.Mode))
		}
		if req.Enabled != nil {
			cfg.Enabled = *req.Enabled
			if cfg.Enabled && (cfg.Mode == "" || cfg.Mode == anticyber.ModeOff) && req.Mode == nil {
				cfg.Mode = anticyber.ModeEnforce
			}
		}
		if req.L1BlockThreshold != nil {
			cfg.L1BlockThreshold = *req.L1BlockThreshold
		}
		if req.DeviceLockEnabled != nil {
			cfg.DeviceLockEnabled = *req.DeviceLockEnabled
		}
		if req.DeviceLockThreshold != nil {
			cfg.DeviceLockThreshold = *req.DeviceLockThreshold
		}
		if req.DeviceLockHours != nil {
			cfg.DeviceLockHours = *req.DeviceLockHours
		}
		if req.L2Enabled != nil {
			cfg.L2Enabled = *req.L2Enabled
		}
		if req.SimHashMaxDistance != nil {
			cfg.SimHashMaxDistance = *req.SimHashMaxDistance
		}
		if req.HeadSkeletonMaxDistance != nil {
			cfg.HeadSkeletonMaxDistance = *req.HeadSkeletonMaxDistance
		}
		if req.QuarantineTTLSeconds != nil {
			cfg.QuarantineTTLSeconds = *req.QuarantineTTLSeconds
		}
		if req.ActorWatchSeconds != nil {
			cfg.ActorWatchSeconds = *req.ActorWatchSeconds
		}
		if req.ActorCooldownEnabled != nil {
			cfg.ActorCooldownEnabled = *req.ActorCooldownEnabled
			if *req.ActorCooldownEnabled && cfg.ActorCooldownSeconds <= 0 && req.ActorCooldownSeconds == nil {
				cfg.ActorCooldownSeconds = 1800
			}
		}
		if req.ActorCooldownSeconds != nil {
			cfg.ActorCooldownSeconds = *req.ActorCooldownSeconds
		}
		if req.GatewayUserKeyIDs != nil {
			cfg.GatewayUserKeyIDs = *req.GatewayUserKeyIDs
		}
		if req.ConversationLockEnabled != nil {
			cfg.ConversationLockEnabled = *req.ConversationLockEnabled
		}
		if req.RepeatBackoffEnabled != nil {
			cfg.RepeatBackoffEnabled = *req.RepeatBackoffEnabled
		}
		if req.DisabledRules != nil {
			cfg.DisabledRules = *req.DisabledRules
		}
		if req.Allowlist != nil {
			cfg.Allowlist = *req.Allowlist
		}
		if req.ResponseMode != nil {
			cfg.ResponseMode = strings.ToLower(strings.TrimSpace(*req.ResponseMode))
		}
		if req.SoftLoopOutputTokens != nil {
			cfg.SoftLoopOutputTokens = *req.SoftLoopOutputTokens
		}
		if req.SoftLoopChunkDelayMs != nil {
			cfg.SoftLoopChunkDelayMs = *req.SoftLoopChunkDelayMs
		}
		if req.ProtectionLevel != nil {
			cfg.ProtectionLevel = strings.ToLower(strings.TrimSpace(*req.ProtectionLevel))
		}
		if req.LightKeywords != nil {
			cfg.LightKeywords = *req.LightKeywords
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "enabled": cfg.Enabled, "config": cfg, "stats": proxy.DefaultAntiCyberEngine().Stats()})
}

func (h *Handler) GetAntiCyberStats(c *gin.Context) {
	c.JSON(http.StatusOK, proxy.DefaultAntiCyberEngine().Stats())
}

func (h *Handler) ListAntiCyberClusters(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "200"))
	locks, total := h.db.ActiveAntiCyberDevices(time.Now(), 200)
	c.JSON(http.StatusOK, gin.H{
		"clusters":     proxy.DefaultAntiCyberEngine().Clusters(limit),
		"device_locks": locks, "device_lock_total": total,
		"stats": proxy.DefaultAntiCyberEngine().Stats(),
	})
}

func (h *Handler) ReleaseAntiCyberDevice(c *gin.Context) {
	var req struct {
		DeviceKey string `json:"device_key"`
		Until     int64  `json:"locked_until_ms"`
	}
	if c.ShouldBindJSON(&req) != nil || len(req.DeviceKey) != 64 || req.Until <= 0 || strings.ToLower(req.DeviceKey) != req.DeviceKey {
		c.JSON(http.StatusBadRequest, gin.H{"error": "设备锁参数无效"})
		return
	}
	if _, err := hex.DecodeString(req.DeviceKey); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "设备摘要无效"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	released, err := h.db.ReleaseAntiCyberDevice(ctx, req.DeviceKey, req.Until, time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解除设备锁失败"})
		return
	}
	if !released {
		c.JSON(http.StatusConflict, gin.H{"error": "锁已到期或已更新，请刷新后重试"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (h *Handler) ListAntiCyberEvents(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	events := proxy.DefaultAntiCyberEngine().Events(limit)
	if len(events) < limit && h != nil && h.db != nil {
		if stored, err := h.db.ListAntiCyberEvents(c.Request.Context(), limit); err == nil && len(stored) > len(events) {
			events = stored
		}
	}
	c.JSON(http.StatusOK, gin.H{"events": events})
}

type observeAntiCyberReq struct {
	PromptText    string `json:"prompt_text"`
	Text          string `json:"text"`
	Source        string `json:"source"`
	ErrorCode     string `json:"error_code"`
	Category      string `json:"category"`
	ReasonCode    string `json:"reason_code"`
	Endpoint      string `json:"endpoint"`
	Model         string `json:"model"`
	APIKeyID      int64  `json:"api_key_id"`
	GatewayUserID string `json:"gateway_user_id"`
	SessionID     string `json:"session_id"`
	SessionHash   string `json:"session_hash"`
	TTLSeconds    int    `json:"ttl_seconds"`
	Tag           string `json:"tag"`
}

func (h *Handler) ObserveAntiCyberIncident(c *gin.Context) {
	var req observeAntiCyberReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}
	prompt := strings.TrimSpace(req.PromptText)
	if prompt == "" {
		prompt = strings.TrimSpace(req.Text)
	}
	if prompt == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "prompt_text is required"})
		return
	}
	if len(prompt) > 128*1024 {
		prompt = prompt[:128*1024]
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = anticyber.SourceManual
	}
	adminObserve := true
	switch strings.ToLower(source) {
	case anticyber.SourceDBWarmup, anticyber.SourceUpstreamCyber, anticyber.SourceUpstreamBio, anticyber.SourceUpstreamSafety, anticyber.SourceL1:
		adminObserve = false
	}
	res := proxy.DefaultAntiCyberEngine().ObserveIncident(anticyber.IncidentInput{
		Source:        strings.ToLower(source),
		ErrorCode:     req.ErrorCode,
		Category:      req.Category,
		ReasonCode:    req.ReasonCode,
		Endpoint:      req.Endpoint,
		Model:         req.Model,
		APIKeyID:      req.APIKeyID,
		GatewayUserID: req.GatewayUserID,
		SessionID:     req.SessionID,
		SessionHash:   req.SessionHash,
		PromptText:    prompt,
		TTLSeconds:    req.TTLSeconds,
		Tag:           req.Tag,
		AdminObserve:  adminObserve,
	})
	// A valid sample can still be audit-only. Surface the actual outcome to
	// API consumers even if they only check the top-level success flag.
	c.JSON(http.StatusOK, gin.H{"ok": res.Accepted, "result": res})
}

type releaseAntiCyberReq struct {
	ClusterKey string `json:"cluster_key"`
	All        bool   `json:"all"`
}

func (h *Handler) ReleaseAntiCyber(c *gin.Context) {
	var req releaseAntiCyberReq
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
			return
		}
	}
	engine := proxy.DefaultAntiCyberEngine()
	if req.All || strings.TrimSpace(req.ClusterKey) == "" || strings.EqualFold(strings.TrimSpace(req.ClusterKey), "*") {
		engine.ReleaseAll()
		cfg, err := h.mutateAntiCyberConfig(c.Request.Context(), func(cfg *anticyber.Config) error {
			cfg.ReleaseEpoch = engine.Config().ReleaseEpoch
			return nil
		})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "scope": "all", "release_epoch": cfg.ReleaseEpoch, "stats": engine.Stats()})
		return
	}
	removed := engine.Release(strings.TrimSpace(req.ClusterKey))
	c.JSON(http.StatusOK, gin.H{"ok": true, "scope": "cluster", "cluster_key": req.ClusterKey, "removed": removed, "stats": engine.Stats()})
}

type allowlistAntiCyberReq struct {
	Action         string   `json:"action"` // add | remove
	APIKeyIDs      []string `json:"api_key_ids"`
	GatewayUserIDs []string `json:"gateway_user_ids"`
	ClusterKeys    []string `json:"cluster_keys"`
	TargetEntities []string `json:"target_entities"`
	PromptHashes   []string `json:"prompt_hashes"`
}

func mergeAllowlistStrings(base, delta []string, remove bool) []string {
	seen := make(map[string]struct{}, len(base)+len(delta))
	out := make([]string, 0, len(base)+len(delta))
	if !remove {
		for _, v := range base {
			v = strings.TrimSpace(v)
			if v != "" {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
		for _, v := range delta {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
		return out
	}
	drop := make(map[string]struct{}, len(delta))
	for _, v := range delta {
		drop[strings.TrimSpace(v)] = struct{}{}
	}
	for _, v := range base {
		if _, ok := drop[v]; !ok {
			out = append(out, v)
		}
	}
	return out
}

func (h *Handler) UpdateAntiCyberAllowlist(c *gin.Context) {
	var req allowlistAntiCyberReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}
	remove := strings.EqualFold(strings.TrimSpace(req.Action), "remove")
	cfg, err := h.mutateAntiCyberConfig(c.Request.Context(), func(cfg *anticyber.Config) error {
		cfg.Allowlist.APIKeyIDs = mergeAllowlistStrings(cfg.Allowlist.APIKeyIDs, req.APIKeyIDs, remove)
		cfg.Allowlist.GatewayUserIDs = mergeAllowlistStrings(cfg.Allowlist.GatewayUserIDs, req.GatewayUserIDs, remove)
		cfg.Allowlist.ClusterKeys = mergeAllowlistStrings(cfg.Allowlist.ClusterKeys, req.ClusterKeys, remove)
		cfg.Allowlist.TargetEntities = mergeAllowlistStrings(cfg.Allowlist.TargetEntities, req.TargetEntities, remove)
		cfg.Allowlist.PromptHashes = mergeAllowlistStrings(cfg.Allowlist.PromptHashes, req.PromptHashes, remove)
		return nil
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !remove {
		for _, ck := range req.ClusterKeys {
			proxy.DefaultAntiCyberEngine().Release(ck)
		}
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "config": cfg})
}
