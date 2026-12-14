package admin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/codex2api/proxy"
	"github.com/codex2api/security/antidistill"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type antiDistillValidationError struct {
	msg string
}

func (e antiDistillValidationError) Error() string { return e.msg }

type updateAntiDistillationReq struct {
	BaseRules                json.RawMessage                       `json:"base_rules"`
	BehaviorMonitorKeyIDs    *[]string                             `json:"behavior_monitor_key_ids"`
	Enabled                  *bool                                 `json:"enabled"`
	Mode                     *string                               `json:"mode"`
	BlockThreshold           *int                                  `json:"block_threshold"`
	WindowSeconds            *int                                  `json:"window_seconds"`
	DuplicateWindowSeconds   *int                                  `json:"duplicate_window_seconds"`
	DuplicateMinCount        *int                                  `json:"duplicate_min_count"`
	BurstMinRequests         *int                                  `json:"burst_min_requests"`
	ShortBurstMinRequests    *int                                  `json:"short_burst_min_requests"`
	BlockCooldownSeconds     *int                                  `json:"block_cooldown_seconds"`
	MaxTrackedActors         *int                                  `json:"max_tracked_actors"`
	BlockedUAs               *[]string                             `json:"blocked_uas"`
	AllowedUAs               *[]string                             `json:"allowed_uas"`
	GatewayUAs               *[]string                             `json:"gateway_uas"`
	MonitorProbeUAs          *[]string                             `json:"monitor_probe_uas"`
	ScriptSDKUAs             *[]string                             `json:"script_sdk_uas"`
	GatewayUserKeyIDs        *[]string                             `json:"gateway_user_key_ids"`
	AllowedAPIKeys           *[]string                             `json:"allowed_api_keys"`
	AllowedIPs               *[]string                             `json:"allowed_ips"`
	BlockStatusCode          *int                                  `json:"block_status_code"`
	BlockMessage             *string                               `json:"block_message"`
	BlockAction              *string                               `json:"block_action"`
	SoftRefusalMessage       *string                               `json:"soft_refusal_message"`
	SoftRefusalMinRepeat     *int                                  `json:"soft_refusal_min_repeat"`
	SharedProxyCIDRs         *[]string                             `json:"shared_proxy_cidrs"`
	ActorQuarantineEnabled   *bool                                 `json:"actor_quarantine_enabled"`
	NearDuplicateEnabled     *bool                                 `json:"near_duplicate_enabled"`
	NearDuplicateMaxDistance *int                                  `json:"near_duplicate_max_distance"`
	KeyAggregateEnabled      *bool                                 `json:"key_aggregate_enabled"`
	CacheEligibleMinTokens   *int                                  `json:"cache_eligible_min_tokens"`
	VirtualPipelineMode      *string                               `json:"virtual_pipeline_mode"`
	PipelineScoring          *antidistill.PipelineScoringConfig    `json:"pipeline_scoring"`
	ScoreRandomization       *antidistill.ScoreRandomizationConfig `json:"score_randomization"`
}

type antiDistillationSettings struct {
	antidistill.Config
	firstEnablePending bool
}

func (h *Handler) readAntiDistillationConfig(ctx context.Context) (antiDistillationSettings, error) {
	if h == nil || h.db == nil {
		return antiDistillationSettings{Config: proxy.CurrentAntiDistillationConfig()}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	enabled, raw, err := h.db.GetAntiDistillationSettings(ctx)
	if err != nil {
		return antiDistillationSettings{}, err
	}
	cfg, err := antidistill.ParseConfigJSON(enabled, raw)
	if err != nil {
		return antiDistillationSettings{}, err
	}
	return antiDistillationSettings{
		Config: cfg,
		firstEnablePending: !enabled && (gjson.Get(raw, "first_enable_pending").Bool() ||
			strings.TrimSpace(gjson.Get(raw, "mode").String()) == ""),
	}, nil
}

func (h *Handler) loadAntiDistillationConfig(ctx context.Context) antidistill.Config {
	cfg, err := h.readAntiDistillationConfig(ctx)
	if err != nil {
		return proxy.CurrentAntiDistillationConfig()
	}
	return cfg.Config
}

func (cfg *antiDistillationSettings) setActivation(enabled *bool, mode *string) {
	if mode != nil {
		cfg.Mode = *mode
		cfg.firstEnablePending = false
	}
	if enabled != nil {
		if *enabled && cfg.firstEnablePending {
			cfg.Mode = antidistill.ModeMonitor
			cfg.firstEnablePending = false
		}
		cfg.Enabled = *enabled
	}
}

func decodeAntiDistillationSettings(enabled bool, raw string) (antiDistillationSettings, error) {
	cfg, err := antidistill.ParseConfigJSON(enabled, raw)
	if err != nil {
		return antiDistillationSettings{}, err
	}
	return antiDistillationSettings{
		Config: cfg,
		firstEnablePending: !enabled && (gjson.Get(raw, "first_enable_pending").Bool() ||
			strings.TrimSpace(gjson.Get(raw, "mode").String()) == ""),
	}, nil
}

func encodeAntiDistillationSettings(cfg antiDistillationSettings) (string, error) {
	raw := antidistill.MarshalConfigJSON(cfg.Config)
	if cfg.firstEnablePending {
		// Editing a threshold or allowlist before activation must preserve the first-enable choice.
		return sjson.Set(raw, "first_enable_pending", true)
	}
	return raw, nil
}

func (h *Handler) mutateAntiDistillationConfig(
	ctx context.Context,
	apply func(*antiDistillationSettings) error,
) (antiDistillationSettings, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var updated antiDistillationSettings
	if h.db != nil {
		err := h.db.MutateAntiDistillationSettings(ctx, func(enabled bool, raw string) (bool, string, error) {
			cfg, err := decodeAntiDistillationSettings(enabled, raw)
			if err != nil {
				return false, "", err
			}
			previous := cfg.PipelineScoring
			if err := apply(&cfg); err != nil {
				return false, "", err
			}
			if err := antidistill.ValidateConfigUpdate(previous, cfg.Config); err != nil {
				return false, "", antiDistillValidationError{msg: err.Error()}
			}
			cfg.Config = cfg.Config.Normalize()
			encoded, err := encodeAntiDistillationSettings(cfg)
			if err != nil {
				return false, "", err
			}
			updated = cfg
			return cfg.Enabled, encoded, nil
		})
		if err != nil {
			return antiDistillationSettings{}, err
		}
		proxy.UpdateAntiDistillationConfig(updated.Config)
		return updated, nil
	}
	cfg := antiDistillationSettings{Config: proxy.CurrentAntiDistillationConfig()}
	previous := cfg.PipelineScoring
	if err := apply(&cfg); err != nil {
		return antiDistillationSettings{}, err
	}
	if err := antidistill.ValidateConfigUpdate(previous, cfg.Config); err != nil {
		return antiDistillationSettings{}, antiDistillValidationError{msg: err.Error()}
	}
	cfg.Config = cfg.Config.Normalize()
	proxy.UpdateAntiDistillationConfig(cfg.Config)
	return cfg, nil
}

func (h *Handler) saveAntiDistillationConfig(ctx context.Context, cfg antiDistillationSettings) error {
	if h.db != nil {
		raw, err := encodeAntiDistillationSettings(cfg)
		if err != nil {
			return err
		}
		if err := h.db.UpdateAntiDistillationSettings(ctx, cfg.Enabled, raw); err != nil {
			return err
		}
	}
	proxy.UpdateAntiDistillationConfig(cfg.Config)
	return nil
}

func (h *Handler) GetAntiDistillationSettings(c *gin.Context) {
	cfg := h.loadAntiDistillationConfig(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{
		"enabled": cfg.Enabled,
		"config":  cfg,
		"stats":   h.antiDistillationSnapshot(c.Request.Context()),
	})
}

func (h *Handler) UpdateAntiDistillationSettings(c *gin.Context) {
	var req updateAntiDistillationReq
	if err := c.ShouldBindJSON(&req); err != nil {
		writeError(c, http.StatusBadRequest, "请求格式错误")
		return
	}
	h.settingsUpdateMu.Lock()
	defer h.settingsUpdateMu.Unlock()
	cfg, err := h.mutateAntiDistillationConfig(c.Request.Context(), func(cfg *antiDistillationSettings) error {
		cfg.setActivation(req.Enabled, req.Mode)
		if req.BehaviorMonitorKeyIDs != nil {
			cfg.BehaviorMonitorKeyIDs = *req.BehaviorMonitorKeyIDs
		}
		if len(req.BaseRules) > 0 {
			if err := json.Unmarshal(req.BaseRules, &cfg.BaseRules); err != nil {
				return antiDistillValidationError{msg: err.Error()}
			}
		}
		if req.BlockThreshold != nil {
			cfg.BlockThreshold = *req.BlockThreshold
		}
		if req.WindowSeconds != nil {
			cfg.WindowSeconds = *req.WindowSeconds
		}
		if req.DuplicateWindowSeconds != nil {
			cfg.DuplicateWindowSeconds = *req.DuplicateWindowSeconds
		}
		if req.DuplicateMinCount != nil {
			cfg.DuplicateMinCount = *req.DuplicateMinCount
		}
		if req.BurstMinRequests != nil {
			cfg.BurstMinRequests = *req.BurstMinRequests
		}
		if req.ShortBurstMinRequests != nil {
			cfg.ShortBurstMinRequests = *req.ShortBurstMinRequests
		}
		if req.BlockCooldownSeconds != nil {
			cfg.BlockCooldownSeconds = *req.BlockCooldownSeconds
		}
		if req.MaxTrackedActors != nil {
			cfg.MaxTrackedActors = *req.MaxTrackedActors
		}
		if req.BlockedUAs != nil {
			cfg.BlockedUAs = append([]string{}, (*req.BlockedUAs)...)
		}
		if req.AllowedUAs != nil {
			cfg.AllowedUAs = append([]string{}, (*req.AllowedUAs)...)
		}
		if req.GatewayUAs != nil {
			cfg.GatewayUAs = append([]string{}, (*req.GatewayUAs)...)
		}
		if req.MonitorProbeUAs != nil {
			cfg.MonitorProbeUAs = append([]string{}, (*req.MonitorProbeUAs)...)
		}
		if req.ScriptSDKUAs != nil {
			cfg.ScriptSDKUAs = append([]string{}, (*req.ScriptSDKUAs)...)
		}
		if req.GatewayUserKeyIDs != nil {
			cfg.GatewayUserKeyIDs = *req.GatewayUserKeyIDs
		}
		if req.AllowedAPIKeys != nil {
			cfg.AllowedAPIKeys = append([]string{}, (*req.AllowedAPIKeys)...)
		}
		if req.AllowedIPs != nil {
			cfg.AllowedIPs = append([]string{}, (*req.AllowedIPs)...)
		}
		if req.BlockStatusCode != nil {
			cfg.BlockStatusCode = *req.BlockStatusCode
		}
		if req.BlockMessage != nil {
			cfg.BlockMessage = *req.BlockMessage
		}
		if req.BlockAction != nil {
			cfg.BlockAction = *req.BlockAction
		}
		if req.SoftRefusalMessage != nil {
			cfg.SoftRefusalMessage = *req.SoftRefusalMessage
		}
		if req.SoftRefusalMinRepeat != nil {
			cfg.SoftRefusalMinRepeat = *req.SoftRefusalMinRepeat
		}
		if req.SharedProxyCIDRs != nil {
			cfg.SharedProxyCIDRs = append([]string{}, (*req.SharedProxyCIDRs)...)
		}
		if req.ActorQuarantineEnabled != nil {
			cfg.ActorQuarantineEnabled = *req.ActorQuarantineEnabled
		}
		if req.NearDuplicateEnabled != nil {
			cfg.NearDuplicateEnabled = *req.NearDuplicateEnabled
		}
		if req.NearDuplicateMaxDistance != nil {
			cfg.NearDuplicateMaxDistance = *req.NearDuplicateMaxDistance
		}
		if req.KeyAggregateEnabled != nil {
			cfg.KeyAggregateEnabled = *req.KeyAggregateEnabled
		}
		if req.CacheEligibleMinTokens != nil {
			cfg.CacheEligibleMinTokens = *req.CacheEligibleMinTokens
		}
		if req.PipelineScoring != nil {
			// Keep the generated seed when the caller omits it, so saving the
			// table from the settings page does not re-roll the jitter.
			cfg.PipelineScoring = *req.PipelineScoring
		}
		if req.ScoreRandomization != nil {
			seed := cfg.ScoreRandomization.Seed
			cfg.ScoreRandomization = *req.ScoreRandomization
			if strings.TrimSpace(cfg.ScoreRandomization.Seed) == "" {
				cfg.ScoreRandomization.Seed = seed
			}
			// Without a secret seed the offsets would be reproducible by anyone
			// who knows the pipeline key, which defeats the point.
			if cfg.ScoreRandomization.Enabled && strings.TrimSpace(cfg.ScoreRandomization.Seed) == "" {
				var raw [16]byte
				if _, err := rand.Read(raw[:]); err != nil {
					return err
				}
				cfg.ScoreRandomization.Seed = hex.EncodeToString(raw[:])
			}
		}
		if req.VirtualPipelineMode != nil {
			cfg.VirtualPipelineMode = *req.VirtualPipelineMode
		}
		return nil
	})
	if err != nil {
		var valErr antiDistillValidationError
		if errors.As(err, &valErr) {
			writeError(c, http.StatusBadRequest, valErr.Error())
			return
		}
		writeError(c, http.StatusInternalServerError, "保存反蒸馏配置失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"enabled": cfg.Enabled,
		"config":  cfg.Config,
		"stats":   h.antiDistillationSnapshot(c.Request.Context()),
	})
}

func (h *Handler) GetAntiDistillationStats(c *gin.Context) {
	c.JSON(http.StatusOK, h.antiDistillationSnapshot(c.Request.Context()))
}

func (h *Handler) ResetAntiDistillationStats(c *gin.Context) {
	h.changeAntiDistillationGeneration(c, false)
}

func (h *Handler) ReleaseAntiDistillationQuarantines(c *gin.Context) {
	h.changeAntiDistillationGeneration(c, true)
}
