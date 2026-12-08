package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// UpdatePromptFilterRuleParticipation applies a selected batch with one CAS
// write and one runtime publication. Expected definitions protect stale editors;
// this endpoint never changes expressions, weights or enabled/disabled state.
func (h *Handler) UpdatePromptFilterRuleParticipation(c *gin.Context) {
	var request struct {
		Mode  string                                `json:"mode"`
		Rules []promptfilter.BuiltinPatternOverride `json:"rules"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, promptRuleTransferLimit)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF ||
		(request.Mode != "execution" && request.Mode != "audit") || len(request.Rules) == 0 {
		writeError(c, http.StatusBadRequest, "请选择参与执行或仅审计，并提交选中规则的完整快照")
		return
	}
	defaults := promptfilter.BuiltinPatternConfigs()
	if len(request.Rules) > len(defaults) {
		writeError(c, http.StatusBadRequest, "选中的规则数量无效")
		return
	}
	h.settingsUpdateMu.Lock()
	defer h.settingsUpdateMu.Unlock()
	settings, err := h.db.GetSystemSettings(c.Request.Context())
	if err != nil || settings == nil {
		writeError(c, http.StatusInternalServerError, "读取规则配置失败")
		return
	}
	raw := strings.TrimSpace(settings.PromptFilterBuiltinOverrides)
	if raw == "" {
		raw = "[]"
	}
	overrides, err := promptfilter.ParseBuiltinPatternOverrides(raw)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "内置规则配置无效")
		return
	}
	current := make(map[string]promptfilter.BuiltinPatternOverride, len(defaults))
	original := make(map[string]promptfilter.BuiltinPatternOverride, len(defaults))
	for _, rule := range defaults {
		original[rule.Name] = promptfilter.BuiltinPatternFields(rule)
	}
	for _, rule := range promptfilter.EffectiveBuiltinPatternConfigs(overrides) {
		current[rule.Name] = promptfilter.BuiltinPatternFields(rule)
	}
	selected := make(map[string]bool, len(request.Rules))
	for _, expected := range request.Rules {
		actual, exists := current[expected.Name]
		if !exists || selected[expected.Name] {
			writeError(c, http.StatusBadRequest, "选中的内置规则不存在或重复")
			return
		}
		selected[expected.Name] = true
		if !promptfilter.BuiltinPatternOverridesEqual(actual, expected) {
			writeError(c, http.StatusConflict, "选中的规则已被其他页面或实例修改，请刷新后重新选择")
			return
		}
	}
	// Validate the entire batch before constructing or publishing any change.
	audit := request.Mode == "audit"
	next := make([]promptfilter.BuiltinPatternOverride, 0, len(overrides)+len(selected))
	for _, rule := range overrides {
		if !selected[rule.Name] {
			next = append(next, rule)
		}
	}
	for _, expected := range request.Rules {
		rule := current[expected.Name]
		rule.SignalOnly = &audit
		if audit {
			rule.Strict = false
		}
		if !promptfilter.BuiltinPatternOverridesEqual(rule, original[rule.Name]) {
			next = append(next, rule)
		}
	}
	replacement, _ := json.Marshal(next)
	swapped, err := h.db.CompareAndSwapPromptFilterBuiltinOverrides(c.Request.Context(), raw, string(replacement))
	if err != nil {
		writeError(c, http.StatusInternalServerError, "保存规则参与方式失败")
		return
	}
	if !swapped {
		writeError(c, http.StatusConflict, "规则配置已更新，请刷新后重新选择")
		return
	}
	cfg := h.store.GetPromptFilterConfig()
	cfg.BuiltinOverrides = next
	h.store.SetPromptFilterConfig(cfg)
	h.GetPromptFilterRules(c)
}
