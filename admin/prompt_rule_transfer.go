package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

const promptRuleTransferLimit = 8 << 20

type promptRuleBundle struct {
	Format           string                                `json:"format"`
	Version          int                                   `json:"version"`
	CustomPatterns   []promptfilter.PatternConfig          `json:"custom_patterns"`
	BuiltinOverrides []promptfilter.BuiltinPatternOverride `json:"builtin_overrides"`
	DisabledPatterns []string                              `json:"disabled_patterns"`
}

func promptRuleSnapshot(settings *database.SystemSettings) [3]string {
	raw := [3]string{settings.PromptFilterCustomPatterns, settings.PromptFilterBuiltinOverrides, settings.PromptFilterDisabledPatterns}
	for i := range raw {
		raw[i] = strings.TrimSpace(raw[i])
		if raw[i] == "" {
			raw[i] = "[]"
		}
	}
	return raw
}

func promptRuleRevision(raw [3]string) string {
	data, _ := json.Marshal(raw)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (h *Handler) ExportPromptFilterRules(c *gin.Context) {
	settings, err := h.db.GetSystemSettings(c.Request.Context())
	if err != nil || settings == nil {
		writeError(c, 500, "读取规则失败")
		return
	}
	raw := promptRuleSnapshot(settings)
	bundle := promptRuleBundle{Format: "codex2api-prompt-rules", Version: 1}
	for i, dest := range []any{&bundle.CustomPatterns, &bundle.BuiltinOverrides, &bundle.DisabledPatterns} {
		if json.Unmarshal([]byte(raw[i]), dest) != nil {
			writeError(c, 500, "已保存的规则格式无效")
			return
		}
	}
	if bundle.CustomPatterns == nil {
		bundle.CustomPatterns = []promptfilter.PatternConfig{}
	}
	if bundle.BuiltinOverrides == nil {
		bundle.BuiltinOverrides = []promptfilter.BuiltinPatternOverride{}
	}
	if bundle.DisabledPatterns == nil {
		bundle.DisabledPatterns = []string{}
	}
	c.JSON(200, gin.H{"bundle": bundle, "revision": promptRuleRevision(raw)})
}

func validatePromptRuleBundle(bundle promptRuleBundle) error {
	if bundle.Format != "codex2api-prompt-rules" || bundle.Version != 1 {
		return fmt.Errorf("不支持的规则文件格式或版本")
	}
	if bundle.CustomPatterns == nil || bundle.BuiltinOverrides == nil || bundle.DisabledPatterns == nil {
		return fmt.Errorf("规则文件缺少规则集合，空集合请使用 []")
	}
	if err := promptfilter.ValidateCustomPatterns(bundle.CustomPatterns); err != nil {
		return err
	}
	known := make(map[string]bool)
	for _, rule := range promptfilter.BuiltinPatternConfigs() {
		known[rule.Name] = true
	}
	seen := make(map[string]bool)
	for _, rule := range bundle.BuiltinOverrides {
		if seen[rule.Name] {
			return fmt.Errorf("重复的内置规则：%s", rule.Name)
		}
		seen[rule.Name] = true
		if err := promptfilter.ValidateBuiltinPatternOverride(rule); err != nil {
			return err
		}
	}
	seen = make(map[string]bool)
	for _, name := range bundle.DisabledPatterns {
		if !known[name] || seen[name] {
			return fmt.Errorf("未知或重复的停用内置规则：%s", name)
		}
		seen[name] = true
	}
	return nil
}

func (h *Handler) ImportPromptFilterRules(c *gin.Context) {
	var request struct {
		Bundle           promptRuleBundle `json:"bundle"`
		ExpectedRevision string           `json:"expected_revision"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, promptRuleTransferLimit)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeError(c, 400, "规则文件无效、含未知字段或超过 8 MiB")
		return
	}
	if decoder.Decode(new(any)) != io.EOF || request.ExpectedRevision == "" {
		writeError(c, 400, "请提交完整规则文件及当前规则版本")
		return
	}
	if err := validatePromptRuleBundle(request.Bundle); err != nil {
		writeError(c, 400, err.Error())
		return
	}
	h.settingsUpdateMu.Lock()
	defer h.settingsUpdateMu.Unlock()
	settings, err := h.db.GetSystemSettings(c.Request.Context())
	if err != nil || settings == nil {
		writeError(c, 500, "读取规则失败")
		return
	}
	expected := promptRuleSnapshot(settings)
	if promptRuleRevision(expected) != request.ExpectedRevision {
		writeError(c, 409, "规则已被其他页面或实例修改，请重新选择文件并确认导入")
		return
	}
	bundle := request.Bundle
	var replacement [3]string
	for i, value := range []any{bundle.CustomPatterns, bundle.BuiltinOverrides, bundle.DisabledPatterns} {
		data, err := json.Marshal(value)
		if err != nil {
			writeError(c, 400, "规则内容无效")
			return
		}
		replacement[i] = string(data)
	}
	swapped, err := h.db.CompareAndSwapPromptRules(c.Request.Context(), expected, replacement)
	if err != nil {
		writeError(c, 500, "导入规则失败")
		return
	}
	if !swapped {
		writeError(c, 409, "规则已更新，请重新选择文件并确认导入")
		return
	}
	cfg := h.store.GetPromptFilterConfig()
	cfg.CustomPatterns, cfg.BuiltinOverrides, cfg.DisabledPatterns = bundle.CustomPatterns, bundle.BuiltinOverrides, bundle.DisabledPatterns
	h.store.SetPromptFilterConfig(cfg)
	h.GetPromptFilterRules(c)
}
