package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Retain the entire SIWC grant for its own parser; none of its rotating tokens
// may enter the legacy Codex credential seed or refresh path.
func (e *jsonAccountEntry) UnmarshalJSON(data []byte) error {
	type plain jsonAccountEntry
	var value plain
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*e = jsonAccountEntry(value)
	switch {
	case strings.EqualFold(strings.TrimSpace(e.CredentialType), "chatgpt_siwc"):
		e.siwcRaw = append(json.RawMessage(nil), data...)
	case strings.EqualFold(strings.TrimSpace(e.CredentialType), auth.WebQuotaCredentialType):
		e.webQuotaRaw = append(json.RawMessage(nil), data...)
	}
	return nil
}

func finishImportJSON(dec *json.Decoder, closing json.Delim) error {
	token, err := dec.Token()
	if err != nil || token != closing {
		return errors.New("invalid import json")
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("invalid import json")
	}
	return nil
}

// The same entry converter handles flat exports, {accounts:[...]}, sub2api
// credentials wrappers and Codex auth.json's tokens object, including mixtures.
func nestedImportAccountEntry(entry jsonAccountEntry) *jsonAccountEntry {
	nested := entry.Credentials
	if nested == nil {
		nested = entry.Tokens
	}
	if nested == nil {
		return nil
	}
	copy := *nested
	copy.Name = firstNonEmpty(entry.Name, copy.Name)
	copy.Email = firstNonEmpty(copy.Email, entry.Email)
	if entry.ProxyURL != "" {
		copy.ProxyURL, copy.ProxyLabel, copy.ProxyEnabled = entry.ProxyURL, entry.ProxyLabel, entry.ProxyEnabled
	}
	if entry.SkipWarmTier != nil {
		copy.SkipWarmTier = entry.SkipWarmTier
	}
	return &copy
}

func siwcJSONImportToken(entry jsonAccountEntry) importToken {
	token := importToken{name: firstNonEmpty(entry.Name, entry.Email), email: entry.Email, proxyURL: entry.ProxyURL, proxyLabel: entry.ProxyLabel, proxyEnabled: entry.ProxyEnabled}
	var credential auth.SIWCCredentials
	if json.Unmarshal(entry.siwcRaw, &credential) != nil {
		token.siwcError = "SIWC 授权格式不正确，请使用完整 JSON 导出文件"
		return token
	}
	credential.Type = "chatgpt_siwc"
	credential.Email = strings.TrimSpace(firstNonEmpty(credential.Email, entry.Email))
	credential.ClientID = strings.TrimSpace(credential.ClientID)
	credential.Subject = strings.TrimSpace(credential.Subject)
	credential.AccessToken = strings.TrimSpace(credential.AccessToken)
	credential.RefreshToken = strings.TrimSpace(credential.RefreshToken)
	switch {
	case credential.Issuer != auth.SIWCIssuer:
		token.siwcError = "SIWC issuer 无效"
	case credential.ClientID == "" || credential.ClientID == auth.SIWCDynamicClientID || credential.Subject == "":
		token.siwcError = "SIWC 缺少已授权的 client_id 或 subject"
	case credential.Email == "":
		token.siwcError = "SIWC 缺少 email，无法自动合并父账号"
	case credential.AccessToken == "" && credential.RefreshToken == "":
		token.siwcError = "SIWC 缺少 access_token 和 refresh_token"
	}
	if len(entry.AgentSettings) > 0 && string(entry.AgentSettings) != "null" {
		settings := database.SIWCAgentSettings{Enabled: true}
		if json.Unmarshal(entry.AgentSettings, &settings) != nil || len([]rune(settings.Label)) > 80 || auth.ValidateCodexRouteModels(settings.Models) != nil {
			token.siwcError = "SIWC 智能体设置无效"
		} else {
			token.siwcAgentSettings = &settings
		}
	}
	if token.siwcError == "" {
		token.siwc = &credential
		token.email = credential.Email
	}
	return token
}

type siwcImportOutcome struct {
	total, success, updated, duplicate, failed int
	createdIDs                                 []int64
	warnings                                   []string
}

func (o *siwcImportOutcome) warn(message string) {
	if len(o.warnings) < 12 {
		o.warnings = append(o.warnings, message)
	}
}

func siwcCredentialTime(v *auth.SIWCCredentials) time.Time {
	if !v.SavedAt.IsZero() {
		return v.SavedAt
	}
	return v.ExpiresAt
}

func siwcCredentialNewer(next, previous *auth.SIWCCredentials) bool {
	if !next.SavedAt.IsZero() && !previous.SavedAt.IsZero() {
		return next.SavedAt.After(previous.SavedAt)
	}
	if !next.ExpiresAt.IsZero() && !previous.ExpiresAt.IsZero() {
		return next.ExpiresAt.After(previous.ExpiresAt)
	}
	return siwcCredentialTime(previous).IsZero() && !siwcCredentialTime(next).IsZero()
}

// Process SIWC grants first so a mixed batch has a parent before its native
// credentials are attached. Existing parents retain their route/proxy/settings.
func (h *Handler) importSIWCGrants(c *gin.Context, tokens []importToken, settings importSettings, affected *importedAccountIDs) ([]importToken, siwcImportOutcome) {
	var grants, webQuotas, remaining []importToken
	for _, token := range tokens {
		switch {
		case token.siwc != nil || token.siwcError != "":
			grants = append(grants, token)
		case token.webQuota != nil || token.webQuotaError != "":
			webQuotas = append(webQuotas, token)
		default:
			remaining = append(remaining, token)
		}
	}
	out := siwcImportOutcome{total: len(grants) + len(webQuotas)}
	if out.total == 0 {
		return remaining, out
	}
	setupSSE(c)
	sendImportEvent(c, importEvent{Type: "progress", Total: len(tokens)})
	lastProgress := time.Now()
	completed := 0
	reportProgress := func(force bool) {
		completed++
		if force || time.Since(lastProgress) >= importProgressInterval || completed == out.total {
			sendImportEvent(c, importEvent{Type: "progress", Current: completed, Total: len(tokens), Success: out.success, Updated: out.updated, Duplicate: out.duplicate, Failed: out.failed})
			lastProgress = time.Now()
		}
	}
	if len(grants) > 0 {
		// Prefer the newest copy of each client without reordering distinct grants
		// (the first new grant determines a new parent's initial proxy).
		newest := make(map[string]int)
		for i, token := range grants {
			if token.siwc == nil {
				continue
			}
			previous, ok := newest[token.siwc.ClientID]
			if !ok || siwcCredentialNewer(token.siwc, grants[previous].siwc) {
				newest[token.siwc.ClientID] = i
			}
		}
		for i, token := range grants {
			if token.siwc == nil {
				continue
			}
			if best, ok := newest[token.siwc.ClientID]; ok {
				grants[i], grants[best] = grants[best], grants[i]
				delete(newest, token.siwc.ClientID)
			}
		}
		for i, token := range grants {
			if token.siwcError != "" {
				out.failed++
				out.warn(fmt.Sprintf("SIWC 第 %d 项：%s", i+1, token.siwcError))
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				id, created, duplicate, warning, err := h.importSIWCGrant(ctx, token.siwc, settings.proxyForToken(token), importGroupIDsFromContext(c), token.siwcAgentSettings)
				cancel()
				if err != nil {
					out.failed++
					out.warn(fmt.Sprintf("SIWC 第 %d 项：%s", i+1, err.Error()))
				} else {
					affected.add(id)
					if duplicate {
						out.duplicate++
					} else if created {
						out.success++
						out.createdIDs = append(out.createdIDs, id)
					} else {
						out.updated++
					}
					if warning != "" {
						out.warn(fmt.Sprintf("SIWC 第 %d 项：%s", i+1, warning))
					}
				}
			}
			reportProgress(i+1 == len(grants) && len(webQuotas) == 0)
		}
	}
	for i, token := range webQuotas {
		if token.webQuotaError != "" {
			out.failed++
			out.warn(fmt.Sprintf("网页版额度凭据第 %d 项：%s", i+1, token.webQuotaError))
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			id, duplicate, err := h.attachWebQuotaByEmail(ctx, token.webQuota)
			cancel()
			if err != nil {
				out.failed++
				out.warn(fmt.Sprintf("网页版额度凭据第 %d 项：%s", i+1, err.Error()))
			} else {
				affected.add(id)
				if duplicate {
					out.duplicate++
				} else {
					out.updated++
				}
			}
		}
		reportProgress(i+1 == len(webQuotas))
	}
	h.invalidateAccountSnapshotCaches()
	return remaining, out
}

// Use the same lock as native OAuth upserts so concurrent mixed uploads cannot
// insert a native parent between the SIWC email lookup and account publication.
func (h *Handler) importSIWCGrant(ctx context.Context, credential *auth.SIWCCredentials, proxyURL string, groupIDs []int64, agentSettings ...*database.SIWCAgentSettings) (accountID int64, created, duplicate bool, warning string, err error) {
	h.mergeDuplicateMu.Lock()
	defer h.mergeDuplicateMu.Unlock()
	fields, err := auth.SIWCCredentialFields(credential)
	if err != nil {
		return 0, false, false, "", errors.New("无法解析 SIWC 授权")
	}
	record, err := h.db.GetSIWCRecordByClientID(ctx, credential.ClientID)
	newRegistration := errors.Is(err, sql.ErrNoRows)
	registrationID := ""
	if newRegistration {
		id := uuid.NewString()
		registrationID = id
		_, accountID, _, err = h.db.SaveNewSIWCAuthorization(ctx, &database.SIWCRecord{ID: id, ClientID: credential.ClientID, Subject: credential.Subject, Credentials: fields, ProxyURL: proxyURL}, 0)
		if err != nil {
			return 0, false, false, "", err
		}
		row, rowErr := h.db.GetAccountByID(ctx, accountID)
		if rowErr == nil {
			created = row.CredentialFamilyID == "siwc_"+id
		} else {
			warning = "授权已保存，读取父账号信息失败，请刷新列表"
		}
	} else if err != nil {
		return 0, false, false, "", errors.New("读取已有 SIWC 授权失败")
	} else {
		recovered := false
		previous, decodeErr := auth.SIWCCredentialsFromRecord(record)
		if decodeErr != nil {
			return 0, false, false, "", errors.New("已有 SIWC 授权无法读取")
		}
		if previous.Subject != credential.Subject || !strings.EqualFold(strings.TrimSpace(previous.Email), credential.Email) {
			return 0, false, false, "", errors.New("同一 client_id 的邮箱或 subject 不一致，未覆盖已有授权")
		}
		accountID, err = h.db.SIWCAccountID(ctx, record.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, false, false, "", errors.New("已有 SIWC 授权未关联有效父账号")
		}
		_, parentErr := h.db.GetAccountByID(ctx, accountID)
		if parentErr != nil && !errors.Is(parentErr, sql.ErrNoRows) {
			return 0, false, false, "", errors.New("读取父账号失败，请稍后重新导入")
		}
		if errors.Is(parentErr, sql.ErrNoRows) {
			accountID, created, err = h.db.RecoverSIWCImportAccount(ctx, record.ID, proxyURL)
			if err != nil {
				if errors.Is(err, database.ErrSIWCBusy) {
					return 0, false, false, "", errors.New("该授权正在刷新，请稍后重新导入")
				}
				return 0, false, false, "", err
			}
			recovered = true
		}
		if previous.AccessToken == credential.AccessToken && previous.RefreshToken == credential.RefreshToken && previous.IDToken == credential.IDToken {
			duplicate = true
		} else if !siwcCredentialNewer(credential, previous) {
			duplicate = true
			warning = "凭据时间未更新，已保留服务器当前授权；请使用最新导出文件"
		} else {
			claimed, claimErr := h.db.ClaimSIWCRecord(ctx, record.ID, record.Revision)
			if claimErr != nil {
				return 0, false, false, "", errors.New("该授权正在刷新或已更新，请稍后重新导入")
			}
			defer func() {
				releaseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = h.db.ReleaseSIWCRecord(releaseCtx, claimed)
			}()
			if err = h.db.SaveSIWCRecord(ctx, claimed, fields, record.ProxyURL); err != nil {
				return 0, false, false, "", errors.New("保存 SIWC 授权失败，未覆盖当前凭据")
			}
		}
		if recovered {
			duplicate = false // The binding changed even when the tokens did not.
		}
	}
	// Restore portable child settings only for a new grant. Importing a backup
	// over an existing grant must not undo a local disable or configuration edit.
	if newRegistration && len(agentSettings) > 0 && agentSettings[0] != nil {
		settings := *agentSettings[0]
		// Imported server-local IDs must never redirect an existing grant.
		patch := map[string]interface{}{"label": settings.Label, "enabled": settings.Enabled, "allowed_models": settings.Models, "models": settings.Catalog, "model_catalog_updated_at": settings.CatalogAt}
		if settingsErr := h.db.PatchSIWCAgent(ctx, accountID, registrationID, patch); settingsErr != nil {
			warning = "授权已保存，但智能体设置恢复失败，请检查该智能体配置"
		}
	}
	if created {
		if groupErr := h.bindImportedAccountGroups(ctx, []int64{accountID}, groupIDs); groupErr != nil {
			warning = "授权已保存，但分组绑定失败: " + groupErr.Error()
		}
	}
	if err = h.reloadSIWCAccount(ctx, accountID); err != nil {
		warning = "授权已保存，运行时加载失败，请刷新账号列表"
	}
	if !duplicate {
		kind := "updated"
		if created {
			kind = "added"
		}
		h.db.InsertAccountEventAsync(accountID, kind, "import_siwc")
	}
	return accountID, created, duplicate, warning, nil
}
