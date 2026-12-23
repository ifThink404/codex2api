package admin

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const accountArchiveMaxFiles = 20000

type accountCredentialFile struct {
	name  string
	value any
}

func accountArchiveDirectory(row *database.AccountRow) string {
	name := strings.TrimSpace(row.GetCredential("email"))
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, name)
	name = strings.Trim(name, ". ")
	if len([]rune(name)) > 120 {
		name = string([]rune(name)[:120])
	}
	stem := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	devicePort := len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9'
	if name == "" || stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || devicePort {
		return fmt.Sprintf("account-%d", row.ID)
	}
	return name
}

// Every registration is exported, even when the parent currently uses Codex/BPS
// or a child is disabled. Tokens are read without refreshing or rotating them.
func (h *Handler) accountCredentialFiles(ctx context.Context, rows []*database.AccountRow, proxies exportProxyResolver, selectedAgents map[string]bool) ([]accountCredentialFile, error) {
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	agents, err := h.db.ListSIWCAgentsForAccounts(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("读取 SIWC 授权失败，请刷新后重试")
	}
	files := make([]accountCredentialFile, 0, len(rows))
	used, found := make(map[string]bool), make(map[string]bool)
	for _, row := range rows {
		dir := accountArchiveDirectory(row)
		if used[strings.ToLower(dir)] {
			dir += "-" + strconv.FormatInt(row.ID, 10)
		}
		for used[strings.ToLower(dir)] {
			dir += "_"
		}
		used[strings.ToLower(dir)] = true
		if len(selectedAgents) == 0 {
			native := *row
			if strings.EqualFold(row.GetCredential("upstream_type"), auth.UpstreamSIWC) {
				native.Credentials = make(map[string]any, len(row.Credentials))
				for key, value := range row.Credentials {
					native.Credentials[key] = value
				}
				delete(native.Credentials, "upstream_type")
			}
			if entry, ok := accountRowToExportEntry(&native, proxies); ok {
				name := "codex.json"
				if isGrokAccountRow(row) {
					name = "grok.json"
				}
				files = append(files, accountCredentialFile{path.Join(dir, name), entry})
			}
		}
		for i, agent := range agents[row.ID] {
			if len(selectedAgents) > 0 && !selectedAgents[agent.Record.ID] {
				continue
			}
			credential, err := auth.SIWCCredentialsFromRecord(agent.Record)
			if err != nil {
				return nil, fmt.Errorf("读取 SIWC 授权失败，请刷新后重试")
			}
			fields, err := auth.SIWCCredentialFields(credential)
			if err != nil {
				return nil, fmt.Errorf("读取 SIWC 授权失败，请刷新后重试")
			}
			settings := agent.Settings
			settings.ProxyID, settings.LocalProxyID = 0, 0 // Site-local proxy IDs are not portable.
			settings.ProxyIDs, settings.LocalProxyIDs = nil, nil
			fields["agent_settings"] = settings
			if proxyURL, label, enabled := proxies.resolve(row.ProxyURL); proxyURL != "" {
				fields["proxy_url"], fields["proxy_label"], fields["proxy_enabled"] = proxyURL, label, enabled
			}
			files = append(files, accountCredentialFile{path.Join(dir, fmt.Sprintf("siwc-%02d.json", i+1)), fields})
			found[agent.Record.ID] = true
		}
		if len(files) > accountArchiveMaxFiles {
			return nil, fmt.Errorf("一次最多导出 %d 份授权文件，请分批选择", accountArchiveMaxFiles)
		}
	}
	for id := range selectedAgents {
		if !found[id] {
			return nil, fmt.Errorf("选中的智能体已删除或不属于所选父账号，请刷新后重试")
		}
	}
	return files, nil
}

func writeAccountCredentialFiles(c *gin.Context, files []accountCredentialFile, archive bool) {
	if !archive {
		entries := make([]any, 0, len(files))
		for _, file := range files {
			entries = append(entries, file.value)
		}
		writeSecretResponseHeaders(c)
		c.JSON(http.StatusOK, entries)
		return
	}
	if len(files) == 0 {
		writeError(c, http.StatusNotFound, "未找到可导出的账号授权")
		return
	}
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	defer writer.Close()
	var total int
	for _, file := range files {
		body, err := json.MarshalIndent(file.value, "", "  ")
		total += len(body) + 1
		if err != nil || total > importFileSizeLimitBytes {
			writeError(c, http.StatusBadRequest, "导出内容超过 200MB 或无法编码，请分批选择")
			return
		}
		entry, err := writer.Create(file.name)
		if err == nil {
			_, err = entry.Write(append(body, '\n'))
		}
		if err != nil {
			writeError(c, http.StatusInternalServerError, "生成账号压缩包失败")
			return
		}
	}
	if err := writer.Close(); err != nil {
		writeError(c, http.StatusInternalServerError, "生成账号压缩包失败")
		return
	}
	writeSecretResponseHeaders(c)
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="codex2api-accounts-%s.zip"`, time.Now().UTC().Format("20060102-150405")))
	c.Data(http.StatusOK, "application/zip", buffer.Bytes())
}
