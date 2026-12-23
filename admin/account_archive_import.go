package admin

import (
	"archive/zip"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
)

type accountImportFileBudget struct {
	remaining int64
	files     int
}

func newAccountImportFileBudget() *accountImportFileBudget {
	return &accountImportFileBudget{remaining: importFileSizeLimitBytes, files: accountArchiveMaxFiles}
}

// Read members directly; never extract credentials into user-controlled paths.
// All documents are validated before the importer starts changing accounts.
func parseAccountCredentialArchive(reader io.ReaderAt, size int64, budgets ...*accountImportFileBudget) ([]importToken, error) {
	budget := newAccountImportFileBudget()
	if len(budgets) > 0 && budgets[0] != nil {
		budget = budgets[0]
	}
	archive, err := zip.NewReader(reader, size)
	if err != nil {
		return nil, fmt.Errorf("无法读取 ZIP，请使用未加密的 ZIP 压缩包")
	}
	if len(archive.File) > accountArchiveMaxFiles*2 {
		return nil, fmt.Errorf("ZIP 文件项过多，请分批导入")
	}
	seen := make(map[string]bool)
	var tokens []importToken
	count := 0
	for _, file := range archive.File {
		name := strings.TrimSuffix(file.Name, "/")
		if name == "" || path.IsAbs(name) || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\\:\x00") || file.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("ZIP 包含不支持的文件路径")
		}
		if file.FileInfo().IsDir() {
			continue
		}
		if strings.HasPrefix(name, "__MACOSX/") || path.Base(name) == ".DS_Store" {
			continue
		}
		if !file.Mode().IsRegular() || file.Flags&1 != 0 || !strings.EqualFold(path.Ext(name), ".json") {
			return nil, fmt.Errorf("ZIP 只能包含未加密的 JSON 授权文件")
		}
		key := strings.ToLower(name)
		if seen[key] {
			return nil, fmt.Errorf("ZIP 中存在重名文件，请检查压缩包")
		}
		seen[key] = true
		count++
		budget.files--
		if budget.files < 0 || file.UncompressedSize64 > uint64(budget.remaining) {
			return nil, fmt.Errorf("ZIP 解压内容超过 200MB 或文件数量上限，请分批导入")
		}
		member, err := file.Open()
		if err != nil {
			return nil, fmt.Errorf("无法读取 ZIP 中的授权文件")
		}
		limited := &io.LimitedReader{R: member, N: budget.remaining + 1}
		parsed, parseErr := parseImportJSONTokensStream(limited)
		readBytes := budget.remaining + 1 - limited.N
		closeErr := member.Close()
		if readBytes > budget.remaining {
			return nil, fmt.Errorf("ZIP 解压内容超过 200MB，请分批导入")
		}
		budget.remaining -= readBytes
		if parseErr != nil || closeErr != nil {
			return nil, fmt.Errorf("ZIP 中的 JSON 授权文件损坏或格式不正确")
		}
		if len(parsed) == 0 {
			return nil, fmt.Errorf("ZIP 中存在没有有效授权信息的 JSON 文件")
		}
		tokens = append(tokens, parsed...)
	}
	if count == 0 {
		return nil, fmt.Errorf("ZIP 中未找到 JSON 授权文件")
	}
	return tokens, nil
}
