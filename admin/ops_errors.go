package admin

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
)

const opsErrorExportMaxBytes = 256 << 20
const opsErrorExportMaxGroups = 10000

var errOpsErrorExportLimit = errors.New("错误日志导出超过大小或分组限制，请缩小时间范围或增加筛选")

func parseOpsErrorSelection(c *gin.Context, filter *database.UsageLogFilter) bool {
	if filter.End.Before(filter.Start) || filter.End.Sub(filter.Start) > 31*24*time.Hour {
		writeError(c, http.StatusBadRequest, "错误日志时间范围必须在 31 天以内，开始不能晚于结束")
		return false
	}
	for name, target := range map[string]*[]int64{"ids": &filter.IDs, "group_ids": &filter.ErrorGroupIDs} {
		raw, present := c.GetQuery(name)
		if !present {
			continue
		}
		parts := strings.Split(raw, ",")
		if len(parts) > 500 {
			writeError(c, http.StatusBadRequest, "一次最多选择 500 条记录或错误组")
			return false
		}
		seen := make(map[int64]bool)
		for _, part := range parts {
			id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
			if err != nil || id <= 0 {
				writeError(c, http.StatusBadRequest, name+" 必须为正整数 ID 列表")
				return false
			}
			if !seen[id] {
				*target = append(*target, id)
				seen[id] = true
			}
		}
	}
	if len(filter.IDs) > 0 && len(filter.ErrorGroupIDs) > 0 {
		writeError(c, http.StatusBadRequest, "不能同时选择单条记录和错误组")
		return false
	}
	return true
}

func (h *Handler) GetOpsErrorLogs(c *gin.Context) {
	filter, ok := parseOpsErrorLogFilter(c, true)
	if !ok || !parseOpsErrorSelection(c, &filter) {
		return
	}
	grouped, ok := parseUsageLogBoolFilter(c, "grouped")
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	c.Header("Cache-Control", "no-store")
	if grouped != nil && *grouped {
		page, err := h.db.ListOpsErrorGroups(ctx, filter)
		if err != nil {
			writeInternalError(c, err)
			return
		}
		c.JSON(http.StatusOK, page)
		return
	}
	page, err := h.db.ListUsageLogsByTimeRangePaged(ctx, filter)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	c.JSON(http.StatusOK, page)
}

// ExportOpsErrorLogs writes a complete gzip file before returning it. Reads are
// streamed and grouping retains only bounded summaries, never all diagnostics.
func (h *Handler) ExportOpsErrorLogs(c *gin.Context) {
	filter, ok := parseOpsErrorLogFilter(c, false)
	if !ok || !parseOpsErrorSelection(c, &filter) {
		return
	}
	excluded, excludedSet, ok := parseExcludedStatusCodes(c.Query("exclude_status"))
	if !ok {
		writeError(c, http.StatusBadRequest, "exclude_status 参数无效")
		return
	}
	dedupe, ok := parseUsageLogBoolFilter(c, "dedupe")
	if !ok {
		return
	}
	if !h.usageLogExportBusy.CompareAndSwap(false, true) {
		writeError(c, http.StatusConflict, "已有日志正在导出，请等待完成后重试")
		return
	}
	defer h.usageLogExportBusy.Store(false)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Minute)
	defer cancel()
	snapshot, err := h.db.UsageLogExportSnapshot(ctx)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	filter.SnapshotID = &snapshot
	file, err := os.CreateTemp("", "codex2api-ops-errors-*.json.gz")
	if err != nil {
		writeInternalError(c, err)
		return
	}
	defer func() { _ = file.Close(); _ = os.Remove(file.Name()) }()
	limited := &opsErrorExportWriter{writer: file, remaining: opsErrorExportMaxBytes}
	compressed, err := gzip.NewWriterLevel(limited, gzip.BestSpeed)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	err = h.writeOpsErrorExport(ctx, compressed, filter, dedupe == nil || *dedupe, excluded, excludedSet)
	closeErr := compressed.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		if errors.Is(err, errOpsErrorExportLimit) {
			writeError(c, http.StatusRequestEntityTooLarge, err.Error())
		} else {
			writeInternalError(c, err)
		}
		return
	}
	info, err := file.Stat()
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	if err != nil {
		writeInternalError(c, err)
		return
	}
	filename := "ops-errors-" + time.Now().UTC().Format("20060102-150405") + ".json.gz"
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	// This is a gzip attachment, not Content-Encoding; browsers must save it compressed.
	c.DataFromReader(http.StatusOK, info.Size(), "application/gzip", file, nil)
}

type opsErrorExportWriter struct {
	writer    io.Writer
	remaining int64
}

func (writer *opsErrorExportWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > writer.remaining {
		return 0, errOpsErrorExportLimit
	}
	n, err := writer.writer.Write(data)
	writer.remaining -= int64(n)
	return n, err
}

func (h *Handler) writeOpsErrorExport(ctx context.Context, writer io.Writer, filter database.UsageLogFilter, dedupe bool, excluded []int, excludedSet map[int]bool) error {
	summary := buildOpsErrorExportFile(nil, filter, dedupe, excluded, excludedSet)
	metadata, err := marshalOpsErrorExportValue(map[string]any{
		"version": 2, "generated_at": summary.GeneratedAt, "range": summary.Range,
		"filters": summary.Filters, "options": summary.Options, "selected_ids": filter.IDs,
		"selected_group_ids": filter.ErrorGroupIDs, "snapshot_id": filter.SnapshotID,
	})
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "%s,\"logs\":[", metadata[:len(metadata)-1]); err != nil {
		return err
	}
	groups := make(map[string]int)
	err = h.db.WalkUsageLogsForExport(ctx, &filter, func(entry *database.UsageLogExportEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		summary.TotalMatched++
		if excludedSet[entry.StatusCode] {
			summary.ExcludedCount++
			return nil
		}
		key := database.OpsErrorSignature(entry.UsageLog)
		if index, exists := groups[key]; exists {
			summary.Errors[index].merge(entry.UsageLog)
			if dedupe {
				summary.DuplicatesRemoved++
				return nil
			}
		} else {
			if len(groups) >= opsErrorExportMaxGroups {
				return errOpsErrorExportLimit
			}
			groups[key] = len(summary.Errors)
			summary.Errors = append(summary.Errors, newOpsErrorExportEntry(entry.UsageLog))
		}
		entry.Diagnostics = proxy.EnrichWebsocketLifecycle(entry.Diagnostics)
		payload, err := marshalOpsErrorExportValue(struct {
			*database.UsageLogExportEntry
			GroupKey string `json:"group_key"`
		}{entry, key})
		if err != nil {
			return err
		}
		if summary.ExportedCount > 0 {
			if _, err = io.WriteString(writer, ","); err != nil {
				return err
			}
		}
		if _, err = writer.Write(payload); err != nil {
			return err
		}
		summary.ExportedCount++
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(summary.Errors, func(i, j int) bool { return summary.Errors[i].Occurrences > summary.Errors[j].Occurrences })
	footer, err := marshalOpsErrorExportValue(map[string]any{
		"errors": summary.Errors, "total_matched": summary.TotalMatched, "excluded_count": summary.ExcludedCount,
		"exported_records": summary.ExportedCount, "duplicates_removed": summary.DuplicatesRemoved, "complete": true,
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(writer, "],%s\n", footer[1:])
	return err
}

func marshalOpsErrorExportValue(value any) ([]byte, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var decoded any
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, err
	}
	return json.Marshal(sanitizeUsageExportValue(decoded, 0))
}
