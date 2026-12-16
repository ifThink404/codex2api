package admin

import (
	"context"
	"log"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
)

type accountPageStatsItem struct {
	RequestCounts *accountPageCounts  `json:"request_counts,omitempty"`
	Usage5hDetail *accountUsageWindow `json:"usage_5h_detail,omitempty"`
	Usage7dDetail *accountUsageWindow `json:"usage_7d_detail,omitempty"`
	// UsageTodayDetail 是"今日"(服务器时区当天 0 点起)的网关侧聚合。
	// 与 5h/7d 不同,这个字段对每个请求到的账号都必下发:零值代表
	// "今天没跑过",缺字段才代表"还没加载",前端据此区分 0 和占位。
	UsageTodayDetail *accountUsageWindow `json:"usage_today_detail,omitempty"`
	Billed5h         *float64            `json:"billed_5h,omitempty"`
	Billed7d         *float64            `json:"billed_7d,omitempty"`
	Billed5hResetAt  string              `json:"billed_5h_reset_at,omitempty"`
	Billed7dResetAt  string              `json:"billed_7d_reset_at,omitempty"`
	Billed5hStartAt  string              `json:"billed_5h_start_at,omitempty"`
	Billed7dStartAt  string              `json:"billed_7d_start_at,omitempty"`
	// OfficialUSD 是官方结算口径的累计成本（本地快照全窗口，默认一年）。
	// 与上面按本地日志算的 Billed7d 是两套账：网关只看得到自己转发的请求，
	// 官方账单还含用户直接用官方客户端的消耗。读的是快照表，不打上游。
	OfficialUSD *float64 `json:"official_usd,omitempty"`
	// OfficialUSD7d 是 OfficialUSD 的兼容别名。列表徽章已改为「官方结算」，
	// 不再只展示 7 天；旧前端仍读这个字段。
	OfficialUSD7d *float64 `json:"official_usd_7d,omitempty"`
	// OfficialUsageSynced 表示官方快照已成功同步过、但上游窗口内没有数据
	//（官方统计有滞后，或账号没有官方客户端消耗）。前端据此显示静态占位
	// 并停止重拉，而不是把「暂无数据」当成「还在加载」无限转圈。
	OfficialUsageSynced bool `json:"official_usage_synced,omitempty"`
}

// GetAccountPageStats loads log-derived usage and billing values after the
// visible account page has rendered. The request is strictly bounded to one
// page, avoiding any pool-wide aggregation on the first-screen path.
func (h *Handler) GetAccountPageStats(c *gin.Context) {
	ids, err := parseAccountListIDs(c.Query("ids"))
	if err != nil {
		writeError(c, http.StatusBadRequest, "ids 参数无效")
		return
	}
	if len(ids) == 0 {
		c.JSON(http.StatusOK, gin.H{"stats": map[int64]accountPageStatsItem{}})
		return
	}
	if len(ids) > accountListPageMax {
		writeError(c, http.StatusBadRequest, "ids 最多允许 500 个")
		return
	}
	if c.Query("view") == "periods" {
		h.getAccountCalendarStats(c, ids)
		return
	}

	view := c.Query("view")
	timeout := 10 * time.Second
	display := view == "display" && h.db.Driver() == "postgres"
	// This background panel never gates the first row. A single, cancelable
	// aggregate may span hundreds of accounts. Keep the legacy API budget.
	if display {
		timeout = 25 * time.Second
	} else if view == "counts" && h.db.Driver() == "postgres" {
		timeout = 14 * time.Second
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
	defer cancel()
	if c.Query("view") == "counts" {
		h.getAccountPageCounts(c, ctx, ids)
		return
	}
	if c.Query("view") == "official" {
		stats := make(map[int64]accountPageStatsItem, len(ids))
		h.addOfficialPageStats(ctx, ids, stats)
		c.JSON(http.StatusOK, gin.H{"stats": stats})
		return
	}
	now := time.Now()
	slices.Sort(ids)
	windows := h.accountBillingWindowsAt(ids, now, false)
	load := func(shared context.Context) (map[int64]accountPageStatsItem, bool, error) {
		return h.loadAccountPageUsage(shared, ids, windows, now, display)
	}
	var stats map[int64]accountPageStatsItem
	var version, revision string
	var versionErr error
	fresh := c.Query("fresh") == "1"
	if display {
		// A rolling dashboard poll should not restart the aggregate on every
		// ingestion batch. Include anchor, credential and log-reset changes.
		version, revision, versionErr = h.db.AccountDisplayReadVersions(ctx, ids)
		version = "display/" + version
	} else {
		version, versionErr = h.db.AccountPageStatsVersion(ctx, ids, true)
	}
	if versionErr == nil {
		key := accountStatsReadKey(ids, windows, database.StartOfDay(now), version, h.reqCountGeneration.Load())
		if display {
			stats, err = h.pageUsageCache.readScoped(ctx, key+"/"+revision, key, accountPageStatsTTL, fresh, accountPageCacheEntries, timeout, load)
		} else {
			stats, err = h.pageUsageCache.read(ctx, key, version != "", fresh, load)
		}
	} else {
		stats, _, err = load(ctx)
	}
	if err != nil {
		writeInternalError(c, err)
		return
	}
	// Official settlement has its own update cadence. Never mutate the shared
	// gateway snapshot or hide official results behind its freshness interval.
	stats = maps.Clone(stats)
	// Small pages and SQLite retain their indexed queries. Return the same
	// shape for the display view without moving that work to the first row.
	if view == "display" && stats[ids[0]].RequestCounts == nil {
		if counts, countErr := h.pageRequestCounts(ctx, ids, fresh); countErr == nil {
			setDisplayCounts(stats, counts)
		} else {
			log.Printf("获取账号页请求计数失败: %v", countErr)
		}
	}
	h.addOfficialPageStats(ctx, ids, stats)
	c.JSON(http.StatusOK, gin.H{"stats": stats})
}

func setDisplayCounts(items map[int64]accountPageStatsItem, counts map[int64]*database.AccountRequestCount) {
	for id, item := range items {
		entry := displayAccountCounts(counts[id])
		item.RequestCounts = &entry
		items[id] = item
	}
}

func (h *Handler) loadAccountPageUsage(ctx context.Context, ids []int64, billingWindows []database.AccountBillingWindow, now time.Time, combined bool) (map[int64]accountPageStatsItem, bool, error) {
	if combined && len(ids) >= 4 {
		page, err := h.db.GetAccountPageDisplayUsage(ctx, ids, now, billingWindows)
		if err == nil {
			items := accountPageUsageItems(ids, page.Ranges, page.Models, page.Billed, true)
			setDisplayCounts(items, page.Counts)
			return items, true, nil
		}
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		// Preserve independent partial results if an anchor cannot be resolved.
		log.Printf("账号页合并统计失败，使用独立统计: %v", err)
	}
	todaySince := database.StartOfDay(now)
	ranges, rangeErr := h.db.GetAccountPageTimeRanges(ctx, ids, now)
	var todayErr error
	if rangeErr != nil {
		// Preserve the existing partial-result policy if one aggregate fails.
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		var err error
		ranges.Short, ranges.Long, err = h.db.GetAccountUsageWindowsByIDs(ctx, ids, now.Add(-5*time.Hour), now.AddDate(0, 0, -7))
		if err != nil {
			return nil, false, err
		}
		ranges.Today, todayErr = h.db.GetAccountUsageSinceByIDs(ctx, ids, todaySince)
		if todayErr != nil {
			log.Printf("获取当前页账号今日用量失败: %v", todayErr)
		}
	}
	todayModels, todayModelErr := h.db.GetAccountModelCountsSinceByIDs(ctx, ids, todaySince)
	if todayModelErr != nil {
		log.Printf("获取当前页账号今日模型分布失败: %v", todayModelErr)
		todayModels = map[int64]map[string]database.AccountModelCount{}
	}

	billedWindows, err := h.db.GetDisplayBilledWindowSnapshots(ctx, billingWindows)
	if err != nil {
		log.Printf("获取当前页账号额度窗口成本失败: %v", err)
		billedWindows = nil
	}

	complete := rangeErr == nil && todayErr == nil && todayModelErr == nil && err == nil
	return accountPageUsageItems(ids, ranges, todayModels, billedWindows, todayErr == nil), complete, nil
}

func accountPageUsageItems(ids []int64, ranges database.AccountPageTimeRanges, todayModels map[int64]map[string]database.AccountModelCount, billedWindows displayBills, includeToday bool) map[int64]accountPageStatsItem {
	stats := make(map[int64]accountPageStatsItem, len(ids))
	for _, id := range ids {
		item := accountPageStatsItem{}
		if value := ranges.Short[id]; value != nil {
			item.Usage5hDetail = &accountUsageWindow{
				Requests: value.Requests, Tokens: value.Tokens,
				AccountBilled: value.AccountBilled, UserBilled: value.UserBilled,
			}
		}
		if value := ranges.Long[id]; value != nil {
			item.Usage7dDetail = &accountUsageWindow{
				Requests: value.Requests, Tokens: value.Tokens,
				AccountBilled: value.AccountBilled, UserBilled: value.UserBilled,
			}
		}
		if includeToday {
			todayWindow := &accountUsageWindow{}
			if value := ranges.Today[id]; value != nil {
				todayWindow.Requests = value.Requests
				todayWindow.Tokens = value.Tokens
				todayWindow.AccountBilled = value.AccountBilled
				todayWindow.UserBilled = value.UserBilled
			}
			if models := todayModels[id]; len(models) > 0 {
				todayWindow.ModelCounts = make(map[string]int64, len(models))
				todayWindow.ModelSuccessCounts = make(map[string]int64, len(models))
				todayWindow.ModelAvgFirstTokenMs = make(map[string]float64, len(models))
				for model, count := range models {
					todayWindow.ModelCounts[model] = count.Requests
					todayWindow.ModelSuccessCounts[model] = count.Success
					if count.AvgFirstTokenMs > 0 {
						todayWindow.ModelAvgFirstTokenMs[model] = count.AvgFirstTokenMs
					}
				}
				if len(todayWindow.ModelAvgFirstTokenMs) == 0 {
					todayWindow.ModelAvgFirstTokenMs = nil
				}
			}
			item.UsageTodayDetail = todayWindow
		}
		if value, ok := billedWindows[database.AccountBillingWindowKey{AccountID: id, Kind: database.AccountBillingWindow5h}]; ok {
			item.Billed5h = &value.Amount
			item.Billed5hResetAt = value.End.UTC().Format(time.RFC3339Nano)
			item.Billed5hStartAt = value.Start.UTC().Format(time.RFC3339Nano)
		}
		if value, ok := billedWindows[database.AccountBillingWindowKey{AccountID: id, Kind: database.AccountBillingWindowLong}]; ok {
			item.Billed7d = &value.Amount
			item.Billed7dResetAt = value.End.UTC().Format(time.RFC3339Nano)
			item.Billed7dStartAt = value.Start.UTC().Format(time.RFC3339Nano)
		}
		stats[id] = item
	}
	return stats
}

func (h *Handler) addOfficialPageStats(ctx context.Context, ids []int64, stats map[int64]accountPageStatsItem) {
	// 官方结算快照缺失只是少一行展示，不能拖垮整页统计。
	officialTotals, err := h.db.SumAccountDailyUsage(ctx, ids, whamDailyUsageKeepDays)
	if err != nil {
		log.Printf("获取当前页账号官方结算成本失败: %v", err)
		officialTotals = map[int64]database.AccountDailyUsageTotal{}
	}

	var missingOfficial []int64
	for _, id := range ids {
		item := stats[id]
		// 没有快照的账号不下发这个字段，前端显示占位而不是 $0；
		// 当前页缺快照时异步回补，不挡本次响应。已经成功同步过但
		// 上游没有数据的账号下发显式空态，不再反复回补。
		if total, ok := officialTotals[id]; ok {
			usd := total.Credits / proxy.WhamCreditsPerUSD
			item.OfficialUSD = &usd
			item.OfficialUSD7d = &usd
		} else if h.whamDailySyncedOnceFor(id) {
			item.OfficialUsageSynced = true
		} else if h.store != nil && whamDailyUsageBackfillEligible(h.store.FindByID(id)) {
			missingOfficial = append(missingOfficial, id)
		}
		stats[id] = item
	}
	h.enqueueWhamDailyUsageBackfill(missingOfficial)
}

func (h *Handler) accountBillingWindows(ids []int64) []database.AccountBillingWindow {
	return h.accountBillingWindowsAt(ids, time.Now(), false)
}

// Clearing may archive a known historical window, but current account pages
// must never present it as the active quota period.
func (h *Handler) accountBillingWindowsAt(ids []int64, now time.Time, includeExpired bool) []database.AccountBillingWindow {
	windows := make([]database.AccountBillingWindow, 0, len(ids)*2)
	if h.store == nil {
		return windows
	}
	for _, id := range ids {
		account := h.store.FindByID(id)
		if account == nil {
			continue
		}
		if account.IsRelayStyle() {
			continue
		}
		snapshot := account.BillingWindowSnapshot()
		if validAccountBillingBoundary(snapshot.Reset5hAt, 5*time.Hour, now, includeExpired) {
			windows = append(windows, database.AccountBillingWindow{
				AccountID: id,
				Kind:      database.AccountBillingWindow5h,
				Start:     snapshot.Reset5hAt.Add(-5 * time.Hour),
				Duration:  5 * time.Hour,
			})
		}
		if !snapshot.Reset7dAt.IsZero() {
			window := 7 * 24 * time.Hour
			if seconds := snapshot.Window7dSeconds; seconds > 0 {
				if seconds > int64((32*24*time.Hour)/time.Second) {
					continue
				}
				window = time.Duration(seconds) * time.Second
			}
			if !validAccountBillingBoundary(snapshot.Reset7dAt, window, now, includeExpired) {
				continue
			}
			windows = append(windows, database.AccountBillingWindow{
				AccountID: id,
				Kind:      database.AccountBillingWindowLong,
				Start:     snapshot.Reset7dAt.Add(-window),
				Duration:  window,
			})
		}
	}
	return windows
}

func validAccountBillingBoundary(reset time.Time, duration time.Duration, now time.Time, includeExpired bool) bool {
	return !reset.IsZero() && duration > 0 && !reset.Add(-duration).After(now) && (includeExpired || reset.After(now))
}
