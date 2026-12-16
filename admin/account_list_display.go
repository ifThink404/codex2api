package admin

import (
	"context"
	"log"
	"strconv"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

// Maintain the old Redis payload fields, but record the observation start so
// that moving a snapshot between gateways never extends its freshness.
type cachedUsageWindows struct {
	Usage5h map[int64]*database.AccountTimeRangeUsage `json:"usage_5h"`
	Usage7d map[int64]*database.AccountTimeRangeUsage `json:"usage_7d"`
}

type accountWindowSample struct {
	cachedUsageWindows
	AsOf time.Time `json:"as_of"`
}

type displayBills = map[database.AccountBillingWindowKey]database.AccountBilledWindowSnapshot

// Keep the existing versioned exact read for explicit refreshes and SQLite.
// An ordinary full-list poll may outlive its own HTTP budget on large ledgers.
// Bound this to one in-flight read per supported channel, independent of the
// number of active administrators or requests.
func (h *Handler) billedForList(ctx context.Context, c *gin.Context, windows []database.AccountBillingWindow) (displayBills, error) {
	fresh := c.Query("fresh") == "1"
	if len(windows) == 0 || fresh || h.db.Driver() == "sqlite" {
		bills, err := h.fullListBilledWindows(ctx, windows, fresh)
		state := ""
		if err != nil {
			state = displayUnavailable
		}
		setDisplayHeaders(c, "Billed", state, time.Time{})
		return bills, err
	}
	ids := make([]int64, 0, len(windows))
	for _, w := range windows {
		if len(ids) == 0 || ids[len(ids)-1] != w.AccountID {
			ids = append(ids, w.AccountID)
		}
	}
	version, err := h.db.AccountDisplayWindowVersion(ctx, ids)
	if err != nil {
		setDisplayHeaders(c, "Billed", displayUnavailable, time.Time{})
		return nil, err
	}
	generation := h.reqCountGeneration.Load()
	key := accountStatsReadKey(nil, windows, time.Time{}, version, generation)
	raw, _ := h.fullListBilledDisplay.LoadOrStore(parseUsageChannel(c), new(displaySnapshot[displayBills]))
	snapshot := raw.(*displaySnapshot[displayBills])
	v, state := snapshot.read(ctx, key, displayPolicy{
		fresh: accountPageStatsTTL, maxAge: 30 * time.Second, wait: 300 * time.Millisecond, timeout: 20 * time.Second, retry: 30 * time.Second,
	}, func(shared context.Context) (displayBills, error) {
		bills, err := h.db.GetDisplayBilledWindowSnapshots(shared, windows)
		if err != nil {
			log.Printf("批量获取账号展示成本失败: %v", err)
		}
		return bills, err
	})
	if generation != h.reqCountGeneration.Load() {
		setDisplayHeaders(c, "Billed", displayUnavailable, time.Time{})
		return nil, nil
	}
	setDisplayHeaders(c, "Billed", state, v.at)
	return v.data, nil
}

func setDisplayHeaders(c *gin.Context, name, state string, at time.Time) {
	if state == "" {
		state = "ready"
	}
	c.Header("X-Account-"+name+"-State", state)
	if !at.IsZero() {
		c.Header("X-Account-"+name+"-As-Of", at.UTC().Format(time.RFC3339Nano))
	}
}

func (h *Handler) fullListDisplayStats(ctx context.Context, c *gin.Context) (map[int64]*database.AccountRequestCount, map[int64]*database.AccountTimeRangeUsage, map[int64]*database.AccountTimeRangeUsage) {
	// Read the reset epoch once for both views. If this fails do not serve
	// potentially pre-reset data or launch multiple full-table scans.
	generation := h.reqCountGeneration.Load()
	epoch, err := h.db.AccountWindowReadEpoch(ctx)
	if err != nil {
		setDisplayHeaders(c, "Counts", displayUnavailable, time.Time{})
		setDisplayHeaders(c, "Usage", displayUnavailable, time.Time{})
		return nil, nil, nil
	}
	key := accountDisplayKey(epoch, generation)
	counts, countState := h.fullListCountCache.read(ctx, key, displayPolicy{
		fresh: requestCountCacheTTL, maxAge: requestCountCacheTTL + time.Minute,
		wait: 400 * time.Millisecond, timeout: 20 * time.Second, retry: 30 * time.Second,
	}, func(shared context.Context) (map[int64]*database.AccountRequestCount, error) {
		m, err := h.db.GetAccountRequestCounts(shared)
		if err != nil {
			log.Printf("获取账号请求统计失败: %v", err)
		}
		return m, err
	})
	windows, windowState := h.accountWindowsForDisplay(ctx, epoch, generation)
	if h.reqCountGeneration.Load() != generation {
		setDisplayHeaders(c, "Counts", displayUnavailable, time.Time{})
		setDisplayHeaders(c, "Usage", displayUnavailable, time.Time{})
		return nil, nil, nil
	}
	setDisplayHeaders(c, "Counts", countState, counts.at)
	setDisplayHeaders(c, "Usage", windowState, windows.at)
	return counts.data, windows.data.Usage5h, windows.data.Usage7d
}

func accountDisplayKey(epoch int64, generation uint64) string {
	return strconv.FormatInt(epoch, 10) + "/" + strconv.FormatUint(generation, 10)
}

func (h *Handler) getAccountUsageWindows(ctx context.Context) (map[int64]*database.AccountTimeRangeUsage, map[int64]*database.AccountTimeRangeUsage) {
	generation := h.reqCountGeneration.Load()
	epoch, err := h.db.AccountWindowReadEpoch(ctx)
	if err != nil {
		return nil, nil
	}
	v, _ := h.accountWindowsForDisplay(ctx, epoch, generation)
	return v.data.Usage5h, v.data.Usage7d
}

func (h *Handler) accountWindowsForDisplay(ctx context.Context, epoch int64, generation uint64) (displayValue[cachedUsageWindows], string) {
	key := "v4/" + strconv.FormatInt(epoch, 10)
	return h.fullListUsageCache.readAt(ctx, accountDisplayKey(epoch, generation), displayPolicy{
		fresh: adminAccountWindowsCacheTTL, maxAge: time.Minute,
		wait: 500 * time.Millisecond, timeout: 25 * time.Second, retry: 30 * time.Second,
	}, func(shared context.Context) (displayValue[cachedUsageWindows], error) {
		var cached accountWindowSample
		if h.getRuntimeJSON(shared, adminAccountWindowsNamespace, key, &cached) && cached.Usage5h != nil && cached.Usage7d != nil {
			age := time.Since(cached.AsOf)
			if age >= 0 && age < adminAccountWindowsCacheTTL {
				return displayValue[cachedUsageWindows]{data: cached.cachedUsageWindows, at: cached.AsOf}, nil
			}
		}
		now := time.Now()
		h.fullListUsageQueries.Add(1)
		five, seven, err := h.db.GetAccountUsageWindows(shared, now.Add(-5*time.Hour), now.AddDate(0, 0, -7))
		h.fullListUsageNanos.Add(uint64(time.Since(now)))
		if err != nil {
			log.Printf("获取账号 5h/7d 用量统计失败: %v", err)
			return displayValue[cachedUsageWindows]{}, err
		}
		result := cachedUsageWindows{Usage5h: five, Usage7d: seven}
		if ttl := adminAccountWindowsCacheTTL - time.Since(now); ttl > 0 && shared.Err() == nil && h.reqCountGeneration.Load() == generation {
			h.setRuntimeJSON(shared, adminAccountWindowsNamespace, key, accountWindowSample{cachedUsageWindows: result, AsOf: now}, ttl)
		}
		return displayValue[cachedUsageWindows]{data: result, at: now}, nil
	})
}
