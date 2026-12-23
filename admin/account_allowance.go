package admin

import (
	"context"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const allowanceCreditsPerUSD = 25.0

type allowanceBalance struct {
	Accounts              int      `json:"accounts"`
	IncompleteAccounts    int      `json:"incomplete_accounts"`
	MissingPlan           int      `json:"missing_plan"`
	UnknownQuota          int      `json:"unknown_quota"`
	UnknownCards          int      `json:"unknown_cards"`
	UnknownCredits        int      `json:"unknown_credits"`
	QuotaUSD              float64  `json:"quota_usd"`
	CardsUSD              float64  `json:"cards_usd"`
	CreditsUSD            float64  `json:"credits_usd"`
	TotalUSD              float64  `json:"total_usd"`
	BurnUSDPerHour        float64  `json:"burn_usd_per_hour"`
	AverageBurnUSDPerHour float64  `json:"average_burn_usd_per_hour"`
	RunwayHours           *float64 `json:"runway_hours"`
}

type allowancePlanBalance struct {
	database.PlanAllowance
	allowanceBalance
}

type accountAllowanceResponse struct {
	BurnWindowHours float64                        `json:"burn_window_hours"`
	Total           allowanceBalance               `json:"total"`
	Plans           []allowancePlanBalance         `json:"plans"`
	Recent          []database.PlanAllowanceSample `json:"recent"`
	SnapshotAt      string                         `json:"snapshot_at"`
}

type allowanceAccount struct {
	ID           int64
	Plan         string
	UsedPercent  float64
	QuotaKnown   bool
	ResetAt      time.Time
	Cards        int
	CardsKnown   bool
	Credits      float64
	CreditsKnown bool
}

func addAllowanceBalance(dst *allowanceBalance, src allowanceBalance) {
	dst.Accounts += src.Accounts
	dst.IncompleteAccounts += src.IncompleteAccounts
	dst.MissingPlan += src.MissingPlan
	dst.UnknownQuota += src.UnknownQuota
	dst.UnknownCards += src.UnknownCards
	dst.UnknownCredits += src.UnknownCredits
	dst.QuotaUSD += src.QuotaUSD
	dst.CardsUSD += src.CardsUSD
	dst.CreditsUSD += src.CreditsUSD
	dst.TotalUSD += src.TotalUSD
	dst.BurnUSDPerHour += src.BurnUSDPerHour
	dst.AverageBurnUSDPerHour += src.AverageBurnUSDPerHour
}

func allowanceBurnWindowHours(start, now time.Time) float64 {
	return math.Max(1, math.Min(24, now.Sub(start).Hours()))
}

func estimateAllowanceBalance(accounts []allowanceAccount, averages []database.PlanAllowance, hourly, windowUsage map[int64]*database.AccountTimeRangeUsage, windowHours float64, now time.Time) accountAllowanceResponse {
	result := accountAllowanceResponse{Plans: []allowancePlanBalance{}, Recent: []database.PlanAllowanceSample{}, SnapshotAt: now.UTC().Format(time.RFC3339)}
	result.BurnWindowHours = windowHours
	plans := make(map[string]*allowancePlanBalance)
	for _, average := range averages {
		plans[average.PlanType] = &allowancePlanBalance{PlanAllowance: average}
	}
	seen := make(map[int64]bool)
	for _, account := range accounts {
		if account.ID <= 0 || seen[account.ID] {
			continue // a SIWC parent's child agents are not additional balances
		}
		seen[account.ID] = true
		key := database.NormalizeAllowancePlan(account.Plan)
		if key == "" {
			key = "unknown"
		}
		plan := plans[key]
		if plan == nil {
			plan = &allowancePlanBalance{PlanAllowance: database.PlanAllowance{PlanType: key}}
			plans[key] = plan
		}
		balance := allowanceBalance{Accounts: 1}
		averageKnown := plan.AverageUSD != nil && *plan.AverageUSD > 0
		if !averageKnown {
			balance.MissingPlan = 1
		}
		quotaKnown := account.QuotaKnown && !math.IsNaN(account.UsedPercent) && !math.IsInf(account.UsedPercent, 0) &&
			(account.ResetAt.IsZero() || account.ResetAt.After(now))
		if !quotaKnown {
			balance.UnknownQuota = 1
		} else if averageKnown {
			balance.QuotaUSD = *plan.AverageUSD * (1 - math.Max(0, math.Min(100, account.UsedPercent))/100)
		}
		if !account.CardsKnown {
			balance.UnknownCards = 1
		} else if averageKnown {
			balance.CardsUSD = *plan.AverageUSD * float64(max(0, account.Cards))
		}
		if !account.CreditsKnown || math.IsNaN(account.Credits) || math.IsInf(account.Credits, 0) || account.Credits < 0 {
			balance.UnknownCredits = 1
		} else {
			balance.CreditsUSD = account.Credits / allowanceCreditsPerUSD
		}
		if balance.MissingPlan+balance.UnknownQuota+balance.UnknownCards+balance.UnknownCredits > 0 {
			balance.IncompleteAccounts = 1
		}
		if usage := hourly[account.ID]; usage != nil {
			balance.BurnUSDPerHour = math.Max(0, usage.AccountBilled)
		}
		if usage := windowUsage[account.ID]; usage != nil {
			balance.AverageBurnUSDPerHour = math.Max(0, usage.AccountBilled) / windowHours
		}
		balance.TotalUSD = balance.QuotaUSD + balance.CardsUSD + balance.CreditsUSD
		addAllowanceBalance(&plan.allowanceBalance, balance)
		addAllowanceBalance(&result.Total, balance)
	}
	setRunway := func(balance *allowanceBalance) {
		if balance.Accounts > 0 && balance.IncompleteAccounts == 0 && balance.AverageBurnUSDPerHour > 0 {
			hours := balance.TotalUSD / balance.AverageBurnUSDPerHour
			balance.RunwayHours = &hours
		}
	}
	setRunway(&result.Total)
	for _, plan := range plans {
		setRunway(&plan.allowanceBalance)
		result.Plans = append(result.Plans, *plan)
	}
	sort.Slice(result.Plans, func(i, j int) bool { return result.Plans[i].PlanType < result.Plans[j].PlanType })
	return result
}

// This aggregate always covers the enabled parent-account pool, independently
// of the list's page, search and filters. It never probes upstream.
func (h *Handler) GetAccountAllowance(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	// Let a departed reader drop its wait without holding the settings
	// lock or canceling a refresh that other administrators still need.
	revision := h.allowanceGeneration.Load()
	key := accountDisplayKey(int64(revision), h.reqCountGeneration.Load())
	result, err := h.allowanceReads.readFor(ctx, key, 30*time.Second, false, 2, func(shared context.Context) (*accountAllowanceResponse, bool, error) {
		value, err := h.loadAccountAllowance(shared)
		return value, err == nil && revision == h.allowanceGeneration.Load(), err
	})
	if err != nil {
		writeInternalError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func (h *Handler) loadAccountAllowance(ctx context.Context) (*accountAllowanceResponse, error) {
	snapshot, err := h.getAccountListSnapshot(ctx, database.UpstreamChannelCodex)
	if err != nil {
		return nil, err
	}
	accounts := make([]allowanceAccount, 0, len(snapshot.Items))
	ids := make([]int64, 0, len(snapshot.Items))
	for _, item := range snapshot.Items {
		if !item.Enabled || item.OpenAIResponses || item.Antigravity || item.Claude || item.Row.Type == "api_key" {
			continue
		}
		account := allowanceAccount{ID: item.ID, Plan: item.PlanType, UsedPercent: item.UsagePercent7d, QuotaKnown: item.UsagePercent7dOK, ResetAt: item.Reset7dAt}
		if h.store != nil {
			if runtime := h.store.FindByID(item.ID); runtime != nil {
				if runtime.IsRelayStyle() || runtime.IsCodexAgentIdentity() {
					continue
				}
				current := runtime.GetAccountListRuntimeSnapshot()
				account.Plan, account.UsedPercent, account.QuotaKnown, account.ResetAt = current.PlanType, current.UsagePercent7d, current.UsagePercent7dValid, current.Reset7dAt
				account.Cards, account.CardsKnown = runtime.GetRateLimitResetCredits()
				balance, hasCredits, unlimited, _, known := runtime.GetCreditBalance()
				if known && !unlimited {
					var parseErr error
					account.Credits, parseErr = strconv.ParseFloat(strings.TrimSpace(balance), 64)
					account.CreditsKnown = parseErr == nil
					if strings.TrimSpace(balance) == "" && !hasCredits {
						account.Credits, account.CreditsKnown = 0, true
					}
				}
			}
		}
		accounts = append(accounts, account)
		ids = append(ids, item.ID)
	}
	averages, err := h.db.GetPlanAllowances(ctx)
	if err != nil {
		return nil, err
	}
	hourly := make(map[int64]*database.AccountTimeRangeUsage)
	windowUsage := make(map[int64]*database.AccountTimeRangeUsage)
	now := time.Now()
	startAt, err := h.db.AccountAllowanceObservationStart(ctx, now)
	if err != nil {
		return nil, err
	}
	windowHours := allowanceBurnWindowHours(startAt, now)

	for start := 0; start < len(ids); start += 500 {
		page := ids[start:min(start+500, len(ids))]
		recent, whole, err := h.db.GetAccountAllowanceBurn(ctx, page, now.Add(-time.Hour), now.Add(-time.Duration(windowHours*float64(time.Hour))))
		if err != nil {
			return nil, err
		}
		for id, v := range recent {
			hourly[id] = v
		}
		for id, v := range whole {
			windowUsage[id] = v
		}
	}
	result := estimateAllowanceBalance(accounts, averages, hourly, windowUsage, windowHours, now)
	result.Recent, err = h.db.RecentPlanAllowanceSamples(ctx)
	if err != nil {
		return nil, err
	}

	return &result, nil
}

func (h *Handler) SetAccountAllowanceSeeds(c *gin.Context) {
	var input struct {
		Seeds map[string]*float64 `json:"seeds"`
	}
	if err := c.ShouldBindJSON(&input); err != nil || input.Seeds == nil {
		writeError(c, http.StatusBadRequest, "请提供套餐首次额度 seeds")
		return
	}
	h.accountAllowanceMu.Lock()
	defer h.accountAllowanceMu.Unlock()
	if err := h.db.SetPlanAllowanceSeeds(c.Request.Context(), input.Seeds); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	h.allowanceGeneration.Add(1)
	c.JSON(http.StatusOK, gin.H{"success": true})
}

func (h *Handler) ClearAccountAllowancePlan(c *gin.Context) {
	h.accountAllowanceMu.Lock()
	defer h.accountAllowanceMu.Unlock()
	if err := h.db.ClearPlanAllowance(c.Request.Context(), c.Param("plan")); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	h.allowanceGeneration.Add(1)
	c.JSON(http.StatusOK, gin.H{"success": true})
}
