package admin

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const (
	accountBatchGroupChunkDefault      = 50
	accountBatchGroupChunkMax          = 100
	accountBatchGroupPageSizeDefault   = 10
	accountBatchGroupPageSizeMax       = 20
	accountBatchGroupMaxPageAccounts   = accountListPageMax
	accountBatchGroupCacheTTL          = 2 * time.Second
	accountBatchGroupCacheEntries      = 32
	accountBatchUsageRefreshMaxIDs     = 50
	accountBatchUsageRefreshWorkers    = 5
	accountBatchUsageRefreshTimeout    = 120 * time.Second
	accountBatchUsageRefreshPerAccount = 9 * time.Second
	accountBatchUsageRefreshPollEvery  = 50 * time.Millisecond
)

type accountBatchGroupSummary struct {
	GroupIndex           int               `json:"group_index"`
	StartID              int64             `json:"start_id"`
	EndID                int64             `json:"end_id"`
	Count                int               `json:"count"`
	IDs                  []int64           `json:"ids"`
	PlanType             string            `json:"plan_type"`
	PlanCounts           map[string]int    `json:"plan_counts,omitempty"`
	AvailableCount       int               `json:"available_count"`
	CoolingCount         int               `json:"cooling_count"`
	Cooling5hCount       int               `json:"cooling_5h_count"`
	Cooling7dCount       int               `json:"cooling_7d_count"`
	AbnormalCount        int               `json:"abnormal_count"`
	DisabledCount        int               `json:"disabled_count"`
	UnsampledCount       int               `json:"unsampled_count"`
	MissingWebQuotaCount int               `json:"missing_web_quota_count"`
	PureSIWCCount        int               `json:"pure_siwc_count"`
	AvgUsagePercent5h    *float64          `json:"avg_usage_percent_5h"`
	Sampled5hCount       int               `json:"sampled_5h_count"`
	AvgUsagePercent7d    *float64          `json:"avg_usage_percent_7d"`
	Sampled7dCount       int               `json:"sampled_7d_count"`
	EarliestReset5hAt    string            `json:"earliest_reset_5h_at,omitempty"`
	CoolingReset5hAt     string            `json:"cooling_reset_5h_at,omitempty"`
	AvailableConcurrency int64             `json:"available_concurrency"`
	EnabledConcurrency   int64             `json:"enabled_concurrency"`
	ActiveRequests       int64             `json:"active_requests"`
	Accounts             []accountResponse `json:"accounts"`
}

type accountBatchGroupsResponse struct {
	Groups               []accountBatchGroupSummary `json:"groups"`
	Page                 int                        `json:"page"`
	PageSize             int                        `json:"page_size"`
	ChunkSize            int                        `json:"chunk_size"`
	Total                int                        `json:"total"`
	TotalGroups          int                        `json:"total_groups"`
	PoolTotal            int                        `json:"pool_total"`
	PlusTotal            int                        `json:"plus_total"`
	PureSIWCTotal        int                        `json:"pure_siwc_total"`
	MissingWebQuotaTotal int                        `json:"missing_web_quota_total"`
	Summary              accountListSummary         `json:"summary"`
	Facets               accountListFacets          `json:"facets"`
	SnapshotAt           string                     `json:"snapshot_at"`
	StatsState           string                     `json:"stats_state"`
	DisabledSorts        []string                   `json:"disabled_sorts,omitempty"`
}

func parseAccountBatchGroupQuery(c *gin.Context) (accountPageQuery, int, error) {
	query, err := parseAccountPageQuery(c)
	if err != nil {
		return query, 0, err
	}
	// Batch groups default to ascending ID order so #2853-2902 follows import order.
	if strings.TrimSpace(c.Query("order")) == "" {
		query.Order = "asc"
	}
	if strings.TrimSpace(c.Query("page_size")) == "" {
		query.PageSize = accountBatchGroupPageSizeDefault
	}
	if query.PageSize > accountBatchGroupPageSizeMax {
		return query, 0, fmt.Errorf("page_size must be between 1 and %d", accountBatchGroupPageSizeMax)
	}
	chunkSize := accountBatchGroupChunkDefault
	if raw := strings.TrimSpace(c.Query("chunk_size")); raw != "" {
		value, parseErr := strconv.Atoi(raw)
		if parseErr != nil || value < 1 || value > accountBatchGroupChunkMax {
			return query, 0, fmt.Errorf("chunk_size must be between 1 and %d", accountBatchGroupChunkMax)
		}
		chunkSize = value
	}
	if chunkSize*query.PageSize > accountBatchGroupMaxPageAccounts {
		return query, 0, fmt.Errorf("chunk_size * page_size must not exceed %d", accountBatchGroupMaxPageAccounts)
	}
	return query, chunkSize, nil
}

func accountBatchGroupCacheKey(channel string, gen, claudeGen uint64, snapshot *accountListSnapshot, query accountPageQuery, chunkSize int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%d|%d|%d|%d|%s|%d|%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%v|%v|%v|%v|%s|%s|%s|%s|%s|%s|%s|%d|%d",
		channel, gen, claudeGen, snapshot.BuiltAt.UnixNano(), len(snapshot.Items), snapshot.StatsState,
		query.Page, query.PageSize,
		query.Search, query.Status, query.Plan, query.AuthKind, query.Tag, query.EmailDomain,
		query.UsageMode, query.SIWCTestStatus, query.WebQuota, query.Credits, query.CreditsBalance,
		query.GroupInclude, query.GroupExclude, query.Ungrouped, query.PureSIWC,
		query.Overload500, query.HealthTier, query.ProxyURL, query.ProxyPool, query.ProxyFilter,
		query.Sort, query.Order, chunkSize, len(query.overloadedAccountIDs),
	)
	return b.String()
}

// ListAccountBatchGroups aggregates filtered accounts into fixed-size chunks
// (default 50) entirely over the cached non-secret list snapshot. Off-page
// accounts are never hydrated, decrypted, or serialized.
// GET /api/admin/accounts/batch-groups
func (h *Handler) ListAccountBatchGroups(c *gin.Context) {
	query, chunkSize, err := parseAccountBatchGroupQuery(c)
	if err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()

	channel := parseUsageChannel(c)
	snapshot, err := h.getAccountListSnapshot(ctx, channel)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	if err := h.loadAccountOverloadFilter(ctx, &query); err != nil {
		writeInternalError(c, err)
		return
	}

	gen := h.accountCachesGen.Load()
	claudeGen := h.claudeAccountCachesGen.Load()
	key := accountBatchGroupCacheKey(channel, gen, claudeGen, snapshot, query, chunkSize)
	fresh := c.Query("fresh") == "1"
	resp, err := h.batchGroupReads.readFor(ctx, key, accountBatchGroupCacheTTL, fresh, accountBatchGroupCacheEntries, func(shared context.Context) (*accountBatchGroupsResponse, bool, error) {
		// Recheck generation inside the loader: an in-flight cache entry keyed
		// before a mutation must never be stored for post-mutation readers.
		if h.accountCachesGen.Load() != gen {
			return h.buildAccountBatchGroups(shared, channel, snapshot, query, chunkSize), false, nil
		}
		return h.buildAccountBatchGroups(shared, channel, snapshot, query, chunkSize), true, nil
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			writeError(c, http.StatusRequestTimeout, err.Error())
			return
		}
		writeInternalError(c, err)
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) buildAccountBatchGroups(ctx context.Context, channel string, snapshot *accountListSnapshot, query accountPageQuery, chunkSize int) *accountBatchGroupsResponse {
	filtered := make([]*accountListSnapshotItem, 0, len(snapshot.Items))
	plusTotal, pureSIWCTotal, missingWebQuotaTotal := 0, 0, 0
	for _, item := range snapshot.Items {
		if strings.EqualFold(strings.TrimSpace(item.PlanType), "plus") {
			plusTotal++
		}
		if accountListPureSIWC(item) {
			pureSIWCTotal++
		}
		if item.SIWC && !item.WebQuotaAvailable {
			missingWebQuotaTotal++
		}
		if accountListItemMatches(item, query, channel) {
			filtered = append(filtered, item)
		}
	}
	disabledSorts := h.disabledUsageSorts(channel, len(snapshot.Items))
	sortKey := effectiveAccountListSort(query.Sort, disabledSorts)
	state := snapshot.StatsState
	if h.onDemandUsageSort(len(snapshot.Items)) && (sortKey == "requests" || sortKey == "today") {
		ids := make([]int64, 0, len(snapshot.Items))
		for _, row := range snapshot.Items {
			ids = append(ids, row.ID)
		}
		counts, today, progress := h.getCachedRequestCountsNonBlocking(channel, ids)
		state = progress
		copies := make([]accountListSnapshotItem, len(filtered))
		for i, row := range filtered {
			copies[i] = *row
			copies[i].setUsageSortValues(counts[row.ID], today[row.ID])
			filtered[i] = &copies[i]
		}
	}
	sortAccountListItems(filtered, sortKey, query.Order)

	total := len(filtered)
	totalGroups := 0
	if total > 0 {
		totalGroups = (total + chunkSize - 1) / chunkSize
	}
	totalPages := 1
	if totalGroups > 0 {
		totalPages = (totalGroups + query.PageSize - 1) / query.PageSize
	}
	page := query.Page
	if page > totalPages {
		page = totalPages
	}
	groupStart := (page - 1) * query.PageSize
	if groupStart > totalGroups {
		groupStart = totalGroups
	}
	groupEnd := groupStart + query.PageSize
	if groupEnd > totalGroups {
		groupEnd = totalGroups
	}

	now := time.Now()
	groups := make([]accountBatchGroupSummary, 0, groupEnd-groupStart)
	for groupIdx := groupStart; groupIdx < groupEnd; groupIdx++ {
		if ctx.Err() != nil {
			break
		}
		start := groupIdx * chunkSize
		end := start + chunkSize
		if end > total {
			end = total
		}
		groups = append(groups, summarizeAccountBatchGroup(filtered[start:end], groupIdx+1, now))
	}

	return &accountBatchGroupsResponse{
		Groups:               groups,
		Page:                 page,
		PageSize:             query.PageSize,
		ChunkSize:            chunkSize,
		Total:                total,
		TotalGroups:          totalGroups,
		PoolTotal:            len(snapshot.Items),
		PlusTotal:            plusTotal,
		PureSIWCTotal:        pureSIWCTotal,
		MissingWebQuotaTotal: missingWebQuotaTotal,
		Summary:              snapshot.Summary,
		Facets:               snapshot.Facets,
		SnapshotAt:           snapshot.BuiltAt.Format(time.RFC3339),
		StatsState:           state,
		DisabledSorts:        disabledSorts,
	}
}

func summarizeAccountBatchGroup(items []*accountListSnapshotItem, groupIndex int, now time.Time) accountBatchGroupSummary {
	summary := accountBatchGroupSummary{
		GroupIndex: groupIndex,
		Count:      len(items),
		IDs:        make([]int64, 0, len(items)),
		PlanCounts: make(map[string]int),
		Accounts:   make([]accountResponse, 0, len(items)),
	}
	var sum5h, sum7d float64
	var earliestReset5h, coolingReset5h time.Time
	for _, item := range items {
		summary.IDs = append(summary.IDs, item.ID)
		plan := strings.ToLower(strings.TrimSpace(item.PlanType))
		if plan == "" {
			plan = "unknown"
		}
		summary.PlanCounts[plan]++
		if accountListPureSIWC(item) {
			summary.PureSIWCCount++
		}
		if item.SIWC && !item.WebQuotaAvailable {
			summary.MissingWebQuotaCount++
		}
		summary.ActiveRequests += item.ActiveRequests
		if item.UsagePercent5hOK {
			sum5h += item.UsagePercent5h
			summary.Sampled5hCount++
		}
		if item.UsagePercent7dOK {
			sum7d += item.UsagePercent7d
			summary.Sampled7dCount++
		}
		if !item.Reset5hAt.IsZero() && item.Reset5hAt.After(now) {
			if earliestReset5h.IsZero() || item.Reset5hAt.Before(earliestReset5h) {
				earliestReset5h = item.Reset5hAt
			}
		}

		switch classifyAccountBatchStatus(item) {
		case "disabled":
			summary.DisabledCount++
		case "abnormal":
			summary.AbnormalCount++
			if item.SIWCReady && accountListSchedulable(item) {
				summary.AvailableConcurrency += max(item.DynamicConcurrency, 0)
				summary.EnabledConcurrency += max(item.DynamicConcurrency, 0)
			}
		case "cooling_5h":
			summary.CoolingCount++
			summary.Cooling5hCount++
			summary.EnabledConcurrency += max(item.DynamicConcurrency, 0)
			// A reload can restore the parent's cooldown without its usage sample.
			// Use the dispatch deadline for SW and explicit five-hour pauses.
			end := item.Reset5hAt
			if (item.CooldownReason == auth.SIWCUsageLimitCooldownReason || item.CooldownReason == "rate_limited_5h") && item.CooldownUntil.After(now) {
				end = item.CooldownUntil
			}
			if end.After(now) && (coolingReset5h.IsZero() || end.Before(coolingReset5h)) {
				coolingReset5h = end
			}
		case "cooling_7d":
			summary.CoolingCount++
			summary.Cooling7dCount++
			summary.EnabledConcurrency += max(item.DynamicConcurrency, 0)
		case "available":
			summary.AvailableCount++
			summary.AvailableConcurrency += max(item.DynamicConcurrency, 0)
			summary.EnabledConcurrency += max(item.DynamicConcurrency, 0)
		default:
			summary.UnsampledCount++
		}
		summary.Accounts = append(summary.Accounts, buildSnapshotAccountResponse(item))
	}
	if len(items) > 0 {
		summary.StartID = items[0].ID
		summary.EndID = items[len(items)-1].ID
	}
	summary.PlanType = dominantAccountBatchPlan(summary.PlanCounts)
	if len(summary.PlanCounts) <= 1 {
		summary.PlanCounts = nil
	}
	if summary.Sampled5hCount > 0 {
		avg := roundUsagePercent(sum5h / float64(summary.Sampled5hCount))
		summary.AvgUsagePercent5h = &avg
	}
	if summary.Sampled7dCount > 0 {
		avg := roundUsagePercent(sum7d / float64(summary.Sampled7dCount))
		summary.AvgUsagePercent7d = &avg
	}
	if !earliestReset5h.IsZero() {
		summary.EarliestReset5hAt = earliestReset5h.UTC().Format(time.RFC3339)
	}
	if !coolingReset5h.IsZero() {
		summary.CoolingReset5hAt = coolingReset5h.UTC().Format(time.RFC3339)
	}
	return summary
}

func classifyAccountBatchStatus(item *accountListSnapshotItem) string {
	if item == nil {
		return "unsampled"
	}
	if !item.Enabled {
		return "disabled"
	}
	if accountListAuthorizationFailed(item) || accountListError(item) || accountListSIWCAuthorizationFailed(item) {
		return "abnormal"
	}
	cooling := accountListRateLimited(item)
	if !cooling && !item.UsingCredits && !item.IgnoreUsageLimitStatus {
		cooling = (item.UsagePercent5hOK && item.UsagePercent5h >= 100) || (item.UsagePercent7dOK && item.UsagePercent7d >= 100)
	}
	if cooling {
		if window := accountSWRecoveryWindow(item); window != "" {
			return "cooling_" + window
		}
		status := strings.ToLower(item.Status + " " + item.CooldownReason)
		if strings.Contains(status, "7d") && !strings.Contains(status, "5h") {
			return "cooling_7d"
		}
		if item.UsagePercent7dOK && item.UsagePercent7d >= 100 && (!item.UsagePercent5hOK || item.UsagePercent5h < 100) && !strings.Contains(status, "5h") {
			return "cooling_7d"
		}
		return "cooling_5h"
	}
	if accountListSchedulable(item) {
		return "available"
	}
	if item.SIWC && item.SIWCActive && !accountListUnsampled(item) && !accountListOverloadPaused(item) {
		return "available"
	}
	return "unsampled"
}

func dominantAccountBatchPlan(counts map[string]int) string {
	if len(counts) == 0 {
		return ""
	}
	if len(counts) == 1 {
		for plan := range counts {
			return plan
		}
	}
	type planCount struct {
		plan  string
		count int
	}
	ordered := make([]planCount, 0, len(counts))
	total := 0
	for plan, count := range counts {
		ordered = append(ordered, planCount{plan: plan, count: count})
		total += count
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].count != ordered[j].count {
			return ordered[i].count > ordered[j].count
		}
		return ordered[i].plan < ordered[j].plan
	})
	if ordered[0].count*2 > total {
		return ordered[0].plan
	}
	return "mixed"
}

func roundUsagePercent(value float64) float64 {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0
	}
	return math.Round(value*10) / 10
}

// buildSnapshotAccountResponse projects one cached snapshot item into the
// wire accountResponse shape without loading or decrypting credentials.
func buildSnapshotAccountResponse(item *accountListSnapshotItem) accountResponse {
	row := item.Row
	resp := accountResponse{
		DetailLoaded:             false,
		ID:                       item.ID,
		Email:                    item.Email,
		EmailDomain:              item.EmailDomain,
		PlanType:                 item.PlanType,
		Status:                   item.Status,
		ErrorMessage:             item.ErrorMessage,
		UsingCredits:             item.UsingCredits,
		Enabled:                  item.Enabled,
		Locked:                   item.Locked,
		Tags:                     append([]string(nil), item.Tags...),
		GroupIDs:                 append([]int64(nil), item.GroupIDs...),
		OpenAIResponsesAPI:       item.OpenAIResponses,
		SIWC:                     item.SIWC,
		SIWCEnabled:              item.SIWCActive,
		SIWCAgentCount:           item.SIWCAgentCount,
		SIWCAgentAvailable:       item.SIWCAgentAvailable,
		SIWCTestResult:           item.SIWCTestResult,
		WebQuotaAvailable:        item.WebQuotaAvailable,
		WebQuotaExpiresAt:        item.WebQuotaExpiresAt,
		CodexOAuthAvailable:      item.CodexOAuthAvailable,
		CodexBPSEnabled:          item.CodexBPSEnabled,
		AntigravityAPI:           item.Antigravity,
		ClaudeAPI:                item.Claude,
		HealthTier:               item.HealthTier,
		SchedulerScore:           item.SchedulerScore,
		DispatchScore:            item.DispatchScore,
		ScoreBiasEffective:       item.ScoreBiasEffective,
		BaseConcurrencyEffective: item.BaseConcurrencyEffective,
		ConcurrencyCap:           item.DynamicConcurrency,
		ActiveRequests:           item.ActiveRequests,
		OccupiedRequests:         item.OccupiedRequests,
		UsageMultiplier:          item.UsageMultiplier,
		UsageLimitEffective:      item.IgnoreUsageLimitStatus,
		QuotaDraining:            item.QuotaDraining,
		LocalProxy:               item.LocalProxy,
		RequestCountsState:       "pending",
	}
	if row != nil {
		resp.CredentialGeneration = row.CredentialGeneration
		resp.Name = row.Name
		resp.AccountType = row.Type
		resp.ChatGPTAccountID = row.GetCredential("account_id")
		resp.TokenWorkspaceID = row.GetCredential("workspace_id")
		resp.EffectiveWorkspaceID = resp.TokenWorkspaceID
		resp.CreditEnabled = row.CreditEnabled
		resp.CreditSkipUsageWindow = row.CreditSkipUsageWindow
		resp.SkipWarmTier = row.SkipWarmTier
		resp.ScoreBiasOverride = nullableInt64Pointer(row.ScoreBiasOverride)
		resp.BaseConcurrencyOverride = nullableInt64Pointer(row.BaseConcurrencyOverride)
		if resp.ScoreBiasEffective == 0 {
			resp.ScoreBiasEffective = effectiveScoreBias(item.PlanType, row.ScoreBiasOverride)
		}
		resp.ProxyURL = row.ProxyURL
		resp.CreatedAt = row.CreatedAt.Format(time.RFC3339)
		resp.UpdatedAt = row.UpdatedAt.Format(time.RFC3339)
		resp.CodexUsageUpdatedAt = row.GetCredential("codex_usage_updated_at")
		resp.SIWCUsageProbeError = item.SIWCQuotaError
		if code := quotaProbeStatus(item); code >= 400 {
			resp.SIWCUsageProbeStatus = code
		}
		if item.SIWCQuotaHealth != nil {
			resp.SIWCUsageProbeAt = item.SIWCQuotaHealth.CheckedAt
		}
		resp.SIWCModels = row.GetCredentialStringSlice(auth.SIWCModelsCredentialKey)
		resp.SIWCTransport = row.GetCredential(auth.SIWCTransportCredentialKey)
		resp.SIWCRegistrationID = row.GetCredential(auth.SIWCRegistrationCredentialKey)
		resp.CodexNativeEnabled = auth.CodexNativeEnabledFromRow(row)
		resp.CodexBPSProfile = auth.NormalizeCodexBPSProfile(row.GetCredential(auth.CodexBPSProfileCredentialKey))
		resp.CodexBPSImageTrim = row.GetCredentialBool(auth.CodexBPSImageTrimCredentialKey)
		resp.ATOnly = !item.SIWC && !item.OpenAIResponses && !item.Claude && !item.Antigravity && !item.CodexOAuthAvailable && row.GetCredential("refresh_token") == ""
	}
	if !item.SubscriptionExpiresAt.IsZero() {
		resp.SubscriptionExpiresAt = item.SubscriptionExpiresAt.UTC().Format(time.RFC3339)
	}
	resp.Subscription = auth.BuildSubscriptionStatusView(item.PlanType, item.SubscriptionExpiresAt, auth.SubscriptionMeta{}, time.Now(), time.Local)
	if item.SchedulerPriority != 0 {
		priority := item.SchedulerPriority
		resp.SchedulerPriority = &priority
	}
	resp.SchedulerPriorityEffective = item.SchedulerPriority
	if item.UsagePercent5hOK {
		pct := item.UsagePercent5h
		resp.UsagePercent5h = &pct
	}
	if item.UsagePercent7dOK {
		pct := item.UsagePercent7d
		resp.UsagePercent7d = &pct
	}
	if item.UsagePercentSparkOK {
		pct := item.UsagePercentSpark
		resp.UsagePercentSpark = &pct
	}
	if !item.Reset5hAt.IsZero() {
		resp.Reset5hAt = item.Reset5hAt.Format(time.RFC3339)
	}
	if !item.Reset7dAt.IsZero() {
		resp.Reset7dAt = item.Reset7dAt.Format(time.RFC3339)
	}
	if !item.ResetSparkAt.IsZero() {
		resp.ResetSparkAt = item.ResetSparkAt.Format(time.RFC3339)
	}
	if item.Window7dSeconds > 0 {
		sec := item.Window7dSeconds
		resp.Window7dSeconds = &sec
		if sec >= 25*24*3600 {
			resp.Window7dKind = "monthly"
		} else {
			resp.Window7dKind = "weekly"
		}
	}
	if !item.LastUsedAt.IsZero() {
		resp.LastUsedAt = item.LastUsedAt.Format(time.RFC3339)
	}
	if !item.LastUnauthorizedAt.IsZero() {
		resp.LastUnauthorizedAt = item.LastUnauthorizedAt.Format(time.RFC3339)
	}
	if !item.LastRateLimitedAt.IsZero() {
		resp.LastRateLimitedAt = item.LastRateLimitedAt.Format(time.RFC3339)
	}
	if !item.LastTimeoutAt.IsZero() {
		resp.LastTimeoutAt = item.LastTimeoutAt.Format(time.RFC3339)
	}
	if !item.CooldownUntil.IsZero() {
		resp.CooldownUntil = item.CooldownUntil.Format(time.RFC3339)
	}
	resp.CooldownReason = item.CooldownReason
	resp.SIWCCooldownWindow = accountSWRecoveryWindow(item)
	if item.SIWC {
		ready := item.SIWCReady
		resp.SIWCSchedulable = &ready
	}
	if item.CreditBalance != "" {
		balance := item.CreditBalance
		hasCredits := item.HasPositiveCredits
		resp.CreditsBalance = &balance
		resp.CreditsHasCredits = &hasCredits
	} else if item.HasPositiveCredits {
		hasCredits := true
		resp.CreditsHasCredits = &hasCredits
	}
	return resp
}

type batchUsageRefreshRequest struct {
	IDs []int64 `json:"ids"`
}

type batchUsageRefreshItem struct {
	ID                   int64    `json:"id"`
	Success              bool     `json:"success"`
	Error                string   `json:"error,omitempty"`
	Deduplicated         bool     `json:"deduplicated,omitempty"`
	PlanType             string   `json:"plan_type,omitempty"`
	Status               string   `json:"status,omitempty"`
	SIWCCooldownWindow   string   `json:"siwc_cooldown_window,omitempty"`
	CooldownReason       string   `json:"cooldown_reason,omitempty"`
	CooldownUntil        string   `json:"cooldown_until,omitempty"`
	UsagePercent5h       *float64 `json:"usage_percent_5h"`
	UsagePercent7d       *float64 `json:"usage_percent_7d"`
	UsagePercentSpark    *float64 `json:"usage_percent_spark"`
	Reset5hAt            string   `json:"reset_5h_at,omitempty"`
	Reset7dAt            string   `json:"reset_7d_at,omitempty"`
	ResetSparkAt         string   `json:"reset_spark_at,omitempty"`
	SIWCUsageProbeError  string   `json:"siwc_usage_probe_error,omitempty"`
	SIWCUsageProbeStatus int      `json:"siwc_usage_probe_status,omitempty"`
	SIWCUsageProbeAt     string   `json:"siwc_usage_probe_at,omitempty"`
	WebQuotaAvailable    bool     `json:"web_quota_available"`
	WebQuotaExpiresAt    string   `json:"web_quota_expires_at,omitempty"`
	QuotaAvailable       bool     `json:"quota_available"`
}

type batchUsageRefreshResponse struct {
	Results    []batchUsageRefreshItem `json:"results"`
	Total      int                     `json:"total"`
	Succeeded  int                     `json:"succeeded"`
	Failed     int                     `json:"failed"`
	DurationMs int64                   `json:"duration_ms"`
}

func normalizeBatchUsageRefreshIDs(raw []int64) ([]int64, error) {
	if len(raw) == 0 {
		return nil, errors.New("ids 不能为空")
	}
	ids := make([]int64, 0, len(raw))
	seen := make(map[int64]struct{}, len(raw))
	for _, id := range raw {
		if id <= 0 {
			return nil, fmt.Errorf("无效的账号 ID: %d", id)
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) > accountBatchUsageRefreshMaxIDs {
		return nil, fmt.Errorf("单次最多刷新 %d 个账号", accountBatchUsageRefreshMaxIDs)
	}
	return ids, nil
}

// BatchRefreshAccountUsage refreshes WHAM / web_quota usage for up to 50
// accounts with a bounded worker pool, per-account timeout, small start jitter
// and shared per-account probe deduplication. Individual failures are isolated.
// POST /api/admin/accounts/batch-usage-refresh
func (h *Handler) BatchRefreshAccountUsage(c *gin.Context) {
	var req batchUsageRefreshRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeError(c, http.StatusBadRequest, "请求格式错误")
		return
	}
	ids, err := normalizeBatchUsageRefreshIDs(req.IDs)
	if err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	started := time.Now()
	resp := h.runBatchUsageRefresh(c.Request.Context(), ids, accountBatchUsageRefreshWorkers, accountBatchUsageRefreshPerAccount)
	resp.DurationMs = time.Since(started).Milliseconds()
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) runBatchUsageRefresh(parent context.Context, ids []int64, workers int, perAccountTimeout time.Duration) batchUsageRefreshResponse {
	ctx, cancel := context.WithTimeout(parent, accountBatchUsageRefreshTimeout)
	defer cancel()
	if workers <= 0 {
		workers = accountBatchUsageRefreshWorkers
	}
	if workers > len(ids) {
		workers = len(ids)
	}
	results := make([]batchUsageRefreshItem, len(ids))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				id := ids[index]
				results[index] = h.refreshOneAccountUsageForBatch(ctx, id, index, perAccountTimeout)
			}
		}()
	}
	for index := range ids {
		if ctx.Err() != nil {
			for rest := index; rest < len(ids); rest++ {
				results[rest] = batchUsageRefreshItem{ID: ids[rest], Error: ctx.Err().Error()}
			}
			break
		}
		jobs <- index
	}
	close(jobs)
	wg.Wait()

	resp := batchUsageRefreshResponse{
		Results: results,
		Total:   len(results),
	}
	snapshotDirty := false
	for _, item := range results {
		if item.Success {
			resp.Succeeded++
			snapshotDirty = true
		} else {
			resp.Failed++
			if item.Deduplicated {
				snapshotDirty = true
			}
		}
	}
	if snapshotDirty {
		h.expireAccountListSnapshot(database.UpstreamChannelCodex)
	}
	return resp
}

func (h *Handler) refreshOneAccountUsageForBatch(parent context.Context, id int64, index int, perAccountTimeout time.Duration) batchUsageRefreshItem {
	ctx, cancel := context.WithTimeout(parent, perAccountTimeout)
	defer cancel()

	if jitter := time.Duration((index*37)%120) * time.Millisecond; jitter > 0 {
		timer := time.NewTimer(jitter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return batchUsageRefreshItem{ID: id, Error: ctx.Err().Error()}
		case <-timer.C:
		}
	}

	account := h.store.FindByID(id)
	if account == nil && h.db != nil {
		_ = h.store.LoadAccountByID(ctx, id)
		account = h.store.FindByID(id)
	}
	if account == nil {
		return batchUsageRefreshItem{ID: id, Error: "账号不在运行时池中"}
	}

	probeErr, deduplicated := h.probeAccountUsageDeduplicated(ctx, account)
	item := buildBatchUsageRefreshItem(account)
	item.Deduplicated = deduplicated
	if probeErr != nil {
		item.Error = probeErr.Error()
		return item
	}
	item.Success = true
	return item
}

// probeAccountUsageDeduplicated shares the per-account usageProbeInFlight gate
// with background periodic probes. If a probe is already running, wait briefly
// for its observation instead of sending a duplicate upstream request.
func (h *Handler) probeAccountUsageDeduplicated(ctx context.Context, account *auth.Account) (error, bool) {
	if account == nil {
		return errors.New("账号不存在"), false
	}
	if account.TryBeginUsageProbe() {
		defer account.FinishUsageProbe()
		return h.ProbeUsageSnapshot(ctx, account), false
	}
	baseline := account.UsageObservedAt()
	ticker := time.NewTicker(accountBatchUsageRefreshPollEvery)
	defer ticker.Stop()
	for {
		if !account.UsageProbeInFlight() {
			if account.UsageObservedAt().After(baseline) {
				if account.IsSIWC() {
					if _, msg := account.SIWCQuotaStatus(); msg != "" {
						return errors.New(msg), true
					}
				}
				return nil, true
			}
			if account.TryBeginUsageProbe() {
				defer account.FinishUsageProbe()
				return h.ProbeUsageSnapshot(ctx, account), false
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err(), false
		case <-ticker.C:
		}
	}
}

func buildBatchUsageRefreshItem(account *auth.Account) batchUsageRefreshItem {
	item := batchUsageRefreshItem{ID: account.DBID}
	snapshot := account.GetAccountListRuntimeSnapshot()
	item.PlanType = snapshot.PlanType
	if item.PlanType == "" {
		item.PlanType = account.GetPlanType()
	}
	item.Status = snapshot.Status
	item.CooldownReason = snapshot.CooldownReason
	if !snapshot.CooldownUntil.IsZero() && snapshot.CooldownUntil.After(time.Now()) {
		item.CooldownUntil = snapshot.CooldownUntil.UTC().Format(time.RFC3339)
		if snapshot.CooldownReason == auth.SIWCUsageLimitCooldownReason {
			item.SIWCCooldownWindow = swDeadlineWindow(account, nil, item.PlanType, false, item.Status, snapshot.CooldownUntil, snapshot.LastRateLimitedAt)
		}
	} else {
		item.CooldownReason = ""
	}
	if snapshot.UsagePercent5hValid {
		pct := snapshot.UsagePercent5h
		item.UsagePercent5h = &pct
	}
	if snapshot.UsagePercent7dValid {
		pct := snapshot.UsagePercent7d
		item.UsagePercent7d = &pct
	}
	if snapshot.UsagePercentSparkValid {
		pct := snapshot.UsagePercentSpark
		item.UsagePercentSpark = &pct
	}
	if !snapshot.Reset5hAt.IsZero() {
		item.Reset5hAt = snapshot.Reset5hAt.UTC().Format(time.RFC3339)
	}
	if !snapshot.Reset7dAt.IsZero() {
		item.Reset7dAt = snapshot.Reset7dAt.UTC().Format(time.RFC3339)
	}
	if !snapshot.ResetSparkAt.IsZero() {
		item.ResetSparkAt = snapshot.ResetSparkAt.UTC().Format(time.RFC3339)
	}
	health, msg := account.SIWCQuotaStatus()
	item.SIWCUsageProbeError = msg
	if health != nil {
		item.SIWCUsageProbeAt = health.CheckedAt
		if health.HTTPStatus >= 400 {
			item.SIWCUsageProbeStatus = health.HTTPStatus
		}
	}
	item.WebQuotaAvailable = account.HasWebQuota()
	item.QuotaAvailable = (snapshot.UsagePercent5hValid || snapshot.UsagePercent7dValid) && (health == nil || health.State == auth.SIWCQuotaOK)
	if wq := account.WebQuotaCredentialsSnapshot(); wq != nil && !wq.ExpiresAt.IsZero() {
		item.WebQuotaExpiresAt = wq.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return item
}
