package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestAccountExactCreditsPaginationAndSelectors(t *testing.T) {
	h, ids, _ := newPagedAccountsHandler(t)
	h.store.FindByID(ids[0]).SetCreditBalance("62500.0000000000", true, false, true)
	h.store.FindByID(ids[1]).SetCreditBalance("062500.00", true, false, false)
	h.store.FindByID(ids[2]).SetCreditBalance("62500.0000000001", true, false, false)
	for page := 1; page <= 2; page++ {
		r := invokeListAccounts(t, h, fmt.Sprintf("/api/admin/accounts?view=page&channel=codex&page_size=1&page=%d&credits_balance=62500.00", page))
		require.Equal(t, http.StatusOK, r.Code, r.Body.String())
		var result accountsPageResponse
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &result))
		require.Equal(t, 2, result.Total)
		require.Len(t, result.Accounts, 1)
		require.Equal(t, ids[page-1], result.Accounts[0].ID)
	}
	for _, tc := range []struct {
		balance, search string
		want            []int64
	}{
		{"62500", "", ids[:2]},
		{"00062500.0000", "codex2", []int64{ids[1]}},
		{"62500.0000000001", "", []int64{ids[2]}},
		{"0", "", nil},
	} {
		selected, err := h.resolveAccountOperationSelector(t.Context(), &accountOperationSelector{Channel: database.UpstreamChannelCodex, CreditsBalance: tc.balance, Search: tc.search})
		require.NoError(t, err)
		require.ElementsMatch(t, tc.want, selected)
	}
	for _, invalid := range []string{"NaN", "-1", "Infinity", "1e4", "1/2", "62500..0"} {
		r := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&credits_balance="+url.QueryEscape(invalid))
		require.Equal(t, http.StatusBadRequest, r.Code, invalid)
		_, err := h.resolveAccountOperationSelector(t.Context(), &accountOperationSelector{Channel: database.UpstreamChannelCodex, CreditsBalance: invalid})
		require.Error(t, err, invalid)
	}
}

func TestAccountExactZeroExcludesUnknownAndUnlimitedCredits(t *testing.T) {
	h, ids, _ := newPagedAccountsHandler(t)
	// Unknown must not accidentally canonicalize to zero; an unlimited grant
	// is not the finite number carried in its optional balance field.
	h.store.FindByID(ids[0]).SetCreditBalance("0.000000", false, false, false)
	h.store.FindByID(ids[2]).SetCreditBalance("0", true, true, false)
	selected, err := h.resolveAccountOperationSelector(t.Context(), &accountOperationSelector{Channel: database.UpstreamChannelCodex, CreditsBalance: "000.000"})
	require.NoError(t, err)
	require.Equal(t, []int64{ids[0]}, selected)
	require.Equal(t, "9007199254740993", accountCreditBalanceKey("09007199254740993.000"))
	require.Equal(t, "0.000000000000000001", accountCreditBalanceKey("0.0000000000000000010"))
}

func TestAccountCreditsFilterPaginationAndSelectors(t *testing.T) {
	h, ids, _ := newPagedAccountsHandler(t)
	// A positive balance remains visible even with credit spending disabled or
	// overage blocked. This filter is not a scheduler eligibility check.
	h.store.FindByID(ids[0]).SetCreditBalance("0.25", true, false, true)
	h.store.FindByID(ids[1]).SetCreditBalance("0", true, false, false)
	h.store.FindByID(ids[2]).SetCreditBalance("", true, true, false)
	for _, tc := range []struct {
		query string
		total int
		id    int64
	}{
		{"credits=positive&page=1", 2, ids[0]},
		{"credits=positive&page=2", 2, ids[2]},
		{"credits=all&page=2", 3, ids[1]},
		{"credits=positive&search=codex3", 1, ids[2]},
	} {
		r := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&page_size=1&"+tc.query)
		require.Equal(t, http.StatusOK, r.Code, r.Body.String())
		var result accountsPageResponse
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &result))
		require.Equal(t, tc.total, result.Total)
		require.Len(t, result.Accounts, 1)
		require.Equal(t, tc.id, result.Accounts[0].ID)
	}
	selected, err := h.resolveAccountOperationSelector(t.Context(), &accountOperationSelector{Channel: database.UpstreamChannelCodex, Credits: "positive"})
	require.NoError(t, err)
	require.ElementsMatch(t, []int64{ids[0], ids[2]}, selected)
	selected, err = h.resolveAccountOperationSelector(t.Context(), &accountOperationSelector{Channel: database.UpstreamChannelCodex, Credits: "positive", Search: "codex2"})
	require.NoError(t, err)
	require.Empty(t, selected)
	r := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&credits=invalid")
	require.Equal(t, http.StatusBadRequest, r.Code)
	_, err = h.resolveAccountOperationSelector(t.Context(), &accountOperationSelector{Channel: database.UpstreamChannelCodex, Credits: "invalid"})
	require.ErrorContains(t, err, "unsupported credits filter")
}

func TestAccountCreditsFilterBalancesAndStatus(t *testing.T) {
	for _, tc := range []struct {
		balance          string
		unlimited, known bool
		want             bool
	}{
		{"5000", false, true, true},
		{" 0.000000001 ", false, true, true},
		{"0.0000", false, true, false},
		{"-1", false, true, false},
		{"", false, true, false},
		{"unknown", false, true, false},
		{"NaN", false, true, false},
		{"Infinity", false, true, false},
		{"1000", false, false, false},
		{"", true, true, true},
		{"", true, false, false},
	} {
		t.Run(fmt.Sprintf("%s/%t/%t", tc.balance, tc.unlimited, tc.known), func(t *testing.T) {
			require.Equal(t, tc.want, accountHasPositiveCredits(tc.balance, tc.unlimited, tc.known))
		})
	}
	query := accountPageQuery{Credits: "positive", Status: "disabled"}
	item := &accountListSnapshotItem{HasPositiveCredits: true, Enabled: false}
	require.True(t, accountListItemMatches(item, query, database.UpstreamChannelCodex))
	item.Enabled = true
	require.False(t, accountListItemMatches(item, query, database.UpstreamChannelCodex))
	item.Enabled, item.HasPositiveCredits = false, false
	require.False(t, accountListItemMatches(item, query, database.UpstreamChannelCodex))
}
