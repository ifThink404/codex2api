package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/gin-gonic/gin"
)

func TestListAccountsPageSortsBySubscriptionExpiryAcrossPages(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	ctx := context.Background()
	// Deliberately mix IDs, time zones, expired subscriptions and unknown dates.
	// A token expiry or pending renewal must not supply a subscription date.
	fixtures := []struct {
		name, expiry string
		api          bool
	}{
		{name: "invalid", expiry: "not-a-date"},
		{name: "late", expiry: "2027-03-20T08:00:00+08:00"},
		{name: "soon", expiry: "2027-02-10T08:00:00+08:00"},
		{name: "same-instant", expiry: "2027-02-10T00:00:00Z"},
		{name: "expired", expiry: "2020-01-01T00:00:00Z"},
		{name: "pending-renewal"},
		{name: "token-only"},
		{name: "untracked-api", expiry: "2019-01-01T00:00:00Z", api: true},
	}
	ids := make([]int64, len(fixtures))
	for i, fixture := range fixtures {
		credentials := map[string]interface{}{
			"upstream_type": auth.UpstreamSIWC, "siwc_enabled": true,
			"plan_type": "pro", "subscription_expires_at": fixture.expiry,
			"expires_at": "2018-01-01T00:00:00Z", "siwc_expires_at": "2018-01-01T00:00:00Z",
		}
		if fixture.name == "pending-renewal" {
			credentials[auth.SubscriptionSyncStateCredentialKey] = auth.SubscriptionSyncPending
			credentials[auth.SubscriptionRenewalDetectedAtCredentialKey] = "2026-10-15T00:00:00Z"
		}
		if fixture.api {
			credentials["upstream_type"] = auth.UpstreamOpenAIResponses
			credentials["plan_type"] = "api"
		}
		id, err := db.InsertAccountWithCredentials(ctx, "expiry-sort-"+fixture.name, credentials, "")
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
	}
	store := auth.NewStore(db, nil, nil)
	store.SetLazyMode(true)
	if err := store.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Stop)
	tokenCache := cache.NewMemory(1)
	t.Cleanup(func() { _ = tokenCache.Close() })
	handler := NewHandler(store, db, tokenCache, nil, "")

	for _, order := range []string{"asc", "desc", "asc"} {
		want := []int64{ids[4], ids[2], ids[3], ids[1], ids[0], ids[5], ids[6], ids[7]}
		if order == "desc" {
			want = []int64{ids[1], ids[2], ids[3], ids[4], ids[0], ids[5], ids[6], ids[7]}
		}
		var got []int64
		for pageNum := 1; pageNum <= 4; pageNum++ {
			recorder := invokeListAccounts(t, handler, fmt.Sprintf("/api/admin/accounts?view=page&channel=codex&search=expiry-sort-&page=%d&page_size=2&sort=subscription_expires_at&order=%s", pageNum, order))
			if recorder.Code != http.StatusOK {
				t.Fatalf("order=%s page=%d status=%d: %s", order, pageNum, recorder.Code, recorder.Body.String())
			}
			var page accountsPageResponse
			if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			if page.Total != len(fixtures) || page.Page != pageNum || len(page.Accounts) != 2 {
				t.Fatalf("unexpected pagination: total=%d page=%d rows=%d", page.Total, page.Page, len(page.Accounts))
			}
			for _, account := range page.Accounts {
				got = append(got, account.ID)
				if account.Subscription != nil && account.Subscription.ExpiresAt != "" && strings.Contains(account.Subscription.ExpiresAt, "2018") {
					t.Fatal("subscription display used token expiry")
				}
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("order=%s got %v, want %v", order, got, want)
		}
	}
}
