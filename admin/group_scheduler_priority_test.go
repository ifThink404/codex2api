package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func TestAccountGroupPriorityAPIAndConcurrency(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 8})
	t.Cleanup(store.Stop)
	account := &auth.Account{DBID: 99, AccessToken: "fixture-access"}
	store.AddAccount(account)
	handler := &Handler{db: db, store: store}
	recorder := invokeAccountGroupHandler(t, http.MethodPost, "/api/admin/account-groups", nil,
		`{"name":"priority-group","scheduler_priority":30,"base_concurrency_override":4}`, handler.CreateAccountGroup)
	if recorder.Code != 200 {
		t.Fatalf("create: %d %s", recorder.Code, recorder.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	store.ApplyAccountGroups(99, []int64{created.ID})
	assertValues := func(priority *int64, concurrency int64) {
		t.Helper()
		groups, err := db.ListAccountGroups(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		got := toAccountGroupResponse(groups[0])
		if priority == nil && got.SchedulerPriority != nil || priority != nil && (got.SchedulerPriority == nil || *got.SchedulerPriority != *priority) {
			t.Fatalf("stored priority = %v, want %v", got.SchedulerPriority, priority)
		}
		want := int64(0)
		if priority != nil {
			want = *priority
		}
		if account.GetSchedulerPriority() != want || account.GetBaseConcurrencyEffective() != concurrency {
			t.Fatalf("runtime priority/concurrency = %d/%d, want %d/%d", account.GetSchedulerPriority(), account.GetBaseConcurrencyEffective(), want, concurrency)
		}
	}
	p30, n20, zero := int64(30), int64(-20), int64(0)
	assertValues(&p30, 4)
	path := fmt.Sprintf("/api/admin/account-groups/%d", created.ID)
	params := gin.Params{{Key: "id", Value: fmt.Sprint(created.ID)}}
	patch := func(body string) {
		t.Helper()
		r := invokeAccountGroupHandler(t, http.MethodPatch, path, params, body, handler.UpdateAccountGroup)
		if r.Code != 200 {
			t.Fatalf("patch: %d %s", r.Code, r.Body.String())
		}
	}
	patch(`{"base_concurrency_override":2}`)
	assertValues(&p30, 2) // Omitted priority must survive unrelated edits.
	patch(`{"scheduler_priority":-20}`)
	assertValues(&n20, 2)
	patch(`{"scheduler_priority":0}`)
	assertValues(&zero, 2)
	patch(`{"scheduler_priority":null,"base_concurrency_override":null}`)
	assertValues(nil, 8)
	for _, bad := range []string{`101`, `-101`, `1.5`, `"20"`, `true`, `{}`} {
		body := fmt.Sprintf(`{"name":"invalid","scheduler_priority":%s}`, bad)
		for _, method := range []string{http.MethodPost, http.MethodPatch} {
			fn := handler.CreateAccountGroup
			if method == http.MethodPatch {
				fn = handler.UpdateAccountGroup
			}
			r := invokeAccountGroupHandler(t, method, path, params, body, fn)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("%s %s: status %d", method, bad, r.Code)
			}
		}
	}
}

func TestListAccountsPageSortsByGroupPriority(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, ids, _ := newPagedAccountsHandler(t)
	ctx := context.Background()
	r := invokeAccountGroupHandler(t, http.MethodPost, "/api/admin/account-groups", nil,
		`{"name":"preferred","scheduler_priority":30}`, handler.CreateAccountGroup)
	if r.Code != 200 {
		t.Fatalf("create: %s", r.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids[:2] {
		if err := handler.db.SetAccountGroups(ctx, id, []int64{created.ID}); err != nil {
			t.Fatal(err)
		}
		handler.store.ApplyAccountGroups(id, []int64{created.ID})
	}
	if err := handler.db.UpdateCredentials(ctx, ids[0], map[string]interface{}{"scheduler_priority": int64(10)}); err != nil {
		t.Fatal(err)
	}
	ownPriority := int64(10)
	handler.store.ApplyAccountSchedulerPriority(ids[0], &ownPriority)
	recorder := invokeListAccounts(t, handler, "/api/admin/accounts?view=page&channel=codex&page=1&page_size=10&sort=scheduler_priority&order=desc")
	if recorder.Code != 200 {
		t.Fatalf("list: %d %s", recorder.Code, recorder.Body.String())
	}
	var page accountsPageResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Accounts) != 3 || page.Accounts[0].ID != ids[1] || page.Accounts[1].ID != ids[0] || page.Accounts[2].ID != ids[2] {
		t.Fatal("list did not sort by effective priority (group 30, account 10, default 0)")
	}
	if page.Accounts[0].SchedulerPriority != nil || page.Accounts[0].SchedulerPriorityEffective != 30 {
		t.Fatal("inherited priority must be displayed without becoming an account override")
	}
}
