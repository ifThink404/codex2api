package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func TestAccountCalendarMatchesTodayStats(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	ctx := context.Background()
	id, err := db.InsertAccountWithCredentials(ctx, "codex", map[string]interface{}{"email": "calendar@example.test"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		status int
		retry  bool
	}{{200, false}, {429, true}, {499, false}} {
		if err = db.InsertUsageLog(ctx, &database.UsageLogInput{AccountID: id, Endpoint: "/v1/responses", Model: "gpt-5.4", StatusCode: entry.status, IsRetryAttempt: entry.retry, TotalTokens: 40}); err != nil {
			t.Fatal(err)
		}
	}
	db.FlushUsageLogs()
	h := &Handler{db: db}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/admin/accounts/page-stats?view=periods&ids=%d,%d", id, id+1000), nil)
	h.GetAccountPageStats(c)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var v struct {
		Stats    map[int64]map[string]accountUsageWindow `json:"stats"`
		Calendar struct {
			Starts map[string]time.Time `json:"starts"`
		} `json:"calendar"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"today", "week", "month"} {
		want, e := db.GetAccountUsageSinceByIDs(ctx, []int64{id}, v.Calendar.Starts[p])
		if e != nil {
			t.Fatal(e)
		}
		got := v.Stats[id]["usage_"+p+"_detail"]
		if got.Requests != 1 || got.AccountBilled != want[id].AccountBilled {
			t.Fatalf("%s %+v want %+v", p, got, want[id])
		}
		if _, ok := v.Stats[id+1000]["usage_"+p+"_detail"]; !ok {
			t.Fatal("missing explicit zero")
		}
	}
}

func TestAccountCalendarServerTimezone(t *testing.T) {
	loc := time.FixedZone("test-zone", 8*3600)
	now := time.Date(2026, 10, 1, 1, 0, 0, 0, loc)
	v := accountCalendarStarts(now)
	if v["today"].Hour() != 0 || v["week"].Format("2006-01-02") != "2026-09-28" || !v["today"].Equal(v["month"]) {
		t.Fatal(v)
	}
}
