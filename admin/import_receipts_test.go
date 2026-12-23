package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func TestImportReceiptsResolveCreatedDuplicateAndRevivedAccounts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, db, store := newReviveTestHandler(t)
	off := false
	if err := db.SaveInviteGuideConfig(context.Background(), database.InviteGuideConfig{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	token := importToken{accessToken: "at-receipt", refreshToken: "rt-receipt", email: "receipt@example.test", accountID: "workspace-receipt", idToken: makeOAuthTestIDToken("receipt@example.test", "workspace-receipt", "")}
	importOnce := func() importEvent {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/accounts/import", nil)
		h.importAccountsCommon(c, []importToken{token}, importSettings{})
		if strings.Contains(w.Body.String(), "at-receipt") || strings.Contains(w.Body.String(), "rt-receipt") {
			t.Fatal("receipt leaked credentials")
		}
		if strings.Contains(w.Header().Get("Content-Type"), "text/event-stream") {
			return lastImportEvent(t, w.Body.String())
		}
		var event importEvent
		if err := json.Unmarshal(w.Body.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		return event
	}
	first := importOnce()
	if first.ReceiptVersion != 1 || first.Success != 1 || len(first.CreatedIDs) != 1 || !reflect.DeepEqual(first.AccountIDs, first.CreatedIDs) {
		t.Fatalf("new receipt: %+v", first)
	}
	id := first.AccountIDs[0]
	second := importOnce()
	if second.ReceiptVersion != 1 || second.Duplicate != 1 || second.Success != 0 || !reflect.DeepEqual(second.AccountIDs, []int64{id}) || len(second.CreatedIDs) != 0 {
		t.Fatalf("duplicate receipt: %+v", second)
	}
	if err := store.LoadAccountByID(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	store.MarkCooldownWithError(store.FindByID(id), time.Hour, "unauthorized", "401 unauthorized")
	revived := importOnce()
	if revived.Updated != 1 || !reflect.DeepEqual(revived.AccountIDs, []int64{id}) || len(revived.CreatedIDs) != 0 {
		t.Fatalf("revived receipt: %+v", revived)
	}
	rows, err := db.ListActive(context.Background())
	if err != nil || len(rows) != 1 {
		t.Fatalf("duplicates inserted: %d %v", len(rows), err)
	}
	// Different credentials updating the same OAuth identity still resolve to
	// that account, not a new ID or an email-only guess.
	token.accessToken = "at-new-receipt"
	token.refreshToken = "rt-new-receipt"
	updated := importOnce()
	if updated.Updated != 1 || !reflect.DeepEqual(updated.AccountIDs, []int64{id}) {
		t.Fatalf("updated receipt: %+v", updated)
	}
}

func TestImportReceiptIDsAreUniquePositiveAndSorted(t *testing.T) {
	if got := uniqueImportReceiptIDs([]int64{3, 2, 3, -1, 0, 1}); !reflect.DeepEqual(got, []int64{1, 2, 3}) {
		t.Fatal(got)
	}
}

func TestImportReceiptsResolveAgentIdentityDuplicates(t *testing.T) {
	h, _, _ := newReviveTestHandler(t)
	token := importToken{agentRuntimeID: "agent-receipt", agentPrivateKey: newTestAgentPrivateKey(t), accountID: "agent-account", chatgptUserID: "agent-user"}
	receipts := &importedAccountIDs{}
	success, duplicate, failed, created := h.importAgentIdentityTokensWithReceipts(context.Background(), []importToken{token}, importSettings{}, receipts)
	if success != 1 || duplicate != 0 || failed != 0 || len(created) != 1 || !reflect.DeepEqual(receipts.snapshot(), created) {
		t.Fatal(success, duplicate, failed, created, receipts.snapshot())
	}
	second := &importedAccountIDs{}
	success, duplicate, failed, _ = h.importAgentIdentityTokensWithReceipts(context.Background(), []importToken{token}, importSettings{}, second)
	if success != 0 || duplicate != 1 || failed != 0 || !reflect.DeepEqual(second.snapshot(), created) {
		t.Fatal(success, duplicate, failed, second.snapshot())
	}
}
