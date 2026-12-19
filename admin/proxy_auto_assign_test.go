package admin

import (
	"context"
	"database/sql"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestProxyAutoAssignmentPreservesImportGroupRoute(t *testing.T) {
	for _, mode := range []string{"rt", "rt-stream", "at", "at-stream", "json-native", "json-siwc"} {
		t.Run(mode, func(t *testing.T) {
			h := newSIWCImportHandler(t)
			ctx := context.Background()
			poolURL, groupURL := "http://pool.example:8080", "http://group.example:8080"
			_, err := h.db.InsertProxy(ctx, poolURL, "")
			require.NoError(t, err)
			require.NoError(t, h.store.ReloadProxyPool())
			require.NoError(t, h.store.SetProxyPoolEnabled(true))
			groupID, err := h.db.CreateAccountGroup(ctx, "group", "", "", 0, 0, sql.NullInt64{})
			require.NoError(t, err)
			urls := []string{groupURL}
			require.NoError(t, h.db.UpdateAccountGroup(ctx, groupID, nil, nil, nil, &database.UpdateAccountGroupOpts{ProxyURLs: &urls}))
			h.store.SetGroupProxyURLs(groupID, urls)

			if strings.HasPrefix(mode, "json") {
				var document any = map[string]any{"access_token": "imported-at", "email": "native@example.test"}
				if mode == "json-siwc" {
					document = siwcImportFields(t, "oaiapp_group_proxy", "sw@example.test")
				}
				result := importSIWCFiles(t, h, "json", map[string]string{"group_ids": "[" + strconv.FormatInt(groupID, 10) + "]"}, document)
				require.Equal(t, 1, result.Success)
				require.Zero(t, result.Failed)
			} else {
				field, handler := "refresh_token", h.AddAccount
				if strings.HasPrefix(mode, "at") {
					field, handler = "access_token", h.AddATAccount
				}
				body := fmt.Sprintf(`{"%s":"imported-token","skip_refresh":true,"group_ids":[%d]}`, field, groupID)
				url := "/api/admin/accounts"
				if strings.HasSuffix(mode, "-stream") {
					url += "?stream=true"
				}
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest("POST", url, strings.NewReader(body))
				c.Request.Header.Set("Content-Type", "application/json")
				handler(c)
				require.Equal(t, 200, w.Code, w.Body.String())
			}
			rows, err := h.db.ListActive(ctx)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.Empty(t, rows[0].ProxyURL, "pool must not override the chosen group with an account pin")
			a := h.store.FindByID(rows[0].ID)
			require.NotNil(t, a)
			u, usable := h.store.ResolveUsableProxyForAccount(a)
			require.True(t, usable)
			require.Equal(t, groupURL, u)
		})
	}
}
