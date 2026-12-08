package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestSIWCModelSyncUsesCurrentAccountProxyAndPreservesExportType(t *testing.T) {
	f := newSIWCAdminFixture(t)
	start, callback := f.start(t)
	w := f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var summary map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &summary))
	id := summary["id"].(string)
	accountID := int64(summary["account_id"].(float64))
	ctx := context.Background()
	record, err := f.h.db.GetSIWCRecord(ctx, id)
	require.NoError(t, err)
	claimed, err := f.h.db.ClaimSIWCRecord(ctx, id, record.Revision)
	require.NoError(t, err)
	claimed.Credentials["expires_at"] = time.Now().Add(-time.Minute).Format(time.RFC3339)
	require.NoError(t, f.h.db.SaveSIWCRecord(ctx, claimed, claimed.Credentials, "socks5://old-route.invalid:1080"))
	require.NoError(t, f.h.db.ReleaseSIWCRecord(ctx, claimed))
	require.NoError(t, f.h.db.SetAccountProxyURLs(ctx, map[int64]string{accountID: ""}))
	oldFactory := f.h.siwcState.newClient
	var modelCalls int
	f.h.siwcState.newClient = func(proxy string) (*auth.SIWCClient, error) {
		require.Empty(t, proxy, "cleared proxy must apply to both refresh and models")
		client, err := oldFactory(proxy)
		if err != nil {
			return nil, err
		}
		oldTransport := client.HTTP.Transport
		client.HTTP.Transport = siwcAdminTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() == auth.SIWCResource+"/models" {
				modelCalls++
				require.Equal(t, "Bearer rotated-access", r.Header.Get("Authorization"))
				return siwcAdminResponse(map[string]interface{}{"data": []interface{}{map[string]string{"id": "gpt-6-astra"}, map[string]string{"id": "gpt-6.1-sol"}}}), nil
			}
			return oldTransport.RoundTrip(r)
		})
		return client, nil
	}
	w = f.request("POST", "/registrations/"+id+"/models", nil, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, 1, modelCalls)
	require.NotContains(t, w.Body.String(), "rotated-access")
	w = f.request("PATCH", "/registrations/"+id+"/inference", map[string]interface{}{"enabled": true}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	row, err := f.h.db.GetAccountByID(ctx, accountID)
	require.NoError(t, err)
	_, ok := accountRowToExportEntry(row, exportProxyResolver{})
	require.False(t, ok)
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Params = gin.Params{{Key: "id", Value: fmt.Sprint(accountID)}}
	c.Request = httptest.NewRequest("GET", "/auth-json", nil)
	f.h.GetAccountAuthJSON(c)
	require.Equal(t, 400, response.Code)
	require.Contains(t, response.Body.String(), "SIWC")
	require.NoError(t, f.h.db.SoftDeleteAccount(ctx, accountID))
	w = f.request("GET", "/registrations", nil, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.JSONEq(t, `{"registrations":[]}`, w.Body.String())
	require.NoError(t, f.h.db.MigrateSIWCAccounts(ctx))
	_, err = f.h.db.GetAccountByID(ctx, accountID)
	require.Error(t, err, "migration must not resurrect a deleted account")
}
