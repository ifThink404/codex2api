package auth

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func makeWebQuotaTestJWT(t *testing.T, exp time.Time, accountID, planType, userID string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(map[string]interface{}{
		"exp": exp.Unix(),
		"https://api.openai.com/auth": map[string]interface{}{
			"chatgpt_account_id": accountID,
			"chatgpt_plan_type":  planType,
			"chatgpt_user_id":    userID,
		},
	})
	require.NoError(t, err)
	return header + "." + base64.RawURLEncoding.EncodeToString(payloadBytes) + ".sig"
}

func TestWebQuotaNormalizeAndExpirySkew(t *testing.T) {
	now := time.Now().UTC()
	token := makeWebQuotaTestJWT(t, now.Add(10*24*time.Hour), "ws-plus-1", "plus", "user-1")
	var cred WebQuotaCredentials
	require.NoError(t, json.Unmarshal([]byte(`{"email":"plus@example.test","type":"chatgpt_web_at","access_token":"`+token+`"}`), &cred))
	require.NoError(t, NormalizeWebQuotaCredentials(&cred))
	require.Equal(t, WebQuotaCredentialType, cred.Type)
	require.Equal(t, "ws-plus-1", cred.AccountID)
	require.Equal(t, "plus", cred.PlanType)
	require.Equal(t, "user-1", cred.UserID)
	require.False(t, cred.SavedAt.IsZero())
	require.False(t, cred.ExpiredAt(now, WebQuotaExpirySkew))

	cred.ExpiresAt = now.Add(45 * time.Second)
	require.True(t, cred.ExpiredAt(now, WebQuotaExpirySkew), "within 60s skew must be treated as expired")
	cred.ExpiresAt = now.Add(61 * time.Second)
	require.False(t, cred.ExpiredAt(now, WebQuotaExpirySkew))
	cred.ExpiresAt = now.Add(-time.Minute)
	require.True(t, cred.ExpiredAt(now, WebQuotaExpirySkew))

	bad := &WebQuotaCredentials{Type: "codex", AccessToken: "abc"}
	require.Error(t, NormalizeWebQuotaCredentials(bad))
	missingExp := &WebQuotaCredentials{Type: WebQuotaCredentialType, AccessToken: "not-a-jwt"}
	require.Error(t, NormalizeWebQuotaCredentials(missingExp))
}

func TestWebQuotaRuntimeAccountIsolationAndProbeEligibility(t *testing.T) {
	now := time.Now().UTC()
	off := false
	acc := &Account{
		DBID:               2753,
		UpstreamType:       UpstreamSIWC,
		SIWCEnabled:        true,
		SIWCGranted:        true,
		SIWCRegistrationID: "reg-1",
		SIWCAccessToken:    "sw-inference-at",
		CodexNative:        &off,
	}
	require.False(t, acc.HasCodexOAuth())
	require.False(t, acc.HasWebQuota())
	require.False(t, acc.NeedsUsageProbe(10*time.Minute), "pure SW without web_quota must stay out of background WHAM probes")

	cred := &WebQuotaCredentials{
		Type:        WebQuotaCredentialType,
		AccessToken: "web-secret-at",
		AccountID:   "ws-plus-2753",
		PlanType:    "plus",
		ExpiresAt:   now.Add(10 * 24 * time.Hour),
		SavedAt:     now,
	}
	acc.SetWebQuotaCredentials(cred)
	require.False(t, acc.HasCodexOAuth(), "web_quota must never enable Codex OAuth")
	require.Empty(t, acc.GetAccessToken(), "web_quota must not populate native AccessToken")
	require.Empty(t, acc.RefreshToken)
	require.Equal(t, "sw-inference-at", acc.SIWCAccessToken)
	require.True(t, acc.HasWebQuota())
	require.Equal(t, "ws-plus-2753", acc.AccountID)
	require.Equal(t, "plus", acc.PlanType)
	require.False(t, *acc.CodexNative)
	require.True(t, acc.NeedsUsageProbe(10*time.Minute), "pure SW with web_quota should be eligible for periodic WHAM probes")
	acc.MarkSIWCUsageObservation(now)
	require.False(t, acc.NeedsUsageProbe(10*time.Minute), "fresh web_quota probe observation should respect maxAge")

	raw, err := json.Marshal(acc)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "web-secret-at", "Account JSON serialization must not leak web_quota token")

	row := &database.AccountRow{ID: 2753, Credentials: map[string]interface{}{
		"upstream_type": UpstreamSIWC,
		"web_quota":     cred.Fields(),
	}}
	require.True(t, RowHasWebQuota(row))
	parsed := WebQuotaCredentialsFromRow(row)
	require.NotNil(t, parsed)
	require.Equal(t, "web-secret-at", parsed.AccessToken)

	jsonRow := &database.AccountRow{ID: 2753, Credentials: map[string]interface{}{
		"web_quota": `{"type":"chatgpt_web_at","access_token":"json-at","expires_at":"2099-01-01T00:00:00Z"}`,
	}}
	require.True(t, RowHasWebQuota(jsonRow))
	require.Equal(t, "json-at", WebQuotaCredentialsFromRow(jsonRow).AccessToken)

	acc.SetWebQuotaCredentials(nil)
	require.False(t, acc.HasWebQuota())
	require.False(t, strings.Contains(acc.AccountID, "nil"))
}
