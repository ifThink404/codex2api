package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/codex2api/auth"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Opt-in read-only comparison. Credentials come from an external file and are
// never logged. This test does not PATCH settings or call inference/refresh.
func TestPersonalCreditsLiveReadComparison(t *testing.T) {
	path := os.Getenv("PERSONAL_CREDITS_LIVE_FILE")
	route := os.Getenv("PERSONAL_CREDITS_LIVE_PROXY")
	if path == "" || route == "" {
		t.Skip("explicit external credential file and route required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read credential file")
	}
	var rows []map[string]interface{}
	if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 {
		t.Fatal("invalid credential file")
	}
	row := rows[0]
	token, _ := row["access_token"].(string)
	id, _ := row["account_id"].(string)
	a := &auth.Account{DBID: -91015, AccessToken: token, AccountID: id}
	t.Logf("configured_transport=%s", codexTransportModeFromEnv())
	for _, tc := range []struct {
		name          string
		force, script bool
	}{{"production", false, false}, {"chrome_same_headers", true, false}, {"chrome_script_headers", true, true}} {
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://chatgpt.com/backend-api/settings/user", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("ChatGPT-Account-ID", id)
		req.Header.Set("Accept", "application/json")
		if tc.script {
			req.Header.Set("User-Agent", "codex-credit-toggle/1.0")
		} else {
			applyCodexAuxiliaryClientHeaders(req, a, "", nil, nil, "")
		}
		client := *getMaintenanceClient(a, route, "personal-credit-live-"+tc.name, tc.force)
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		response, err := client.Do(req)
		if err != nil {
			t.Logf("%s network_failure=%T", tc.name, err)
			cancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, 65536))
		response.Body.Close()
		cancel()
		var data map[string]json.RawMessage
		jsonBody := json.Unmarshal(body, &data) == nil
		enabled := "unknown"
		if jsonBody {
			var settings map[string]json.RawMessage
			_ = json.Unmarshal(data["settings"], &settings)
			if v, ok := settings[personalCreditsFeature]; ok && (string(v) == "true" || string(v) == "false") {
				enabled = string(v)
			}
		}
		lower := strings.ToLower(string(body))
		challenge := strings.Contains(lower, "cf-chl") || strings.Contains(lower, "just a moment") || strings.Contains(lower, "cloudflare")
		t.Logf("%s status=%d content_type=%s challenge=%v permission=%s", tc.name, response.StatusCode, response.Header.Get("Content-Type"), challenge, enabled)
		if response.StatusCode >= 400 && jsonBody {
			errorBody := string(data["error"])
			if errorBody == "" {
				errorBody = string(data["detail"])
			}
			for _, value := range row {
				if secret, ok := value.(string); ok && len(secret) > 3 {
					errorBody = strings.ReplaceAll(errorBody, secret, "[redacted]")
				}
			}
			if len(errorBody) > 500 {
				errorBody = errorBody[:500]
			}
			t.Log(fmt.Sprintf("%s error=%s", tc.name, errorBody))
		}
	}
}

// Enables at most one previously-disabled account for explicit live verification.
func TestPersonalCreditsLiveEnableOne(t *testing.T) {
	path, route := os.Getenv("PERSONAL_CREDITS_LIVE_FILE"), os.Getenv("PERSONAL_CREDITS_LIVE_PROXY")
	if path == "" || route == "" {
		t.Skip("external credential file and route required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read credential file")
	}
	var rows []map[string]interface{}
	if json.Unmarshal(raw, &rows) != nil {
		t.Fatal("invalid credential file")
	}
	old := auth.CurrentProxyPurposePolicy()
	defer auth.SetProxyPurposePolicy(old)
	policy := old
	policy.PersonalCredits = true
	auth.SetProxyPurposePolicy(policy)
	modified := false
	for i, row := range rows {
		if row["type"] != "codex" {
			t.Logf("entry_index=%d delegated_authorization_skipped=true", i+1)
			continue
		}
		token, _ := row["access_token"].(string)
		id, _ := row["account_id"].(string)
		a := &auth.Account{DBID: int64(-92000 - i), AccessToken: token, AccountID: id}
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		enabled, status, err := PersonalCreditsSetting(ctx, a, route, false)
		cancel()
		t.Logf("account_index=%d phase=query status=%d enabled=%v failed=%v", i+1, status, enabled, err != nil)
		if err != nil || enabled || modified || os.Getenv("PERSONAL_CREDITS_LIVE_ENABLE") != "1" {
			continue
		}
		modified = true
		ctx, cancel = context.WithTimeout(t.Context(), 25*time.Second)
		_, status, err = PersonalCreditsSetting(ctx, a, route, true)
		cancel()
		t.Logf("account_index=%d phase=enable status=%d failed=%v", i+1, status, err != nil)
		if err != nil {
			continue
		}
		ctx, cancel = context.WithTimeout(t.Context(), 25*time.Second)
		enabled, status, err = PersonalCreditsSetting(ctx, a, route, false)
		cancel()
		t.Logf("account_index=%d phase=verify status=%d enabled=%v failed=%v", i+1, status, enabled, err != nil)
	}
}

// Read-only validation of the exact production SOCKS-first path using an HTTP
// configured proxy. Keep the real endpoint/credentials outside the repository.
func TestPersonalCreditsLiveSOCKSFirst(t *testing.T) {
	path, route := os.Getenv("PERSONAL_CREDITS_LIVE_FILE"), os.Getenv("PERSONAL_CREDITS_LIVE_PROXY")
	if path == "" || route == "" {
		t.Skip("explicit external credential file and route required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read credential file")
	}
	var rows []map[string]interface{}
	if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 {
		t.Fatal("invalid credential file")
	}
	old := auth.CurrentProxyPurposePolicy()
	defer auth.SetProxyPurposePolicy(old)
	p := old
	p.PersonalCredits = true
	auth.SetProxyPurposePolicy(p)
	for _, mode := range []string{codexTransportModeStandard, codexTransportModeUTLSChrome} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("CODEX_TRANSPORT_MODE", mode)
			token, _ := rows[0]["access_token"].(string)
			id, _ := rows[0]["account_id"].(string)
			a := &auth.Account{DBID: -93015, AccessToken: token, AccountID: id}
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			enabled, status, err := PersonalCreditsSetting(ctx, a, route, false)
			t.Logf("status=%d enabled=%v failed=%v", status, enabled, err != nil)
			if err != nil || status != 200 {
				t.Fatal("live credit query did not succeed")
			}
			client := getMaintenanceClient(a, route, maintenancePurposePersonalCredits, true)
			if tr, ok := client.Transport.(*personalCreditProxyTransport); ok {
				tr.mu.Lock()
				triedSOCKS := tr.socks != nil
				tr.mu.Unlock()
				t.Logf("tried_socks=%v using_http_fallback=%v", triedSOCKS, tr.preferUntil.Load() > time.Now().UnixNano())
				if _, chrome := tr.primary.(*utlsRoundTripper); !chrome {
					t.Fatal("credit settings did not force Chrome TLS")
				}
				if !triedSOCKS {
					t.Fatal("SOCKS-first path was not exercised")
				}
			} else {
				t.Fatal("proxy negotiation transport missing")
			}
		})
	}
}
