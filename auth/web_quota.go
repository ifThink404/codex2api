package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/database"
)

const (
	WebQuotaCredentialKey  = "web_quota"
	WebQuotaCredentialType = "chatgpt_web_at"
	WebQuotaAvailableKey   = "web_quota_available"
	WebQuotaExpirySkew     = 60 * time.Second
)

// WebQuotaCredentials holds the ChatGPT web session access token used only for
// read-only WHAM quota queries. It never enters the Codex OAuth or SIWC slots.
type WebQuotaCredentials struct {
	Email       string    `json:"email,omitempty"`
	Type        string    `json:"type"`
	AccessToken string    `json:"access_token"`
	AccountID   string    `json:"account_id,omitempty"`
	PlanType    string    `json:"plan_type,omitempty"`
	UserID      string    `json:"user_id,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	SavedAt     time.Time `json:"saved_at,omitempty"`
}

func parseWebQuotaTime(data []byte) (time.Time, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		return time.Time{}, nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return time.Time{}, nil
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z07:00", "2006-01-02 15:04:05Z07:00"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), nil
			}
		}
		if unix, err := strconv.ParseInt(s, 10, 64); err == nil && unix > 0 {
			return webQuotaUnixTime(unix), nil
		}
		if unix, err := strconv.ParseFloat(s, 64); err == nil && unix > 0 {
			return time.Unix(int64(unix), 0).UTC(), nil
		}
		return time.Time{}, errors.New("invalid web_quota timestamp")
	}
	var n json.Number
	if err := json.Unmarshal(trimmed, &n); err == nil {
		if unix, err := n.Int64(); err == nil && unix > 0 {
			return webQuotaUnixTime(unix), nil
		}
	}
	return time.Time{}, errors.New("invalid web_quota timestamp")
}

func webQuotaUnixTime(unix int64) time.Time {
	if unix > 1_000_000_000_000 {
		return time.UnixMilli(unix).UTC()
	}
	return time.Unix(unix, 0).UTC()
}

func (v *WebQuotaCredentials) UnmarshalJSON(data []byte) error {
	var raw struct {
		Email            string          `json:"email"`
		Type             string          `json:"type"`
		AccessToken      string          `json:"access_token"`
		AccessTokenCamel string          `json:"accessToken"`
		AccountID        string          `json:"account_id"`
		ChatGPTAccountID string          `json:"chatgpt_account_id"`
		PlanType         string          `json:"plan_type"`
		PlanTypeCamel    string          `json:"planType"`
		UserID           string          `json:"user_id"`
		ChatGPTUserID    string          `json:"chatgpt_user_id"`
		ExpiresAt        json.RawMessage `json:"expires_at"`
		SavedAt          json.RawMessage `json:"saved_at"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	expiresAt, err := parseWebQuotaTime(raw.ExpiresAt)
	if err != nil {
		return err
	}
	savedAt, err := parseWebQuotaTime(raw.SavedAt)
	if err != nil {
		return err
	}
	at := strings.TrimSpace(raw.AccessToken)
	if at == "" {
		at = strings.TrimSpace(raw.AccessTokenCamel)
	}
	accountID := strings.TrimSpace(raw.AccountID)
	if accountID == "" {
		accountID = strings.TrimSpace(raw.ChatGPTAccountID)
	}
	planType := strings.TrimSpace(raw.PlanType)
	if planType == "" {
		planType = strings.TrimSpace(raw.PlanTypeCamel)
	}
	userID := strings.TrimSpace(raw.UserID)
	if userID == "" {
		userID = strings.TrimSpace(raw.ChatGPTUserID)
	}
	*v = WebQuotaCredentials{
		Email:       strings.TrimSpace(raw.Email),
		Type:        strings.TrimSpace(raw.Type),
		AccessToken: at,
		AccountID:   accountID,
		PlanType:    strings.ToLower(planType),
		UserID:      userID,
		ExpiresAt:   expiresAt,
		SavedAt:     savedAt,
	}
	return nil
}

func decodeWebQuotaJWTClaims(token string) (exp time.Time, accountID, planType, userID string) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, "", "", ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, "", "", ""
	}
	var claims struct {
		Exp  int64 `json:"exp"`
		Auth struct {
			AccountID string `json:"chatgpt_account_id"`
			PlanType  string `json:"chatgpt_plan_type"`
			UserID    string `json:"chatgpt_user_id"`
		} `json:"https://api.openai.com/auth"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return time.Time{}, "", "", ""
	}
	if claims.Exp > 0 {
		exp = time.Unix(claims.Exp, 0).UTC()
	}
	return exp, strings.TrimSpace(claims.Auth.AccountID), strings.ToLower(strings.TrimSpace(claims.Auth.PlanType)), strings.TrimSpace(claims.Auth.UserID)
}

func NormalizeWebQuotaCredentials(v *WebQuotaCredentials) error {
	if v == nil {
		return errors.New("网页版额度凭据不能为空")
	}
	if v.Type != "" && !strings.EqualFold(strings.TrimSpace(v.Type), WebQuotaCredentialType) {
		return errors.New("网页版额度凭据 type 必须为 chatgpt_web_at")
	}
	v.Type = WebQuotaCredentialType
	v.Email = strings.TrimSpace(v.Email)
	v.AccessToken = strings.TrimSpace(v.AccessToken)
	v.AccountID = strings.TrimSpace(v.AccountID)
	v.PlanType = strings.ToLower(strings.TrimSpace(v.PlanType))
	v.UserID = strings.TrimSpace(v.UserID)
	if v.AccessToken == "" {
		return errors.New("网页版额度凭据缺少 access_token")
	}
	if len(v.AccessToken) > 32768 {
		return errors.New("网页版额度凭据 access_token 过长")
	}
	jwtExp, jwtAccountID, jwtPlanType, jwtUserID := decodeWebQuotaJWTClaims(v.AccessToken)
	if v.AccountID == "" {
		v.AccountID = jwtAccountID
	}
	if v.PlanType == "" {
		v.PlanType = jwtPlanType
	}
	if v.UserID == "" {
		v.UserID = jwtUserID
	}
	if v.ExpiresAt.IsZero() {
		v.ExpiresAt = jwtExp
	}
	if v.ExpiresAt.IsZero() {
		return errors.New("网页版额度凭据缺少有效的 expires_at")
	}
	if v.SavedAt.IsZero() {
		v.SavedAt = time.Now().UTC()
	}
	return nil
}

func (v *WebQuotaCredentials) Clone() *WebQuotaCredentials {
	if v == nil {
		return nil
	}
	copy := *v
	return &copy
}

func (v *WebQuotaCredentials) ExpiredAt(now time.Time, skew time.Duration) bool {
	if v == nil || strings.TrimSpace(v.AccessToken) == "" || v.ExpiresAt.IsZero() {
		return true
	}
	return !v.ExpiresAt.After(now.Add(skew))
}

func (v *WebQuotaCredentials) Fields() map[string]interface{} {
	if v == nil {
		return nil
	}
	fields := map[string]interface{}{
		"type":         WebQuotaCredentialType,
		"access_token": v.AccessToken,
		"expires_at":   v.ExpiresAt.UTC().Format(time.RFC3339),
	}
	if v.AccountID != "" {
		fields["account_id"] = v.AccountID
	}
	if v.PlanType != "" {
		fields["plan_type"] = v.PlanType
	}
	if v.UserID != "" {
		fields["user_id"] = v.UserID
	}
	if !v.SavedAt.IsZero() {
		fields["saved_at"] = v.SavedAt.UTC().Format(time.RFC3339)
	}
	return fields
}

func decodeWebQuotaValue(raw interface{}) (*WebQuotaCredentials, error) {
	if raw == nil {
		return nil, nil
	}
	var b []byte
	switch typed := raw.(type) {
	case string:
		if strings.TrimSpace(typed) == "" || strings.TrimSpace(typed) == "null" {
			return nil, nil
		}
		b = []byte(typed)
	case []byte:
		if len(bytes.TrimSpace(typed)) == 0 || bytes.Equal(bytes.TrimSpace(typed), []byte("null")) {
			return nil, nil
		}
		b = typed
	case json.RawMessage:
		if len(bytes.TrimSpace(typed)) == 0 || bytes.Equal(bytes.TrimSpace(typed), []byte("null")) {
			return nil, nil
		}
		b = typed
	default:
		var err error
		b, err = json.Marshal(raw)
		if err != nil {
			return nil, err
		}
	}
	var cred WebQuotaCredentials
	if err := json.Unmarshal(b, &cred); err != nil {
		return nil, err
	}
	if cred.Type != "" && !strings.EqualFold(cred.Type, WebQuotaCredentialType) {
		return nil, errors.New("invalid web_quota type")
	}
	if cred.AccessToken == "" {
		return nil, nil
	}
	cred.Type = WebQuotaCredentialType
	return &cred, nil
}

func WebQuotaCredentialsFromRow(row *database.AccountRow) *WebQuotaCredentials {
	if row == nil || row.Credentials == nil {
		return nil
	}
	cred, err := decodeWebQuotaValue(row.Credentials[WebQuotaCredentialKey])
	if err != nil {
		return nil
	}
	return cred
}

func RowHasWebQuota(row *database.AccountRow) bool {
	if row == nil {
		return false
	}
	if row.GetCredentialBool(WebQuotaAvailableKey) {
		return true
	}
	cred := WebQuotaCredentialsFromRow(row)
	return cred != nil && cred.AccessToken != ""
}

func webQuotaCredentialsEqual(a, b *WebQuotaCredentials) bool {
	if a == nil || b == nil {
		return (a == nil || a.AccessToken == "") && (b == nil || b.AccessToken == "")
	}
	return a.AccessToken == b.AccessToken &&
		a.AccountID == b.AccountID &&
		a.PlanType == b.PlanType &&
		a.ExpiresAt.Equal(b.ExpiresAt)
}

func (a *Account) SetWebQuotaCredentials(v *WebQuotaCredentials) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.setWebQuotaCredentialsLocked(v)
}

func (a *Account) setWebQuotaCredentialsLocked(v *WebQuotaCredentials) {
	a.webQuota = v.Clone()
	if a.webQuota == nil {
		return
	}
	if a.AccountID == "" && a.webQuota.AccountID != "" {
		a.AccountID = a.webQuota.AccountID
	}
	if (a.PlanType == "" || a.PlanType == "siwc") && a.webQuota.PlanType != "" {
		a.PlanType = strings.ToLower(strings.TrimSpace(a.webQuota.PlanType))
	}
}

func (a *Account) WebQuotaCredentialsSnapshot() *WebQuotaCredentials {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.webQuota.Clone()
}

func (a *Account) HasWebQuota() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.hasWebQuotaLocked()
}

func (a *Account) hasWebQuotaLocked() bool {
	return a.webQuota != nil && strings.TrimSpace(a.webQuota.AccessToken) != ""
}

func (s *Store) ApplyAccountWebQuota(id int64, v *WebQuotaCredentials) {
	if s == nil {
		return
	}
	acc := s.FindByID(id)
	if acc == nil {
		return
	}
	acc.SetWebQuotaCredentials(v)
	s.fastSchedulerUpdate(acc)
}
