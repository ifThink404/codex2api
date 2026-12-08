package proxy

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/auth"
)

func subscriptionDate(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", true
	}
	value := strings.TrimSpace(string(raw))
	var text string
	if json.Unmarshal(raw, &text) == nil {
		value = strings.TrimSpace(text)
	}
	if value == "" {
		return "", true
	}
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed.UTC().Format(time.RFC3339Nano), true
	}
	seconds, err := strconv.ParseFloat(value, 64)
	if err != nil || seconds <= 0 || seconds > 253402300799999 {
		return "", false
	}
	if seconds > 1e12 {
		seconds /= 1000
	}
	parsed := time.Unix(int64(seconds), int64((seconds-float64(int64(seconds)))*1e9)).UTC()
	if parsed.Year() < 1970 || parsed.Year() > 9999 {
		return "", false
	}
	return parsed.Format(time.RFC3339Nano), true
}

// Capture only bounded subscription facts. Unknown fields, invoice payloads,
// URLs, tokens and arbitrary provider objects are never retained.
func (s *ChatGPTSubscription) UnmarshalJSON(body []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	*s = ChatGPTSubscription{}
	invalid := false
	text := func(m map[string]json.RawMessage, key string) string {
		raw := m[key]
		if len(raw) == 0 || string(raw) == "null" {
			return ""
		}
		var value string
		if json.Unmarshal(raw, &value) != nil {
			invalid = true
			return ""
		}
		return auth.SubscriptionText(value)
	}
	boolean := func(m map[string]json.RawMessage, key string) *bool {
		raw := m[key]
		if len(raw) == 0 || string(raw) == "null" {
			return nil
		}
		var value bool
		if json.Unmarshal(raw, &value) != nil {
			invalid = true
			return nil
		}
		return &value
	}
	date := func(m map[string]json.RawMessage, key string) string {
		value, valid := subscriptionDate(m[key])
		invalid = invalid || !valid
		return value
	}
	object := func(key string) map[string]json.RawMessage {
		var value map[string]json.RawMessage
		if raw := fields[key]; len(raw) > 0 && string(raw) != "null" {
			if json.Unmarshal(raw, &value) != nil {
				invalid = true
			}
		}
		return value
	}
	entitlement, last := object("entitlement"), object("last_active_subscription")
	x := auth.SubscriptionSnapshot{
		ID: text(fields, "id"), Plan: text(fields, "plan_type"),
		Active: boolean(fields, "is_active"), Delinquent: boolean(fields, "is_delinquent"), WillRenew: boolean(fields, "will_renew"),
		PeriodStart: date(fields, "active_start"), PeriodUntil: date(fields, "active_until"),
		GraceUntil: date(fields, "grace_period_end_timestamp"), DelinquentSince: date(fields, "became_delinquent_timestamp"),
		EntitlementActive: boolean(entitlement, "has_active_subscription"), EntitlementDelinquent: boolean(entitlement, "is_delinquent"),
		EntitlementGraceUntil: date(entitlement, "grace_period_end_timestamp"), EntitlementExpiresAt: date(entitlement, "expires_at"),
		RenewsAt: date(entitlement, "renews_at"), CancelsAt: date(entitlement, "cancels_at"),
		BillingPeriod: text(fields, "billing_period"), Currency: text(fields, "billing_currency"),
		PurchaseOrigin: text(last, "purchase_origin_platform"), Gratis: boolean(entitlement, "is_active_subscription_gratis"),
	}
	if x.ID == "" {
		x.ID = text(entitlement, "subscription_id")
	}
	if x.BillingPeriod == "" {
		x.BillingPeriod = text(entitlement, "billing_period")
	}
	if x.Currency == "" {
		x.Currency = text(entitlement, "billing_currency")
	}
	if x.DelinquentSince == "" {
		x.DelinquentSince = date(entitlement, "became_delinquent_timestamp")
	}
	if raw, present := entitlement["trial"]; present {
		switch value := strings.TrimSpace(string(raw)); {
		case value == "null", value == "false":
			active := false
			x.Trial = &active
		case value == "true", strings.HasPrefix(value, "{"):
			active := true
			x.Trial = &active
		default:
			invalid = true
		}
	}
	x.InvalidFields = invalid
	s.Snapshot = x
	s.PlanType, s.ActiveStart, s.ActiveUntil, s.BillingPeriod = x.Plan, x.PeriodStart, x.PeriodUntil, x.BillingPeriod
	if x.WillRenew != nil {
		s.WillRenew = *x.WillRenew
	}
	if x.Delinquent != nil {
		s.IsDelinquent = *x.Delinquent
	}
	s.GracePeriodEnd = append(json.RawMessage(nil), fields["grace_period_end_timestamp"]...)
	return nil
}

func (s *ChatGPTSubscription) hasSubscriptionObservation() bool {
	x := s.Snapshot
	return x.ID != "" || x.Plan != "" || x.Active != nil || x.Delinquent != nil || x.WillRenew != nil ||
		x.EntitlementActive != nil || x.EntitlementDelinquent != nil || x.PeriodUntil != "" || x.EntitlementExpiresAt != ""
}

func noSubscriptionResponse(body string) bool {
	var fields struct {
		Detail string `json:"detail"`
		Code   string `json:"code"`
		Error  struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(body), &fields) != nil {
		return false
	}
	code := strings.ToLower(fields.Code + " " + fields.Error.Code)
	message := strings.ToLower(strings.TrimSpace(fields.Detail + " " + fields.Error.Message))
	return strings.Contains(code, "subscription_not_found") || strings.Contains(message, "no subscription found") || strings.Contains(message, "no active subscription found")
}
