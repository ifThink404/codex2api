package auth

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync/atomic"
	"time"
)

const SubscriptionRecordCredentialKey = "subscription_record_v2"

// Provider snapshots are immutable once published on an account. A missing
// boolean is unknown, not false. Dates retain their distinct upstream meaning.
type SubscriptionSnapshot struct {
	ID                    string `json:"id,omitempty"`
	Plan                  string `json:"plan,omitempty"`
	Active                *bool  `json:"active,omitempty"`
	Delinquent            *bool  `json:"delinquent,omitempty"`
	WillRenew             *bool  `json:"will_renew,omitempty"`
	PeriodStart           string `json:"period_start,omitempty"`
	PeriodUntil           string `json:"period_until,omitempty"`
	GraceUntil            string `json:"grace_until,omitempty"`
	DelinquentSince       string `json:"delinquent_since,omitempty"`
	EntitlementActive     *bool  `json:"entitlement_active,omitempty"`
	EntitlementDelinquent *bool  `json:"entitlement_delinquent,omitempty"`
	EntitlementGraceUntil string `json:"entitlement_grace_until,omitempty"`
	EntitlementExpiresAt  string `json:"entitlement_expires_at,omitempty"`
	RenewsAt              string `json:"renews_at,omitempty"`
	CancelsAt             string `json:"cancels_at,omitempty"`
	BillingPeriod         string `json:"billing_period,omitempty"`
	Currency              string `json:"currency,omitempty"`
	PurchaseOrigin        string `json:"purchase_origin,omitempty"`
	Gratis                *bool  `json:"gratis,omitempty"`
	Trial                 *bool  `json:"trial,omitempty"`
	NoSubscription        bool   `json:"no_subscription,omitempty"`
	InvalidFields         bool   `json:"invalid_fields,omitempty"`
}

type SubscriptionChange struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type SubscriptionEvent struct {
	At      string               `json:"at"`
	Changes []SubscriptionChange `json:"changes"`
}

type SubscriptionRecord struct {
	Current         SubscriptionSnapshot `json:"current"`
	ObservedAt      string               `json:"observed_at"`
	PeriodUpdatedAt string               `json:"period_updated_at,omitempty"`
	LastPeriodUntil string               `json:"last_period_until,omitempty"`
	LastExpiresAt   string               `json:"last_expires_at,omitempty"`
	LastGraceUntil  string               `json:"last_grace_until,omitempty"`
	History         []SubscriptionEvent  `json:"history,omitempty"`
}

func readSubscriptionRecord(raw string) *SubscriptionRecord {
	if raw == "" || len(raw) > 16<<10 {
		return nil
	}
	var record SubscriptionRecord
	if json.Unmarshal([]byte(raw), &record) != nil || parseSubscriptionTime(record.ObservedAt).IsZero() {
		return nil
	}
	trimSubscriptionHistory(&record)
	return &record
}

func trimSubscriptionHistory(record *SubscriptionRecord) {
	if len(record.History) > 10 {
		record.History = record.History[:10]
	}
	for len(record.History) > 0 {
		encoded, _ := json.Marshal(record.History)
		if len(encoded) <= 8<<10 {
			break
		}
		record.History = record.History[:len(record.History)-1]
	}
}

func subscriptionBool(value *bool) string {
	if value == nil {
		return "unknown"
	}
	if *value {
		return "true"
	}
	return "false"
}

func (s SubscriptionSnapshot) delinquency() *bool {
	if s.EntitlementDelinquent != nil {
		return s.EntitlementDelinquent
	}
	return s.Delinquent
}

func (s SubscriptionSnapshot) active() *bool {
	if s.EntitlementActive != nil {
		return s.EntitlementActive
	}
	return s.Active
}

func (s SubscriptionSnapshot) grace() string {
	if s.EntitlementGraceUntil != "" {
		return s.EntitlementGraceUntil
	}
	return s.GraceUntil
}

func (s SubscriptionSnapshot) conflict() bool {
	return s.InvalidFields ||
		s.Active != nil && s.EntitlementActive != nil && *s.Active != *s.EntitlementActive ||
		s.Delinquent != nil && s.EntitlementDelinquent != nil && *s.Delinquent != *s.EntitlementDelinquent ||
		s.GraceUntil != "" && s.EntitlementGraceUntil != "" && s.GraceUntil != s.EntitlementGraceUntil
}

func (s SubscriptionSnapshot) eventFields() map[string]string {
	return map[string]string{
		"delinquent": subscriptionBool(s.delinquency()), "active": subscriptionBool(s.active()),
		"will_renew": subscriptionBool(s.WillRenew), "period_until": s.PeriodUntil,
		"expires_at": s.EntitlementExpiresAt, "renews_at": s.RenewsAt,
		"grace_until": s.grace(), "cancels_at": s.CancelsAt,
		"plan": s.Plan, "subscription": s.ID, "no_subscription": subscriptionBool(&s.NoSubscription),
	}
}

// ApplySubscriptionObservation updates dates and metadata in one account snapshot
// and one credentials write. Only the period date feeds the existing scheduler;
// billing and grace flags never disable an account or change its route.
func (s *Store) ApplySubscriptionObservation(acc *Account, snapshot SubscriptionSnapshot, now time.Time) (bool, error) {
	if s == nil || acc == nil {
		return false, nil
	}
	acc.subscriptionPersistMu.Lock()
	defer acc.subscriptionPersistMu.Unlock()
	acc.mu.Lock()
	old := acc.subscriptionMeta.Record
	record := &SubscriptionRecord{Current: snapshot, ObservedAt: formatSubscriptionTime(now)}
	if old != nil {
		*record = *old
		record.Current, record.ObservedAt = snapshot, formatSubscriptionTime(now)
		record.History = append([]SubscriptionEvent(nil), old.History...)
	} else {
		record.LastPeriodUntil = formatSubscriptionTime(acc.SubscriptionExpiresAt)
		record.LastGraceUntil = formatSubscriptionTime(acc.subscriptionMeta.GraceUntil)
	}
	changed := old == nil || !reflect.DeepEqual(old.Current, snapshot)
	if old != nil && changed {
		before, after := old.Current.eventFields(), snapshot.eventFields()
		event := SubscriptionEvent{At: record.ObservedAt}
		for _, key := range []string{"delinquent", "active", "will_renew", "period_until", "expires_at", "renews_at", "grace_until", "cancels_at", "plan", "subscription", "no_subscription"} {
			if before[key] != after[key] {
				event.Changes = append(event.Changes, SubscriptionChange{Field: key, Before: before[key], After: after[key]})
			}
		}
		if len(event.Changes) > 0 {
			record.History = append([]SubscriptionEvent{event}, record.History...)
		}
	}
	if snapshot.PeriodUntil != "" {
		if record.LastPeriodUntil != "" && record.LastPeriodUntil != snapshot.PeriodUntil {
			record.PeriodUpdatedAt = record.ObservedAt
		}
		record.LastPeriodUntil = snapshot.PeriodUntil
	}
	if snapshot.EntitlementExpiresAt != "" {
		record.LastExpiresAt = snapshot.EntitlementExpiresAt
	}
	if snapshot.grace() != "" {
		record.LastGraceUntil = snapshot.grace()
	}
	trimSubscriptionHistory(record)
	period := parseSubscriptionTime(snapshot.PeriodUntil)
	periodChanged := !period.IsZero() && !period.Equal(acc.SubscriptionExpiresAt)
	if periodChanged {
		acc.SubscriptionExpiresAt = period
		acc.recomputeSchedulerLocked(atomic.LoadInt64(&s.maxConcurrency))
	}
	m := &acc.subscriptionMeta
	m.RenewalOperation = nil
	m.Record, m.CheckedAt, m.Source, m.Error = record, now, SubscriptionSourceProviderAPI, ""
	m.SyncState, m.WillRenew = SubscriptionSyncConfirmed, SubscriptionAutoRenewUnknown
	if snapshot.NoSubscription {
		m.SyncState, m.WillRenew = SubscriptionSyncUnsupported, SubscriptionAutoRenewUnsupported
	} else if snapshot.WillRenew != nil {
		m.WillRenew = SubscriptionAutoRenewDisabled
		if *snapshot.WillRenew {
			m.WillRenew = SubscriptionAutoRenewEnabled
		}
	}
	m.GraceUntil = parseSubscriptionTime(snapshot.grace())
	// This historical field formerly claimed a payment from a date/plan change.
	// Do not issue new payment claims. PeriodUpdatedAt is explicitly a date event.
	m.RenewalDetectedAt = time.Time{}
	view := BuildSubscriptionStatusView(acc.PlanType, acc.SubscriptionExpiresAt, *m, now, time.Local)
	if view != nil {
		m.LastKnownStatus = view.BusinessStatus
	}
	meta := *m
	acc.mu.Unlock()
	if periodChanged {
		s.fastSchedulerUpdate(acc)
	}
	extra := map[string]interface{}{}
	if !period.IsZero() {
		extra["subscription_expires_at"] = formatSubscriptionTime(period)
	}
	if err := s.persistSubscriptionMeta(acc.DBID, meta, extra); err != nil {
		acc.mu.Lock()
		acc.subscriptionMeta.SyncState = SubscriptionSyncFailed
		acc.subscriptionMeta.Error = "订阅信息保存失败，请重试"
		acc.mu.Unlock()
		return changed, err
	}
	return changed, nil
}

func applySubscriptionObservationView(view *SubscriptionStatusView, record *SubscriptionRecord, now time.Time, loc *time.Location) {
	s := record.Current
	view.LastSuccessfulAt, view.PeriodUpdatedAt = record.ObservedAt, record.PeriodUpdatedAt
	view.Source = SubscriptionSourceProviderAPI
	view.ExpiresAt, view.GraceUntil = s.PeriodUntil, s.grace()
	view.BillingStatus = "unknown"
	if d := s.delinquency(); d != nil {
		view.BillingStatus = "not_delinquent"
		if *d {
			view.BillingStatus = "delinquent"
		}
	}
	view.Active = s.active()
	view.DisplayDate, view.DisplayDateKind = s.EntitlementExpiresAt, "entitlement"
	if view.DisplayDate == "" {
		view.DisplayDate, view.DisplayDateKind = s.PeriodUntil, "period"
	}
	if s.WillRenew != nil && *s.WillRenew && s.RenewsAt != "" {
		view.DisplayDate, view.DisplayDateKind = s.RenewsAt, "renewal"
	}
	expires, grace := parseSubscriptionTime(view.DisplayDate), parseSubscriptionTime(s.grace())
	view.BusinessStatus, view.DaysRemaining, view.DaysOverdue = ComputeSubscriptionBusinessStatus(expires, time.Time{}, now, loc)
	switch {
	case s.conflict():
		view.BusinessStatus = "conflict"
	case s.NoSubscription:
		view.BusinessStatus = "no_record"
	case s.delinquency() != nil && *s.delinquency():
		view.BusinessStatus = "delinquent"
		if !grace.IsZero() {
			view.BusinessStatus = "grace_ended"
			if grace.After(now) {
				view.BusinessStatus = SubscriptionStatusGracePeriod
			}
		}
	case s.active() != nil && !*s.active():
		view.BusinessStatus = "inactive"
	case expires.IsZero() && s.active() != nil && *s.active():
		view.BusinessStatus = "active_unknown_date"
	}
}

// Details are requested explicitly; account list rows never carry history or IDs.
func (a *Account) SubscriptionDetailsView(now time.Time) *SubscriptionStatusView {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	plan, expiry, meta := a.PlanType, a.SubscriptionExpiresAt, a.subscriptionMeta
	a.mu.RUnlock()
	view := BuildSubscriptionStatusView(plan, expiry, meta, now, time.Local)
	if view != nil && meta.Record != nil {
		view.Details = meta.Record
	}
	return view
}

func SubscriptionText(raw string) string {
	// Bound provider labels before storing them. No tokens, raw invoice objects,
	// free-form server errors or arbitrary extra response fields enter snapshots.
	raw = strings.TrimSpace(raw)
	if len(raw) > 128 {
		raw = raw[:128]
	}
	return strings.ToValidUTF8(raw, "")
}
