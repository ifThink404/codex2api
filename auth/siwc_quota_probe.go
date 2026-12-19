package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

// WHAM uses a separate credential. Neither a failed WHAM request nor a
// successful one is evidence of the health of a Subscription Sharing grant.
const (
	SIWCUsageProbeHealthKey = "siwc_usage_probe_health"
	siwcUsageProbeKey       = "siwc_usage_probe_identity"
	SIWCQuotaCodex          = "codex"
	SIWCQuotaWeb            = "web"
	SIWCQuotaOK             = "ok"
	SIWCQuotaRevoked        = "revoked"
	SIWCQuotaUnauthorized   = "unauthorized"
	SIWCQuotaExpired        = "expired"
	SIWCQuotaMissing        = "missing"
	SIWCQuotaEmpty          = "no_windows"
	SIWCQuotaFailed         = "failed"
)

var (
	ErrSIWCProbeDeferred   = errors.New("额度自动查询已暂停，可单独复查此账号")
	ErrSIWCProbeInFlight   = errors.New("该账号的额度查询正在进行中")
	ErrSIWCProbeSuperseded = errors.New("额度凭据已变更，已忽略旧查询结果")
)

// Only these non-sensitive fields are returned by the administrator API.
// The binding to the bearer credential is kept out of projections and logs.
type SIWCQuotaHealth struct {
	Source        string `json:"source"`
	State         string `json:"state"`
	HTTPStatus    int    `json:"http_status,omitempty"`
	Failures      int    `json:"failures,omitempty"`
	CheckedAt     string `json:"checked_at,omitempty"`
	LastSuccessAt string `json:"last_success_at,omitempty"`
	NextAt        string `json:"next_at,omitempty"`
	Suspended     bool   `json:"suspended,omitempty"`
}

type siwcQuotaIdentity struct{ source, token string }
type siwcQuotaObservation struct {
	identity siwcQuotaIdentity
	at, next time.Time
	health   SIWCQuotaHealth
	message  string
}
type SIWCQuotaAttempt struct {
	identity siwcQuotaIdentity
	started  time.Time
}

func (a *Account) quotaIdentityLocked() siwcQuotaIdentity {
	if a.AccessToken != "" || a.RefreshToken != "" || a.SessionToken != "" {
		return siwcQuotaIdentity{SIWCQuotaCodex, a.AccessToken}
	}
	if a.hasWebQuotaLocked() {
		return siwcQuotaIdentity{SIWCQuotaWeb, a.webQuota.AccessToken}
	}
	return siwcQuotaIdentity{}
}
func (id siwcQuotaIdentity) key() string {
	// Only at load/persist time. Sweeps compare the active string in O(1)
	// when it is the same backing string, without hashing or copying it.
	digest := sha256.Sum256([]byte(id.token))
	return id.source + "-" + hex.EncodeToString(digest[:16])
}
func (id siwcQuotaIdentity) matchesRow(row *database.AccountRow) bool {
	if row.GetCredential("upstream_type") != UpstreamSIWC {
		return false
	}
	if token := row.GetCredential("access_token"); token != "" || row.GetCredential("refresh_token") != "" || row.GetCredential("session_token") != "" {
		return id.source == SIWCQuotaCodex && id.token == token
	}
	if w := WebQuotaCredentialsFromRow(row); w != nil && w.AccessToken != "" {
		return id.source == SIWCQuotaWeb && id.token == w.AccessToken
	}
	return id.source == ""
}

func quotaObservation(id siwcQuotaIdentity, at time.Time, previous SIWCQuotaHealth, state string, status int, msg string) *siwcQuotaObservation {
	at = at.UTC()
	h := SIWCQuotaHealth{Source: id.source, State: state, HTTPStatus: status, CheckedAt: at.Format(time.RFC3339Nano), LastSuccessAt: previous.LastSuccessAt}
	o := &siwcQuotaObservation{identity: id, at: at, message: msg}
	if state == SIWCQuotaOK {
		h.LastSuccessAt = h.CheckedAt
	} else {
		h.Failures = 1
		if previous.State == state && previous.HTTPStatus == status {
			h.Failures = max(0, min(999999, previous.Failures)) + 1
		}
		switch {
		case previous.Suspended || state == SIWCQuotaRevoked || state == SIWCQuotaExpired || state == SIWCQuotaMissing:
			h.Suspended = true
		default:
			delay := []time.Duration{5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 6 * time.Hour}
			if state != SIWCQuotaUnauthorized && status != 403 && status != 429 {
				delay = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}
			}
			o.next = at.Add(delay[min(h.Failures-1, len(delay)-1)])
			h.NextAt = o.next.Format(time.RFC3339Nano)
		}
	}
	o.health = h
	return o
}

func legacyRevokedCode(msg string) bool {
	_, body, found := strings.Cut(msg, "WHAM HTTP 401:")
	if !found {
		return false
	}
	for _, field := range []string{"error.code", "detail.code", "code"} {
		switch strings.ToLower(gjson.Get(body, field).String()) {
		case "token_revoked", "token_invalidated":
			return true
		}
	}
	return false
}

// Clear only the metadata of the credential being replaced. In particular,
// updating a secondary web token must not unpause a rejected Codex token.
func ClearSIWCQuotaObservation(fields map[string]any) {
	for _, k := range []string{SIWCUsageProbeAtKey, SIWCUsageProbeErrorKey, SIWCUsageProbeHealthKey, siwcUsageProbeKey} {
		fields[k] = ""
	}
}

// Migrate V5 observations in memory. Existing web 401 messages contain no
// upstream code. Only an explicit Codex revocation is terminal. No startup
// write or extra network request is needed for this conversion.
func SIWCQuotaHealthFromRow(row *database.AccountRow, source string) *SIWCQuotaHealth {
	if row == nil {
		return nil
	}
	raw := row.GetCredential(SIWCUsageProbeHealthKey)
	if raw != "" {
		var h SIWCQuotaHealth
		if json.Unmarshal([]byte(raw), &h) == nil && h.State != "" && (source == "" || source == h.Source) {
			return &h
		}
		return nil
	}
	at, err := time.Parse(time.RFC3339Nano, row.GetCredential(SIWCUsageProbeAtKey))
	if err != nil {
		return nil
	}
	msg := row.GetCredential(SIWCUsageProbeErrorKey)
	state, status := SIWCQuotaOK, 0
	switch {
	case strings.Contains(msg, "WHAM HTTP 429"):
		state, status = SIWCQuotaFailed, 429
	case strings.Contains(msg, "WHAM HTTP 401"):
		state, status = SIWCQuotaUnauthorized, 401
		if strings.Contains(msg, "网页版") {
			source = SIWCQuotaWeb
		}
		if source == SIWCQuotaCodex && legacyRevokedCode(msg) {
			state = SIWCQuotaRevoked
		}
	case strings.Contains(msg, "网页版额度凭据已过期") && !strings.Contains(msg, "HTTP"):
		state = SIWCQuotaExpired
	case msg != "":
		state = SIWCQuotaFailed
	}
	h := quotaObservation(siwcQuotaIdentity{source: source}, at, SIWCQuotaHealth{}, state, status, "").health
	// Older empty successful payloads did not guarantee fresh percentages.
	h.LastSuccessAt = ""
	return &h
}

func (a *Account) hydrateSIWCQuotaLocked(row *database.AccountRow) {
	id := a.quotaIdentityLocked()
	if a.siwcQuota != nil && a.siwcQuota.identity != id {
		a.siwcQuota = nil
		a.usageObservedAt = time.Time{}
		// Legacy observations have no binding. They can seed a cold start,
		// but cannot be attributed to a replacement on a live reload.
		if row.GetCredential(siwcUsageProbeKey) == "" {
			return
		}
	}
	key := row.GetCredential(siwcUsageProbeKey)
	if key != "" && key != id.key() {
		return
	}
	h := SIWCQuotaHealthFromRow(row, id.source)
	if h == nil || h.Source != id.source {
		return
	}
	at, err := time.Parse(time.RFC3339Nano, h.CheckedAt)
	if err != nil || a.siwcQuota != nil && !at.After(a.siwcQuota.at) {
		return
	}
	next, _ := time.Parse(time.RFC3339Nano, h.NextAt)
	a.siwcQuota = &siwcQuotaObservation{identity: id, at: at, health: *h, next: next, message: row.GetCredential(SIWCUsageProbeErrorKey)}
	if a.usageObservedAt.Before(at) {
		a.usageObservedAt = at
	}
}

func (a *Account) siwcQuotaCurrentLocked() *siwcQuotaObservation {
	if a.siwcQuota != nil && a.siwcQuota.identity == a.quotaIdentityLocked() {
		return a.siwcQuota
	}
	return nil
}
func (a *Account) SIWCQuotaStatus() (*SIWCQuotaHealth, string) {
	if a == nil {
		return nil, ""
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if o := a.siwcQuotaCurrentLocked(); o != nil {
		h := o.health
		return &h, o.message
	}
	return nil, ""
}
func (a *Account) quotaAutoAllowedLocked(now time.Time) bool {
	if !a.isSIWCLocked() {
		return true
	}
	if a.removed.Load() || atomic.LoadInt32(&a.DispatchPaused) != 0 || a.Status == StatusError {
		return false
	}
	if o := a.siwcQuotaCurrentLocked(); o != nil {
		return !o.health.Suspended && !now.Before(o.next)
	}
	return true
}
func (a *Account) UsageProbeAutoAllowed() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return !a.removed.Load() && a.quotaAutoAllowedLocked(time.Now())
}

// A single-account operator recheck can bypass backoff, not the flight lock.
// The second lock here covers calls that do not run on the Store's sweep,
// including import, post-reset and post-refresh probes.
func (a *Account) BeginSIWCQuotaProbe(manual bool) (*SIWCQuotaAttempt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.removed.Load() || !a.isSIWCLocked() || !manual && !a.quotaAutoAllowedLocked(time.Now()) {
		return nil, ErrSIWCProbeDeferred
	}
	id := a.quotaIdentityLocked()
	if a.siwcQuotaFlight != nil && a.siwcQuotaFlight.identity == id {
		return nil, ErrSIWCProbeInFlight
	}
	attempt := &SIWCQuotaAttempt{identity: id, started: time.Now()}
	a.siwcQuotaFlight = attempt
	return attempt, nil
}
func (p *SIWCQuotaAttempt) Source() string { return p.identity.source }
func (p *SIWCQuotaAttempt) Current(a *Account) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.siwcQuotaFlight == p && !a.removed.Load() && a.isSIWCLocked() && a.quotaIdentityLocked() == p.identity
}
func (p *SIWCQuotaAttempt) Finish(ctx context.Context, a *Account, db *database.DB, state string, status int, message string) (bool, error) {
	a.mu.Lock()
	if a.siwcQuotaFlight != p {
		a.mu.Unlock()
		return false, nil
	}
	a.siwcQuotaFlight = nil
	if a.removed.Load() || !a.isSIWCLocked() || p.identity != a.quotaIdentityLocked() {
		a.mu.Unlock()
		return false, nil
	}
	var previous SIWCQuotaHealth
	if old := a.siwcQuotaCurrentLocked(); old != nil {
		if old.at.After(p.started) {
			a.mu.Unlock()
			return false, nil
		}
		previous = old.health
	}
	o := quotaObservation(p.identity, time.Now(), previous, state, status, message)
	a.siwcQuota = o
	if o.at.After(a.usageObservedAt) {
		a.usageObservedAt = o.at
	}
	a.mu.Unlock()
	if db == nil || a.ID() <= 0 {
		return true, nil
	}
	raw, err := json.Marshal(o.health)
	if err != nil {
		return true, err
	}
	fields := map[string]any{SIWCUsageProbeAtKey: o.health.CheckedAt, SIWCUsageProbeErrorKey: message,
		SIWCUsageProbeHealthKey: string(raw), siwcUsageProbeKey: p.identity.key()}
	matched := false
	err = db.UpdateCredentialsIfCurrent(ctx, a.ID(), fields, func(row *database.AccountRow) bool {
		at, _ := time.Parse(time.RFC3339Nano, row.GetCredential(SIWCUsageProbeAtKey))
		matched = !at.After(p.started) && p.identity.matchesRow(row)
		return matched
	})
	if !matched && err == nil {
		// A replacement may already be committed before the outbox
		// reaches this instance. Leave any newer in-memory probe alone.
		a.mu.Lock()
		if a.siwcQuota == o {
			a.siwcQuota = nil
			if a.usageObservedAt.Equal(o.at) {
				a.usageObservedAt = time.Time{}
			}
		}
		a.mu.Unlock()
		return false, nil
	}
	return true, err
}
