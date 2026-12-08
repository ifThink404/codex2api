package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security"
	"golang.org/x/sync/singleflight"
)

// SIWCService is shared by inference, scheduled refresh and management. The
// database lease, rather than a process mutex, owns each rotating refresh token.
type SIWCService struct {
	LocalProxyURL string
	// A resolved empty URL is an explicit direct route, not the import proxy.
	ResolvedProxyURL *string
	DB               *database.DB
	NewClient        func(string) (*SIWCClient, error)
	dispatchReads    *singleflight.Group
}

// Match Account.NeedsRefresh so the existing background worker renews SIWC
// credentials before requests encounter an expired access token.
const siwcRefreshAhead = credentialRefreshAhead

type siwcBackgroundRefreshKey struct{}

func (v *SIWCCredentials) usableAt(now time.Time) bool {
	return v != nil && v.AccessToken != "" && v.ExpiresAt.After(now.Add(10*time.Second)) && !v.ReauthorizationRequired
}

func NewSIWCService(db *database.DB) *SIWCService {
	return &SIWCService{DB: db, NewClient: NewSIWCClient}
}

func SIWCCredentialsFromRecord(record *database.SIWCRecord) (*SIWCCredentials, error) {
	if record == nil {
		return nil, errors.New("missing SIWC registration")
	}
	b, err := json.Marshal(record.Credentials)
	if err != nil {
		return nil, err
	}
	var credential SIWCCredentials
	if json.Unmarshal(b, &credential) != nil || credential.Type != "chatgpt_siwc" || credential.Issuer != SIWCIssuer || subtle.ConstantTimeCompare([]byte(credential.ClientID), []byte(record.ClientID)) != 1 || credential.Subject != record.Subject {
		return nil, errors.New("invalid saved SIWC registration")
	}
	credential.RegistrationID = record.ID
	credential.RegistrationAccountID = record.BoundAccountID
	return &credential, nil
}

func SIWCCredentialFields(credential *SIWCCredentials) (map[string]interface{}, error) {
	b, err := json.Marshal(credential)
	if err != nil {
		return nil, err
	}
	var fields map[string]interface{}
	err = json.Unmarshal(b, &fields)
	return fields, err
}

type siwcCredentialRead struct {
	credential *SIWCCredentials
	revision   int64
}

func readSIWCCredential(record *database.SIWCRecord, err error) (siwcCredentialRead, error) {
	if err != nil {
		return siwcCredentialRead{}, err
	}
	v, err := SIWCCredentialsFromRecord(record)
	if err != nil {
		return siwcCredentialRead{}, err
	}
	return siwcCredentialRead{v, record.Revision}, nil
}

func (s *SIWCService) readCredential(ctx context.Context, id string) (siwcCredentialRead, error) {
	if s.dispatchReads == nil {
		return readSIWCCredential(s.DB.GetSIWCRecord(ctx, id))
	}
	if err := ctx.Err(); err != nil {
		return siwcCredentialRead{}, err
	}
	result := s.dispatchReads.DoChan(id, func() (any, error) {
		// Only callers already waiting for a database connection share this
		// SELECT. Never cache a completed read or coalesce refreshes.
		return readSIWCCredential(s.DB.GetSIWCRecordForDispatch(ctx, id, func() { s.dispatchReads.Forget(id) }))
	})
	select {
	case <-ctx.Done():
		return siwcCredentialRead{}, ctx.Err()
	case r := <-result:
		if err := ctx.Err(); err != nil {
			return siwcCredentialRead{}, err
		}
		if r.Err != nil {
			if r.Shared && (errors.Is(r.Err, context.Canceled) || errors.Is(r.Err, context.DeadlineExceeded)) {
				return readSIWCCredential(s.DB.GetSIWCRecord(ctx, id))
			}
			return siwcCredentialRead{}, r.Err
		}
		read := r.Val.(siwcCredentialRead)
		if r.Shared {
			v := *read.credential
			v.Scopes = slices.Clone(v.Scopes)
			read.credential = &v
		}
		return read, nil
	}
}

// Valid obtains a current credential. rejectedAT requests a single refresh of
// that token after 401; a newer revision satisfies all concurrent rejected-AT
// callers without another rotation. The caller's context bounds lease waiting.
func (s *SIWCService) Valid(ctx context.Context, id, proxyOverride, rejectedAT string) (*SIWCCredentials, int64, error) {
	if s == nil || s.DB == nil {
		return nil, 0, errors.New("SIWC credential store unavailable")
	}
	for {
		read, err := s.readCredential(ctx, id)
		if err != nil {
			return nil, 0, err
		}
		v := read.credential
		if v.ReauthorizationRequired && !manualCredentialRefresh(ctx) {
			return nil, read.revision, &SIWCUpstreamError{Status: 401, Code: "reauthorization_required"}
		}
		force := rejectedAT != "" && rejectedAT == v.AccessToken
		if !force && SIWCAgentFromContext(ctx) != nil && v.usableAt(time.Now()) {
			// Proactive renewal belongs to maintenance, not a model request's
			// first-token path. A real 401 still performs fenced recovery below.
			return v, read.revision, nil
		}
		if !force && v.AccessToken != "" && time.Until(v.ExpiresAt) > siwcRefreshAhead {
			return v, read.revision, nil
		}
		if !manualCredentialRefresh(ctx) && time.Now().Before(v.RefreshRetryAfter) {
			if !force && v.usableAt(time.Now()) {
				return v, read.revision, nil
			}
			return v, read.revision, &SIWCUpstreamError{Status: 503, Code: "refresh_backoff"}
		}
		claimed, err := s.DB.ClaimSIWCRecord(ctx, id, read.revision)
		if errors.Is(err, database.ErrSIWCBusy) {
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, 0, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		next, err := s.RefreshClaimed(ctx, claimed, proxyOverride)
		revision := claimed.Revision
		if next != nil {
			revision++ // RefreshClaimed returns credentials only after persistence.
		}
		background, _ := ctx.Value(siwcBackgroundRefreshKey{}).(bool)
		if err != nil && !force && !background && v.usableAt(time.Now()) {
			if _, terminal := refreshFailureReason(err); !terminal {
				if next != nil {
					return next, revision, nil
				}
				return v, revision, nil
			}
		}
		return next, revision, err
	}
}

// RefreshClaimed consumes an already-owned lease (also used by the admin
// revision API). Persist a successful rotation even if the caller disconnects.
func (s *SIWCService) RefreshClaimed(ctx context.Context, r *database.SIWCRecord, proxyOverride string) (*SIWCCredentials, error) {
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.DB.ReleaseSIWCRecord(cleanup, r)
	}()
	v, err := SIWCCredentialsFromRecord(r)
	if err != nil {
		return nil, err
	}
	proxy := r.ProxyURL
	if proxyOverride != "" {
		proxy = proxyOverride
	}
	if s.ResolvedProxyURL != nil {
		proxy = *s.ResolvedProxyURL
	}
	factory := s.NewClient
	if factory == nil {
		factory = NewSIWCClient
	}
	if !PurposeProxyEnabled(ProxySIWCRefresh) {
		proxy = s.LocalProxyURL
	}
	v.RefreshAttemptedAt = time.Now().UTC()
	v.RefreshEgress = "direct"
	if u, parseErr := url.Parse(proxy); parseErr == nil && u.Host != "" {
		v.RefreshEgress = u.Scheme + "://" + u.Host // Never retain proxy userinfo.
	}
	client, err := factory(proxy)
	var next *SIWCCredentials
	if err == nil {
		next, err = client.Refresh(ctx, v)
	}
	if err != nil {
		// Record only an allowlisted local state, fenced by this lease/revision.
		// No server descriptions or credential-bearing URLs are persisted.
		var upstream *SIWCUpstreamError
		v.ReauthorizationRequired = v.ReauthorizationRequired || (errors.As(err, &upstream) && (upstream.Code == "invalid_grant" || upstream.Code == "invalid_client" || upstream.Code == "unauthorized_client"))
		v.RefreshError = siwcRefreshDiagnostic(err, v, proxy)
		{ // Persist backoff even when the caller has disconnected.
			v.RefreshRetryAfter = time.Now().UTC().Add(credentialRefreshRetryInterval)
			fields, saveErr := SIWCCredentialFields(v)
			if saveErr == nil {
				persist, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				saveErr = s.DB.SaveSIWCRecord(persist, r, fields, r.ProxyURL)
				cancel()
			}
			if saveErr != nil {
				return nil, errors.Join(err, fmt.Errorf("save SIWC refresh failure: %w", saveErr))
			}
		}
		return v, err
	}
	next.RefreshError = ""
	fields, err := SIWCCredentialFields(next)
	if err != nil {
		return nil, err
	}
	persist, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.DB.SaveSIWCRecord(persist, r, fields, r.ProxyURL); err != nil {
		return nil, err
	}
	return next, nil
}

// Only used on refresh failures. Keep the cause for administrators without
// leaking token values, proxy passwords or unbounded upstream text.
func siwcRefreshDiagnostic(err error, v *SIWCCredentials, proxy string) string {
	text := redactSIWCSecondaryProxy(err.Error())
	for _, secret := range []string{v.AccessToken, v.RefreshToken, v.IDToken, proxy} {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	return security.SanitizeLog(text)
}
