package auth

// SIWC is intentionally separate from the legacy Codex OAuth client. Credentials
// obtained here must not be passed to RefreshAccessToken or the BPS account pool.
import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/security"
)

const (
	SIWCIssuer             = "https://auth.openai.com"
	SIWCAuthorizeURL       = SIWCIssuer + "/api/accounts/authorize"
	SIWCTokenURL           = SIWCIssuer + "/api/accounts/oauth/token"
	SIWCJWKSURL            = SIWCIssuer + "/.well-known/jwks.json"
	SIWCResource           = "https://api.openai.com/v1"
	SIWCDynamicClientID    = "dynamic_agent_client"
	SIWCAgentName          = "OpenClaw"
	SIWCScopes             = "openid email profile resource.invoke chatgpt.tokens.use.direct offline_access"
	SIWCT3Scopes           = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
	SIWCCallbackPath       = "/auth/callback"
	SIWCLegacyCallbackPath = "/auth/siwc/callback"
)

var ErrSIWCAuthorizationDenied = errors.New("SIWC authorization was denied or cancelled; start a new attempt")

type SIWCCredentials struct {
	Type         string    `json:"type"`
	Issuer       string    `json:"issuer"`
	Subject      string    `json:"subject"`
	Email        string    `json:"email,omitempty"`
	ClientID     string    `json:"client_id"`
	HostID       string    `json:"ext_agent_host_id,omitempty"`
	RedirectURI  string    `json:"redirect_uri"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	IDToken      string    `json:"id_token"`
	TokenType    string    `json:"token_type"`
	Scopes       []string  `json:"scopes"`
	ExpiresIn    int64     `json:"expires_in"`
	ExpiresAt    time.Time `json:"expires_at"`
	SavedAt      time.Time `json:"saved_at"`
	// Needed to validate an optional nonce in a refreshed ID token.
	IDTokenNonce            string    `json:"id_token_nonce"`
	AuthorizationProfile    string    `json:"authorization_profile,omitempty"`
	AuthorizationScope      string    `json:"authorization_scope,omitempty"`
	ReauthorizationRequired bool      `json:"reauthorization_required,omitempty"`
	RefreshRetryAfter       time.Time `json:"refresh_retry_after,omitempty"`
	RefreshError            string    `json:"refresh_error,omitempty"`
	RefreshEgress           string    `json:"refresh_egress,omitempty"`
	RefreshAttemptedAt      time.Time `json:"refresh_attempted_at,omitempty"`

	// Immutable identity of the credential row and its database binding.
	// Neither field is accepted from token JSON or exported as credentials.
	RegistrationID        string `json:"-"`
	RegistrationAccountID int64  `json:"-"`
}

func (c SIWCCredentials) PlanUsageEnabled() bool {
	return (slices.Contains(c.Scopes, "chatgpt.tokens.use.direct") || slices.Contains(c.Scopes, "chatpass.enable.request.direct")) && slices.Contains(c.Scopes, "resource.invoke")
}

type SIWCAuthorization struct {
	State, Nonce, Verifier, RedirectURI, HostID, ClientID, ExpectedSubject string
	Profile, Scope                                                         string
}

func NewSIWCAuthorization(hostID, redirectURI string, previous *SIWCCredentials) (*SIWCAuthorization, string, error) {
	if previous == nil || previous.Profile() == SIWCProfileOpenClaw {
		return newOpenClawSIWCAuthorization(redirectURI, previous)
	}
	if previous.Profile() != SIWCProfileT3 {
		return nil, "", errors.New("unsupported SIWC authorization profile")
	}
	return newLegacySIWCAuthorization(hostID, redirectURI, previous)
}

func newLegacySIWCAuthorization(hostID, redirectURI string, previous *SIWCCredentials) (*SIWCAuthorization, string, error) {
	callbackPath := SIWCCallbackPath
	if previous != nil && previous.RedirectURI != "" {
		original, err := url.Parse(previous.RedirectURI)
		if err != nil || !validSIWCRedirect(original) {
			return nil, "", errors.New("invalid saved SIWC callback URI")
		}
		// The registered origin/path cannot change on reauthorization. Keep
		// existing Codex2API registrations usable; only new ones use T3's path.
		callbackPath = original.Path
	}
	if redirectURI == "" {
		port, err := rand.Int(rand.Reader, big.NewInt(16384))
		if err != nil {
			return nil, "", errors.New("cannot generate SIWC callback port")
		}
		redirectURI = fmt.Sprintf("http://127.0.0.1:%d%s", 49152+port.Int64(), callbackPath)
	}
	u, err := url.Parse(redirectURI)
	if err != nil || !validSIWCRedirect(u) || u.Path != callbackPath {
		return nil, "", errors.New("SIWC redirect_uri must be http://127.0.0.1:<port>" + callbackPath)
	}
	if hostID == "" {
		return nil, "", errors.New("SIWC host identity is required")
	}
	a := &SIWCAuthorization{RedirectURI: redirectURI, HostID: hostID, ClientID: SIWCDynamicClientID, Profile: SIWCProfileT3, Scope: SIWCT3Scopes}
	if previous != nil {
		if previous.Type != "chatgpt_siwc" || !validSIWCClientID(previous.ClientID) || previous.Subject == "" || previous.HostID != hostID {
			return nil, "", errors.New("invalid saved SIWC registration")
		}
		a.ClientID, a.ExpectedSubject = previous.ClientID, previous.Subject
	}
	for _, target := range []*string{&a.State, &a.Nonce, &a.Verifier} {
		size := 32
		if target == &a.Verifier {
			size = 64
		}
		b := make([]byte, size)
		if _, err := rand.Read(b); err != nil {
			return nil, "", errors.New("cannot generate SIWC authorization state")
		}
		*target = base64.RawURLEncoding.EncodeToString(b)
	}
	hash := sha256.Sum256([]byte(a.Verifier))
	q := url.Values{
		"client_id": {a.ClientID}, "ext_agent_host_id": {a.HostID},
		"response_type": {"code"}, "redirect_uri": {a.RedirectURI},
		"scope": {SIWCT3Scopes}, "resource": {SIWCResource}, "state": {a.State},
		"nonce": {a.Nonce}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(hash[:])},
	}
	if previous == nil {
		q.Set("agent_name_hint", "T3 Code")
	} else {
		if previous.IDToken != "" {
			q.Set("id_token_hint", previous.IDToken)
		}
		if previous.Email != "" {
			q.Set("login_hint", previous.Email)
		}
		if !slices.Contains(previous.Scopes, "chatgpt.tokens.use.direct") {
			q.Set("prompt", "consent")
		}
	}
	return a, SIWCAuthorizeURL + "?" + q.Encode(), nil
}

func validSIWCRedirect(u *url.URL) bool {
	if u == nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" ||
		(u.Path != SIWCCallbackPath && u.Path != SIWCLegacyCallbackPath) ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	return err == nil && port >= 1 && port <= 65535
}

type SIWCCallback struct{ Code, State, ClientID, Error string }

// ParseSIWCCallback accepts only the exact URI used for this attempt. In
// particular, callback scope is never trusted as the granted permission set.
func ParseSIWCCallback(raw string, a *SIWCAuthorization) (SIWCCallback, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || len(raw) > 32768 {
		return SIWCCallback{}, errors.New("invalid SIWC callback URL")
	}
	base := *u
	base.RawQuery, base.ForceQuery = "", false
	if base.String() != a.RedirectURI {
		return SIWCCallback{}, errors.New("SIWC callback URI does not match this attempt")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return SIWCCallback{}, errors.New("invalid SIWC callback query")
	}
	for _, key := range []string{"code", "state", "client_id", "error"} {
		if len(q[key]) > 1 {
			return SIWCCallback{}, errors.New("duplicate SIWC callback parameter")
		}
	}
	cb := SIWCCallback{Code: q.Get("code"), State: q.Get("state"), ClientID: q.Get("client_id"), Error: q.Get("error")}
	if err := a.ValidateCallback(cb); err != nil {
		return cb, err
	}
	return cb, nil
}

func (a *SIWCAuthorization) ValidateCallback(cb SIWCCallback) error {
	if a.State == "" || subtle.ConstantTimeCompare([]byte(cb.State), []byte(a.State)) != 1 {
		return errors.New("SIWC state mismatch")
	}
	if cb.Error != "" {
		return ErrSIWCAuthorizationDenied
	}
	if cb.Code == "" || len(cb.Code) > 16384 {
		return errors.New("SIWC authorization code is missing or invalid")
	}
	if a.ClientID == SIWCDynamicClientID {
		if !validSIWCClientID(cb.ClientID) || (a.Profile == SIWCProfileOpenClaw && !openClawSIWCClientID.MatchString(cb.ClientID)) {
			return errors.New("SIWC registration did not return an issued client_id")
		}
	} else if cb.ClientID != "" && cb.ClientID != a.ClientID {
		return errors.New("SIWC callback changed the selected client_id")
	}
	return nil
}

func validSIWCClientID(id string) bool {
	return strings.HasPrefix(id, "oaiapp_") && len(id) > len("oaiapp_") && len(id) <= 512 && !strings.ContainsAny(id, " \t\r\n\x00")
}

type SIWCClient struct{ HTTP *http.Client }

func NewSIWCClient(proxyURL string) (*SIWCClient, error) {
	base, err := buildCodexHTTPClientChecked(proxyURL)
	if err != nil {
		return nil, errors.New("invalid SIWC proxy configuration")
	}
	client := *base
	client.Timeout = 30 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &SIWCClient{HTTP: &client}, nil
}

type SIWCUpstreamError struct {
	Status          int
	Code, RequestID string
}

type siwcTokenTransportError struct{ cause error }

func (e *siwcTokenTransportError) Error() string {
	return "SIWC token request failed: " + security.SanitizeLog(e.cause.Error())
}
func (e *siwcTokenTransportError) Unwrap() error { return e.cause }

func (e *SIWCUpstreamError) Error() string {
	return fmt.Sprintf("SIWC token endpoint returned HTTP %d (%s)", e.Status, e.Code)
}

type siwcTokenResponse struct {
	AccessToken  string  `json:"access_token"`
	RefreshToken string  `json:"refresh_token"`
	IDToken      string  `json:"id_token"`
	TokenType    string  `json:"token_type"`
	Scope        *string `json:"scope"`
	ExpiresIn    int64   `json:"expires_in"`
}

func (c *SIWCClient) token(ctx context.Context, form url.Values, profile ...string) (*siwcTokenResponse, error) {
	openClaw := len(profile) > 0 && profile[0] == SIWCProfileOpenClaw
	bodyForm := form.Encode()
	if openClaw {
		bodyForm = openClawSIWCTokenForm(form)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, SIWCTokenURL, strings.NewReader(bodyForm))
	if err != nil {
		return nil, errors.New("cannot construct SIWC token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !openClaw {
		req.Header.Set("Accept", "application/json")
	} else {
		setOpenClawOAuthHeaders(req.Header)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, &siwcTokenTransportError{cause: err}
	}
	defer resp.Body.Close()
	body, err := readSIWCResponse(resp, 1<<20)
	if err != nil || len(body) > 1<<20 {
		return nil, errors.New("invalid SIWC token response size")
	}
	if resp.StatusCode != http.StatusOK {
		var v struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &v)
		// Never echo arbitrary upstream descriptions, bodies, tokens or proxy URLs.
		if !slices.Contains([]string{"invalid_grant", "invalid_client", "invalid_scope", "access_denied", "unauthorized_client", "temporarily_unavailable"}, v.Error) {
			v.Error = "upstream_error"
		}
		return nil, &SIWCUpstreamError{Status: resp.StatusCode, Code: v.Error}
	}
	var tokens siwcTokenResponse
	if json.Unmarshal(body, &tokens) != nil || strings.TrimSpace(tokens.AccessToken) == "" || !strings.EqualFold(tokens.TokenType, "Bearer") || tokens.ExpiresIn <= 0 || tokens.ExpiresIn > 365*24*3600 {
		return nil, errors.New("incomplete SIWC token response")
	}
	return &tokens, nil
}

func (c *SIWCClient) Exchange(ctx context.Context, a *SIWCAuthorization, cb SIWCCallback) (*SIWCCredentials, error) {
	if err := a.ValidateCallback(cb); err != nil {
		return nil, err
	}
	clientID := a.ClientID
	if clientID == SIWCDynamicClientID {
		clientID = cb.ClientID
	}
	tokens, err := c.token(ctx, url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {cb.Code}, "code_verifier": {a.Verifier}, "redirect_uri": {a.RedirectURI}, "resource": {SIWCResource}}, a.Profile)
	if err != nil {
		return nil, err
	}
	if tokens.RefreshToken == "" || tokens.IDToken == "" || tokens.Scope == nil {
		return nil, errors.New("SIWC exchange did not return refresh_token, id_token and granted scope")
	}
	claims, err := c.verifyIDTokenProfile(ctx, tokens.IDToken, clientID, a.Nonce, a.ExpectedSubject, true, a.Profile)
	if err != nil {
		return nil, err
	}
	credential := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, Subject: claims.Sub, Email: claims.Email, ClientID: clientID, HostID: a.HostID, RedirectURI: a.RedirectURI, IDTokenNonce: a.Nonce, AuthorizationProfile: a.Profile, AuthorizationScope: a.Scope}
	credential.apply(tokens)
	return credential, nil
}

func (c *SIWCClient) Refresh(ctx context.Context, previous *SIWCCredentials) (*SIWCCredentials, error) {
	if previous == nil || previous.Type != "chatgpt_siwc" || !validSIWCClientID(previous.ClientID) || previous.Subject == "" || previous.RefreshToken == "" {
		return nil, errors.New("invalid saved SIWC credentials")
	}
	// Omit scope to retain the existing grant. Never use the old Codex client_id.
	if previous.Issuer != "" && previous.Issuer != SIWCIssuer {
		return nil, errors.New("invalid saved SIWC issuer")
	}
	tokens, err := c.token(ctx, url.Values{"grant_type": {"refresh_token"}, "client_id": {previous.ClientID}, "refresh_token": {previous.RefreshToken}, "resource": {SIWCResource}}, previous.Profile())
	if err != nil {
		return nil, err
	}
	next := *previous
	next.Scopes = slices.Clone(previous.Scopes)
	if tokens.IDToken != "" {
		claims, err := c.verifyIDTokenProfile(ctx, tokens.IDToken, previous.ClientID, previous.IDTokenNonce, previous.Subject, false, previous.Profile())
		if err != nil {
			return nil, err
		}
		next.Email = claims.Email
	}
	next.apply(tokens)
	return &next, nil
}

func (c *SIWCCredentials) apply(tokens *siwcTokenResponse) {
	c.ReauthorizationRequired = false
	c.RefreshRetryAfter = time.Time{}
	c.AccessToken, c.TokenType, c.ExpiresIn = tokens.AccessToken, "Bearer", tokens.ExpiresIn
	if tokens.RefreshToken != "" {
		c.RefreshToken = tokens.RefreshToken
	}
	if tokens.IDToken != "" {
		c.IDToken = tokens.IDToken
	}
	if tokens.Scope != nil {
		c.Scopes = strings.Fields(*tokens.Scope)
	}
	c.SavedAt = time.Now().UTC()
	c.ExpiresAt = c.SavedAt.Add(time.Duration(tokens.ExpiresIn) * time.Second)
}

type siwcIDClaims struct {
	Iss   string          `json:"iss"`
	Sub   string          `json:"sub"`
	Email string          `json:"email"`
	Aud   json.RawMessage `json:"aud"`
	Azp   string          `json:"azp"`
	Nonce string          `json:"nonce"`
	Exp   int64           `json:"exp"`
	Iat   int64           `json:"iat"`
	Nbf   int64           `json:"nbf"`
}

// Match T3's RS256/ES256 allowlist, binding each algorithm to its key type.
// Never follow token-supplied jku/x5u or accept unsigned JWTs.
func (c *SIWCClient) verifyIDToken(ctx context.Context, token, clientID, nonce, subject string, requireNonce bool) (*siwcIDClaims, error) {
	return c.verifyIDTokenProfile(ctx, token, clientID, nonce, subject, requireNonce, SIWCProfileT3)
}

func (c *SIWCClient) verifyIDTokenProfile(ctx context.Context, token, clientID, nonce, subject string, requireNonce bool, profile string) (*siwcIDClaims, error) {
	invalid := errors.New("SIWC ID token validation failed")
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 65536 {
		return nil, invalid
	}
	var header struct {
		Alg  string   `json:"alg"`
		Kid  string   `json:"kid"`
		Crit []string `json:"crit"`
	}
	h, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(h, &header) != nil || (header.Alg != "RS256" && header.Alg != "ES256") || header.Kid == "" || len(header.Crit) != 0 {
		return nil, invalid
	}
	if profile == SIWCProfileOpenClaw && header.Alg != "RS256" {
		return nil, invalid
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, SIWCJWKSURL, nil)
	if profile == SIWCProfileOpenClaw {
		setOpenClawOAuthHeaders(req.Header)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, errors.New("cannot retrieve SIWC signing keys")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("cannot retrieve SIWC signing keys")
	}
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	keysBody, err := readSIWCResponse(resp, 1<<20)
	if err != nil || json.Unmarshal(keysBody, &jwks) != nil {
		return nil, invalid
	}
	var public *rsa.PublicKey
	var ecPublic *ecdsa.PublicKey
	for _, k := range jwks.Keys {
		if k.Kid != header.Kid || (k.Alg != "" && k.Alg != header.Alg) || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if header.Alg == "ES256" {
			if k.Kty != "EC" || k.Crv != "P-256" {
				continue
			}
			x, xe := base64.RawURLEncoding.DecodeString(k.X)
			y, ye := base64.RawURLEncoding.DecodeString(k.Y)
			if xe != nil || ye != nil || len(x) != 32 || len(y) != 32 {
				return nil, invalid
			}
			key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			if !key.Curve.IsOnCurve(key.X, key.Y) {
				return nil, invalid
			}
			ecPublic = key
			break
		}
		if k.Kty != "RSA" {
			continue
		}
		n, ne := base64.RawURLEncoding.DecodeString(k.N)
		e, ee := base64.RawURLEncoding.DecodeString(k.E)
		if ne != nil || ee != nil || len(e) == 0 || len(e) > 4 || len(n) < 256 || len(n) > 1024 {
			return nil, invalid
		}
		exponent := new(big.Int).SetBytes(e).Int64()
		if exponent < 3 || exponent > 2147483647 || exponent%2 == 0 {
			return nil, invalid
		}
		public = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent)}
		break
	}
	if public == nil && ecPublic == nil {
		return nil, invalid
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil {
		return nil, invalid
	}
	if header.Alg == "RS256" && (public == nil || rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) != nil) {
		return nil, invalid
	}
	if header.Alg == "ES256" && (ecPublic == nil || len(signature) != 64 || !ecdsa.Verify(ecPublic, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))) {
		return nil, invalid
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims siwcIDClaims
	if err != nil || json.Unmarshal(body, &claims) != nil {
		return nil, invalid
	}
	if profile == SIWCProfileOpenClaw {
		var rawClaims map[string]json.RawMessage
		if json.Unmarshal(body, &rawClaims) != nil || rawClaims["iat"] == nil || string(rawClaims["iat"]) == "null" {
			return nil, invalid
		}
	}
	var audience []string
	if json.Unmarshal(claims.Aud, &audience) != nil {
		var single string
		if json.Unmarshal(claims.Aud, &single) != nil {
			return nil, invalid
		}
		audience = []string{single}
	}
	now := time.Now().Unix()
	invalidTime := claims.Iat > now+60 || claims.Nbf > now+60
	if profile == SIWCProfileOpenClaw {
		// JOSE validates nbf without clock tolerance. iat is a required numeric
		// claim; OpenClaw does not configure maxTokenAge/future-iat validation.
		invalidTime = claims.Nbf > now
	}
	if claims.Iss != SIWCIssuer || claims.Sub == "" || !slices.Contains(audience, clientID) || claims.Exp <= now || invalidTime || (subject != "" && claims.Sub != subject) || (claims.Azp != "" && claims.Azp != clientID) || (len(audience) > 1 && claims.Azp != clientID) {
		return nil, invalid
	}
	if (requireNonce || (profile != SIWCProfileOpenClaw && claims.Nonce != "")) && (nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1) {
		return nil, invalid
	}
	return &claims, nil
}
