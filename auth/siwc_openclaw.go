package auth

// Ported from OpenClaw b3196dfda33555857eae9cd52ea29367a91bd9ea:
// extensions/openai/token-sharing{,-oauth.runtime}.ts and plugin-sdk/oauth-utils.ts.
// Copyright (c) 2026 OpenClaw Foundation. MIT; see THIRD_PARTY_NOTICES/OpenClaw-SIWC.txt.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	SIWCProfileOpenClaw      = "openclaw-v1"
	SIWCProfileT3            = "t3-v1"
	SIWCOpenClawRedirectURI  = "http://localhost:8080/auth/callback"
	SIWCOpenClawLoginTimeout = 5 * time.Minute
	SIWCOpenClawLegacyScope  = "openid resource.invoke chatgpt.tokens.use.direct offline_access"
)

var openClawSIWCClientID = regexp.MustCompile(`^oaiapp_[A-Za-z0-9_-]+$`)

func (c *SIWCCredentials) Profile() string {
	if c == nil {
		return SIWCProfileOpenClaw
	}
	if c.AuthorizationProfile != "" {
		return c.AuthorizationProfile
	}
	if c.RedirectURI == SIWCOpenClawRedirectURI && c.HostID == "" {
		return SIWCProfileOpenClaw
	}
	return SIWCProfileT3
}

func (c *SIWCCredentials) OwnerID() string {
	h := sha256.Sum256([]byte(c.Issuer + "\x00" + c.ClientID + "\x00" + c.Subject))
	return hex.EncodeToString(h[:])
}

func newOpenClawSIWCAuthorization(redirect string, previous *SIWCCredentials) (*SIWCAuthorization, string, error) {
	if redirect != "" && redirect != SIWCOpenClawRedirectURI {
		return nil, "", errors.New("OpenClaw SIWC redirect_uri must be " + SIWCOpenClawRedirectURI)
	}
	a := &SIWCAuthorization{Profile: SIWCProfileOpenClaw, Scope: SIWCScopes, RedirectURI: SIWCOpenClawRedirectURI, ClientID: SIWCDynamicClientID}
	if previous != nil {
		if previous.Type != "chatgpt_siwc" || previous.Issuer != SIWCIssuer || !openClawSIWCClientID.MatchString(previous.ClientID) || previous.Subject == "" || previous.RedirectURI != SIWCOpenClawRedirectURI {
			return nil, "", errors.New("invalid saved OpenClaw SIWC registration")
		}
		a.ClientID, a.ExpectedSubject = previous.ClientID, previous.Subject
		a.Scope = previous.AuthorizationScope
		if a.Scope == "" {
			a.Scope = SIWCOpenClawLegacyScope
		}
		scopes := strings.Fields(a.Scope)
		for i, scope := range scopes {
			if scope == "chatpass.enable.request.direct" {
				scopes[i] = "chatgpt.tokens.use.direct"
			}
		}
		a.Scope = strings.Join(scopes, " ")
	}
	// OpenClaw creates the verifier first, then independent state and nonce.
	for _, dst := range []*string{&a.Verifier, &a.State, &a.Nonce} {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		*dst = base64.RawURLEncoding.EncodeToString(b[:])
	}
	challenge := sha256.Sum256([]byte(a.Verifier))
	fields := [][2]string{{"response_type", "code"}, {"client_id", a.ClientID}, {"redirect_uri", a.RedirectURI}, {"resource", SIWCResource}, {"scope", a.Scope}, {"code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:])}, {"code_challenge_method", "S256"}, {"state", a.State}, {"nonce", a.Nonce}}
	if previous == nil {
		fields = append(fields, [2]string{"agent_name_hint", SIWCAgentName})
	}
	return a, SIWCAuthorizeURL + "?" + encodeSIWCOrderedForm(fields), nil
}

// URLSearchParams encoding differs from Go QueryEscape for '*' and '~'.
func encodeSIWCOrderedForm(fields [][2]string) string {
	encode := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(s), "~", "%7E"), "%2A", "*")
	}
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		parts = append(parts, encode(f[0])+"="+encode(f[1]))
	}
	return strings.Join(parts, "&")
}

func openClawSIWCTokenForm(form url.Values) string {
	keys := []string{"grant_type", "client_id", "code", "code_verifier", "redirect_uri", "resource"}
	if form.Get("grant_type") == "refresh_token" {
		keys = []string{"grant_type", "client_id", "refresh_token", "resource"}
	}
	fields := make([][2]string, 0, len(keys))
	for _, k := range keys {
		fields = append(fields, [2]string{k, form.Get(k)})
	}
	return encodeSIWCOrderedForm(fields)
}

func setOpenClawOAuthHeaders(h http.Header) {
	// The guarded OpenClaw transport uses Undici fetch; no Codex/browser identity.
	h.Set("Accept", "*/*")
	h.Set("Accept-Language", "*")
	h.Set("Sec-Fetch-Mode", "cors")
	h.Set("User-Agent", "undici")
	h.Set("Accept-Encoding", "br, gzip, deflate, zstd")
}
