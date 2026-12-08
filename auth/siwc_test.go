package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type siwcTestTransport func(*http.Request) (*http.Response, error)

func (f siwcTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func siwcTestResponse(status int, body interface{}) *http.Response {
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(b)))}
}

func siwcTestJWT(t *testing.T, key *rsa.PrivateKey, claims map[string]interface{}) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "test-key"})
	p, err := json.Marshal(claims)
	require.NoError(t, err)
	unsigned := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	digest := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestSIWCLegacyAuthorizationAndCallback(t *testing.T) {
	a, link, err := newLegacySIWCAuthorization("urn:uuid:host", "", nil)
	require.NoError(t, err)
	u, err := url.Parse(link)
	require.NoError(t, err)
	q := u.Query()
	require.Equal(t, SIWCAuthorizeURL, strings.Split(link, "?")[0])
	require.Equal(t, SIWCDynamicClientID, q.Get("client_id"))
	require.Equal(t, "T3 Code", q.Get("agent_name_hint"))
	require.Equal(t, SIWCResource, q.Get("resource"))
	require.Equal(t, SIWCT3Scopes, q.Get("scope"))
	require.Len(t, a.Verifier, 86)
	redirect, err := url.Parse(a.RedirectURI)
	require.NoError(t, err)
	port, err := strconv.Atoi(redirect.Port())
	require.NoError(t, err)
	require.GreaterOrEqual(t, port, 49152)
	require.Less(t, port, 65536)
	require.Equal(t, "/auth/callback", redirect.Path)
	require.Equal(t, "http", redirect.Scheme)
	require.Equal(t, "127.0.0.1", redirect.Hostname())
	require.NotEqual(t, a.State, a.Nonce)
	digest := sha256.Sum256([]byte(a.Verifier))
	require.Equal(t, base64.RawURLEncoding.EncodeToString(digest[:]), q.Get("code_challenge"))
	// Public T3 Code OAuth request fields, excluding per-attempt random values.
	require.Equal(t, url.Values{
		"client_id": {"dynamic_agent_client"}, "agent_name_hint": {"T3 Code"},
		"ext_agent_host_id": {a.HostID}, "response_type": {"code"},
		"redirect_uri": {a.RedirectURI}, "scope": {SIWCT3Scopes}, "resource": {SIWCResource},
		"state": {a.State}, "nonce": {a.Nonce}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])},
	}, q)
	callback := a.RedirectURI + "?" + url.Values{"state": {a.State}, "code": {"code"}, "client_id": {"oaiapp_issued"}}.Encode()
	cb, err := ParseSIWCCallback(callback, a)
	require.NoError(t, err)
	require.Equal(t, "oaiapp_issued", cb.ClientID)
	for _, bad := range []string{
		strings.Replace(callback, "127.0.0.1", "localhost", 1),
		callback + "&state=" + a.State,
		strings.Replace(callback, a.State, "wrong-state", 1),
		strings.Replace(callback, "oaiapp_issued", SIWCDynamicClientID, 1),
		a.RedirectURI + "?state=" + a.State + "&error=access_denied",
	} {
		_, err := ParseSIWCCallback(bad, a)
		require.Error(t, err)
	}
	previous := &SIWCCredentials{Type: "chatgpt_siwc", ClientID: "oaiapp_issued", HostID: a.HostID, Subject: "user", Email: "u@example.test", IDToken: "retained-id"}
	b, link, err := newLegacySIWCAuthorization(a.HostID, "http://127.0.0.1:54321"+SIWCCallbackPath, previous)
	require.NoError(t, err)
	u, _ = url.Parse(link)
	require.Equal(t, "oaiapp_issued", u.Query().Get("client_id"))
	require.Empty(t, u.Query().Get("agent_name_hint"))
	require.Equal(t, "retained-id", u.Query().Get("id_token_hint"))
	require.Equal(t, "consent", u.Query().Get("prompt"))
	require.NoError(t, b.ValidateCallback(SIWCCallback{State: b.State, Code: "returning-code"}))
	require.Error(t, b.ValidateCallback(SIWCCallback{State: b.State, Code: "returning-code", ClientID: "oaiapp_other"}))
	for _, redirect := range []string{"http://localhost:1455" + SIWCCallbackPath, "https://127.0.0.1:1455" + SIWCCallbackPath, "http://127.0.0.1:1455/other", "http://127.0.0.1:0" + SIWCCallbackPath, "http://127.0.0.1:1455" + SIWCCallbackPath + "?x=1"} {
		_, _, err := newLegacySIWCAuthorization(a.HostID, redirect, nil)
		require.Error(t, err)
	}
}

func TestSIWCReauthorizationRetainsLegacyRegistrationAndConsent(t *testing.T) {
	previous := &SIWCCredentials{Type: "chatgpt_siwc", ClientID: "oaiapp_saved", HostID: "host", Subject: "user",
		Email: "u@example.test", IDToken: "saved-id", RedirectURI: "http://127.0.0.1:1455/auth/siwc/callback",
		Scopes: strings.Fields(SIWCScopes)}
	a, link, err := NewSIWCAuthorization("host", "", previous)
	require.NoError(t, err)
	u, err := url.Parse(link)
	require.NoError(t, err)
	require.Equal(t, previous.ClientID, u.Query().Get("client_id"))
	require.Equal(t, previous.HostID, u.Query().Get("ext_agent_host_id"))
	require.Equal(t, previous.Email, u.Query().Get("login_hint"))
	require.Empty(t, u.Query().Get("agent_name_hint"))
	require.Empty(t, u.Query().Get("prompt"))
	r, _ := url.Parse(a.RedirectURI)
	require.Equal(t, SIWCLegacyCallbackPath, r.Path)
	_, _, err = NewSIWCAuthorization("host", "http://127.0.0.1:54321/auth/callback", previous)
	require.Error(t, err, "an existing registration must not silently change callback paths")
	_, _, err = NewSIWCAuthorization("host", "http://127.0.0.1:54321/auth/siwc/callback", nil)
	require.Error(t, err, "new registrations use the T3 callback path")
	_, _, err = NewSIWCAuthorization("another-host", "", previous)
	require.Error(t, err, "reauthorization cannot switch the saved host")
}

func TestSIWCIDTokenES256Verification(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "ec-key"})
	body, _ := json.Marshal(map[string]interface{}{"iss": SIWCIssuer, "sub": "user", "aud": "oaiapp_test", "exp": time.Now().Add(time.Hour).Unix(), "nonce": "nonce"})
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	token := unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
	for _, scenario := range []string{"valid", "bad-signature", "truncated-signature", "wrong-key-type", "wrong-algorithm", "wrong-curve", "off-curve", "wrong-subject"} {
		t.Run(scenario, func(t *testing.T) {
			jwk := map[string]string{"kty": "EC", "kid": "ec-key", "alg": "ES256", "crv": "P-256",
				"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
				"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32)))}
			candidate, subject := token, "user"
			switch scenario {
			case "bad-signature":
				candidate = unsigned + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64))
			case "truncated-signature":
				candidate = unsigned + "." + base64.RawURLEncoding.EncodeToString(signature[:31])
			case "wrong-key-type":
				jwk["kty"] = "RSA"
			case "wrong-algorithm":
				jwk["alg"] = "RS256"
			case "wrong-curve":
				jwk["crv"] = "P-384"
			case "off-curve":
				jwk["x"], jwk["y"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32)), base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			case "wrong-subject":
				subject = "other-user"
			}
			client := &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(req *http.Request) (*http.Response, error) {
				require.Equal(t, SIWCJWKSURL, req.URL.String())
				return siwcTestResponse(200, map[string]interface{}{"keys": []interface{}{jwk}}), nil
			})}}
			_, err := client.verifyIDToken(context.Background(), candidate, "oaiapp_test", "nonce", subject, true)
			if scenario == "valid" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestSIWCExchangeVerifiesIdentityAndGrantedScopes(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for _, scenario := range []string{"valid", "bad-signature", "bad-issuer", "bad-audience", "expired", "future-nbf", "bad-nonce", "changed-subject", "plan-not-granted", "missing-scope", "missing-refresh"} {
		t.Run(scenario, func(t *testing.T) {
			a, _, err := NewSIWCAuthorization("host", "", nil)
			require.NoError(t, err)
			claims := map[string]interface{}{"iss": SIWCIssuer, "sub": "subject", "aud": "oaiapp_issued", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "nonce": a.Nonce, "email": "u@example.test"}
			switch scenario {
			case "bad-issuer":
				claims["iss"] = "https://evil.invalid"
			case "bad-audience":
				claims["aud"] = ClientID
			case "expired":
				claims["exp"] = time.Now().Add(-time.Hour).Unix()
			case "future-nbf":
				claims["nbf"] = time.Now().Add(time.Hour).Unix()
			case "bad-nonce":
				claims["nonce"] = "wrong"
			case "changed-subject":
				a.ExpectedSubject = "other"
			}
			idToken := siwcTestJWT(t, key, claims)
			if scenario == "bad-signature" {
				parts := strings.Split(idToken, ".")
				parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 256))
				idToken = strings.Join(parts, ".")
			}
			calls := 0
			client := &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() == SIWCJWKSURL {
					return siwcTestResponse(200, map[string]interface{}{"keys": []interface{}{map[string]string{"kty": "RSA", "alg": "RS256", "kid": "test-key", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}}), nil
				}
				require.Equal(t, SIWCTokenURL, r.URL.String())
				require.NoError(t, r.ParseForm())
				require.Equal(t, "authorization_code", r.Form.Get("grant_type"))
				require.Equal(t, "oaiapp_issued", r.Form.Get("client_id"))
				require.Equal(t, a.RedirectURI, r.Form.Get("redirect_uri"))
				require.Equal(t, a.Verifier, r.Form.Get("code_verifier"))
				require.Equal(t, SIWCResource, r.Form.Get("resource"))
				calls++
				payload := map[string]interface{}{"access_token": "siwc-access", "refresh_token": "siwc-refresh", "id_token": idToken, "token_type": "Bearer", "scope": SIWCScopes, "expires_in": 3600}
				if scenario == "plan-not-granted" {
					payload["scope"] = "openid profile email offline_access"
				}
				if scenario == "missing-scope" {
					delete(payload, "scope")
				}
				if scenario == "missing-refresh" {
					delete(payload, "refresh_token")
				}
				return siwcTestResponse(200, payload), nil
			})}}
			credentials, err := client.Exchange(context.Background(), a, SIWCCallback{State: a.State, Code: "code", ClientID: "oaiapp_issued"})
			require.Equal(t, 1, calls)
			if scenario != "valid" && scenario != "plan-not-granted" {
				require.Error(t, err)
				require.Nil(t, credentials)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "chatgpt_siwc", credentials.Type)
			require.Equal(t, "siwc-refresh", credentials.RefreshToken)
			require.Equal(t, "subject", credentials.Subject)
			require.Equal(t, scenario == "valid", credentials.PlanUsageEnabled())
		})
	}
}

func TestSIWCRefreshPreservesGrantAndRotatesTokens(t *testing.T) {
	previous := &SIWCCredentials{Type: "chatgpt_siwc", ClientID: "oaiapp_issued", Subject: "subject", HostID: "host", AccessToken: "old-at", RefreshToken: "old-rt", IDToken: "old-id", Scopes: strings.Fields(SIWCScopes)}
	for _, rotate := range []bool{true, false} {
		client := &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			require.Equal(t, SIWCTokenURL, r.URL.String())
			require.NoError(t, r.ParseForm())
			require.Equal(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {"oaiapp_issued"}, "refresh_token": {"old-rt"}, "resource": {SIWCResource}}, r.Form)
			payload := map[string]interface{}{"access_token": "new-at", "token_type": "Bearer", "expires_in": 3600}
			if rotate {
				payload["refresh_token"] = "new-rt"
				payload["scope"] = "openid"
			}
			return siwcTestResponse(200, payload), nil
		})}}
		next, err := client.Refresh(context.Background(), previous)
		require.NoError(t, err)
		require.Equal(t, "new-at", next.AccessToken)
		require.Equal(t, "old-id", next.IDToken)
		require.Equal(t, "old-at", previous.AccessToken)
		if rotate {
			require.Equal(t, "new-rt", next.RefreshToken)
			require.False(t, next.PlanUsageEnabled())
		} else {
			require.Equal(t, "old-rt", next.RefreshToken)
			require.True(t, next.PlanUsageEnabled())
		}
	}
}

func TestSIWCErrorDoesNotEchoCredentialsAndProxyFailsClosed(t *testing.T) {
	_, err := NewSIWCClient("unsupported://user:secret@proxy.invalid")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
	client, err := NewSIWCClient("")
	require.NoError(t, err)
	require.Equal(t, http.ErrUseLastResponse, client.HTTP.CheckRedirect(nil, nil))
	client.HTTP.Transport = siwcTestTransport(func(r *http.Request) (*http.Response, error) {
		return siwcTestResponse(401, map[string]string{"error": "secret-rt-value", "error_description": "secret-at-value"}), nil
	})
	_, err = client.Refresh(context.Background(), &SIWCCredentials{Type: "chatgpt_siwc", ClientID: "oaiapp_issued", Subject: "sub", RefreshToken: "secret-rt-value"})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
}
