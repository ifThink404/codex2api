package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCOpenClawAuthorizationProtocol(t *testing.T) {
	a, link, err := NewSIWCAuthorization("unused-legacy-host", "", nil)
	require.NoError(t, err)
	require.Equal(t, SIWCProfileOpenClaw, a.Profile)
	require.Equal(t, SIWCOpenClawRedirectURI, a.RedirectURI)
	require.Empty(t, a.HostID)
	for _, value := range []string{a.Verifier, a.State, a.Nonce} {
		b, err := base64.RawURLEncoding.DecodeString(value)
		require.NoError(t, err)
		require.Len(t, b, 32)
	}
	require.NotEqual(t, a.State, a.Nonce)
	require.NotEqual(t, a.Verifier, a.Nonce)
	digest := sha256.Sum256([]byte(a.Verifier))
	// Golden wire order/encoding from OpenClaw's URLSearchParams, not Go url.Values.
	expected := SIWCAuthorizeURL + "?response_type=code&client_id=dynamic_agent_client&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fauth%2Fcallback&resource=https%3A%2F%2Fapi.openai.com%2Fv1&scope=openid+email+profile+resource.invoke+chatgpt.tokens.use.direct+offline_access&code_challenge=" + base64.RawURLEncoding.EncodeToString(digest[:]) + "&code_challenge_method=S256&state=" + a.State + "&nonce=" + a.Nonce + "&agent_name_hint=OpenClaw"
	require.Equal(t, expected, link)
	callback := a.RedirectURI + "?state=" + a.State + "&code=code&client_id=oaiapp_test"
	_, err = ParseSIWCCallback(callback, a)
	require.NoError(t, err)
	for _, candidate := range []string{
		strings.Replace(callback, "localhost", "127.0.0.1", 1), callback + "&client_id=oaiapp_other",
		strings.Replace(callback, "oaiapp_test", "oaiapp_bad.id", 1), callback + "&state=" + a.State,
	} {
		_, err = ParseSIWCCallback(candidate, a)
		require.Error(t, err)
	}
	_, _, err = NewSIWCAuthorization("", "http://127.0.0.1:8080/auth/callback", nil)
	require.Error(t, err)
	previous := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, Subject: "user", ClientID: "oaiapp_test", RedirectURI: a.RedirectURI, AuthorizationProfile: a.Profile, AuthorizationScope: SIWCScopes, Email: "identity@example.test", IDToken: "retained-secret"}
	b, reauth, err := NewSIWCAuthorization("", "", previous)
	require.NoError(t, err)
	u, err := url.Parse(reauth)
	require.NoError(t, err)
	require.Equal(t, previous.ClientID, u.Query().Get("client_id"))
	require.Equal(t, SIWCScopes, u.Query().Get("scope"))
	require.NotEqual(t, a.State, b.State)
	for _, key := range []string{"agent_name_hint", "ext_agent_host_id", "id_token_hint", "login_hint", "prompt"} {
		require.False(t, u.Query().Has(key), key)
	}
	previous.AuthorizationScope = ""
	b, _, err = NewSIWCAuthorization("", "", previous)
	require.NoError(t, err)
	require.Equal(t, SIWCOpenClawLegacyScope, b.Scope)
}

func TestSIWCOpenClawFormsMatchURLSearchParams(t *testing.T) {
	require.Equal(t, "grant_type=authorization_code&client_id=oaiapp_test&code=a+%7E*%2B%26%3D&code_verifier=verifier&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fauth%2Fcallback&resource=https%3A%2F%2Fapi.openai.com%2Fv1",
		openClawSIWCTokenForm(url.Values{"grant_type": {"authorization_code"}, "client_id": {"oaiapp_test"}, "code": {"a ~*+&="}, "code_verifier": {"verifier"}, "redirect_uri": {SIWCOpenClawRedirectURI}, "resource": {SIWCResource}}))
	require.Equal(t, "grant_type=refresh_token&client_id=oaiapp_test&refresh_token=secret&resource=https%3A%2F%2Fapi.openai.com%2Fv1",
		openClawSIWCTokenForm(url.Values{"grant_type": {"refresh_token"}, "client_id": {"oaiapp_test"}, "refresh_token": {"secret"}, "resource": {SIWCResource}}))
}

func TestSIWCOpenClawFreshIdentityAndRefreshNonce(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	a, _, err := NewSIWCAuthorization("", "", nil)
	require.NoError(t, err)
	claims := map[string]interface{}{"iss": SIWCIssuer, "sub": "owner", "aud": "oaiapp_test", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "nonce": a.Nonce}
	client := &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
		require.Equal(t, "*/*", r.Header.Get("Accept"))
		require.Equal(t, "undici", r.Header.Get("User-Agent"))
		if r.URL.String() == SIWCJWKSURL {
			return siwcTestResponse(200, map[string]interface{}{"keys": []interface{}{map[string]string{"kty": "RSA", "kid": "test-key", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}}), nil
		}
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(string(body), "grant_type="))
		return siwcTestResponse(200, map[string]interface{}{"access_token": "at", "refresh_token": "rt", "id_token": siwcTestJWT(t, key, claims), "token_type": "Bearer", "expires_in": 3600, "scope": SIWCScopes}), nil
	})}}
	credential, err := client.Exchange(context.Background(), a, SIWCCallback{Code: "code", State: a.State, ClientID: "oaiapp_test"})
	require.NoError(t, err)
	require.Equal(t, SIWCProfileOpenClaw, credential.Profile())
	require.Empty(t, credential.HostID)
	claims["nonce"] = "refresh-is-not-a-new-login"
	next, err := client.Refresh(context.Background(), credential)
	require.NoError(t, err)
	require.Equal(t, credential.OwnerID(), next.OwnerID())
	delete(claims, "iat")
	_, err = client.Refresh(context.Background(), credential)
	require.Error(t, err, "OpenClaw requires iat")
	claims["iat"] = time.Now().Unix()
	claims["sub"] = "another-user"
	_, err = client.Refresh(context.Background(), credential)
	require.Error(t, err, "refresh cannot replace the account owner")
}
