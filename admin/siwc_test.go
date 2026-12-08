package admin

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type siwcAdminTransport func(*http.Request) (*http.Response, error)

func (f siwcAdminTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func siwcAdminResponse(body interface{}) *http.Response {
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(b)))}
}

type siwcAdminFixture struct {
	h              *Handler
	r              *gin.Engine
	nonce          string
	calls          atomic.Int32
	refreshEntered chan struct{}
	refreshRelease chan struct{}
}

func newSIWCAdminFixture(t *testing.T) *siwcAdminFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	f := &siwcAdminFixture{h: &Handler{db: newTestAdminDB(t), adminSecretEnv: "test-admin-secret"}}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f.h.siwcState = &siwcState{pending: make(map[string]*siwcAttempt), newClient: func(string) (*auth.SIWCClient, error) {
		return &auth.SIWCClient{HTTP: &http.Client{Transport: siwcAdminTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() == auth.SIWCJWKSURL {
				return siwcAdminResponse(map[string]interface{}{"keys": []interface{}{map[string]string{"kty": "RSA", "kid": "key", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}}), nil
			}
			require.Equal(t, auth.SIWCTokenURL, r.URL.String())
			require.NoError(t, r.ParseForm())
			require.Equal(t, "oaiapp_test", r.Form.Get("client_id"))
			f.calls.Add(1)
			payload := map[string]interface{}{"access_token": "access-secret", "refresh_token": "refresh-secret", "token_type": "Bearer", "scope": auth.SIWCScopes, "expires_in": 3600}
			if r.Form.Get("grant_type") == "refresh_token" {
				require.Equal(t, "refresh-secret", r.Form.Get("refresh_token"))
				require.False(t, r.Form.Has("scope"))
				if f.refreshEntered != nil {
					close(f.refreshEntered)
					<-f.refreshRelease
				}
				payload["access_token"], payload["refresh_token"] = "rotated-access", "rotated-refresh"
			} else {
				header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "key"})
				claims, _ := json.Marshal(map[string]interface{}{"iss": auth.SIWCIssuer, "sub": "subject", "aud": "oaiapp_test", "nonce": f.nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "email": "same@example.test"})
				unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
				digest := sha256.Sum256([]byte(unsigned))
				signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
				require.NoError(t, err)
				payload["id_token"] = unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
			}
			return siwcAdminResponse(payload), nil
		})}}, nil
	}}
	f.r = gin.New()
	group := f.r.Group("/api/admin")
	group.Use(f.h.adminAuthMiddleware())
	f.h.registerSIWCRoutes(group)
	return f
}

func (f *siwcAdminFixture) request(method, path string, body interface{}, authorized bool) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "/api/admin/oauth/siwc"+path, strings.NewReader(string(b)))
	r.Header.Set("Content-Type", "application/json")
	if authorized {
		r.Header.Set("X-Admin-Key", "test-admin-secret")
	}
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, r)
	return w
}

func (f *siwcAdminFixture) start(t *testing.T) (map[string]interface{}, string) {
	t.Helper()
	w := f.request("POST", "/generate-auth-url", map[string]interface{}{}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var response map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	u, err := url.Parse(response["auth_url"].(string))
	require.NoError(t, err)
	f.nonce = u.Query().Get("nonce")
	callback := response["redirect_uri"].(string) + "?" + url.Values{"code": {"code"}, "state": {u.Query().Get("state")}, "client_id": {"oaiapp_test"}}.Encode()
	return response, callback
}

func TestSIWCAdminAuthorizationExportRefreshIsolation(t *testing.T) {
	f := newSIWCAdminFixture(t)
	legacyID, err := f.h.db.InsertAccount(context.Background(), "same@example.test", "legacy-rt", "")
	require.NoError(t, err)
	start, callback := f.start(t)
	request := map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}
	w := f.request("POST", "/exchange-code", request, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.NotContains(t, w.Body.String(), "access-secret")
	require.NotContains(t, w.Body.String(), "refresh-secret")
	var registered map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &registered))
	require.Equal(t, true, registered["plan_usage_enabled"])
	require.Equal(t, true, registered["inference_enabled"])
	id := registered["id"].(string)
	require.Equal(t, 409, f.request("POST", "/exchange-code", request, true).Code)
	require.EqualValues(t, 1, f.calls.Load())
	for _, endpoint := range []struct{ method, path string }{{"GET", "/registrations"}, {"POST", "/registrations/" + id + "/export"}, {"POST", "/registrations/" + id + "/refresh"}, {"POST", "/generate-auth-url"}, {"POST", "/exchange-code"}} {
		require.Equal(t, 401, f.request(endpoint.method, endpoint.path, map[string]interface{}{}, false).Code)
	}
	w = f.request("GET", "/registrations", nil, true)
	require.Equal(t, 200, w.Code)
	require.NotContains(t, w.Body.String(), "access-secret")
	require.NotContains(t, w.Body.String(), "refresh-secret")
	w = f.request("POST", "/registrations/"+id+"/export", nil, true)
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), "access-secret")
	require.Contains(t, w.Header().Get("Content-Disposition"), "attachment")
	// Both parsers recognize the grant without exposing its RT to legacy Codex.
	imported := parseFlatJSONImportTokens(w.Body.Bytes())
	require.Len(t, imported, 1)
	require.NotNil(t, imported[0].siwc)
	require.Empty(t, imported[0].refreshToken)
	require.Empty(t, imported[0].accessToken)
	streamed, err := parseImportJSONTokensStream(strings.NewReader("[" + w.Body.String() + "]"))
	require.NoError(t, err)
	require.Len(t, streamed, 1)
	require.NotNil(t, streamed[0].siwc)
	require.Empty(t, streamed[0].refreshToken)
	require.Empty(t, streamed[0].accessToken)
	w = f.request("POST", "/registrations/"+id+"/refresh", map[string]interface{}{"revision": 1}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "rotated-refresh")
	require.Equal(t, 409, f.request("POST", "/registrations/"+id+"/refresh", map[string]interface{}{"revision": 1}, true).Code)
	w = f.request("POST", "/registrations/"+id+"/export", nil, true)
	require.Contains(t, w.Body.String(), "rotated-refresh")
	require.Contains(t, w.Body.String(), "rotated-access")
	legacy, err := f.h.db.GetAccountByID(context.Background(), legacyID)
	require.NoError(t, err)
	require.Equal(t, "legacy-rt", legacy.GetCredential("refresh_token"))
	active, err := f.h.db.ListActive(context.Background())
	require.NoError(t, err)
	require.Len(t, active, 2)
	linkedID, err := f.h.db.SIWCAccountID(context.Background(), id)
	require.NoError(t, err)
	linked, err := f.h.db.GetAccountByID(context.Background(), linkedID)
	require.NoError(t, err)
	require.True(t, linked.GetCredentialBool(auth.SIWCEnabledCredentialKey))
	require.Empty(t, linked.GetCredential("access_token"))
	require.Empty(t, linked.GetCredential("refresh_token"))
	// Another handler (process restart equivalent) loads the same registration.
	restarted := &Handler{db: f.h.db, siwcState: f.h.siwcState}
	f.h = restarted
	record, err := restarted.db.GetSIWCRecord(context.Background(), id)
	require.NoError(t, err)
	credential, err := siwcCredentialFromRecord(record)
	require.NoError(t, err)
	a, link, err := auth.NewSIWCAuthorization(credential.HostID, "", credential)
	require.NoError(t, err)
	require.Equal(t, "oaiapp_test", a.ClientID)
	u, _ := url.Parse(link)
	require.Empty(t, u.Query().Get("agent_name_hint"))
}

func TestSIWCAdminConcurrentRefreshAndBadCallbacks(t *testing.T) {
	f := newSIWCAdminFixture(t)
	start, callback := f.start(t)
	bad := strings.Replace(callback, "code=code", "code=wrong&state=extra", 1)
	w := f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": bad}, true)
	require.Equal(t, 400, w.Code)
	require.Zero(t, f.calls.Load())
	w = f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var registered map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &registered))
	id := registered["id"].(string)
	f.refreshEntered, f.refreshRelease = make(chan struct{}), make(chan struct{})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- f.request("POST", "/registrations/"+id+"/refresh", map[string]interface{}{"revision": 1}, true)
	}()
	select {
	case <-f.refreshEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("refresh did not start")
	}
	w = f.request("POST", "/registrations/"+id+"/refresh", map[string]interface{}{"revision": 1}, true)
	require.Equal(t, 409, w.Code)
	close(f.refreshRelease)
	require.Equal(t, 200, (<-done).Code)
	require.EqualValues(t, 2, f.calls.Load()) // exchange + one refresh
	start, _ = f.start(t)
	require.Equal(t, 204, f.request("DELETE", "/sessions/"+start["session_id"].(string), nil, true).Code)
	require.Equal(t, 409, f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true).Code)
}

func TestSIWCAdminDeniedExpiredAndReauthorization(t *testing.T) {
	f := newSIWCAdminFixture(t)
	start, callback := f.start(t)
	denied, err := url.Parse(callback)
	require.NoError(t, err)
	query := denied.Query()
	query.Del("code")
	query.Set("error", "access_denied")
	denied.RawQuery = query.Encode()
	req := map[string]interface{}{"session_id": start["session_id"], "callback_url": denied.String()}
	require.Equal(t, 400, f.request("POST", "/exchange-code", req, true).Code)
	require.Equal(t, 409, f.request("POST", "/exchange-code", req, true).Code)
	require.Zero(t, f.calls.Load())
	start, callback = f.start(t)
	f.h.siwc().pending[start["session_id"].(string)].expiresAt = time.Now().Add(-time.Second)
	require.Equal(t, 409, f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true).Code)
	start, callback = f.start(t)
	w := f.request("POST", "/exchange-code", map[string]interface{}{"session_id": start["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var original map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &original))
	w = f.request("POST", "/generate-auth-url", map[string]interface{}{"registration_id": original["id"], "redirect_uri": auth.SIWCOpenClawRedirectURI}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var reauth map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &reauth))
	u, _ := url.Parse(reauth["auth_url"].(string))
	require.Equal(t, "oaiapp_test", u.Query().Get("client_id"))
	require.Empty(t, u.Query().Get("agent_name_hint"))
	require.Equal(t, original["ext_agent_host_id"], reauth["ext_agent_host_id"])
	f.nonce = u.Query().Get("nonce")
	// An already-issued client ID may be omitted from a returning callback.
	callback = reauth["redirect_uri"].(string) + "?" + url.Values{"state": {u.Query().Get("state")}, "code": {"returning-code"}}.Encode()
	w = f.request("POST", "/exchange-code", map[string]interface{}{"session_id": reauth["session_id"], "callback_url": callback}, true)
	require.Equal(t, 200, w.Code, w.Body.String())
	var updated map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &updated))
	require.Equal(t, original["id"], updated["id"])
	require.EqualValues(t, 2, updated["revision"])
	records, err := f.h.db.ListSIWCRecords(context.Background())
	require.NoError(t, err)
	require.Len(t, records, 1)
}
