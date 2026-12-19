package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func modelsDiscoveryRuntime(t *testing.T) (*Handler, *auth.Account, *database.DB, string, int64) {
	t.Helper()
	e, account, _, db := siwcMultiRuntime(t)
	t.Cleanup(e.close)
	for child, models := range map[string][]string{"agent-0": {"gpt-6-astra"}, "agent-1": {"gpt-6.1-sol"}} {
		require.NoError(t, db.PatchSIWCAgent(t.Context(), account.ID(), child, map[string]interface{}{
			"models": models, "model_catalog_updated_at": time.Now().UTC().Format(time.RFC3339), "enabled": true,
		}))
	}
	require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), account.ID()))
	require.Empty(t, account.CodexModels(), "unrestricted parent; catalog belongs to the children")
	key := "sk-model-discovery-local-fixture"
	id, err := db.InsertAPIKey(t.Context(), "models discovery", key)
	require.NoError(t, err)
	return NewHandler(e.store, db, nil, nil), account, db, key, id
}

func TestModelsDiscoveryUsesSIWCChildCatalogOverHTTPAndHTTPS(t *testing.T) {
	h, account, _, key, _ := modelsDiscoveryRuntime(t)
	for _, tls := range []bool{false, true} {
		t.Run(map[bool]string{false: "http", true: "https"}[tls], func(t *testing.T) {
			router := gin.New()
			h.RegisterRoutes(router)
			server := httptest.NewUnstartedServer(router)
			if tls {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			for _, path := range []string{"/v1/models", "/models"} {
				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+path, nil)
				require.NoError(t, err)
				// This is r42's ordinary OpenAI/New API discovery contract.
				request.Header.Set("Authorization", "Bearer "+key)
				response, err := server.Client().Do(request)
				require.NoError(t, err)
				body, err := io.ReadAll(response.Body)
				require.NoError(t, err)
				response.Body.Close()
				require.Equal(t, 200, response.StatusCode, string(body))
				var models struct {
					Object string `json:"object"`
					Data   []struct {
						ID string `json:"id"`
					} `json:"data"`
				}
				require.NoError(t, json.Unmarshal(body, &models))
				ids := []string{}
				for _, model := range models.Data {
					ids = append(ids, model.ID)
				}
				require.Equal(t, "list", models.Object)
				require.ElementsMatch(t, []string{"gpt-6-astra", "gpt-6.1-sol"}, ids, "r42 must receive IDs in data, not an empty success")
			}
		})
	}
	require.Zero(t, account.ActiveRequests)
	require.Zero(t, account.TotalRequests, "discovery must not acquire execution slots")
}

func TestModelsDiscoveryNeedsAPIKeyButNotNewAPIAuditSignature(t *testing.T) {
	h, _, _, key, keyID := modelsDiscoveryRuntime(t)
	h.store.ReplacePromptFilterNewAPIBindings([]*database.PromptFilterNewAPIBinding{{
		APIKeyID: keyID, Enabled: true, RequireSignedIdentity: true, PlatformCode: "newapi-local", Secret: "synthetic-local-signing-secret",
	}})
	router := gin.New()
	h.RegisterRoutes(router)
	for _, path := range []string{"/v1/models", "/models", "/v1/models?client_version=0.156.1", "/backend-api/codex/models?client_version=0.156.1"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer "+key)
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		require.Equal(t, 200, recorder.Code, recorder.Body.String())
		require.Contains(t, recorder.Body.String(), "gpt-6-astra")
	}
	for _, supplied := range []string{"", "sk-incorrect-local-key"} {
		request := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		if supplied != "" {
			request.Header.Set("Authorization", "Bearer "+supplied)
		}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		require.Equal(t, 401, recorder.Code, recorder.Body.String())
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/responses"}, {http.MethodPost, "/v1/chat/completions"},
		{http.MethodPost, "/v1/alpha/search"}, {http.MethodGet, "/v1/responses"},
	} {
		request := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"model":"gpt-6-astra","input":"test"}`))
		request.Header.Set("Authorization", "Bearer "+key)
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		require.Equal(t, 401, recorder.Code, "inference and WebSocket routes still require a platform signature")
		require.Contains(t, recorder.Body.String(), "newapi_signed_identity_required")
	}
}

func TestModelsDiscoveryPreservesKeyModelAndAccountRestrictions(t *testing.T) {
	for _, tc := range []struct {
		name       string
		limits     database.APIKeyLimits
		denyParent bool
		want       []string
	}{
		{name: "allow", limits: database.APIKeyLimits{ModelAllow: []string{"gpt-6-astra"}}, want: []string{"gpt-6-astra"}},
		{name: "deny", limits: database.APIKeyLimits{ModelDeny: []string{"gpt-6-astra"}}, want: []string{"gpt-6.1-sol"}},
		{name: "account denied", denyParent: true, want: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, account, db, key, keyID := modelsDiscoveryRuntime(t)
			require.NoError(t, db.UpdateAPIKeyLimits(t.Context(), keyID, tc.limits))
			if tc.denyParent {
				account.SetAllowedAPIKeyIDs([]int64{keyID + 1})
			}
			router := gin.New()
			h.RegisterRoutes(router)
			for _, path := range []string{"/v1/models", "/backend-api/codex/models?client_version=0.156.1"} {
				request := httptest.NewRequest(http.MethodGet, path, nil)
				request.Header.Set("Authorization", "Bearer "+key)
				recorder := httptest.NewRecorder()
				router.ServeHTTP(recorder, request)
				if tc.denyParent && strings.Contains(path, "client_version") {
					require.Equal(t, http.StatusServiceUnavailable, recorder.Code, "an inaccessible parent cannot serve a Codex manifest")
					continue
				}
				require.Equal(t, 200, recorder.Code, recorder.Body.String())
				idPath := "data.#.id"
				if strings.Contains(path, "client_version") {
					idPath = "models.#.slug"
				}
				ids := []string{}
				for _, id := range gjson.GetBytes(recorder.Body.Bytes(), idPath).Array() {
					ids = append(ids, id.String())
				}
				require.ElementsMatch(t, tc.want, ids)
			}
		})
	}
}
