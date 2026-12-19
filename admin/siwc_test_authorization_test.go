package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

const siwcAuthorizationDeniedFixture = `{"error":{"code":"subscription_sharing_user_not_eligible","message":"The ChatGPT user is not eligible for subscription sharing.","type":"invalid_request_error"}}`
const siwcAuthorizationSuccessFixture = "data: " + `{"type":"response.completed","response":{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}]}}` + "\n\n"

func TestSIWCTestAuthorizationStateLifecycle(t *testing.T) {
	for _, batch := range []bool{false, true} {
		for _, failure := range []string{"http_403", "stream_403", "ws_error", "no_models", "http_401"} {
			t.Run(fmt.Sprintf("batch=%t/%s", batch, failure), func(t *testing.T) {
				h, router, id := siwcAccountRowsFixture(t)
				h.syncAccountPlanOnReset = func(context.Context, *auth.Account) error { return nil }
				a := h.store.FindByID(id)
				wantRuntime, wantResult, wantKind := auth.SIWCTestAuthorizationFailed, "siwc_unavailable", auth.SIWCTestFailureUnavailable
				if failure == "no_models" || failure == "http_401" {
					wantRuntime, wantResult, wantKind = "unauthorized", "banned", auth.SIWCTestFailureAuthorization
				}
				phase, calls := failure, 0
				h.executeSIWCTest = func(context.Context, *auth.Account, []byte, string) (*http.Response, error) {
					calls++
					if phase == "network" {
						return nil, errors.New("temporary network failure")
					}
					status, body := http.StatusForbidden, siwcAuthorizationDeniedFixture
					if phase == "success" {
						status, body = http.StatusOK, siwcAuthorizationSuccessFixture
					} else if phase == "stream_403" || phase == "ws_error" {
						status, body = http.StatusOK, "data: "+`{"type":"response.failed","status":403,"response":`+siwcAuthorizationDeniedFixture+"}\n\n"
					} else if phase == "http_401" {
						status, body = http.StatusUnauthorized, `{"error":{"code":"invalid_api_key","message":"authorization failed"}}`
					}
					headers := http.Header{"Content-Type": {"text/event-stream"}}
					if phase == "ws_error" {
						headers.Set("Upgrade", "websocket")
					}
					return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(body))}, nil
				}
				invoke := func() {
					t.Helper()
					if batch {
						ctx, err := proxy.WithCodexTestMode(t.Context(), "auto")
						require.NoError(t, err)
						status, _ := h.runSingleBatchTest(ctx, a)
						if phase == "success" {
							require.Equal(t, "success", status)
						} else if phase != "network" {
							expected := "siwc_unavailable"
							if phase == "no_models" || phase == "http_401" {
								expected = "banned"
							}
							require.Equal(t, expected, status)
						}
					} else {
						w := httptest.NewRecorder()
						router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/accounts/%d/test?test_mode=auto", id), nil))
						if phase == "success" {
							require.Contains(t, w.Body.String(), `"success":true`)
						}
					}
				}
				if failure == "no_models" {
					a.Mu().Lock()
					a.SIWCModels = []string{"no-matching-test-model"}
					a.Mu().Unlock()
				}
				invoke()
				if failure == "no_models" {
					require.Zero(t, calls, "local failure must not spend an inference request")
				}
				require.Equal(t, wantRuntime, a.RuntimeStatus())
				require.False(t, a.IsAvailable())
				row, err := h.db.GetAccountByID(t.Context(), id)
				require.NoError(t, err)
				require.NotEmpty(t, row.GetCredential(auth.SIWCTestAuthorizationErrorKey))
				require.Equal(t, wantResult, parseSIWCTestResult(row.GetCredential(siwcTestResultKey)).Status)
				require.Equal(t, wantKind, row.GetCredential(auth.SIWCTestFailureKindKey))
				projection, err := h.db.ListAccountListProjection(t.Context(), "codex")
				require.NoError(t, err)
				require.Equal(t, row.GetCredential(auth.SIWCTestAuthorizationErrorKey), projection[0].GetCredential(auth.SIWCTestAuthorizationErrorKey))
				item := h.buildAccountListSnapshotItem(projection[0], nil, nil, nil, nil)
				require.Equal(t, wantRuntime == auth.SIWCTestAuthorizationFailed, accountListStatusMatches(item, auth.SIWCTestAuthorizationFailed, "codex"))
				require.Equal(t, wantRuntime == "unauthorized", accountListStatusMatches(item, "banned", "codex"))
				require.False(t, accountListStatusMatches(item, "error", "codex"))
				require.False(t, accountListNormal(item))
				summary, _ := summarizeAccountList([]*accountListSnapshotItem{item}, "codex")
				if wantRuntime == "unauthorized" {
					require.Equal(t, 1, summary.Banned)
					require.Zero(t, summary.SIWCAuthorizationFailed)
				} else {
					require.Equal(t, 1, summary.SIWCAuthorizationFailed)
					require.Zero(t, summary.Banned)
				}
				require.Equal(t, 1, summary.Abnormal)
				view := h.buildAccountResponse(row, a, nil, nil, nil, true)
				require.Empty(t, view.CooldownUntil)
				require.NotEmpty(t, view.ErrorMessage)
				// A fresh process loads the fence, rather than treating expiry/refresh as recovery.
				restarted := auth.NewStore(h.db, nil, nil)
				t.Cleanup(restarted.Stop)
				require.NoError(t, restarted.LoadAccountByID(t.Context(), id))
				require.Equal(t, wantRuntime, restarted.FindByID(id).RuntimeStatus())
				a.Mu().Lock()
				a.SIWCModels = nil
				a.CooldownUtil = time.Now().Add(-48 * time.Hour)
				a.Mu().Unlock()
				h.store.ReportRequestSuccess(a, time.Millisecond)
				h.store.RecordManualTestSuccess(a, time.Millisecond)
				require.Equal(t, wantRuntime, a.RuntimeStatus())
				phase = "network"
				invoke()
				require.Equal(t, wantRuntime, a.RuntimeStatus(), "an inconclusive retest cannot erase authorization failure")
				phase = "success"
				invoke()
				require.Empty(t, a.SIWCTestAuthorizationError())
				row, err = h.db.GetAccountByID(t.Context(), id)
				require.NoError(t, err)
				require.Empty(t, row.GetCredential(auth.SIWCTestAuthorizationErrorKey))
				phase = "http_403"
				invoke()
				require.NoError(t, h.resetAccountRuntimeStatus(t.Context(), a))
				row, err = h.db.GetAccountByID(t.Context(), id)
				require.NoError(t, err)
				require.Empty(t, a.SIWCTestAuthorizationError())
				require.Equal(t, "siwc_unavailable", parseSIWCTestResult(row.GetCredential(siwcTestResultKey)).Status, "reset keeps the historical failed test")
				require.Empty(t, row.GetCredential(auth.SIWCTestFailureKindKey))
				item = h.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
				require.False(t, accountListStatusMatches(item, auth.SIWCTestAuthorizationFailed, "codex"))
			})
		}
	}
}

func TestSIWCTestAuthorizationFailureClassificationIsExplicit(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   bool
	}{
		{403, siwcAuthorizationDeniedFixture, true},
		{200, `{"type":"error","code":"SUBSCRIPTION_SHARING_USER_NOT_ELIGIBLE"}`, true},
		{401, `{"error":{"message":"Unauthorized"}}`, true},
		{403, `{"error":{"code":"forbidden","message":"gateway denied"}}`, false},
		{403, `{"error":{"code":"cyber_policy","message":"blocked"}}`, false},
		{429, `{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{400, `{"error":{"code":"invalid_parameter"}}`, false},
	} {
		t.Run(fmt.Sprint(tc.status, tc.body), func(t *testing.T) {
			require.Equal(t, tc.want, siwcTestAuthorizationRejected(tc.status, []byte(tc.body)))
		})
	}
}

func TestSIWCTestAuthorizationStatusFilterIndependentOfHistory(t *testing.T) {
	h, _, _ := newPagedAccountsHandler(t)
	ids := make([]int64, 2)
	for i := range ids {
		credentials := map[string]interface{}{"upstream_type": "siwc", "siwc_enabled": true, siwcTestResultKey: `{"status":"banned"}`}
		if i == 0 {
			credentials[auth.SIWCTestAuthorizationErrorKey] = siwcAuthorizationDeniedFixture
		}
		id, err := h.db.InsertAccountWithCredentials(t.Context(), fmt.Sprint("siwc-state-", i), credentials, "")
		require.NoError(t, err)
		ids[i] = id
	}
	h.invalidateAccountSnapshotCaches()
	w := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&status=siwc_authorization_failed")
	require.Equal(t, 200, w.Code)
	var response accountsPageResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	require.Equal(t, 1, response.Total)
	require.Equal(t, ids[0], response.Accounts[0].ID)
	selected, err := h.resolveAccountOperationSelector(t.Context(), &accountOperationSelector{Channel: "codex", Status: auth.SIWCTestAuthorizationFailed})
	require.NoError(t, err)
	require.Equal(t, ids[:1], selected)
	selected, err = h.resolveAccountOperationSelector(t.Context(), &accountOperationSelector{Channel: "codex", SIWCTestStatus: "failed"})
	require.NoError(t, err)
	require.ElementsMatch(t, ids, selected)
}

func TestSIWCSelectedAgentTestDoesNotChangeAccountAuthorizationFence(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	a := h.store.FindByID(id)
	h.recordSIWCTest(a, &siwcTestResult{Status: "failed", Error: "selected grant rejected", AuthorizationFailure: true, AgentOnly: true})
	require.Empty(t, a.SIWCTestAuthorizationError(), "a selected child must not quarantine healthy siblings")
	h.recordSIWCTest(a, &siwcTestResult{Status: "failed", Error: "parent authorization rejected", AuthorizationFailure: true})
	h.recordSIWCTest(a, &siwcTestResult{Status: "success", AgentOnly: true})
	require.Equal(t, "parent authorization rejected", a.SIWCTestAuthorizationError(), "a child-only test must not reset the parent test state")
}

func TestSIWCTestAuthorizationAndEligibilityFiltersAreDisjoint(t *testing.T) {
	h, _, _ := newPagedAccountsHandler(t)
	var authorizationID, unavailableID int64
	for _, test := range []struct {
		message string
		id      *int64
	}{
		{errSIWCNoTestModels.Error(), &authorizationID},
		{siwcAuthorizationDeniedFixture, &unavailableID},
	} {
		// Legacy rows have no failure_kind; the old persisted reason remains sufficient.
		credentials := map[string]interface{}{"upstream_type": "siwc", "siwc_enabled": true, auth.SIWCTestAuthorizationErrorKey: test.message}
		id, err := h.db.InsertAccountWithCredentials(t.Context(), "classification", credentials, "")
		require.NoError(t, err)
		*test.id = id
	}
	h.invalidateAccountSnapshotCaches()
	for status, expected := range map[string]int64{"banned": authorizationID, auth.SIWCTestAuthorizationFailed: unavailableID} {
		w := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&status="+status)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var response accountsPageResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
		require.Equal(t, 1, response.Total)
		require.Equal(t, expected, response.Accounts[0].ID)
		ids, err := h.resolveAccountOperationSelector(t.Context(), &accountOperationSelector{Channel: "codex", Status: status})
		require.NoError(t, err)
		require.Equal(t, []int64{expected}, ids)
	}
}

func TestSIWCLegacyTestResultReclassificationDoesNotCreateState(t *testing.T) {
	raw, err := json.Marshal(siwcTestResult{Status: "banned", Error: siwcAuthorizationDeniedFixture})
	require.NoError(t, err)
	result := parseSIWCTestResult(string(raw))
	require.Equal(t, "siwc_unavailable", result.Status)
	require.False(t, result.AuthorizationFailure, "reading history must not recreate a resettable account fence")
	for _, body := range []string{
		`{"error":{"code":"SUBSCRIPTION_SHARING_USER_NOT_ELIGIBLE"}}`,
		`{"response":{"error":{"code":"\u0073ubscription_sharing_user_not_eligible"}}}`,
	} {
		require.Equal(t, auth.SIWCTestFailureUnavailable, siwcTestFailureKind(403, []byte(body)))
	}
}

func TestSIWCBatchUnavailableHasIndependentProgressCount(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	a := h.store.FindByID(id)
	var events []batchOperationEvent
	counts := h.runBatchTest(t.Context(), []*auth.Account{a}, 0,
		func(context.Context, *auth.Account) (string, string) {
			return "siwc_unavailable", "上游返回 403: eligibility rejected"
		},
		func(event batchOperationEvent) { events = append(events, event) })
	require.EqualValues(t, 1, counts.SIWCUnavailable)
	require.Zero(t, counts.Banned)
	require.Zero(t, counts.Failed)
	require.Len(t, events, 1)
	require.EqualValues(t, 1, events[0].SIWCUnavailable)
	require.Equal(t, "siwc_unavailable", events[0].Status)
	require.Equal(t, 403, events[0].HTTPStatus)
}

func TestSIWCTestCredentialErrorsAreClassifiedWithoutAnotherRequest(t *testing.T) {
	require.True(t, siwcTestModelAuthorizationFailure(errSIWCNoTestModels))
	a := &auth.Account{UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true}
	require.True(t, siwcTestModelAuthorizationFailure(a.SIWCTestModelError("gpt-6-astra")))
	a.SIWCModels = []string{"different-model"}
	require.False(t, siwcTestModelAuthorizationFailure(a.SIWCTestModelError("gpt-6-astra")))
	require.False(t, siwcTestModelAuthorizationFailure(&auth.SIWCTestModelTemporaryError{Message: "waiting for refresh"}))
	for _, failure := range []error{
		&auth.SIWCUpstreamError{Status: 400, Code: "invalid_grant"},
		&proxy.Error{Code: "siwc_reauthorization_required", HTTPStatus: 401, Message: "authorization required"},
	} {
		result := &siwcTestResult{}
		ctx := context.WithValue(t.Context(), siwcTestContextKey{}, result)
		observeSIWCTestError(ctx, fmt.Errorf("request failed: %w", failure))
		require.True(t, result.AuthorizationFailure)
	}
}
