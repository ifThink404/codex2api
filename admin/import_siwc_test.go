package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func siwcImportFields(t *testing.T, client, email string) map[string]interface{} {
	t.Helper()
	v := &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: client, Subject: "subject-" + strings.ToLower(strings.TrimSpace(email)), Email: email,
		AccessToken: "at-" + client, RefreshToken: "rt-" + client, IDToken: "id-" + client, TokenType: "Bearer", RedirectURI: auth.SIWCOpenClawRedirectURI,
		AuthorizationProfile: auth.SIWCProfileOpenClaw, Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct", "offline_access"}, SavedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC()}
	fields, err := auth.SIWCCredentialFields(v)
	require.NoError(t, err)
	return fields
}

func newSIWCImportHandler(t *testing.T) *Handler {
	t.Helper()
	db := newTestAdminDB(t)
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 4, LazyMode: true})
	store.SetUsageProbeFunc(func(context.Context, *auth.Account) error { return nil })
	t.Cleanup(store.Stop)
	off := false
	require.NoError(t, db.SaveInviteGuideConfig(context.Background(), database.InviteGuideConfig{Enabled: &off}))
	return &Handler{db: db, store: store, probeUsage: func(context.Context, *auth.Account) error { return nil }, refreshAccount: func(context.Context, int64) error { return fmt.Errorf("unexpected native refresh during import") }}
}

func importSIWCFiles(t *testing.T, h *Handler, format string, fields map[string]string, files ...any) importEvent {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	require.NoError(t, writer.WriteField("format", format))
	for key, value := range fields {
		require.NoError(t, writer.WriteField(key, value))
	}
	for i, document := range files {
		part, err := writer.CreateFormFile("file", fmt.Sprintf("credentials-%d.json", i))
		require.NoError(t, err)
		require.NoError(t, json.NewEncoder(part).Encode(document))
	}
	require.NoError(t, writer.Close())
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/api/admin/accounts/import", &body)
	c.Request.Header.Set("Content-Type", writer.FormDataContentType())
	h.ImportAccounts(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	// Neither import receipts nor per-item errors can include bearer/refresh tokens.
	require.NotContains(t, w.Body.String(), "at-oaiapp_")
	require.NotContains(t, w.Body.String(), "rt-oaiapp_")
	if strings.Contains(w.Header().Get("Content-Type"), "text/event-stream") {
		return lastImportEvent(t, w.Body.String())
	}
	var result importEvent
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	return result
}

func TestSIWCImportParserMixedShapesAndNativeTokenIsolation(t *testing.T) {
	sw := siwcImportFields(t, "oaiapp_import", "same@example.test")
	native := map[string]interface{}{"access_token": "native-at", "refresh_token": "native-rt", "email": "same@example.test"}
	for _, doc := range []any{
		[]any{sw, native},
		map[string]any{"accounts": []any{map[string]any{"credentials": sw}, native}},
		map[string]any{"accounts": []any{sw, map[string]any{"name": "native", "credentials": native}}},
		[]any{map[string]any{"credentials": sw}, map[string]any{"tokens": native}},
	} {
		raw, err := json.Marshal(doc)
		require.NoError(t, err)
		parsed, err := parseImportJSONTokensStream(bytes.NewReader(append(utf8BOM, raw...)))
		require.NoError(t, err)
		require.Len(t, parsed, 2)
		require.NotNil(t, parsed[0].siwc)
		require.Equal(t, "oaiapp_import", parsed[0].siwc.ClientID)
		require.Equal(t, "rt-oaiapp_import", parsed[0].siwc.RefreshToken)
		require.Empty(t, parsed[0].refreshToken)
		require.Empty(t, parsed[0].accessToken)
		require.Nil(t, parsed[1].siwc)
		require.Equal(t, "native-rt", parsed[1].refreshToken)
	}
	for _, raw := range []string{`[{"access_token":"partial"}`, `{"accounts":[{"access_token":"partial"}]`, `[{"access_token":"partial"}] {}`} {
		_, err := parseImportJSONTokensStream(strings.NewReader(raw))
		require.Error(t, err, "incomplete/trailing JSON must never partially import")
	}
}

func TestSIWCImportMultipleMixedFilesMergeByEmailAndDeduplicate(t *testing.T) {
	h := newSIWCImportHandler(t)
	ctx := context.Background()
	group, err := h.db.CreateAccountGroup(ctx, "import-group", "", "", 0, 0, sql.NullInt64{})
	require.NoError(t, err)
	one := siwcImportFields(t, "oaiapp_one", " Same@Example.test ")
	two := siwcImportFields(t, "oaiapp_two", "same@example.test")
	native := map[string]any{"email": "SAME@example.test", "access_token": "native-at", "refresh_token": "native-rt"}
	// Native is intentionally selected first and has no workspace/id_token.
	first := importSIWCFiles(t, h, "json", map[string]string{"group_ids": fmt.Sprintf("[%d]", group)}, native, one, two)
	require.Equal(t, 3, first.Total)
	require.Equal(t, 1, first.Success)
	require.Equal(t, 2, first.Updated)
	require.Zero(t, first.Failed, first.Warning)
	require.Len(t, first.CreatedIDs, 1)
	require.Equal(t, first.CreatedIDs, first.AccountIDs)
	rows, err := h.db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	parent := rows[0]
	require.True(t, parent.GetCredentialBool("siwc_enabled"))
	require.False(t, parent.GetCredentialBool("codex_bps_enabled"))
	require.False(t, parent.GetCredentialBool("codex_native_enabled"))
	require.Equal(t, "native-at", parent.GetCredential("access_token"))
	require.Equal(t, "native-rt", parent.GetCredential("refresh_token"))
	agents, err := h.db.ListSIWCAgents(ctx, parent.ID)
	require.NoError(t, err)
	require.Len(t, agents, 2)
	groups, err := h.db.GetAccountGroupIDs(ctx, parent.ID)
	require.NoError(t, err)
	require.Equal(t, []int64{group}, groups)
	require.True(t, h.store.FindByID(parent.ID).UsesSIWCInference())
	snapshots, _ := h.store.FindByID(parent.ID).SIWCAgentSnapshots()
	require.Len(t, snapshots, 2, "all grants must be immediately visible")
	repeat := importSIWCFiles(t, h, "json", map[string]string{"allow_duplicate": "true"}, two, one, native)
	require.GreaterOrEqual(t, repeat.Duplicate, 2, "both unchanged SIWC grants are skipped")
	require.Zero(t, repeat.Success)
	require.Equal(t, 3, repeat.Duplicate+repeat.Updated)
	require.Zero(t, repeat.Failed, repeat.Warning)
	require.Empty(t, repeat.CreatedIDs)
	require.Equal(t, []int64{parent.ID}, repeat.AccountIDs)
	rows, err = h.db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1, "allow_duplicate must not create another SIWC parent")
	agents, err = h.db.ListSIWCAgents(ctx, parent.ID)
	require.NoError(t, err)
	require.Len(t, agents, 2, "reimport must not add child registrations")
}

func TestSIWCImportBothSeparateBatchOrdersAndBundledNative(t *testing.T) {
	for _, mode := range []string{"native_first", "siwc_first", "bundled", "at_only_mode"} {
		t.Run(mode, func(t *testing.T) {
			h := newSIWCImportHandler(t)
			sw := siwcImportFields(t, "oaiapp_order", "order@example.test")
			native := map[string]any{"email": "order@example.test", "access_token": "native-at", "refresh_token": "native-rt"}
			switch mode {
			case "native_first":
				importSIWCFiles(t, h, "json", nil, native)
				importSIWCFiles(t, h, "json", nil, sw)
			case "siwc_first":
				importSIWCFiles(t, h, "json", nil, sw)
				importSIWCFiles(t, h, "json", nil, native)
			case "bundled":
				sw["codex_oauth"] = native
				importSIWCFiles(t, h, "json", nil, sw)
			case "at_only_mode":
				importSIWCFiles(t, h, "json_at", nil, sw, native)
			}
			rows, err := h.db.ListActive(context.Background())
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.Equal(t, "native-at", rows[0].GetCredential("access_token"))
			if mode == "at_only_mode" {
				require.Empty(t, rows[0].GetCredential("refresh_token"))
			} else {
				require.Equal(t, "native-rt", rows[0].GetCredential("refresh_token"))
			}
			agents, err := h.db.ListSIWCAgents(context.Background(), rows[0].ID)
			require.NoError(t, err)
			require.Len(t, agents, 1)
			require.Equal(t, "rt-oaiapp_order", agents[0].Record.Credentials["refresh_token"])
		})
	}
}

func TestSIWCImportPreservesExistingParentAndChildSettings(t *testing.T) {
	h := newSIWCImportHandler(t)
	ctx := context.Background()
	id, err := h.db.InsertAccountWithCredentials(ctx, "keep-name", map[string]interface{}{"email": "settings@example.test", "access_token": "old-native", "codex_native_enabled": false, "codex_bps_enabled": true, "custom_headers": map[string]string{"x-local": "keep"}}, "http://existing.invalid:8080")
	require.NoError(t, err)
	require.NoError(t, h.db.SetAccountEnabled(ctx, id, false))
	require.NoError(t, h.store.LoadAccountByID(ctx, id))
	sw := siwcImportFields(t, "oaiapp_settings", "settings@example.test")
	sw["proxy_url"] = "http://file.invalid:8888"
	result := importSIWCFiles(t, h, "json", map[string]string{"import_proxy": "true"}, sw, map[string]any{"email": "settings@example.test", "access_token": "new-native", "codex_bps_enabled": false, "codex_native_enabled": true})
	require.Zero(t, result.Failed, result.Warning)
	row, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.False(t, row.Enabled)
	require.Equal(t, "keep-name", row.Name)
	require.Equal(t, "http://existing.invalid:8080", row.ProxyURL)
	require.True(t, row.GetCredentialBool("codex_bps_enabled"))
	require.False(t, row.GetCredentialBool("codex_native_enabled"))
	require.False(t, row.GetCredentialBool("siwc_enabled"))
	record, err := h.db.GetSIWCRecordByClientID(ctx, "oaiapp_settings")
	require.NoError(t, err)
	require.NoError(t, h.db.PatchSIWCAgent(ctx, id, record.ID, map[string]interface{}{"enabled": false, "label": "keep-child", "concurrency": 2}))
	sw["access_token"] = "at-new-version"
	sw["refresh_token"] = "rt-new-version"
	sw["saved_at"] = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
	updated := importSIWCFiles(t, h, "json", nil, sw)
	require.Equal(t, 1, updated.Updated)
	require.Zero(t, updated.Failed, updated.Warning)
	agents, err := h.db.ListSIWCAgents(ctx, id)
	require.NoError(t, err)
	require.Len(t, agents, 1)
	require.False(t, agents[0].Settings.Enabled)
	require.Equal(t, "keep-child", agents[0].Settings.Label)
	serialized, err := json.Marshal(agents[0].Settings)
	require.NoError(t, err)
	require.NotContains(t, string(serialized), "concurrency")
	require.Equal(t, record.ID, agents[0].Record.ID)
	require.Equal(t, record.Revision+1, agents[0].Record.Revision)
	require.False(t, h.store.FindByID(id).IsAvailable())
}

func TestSIWCImportOldCopiesIdentityConflictsAndRefreshLease(t *testing.T) {
	h := newSIWCImportHandler(t)
	ctx := context.Background()
	old := siwcImportFields(t, "oaiapp_rotation", "rotation@example.test")
	fresh := siwcImportFields(t, "oaiapp_rotation", "rotation@example.test")
	fresh["access_token"] = "new-at"
	fresh["refresh_token"] = "new-rt"
	fresh["saved_at"] = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
	result := importSIWCFiles(t, h, "json", nil, old, fresh)
	require.Equal(t, 1, result.Success)
	require.Equal(t, 1, result.Duplicate)
	require.Zero(t, result.Failed, result.Warning)
	record, err := h.db.GetSIWCRecordByClientID(ctx, "oaiapp_rotation")
	require.NoError(t, err)
	require.Equal(t, "new-at", record.Credentials["access_token"])
	stale := importSIWCFiles(t, h, "json", nil, old)
	require.Equal(t, 1, stale.Duplicate)
	require.Contains(t, stale.Warning, "保留服务器当前授权")
	fresh["subject"] = "different-subject"
	conflict := importSIWCFiles(t, h, "json", nil, fresh)
	require.Equal(t, 1, conflict.Failed)
	require.Contains(t, conflict.Warning, "subject 不一致")
	fresh["subject"] = old["subject"]
	fresh["access_token"] = "another-at"
	fresh["saved_at"] = time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339Nano)
	claimed, err := h.db.ClaimSIWCRecord(ctx, record.ID, record.Revision)
	require.NoError(t, err)
	busy := importSIWCFiles(t, h, "json", nil, fresh)
	require.Equal(t, 1, busy.Failed)
	require.Contains(t, busy.Warning, "正在刷新")
	require.NoError(t, h.db.ReleaseSIWCRecord(ctx, claimed))
	after, err := h.db.GetSIWCRecord(ctx, record.ID)
	require.NoError(t, err)
	require.Equal(t, "new-at", after.Credentials["access_token"])
}

func TestSIWCImportInvalidGrantIsReportedAndDifferentEmailsStaySeparate(t *testing.T) {
	h := newSIWCImportHandler(t)
	invalid := siwcImportFields(t, "oaiapp_invalid", "")
	result := importSIWCFiles(t, h, "json", nil, invalid, siwcImportFields(t, "oaiapp_a", "a@example.test"), siwcImportFields(t, "oaiapp_b", "b@example.test"))
	require.Equal(t, 3, result.Total)
	require.Equal(t, 2, result.Success)
	require.Equal(t, 1, result.Failed)
	require.Contains(t, result.Warning, "缺少 email")
	rows, err := h.db.ListActive(context.Background())
	require.NoError(t, err)
	require.Len(t, rows, 2)
	for _, row := range rows {
		require.Empty(t, row.GetCredential("access_token"))
		require.Empty(t, row.GetCredential("refresh_token"))
	}
}

func TestSIWCImportConcurrentMixedUploadsShareParent(t *testing.T) {
	h := newSIWCImportHandler(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		sw := siwcImportFields(t, fmt.Sprintf("oaiapp_parallel_%d", i), "parallel@example.test")
		wg.Add(1)
		go func() {
			defer wg.Done()
			result := importSIWCFiles(t, h, "json", nil, sw, map[string]any{"email": "parallel@example.test", "access_token": "parallel-native"})
			require.Zero(t, result.Failed, result.Warning)
		}()
	}
	wg.Wait()
	rows, err := h.db.ListActive(context.Background())
	require.NoError(t, err)
	require.Len(t, rows, 1)
	agents, err := h.db.ListSIWCAgents(context.Background(), rows[0].ID)
	require.NoError(t, err)
	require.Len(t, agents, 8)
	a := h.store.FindByID(rows[0].ID)
	require.NotNil(t, a)
	require.True(t, a.UsesSIWCInference())
	require.Equal(t, 1, h.store.AccountCount(), "runtime scheduling pool must also contain one parent")
	snapshots, _ := a.SIWCAgentSnapshots()
	require.Len(t, snapshots, 8)
}

func TestSIWCImportConcurrentNativeAndGrantPublishOneRuntime(t *testing.T) {
	for attempt := 0; attempt < 10; attempt++ {
		h := newSIWCImportHandler(t)
		documents := []any{siwcImportFields(t, "oaiapp_publish", "publish@example.test"), map[string]any{"email": "publish@example.test", "access_token": "native-at"}}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, document := range documents {
			wg.Add(1)
			go func(document any) {
				defer wg.Done()
				<-start
				result := importSIWCFiles(t, h, "json", nil, document)
				require.Zero(t, result.Failed, result.Warning)
			}(document)
		}
		close(start)
		wg.Wait()
		rows, err := h.db.ListActive(context.Background())
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, 1, h.store.AccountCount())
		grants, _ := h.store.FindByID(rows[0].ID).SIWCAgentSnapshots()
		require.Len(t, grants, 1)
	}
}
