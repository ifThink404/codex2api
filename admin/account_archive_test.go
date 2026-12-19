package admin

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type archiveTestDocument struct {
	name string
	body []byte
}

func archiveTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return data
}

func archiveTestZIP(t *testing.T, files ...archiveTestDocument) []byte {
	t.Helper()
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	for _, file := range files {
		member, err := w.Create(file.name)
		require.NoError(t, err)
		_, err = member.Write(file.body)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buffer.Bytes()
}

func invokeArchiveExport(t *testing.T, h *Handler, query string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "/api/admin/accounts/export?channel=codex&filter=all&"+query, nil)
	h.ExportAccounts(c)
	return w
}

func invokeArchiveImport(t *testing.T, h *Handler, files ...archiveTestDocument) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	require.NoError(t, form.WriteField("format", "zip"))
	for _, file := range files {
		part, err := form.CreateFormFile("file", file.name)
		require.NoError(t, err)
		_, err = part.Write(file.body)
		require.NoError(t, err)
	}
	require.NoError(t, form.Close())
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/api/admin/accounts/import", &body)
	c.Request.Header.Set("Content-Type", form.FormDataContentType())
	h.ImportAccounts(c)
	return w
}

func TestAccountArchiveExportRoundTripMixedGrants(t *testing.T) {
	ctx := context.Background()
	source := newSIWCImportHandler(t)
	one := siwcImportFields(t, "oaiapp_archive_one", "hybrid@example.test")
	two := siwcImportFields(t, "oaiapp_archive_two", "hybrid@example.test")
	other := siwcImportFields(t, "oaiapp_archive_other", "only-sw@example.test")
	native := map[string]any{"email": "hybrid@example.test", "access_token": "native-at", "refresh_token": "native-rt", "id_token": "native-id"}
	result := importSIWCFiles(t, source, "json", nil, one, two, other, native, map[string]any{"email": "excluded@example.test", "access_token": "never-export-me"})
	require.Zero(t, result.Failed, result.Warning)
	rows, err := source.db.ListActive(ctx)
	require.NoError(t, err)
	byEmail := map[string]*database.AccountRow{}
	for _, row := range rows {
		byEmail[row.GetCredential("email")] = row
	}
	hybrid, swOnly := byEmail["hybrid@example.test"], byEmail["only-sw@example.test"]
	require.NotNil(t, hybrid)
	require.NotNil(t, swOnly)
	// Native-selected parents must still export every linked SIWC credential.
	require.NoError(t, source.db.UpdateCredentials(ctx, hybrid.ID, map[string]any{"upstream_type": "codex", "codex_native_enabled": true, "siwc_enabled": false}))
	require.NoError(t, source.db.SetAccountEnabled(ctx, hybrid.ID, false))
	record, err := source.db.GetSIWCRecordByClientID(ctx, "oaiapp_archive_one")
	require.NoError(t, err)
	require.NoError(t, source.db.PatchSIWCAgent(ctx, hybrid.ID, record.ID, map[string]any{"label": "disabled child", "enabled": false, "concurrency": 7, "allowed_models": []string{"gpt-6-*"}}))
	query := fmt.Sprintf("ids=%d,%d", hybrid.ID, swOnly.ID)
	exported := invokeArchiveExport(t, source, query+"&format=zip")
	require.Equal(t, 200, exported.Code, exported.Body.String())
	require.Equal(t, "application/zip", exported.Header().Get("Content-Type"))
	require.Contains(t, exported.Header().Get("Cache-Control"), "no-store")
	require.Contains(t, exported.Header().Get("Content-Disposition"), ".zip")
	archive, err := zip.NewReader(bytes.NewReader(exported.Body.Bytes()), int64(exported.Body.Len()))
	require.NoError(t, err)
	var names []string
	for _, file := range archive.File {
		names = append(names, file.Name)
		member, err := file.Open()
		require.NoError(t, err)
		data, err := io.ReadAll(member)
		require.NoError(t, err)
		require.NoError(t, member.Close())
		require.True(t, json.Valid(data))
		require.NotContains(t, string(data), "never-export-me")
	}
	sort.Strings(names)
	require.Equal(t, []string{"hybrid@example.test/codex.json", "hybrid@example.test/siwc-01.json", "hybrid@example.test/siwc-02.json", "only-sw@example.test/siwc-01.json"}, names)
	// The old JSON entry point must also stop dropping extra registrations.
	plain := invokeArchiveExport(t, source, query+"&format=json")
	require.Equal(t, 200, plain.Code, plain.Body.String())
	parsed, err := parseImportJSONTokens(plain.Body.Bytes())
	require.NoError(t, err)
	require.Len(t, parsed, 4)
	for _, token := range parsed {
		if token.siwc == nil {
			continue
		}
		stored, err := source.db.GetSIWCRecordByClientID(ctx, token.siwc.ClientID)
		require.NoError(t, err)
		original, err := auth.SIWCCredentialsFromRecord(stored)
		require.NoError(t, err)
		// These two fields are local routing metadata populated from the source
		// database. Import must assign new registration and parent identities.
		require.NotEmpty(t, original.RegistrationID)
		require.Empty(t, token.siwc.RegistrationID)
		require.Zero(t, token.siwc.RegistrationAccountID)
		original.RegistrationID, original.RegistrationAccountID = "", 0
		require.Equal(t, original, token.siwc, "every portable authorization field must survive export/import")
	}
	after, err := source.db.GetSIWCRecord(ctx, record.ID)
	require.NoError(t, err)
	require.Equal(t, record.Revision, after.Revision)
	require.Equal(t, record.Credentials, after.Credentials, "export must never rotate the grant")
	// Mixed uploads: the ZIP and another JSON join the same email parent.
	destination := newSIWCImportHandler(t)
	inputs := []archiveTestDocument{{"accounts.zip", exported.Body.Bytes()}, {"extra.json", archiveTestJSON(t, siwcImportFields(t, "oaiapp_archive_extra", "HYBRID@example.test"))}}
	imported := invokeArchiveImport(t, destination, inputs...)
	require.Equal(t, 200, imported.Code, imported.Body.String())
	complete := lastImportEvent(t, imported.Body.String())
	require.Zero(t, complete.Failed, complete.Warning)
	require.Equal(t, 5, complete.Total)
	parents, err := destination.db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, parents, 2)
	oneImported, err := destination.db.GetSIWCRecordByClientID(ctx, "oaiapp_archive_one")
	require.NoError(t, err)
	parentID, err := destination.db.SIWCAccountID(ctx, oneImported.ID)
	require.NoError(t, err)
	parent, err := destination.db.GetAccountByID(ctx, parentID)
	require.NoError(t, err)
	require.Equal(t, "native-at", parent.GetCredential("access_token"))
	require.Equal(t, "native-rt", parent.GetCredential("refresh_token"))
	require.Equal(t, "native-id", parent.GetCredential("id_token"))
	agents, err := destination.db.ListSIWCAgents(ctx, parentID)
	require.NoError(t, err)
	require.Len(t, agents, 3)
	for _, agent := range agents {
		if agent.Record.ClientID == "oaiapp_archive_one" {
			require.False(t, agent.Settings.Enabled)
			require.Equal(t, "disabled child", agent.Settings.Label)
			rawSettings, marshalErr := json.Marshal(agent.Settings)
			require.NoError(t, marshalErr)
			require.NotContains(t, string(rawSettings), "concurrency")
			require.Equal(t, []string{"gpt-6-*"}, agent.Settings.Models)
		}
	}
	// A later backup import cannot undo local child settings or duplicate parents.
	require.NoError(t, destination.db.PatchSIWCAgent(ctx, parentID, oneImported.ID, map[string]any{"label": "local override", "enabled": true}))
	again := invokeArchiveImport(t, destination, inputs...)
	require.Equal(t, 200, again.Code, again.Body.String())
	require.Zero(t, lastImportEvent(t, again.Body.String()).Failed)
	parents, err = destination.db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, parents, 2)
	agents, err = destination.db.ListSIWCAgents(ctx, parentID)
	require.NoError(t, err)
	require.Len(t, agents, 3)
	for _, agent := range agents {
		if agent.Record.ID == oneImported.ID {
			require.True(t, agent.Settings.Enabled)
			require.Equal(t, "local override", agent.Settings.Label)
		}
	}
}

func TestAccountArchiveSelectedAgentsAndSelectionValidation(t *testing.T) {
	h := newSIWCImportHandler(t)
	imported := importSIWCFiles(t, h, "json", nil, siwcImportFields(t, "oaiapp_selected_1", "select@example.test"), siwcImportFields(t, "oaiapp_selected_2", "select@example.test"), map[string]any{"email": "select@example.test", "access_token": "native-not-selected"})
	require.Zero(t, imported.Failed)
	record, err := h.db.GetSIWCRecordByClientID(t.Context(), "oaiapp_selected_2")
	require.NoError(t, err)
	parentID, err := h.db.SIWCAccountID(t.Context(), record.ID)
	require.NoError(t, err)
	query := fmt.Sprintf("format=zip&ids=%d&agent_ids=%s", parentID, url.QueryEscape(record.ID))
	w := invokeArchiveExport(t, h, query)
	require.Equal(t, 200, w.Code, w.Body.String())
	tokens, err := parseAccountCredentialArchive(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	require.NoError(t, err)
	require.Len(t, tokens, 1)
	require.Equal(t, "oaiapp_selected_2", tokens[0].siwc.ClientID)
	for _, query := range []string{"format=zip&ids=invalid", "format=zip&ids=-1", "format=zip&agent_ids=" + record.ID, fmt.Sprintf("format=zip&ids=%d&agent_ids=missing", parentID), "format=bad"} {
		w := invokeArchiveExport(t, h, query)
		require.Equal(t, 400, w.Code, query+": "+w.Body.String())
		require.NotContains(t, w.Body.String(), "rt-oaiapp")
	}
}

func TestAccountArchiveRejectsUnsafeOrDamagedInputsBeforeImport(t *testing.T) {
	valid := archiveTestJSON(t, siwcImportFields(t, "oaiapp_zip_valid", "valid@example.test"))
	for _, bad := range []archiveTestDocument{{"../escape.json", valid}, {"C:/escape.json", valid}, {"x\\escape.json", valid}, {"nested.zip", valid}, {"invalid.json", []byte(`{"access_token":`)}} {
		t.Run(bad.name, func(t *testing.T) {
			h := newSIWCImportHandler(t)
			data := archiveTestZIP(t, archiveTestDocument{"valid.json", valid}, bad)
			w := invokeArchiveImport(t, h, archiveTestDocument{"input.zip", data})
			require.Equal(t, 400, w.Code, w.Body.String())
			rows, err := h.db.ListActive(t.Context())
			require.NoError(t, err)
			require.Empty(t, rows)
			require.NotContains(t, w.Body.String(), "rt-oaiapp")
		})
	}
	duplicate := archiveTestZIP(t, archiveTestDocument{"A/auth.json", valid}, archiveTestDocument{"a/AUTH.JSON", valid})
	_, err := parseAccountCredentialArchive(bytes.NewReader(duplicate), int64(len(duplicate)))
	require.ErrorContains(t, err, "重名")
	var symlink bytes.Buffer
	w := zip.NewWriter(&symlink)
	header := &zip.FileHeader{Name: "auth.json", Method: zip.Store}
	header.SetMode(os.ModeSymlink | 0600)
	member, err := w.CreateHeader(header)
	require.NoError(t, err)
	_, err = member.Write(valid)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	_, err = parseAccountCredentialArchive(bytes.NewReader(symlink.Bytes()), int64(symlink.Len()))
	require.Error(t, err)
	_, err = parseAccountCredentialArchive(bytes.NewReader(duplicate[:len(duplicate)-8]), int64(len(duplicate)-8))
	require.Error(t, err)
}

func TestAccountArchiveSharedReadBudgetAndSafeDirectories(t *testing.T) {
	data := archiveTestZIP(t, archiveTestDocument{"auth.json", []byte(`{"access_token":"test"}`)})
	_, err := parseAccountCredentialArchive(bytes.NewReader(data), int64(len(data)), &accountImportFileBudget{remaining: 4, files: 10})
	require.ErrorContains(t, err, "200MB")
	budget := &accountImportFileBudget{remaining: 2000, files: 1}
	_, err = parseAccountCredentialArchive(bytes.NewReader(data), int64(len(data)), budget)
	require.NoError(t, err)
	_, err = parseAccountCredentialArchive(bytes.NewReader(data), int64(len(data)), budget)
	require.Error(t, err)
	for _, email := range []string{"../../outside", "CON", "a\\b@example.test", "", "company@example.test"} {
		name := accountArchiveDirectory(&database.AccountRow{ID: 42, Credentials: map[string]any{"email": email}})
		require.NotEmpty(t, name)
		require.NotContains(t, name, "/")
		require.NotContains(t, name, "\\")
		if email == "company@example.test" {
			require.Equal(t, email, name)
		}
	}
}

func TestAccountArchiveExportRequiresAdmin(t *testing.T) {
	f := newSIWCAdminFixture(t)
	routes := f.r.Group("/api/admin")
	routes.Use(f.h.adminAuthMiddleware())
	routes.GET("/accounts/export", f.h.ExportAccounts)
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/admin/accounts/export?format=zip&filter=all", nil))
	require.NotEqual(t, http.StatusOK, w.Code)
	require.False(t, strings.Contains(w.Header().Get("Content-Type"), "zip"))
}
