package admin

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestOpsErrorsGroupedSelectionAndCompressedDiagnostics(t *testing.T) {
	db := newTestAdminDB(t)
	for i := range 4 {
		message := "subscription_sharing_unsupported_capability · unsupported item"
		if i == 3 {
			message = "different error"
		}
		require.NoError(t, db.InsertUsageLog(t.Context(), &database.UsageLogInput{StatusCode: 400, Endpoint: "/v1/responses", InboundEndpoint: "/v1/responses", Model: "gpt-6.1-sol", ErrorMessage: message,
			RequestID: fmt.Sprintf("request-%d", i), UpstreamErrorKind: "client", ViaWebsocket: true,
			RequestDiagnostics: `{"counter":9007199254740993,"incoming":{"headers":{"Authorization":"Bearer secret-auth"}},"upstream":{"error_detail":{"param":"input[7].type"},"send_phase":"after_payload"},"request_body":"private-prompt"}`,
		}))
	}
	db.FlushUsageLogs()
	handler := &Handler{db: db}
	params := url.Values{"start": {time.Now().Add(-time.Hour).Format(time.RFC3339)}, "end": {time.Now().Add(time.Hour).Format(time.RFC3339)}, "grouped": {"true"}, "page_size": {"1"}}
	request := func(path string, action func(*gin.Context)) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(response)
		ctx.Request = httptest.NewRequest(http.MethodGet, path+"?"+params.Encode(), nil)
		action(ctx)
		return response
	}
	var page database.OpsErrorPage
	require.Eventually(t, func() bool {
		response := request("/ops/errors", handler.GetOpsErrorLogs)
		return response.Code == 200 && json.Unmarshal(response.Body.Bytes(), &page) == nil && page.TotalRecords == 4
	}, 5*time.Second, 20*time.Millisecond)
	require.EqualValues(t, 2, page.Total)
	params.Set("page", "2")
	response := request("/ops/errors", handler.GetOpsErrorLogs)
	require.Equal(t, 200, response.Code, response.Body.String())
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &page))
	require.Len(t, page.Logs, 1)
	require.EqualValues(t, 3, page.Logs[0].Group.Count)
	params.Set("group_ids", fmt.Sprint(page.Logs[0].ID))
	params.Set("dedupe", "false")
	temp := t.TempDir()
	t.Setenv("TMP", temp)
	t.Setenv("TMPDIR", temp)
	for _, dedupe := range []string{"false", "true"} {
		params.Set("dedupe", dedupe)
		response = request("/ops/errors/export", handler.ExportOpsErrorLogs)
		require.Equal(t, 200, response.Code, response.Body.String())
		require.Equal(t, "application/gzip", response.Header().Get("Content-Type"))
		require.Empty(t, response.Header().Get("Content-Encoding"))
		require.Contains(t, response.Header().Get("Content-Disposition"), ".json.gz")
		reader, err := gzip.NewReader(bytes.NewReader(response.Body.Bytes()))
		require.NoError(t, err)
		payload, err := io.ReadAll(reader)
		require.NoError(t, err)
		require.NoError(t, reader.Close())
		var result struct {
			Logs     []json.RawMessage     `json:"logs"`
			Errors   []opsErrorExportEntry `json:"errors"`
			Complete bool                  `json:"complete"`
			Exported int                   `json:"exported_records"`
			Total    int                   `json:"total_matched"`
		}
		require.NoError(t, json.Unmarshal(payload, &result))
		require.True(t, result.Complete)
		require.Equal(t, 3, result.Total)
		want := 3
		if dedupe == "true" {
			want = 1
		}
		require.Len(t, result.Logs, want)
		require.Equal(t, want, result.Exported)
		require.Len(t, result.Errors, 1)
		require.Equal(t, 3, result.Errors[0].Occurrences)
		for _, expected := range []string{"9007199254740993", "input[7].type", "after_payload", "request-"} {
			require.Contains(t, string(payload), expected)
		}
		for _, secret := range []string{"secret-auth", "private-prompt"} {
			require.NotContains(t, string(payload), secret)
		}
		files, err := os.ReadDir(temp)
		require.NoError(t, err)
		require.Empty(t, files)
	}
}

func TestOpsErrorsSelectionValidationAndBoundedDownload(t *testing.T) {
	handler := &Handler{}
	for _, query := range []string{"ids=", "group_ids=-1", "ids=1&group_ids=2", "grouped=invalid", "ids=" + strings.Repeat("1,", 500) + "1", "start=2026-01-01T00:00:00Z&end=2026-10-01T00:00:00Z"} {
		response := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(response)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/ops/errors?"+query, nil)
		handler.GetOpsErrorLogs(ctx)
		require.Equal(t, 400, response.Code, query)
	}
	var output bytes.Buffer
	writer := &opsErrorExportWriter{writer: &output, remaining: 3}
	_, err := writer.Write([]byte("123"))
	require.NoError(t, err)
	_, err = writer.Write([]byte("4"))
	require.ErrorIs(t, err, errOpsErrorExportLimit)
	require.Equal(t, "123", output.String())
	db := newTestAdminDB(t)
	handler.db = db
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = handler.writeOpsErrorExport(ctx, io.Discard, database.UsageLogFilter{Start: time.Now().Add(-time.Hour), End: time.Now()}, false, nil, nil)
	require.Error(t, err)
}
