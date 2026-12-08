package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSIWCAgentBatchDeleteReportsPartialResults(t *testing.T) {
	h, router, parentID := siwcAccountRowsFixture(t)
	router.POST("/siwc/accounts/:account_id/agents/delete", h.BatchDeleteSIWCAgents)
	path := fmt.Sprintf("/siwc/accounts/%d/agents/delete", parentID)
	a := h.store.FindByID(parentID)
	lease, err := h.store.AcquireSIWCAgent(auth.WithSIWCRegistration(context.Background(), "row-agent-0"), a, "", "", "", "model")
	require.NoError(t, err)
	defer lease.Close()
	w := agentRowsRequest(router, "POST", path, `{"ids":["row-agent-0","row-agent-1","row-agent-1","foreign"]}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	var result struct {
		Deleted int `json:"deleted"`
		Failed  int `json:"failed"`
		Results []struct {
			ID      string `json:"id"`
			Success bool   `json:"success"`
			Error   string `json:"error"`
		} `json:"results"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Equal(t, 1, result.Deleted)
	require.Equal(t, 2, result.Failed)
	require.Len(t, result.Results, 3, "duplicate IDs must only be processed once")
	require.Contains(t, result.Results[0].Error, "仍有请求占用")
	require.True(t, result.Results[1].Success)
	require.Contains(t, result.Results[2].Error, "不属于当前账号")
	require.NotContains(t, w.Body.String(), "at-row-agent")
	w = agentRowsRequest(router, "GET", fmt.Sprintf("/siwc/accounts/%d/agents", parentID), "")
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), `"id":"row-agent-0"`)
	require.NotContains(t, w.Body.String(), `"id":"row-agent-1"`)
	lease.Close()
	w = agentRowsRequest(router, "POST", path, `{"ids":["row-agent-0"]}`)
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), `"deleted":1`)
	w = agentRowsRequest(router, "GET", fmt.Sprintf("/siwc/accounts/%d/agents", parentID), "")
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), `"agents":[]`)
	require.Contains(t, w.Body.String(), `"siwc_enabled":false`)
}

func TestSIWCAgentBatchDeleteRejectsInvalidInput(t *testing.T) {
	h, router, parentID := siwcAccountRowsFixture(t)
	router.POST("/siwc/accounts/:account_id/agents/delete", h.BatchDeleteSIWCAgents)
	path := fmt.Sprintf("/siwc/accounts/%d/agents/delete", parentID)
	for _, body := range []string{`{}`, `{"ids":[]}`, `{"ids":[""]}`, `{"ids":[" row-agent-0"]}`, `{"ids":"row-agent-0"}`} {
		w := agentRowsRequest(router, "POST", path, body)
		require.Equal(t, 400, w.Code, w.Body.String())
	}
	w := agentRowsRequest(router, "POST", "/siwc/accounts/0/agents/delete", `{"ids":["row-agent-0"]}`)
	require.Equal(t, 400, w.Code)
	rows, err := h.db.ListSIWCAgents(context.Background(), parentID)
	require.NoError(t, err)
	require.Len(t, rows, 2)
}
