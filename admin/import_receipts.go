package admin

import (
	"context"
	"sort"
)

// Resolve skipped Agent Identity duplicates using the same runtime identity as
// the importer. Multiple configured owners are ambiguous; never choose by email.
func (h *Handler) existingAgentReceiptIDs(ctx context.Context) map[string]int64 {
	owners := map[string]int64{}
	if h.db == nil {
		return owners
	}
	rows, err := h.db.ListActive(ctx)
	if err != nil {
		return owners
	}
	for _, row := range rows {
		if !isAgentIdentityCredentialRow(row) {
			continue
		}
		key := agentIdentityRuntimeKey(row.GetCredential("agent_runtime_id"))
		if _, exists := owners[key]; exists {
			owners[key] = 0
		} else {
			owners[key] = row.ID
		}
	}
	return owners
}

// IDs refer only to accounts resolved by this import; no email-based matching.
func uniqueImportReceiptIDs(ids []int64) []int64 {
	result := make([]int64, 0, len(ids))
	seen := make(map[int64]bool, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			result = append(result, id)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}
