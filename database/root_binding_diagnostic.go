package database

// Admin-only bounded evidence distinguishes an earlier child-affinity hit
// from the exact root binding used by admission. No raw session ID is stored.
type RootBindingWaitDiagnostic struct {
	RootScopeHash     string `json:"root_scope_hash"`
	ObservedScopeHash string `json:"observed_scope_hash,omitempty"`
	ObservedAccountID int64  `json:"observed_account_id,omitempty"`
	ObservedLookup    string `json:"observed_lookup,omitempty"`
	Persistent        string `json:"persistent"`
	LocalBinding      string `json:"local_binding,omitempty"`
	LocalAccountID    int64  `json:"local_account_id,omitempty"`
	Result            string `json:"result"`
	Relaxed           bool   `json:"relaxed"`
}

func normalizeRootBindingWaitDiagnostic(value *RootBindingWaitDiagnostic) *RootBindingWaitDiagnostic {
	if value == nil {
		return nil
	}
	next := *value
	next.RootScopeHash = serviceErrorString(next.RootScopeHash, 64)
	next.ObservedScopeHash = serviceErrorString(next.ObservedScopeHash, 64)
	for _, field := range []*string{&next.ObservedLookup, &next.Persistent, &next.LocalBinding, &next.Result} {
		*field = serviceErrorString(*field, 48)
	}
	return &next
}
