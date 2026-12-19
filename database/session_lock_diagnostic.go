package database

// Contains categories only: never SQL text, session identifiers or credentials.
type SessionLockCheckDiagnostic struct {
	Kind   string `json:"kind"`
	Stage  string `json:"stage"`
	Result string `json:"result"`
	Cause  string `json:"cause"`
}
