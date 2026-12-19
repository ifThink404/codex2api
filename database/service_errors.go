package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	serviceErrorQueueCapacity = 512
	serviceErrorBatchSize     = 64
	serviceErrorRetention     = 7 * 24 * time.Hour
	serviceErrorMaxRows       = 100000
)

type SessionContextBlocker struct {
	Kind     string `json:"kind"`
	Path     string `json:"path"`
	ItemType string `json:"item_type,omitempty"`
}

type BackgroundWindowWaitDiagnostic struct {
	Result             string                       `json:"result"`
	AccountID          int64                        `json:"account_id"`
	Generation         uint64                       `json:"generation"`
	DurationMs         int64                        `json:"duration_ms"`
	WaitingFor         string                       `json:"waiting_for,omitempty"`
	Reason             string                       `json:"reason,omitempty"`
	BudgetRemainingMs  int64                        `json:"budget_remaining_ms"`
	DeadlineAt         time.Time                    `json:"deadline_at,omitzero"`
	RootScopeHash      string                       `json:"root_scope_hash,omitempty"`
	GrantState         string                       `json:"grant_state,omitempty"`
	OwnerLastSeen      time.Time                    `json:"owner_last_seen,omitzero"`
	OwnerLastCompleted time.Time                    `json:"owner_last_completed,omitzero"`
	InitialWindow      *RootAccountWindowDiagnostic `json:"initial_window,omitempty"`
	FinalWindow        *RootAccountWindowDiagnostic `json:"final_window,omitempty"`
}

// A local read-only snapshot, not an admission decision or cache availability claim.
type RootAccountWindowDiagnostic struct {
	ObservedAt           time.Time `json:"observed_at"`
	Scope                string    `json:"scope"`
	AccountPresent       bool      `json:"account_present"`
	CapacityEnabled      bool      `json:"capacity_enabled"`
	SlotState            string    `json:"slot_state"`
	SlotReserved         bool      `json:"slot_reserved"`
	UpgradePending       bool      `json:"upgrade_pending"`
	LastSeen             time.Time `json:"last_seen,omitzero"`
	ExpiresAt            time.Time `json:"expires_at,omitzero"`
	IdleTTLSeconds       int64     `json:"idle_ttl_seconds"`
	TotalLimit           int64     `json:"total_limit"`
	TotalUsed            int       `json:"total_used"`
	LiveBindingState     string    `json:"live_binding_state"`
	LiveBindingAccountID int64     `json:"live_binding_account_id,omitempty"`
}

type PromptSafetyDiagnostic struct {
	Reason       string     `json:"reason"`
	UpstreamCode string     `json:"upstream_code"`
	LockResult   string     `json:"lock_result"`
	Locked       bool       `json:"conversation_locked"`
	Retry        string     `json:"retry"`
	Strike       bool       `json:"strike_eligible"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
}

type SessionAccountFailoverDiagnostic struct {
	OwnerLookup                    string                     `json:"owner_lookup,omitempty"`
	Continuity                     *SessionFailoverContinuity `json:"continuity,omitempty"`
	EnabledBy                      string                     `json:"enabled_by,omitempty"`
	PreviousUpstreamMode           string                     `json:"previous_upstream_mode,omitempty"`
	UpstreamMode                   string                     `json:"upstream_mode,omitempty"`
	OriginalAccountBPSAttempted    bool                       `json:"original_account_bps_attempted,omitempty"`
	OriginalAccountNativeAttempted bool                       `json:"original_account_native_attempted,omitempty"`
	Result                         string                     `json:"result"`
	Reason                         string                     `json:"reason,omitempty"`
	TriggerReason                  string                     `json:"trigger_reason,omitempty"`
	BlockReason                    string                     `json:"block_reason,omitempty"`
	Phase                          string                     `json:"phase,omitempty"`
	PreviousAccountID              int64                      `json:"previous_account_id,omitempty"`
	AccountID                      int64                      `json:"account_id,omitempty"`
	Generation                     uint64                     `json:"generation"`
	ContextBlockers                []SessionContextBlocker    `json:"context_blockers,omitempty"`
	ContextCleanup                 *SessionContextCleanup     `json:"context_cleanup,omitempty"`
	Selection                      *SessionFailoverSelection  `json:"selection,omitempty"`
}

// Bounded state labels only. Do not include raw session IDs, tokens or context.
type SessionFailoverContinuity struct {
	Mode                string `json:"mode"`
	Result              string `json:"result"`
	WouldBlock          bool   `json:"would_block"`
	WindowState         string `json:"window_state"`
	WindowKnown         bool   `json:"window_known"`
	OwnerSource         string `json:"owner_source"`
	PersistentAccountID int64  `json:"persistent_account_id"`
	OwnerRecovery       string `json:"owner_recovery,omitempty"`
	DeferredWindow      bool   `json:"deferred_window,omitempty"`
}

type SessionFailoverSelection struct {
	RequiredGroupIDs    []int64                    `json:"required_group_ids"`
	RequiredTags        []string                   `json:"required_tags,omitempty"` // Historical diagnostics only; tags no longer constrain failover.
	MatchMode           string                     `json:"match_mode"`
	Attempts            int                        `json:"attempts"`
	RejectionCounts     map[string]int             `json:"rejection_counts"`
	Candidates          []SessionFailoverCandidate `json:"candidates,omitempty"`
	OmittedObservations int                        `json:"omitted_observations,omitempty"`
	Truncated           bool                       `json:"truncated,omitempty"`
	SchedulerIncomplete bool                       `json:"scheduler_incomplete,omitempty"`
}

// Identity failures contain only bounded internal enums and status codes.
// Never include upstream identifiers, credentials or storage error messages.
type SessionFailoverIdentityFailure struct {
	Stage      string `json:"stage"`
	Status     string `json:"status"`
	Code       string `json:"code"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

type SessionFailoverCandidate struct {
	IdentityFailure *SessionFailoverIdentityFailure `json:"identity_failure,omitempty"`
	AccountID       int64                           `json:"account_id"`
	Reason          string                          `json:"reason"`
	GroupIDs        []int64                         `json:"group_ids"`
	Tags            []string                        `json:"tags"`
}

type SessionContextCleanup struct {
	Mode             string                          `json:"mode"`
	Phase            string                          `json:"phase"`
	Removed          map[string]int                  `json:"removed"`
	Items            []SessionContextRemoval         `json:"items,omitempty"`
	OmittedItems     int                             `json:"omitted_items,omitempty"`
	Pass             int                             `json:"pass,omitempty"`
	DetailsPass      int                             `json:"details_pass,omitempty"`
	ToolsBefore      *SessionToolSummary             `json:"tools_before,omitempty"`
	ToolsAfter       *SessionToolSummary             `json:"tools_after,omitempty"`
	ToolPreservation string                          `json:"tool_preservation,omitempty"`
	ToolPairing      *SessionToolPairingDiagnostic   `json:"tool_pairing,omitempty"`
	EncryptedContext *SessionEncryptedContextCleanup `json:"encrypted_context,omitempty"`
}

// Metadata only; never retain plaintext, ciphertext, call IDs or item IDs.
type SessionEncryptedContextCleanup struct {
	RestoredParts int                     `json:"restored_parts"`
	OmittedParts  int                     `json:"omitted_parts"`
	BlockedParts  int                     `json:"blocked_parts"`
	Items         []SessionContextRemoval `json:"items,omitempty"`
	OmittedItems  int                     `json:"omitted_items,omitempty"`
}

type SessionContextRemoval struct {
	Kind     string `json:"kind"`
	Path     string `json:"path,omitempty"`
	ItemType string `json:"item_type,omitempty"`
}

// Counts and digests only: never persist tool definitions, names or arguments.
type SessionToolSummary struct {
	TopLevel          int    `json:"top_level"`
	AdditionalItems   int    `json:"additional_items"`
	SearchOutputItems int    `json:"search_output_items"`
	Namespaces        int    `json:"namespaces"`
	Functions         int    `json:"functions"`
	Custom            int    `json:"custom"`
	Other             int    `json:"other"`
	Digest            string `json:"digest"`
	Choice            string `json:"choice"`
}

type ServiceErrorEvent struct {
	DiagnosticVersion      int                               `json:"diagnostic_version,omitempty"`
	DiagnosticCause        string                            `json:"diagnostic_cause,omitempty"`
	SearchInput            *SearchInputDiagnostic            `json:"search_input,omitempty"`
	Group                  *ServiceErrorGroup                `json:"group,omitempty"`
	ResponseMapping        []ResponseMappingFailure          `json:"response_mapping,omitempty"`
	ResponseIdentity       []ResponseIdentityEvent           `json:"response_identity,omitempty"`
	TurnState              *TurnStateDiagnostic              `json:"turn_state,omitempty"`
	ID                     string                            `json:"id"`
	CreatedAt              time.Time                         `json:"created_at"`
	RequestID              string                            `json:"request_id"`
	NewAPIRequestID        string                            `json:"newapi_request_id,omitempty"`
	NewAPIIdentityVerified bool                              `json:"newapi_identity_verified"`
	NewAPIUserID           string                            `json:"newapi_user_id,omitempty"`
	NewAPIUserName         string                            `json:"newapi_user_name,omitempty"`
	StatusCode             int                               `json:"status_code"`
	HTTPStatus             int                               `json:"http_status,omitempty"`
	StatusSource           string                            `json:"status_source,omitempty"`
	AttemptIndex           int                               `json:"attempt_index,omitempty"`
	Code                   string                            `json:"code"`
	ErrorType              string                            `json:"error_type"`
	Message                string                            `json:"message"`
	Stage                  string                            `json:"stage"`
	Method                 string                            `json:"method"`
	Endpoint               string                            `json:"endpoint"`
	Transport              string                            `json:"transport"`
	Model                  string                            `json:"model,omitempty"`
	DurationMs             int64                             `json:"duration_ms"`
	APIKeyID               int64                             `json:"api_key_id,omitempty"`
	APIKeyName             string                            `json:"api_key_name,omitempty"`
	RequestType            string                            `json:"request_type"`
	ThreadSource           string                            `json:"thread_source,omitempty"`
	RequestKind            string                            `json:"request_kind,omitempty"`
	SubagentKind           string                            `json:"subagent_kind,omitempty"`
	ThreadID               string                            `json:"thread_id,omitempty"`
	SessionIDPrefix        string                            `json:"session_id_prefix,omitempty"`
	WindowID               string                            `json:"window_id,omitempty"`
	RootFingerprint        string                            `json:"root_fingerprint,omitempty"`
	ScopeHash              string                            `json:"scope_hash,omitempty"`
	RootAccountLookup      string                            `json:"root_account_lookup,omitempty"`
	RootAccountWait        string                            `json:"root_account_wait,omitempty"`
	RootAccountWaitMs      int64                             `json:"root_account_wait_ms,omitempty"`
	AccountRouting         string                            `json:"account_routing,omitempty"`
	ThreadSourceStatus     string                            `json:"thread_source_status,omitempty"`
	BackgroundWindowWait   *BackgroundWindowWaitDiagnostic   `json:"background_window_wait,omitempty"`
	RootBindingWait        *RootBindingWaitDiagnostic        `json:"root_binding_wait,omitempty"`
	CandidateRejections    []string                          `json:"candidate_rejections,omitempty"`
	RootAccountID          int64                             `json:"root_account_id,omitempty"`
	DispatchSelection      json.RawMessage                   `json:"dispatch_selection,omitempty"`
	ToolProtocol           json.RawMessage                   `json:"tool_protocol,omitempty"`
	ClientInfo             map[string]string                 `json:"client_info,omitempty"`
	UpstreamInfo           json.RawMessage                   `json:"upstream,omitempty"`
	AccountFailover        *SessionAccountFailoverDiagnostic `json:"account_failover,omitempty"`
	RelaxedAccountFallback json.RawMessage                   `json:"relaxed_account_fallback,omitempty"`
	CompactionRecovery     json.RawMessage                   `json:"compaction_recovery,omitempty"`
	PromptSafety           *PromptSafetyDiagnostic           `json:"prompt_safety,omitempty"`
	SessionLockChecks      []SessionLockCheckDiagnostic      `json:"session_lock_checks,omitempty"`
	WindowControl          *WindowControlDiagnostic          `json:"window_control,omitempty"`
}

type ServiceErrorFilter struct {
	ExcludedStatusCodes []int
	Grouped             bool
	GroupKey            string
	Start               time.Time
	End                 time.Time
	Status              string
	Stage               string
	RequestID           string
	Cursor              string
	Limit               int
}

type ServiceErrorSummary struct {
	Groups          int64 `json:"groups"`
	GroupingPending int64 `json:"grouping_pending,omitempty"`
	Total           int64 `json:"total"`
	Status429       int64 `json:"status_429"`
	Status4xx       int64 `json:"status_4xx"`
	Status5xx       int64 `json:"status_5xx"`
}

type ServiceErrorCollectorStats struct {
	Pending       int64  `json:"pending"`
	Written       uint64 `json:"written"`
	Dropped       uint64 `json:"dropped"`
	WriteFailures uint64 `json:"write_failures"`
	Capacity      int    `json:"capacity"`
	RetentionDays int    `json:"retention_days"`
	MaxRows       int    `json:"max_rows"`
}

type ServiceErrorPage struct {
	Grouped    bool                       `json:"grouped"`
	Items      []ServiceErrorEvent        `json:"items"`
	NextCursor string                     `json:"next_cursor,omitempty"`
	Summary    ServiceErrorSummary        `json:"summary"`
	Collector  ServiceErrorCollectorStats `json:"collector"`
}

type serviceErrorJob struct {
	event   ServiceErrorEvent
	payload string
}

type serviceErrorQueue struct {
	db       *DB
	jobs     chan serviceErrorJob
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	mu       sync.RWMutex
	closed   bool
	pending  atomic.Int64
	written  atomic.Uint64
	dropped  atomic.Uint64
	failed   atomic.Uint64
	lastWarn atomic.Int64
}

func (db *DB) ensureServiceErrorSchema(ctx context.Context) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS service_error_clear_state (id INTEGER PRIMARY KEY, cleared_before BIGINT NOT NULL)`,
		`INSERT INTO service_error_clear_state (id, cleared_before) VALUES (1, 0) ON CONFLICT (id) DO NOTHING`,
		`CREATE TABLE IF NOT EXISTS service_error_events (
			id TEXT PRIMARY KEY, created_at BIGINT NOT NULL, status_code INTEGER NOT NULL,
			stage TEXT NOT NULL, request_id TEXT NOT NULL, newapi_request_id TEXT NOT NULL,
			payload TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_service_errors_time ON service_error_events (created_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_service_errors_status_time ON service_error_events (status_code, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_service_errors_stage_time ON service_error_events (stage, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_service_errors_request ON service_error_events (request_id)`,
		`CREATE INDEX IF NOT EXISTS idx_service_errors_newapi_request ON service_error_events (newapi_request_id)`,
	}
	for _, statement := range statements {
		if _, err := db.conn.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return db.ensureServiceErrorGroupingSchema(ctx)
}

func newServiceErrorQueue(db *DB) *serviceErrorQueue {
	ctx, cancel := context.WithCancel(context.Background())
	return &serviceErrorQueue{db: db, jobs: make(chan serviceErrorJob, serviceErrorQueueCapacity), ctx: ctx, cancel: cancel, done: make(chan struct{})}
}

func serviceErrorString(value string, limit int) string {
	value = strings.TrimSpace(strings.ToValidUTF8(value, ""))
	if len(value) > limit {
		value = value[:limit]
		for !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return strings.Clone(value)
}

func normalizeServiceError(event ServiceErrorEvent) ServiceErrorEvent {
	// Group metadata is computed for a query window, never persisted as an event.
	event.Group = nil
	for _, field := range []*string{
		&event.ID, &event.RequestID, &event.NewAPIRequestID, &event.Code, &event.ErrorType,
		&event.Stage, &event.Method, &event.Transport, &event.Model, &event.APIKeyName,
		&event.RequestType, &event.ThreadSource, &event.RequestKind, &event.SubagentKind,
		&event.ThreadID, &event.SessionIDPrefix, &event.WindowID, &event.RootFingerprint, &event.ScopeHash,
		&event.RootAccountLookup, &event.RootAccountWait, &event.NewAPIUserID, &event.NewAPIUserName,
		&event.AccountRouting, &event.ThreadSourceStatus,
		&event.StatusSource,
	} {
		*field = serviceErrorString(*field, 160)
	}
	if !event.NewAPIIdentityVerified {
		event.NewAPIUserID, event.NewAPIUserName = "", ""
	}
	normalizeServiceErrorContext(&event)
	event.Message = serviceErrorString(event.Message, 2048)
	event.WindowControl = cloneWindowControlDiagnostic(event.WindowControl)
	event.Endpoint = serviceErrorString(event.Endpoint, 256)
	if event.BackgroundWindowWait != nil {
		wait := *event.BackgroundWindowWait
		wait.Result = serviceErrorString(wait.Result, 64)
		if wait.InitialWindow != nil {
			value := *wait.InitialWindow
			wait.InitialWindow = &value
		}
		if wait.FinalWindow != nil {
			value := *wait.FinalWindow
			wait.FinalWindow = &value
		}
		event.BackgroundWindowWait = &wait
	}
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	event.CreatedAt = event.CreatedAt.UTC().Truncate(time.Millisecond)
	rejections := make([]string, 0, min(len(event.CandidateRejections), 16))
	for index, reason := range event.CandidateRejections {
		if index == 16 {
			break
		}
		rejections = append(rejections, serviceErrorString(reason, 80))
	}
	event.CandidateRejections = rejections
	for _, raw := range []*json.RawMessage{&event.DispatchSelection, &event.ToolProtocol} {
		if len(*raw) > 16384 || !json.Valid(*raw) {
			*raw = nil
		} else {
			*raw = append(json.RawMessage(nil), (*raw)...)
		}
	}
	event.RootBindingWait = normalizeRootBindingWaitDiagnostic(event.RootBindingWait)
	clientInfo := make(map[string]string)
	keys := make([]string, 0, min(len(event.ClientInfo), 24))
	for key := range event.ClientInfo {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	remaining := 4096
	for _, key := range keys {
		if len(clientInfo) == 24 {
			break
		}
		name, value := serviceErrorString(key, 160), serviceErrorString(event.ClientInfo[key], 512)
		if len(name)+len(value) > remaining {
			break
		}
		clientInfo[name] = value
		remaining -= len(name) + len(value)
	}
	event.ClientInfo = clientInfo
	event.SessionLockChecks = append([]SessionLockCheckDiagnostic(nil), event.SessionLockChecks[:min(len(event.SessionLockChecks), 8)]...)
	for i := range event.SessionLockChecks {
		diagnostic := &event.SessionLockChecks[i]
		for _, field := range []*string{&diagnostic.Kind, &diagnostic.Stage, &diagnostic.Result, &diagnostic.Cause} {
			*field = serviceErrorString(*field, 64)
		}
	}
	if event.PromptSafety != nil {
		diagnostic := *event.PromptSafety
		for _, field := range []*string{&diagnostic.Reason, &diagnostic.UpstreamCode, &diagnostic.LockResult, &diagnostic.Retry} {
			*field = serviceErrorString(*field, 160)
		}
		if diagnostic.ExpiresAt != nil {
			expires := *diagnostic.ExpiresAt
			diagnostic.ExpiresAt = &expires
		}
		event.PromptSafety = &diagnostic
	}
	if event.AccountFailover != nil {
		failover := *event.AccountFailover
		failover.Selection = normalizeSessionFailoverSelection(failover.Selection)
		if failover.Continuity != nil {
			continuity := *failover.Continuity
			for _, field := range []*string{&continuity.Mode, &continuity.Result, &continuity.WindowState, &continuity.OwnerSource, &continuity.OwnerRecovery} {
				*field = serviceErrorString(*field, 160)
			}
			failover.Continuity = &continuity
		}
		for _, field := range []*string{&failover.OwnerLookup, &failover.EnabledBy, &failover.Result, &failover.Reason, &failover.TriggerReason, &failover.BlockReason, &failover.Phase} {
			*field = serviceErrorString(*field, 160)
		}
		failover.ContextBlockers = append([]SessionContextBlocker(nil), failover.ContextBlockers[:min(len(failover.ContextBlockers), 8)]...)
		for index := range failover.ContextBlockers {
			blocker := &failover.ContextBlockers[index]
			blocker.Kind = serviceErrorString(blocker.Kind, 64)
			blocker.Path = serviceErrorString(blocker.Path, 256)
			blocker.ItemType = serviceErrorString(blocker.ItemType, 64)
		}
		if failover.ContextCleanup != nil {
			cleanup := *failover.ContextCleanup
			cleanup.Mode, cleanup.Phase = serviceErrorString(cleanup.Mode, 64), serviceErrorString(cleanup.Phase, 64)
			cleanup.ToolPairing = NormalizeSessionToolPairingDiagnostic(cleanup.ToolPairing)
			cleanup.Removed = make(map[string]int)
			for kind, count := range failover.ContextCleanup.Removed {
				if len(cleanup.Removed) >= 32 {
					break
				}
				if count > 0 {
					cleanup.Removed[serviceErrorString(kind, 64)] = count
				}
			}
			failover.ContextCleanup = &cleanup
		}
		event.AccountFailover = &failover
	}
	if len(event.RelaxedAccountFallback) > 8192 || !json.Valid(event.RelaxedAccountFallback) {
		event.RelaxedAccountFallback = nil
	} else {
		event.RelaxedAccountFallback = append(json.RawMessage(nil), event.RelaxedAccountFallback...)
	}
	if len(event.CompactionRecovery) > 1024 || !json.Valid(event.CompactionRecovery) {
		event.CompactionRecovery = nil
	} else {
		event.CompactionRecovery = append(json.RawMessage(nil), event.CompactionRecovery...)
	}
	if len(event.UpstreamInfo) > 8192 || !json.Valid(event.UpstreamInfo) {
		event.UpstreamInfo = nil
	} else {
		event.UpstreamInfo = append(json.RawMessage(nil), event.UpstreamInfo...)
	}
	return event
}

func (db *DB) EnqueueServiceError(event ServiceErrorEvent) bool {
	if db == nil || db.serviceErrors == nil || event.ID == "" || event.StatusCode < 400 || event.StatusCode > 599 {
		return false
	}
	queue := db.serviceErrors
	event = normalizeServiceError(event)
	payload, err := json.Marshal(event)
	if err != nil {
		return false
	}
	queue.mu.RLock()
	defer queue.mu.RUnlock()
	if queue.closed {
		queue.dropped.Add(1)
		return false
	}
	queue.pending.Add(1)
	select {
	case queue.jobs <- serviceErrorJob{event: event, payload: string(payload)}:
		return true
	default:
		queue.pending.Add(-1)
		queue.dropped.Add(1)
		queue.warn("queue_full")
		return false
	}
}

func (queue *serviceErrorQueue) warn(reason string) {
	now := time.Now().Unix()
	previous := queue.lastWarn.Load()
	if now-previous >= 60 && queue.lastWarn.CompareAndSwap(previous, now) {
		log.Printf("service_error_collector reason=%s dropped=%d write_failures=%d", reason, queue.dropped.Load(), queue.failed.Load())
	}
}

func (queue *serviceErrorQueue) run() {
	defer close(queue.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	batch := make([]serviceErrorJob, 0, serviceErrorBatchSize)
	lastCleanup := time.Time{}
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(queue.ctx, 2*time.Second)
		err := queue.db.insertServiceErrors(ctx, batch)
		cancel()
		if err != nil {
			queue.failed.Add(uint64(len(batch)))
			queue.warn("write_failed")
		} else {
			queue.written.Add(uint64(len(batch)))
		}
		queue.pending.Add(-int64(len(batch)))
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case job, open := <-queue.jobs:
			if !open {
				flush()
				return
			}
			batch = append(batch, job)
			if len(batch) == serviceErrorBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
			if time.Since(lastCleanup) >= time.Minute {
				ctx, cancel := context.WithTimeout(queue.ctx, 2*time.Second)
				if err := queue.db.pruneServiceErrors(ctx, time.Now(), serviceErrorMaxRows); err != nil {
					queue.warn("retention_failed")
				}
				cancel()
				lastCleanup = time.Now()
			}
		case <-queue.ctx.Done():
			lost := len(batch)
			for range queue.jobs {
				lost++
			}
			queue.dropped.Add(uint64(lost))
			queue.pending.Add(-int64(lost))
			return
		}
	}
}

func (queue *serviceErrorQueue) close() {
	queue.mu.Lock()
	if !queue.closed {
		queue.closed = true
		close(queue.jobs)
	}
	queue.mu.Unlock()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-queue.done:
	case <-timer.C:
		queue.cancel()
		<-queue.done
	}
	queue.cancel()
}

func (db *DB) insertServiceErrors(ctx context.Context, jobs []serviceErrorJob) error {
	return db.withWriteTx(ctx, func(tx *sql.Tx) error {
		var clearedBefore int64
		if err := tx.QueryRowContext(ctx, `SELECT cleared_before FROM service_error_clear_state WHERE id=1`).Scan(&clearedBefore); err != nil {
			return err
		}
		statement, err := tx.PrepareContext(ctx, `INSERT INTO service_error_events
			(id, created_at, status_code, stage, request_id, newapi_request_id, payload, group_key)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (id) DO NOTHING`)
		if err != nil {
			return err
		}
		defer statement.Close()
		for _, job := range jobs {
			event := job.event
			if event.CreatedAt.UnixMilli() <= clearedBefore {
				continue
			}
			if _, err := statement.ExecContext(ctx, event.ID, event.CreatedAt.UnixMilli(), event.StatusCode, event.Stage, event.RequestID, event.NewAPIRequestID, job.payload, serviceErrorGroupKey(event)); err != nil {
				return err
			}
		}
		return nil
	})
}

// ClearServiceErrors preserves a durable cutoff so late batches from this or
// another instance cannot make pre-clear errors reappear. No inference-path IO.
func (db *DB) ClearServiceErrors(ctx context.Context, before time.Time) (int64, error) {
	var deleted int64
	err := db.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE service_error_clear_state SET cleared_before=CASE WHEN cleared_before < $1 THEN $1 ELSE cleared_before END WHERE id=1`, before.UnixMilli()); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM service_error_events WHERE created_at <= (SELECT cleared_before FROM service_error_clear_state WHERE id=1)`)
		if err != nil {
			return err
		}
		deleted, err = result.RowsAffected()
		return err
	})
	return deleted, err
}

func (db *DB) pruneServiceErrors(ctx context.Context, now time.Time, maxRows int) error {
	return db.withSQLiteWriteLock(ctx, func() error {
		if _, err := db.conn.ExecContext(ctx, `DELETE FROM service_error_events WHERE created_at < $1`, now.Add(-serviceErrorRetention).UnixMilli()); err != nil {
			return err
		}
		_, err := db.conn.ExecContext(ctx, `DELETE FROM service_error_events WHERE id IN (
			SELECT id FROM service_error_events ORDER BY created_at DESC, id DESC LIMIT 2147483647 OFFSET $1
		)`, maxRows)
		return err
	})
}

func (db *DB) ServiceErrorCollectorStats() ServiceErrorCollectorStats {
	stats := ServiceErrorCollectorStats{Capacity: serviceErrorQueueCapacity, RetentionDays: 7, MaxRows: serviceErrorMaxRows}
	if db != nil && db.serviceErrors != nil {
		queue := db.serviceErrors
		stats.Pending, stats.Written = queue.pending.Load(), queue.written.Load()
		stats.Dropped, stats.WriteFailures = queue.dropped.Load(), queue.failed.Load()
	}
	return stats
}

type serviceErrorCursor struct {
	CreatedAt int64  `json:"time"`
	ID        string `json:"id"`
	Grouped   bool   `json:"grouped,omitempty"`
}

func ValidateServiceErrorCursor(value string) bool {
	_, err := decodeServiceErrorCursor(value)
	return err == nil
}

func decodeServiceErrorCursor(value string) (serviceErrorCursor, error) {
	var cursor serviceErrorCursor
	if value == "" {
		return cursor, nil
	}
	if len(value) > 512 {
		return cursor, fmt.Errorf("invalid cursor")
	}
	payload, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || json.Unmarshal(payload, &cursor) != nil || cursor.CreatedAt <= 0 || cursor.ID == "" || len(cursor.ID) > 160 {
		return cursor, fmt.Errorf("invalid cursor")
	}
	return cursor, nil
}

func (db *DB) ListServiceErrors(ctx context.Context, filter ServiceErrorFilter) (ServiceErrorPage, error) {
	page := ServiceErrorPage{Items: []ServiceErrorEvent{}, Collector: db.ServiceErrorCollectorStats(), Grouped: filter.Grouped}
	cursor, err := decodeServiceErrorCursor(filter.Cursor)
	if err != nil {
		return page, err
	}
	if filter.Cursor != "" && cursor.Grouped != filter.Grouped {
		return page, fmt.Errorf("cursor belongs to another view")
	}
	if !ValidateServiceErrorGroupKey(filter.GroupKey) || filter.Grouped && filter.GroupKey != "" {
		return page, fmt.Errorf("invalid group filter")
	}
	if filter.Start.IsZero() || !filter.End.After(filter.Start) || filter.End.Sub(filter.Start) > serviceErrorRetention {
		return page, fmt.Errorf("invalid time range")
	}
	conditions := []string{"created_at >= $1", "created_at <= $2", "created_at > (SELECT cleared_before FROM service_error_clear_state WHERE id=1)"}
	args := []any{filter.Start.UnixMilli(), filter.End.UnixMilli()}
	add := func(condition string, value any) {
		args = append(args, value)
		conditions = append(conditions, strings.ReplaceAll(condition, "?", fmt.Sprintf("$%d", len(args))))
	}
	switch filter.Status {
	case "4xx":
		conditions = append(conditions, "status_code >= 400 AND status_code < 500")
	case "5xx":
		conditions = append(conditions, "status_code >= 500")
	case "":
	default:
		status, err := strconv.Atoi(filter.Status)
		if err != nil || status < 400 || status > 599 {
			return page, fmt.Errorf("invalid status")
		}
		add("status_code = ?", status)
	}
	for _, status := range filter.ExcludedStatusCodes {
		add("status_code <> ?", status)
	}
	if filter.Stage != "" {
		add("stage = ?", filter.Stage)
	}
	if filter.RequestID != "" {
		add("(request_id = ? OR newapi_request_id = ?)", filter.RequestID)
	}
	if filter.GroupKey != "" {
		add("group_key = ?", filter.GroupKey)
	}
	where := strings.Join(conditions, " AND ")
	err = db.conn.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN status_code = 429 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status_code >= 400 AND status_code < 500 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status_code >= 500 THEN 1 ELSE 0 END), 0),
		COUNT(DISTINCT COALESCE(NULLIF(group_key, ''), id)),
		COALESCE(SUM(CASE WHEN group_key = '' THEN 1 ELSE 0 END), 0)
		FROM service_error_events WHERE `+where, args...).Scan(&page.Summary.Total, &page.Summary.Status429, &page.Summary.Status4xx, &page.Summary.Status5xx, &page.Summary.Groups, &page.Summary.GroupingPending)
	if err != nil {
		return page, err
	}
	if filter.Grouped {
		return db.listServiceErrorGroups(ctx, filter, cursor, page, where, args)
	}
	if filter.Cursor != "" {
		args = append(args, cursor.CreatedAt, cursor.ID)
		where += fmt.Sprintf(" AND (created_at < $%d OR (created_at = $%d AND id < $%d))", len(args)-1, len(args)-1, len(args))
	}
	limit := filter.Limit
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	args = append(args, limit+1)
	rows, err := db.conn.QueryContext(ctx, `SELECT payload FROM service_error_events WHERE `+where+fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d", len(args)), args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		var event ServiceErrorEvent
		if err := rows.Scan(&payload); err != nil {
			return page, err
		}
		if err := json.Unmarshal([]byte(payload), &event); err != nil {
			return page, err
		}
		page.Items = append(page.Items, event)
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1]
		payload, _ := json.Marshal(serviceErrorCursor{CreatedAt: last.CreatedAt.UnixMilli(), ID: last.ID})
		page.NextCursor = base64.RawURLEncoding.EncodeToString(payload)
	}
	return page, rows.Err()
}
