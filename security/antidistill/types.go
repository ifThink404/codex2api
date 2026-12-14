package antidistill

import (
	"sync/atomic"
	"time"
)

const (
	actorShardCount = 64
	keyShardCount   = 16
	maxTrackedKeys  = 1024
	// Rings grow on demand. Larger configured burst thresholds raise the request cap.
	maxEventsPerActor           = 64
	maxOutcomesPerActor         = 64
	maxRecentEvents             = 256
	maxBlockedPrompts           = 64
	minDuplicateBytes           = 200
	minShortDuplicateBytes      = 80
	minTemplateSystemBytes      = 256
	minSubstantialTemplateBytes = 1024
	maxMonitorProbeBytes        = 2048
	maxMonitorProbePerMin       = 12
	maxKeyProbeTrackers         = 8
	maxPromptSample             = 4096
	maxKeyTemplates             = 512
	maxKeyTemplateOutcomes      = 64
	maxKeyTemplatePrompts       = 64
	maxKeyUATrackers            = 32
	maxKeyUADistinctPrompts     = 32
	keyUAStatelessMinActors     = 2
	keyUAStatelessMinPrompts    = 5
	keyUAStatelessMinDupHits    = 10
	maxKeyCacheKeys             = 2048
	maxKeyUAProfileTrackers     = 512
	maxKeyUAProfileOutcomes     = 64
	maxKeyUAProfilePrompts      = 64
)

type RequestInput struct {
	CollapsedHistory bool // Prior short user/assistant exchange was folded by the protocol parser.
	// Internal join handle used only by paired evidence engines; never read from an HTTP header.
	evidencePromptHash, evidenceDecisionID, evidenceCorrelationID string
	preparedPolicy                                                string
	sharedPreparation                                             *preparedRequest
	Now                                                           time.Time
	APIKeyID                                                      int64
	GatewayUserID                                                 int64 // Candidate asserted by a configured gateway API key.
	APIKeyName                                                    string
	NewAPIUserID                                                  string // Only accepted if UserIDVerified is true.
	VerifiedUserID                                                string // Set from the verified tenant context.
	UserIDVerified                                                bool
	ClientIP                                                      string
	PeerIP                                                        string   // Socket peer before trusted-proxy resolution.
	ForwardedHops                                                 []string // X-Forwarded-For header lines, possibly comma-separated.
	ViaSharedProxy                                                bool     // An explicit CDN or forwarding header was present.
	UserAgent                                                     string
	Endpoint                                                      string
	Model                                                         string
	Stream                                                        bool
	HasTools                                                      bool
	HasToolOutputs                                                bool
	HasSessionAnchor                                              bool
	SessionFromCacheKeyOnly                                       bool // True when SessionID came solely from body.prompt_cache_key.
	HasAssistantTurn                                              bool // True when the conversation contains an assistant message.
	SessionID                                                     string
	MessageCount                                                  int
	ReasoningEffort                                               string
	SampleN                                                       int
	Logprobs                                                      bool
	TopLogprobs                                                   int
	PromptText                                                    string // User text or a bounded excerpt.
	PromptHash                                                    string // Optional full-payload fingerprint from the request extractor.
	PromptBytes                                                   int
	PromptSimHash                                                 uint64 // Optional SimHash of the complete user prompt.
	HasAttachments                                                bool
	SystemPromptHash                                              string // Optional fingerprint of variable instructions.
	SystemPromptBytes                                             int    // Optional decoded/wire size of system instructions.
	// Layer 1 virtual pipeline features (computed zero-alloc by extractor on bare-stateless path)
	SystemSkeletonHash         [16]byte
	SystemSimHash              uint64
	SystemStableBytes          uint32
	SystemStableTokens         uint32
	SystemSkeletonGeneric      bool
	SystemSkeletonOversize     bool
	UserWrapperHash            [16]byte
	UserWrapperMiddleDigest    [12]byte
	UserWrapperMask            uint16
	UserWrapperVetoMask        uint8
	UserWrapperFamilyCount     uint8
	UserWrapperOversize        bool
	UserWrapperPrefixHash      [16]byte
	UserWrapperEligible        bool
	ResponseFormatKind         uint8
	ResponseFormatHash         [16]byte
	SaltResistantPromptSimHash uint64
	SaltResistantValidBytes    uint32
	SaltResistantValidTokens   int
	IsInternalHelper           bool // Trusted caller classification, never a raw client header.
	RequestClass               string
	// ThreadSource names the resolved conversation origin, when the gateway has one.
	ThreadSource   string
	legacyDelivery bool
}

type OutcomeInput struct {
	Now                                                           time.Time
	PromptTokens, CachedTokens, CompletionTokens, ReasoningTokens int
}

type TurnOutcome struct {
	Now                                                           time.Time
	Delivered                                                     bool
	HasUsage                                                      bool
	CacheReadUnknown                                              bool // True when upstream usage omitted cached_tokens/cache_read_input_tokens.
	StatusCode                                                    int
	UpstreamPolicyRefusal                                         bool
	PromptTokens, CachedTokens, CompletionTokens, ReasoningTokens int
}

// TurnHandle is opaque apart from ActorKey and Epoch. Copies refer to the same completion.
type TurnHandle struct {
	warmReceipt          WarmReceipt
	warmOutstanding      bool
	warmMirror           *warmMirrorTurn
	correlationID        string
	ActorKey             string
	Epoch                uint64
	generation, sequence uint64
	sharedGeneration     uint64
	vpGeneration         uint64
	keyID                int64
	crossIPContext       uint64
	crossIPBucketGen     uint64
	crossIPSeq           uint64
	shard                uint8
	digest               promptDigest
	prompt               fingerprint
	sessionHash          uint64
	cacheKeyHash         uint64
	globalModelContext   uint64
	modelContext         uint64
	systemHash           uint64
	systemBytes          uint32
	uaHash               uint64
	keySharedActive      bool
	bareStateless        bool
	cacheKeyOnly         bool
	noEffort             bool
	highEffort           bool
	stream               bool
	hasSession           bool
	hasThreadSource      bool
	browser              bool
	script               bool
	gateway              bool
	monitorProbe         bool
	reviewRoute          bool
	duplicateEligible    bool
	// Layer 1 virtual pipeline metadata carried to FinishTurn (fixed value fields, zero heap pointers)
	vpCount          uint8
	vpKeys           [7]pipelineKey
	vpMetaBytes      [7]uint32
	vpMetaTokens     [7]uint32
	vpSysSimHash     uint64
	vpSysGeneric     bool
	vpCompositeAxes  uint8
	vpWrapperVetoed  bool
	vpMiddleDigest   promptDigest
	vpModelClass     string
	vpEndpoint       string
	vpSecondAxisHash uint64
	saltSimHash      uint64
	saltValidBytes   uint32
	saltValidTokens  int
	startedAt        int64
	finished         *atomic.Int64
	receipt          *turnReceipt
	legacy           bool
}

type Decision struct {
	reviewTemplate      uint64
	review              reviewReason
	PreviewReason       string            `json:"preview_reason,omitempty"`
	OriginDecisionID    string            `json:"origin_decision_id,omitempty"`
	IdentitySource      string            `json:"identity_source,omitempty"`
	ObservationOnly     bool              `json:"observation_only,omitempty"`
	RepeatedObservation bool              `json:"-"`
	PipelineReady       bool              `json:"pipeline_ready,omitempty"`
	CorrelationID       string            `json:"correlation_id,omitempty"`
	GroupID             string            `json:"group_id,omitempty"`
	PolicyID            string            `json:"policy_id,omitempty"`
	ScoreExplanation    *ScoreExplanation `json:"score_explanation,omitempty"`
	Enabled             bool              `json:"enabled"`
	Mode                string            `json:"mode"`
	ActorKey            string            `json:"actor_key"`
	Score               int               `json:"score"`
	Threshold           int               `json:"threshold"`
	Flagged             bool              `json:"flagged"`
	Blocked             bool              `json:"blocked"`
	Quarantined         bool              `json:"quarantined"`
	Signals             []string          `json:"signals,omitempty"`
	BlockStatusCode     int               `json:"block_status_code,omitempty"`
	BlockMessage        string            `json:"block_message,omitempty"`
	DecisionID          string            `json:"decision_id,omitempty"`
	QuarantineScope     string            `json:"quarantine_scope,omitempty"`
	RetryAfterSeconds   int               `json:"retry_after_seconds,omitempty"`
	PromptHash          string            `json:"prompt_hash,omitempty"`
	NearDuplicate       bool              `json:"near_duplicate,omitempty"`
	SoftRefusal         bool              `json:"soft_refusal,omitempty"`
	SoftRefusalMessage  string            `json:"soft_refusal_message,omitempty"`
	// Diagnostic classification fields for continuous observability
	BareStateless bool `json:"bare_stateless,omitempty"`
	Trusted       bool `json:"trusted,omitempty"`
	Gateway       bool `json:"gateway,omitempty"`
	Shared        bool `json:"shared,omitempty"`
	Verified      bool `json:"verified,omitempty"`
	// Why a bare-stateless request produced no virtual pipeline. Operators
	// cannot act on a layer that silently sees nothing, so the axis inputs are
	// reported: without one of them the pipeline layer has nothing to key on.
	VPAxes        uint8  `json:"vp_axes,omitempty"`
	VPSystemBytes uint32 `json:"vp_system_bytes,omitempty"`
	VPSystemFlags string `json:"vp_system_flags,omitempty"`
	CacheKeyOnly  bool   `json:"cache_key_only,omitempty"`
	PipelineAxis  string `json:"pipeline_axis,omitempty"`
	PipelineTag   string `json:"pipeline_tag,omitempty"`
	ShadowTag     string `json:"shadow_tag,omitempty"`
}

type DetectionEvent struct {
	PreviewReason    string            `json:"preview_reason,omitempty"`
	OriginDecisionID string            `json:"origin_decision_id,omitempty"`
	IdentitySource   string            `json:"identity_source,omitempty"`
	ObservationOnly  bool              `json:"observation_only,omitempty"`
	CorrelationID    string            `json:"correlation_id,omitempty"`
	GroupID          string            `json:"group_id,omitempty"`
	PolicyID         string            `json:"policy_id,omitempty"`
	ScoreExplanation *ScoreExplanation `json:"score_explanation,omitempty"`
	At               time.Time         `json:"at"`
	Action           string            `json:"action"`
	ActorKey         string            `json:"actor_key"`
	APIKeyID         int64             `json:"api_key_id"`
	APIKeyName       string            `json:"api_key_name,omitempty"`
	ClientIP         string            `json:"client_ip,omitempty"`
	UserAgent        string            `json:"user_agent,omitempty"`
	Endpoint         string            `json:"endpoint,omitempty"`
	Model            string            `json:"model,omitempty"`
	Score            int               `json:"score"`
	Threshold        int               `json:"threshold"`
	Signals          []string          `json:"signals"`
	DecisionID       string            `json:"decision_id"`
	QuarantineScope  string            `json:"quarantine_scope,omitempty"`
	PromptHash       string            `json:"prompt_hash,omitempty"`
	NearDuplicate    bool              `json:"near_duplicate,omitempty"`
	SoftRefusal      bool              `json:"soft_refusal,omitempty"`
}

type QuarantinedActor struct {
	StartedAt   time.Time `json:"started_at"`
	Hits        uint32    `json:"hits"`
	ActorKey    string    `json:"actor_key"`
	APIKeyName  string    `json:"api_key_name,omitempty"`
	ClientIP    string    `json:"client_ip,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	Until       time.Time `json:"until"`
	LastScore   int       `json:"last_score"`
	LastSignals []string  `json:"last_signals,omitempty"`
}

type QuarantinedPrompt struct {
	QuarantinedActor
	PromptHash string `json:"prompt_hash"`
}

type ActorSummary struct {
	LastThreshold    int               `json:"last_threshold,omitempty"`
	ScoreExplanation *ScoreExplanation `json:"score_explanation,omitempty"`
	ActorKey         string            `json:"actor_key"`
	APIKeyName       string            `json:"api_key_name,omitempty"`
	ClientIP         string            `json:"client_ip,omitempty"`
	UserAgent        string            `json:"user_agent,omitempty"`
	Flagged          int64             `json:"flagged"`
	Blocked          int64             `json:"blocked"`
	LastSeen         time.Time         `json:"last_seen"`
	LastScore        int               `json:"last_score"`
	LastSignals      []string          `json:"last_signals,omitempty"`
}

// Each metric is a decayed count (e-folding times of two and thirty minutes).
type KeyAggregateWindow struct {
	DeliveredRequests      float64 `json:"delivered_requests"`
	DistinctPrompts        float64 `json:"distinct_prompts"`
	OutputTokens           float64 `json:"output_tokens"`
	ReasoningTokens        float64 `json:"reasoning_tokens"`
	EligibleZeroCacheCount float64 `json:"eligible_zero_cache_count"`
	DuplicatePromptCount   float64 `json:"duplicate_prompt_count"`
}

type KeyAggregateSummary struct {
	APIKeyID int64              `json:"api_key_id"`
	LastSeen time.Time          `json:"last_seen"`
	Short    KeyAggregateWindow `json:"short"`
	Medium   KeyAggregateWindow `json:"medium"`
}

type StatsSnapshot struct {
	PolicyReview               PolicyReview        `json:"policy_review"`
	RetainedBlockedActors      int                 `json:"retained_blocked_actors"`
	TotalRepeatedObservations  int64               `json:"total_repeated_observations"`
	TotalObserved              int64               `json:"total_observed"`
	TotalInherited             int64               `json:"total_inherited"`
	EvidenceMode               string              `json:"evidence_mode,omitempty"`
	EvidenceComparison         *EvidenceComparison `json:"evidence_comparison,omitempty"`
	LearningStages             map[string]int64    `json:"learning_stages"`
	LearningInstance           string              `json:"learning_instance"`
	PolicyID                   string              `json:"policy_id"`
	Config                     Config              `json:"config"`
	GatewayUserTurns           int64               `json:"gateway_user_turns"`
	GatewayFallbackTurns       int64               `json:"gateway_fallback_turns"`
	TotalChecked               int64               `json:"total_checked"`
	TotalFlagged               int64               `json:"total_flagged"`
	TotalBlocked               int64               `json:"total_blocked"`
	TotalSoftRefused           int64               `json:"total_soft_refused,omitempty"`
	TrackedActors              int                 `json:"tracked_actors"`
	ActiveQuarantines          []QuarantinedActor  `json:"active_quarantines"`
	SignalCounts               map[string]int64    `json:"signal_counts"`
	RecentEvents               []DetectionEvent    `json:"recent_events"`
	TotalPromptBlocked         int64               `json:"total_prompt_blocked"`
	TotalActorBlocked          int64               `json:"total_actor_blocked"`
	TotalStatelessBlocked      int64               `json:"total_stateless_blocked,omitempty"`
	TotalTemplateBlocked       int64               `json:"total_template_blocked,omitempty"`
	ActivePromptQuarantines    []QuarantinedPrompt `json:"active_prompt_quarantines"`
	ActiveKeyPromptQuarantines []QuarantinedPrompt `json:"active_key_prompt_quarantines,omitempty"`
	ActiveStatelessQuarantines []QuarantinedActor  `json:"active_stateless_quarantines,omitempty"`
	ActiveTemplateQuarantines  []QuarantinedPrompt `json:"active_template_quarantines,omitempty"`
	TopFlaggedActors           []ActorSummary      `json:"top_flagged_actors"`
	// SignalWeights lets a reader itemise a score instead of only seeing its
	// total, which is what deciding whether a threshold sits right needs.
	SignalWeights    map[string]int        `json:"signal_weights,omitempty"`
	KeyAggregates    []KeyAggregateSummary `json:"key_aggregates"`
	EvictedActors    int64                 `json:"evicted_actors"`
	VirtualPipelines *VirtualPipelineStats `json:"virtual_pipelines,omitempty"`
}
