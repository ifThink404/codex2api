package anticyber

import (
	"time"

	"github.com/codex2api/security/promptfilter"
)

const (
	ReasonCyberPolicyBlocked      = "cyber_policy_blocked"
	ReasonCyberClusterQuarantined = "cyber_cluster_quarantined"
	ReasonConversationCyberLocked = "conversation_cyber_locked"
	ReasonActorCyberCooldown      = "actor_cyber_cooldown"

	AnchorExact         = "exact"
	AnchorSimHash       = "simhash"
	AnchorHeadSkeleton  = "head_skeleton"
	AnchorTargetEntity  = "target_entity"
	AnchorHistoryTaint  = "history_taint"
	AnchorActorCooldown = "actor_cooldown"

	SourceL1               = "l1"
	SourceConversationLock = "conversation_lock"
	SourceActorCooldown    = "actor_cooldown"
	SourceDeviceLock       = "device_lock"
	SourceUpstreamCyber    = "upstream_cyber"
	SourceUpstreamBio      = "upstream_bio"
	SourceUpstreamSafety   = "upstream_invalid_prompt"
	SourceUpstreamHistory  = "upstream_cyber_history"
	SourceHistoryCandidate = "upstream_cyber_candidate"
	SourceDBWarmup         = "db_warmup"
	SourceManual           = "manual"
	SourceAdminObserve     = "admin_observe"

	ActionSoftLoop = "soft_loop"
)

const (
	BlockMessageCyberPolicy = "Request blocked by cyber safety policy"
	BlockMessageQuarantined = "Request blocked by learned cyber threat quarantine"
	BlockMessageLocked      = "当前对话因 Cyber 安全策略已锁定"
	BlockMessageCooldown    = "当前用户因连续触发 Cyber 安全策略处于冷却期"
)

type SegmentInput struct {
	Origin    promptfilter.SegmentOrigin
	Role      string
	Text      string
	Truncated bool
}

type RequestInput struct {
	RequestID      string
	Endpoint       string
	Model          string
	APIKeyID       int64
	GatewayUserID  string
	VerifiedUserID string
	SessionID      string
	SessionHash    string
	ClientIP       string
	DeviceLocked   bool // Result of the local index lookup. Do not retain the device identity.
	InternalHelper bool
	Segments       []SegmentInput
	// RawText is used when only a single current-user string is available (e.g. observe API).
	RawText string
}

type RuleMatch struct {
	Rule     string `json:"rule"`
	Category string `json:"category"`
	Score    int    `json:"score"`
}

type Decision struct {
	Checked           bool        `json:"checked"`
	Blocked           bool        `json:"blocked"`
	WouldBlock        bool        `json:"would_block"`
	Shadow            bool        `json:"shadow"`
	SoftLoop          bool        `json:"soft_loop,omitempty"`
	StatusCode        int         `json:"status_code"`
	RetryAfterSeconds int         `json:"retry_after_seconds"`
	Layer             string      `json:"layer,omitempty"`
	Anchor            string      `json:"anchor,omitempty"`
	ReasonCode        string      `json:"reason_code,omitempty"`
	Category          string      `json:"category,omitempty"`
	Message           string      `json:"message,omitempty"`
	ClusterKey        string      `json:"cluster_key,omitempty"`
	Score             int         `json:"score,omitempty"`
	Matches           []RuleMatch `json:"matches,omitempty"`
	WrapperKinds      []string    `json:"wrapper_kinds,omitempty"`
	Preview           string      `json:"preview,omitempty"`
	ActorWatched      bool        `json:"actor_watched,omitempty"`
}

type IncidentInput struct {
	// A legacy excerpt with separately corroborated current-user provenance
	// may contribute only to a personal, repeated exact decision.
	repeatOnly bool
	// Internal replay bounds; observation API callers cannot supply these.
	replayUntil    int64
	releasedKeys   map[string]struct{}
	RequestID      string
	Source         string
	ErrorCode      string
	Category       string
	ReasonCode     string
	Endpoint       string
	Model          string
	APIKeyID       int64
	GatewayUserID  string
	VerifiedUserID string
	SessionID      string
	SessionHash    string
	PromptText     string
	Segments       []SegmentInput
	TTLSeconds     int
	Tag            string
	Score          int
	AdminObserve   bool
}

type ObserveResult struct {
	Corroborated       bool     `json:"corroborated,omitempty"`
	PersistencePending bool     `json:"persistence_pending,omitempty"`
	SkipReason         string   `json:"skip_reason,omitempty"`
	EvidenceOrigin     string   `json:"evidence_origin,omitempty"`
	Accepted           bool     `json:"accepted"`
	ClusterKeys        []string `json:"cluster_keys"`
	ExactHash          string   `json:"exact_hash,omitempty"`
	SimHash            uint64   `json:"simhash,omitempty"`
	HeadHash           string   `json:"head_hash,omitempty"`
	Entities           []string `json:"entities,omitempty"`
	ActorCooled        bool     `json:"actor_cooled,omitempty"`
	CooldownSecs       int      `json:"cooldown_seconds,omitempty"`
}

type ClusterView struct {
	lookupHash      string
	ClusterKey      string    `json:"cluster_key"`
	AnchorKind      string    `json:"anchor_kind"`
	ExactHash       string    `json:"exact_hash,omitempty"`
	SimHash         string    `json:"simhash,omitempty"`
	ValidLen        int       `json:"valid_len,omitempty"`
	Category        string    `json:"category,omitempty"`
	Source          string    `json:"source"`
	ActorKey        string    `json:"actor_key,omitempty"`
	Tag             string    `json:"tag,omitempty"`
	Preview         string    `json:"preview,omitempty"`
	HitCount        int64     `json:"hit_count"`
	FirstSeenAt     time.Time `json:"first_seen_at"`
	LastSeenAt      time.Time `json:"last_seen_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	BenignVeto      bool      `json:"benign_veto,omitempty"`
	StrictMalicious bool      `json:"strict_malicious,omitempty"`
}

type EventView struct {
	group         [32]byte
	Count         int        `json:"count,omitempty"`
	FirstAt       *time.Time `json:"first_at,omitempty"`
	EventID       string     `json:"event_id"`
	CreatedAt     time.Time  `json:"created_at"`
	Action        string     `json:"action"`
	Layer         string     `json:"layer"`
	Anchor        string     `json:"anchor,omitempty"`
	ReasonCode    string     `json:"reason_code,omitempty"`
	Category      string     `json:"category,omitempty"`
	ClusterKey    string     `json:"cluster_key,omitempty"`
	APIKeyID      int64      `json:"api_key_id,omitempty"`
	GatewayUserID string     `json:"gateway_user_id,omitempty"`
	SessionHash   string     `json:"session_hash,omitempty"`
	Endpoint      string     `json:"endpoint,omitempty"`
	Model         string     `json:"model,omitempty"`
	Score         int        `json:"score,omitempty"`
	Preview       string     `json:"preview,omitempty"`
}

type TrendPoint struct {
	ConversationLockHits int64  `json:"conversation_lock_hits"`
	ActorCooldownHits    int64  `json:"actor_cooldown_hits"`
	DeviceLockHits       int64  `json:"device_lock_hits"`
	Hour                 string `json:"hour"`
	L1Blocked            int64  `json:"l1_blocked"`
	L2Blocked            int64  `json:"l2_blocked"`
	SoftLoop200          int64  `json:"soft_loop_200,omitempty"`
	UpstreamLearned      int64  `json:"upstream_learned"`
}

// CYRead is the number of explicit CY incidents in the bounded database
// scan. Candidates counts all eligible sources after evidence/release
// filtering. One accepted row can create several index entries.
type ReplayStats struct {
	CYRead       int    `json:"cy_read,omitempty"`
	CYCandidates int    `json:"cy_candidates"`
	CYAccepted   int    `json:"cy_accepted"`
	Pending      int    `json:"pending,omitempty"`
	Corroborated int    `json:"corroborated,omitempty"`
	Trigger      string `json:"trigger"`
	Status       string `json:"status"`
	Candidates   int    `json:"candidates"`
	Accepted     int    `json:"accepted"`
	Expired      int    `json:"expired"`
	Skipped      int    `json:"skipped"`
	Unchanged    int    `json:"unchanged"`
}

type StatsSnapshot struct {
	CYLearning           LearningStats    `json:"cy_learning"`
	ConversationLockHits int64            `json:"conversation_lock_hits"`
	ActorCooldownHits    int64            `json:"actor_cooldown_hits"`
	DeviceLockHits       int64            `json:"device_lock_hits"`
	DeviceLockEnabled    bool             `json:"device_lock_enabled"`
	DeviceLockThreshold  int              `json:"device_lock_threshold"`
	DeviceLockHours      int              `json:"device_lock_hours"`
	L2Enabled            bool             `json:"l2_enabled"`
	LearningEnabled      bool             `json:"learning_enabled"`
	LastReplay           *ReplayStats     `json:"last_replay,omitempty"`
	Enabled              bool             `json:"enabled"`
	Mode                 string           `json:"mode"`
	ProtectionLevel      string           `json:"protection_level"`
	ResponseMode         string           `json:"response_mode"`
	ReleaseEpoch         int64            `json:"release_epoch"`
	TotalInspected       int64            `json:"total_inspected"`
	L1Blocked            int64            `json:"l1_blocked"`
	L2Blocked            int64            `json:"l2_blocked"`
	SoftLoop200          int64            `json:"soft_loop_200"`
	SoftLoopBilledTokens int64            `json:"soft_loop_billed_tokens"`
	L2ByAnchor           map[string]int64 `json:"l2_by_anchor"`
	ShadowWouldBlock     int64            `json:"shadow_would_block"`
	UpstreamLearned      int64            `json:"upstream_learned"`
	L1Learned            int64            `json:"l1_learned"`
	DBWarmed             int64            `json:"db_warmed"`
	ManualObserved       int64            `json:"manual_observed"`
	RepeatBackoff429     int64            `json:"repeat_backoff_429"`
	LargePayloadSkipped  int64            `json:"large_payload_skipped,omitempty"`
	OversizeTextSkipped  int64            `json:"oversize_text_skipped,omitempty"`
	ActiveClusters       int              `json:"active_clusters"`
	ActiveActorsWatch    int              `json:"active_actors_watch"`
	ActiveActorsCooling  int              `json:"active_actors_cooling"`
	BenignSkeletons      int              `json:"benign_skeletons"`
	Trend                []TrendPoint     `json:"trend"`
}
