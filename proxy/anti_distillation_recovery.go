package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/antidistill"
)

type RecoveryStatus struct {
	OmittedKeys         int       `json:"omitted_keys"`
	ReceiverWatermark   uint64    `json:"receiver_watermark"`
	PendingTurns        int64     `json:"pending_turns"`
	Mode                string    `json:"mode"`
	Phase               string    `json:"phase"`
	Quality             string    `json:"quality"`
	WriterToken         int64     `json:"writer_token"`
	CheckpointSeq       int64     `json:"checkpoint_seq"`
	PreparedSeq         int64     `json:"prepared_seq"`
	ReceiverSeq         int64     `json:"receiver_seq"`
	SourceWatermark     uint64    `json:"source_watermark"`
	LocalWatermark      uint64    `json:"local_watermark"`
	ResetEpoch          int64     `json:"reset_epoch"`
	ReleaseEpoch        int64     `json:"release_epoch"`
	RestoredUA          int       `json:"restored_ua"`
	RestoredPipelines   int       `json:"restored_pipelines"`
	RestoredQuarantines int       `json:"restored_quarantines"`
	ShadowCompared      uint64    `json:"shadow_compared"`
	ShadowDifferent     uint64    `json:"shadow_different"`
	LastError           string    `json:"last_error,omitempty"`
	LastCheckpoint      time.Time `json:"last_checkpoint,omitempty"`
}

type AntiDistillationRecovery struct {
	clock                                func() time.Time
	applied                              database.AntiDistillationGeneration
	applyReset, applyRelease             func()
	lastSavedWatermark, lastSavedControl uint64
	savedLane                            string
	baseline                             *antidistill.WarmImage
	baselineQ                            bool
	managed                              bool
	mu                                   sync.Mutex
	db                                   *database.DB
	namespace, id                        string
	engine                               *antidistill.Engine
	store                                *database.RecoveryStore
	head                                 database.RecoveryHead
	state                                RecoveryStatus
	preview                              *antidistill.Engine
	prepared                             *antidistill.WarmImage
	trustedPreview                       bool
}

func NewAntiDistillationRecovery(db *database.DB, namespace string) *AntiDistillationRecovery {
	r := newEngineRecovery(db, namespace, servingEvidenceEngine())
	r.applyReset = ResetAntiDistillationStats
	r.applyRelease = ReleaseAntiDistillationQuarantines
	return r
}
func newEngineRecovery(db *database.DB, ns string, e *antidistill.Engine) *AntiDistillationRecovery {
	var boot [16]byte
	rand.Read(boot[:])
	return &AntiDistillationRecovery{clock: time.Now, db: db, namespace: ns, id: hex.EncodeToString(boot[:]), engine: e, applyReset: e.Reset, applyRelease: e.ReleaseQuarantines,
		state: RecoveryStatus{Mode: "shadow", Phase: "idle", Quality: "cold"}}
}
func (r *AntiDistillationRecovery) SetMode(mode string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "shadow"
	}
	if mode != "off" && mode != "shadow" && mode != "enforce" {
		return errors.New("invalid anti-distillation recovery mode")
	}
	if r.state.Phase != "idle" && r.state.Phase != "off" && mode != r.state.Mode {
		return errors.New("recovery mode is selected before activation")
	}
	r.state.Mode = mode
	if mode == "off" {
		r.state.Phase = "off"
	} else if r.state.Phase == "off" {
		r.state.Phase = "idle"
	}
	return nil
}
func (r *AntiDistillationRecovery) Status() RecoveryStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireUnproven()
	s := r.state
	s.WriterToken = r.head.Token
	s.CheckpointSeq = r.head.Position
	s.ReceiverSeq = r.head.StandbyPosition
	s.LocalWatermark = r.engine.WarmWatermark()
	s.PendingTurns = r.engine.WarmOutstanding()
	s.ResetEpoch = r.applied.Reset
	s.ReleaseEpoch = r.applied.Release
	s.ShadowCompared, s.ShadowDifferent = r.engine.WarmComparison()
	return s
}
func (r *AntiDistillationRecovery) open(ctx context.Context) error {
	if r.store != nil {
		return nil
	}
	if r.db == nil {
		return errors.New("recovery database unavailable")
	}
	s, err := r.db.OpenAntiDistillationRecovery(ctx, r.namespace)
	if err == nil {
		r.store = s
	}
	return err
}

// Do not expose driver error text, SQL, or deployment-specific identifiers.
func (r *AntiDistillationRecovery) result(err error) error {
	if err != nil {
		r.expireUnproven()
	}
	r.state.LastError = ""
	if err != nil {
		r.state.LastError = "recovery_operation_failed"
		if errors.Is(err, ErrAntiDistillationDraining) {
			r.state.LastError = "draining"
		}
		if errors.Is(err, database.ErrRecoveryFence) {
			r.state.LastError = "writer_fenced"
		}
		if errors.Is(err, database.ErrRecoveryHandoff) {
			r.state.LastError = "handoff_not_ready"
		}
		if errors.Is(err, database.ErrAntiDistillationEpoch) {
			r.state.LastError = "generation_changed"
		}
	}
	return err
}
func (r *AntiDistillationRecovery) confirmLease(h database.RecoveryHead) {
	if h.Phase == "sealed" && h.Writer == r.id {
		return
	}
	stamp := h.Heartbeat
	if h.Standby == r.id {
		stamp = h.ReceiverHeartbeat
	}
	if stamp == 0 {
		return
	}
	now := r.clock()
	remain := min(database.RecoveryWriterTimeout, time.Unix(0, stamp).Add(database.RecoveryWriterTimeout).Sub(now))
	r.engine.ConfirmWarmLease(now.Add(remain), r.clock)
}
func (r *AntiDistillationRecovery) expireUnproven() {
	if r.engine.CheckWarmLease() || r.state.Phase == "fenced" {
		return
	}
	r.clearPreview()
	r.state.Quality = "lease_expired"
	r.state.PreparedSeq = 0
}
func (r *AntiDistillationRecovery) clearPreview() {
	r.engine.SetWarmShadow(nil)
	r.state.RestoredUA = 0
	r.state.RestoredPipelines = 0
	r.state.RestoredQuarantines = 0
	r.state.OmittedKeys = 0
	r.state.SourceWatermark = 0
	r.state.ReceiverWatermark = 0
	r.preview = nil
	r.prepared = nil
	r.trustedPreview = false
	r.baseline = nil
	r.baselineQ = false
}
func (r *AntiDistillationRecovery) install(image *antidistill.WarmImage, preview, allowQ bool, expectedControl uint64) {
	target := r.engine
	if preview {
		target = r.engine.NewWarmShadow()
	}
	var counts antidistill.WarmCounts
	var quality string
	if preview {
		counts, quality = target.RestoreWarm(*image, time.Now(), allowQ)
	} else {
		counts, quality = target.RestoreWarmAtControl(*image, time.Now(), allowQ, expectedControl)
	}
	if preview {
		// Attach before taking the receiver copy. New completions (including
		// pre-attach handles) feed the mirror, and receipt de-duplication
		// reconciles the overlap with this immutable local copy.
		if !r.engine.AttachWarmShadowAtControl(target, expectedControl) {
			r.state.Quality = "generation_changed"
			return
		}
		local := r.engine.SnapshotWarm(time.Now())
		target.RestoreWarm(local, time.Now(), true)
	}
	r.state.RestoredUA = counts.UA
	r.state.RestoredPipelines = counts.Pipelines
	r.state.RestoredQuarantines = counts.Quarantines
	r.state.OmittedKeys = counts.OmittedKeys
	r.state.Quality = quality
	r.state.SourceWatermark = image.Header.Watermark
	if preview {
		r.preview = target
	}
}
func (r *AntiDistillationRecovery) Activate(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Phase == "off" || r.state.Phase == "active" {
		return nil
	}
	if r.state.Phase != "idle" {
		return r.result(database.ErrRecoveryHandoff)
	}
	if err := r.open(ctx); err != nil {
		return r.result(err)
	}
	control := r.engine.WarmControlChange()
	res, err := r.store.Claim(ctx, r.id)
	if err != nil {
		return r.result(err)
	}
	if r.observeGeneration(res.Head.Generation, false, false) && r.engine.WarmControlChange() == control+1 {
		control++
	}
	r.head = res.Head
	r.confirmLease(res.Head)
	r.state.Phase = "active"
	r.state.Quality = res.Quality
	r.engine.TrackWarmTurns()
	if res.Image != nil {
		r.install(res.Image, r.state.Mode == "shadow" || res.Quality == "dirty_shadow", res.Clean, control)
		r.trustedPreview = res.Quality == "warm"
		r.baseline = res.Image
		r.baselineQ = res.Clean
		if res.Quality == "dirty_shadow" {
			r.state.Quality = "dirty_shadow"
		}
	}
	return r.result(nil)
}

// Call after the old node has begun its handoff. Subsequent calls refresh only
// if a newer complete checkpoint has been published.
func (r *AntiDistillationRecovery) Prepare(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.result(r.prepare(ctx))
}
func (r *AntiDistillationRecovery) prepare(ctx context.Context) error {
	if r.state.Phase == "off" {
		return nil
	}
	if r.state.Phase != "idle" && r.state.Phase != "prepared" {
		return database.ErrRecoveryHandoff
	}
	if err := r.open(ctx); err != nil {
		return err
	}
	control := r.engine.WarmControlChange()
	res, err := r.store.Prepare(ctx, r.id, r.state.PreparedSeq)
	if err != nil {
		if errors.Is(err, database.ErrRecoveryCorrupt) {
			r.clearPreview()
			r.state.PreparedSeq = 0
			r.state.Quality = "corrupt"
			r.state.Phase = "idle"
		}
		if errors.Is(err, database.ErrRecoveryFence) && r.head.Standby == r.id {
			_, check := r.store.Sync(ctx, r.id, r.head)
			if errors.Is(check, database.ErrRecoveryOwnershipLost) {
				r.loseAuthority()
				return check
			}
		}
		return err
	}
	r.engine.TrackWarmTurns()
	if r.observeGeneration(res.Head.Generation, false, false) && r.engine.WarmControlChange() == control+1 {
		control++
	}
	r.head = res.Head
	r.confirmLease(res.Head)
	if res.Image != nil {
		r.prepared = res.Image
		r.install(res.Image, true, true, control)
		if !r.engine.WarmShadowIs(r.preview) {
			r.prepared = nil
			r.state.PreparedSeq = 0
			r.state.Phase = "idle"
			return database.ErrAntiDistillationEpoch
		}
		r.state.PreparedSeq = res.Head.Position
	}
	if r.prepared == nil {
		return database.ErrRecoveryHandoff
	}
	r.state.Phase = "prepared"
	return nil
}
func (r *AntiDistillationRecovery) save(ctx context.Context, op string) error {
	if r.state.Phase == "off" {
		return nil
	}
	if r.state.Phase == "sealed" {
		if op == "seal" {
			return nil
		}
		return database.ErrRecoveryFence
	}
	if r.state.Phase == "prepared" {
		if op != "source" {
			return database.ErrRecoveryHandoff
		}
		op = "standby"
	} else if r.state.Phase != "active" && r.state.Phase != "handoff" {
		return database.ErrRecoveryHandoff
	}
	if op == "seal" && r.engine.WarmOutstanding() != 0 {
		return ErrAntiDistillationDraining
	}
	control := r.engine.WarmControlChange()
	if (op == "source" || op == "standby") && r.savedLane == op && r.lastSavedControl == control && r.lastSavedWatermark == r.engine.WarmWatermark() && ((op == "source" && r.head.Position > 0) || (op == "standby" && r.head.StandbyPosition > 0)) {
		fresh, err := r.store.Heartbeat(ctx, r.id, r.head, op == "standby")
		if err == nil {
			r.head = fresh
			r.confirmLease(fresh)
		}
		return err
	}
	at := time.Now()
	var image antidistill.WarmImage
	if op == "seal" || op == "begin" {
		image = r.engine.SnapshotWarm(at)
	} else {
		var err error
		image, err = r.engine.SnapshotWarmDelta(at)
		if err != nil {
			return err
		}
	}
	// Persist actual delivered facts, including old handles that completed
	// during shadow replacement. Counterfactual shadow-only quarantines do
	// not enter the durable authority. Boot/sequence receipts deduplicate.
	if op != "standby" && r.state.Mode == "shadow" && r.trustedPreview && r.baseline != nil && r.engine.WarmShadowIs(r.preview) {
		combined := r.engine.NewWarmShadow()
		combined.RestoreWarm(image, at, true)
		combined.RestoreWarm(*r.baseline, at, r.baselineQ)
		seq := image.Header.Watermark
		image = combined.SnapshotWarm(at)
		image.Header.Watermark = seq
	}
	omitted := 0
	for _, shard := range image.Shards {
		omitted += len(shard.Omitted)
	}
	if omitted > 0 {
		r.state.OmittedKeys = omitted
		r.state.Quality = "partial"
	}
	head, err := r.store.Checkpoint(ctx, r.id, r.head, op, &image)
	if errors.Is(err, database.ErrRecoveryFence) {
		// Recover a lost checkpoint acknowledgement, but never cross ownership
		// or control epochs. Replacing a lane is idempotent by position.
		fresh, readErr := r.store.Sync(ctx, r.id, r.head)
		if errors.Is(readErr, database.ErrRecoveryOwnershipLost) {
			r.loseAuthority()
			return readErr
		}
		if readErr == nil && fresh.Generation == r.head.Generation && fresh.Token == r.head.Token {
			r.head = fresh
			head, err = r.store.Checkpoint(ctx, r.id, r.head, op, &image)
		}
	}
	if err != nil {
		return err
	}
	r.head = head
	r.confirmLease(head)
	r.state.LastCheckpoint = time.Now().UTC()
	r.lastSavedWatermark = image.Header.Watermark
	r.lastSavedControl = control
	r.savedLane = "source"
	if op == "standby" {
		r.savedLane = "standby"
	}
	if op == "begin" {
		r.state.Phase = "handoff"
	}
	if op == "seal" {
		r.state.Phase = "sealed"
	}
	return nil
}
func (r *AntiDistillationRecovery) Flush(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.result(r.save(ctx, "source"))
}
func (r *AntiDistillationRecovery) BeginHandoff(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.result(r.save(ctx, "begin"))
}
func (r *AntiDistillationRecovery) Seal(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.result(r.save(ctx, "seal"))
}

// The old node must have drained all admitted requests before Seal. Its last
// snapshot includes every accepted old completion up to the sealed position.
// Receiver samples live in a separate producer lane and are merged once.
func (r *AntiDistillationRecovery) Promote(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Phase == "off" || r.state.Phase == "active" {
		return nil
	}
	if r.state.Phase != "prepared" {
		return r.result(database.ErrRecoveryHandoff)
	}
	if err := r.save(ctx, "source"); err != nil && !errors.Is(err, database.ErrRecoveryFence) {
		return r.result(err)
	}
	control := r.engine.WarmControlChange()
	res, err := r.store.Promote(ctx, r.id, r.head)
	if err != nil {
		if errors.Is(err, database.ErrRecoveryCorrupt) {
			r.clearPreview()
			r.state.PreparedSeq = 0
			r.state.Quality = "corrupt"
			r.state.Phase = "idle"
		}
		return r.result(err)
	}
	r.clearPreview()
	r.install(res.Image, r.state.Mode == "shadow" || !res.Clean, res.Clean, control)
	r.trustedPreview = res.Clean
	r.baseline = res.Image
	r.baselineQ = res.Clean
	if !res.Clean {
		r.state.Quality = "dirty_shadow"
	}
	r.state.PreparedSeq = res.SourcePosition
	r.state.ReceiverWatermark = res.ReceiverWatermark
	r.head = res.Head
	r.confirmLease(res.Head)
	r.state.Phase = "active"
	return r.result(r.save(ctx, "source"))
}
func (r *AntiDistillationRecovery) Sync(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.result(r.sync(ctx))
}

// The public generations precede recovery writer fencing. Even an off node
// or retired writer still serving an old WS must observe reset and release.
func (r *AntiDistillationRecovery) observeGeneration(g database.AntiDistillationGeneration, initial, alreadyApplied bool) bool {
	if g.Reset < r.applied.Reset || g.Release < r.applied.Release || g == r.applied {
		return false
	}
	previous := r.applied
	r.applied = g
	if initial || previous.Reset == 0 && g.Reset <= 1 && g.Release <= 1 {
		return false
	}
	before := r.engine.WarmControlChange()
	r.clearPreview()
	r.state.PreparedSeq = 0
	r.state.Quality = "generation_changed"
	if !alreadyApplied {
		if g.Reset != previous.Reset {
			r.applyReset()
		} else {
			r.applyRelease()
		}
	}
	return !alreadyApplied && r.engine.WarmControlChange() == before+1
}
func (r *AntiDistillationRecovery) loseAuthority() {
	if r.state.Phase == "fenced" {
		return
	}
	r.clearPreview()
	r.engine.DropWarmAuthority()
	r.state.Phase = "fenced"
	r.state.Quality = "writer_lost"
	r.state.PreparedSeq = 0
}
func (r *AntiDistillationRecovery) sync(ctx context.Context) error {
	r.expireUnproven()
	if r.db == nil {
		return nil
	}
	public, err := r.db.AntiDistillationGeneration(ctx, r.namespace)
	if err != nil {
		return err
	}
	r.observeGeneration(public, false, false)
	if r.store == nil || r.state.Phase == "idle" || r.state.Phase == "off" || r.state.Phase == "fenced" {
		return nil
	}
	next, err := r.store.Sync(ctx, r.id, r.head)
	if errors.Is(err, database.ErrRecoveryOwnershipLost) {
		r.loseAuthority()
	}
	if err != nil {
		return err
	}
	r.observeGeneration(next.Generation, false, false)
	r.head = next
	if r.preview != nil {
		if digestRecoveryConfig(r.preview) != digestRecoveryConfig(r.engine) {
			// Don't carry stale policy/veto state across a local control change.
			r.clearPreview()
			r.state.PreparedSeq = 0
			r.state.Quality = "config_changed"
		}
	}
	return nil
}
func digestRecoveryConfig(e *antidistill.Engine) string {
	return antidistill.MarshalConfigJSON(e.Config())
}
func (r *AntiDistillationRecovery) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		r.mu.Lock()
		if r.state.Phase == "idle" {
			managed := r.managed
			r.mu.Unlock()
			worker, cancel := context.WithTimeout(ctx, min(interval, 30*time.Second))
			_ = r.Startup(worker, managed)
			cancel()
			continue
		}
		{
			opctx, cancel := context.WithTimeout(ctx, min(interval, 30*time.Second))
			err := r.sync(opctx)
			if err == nil && (r.state.Phase == "active" || r.state.Phase == "handoff" || r.state.Phase == "prepared") {
				err = r.save(opctx, "source")
			}
			if err == nil && r.state.Phase == "prepared" {
				err = r.prepare(opctx)
			}
			cancel()
			r.result(err)
		}
		r.mu.Unlock()
	}
}

var ErrAntiDistillationDraining = errors.New("anti-distillation turns still draining")

func (r *AntiDistillationRecovery) Startup(ctx context.Context, managed bool) error {
	r.mu.Lock()
	if r.applied.Reset == 0 && r.db != nil {
		public, err := r.db.AntiDistillationGeneration(ctx, r.namespace)
		if err != nil {
			r.managed = managed
			r.result(err)
			r.mu.Unlock()
			return err
		}
		r.observeGeneration(public, false, false)
	}
	r.managed = managed
	phase := r.state.Phase
	r.mu.Unlock()
	if phase == "off" || phase == "active" || phase == "prepared" {
		return nil
	}
	r.engine.TrackWarmTurns()
	if managed {
		err := r.Prepare(ctx)
		if err == nil {
			return nil
		}
		if !errors.Is(err, database.ErrRecoveryHandoff) {
			return err
		}
	}
	return r.Activate(ctx)
}
func (r *AntiDistillationRecovery) CancelHandoff(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Phase == "off" || r.state.Phase == "active" {
		return nil
	}
	if r.store == nil {
		return r.result(database.ErrRecoveryHandoff)
	}
	h, err := r.store.Cancel(ctx, r.id, r.head.Token)
	if err == nil {
		r.head = h
		r.confirmLease(h)
		r.state.Phase = "active"
	}
	return r.result(err)
}
func (r *AntiDistillationRecovery) AbandonHandoff(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Phase == "off" || r.state.Phase == "active" {
		return nil
	}
	if r.state.Phase != "prepared" && !(r.state.Phase == "idle" && r.state.Quality == "corrupt" && r.head.Standby == r.id) {
		return r.result(database.ErrRecoveryHandoff)
	}
	h, err := r.store.Abandon(ctx, r.id, r.head.Token)
	if err == nil {
		r.clearPreview()
		r.head = h
		r.confirmLease(h)
		r.state.Phase = "active"
		r.state.Quality = "dirty"
		r.state.PreparedSeq = 0
	}
	return r.result(err)
}

// ApplyDurableGeneration atomically gates the engine-side action by the
// durable epoch. Administrative publication and the background observer use
// this same path, so neither can erase newly admitted turns a second time.
func (r *AntiDistillationRecovery) ApplyDurableGeneration(ctx context.Context, g database.AntiDistillationGeneration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observeGeneration(g, false, false)
	return r.result(r.sync(ctx))
}

// Compatibility for an embedding that has already applied the control locally.
func (r *AntiDistillationRecovery) GenerationApplied(ctx context.Context, g database.AntiDistillationGeneration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observeGeneration(g, false, true)
	return r.result(r.sync(ctx))
}
