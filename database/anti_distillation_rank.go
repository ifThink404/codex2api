package database

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/security"
	"github.com/codex2api/security/antidistill"
)

var rankingCredentialText = regexp.MustCompile(`(?i)\b(?:sk[-_]|sess-)[A-Za-z0-9_-]{7,}`)
var rankingNamespace = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)
var ErrAntiDistillationEpoch = errors.New("anti-distillation ranking generation changed")

type AntiDistillationGeneration struct {
	Reset   int64 `json:"reset_epoch"`
	Release int64 `json:"release_epoch"`
}

func (db *DB) ensureAntiDistillationRankSchema(ctx context.Context) error {
	for _, statement := range []string{
		`CREATE TABLE IF NOT EXISTS anti_distill_control (
			namespace TEXT PRIMARY KEY, reset_epoch BIGINT NOT NULL, release_epoch BIGINT NOT NULL, reset_at_ns BIGINT NOT NULL DEFAULT 0, identity_secret TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS anti_distill_ranking (
			namespace TEXT NOT NULL, epoch BIGINT NOT NULL, actor_digest TEXT NOT NULL, hit_metadata TEXT NOT NULL,
			flagged BIGINT NOT NULL, blocked BIGINT NOT NULL, scored BIGINT NOT NULL, inherited BIGINT NOT NULL,
			last_seen_ns BIGINT NOT NULL, last_hit_ns BIGINT NOT NULL, last_hit_order TEXT NOT NULL,
			PRIMARY KEY(namespace, epoch, actor_digest))`,
		`CREATE INDEX IF NOT EXISTS idx_anti_distill_rank_counts ON anti_distill_ranking(namespace, epoch, flagged DESC)`,
		`CREATE TABLE IF NOT EXISTS anti_distill_rank_writers (
			namespace TEXT NOT NULL, epoch BIGINT NOT NULL, boot_id TEXT NOT NULL, batch_seq BIGINT NOT NULL,
			committed_at_ns BIGINT NOT NULL, dropped BIGINT NOT NULL, failures BIGINT NOT NULL,
			PRIMARY KEY(namespace, epoch, boot_id))`,
		`CREATE TABLE IF NOT EXISTS anti_distill_rank_legacy (
			namespace TEXT NOT NULL, epoch BIGINT NOT NULL, source_digest TEXT NOT NULL, captured_at_ns BIGINT NOT NULL,
			snapshot TEXT NOT NULL, PRIMARY KEY(namespace, epoch, source_digest, captured_at_ns))`,
	} {
		if _, err := db.conn.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) initAntiDistillationNamespace(ctx context.Context, namespace string) error {
	if !rankingNamespace.MatchString(namespace) {
		return errors.New("invalid anti-distillation deployment namespace")
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	_, err := db.conn.ExecContext(ctx, `INSERT INTO anti_distill_control(namespace,reset_epoch,release_epoch,identity_secret)
		VALUES($1,1,1,$2) ON CONFLICT(namespace) DO NOTHING`, namespace, encryptCredentialValue("anti-distill-namespace:"+namespace, hex.EncodeToString(seed)))
	return err
}

func (db *DB) AntiDistillationGeneration(ctx context.Context, namespace string) (AntiDistillationGeneration, error) {
	var g AntiDistillationGeneration
	if db == nil || db.conn == nil {
		return g, errors.New("anti-distillation database is unavailable")
	}
	if !rankingNamespace.MatchString(namespace) {
		return g, errors.New("invalid anti-distillation deployment namespace")
	}
	const read = `SELECT reset_epoch,release_epoch FROM anti_distill_control WHERE namespace=$1`
	err := db.conn.QueryRowContext(ctx, read, namespace).Scan(&g.Reset, &g.Release)
	if errors.Is(err, sql.ErrNoRows) {
		if err = db.initAntiDistillationNamespace(ctx, namespace); err == nil {
			err = db.conn.QueryRowContext(ctx, read, namespace).Scan(&g.Reset, &g.Release)
		}
	}
	return g, err
}

// Lock the deployment generation until tx commits. Every state writer and admin
// transition takes this lock first, including blue/green processes on PostgreSQL.
func (db *DB) AntiDistillationGenerationTx(ctx context.Context, tx *sql.Tx, namespace string) (AntiDistillationGeneration, error) {
	var g AntiDistillationGeneration
	query := `SELECT reset_epoch,release_epoch FROM anti_distill_control WHERE namespace=$1`
	if db.isSQLite() {
		if _, err := tx.ExecContext(ctx, `UPDATE anti_distill_control SET namespace=namespace WHERE namespace=$1`, namespace); err != nil {
			return g, err
		}
	} else {
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, namespace).Scan(&g.Reset, &g.Release)
	return g, err
}

func (db *DB) AdvanceAntiDistillationGeneration(ctx context.Context, namespace string, releaseOnly bool) (AntiDistillationGeneration, error) {
	var next AntiDistillationGeneration
	if _, err := db.AntiDistillationGeneration(ctx, namespace); err != nil {
		return next, err
	}
	err := db.withWriteTx(ctx, func(tx *sql.Tx) error {
		g, err := db.AntiDistillationGenerationTx(ctx, tx, namespace)
		if err != nil {
			return err
		}
		g.Release++
		if !releaseOnly {
			g.Reset++
		}
		resetAt := int64(0)
		if !releaseOnly {
			resetAt = time.Now().UTC().UnixNano()
		}
		_, err = tx.ExecContext(ctx, `UPDATE anti_distill_control SET reset_epoch=$2,release_epoch=$3,
			reset_at_ns=CASE WHEN CAST($4 AS BIGINT)>0 THEN CAST($4 AS BIGINT) ELSE reset_at_ns END WHERE namespace=$1`, namespace, g.Reset, g.Release, resetAt)
		if err != nil {
			return err
		}
		if !releaseOnly {
			for _, table := range []string{"anti_distill_ranking", "anti_distill_rank_writers", "anti_distill_rank_legacy"} {
				if _, err = tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE namespace=$1 AND epoch < $2`, namespace, g.Reset); err != nil {
					return err
				}
			}
		}
		next = g
		return nil
	})
	return next, err
}

type AntiDistillationRankedActor struct {
	antidistill.ActorSummary
	ActorID         string    `json:"actor_id"`
	APIKeyID        int64     `json:"api_key_id"`
	ScoredTriggers  int64     `json:"scored_triggers"`
	InheritedBlocks int64     `json:"inherited_blocks"`
	LastHit         time.Time `json:"last_hit"`
	LastInherited   bool      `json:"last_inherited"`
}

type AntiDistillationRankingHealth struct {
	LastPersistedAt     *time.Time `json:"last_persisted_at,omitempty"`
	PendingSources      int        `json:"pending_sources"`
	OldestPendingAt     *time.Time `json:"oldest_pending_at,omitempty"`
	DroppedObservations int64      `json:"dropped_observations"`
	WriteFailures       int64      `json:"write_failures"`
}

type AntiDistillationLegacySnapshot struct {
	Source           string                     `json:"source"`
	CapturedAt       time.Time                  `json:"captured_at"`
	Coverage         string                     `json:"coverage"`
	TopFlaggedActors []antidistill.ActorSummary `json:"top_flagged_actors"`
}

type AntiDistillationRanking struct {
	WriterDropped    int64                            `json:"-"`
	WriterFailures   int64                            `json:"-"`
	Epoch            int64                            `json:"epoch"`
	TopFlaggedActors []AntiDistillationRankedActor    `json:"top_flagged_actors"`
	LegacySnapshots  []AntiDistillationLegacySnapshot `json:"legacy_snapshots"`
	Health           AntiDistillationRankingHealth    `json:"health"`
}

// The SQL index is deployment-keyed. The administrator's display projection
// is sealed separately; DB backups containing the control key must be protected.
type AntiDistillationRankingStore struct {
	db        *DB
	namespace string
	indexKey  []byte
	cipher    cipher.AEAD
}

// The deployment's credential-encryption setting can additionally wrap the
// namespace seed. Never silently generate a replacement for an unreadable key.
func (db *DB) antiDistillationSecret(ctx context.Context, namespace string) ([]byte, error) {
	var raw string
	if err := db.conn.QueryRowContext(ctx, `SELECT identity_secret FROM anti_distill_control WHERE namespace=$1`, namespace).Scan(&raw); err != nil {
		return nil, err
	}
	label := "anti-distill-namespace:" + namespace
	plain := decryptCredentialValue(label, raw)
	seed, err := hex.DecodeString(plain)
	if err != nil || len(seed) != 32 {
		return nil, errors.New("invalid persisted anti-distillation deployment key")
	}
	if wrapped := encryptCredentialValue(label, plain); wrapped != raw {
		if _, err = db.conn.ExecContext(ctx, `UPDATE anti_distill_control SET identity_secret=$1 WHERE namespace=$2 AND identity_secret=$3`, wrapped, namespace, raw); err != nil {
			return nil, err
		}
	}
	return seed, nil
}
func (db *DB) OpenAntiDistillationRanking(ctx context.Context, namespace string) (*AntiDistillationRankingStore, AntiDistillationGeneration, error) {
	g, err := db.AntiDistillationGeneration(ctx, namespace)
	if err != nil {
		return nil, g, err
	}
	seed, err := db.antiDistillationSecret(ctx, namespace)
	if err != nil {
		return nil, g, err
	}
	key := func(label string) []byte {
		m := hmac.New(sha256.New, seed)
		m.Write([]byte(namespace + "\x00" + label))
		return m.Sum(nil)
	}
	b, err := aes.NewCipher(key("rank-display-v1"))
	if err != nil {
		return nil, g, err
	}
	a, err := cipher.NewGCMWithRandomNonce(b)
	if err != nil {
		return nil, g, err
	}
	return &AntiDistillationRankingStore{db: db, namespace: namespace, cipher: a, indexKey: key("rank-index-v1")}, g, nil
}
func (s *AntiDistillationRankingStore) digest(v string) string {
	m := hmac.New(sha256.New, s.indexKey)
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))
}
func (s *AntiDistillationRankingStore) seal(v any, aad string) (string, error) {
	buf, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(s.cipher.Seal(nil, nil, buf, []byte(aad))), nil
}
func (s *AntiDistillationRankingStore) unseal(raw, aad string, dst any) error {
	buf, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil {
		return err
	}
	buf, err = s.cipher.Open(nil, nil, buf, []byte(aad))
	if err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}
func display(value string, limit int) string {
	v := security.SafeTruncate(sanitizeControl(value), limit)
	v = rankingCredentialText.ReplaceAllString(v, "[redacted]")
	return security.SafeTruncate(security.MaskSensitiveData(v), limit)
}
func sanitizeControl(v string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 127 {
			return -1
		}
		return r
	}, v)
}
func safeActor(actor antidistill.ActorSummary) antidistill.ActorSummary {
	actor.LastSeen = actor.LastSeen.UTC()
	actor.ActorKey = display(actor.ActorKey, 320)
	actor.APIKeyName = display(actor.APIKeyName, 64)
	actor.UserAgent = display(actor.UserAgent, 96)
	actor.ClientIP = display(actor.ClientIP, 48)
	var signals []string
	for _, v := range actor.LastSignals {
		if len(signals) >= 32 {
			break
		}
		if antidistill.IsRankingSignal(v) {
			signals = append(signals, v)
		}
	}
	actor.LastSignals = signals
	if exp := actor.ScoreExplanation; exp != nil {
		if exp.Source != "request" && exp.Source != "inherited" {
			actor.ScoreExplanation = nil
		} else if exp.BaseWeights != nil {
			copy := *exp
			copy.BaseWeights = make(map[string]int, len(signals))
			for _, signal := range signals {
				if weight, ok := exp.BaseWeights[signal]; ok {
					copy.BaseWeights[signal] = weight
				}
			}
			actor.ScoreExplanation = &copy
		}
	}
	return actor
}

type RankBatch struct {
	BootID                             string
	Epoch, Sequence, Dropped, Failures int64
	Actors                             []AntiDistillationRankedActor
}

// Sequences are contiguous for one writer/epoch. Retain a single watermark
// per writer so retry after an ambiguous commit cannot double the increment.
func (s *AntiDistillationRankingStore) Write(ctx context.Context, b RankBatch) error {
	if b.Epoch <= 0 || b.Sequence <= 0 || b.BootID == "" || b.Dropped < 0 || b.Failures < 0 {
		return errors.New("invalid ranking batch")
	}
	return s.db.withWriteTx(ctx, func(tx *sql.Tx) error {
		g, err := s.db.AntiDistillationGenerationTx(ctx, tx, s.namespace)
		if err != nil {
			return err
		}
		if g.Reset != b.Epoch {
			return ErrAntiDistillationEpoch
		}
		var seq int64
		err = tx.QueryRowContext(ctx, `SELECT batch_seq FROM anti_distill_rank_writers WHERE namespace=$1 AND epoch=$2 AND boot_id=$3`, s.namespace, b.Epoch, b.BootID).Scan(&seq)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if b.Sequence <= seq {
			return nil
		}
		if b.Sequence != seq+1 {
			return errors.New("gap in anti-distillation ranking writer sequence")
		}
		if err = s.writeRankingActors(ctx, tx, b); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO anti_distill_rank_writers(namespace,epoch,boot_id,batch_seq,committed_at_ns,dropped,failures)
			VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(namespace,epoch,boot_id) DO UPDATE SET batch_seq=excluded.batch_seq,
			committed_at_ns=excluded.committed_at_ns,dropped=excluded.dropped,failures=excluded.failures`,
			s.namespace, b.Epoch, b.BootID, b.Sequence, time.Now().UnixNano(), b.Dropped, b.Failures)
		return err
	})
}

const rankSQLBatch = 80

var rankingHitSQL = newNumberedValuesQuery(`INSERT INTO anti_distill_ranking(namespace,epoch,actor_digest,hit_metadata,flagged,blocked,scored,inherited,last_seen_ns,last_hit_ns,last_hit_order) VALUES `, 11, rankSQLBatch)
var rankingTouchSQL = newNumberedValuesQuery(`WITH incoming(actor_digest,at_ns) AS (VALUES `, 2, rankSQLBatch)

const rankUpdate = ` ON CONFLICT(namespace,epoch,actor_digest) DO UPDATE SET
				flagged=anti_distill_ranking.flagged+excluded.flagged,blocked=anti_distill_ranking.blocked+excluded.blocked,
				scored=anti_distill_ranking.scored+excluded.scored,inherited=anti_distill_ranking.inherited+excluded.inherited,
				last_seen_ns=CASE WHEN excluded.last_seen_ns>anti_distill_ranking.last_seen_ns THEN excluded.last_seen_ns ELSE anti_distill_ranking.last_seen_ns END,
				hit_metadata=CASE WHEN (excluded.last_hit_ns,excluded.last_hit_order)>(anti_distill_ranking.last_hit_ns,anti_distill_ranking.last_hit_order) THEN excluded.hit_metadata ELSE anti_distill_ranking.hit_metadata END,
				last_hit_order=CASE WHEN (excluded.last_hit_ns,excluded.last_hit_order)>(anti_distill_ranking.last_hit_ns,anti_distill_ranking.last_hit_order) THEN excluded.last_hit_order ELSE anti_distill_ranking.last_hit_order END,
				last_hit_ns=CASE WHEN excluded.last_hit_ns>anti_distill_ranking.last_hit_ns THEN excluded.last_hit_ns ELSE anti_distill_ranking.last_hit_ns END`

func (s *AntiDistillationRankingStore) writeRankingActors(ctx context.Context, tx *sql.Tx, b RankBatch) error {
	hits := make([]any, 0, rankSQLBatch*11)
	touches := make([]any, 0, rankSQLBatch*2+2)
	flushHits := func() error {
		if len(hits) == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, rankingHitSQL.forRows(len(hits)/11)+rankUpdate, hits...)
		hits = hits[:0]
		return err
	}
	flushTouches := func() error {
		if len(touches) == 0 {
			return nil
		}
		n := len(touches)
		query := rankingTouchSQL.forRows(n/2) + fmt.Sprintf(`) UPDATE anti_distill_ranking SET last_seen_ns=CAST(incoming.at_ns AS BIGINT)
			FROM incoming WHERE anti_distill_ranking.namespace=$%d AND anti_distill_ranking.epoch=$%d
			AND anti_distill_ranking.actor_digest=incoming.actor_digest AND anti_distill_ranking.last_seen_ns<CAST(incoming.at_ns AS BIGINT)`, n+1, n+2)
		_, err := tx.ExecContext(ctx, query, append(touches, s.namespace, b.Epoch)...)
		touches = touches[:0]
		return err
	}
	for i, row := range b.Actors {
		if row.ActorKey == "" || row.Flagged < 0 || row.Blocked < 0 || row.ScoredTriggers < 0 || row.InheritedBlocks < 0 ||
			row.Flagged != row.ScoredTriggers+row.InheritedBlocks || row.Blocked > row.Flagged || row.InheritedBlocks > row.Blocked || row.LastSeen.IsZero() ||
			(row.Flagged > 0 && (row.LastHit.IsZero() || row.LastHit.After(row.LastSeen))) {
			return errors.New("invalid ranking observation")
		}
		dig := s.digest(row.ActorKey)
		if row.Flagged == 0 {
			// Only update a previously flagged source; never insert an ordinary
			// request. Batch these touches even for high-cardinality traffic.
			touches = append(touches, dig, strconv.FormatInt(row.LastSeen.UnixNano(), 10))
			if len(touches) == rankSQLBatch*2 {
				if err := flushTouches(); err != nil {
					return err
				}
			}
			continue
		}
		row.ActorSummary = safeActor(row.ActorSummary)
		meta, err := s.seal(row, dig)
		if err != nil {
			return err
		}
		order := fmt.Sprintf("%s-%020d-%06d", b.BootID, b.Sequence, i)
		hits = append(hits, s.namespace, b.Epoch, dig, meta, row.Flagged, row.Blocked, row.ScoredTriggers, row.InheritedBlocks, row.LastSeen.UnixNano(), row.LastHit.UnixNano(), order)
		if len(hits) == rankSQLBatch*11 {
			if err = flushHits(); err != nil {
				return err
			}
		}
	}
	if err := flushHits(); err != nil {
		return err
	}
	return flushTouches()
}

// Legacy snapshots had no durable, unique events or proven cutover watermark.
// Keep their observed top N separate from the later, exactly-once counters.
func (s *AntiDistillationRankingStore) ImportLegacy(ctx context.Context, epoch int64, source string, at time.Time, actors []antidistill.ActorSummary) error {
	source = strings.TrimSpace(source)
	if source == "" || len(source) > 128 || at.IsZero() || at.After(time.Now()) || len(actors) > 20 {
		return errors.New("legacy ranking requires a named, timestamped snapshot of at most 20 actors")
	}
	snap := AntiDistillationLegacySnapshot{Source: display(source, 128), CapturedAt: at.UTC(), Coverage: "legacy_top_only", TopFlaggedActors: make([]antidistill.ActorSummary, 0, len(actors))}
	for _, a := range actors {
		if a.ActorKey == "" || a.Flagged <= 0 || a.Blocked < 0 || a.Blocked > a.Flagged {
			return errors.New("invalid legacy actor counts")
		}
		snap.TopFlaggedActors = append(snap.TopFlaggedActors, safeActor(a))
	}
	key := s.digest("legacy:" + source)
	aad := fmt.Sprintf("%s/%d", key, at.UnixNano())
	body, err := s.seal(snap, aad)
	if err != nil {
		return err
	}
	return s.db.withWriteTx(ctx, func(tx *sql.Tx) error {
		g, err := s.db.AntiDistillationGenerationTx(ctx, tx, s.namespace)
		if err != nil {
			return err
		}
		if g.Reset != epoch {
			return ErrAntiDistillationEpoch
		}
		var resetAt int64
		if err = tx.QueryRowContext(ctx, `SELECT reset_at_ns FROM anti_distill_control WHERE namespace=$1`, s.namespace).Scan(&resetAt); err != nil {
			return err
		}
		if at.UnixNano() <= resetAt {
			return errors.New("legacy ranking predates the last reset")
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO anti_distill_rank_legacy(namespace,epoch,source_digest,captured_at_ns,snapshot)
			VALUES($1,$2,$3,$4,$5) ON CONFLICT(namespace,epoch,source_digest,captured_at_ns) DO NOTHING`, s.namespace, epoch, key, at.UnixNano(), body)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil || n != 0 {
			return err
		}
		var stored string
		if err = tx.QueryRowContext(ctx, `SELECT snapshot FROM anti_distill_rank_legacy WHERE namespace=$1 AND epoch=$2 AND source_digest=$3 AND captured_at_ns=$4`,
			s.namespace, epoch, key, at.UnixNano()).Scan(&stored); err != nil {
			return err
		}
		var existing AntiDistillationLegacySnapshot
		if err = s.unseal(stored, aad, &existing); err != nil {
			return err
		}
		if !reflect.DeepEqual(existing, snap) {
			return errors.New("legacy ranking source and timestamp already refer to a different snapshot")
		}
		return nil
	})
}

func (s *AntiDistillationRankingStore) Read(ctx context.Context) (AntiDistillationRanking, error) {
	return s.ReadWithWriter(ctx, "")
}

// Return this writer's durable health watermark from the same read snapshot as
// the fleet totals, including when a DB commit succeeded before acknowledgement.
func (s *AntiDistillationRankingStore) ReadWithWriter(ctx context.Context, bootID string) (AntiDistillationRanking, error) {
	result := AntiDistillationRanking{TopFlaggedActors: []AntiDistillationRankedActor{}, LegacySnapshots: []AntiDistillationLegacySnapshot{}}
	opts := &sql.TxOptions{ReadOnly: true}
	if !s.db.isSQLite() {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.conn.BeginTx(ctx, opts)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT reset_epoch FROM anti_distill_control WHERE namespace=$1`, s.namespace).Scan(&result.Epoch)
	if err != nil {
		return result, err
	}
	// Include ties at rank 20, then apply the live panel's ActorKey tie-break
	// without storing a plaintext sort key or retaining all the tied rows.
	rows, err := tx.QueryContext(ctx, `SELECT actor_digest,hit_metadata,flagged,blocked,scored,inherited,last_seen_ns,last_hit_ns
		FROM anti_distill_ranking WHERE namespace=$1 AND epoch=$2 AND flagged >= COALESCE(
			(SELECT flagged FROM anti_distill_ranking WHERE namespace=$1 AND epoch=$2 ORDER BY flagged DESC LIMIT 1 OFFSET 19),0)
		ORDER BY flagged DESC`, s.namespace, result.Epoch)
	if err != nil {
		return result, err
	}
	for rows.Next() {
		var a AntiDistillationRankedActor
		var dig, body string
		var flagged, blocked, scored, inherited, seen, hit int64
		if err = rows.Scan(&dig, &body, &flagged, &blocked, &scored, &inherited, &seen, &hit); err != nil {
			rows.Close()
			return result, err
		}
		if err = s.unseal(body, dig, &a); err != nil {
			rows.Close()
			return result, fmt.Errorf("read ranking metadata: %w", err)
		}
		a.ActorID = dig
		a.Flagged, a.Blocked, a.ScoredTriggers, a.InheritedBlocks = flagged, blocked, scored, inherited
		a.LastHit, a.LastSeen = time.Unix(0, hit).UTC(), time.Unix(0, seen).UTC()
		top := result.TopFlaggedActors
		if len(top) == 20 && !higherRankingActor(a, top[19]) {
			continue
		}
		top = append(top, a)
		sort.Slice(top, func(i, j int) bool { return higherRankingActor(top[i], top[j]) })
		result.TopFlaggedActors = top[:min(len(top), 20)]
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return result, err
	}
	rows.Close()
	rows, err = tx.QueryContext(ctx, `SELECT source_digest,captured_at_ns,snapshot FROM anti_distill_rank_legacy WHERE namespace=$1 AND epoch=$2 ORDER BY captured_at_ns DESC LIMIT 20`, s.namespace, result.Epoch)
	if err != nil {
		return result, err
	}
	for rows.Next() {
		var key, body string
		var at int64
		if err = rows.Scan(&key, &at, &body); err != nil {
			rows.Close()
			return result, err
		}
		var snap AntiDistillationLegacySnapshot
		if err = s.unseal(body, fmt.Sprintf("%s/%d", key, at), &snap); err != nil {
			rows.Close()
			return result, err
		}
		result.LegacySnapshots = append(result.LegacySnapshots, snap)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return result, err
	}
	rows.Close()
	var stamp int64
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(committed_at_ns),0),COALESCE(SUM(dropped),0),COALESCE(SUM(failures),0),
		COALESCE(MAX(CASE WHEN boot_id=$1 THEN dropped ELSE 0 END),0),
		COALESCE(MAX(CASE WHEN boot_id=$1 THEN failures ELSE 0 END),0)
		FROM anti_distill_rank_writers WHERE namespace=$2 AND epoch=$3`, bootID, s.namespace, result.Epoch).
		Scan(&stamp, &result.Health.DroppedObservations, &result.Health.WriteFailures, &result.WriterDropped, &result.WriterFailures)
	if err != nil {
		return result, err
	}
	if stamp > 0 {
		last := time.Unix(0, stamp).UTC()
		result.Health.LastPersistedAt = &last
	}
	return result, tx.Commit()
}

// The previous panel orders equal counts by actor key. A digest tie-breaker
// keeps the order stable even if two distinct display keys were redacted.
func higherRankingActor(a, b AntiDistillationRankedActor) bool {
	if a.Flagged != b.Flagged {
		return a.Flagged > b.Flagged
	}
	if a.ActorKey != b.ActorKey {
		return a.ActorKey < b.ActorKey
	}
	return a.ActorID < b.ActorID
}
