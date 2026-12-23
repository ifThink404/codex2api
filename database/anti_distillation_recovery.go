package database

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/codex2api/security/antidistill"
)

var ErrRecoveryFence = errors.New("anti-distillation recovery ownership or position changed")
var ErrRecoveryOwnershipLost = fmt.Errorf("%w: reader no longer owns either lane", ErrRecoveryFence)
var ErrRecoveryBudget = fmt.Errorf("%w: checkpoint resource budget exceeded", ErrRecoveryCorrupt)
var ErrRecoveryCorrupt = errors.New("recovery checkpoint integrity check failed")
var ErrRecoveryHandoff = errors.New("anti-distillation handoff is not ready")

const RecoveryWriterTimeout = 90 * time.Second

type RecoveryHead struct {
	Heartbeat, ReceiverHeartbeat int64
	ReceiverGap                  bool

	Writer, Standby, Phase           string
	Token, Position, StandbyPosition int64
	Generation                       AntiDistillationGeneration
}
type RecoveryStore struct {
	digests   warmDigestCache
	db        *DB
	namespace string
	cipher    cipher.AEAD
	integrity []byte
}

func (db *DB) OpenAntiDistillationRecovery(ctx context.Context, ns string) (*RecoveryStore, error) {
	if _, err := db.AntiDistillationGeneration(ctx, ns); err != nil {
		return nil, err
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS anti_distill_recovery_control(namespace TEXT PRIMARY KEY, writer TEXT NOT NULL DEFAULT '',standby TEXT NOT NULL DEFAULT '',phase TEXT NOT NULL DEFAULT '',fence BIGINT NOT NULL DEFAULT 0,position BIGINT NOT NULL DEFAULT 0,standby_position BIGINT NOT NULL DEFAULT 0,heartbeat_ns BIGINT NOT NULL DEFAULT 0,receiver_heartbeat_ns BIGINT NOT NULL DEFAULT 0,receiver_gap BOOLEAN NOT NULL DEFAULT FALSE,reset_epoch BIGINT NOT NULL DEFAULT 0,release_epoch BIGINT NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS anti_distill_recovery_receipt(namespace TEXT PRIMARY KEY, claimant TEXT NOT NULL, previous_writer TEXT NOT NULL, previous_fence BIGINT NOT NULL, previous_position BIGINT NOT NULL, quality TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS anti_distill_recovery_parts(namespace TEXT NOT NULL,lane TEXT NOT NULL,part INTEGER NOT NULL,digest TEXT NOT NULL,payload BYTEA NOT NULL,PRIMARY KEY(namespace,lane,part))`,
	} {
		if _, err := db.conn.ExecContext(ctx, q); err != nil {
			return nil, err
		}
	}
	if _, err := db.conn.ExecContext(ctx, `INSERT INTO anti_distill_recovery_control(namespace) VALUES($1) ON CONFLICT(namespace) DO NOTHING`, ns); err != nil {
		return nil, err
	}
	seed, err := db.antiDistillationSecret(ctx, ns)
	if err != nil {
		return nil, err
	}
	derive := func(label string) []byte {
		mac := hmac.New(sha256.New, seed)
		mac.Write([]byte(ns + "\x00warm-v1/" + label))
		return mac.Sum(nil)
	}
	b, err := aes.NewCipher(derive("encryption"))
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCMWithRandomNonce(b)
	if err != nil {
		return nil, err
	}
	return &RecoveryStore{db: db, namespace: ns, cipher: a, integrity: derive("parts")}, nil
}
func (s *RecoveryStore) transaction(ctx context.Context, fn func(*sql.Tx, *RecoveryHead, AntiDistillationGeneration) error) (RecoveryHead, error) {
	var head RecoveryHead
	tx, err := s.db.conn.BeginTx(ctx, nil)
	if err != nil {
		return head, err
	}
	defer tx.Rollback()
	generation, err := s.db.AntiDistillationGenerationTx(ctx, tx, s.namespace)
	if err != nil {
		return head, err
	}
	q := `SELECT writer,standby,phase,fence,position,standby_position,heartbeat_ns,receiver_heartbeat_ns,receiver_gap,reset_epoch,release_epoch FROM anti_distill_recovery_control WHERE namespace=$1`
	if err = tx.QueryRowContext(ctx, q, s.namespace).Scan(&head.Writer, &head.Standby, &head.Phase, &head.Token, &head.Position, &head.StandbyPosition, &head.Heartbeat, &head.ReceiverHeartbeat, &head.ReceiverGap, &head.Generation.Reset, &head.Generation.Release); err != nil {
		return head, err
	}
	before := head
	if err = fn(tx, &head, generation); err != nil {
		return before, err
	}
	if before != head {
		_, err = tx.ExecContext(ctx, `UPDATE anti_distill_recovery_control SET writer=$2, standby=$3,phase=$4,fence=$5,position=$6,standby_position=$7,reset_epoch=$8,release_epoch=$9,heartbeat_ns=$10,receiver_heartbeat_ns=$11,receiver_gap=$12 WHERE namespace=$1`,
			s.namespace, head.Writer, head.Standby, head.Phase, head.Token, head.Position, head.StandbyPosition, head.Generation.Reset, head.Generation.Release, head.Heartbeat, head.ReceiverHeartbeat, head.ReceiverGap)
		if err != nil {
			return before, err
		}
	}
	return head, tx.Commit()
}
func (s *RecoveryStore) aad(lane string, part int, digest string) []byte {
	return []byte(s.namespace + "\x00" + lane + "\x00" + strconv.Itoa(part) + "\x00" + digest)
}

const maxWarmPart = 4 << 20
const maxWarmImage = 32 << 20

type storedHeader struct {
	Writer          string
	Fence, Position int64
	Header          antidistill.WarmHeader
	Digests         [antidistill.WarmShards]string
	Generation      AntiDistillationGeneration
}
type preparedPart struct {
	digest    string
	encrypted []byte
}

func (s *RecoveryStore) preparePart(lane string, part int, value any) (preparedPart, error) {
	plain, err := json.Marshal(value)
	if err != nil {
		return preparedPart{}, err
	}
	if len(plain) > maxWarmPart {
		return preparedPart{}, errors.New("anti-distillation recovery part exceeds limit")
	}
	m := hmac.New(sha256.New, s.integrity)
	m.Write(plain)
	d := hex.EncodeToString(m.Sum(nil))
	return preparedPart{d, s.cipher.Seal(nil, nil, plain, s.aad(lane, part, d))}, nil
}
func (s *RecoveryStore) encode(lane string, image *antidistill.WarmImage, prev RecoveryHead, full bool) (map[int]preparedPart, warmDigests, error) {
	owner, position := prev.Writer, prev.Position
	if lane == "standby" {
		owner, position = prev.Standby, prev.StandbyPosition
	}
	before := s.digests.get(lane)
	reuse := !full && before.token == prev.Token && before.position == position && position != 0
	next := warmDigests{token: prev.Token, position: position + 1}
	header := storedHeader{Header: image.Header, Generation: prev.Generation, Writer: owner, Fence: prev.Token, Position: position + 1}
	parts := make(map[int]preparedPart, antidistill.WarmShards+1)
	for i := range image.Shards {
		next.sig[i] = signatureWarmShard(&image.Shards[i])
		if reuse && next.sig[i] == before.sig[i] {
			next.db[i] = before.db[i]
		} else {
			p, err := s.preparePart(lane, i, &image.Shards[i])
			if err != nil {
				return nil, next, err
			}
			parts[i] = p
			next.db[i] = p.digest
		}
		header.Digests[i] = next.db[i]
	}
	h, err := s.preparePart(lane, -1, header)
	if err != nil {
		return nil, next, err
	}
	parts[-1] = h
	return parts, next, nil
}
func (s *RecoveryStore) writeParts(ctx context.Context, tx *sql.Tx, lane string, parts map[int]preparedPart) error {
	rows, err := tx.QueryContext(ctx, `SELECT part,digest FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane=$2`, s.namespace, lane)
	if err != nil {
		return err
	}
	stored := make(map[int]string)
	for rows.Next() {
		var i int
		var d string
		if err = rows.Scan(&i, &d); err != nil {
			rows.Close()
			return err
		}
		stored[i] = d
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	// Persist only changed shards; the integrity-protected manifest and writer
	// watermark commit in the same transaction as the changed rows.
	for i, p := range parts {
		if stored[i] == p.digest {
			continue
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO anti_distill_recovery_parts(namespace,lane,part,digest,payload) VALUES($1,$2,$3,$4,$5)
           ON CONFLICT(namespace,lane,part) DO UPDATE SET digest=excluded.digest,payload=excluded.payload`, s.namespace, lane, i, p.digest, p.encrypted); err != nil {
			return err
		}
	}
	return nil
}
func (s *RecoveryStore) load(ctx context.Context, tx *sql.Tx, lane string, h *RecoveryHead) (*antidistill.WarmImage, AntiDistillationGeneration, error) {
	var header storedHeader
	var digests [antidistill.WarmShards]string
	out := new(antidistill.WarmImage)
	var totalBytes int64
	var maxPart int
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(LENGTH(payload)),0),COALESCE(MAX(LENGTH(payload)),0) FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane=$2`, s.namespace, lane).Scan(&totalBytes, &maxPart)
	if err != nil {
		return nil, header.Generation, err
	}
	if totalBytes > maxWarmImage || maxPart > maxWarmPart+256 {
		return nil, header.Generation, ErrRecoveryBudget
	}
	rows, err := tx.QueryContext(ctx, `SELECT part,digest,payload FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane=$2 AND LENGTH(payload)<=$3`, s.namespace, lane, maxWarmPart+256)
	if err != nil {
		return nil, header.Generation, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var i int
		var d string
		var data []byte
		if err = rows.Scan(&i, &d, &data); err != nil {
			return nil, header.Generation, err
		}
		if i < -1 || i >= len(digests) || len(data) > maxWarmPart+256 {
			return nil, header.Generation, fmt.Errorf("%w: invalid recovery part", ErrRecoveryCorrupt)
		}
		plain, err := s.cipher.Open(nil, nil, data, s.aad(lane, i, d))
		if err != nil {
			return nil, header.Generation, fmt.Errorf("%w: recovery authentication failed", ErrRecoveryCorrupt)
		}
		var target any = &header
		if i >= 0 {
			target = &out.Shards[i]
			digests[i] = d
		}
		if err = json.Unmarshal(plain, target); err != nil {
			return nil, header.Generation, fmt.Errorf("%w: invalid recovery data", ErrRecoveryCorrupt)
		}
		n++
	}
	if err = rows.Err(); err != nil {
		return nil, header.Generation, err
	}
	if n == 0 {
		return nil, header.Generation, nil
	}
	owner, position := h.Writer, h.Position
	if lane == "standby" {
		owner, position = h.Standby, h.StandbyPosition
	}
	if n != len(digests)+1 || digests != header.Digests || header.Writer != owner || header.Fence != h.Token || header.Position != position {
		return nil, header.Generation, fmt.Errorf("%w: incomplete recovery manifest", ErrRecoveryCorrupt)
	}
	out.Header = header.Header
	return out, header.Generation, nil
}

type RecoveryRead struct {
	SourcePosition    int64
	ReceiverWatermark uint64
	Head              RecoveryHead
	Image             *antidistill.WarmImage
	Generation        AntiDistillationGeneration
	Clean             bool
	Quality           string
}

func (s *RecoveryStore) receipt(ctx context.Context, tx *sql.Tx, id string, previous RecoveryHead, quality string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO anti_distill_recovery_receipt(namespace,claimant,previous_writer,previous_fence,previous_position,quality)
        VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(namespace) DO UPDATE SET claimant=excluded.claimant,
        previous_writer=excluded.previous_writer,previous_fence=excluded.previous_fence,previous_position=excluded.previous_position,quality=excluded.quality`,
		s.namespace, id, previous.Writer, previous.Token, previous.Position, quality)
	return err
}
func (s *RecoveryStore) priorClaim(ctx context.Context, tx *sql.Tx, id string, h RecoveryHead, g AntiDistillationGeneration, out *RecoveryRead) error {
	out.Generation = g
	out.Quality = "cold"
	if h.Position != 0 {
		return nil
	}
	var prior RecoveryHead
	err := tx.QueryRowContext(ctx, `SELECT previous_writer,previous_fence,previous_position,quality FROM anti_distill_recovery_receipt WHERE namespace=$1 AND claimant=$2`, s.namespace, id).
		Scan(&prior.Writer, &prior.Token, &prior.Position, &out.Quality)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if out.Quality != "warm" && out.Quality != "dirty_shadow" {
		return nil
	}
	image, stored, err := s.load(ctx, tx, "source", &prior)
	if err != nil {
		return err
	}
	if image == nil || stored.Reset != g.Reset {
		out.Quality = "cold"
		return nil
	}
	out.SourcePosition = prior.Position
	out.Image = image
	out.Clean = out.Quality == "warm" && stored.Release == g.Release
	return nil
}

// Claim is used after a restart with no planned handoff. A dirty tail is never
// trusted for enforcement. Installing a new owner invalidates old writes.
func (s *RecoveryStore) Claim(ctx context.Context, id string) (out RecoveryRead, err error) {
	out.Head, err = s.transaction(ctx, func(tx *sql.Tx, h *RecoveryHead, g AntiDistillationGeneration) error {
		if h.Writer == id {
			return s.priorClaim(ctx, tx, id, *h, g, &out)
		}
		sourceFresh := h.Writer != "" && h.Phase != "sealed" && time.Since(time.Unix(0, h.Heartbeat)) < RecoveryWriterTimeout
		receiverFresh := h.Standby != "" && time.Since(time.Unix(0, h.ReceiverHeartbeat)) < RecoveryWriterTimeout
		if sourceFresh || receiverFresh {
			return ErrRecoveryFence
		}
		out.Quality = "cold"
		out.Generation = g
		if h.Phase == "sealed" && h.Generation.Reset == g.Reset && h.Standby == "" && !h.ReceiverGap {
			image, stored, readErr := s.load(ctx, tx, "source", h)
			if readErr != nil {
				out.Quality = "corrupt"
			} else if image != nil && stored.Reset == g.Reset {
				out.Image = image
				out.Clean = stored.Release == g.Release
				out.Quality = "warm"
			}
		} else if h.Writer != "" {
			out.Quality = "dirty"
			if h.Position > 0 && h.Generation.Reset == g.Reset {
				image, stored, readErr := s.load(ctx, tx, "source", h)
				if readErr != nil {
					out.Quality = "corrupt"
				} else if image != nil && stored.Reset == g.Reset {
					out.Quality = "dirty_shadow"
					out.Image = image
				}
			}
		}
		if out.Quality == "corrupt" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='source'`, s.namespace); err != nil {
				return err
			}
		}
		if err := s.receipt(ctx, tx, id, *h, out.Quality); err != nil {
			return err
		}
		h.Token++
		h.Heartbeat = time.Now().UnixNano()
		h.Writer = id
		h.Standby = ""
		h.ReceiverHeartbeat = 0
		h.ReceiverGap = false
		h.Phase = "active"
		h.Generation = g
		h.Position = 0
		h.StandbyPosition = 0
		_, err := tx.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='standby'`, s.namespace)
		return err
	})
	return
}
func (s *RecoveryStore) Checkpoint(ctx context.Context, id string, prev RecoveryHead, kind string, image *antidistill.WarmImage) (RecoveryHead, error) {
	lane := "source"
	if kind == "standby" {
		lane = "standby"
	}
	parts, cache, err := s.encode(lane, image, prev, kind == "begin" || kind == "seal")
	if err != nil {
		return prev, err
	}
	head, err := s.transaction(ctx, func(tx *sql.Tx, h *RecoveryHead, g AntiDistillationGeneration) error {
		if g != prev.Generation {
			return ErrAntiDistillationEpoch
		}
		if h.Token != prev.Token || h.Generation != g {
			return ErrRecoveryFence
		}
		if kind == "seal" && h.Writer == id && h.Phase == "sealed" {
			return nil
		}
		if lane == "standby" && h.StandbyPosition != prev.StandbyPosition || lane == "source" && h.Position != prev.Position {
			return ErrRecoveryFence
		}
		if lane == "standby" {
			if h.Standby != id || (h.Phase != "handoff" && h.Phase != "sealed") {
				return ErrRecoveryFence
			}
			h.StandbyPosition++
			h.ReceiverHeartbeat = time.Now().UnixNano()
		} else {
			if h.Writer != id {
				return ErrRecoveryFence
			}
			if h.Phase == "sealed" {
				if kind == "seal" {
					return nil
				}
				return ErrRecoveryFence
			}
			switch kind {
			case "source":
			case "begin":
				if h.Phase != "active" && h.Phase != "handoff" {
					return ErrRecoveryHandoff
				}
				h.Phase = "handoff"
			case "seal":
				h.Phase = "sealed"
			default:
				return fmt.Errorf("invalid recovery checkpoint action %q", kind)
			}
			h.Position++
			h.Heartbeat = time.Now().UnixNano()
		}
		if kind == "begin" || kind == "seal" {
			// A clean cut rewrites all shards, including unchanged digests.
			// This also heals physically damaged rows of older previews.
			if _, err := tx.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane=$2`, s.namespace, lane); err != nil {
				return err
			}
		}
		return s.writeParts(ctx, tx, lane, parts)
	})
	if err == nil {
		s.digests.put(lane, cache)
	}
	return head, err
}

// Prepare reads the latest committed source and claims the single receiver
// lane. The source remains the only writer of the authoritative checkpoint.
func (s *RecoveryStore) Prepare(ctx context.Context, id string, last int64) (out RecoveryRead, err error) {
	out.Head, err = s.transaction(ctx, func(tx *sql.Tx, h *RecoveryHead, g AntiDistillationGeneration) error {
		if h.Phase != "handoff" && !(h.Phase == "sealed" && h.Standby != "") {
			return ErrRecoveryHandoff
		}
		if h.Generation != g {
			return ErrAntiDistillationEpoch
		}
		if h.Writer == id {
			return ErrRecoveryFence
		}
		if h.Standby != "" && h.Standby != id {
			if time.Since(time.Unix(0, h.ReceiverHeartbeat)) < RecoveryWriterTimeout {
				return ErrRecoveryFence
			}
			// The previous receiver could have served deliveries after its
			// last flush. Never treat that unsealed receiver tail as complete.
			h.ReceiverGap = true
			h.StandbyPosition = 0
			if _, err := tx.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='standby'`, s.namespace); err != nil {
				return err
			}
		}
		h.ReceiverHeartbeat = time.Now().UnixNano()
		h.Standby = id
		out.Generation = g
		if h.Position != last {
			image, stored, x := s.load(ctx, tx, "source", h)
			if x != nil {
				return x
			}
			if image == nil {
				return ErrRecoveryCorrupt
			}
			if stored != g {
				return ErrAntiDistillationEpoch
			}
			out.Image = image
		}
		out.Clean = h.Phase == "sealed" && !h.ReceiverGap
		return nil
	})
	return
}
func (s *RecoveryStore) Promote(ctx context.Context, id string, known RecoveryHead) (out RecoveryRead, err error) {
	out.Head, err = s.transaction(ctx, func(tx *sql.Tx, h *RecoveryHead, g AntiDistillationGeneration) error {
		if h.Generation != g || known.Generation != g {
			return ErrAntiDistillationEpoch
		}
		if h.Writer == id && h.Token == known.Token+1 && h.Phase == "active" {
			return s.priorClaim(ctx, tx, id, *h, g, &out)
		}
		if h.Token != known.Token || h.Standby != id {
			return ErrRecoveryFence
		}
		if h.Phase != "sealed" {
			return ErrRecoveryHandoff
		}
		image, stored, x := s.load(ctx, tx, "source", h)
		if x != nil {
			return x
		}
		if image == nil {
			return ErrRecoveryCorrupt
		}
		if stored != g {
			return ErrAntiDistillationEpoch
		}
		if h.StandbyPosition != 0 {
			tail, stamp, err := s.load(ctx, tx, "standby", h)
			if err != nil {
				return err
			}
			if tail == nil || stamp != g {
				return ErrRecoveryHandoff
			}
			out.ReceiverWatermark = tail.Header.Watermark
		}
		out.Quality = "warm"
		if h.ReceiverGap {
			out.Quality = "dirty_shadow"
		}
		if err := s.receipt(ctx, tx, id, *h, out.Quality); err != nil {
			return err
		}
		out.SourcePosition = h.Position
		out.Image = image
		out.Generation = g
		out.Clean = !h.ReceiverGap
		h.Token++
		h.Heartbeat = time.Now().UnixNano()
		h.Writer = id
		h.Standby = ""
		h.ReceiverHeartbeat = 0
		h.ReceiverGap = false
		h.Phase = "active"
		h.StandbyPosition = 0
		h.Position = 0
		// Leave the prior sealed image as a physical full-copy base. Its
		// position has been consumed, so it cannot be claimed again.
		_, err := tx.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='standby'`, s.namespace)
		return err
	})
	return
}
func (s *RecoveryStore) Sync(ctx context.Context, id string, known RecoveryHead) (RecoveryHead, error) {
	return s.transaction(ctx, func(tx *sql.Tx, h *RecoveryHead, g AntiDistillationGeneration) error {
		if h.Writer != id && h.Standby != id {
			return ErrRecoveryOwnershipLost
		}
		if h.Token != known.Token {
			return ErrRecoveryFence
		}
		if h.Generation != g {
			// A handoff may already be sealed when the administrator releases
			// quarantines or resets history. The stopped old process is not
			// required to come back merely to re-seal a sanitized image.
			if h.Phase == "sealed" {
				image, sourceGen, x := s.load(ctx, tx, "source", h)
				if x != nil {
					return x
				}
				if image == nil {
					return ErrRecoveryHandoff
				}
				if g.Reset != sourceGen.Reset {
					image.Shards = [antidistill.WarmShards]antidistill.WarmShard{}
				} else {
					for i := range image.Shards {
						for j := range image.Shards[i].Groups {
							image.Shards[i].Groups[j].Q = nil
						}
					}
				}
				h.Generation = g
				h.StandbyPosition = 0
				parts, _, x := s.encode("source", image, *h, true)
				if x != nil {
					return x
				}
				if x = s.writeParts(ctx, tx, "source", parts); x != nil {
					return x
				}
				h.Position++
				_, x = tx.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='standby'`, s.namespace)
				return x
			}
			h.Generation = g
			h.Position = 0
			h.StandbyPosition = 0
			// A stale image cannot resurrect a release. A new source snapshot
			// must be supplied before a pending handoff may finish.
			_, err := tx.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1`, s.namespace)
			return err
		}
		return nil
	})
}

// Cancel lets the authoritative old owner resume after an aborted deployment.
// Receiver receipts belong to the canceled handoff and must not be reused.
func (s *RecoveryStore) Cancel(ctx context.Context, id string, token int64) (RecoveryHead, error) {
	return s.transaction(ctx, func(tx *sql.Tx, h *RecoveryHead, g AntiDistillationGeneration) error {
		if h.Writer != id || h.Token != token {
			return ErrRecoveryFence
		}
		if h.Phase == "active" {
			return nil
		}
		if h.Phase != "handoff" && h.Phase != "sealed" {
			return ErrRecoveryHandoff
		}
		h.Standby = ""
		h.ReceiverHeartbeat = 0
		h.ReceiverGap = false
		h.StandbyPosition = 0
		h.Phase = "active"
		h.Token++
		h.Generation = g
		h.Heartbeat = time.Now().UnixNano()
		_, err := tx.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1 AND lane='standby'`, s.namespace)
		return err
	})
}
func (s *RecoveryStore) Abandon(ctx context.Context, id string, token int64) (RecoveryHead, error) {
	return s.transaction(ctx, func(tx *sql.Tx, h *RecoveryHead, g AntiDistillationGeneration) error {
		if h.Standby != id || h.Token != token {
			return ErrRecoveryFence
		}
		if h.Phase == "sealed" {
			// Explicit emergency cold adoption: never discard a healthy
			// complete transfer. A malformed or absent sealed source cannot
			// be repaired by waiting for a writer that has already drained.
			image, stamp, loadErr := s.load(ctx, tx, "source", h)
			if loadErr != nil && !errors.Is(loadErr, ErrRecoveryCorrupt) {
				return loadErr
			}
			corrupt := loadErr != nil || image == nil || stamp != g
			if !corrupt && h.StandbyPosition > 0 {
				tail, generation, tailErr := s.load(ctx, tx, "standby", h)
				if tailErr != nil && !errors.Is(tailErr, ErrRecoveryCorrupt) {
					return tailErr
				}
				corrupt = tailErr != nil || tail == nil || generation != g
			}
			if !corrupt {
				return ErrRecoveryHandoff
			}
		} else if h.Phase != "handoff" || time.Since(time.Unix(0, h.Heartbeat)) < RecoveryWriterTimeout {
			return ErrRecoveryHandoff
		}
		h.Token++
		h.Writer = id
		h.Standby = ""
		h.ReceiverHeartbeat = 0
		h.ReceiverGap = false
		h.Phase = "active"
		h.Position = 0
		h.StandbyPosition = 0
		h.Heartbeat = time.Now().UnixNano()
		h.Generation = g
		_, err := tx.ExecContext(ctx, `DELETE FROM anti_distill_recovery_parts WHERE namespace=$1`, s.namespace)
		return err
	})
}

// Keep the lease live without generating a new recovery position for a quiet
// source. This never changes the receiver's idea of the last durable evidence.
func (s *RecoveryStore) Heartbeat(ctx context.Context, id string, known RecoveryHead, standby bool) (RecoveryHead, error) {
	return s.transaction(ctx, func(_ *sql.Tx, h *RecoveryHead, g AntiDistillationGeneration) error {
		if h.Token != known.Token {
			return ErrRecoveryFence
		}
		if h.Generation != g || known.Generation != g {
			return ErrAntiDistillationEpoch
		}
		if standby {
			if h.Standby != id || h.Phase != "handoff" && h.Phase != "sealed" {
				return ErrRecoveryFence
			}
			h.ReceiverHeartbeat = time.Now().UnixNano()
		} else {
			if h.Writer != id || h.Phase == "sealed" {
				return ErrRecoveryFence
			}
			h.Heartbeat = time.Now().UnixNano()
		}
		return nil
	})
}
