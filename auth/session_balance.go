package auth

import (
	"math/bits"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
)

func (s *Store) GetSessionBalanceMode() string {
	if s != nil {
		if mode, ok := s.sessionBalanceMode.Load().(string); ok {
			return database.NormalizeSessionBalanceMode(mode, false)
		}
	}
	return database.SessionBalanceDefault
}

func (s *Store) SetSessionBalanceMode(mode string) {
	if s != nil {
		s.sessionBalanceMode.Store(database.NormalizeSessionBalanceMode(mode, false))
	}
}

type freshSessionBalance struct {
	mode  string
	usage map[int64]sessionBalanceUsage
	// Present only when the caller holds freshSessionBalanceMu. Remote checks
	// release it; the next local comparison refreshes the session snapshot.
	runExternal func(func())
	refresh     func()
}

type sessionBalanceUsage struct {
	sessions int64
	limit    int64
	idleTTL  time.Duration // Nonzero only for immediately admitted hard session limits.
}

type sessionBalanceLoad struct {
	occupied     int64
	active       int64
	sessions     int64
	requestLimit int64
	sessionLimit int64
}

// These are the same keys AdmitAccountSession intentionally does not count.
// Comparing persistent session counts for them never observes the selections
// we just made and drives the lowest-count account all the way to its limit.
func sessionBalanceCountsKey(key string) bool {
	return strings.TrimSpace(key) != "" && affinityKeyCountsForBalance(key)
}

// Also used for bindings restored by older clients. Keep exactly the same
// exclusions as the former scan, including for legacy unnormalized keys.
func affinityKeyCountsForBalance(key string) bool {
	_, related := RelatedSessionRootKey(key)
	return !related && !isProcessLocalSessionAffinityKey(key) && !isSessionAccountingBypassKey(key)
}

func (s *Store) freshSessionBalanceForKey(key, mode string) *freshSessionBalance {
	if mode == database.SessionBalanceDefault {
		return nil
	}
	b := &freshSessionBalance{mode: mode}
	if !sessionBalanceCountsKey(key) {
		// Slot reservation is atomic and immediately visible even before bind,
		// also covering anonymous/unstable/background requests. No session scan
		// or shared-cache hydration is needed for these uncounted requests.
		b.mode = database.SessionBalanceWindow
		return b
	}
	b.usage = s.accountSessionBalanceSnapshot(s.Accounts(), time.Now())
	return b
}

func (b *freshSessionBalance) load(account *Account, limit int64) sessionBalanceLoad {
	u := b.usage[account.DBID]
	load := sessionBalanceLoad{occupied: accountOccupiedRequests(account), active: atomic.LoadInt64(&account.ActiveRequests), sessions: u.sessions, requestLimit: max(1, limit), sessionLimit: u.limit}
	if load.sessionLimit <= 0 {
		// Without a hard session limit the affinity binding is recorded later.
		// Include occupied slots as conservative temporary pressure throughout
		// that gap; normal release/buffer expiry already drops this pressure.
		load.sessionLimit = load.requestLimit
		const maxCount = int64(1<<63 - 1)
		load.sessions = min(max(0, load.sessions), maxCount-max(0, load.occupied)) + max(0, load.occupied)
	}
	return load
}

// compare keeps the balancing policy identical across indexed and legacy
// selection. Health tiers and operator priorities are compared by the caller.
func (b *freshSessionBalance) compare(a, c sessionBalanceLoad) int {
	if b.mode == database.SessionBalanceSession {
		// A low session count is not spare execution capacity when other turns
		// or buffer reservations already occupy the account. Use the higher of
		// the two utilization ratios before the session-mode tie breakers.
		an, ad := sessionBalancePressure(a)
		cn, cd := sessionBalancePressure(c)
		if order := compareSessionUtilization(an, ad, cn, cd); order != 0 {
			return order
		}
	}
	left := [3][2]int64{{a.occupied, a.requestLimit}, {a.active, a.requestLimit}, {a.sessions, a.sessionLimit}}
	right := [3][2]int64{{c.occupied, c.requestLimit}, {c.active, c.requestLimit}, {c.sessions, c.sessionLimit}}
	if b.mode == database.SessionBalanceSession {
		left[0], left[1], left[2] = left[2], left[0], left[1]
		right[0], right[1], right[2] = right[2], right[0], right[1]
	}
	for i := range left {
		if order := compareSessionUtilization(left[i][0], left[i][1], right[i][0], right[i][1]); order != 0 {
			return order
		}
	}
	return 0
}

func sessionBalancePressure(load sessionBalanceLoad) (int64, int64) {
	if compareSessionUtilization(load.occupied, load.requestLimit, load.sessions, load.sessionLimit) > 0 {
		return load.occupied, load.requestLimit
	}
	return load.sessions, load.sessionLimit
}

// Compare exact fractions, without floating-point rounding or int64 product
// overflow for large configured limits. Constant work, no allocations.
func compareSessionUtilization(a, aLimit, b, bLimit int64) int {
	ah, al := bits.Mul64(uint64(max(0, a)), uint64(max(1, bLimit)))
	bh, bl := bits.Mul64(uint64(max(0, b)), uint64(max(1, aLimit)))
	if ah < bh || ah == bh && al < bl {
		return -1
	}
	if ah > bh || ah == bh && al > bl {
		return 1
	}
	return 0
}
