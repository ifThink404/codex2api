package database

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A flush owns the only database connection in this test. A cold or
// invalidated scope cache must never borrow another one from the pool.
func TestUsageFlushUsesTransactionForScopeLookups(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	db.conn.SetMaxOpenConns(1)
	db.conn.SetMaxIdleConns(1)
	ctx := t.Context()
	opts := APIKeyInput{Name: "test", Key: "local-scope-fixture", Limits: APIKeyLimits{ScopeLimits: []APIKeyScopeLimit{
		{ScopeType: APIKeyScopeTypeAccount, ScopeID: 33, QuotaRequests: 400},
	}}}
	id, err := db.InsertAPIKeyWithOptions(ctx, opts)
	require.NoError(t, err)
	entries := []usageLogEntry{
		{APIKeyID: id, AccountID: 33, StatusCode: 200, Endpoint: "/v1/responses", Model: "test", TotalTokens: 25, UserBilled: 0.05, StoreUsageLog: true},
		{APIKeyID: id, AccountID: 33, StatusCode: 499, Endpoint: "/v1/responses", Model: "test", TotalTokens: 80, UserBilled: 9, StoreUsageLog: true},
	}
	for i := 1; i <= 3; i++ {
		if i == 3 {
			db.InvalidateScopeQuotaKeyCache()
		}
		one, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := db.insertUsageLogBatch(one, entries)
		cancel()
		require.NoError(t, err)
		counts, err := db.ListAPIKeyScopeCounters(ctx, id)
		require.NoError(t, err)
		counter := counts[APIKeyScopeCounterKey{ScopeType: APIKeyScopeTypeAccount, ScopeID: 33}]
		require.Equal(t, int64(i), counter.UsedRequests)
		require.Equal(t, int64(25*i), counter.UsedTokens)
		require.InDelta(t, float64(i)*0.05, counter.UsedCost, 1e-10)
	}
	logs, err := db.ListRecentUsageLogs(ctx, 10)
	require.NoError(t, err)
	require.Len(t, logs, 3) // The recent-usage view intentionally omits canceled requests.
	var persisted int
	require.NoError(t, db.conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM usage_logs WHERE api_key_id=$1", id).Scan(&persisted))
	require.Equal(t, 6, persisted)
}

func TestSessionPolicyIdentityWaitsOutsideSQLitePool(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	ctx := t.Context()
	owner := strings.Repeat("e", 64)
	existing := strings.Repeat("b", 64)
	added := strings.Repeat("c", 64)
	require.NoError(t, db.RecordSessionPolicyLockIdentity(ctx, owner, "cyber", existing))
	require.NotNil(t, db.sqliteWriteSem)
	func() {
		db.sqliteWriteSem <- struct{}{}
		defer func() { <-db.sqliteWriteSem }()
		// A persisted identity is still a read-only fast path.
		ready, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		require.NoError(t, db.RecordSessionPolicyLockIdentity(ready, owner, "cyber", existing))
		blocked, stop := context.WithTimeout(ctx, 50*time.Millisecond)
		defer stop()
		require.ErrorIs(t, db.RecordSessionPolicyLockIdentity(blocked, owner, "cyber", added), context.DeadlineExceeded)
	}()
	keys, err := db.SessionPolicyLockKeys(ctx, owner, "", "cyber")
	require.NoError(t, err)
	require.Equal(t, []string{existing}, keys)
	require.NoError(t, db.RecordSessionPolicyLockIdentity(ctx, owner, "cyber", added))
	keys, err = db.SessionPolicyLockKeys(ctx, owner, "", "cyber")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{existing, added}, keys)
}

type scopeReadProbe struct {
	*sql.DB
	calls      int
	fail       error
	invalidate func()
}

func (p *scopeReadProbe) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	p.calls++
	if p.fail != nil {
		return nil, p.fail
	}
	rows, err := p.DB.QueryContext(ctx, query, args...)
	if p.invalidate != nil {
		p.invalidate()
	}
	return rows, err
}

func TestUsageScopeLookupRetriesAndRespectsInvalidation(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	ctx := t.Context()
	empty, err := db.InsertAPIKey(ctx, "ordinary", "local-ordinary")
	require.NoError(t, err)
	id, err := db.InsertAPIKeyWithOptions(ctx, APIKeyInput{Name: "limited", Key: "local-limited", Limits: APIKeyLimits{ScopeLimits: []APIKeyScopeLimit{
		{ScopeType: APIKeyScopeTypeAccount, ScopeID: 33, QuotaTokens: 400},
	}}})
	require.NoError(t, err)
	probe := &scopeReadProbe{DB: db.conn, fail: context.DeadlineExceeded}
	// A read error must abort accounting. Publishing an empty cache or
	// ignoring the error undercounts all subsequent scoped charges.
	err = db.applyAPIKeyScopeCountersWithExec(ctx, probe, []usageLogEntry{{APIKeyID: id, AccountID: 33, StatusCode: 200}})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, 1, probe.calls)
	probe.fail = nil
	probe.invalidate = db.InvalidateScopeQuotaKeyCache
	keys, err := db.scopeQuotaKeyIDs(ctx, probe)
	require.NoError(t, err)
	require.Contains(t, keys, id)
	require.NotContains(t, keys, empty)
	require.Equal(t, 2, probe.calls)
	probe.invalidate = nil
	// The concurrent invalidation prevents publishing an obsolete result.
	keys, err = db.scopeQuotaKeyIDs(ctx, probe)
	require.NoError(t, err)
	require.Contains(t, keys, id)
	require.Equal(t, 3, probe.calls)
	_, err = db.scopeQuotaKeyIDs(ctx, probe)
	require.NoError(t, err)
	require.Equal(t, 3, probe.calls)
	db.InvalidateScopeQuotaKeyCache()
	_, err = db.scopeQuotaKeyIDs(ctx, probe)
	require.NoError(t, err)
	require.Equal(t, 4, probe.calls)
}
