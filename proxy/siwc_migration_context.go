package proxy

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/tidwall/gjson"
)

// Full-replay clients may omit previous_response_id. After migration, remember
// only hashes of newly generated output, scoped to the exact child credential.
// Use the existing bounded process-local cache; no history copy or storage I/O.
func siwcMigrationContextScope(ctx context.Context, owner string, accountID int64, credentialOwner string) (*passiveContextTokenCache, string) {
	epoch := outboundEpochFromContext(ctx)
	if epoch == nil || epoch.preview || epoch.handler == nil || !epoch.record.LossyContextRestart || epoch.record.UpstreamMode != "siwc" || epoch.record.AccountID != accountID || owner == "" || credentialOwner == "" {
		return nil, ""
	}
	scope := codexIdentityDigest("siwc-migration-context-v1", owner, epoch.key, strconv.FormatInt(accountID, 10), credentialOwner, strconv.FormatUint(epoch.record.FailoverCount, 10))
	return &epoch.handler.passiveContextTokens, scope
}

func siwcMigrationTokenVerifier(ctx context.Context, owner string, accountID int64, credentialOwner string, history []json.RawMessage) sessionContextTokenVerifier {
	known := siwcHistoryTokenVerifier(history)
	cache, scope := siwcMigrationContextScope(ctx, owner, accountID, credentialOwner)
	if cache == nil {
		return known
	}
	now := time.Now()
	return func(kind, token string) bool {
		if known != nil && known(kind, token) {
			return true
		}
		return kind == "encrypted_content" && cache.has(sessionContextTokenKey(scope, kind, token), now)
	}
}

func rememberSIWCMigratedOutputTokens(ctx context.Context, owner string, accountID int64, credentialOwner string, event []byte) {
	cache, scope := siwcMigrationContextScope(ctx, owner, accountID, credentialOwner)
	if cache == nil {
		return
	}
	now, count := time.Now(), 0
	gjson.GetBytes(event, "response.output").ForEach(func(_, item gjson.Result) bool {
		visitEncryptedItem(item, func(_ string, token string) {
			if token != "" && count < 4096 {
				count++
				cache.put(sessionContextTokenKey(scope, "encrypted_content", token), now)
			}
		})
		return count < 4096
	})
}
