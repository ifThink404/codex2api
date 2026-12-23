package proxy

import (
	"strconv"
	"strings"

	"github.com/codex2api/database"
	"github.com/google/uuid"
)

// Fill the log column from identities already resolved for this request. This
// never changes request headers, affinity, account selection or upstream state.
func supplementUsageSessionPrefix(snapshot *usageRequestDiagnostics, input *database.UsageLogInput) {
	if snapshot.SessionIDPrefix != "" {
		input.SessionIDPrefix = snapshot.SessionIDPrefix
		input.SessionIDPrefixSource = snapshot.SessionIDPrefixSource
		return
	}
	setUUID := func(value, source string) bool {
		if !validSessionGraphUUID(value) {
			return false
		}
		snapshot.SessionIDPrefix = strings.ToLower(value[:8])
		snapshot.SessionIDPrefixSource = source
		return true
	}
	if snapshot.Resolved != nil && snapshot.Resolved.Stable {
		setUUID(snapshot.Resolved.RootID, "resolved")
	}
	if snapshot.SessionIDPrefix == "" && snapshot.Upstream != nil && snapshot.Upstream.OutboundIdentity != nil {
		identity := snapshot.Upstream.OutboundIdentity
		for _, headers := range []*OutboundHeaderDiagnostic{identity.HTTP, identity.WSHandshake} {
			if headers == nil {
				continue
			}
			if setUUID(headers.Headers["Session-Id"], "upstream") {
				break
			}
		}
	}
	if snapshot.SessionIDPrefix == "" {
		key, source := snapshot.CorrelationID, "request"
		if snapshot.Resolved != nil && snapshot.Resolved.Stable && snapshot.Resolved.AffinityKeyHash != "" {
			key, source = snapshot.Resolved.AffinityKeyHash, "generated"
		}
		if key == "" {
			key = input.RequestID
		}
		if key != "" {
			id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("usage-session-prefix:"+strconv.FormatInt(input.APIKeyID, 10)+":"+key))
			setUUID(id.String(), source)
		}
	}
	input.SessionIDPrefix = snapshot.SessionIDPrefix
	input.SessionIDPrefixSource = snapshot.SessionIDPrefixSource
}
