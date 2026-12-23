package proxy

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/swgateway"
	"github.com/tidwall/gjson"
)

var activeSWGatewaySampler atomic.Pointer[swgateway.Sampler]

// RunSWGatewaySampler binds the sampler to the service's lifetime. A request
// cannot start a worker and disabling/shutting down drops pending raw data.
func RunSWGatewaySampler(ctx context.Context, publish func(context.Context, []swgateway.Observation) error) {
	if ctx == nil || publish == nil {
		return
	}
	sampler := swgateway.New()
	if !activeSWGatewaySampler.CompareAndSwap(nil, sampler) {
		return
	}
	defer activeSWGatewaySampler.CompareAndSwap(sampler, nil)
	sampler.Run(ctx, publish)
}

func siwcGatewayKey(ctx context.Context, a *auth.Account, credential *auth.SIWCCredentials) swgateway.Key {
	// The actual credential row must belong to the requested parent. A
	// lease, when present, must name that very same grant. A stale default,
	// current UI selection, label, shared subject or exit proves nothing.
	if a == nil || credential == nil || credential.RegistrationAccountID <= 0 ||
		a.ID() != credential.RegistrationAccountID || credential.RegistrationID == "" {
		return swgateway.Key{}
	}
	if lease := auth.SIWCAgentFromContext(ctx); lease != nil && (lease.ParentAccountID != a.ID() || lease.RegistrationID != credential.RegistrationID) {
		return swgateway.Key{}
	}
	return swgateway.Key{AccountID: credential.RegistrationAccountID, RegistrationID: credential.RegistrationID}
}

func observeSWGatewayHeaders(ctx context.Context, a *auth.Account, credential *auth.SIWCCredentials, headers http.Header, transport string) {
	lines := headers.Values("Set-Cookie")
	if len(lines) == 0 {
		return
	}
	if sampler := activeSWGatewaySampler.Load(); sampler != nil {
		sampler.Observe(siwcGatewayKey(ctx, a, credential), transport, lines, time.Now())
	}
}

// Invoked only for the already classified codex.response.metadata frame of an
// active peer socket. Never scan output text, tool data or synthetic SSE.
func observeSWGatewayMetadata(key swgateway.Key, data []byte, received time.Time) {
	sampler := activeSWGatewaySampler.Load()
	if sampler == nil || key.RegistrationID == "" || len(data) > 64<<10 || !gjson.ValidBytes(data) {
		return
	}
	var lines []string
	gjson.Get(borrowedJSONString(data), "headers").ForEach(func(k, v gjson.Result) bool {
		if !strings.EqualFold(k.String(), "set-cookie") {
			return true
		}
		if v.Type == gjson.String {
			lines = append(lines, v.Str)
		} else if v.IsArray() {
			v.ForEach(func(_, value gjson.Result) bool {
				if value.Type == gjson.String {
					lines = append(lines, value.Str)
				}
				return true
			})
		}
		return false
	})
	if len(lines) > 0 {
		sampler.Observe(key, "websocket", lines, received)
	}
}
