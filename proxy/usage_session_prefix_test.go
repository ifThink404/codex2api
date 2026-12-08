package proxy

import (
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestUsageSessionPrefixFillsAfterOutboundDiagnosticsAreLoaded(t *testing.T) {
	request := transportTestContext()
	captureUsageRequestIngress(request, []byte(`{"model":"gpt-6.1-sol","input":"hello"}`))
	input := &database.UsageLogInput{StatusCode: 200, UpstreamDiagnostics: `{"outbound_identity":{"http":{"headers":{"Session-Id":"01944eab-8fbf-7d77-a1b4-590ec2955b53"}}}}`}
	populateUsageRequestDiagnostics(request, input)
	require.Equal(t, "01944eab", input.SessionIDPrefix)
	require.Equal(t, "upstream", input.SessionIDPrefixSource)
	require.Equal(t, "upstream", gjson.Get(input.RequestDiagnostics, "session_id_prefix_source").String())
	require.Empty(t, request.GetHeader("Session-Id"), "a log fallback must not inject client identity")
}

func TestUsageSessionPrefixFillsFromResolvedAndActualUpstream(t *testing.T) {
	const root = "01a09012-b9de-7b40-a04b-612ef4dc3d7d"
	const outbound = "01944eab-8fbf-7d77-a1b4-590ec2955b53"
	for _, tc := range []struct {
		name, inbound, resolved string
		stable, handshake       bool
		want, source            string
	}{
		{"original wins", "aaaaaaaa", root, true, false, "aaaaaaaa", ""},
		{"resolved cache identity", "", root, true, false, "01a09012", "resolved"},
		{"actual upstream", "", "", false, false, "01944eab", "upstream"},
		{"WS handshake", "", "", false, true, "01944eab", "upstream"},
		{"conflicting root is not adopted", "", root, false, false, "01944eab", "upstream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := &OutboundHeaderDiagnostic{Headers: map[string]string{"Session-Id": outbound}}
			identity := &outboundIdentityDiagnostic{HTTP: headers}
			if tc.handshake {
				identity.HTTP, identity.WSHandshake = nil, headers
			}
			snapshot := &usageRequestDiagnostics{SessionIDPrefix: tc.inbound, Resolved: &usageRequestResolution{RootID: tc.resolved, Stable: tc.stable}, Upstream: &UpstreamTransportDiagnostic{OutboundIdentity: identity}}
			input := &database.UsageLogInput{}
			supplementUsageSessionPrefix(snapshot, input)
			require.Equal(t, tc.want, input.SessionIDPrefix)
			require.Equal(t, tc.source, input.SessionIDPrefixSource)
			require.Equal(t, input.SessionIDPrefixSource, snapshot.SessionIDPrefixSource)
			require.Equal(t, tc.resolved, snapshot.Resolved.RootID, "logging must not rewrite the routing identity")
		})
	}
}

func TestUsageSessionPrefixGeneratedFallbackIsStableAndScoped(t *testing.T) {
	fill := func(key int64, request string, stable bool) (string, string) {
		snapshot := &usageRequestDiagnostics{CorrelationID: request, Resolved: &usageRequestResolution{Stable: stable, AffinityKeyHash: "existing-affinity-hash"}}
		input := &database.UsageLogInput{APIKeyID: key}
		supplementUsageSessionPrefix(snapshot, input)
		require.Regexp(t, "^[0-9a-f]{8}$", input.SessionIDPrefix)
		return input.SessionIDPrefix, input.SessionIDPrefixSource
	}
	first, source := fill(7, "request-a", true)
	second, _ := fill(7, "request-b", true)
	otherOwner, _ := fill(8, "request-a", true)
	require.Equal(t, "generated", source)
	require.Equal(t, first, second)
	require.NotEqual(t, first, otherOwner)
	one, source := fill(7, "request-a", false)
	retry, _ := fill(7, "request-a", false)
	otherRequest, _ := fill(7, "request-b", false)
	require.Equal(t, "request", source)
	require.Equal(t, one, retry)
	require.NotEqual(t, one, otherRequest)
}
