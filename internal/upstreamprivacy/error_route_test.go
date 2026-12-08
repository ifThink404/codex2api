package upstreamprivacy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestErrorTextKeepsCauseAndCodeSuffix(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"subscription_sharing_usage_limit_exceeded", "codex_usage_limit_exceeded"},
		{"SUBSCRIPTION-SHARING_user_not_eligible", "codex_user_not_eligible"},
		{"Subscription Sharing quota exhausted", "codex quota exhausted"},
		{"sUbScRiPtIoNsHaRiNg_usage_limit_exceeded", "codex_usage_limit_exceeded"},
		{"subscription \t_-- sharing temporarily unavailable", "codex temporarily unavailable"},
		{"subscription expired", "codex expired"},
		{"SIWC_unsupported_capability: sWiC does not support tools", "codex_unsupported_capability: codex does not support tools"},
		{"CHATPASS_V2_scope_not_authorized", "codex_scope_not_authorized"},
		{"chatpass-v2 authorization unavailable", "codex authorization unavailable"},
		{`\u0053IWC and \u0073ubscription\u005fsharing`, "codex and codex"},
		{"The ChatGPT user is not eligible for subscription sharing.", "The ChatGPT user is not eligible for codex."},
		{"The upstream service is temporarily overloaded. Please try again in 30s", "The upstream service is temporarily overloaded. Please try again in 30s"},
		{"Field tools[2].name is required", "Field tools[2].name is required"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			require.Equal(t, tc.want, ErrorText(tc.input))
			require.Equal(t, tc.want, ErrorText(tc.want), "replacement must be idempotent")
			require.Equal(t, tc.input != tc.want, PrivateErrorRoute(tc.input))
		})
	}
}

func BenchmarkErrorTextOrdinary(b *testing.B) {
	const value = "Field tools[2].name is required"
	b.ReportAllocs()
	for b.Loop() {
		ErrorText(value)
	}
}
