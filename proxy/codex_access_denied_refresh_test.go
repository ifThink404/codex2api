package proxy

import (
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

var accessDeniedMatchBenchmarkResult bool

func BenchmarkCodexAccessDeniedFilter(b *testing.B) {
	large := []byte(`{"detail":{"message":"` + strings.Repeat("x", 1<<20) + `"}}`)
	for _, tc := range []struct {
		name   string
		status int
		body   []byte
	}{
		{"success_small", 200, []byte(`{"ok":true}`)},
		{"success_large", 200, large},
		{"other_error_large", 503, large},
		{"unrelated_403", 403, []byte(`{"detail":{"error_code":"permission_denied"}}`)},
		{"matching_403", 403, []byte(`{"detail":{"error_code":"access_denied"}}`)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				accessDeniedMatchBenchmarkResult = isCodexAccessDenied(tc.status, tc.body)
			}
		})
	}
}

func TestCodexAccessDeniedRefreshExactErrorMatch(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   bool
	}{
		{403, `{"detail":{"error_code":"access_denied"}}`, true},
		{403, `{"detail":{"error_code":"ACCESS_\u0044ENIED"}}`, true},
		{403, `{"error":{"detail":{"error_code":"access_denied"}}}`, true},
		{403, `{"response":{"error":{"detail":{"error_code":"access_denied"}}}}`, true},
		{401, `{"detail":{"error_code":"access_denied"}}`, false},
		{200, `{"detail":{"error_code":"access_denied"}}`, false},
		{403, `{"detail":{"error_code":"subscription_sharing_user_not_eligible"}}`, false},
		{403, `{"error":{"message":"access_denied"}}`, false},
		{403, `<html>access_denied</html>`, false},
		{403, `{"detail":{"error_code":"access_denied"}`, false},
	} {
		require.Equal(t, tc.want, isCodexAccessDenied(tc.status, []byte(tc.body)), tc.body)
	}
}
