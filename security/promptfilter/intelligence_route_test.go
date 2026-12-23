package promptfilter

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIntelligenceRouteRequiresExplicitConfiguration(t *testing.T) {
	for _, raw := range []string{"", `{"intelligence":{"enabled":true,"model_enabled":true}}`, `{"intelligence":{"model_route":"auto"}}`} {
		cfg, err := ParseAdvancedConfig(raw)
		require.NoError(t, err)
		require.Empty(t, cfg.Intelligence.ModelRoute)
	}
	for _, route := range []string{"siwc", "native", "bps"} {
		cfg, err := ParseAdvancedConfig(`{"intelligence":{"model_route":"` + route + `"}}`)
		require.NoError(t, err)
		require.Equal(t, route, cfg.Intelligence.ModelRoute)
	}
}
