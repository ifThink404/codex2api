package admin

import (
	"reflect"
	"testing"

	"github.com/codex2api/database"
)

func TestAPIKeyPlanDenySanitization(t *testing.T) {
	limits := sanitizeAPIKeyLimits(database.APIKeyLimits{
		PlanAllow: []string{" Pro ", "prolite"},
		PlanDeny:  []string{" PLUS ", "plus", "unknown", "PRO"},
	})
	if !reflect.DeepEqual(limits.PlanDeny, []string{"plus", "pro"}) {
		t.Fatalf("deny list = %#v", limits.PlanDeny)
	}
	if !reflect.DeepEqual(limits.PlanAllow, []string{"pro", "prolite"}) {
		t.Fatalf("allow list = %#v", limits.PlanAllow)
	}
	if !reflect.DeepEqual(newPublicAPIKeyLimits(limits).PlanDeny, limits.PlanDeny) {
		t.Fatal("key owner cannot see the effective deny restriction")
	}
}
