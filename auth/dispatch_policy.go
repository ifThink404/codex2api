package auth

import (
	"strings"
	"sync/atomic"
)

// DispatchPolicy selects which usage windows fence a request.
// Standard models keep the existing 5h/7d account-level gates.
// Spark requests ignore those gates and only look at the independent spark window.
type DispatchPolicy struct {
	spark bool
	model string
	siwc  *siwcDispatchIdentity
	// Set only after a server-side binding lookup, never from a client flag.
	intervalSticky  bool
	intervalBlocked *atomic.Bool
	// An existing request reacquiring its parked execution slot is not a new dispatch.
	resumeReservation bool
}

var (
	DispatchPolicyStandard = DispatchPolicy{}
	DispatchPolicySpark    = DispatchPolicy{spark: true}
)

func (p DispatchPolicy) IsSpark() bool { return p.spark }

func (p DispatchPolicy) Model() string { return p.model }

// The model travels with this request, never as mutable account-global state.
func (p DispatchPolicy) WithModel(model string) DispatchPolicy {
	p.model = strings.ToLower(strings.TrimSpace(model))
	return p
}
