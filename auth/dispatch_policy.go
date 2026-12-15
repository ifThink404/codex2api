package auth

import (
	"strings"
	"sync/atomic"
)

// DispatchPolicy selects which usage windows fence a request.
// Standard models keep the existing 5h/7d account-level gates.
// Spark requests ignore those gates and only look at the independent spark window.
type DispatchPolicy struct {
	model           string
	siwc            *siwcDispatchIdentity
	intervalBlocked *atomic.Bool
	// Optional server-side preference if the live SW binding expired.
	restoredSIWCOwner int64
	spark             bool
	nativeCapability  bool
	// Set only after a server-side binding lookup, never from a client flag.
	intervalSticky bool
	// An existing request reacquiring its parked execution slot is not a new dispatch.
	resumeReservation bool
}

// WithSIWCSessionOwner carries the server's routing decision by value. Keep
// the regular per-request SIWC identity allocation unchanged.
func (p DispatchPolicy) WithSIWCSessionOwner(restored int64, native bool) DispatchPolicy {
	p.restoredSIWCOwner, p.nativeCapability = restored, native
	return p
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
