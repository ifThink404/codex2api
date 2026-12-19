//go:build amd64 && !purego

package jsonview

import "math/bits"

// jsonStringSpecials marks quotes, reverse solidi and bytes below 0x20.
// SSE2 is part of the amd64 baseline. Only complete 64-byte blocks enter it.
//
//go:noescape
func jsonStringSpecials(block *[64]byte) uint64

func validJSONStringInterior(s []byte) bool {
	for len(s) >= 64 {
		mask := jsonStringSpecials((*[64]byte)(s))
		consumed := 0
		for mask != 0 {
			i := bits.TrailingZeros64(mask)
			mask &= mask - 1
			if i < consumed {
				continue
			}
			if s[i] != '\\' {
				return false
			}
			n := validJSONEscapeSize(s[i:])
			if n == 0 {
				return false
			}
			consumed = i + n
		}
		s = s[max(64, consumed):]
	}
	return validJSONStringInteriorScalar(s)
}
