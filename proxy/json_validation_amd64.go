//go:build amd64 && !purego

package proxy

import "math/bits"

const denseQuoteScanAvailable = true

//go:noescape
func jsonQuoteSlashMasks(block *[64]byte) (quotes, slashes uint64)

// start follows an escaped quote. A quote preceded by exactly one backslash
// is always escaped. For the rare remaining quotes preceded by backslashes,
// check the parity of the complete run, including across block boundaries.
// Resume IndexByte after 4 KiB in case the rest of the text is sparse.
func scanDenseJSONQuotes(raw []byte, start int) (next int, closed bool) {
	pos := start
	var prev uint64
	limit := start + min(len(raw)-start, 4<<10)
	for pos+64 <= limit {
		quotes, slashes := jsonQuoteSlashMasks((*[64]byte)(raw[pos:]))
		preceded := slashes<<1 | prev>>63
		twoBefore := slashes<<2 | prev>>62
		for possible := quotes & (^preceded | twoBefore); possible != 0; possible &= possible - 1 {
			bit := bits.TrailingZeros64(possible)
			end := pos + bit
			if preceded&(uint64(1)<<bit) == 0 {
				return end + 1, true
			}
			i := end - 1
			for i >= 0 && raw[i] == '\\' {
				i--
			}
			if (end-1-i)%2 == 0 {
				return end + 1, true
			}
		}
		prev = slashes
		pos += 64
	}
	return pos, false
}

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
