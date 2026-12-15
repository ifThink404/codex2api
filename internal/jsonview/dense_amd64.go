//go:build amd64 && !purego

package jsonview

import (
	"math/bits"
	"unsafe"
)

// The mask primitive only reads the verified 64-byte block.
const denseQuoteScanAvailable = true

//go:noescape
func jsonQuoteSlashMasks(block *byte) (quotes, slashes uint64)

// start follows an escaped quote. A quote preceded by exactly one backslash
// is always escaped. For the rare remaining quotes preceded by backslashes,
// check the parity of the complete run, including across block boundaries.
// Resume IndexByte after 4 KiB in case the rest of the text is sparse.
func scanDenseJSONQuotes(raw string, start int) (next int, closed bool) {
	pos := start
	var prev uint64
	limit := start + min(len(raw)-start, 4<<10)
	for pos+64 <= limit {
		quotes, slashes := jsonQuoteSlashMasks(unsafe.StringData(raw[pos : pos+64]))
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
