//go:build arm64 && !purego

package jsonview

const denseQuoteScanAvailable = true

// The first two bytes are lookbehind. Return only complete blocks in which
// every quote was preceded by exactly one reverse solidus.
//
//go:noescape
func skipEscapedQuotes(s string) int

func scanDenseJSONQuotes(raw string, start int) (int, bool) {
	return start + skipEscapedQuotes(raw[start-2:start+min(len(raw)-start, 4<<10)]), false
}
