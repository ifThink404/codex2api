//go:build (!amd64 && !arm64) || purego

package jsonview

const denseQuoteScanAvailable = false

func scanDenseJSONQuotes(_ string, start int) (int, bool) { return start, false }
