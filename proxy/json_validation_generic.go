//go:build !amd64 || purego

package proxy

const denseQuoteScanAvailable = false

func scanDenseJSONQuotes(_ []byte, start int) (int, bool) { return start, false }

func validJSONStringInterior(s []byte) bool { return validJSONStringInteriorScalar(s) }
