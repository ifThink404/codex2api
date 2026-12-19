//go:build !amd64 || purego

package jsonview

func validJSONStringInterior(s []byte) bool { return validJSONStringInteriorScalar(s) }
