package jsonview

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math/bits"
	"sync"
)

// Validation-only projection. Replace a long, syntactically valid JSON string with ""
// while leaving its quotes and every other byte of JSON grammar unchanged.
// This private scratch buffer is never used by a reader of protocol fields.
func validationSkeleton(raw []byte, scratch []byte) []byte {
	budget := cap(scratch)
	out := scratch
	// Read-only for this scan. No string escapes the validator.
	text := Borrow(raw)
	last, cursor := 0, 0
	for cursor < len(raw) {
		if cursor-last > budget {
			return raw
		}
		n := bytes.IndexByte(raw[cursor:], '"')
		if n < 0 {
			break
		}
		start := cursor + n
		end := QuoteEnd(text, start)
		if end < 0 {
			return raw
		}
		if end-start >= 1024 {
			if raw[end-1] != '"' || !validJSONStringInterior(raw[start+1:end-1]) || len(out)+start+1-last > budget {
				return raw
			}
			out = append(out, raw[last:start+1]...)
			last = end - 1
		}
		cursor = end
	}
	if last == 0 || len(out)+len(raw)-last > budget {
		return raw
	}
	return append(out, raw[last:]...)
}

func jsonStringSpecialMask(word uint64) uint64 {
	const one uint64 = 0x0101010101010101
	const high uint64 = one * 0x80
	quote := word ^ (one * 0x22)
	slash := word ^ (one * 0x5c)
	controls := word & (one * 0xe0)
	return (((quote - one) & ^quote) | ((slash - one) & ^slash) | ((controls - one) & ^controls)) & high
}

func validJSONStringInteriorScalar(s []byte) bool {
	for len(s) >= 32 {
		m0 := jsonStringSpecialMask(binary.LittleEndian.Uint64(s))
		m1 := jsonStringSpecialMask(binary.LittleEndian.Uint64(s[8:]))
		m2 := jsonStringSpecialMask(binary.LittleEndian.Uint64(s[16:]))
		m3 := jsonStringSpecialMask(binary.LittleEndian.Uint64(s[24:]))
		if m0|m1|m2|m3 != 0 {
			switch {
			case m0 != 0:
				s = s[bits.TrailingZeros64(m0)/8:]
			case m1 != 0:
				s = s[8+bits.TrailingZeros64(m1)/8:]
			case m2 != 0:
				s = s[16+bits.TrailingZeros64(m2)/8:]
			default:
				s = s[24+bits.TrailingZeros64(m3)/8:]
			}
			break
		}
		s = s[32:]
	}
	for len(s) > 0 {
		for len(s) >= 8 {
			if mask := jsonStringSpecialMask(binary.LittleEndian.Uint64(s)); mask != 0 {
				off := bits.TrailingZeros64(mask) / 8
				ch := s[off]
				if ch == '\\' && off+1 < len(s) {
					switch s[off+1] {
					case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
						s = s[off+2:]
						continue
					}
				}
				s = s[off:]
				break
			}
			s = s[8:]
		}
		if len(s) == 0 {
			return true
		}
		ch := s[0]
		if ch < 0x20 || ch == '"' {
			return false
		}
		if ch != '\\' {
			s = s[1:]
			continue
		}
		n := validJSONEscapeSize(s)
		if n == 0 {
			return false
		}
		s = s[n:]
	}
	return true
}

// s starts with a reverse solidus inside a JSON string.
func validJSONEscapeSize(s []byte) int {
	if len(s) < 2 {
		return 0
	}
	switch s[1] {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		return 2
	case 'u':
		if len(s) < 6 {
			return 0
		}
		for _, v := range s[2:6] {
			if !(v >= '0' && v <= '9' || v >= 'A' && v <= 'F' || v >= 'a' && v <= 'f') {
				return 0
			}
		}
		return 6
	}
	return 0
}

var validationScratch = sync.Pool{New: func() any { return new([16 << 10]byte) }}

// ValidateLegacy preserves the original bounded projection for rollout control.
func ValidateLegacy(raw []byte, valid func([]byte) bool) bool {
	if len(raw) < 32<<10 {
		return valid(raw)
	}
	tmp := validationScratch.Get().(*[16 << 10]byte)
	projected := validationSkeleton(raw, tmp[:0])
	ok := valid(projected)
	clear(tmp[:])
	validationScratch.Put(tmp)
	return ok
}

const smallValidationScratch = 16 << 10
const largeValidationScratch = 128 << 10

var wideValidationScratch = sync.Pool{New: func() any { return new([largeValidationScratch]byte) }}

type validationProjection struct {
	data  []byte
	wide  *[largeValidationScratch]byte
	limit int
}

func (p *validationProjection) appendPart(part []byte) bool {
	size := len(p.data) + len(part)
	if size > p.limit {
		return false
	}
	if size > cap(p.data) {
		p.wide = wideValidationScratch.Get().(*[largeValidationScratch]byte)
		p.data = append(p.wide[:0], p.data...)
	}
	p.data = append(p.data, part...)
	return true
}

// The validator sees the same grammar with long strings replaced by "".
// Grow once, only when a real history contains enough structure to require it.
// Never allocate scratch in proportion to an unbounded request or expose it
// to a protocol reader.
func preparedValidationSkeleton(raw []byte, p *validationProjection) []byte {
	// Read-only for this scan. No string escapes the validator.
	text := Borrow(raw)
	last, cursor := 0, 0
	for cursor < len(raw) {
		// A late attachment often follows a sizable tool list or many small
		// history items. For MiB requests, use the existing bounded projection
		// budget before giving up. Smaller structural JSON keeps its early exit.
		if len(p.data)+cursor-last > p.limit || (last == 0 && cursor > smallValidationScratch && len(raw) < 1<<20) {
			return raw
		}
		n := bytes.IndexByte(raw[cursor:], '"')
		if n < 0 {
			break
		}
		start := cursor + n
		end := QuoteEnd(text, start)
		if end < 0 {
			return raw
		}
		if end-start >= 256 {
			if raw[end-1] != '"' || !validJSONStringInterior(raw[start+1:end-1]) || !p.appendPart(raw[last:start+1]) {
				return raw
			}
			last = end - 1
		}
		cursor = end
	}
	if last == 0 || !p.appendPart(raw[last:]) {
		return raw
	}
	return p.data
}

// Valid is equivalent to json.Valid. It retains no bytes after returning.
func Valid(raw []byte) bool { return Validate(raw, json.Valid) }

// Validate projects validated long strings to empty strings, retaining the
// complete JSON grammar for the supplied syntax validator. Never use the
// projection for application semantics. Fall back on any ambiguity.
func Validate(raw []byte, valid func([]byte) bool) bool {
	if len(raw) < 4<<10 {
		return valid(raw)
	}
	tmp := validationScratch.Get().(*[smallValidationScratch]byte)
	p := validationProjection{data: tmp[:0], limit: min(largeValidationScratch, max(smallValidationScratch, len(raw)/8))}
	projected := preparedValidationSkeleton(raw, &p)
	ok := valid(projected)
	if p.wide != nil {
		clear(tmp[:])
		clear(p.data)
		wideValidationScratch.Put(p.wide)
	} else {
		clear(p.data)
	}
	validationScratch.Put(tmp)
	return ok
}
