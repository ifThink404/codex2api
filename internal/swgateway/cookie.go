// Package swgateway records passive, display-only SW gateway observations.
package swgateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxCookieBytes = 8192

type Key struct {
	AccountID      int64
	RegistrationID string
}

type Observation struct {
	Key
	Host         string
	ServerNumber int
	ObservedAt   time.Time
	Transport    string
	Deleted      bool
}

// Never retain a complete JWT or Set-Cookie. Only these bounded strings can
// survive the synchronous response-header callback. Expiry is based on when
// the peer sent the cookie, not the time the background sample is parsed.
type candidate struct {
	payload, maxAge, expires string
	received                 time.Time
	transport                string
}

func (c candidate) size() int { return len(c.payload) + len(c.maxAge) + len(c.expires) }

func base64Segment(s string) bool {
	if s == "" || len(s)%4 == 1 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func latestCookie(lines []string) (candidate, bool) {
	for i := len(lines) - 1; i >= 0; i-- {
		value, found := strings.CutPrefix(lines[i], "__oailb=")
		if !found {
			continue
		}
		var c candidate
		if len(lines[i]) > maxCookieBytes {
			return c, true
		}
		token, attrs, _ := strings.Cut(value, ";")
		if len(token) >= 2 && token[0] == '"' && token[len(token)-1] == '"' {
			token = token[1 : len(token)-1]
		}
		header, rest, ok := strings.Cut(token, ".")
		payload, sig, ok2 := strings.Cut(rest, ".")
		// This unsigned claim is an observation from the selected upstream.
		// The other compact-JWT segments need only pass syntax checks; they
		// neither establish a trust boundary nor need to be stored.
		if ok && ok2 && base64Segment(header) && base64Segment(sig) && payload != "" {
			c.payload = payload
		}
		for attrs != "" {
			var attr string
			attr, attrs, _ = strings.Cut(attrs, ";")
			name, val, _ := strings.Cut(strings.TrimSpace(attr), "=")
			switch {
			case strings.EqualFold(name, "Max-Age") && len(val) <= 20:
				c.maxAge = val
			case strings.EqualFold(name, "Expires") && len(val) <= 64:
				c.expires = val
			}
		}
		return c, true
	}
	return candidate{}, false
}

func (c candidate) parse(key Key) (Observation, bool) {
	result := Observation{Key: key, ObservedAt: c.received.UTC(), Transport: c.transport}
	// Match HTTP cookie expiry precedence. Only the two selected attributes
	// enter net/http parsing; neither the original token nor other attributes do.
	expiry, _ := http.ParseSetCookie("x=x; Max-Age=" + c.maxAge + "; Expires=" + c.expires)
	if expiry != nil && (expiry.MaxAge < 0 || expiry.MaxAge == 0 && !expiry.Expires.IsZero() && !expiry.Expires.After(c.received)) {
		result.Deleted = true
		return result, true
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c.payload)
	if err != nil || len(raw) == 0 {
		return Observation{}, false
	}
	// Require a unique, exact claim name. An opaque nested business field or
	// an ambiguous pair of host/exp claims must not identify a gateway.
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return Observation{}, false
	}
	var host string
	var exp json.RawMessage
	var haveHost bool
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return Observation{}, false
		}
		switch name {
		case "host":
			if haveHost || decoder.Decode(&host) != nil {
				return Observation{}, false
			}
			haveHost = true
		case "exp":
			if exp != nil || decoder.Decode(&exp) != nil {
				return Observation{}, false
			}
		default:
			var unused json.RawMessage
			if decoder.Decode(&unused) != nil {
				return Observation{}, false
			}
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return Observation{}, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Observation{}, false
	}
	// Accept ASCII DNS case and one trailing root dot; do not use URL parsing,
	// suffix-only matches, Unicode case folding, DNS lookups or request routing.
	for i := range len(host) {
		if host[i] >= 128 {
			return Observation{}, false
		}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	n, valid := ServerNumber(host)
	if !valid {
		return Observation{}, false
	}
	if exp != nil {
		seconds, err := strconv.ParseFloat(string(exp), 64)
		if err != nil || seconds < -62135596800 || seconds > 253402300799 {
			return Observation{}, false
		}
		whole, part := math.Modf(seconds)
		if !time.Unix(int64(whole), int64(part*1e9)).After(c.received) {
			result.Deleted = true
			return result, true
		}
	}
	result.Host, result.ServerNumber = host, n
	return result, true
}

// ServerNumber accepts only a complete, already normalized canonical gateway
// hostname. The observed label remains intact even when its number has leading
// zeroes. This validator neither constructs nor contacts a network destination.
func ServerNumber(host string) (int, bool) {
	label, ok := strings.CutPrefix(host, "chat.gateway.unified-")
	number, suffix := strings.CutSuffix(label, ".api.openai.com")
	if !ok || !suffix || number == "" || len(number) > 55 {
		return 0, false
	}
	for i := range len(number) {
		if number[i] < '0' || number[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(number, 10, 31)
	if err != nil {
		return 0, false
	}
	return int(n), true
}
