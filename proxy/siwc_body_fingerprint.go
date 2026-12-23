package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
)

// A view of the immutable ingress body while its admission is active, not a
// history copy/cache. Hash only when an equal edge digest needs disambiguation.
// The first comparison or release drops the view; nothing is logged but hashes.
type siwcBodyFingerprint struct {
	mu        sync.Mutex
	requestID string
	body      []byte
	hash      string
}

func siwcFullBodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func (f *siwcBodyFingerprint) digest(requestID string) string {
	if f == nil || f.requestID != requestID {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hash == "" && f.body != nil {
		f.hash = siwcFullBodyHash(f.body)
		f.body = nil
	}
	return f.hash
}

func (f *siwcBodyFingerprint) clear() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.body = nil
	f.mu.Unlock()
}
