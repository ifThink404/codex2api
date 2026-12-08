package database

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"unicode/utf8"
)

const GatewayCompactionPrefix = "c2c:v1:"
const GatewayCompactionMaxSummary = 128 << 10

var errCompactionState = errors.New("invalid or unavailable compaction state")

// Derive a dedicated key from the database's persistent random master key.
// Instances sharing a database can restore checkpoints without a per-turn
// database lookup. Log cleanup and administrator password changes do not affect it.
func (db *DB) initCompactionCipher(master []byte) error {
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte("gateway-compaction-key-v1"))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return err
	}
	db.compactionCipher, err = cipher.NewGCM(block)
	return err
}

// IsGatewayCompactionState recognizes the reserved namespace, not authenticity.
// Unknown versions must fail closed instead of being forwarded to an upstream.
func IsGatewayCompactionState(state string) bool { return strings.HasPrefix(state, "c2c:") }

func (db *DB) SealGatewayCompactionSummary(scope, summary string) (string, error) {
	if db == nil || db.compactionCipher == nil || scope == "" || len(summary) > GatewayCompactionMaxSummary || !utf8.ValidString(summary) || strings.TrimSpace(summary) == "" {
		return "", errCompactionState
	}
	nonce := make([]byte, db.compactionCipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := db.compactionCipher.Seal(nonce, nonce, []byte(summary), []byte(GatewayCompactionPrefix+scope))
	return GatewayCompactionPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (db *DB) OpenGatewayCompactionSummary(scope, state string) (string, error) {
	if db == nil || db.compactionCipher == nil || scope == "" || !strings.HasPrefix(state, GatewayCompactionPrefix) || len(state) > len(GatewayCompactionPrefix)+base64.RawURLEncoding.EncodedLen(GatewayCompactionMaxSummary+64) {
		return "", errCompactionState
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(state[len(GatewayCompactionPrefix):])
	n := db.compactionCipher.NonceSize()
	if err != nil || len(sealed) <= n+db.compactionCipher.Overhead() {
		return "", errCompactionState
	}
	plain, err := db.compactionCipher.Open(nil, sealed[:n], sealed[n:], []byte(GatewayCompactionPrefix+scope))
	if err != nil || len(plain) > GatewayCompactionMaxSummary || !utf8.Valid(plain) || strings.TrimSpace(string(plain)) == "" {
		return "", errCompactionState
	}
	return string(plain), nil
}
