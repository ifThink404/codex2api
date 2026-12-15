package database

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
)

// This version contains a real upstream checkpoint and its verified suffix,
// never a locally generated summary. Its AAD is separate from legacy v1.
const GatewayCompactionWindowPrefix = "c2c:window1:"
const GatewayCompactionMaxWindow = 1 << 20

func (db *DB) SealCompactionWindow(scope string, payload []byte) (string, error) {
	if db == nil || db.compactionCipher == nil || scope == "" || len(payload) == 0 || len(payload) > GatewayCompactionMaxWindow {
		return "", errCompactionState
	}
	nonce := make([]byte, db.compactionCipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := db.compactionCipher.Seal(nonce, nonce, payload, []byte(GatewayCompactionWindowPrefix+scope))
	return GatewayCompactionWindowPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (db *DB) OpenCompactionWindow(scope, state string) ([]byte, error) {
	raw, ok := strings.CutPrefix(state, GatewayCompactionWindowPrefix)
	if !ok || db == nil || db.compactionCipher == nil || scope == "" {
		return nil, errCompactionState
	}
	n := db.compactionCipher.NonceSize()
	if len(raw) > base64.RawURLEncoding.EncodedLen(GatewayCompactionMaxWindow+n+db.compactionCipher.Overhead()) || strings.ContainsAny(raw, "\r\n") {
		return nil, errCompactionState
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(sealed) <= n+db.compactionCipher.Overhead() {
		return nil, errCompactionState
	}
	payload, err := db.compactionCipher.Open(nil, sealed[:n], sealed[n:], []byte(GatewayCompactionWindowPrefix+scope))
	if err != nil {
		return nil, errCompactionState
	}
	return payload, nil
}
