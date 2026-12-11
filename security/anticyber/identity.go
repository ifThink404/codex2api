package anticyber

import "strconv"

// IsTrustedGatewayKey reports whether apiKeyID may assert X-Gateway-User-Id.
func (e *Engine) IsTrustedGatewayKey(apiKeyID int64) bool {
	if e == nil {
		return false
	}
	cc := e.cfg.Load()
	if cc == nil || len(cc.gatewayKeys) == 0 {
		// Even when business enforcement is off, default trusted gateway keys
		// (1, 2, 7) still tag upstream incidents for user isolation.
		return apiKeyID == 1 || apiKeyID == 2 || apiKeyID == 7
	}
	return cc.trustedGatewayKey(apiKeyID)
}

func ParseGatewayUserID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(raw, 10, 64)
	return id, err == nil && id > 0
}
