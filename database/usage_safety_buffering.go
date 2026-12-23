package database

func normalizeSafetyBufferingStatus(value string) string {
	switch value {
	case "false", "true", "missing", "invalid":
		return value
	default:
		return ""
	}
}
