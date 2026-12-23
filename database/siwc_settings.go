package database

const (
	SIWCForwardOff       = "off"
	SIWCForwardStateless = "stateless"
	SIWCForwardAll       = "all"
)

func NormalizeSIWCForwardMode(mode string) string {
	switch mode {
	case SIWCForwardStateless, SIWCForwardAll:
		return mode
	default:
		return SIWCForwardOff
	}
}

const (
	// Preserve the 1,000-token trigger used by sever before this became configurable.
	DefaultSIWCCompactionFallbackTokens = 1_000
	MinSIWCCompactionFallbackTokens     = 1_000
	MaxSIWCCompactionFallbackTokens     = 1<<31 - 1 // PostgreSQL INTEGER

	DefaultSIWCHTTPMaxConnections           = 6144
	MinSIWCHTTPMaxConnections               = 1
	MaxSIWCHTTPMaxConnections               = 16384
	DefaultSIWCWSHandshakeMaxConnections    = 512
	MinSIWCWSHandshakeMaxConnections        = 1
	MaxSIWCWSHandshakeMaxConnections        = 2048
	DefaultSIWCTransportQueueTimeoutSeconds = 5
	MinSIWCTransportQueueTimeoutSeconds     = 1
	MaxSIWCTransportQueueTimeoutSeconds     = 300
	DefaultSIWCDispatchWaitMaxMS            = 2_000
	MinSIWCDispatchWaitMaxMS                = 1_000
	MaxSIWCDispatchWaitMaxMS                = 30_000

	DefaultSIWCWSMaxPayloadMiB      = 15
	MinSIWCWSMaxPayloadMiB          = 1
	MaxSIWCWSMaxPayloadMiB          = 15
	DefaultSIWCWSIdleTimeoutSeconds = 15 * 60
	MinSIWCWSIdleTimeoutSeconds     = 60
	MaxSIWCWSIdleTimeoutSeconds     = 60 * 60
	DefaultSIWCWSMaxConnections     = 256
	MinSIWCWSMaxConnections         = 1
	MaxSIWCWSMaxConnections         = 16384
	DefaultSIWCHistorySpillMaxMiB   = 2048
	MinSIWCHistorySpillMaxMiB       = 1
	MaxSIWCHistorySpillMaxMiB       = 65536
)

func NormalizeSIWCWSIdleTimeoutSeconds(seconds int) int {
	if seconds < MinSIWCWSIdleTimeoutSeconds || seconds > MaxSIWCWSIdleTimeoutSeconds {
		return DefaultSIWCWSIdleTimeoutSeconds
	}
	return seconds
}

func NormalizeSIWCWSMaxConnections(limit int) int {
	if limit < MinSIWCWSMaxConnections || limit > MaxSIWCWSMaxConnections {
		return DefaultSIWCWSMaxConnections
	}
	return limit
}

func NormalizeSIWCHistorySpillMaxMiB(limit int) int {
	if limit < MinSIWCHistorySpillMaxMiB || limit > MaxSIWCHistorySpillMaxMiB {
		return DefaultSIWCHistorySpillMaxMiB
	}
	return limit
}

func NormalizeSIWCWSMaxPayloadMiB(limit int) int {
	if limit < MinSIWCWSMaxPayloadMiB || limit > MaxSIWCWSMaxPayloadMiB {
		return DefaultSIWCWSMaxPayloadMiB
	}
	return limit
}

func NormalizeSIWCHTTPMaxConnections(value int) int {
	if value < MinSIWCHTTPMaxConnections || value > MaxSIWCHTTPMaxConnections {
		return DefaultSIWCHTTPMaxConnections
	}
	return value
}

func NormalizeSIWCWSHandshakeMaxConnections(value int) int {
	if value < MinSIWCWSHandshakeMaxConnections || value > MaxSIWCWSHandshakeMaxConnections {
		return DefaultSIWCWSHandshakeMaxConnections
	}
	return value
}

func NormalizeSIWCTransportQueueTimeoutSeconds(value int) int {
	if value < MinSIWCTransportQueueTimeoutSeconds || value > MaxSIWCTransportQueueTimeoutSeconds {
		return DefaultSIWCTransportQueueTimeoutSeconds
	}
	return value
}

func NormalizeSIWCDispatchWaitMaxMS(value int) int {
	if value < MinSIWCDispatchWaitMaxMS || value > MaxSIWCDispatchWaitMaxMS {
		return DefaultSIWCDispatchWaitMaxMS
	}
	return value
}

func NormalizeSIWCCompactionFallbackTokens(value int) int {
	if value < MinSIWCCompactionFallbackTokens || value > MaxSIWCCompactionFallbackTokens {
		return DefaultSIWCCompactionFallbackTokens
	}
	return value
}
