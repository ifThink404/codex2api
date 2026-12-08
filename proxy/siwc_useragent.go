package proxy

// OpenClaw b3196df pins openai-node 7.23.0 and uses the SDK's default User-Agent
// for SIWC inference. OAuth token exchange/refresh still uses undici in auth.
const defaultSIWCUserAgent = "OpenAI/JS 7.23.0"

func siwcUserAgent() string {
	if configured := codexUserAgentConfigFromJSON(CurrentRuntimeSettings().CodexUserAgentConfig).SIWCUserAgent; configured != "" {
		return configured
	}
	return defaultSIWCUserAgent
}
