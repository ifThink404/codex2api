package proxy

import "github.com/gin-gonic/gin"

type siwcSessionGraphViews struct {
	root, transport, client codexSessionGraphSignals
}

// Both socket partitioning and outbound headers consume the same immutable
// input. Read its metadata once, synchronously; never cache body-backed JSON
// across rewrites, requests or WS frames. Preserve their distinct frame rules.
func readSIWCSessionGraphViews(c *gin.Context, body []byte) (views siwcSessionGraphViews) {
	if c == nil || c.Request == nil {
		return views
	}
	metadata := readRequestSessionGraphBodyMetadata(c, body)
	views.root = collectCodexSessionGraphMetadata(c.Request.Header, metadata)
	views.transport, views.client = views.root, views.root
	if isResponsesWebSocketUpgradeRequest(c.Request) && metadata.frame {
		frame := collectCodexSessionGraphMetadata(nil, metadata)
		if len(frame.threads)+len(frame.windows)+len(frame.metadataRoots) > 0 {
			views.transport = frame
		}
		if len(frame.threads)+len(frame.metadataRoots) > 0 {
			views.client = frame
		}
	}
	return views
}
