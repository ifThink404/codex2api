package proxy

import (
	"strings"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

func noteWSSizeRouterDowngrade(c *gin.Context, account *auth.Account) {
	if c == nil || c.Request == nil || account == nil || !account.IsSIWC() {
		return
	}
	siwcDiagnosticObserver(c.Request.Context()).update(func(d *UpstreamTransportDiagnostic) {
		if d.SIWC == nil {
			d.SIWC = &siwcContinuationDiagnostic{}
		}
		copy := *d.SIWC
		copy.WSContSkipReason = "ws_size_router_http"
		d.SIWC = &copy
	})
}

// classifySIWCWSContSkipReason provides a flat, read-only categorization of why
// a SIWC request did not execute as a live-socket ws_delta continuation.
func classifySIWCWSContSkipReason(diag *siwcContinuationDiagnostic) string {
	if diag == nil {
		return ""
	}
	if diag.Result == "ws_delta" || diag.Result == "ws_delta_live_context" {
		return ""
	}
	if diag.WSContSkipReason == "ws_size_router_http" {
		return diag.WSContSkipReason
	}
	if diag.Fallback != "" {
		switch diag.Fallback {
		case "ws_payload_size":
			return "ws_payload_limit_http"
		case "pool_busy":
			return "socket_pool_busy_http"
		default:
			return diag.Fallback
		}
	}
	switch diag.TransportDecision {
	case siwcSearchFirstHTTP:
		return "search_first_http"
	case "supplemented_session_http":
		return "supplemented_session_http"
	}
	if diag.HTTPAffinity != nil {
		if diag.HTTPAffinity.Reason != "" {
			return "http_affinity_" + diag.HTTPAffinity.Reason
		}
		return "http_session_pinned"
	}
	if diag.AccountChanged {
		return "account_overflow_portable_replay"
	}
	cont := diag.Continuation
	if cont == nil {
		if diag.Transport == "http" {
			return "http_transport"
		}
		return ""
	}
	switch cont.Reason {
	case "missing_previous_id":
		if diag.ClientPreviousID {
			return "socket_missing_produced_prev_id"
		}
		return "new_session_full_input"
	case "new_connection":
		if diag.ClientPreviousID {
			return "socket_not_found_for_prev_id"
		}
		return "new_connection_full_input"
	case "idle_timeout", "pool_capacity", "max_lifetime", "socket_busy_timeout":
		return "socket_" + strings.TrimPrefix(cont.Reason, "socket_")
	case "upstream_idle_close", "upstream_read_error", "upstream_response_error", "upstream_write_error", "upstream_connection_limit", "request_canceled", "downstream_write_error", "post_compaction_search":
		return "socket_closed_" + cont.Reason
	case "prefix_mismatch":
		switch cont.DetailLimitReason {
		case "outside_evidence_tail":
			return "prefix_mid_history_changed"
		case "item_size_or_parse_limit":
			return "prefix_large_item_changed"
		}
		if len(cont.FieldDifferences) > 0 {
			formatOnly := true
			for _, diff := range cont.FieldDifferences {
				switch diff.Change {
				case "json_representation":
				case "field_omitted", "field_added":
					if diff.Field == "status" ||
						(diff.Field == "content" && (diff.Actual.State == "empty_array" || diff.Expected.State == "empty_array")) {
						continue
					}
					formatOnly = false
				default:
					formatOnly = false
				}
				if !formatOnly {
					break
				}
			}
			if formatOnly {
				return "prefix_format_mismatch"
			}
		}
		return "prefix_content_changed"
	case "prefix_short":
		return "prefix_short_compaction_or_branch"
	case "prefix_empty", "prompt_scope_changed", "search_echo_mismatch", "missing_history_restart", "http_session_pinned":
		return cont.Reason
	case "":
		if diag.Transport == "http" {
			return "http_transport"
		}
		return ""
	default:
		return cont.Reason
	}
}
