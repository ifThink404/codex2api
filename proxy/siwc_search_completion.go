package proxy

import (
	"context"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func isNativeSearchResponses(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	return binding != nil && binding.nativeSearchResponses
}

func offeredNativeSearch(ctx context.Context) bool {
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	return binding != nil && binding.offeredNativeSearch.Load()
}

// Only a completed call in the current turn satisfies a forced search. A
// citation in assistant text or a search call in previous history does not.
type siwcSearchCompletion struct {
	completed bool
}

func (s *siwcSearchCompletion) observe(kind string, data []byte) {
	if s.completed {
		return
	}
	switch kind {
	case "response.web_search_call.completed":
		s.completed = true
	case "response.output_item.done":
		s.completed = siwcCompletedSearchItem(gjson.Get(borrowedJSONString(data), "item"))
	}
}

func siwcCompletedSearchItem(item gjson.Result) bool {
	return item.Get("type").String() == "web_search_call" && item.Get("status").String() == "completed"
}

// Called after sparse terminal output has been restored and before storing a
// continuation. Keep the provider's response ID, usage and sequence number.
func (s *siwcSearchCompletion) validateTerminal(ctx context.Context, data []byte, required bool) (string, []byte) {
	if !s.completed {
		gjson.Get(borrowedJSONString(data), "response.output").ForEach(func(_, item gjson.Result) bool {
			s.completed = siwcCompletedSearchItem(item)
			return !s.completed
		})
	}
	outcome := "model_did_not_search"
	if s.completed {
		outcome = "completed"
	} else if required {
		outcome = "required_not_executed"
	}
	siwcDiagnosticObserver(ctx).update(func(d *UpstreamTransportDiagnostic) {
		if d.SIWC != nil {
			d.SIWC.WebSearchOutcome = outcome
		}
	})
	if s.completed || !required {
		return "response.completed", data
	}
	data, _ = sjson.SetBytes(data, "type", "response.failed")
	data, _ = sjson.SetBytes(data, "response.status", "failed")
	data, _ = sjson.SetBytes(data, "status_code", 502)
	data, _ = sjson.SetRawBytes(data, "response.error", []byte(`{"code":"search_not_executed","type":"server_error","message":"The upstream response did not complete the required web search."}`))
	return "response.failed", data
}

func nativeSearchTerminalCode(body []byte) string {
	switch code := providerErrorObject(body).Get("code").String(); code {
	case "search_not_executed", "web_search_unavailable":
		return code
	default:
		return ""
	}
}
