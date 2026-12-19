package proxy

import (
	"context"
	"net/http"
)

type manualModelRequestKey struct{}

// WithManualModelRequest is set only by administrative model-action handlers.
// It is never derived from client JSON, headers or persisted background settings.
func WithManualModelRequest(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, manualModelRequestKey{}, true)
}

func manualModelRequestAllowed(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	allowed, _ := ctx.Value(manualModelRequestKey{}).(bool)
	return allowed
}

func internalModelRequestDenied() (int, []byte) {
	return http.StatusForbidden, []byte(`{"error":{"code":"internal_model_request_not_authorized","type":"invalid_request_error","message":"后台任务不能调用账号池模型，请通过管理员主动操作发起。"}}`)
}
