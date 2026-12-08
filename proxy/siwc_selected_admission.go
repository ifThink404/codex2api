package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type siwcAdmissionWaitHookKey struct{}
type siwcSelectedAdmissionKey struct{}
type siwcClaimedAgentKey struct{}
type siwcSelectedAdmission struct {
	executor *siwcExecutor
	account  *auth.Account
	model    string
	claimed  atomic.Bool
	release  func()
}

func selectedAdmissionError(err error) *Error {
	var failure *Error
	if errors.As(err, &failure) {
		return failure
	}
	return &Error{HTTPStatus: 503, Type: ErrorTypeServerError, Code: "session_capacity_busy", Message: "会话排队已取消或账号归属已变化，请重新发起请求", Cause: err}
}

func sendSIWCSelectedAdmissionError(c *gin.Context, err error, protocol continuousRetryHTTPProtocol) {
	if writeCanceledRequestError(c, err) {
		return
	}
	failure := selectedAdmissionError(err)
	if !retryKeepaliveCommitted(c) {
		if protocol == continuousRetryProtocolAnthropic {
			sendAnthropicError(c, failure.HTTPStatus, failure.Type, failure.Message, api.ErrorCode(failure.Code))
		} else {
			ErrorToGinResponse(c, failure)
		}
		return
	}
	if !claimContinuousRetryTerminal(c, protocol) {
		return
	}
	public := api.NewAPIError(api.ErrorCode(failure.Code), failure.Message, api.ErrorType(failure.Type))
	api.ObserveError(c, failure.HTTPStatus, public)
	public = api.PublicError(public)
	payload := gin.H{"error": public}
	prefix := "data: "
	switch protocol {
	case continuousRetryProtocolResponses:
		payload = gin.H{"type": "response.failed", "response": gin.H{"status": "failed", "error": public}}
	case continuousRetryProtocolAnthropic:
		payload["type"] = "error"
		prefix = "event: error\ndata: "
	}
	encoded, _ := json.Marshal(payload)
	_, _ = c.Writer.WriteString(prefix + string(encoded) + "\n\n")
	if flusher, ok := c.Writer.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Called immediately after selection, before the handler owns any additional
// execution resources. On failure this function has released the selected slot;
// the caller must return without releasing it again. On success ownership of
// the live account slot remains with the existing handler cleanup paths.
func (h *Handler) prepareSIWCSelectedAdmission(c *gin.Context, account *auth.Account, body []byte, model string, apiKeyID int64, exclude map[int64]bool, filter auth.AccountFilter, policy auth.DispatchPolicy) (func(), error) {
	noop := func() {}
	ctx := c.Request.Context()
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if r := siwcHandshakeRecovery(ctx); r != nil && (r.account != account || binding == nil || binding.executor != r.executor || !requestUsesSIWC(ctx, account, model)) {
		h.store.Release(account)
		return noop, &Error{HTTPStatus: http.StatusForbidden, Type: ErrorTypeInvalidRequest, Code: "upstream_403", Message: "上游拒绝建立连接，请稍后重试。"}
	}
	if account == nil || binding == nil || binding.executor == nil || !requestUsesSIWC(ctx, account, model) {
		return noop, nil
	}
	// Queue identity only needs model and previous response. Avoid another copy
	// of a potentially very large input; the original request remains untouched.
	previous := gjson.GetBytes(body, "previous_response_id").String()
	queueBody, _ := json.Marshal(map[string]string{"model": model, "previous_response_id": previous})
	var parked *auth.ParkedReservation
	ctx = withSIWCTiming(ensureTransportTrace(ctx))
	// Retain a temporary view for the contended full-input check, not another
	// history copy. Clear it immediately after admission.
	inputView := &siwcAdmissionBody{body: body}
	ctx = context.WithValue(ctx, siwcAdmissionBodyKey{}, inputView)
	ctx = context.WithValue(ctx, siwcAdmissionWaitHookKey{}, func() { parked = h.store.ParkReservation(account) })
	ctx, release, err := binding.executor.acquireAdmission(ctx, account, binding.owner, binding.session, queueBody)
	inputView.body = nil
	if err != nil {
		if parked == nil {
			h.store.Release(account)
		}
		return noop, err
	}
	// A parked request owns no outer execution slot. Recheck ownership first,
	// then atomically acquire capacity under the original request's filters.
	if parked != nil {
		if err = ctx.Err(); err == nil {
			err = ValidateBackgroundAccountMatch(ctx, account)
		}
		if err == nil {
			if resumed := parked.Resume(apiKeyID, exclude, filter, policy, selectionTraceForRequest(c)); resumed == nil {
				err = &Error{HTTPStatus: 503, Type: ErrorTypeServerError, Code: "session_capacity_busy", Message: "会话排队结束后执行资源或账号状态已变化，请稍后重试", Cause: auth.ErrSIWCAgentBusy}
			}
		}
		if err != nil {
			release()
			return noop, err
		}
	}
	if auth.SIWCCapacitySpillover(ctx) {
		// Claim the child NOW, before any network work. The executor consumes this
		// exact lease instead of checking capacity and racing to acquire again.
		lease, acquireErr := h.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(ctx), account, binding.owner, binding.session, previous, model, siwcWSIdleTimeout())
		if acquireErr != nil {
			release()
			h.store.Release(account)
			return noop, siwcAgentAdmissionError(ctx, acquireErr)
		}
		gateRelease := release
		release = func() { lease.Close(); gateRelease() }
		ctx = auth.WithSIWCAgentLease(ctx, lease)
	}
	prepared := &siwcSelectedAdmission{executor: binding.executor, account: account, model: model, release: release}
	ctx = context.WithValue(ctx, siwcAdmissionWaitHookKey{}, (func())(nil))
	ctx = context.WithValue(ctx, siwcSelectedAdmissionKey{}, prepared)
	c.Request = c.Request.WithContext(ctx)
	return release, nil
}
