package proxy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

const dispatchDiagnosticHeader = "X-Codex2API-Dispatch-Diagnostic"
const dispatchDiagnosticDomain = "codex2api:dispatch-diagnostic:v1"
const dispatchDiagnosticPlaintextSize = 2048
const dispatchPublicMessage = "请求暂时无法处理，请稍后重试"
const dispatchFailureContextKey = "codex2api_dispatch_failure"

type dispatchDiagnosticEnvelope struct {
	RequestID string `json:"request_id"`
	ChannelID int    `json:"channel_id"`
	Status    int    `json:"status"`
	IssuedAt  int64  `json:"issued_at"`
	auth.SelectionDiagnostic
}

type dispatchFailure struct {
	RequestID string
	Envelope  string
}

func selectionTraceForRequest(ctx *gin.Context) *auth.SelectionTrace {
	if ctx == nil || ctx.Request == nil {
		return nil
	}
	return auth.SelectionTraceFromContext(ctx.Request.Context())
}

func beginDispatchSelection(ctx *gin.Context) {
	trace := &auth.SelectionTrace{}
	trace.EnableCandidateDetails()
	if grant := windowGrantForRequest(ctx); grant != nil {
		trace.SetExpandedWindow(grant.Grant.Expanded)
	}
	attachDispatchWaitBudget(ctx)
	ctx.Request = ctx.Request.WithContext(auth.WithSelectionTrace(ctx.Request.Context(), trace))
}

// Saved only in administrator diagnostics, never in the public error body.
type dispatchSelectionDiagnostic struct {
	NativeCapabilityReason string                         `json:"native_capability_reason,omitempty"`
	OwnerSource            string                         `json:"owner_source,omitempty"`
	PinnedAccountID        int64                          `json:"pinned_account_id,omitempty"`
	RootAccountID          int64                          `json:"root_account_id,omitempty"`
	Candidates             auth.SelectionCandidateDetails `json:"candidates"`
	Compaction             *compactionRoutingDiagnostic   `json:"compaction,omitempty"`
}

func dispatchSelectionSnapshot(ctx *gin.Context) *dispatchSelectionDiagnostic {
	trace := selectionTraceForRequest(ctx)
	if trace == nil {
		return nil
	}
	result := &dispatchSelectionDiagnostic{
		PinnedAccountID: trace.PinnedAccount(), RootAccountID: trace.Snapshot().RootAccount,
		Candidates: trace.CandidateDetails(),
	}
	if state := usageRequestDiagnosticState(ctx); state != nil {
		result.Compaction = state.CompactionRouting
		// A selection failure happens before execution. Use the existing
		// classifier and owner lookup, never the request body or identifiers.
		if nativeCapabilityActiveForRequest(ctx.Request.Context()) {
			result.NativeCapabilityReason = codexRouteRequestInfo(ctx.Request.Context()).NativeCapabilityReason
			if apiRelaySessionExempt(ctx) && state.ObservedRootAccountID > 0 {
				result.OwnerSource = "live_binding"
				if ctx.GetInt64(apiRelayRestoredSIWCKey) > 0 {
					result.OwnerSource = "persistent_binding"
				}
			}
			if state.Continuity != nil {
				result.OwnerSource = state.Continuity.OwnerSource
			}
			if state.AccountFailover != nil && state.AccountFailover.Continuity != nil {
				result.OwnerSource = state.AccountFailover.Continuity.OwnerSource
			}
		}
	}
	return result
}

func sealDispatchDiagnostic(secret, requestID, userID, platform string, diagnostic dispatchDiagnosticEnvelope, random io.Reader) (string, error) {
	payload, err := json.Marshal(diagnostic)
	if err != nil || len(payload) > dispatchDiagnosticPlaintextSize-2 {
		return "", fmt.Errorf("invalid dispatch diagnostic size")
	}
	key := hmac.New(sha256.New, []byte(secret))
	key.Write([]byte(dispatchDiagnosticDomain))
	block, err := aes.NewCipher(key.Sum(nil))
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return "", err
	}
	plaintext := make([]byte, dispatchDiagnosticPlaintextSize)
	binary.BigEndian.PutUint16(plaintext, uint16(len(payload)))
	copy(plaintext[2:], payload)
	aad := strings.Join([]string{dispatchDiagnosticDomain, requestID, userID, platform}, "\n")
	sealed := aead.Seal(nonce, nonce, plaintext, []byte(aad))
	return "v1." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (handler *Handler) dispatchFailureForRequest(ctx *gin.Context) dispatchFailure {
	if cached, ok := ctx.Get(dispatchFailureContextKey); ok {
		if failure, valid := cached.(dispatchFailure); valid {
			return failure
		}
	}
	trace := selectionTraceForRequest(ctx)
	trace.Freeze()
	status, verified := handler.cachedNewAPIPolicyAuditState(ctx)
	failure := dispatchFailure{}
	if status == "verified" && verified.MetaVerified && verified.VerificationSecret != "" {
		failure.RequestID = verified.Identity.RequestID
		diagnostic := dispatchDiagnosticEnvelope{
			RequestID: failure.RequestID, ChannelID: verified.Meta.ChannelID,
			Status: http.StatusServiceUnavailable, IssuedAt: time.Now().Unix(),
			SelectionDiagnostic: trace.Snapshot(),
		}
		failure.Envelope, _ = sealDispatchDiagnostic(verified.VerificationSecret, failure.RequestID, verified.Identity.UserID, verified.Platform, diagnostic, rand.Reader)
	}
	if failure.RequestID == "" {
		var identifier [16]byte
		if _, err := rand.Read(identifier[:]); err == nil {
			failure.RequestID = hex.EncodeToString(identifier[:])
		}
	}
	ctx.Set(dispatchFailureContextKey, failure)
	log.Printf("dispatch_failure request_id=%q status=503 protected_diagnostic=%t", failure.RequestID, failure.Envelope != "")
	return failure
}

func (handler *Handler) sendDispatchUnavailable(ctx *gin.Context, stream bool, chat bool) {
	if handler.sendBPSPreparationFailure(ctx, stream, chat) {
		return
	}
	if sessionFailoverDispatchBlocked(ctx) {
		sendSessionFailoverUnavailable(ctx, stream, chat)
		return
	}
	if modelError := sessionModelErrorForRequest(ctx); modelError != nil {
		protocol := continuousRetryProtocolResponses
		if chat {
			protocol = continuousRetryProtocolChat
		}
		sendSessionModelError(ctx, modelError, protocol)
		return
	}
	if !ctx.Writer.Written() {
		protocol := continuousRetryProtocolResponses
		if chat {
			protocol = continuousRetryProtocolChat
		}
		if !claimContinuousRetryTerminal(ctx, protocol) {
			return
		}
	}
	failure := handler.dispatchFailureForRequest(ctx)
	api.ObserveError(ctx, http.StatusServiceUnavailable, api.NewAPIError(api.ErrCodeServiceUnavailable, dispatchPublicMessage, api.ErrorTypeServer))
	if !ctx.Writer.Written() {
		if ctx.Writer.Header().Get("Retry-After") == "" {
			ctx.Header("Retry-After", "1")
		}
		ctx.Header("X-Request-ID", failure.RequestID)
		if failure.Envelope != "" {
			ctx.Header(dispatchDiagnosticHeader, failure.Envelope)
		}
	}
	if stream && ctx.Writer.Written() {
		if chat && writeCommittedChatRetryError(ctx, dispatchPublicMessage) {
			return
		}
		if !chat && writeCommittedResponsesRetryError(ctx, dispatchPublicMessage) {
			return
		}
	}
	ctx.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{
		"message": dispatchPublicMessage, "type": ErrorTypeServerError,
		"code": "service_unavailable", "request_id": failure.RequestID,
	}})
}

func dispatchStreamError(ctx *gin.Context, message, code string) gin.H {
	if failure := siwcSessionBusyForRequest(ctx); failure != nil {
		api.ObserveError(ctx, http.StatusConflict, failure)
		return gin.H{"message": failure.Message, "type": failure.Type, "code": failure.Code}
	}
	if message != dispatchPublicMessage && (code == "upstream_error" || code == ErrorCodeUpstreamStreamBreak) {
		if policy := publicUpstreamPolicyAPIError(ctx, ""); policy != nil {
			err := gin.H{"message": policy.Message, "type": policy.Type, "code": policy.Code}
			if policy.Details != nil {
				err["details"] = policy.Details
			}
			public, _ := json.Marshal(gin.H{"error": err})
			if comment := upstreamErrorSSEComment(ctx, public); comment != "" {
				_, _ = ctx.Writer.WriteString(comment)
			}
			return err
		}
	}
	if promptSafetyDiagnostic(ctx) != nil && code == "upstream_error" {
		failure := upstreamPromptSafetyAPIError(ctx, nil)
		return gin.H{"message": failure.Message, "type": failure.Type, "code": failure.Code, "details": failure.Details}
	}
	public := api.NewAPIError(api.ErrorCode(code), publicUpstreamCause(ctx, message), api.ErrorTypeUpstream)
	if strings.TrimSpace(message) == "" || isGenericUpstreamFailureMessage(message) {
		public.Message = publicUpstreamMessage(code)
	}
	if message != dispatchPublicMessage {
		if original := currentUpstreamErrorDiagnostic(ctx); original != nil {
			// The structured failure was captured before the heartbeat/final
			// output. Keep its category instead of labeling every cause a stream break.
			if original.diagnostic.Code != "" {
				public.Code = api.ErrorCode(original.diagnostic.Code)
			}
			if original.diagnostic.Type != "" {
				public.Type = api.ErrorType(original.diagnostic.Type)
			}
			if !isGenericUpstreamFailureMessage(original.diagnostic.Message) {
				public.Message = publicUpstreamCause(ctx, original.diagnostic.Message)
			}
		} else {
			body, _ := json.Marshal(gin.H{"error": gin.H{"message": message, "code": code, "type": "upstream_error"}})
			captureUpstreamErrorDiagnostic(ctx, body, 0, "transport", "stream_read")
		}
		encoded, _ := json.Marshal(gin.H{"error": api.PublicError(public)})
		if comment := upstreamErrorSSEComment(ctx, encoded); comment != "" {
			_, _ = ctx.Writer.WriteString(comment)
		}
	}
	public = api.PublicError(public)
	err := gin.H{"message": public.Message, "type": public.Type, "code": public.Code}
	if cached, ok := ctx.Get(dispatchFailureContextKey); ok && message == dispatchPublicMessage && (code == "upstream_error" || code == ErrorCodeUpstreamStreamBreak) {
		if failure, valid := cached.(dispatchFailure); valid {
			err["message"] = dispatchPublicMessage
			err["code"] = "service_unavailable"
			err["request_id"] = failure.RequestID
			if failure.Envelope != "" {
				_, _ = ctx.Writer.WriteString(": codex2api_dispatch " + failure.Envelope + "\n\n")
			}
		}
	}
	return err
}

func (handler *Handler) dispatchUnavailableAPIError(ctx *gin.Context) *api.APIError {
	if sessionFailoverDispatchBlocked(ctx) {
		return sessionFailoverUnavailableAPIError(ctx)
	}
	if modelError := sessionModelErrorForRequest(ctx); modelError != nil {
		return modelError
	}
	failure := handler.dispatchFailureForRequest(ctx)
	err := api.NewAPIError(api.ErrCodeServiceUnavailable, dispatchPublicMessage, api.ErrorTypeServer)
	details := gin.H{"request_id": failure.RequestID}
	if failure.Envelope != "" {
		details["codex2api_dispatch"] = failure.Envelope
	}
	err.Details = details
	return err
}
