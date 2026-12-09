package admin

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type siwcAttempt struct {
	authorization  *auth.SIWCAuthorization
	proxyURL       string
	secondaryProxy bool
	record         *database.SIWCRecord
	expiresAt      time.Time
	accountID      int64
}

type siwcState struct {
	mu        sync.Mutex
	pending   map[string]*siwcAttempt
	newClient func(string) (*auth.SIWCClient, error)
}

func (h *Handler) siwc() *siwcState {
	h.siwcOnce.Do(func() {
		if h.siwcState == nil {
			h.siwcState = &siwcState{pending: make(map[string]*siwcAttempt), newClient: auth.NewSIWCClient}
		}
	})
	return h.siwcState
}

func (h *Handler) registerSIWCRoutes(api *gin.RouterGroup) {
	siwc := api.Group("/oauth/siwc")
	siwc.Use(func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
		c.Next()
	})
	siwc.POST("/generate-auth-url", h.GenerateSIWCURL)
	siwc.POST("/exchange-code", h.ExchangeSIWCCode)
	siwc.DELETE("/sessions/:id", h.CancelSIWCSession)
	siwc.GET("/registrations", h.ListSIWCRegistrations)
	siwc.POST("/registrations/:id/export", h.ExportSIWCCredentials)
	siwc.POST("/registrations/:id/refresh", h.RefreshSIWCCredentials)
	siwc.PATCH("/registrations/:id/inference", h.UpdateSIWCInference)
	siwc.POST("/registrations/:id/models", h.SyncSIWCModels)
	siwc.GET("/accounts/:account_id/agents", h.ListSIWCAgents)
	siwc.POST("/accounts/:account_id/agents/delete", h.BatchDeleteSIWCAgents)
	siwc.PATCH("/registrations/:id/agent", h.UpdateSIWCAgent)
	siwc.POST("/registrations/:id/agent/reassign-proxies", h.ReassignSIWCAgentProxies)
	siwc.POST("/registrations/:id/test", h.TestSIWCAgent)
}

func (h *Handler) GenerateSIWCURL(c *gin.Context) {
	var req struct {
		ProxyURL        *string `json:"proxy_url"`
		RedirectURI     string  `json:"redirect_uri"`
		RegistrationID  string  `json:"registration_id"`
		HostKey         string  `json:"host_key"`
		AccountID       int64   `json:"account_id"`
		NewRegistration bool    `json:"new_registration"`
	}
	if c.ShouldBindJSON(&req) != nil {
		writeError(c, 400, "请求格式错误")
		return
	}
	var previous *auth.SIWCCredentials
	if req.NewRegistration && (req.AccountID <= 0 || req.RegistrationID != "") {
		writeError(c, 400, "新增智能体需要指定账号，不能同时选择已有授权")
		return
	}
	var record *database.SIWCRecord
	var targetAccount *database.AccountRow
	var err error
	var hostID, proxyURL string
	if req.AccountID > 0 {
		row, err := h.db.GetAccountByID(c.Request.Context(), req.AccountID)
		if err != nil || row.Type != "oauth" || row.Platform != "openai" || row.GetCredential("auth_mode") == auth.CodexAuthModeAgentIdentity {
			writeError(c, 400, "请选择可关联的 Codex OAuth 账号")
			return
		}
		kind := row.GetCredential("upstream_type")
		if kind != "" && kind != "codex" && kind != auth.UpstreamSIWC {
			writeError(c, 400, "该账号不能关联 SIWC")
			return
		}
		linked := row.GetCredential(auth.SIWCRegistrationCredentialKey)
		if req.RegistrationID != "" {
			parent, err := h.db.SIWCAccountID(c.Request.Context(), req.RegistrationID)
			if err != nil || parent != req.AccountID {
				writeError(c, 400, "SIWC 授权与账号不匹配")
				return
			}
		}
		if linked != "" && req.RegistrationID == "" && !req.NewRegistration {
			req.RegistrationID = linked
		}
		targetAccount = row
	}
	if req.RegistrationID != "" {
		if req.HostKey != "" {
			writeError(c, 400, "重新授权会保留原主机标识，不接受 host_key")
			return
		}
		record, err = h.db.GetSIWCRecord(c.Request.Context(), req.RegistrationID)
		if err != nil {
			writeSIWCError(c, err)
			return
		}
		previous, err = siwcCredentialFromRecord(record)
		if err != nil {
			writeSIWCError(c, err)
			return
		}
		hostID = previous.HostID
		if targetAccount == nil {
			if id, lookupErr := h.db.SIWCAccountID(c.Request.Context(), record.ID); lookupErr == nil {
				targetAccount, err = h.db.GetAccountByID(c.Request.Context(), id)
				if err != nil {
					writeError(c, 404, "账号不存在")
					return
				}
			} else if !errors.Is(lookupErr, sql.ErrNoRows) {
				writeSIWCError(c, lookupErr)
				return
			}
		}
	} else if req.HostKey != "" {
		writeError(c, 400, "OpenClaw 授权不使用 host_key，请移除此字段")
		return
	}
	// A linked account's current route wins over the proxy used by an older
	// authorization. Resolve groups/pool too, with the same account identity.
	if targetAccount != nil {
		req.AccountID = targetAccount.ID
	}
	if req.AccountID > 0 && req.ProxyURL != nil && h.store != nil && !h.store.SIWCChildProxyPoolEnabled(database.ProxyPoolNormal) {
		if strings.TrimSpace(*req.ProxyURL) != "" {
			if _, err := normalizeManagedProxyURL(*req.ProxyURL); err != nil {
				writeError(c, 409, "授权代理配置无效，请先检查代理地址")
				return
			}
		}
		req.ProxyURL = nil // Linked grants follow the parent's actual authorization route.
	}
	var secondaryProxy bool
	if record != nil && req.AccountID > 0 && h.store != nil {
		routes, routeErr := h.siwcAgentProxyRoutes(c.Request.Context(), req.AccountID, record.ID)
		if routeErr != nil || !routes.Normal.Usable {
			writeError(c, 409, "子授权的普通代理不可用，请检查出口绑定")
			return
		}
		if routes.Normal.ProxyID > 0 && req.ProxyURL != nil && strings.TrimSpace(*req.ProxyURL) != routes.Normal.URL {
			writeError(c, 409, "请先修改子授权的出口绑定，再重新授权")
			return
		}
		secondaryProxy = routes.UsesSecondary()
		if routes.Normal.ProxyID > 0 || secondaryProxy {
			proxyURL = routes.Normal.URL
		}
	}
	if proxyURL == "" {
		proxyURL, err = h.resolveOpenAIAuthorizationProxy(c.Request.Context(), req.AccountID, req.ProxyURL)
		if err != nil {
			writeError(c, 409, err.Error())
			return
		}
	}
	// Validate a configured proxy now, rather than silently going direct later.
	if _, err := h.siwc().newClient(proxyURL); err != nil {
		writeError(c, 400, "SIWC 代理配置无效")
		return
	}
	a, authorizeURL, err := auth.NewSIWCAuthorization(hostID, req.RedirectURI, previous)
	if err != nil {
		writeError(c, 400, err.Error())
		return
	}
	id := uuid.NewString()
	expires := time.Now().Add(oauthSessionTTL)
	if a.Profile == auth.SIWCProfileOpenClaw {
		expires = time.Now().Add(auth.SIWCOpenClawLoginTimeout)
	}
	s := h.siwc()
	s.mu.Lock()
	for id, attempt := range s.pending {
		if time.Now().After(attempt.expiresAt) {
			delete(s.pending, id)
		}
	}
	if len(s.pending) >= 1024 {
		s.mu.Unlock()
		writeError(c, 429, "SIWC 待完成授权过多，请完成或取消已有授权")
		return
	}
	s.pending[id] = &siwcAttempt{authorization: a, proxyURL: proxyURL, secondaryProxy: secondaryProxy, record: record, expiresAt: expires, accountID: req.AccountID}
	s.mu.Unlock()
	c.JSON(200, gin.H{"session_id": id, "auth_url": authorizeURL, "redirect_uri": a.RedirectURI, "ext_agent_host_id": a.HostID, "authorization_profile": a.Profile, "expires_at": expires.UTC()})
}

func (h *Handler) CancelSIWCSession(c *gin.Context) {
	s := h.siwc()
	s.mu.Lock()
	delete(s.pending, c.Param("id"))
	s.mu.Unlock()
	c.Status(http.StatusNoContent)
}

func (h *Handler) ExchangeSIWCCode(c *gin.Context) {
	var req struct {
		SessionID       string `json:"session_id"`
		CallbackURL     string `json:"callback_url"`
		EnableInference bool   `json:"enable_inference"`
	}
	if c.ShouldBindJSON(&req) != nil || req.SessionID == "" || req.CallbackURL == "" {
		writeError(c, 400, "session_id 和 callback_url 均为必填")
		return
	}
	s := h.siwc()
	s.mu.Lock()
	attempt := s.pending[req.SessionID]
	if attempt == nil || time.Now().After(attempt.expiresAt) {
		delete(s.pending, req.SessionID)
		s.mu.Unlock()
		writeError(c, 409, "SIWC 授权已处理、已取消或已过期，请重新授权")
		return
	}
	cb, err := auth.ParseSIWCCallback(req.CallbackURL, attempt.authorization)
	if err != nil {
		if errors.Is(err, auth.ErrSIWCAuthorizationDenied) {
			delete(s.pending, req.SessionID)
		}
		s.mu.Unlock()
		writeError(c, 400, err.Error())
		return
	}
	// Atomically consume before any network request; a second callback cannot
	// redeem the same code even when the first token request is still running.
	delete(s.pending, req.SessionID)
	s.mu.Unlock()
	var claimed *database.SIWCRecord
	if attempt.record != nil {
		claimed, err = h.db.ClaimSIWCRecord(c.Request.Context(), attempt.record.ID, attempt.record.Revision)
		if err != nil {
			writeSIWCError(c, err)
			return
		}
		defer h.releaseSIWCRecord(claimed)
	}
	client, err := s.newClient(attempt.proxyURL)
	if err != nil {
		writeError(c, 400, "SIWC 代理配置无效")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()
	credentials, err := client.Exchange(ctx, attempt.authorization, cb)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	if attempt.accountID > 0 {
		row, err := h.db.GetAccountByID(ctx, attempt.accountID)
		if err != nil {
			writeError(c, 404, "账号不存在")
			return
		}
		if email := strings.TrimSpace(row.GetCredential("email")); email != "" && !strings.EqualFold(email, strings.TrimSpace(credentials.Email)) {
			writeError(c, 400, "SIWC 与 Codex OAuth 的账号邮箱不一致")
			return
		}
	}
	fields, err := siwcCredentialMap(credentials)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	// Once an exchange/rotation succeeded, persist even if the admin disconnects.
	persistCtx, persistCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer persistCancel()
	h.mergeDuplicateMu.Lock()
	defer h.mergeDuplicateMu.Unlock()
	id := uuid.NewString()
	revision := int64(1)
	activate := req.EnableInference && credentials.PlanUsageEnabled()
	if claimed != nil {
		id = claimed.ID
		savedProxy := attempt.proxyURL
		if attempt.secondaryProxy {
			// The environment route is a dial override, not a credential binding.
			savedProxy = claimed.ProxyURL
		}
		err = h.db.SaveSIWCRecord(persistCtx, claimed, fields, savedProxy, activate)
		revision = claimed.Revision + 1
	} else {
		id, attempt.accountID, revision, err = h.db.SaveNewSIWCAuthorization(persistCtx, &database.SIWCRecord{ID: id, ClientID: credentials.ClientID, Subject: credentials.Subject, Credentials: fields, ProxyURL: attempt.proxyURL}, attempt.accountID, activate)
	}
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	if attempt.accountID > 0 {
		if err := h.db.BindSIWCAccount(persistCtx, id, attempt.accountID); err != nil {
			writeError(c, 409, err.Error())
			return
		}
		if err := h.reloadSIWCAccount(persistCtx, attempt.accountID); err != nil {
			writeSIWCError(c, err)
			return
		}
	}
	summary, err := h.siwcAccountSummary(persistCtx, id, revision, credentials)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	if h.store != nil {
		if accountID, err := h.db.SIWCAccountID(persistCtx, id); err == nil {
			h.store.TriggerUsageProbeForAccountAsync(h.store.FindByID(accountID))
		}
	}
	h.invalidateAccountSnapshotCaches()
	c.JSON(200, summary)
}

func siwcCredentialMap(credential *auth.SIWCCredentials) (map[string]interface{}, error) {
	return auth.SIWCCredentialFields(credential)
}

func siwcCredentialFromRecord(record *database.SIWCRecord) (*auth.SIWCCredentials, error) {
	return auth.SIWCCredentialsFromRecord(record)
}

func siwcSummary(id string, revision int64, v *auth.SIWCCredentials) gin.H {
	return gin.H{"id": id, "type": v.Type, "email": v.Email, "client_id": v.ClientID, "ext_agent_host_id": v.HostID, "redirect_uri": v.RedirectURI, "authorization_profile": v.Profile(), "authorization_scope": v.AuthorizationScope, "scopes": v.Scopes, "expires_at": v.ExpiresAt, "saved_at": v.SavedAt, "revision": revision, "plan_usage_enabled": v.PlanUsageEnabled(), "reauthorization_required": v.ReauthorizationRequired, "refresh_retry_after": v.RefreshRetryAfter, "inference_enabled": false}
}

func (h *Handler) ListSIWCRegistrations(c *gin.Context) {
	records, err := h.db.ListSIWCRecords(c.Request.Context())
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	items := make([]gin.H, 0, len(records))
	for _, record := range records {
		credential, err := siwcCredentialFromRecord(record)
		if err != nil {
			writeSIWCError(c, err)
			return
		}
		summary, err := h.siwcAccountSummary(c.Request.Context(), record.ID, record.Revision, credential)
		if errors.Is(err, sql.ErrNoRows) {
			// A soft-deleted linked account stays in the recycle bin. It must
			// neither reappear in dispatch nor break the remaining records.
			continue
		}
		if err != nil {
			writeSIWCError(c, err)
			return
		}
		items = append(items, summary)
	}
	c.JSON(200, gin.H{"registrations": items})
}

func (h *Handler) ExportSIWCCredentials(c *gin.Context) {
	record, err := h.db.GetSIWCRecord(c.Request.Context(), c.Param("id"))
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	credential, err := siwcCredentialFromRecord(record)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="codex2api-siwc.json"`)
	c.JSON(200, credential)
}

func (h *Handler) RefreshSIWCCredentials(c *gin.Context) {
	var req struct {
		Revision int64 `json:"revision"`
	}
	if c.ShouldBindJSON(&req) != nil || req.Revision <= 0 {
		writeError(c, 400, "请传入列表中当前的 revision，避免重复刷新")
		return
	}
	record, err := h.db.GetSIWCRecord(c.Request.Context(), c.Param("id"))
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	if record.Revision != req.Revision {
		writeSIWCError(c, database.ErrSIWCBusy)
		return
	}
	claimed, err := h.db.ClaimSIWCRecord(c.Request.Context(), record.ID, req.Revision)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()
	service := &auth.SIWCService{DB: h.db, NewClient: h.siwc().newClient}
	parentID, lookupErr := h.db.SIWCAccountID(ctx, claimed.ID)
	if lookupErr != nil {
		h.releaseSIWCRecord(claimed)
		writeSIWCError(c, lookupErr)
		return
	}
	routes, proxyErr := h.siwcAgentProxyRoutes(ctx, parentID, claimed.ID)
	if proxyErr != nil {
		h.releaseSIWCRecord(claimed)
		writeSIWCError(c, proxyErr)
		return
	}
	currentProxy, proxyErr := routes.PurposeURL(auth.ProxySIWCRefresh)
	if proxyErr != nil {
		h.releaseSIWCRecord(claimed)
		writeSIWCError(c, proxyErr)
		return
	}
	service.NewClient = func(string) (*auth.SIWCClient, error) { return h.siwc().newClient(currentProxy) }
	service.LocalProxyURL = routes.Local.URL
	service.ResolvedProxyURL = &currentProxy
	next, err := service.RefreshClaimed(auth.WithManualCredentialRefresh(ctx), claimed, currentProxy)
	_ = h.reloadSIWCAccount(ctx, parentID)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	summary, err := h.siwcAccountSummary(ctx, claimed.ID, claimed.Revision+1, next)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	c.JSON(200, summary)
}

func (h *Handler) releaseSIWCRecord(record *database.SIWCRecord) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = h.db.ReleaseSIWCRecord(ctx, record)
}

func writeSIWCError(c *gin.Context, err error) {
	var upstream *auth.SIWCUpstreamError
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeError(c, 404, "SIWC 授权记录不存在")
	case errors.Is(err, database.ErrSIWCBusy):
		writeError(c, 409, "SIWC 授权记录正在更新或版本已变化，请刷新列表后重试")
	case errors.As(err, &upstream):
		c.JSON(502, gin.H{"error": upstream.Error(), "upstream_status": upstream.Status, "oauth_error": upstream.Code})
	default:
		// A narrow allowlist avoids leaking database DSNs, tokens or proxy secrets.
		message := "SIWC 操作失败，请检查连接或重新授权"
		if err != nil && (err.Error() == "一个账号最多保存 128 个 SIWC 智能体" || err.Error() == "SIWC ID token validation failed" || err.Error() == "cannot retrieve SIWC signing keys" || err.Error() == "SIWC exchange did not return refresh_token, id_token and granted scope") {
			message = err.Error()
		}
		writeError(c, 502, message)
	}
}
