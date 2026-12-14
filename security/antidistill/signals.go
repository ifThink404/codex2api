package antidistill

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var knownInteractiveUAs = []string{
	"codex desktop/", "codex_desktop/", "codex_cli_rs/", "codex_exec/", "codex-tui/", "codex_vscode/", "claude-cli/", "claude-code/",
	"cursor/", "windsurf/", "command-code/", "workbuddy/", "pi/", "pi (", "opencode/", "cline/", "roo-code/",
	"continue/", "zcode/", "deepseek-harness/", "sub-control-channel-monitor",
	"t3 code/", "jetbrains.", "vscode/", "zed/", "trae/", "kiro/",
	"orca_desktop/", "omp/", "cindy/", "multica-agent-sdk/",
}

var defaultGatewayUAs = []string{"go-http-client", "fasthttp", "new-api", "one-api"}
var defaultMonitorProbeUAs = []string{
	"sub2api-intelligence-uptime/", "sub-control-channel-monitor",
	"pelicanwatch/", "heihei-guardian-iq/", "sevenai-gateway-health-probe",
	"ydw-group-keepalive", "sub2api-probe/", "sub2api-channel-monitor/",
	"newsub-controlplane/", "404claw-usagemonitor/", "upstreammonitor/",
}
var defaultScriptSDKUAs = []string{
	"openai/python", "asyncopenai/python", "openai/js", "asyncopenai/js", "python-httpx",
	"python-requests", "aiohttp", "curl/", "httpie", "python-urllib", "node-fetch", "undici",
	"openai-node", "openai-python", "openaiclient", "litellm/", "langchain", "ai-sdk",
	"reqwest/", "axios/", "got/",
}

var distillationPromptPattern = regexp.MustCompile(`(?i)(?:` +
	`\b(?:generate|create|produce|synthesize|build|collect)\b.{0,40}\b(?:synthetic|sft|dpo|rlhf|distill(?:ation|ed)?|fine-?tun(?:e|ing)|pre-?training|training)\s+(?:dataset|data|corpus|examples?|samples?|pairs?|trajectories?|traces?)\b|` +
	`\b(?:knowledge\s+distillation|model\s+distillation|distill(?:ing)?\s+(?:reasoning|cot|chain[- ]of[- ]thought|responses?)|synthetic\s+cot|teacher[- ]student\s+distill(?:ation|ed|ing)?|rejection\s+sampling\s+(?:data|dataset|trajectories|traces)|best-of-n\s+(?:rollouts?|sampling|dataset))\b|` +
	`\b(?:jsonl|parquet|sharegpt|alpaca)\b.{0,32}\b(?:training|sft|dpo|fine-?tun(?:e|ing)|dataset)\b|` +
	`(?:生成|构造|构建|合成|批量生成|采集|提取).{0,20}(?:微调|训练|蒸馏|合成|偏好|思维链|SFT|DPO|RLHF).{0,12}(?:数据集|训练数据|样本|语料|问答对|轨迹|偏好对)|` +
	`(?:模型蒸馏|知识蒸馏|蒸馏数据|蒸馏样本|数据蒸馏|思维链数据|合成训练数据|偏好对数据)` + `)`)

var markerLiterals = []string{
	"data", "corpus", "example", "sample", "pair", "trajector", "trace", "distill", "training",
	"sft", "dpo", "fine-tun", "finetun", "synthetic", "teacher", "rejection", "best-of-n",
	"微调", "训练", "蒸馏", "合成", "偏好", "思维链", "数据集", "语料", "样本", "问答对", "轨迹",
}

func maybeMatchesDistillationMarker(s string) bool {
	// Go's (?i) uses Unicode simple folding. Long s also folds to ASCII s.
	return strings.Contains(s, "ſ") || matchesAnySubstring(strings.ToLower(s), markerLiterals)
}

func matchesAnySubstring(value string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(value, n) {
			return true
		}
	}
	return false
}

type signalID uint

const (
	harvesterSignal signalID = iota
	scriptSignal
	parallelSignal
	nearSignal
	burstSignal
	zeroCacheSignal
	asymmetrySignal
	cotSignal
	multiSampleSignal
	logprobsSignal
	effortSignal
	markerSignal
	actorActiveSignal
	promptActiveSignal
	crossIPDupSignal
	templateCoTSignal
	statelessActiveSignal
	templateActiveSignal
	uaStatelessProfileSignal
	virtualPipelineSignal
	virtualPipelineActiveSignal
	crossKeyBestOfNSignal
	signalCount
)

var signalNames = [signalCount]string{
	"known_harvester_ua", "script_sdk_ua", "parallel_duplicate_rollout", "near_duplicate_rollout",
	"stateless_burst_scraping", "zero_cache_scraping_profile", "high_output_input_asymmetry", "high_output_cot_harvesting",
	"multi_sample_n", "logprobs_harvesting", "max_effort_stateless", "distillation_prompt_marker",
	"actor_quarantine_active", "prompt_duplicate_quarantine_active",
	"cross_ip_duplicate_rollout", "template_cot_scraping", "stateless_quarantine_active", "template_quarantine_active",
	"stateless_ua_profile_scraping", "virtual_pipeline_scraping", "virtual_pipeline_quarantine_active", "cross_key_best_of_n",
}

// Built-in weights seed the editable base policy. Signal annotations and
// active holds never add points. A confirmed pipeline has a fixed contribution
// independent of the configurable score used inside that pipeline.
var signalWeights = [signalCount]int{
	harvesterSignal: 70, scriptSignal: 20, parallelSignal: 70, nearSignal: 0,
	burstSignal: 45, zeroCacheSignal: 30, asymmetrySignal: 30, cotSignal: 30,
	multiSampleSignal: 45, logprobsSignal: 40, effortSignal: 15, markerSignal: 45,
	crossIPDupSignal: 0, templateCoTSignal: 75, uaStatelessProfileSignal: 75,
	virtualPipelineSignal: 75,
}

// SignalWeights reports built-in weights. StatsSnapshot reports the effective policy.
func SignalWeights() map[string]int {
	out := make(map[string]int, signalCount)
	for id, w := range signalWeights {
		if w > 0 {
			out[signalNames[id]] = w
		}
	}
	return out
}

type signals uint32

func (s signals) baseWeights(weights *[signalCount]int) map[string]int {
	parts := make(map[string]int, bits.OnesCount32(uint32(s)))
	for s != 0 {
		id := bits.TrailingZeros32(uint32(s))
		parts[signalNames[id]] = weights[id]
		s &= s - 1
	}
	return parts
}

func (s signals) has(id signalID) bool { return s&(1<<id) != 0 }
func (s signals) names() []string {
	if s == 0 {
		return nil
	}
	result := make([]string, 0, bits.OnesCount32(uint32(s)))
	for s != 0 {
		id := bits.TrailingZeros32(uint32(s))
		result = append(result, signalNames[id])
		s &= s - 1
	}
	return result
}

type scoreCard struct {
	score               int
	signals             signals
	duplicateAdjustment int
	cacheAdjustment     int
}

func (c *scoreCard) add(id signalID, weight int) {
	// Profile and per-user checks can independently see the same evidence.
	if c.signals.has(id) || (weight == 0 && signalWeights[id] != 0) {
		return
	}
	c.signals |= 1 << id
	c.score += weight
}

type preparedRequest struct {
	// Borrowed during BeginTurn only, never copied to a handle or detector state.
	// Only a complete sample can distinguish a metadata change from a new task.
	completeText                                                       string
	key                                                                string
	monitorProfile, shortHistory, conversation                         bool
	gatewayUser, gatewayFallback                                       bool
	verifiedUIDHash                                                    uint64
	prompt                                                             fingerprint
	session                                                            uint64 // ONLY proven strong session (conversation/previous_response_id/headers), NEVER unproven prompt_cache_key
	cacheKeyHash                                                       uint64 // Weak prompt_cache_key hash when SessionFromCacheKeyOnly is true
	globalModelContext                                                 uint64
	modelContext                                                       uint64 // Model + protocol family context (excludes raw system hash so Axis A survives nonces)
	systemHash                                                         uint64
	uaHash                                                             uint64
	systemBytes                                                        uint32
	allowlisted, shared, verified, trusted, helper, harvester, script  bool
	compaction, single, noTools, duplicateEligible, highEffort, marker bool
	keyDuplicateEligible, bareStateless, monitorProbe, reviewRoute     bool
	hasSession, hasThreadSource                                        bool
	gateway, browser, interactive, cacheKeyOnly, noEffort, stream      bool
	// Layer 1 virtual pipeline keys (populated only for unverified bare-stateless requests)
	vpCount uint8
	// Sized for every axis that can be registered, not for the number that
	// happened to exist: addAxis drops silently when full, so a slot short
	// would quietly cost whichever axis registers last.
	vpKeys           [7]pipelineKey
	vpMetaBytes      [7]uint32
	vpMetaTokens     [7]uint32
	vpCompositeAxes  uint8
	vpWrapperVetoed  bool
	vpOversize       bool
	vpMiddleDigest   promptDigest
	vpSecondAxisHash uint64
	saltSimHash      uint64
	saltValidBytes   uint32
	saltValidTokens  int
}

func bounded(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}

func keyPart(s string, limit int) string {
	if len(s) > limit || strings.ContainsRune(s, '|') || strings.HasPrefix(s, "~") {
		return "~" + digestString(s).String()
	}
	return s
}

// BuildActorKey preserves the legacy representation for ordinary, verified IDs.
// The engine supplies only an authenticated ID here.
func BuildActorKey(apiKeyID int64, verifiedUserID, clientIP, userAgent string) string {
	ua := strings.ToLower(bounded(strings.TrimSpace(userAgent), 48))
	if ua == "" {
		ua = "empty"
	}
	return "k" + strconv.FormatInt(apiKeyID, 10) + "|u:" + keyPart(strings.TrimSpace(verifiedUserID), 128) +
		"|ip:" + keyPart(strings.TrimSpace(clientIP), 48) + "|ua:" + ua
}

func (in RequestInput) actorIdentity(cfg *compiledConfig, uid, ip, ua string) (string, int64) {
	if uid == "" && in.GatewayUserID > 0 {
		if _, ok := cfg.gatewayUserKeyIDs[in.APIKeyID]; ok {
			return "k" + strconv.FormatInt(in.APIKeyID, 10) + "|gw:" + strconv.FormatInt(in.GatewayUserID, 10), in.GatewayUserID
		}
	}
	return BuildActorKey(in.APIKeyID, uid, ip, ua), 0
}

// State persisted across restarts must retain the same source partition.
// Distinct fields live in separate registries, each scoped to the real API key.
func gatewayGroupHash(user int64, value uint64) uint64 {
	var data [17]byte
	data[0] = 'G'
	binary.BigEndian.PutUint64(data[1:9], uint64(user))
	binary.BigEndian.PutUint64(data[9:], value)
	sum := sha256.Sum256(data[:])
	return binary.BigEndian.Uint64(sum[:8]) | 1
}

func (in RequestInput) verifiedID() string {
	if id := strings.TrimSpace(in.VerifiedUserID); id != "" {
		return id
	}
	if in.UserIDVerified {
		return strings.TrimSpace(in.NewAPIUserID)
	}
	return ""
}

func peerAddress(ip string) netip.Addr {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		if ap, err := netip.ParseAddrPort(ip); err == nil {
			addr = ap.Addr()
		}
	}
	return addr.WithZone("").Unmap()
}

func (in RequestInput) sharedIngress(addr netip.Addr, cfg *compiledConfig) bool {
	if in.ViaSharedProxy || !addr.IsValid() || cfg.shared.contains(addr) {
		return true
	}
	forwarded := false
	for _, line := range in.ForwardedHops {
		for hop := range strings.SplitSeq(line, ",") {
			hop = strings.TrimSpace(hop)
			if hop == "" {
				continue
			}
			if forwarded || cfg.shared.contains(peerAddress(hop)) {
				return true
			}
			forwarded = true
		}
	}
	// Local nginx contributes the socket peer and appends the client once.
	// With a single public client that bridge is the application's own ingress.
	return !forwarded && in.PeerIP != "" && in.PeerIP != in.ClientIP && cfg.shared.contains(peerAddress(in.PeerIP))
}

// Keep client-rate buckets independent of the model. Outcome-based profiles
// and templates, on the other hand, must never transfer a high-output history
// to a different model or protocol family.
func (p *preparedRequest) profileUA() uint64 {
	if p.uaHash == 0 {
		return 0
	}
	return mix64(p.uaHash^bits.RotateLeft64(p.modelContext, 17)) | 1
}

func prepareRequest(in RequestInput, cfg *compiledConfig) preparedRequest {
	ip := strings.TrimSpace(in.ClientIP)
	addr := peerAddress(ip)
	if addr.IsValid() {
		ip = addr.String()
	}
	uid := in.verifiedID()
	ua := strings.ToLower(strings.TrimSpace(in.UserAgent))
	actorKey, source := in.actorIdentity(cfg, uid, ip, ua)
	p := preparedRequest{key: actorKey, gatewayUser: source > 0, shortHistory: in.CollapsedHistory}
	_, p.monitorProfile = cfg.monitorProfiles[in.APIKeyID]
	if source == 0 && uid == "" {
		_, p.gatewayFallback = cfg.gatewayUserKeyIDs[in.APIKeyID]
	}
	_, keyIDAllowed := cfg.allowedKeyIDs[in.APIKeyID]
	_, keyNameAllowed := cfg.allowedKeyNames[strings.ToLower(in.APIKeyName)]
	p.allowlisted = keyIDAllowed || keyNameAllowed || matchesAnySubstring(ua, cfg.allowedUA) || cfg.allowed.contains(addr)
	if p.allowlisted {
		return p
	}
	switch strings.ToLower(strings.TrimSpace(in.RequestClass)) {
	case "guardian_review", "thread_spawn":
		p.helper = true
	case "compaction":
		p.helper = in.IsInternalHelper
		p.compaction = !in.IsInternalHelper
	default:
		p.helper = in.IsInternalHelper
	}
	if p.helper {
		return p
	}

	p.interactive = matchesAnySubstring(ua, knownInteractiveUAs)
	p.browser = strings.Contains(ua, "mozilla/")
	strongSession := in.HasSessionAnchor && !in.SessionFromCacheKeyOnly
	// B1: Empirical trust instead of declarative HasTools trust.
	// Real tool outputs or server-confirmed strong sessions on interactive clients
	// remain immediately trusted. Declarative HasTools alone without HasToolOutputs
	// is promoted to trusted in BeginTurn only when the actor has positive
	// behavioral evidence (prior tool outputs or >=30% cache hit rate).
	p.trusted = (p.interactive && (in.HasToolOutputs || strongSession || (in.HasSessionAnchor && in.MessageCount >= 4))) ||
		(p.browser && in.HasToolOutputs)
	p.single = !strongSession && !in.HasToolOutputs && !in.HasAssistantTurn && in.MessageCount <= 2
	p.noTools = !in.HasTools
	p.verified = uid != ""
	if p.verified {
		p.verifiedUIDHash = hashString(uid)
	}
	p.stream = in.Stream
	// Bind review exemption to server-confirmed RequestClass ("auto_review") or
	// interactive Codex client / internal helper calls on codex-auto-review so
	// unauthenticated script scrapers cannot spoof model="codex-auto-review" to bypass.
	p.reviewRoute = strings.EqualFold(strings.TrimSpace(in.RequestClass), "auto_review") ||
		(isReviewRouteModel(in.Model) && (in.IsInternalHelper || p.interactive))
	p.gateway = source == 0 && matchesAnySubstring(ua, cfg.gatewayUA)
	if ua != "" {
		p.uaHash = hashString(ua)
	}
	p.shared = source == 0 && !p.verified && (p.gateway || in.sharedIngress(addr, cfg))
	p.harvester = cfg.base.weights[harvesterSignal] > 0 && matchesAnySubstring(ua, cfg.blockedUA)
	p.script = ua == "node" || strings.HasPrefix(ua, "node/") || matchesAnySubstring(ua, cfg.scriptUA)
	effort := strings.ToLower(strings.TrimSpace(in.ReasoningEffort))
	p.noEffort = effort == ""
	switch effort {
	case "high", "xhigh", "max", "ultra":
		p.highEffort = true
	}
	// A request that belongs to a resolved conversation is ordinary traffic:
	// harvesters send neither a session anchor nor a thread source.
	p.hasSession = in.SessionID != "" && !in.SessionFromCacheKeyOnly
	p.hasThreadSource = strings.TrimSpace(in.ThreadSource) != ""
	p.conversation = in.HasToolOutputs || (in.HasAssistantTurn && in.MessageCount > 2 && (strongSession || p.hasThreadSource))
	if session := strings.TrimSpace(in.SessionID); session != "" {
		h := hashString(session)
		if in.SessionFromCacheKeyOnly {
			p.cacheKeyHash = h
			p.cacheKeyOnly = true
		} else {
			p.session = h
		}
	}

	epFamily := "other"
	switch {
	case strings.HasSuffix(in.Endpoint, "/chat/completions"):
		epFamily = "chat"
	case strings.HasSuffix(in.Endpoint, "/responses"):
		epFamily = "responses"
	case strings.HasSuffix(in.Endpoint, "/messages"):
		epFamily = "messages"
	}
	p.modelContext = hashString(strings.ToLower(strings.TrimSpace(in.Model))) ^ bits.RotateLeft64(hashString(epFamily), 23)

	p.globalModelContext = p.modelContext
	if source > 0 {
		p.modelContext = gatewayGroupHash(source, p.modelContext)
		if p.uaHash != 0 {
			p.uaHash = gatewayGroupHash(source, p.uaHash)
		}
	}

	length := in.PromptBytes
	if length <= 0 {
		length = len(in.PromptText)
	}
	in.PromptText = in.PromptText[:min(len(in.PromptText), maxPromptSample)]
	p.marker = cfg.base.weights[markerSignal] > 0 && maybeMatchesDistillationMarker(in.PromptText) && distillationPromptPattern.MatchString(in.PromptText)
	if matchesAnySubstring(ua, cfg.probeUA) && length <= maxMonitorProbeBytes && !p.marker && in.SampleN < 2 && !(in.Logprobs && in.TopLogprobs >= 5) {
		p.monitorProbe = true
	}
	minDup := minDuplicateBytes
	if p.highEffort || p.script {
		minDup = minShortDuplicateBytes
	}
	p.duplicateEligible = cfg.base.weights[parallelSignal] > 0 && !p.trusted && !(in.HasTools && strongSession) && !in.HasToolOutputs && !in.HasAttachments && in.MessageCount <= 2 && length >= minDup
	p.prompt = fingerprintPrompt(in, length, p.duplicateEligible, cfg)
	if source > 0 {
		p.prompt.context = gatewayGroupHash(source, p.prompt.context)
	}
	p.duplicateEligible = p.duplicateEligible && p.prompt.digest != (promptDigest{})
	// Cross-IP shared deduplication strictly requires >= 200B so short prompts
	// (e.g. 27-66 Chinese characters) never collide across unrelated users on a
	// multi-user key; the 80B floor remains active for same-actor duplicates.
	p.keyDuplicateEligible = p.duplicateEligible && length >= minDuplicateBytes
	if p.keyDuplicateEligible && cfg.NearDuplicateEnabled && length == len(in.PromptText) {
		p.completeText = in.PromptText
	}
	p.bareStateless = p.single && p.noTools && !p.trusted && !p.compaction && !in.HasAttachments
	if p.bareStateless && !p.verified && (in.SystemPromptBytes == 0 || in.SystemPromptBytes >= minTemplateSystemBytes) {
		if sys := strings.TrimSpace(in.SystemPromptHash); sys != "" {
			p.systemHash = mix64(hashString(sys)^bits.RotateLeft64(p.modelContext, 17)) | 1
			if source > 0 {
				p.systemHash = gatewayGroupHash(source, p.systemHash)
			}
			if in.SystemPromptBytes > 0 {
				p.systemBytes = uint32(min(in.SystemPromptBytes, 1<<30))
			}
		}
	}
	if cfg.VirtualPipelineMode != VirtualPipelineModeOff && p.bareStateless && !p.verified && !p.monitorProbe && !p.reviewRoute {
		p.populateVirtualPipelines(in)
	}
	return p
}

// bareTurnAxisID is a fixed marker: every bare turn without instructions in the
// same model and endpoint shares one cohort.
var bareTurnAxisID = [16]byte{'b', 'a', 'r', 'e', '-', 't', 'u', 'r', 'n', 1, 2, 3, 4, 5, 6, 7}

func (p *preparedRequest) populateVirtualPipelines(in RequestInput) {
	// A truncated system skeleton still yields axis A, so only the axes that
	// genuinely lose their identity to truncation count as skipped.
	p.vpOversize = in.UserWrapperOversize || in.ResponseFormatKind == ResponseFormatOversize
	p.vpMiddleDigest = p.prompt.digest
	// A truncated wrapper's middle digest is part of its grouping key; it
	// cannot independently distinguish documents sharing that key. Preserve
	// the request's existing complete-content fingerprint, or unknown (zero).
	if !in.UserWrapperOversize && in.UserWrapperMiddleDigest != ([12]byte{}) {
		p.vpMiddleDigest = promptDigest(in.UserWrapperMiddleDigest)
	}
	if in.UserWrapperOversize && in.PromptHash == "" && (in.PromptBytes <= 0 || in.PromptBytes != len(in.PromptText)) {
		p.vpMiddleDigest = promptDigest{}
	}
	p.vpWrapperVetoed = in.UserWrapperVetoMask != 0

	addAxis := func(kind pipelineAxis, id [16]byte, metaBytes, metaTokens uint32) {
		if id == ([16]byte{}) || int(p.vpCount) >= len(p.vpKeys) {
			return
		}
		idx := p.vpCount
		p.vpKeys[idx] = pipelineKey{context: p.modelContext, kind: kind, id: id}
		p.vpMetaBytes[idx] = metaBytes
		p.vpMetaTokens[idx] = metaTokens
		p.vpCount++
	}

	// Axis A: Skeleton-normalized system prompt (>=256 stable decoded bytes,
	// non-generic). A prompt that ran past the scan cap is identified by what
	// was scanned, so padding instructions no longer removes this axis.
	sysEligible := !in.SystemSkeletonGeneric &&
		in.SystemSkeletonHash != ([16]byte{}) && in.SystemStableBytes >= minTemplateSystemBytes
	if sysEligible {
		addAxis(axisSystemSkeleton, in.SystemSkeletonHash, in.SystemStableBytes, in.SystemStableTokens)
		p.vpSecondAxisHash = hash16To64(in.SystemSkeletonHash, 'A')
	}

	// Axis B: User prompt head+tail+wrapper skeleton (no code/diff/stack veto for strong enforcement)
	wrapEligible := in.UserWrapperEligible && !in.UserWrapperOversize && in.UserWrapperHash != ([16]byte{})
	if wrapEligible {
		addAxis(axisUserWrapper, in.UserWrapperHash, uint32(in.UserWrapperMask), uint32(in.UserWrapperFamilyCount))
		if p.vpSecondAxisHash == 0 && !p.vpWrapperVetoed {
			p.vpSecondAxisHash = hash16To64(in.UserWrapperHash, 'B')
		}
	}

	// Axis C: Custom structured output JSON schema (json_object generic mode excluded)
	schemaEligible := in.ResponseFormatKind == ResponseFormatCustomSchema && in.ResponseFormatHash != ([16]byte{})
	if schemaEligible {
		addAxis(axisResponseSchema, in.ResponseFormatHash, 0, 0)
		if p.vpSecondAxisHash == 0 {
			p.vpSecondAxisHash = hash16To64(in.ResponseFormatHash, 'C')
		}
	}

	// Layer 0/1: Static weak prompt_cache_key candidate
	cacheEligible := p.cacheKeyOnly && p.cacheKeyHash != 0
	if cacheEligible {
		var cid [16]byte
		cid[0], cid[1] = 0x01, 'K'
		cid[2], cid[3] = byte(p.cacheKeyHash), byte(p.cacheKeyHash>>8)
		cid[4], cid[5] = byte(p.cacheKeyHash>>16), byte(p.cacheKeyHash>>24)
		cid[6], cid[7] = byte(p.cacheKeyHash>>32), byte(p.cacheKeyHash>>40)
		cid[8], cid[9] = byte(p.cacheKeyHash>>48), byte(p.cacheKeyHash>>56)
		addAxis(axisStaticCacheKey, cid, 0, 0)
	}

	// Composite multi-axis pipeline key (2+ independent exact axes)
	if compID, mask := buildCompositePipelineID(
		in.SystemSkeletonHash, in.UserWrapperHash, in.ResponseFormatHash, p.cacheKeyHash,
		sysEligible, wrapEligible && !p.vpWrapperVetoed, schemaEligible, cacheEligible,
	); mask != 0 {
		p.vpCompositeAxes = mask
		var compBytes, compTokens uint32
		if mask&(1<<axisSystemSkeleton) != 0 {
			compBytes = in.SystemStableBytes
			compTokens = in.SystemStableTokens
		} else if mask&(1<<axisUserWrapper) != 0 {
			compTokens = uint32(in.UserWrapperFamilyCount)
		}
		addAxis(axisComposite, compID, compBytes, compTokens)
	}

	// The two weakest axes register last. Neither can quarantine on its own,
	// so neither may take a slot from an axis that can.
	// A wrapper that ran past the scan cap is identified by its leading
	// content instead of being dropped. It is a separate axis, not a stand-in
	// for Axis B: the tail that makes a wrapper a wrapper was never read, so
	// this never feeds the second-axis hash that cross-key matching trusts.
	if !wrapEligible && in.UserWrapperPrefixHash != ([16]byte{}) {
		addAxis(axisWrapperPrefix, in.UserWrapperPrefixHash, 0, uint32(in.UserWrapperFamilyCount))
	}

	// A bare turn that states no instructions still belongs to a cohort. The
	// absence is the shape: leaving it without an axis made "send no system
	// prompt" the way to avoid being grouped at all, which is the opposite of
	// what the floor on Axis A is for. It keys on the model and endpoint only,
	// so it never joins turns that do state instructions.
	if p.bareStateless && in.SystemStableBytes < minTemplateSystemBytes {
		addAxis(axisBareTurn, bareTurnAxisID, in.SystemStableBytes, 0)
	}

	// Axis D: Salt-resistant prompt SimHash (falls back to PromptSimHash if not separately extracted)
	p.saltSimHash = in.SaltResistantPromptSimHash
	p.saltValidBytes = in.SaltResistantValidBytes
	p.saltValidTokens = in.SaltResistantValidTokens
	if p.saltSimHash == 0 && p.prompt.sim != 0 && in.PromptText != "" && !in.UserWrapperOversize {
		sim, vb, vt := SaltResistantPromptSimHash(in.PromptText)
		p.saltSimHash, p.saltValidBytes, p.saltValidTokens = sim, vb, vt
	}
}

func hash16To64(id [16]byte, tag byte) uint64 {
	h := fnvOffset ^ uint64(tag)
	for _, b := range id {
		h = (h ^ uint64(b)) * fnvPrime
	}
	return h
}

// applyProvenCacheRetry protects a single exact retry whose weak prompt_cache_key
// previously produced an explicit upstream cache hit for the same prompt digest,
// without ever granting blanket immunity to unrelated prompts sharing that cache key.
func (p *preparedRequest) applyProvenCacheRetry() {
	p.session = p.cacheKeyHash
	p.single = false
	p.bareStateless = false
	p.duplicateEligible = false
	p.keyDuplicateEligible = false
	p.vpCount = 0
	p.saltSimHash = 0
	p.saltValidBytes = 0
	p.saltValidTokens = 0
}

type keySignalHints struct {
	crossIP            bool
	templateCoT        bool
	uaStatelessProfile bool
	virtualPipeline    bool
}

func scoreRequest(cfg *compiledConfig, p preparedRequest, in RequestInput, a *actorState, dup duplicateMatch, hints keySignalHints) scoreCard {
	var c scoreCard
	if p.harvester {
		c.add(harvesterSignal, cfg.base.weights[harvesterSignal])
	} else if p.script && !p.shared {
		c.add(scriptSignal, cfg.base.weights[scriptSignal])
	}
	if dup.triggered && cfg.base.weights[parallelSignal] > 0 {
		weight := cfg.base.weights[parallelSignal]
		if p.highEffort || dup.count > cfg.DuplicateMinCount {
			weight += 15 // heavy duplication escalates above the base
			c.duplicateAdjustment = weight - cfg.base.weights[parallelSignal]
		}
		c.add(parallelSignal, weight)
		if dup.near {
			c.add(nearSignal, 0)
		}
		if hints.crossIP {
			c.add(crossIPDupSignal, 0)
		}
	}
	if hints.templateCoT {
		c.add(templateCoTSignal, cfg.base.weights[templateCoTSignal])
	}
	if hints.uaStatelessProfile {
		c.add(uaStatelessProfileSignal, cfg.base.weights[uaStatelessProfileSignal])
	}
	if hints.virtualPipeline {
		c.add(virtualPipelineSignal, cfg.base.weights[virtualPipelineSignal])
	}
	total := a.activeRequests
	stateless := p.single && p.noTools && !p.trusted && !p.shared && !p.compaction && total > 0
	if stateless && (total >= cfg.BurstMinRequests || a.shortCount >= cfg.ShortBurstMinRequests) &&
		a.singleTurnCount*100 >= total*85 && a.noToolsCount*100 >= total*80 && a.promptRefCounts.count*100 >= total*80 {
		c.add(burstSignal, cfg.base.weights[burstSignal])
	}
	metered := int64(a.outcomes.count)
	profile := stateless && a.singleTurnCount*100 >= total*80 && metered >= 8
	zeroCache := a.eligibleCacheTotal >= 8 && a.eligibleZeroCacheCount*100 >= a.eligibleCacheTotal*85
	if profile && zeroCache {
		c.add(zeroCacheSignal, cfg.base.weights[zeroCacheSignal])
	}
	// Very short prompts cannot hit the cache. Their actual output/input ratio is independent evidence.
	if profile && a.sumPrompt > 0 && a.sumPrompt <= 800*metered && a.sumCompletion >= 800*metered && a.sumCompletion >= 3*a.sumPrompt {
		c.add(asymmetrySignal, cfg.base.weights[asymmetrySignal])
	}
	strongOutput := metered >= 8 && (a.sumCompletion >= 2500*metered || a.sumReasoning >= 800*metered)
	if stateless && strongOutput &&
		(dup.triggered && cfg.base.actionable(parallelSignal) || a.windowDuplicateHits > 0 || zeroCache) {
		c.add(cotSignal, cfg.base.weights[cotSignal])
	}
	// Module C: Per-user (gw:<uid>) behavioral catch-all for !shared && !trusted
	// actors with zero tool outputs and no high-cache trust. Catches bare_turn,
	// rotating-skeleton, and fake-tools distillation that evades VP axes.
	if !p.shared && !p.trusted && !p.compaction && !p.conversation && !a.hasHighCacheTrust() && a.toolOutputCount == 0 && total > 0 && metered > 0 {
		if a.eligibleCacheTotal >= 15 && a.eligibleZeroCacheCount*100 >= a.eligibleCacheTotal*90 &&
			a.promptRefCounts.count*100 >= total*85 {
			heavyOut := a.sumCompletion >= 1500*metered || a.sumReasoning >= 600*metered ||
				(a.sumPrompt > 0 && a.sumCompletion >= 3*a.sumPrompt)
			if heavyOut {
				c.add(zeroCacheSignal, cfg.base.weights[zeroCacheSignal])
				// The fallback profile must not turn its more permissive output
				// thresholds into a second, independently actionable CoT signal.
				if strongOutput {
					c.add(cotSignal, cfg.base.weights[cotSignal])
				}
				if total >= cfg.BurstMinRequests {
					c.add(burstSignal, cfg.base.weights[burstSignal])
				} else if a.sumPrompt > 0 && a.sumCompletion >= 3*a.sumPrompt {
					c.add(asymmetrySignal, cfg.base.weights[asymmetrySignal])
				}
			}
		}
	}
	if in.SampleN >= 2 {
		c.add(multiSampleSignal, cfg.base.weights[multiSampleSignal])
	}
	if in.Logprobs && in.TopLogprobs >= 5 {
		c.add(logprobsSignal, cfg.base.weights[logprobsSignal])
	}
	if p.highEffort && stateless {
		c.add(effortSignal, cfg.base.weights[effortSignal])
	}
	if p.marker {
		c.add(markerSignal, cfg.base.weights[markerSignal])
	}
	if !p.shared && !(p.harvester && cfg.base.actionable(harvesterSignal)) && !(dup.triggered && cfg.base.actionable(parallelSignal)) && a.eligibleCacheTotal >= 8 && (a.eligibleCacheTotal-a.eligibleZeroCacheCount)*100 >= a.eligibleCacheTotal*60 {
		c.cacheAdjustment = -min(c.score, 25)
		c.score += c.cacheAdjustment
	}
	return c
}

func corroborated(s signals, metered int) bool {
	behavior := s.has(scriptSignal) || s.has(burstSignal) || s.has(effortSignal) || s.has(parallelSignal) || s.has(multiSampleSignal) || s.has(logprobsSignal)
	outcome := s.has(zeroCacheSignal) || s.has(asymmetrySignal) || s.has(cotSignal)
	return metered >= 8 && behavior && outcome
}
