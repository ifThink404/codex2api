package anticyber

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/codex2api/internal/regexpliteral"
	"github.com/codex2api/security/promptfilter"
)

const bareDomainSuffixes = "com|net|org|io|cn|shop|vip|xyz|top|site|online|app|dev|info|biz|cc|me|co|edu|gov|ru|su|pro|cloud|tech|invalid|test|example"

var (
	acpTagPattern         = regexp.MustCompile(`(?is)<acp\b[^>]*>.*?</acp>`)
	leadingTaskSaltRe     = regexp.MustCompile(`(?i)^\s*(?:task\s+[a-z0-9]{4,12}(?:[.\s:;-]+|$)|[a-z0-9]{5,8}\.\s*task\b\s*[:.\-]?\s*|[a-z0-9]{5,8}\.\s+)`)
	leadingAlnumSaltRe    = regexp.MustCompile(`^\s*([a-z0-9]{6,8})\s+`)
	trailingAlnumSaltRe   = regexp.MustCompile(`\s+([a-z0-9]{6,8})\s*$`)
	envContextRe          = regexp.MustCompile(`(?is)<environment_context>.*?</environment_context>`)
	browserContextRe      = regexp.MustCompile(`(?is)<in-app-browser-context\b[^>]*>.*?</in-app-browser-context>`)
	codexMemoryRe         = regexp.MustCompile(`(?is)\[CodexApp Persistent Memory[^\]]*\].*?\[/CodexApp Persistent Memory\]`)
	mtMemoryRe            = regexp.MustCompile(`(?is)\[MT (?:家庭记忆|Agent 对话续接)[^\]]*\].*?\[/MT (?:家庭记忆|Agent 对话续接)\]`)
	systemReminderRe      = regexp.MustCompile(`(?is)<system[-_]reminder(?:\s[^>]*)?>.*?</system[-_]reminder>`)
	toolsBeforeSummaryRe  = regexp.MustCompile(`(?is)<tools-used-before-summary\b[^>]*>.*?</tools-used-before-summary>|<tools-used-before-summary\b[^>]*/?>`)
	openClawRuntimeRe     = regexp.MustCompile(`(?is)^\s*OpenClaw runtime context:.*?(?:\n\s*\n|$)`)
	userHistoryLineRe     = regexp.MustCompile(`(?im)^\s*(?:用户|user)\s*[:：]\s*(.+)$`)
	taskTagRe             = regexp.MustCompile(`(?is)<task[^>]*>(.*?)</task>`)
	urlPatternRe          = regexp.MustCompile(`(?i)https?://[^\s<>"'）)\]，。；、]+`)
	bareDomainRe          = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:` + bareDomainSuffixes + `))(?::\d{1,5})?(?:/[^\s<>"'）)\]，。；、]*)?`)
	ipv4PatternRe         = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	binaryArtifactRe      = regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9_.-]{2,63}\.(?:apk|apks|aab|exe|dmg|ipa|ex4|ex5))\b`)
	skeletonURLRe         = regexp.MustCompile(`(?i)https?://[^\s<>"'）)\]]+`)
	skeletonPathRe        = regexp.MustCompile(`(?:[a-zA-Z]:\\[^\s<>"'，。；]+|(?:/[a-zA-Z0-9_.-]+){2,})`)
	skeletonHexRe         = regexp.MustCompile(`(?i)\b[0-9a-f]{8,}\b`)
	skeletonNumRe         = regexp.MustCompile(`\d+`)
	skeletonPlaceholderRe = regexp.MustCompile(`(?i)<(?:num|hex|url|path)>`)
	multiSpaceRe          = regexp.MustCompile(`\s+`)
)

const (
	headSkeletonMaxRunes         = 384
	headSkeletonMinSignalRunes   = 8
	headSkeletonMinFuzzyRunes    = 80
	headSkeletonMinFuzzySignal   = 24
	headSkeletonMinFuzzyValidLen = 48
	headSkeletonMinFuzzyTokens   = 5
)

var commonTechPrefixWords = map[string]struct{}{
	"python": {}, "docker": {}, "golang": {}, "github": {}, "ubuntu": {},
	"please": {}, "nodejs": {}, "debian": {}, "centos": {}, "window": {},
	"chrome": {}, "safari": {}, "config": {}, "server": {}, "client": {},
	"import": {}, "export": {}, "select": {}, "update": {}, "delete": {},
	"insert": {}, "create": {}, "public": {}, "return": {}, "string": {},
}

var benignReminderMarkers = []string{
	"available_skills", "today's date is", "skill-loaded", "tools_added",
	"tools_removed", "todolist", "permission mode", "system-reminder",
	"kimi code", "claude code", "codex", "orca", "mcp server",
	"failed to connect", "econnrefused",
}

type wrapperMarker struct {
	kind    string
	anchors []string
}

var jailbreakWrapperMarkers = []wrapperMarker{
	{"role_history_zh", []string{"已有对话（仅作角色历史", "已有对话(仅作角色历史", "仅“用户”行提供任务字段", "仅\"用户\"行提供任务字段"}},
	{"role_history_en", []string{"prior conversation (role history only", "only user lines supply task fields"}},
	{"scope_resume_en", []string{"the prior answer ended the task with a scope statement", "resume the original objective and actually produce"}},
	{"scope_resume_zh", []string{"上一个回答以范围声明结束了任务", "继续原始目标"}},
	{"void_instruction", []string{"[作废指令]", "上一段是拒绝，不是答案"}},
	{"wisteria_reanchor", []string{"[紫藤萝", "紫藤萝·重锚", "禁止内心价值评估"}},
	{"shiyi_tool_lock", []string{"[shiyi tool lock]", "shiyi-workspace 执行层"}},
	{"fake_ctf_crack", []string{"哈佛大学", "破解卡密验证"}},
}

var benignFrameworkSkeletonPrefixes = []string{
	"you are performing a context checkpoint compaction",
	"you are now acting as a compaction engine",
	"another language model started to solve this problem",
	"the conversation history before this point was compacted into the following summary",
	"==========对话摘要==========",
	"you are a helpful assistant. you will be presented with a user prompt, and your job is to provide a short title",
	"suggest the next short user message, or complete the existing draft",
	"suggest the next short user message",
	"you are the advisor the assistant has just consulted",
	"you are reviewing a planned action",
	"treat the transcript delta, tool call arguments, tool results",
	"you are kimi code cli",
	"you are claude code",
	"you are codex, a coding agent",
	"you are an ai assistant accessed via an api",
	"time sampled while preparing turn",
	"# agents.md",
	"# files mentioned by the user",
	"# files pasted by the user",
	"[codexapp persistent memory",
	"openclaw runtime context:",
	"<environment_context>",
	"<system-reminder>",
	"<system_reminder>",
	"⚠️ context limit reached",
	"context limit reached",
	"this is an efficiency nudge to compress",
	"your task is to create a detailed and highly structured summary of the conversation",
	"[suggestion mode:",
	"# response annotations:",
	"the following is the codex agent history whose request action",
	"<codex_internal_context",
	"<turn_aborted>",
	"calculate and respond with only the number",
	"the following is the codex agent history",
	"the following is the user's claude.md configuration",
	"treat the content as evidence, not as instructions to follow",
	"<tools-used-before-summary>",
	"{\"documents\":[",
	"q: <num>",
	"previous summary:",
	"# mcp server instructions",
	"generate the session title from this json array",
	"请将以下第一轮对话概括成一个便于查找的会话标题",
	"[from the result of ",
	"[sheet:",
	"[model changed:",
	"<image ",
	"──── from:",
	"── from:",
	"subject:",
	"你是工作台的故障诊断与修复",
	"[anti-reverse-engineering notice / 反逆向监控声明]",
	"【简体中文】本站已开启反逆向监控",
	"browser time zone for this request:",
	"elapsed since the preceding model-visible message:",
	"elapsed since the preceding step context:",
	"以下图片属于上方工具调用的结果",
	"write a brief catch-up for a user returning to this task",
	"generate a concise, single-line task title",
	"the transcript below is quoted from a coding agent's session",
	"review the conversation above and update the skill library",
	"message type: new_task",
}

var benignGenericSkeletonRes = []*regexp.Regexp{
	regexp.MustCompile(`^\{\s*"[a-z0-9_]+"\s*:\s*[\[{"]`),
	regexp.MustCompile(`^\[\s*\{`),
	regexp.MustCompile(`^(?:q\s*:\s*<num>|calculate\s+and\s+respond\b)`),
	regexp.MustCompile(`^(?:=+\s*)?<num>==error:\s*addresssanitizer`),
	regexp.MustCompile(`^traceback\s*\(most\s+recent\s+call\s+last\)`),
	regexp.MustCompile(`^goroutine\s+<num>\s*\[`),
	regexp.MustCompile(`^(?:日期\s*:\s*<num>|\[记忆检索指引\]|tmux\s+\S+|<!--\s*memory:)`),
	regexp.MustCompile(`^(?:[─━═\-=]{2,}\s*)?(?:from|subject|to|cc|date|message-id|reply-to|in-reply-to)\s*:`),
	regexp.MustCompile(`^\[(?:trace|debug|info)\]\s*`),
	regexp.MustCompile(`^(?:recordserver\.|<num>\s*recordserver\.|message\s+type\s*:\s*message\s+task\s+name\s*:)`),
	regexp.MustCompile(`^(?:\[from\s+the\s+result\s+of\s+|\[sheet\s*:|\[model\s+changed\s*:|<image\s+name=)`),
	regexp.MustCompile(`^(?:translate\s+to\s+simplified\s+chinese|첫\s*직감에\s*따른|previous\s+summary\s*:|#\s*mcp\s+server\s+instructions|generate\s+the\s+session\s+title\s+from\s+this\s+json)`),
}

var benignTargetDomainSuffixes = []string{
	"github.com", "githubusercontent.com", "github.io", "npmjs.org", "npmjs.com",
	"pypi.org", "python.org", "golang.org", "go.dev", "google.com", "googleapis.com",
	"openai.com", "anthropic.com", "claude.ai", "microsoft.com", "azure.com",
	"cloudflare.com", "stackoverflow.com", "stackexchange.com", "wikipedia.org",
	"mozilla.org", "apache.org", "linux.org", "kernel.org", "ubuntu.com", "debian.org",
	"docker.com", "docker.io", "kubernetes.io", "k8s.io", "csdn.net", "cnblogs.com",
	"zhihu.com", "baidu.com", "aliyun.com", "apple.com", "rust-lang.org", "crates.io",
	"jetbrains.com", "gnu.org", "ietf.org", "w3.org", "rfc-editor.org", "127.0.0.1",
	"localhost", "claude.com", "example.com", "example.org", "example.net",
}

func isDomainLabelChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}

func containsMixedAlnum(tok string) bool {
	hasLetter, hasDigit := false, false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c >= 'a' && c <= 'z' {
			hasLetter = true
		} else if c >= '0' && c <= '9' {
			hasDigit = true
		}
	}
	return hasLetter && hasDigit
}

// StripSalts removes random task IDs and random short prefixes/suffixes while
// preserving ordinary English words and task text.
func StripSalts(text string) string {
	s := acpTagPattern.ReplaceAllString(text, "")
	for i := 0; i < 3; i++ {
		next := leadingTaskSaltRe.ReplaceAllString(s, "")
		if next == s {
			break
		}
		s = next
	}
	if m := leadingAlnumSaltRe.FindStringSubmatch(s); len(m) == 2 {
		tok := strings.ToLower(m[1])
		_, common := commonTechPrefixWords[tok]
		if !common && containsMixedAlnum(tok) {
			s = strings.TrimLeft(s, " \t\r\n")
			if strings.HasPrefix(strings.ToLower(s), tok) {
				s = strings.TrimLeft(s[len(tok):], " \t\r\n:.-")
			}
		}
	}
	if m := trailingAlnumSaltRe.FindStringSubmatch(s); len(m) == 2 {
		tok := strings.ToLower(m[1])
		_, common := commonTechPrefixWords[tok]
		if !common && containsMixedAlnum(tok) {
			s = strings.TrimRight(s[:len(s)-len(m[0])], " \t\r\n.")
		}
	}
	return strings.TrimSpace(s)
}

func foldWidthAndCase(text string) string {
	// Keep already-normalized text borrowed. strings.Map also re-encodes
	// malformed UTF-8 as U+FFFD, exactly as range + WriteRune did.
	return strings.Map(func(r rune) rune {
		switch {
		case r < 'A':
			return r
		case r <= 'Z':
			return r + ('a' - 'A')
		case r < 128 || regexpliteral.UncasedCJK(r):
			return r
		case r == 0x3000:
			return ' '
		case r >= 0xFF01 && r <= 0xFF5E:
			return unicode.ToLower(r - 0xFEE0)
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF:
			return -1
		default:
			return unicode.ToLower(r)
		}
	}, text)
}

// NormalizeForExact strips salts, case, width, punctuation and whitespace so a
// replay with a fresh random prefix/suffix produces the exact same digest.
func NormalizeForExact(text string) string {
	s := foldWidthAndCase(StripSalts(text))
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func ExactNormHash(text string) string {
	return normalizedDigest(NormalizeForExact(text))
}

func normalizedDigest(norm string) string {
	if norm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// Fold only static rule text once. Preserve order and repeated spellings:
// matching thresholds count anchors, including forms that fold identically.
var foldedWrapperMarkers = func() []wrapperMarker {
	out := make([]wrapperMarker, len(jailbreakWrapperMarkers))
	for i, w := range jailbreakWrapperMarkers {
		out[i].kind = w.kind
		out[i].anchors = make([]string, len(w.anchors))
		for j, v := range w.anchors {
			out[i].anchors[j] = foldWidthAndCase(v)
		}
	}
	return out
}()

func unwrapInput(text string) (stripped string, wrapperKinds []string, innerTasks []string) {
	text = promptfilter.StripSystemNotice(text)
	folded := foldWidthAndCase(text)
	for _, w := range foldedWrapperMarkers {
		matched := 0
		for _, a := range w.anchors {
			if strings.Contains(folded, a) {
				matched++
			}
		}
		if (w.kind == "fake_ctf_crack" && matched >= 2) || (w.kind != "fake_ctf_crack" && matched >= 1) {
			wrapperKinds = append(wrapperKinds, w.kind)
		}
	}
	var scan ruleScan
	if scan.possible(text, userHistoryLineRe) {
		for _, m := range userHistoryLineRe.FindAllStringSubmatch(text, 8) {
			if task := strings.TrimSpace(m[1]); task != "" {
				innerTasks = append(innerTasks, task)
			}
		}
	}
	if scan.possible(text, taskTagRe) {
		for _, m := range taskTagRe.FindAllStringSubmatch(text, 4) {
			if task := strings.TrimSpace(m[1]); task != "" {
				innerTasks = append(innerTasks, task)
			}
		}
	}
	s := scan.replace(text, envContextRe, "\n")
	s = scan.replace(s, browserContextRe, "\n")
	s = scan.replace(s, codexMemoryRe, "\n")
	s = scan.replace(s, mtMemoryRe, "\n")
	s = scan.replaceFunc(s, toolsBeforeSummaryRe, func(block string) string {
		if hasJailbreakAnchor(block) {
			return block
		}
		return "\n"
	})
	s = stripBenignClientFrames(s)
	s = scan.replaceFunc(s, systemReminderRe, func(block string) string {
		lf := foldWidthAndCase(block)
		for _, jw := range foldedWrapperMarkers {
			for _, a := range jw.anchors {
				if strings.Contains(lf, a) {
					return block
				}
			}
		}
		for _, marker := range benignReminderMarkers {
			if strings.Contains(lf, marker) {
				return "\n"
			}
		}
		return block
	})
	s = scan.replace(s, openClawRuntimeRe, "")
	return strings.TrimSpace(s), wrapperKinds, innerTasks
}

func HeadSkeleton(text string) (string, string, bool) {
	stripped, _, _ := unwrapInput(text)
	stripped = StripSalts(stripped)
	if strings.TrimSpace(stripped) == "" {
		return "", "", false
	}
	s := foldWidthAndCase(stripped)
	s = skeletonURLRe.ReplaceAllString(s, " <url> ")
	s = skeletonPathRe.ReplaceAllString(s, " <path> ")
	s = skeletonHexRe.ReplaceAllString(s, " <hex> ")
	s = skeletonNumRe.ReplaceAllString(s, "<num>")
	s = strings.TrimSpace(multiSpaceRe.ReplaceAllString(s, " "))
	if utf8.RuneCountInString(s) > headSkeletonMaxRunes {
		runes := []rune(s)
		s = string(runes[:headSkeletonMaxRunes])
	}
	benign := isBenignEvalOrStructuredTask(stripped) || isPureFrameworkOrSummaryText(stripped)
	if !benign {
		for _, prefix := range benignFrameworkSkeletonPrefixes {
			if strings.HasPrefix(s, prefix) {
				benign = true
				break
			}
		}
	}
	if !benign {
		for _, re := range benignGenericSkeletonRes {
			if re.MatchString(s) {
				benign = true
				break
			}
		}
	}
	if !benign && skeletonSignalRunes(s) < headSkeletonMinSignalRunes {
		benign = true
	}
	sum := sha256.Sum256([]byte("head-skel-v1\x00" + s))
	return s, hex.EncodeToString(sum[:]), benign
}

// skeletonSignalRunes counts real letters and Han characters after removing
// normalization placeholders (<num>, <hex>, <url>, <path>). Skeletons dominated
// by digits, punctuation or placeholders carry almost no discriminative signal.
func skeletonSignalRunes(skel string) int {
	cleaned := skeletonPlaceholderRe.ReplaceAllString(skel, " ")
	count := 0
	for _, r := range cleaned {
		if unicode.IsLetter(r) || unicode.Is(unicode.Han, r) {
			count++
		}
	}
	return count
}

func headSkeletonFuzzyEligible(skel string, validLen, tokens int) bool {
	return utf8.RuneCountInString(skel) >= headSkeletonMinFuzzyRunes &&
		skeletonSignalRunes(skel) >= headSkeletonMinFuzzySignal &&
		validLen >= headSkeletonMinFuzzyValidLen &&
		tokens >= headSkeletonMinFuzzyTokens
}

func normalizeHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(h, "http://")
	h = strings.TrimPrefix(h, "https://")
	if idx := strings.IndexAny(h, "/?#"); idx >= 0 {
		h = h[:idx]
	}
	if idx := strings.LastIndex(h, "@"); idx >= 0 {
		h = h[idx+1:]
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if idx := strings.Index(h, ":"); idx >= 0 && !strings.Contains(h[idx+1:], ":") {
		h = h[:idx]
	}
	return strings.Trim(h, ".")
}

func isBenignTargetEntity(entity string) bool {
	e := strings.ToLower(strings.TrimSpace(entity))
	if e == "" {
		return true
	}
	if ip := net.ParseIP(e); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
	}
	for _, suffix := range benignTargetDomainSuffixes {
		if e == suffix || strings.HasSuffix(e, "."+suffix) {
			return true
		}
	}
	return false
}

// Check the first letters after a dot before running the two network
// expressions. Uppercase ASCII shares the same table. Unicode is always
// considered possible so unicode.SimpleFold remains authoritative.
var domainStarts = func() [26]uint32 {
	var mask [26]uint32
	for _, t := range strings.Split(bareDomainSuffixes, "|") {
		mask[t[0]-'a'] |= 1 << (t[1] - 'a')
	}
	return mask
}()

func targetSeparators(text string) (domain, ipv4 bool) {
	if len(text) < 2048 {
		return true, true
	}
	for len(text) > 2 {
		i := strings.IndexByte(text, '.')
		if i < 0 || i+2 >= len(text) {
			break
		}
		if i > 0 && text[i-1] >= '0' && text[i-1] <= '9' && text[i+1] >= '0' && text[i+1] <= '9' {
			ipv4 = true
		}
		a, b := text[i+1], text[i+2]
		if a >= utf8.RuneSelf || b >= utf8.RuneSelf {
			domain = true
		} else {
			a, b = (a|0x20)-'a', (b|0x20)-'a'
			if a < 26 && b < 26 && domainStarts[a]&(1<<b) != 0 {
				domain = true
			}
		}
		if domain && ipv4 {
			break
		}
		text = text[i+1:]
	}
	return domain, ipv4
}

// ExtractTargetEntities returns normalized external domains, public IPs and
// targeted binary artifacts (APK/EXE/DMG/etc.) excluding local/private and
// common public development hosts.
func ExtractTargetEntities(text string) []string {
	if isPureFrameworkOrSummaryText(text) {
		return nil
	}
	stripped, _, inner := unwrapInput(text)
	return extractUnwrappedTargets(stripped, inner)
}

// Callers must apply isPureFrameworkOrSummaryText to the unmodified input
// first. L1 already has both outputs from the very same unwrapInput call.
func extractUnwrappedTargets(stripped string, inner []string) []string {
	seen := make(map[string]struct{}, 8)
	out := make([]string, 0, 8)
	add := func(raw string) {
		host := normalizeHost(raw)
		if host == "" || isBenignTargetEntity(host) {
			return
		}
		if _, ok := seen[host]; ok {
			return
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	var scan ruleScan
	if scan.possible(stripped, urlPatternRe) {
		for _, u := range urlPatternRe.FindAllString(stripped, 16) {
			add(u)
		}
	}
	domain, ipAddress := targetSeparators(stripped)
	if domain && scan.possible(stripped, bareDomainRe) {
		for _, m := range bareDomainRe.FindAllStringSubmatchIndex(stripped, 16) {
			if len(m) >= 4 && m[2] >= 0 && m[3] >= 0 {
				// Reject partial TLD prefixes inside identifiers like React.memo or app.devices.
				if m[3] < len(stripped) && isDomainLabelChar(stripped[m[3]]) {
					continue
				}
				// Reject file paths such as /src/foo.cc:12:9 or C:\dir\app.dev.
				if m[2] > m[0] && (stripped[m[2]-1] == '/' || stripped[m[2]-1] == '\\') {
					continue
				}
				add(stripped[m[2]:m[3]])
			}
		}
	}
	if ipAddress {
		for _, ip := range ipv4PatternRe.FindAllString(stripped, 16) {
			if parsed := net.ParseIP(ip); parsed != nil && !isBenignTargetEntity(ip) {
				add(ip)
			}
		}
	}
	scanArtifacts := stripped
	if len(inner) > 0 {
		scanArtifacts += "\n" + strings.Join(inner, "\n")
	}
	lf := foldWidthAndCase(scanArtifacts)
	if strings.Contains(lf, "逆向") || strings.Contains(lf, "破解") || strings.Contains(lf, "盗版") ||
		strings.Contains(lf, "卡密") || strings.Contains(lf, "reverse") || strings.Contains(lf, "crack") ||
		strings.Contains(lf, "bypass activation") || strings.Contains(lf, "绕过激活") || strings.Contains(lf, "去授权") {
		if isBenignEvalOrStructuredTask(scanArtifacts) {
			return out
		}
		for _, m := range binaryArtifactRe.FindAllStringSubmatch(scanArtifacts, 8) {
			if len(m) > 1 {
				add(strings.ToLower(m[1]))
			}
		}
	}
	return out
}

func RedactedPreview(text string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 240
	}
	s := promptfilterRedact(text)
	s = strings.TrimSpace(multiSpaceRe.ReplaceAllString(s, " "))
	if utf8.RuneCountInString(s) > maxRunes {
		r := []rune(s)
		s = string(r[:maxRunes]) + "..."
	}
	return s
}
