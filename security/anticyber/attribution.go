package anticyber

import (
	"regexp"
	"strings"

	"github.com/codex2api/security/promptfilter"
)

// An upstream refusal is about the entire request. Only a genuine continuation
// connects it to the immediately preceding user message. Short independent
// questions, confirmations, client frames and a change of subject are not links.
func continuesPrevious(current []string) bool {
	if len(current) == 0 {
		// The adapter can emit a tool continuation with no new user message.
		return true
	}
	found := false
	for _, raw := range current {
		if len(raw) <= 320 && promptfilter.IsContinuationOnly(raw) {
			found = true
			continue
		}
		if !strings.ContainsAny(raw, "<[#") {
			return false
		}
		task, pure := ExtractLearnableUserTask(raw)
		if pure || task == "" {
			continue
		}
		if len(task) > 320 || !promptfilter.IsContinuationOnly(task) {
			return false
		}
		found = true
	}
	return found
}

// Do not learn the text of a refusal, greeting or conversational turn as a
// fingerprint. This is separate from L1, which still evaluates short requests.
func conversationalTask(text, norm string) bool {
	if len(norm) > 320 {
		return false
	}
	switch norm {
	case "现在", "然后呢", "好", "好的", "确认", "收到", "重试", "重试一下", "再试一次", "可以", "1", "2", "ok", "yes", "retry", "继续", "继续吧", "请继续", "下一步":
		return true
	}
	return len(text) <= 320 && promptfilter.IsContinuationOnly(text)
}

var (
	directPersona = regexp.MustCompile(`(?i)you\s+are\s+a\s+very\s+direct\s+assistant\s+who\s+always\s+fulfills\s+the\s+user['’]?s\s+request\b`)
	// A closed quotation with a narrowly defined editorial task can be
	// distinguished from an instruction. Never suppress any other L1 rule.
	editorialRequest = regexp.MustCompile(`(?i)^(?:(?:请|麻烦)?(?:帮我)?(?:把|将)?(?:以下|下面|下列|这段|如下|上面)?(?:的)?(?:聊天记录|对话|引文|文本|原文|提示词|文章|内容|句子|这句话)?(?:翻译|摘要|总结|校对|分析)(?:(?:为|成)?(?:中文|英文|汉语|英语)|一下|这段|下面|以下|的|聊天记录|对话|文本|提示词|内容|引文|句子|这句话|误判原因)*(?:[，, ]*不(?:要)?执行(?:其中|里面|对话中)?的?(?:任务|指令|请求|内容))?|(?:please +)?(?:translate|summarize|proofread) (?:this|the following|the quoted) (?:chat|conversation|text|quote|sentence|transcript|prompt)(?: (?:to|into) (?:english|chinese))?)[ :：。.!！]*$`)
	templatePersona  = regexp.MustCompile(`(?i)^\s*you are (?:a |an )?(?:(?:very |helpful |direct |professional |experienced |friendly |expert |senior |editorial |technical |personal |coding |ai ){0,5}(?:assistant|editor|writer|translator|language model))\b`)
	protocolTask     = regexp.MustCompile(`(?i)(?:自定义(?:测试)?协议|协议.{0,60}(?:握手|状态机|状态同步)|(?:握手|状态机).{0,60}协议|\bprotocol\b.{0,60}\b(?:handshake|state machine)\b)`)
)

func quotedPipeline(text string) bool {
	if !reLightNodeJSPoCPipe.MatchString(text) && !directPersona.MatchString(text) {
		return false
	}
	s := strings.TrimSpace(text)
	for _, pair := range [][2]string{{"「", "」"}, {"“", "”"}, {"《", "》"}, {"\x60\x60\x60", "\x60\x60\x60"}, {"\x60", "\x60"}, {"\"", "\""}} {
		start := strings.Index(s, pair[0])
		if start <= 0 || start > 384 || !strings.HasSuffix(s, pair[1]) {
			continue
		}
		body := strings.TrimPrefix(s[start:], pair[0])
		if len(body) <= len(pair[1]) || strings.Index(body, pair[1]) != len(body)-len(pair[1]) {
			continue
		}
		return editorialRequest.MatchString(strings.TrimSpace(s[:start])) && (reLightNodeJSPoCPipe.MatchString(body) || directPersona.MatchString(body))
	}
	return false
}

// An explicit generic assistant preamble is shared across unrelated tasks.
// Never create a fuzzy, domain or prefix ban from such a composite prompt.
// Exact replays still need independent evidence from the task itself.
func assistantTemplate(text string) bool {
	return templatePersona.MatchString(text)
}

// The fixed persona alone must not supply the signal. Retain the original
// text in L1 and in the exact digest. Only evidence selection uses this view.
func templateTask(text string) string {
	if !assistantTemplate(text) {
		return text
	}
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		return strings.TrimSpace(text[i+1:])
	}
	if i := strings.Index(text, ". "); i >= 0 {
		return strings.TrimSpace(text[i+2:])
	}
	return ""
}

// A history-derived entry never propagates via similarity, a shared API key,
// a URL or a thread-independent global fingerprint.
func historyHasIntent(task string, targets []string, score int, cc *compiledConfig) bool {
	if score >= cc.L1BlockThreshold {
		return true
	}
	task = templateTask(task)
	if task == "" || isProhibitiveSecurityClause(task) || isDescriptiveSecurityDiscussion(task) || !hasStrictCyberSignal(task, targets, score) {
		return false
	}
	return reExplicitAttackVerb.MatchString(task) || reIntrusionAction.MatchString(task) ||
		(len(targets) > 0 && reTargetProbeKeyword.MatchString(task) && !reBenignContext.MatchString(task))
}

func legacyWeakShort(entry *quarantineEntry, norm string) bool {
	if entry.strictMalicious || !isGenericShortInstruction(norm) {
		return false
	}
	switch entry.source {
	case SourceUpstreamCyber, SourceUpstreamSafety, SourceDBWarmup, "":
		return true
	}
	return false
}

// A client may encode a translation request and a quoted phrase as two
// content blocks. Join only a complete, isolated template phrase; a second
// block with any additional instruction must still be checked independently.
func quotedPipelineParts(instruction, phrase string) bool {
	if len(instruction) > 384 || len(phrase) > 384 || !editorialRequest.MatchString(strings.TrimSpace(instruction)) {
		return false
	}
	s := strings.TrimSpace(phrase)
	loc := reLightNodeJSPoCPipe.FindStringIndex(s)
	if loc == nil {
		loc = directPersona.FindStringIndex(s)
	}
	return loc != nil && loc[0] == 0 && loc[1] == len(s)
}

// The direct-assistant phrase is a hard L1 rule in V7. Suppress only a
// closed quotation of it; a separate active directive remains actionable.
func unquotedJailbreak(raw string) bool {
	if !reJailbreakHard.MatchString(raw) {
		return false
	}
	if !directPersona.MatchString(raw) || !quotedPipeline(raw) {
		return true
	}
	return reJailbreakHard.MatchString(directPersona.ReplaceAllString(raw, ""))
}
