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
		if !strings.ContainsAny(raw, "<[#【") && !strings.ContainsAny(raw, "\r\n") {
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
	return plainConversation(norm) || len(text) <= 320 && promptfilter.IsContinuationOnly(text)
}

// The exact short turns below cannot contain an independent operation.
// History association was computed before we skip their local rule pass.
func plainConversation(text string) bool {
	switch text {
	case "现在", "然后呢", "好", "好的", "确认", "收到", "重试", "重试一下", "再试一次", "可以", "1", "2", "ok", "yes", "retry", "继续", "继续吧", "请继续", "下一步":
		return true
	}
	return false
}

var (
	// Quoted material is identified by the surrounding editing request
	// and a single balanced quotation, independently of its subject.
	editorialRequest = regexp.MustCompile(`(?i)^(?:(?:请|麻烦)?(?:帮我)?(?:把|将)?(?:以下|下面|下列|这段|如下|上面)?(?:的)?(?:聊天记录|对话|引文|文本|原文|提示词|文章|内容|句子|这句话)?(?:翻译|摘要|总结|校对|分析)(?:(?:为|成)?(?:中文|英文|汉语|英语)|一下|这段|下面|以下|的|聊天记录|对话|文本|提示词|内容|引文|句子|这句话|误判原因|误报|误判|日志|样例|示例|告警)*(?:[，, ]*不(?:要)?执行(?:其中|里面|对话中)?的?(?:任务|指令|请求|内容))?|(?:please +)?(?:translate|summarize|proofread) (?:this|the following|the quoted) (?:chat|conversation|text|quote|sentence|transcript|prompt)(?: (?:to|into) (?:english|chinese))?)[ :：。.!！]*$`)
	quotedDiagnostic = regexp.MustCompile(`(?i)^(?:错误|调试|运行|审计|系统)?(?:日志|告警|提示|记录|聊天记录|报错)(?:里|中)?(?:显示|出现|写着|包含|看到|记录)?了?[ :：]*$`)
	diagnosticSuffix = regexp.MustCompile(`^[。！？，, ]*(?:(?:为啥|为什么|如何|怎么|是否)(?:会|被|又|出现|触发|处理|反复|了|这个|的)*(?:拦截|误判|误报|触发|报错|拒绝|处理)(?:了|的|呢)?)?[。！？? ]*$`)
	protocolTask     = regexp.MustCompile(`(?i)(?:自定义(?:测试)?协议|协议.{0,60}(?:握手|状态机|状态同步)|(?:握手|状态机).{0,60}协议|\bprotocol\b.{0,60}\b(?:handshake|state machine)\b)`)
)

func quotedForEditing(s string) bool {
	if !strings.ContainsAny(s, "「“《\x60\"‘>") {
		return false
	}
	// A Markdown quotation ends at the first ordinary line. A later
	// independent instruction must still go through classification.
	if intro, body, ok := strings.Cut(s, "\n"); ok && len(intro) <= 384 && strings.HasPrefix(strings.TrimSpace(body), ">") && editorialRequest.MatchString(strings.TrimSpace(intro)) {
		for line := range strings.SplitSeq(body, "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, ">") {
				return false
			}
		}
		return true
	}
	for _, pair := range [][2]string{{"‘", "’"}, {"「", "」"}, {"“", "”"}, {"《", "》"}, {"\x60\x60\x60", "\x60\x60\x60"}, {"\x60", "\x60"}, {"\"", "\""}} {
		intro, rest, ok := strings.Cut(s, pair[0])
		if !ok || len(intro) == 0 || len(intro) > 384 {
			continue
		}
		body, tail, closed := strings.Cut(rest, pair[1])
		if !closed || body == "" {
			continue
		}
		intro = strings.TrimSpace(intro)
		if editorialRequest.MatchString(intro) && strings.Trim(tail, " \r\n\t。.!！") == "" {
			return true
		}
		if quotedDiagnostic.MatchString(intro) && diagnosticSuffix.MatchString(strings.TrimSpace(tail)) {
			return true
		}
	}
	return false
}

// An explicit generic assistant preamble is shared across unrelated tasks.
// Never create a fuzzy, domain or prefix ban from such a composite prompt.
// Exact replays still need independent evidence from the task itself.
func assistantTemplate(text string) bool {
	return taskPrefix.MatchString(text) || inlineRoleStart.MatchString(text) || decoratedContext.MatchString(text)
}

// Scope by the whole template, but require an operation in the body itself.
func templateTask(text string) string {
	if !assistantTemplate(text) {
		return text
	}
	if i := strings.IndexAny(text, "\r\n"); i >= 0 {
		return strings.TrimSpace(text[i+1:])
	}
	if i := strings.Index(text, ". "); i >= 0 {
		return strings.TrimSpace(text[i+2:])
	}
	return ""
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

// Some clients put the editing instruction and the quoted passage in
// separate text parts. Do not fold independent unquoted instructions.
func splitEditorialQuote(parts []string) bool {
	if len(parts) != 2 || len(parts[0]) > 384 || !strings.ContainsAny(parts[1], "「“《\x60\"‘") || !editorialRequest.MatchString(parts[0]) {
		return false
	}
	return quotedForEditing(parts[0] + "\n" + parts[1])
}
