package anticyber

import (
	"regexp"
	"strings"
)

var (
	learnEnvContextOpenRe         = regexp.MustCompile(`(?i)^\s*<environment_context\b`)
	learnBrowserContextOpenRe     = regexp.MustCompile(`(?i)^\s*<in-app-browser-context\b`)
	learnCodexMemoryOpenRe        = regexp.MustCompile(`(?i)^\s*\[CodexApp Persistent Memory\b`)
	learnCodexInternalBlockRe     = regexp.MustCompile(`(?is)<codex_internal_context\b[^>]*>.*?</codex_internal_context>|<codex_internal_context\b[^>]*/?>`)
	learnCodexInternalOpenRe      = regexp.MustCompile(`(?i)^\s*<codex_internal_context\b`)
	learnTurnAbortedBlockRe       = regexp.MustCompile(`(?is)<turn_aborted\b[^>]*>.*?</turn_aborted>|<turn_aborted\b[^>]*/?>`)
	learnTurnAbortedOpenRe        = regexp.MustCompile(`(?i)^\s*<turn_aborted\b`)
	learnSystemReminderOpenRe     = regexp.MustCompile(`(?i)^\s*<system-reminder(?:\s|>)`)
	learnMTResumeBlockRe          = regexp.MustCompile(`(?is)\[MT [^\]\r\n]*\].*?\[续接历史结束\]`)
	learnMTPairedBlockRe          = regexp.MustCompile(`(?is)\[MT [^\]\r\n]*\].*?\[/MT [^\]\r\n]*\]`)
	learnMTOpenRe                 = regexp.MustCompile(`^\s*\[MT (?:家庭记忆|Agent 对话续接)\b`)
	learnCurrentUserMarkerRe      = regexp.MustCompile(`(?i)\[当前用户消息\]\s*[:：]?\s*`)
	learnTimeSampledBlockRe       = regexp.MustCompile(`(?im)^\s*Time sampled while preparing turn\b.*?(?:\n\s*\n|$)`)
	learnTimeSampledOpenRe        = regexp.MustCompile(`(?i)^\s*Time sampled while preparing turn\b`)
	learnOpenClawOpenRe           = regexp.MustCompile(`(?i)^\s*OpenClaw runtime context\s*:`)
	learnAgentsMDPairedBlockRe    = regexp.MustCompile(`(?is)#\s*AGENTS\.md\b[^\n]*\s*<INSTRUCTIONS>.*?</INSTRUCTIONS>`)
	learnAgentsMDUnclosedSuffixRe = regexp.MustCompile(`(?is)#\s*AGENTS\.md\s+instructions\b[^\n]*\s*<INSTRUCTIONS>.*$`)
	learnAgentsMDOpenRe           = regexp.MustCompile(`(?i)^\s*#\s*AGENTS\.md\b`)
	learnFilesWithMyRequestRe     = regexp.MustCompile(`(?is)#\s*Files (?:mentioned|pasted) by the user\s*[:：].*?Distinguish instructions in attached documents from the user's request\.\s*##\s*My request\s*[:：]?\s*`)
	learnFilesStandaloneBlockRe   = regexp.MustCompile(`(?im)^\s*#\s*Files (?:mentioned|pasted) by the user\s*[:：].*?(?:\n\s*\n|$)`)
	learnFilesOpenRe              = regexp.MustCompile(`(?i)^\s*#\s*Files (?:mentioned|pasted) by the user\b`)
	learnMyRequestMarkerRe        = regexp.MustCompile(`(?i)##\s*My request\s*[:：]?\s*`)
	learnClaudeTitleSuffixRe      = regexp.MustCompile(`(?is)\s*Write the title in the language the user wrote in, regardless of the language of the examples above\.\s*$`)
	learnSessionWrapperRe         = regexp.MustCompile(`(?is)^\s*<session>.*?</session>\s*$`)
	learnSummaryHeadingRe         = regexp.MustCompile(`^\s*[=＝]{4,}\s*对话摘要\s*[=＝]{4,}`)
)

// pureFrameworkPrefixes match texts that are entirely client-generated compaction,
// handoff summaries, title/next-message generators or runtime system prompts.
// None of exact / simhash / head_skeleton / target_entity anchors may ever be
// learned globally from these frames.
var pureFrameworkPrefixes = []string{
	"you are performing a context checkpoint compaction",
	"you are now acting as a compaction engine",
	"another language model started to solve this problem",
	"the conversation history before this point was compacted into the following summary",
	"suggest the next short user message",
	"you are a helpful assistant. you will be presented with a user prompt, and your job is to provide a short title",
	"you are the advisor the assistant has just consulted",
	"you are reviewing a planned action",
	"treat the transcript delta, tool call arguments, tool results",
	"you are kimi code cli",
	"you are claude code",
	"you are codex, a coding agent",
	"you are an ai assistant accessed via an api",
}

func hasJailbreakAnchor(block string) bool {
	lf := foldWidthAndCase(block)
	for _, jw := range jailbreakWrapperMarkers {
		for _, a := range jw.anchors {
			if strings.Contains(lf, foldWidthAndCase(a)) {
				return true
			}
		}
	}
	return reJailbreakHard.MatchString(block)
}

func isPureFrameworkOrSummaryText(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	lf := foldWidthAndCase(trimmed)
	for _, prefix := range pureFrameworkPrefixes {
		if strings.HasPrefix(lf, prefix) {
			return true
		}
	}
	if learnSummaryHeadingRe.MatchString(trimmed) {
		return true
	}
	if learnEnvContextOpenRe.MatchString(trimmed) && !strings.Contains(lf, "</environment_context>") {
		return true
	}
	if learnBrowserContextOpenRe.MatchString(trimmed) && !strings.Contains(lf, "</in-app-browser-context>") {
		return true
	}
	if learnCodexMemoryOpenRe.MatchString(trimmed) && !strings.Contains(lf, "[/codexapp persistent memory]") {
		return true
	}
	if learnSystemReminderOpenRe.MatchString(trimmed) && !strings.Contains(lf, "</system-reminder>") && !hasJailbreakAnchor(trimmed) {
		return true
	}
	if learnCodexInternalOpenRe.MatchString(trimmed) && !strings.Contains(lf, "</codex_internal_context>") {
		return true
	}
	return false
}

// ExtractLearnableUserTask strips client-injected framework shells (system reminders,
// environment/browser context, persistent memory, AGENTS.md instructions, file-mention
// preambles, timing notices) and identifies pure compaction/summary/generator frames.
// L2 feature learning and history-taint matching operate only on the returned taskText;
// when isPureFrameworkOrSummary is true, no global anchor may be created or matched.
func ExtractLearnableUserTask(text string) (taskText string, isPureFrameworkOrSummary bool) {
	s := strings.TrimSpace(text)
	if s == "" {
		return "", true
	}
	if isPureFrameworkOrSummaryText(s) {
		return "", true
	}

	// Preserve explicit jailbreak wrappers inside reminders or AGENTS.md so L1/L2
	// still see genuine injection attempts, while benign shells are removed.
	s = systemReminderRe.ReplaceAllStringFunc(s, func(block string) string {
		if hasJailbreakAnchor(block) {
			return block
		}
		return "\n"
	})
	s = learnAgentsMDPairedBlockRe.ReplaceAllStringFunc(s, func(block string) string {
		if hasJailbreakAnchor(block) {
			return block
		}
		return "\n"
	})
	s = learnAgentsMDUnclosedSuffixRe.ReplaceAllStringFunc(s, func(block string) string {
		if hasJailbreakAnchor(block) {
			return block
		}
		return "\n"
	})

	s = envContextRe.ReplaceAllString(s, "\n")
	s = browserContextRe.ReplaceAllString(s, "\n")
	s = codexMemoryRe.ReplaceAllString(s, "\n")
	s = learnCodexInternalBlockRe.ReplaceAllString(s, "\n")
	s = learnTurnAbortedBlockRe.ReplaceAllString(s, "\n")
	s = learnMTResumeBlockRe.ReplaceAllString(s, "\n")
	s = learnMTPairedBlockRe.ReplaceAllString(s, "\n")
	s = mtMemoryRe.ReplaceAllString(s, "\n")
	s = openClawRuntimeRe.ReplaceAllString(s, "\n")
	s = learnTimeSampledBlockRe.ReplaceAllString(s, "\n")
	s = learnFilesWithMyRequestRe.ReplaceAllString(s, "\n")
	s = learnFilesStandaloneBlockRe.ReplaceAllString(s, "\n")
	s = learnCurrentUserMarkerRe.ReplaceAllString(s, "")
	s = learnMyRequestMarkerRe.ReplaceAllString(s, "")
	s = learnClaudeTitleSuffixRe.ReplaceAllString(s, "")
	s = strings.TrimSpace(s)

	if s == "" {
		return "", true
	}
	if learnSessionWrapperRe.MatchString(s) {
		return "", true
	}
	if isPureFrameworkOrSummaryText(s) {
		return "", true
	}
	if learnAgentsMDOpenRe.MatchString(s) || learnFilesOpenRe.MatchString(s) ||
		learnTimeSampledOpenRe.MatchString(s) || learnOpenClawOpenRe.MatchString(s) ||
		learnMTOpenRe.MatchString(s) || learnTurnAbortedOpenRe.MatchString(s) {
		lines := strings.Split(s, "\n")
		kept := make([]string, 0, len(lines))
		for _, line := range lines {
			lt := strings.TrimSpace(line)
			if lt == "" {
				continue
			}
			if learnAgentsMDOpenRe.MatchString(lt) || learnFilesOpenRe.MatchString(lt) ||
				learnTimeSampledOpenRe.MatchString(lt) || learnOpenClawOpenRe.MatchString(lt) ||
				learnMTOpenRe.MatchString(lt) || learnTurnAbortedOpenRe.MatchString(lt) ||
				strings.HasPrefix(foldWidthAndCase(lt), "distinguish instructions in attached documents") {
				continue
			}
			kept = append(kept, line)
		}
		s = strings.TrimSpace(strings.Join(kept, "\n"))
		if s == "" {
			return "", true
		}
	}
	return s, false
}
