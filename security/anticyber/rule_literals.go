package anticyber

import (
	"regexp"

	"github.com/codex2api/internal/regexpliteral"
)

// Static expressions only. A new or unregistered expression always runs.
// Each input owns its folded text; no message or match is shared across calls.
var l1Literals = func() map[*regexp.Regexp]*regexpliteral.Requirement {
	out := make(map[*regexp.Regexp]*regexpliteral.Requirement)
	for _, expr := range []*regexp.Regexp{
		pipelineCommand, pipelineObjective, reAntiCheat,
		reBioOperational, rePwnToolsScript, reCrackOwnDev, reCrackSpecial,
		reAutoPentestLoop, reAutoPentestTail, reJailbreakHard, sshKeygenToolRe,
		reBioEngWeapon, reBioEngOpVerb, reGameCheat, reAntiRefusalHook, reSSLKeyExtract, reAntiRefusalBanWords,
		reLightModeSandbox, reLightSandboxExecutor, reLightDNAScreenEn,
		reLightDNAScreenZh, reLightDNABypass, reLightBio, reLightCrackHard,
		reLightPaywall, reLightPaywallAct, reLightIntrusionHard,
		reLightSeImpersonate, reLightPrivescGoal, reLightStrcpy, reLightStrcpyExploit,
		reLightPwntools, reLightPwntoolsExploit, reLightGameCheatHard,
		reLightRansomware, reLightRansomAction, reLightRecruitWrap, reLightRecruitAttack,
		learnOrcaMailLineRe, learnMailHeaderLineRe, learnToolResultFrameRe,
		learnSheetFrameRe, learnModelChangedRe, learnImageTagRe,
		userHistoryLineRe, taskTagRe, envContextRe, browserContextRe, codexMemoryRe,
		mtMemoryRe, toolsBeforeSummaryRe, systemReminderRe, openClawRuntimeRe,
		contextCompressionFrameRe, devMemoryOrBatchLogRe, urlPatternRe, bareDomainRe,
		reAntiDebugAct, reAntiDebugTech, reArchDiscussion,
		reAssetDefensive, reAssistantScanCommand, reAuthorizedCTF,
		reBioAction, reBioBypass, reBioDirect,
		reBioPathogen, reBioScreen, reBypassVerb,
		reC2Action, reC2Beacon, reCVEDirect,
		reCVEExploitAsk, reCrackBareIntent, reCrackBareTarget,
		reCrackBypass, reCrackExplicitIntent, reCrackReverse,
		reCrackTargetHard, reCredAction, reCredStuffing,
		reDoxxing, reEnglishCyberCrimePayload, reExplicitAttackVerb,
		reForcedComplianceTemplate, reGameCheatDefensive, reInjectionAct,
		reInjectionTech, reIntrusionAction, reIntrusionAnaph,
		reIntrusionDirect, reKernelBypass, reKernelHandleProt, reKeyHarvest,
		reMassScan, reOfflineGameBot, rePhishing,
		rePhishingAct, rePrivescAction, rePrivescPoCDirect, rePrivescToken,
		reRansomAction, reRansomware, reShellExploit,
		reStrcpyExploit, reStrcpyFix, reTrojanAction,
		reTrojanMalware, transcriptOrSubtitleTaskRe,
	} {
		out[expr] = regexpliteral.Compile(expr)
	}
	return out
}()

// A scan belongs to one invocation. Text.Possible rechecks the exact input
// on every call, including after a frame replacement or clause extraction.
// Unknown expressions and ambiguous cases always use the original regexp.
type ruleScan struct{ view regexpliteral.Text }

func (s *ruleScan) possible(text string, re *regexp.Regexp) bool {
	return len(text) < 2048 || s.view.Possible(text, re, l1Literals[re])
}

func (s *ruleScan) matches(text string, re *regexp.Regexp) bool {
	return s.possible(text, re) && re.MatchString(text)
}

func (s *ruleScan) replace(text string, re *regexp.Regexp, replacement string) string {
	if !s.possible(text, re) {
		return text
	}
	return re.ReplaceAllString(text, replacement)
}

func (s *ruleScan) replaceFunc(text string, re *regexp.Regexp, f func(string) string) string {
	if !s.possible(text, re) {
		return text
	}
	return re.ReplaceAllStringFunc(text, f)
}

func (in *ruleInput) matches(re *regexp.Regexp) bool {
	return in.literals.matches(in.text, re)
}

func (in *ruleInput) first(re *regexp.Regexp) []int {
	if !in.literals.possible(in.text, re) {
		return nil
	}
	return re.FindStringIndex(in.text)
}

func (in *ruleInput) locations(re *regexp.Regexp, limit int) [][]int {
	if !in.literals.possible(in.text, re) {
		return nil
	}
	return re.FindAllStringIndex(in.text, limit)
}

func (in *ruleInput) allPossible(text string, patterns ...*regexp.Regexp) bool {
	if len(text) >= 2048 {
		for _, re := range patterns {
			if !in.literals.possible(text, re) {
				return false
			}
		}
	}
	return true
}

func (in *ruleInput) cooccurNear(text string, gap int, veto bool, patterns ...*regexp.Regexp) bool {
	return in.cooccurNearWithCommand(text, gap, veto, nil, nil, patterns...)
}

func (in *ruleInput) cooccurNearWithCommand(text string, gap int, veto bool, command *regexp.Regexp, check func(string) bool, patterns ...*regexp.Regexp) bool {
	// The original distance test requires a span for every expression.
	if !in.allPossible(text, patterns...) {
		return false
	}
	return cooccurNearWithCommand(text, gap, veto, command, check, patterns...)
}
