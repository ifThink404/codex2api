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

func (in *ruleInput) matches(re *regexp.Regexp) bool {
	if len(in.text) >= 2048 && !in.literals.Possible(in.text, re, l1Literals[re]) {
		return false
	}
	return re.MatchString(in.text)
}

func (in *ruleInput) cooccurNear(text string, gap int, veto bool, patterns ...*regexp.Regexp) bool {
	return in.cooccurNearWithCommand(text, gap, veto, nil, nil, patterns...)
}

func (in *ruleInput) cooccurNearWithCommand(text string, gap int, veto bool, command *regexp.Regexp, check func(string) bool, patterns ...*regexp.Regexp) bool {
	if len(text) >= 2048 {
		// The original distance test requires a span for every expression.
		for _, re := range patterns {
			if !in.literals.Possible(text, re, l1Literals[re]) {
				return false
			}
		}
	}
	return cooccurNearWithCommand(text, gap, veto, command, check, patterns...)
}
