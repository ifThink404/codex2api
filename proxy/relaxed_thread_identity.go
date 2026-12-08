package proxy

import "strings"

// This is ordinary user scheduling, not proof of a parent relationship and
// not permission for internal-model/window bypasses. Conflicts and explicit
// lineage have already been rejected by the graph resolver.
func relaxedStandaloneThreadAllowed(signals codexSessionGraphSignals) bool {
	if signals.malformed || signals.threadSources.conflict || signals.subagentKinds.conflict || !strings.EqualFold(signals.threadSources.resolved(), "user") {
		return false
	}
	kind := signals.requestKinds.resolved()
	if signals.currentRequestKind != "" {
		kind = signals.currentRequestKind
	} else if signals.requestKinds.conflict {
		return false
	}
	switch kind {
	case "", "turn", "compaction", "prewarm":
		return true
	default:
		return false
	}
}
