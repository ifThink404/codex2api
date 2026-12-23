package promptfilter

import (
	"maps"
	"sync"
)

// At most one immutable table, bounded to 2 MiB for the built-in priority
// vocabulary. All rule evaluation, including ordering, stays on its Engine.
const (
	maxPriorityStates        = 8192
	priorityOutput    uint16 = 1 << 15
)

type priorityTransitions struct {
	column [256]byte
	rows   [][128]uint16
}

var stockPriority struct {
	once      sync.Once
	hints     map[string]struct{}
	automaton *decodedSafetyHintAutomaton
}

func stockPriorityAutomaton(hints map[string]struct{}) *decodedSafetyHintAutomaton {
	stockPriority.once.Do(func() {
		a := newDecodedSafetyHintAutomaton(hints)
		if a == nil {
			return
		}
		a.dense = buildPriorityTransitions(a)
		stockPriority.hints = hints
		stockPriority.automaton = a
	})
	// Neither config keys nor pattern counts prove two vocabularies equal.
	if !maps.Equal(hints, stockPriority.hints) {
		return nil
	}
	return stockPriority.automaton
}

// In breadth-first order, every failure state is already complete. Copy
// its transitions, then override the direct edges. Column zero represents
// bytes absent from the vocabulary and always transitions to the root.
func buildPriorityTransitions(a *decodedSafetyHintAutomaton) *priorityTransitions {
	if a == nil || len(a.nodes) == 0 || len(a.nodes) > maxPriorityStates {
		return nil
	}
	d := &priorityTransitions{rows: make([][128]uint16, len(a.nodes))}
	queue := make([]int, 1, len(a.nodes))
	used := 0
	for head := 0; head < len(queue); head++ {
		state := queue[head]
		node := a.nodes[state]
		row := &d.rows[state]
		if state != 0 {
			*row = d.rows[node.failure]
		}
		for b, child := range node.next {
			if d.column[b] == 0 {
				used++
				if used >= len(row) {
					return nil
				}
				d.column[b] = byte(used)
			}
			destination := uint16(child)
			if len(a.nodes[child].outputs) > 0 {
				destination |= priorityOutput
			}
			row[d.column[b]] = destination
			queue = append(queue, child)
		}
	}
	return d
}
