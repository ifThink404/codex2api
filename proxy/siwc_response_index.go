package proxy

import "container/list"

const siwcResponseBindingLimit = 4096

// Caller holds e.mu. Expiring one reference must not invalidate every other
// live continuation. The reverse index makes socket retirement proportional
// to that socket's references instead of scanning all conversations.
func (e *siwcExecutor) bindResponseConnectionLocked(p *siwcConnection, id string) {
	ref := siwcReferenceKey(p.owner, p.accountID, id)
	if _, exists := e.responseConnections[ref]; exists {
		e.removeResponseBindingLocked(ref)
	}
	for len(e.responseConnections) >= siwcResponseBindingLimit {
		// Compatibility with manually seeded/unindexed entries. New entries
		// always populate both maps; normal requests take the constant-time path.
		if len(e.responseBindingNodes) != len(e.responseConnections) {
			for old := range e.responseConnections {
				if e.responseBindingNodes[old] == nil {
					e.removeResponseBindingLocked(old)
					break
				}
			}
		} else {
			e.removeResponseBindingLocked(e.responseBindingOrder.Front().Value.(string))
		}
	}
	if e.responseConnections == nil {
		e.responseConnections = make(map[string]string)
	}
	if e.responseBindingNodes == nil {
		e.responseBindingNodes = make(map[string]*list.Element)
	}
	if p.responseRefs == nil {
		p.responseRefs = make(map[string]struct{})
	}
	e.responseConnections[ref] = p.key
	e.responseBindingNodes[ref] = e.responseBindingOrder.PushBack(ref)
	p.responseRefs[ref] = struct{}{}
}

func (e *siwcExecutor) removeResponseBindingLocked(ref string) {
	key := e.responseConnections[ref]
	delete(e.responseConnections, ref)
	if node := e.responseBindingNodes[ref]; node != nil {
		e.responseBindingOrder.Remove(node)
		delete(e.responseBindingNodes, ref)
	}
	if p := e.connections[key]; p != nil {
		delete(p.responseRefs, ref)
		if len(p.responseRefs) == 0 {
			p.responseRefs = nil
		}
	}
}
