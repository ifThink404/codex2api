package proxy

type siwcIdleWSIndex struct{ groups map[string]*siwcConnection }

// All operations hold executor.mu. Keys include the existing owner, account,
// credential, model, proxy, user-agent and convergence-batch partitions. Normal
// overflow reuse also keeps the logical session. Converged full-input requests
// can borrow a socket after clearing its previous logical continuation state.
func (e *siwcExecutor) addIdleReusableLocked(p *siwcConnection) {
	if p.reuseGroup == "" || p.idleReusable || p.active != 0 || !p.connected.Load() || p.httpFallback {
		return
	}
	if e.idleReuse.groups == nil {
		e.idleReuse.groups = make(map[string]*siwcConnection)
	}
	p.reusePrev, p.reuseNext = nil, e.idleReuse.groups[p.reuseGroup]
	if p.reuseNext != nil {
		p.reuseNext.reusePrev = p
	}
	p.idleReusable = true
	e.idleReuse.groups[p.reuseGroup] = p
}

func (e *siwcExecutor) removeIdleReusableLocked(p *siwcConnection) {
	if !p.idleReusable {
		return
	}
	if p.reusePrev != nil {
		p.reusePrev.reuseNext = p.reuseNext
	} else if p.reuseNext == nil {
		delete(e.idleReuse.groups, p.reuseGroup)
	} else {
		e.idleReuse.groups[p.reuseGroup] = p.reuseNext
	}
	if p.reuseNext != nil {
		p.reuseNext.reusePrev = p.reusePrev
	}
	p.reusePrev, p.reuseNext, p.idleReusable = nil, nil, false
}

// Pick an already-idle sibling before opening another socket. Each stale node
// is removed once; this never scans the full connection pool or performs I/O.
func (e *siwcExecutor) takeIdleReusableLocked(key string) *siwcConnection {
	for p := e.idleReuse.groups[key]; p != nil; p = e.idleReuse.groups[key] {
		e.removeIdleReusableLocked(p)
		if e.connections[p.key] == p && p.active == 0 && p.connected.Load() && !p.httpFallback {
			return p
		}
	}
	return nil
}
