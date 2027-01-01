package awskms

import "time"

// SetClock replaces the clock of a Provider.
func (p *Provider) SetClock(now func() time.Time) { p.now = now }

// ResidentKeys counts the entries whose memory holds key bytes, whatever
// the Provider thinks of them.
func (p *Provider) ResidentKeys() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, e := range p.entries {
		if e.key != ([keySize]byte{}) {
			n++
		}
	}
	return n
}

// Entries counts the real keys the Provider keeps anything about.
func (p *Provider) Entries() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

// SetAfter replaces how the Provider runs a function later.
func (p *Provider) SetAfter(after func(time.Duration, func())) { p.after = after }

// SetWall replaces how the Provider reads the wall clock of an instant.
func (p *Provider) SetWall(wall func(time.Time) time.Time) { p.wall = wall }

// Pending reports whether a request for the real key is in flight.
func (p *Provider) Pending(keyID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[keyID]
	return e != nil && e.pending != nil
}

// FailureHold is how long a failure is answered without a request.
const FailureHold = failureHold

// InFlight returns a channel that is closed when the request in flight for
// the real key is over, and nil without one.
func (p *Provider) InFlight(keyID string) <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[keyID]
	if e == nil || e.pending == nil {
		return nil
	}
	return e.pending.done
}

// SharedKey returns a function that reads the key the request in flight for
// the real key holds for its callers, also after the request is over.
func (p *Provider) SharedKey(keyID string) func() [keySize]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.entries[keyID].pending
	return func() [keySize]byte {
		p.mu.Lock()
		defer p.mu.Unlock()
		return r.key
	}
}
