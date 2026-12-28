package awskms

import "time"

// SetClock replaces the clock of a Provider.
func (p *Provider) SetClock(now func() time.Time) { p.now = now }

// HeldKeys counts the real keys that are in the Provider's memory, used or
// not.
func (p *Provider) HeldKeys() int {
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
