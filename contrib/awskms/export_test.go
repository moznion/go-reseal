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

// FailureHold is how long a failure is answered without a request.
const FailureHold = failureHold
