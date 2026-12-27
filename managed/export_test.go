package managed

import "time"

// Test-only access to unexported pieces. Not part of the public API.

const BackoffLimit = backoffLimit

// NewUsageBudgetWithClock builds a UsageBudget that reads time from now.
func NewUsageBudgetWithClock(cfg UsageBudgetConfig, now func() time.Time) (*UsageBudget, error) {
	return newUsageBudget(cfg, now)
}

// WaitIdle returns once no request for keyID is in flight.
func (u *UsageBudget) WaitIdle(keyID string) {
	u.mu.Lock()
	b := u.keys[keyID]
	u.mu.Unlock()
	if b == nil {
		return
	}
	for {
		b.mu.Lock()
		inflight := b.inflight
		b.mu.Unlock()
		if inflight == nil {
			return
		}
		<-inflight
	}
}
