package managed

import (
	"context"
	"time"
)

// Test-only access to unexported pieces. Not part of the public API.

const BackoffLimit = backoffLimit

// NewUsageBudgetWithClock builds a UsageBudget that reads time from now.
func NewUsageBudgetWithClock(cfg UsageBudgetConfig, now func() time.Time) (*UsageBudget, error) {
	return newUsageBudget(cfg, now)
}

// WaitIdle returns once no request for keyID is in flight.
func (u *UsageBudget) WaitIdle(keyID string) {
	b := u.lookup(keyID)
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

// NewEngineWithClock builds an Engine that reads time from now.
func NewEngineWithClock(ctx context.Context, cfg EngineConfig, now func() time.Time) (*Engine, error) {
	return newEngine(ctx, cfg, now, waitFor)
}

// NewEngineWithTimer builds an Engine that reads time from now and waits
// between background refreshes with wait.
func NewEngineWithTimer(ctx context.Context, cfg EngineConfig, now func() time.Time, wait func(context.Context, time.Duration) bool) (*Engine, error) {
	return newEngine(ctx, cfg, now, wait)
}
