package managed

import (
	"context"
	"time"

	"github.com/moznion/go-reseal"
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

// NewUnloadedEngine builds an Engine that has not read its store yet, as
// the model of spec/lease.qnt starts: NewEngine returns only after the
// first load. The caller's Refresh performs that load.
func NewUnloadedEngine(cfg EngineConfig, now func() time.Time) (*Engine, error) {
	e, err := prepareEngine(cfg, now, waitFor)
	if err != nil {
		return nil, err
	}
	e.start()
	return e, nil
}

// LocalState is what an Engine holds for one key set.
type LocalState struct {
	Applied    uint64 // 0 before the first state
	Highest    uint64
	LeaseUntil time.Time
	Conflict   bool
}

// Local returns what the Engine holds for keyName.
func (e *Engine) Local(keyName string) LocalState {
	set := e.sets[keyName]
	set.mu.RLock()
	defer set.mu.RUnlock()
	st := LocalState{Highest: set.highest, LeaseUntil: set.leaseUntil, Conflict: set.conflict}
	if set.state != nil {
		st.Applied = set.state.revision
	}
	return st
}

// Prefetch starts a background request for the next block of req.KeyID when
// its slots are low, as a Consume that has taken a slot does.
func (u *UsageBudget) Prefetch(req reseal.UsageRequest) error {
	b, err := u.budget(req.KeyID)
	if err != nil {
		return err
	}
	_, err = b.refill(min(u.cfg.BlockSize, req.MaxEncryptions), req.MaxEncryptions, true)
	return err
}

// Start starts a request for a block of req.KeyID, as a Consume that finds
// no slot in memory does, without waiting for it.
func (u *UsageBudget) Start(req reseal.UsageRequest) error {
	b, err := u.budget(req.KeyID)
	if err != nil {
		return err
	}
	_, err = b.refill(min(u.cfg.BlockSize, req.MaxEncryptions), req.MaxEncryptions, false)
	return err
}

// InFlight reports whether a request for keyID is in flight.
func (u *UsageBudget) InFlight(keyID string) bool {
	b := u.lookup(keyID)
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.inflight != nil
}

// Bound returns the limit keyID is bound to, or 0 before its first grant.
func (u *UsageBudget) Bound(keyID string) uint64 {
	b := u.lookup(keyID)
	if b == nil {
		return 0
	}
	return b.limit.Load()
}
