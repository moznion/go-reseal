package managed

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/moznion/go-reseal"
)

// Error classes of this package, for use with [errors.Is].
var (
	// ErrInvalidConfig reports a configuration rejected by a constructor.
	ErrInvalidConfig = errors.New("managed: invalid configuration")
	// ErrUsageUnavailable reports that no usage slot could be obtained: the
	// allocator failed or is exhausted, it is backing off after a failure,
	// or the key was retired.
	ErrUsageUnavailable = errors.New("managed: no usage slot available")
	// ErrClosed reports the use of a closed UsageBudget.
	ErrClosed = errors.New("managed: closed")
)

// UsageAllocator is the durable, shared source of usage slots of real keys.
//
// Allocate records up to size more slots for keyID and returns how many it
// recorded: a positive number not above size. The slots are usable only once
// the record is committed. Exhaustion, an unknown or disabled key and store
// failures are errors. When the outcome is unknown, Allocate returns an
// error; the slots it may have recorded are then never used.
//
// Every implementation keeps the total recorded for a key within its limit,
// never decreases the record, and is safe for concurrent use.
type UsageAllocator interface {
	Allocate(ctx context.Context, keyID string, size uint64) (uint64, error)
}

// UsageBudgetConfig configures a UsageBudget.
type UsageBudgetConfig struct {
	// Allocator grants blocks of slots. Required.
	Allocator UsageAllocator
	// BlockSize is the number of slots requested at a time, 1 to 2^32. A
	// request never asks for more than the MaxEncryptions of its key.
	BlockSize uint64
	// PrefetchThreshold starts a background request for the next block when
	// the slots left in memory drop to this fraction of a block or below.
	// It must be at least 0 and below 1; 0 disables prefetching.
	PrefetchThreshold float64
	// AllocateTimeout bounds one call of Allocator.Allocate. Required. The
	// call runs on the budget's own context, not on a caller's.
	AllocateTimeout time.Duration
}

const (
	maxBlockSize  = 1 << 32
	backoffBase   = 100 * time.Millisecond
	backoffLimit  = 30 * time.Second
	backoffShifts = 9 // backoffBase << 9 exceeds backoffLimit
)

// UsageBudget hands out usage slots of real keys within one process. Its
// Consume method is a reseal.StaticConfig.Consume.
//
// With slots in memory, Consume takes one without I/O. When they run low it
// requests the next block in the background, and when none is left callers
// wait for a request in flight. At most one request per real key runs at a
// time. All methods are safe for concurrent use.
type UsageBudget struct {
	cfg UsageBudgetConfig
	now func() time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	closed bool
	keys   map[string]*keyBudget
}

// NewUsageBudget validates cfg and returns a UsageBudget. Call Close when it
// is no longer needed.
func NewUsageBudget(cfg UsageBudgetConfig) (*UsageBudget, error) {
	return newUsageBudget(cfg, time.Now)
}

func newUsageBudget(cfg UsageBudgetConfig, now func() time.Time) (*UsageBudget, error) {
	switch {
	case cfg.Allocator == nil:
		return nil, fmt.Errorf("%w: allocator is nil", ErrInvalidConfig)
	case cfg.BlockSize < 1 || cfg.BlockSize > maxBlockSize:
		return nil, fmt.Errorf("%w: block size must be 1 to 2^32", ErrInvalidConfig)
	case math.IsNaN(cfg.PrefetchThreshold) || cfg.PrefetchThreshold < 0 || cfg.PrefetchThreshold >= 1:
		return nil, fmt.Errorf("%w: prefetch threshold must be at least 0 and below 1", ErrInvalidConfig)
	case cfg.AllocateTimeout <= 0:
		return nil, fmt.Errorf("%w: allocate timeout must be positive", ErrInvalidConfig)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &UsageBudget{cfg: cfg, now: now, ctx: ctx, cancel: cancel, keys: make(map[string]*keyBudget)}, nil
}

// Consume takes one slot of the real key req.KeyID, or returns an error
// without taking one.
//
// It returns ErrUsageUnavailable when the allocator cannot grant a slot,
// ErrClosed after Close, and the context's error when ctx ends while waiting.
// A slot that was taken is never returned.
func (u *UsageBudget) Consume(ctx context.Context, req reseal.UsageRequest) error {
	if req.KeyID == "" || req.MaxEncryptions == 0 {
		return fmt.Errorf("%w: request without a key ID or a limit", ErrUsageUnavailable)
	}
	b, err := u.budget(req.KeyID)
	if err != nil {
		return err
	}
	size := min(u.cfg.BlockSize, req.MaxEncryptions)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if b.take() {
			b.prefetch(size)
			return nil
		}
		inflight, err := b.refill(size, false)
		if err != nil {
			return err
		}
		select {
		case <-inflight:
		case <-ctx.Done():
			return ctx.Err()
		}
		if b.take() {
			b.prefetch(size)
			return nil
		}
		// Nothing to take: the request failed, or other callers took the
		// whole block. In the second case compete again.
		if err := b.lastError(); err != nil {
			return err
		}
	}
}

// Retire stops the use of the real key keyID in this process for good. Slots
// in memory are dropped, and a block that arrives later is discarded. Nothing
// is given back to the allocator or moved to another key.
func (u *UsageBudget) Retire(keyID string) error {
	b, err := u.budget(keyID)
	if err != nil {
		return err
	}
	b.retire()
	return nil
}

// Remaining returns the number of slots of keyID held in memory, for
// monitoring. It is 0 for a key that was never used or was retired.
func (u *UsageBudget) Remaining(keyID string) uint64 {
	u.mu.Lock()
	b := u.keys[keyID]
	u.mu.Unlock()
	if b == nil {
		return 0
	}
	return uint64(max(b.remaining.Load(), 0))
}

// Close stops background requests, releases waiting callers with ErrClosed
// and drops the slots in memory. It waits for requests in flight to end.
// Calling it again does nothing.
func (u *UsageBudget) Close() error {
	u.mu.Lock()
	already := u.closed
	u.closed = true
	budgets := make([]*keyBudget, 0, len(u.keys))
	for _, b := range u.keys {
		budgets = append(budgets, b)
	}
	u.mu.Unlock()
	if already {
		return nil
	}
	for _, b := range budgets {
		b.retire()
	}
	u.cancel()
	u.wg.Wait()
	return nil
}

func (u *UsageBudget) budget(keyID string) (*keyBudget, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, ErrClosed
	}
	b := u.keys[keyID]
	if b == nil {
		b = &keyBudget{owner: u, keyID: keyID}
		u.keys[keyID] = b
	}
	return b, nil
}

// begin registers a background request unless the budget is closed.
func (u *UsageBudget) begin() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return false
	}
	u.wg.Add(1)
	return true
}

var closedChannel = func() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

// keyBudget is the budget of one real key.
type keyBudget struct {
	owner *UsageBudget
	keyID string

	// remaining is the number of slots in memory. It only grows under mu.
	remaining atomic.Int64

	mu       sync.Mutex
	inflight chan struct{} // non-nil while a request runs; closed when it ends
	lastErr  error         // outcome of the last finished request
	failures int
	retryAt  time.Time
	retired  bool
}

// take consumes one slot if there is one.
func (b *keyBudget) take() bool {
	for {
		r := b.remaining.Load()
		if r <= 0 {
			return false
		}
		if b.remaining.CompareAndSwap(r, r-1) {
			return true
		}
	}
}

// prefetch starts a background request when the slots in memory are low.
func (b *keyBudget) prefetch(size uint64) {
	threshold := b.owner.cfg.PrefetchThreshold
	if threshold == 0 || b.remaining.Load() > low(size, threshold) {
		return
	}
	// A failure is reported to the callers that later find the budget empty.
	_, _ = b.refill(size, true)
}

func low(size uint64, threshold float64) int64 {
	return int64(float64(size) * threshold)
}

// refill returns the channel of the request in flight, starting one if there
// is none. The channel is closed when the request ends. When the budget was
// refilled meanwhile and no request is needed, the channel is already closed.
func (b *keyBudget) refill(size uint64, background bool) (<-chan struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.retired {
		return nil, b.unavailable()
	}
	if b.inflight != nil {
		return b.inflight, nil
	}
	// Slots are only added under mu, so this check is reliable: a request
	// that ended since the caller looked has already refilled the budget.
	enough := int64(0)
	if background {
		enough = low(size, b.owner.cfg.PrefetchThreshold)
	}
	if b.remaining.Load() > enough {
		return closedChannel, nil
	}
	if b.owner.now().Before(b.retryAt) {
		return nil, fmt.Errorf("%w: backing off after an allocator failure", ErrUsageUnavailable)
	}
	if !b.owner.begin() {
		return nil, ErrClosed
	}
	done := make(chan struct{})
	b.inflight = done
	go b.request(size, done)
	return done, nil
}

// request asks the allocator for one block and adds what was confirmed.
func (b *keyBudget) request(size uint64, done chan struct{}) {
	defer b.owner.wg.Done()
	granted, err := b.allocate(size)

	b.mu.Lock()
	switch {
	case b.retired:
		// Retired while the request ran: the block is discarded.
		b.lastErr = b.unavailable()
	case err != nil:
		b.lastErr = fmt.Errorf("%w: %w", ErrUsageUnavailable, err)
		b.retryAt = b.owner.now().Add(backoff(b.failures))
		b.failures++
	default:
		b.lastErr = nil
		b.failures = 0
		b.retryAt = time.Time{}
		b.remaining.Add(int64(granted))
	}
	b.inflight = nil
	b.mu.Unlock()
	close(done)
}

func (b *keyBudget) allocate(size uint64) (granted uint64, err error) {
	defer func() {
		if r := recover(); r != nil {
			granted, err = 0, fmt.Errorf("allocator panicked: %v", r)
		}
	}()
	ctx, cancel := context.WithTimeout(b.owner.ctx, b.owner.cfg.AllocateTimeout)
	defer cancel()
	granted, err = b.owner.cfg.Allocator.Allocate(ctx, b.keyID, size)
	if err != nil {
		return 0, err
	}
	if granted == 0 || granted > size {
		return 0, fmt.Errorf("allocator granted %d slots for a request of %d", granted, size)
	}
	return granted, nil
}

// backoff returns the wait after the given number of earlier consecutive
// failures: between half and all of an exponentially growing delay.
func backoff(failures int) time.Duration {
	d := backoffLimit
	if failures < backoffShifts {
		d = min(backoffBase<<failures, backoffLimit)
	}
	return d/2 + rand.N(d/2+1)
}

func (b *keyBudget) lastError() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.retired {
		return b.unavailable()
	}
	return b.lastErr
}

func (b *keyBudget) retire() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.retired = true
	b.remaining.Store(0)
}

// unavailable is the error of a retired key. The caller holds mu.
func (b *keyBudget) unavailable() error {
	b.owner.mu.Lock()
	closed := b.owner.closed
	b.owner.mu.Unlock()
	if closed {
		return ErrClosed
	}
	return fmt.Errorf("%w: key retired", ErrUsageUnavailable)
}
