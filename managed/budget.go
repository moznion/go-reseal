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
	// the request declares another limit than the key is bound to, or the
	// key was retired.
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
// maxEncryptions is the limit the caller's ledger declares for the key.
// Allocate compares it with the limit of its own durable record in the same
// atomic step that grants the slots, and returns an error without recording
// anything when the two differ.
//
// Every implementation keeps the total recorded for a key within its limit,
// never decreases the record, and is safe for concurrent use. Allocate must
// return when ctx ends; the UsageBudget cannot bound the wait otherwise.
//
// The errors it returns may carry details of the store. UsageBudget never
// passes them on; log them inside the implementation.
type UsageAllocator interface {
	Allocate(ctx context.Context, keyID string, maxEncryptions, size uint64) (uint64, error)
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
	// AllocateTimeout is the deadline for accepting the answer of one call
	// of Allocator.Allocate. Required. The call runs on the budget's own
	// context, not on a caller's. A grant that arrives after the deadline is
	// discarded and stays recorded by the allocator.
	AllocateTimeout time.Duration
}

const (
	maxBlockSize = 1 << 32
	// maxEncryptions is the limit of AES-GCM with random nonces for one
	// key. No real key has a higher one.
	maxEncryptions = 1 << 32
	backoffBase    = 100 * time.Millisecond
	backoffLimit   = 30 * time.Second
	backoffShifts  = 9 // backoffBase << 9 exceeds backoffLimit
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

	// keys maps a key ID to its *keyBudget. Lookups take no lock, so
	// callers of different keys do not contend.
	keys sync.Map

	mu        sync.Mutex // guards closed and the creation of budgets
	closed    bool
	closeOnce sync.Once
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
	return &UsageBudget{cfg: cfg, now: now, ctx: ctx, cancel: cancel}, nil
}

// Consume takes one slot of the real key req.KeyID, or returns an error
// without taking one.
//
// The allocator validates req.MaxEncryptions against its durable record when
// it grants the first block of the key. From then on the key is bound to that
// limit in this process: a request that declares another limit is refused
// and takes none of the slots in memory. Before the first grant, a request
// that the allocator refuses starts the back-off like any other failure, so
// a caller with a wrong limit can delay the first grant of the key.
//
// A limit above 2^32 is refused, and so is a block that would bring the
// slots this process received for the key above its limit: the allocator
// keeps the total over all processes, but a broken one does not get past
// the limit through this budget.
//
// It returns ErrUsageUnavailable when no slot can be granted, ErrClosed after
// Close, and the context's error when ctx ends while waiting. The errors
// never contain what the allocator reported. A slot that was taken is never
// returned.
func (u *UsageBudget) Consume(ctx context.Context, req reseal.UsageRequest) error {
	if req.KeyID == "" || req.MaxEncryptions == 0 {
		return fmt.Errorf("%w: request without a key ID or a limit", ErrUsageUnavailable)
	}
	if req.MaxEncryptions > maxEncryptions {
		return fmt.Errorf("%w: the declared limit exceeds 2^32", ErrUsageUnavailable)
	}
	b, err := u.budget(req.KeyID)
	if err != nil {
		return err
	}
	limit := req.MaxEncryptions
	size := min(u.cfg.BlockSize, limit)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Slots in memory were granted under the bound limit. Only a
		// request that declares the same limit may take one.
		switch bound := b.limit.Load(); {
		case bound == limit:
			if b.take() {
				b.prefetch(size, limit)
				return nil
			}
		case bound != 0:
			return u.mismatch()
		}
		inflight, err := b.refill(size, limit, false)
		if err != nil {
			return err
		}
		select {
		case <-inflight:
		case <-b.retiredSignal:
			return b.lastError()
		case <-ctx.Done():
			return ctx.Err()
		}
		// The request ended. If it failed, report that; otherwise go round
		// again: take a slot, or compete for the next block when other
		// callers took the whole one.
		if err := b.lastError(); err != nil && b.remaining.Load() <= 0 {
			return err
		}
	}
}

var errLimitMismatch = fmt.Errorf("%w: the declared limit differs from the limit the key is bound to", ErrUsageUnavailable)

// mismatch is the error for a request that declares another limit than the
// key is bound to. A closed budget reports ErrClosed for every request.
func (u *UsageBudget) mismatch() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return ErrClosed
	}
	return errLimitMismatch
}

// Retire stops the use of the real key keyID in this process for good. Slots
// in memory are dropped, callers waiting for a block return at once, and a
// block that arrives later is discarded. Nothing is given back to the
// allocator or moved to another key.
func (u *UsageBudget) Retire(keyID string) error {
	u.mu.Lock()
	closed := u.closed
	u.mu.Unlock()
	if closed {
		return ErrClosed
	}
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
	b := u.lookup(keyID)
	if b == nil {
		return 0
	}
	return uint64(max(b.remaining.Load(), 0))
}

// Close stops background requests, releases waiting callers with ErrClosed
// and drops the slots in memory. It returns once every request in flight has
// ended, so the allocator is no longer in use afterwards. Every call of
// Close, also a concurrent or a repeated one, waits for that same shutdown.
func (u *UsageBudget) Close() error {
	u.closeOnce.Do(func() {
		u.mu.Lock()
		u.closed = true
		u.mu.Unlock()
		// No budget is created after closed is set.
		u.keys.Range(func(_, b any) bool {
			b.(*keyBudget).retire()
			return true
		})
		u.cancel()
		u.wg.Wait()
	})
	return nil
}

func (u *UsageBudget) lookup(keyID string) *keyBudget {
	if b, ok := u.keys.Load(keyID); ok {
		return b.(*keyBudget)
	}
	return nil
}

func (u *UsageBudget) budget(keyID string) (*keyBudget, error) {
	if b := u.lookup(keyID); b != nil {
		// A closed budget has retired every key, so the caller finds no
		// slot and gets ErrClosed from the slow path.
		return b, nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, ErrClosed
	}
	if b := u.lookup(keyID); b != nil {
		return b, nil
	}
	b := &keyBudget{owner: u, keyID: keyID, retiredSignal: make(chan struct{})}
	u.keys.Store(keyID, b)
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
	// limit is the declared limit the allocator validated with the first
	// grant, or 0 before that. It is set once, under mu, before the slots
	// of that grant are added.
	limit atomic.Uint64
	// retiredSignal is closed when the key is retired.
	retiredSignal chan struct{}

	mu       sync.Mutex
	granted  uint64        // every slot this process received for the key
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
func (b *keyBudget) prefetch(size, limit uint64) {
	threshold := b.owner.cfg.PrefetchThreshold
	if threshold == 0 || b.remaining.Load() > low(size, threshold) {
		return
	}
	// A failure is reported to the callers that later find the budget empty.
	_, _ = b.refill(size, limit, true)
}

func low(size uint64, threshold float64) int64 {
	return int64(float64(size) * threshold)
}

// refill returns the channel of the request in flight, starting one if there
// is none. The channel is closed when the request ends. When the budget was
// refilled meanwhile and no request is needed, the channel is already closed.
func (b *keyBudget) refill(size, limit uint64, background bool) (<-chan struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.retired {
		return nil, b.unavailable()
	}
	if bound := b.limit.Load(); bound != 0 && bound != limit {
		return nil, b.owner.mismatch()
	}
	if b.inflight != nil {
		// Also when that request declares another limit: the caller
		// re-evaluates the bound limit once it has ended.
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
	go b.request(size, limit, done)
	return done, nil
}

// request asks the allocator for one block and adds what was confirmed.
func (b *keyBudget) request(size, limit uint64, done chan struct{}) {
	defer b.owner.wg.Done()
	var (
		granted uint64
		ok      bool
	)
	// Deferred, so that an allocator that ends the goroutine
	// (runtime.Goexit) still ends the request: callers would otherwise
	// wait for it until their contexts end, and no other would start.
	defer func() { b.settle(granted, ok, limit, done) }()
	granted, ok = b.allocate(size, limit)
}

// settle records the outcome of one request and releases who waits for it.
func (b *keyBudget) settle(granted uint64, ok bool, limit uint64, done chan struct{}) {
	b.mu.Lock()
	// The allocator answers for the total over all processes. This
	// process still refuses what cannot be right from where it stands:
	// blocks that add up to more than the key's limit.
	if ok && granted > limit-min(b.granted, limit) {
		ok = false
	}
	switch {
	case b.retired:
		// Retired while the request ran: the block is discarded.
		b.lastErr = b.unavailable()
	case !ok:
		b.lastErr = errAllocatorFailed
		b.retryAt = b.owner.now().Add(backoff(b.failures))
		b.failures++
	default:
		b.lastErr = nil
		b.failures = 0
		b.retryAt = time.Time{}
		// The allocator accepted limit: bind the key to it before the
		// slots become visible.
		b.limit.Store(limit)
		b.granted += granted
		b.remaining.Add(int64(granted))
	}
	b.inflight = nil
	b.mu.Unlock()
	close(done)
}

// errAllocatorFailed deliberately says nothing about the cause: an allocator
// error or a panic value may carry details of the store.
var errAllocatorFailed = fmt.Errorf("%w: the allocator granted nothing", ErrUsageUnavailable)

// allocate asks the allocator for one block. It reports false when the
// allocator failed or panicked, when it granted 0 or more than size, and
// when the grant arrived after the acceptance deadline or after Close.
func (b *keyBudget) allocate(size, limit uint64) (granted uint64, ok bool) {
	defer func() {
		if recover() != nil {
			granted, ok = 0, false
		}
	}()
	ctx, cancel := context.WithTimeout(b.owner.ctx, b.owner.cfg.AllocateTimeout)
	defer cancel()
	granted, err := b.owner.cfg.Allocator.Allocate(ctx, b.keyID, limit, size)
	if err != nil || ctx.Err() != nil {
		// A late grant is not accepted. It stays recorded by the allocator.
		return 0, false
	}
	if granted == 0 || granted > size {
		return 0, false
	}
	return granted, true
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
	if b.retired {
		return
	}
	b.retired = true
	b.remaining.Store(0)
	close(b.retiredSignal)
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
