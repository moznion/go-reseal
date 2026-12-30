package managed_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// fakeClock is a manually advanced clock. Tests never sleep.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeAllocator is a test-only allocator that records in memory. It models
// the durable store: what it has recorded survives a UsageBudget.
type fakeAllocator struct {
	mu          sync.Mutex
	max         map[string]uint64
	allocated   map[string]uint64
	calls       []uint64 // requested sizes
	inflight    int
	maxInflight int

	gate    chan struct{}            // when set, Allocate waits until it is closed or ctx ends
	entered chan struct{}            // when set, receives one value per call
	fail    error                    // returned without recording
	lose    bool                     // record, then report an error (unknown outcome)
	grant   func(size uint64) uint64 // returned as is, without recording
	panics  any                      // when set, Allocate panics with this value
	late    bool                     // wait for ctx to end, then record and grant anyway
	cleanup chan struct{}            // when set, Allocate waits for it after ctx ended
}

// Req is the request a correctly configured ledger sends for keyID: it
// declares the limit the allocator has on record.
func (a *fakeAllocator) Req(keyID string) reseal.UsageRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	limit, ok := a.max[keyID]
	if !ok {
		limit = 1 << 32
	}
	return reseal.UsageRequest{KeyID: keyID, MaxEncryptions: limit}
}

func newAllocator(max map[string]uint64) *fakeAllocator {
	return &fakeAllocator{max: max, allocated: map[string]uint64{}}
}

func (a *fakeAllocator) Allocate(ctx context.Context, keyID string, maxEncryptions, size uint64) (uint64, error) {
	a.mu.Lock()
	a.calls = append(a.calls, size)
	a.inflight++
	a.maxInflight = max(a.maxInflight, a.inflight)
	gate, entered := a.gate, a.entered
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.inflight--
		a.mu.Unlock()
	}()
	if entered != nil {
		entered <- struct{}{}
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			if a.cleanup != nil {
				<-a.cleanup
			}
			return 0, ctx.Err()
		}
	}
	a.mu.Lock()
	late := a.late
	a.mu.Unlock()
	if late {
		<-ctx.Done()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.panics != nil:
		panic(a.panics)
	case a.fail != nil:
		return 0, a.fail
	case a.grant != nil:
		return a.grant(size), nil
	}
	// As a durable store does: the declared limit must be the recorded one.
	if limit, ok := a.max[keyID]; !ok || limit != maxEncryptions {
		return 0, errors.New("fake: limit mismatch or unknown key")
	}
	left := a.max[keyID] - a.allocated[keyID]
	if left == 0 {
		return 0, errors.New("fake: exhausted")
	}
	n := min(size, left)
	a.allocated[keyID] += n
	if a.lose {
		return 0, errors.New("fake: response lost")
	}
	return n, nil
}

func (a *fakeAllocator) set(f func(*fakeAllocator)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(a)
}

func (a *fakeAllocator) Calls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.calls)
}

func (a *fakeAllocator) Sizes() []uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]uint64(nil), a.calls...)
}

func (a *fakeAllocator) Allocated(keyID string) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.allocated[keyID]
}

func (a *fakeAllocator) MaxInflight() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.maxInflight
}

func newBudget(t testing.TB, a *fakeAllocator, block uint64, threshold float64) (*managed.UsageBudget, *fakeClock) {
	t.Helper()
	clock := newClock()
	b, err := managed.NewUsageBudgetWithClock(managed.UsageBudgetConfig{
		Allocator: a, BlockSize: block, PrefetchThreshold: threshold, AllocateTimeout: time.Minute,
	}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b, clock
}

func consume(t testing.TB, b *managed.UsageBudget, a *fakeAllocator, n int) {
	t.Helper()
	req := a.Req("k")
	for i := range n {
		if err := b.Consume(context.Background(), req); err != nil {
			t.Fatalf("consume %d: %v", i+1, err)
		}
	}
}

func wantIs(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func TestConfigValidation(t *testing.T) {
	a := newAllocator(nil)
	ok := managed.UsageBudgetConfig{Allocator: a, BlockSize: 10, PrefetchThreshold: 0.1, AllocateTimeout: time.Second}
	invalid := map[string]func(*managed.UsageBudgetConfig){
		"nil allocator":      func(c *managed.UsageBudgetConfig) { c.Allocator = nil },
		"block 0":            func(c *managed.UsageBudgetConfig) { c.BlockSize = 0 },
		"block above 2^32":   func(c *managed.UsageBudgetConfig) { c.BlockSize = 1<<32 + 1 },
		"negative threshold": func(c *managed.UsageBudgetConfig) { c.PrefetchThreshold = -0.1 },
		"threshold 1":        func(c *managed.UsageBudgetConfig) { c.PrefetchThreshold = 1 },
		"threshold NaN":      func(c *managed.UsageBudgetConfig) { c.PrefetchThreshold = math.NaN() },
		"no timeout":         func(c *managed.UsageBudgetConfig) { c.AllocateTimeout = 0 },
	}
	for name, change := range invalid {
		cfg := ok
		change(&cfg)
		b, err := managed.NewUsageBudget(cfg)
		if !errors.Is(err, managed.ErrInvalidConfig) || b != nil {
			t.Errorf("%s: got %v", name, err)
		}
	}
	for name, change := range map[string]func(*managed.UsageBudgetConfig){
		"as is":         func(*managed.UsageBudgetConfig) {},
		"block 1":       func(c *managed.UsageBudgetConfig) { c.BlockSize = 1 },
		"block 2^32":    func(c *managed.UsageBudgetConfig) { c.BlockSize = 1 << 32 },
		"no prefetch":   func(c *managed.UsageBudgetConfig) { c.PrefetchThreshold = 0 },
		"threshold 0.9": func(c *managed.UsageBudgetConfig) { c.PrefetchThreshold = 0.9 },
	} {
		cfg := ok
		change(&cfg)
		b, err := managed.NewUsageBudget(cfg)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		_ = b.Close()
	}
	if a.Calls() != 0 {
		t.Fatal("construction called the allocator")
	}
}

// The first demand allocates one block. While more than the threshold is
// left, no call reaches the allocator; at the threshold the next block is
// requested in the background and added to what is left.
func TestBlockAndPrefetch(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 1000})
	b, _ := newBudget(t, a, 100, 0.1)
	consume(t, b, a, 89)
	b.WaitIdle("k")
	if a.Calls() != 1 || b.Remaining("k") != 11 {
		t.Fatalf("calls %d, remaining %d", a.Calls(), b.Remaining("k"))
	}
	consume(t, b, a, 1) // 10 left: at the threshold
	b.WaitIdle("k")
	if a.Calls() != 2 || b.Remaining("k") != 110 || a.Allocated("k") != 200 {
		t.Fatalf("calls %d, remaining %d, allocated %d", a.Calls(), b.Remaining("k"), a.Allocated("k"))
	}
	consume(t, b, a, 99)
	b.WaitIdle("k")
	if a.Calls() != 2 || b.Remaining("k") != 11 {
		t.Fatalf("calls %d, remaining %d", a.Calls(), b.Remaining("k"))
	}
}

func TestPrefetchDisabled(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 1000})
	b, _ := newBudget(t, a, 10, 0)
	consume(t, b, a, 10)
	b.WaitIdle("k")
	if a.Calls() != 1 || b.Remaining("k") != 0 {
		t.Fatalf("calls %d, remaining %d", a.Calls(), b.Remaining("k"))
	}
	consume(t, b, a, 1)
	if a.Calls() != 2 || b.Remaining("k") != 9 {
		t.Fatalf("calls %d, remaining %d", a.Calls(), b.Remaining("k"))
	}
}

// A limit of 23 with blocks of 10 is granted as 10, 10 and 3. Request 23
// succeeds, request 24 is refused, and nothing more is ever granted.
func TestLimitBoundary(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 23})
	b, clock := newBudget(t, a, 10, 0)
	consume(t, b, a, 22)
	consume(t, b, a, 1)
	for range 3 {
		wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
		clock.Advance(managed.BackoffLimit)
	}
	if a.Allocated("k") != 23 || b.Remaining("k") != 0 {
		t.Fatalf("allocated %d, remaining %d", a.Allocated("k"), b.Remaining("k"))
	}
}

// A block is never larger than the limit the ledger declares for the key.
func TestBlockIsClampedToMaxEncryptions(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 4})
	b, _ := newBudget(t, a, 10, 0)
	consume(t, b, a, 4)
	wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
	if sizes := a.Sizes(); len(sizes) != 2 || sizes[0] != 4 || sizes[1] != 4 || a.Allocated("k") != 4 {
		t.Fatalf("requested %v, allocated %d, want [4 4] and 4", sizes, a.Allocated("k"))
	}
	for _, bad := range []reseal.UsageRequest{{KeyID: "", MaxEncryptions: 1}, {KeyID: "k"}} {
		wantIs(t, b.Consume(context.Background(), bad), managed.ErrUsageUnavailable)
	}
}

// A grant of 0 or above the request is not usable.
func TestInvalidGrantIsRejected(t *testing.T) {
	for name, grant := range map[string]func(uint64) uint64{
		"zero":      func(uint64) uint64 { return 0 },
		"too large": func(size uint64) uint64 { return size + 1 },
	} {
		a := newAllocator(nil)
		a.grant = grant
		b, _ := newBudget(t, a, 10, 0)
		wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
		if b.Remaining("k") != 0 {
			t.Fatalf("%s: remaining %d", name, b.Remaining("k"))
		}
	}
}

func TestAllocatorPanicIsAnError(t *testing.T) {
	a := newAllocator(nil)
	a.panics = "fake: allocator bug"
	b, _ := newBudget(t, a, 10, 0)
	wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
}

// The declared limit must be the one the allocator has on record. A request
// that declares another limit, lower or higher, gets nothing — not even the
// first slot — and records nothing.
func TestLimitMismatchRefusesFirstRequest(t *testing.T) {
	for _, declared := range []uint64{4, 99, 101, 1 << 32} {
		a := newAllocator(map[string]uint64{"k": 100})
		b, clock := newBudget(t, a, 10, 0)
		wrong := reseal.UsageRequest{KeyID: "k", MaxEncryptions: declared}
		wantIs(t, b.Consume(context.Background(), wrong), managed.ErrUsageUnavailable)
		if a.Allocated("k") != 0 || b.Remaining("k") != 0 {
			t.Fatalf("declared %d: allocated %d, remaining %d", declared, a.Allocated("k"), b.Remaining("k"))
		}
		// The refused limit is not bound: the recorded one still works.
		clock.Advance(managed.BackoffLimit)
		consume(t, b, a, 1)
		if a.Allocated("k") != 10 {
			t.Fatalf("declared %d: allocated %d, want 10", declared, a.Allocated("k"))
		}
	}
}

// Once a limit is validated, a caller that declares another one — such as a
// second Engine with a different ledger — takes none of the slots in memory
// and does not reach the allocator.
func TestOtherLimitCannotSpendCachedSlots(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	b, _ := newBudget(t, a, 10, 0)
	consume(t, b, a, 3)
	for _, declared := range []uint64{4, 99, 101, 1 << 32} {
		wrong := reseal.UsageRequest{KeyID: "k", MaxEncryptions: declared}
		for range 3 {
			wantIs(t, b.Consume(context.Background(), wrong), managed.ErrUsageUnavailable)
		}
	}
	if a.Calls() != 1 || b.Remaining("k") != 7 {
		t.Fatalf("calls %d, remaining %d, want 1 and 7", a.Calls(), b.Remaining("k"))
	}
	// Also with the budget empty: no request goes out for the other limit.
	consume(t, b, a, 7)
	wantIs(t, b.Consume(context.Background(), reseal.UsageRequest{KeyID: "k", MaxEncryptions: 4}), managed.ErrUsageUnavailable)
	if a.Calls() != 1 {
		t.Fatalf("calls %d, want 1", a.Calls())
	}
	consume(t, b, a, 1)
}

// Two Engines whose ledgers disagree share one budget: the one that matches
// the allocator encrypts, the other never does, in either order.
func TestEnginesWithDifferentLimits(t *testing.T) {
	ctx := context.Background()
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	for _, wrongFirst := range []bool{false, true} {
		a := newAllocator(map[string]uint64{"k": 100})
		b, clock := newBudget(t, a, 10, 0)
		build := func(limit uint64) *reseal.Engine {
			e, err := reseal.NewStatic(reseal.StaticConfig{
				Unbound: reseal.AllowUnbound,
				Metadata: []reseal.KeyMetadata{{
					KeyName: "pii", KeyID: "k", Version: 1, CanEncrypt: true, CanDecrypt: true,
					ExpiresAt: time.Now().Add(time.Hour), MaxEncryptions: limit,
				}},
				Keys: keys{"k": {1}}, Consume: b.Consume,
			})
			if err != nil {
				t.Fatal(err)
			}
			return e
		}
		right, wrong := build(100), build(4)
		if wrongFirst {
			if _, err := wrong.Encrypt(ctx, scope, nil); !errors.Is(err, reseal.ErrUsageDenied) {
				t.Fatalf("got %v", err)
			}
			clock.Advance(managed.BackoffLimit)
		}
		for range 5 {
			if _, err := right.Encrypt(ctx, scope, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := wrong.Encrypt(ctx, scope, nil); !errors.Is(err, reseal.ErrUsageDenied) {
				t.Fatalf("got %v", err)
			}
		}
		if a.Allocated("k") != 10 || b.Remaining("k") != 5 {
			t.Fatalf("allocated %d, remaining %d, want 10 and 5", a.Allocated("k"), b.Remaining("k"))
		}
	}
}

// Neither an allocator error nor a panic value reaches the caller: both may
// carry details of the store.
func TestAllocatorDetailsAreNotExposed(t *testing.T) {
	const marker = "SECRET-dsn-password"
	cause := errors.New("connect: " + marker)
	for name, setup := range map[string]func(*fakeAllocator){
		"error":        func(a *fakeAllocator) { a.fail = cause },
		"panic string": func(a *fakeAllocator) { a.panics = "boom " + marker },
		"panic error":  func(a *fakeAllocator) { a.panics = cause },
	} {
		a := newAllocator(map[string]uint64{"k": 100})
		setup(a)
		b, _ := newBudget(t, a, 10, 0)
		// Twice: the first error is the request's, the second the back-off's.
		for range 2 {
			err := b.Consume(context.Background(), a.Req("k"))
			wantIs(t, err, managed.ErrUsageUnavailable)
			if errors.Is(err, cause) || strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), marker) {
				t.Fatalf("%s: allocator detail exposed: %#v", name, err)
			}
		}
	}
}

// AllocateTimeout is a deadline for accepting the answer. A grant that the
// allocator commits after it is not used; it stays recorded.
func TestLateGrantIsDiscarded(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	a.late = true
	b, err := managed.NewUsageBudget(managed.UsageBudgetConfig{Allocator: a, BlockSize: 4, AllocateTimeout: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
	b.WaitIdle("k")
	if b.Remaining("k") != 0 || a.Allocated("k") != 4 {
		t.Fatalf("remaining %d, allocated %d, want 0 and 4", b.Remaining("k"), a.Allocated("k"))
	}
}

// After a failure the allocator is left alone until the back-off has passed.
func TestBackoffAfterFailure(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	a.fail = errors.New("store down")
	b, clock := newBudget(t, a, 10, 0)
	wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
	for range 5 {
		wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
	}
	if a.Calls() != 1 {
		t.Fatalf("calls %d during back-off, want 1", a.Calls())
	}
	a.set(func(a *fakeAllocator) { a.fail = nil })
	clock.Advance(managed.BackoffLimit)
	consume(t, b, a, 1)
	if a.Calls() != 2 {
		t.Fatalf("calls %d, want 2", a.Calls())
	}
}

// A failed prefetch does not invalidate the slots still in memory.
func TestPrefetchFailureKeepsRemaining(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	b, _ := newBudget(t, a, 10, 0.5)
	consume(t, b, a, 4)
	a.set(func(a *fakeAllocator) { a.fail = errors.New("store down") })
	consume(t, b, a, 1) // 5 left: prefetch starts and fails
	b.WaitIdle("k")
	if a.Calls() != 2 || b.Remaining("k") != 5 {
		t.Fatalf("calls %d, remaining %d", a.Calls(), b.Remaining("k"))
	}
	consume(t, b, a, 5)
	wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
	if a.Calls() != 2 {
		t.Fatalf("calls %d during back-off, want 2", a.Calls())
	}
}

// A block whose outcome is unknown is recorded by the store but never used:
// the next request is a new one, and usage stays within what was recorded.
func TestLostResponseIsDiscarded(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 25})
	a.lose = true
	b, clock := newBudget(t, a, 10, 0)
	wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
	if a.Allocated("k") != 10 || b.Remaining("k") != 0 {
		t.Fatalf("allocated %d, remaining %d", a.Allocated("k"), b.Remaining("k"))
	}
	a.set(func(a *fakeAllocator) { a.lose = false })
	clock.Advance(managed.BackoffLimit)
	used := 0
	for {
		if err := b.Consume(context.Background(), a.Req("k")); err != nil {
			break
		}
		used++
	}
	if used != 15 || a.Allocated("k") != 25 {
		t.Fatalf("used %d of allocated %d, want 15 of 25", used, a.Allocated("k"))
	}
}

// A new UsageBudget, as after a restart, starts empty: the slots the old one
// held are lost and stay recorded.
func TestRestartLosesUnusedSlots(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 25})
	first, _ := newBudget(t, a, 10, 0)
	consume(t, first, a, 3)
	_ = first.Close()
	second, _ := newBudget(t, a, 10, 0)
	if second.Remaining("k") != 0 {
		t.Fatal("slots survived a restart")
	}
	used := 3
	for second.Consume(context.Background(), a.Req("k")) == nil {
		used++
	}
	if used != 18 || a.Allocated("k") != 25 {
		t.Fatalf("used %d of allocated %d, want 18 of 25", used, a.Allocated("k"))
	}
}

// Callers that find the budget empty share one request, each can give up on
// its own context, and giving up does not cancel the request.
func TestWaitersShareOneRequest(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	a.gate = make(chan struct{})
	a.entered = make(chan struct{}, 16)
	b, _ := newBudget(t, a, 10, 0)

	ctx, cancel := context.WithCancel(context.Background())
	canceled := make(chan error, 1)
	go func() { canceled <- b.Consume(ctx, a.Req("k")) }()
	<-a.entered // the request is in flight

	const waiters = 8
	results := make(chan error, waiters)
	for range waiters {
		go func() { results <- b.Consume(context.Background(), a.Req("k")) }()
	}
	cancel()
	wantIs(t, <-canceled, context.Canceled)

	close(a.gate)
	for range waiters {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	b.WaitIdle("k")
	if a.Calls() != 1 || a.MaxInflight() != 1 || b.Remaining("k") != 10-waiters {
		t.Fatalf("calls %d, concurrent %d, remaining %d", a.Calls(), a.MaxInflight(), b.Remaining("k"))
	}
}

// A caller that finds the budget empty just as a request ends must use the
// block that request brought, not start another one.
func TestNoExtraRequestUnderContention(t *testing.T) {
	for range 300 {
		a := newAllocator(map[string]uint64{"k": 1000})
		b, _ := newBudget(t, a, 64, 0)
		const workers = 32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if err := b.Consume(context.Background(), a.Req("k")); err != nil {
					t.Error(err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if a.Calls() != 1 || b.Remaining("k") != 64-workers {
			t.Fatalf("calls %d, remaining %d: want one request", a.Calls(), b.Remaining("k"))
		}
		_ = b.Close()
	}
}

// A block that arrives after the key was retired is discarded, and the key is
// never requested again.
func TestRetireDiscardsLateBlock(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100, "other": 100})
	a.gate = make(chan struct{})
	a.entered = make(chan struct{}, 4)
	b, _ := newBudget(t, a, 10, 0)

	waiting := make(chan error, 1)
	go func() { waiting <- b.Consume(context.Background(), a.Req("k")) }()
	<-a.entered
	if err := b.Retire("k"); err != nil {
		t.Fatal(err)
	}
	// The waiter returns although the allocator has not answered yet.
	select {
	case err := <-waiting:
		wantIs(t, err, managed.ErrUsageUnavailable)
	case <-time.After(10 * time.Second):
		t.Fatal("the waiter stayed blocked after Retire")
	}
	if err := b.Retire("k"); err != nil { // retiring twice is harmless
		t.Fatal(err)
	}
	close(a.gate)
	b.WaitIdle("k")
	if b.Remaining("k") != 0 || a.Allocated("k") != 10 {
		t.Fatalf("remaining %d, allocated %d", b.Remaining("k"), a.Allocated("k"))
	}
	wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
	if a.Calls() != 1 {
		t.Fatalf("calls %d, want 1", a.Calls())
	}
	// Slots in memory are dropped too, and other keys are unaffected.
	other := a.Req("other")
	if err := b.Consume(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	if err := b.Retire("other"); err != nil {
		t.Fatal(err)
	}
	if b.Remaining("other") != 0 {
		t.Fatal("retired key kept slots")
	}
	wantIs(t, b.Consume(context.Background(), other), managed.ErrUsageUnavailable)
}

func TestClose(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	a.gate = make(chan struct{}) // never opened: the request ends only by cancellation
	a.entered = make(chan struct{}, 4)
	b, _ := newBudget(t, a, 10, 0)
	waiting := make(chan error, 1)
	go func() { waiting <- b.Consume(context.Background(), a.Req("k")) }()
	<-a.entered
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	wantIs(t, <-waiting, managed.ErrClosed)
	wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrClosed)
	wantIs(t, b.Retire("k"), managed.ErrClosed)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if a.Calls() != 1 || b.Remaining("k") != 0 {
		t.Fatalf("calls %d, remaining %d", a.Calls(), b.Remaining("k"))
	}
}

// After Close every request reports ErrClosed, also one that declares
// another limit than the key was bound to, and none reaches the allocator.
func TestClosedTakesPrecedenceOverLimitMismatch(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	b, _ := newBudget(t, a, 10, 0)
	consume(t, b, a, 1)
	wrong := reseal.UsageRequest{KeyID: "k", MaxEncryptions: 4}
	// Before shutdown the mismatch is a refusal that spends nothing.
	err := b.Consume(context.Background(), wrong)
	if !errors.Is(err, managed.ErrUsageUnavailable) || errors.Is(err, managed.ErrClosed) || b.Remaining("k") != 9 {
		t.Fatalf("before Close: %v, remaining %d", err, b.Remaining("k"))
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	for _, req := range []reseal.UsageRequest{a.Req("k"), wrong, {KeyID: "new", MaxEncryptions: 4}} {
		err := b.Consume(context.Background(), req)
		if !errors.Is(err, managed.ErrClosed) || errors.Is(err, managed.ErrUsageUnavailable) {
			t.Fatalf("after Close, limit %d: %v", req.MaxEncryptions, err)
		}
	}
	if a.Calls() != 1 {
		t.Fatalf("calls %d, want 1", a.Calls())
	}
}

// Every Close waits for the same shutdown: none returns while the allocator
// is still at work, so the caller can release what the allocator uses.
func TestConcurrentCloseWaitsForAllocator(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	a.gate = make(chan struct{}) // never opened
	a.entered = make(chan struct{}, 1)
	a.cleanup = make(chan struct{})
	b, _ := newBudget(t, a, 10, 0)
	waiting := make(chan error, 1)
	go func() { waiting <- b.Consume(context.Background(), a.Req("k")) }()
	<-a.entered

	const closers = 4
	closed := make(chan error, closers)
	for range closers {
		go func() { closed <- b.Close() }()
	}
	// The waiting caller is released at once; the allocator is still busy.
	wantIs(t, <-waiting, managed.ErrClosed)
	select {
	case err := <-closed:
		t.Fatalf("Close returned %v while the allocator was still running", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(a.cleanup)
	for range closers {
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

// One call of the allocator is bounded by the budget's own timeout.
func TestAllocateTimeout(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	a.gate = make(chan struct{})
	b, err := managed.NewUsageBudget(managed.UsageBudgetConfig{Allocator: a, BlockSize: 10, AllocateTimeout: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
}

func TestContextEndedBeforeConsume(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	b, _ := newBudget(t, a, 10, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wantIs(t, b.Consume(ctx, a.Req("k")), context.Canceled)
	if a.Calls() != 0 {
		t.Fatal("an ended context reached the allocator")
	}
}

// Many writers race through prefetching and exhaustion. Every slot granted is
// used exactly once, and at most one request runs at a time.
func TestConcurrentConsumption(t *testing.T) {
	for _, tc := range []struct {
		limit, block uint64
		threshold    float64
	}{{1, 10, 0}, {1, 1, 0}, {500, 4, 0.5}, {500, 7, 0}, {500, 64, 0.9}} {
		a := newAllocator(map[string]uint64{"k": tc.limit})
		b, _ := newBudget(t, a, tc.block, tc.threshold)
		const workers = 32
		var wg sync.WaitGroup
		counts := make(chan int, workers)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				n := 0
				for {
					err := b.Consume(context.Background(), a.Req("k"))
					if err != nil {
						if !errors.Is(err, managed.ErrUsageUnavailable) {
							t.Errorf("unexpected error: %v", err)
						}
						break
					}
					n++
				}
				counts <- n
			}()
		}
		wg.Wait()
		close(counts)
		used := 0
		for n := range counts {
			used += n
		}
		b.WaitIdle("k")
		if uint64(used) != tc.limit || a.Allocated("k") != tc.limit || a.MaxInflight() != 1 || b.Remaining("k") != 0 {
			t.Fatalf("%+v: used %d, allocated %d, concurrent requests %d, remaining %d",
				tc, used, a.Allocated("k"), a.MaxInflight(), b.Remaining("k"))
		}
	}
}

// keys is a test-only KeyProvider.
type keys map[string][32]byte

func (k keys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	key, ok := k[keyID]
	if !ok {
		return [32]byte{}, errors.New("unknown key")
	}
	return key, nil
}

// The budget plugs into the core as StaticConfig.Consume. Key sets, Scopes
// and Engines that use the same real key share its limit.
func TestWithEngine(t *testing.T) {
	ctx := context.Background()
	a := newAllocator(map[string]uint64{"shared": 7, "k2": 100})
	b, _ := newBudget(t, a, 3, 0.5)
	deadline := time.Now().Add(time.Hour)
	row := func(name, keyID string, limit uint64) reseal.KeyMetadata {
		return reseal.KeyMetadata{KeyName: name, KeyID: keyID, Version: 1, CanEncrypt: true, CanDecrypt: true, ExpiresAt: deadline, MaxEncryptions: limit}
	}
	build := func(rows ...reseal.KeyMetadata) *reseal.Engine {
		e, err := reseal.NewStatic(reseal.StaticConfig{
			Unbound:  reseal.AllowUnbound,
			Metadata: rows, Keys: keys{"shared": {1}, "k2": {2}}, Consume: b.Consume,
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	first := build(row("pii", "shared", 7), row("billing", "shared", 7))
	second := build(row("pii", "shared", 7), row("audit", "k2", 100))
	scopes := []struct {
		e *reseal.Engine
		s reseal.Scope
	}{
		{first, reseal.Scope{ID: "account.email.v1", KeyName: "pii"}},
		{first, reseal.Scope{ID: "invoice.address.v1", KeyName: "billing"}},
		{second, reseal.Scope{ID: "account.phone.v1", KeyName: "pii"}},
	}
	ok := 0
	for i := range 21 {
		w := scopes[i%len(scopes)]
		ct, err := w.e.Encrypt(ctx, w.s, []byte("v"))
		if err != nil {
			if !errors.Is(err, reseal.ErrUsageDenied) {
				t.Fatalf("unexpected error: %v", err)
			}
			continue
		}
		ok++
		if _, err := w.e.Decrypt(ctx, w.s, ct); err != nil {
			t.Fatal(err)
		}
	}
	if ok != 7 || a.Allocated("shared") != 7 {
		t.Fatalf("encrypted %d, allocated %d, want 7", ok, a.Allocated("shared"))
	}
	if _, err := second.Encrypt(ctx, reseal.Scope{ID: "log.actor.v1", KeyName: "audit"}, nil); err != nil {
		t.Fatal(err)
	}
}

// No real key has a limit above 2^32: such a request is refused before the
// allocator is asked.
func TestLimitAboveTheMaximumIsRefused(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 1<<32 + 1})
	b, _ := newBudget(t, a, 4, 0)
	err := b.Consume(context.Background(), reseal.UsageRequest{KeyID: "k", MaxEncryptions: 1<<32 + 1})
	if !errors.Is(err, managed.ErrUsageUnavailable) {
		t.Fatalf("got %v", err)
	}
	if a.Calls() != 0 {
		t.Fatalf("the allocator was asked %d times", a.Calls())
	}
	a2 := newAllocator(map[string]uint64{"k": 1 << 32})
	b2, _ := newBudget(t, a2, 4, 0)
	if err := b2.Consume(context.Background(), a2.Req("k")); err != nil {
		t.Fatalf("a limit of 2^32: %v", err)
	}
}

// An allocator that keeps no count does not get this process past the
// limit of a key: a block that would bring the slots received above the
// limit is refused whole.
func TestGrantsNeverExceedTheLimit(t *testing.T) {
	for _, tc := range []struct{ limit, block, want uint64 }{
		{5, 2, 4}, {5, 5, 5}, {6, 2, 6}, {1, 4, 1}, {7, 3, 6},
	} {
		a := newAllocator(map[string]uint64{"k": tc.limit})
		a.grant = func(size uint64) uint64 { return size }
		b, clock := newBudget(t, a, tc.block, 0)
		var got uint64
		for range 4 * tc.limit {
			err := b.Consume(context.Background(), a.Req("k"))
			if err == nil {
				got++
				continue
			}
			if !errors.Is(err, managed.ErrUsageUnavailable) {
				t.Fatalf("got %v", err)
			}
			clock.Advance(time.Minute)
		}
		if got != tc.want {
			t.Errorf("limit %d, block %d: %d slots, want %d", tc.limit, tc.block, got, tc.want)
		}
	}
}

// An allocator that ends its goroutine ends the request as a failure: the
// caller is not left waiting, and a later request is made.
func TestAllocatorThatEndsItsGoroutine(t *testing.T) {
	a := newAllocator(map[string]uint64{"k": 100})
	a.grant = func(uint64) uint64 { runtime.Goexit(); return 0 }
	b, clock := newBudget(t, a, 4, 0)
	short, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := b.Consume(short, a.Req("k")); !errors.Is(err, managed.ErrUsageUnavailable) {
		t.Fatalf("got %v", err)
	}
	a.set(func(a *fakeAllocator) { a.grant = nil })
	clock.Advance(time.Minute)
	if err := b.Consume(short, a.Req("k")); err != nil {
		t.Fatalf("after the failure: %v", err)
	}
	if a.Calls() != 2 {
		t.Fatalf("%d calls of the allocator", a.Calls())
	}
}
