package managed

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
)

type countingAllocator struct{ calls atomic.Int64 }

func (a *countingAllocator) Allocate(_ context.Context, _ string, _, size uint64) (uint64, error) {
	a.calls.Add(1)
	return size, nil
}

// Consume compares the declared limit with the bound one before it asks for
// a refill, without the key's lock. A request with another limit that gets
// past that comparison, because the key was bound in between, is stopped by
// refill itself, under the lock: it starts no request to the allocator.
func TestRefillRefusesAnotherLimitThanTheBoundOne(t *testing.T) {
	a := &countingAllocator{}
	u, err := newUsageBudget(UsageBudgetConfig{Allocator: a, BlockSize: 10, AllocateTimeout: time.Minute}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = u.Close() }()
	if err := u.Consume(context.Background(), reseal.UsageRequest{KeyID: "k", MaxEncryptions: 100}); err != nil {
		t.Fatal(err)
	}
	u.WaitIdle("k")
	b := u.lookup("k")
	if b.limit.Load() != 100 {
		t.Fatalf("bound to %d, want 100", b.limit.Load())
	}
	// No slots left: a refill with the bound limit would start a request.
	b.remaining.Store(0)
	before := a.calls.Load()
	inflight, err := b.refill(10, 50, false)
	if inflight != nil || !errors.Is(err, errLimitMismatch) {
		t.Fatalf("got %v, %v, want the limit mismatch", inflight, err)
	}
	u.WaitIdle("k")
	if a.calls.Load() != before {
		t.Fatal("the allocator was asked with another limit than the bound one")
	}
	if inflight, err := b.refill(10, 100, false); err != nil || inflight == nil {
		t.Fatalf("with the bound limit: %v, %v", inflight, err)
	}
	u.WaitIdle("k")
}
