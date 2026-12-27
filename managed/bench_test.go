package managed_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// benchAllocator grants whatever is asked for, without a limit of its own.
type benchAllocator struct{}

func (benchAllocator) Allocate(_ context.Context, _ string, _, size uint64) (uint64, error) {
	return size, nil
}

func benchBudget(b *testing.B) *managed.UsageBudget {
	b.Helper()
	u, err := managed.NewUsageBudget(managed.UsageBudgetConfig{
		Allocator: benchAllocator{}, BlockSize: 1 << 32, AllocateTimeout: time.Minute,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = u.Close() })
	return u
}

// One hot key: every goroutine takes slots that are already in memory.
func BenchmarkConsumeOneKey(b *testing.B) {
	u := benchBudget(b)
	req := reseal.UsageRequest{KeyID: "k", MaxEncryptions: 1 << 32}
	ctx := context.Background()
	if err := u.Consume(ctx, req); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := u.Consume(ctx, req); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

// Many independent keys: each goroutine uses a key of its own.
func BenchmarkConsumeManyKeys(b *testing.B) {
	u := benchBudget(b)
	ctx := context.Background()
	const keys = 64
	reqs := make([]reseal.UsageRequest, keys)
	for i := range reqs {
		reqs[i] = reseal.UsageRequest{KeyID: fmt.Sprintf("k%d", i), MaxEncryptions: 1 << 32}
		if err := u.Consume(ctx, reqs[i]); err != nil {
			b.Fatal(err)
		}
	}
	var next atomic.Uint64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		req := reqs[next.Add(1)%keys]
		for pb.Next() {
			if err := u.Consume(ctx, req); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
