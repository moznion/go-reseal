package managed_test

import (
	"context"
	"testing"

	"github.com/moznion/go-reseal/managed"
)

// The highest limit a real key can have is 2^32. A record three slots
// below it yields exactly three more, whatever the block size, and the
// request after them is refused: nothing wraps around and nothing is
// rounded at the top of the range.
func TestLastSlotsBelowTheHighestLimit(t *testing.T) {
	const highest = 1 << 32
	for _, block := range []uint64{1, 2, 3, 4, 1 << 16, highest} {
		a := newAllocator(map[string]uint64{"k": highest})
		a.mu.Lock()
		a.allocated["k"] = highest - 3
		a.mu.Unlock()
		b, clock := newBudget(t, a, block, 0)
		consume(t, b, a, 3)
		for range 3 {
			wantIs(t, b.Consume(context.Background(), a.Req("k")), managed.ErrUsageUnavailable)
			clock.Advance(managed.BackoffLimit)
		}
		if a.Allocated("k") != highest || b.Remaining("k") != 0 {
			t.Fatalf("block %d: allocated %d, remaining %d", block, a.Allocated("k"), b.Remaining("k"))
		}
		for _, size := range a.Sizes() {
			if size == 0 || size > block {
				t.Fatalf("block %d: a request for %d slots", block, size)
			}
		}
	}
}
