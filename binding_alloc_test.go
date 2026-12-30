//go:build !race

package reseal_test

import (
	"runtime"
	"strings"
	"testing"

	"github.com/moznion/go-reseal"
)

// The race detector changes what the runtime allocates, among other things
// for the formatting of an error, from one run to the next. The numbers
// below hold without it; CI runs this test in a step of its own.

// memoryPerCall runs f some times and returns the allocations and the
// bytes one call took.
func memoryPerCall(f func()) (allocations, bytes float64) {
	const runs = 200
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	f() // what the first call sets up does not count
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		f()
	}
	runtime.ReadMemStats(&after)
	return float64(after.Mallocs-before.Mallocs) / runs, float64(after.TotalAlloc-before.TotalAlloc) / runs
}

// A list that is refused costs its error and nothing that grows with the
// list: the lists are between 12 KiB and 4 MiB. A list that is accepted
// costs one buffer of the size of its ID.
func TestBoundToAllocations(t *testing.T) {
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	// An error with its message: a few small objects.
	const errorAllocations, errorBytes = 8, 1024
	for name, parts := range refusedLists() {
		allocations, bytes := memoryPerCall(func() {
			if _, err := purpose.BoundTo(parts...); err == nil {
				t.Fatalf("%s: accepted", name)
			}
		})
		if allocations > errorAllocations || bytes > errorBytes {
			t.Errorf("%s: %.1f allocations and %.0f bytes a call, want at most %d and %d", name, allocations, bytes, errorAllocations, errorBytes)
		}
	}
	parts := []string{strings.Repeat("a", 20000), "", strings.Repeat("b", 20000)}
	var id string
	allocations, bytes := memoryPerCall(func() {
		scope, err := purpose.BoundTo(parts...)
		if err != nil {
			t.Fatal(err)
		}
		id = scope.ID
	})
	// One buffer; the allocator rounds its size up, by less than a fifth.
	if limit := float64(len(id)) * 1.2; allocations != 1 || bytes < float64(len(id)) || bytes > limit {
		t.Errorf("an accepted list of %d bytes: %.1f allocations and %.0f bytes a call, want 1 and at most %.0f", len(id), allocations, bytes, limit)
	}
}
