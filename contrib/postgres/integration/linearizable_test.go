package integration_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/contrib/postgres"
	"github.com/moznion/go-reseal/internal/lincheck"
)

// Requests of several processes at the same time are linearizable: they
// can be put into one order, each at some instant of its duration, in
// which every request is granted what it asked for or what the limit then
// left, and is refused only when nothing is left. A grant that only a
// record read before another commit explains fails the test.
func TestAllocateIsLinearizable(t *testing.T) {
	const limit, processes, calls = 31, 6, 6
	// The slots recorded so far. An output of 0 is ErrNotGranted.
	record := lincheck.Model{
		Init: uint64(0),
		Step: func(state, input, output any) []any {
			allocated, size, granted := state.(uint64), input.(uint64), output.(uint64)
			switch {
			case granted == 0 && allocated == limit:
				return []any{allocated}
			case granted != 0 && granted == min(size, limit-allocated):
				return []any{allocated + granted}
			}
			return nil
		},
	}
	// Every process has a pool and an Allocator of its own.
	db := openDB(t)
	allocators := make([]*postgres.Allocator, processes)
	for i := range allocators {
		allocators[i] = newAllocator(t, connect(t, os.Getenv("RESEAL_TEST_POSTGRES_DSN"), os.Getenv("RESEAL_TEST_SCHEMA")))
	}
	overlaps, partial, refused := 0, 0, 0
	for round := range 40 {
		// A real key per round.
		key := fmt.Sprintf("k%d", round)
		addKey(t, db, key, limit)
		var r lincheck.Recorder
		var wg sync.WaitGroup
		failed := make(chan error, processes*calls)
		for i, a := range allocators {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sizes := rand.New(rand.NewPCG(uint64(round), uint64(i)))
				for range calls {
					size := uint64(1 + sizes.IntN(5))
					r.Do(func() (any, any) {
						granted, err := a.Allocate(context.Background(), key, limit, size)
						if err != nil && !errors.Is(err, postgres.ErrNotGranted) {
							failed <- err
						}
						return size, granted
					})
				}
			}()
		}
		wg.Wait()
		close(failed)
		for err := range failed {
			t.Fatalf("round %d: %v", round, err)
		}
		history := r.History()
		overlaps += lincheck.Overlaps(history)
		for _, op := range history {
			switch granted := op.Output.(uint64); {
			case granted == 0:
				refused++
			case granted < op.Input.(uint64):
				partial++
			}
		}
		if ok, err := lincheck.Check(record, history); !ok || err != nil {
			t.Fatalf("round %d: not linearizable (%v): %+v", round, err, history)
		}
		if got := allocated(t, db, key); got != limit {
			t.Fatalf("round %d: %d slots recorded, want %d", round, got, limit)
		}
	}
	// A test that never reaches the limit shows nothing about it.
	if overlaps == 0 || partial == 0 || refused == 0 {
		t.Fatalf("%d requests ran at the same time as another, %d were granted less than their size, %d were refused", overlaps, partial, refused)
	}
}
