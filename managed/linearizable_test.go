package managed_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/lincheck"
	"github.com/moznion/go-reseal/managed"
)

// The tests of this file run calls at the same time, record when each
// started and returned and what it returned, and check that the history is
// linearizable: that the calls can be put into one order, each at some
// instant of its duration, in which a sequential description of the
// component gives every call its result. A result that only a state in
// between two instants explains, such as a slot beyond the limit or a
// generation older than one a finished call already used, fails the test.

// A UsageBudget on an allocator that works hands out exactly the slots of
// the limit, to whoever asks, and refuses only when all are spent: a
// caller is not refused while slots are left in memory or in the record.
func TestConsumeIsLinearizable(t *testing.T) {
	const limit, callers, calls = 20, 6, 5
	// The slots used so far. A call takes one, or is refused at the limit.
	counter := lincheck.Model{
		Init: 0,
		Step: func(state, _, output any) []any {
			used := state.(int)
			switch {
			case output == true && used < limit:
				return []any{used + 1}
			case output == false && used == limit:
				return []any{used}
			}
			return nil
		},
	}
	overlaps := 0
	for round := range 200 {
		for _, threshold := range []float64{0, 0.5} {
			a := newAllocator(map[string]uint64{"k": limit})
			b, _ := newBudget(t, a, uint64(1+round%4), threshold)
			var r lincheck.Recorder
			var wg sync.WaitGroup
			for range callers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range calls {
						r.Do(func() (any, any) { return nil, b.Consume(context.Background(), a.Req("k")) == nil })
					}
				}()
			}
			wg.Wait()
			history := r.History()
			overlaps += lincheck.Overlaps(history)
			if ok, err := lincheck.Check(counter, history); !ok || err != nil {
				t.Fatalf("round %d, threshold %v: not linearizable (%v): %+v", round, threshold, err, history)
			}
			if got := a.Allocated("k"); got != limit {
				t.Fatalf("round %d: %d slots recorded, want %d", round, got, limit)
			}
			_ = b.Close()
		}
	}
	if overlaps == 0 {
		t.Fatal("no two calls ran at the same time")
	}
}

// linStore is a store whose Revision r has the generations 1 to r; the
// current one is r, and every fourth Revision allows no encryption.
type linStore struct {
	mu       sync.Mutex
	revision uint64
}

func linWritable(revision uint64) bool { return revision%4 != 0 }

func (s *linStore) Load(context.Context, []string) ([]managed.KeySetState, error) {
	s.mu.Lock()
	revision := s.revision
	s.mu.Unlock()
	rows := make([]reseal.KeyMetadata, 0, revision)
	for v := uint64(1); v <= revision; v++ {
		row := reseal.KeyMetadata{KeyName: "pii", KeyID: fmt.Sprintf("k%d", v), Version: uint32(v), CanDecrypt: true}
		if v == revision && linWritable(revision) {
			row.CanEncrypt, row.ExpiresAt, row.MaxEncryptions = true, farFuture, 1000
		}
		rows = append(rows, row)
	}
	return []managed.KeySetState{{KeyName: "pii", Revision: revision, Versions: rows}}, nil
}

func (s *linStore) current() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revision
}

func (s *linStore) publish() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revision++
}

// What the calls of TestEncryptAndRefreshAreLinearizable are given.
type (
	linPublish struct{}
	linRefresh struct{ from uint64 } // the Revision of the store when the Refresh began
	linEncrypt struct{}
)

// linState is the Revision of the store and the one the Engine applied.
type linState struct{ store, applied uint64 }

// An Engine whose key set is switched and revoked while callers encrypt
// and refresh behaves like one that does each call at one instant:
//
//   - a Refresh applies a Revision the store had between the start of the
//     Refresh and the instant it takes effect, and never an older one than
//     is applied;
//   - an Encrypt seals with the current generation of the applied
//     Revision, and fails when that Revision allows no encryption.
//
// So no value is sealed with a generation older than one that a call which
// had already returned sealed with or refreshed to, and none after a
// Refresh that returned had applied a revocation.
func TestEncryptAndRefreshAreLinearizable(t *testing.T) {
	model := lincheck.Model{
		Init: linState{1, 1},
		Step: func(state, input, output any) []any {
			s := state.(linState)
			switch in := input.(type) {
			case linPublish:
				return []any{linState{s.store + 1, s.applied}}
			case linRefresh:
				var next []any
				for revision := max(in.from, s.applied); revision <= s.store; revision++ {
					next = append(next, linState{s.store, revision})
				}
				return next
			case linEncrypt:
				generation := output.(uint32)
				if (linWritable(s.applied) && generation == uint32(s.applied)) || (!linWritable(s.applied) && generation == 0) {
					return []any{s}
				}
			}
			return nil
		},
	}
	overlaps := 0
	for round := range 300 {
		store := &linStore{revision: 1}
		clock := newClock()
		e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
			Store: store, Keys: mbtKeys{}, KeyNames: []string{"pii"},
			Consume:       func(context.Context, reseal.UsageRequest) error { return nil },
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		}, clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		var r lincheck.Recorder
		var wg sync.WaitGroup
		run := func(calls int, call func() (any, any)) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range calls {
					r.Do(call)
				}
			}()
		}
		failed := make(chan error, 64)
		// The administrator: seven Revisions, among them two revocations.
		run(7, func() (any, any) {
			time.Sleep(time.Duration(round%5) * 20 * time.Microsecond)
			store.publish()
			return linPublish{}, nil
		})
		for range 2 {
			run(8, func() (any, any) {
				from := store.current()
				if err := e.Refresh(ctx); err != nil {
					failed <- err
				}
				return linRefresh{from}, nil
			})
		}
		for range 4 {
			run(8, func() (any, any) {
				ct, err := e.Encrypt(ctx, email, []byte("value"))
				if err != nil {
					return linEncrypt{}, uint32(0)
				}
				return linEncrypt{}, generationOf(ct)
			})
		}
		wg.Wait()
		close(failed)
		for err := range failed {
			t.Fatalf("round %d: Refresh: %v", round, err)
		}
		history := r.History()
		overlaps += lincheck.Overlaps(history)
		if ok, err := lincheck.Check(model, history); !ok || err != nil {
			t.Fatalf("round %d: not linearizable (%v): %+v", round, err, history)
		}
		_ = e.Close()
	}
	if overlaps == 0 {
		t.Fatal("no two calls ran at the same time")
	}
}
