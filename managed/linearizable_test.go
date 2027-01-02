package managed_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/lincheck"
	"github.com/moznion/go-reseal/internal/unboundtest"
	"github.com/moznion/go-reseal/managed"
)

// The tests of this file run calls at the same time, record when each
// started and returned and what it returned, and check that the history is
// linearizable: that the calls can be put into one order, each at some
// instant of its duration, in which a sequential description of the
// component gives every call its result. A result that only a state in
// between two instants explains, such as a generation older than one a
// finished call already used, fails the test.

// linStore is a store whose Revision r has the generations 1 to r; the
// current one is r, and every fourth Revision allows no encryption.
type linStore struct {
	mu       sync.Mutex
	revision uint64
	// stale makes Load answer with any Revision the store has had, as a
	// replica that is behind does.
	stale bool
}

// linPause lets other goroutines run for a while, so that calls change
// the state in the middle of another call and not only between calls.
func linPause() {
	for range rand.IntN(4) {
		runtime.Gosched()
	}
	if rand.IntN(4) == 0 {
		time.Sleep(time.Duration(rand.IntN(60)) * time.Microsecond)
	}
}

// linResolved is where linKeys notes the instant it returned the key of an
// Encrypt.
type linResolved struct{}

// linKeys is a KeyProvider that pauses.
type linKeys struct{ r *lincheck.Recorder }

func (k linKeys) Resolve(ctx context.Context, keyID string) ([32]byte, error) {
	linPause()
	key, err := mbtKeys{}.Resolve(ctx, keyID)
	ctx.Value(linResolved{}).(*atomic.Int64).Store(k.r.Now())
	return key, err
}

func linWritable(revision uint64) bool { return revision%4 != 0 }

func (s *linStore) Load(context.Context, []string) ([]managed.KeySetState, error) {
	s.mu.Lock()
	revision := s.revision
	if s.stale {
		revision = 1 + rand.Uint64N(revision)
	}
	s.mu.Unlock()
	// The answer is on its way while the store moves on.
	linPause()
	rows := make([]reseal.KeyMetadata, 0, revision)
	for v := uint64(1); v <= revision; v++ {
		row := reseal.KeyMetadata{KeyName: "pii", KeyID: fmt.Sprintf("k%d", v), Version: uint32(v), Status: reseal.KeyDecryptOnly}
		if v == revision && linWritable(revision) {
			row.Status, row.ExpiresAt = reseal.KeyCurrent, farFuture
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

// settle moves the store to a new Revision that allows encryption and
// makes it answer with its current Revision from then on.
func (s *linStore) settle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stale = false
	for s.revision++; !linWritable(s.revision); s.revision++ {
	}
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
//     is applied, also when the store answers with an older one;
//   - an Encrypt seals with the current generation of the applied
//     Revision or with nothing, and with nothing when that Revision allows
//     no encryption.
//
// An Encrypt counts from the instant its last Resolve returned, not from
// its start: the value is sealed under the state that holds then or later.
// The store and the KeyProvider both pause, so that the key set is switched
// while a Refresh has its answer and while an Encrypt waits for its key.
//
// So no value is sealed with a generation older than one that a Refresh
// had applied when the key of the value was given out, and none after such
// a Refresh had applied a revocation.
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
				// A refusal seals nothing and is allowed in every state:
				// an Encrypt whose state was replaced again and again
				// while it waited gives up.
				if generation == 0 || (linWritable(s.applied) && generation == uint32(s.applied)) {
					return []any{s}
				}
			}
			return nil
		},
	}
	overlaps := 0
	var sealedValues, refused atomic.Int64
	for round := range 300 {
		// Every second round the store answers like a replica that is
		// behind: a Refresh then promises no Revision, only none below
		// the applied one.
		store := &linStore{revision: 1, stale: round%2 == 1}
		clock := newClock()
		var r lincheck.Recorder
		e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
			NoMinRevisions: true,
			Store:          store, Keys: linKeys{&r}, KeyNames: []string{"pii"},
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		}, clock.Now)
		if err != nil {
			t.Fatal(err)
		}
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
				if store.stale {
					from = 0
				}
				// An answer below the applied Revision confirms nothing,
				// and Refresh says so with ErrStoreUnavailable. It has
				// no other error, and none when the store is not behind.
				if err := e.Refresh(ctx); err != nil && (!store.stale || !errors.Is(err, managed.ErrStoreUnavailable)) {
					failed <- err
				}
				return linRefresh{from}, nil
			})
		}
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 8 {
					var resolved atomic.Int64
					resolved.Store(r.Now())
					generation := uint32(0)
					ct, err := unboundtest.Encrypt(context.WithValue(ctx, linResolved{}, &resolved), e, email, []byte("value"))
					if err == nil {
						generation = generationOf(ct)
						sealedValues.Add(1)
					} else if refused.Add(1); !errors.Is(err, reseal.ErrKeyUnavailable) {
						failed <- err
					}
					r.Add(lincheck.Op{Call: resolved.Load(), Return: r.Now(), Input: linEncrypt{}, Output: generation})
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
		if ok, err := lincheck.Check(model, history); !ok || err != nil {
			t.Fatalf("round %d: not linearizable (%v): %+v", round, err, history)
		}
		// The model allows every refusal, so an Engine that refuses
		// every write from some point on would pass it. Once the store
		// stands still on a Revision that allows encryption and answers
		// with it, a Refresh confirms it and an Encrypt seals with its
		// generation.
		store.settle()
		if err := e.Refresh(ctx); err != nil {
			t.Fatalf("round %d: Refresh once the store stands still: %v", round, err)
		}
		var resolved atomic.Int64
		ct, err := unboundtest.Encrypt(context.WithValue(ctx, linResolved{}, &resolved), e, email, []byte("value"))
		if err != nil {
			t.Fatalf("round %d: Encrypt once the store stands still: %v", round, err)
		}
		if got, want := generationOf(ct), uint32(store.current()); got != want {
			t.Fatalf("round %d: sealed with the generation %d once the store stands still at %d", round, got, want)
		}
		_ = e.Close()
	}
	if overlaps == 0 {
		t.Fatal("no two calls ran at the same time")
	}
	if sealedValues.Load() == 0 || refused.Load() == 0 {
		t.Fatalf("%d values sealed, %d refused: one of the two was not tried", sealedValues.Load(), refused.Load())
	}
}
