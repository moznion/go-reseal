package managed_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// The fuzz targets of this file read their input as a list of steps, two
// bytes each: what happens, and a detail of it. They drive an Engine or a
// UsageBudget through states that no hand-written test lines up, and check
// after every step what must hold in all of them. Like the models of spec/,
// they check that nothing wrong happens, not that something happens.

const fuzzSteps = 200

// Test-only keys. Never use them outside tests.
var fuzzKeys = keys{"k1": {1}, "k2": {2}, "k3": {3}, "k4": {4}}

// fuzzSets are the key sets of FuzzEngineStates. They share the real keys:
// generation v of a key set uses the real key at index v-1.
var fuzzSets = []struct {
	name  string
	scope reseal.Scope
	keys  [3]string
}{
	{"pii", reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, [3]string{"k1", "k2", "k3"}},
	{"audit", reseal.Scope{ID: "audit.note.v1", KeyName: "audit"}, [3]string{"k2", "k3", "k1"}},
}

// fuzzStore is a store that keeps every Revision it published, and answers
// with the newest one, an older one, or none.
type fuzzStore struct {
	clock   *fakeClock
	history map[string][]managed.KeySetState // by key set; index i holds Revision i+1
	fail    bool
	stale   map[string]int  // how many Revisions behind the answer is
	omit    map[string]bool // the key set is left out of the answer
	lie     string          // the key set whose next answer contradicts its Revision
	slow    time.Duration   // how long a Load takes

	started  time.Time         // when the last Load began
	answered map[string]uint64 // the Revisions of the last answer
}

func (s *fuzzStore) Load(_ context.Context, keyNames []string) ([]managed.KeySetState, error) {
	s.started, s.answered = s.clock.Now(), map[string]uint64{}
	s.clock.Advance(s.slow)
	if s.fail {
		return nil, errors.New("fuzz: store down")
	}
	var out []managed.KeySetState
	for _, name := range keyNames {
		h := s.history[name]
		if s.omit[name] {
			continue
		}
		st := h[len(h)-1-s.stale[name]%len(h)]
		st.Versions = append([]reseal.KeyMetadata(nil), st.Versions...)
		if s.lie == name {
			st.Versions[0].KeyID = "k4"
			s.lie = ""
		}
		s.answered[name] = st.Revision
		out = append(out, st)
	}
	return out, nil
}

func (s *fuzzStore) latest(name string) managed.KeySetState {
	h := s.history[name]
	return h[len(h)-1]
}

// publish adds a Revision of the key set: it may add a generation, choose
// the current one or none, set the deadline near, and change which of the
// other generations can be read.
func (s *fuzzStore) publish(set int, detail byte, start time.Time) {
	name, realKeys := fuzzSets[set].name, fuzzSets[set].keys
	prev := s.latest(name)
	n := len(prev.Versions)
	if detail&1 != 0 && n < len(realKeys) {
		n++
	}
	current := uint32(detail>>1) % uint32(n+1)
	rows := make([]reseal.KeyMetadata, 0, n)
	for v := uint32(1); v <= uint32(n); v++ {
		m := reseal.KeyMetadata{KeyName: name, KeyID: realKeys[v-1], Version: v}
		if v == current {
			m.CanDecrypt, m.CanEncrypt, m.MaxEncryptions, m.ExpiresAt = true, true, 1000, farFuture
			if detail&0x80 != 0 {
				m.ExpiresAt = start.Add(5 * time.Minute)
			}
		} else {
			m.CanDecrypt = detail>>(3+v)&1 != 0
		}
		rows = append(rows, m)
	}
	s.history[name] = append(s.history[name], managed.KeySetState{KeyName: name, Revision: prev.Revision + 1, Versions: rows})
}

func rowOf(st managed.KeySetState, version uint32) (reseal.KeyMetadata, bool) {
	for _, m := range st.Versions {
		if m.Version == version {
			return m, true
		}
	}
	return reseal.KeyMetadata{}, false
}

func currentOf(st managed.KeySetState) (reseal.KeyMetadata, bool) {
	for _, m := range st.Versions {
		if m.CanEncrypt {
			return m, true
		}
	}
	return reseal.KeyMetadata{}, false
}

// FuzzEngineStates drives one Engine with two key sets that share their
// real keys through Revisions, refreshes with stale, partial, failing, slow
// and contradicting answers, time, restarts and used-up slots.
//
// It checks that every value the Engine seals is sealed with the current
// generation of the applied Revision, before the lease of that Revision
// ended, counted from the start of the Load that confirmed it, before the
// encryption deadline, with a slot of the real key, and not while the
// store contradicts the applied Revision; that such a conflict ends only
// with a higher Revision, and none begins while the store is consistent;
// that the applied Revision never goes back;
// that a lease never reaches beyond the Load that confirmed it; and that a
// value is opened only with a generation the applied Revision allows to
// read, only under its own scope, and to the plaintext that was sealed.
func FuzzEngineStates(f *testing.F) {
	f.Add([]byte{3, 0, 0, 3, 1, 0, 3, 0, 4, 0})                         // seal, rotate, refresh, seal, open
	f.Add([]byte{0, 0, 1, 0, 2, 13, 3, 0, 1, 0, 3, 0})                  // the lease ends
	f.Add([]byte{0, 3, 0, 5, 6, 1, 1, 0, 3, 0, 9, 0, 3, 0})             // a stale answer, a restart
	f.Add([]byte{3, 0, 10, 0, 3, 0, 1, 0, 3, 0})                        // the store contradicts itself
	f.Add([]byte{0, 0x83, 1, 0, 2, 9, 1, 0, 2, 9, 1, 0, 2, 9, 1, 0, 3}) // the deadline passes
	f.Add([]byte{3, 1, 8, 1, 3, 1, 7, 1, 1, 0, 3, 0, 5, 0, 1, 0, 3, 0}) // no slots, a partial answer, a failing store
	f.Add([]byte{11, 6, 1, 0, 2, 6, 3, 0, 2, 1, 3, 0})                  // a slow answer uses up half of the lease
	f.Fuzz(func(t *testing.T, steps []byte) {
		clock := newClock()
		start := clock.Now()
		store := &fuzzStore{clock: clock, history: map[string][]managed.KeySetState{}, stale: map[string]int{}, omit: map[string]bool{}}
		var names []string
		for _, set := range fuzzSets {
			names = append(names, set.name)
			store.history[set.name] = []managed.KeySetState{state(set.name, 1, row(set.name, set.keys[0], 1, true))}
		}
		slots := newCounter(map[string]int{"k1": 1000, "k2": 1000, "k3": 1000, "k4": 1000})

		var e *managed.Engine
		confirmed := map[string]time.Time{} // when the Load that confirmed the applied Revision began
		conflict := map[string]bool{}
		conflictAt := map[string]uint64{}
		lied := map[string]bool{}
		applied := map[string]uint64{}
		defer func() {
			if e != nil {
				_ = e.Close()
			}
		}()
		// note records what the last Load confirmed.
		note := func() {
			for _, name := range names {
				st, _ := e.Status(name)
				if st.Revision < applied[name] {
					t.Fatalf("%s: Revision %d after %d", name, st.Revision, applied[name])
				}
				applied[name] = st.Revision
				if r := store.answered[name]; r != 0 && r == st.Revision && !st.Conflict {
					confirmed[name] = store.started
				}
				// A conflict ends only with a higher Revision.
				switch {
				case st.Conflict && !lied[name]:
					t.Fatalf("%s: a conflict at Revision %d, and the store never contradicted itself", name, st.Revision)
				case st.Conflict:
					conflict[name], conflictAt[name] = true, st.Revision
				case conflict[name] && st.Revision <= conflictAt[name]:
					t.Fatalf("%s: the conflict is gone at Revision %d", name, st.Revision)
				default:
					conflict[name] = false
				}
				if st.LeaseUntil.After(confirmed[name].Add(lease)) {
					t.Fatalf("%s: lease until %v, confirmed at %v", name, st.LeaseUntil, confirmed[name])
				}
			}
		}
		boot := func() {
			if e != nil {
				_ = e.Close()
			}
			store.answered = nil
			var err error
			e, err = managed.NewEngineWithClock(ctx, managed.EngineConfig{
				NoMinRevisions: true, Unbound: reseal.AllowUnbound,
				Store: store, Keys: fuzzKeys, Consume: slots.Consume, KeyNames: names,
				LeaseDuration: lease, LoadTimeout: loadTimeout,
			}, clock.Now)
			if err != nil {
				e = nil
				return
			}
			clear(confirmed)
			clear(conflict)
			clear(lied)
			clear(applied)
			note()
		}
		boot()

		type sealed struct {
			set       int
			plaintext []byte
			ct        []byte
		}
		var values []sealed

		for i := 0; i+1 < len(steps) && i < 2*fuzzSteps; i += 2 {
			op, detail := steps[i]%12, steps[i+1]
			set := int(detail) % len(fuzzSets)
			name := fuzzSets[set].name
			if e == nil && op != 0 && op != 2 && op != 5 && op != 6 && op != 7 && op != 11 {
				boot()
				continue
			}
			switch op {
			case 0: // the administrator publishes a Revision
				if len(store.history[fuzzSets[int(detail>>6)%len(fuzzSets)].name]) < 12 {
					store.publish(int(detail>>6)%len(fuzzSets), detail, start)
				}
			case 1: // a refresh
				store.answered = nil
				_ = e.Refresh(ctx)
				note()
			case 2: // time passes
				clock.Advance(time.Duration(detail) * 10 * time.Second)
			case 3: // a seal
				before, _ := e.Status(name)
				plaintext := fmt.Appendf(nil, "value %d", i)
				ct, err := e.Encrypt(ctx, fuzzSets[set].scope, plaintext)
				if err != nil {
					continue
				}
				now := clock.Now()
				st := store.history[name][before.Revision-1]
				cur, ok := currentOf(st)
				switch {
				case !ok:
					t.Fatalf("%s: sealed under Revision %d, which is read-only", name, before.Revision)
				case generationOf(ct) != cur.Version:
					t.Fatalf("%s: sealed with generation %d, the current one of Revision %d is %d", name, generationOf(ct), before.Revision, cur.Version)
				case conflict[name]:
					t.Fatalf("%s: sealed while the store contradicts Revision %d", name, before.Revision)
				case !now.Before(confirmed[name].Add(lease)):
					t.Fatalf("%s: sealed at %v, Revision %d was confirmed at %v", name, now, before.Revision, confirmed[name])
				case !now.Before(cur.ExpiresAt):
					t.Fatalf("%s: sealed at %v, after the deadline %v", name, now, cur.ExpiresAt)
				}
				values = append(values, sealed{set, plaintext, ct})
				with := 0 // values sealed with the same real key, in either key set
				for _, v := range values {
					if m, _ := rowOf(store.latest(fuzzSets[v.set].name), generationOf(v.ct)); m.KeyID == cur.KeyID {
						with++
					}
				}
				if used := slots.Used(cur.KeyID); with > used {
					t.Fatalf("%d values sealed with %s, %d slots taken", with, cur.KeyID, used)
				}
				if pt, err := e.Decrypt(ctx, fuzzSets[set].scope, ct); err != nil || !bytes.Equal(pt, plaintext) {
					t.Fatalf("%s: a value does not open right after its seal: %v", name, err)
				}
			case 4: // a value is opened
				if len(values) == 0 {
					continue
				}
				v := values[int(detail)%len(values)]
				own := fuzzSets[v.set]
				st, _ := e.Status(own.name)
				pt, err := e.Decrypt(ctx, own.scope, v.ct)
				if err == nil {
					m, ok := rowOf(store.history[own.name][st.Revision-1], generationOf(v.ct))
					switch {
					case !ok || !m.CanDecrypt:
						t.Fatalf("%s: opened with generation %d, which Revision %d does not allow to read", own.name, generationOf(v.ct), st.Revision)
					case !bytes.Equal(pt, v.plaintext):
						t.Fatalf("%s: opened to another plaintext", own.name)
					}
				}
				other := fuzzSets[(v.set+1)%len(fuzzSets)]
				if _, err := e.Decrypt(ctx, other.scope, v.ct); err == nil {
					t.Fatalf("a value of %s opened under the scope of %s", own.name, other.name)
				}
			case 5: // the store fails, or works again
				store.fail = detail&1 != 0
			case 6: // the store answers with an older Revision
				store.stale[name] = int(detail >> 1)
			case 7: // the store leaves a key set out
				store.omit[name] = detail&2 != 0
			case 8: // the slots of a real key are used up
				key := fmt.Sprintf("k%d", int(detail)%3+1)
				slots.mu.Lock()
				slots.left[key] = 0
				slots.mu.Unlock()
			case 9: // the process starts again
				boot()
			case 11: // the store takes its time to answer
				store.slow = time.Duration(detail%16) * 10 * time.Second
			case 10: // the store contradicts the Revision the Engine applied
				st, _ := e.Status(name)
				if st.Revision != store.latest(name).Revision || store.fail || store.omit[name] || st.Conflict {
					continue
				}
				store.stale[name], store.lie, lied[name] = 0, name, true
				store.answered = nil
				_ = e.Refresh(ctx)
				if st, _ := e.Status(name); !st.Conflict {
					t.Fatalf("%s: no conflict after a contradicting answer", name)
				}
				note()
			}
		}
	})
}

// FuzzBudgetStates drives a UsageBudget and its allocator through requests
// that fail, answers that are lost, time and restarts.
//
// It checks that, over all lives of the process, no more slots of a real
// key are handed out than the allocator recorded, that the record never
// exceeds the limit, that one life hands out no more than was recorded
// during it, and that a working allocator with slots left is asked again
// once the wait after a failure is over.
func FuzzBudgetStates(f *testing.F) {
	f.Add([]byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})                // one block after another
	f.Add([]byte{1, 2, 1, 0, 0, 0, 0, 5, 0, 0, 0})                // a failure and the wait after it
	f.Add([]byte{2, 3, 1, 0, 0, 0, 6, 0, 0, 0})                   // a lost answer
	f.Add([]byte{4, 0, 0, 4, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0}) // restarts
	f.Add([]byte{0x87, 0, 0, 0, 0, 7, 0, 0, 0, 0, 1, 1, 1, 1, 1}) // prefetching, both real keys
	f.Fuzz(func(t *testing.T, steps []byte) {
		if len(steps) == 0 {
			return
		}
		limits := map[string]uint64{"a": 7, "b": 20}
		a := newAllocator(map[string]uint64{"a": 7, "b": 20})
		clock := newClock()
		cfg := managed.UsageBudgetConfig{Allocator: a, BlockSize: uint64(steps[0]&7) + 1, AllocateTimeout: time.Minute}
		if steps[0]&0x80 != 0 {
			cfg.PrefetchThreshold = 0.5
		}
		var b *managed.UsageBudget
		total := map[string]uint64{}
		life := map[string]uint64{}
		atBoot := map[string]uint64{}
		boot := func() {
			if b != nil {
				if err := b.Close(); err != nil {
					t.Fatal(err)
				}
				if err := b.Consume(ctx, a.Req("a")); !errors.Is(err, managed.ErrClosed) {
					t.Fatalf("after Close: %v", err)
				}
			}
			var err error
			if b, err = managed.NewUsageBudgetWithClock(cfg, clock.Now); err != nil {
				t.Fatal(err)
			}
			for key := range limits {
				life[key], atBoot[key] = 0, a.Allocated(key)
			}
		}
		boot()
		defer func() { _ = b.Close() }()
		consume := func(key string) error {
			err := b.Consume(ctx, a.Req(key))
			b.WaitIdle(key)
			if err == nil {
				total[key]++
				life[key]++
			}
			return err
		}
		for i, step := range steps[1:] {
			if i >= fuzzSteps {
				break
			}
			key := "a"
			if step&0x10 != 0 {
				key = "b"
			}
			switch step % 8 {
			case 0, 1: // a slot is taken
				_ = consume(key)
			case 2: // the allocator fails, or works again
				a.set(func(a *fakeAllocator) {
					if a.fail == nil {
						a.fail = errors.New("fuzz: allocator down")
					} else {
						a.fail = nil
					}
				})
			case 3: // answers of the allocator are lost, or arrive again
				a.set(func(a *fakeAllocator) { a.lose = !a.lose })
			case 4: // the process starts again
				boot()
			case 5: // time passes
				clock.Advance(time.Duration(step>>5) * time.Second)
			case 6: // the allocator works and the wait is over
				a.set(func(a *fakeAllocator) { a.fail, a.lose = nil, false })
				clock.Advance(managed.BackoffLimit + time.Second)
				left := a.Allocated(key) < limits[key]
				if err := consume(key); err != nil && left {
					t.Fatalf("%s: a working allocator with slots left: %v", key, err)
				}
			case 7: // the next block is requested ahead
				_ = b.Prefetch(a.Req(key))
				b.WaitIdle(key)
			}
			for key, limit := range limits {
				recorded := a.Allocated(key)
				switch {
				case recorded > limit:
					t.Fatalf("%s: %d recorded, the limit is %d", key, recorded, limit)
				case total[key] > recorded:
					t.Fatalf("%s: %d slots handed out, %d recorded", key, total[key], recorded)
				case life[key] > recorded-atBoot[key]:
					t.Fatalf("%s: %d slots handed out in this life, %d recorded during it", key, life[key], recorded-atBoot[key])
				}
			}
		}
	})
}
