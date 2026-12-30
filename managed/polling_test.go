package managed_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// fakeTimer stands in for the wait between two background refreshes. Each
// wait reports its duration and blocks until the test lets it go.
type fakeTimer struct {
	asked chan time.Duration
	fire  chan struct{}
}

func newTimer() *fakeTimer {
	return &fakeTimer{asked: make(chan time.Duration), fire: make(chan struct{})}
}

func (f *fakeTimer) wait(ctx context.Context, d time.Duration) bool {
	select {
	case f.asked <- d:
	case <-ctx.Done():
		return false
	}
	select {
	case <-f.fire:
		return true
	case <-ctx.Done():
		return false
	}
}

// next returns the duration of the wait the poller has entered.
func (f *fakeTimer) next(t testing.TB) time.Duration {
	t.Helper()
	select {
	case d := <-f.asked:
		return d
	case <-time.After(10 * time.Second):
		t.Fatal("the poller did not start to wait")
		return 0
	}
}

// tick ends the current wait, lets the poller refresh, and returns the
// duration of its next wait. When that is known, the refresh has ended.
func (f *fakeTimer) tick(t testing.TB) time.Duration {
	t.Helper()
	f.fire <- struct{}{}
	return f.next(t)
}

const poll = 30 * time.Second

func newPollingEngine(t testing.TB, store *fakeStore) (fixture, *fakeTimer) {
	t.Helper()
	clock := newClock()
	timer := newTimer()
	slots := newCounter(map[string]int{"k1": 1000, "k2": 1000})
	e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: slots.Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll,
	}, clock.Now, timer.wait)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return fixture{e: e, store: store, clock: clock, slots: slots}, timer
}

func TestPollIntervalValidation(t *testing.T) {
	for name, interval := range map[string]time.Duration{"negative": -1, "equal to the lease": lease, "above the lease": lease + 1} {
		e, err := managed.NewEngine(ctx, managed.EngineConfig{
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: newStore(piiV1()), Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
			LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: interval,
		})
		if !errors.Is(err, managed.ErrInvalidConfig) || e != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every wait after a successful refresh is between 90% and 100% of the poll
// interval, and the waits differ.
func TestPollingJitter(t *testing.T) {
	f, timer := newPollingEngine(t, newStore(piiV1()))
	seen := map[time.Duration]bool{}
	d := timer.next(t)
	for range 200 {
		if d < poll*9/10 || d > poll {
			t.Fatalf("wait of %v, want %v to %v", d, poll*9/10, poll)
		}
		seen[d] = true
		d = timer.tick(t)
	}
	if len(seen) < 100 {
		t.Fatalf("%d different waits in 200", len(seen))
	}
	if f.store.Calls() != 201 {
		t.Fatalf("%d store calls, want the initial one and 200 polls", f.store.Calls())
	}
}

// A switch reaches the Engine with the next poll: no Refresh by the caller,
// no encryption and no usage refill is needed. Each poll extends the lease.
func TestPollingAppliesASwitch(t *testing.T) {
	f, timer := newPollingEngine(t, newStore(piiV1()))
	timer.next(t)
	f.store.put(piiV2(2))
	if got, _ := f.e.Status("pii"); got.Revision != 1 {
		t.Fatalf("%+v before the poll", got)
	}
	f.clock.Advance(poll)
	timer.tick(t)
	got, _ := f.e.Status("pii")
	if got.Revision != 2 || got.CurrentVersion != 2 || !got.LeaseUntil.Equal(f.clock.Now().Add(lease)) {
		t.Fatalf("%+v after the poll", got)
	}
	if f.slots.Used("k1")+f.slots.Used("k2") != 0 {
		t.Fatal("polling consumed a slot")
	}
	if generationOf(mustEncrypt(t, f.e, email, "v")) != 2 {
		t.Fatal("did not switch")
	}
	// Polling keeps the Engine alive well beyond one lease.
	for range 10 {
		f.clock.Advance(poll)
		timer.tick(t)
	}
	mustEncrypt(t, f.e, email, "v")
}

// After a failed refresh the poller tries again sooner: a back-off that
// grows and never exceeds the poll interval. Failures extend no lease, and
// the first success returns to the normal rhythm.
func TestPollingRetriesAfterFailure(t *testing.T) {
	f, timer := newPollingEngine(t, newStore(piiV1()))
	timer.next(t)
	before, _ := f.e.Status("pii")
	f.store.set(func(s *fakeStore) { s.fail = errors.New("down") })
	want := 100 * time.Millisecond
	for i := range 14 {
		d := timer.tick(t)
		limit := min(want, poll)
		if d < limit/2 || d > limit {
			t.Fatalf("retry %d waits %v, want %v to %v", i+1, d, limit/2, limit)
		}
		if want < time.Hour {
			want *= 2
		}
	}
	if after, _ := f.e.Status("pii"); after != before {
		t.Fatalf("a failed poll changed the state: %+v", after)
	}
	// The store is unreachable for longer than the lease: the Engine stops.
	f.clock.Advance(lease)
	_, err := f.e.Encrypt(ctx, email, nil)
	wantIs(t, err, managed.ErrLeaseExpired)

	f.store.set(func(s *fakeStore) { s.fail = nil })
	if d := timer.tick(t); d < poll*9/10 || d > poll {
		t.Fatalf("wait of %v after the recovery", d)
	}
	mustEncrypt(t, f.e, email, "v")
	// A new failure starts the back-off from the beginning.
	f.store.set(func(s *fakeStore) { s.fail = errors.New("down") })
	if d := timer.tick(t); d < 50*time.Millisecond || d > 100*time.Millisecond {
		t.Fatalf("first retry waits %v", d)
	}
}

// Without a poll interval nothing runs in the background.
func TestNoPollingByDefault(t *testing.T) {
	timer := newTimer()
	store := newStore(piiV1())
	e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, time.Now, timer.wait)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-timer.asked:
		t.Fatalf("a poller waits for %v", d)
	case <-time.After(20 * time.Millisecond):
	}
	if err := e.Close(); err != nil || store.Calls() != 1 {
		t.Fatalf("%v, %d calls", err, store.Calls())
	}
}

// Close stops the poller and every operation.
func TestCloseStopsEverything(t *testing.T) {
	f, timer := newPollingEngine(t, newStore(piiV1()))
	timer.next(t)
	c, err := f.e.For(email)
	if err != nil {
		t.Fatal(err)
	}
	ct := mustEncrypt(t, f.e, email, "v")
	calls := f.store.Calls()

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f.e.Close(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if err := f.e.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-timer.asked:
		t.Fatalf("the poller waits for %v after Close", d)
	case <-time.After(20 * time.Millisecond):
	}

	used := f.slots.Used("k1")
	_, err = f.e.Encrypt(ctx, email, nil)
	wantIs(t, err, managed.ErrClosed)
	_, err = f.e.Decrypt(ctx, email, ct)
	wantIs(t, err, managed.ErrClosed)
	_, err = f.e.Reencrypt(ctx, email, ct)
	wantIs(t, err, managed.ErrClosed)
	_, err = f.e.NeedsRotation(ctx, email, ct)
	wantIs(t, err, managed.ErrClosed)
	_, err = c.Encrypt(ctx, nil)
	wantIs(t, err, managed.ErrClosed)
	_, err = f.e.For(email)
	wantIs(t, err, managed.ErrClosed)
	wantIs(t, f.e.Refresh(ctx), managed.ErrClosed)
	if f.store.Calls() != calls || f.slots.Used("k1") != used {
		t.Fatal("a closed Engine reached the store or consumed a slot")
	}
}

// Close ends a Load in flight and returns only when it has ended, so the
// caller can close the store afterwards.
func TestCloseWaitsForALoadInFlight(t *testing.T) {
	for name, viaPoller := range map[string]bool{"poller": true, "caller": false} {
		f, timer := newPollingEngine(t, newStore(piiV1()))
		timer.next(t)
		entered := make(chan struct{})
		released := make(chan struct{})
		f.store.set(func(s *fakeStore) {
			s.late = true // returns only once its context ended
			s.during = func() { close(entered) }
		})
		refreshed := make(chan error, 1)
		if viaPoller {
			timer.fire <- struct{}{}
		} else {
			go func() { refreshed <- f.e.Refresh(ctx) }()
		}
		<-entered
		go func() {
			_ = f.e.Close()
			close(released)
		}()
		// Well before the load timeout of 5 seconds would end it.
		select {
		case <-released:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: Close did not end the Load", name)
		}
		if !viaPoller {
			wantIs(t, <-refreshed, managed.ErrClosed)
		}
		if got, _ := f.e.Status("pii"); got.Revision != 1 {
			t.Fatalf("%s: %+v", name, got)
		}
	}
}

// A call that waits for its slot while the Engine is closed does not seal.
func TestCloseWhileWaitingForASlot(t *testing.T) {
	f, timer := newPollingEngine(t, newStore(piiV1()))
	timer.next(t)
	var once sync.Once
	f.slots.mu.Lock()
	f.slots.before = func(reseal.UsageRequest) { once.Do(func() { _ = f.e.Close() }) }
	f.slots.mu.Unlock()
	ct, err := f.e.Encrypt(ctx, email, []byte("v"))
	if !errors.Is(err, managed.ErrClosed) || ct != nil {
		t.Fatalf("%x, %v", ct, err)
	}
}

// With the real timer: the poller calls the store on its own and stops on
// Close.
func TestPollingWithTheRealTimer(t *testing.T) {
	store := newStore(piiV1())
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: newCounter(map[string]int{"k2": 10}).Consume, KeyNames: []string{"pii"},
		LeaseDuration: time.Hour, LoadTimeout: time.Minute, PollInterval: 2 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	store.put(piiV2(2))
	deadline := time.Now().Add(10 * time.Second)
	for {
		if got, _ := e.Status("pii"); got.Revision == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the switch was not applied by polling")
		}
		time.Sleep(time.Millisecond)
	}
	if generationOf(mustEncrypt(t, e, email, "v")) != 2 {
		t.Fatal("did not switch")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	calls := store.Calls()
	time.Sleep(20 * time.Millisecond)
	if store.Calls() != calls {
		t.Fatal("the poller ran after Close")
	}
}

// Close while a call waits for its key: the call fails with ErrClosed,
// returns nothing and takes no slot, whether the key provider then answers
// or fails.
func TestCloseWhileResolvingTheKey(t *testing.T) {
	for name, fail := range map[string]error{"the provider answers": nil, "the provider fails": errors.New("test: down")} {
		store := newStore(piiV1())
		slots := newCounter(map[string]int{"k1": 10})
		provider := &blockingKeys{keys: engineKeys}
		e, err := managed.NewEngine(ctx, managed.EngineConfig{
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: store, Keys: provider, Consume: slots.Consume, KeyNames: []string{"pii"},
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		})
		if err != nil {
			t.Fatal(err)
		}
		ct := mustEncrypt(t, e, email, "secret")
		used := slots.Used("k1")
		closeDuring := func() {
			provider.during = func(string) {
				provider.fail = fail
				_ = e.Close()
			}
		}

		closeDuring()
		pt, err := e.Decrypt(ctx, email, ct)
		if !errors.Is(err, managed.ErrClosed) || pt != nil {
			t.Fatalf("%s: decrypt: %q, %v", name, pt, err)
		}

		// A new Engine for each operation: Close is final.
		for op, call := range map[string]func(e *managed.Engine) (any, error){
			"encrypt":   func(e *managed.Engine) (any, error) { return e.Encrypt(ctx, email, []byte("v")) },
			"reencrypt": func(e *managed.Engine) (any, error) { return e.Reencrypt(ctx, email, ct) },
			"rotation":  func(e *managed.Engine) (any, error) { return e.NeedsRotation(ctx, email, ct) },
		} {
			provider.during, provider.fail = nil, nil
			e, err = managed.NewEngine(ctx, managed.EngineConfig{
				NoMinRevisions: true, Unbound: reseal.AllowUnbound,
				Store: store, Keys: provider, Consume: slots.Consume, KeyNames: []string{"pii"},
				LeaseDuration: lease, LoadTimeout: loadTimeout,
			})
			if err != nil {
				t.Fatal(err)
			}
			closeDuring()
			out, err := call(e)
			if op == "rotation" {
				// NeedsRotation resolves no key and was not interrupted.
				if err != nil {
					t.Fatalf("%s: %s: %v", name, op, err)
				}
				continue
			}
			if b, _ := out.([]byte); !errors.Is(err, managed.ErrClosed) || b != nil {
				t.Fatalf("%s: %s: %x, %v", name, op, b, err)
			}
		}
		if slots.Used("k1") != used {
			t.Fatalf("%s: %d slots taken by calls that were closed while they resolved the key", name, slots.Used("k1")-used)
		}
	}
}

// Close while Consume refuses: ErrClosed, not the refusal.
func TestCloseWhileConsumeFails(t *testing.T) {
	f, timer := newPollingEngine(t, newStore(piiV1()))
	timer.next(t)
	f.slots.mu.Lock()
	f.slots.left["k1"] = 0
	f.slots.before = func(reseal.UsageRequest) { _ = f.e.Close() }
	f.slots.mu.Unlock()
	_, err := f.e.Encrypt(ctx, email, nil)
	wantIs(t, err, managed.ErrClosed)
}

// The poller follows the lease that ends first, not only its interval: with
// a lease the store shortened to 10 seconds it refreshes LoadTimeout before
// the end, so encryption never meets an expired lease while the store
// answers.
func TestPollingFollowsAShortLease(t *testing.T) {
	short := func(revision uint64, d time.Duration) managed.KeySetState {
		st := piiV1()
		st.Revision, st.Lease = revision, d
		return st
	}
	inRange := func(d, limit time.Duration) bool { return d >= limit*9/10 && d <= limit }

	t.Run("from the start", func(t *testing.T) {
		f, timer := newPollingEngine(t, newStore(short(1, 10*time.Second)))
		d := timer.next(t)
		for i := range 20 {
			if !inRange(d, 10*time.Second-loadTimeout) {
				t.Fatalf("cycle %d: wait of %v for a lease of 10s and a load timeout of %v", i, d, loadTimeout)
			}
			f.clock.Advance(d)
			mustEncrypt(t, f.e, email, "v")
			d = timer.tick(t)
			mustEncrypt(t, f.e, email, "v")
		}
	})
	t.Run("shortened by a later refresh", func(t *testing.T) {
		f, timer := newPollingEngine(t, newStore(piiV1()))
		d := timer.next(t)
		if !inRange(d, poll) {
			t.Fatalf("wait of %v with the full lease", d)
		}
		f.store.put(short(2, 10*time.Second))
		f.clock.Advance(d)
		d = timer.tick(t)
		if !inRange(d, 10*time.Second-loadTimeout) {
			t.Fatalf("wait of %v after the lease was shortened", d)
		}
		f.clock.Advance(d)
		mustEncrypt(t, f.e, email, "v")
		// Back to the full lease: back to the interval.
		f.store.put(short(3, 0))
		if d = timer.tick(t); !inRange(d, poll) {
			t.Fatalf("wait of %v after the lease was restored", d)
		}
	})
	t.Run("shorter than the load timeout", func(t *testing.T) {
		// Half of what is left, so that the poller neither spins nor
		// sleeps through the lease.
		_, timer := newPollingEngine(t, newStore(short(1, 4*time.Second)))
		if d := timer.next(t); !inRange(d, 2*time.Second) {
			t.Fatalf("wait of %v for a lease of 4s", d)
		}
	})
	t.Run("almost none", func(t *testing.T) {
		f, timer := newPollingEngine(t, newStore(short(1, time.Second)))
		f.clock.Advance(time.Second - 50*time.Millisecond)
		timer.next(t)
		if d := timer.tick(t); !inRange(d, 500*time.Millisecond) {
			t.Fatalf("wait of %v", d)
		}
	})
	t.Run("used up by the load", func(t *testing.T) {
		// 50 ms are left when the answer arrives: the poller waits for the
		// minimum of 100 ms instead of spinning.
		f, timer := newPollingEngine(t, newStore(short(1, time.Second)))
		timer.next(t)
		f.store.set(func(s *fakeStore) { s.during = func() { f.clock.Advance(950 * time.Millisecond) } })
		if d := timer.tick(t); !inRange(d, 100*time.Millisecond) {
			t.Fatalf("wait of %v", d)
		}
	})
	t.Run("the lease that ends first counts", func(t *testing.T) {
		for name, shortSet := range map[string]string{"first": "pii", "second": "audit"} {
			pii, audit := piiV1(), state("audit", 1, row("audit", "audit1", 1, true))
			if shortSet == "pii" {
				pii.Lease = 10 * time.Second
			} else {
				audit.Lease = 10 * time.Second
			}
			clock, timer := newClock(), newTimer()
			e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
				NoMinRevisions: true, Unbound: reseal.AllowUnbound,
				Store: newStore(pii, audit), Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii", "audit"},
				LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll,
			}, clock.Now, timer.wait)
			if err != nil {
				t.Fatal(err)
			}
			if d := timer.next(t); !inRange(d, 10*time.Second-loadTimeout) {
				t.Errorf("%s: wait of %v", name, d)
			}
			_ = e.Close()
		}
	})
	t.Run("a load that takes most of its timeout", func(t *testing.T) {
		// Lease 10 s, timeout 5 s, each Load takes 4 s: 6 s are left after
		// the first one, and the next must start within 1 s to be able to
		// take its whole timeout.
		clock, timer := newClock(), newTimer()
		store := newStore(short(1, 10*time.Second))
		store.during = func() { clock.Advance(4 * time.Second) }
		e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: store, Keys: engineKeys, Consume: newCounter(map[string]int{"k1": 100}).Consume, KeyNames: []string{"pii"},
			LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll,
		}, clock.Now, timer.wait)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = e.Close() }()
		d := timer.next(t)
		for i := range 10 {
			if !inRange(d, time.Second) {
				t.Fatalf("cycle %d: wait of %v with 6s of the lease left", i, d)
			}
			clock.Advance(d)
			store.set(func(s *fakeStore) {
				s.during = func() {
					// Just before the Load returns the old lease still runs.
					clock.Advance(4*time.Second - time.Millisecond)
					mustEncrypt(t, e, email, "v")
					clock.Advance(time.Millisecond)
				}
			})
			d = timer.tick(t)
			mustEncrypt(t, e, email, "v")
		}
	})
	t.Run("hardly more than the load timeout left", func(t *testing.T) {
		// 5.05 s are left, 50 ms more than a Load may take: the poller
		// waits for the minimum of 100 ms instead of spinning.
		f, timer := newPollingEngine(t, newStore(short(1, 10*time.Second)))
		timer.next(t)
		f.store.set(func(s *fakeStore) { s.during = func() { f.clock.Advance(4950 * time.Millisecond) } })
		if d := timer.tick(t); !inRange(d, 100*time.Millisecond) {
			t.Fatalf("wait of %v", d)
		}
	})
	t.Run("an expired lease does not hide a running one", func(t *testing.T) {
		pii, audit := piiV1(), state("audit", 1, row("audit", "audit1", 1, true))
		pii.Lease, audit.Lease = 20*time.Second, 10*time.Second
		store := newStore(pii, audit)
		clock, timer := newClock(), newTimer()
		e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii", "audit"},
			LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll,
		}, clock.Now, timer.wait)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = e.Close() }()
		timer.next(t)
		// The store stops answering for audit: its lease runs out, every
		// refresh fails, and the back-off grows to the interval. The lease
		// of pii is renewed each time and still bounds the wait.
		store.set(func(s *fakeStore) { delete(s.states, "audit") })
		clock.Advance(10 * time.Second)
		for range 12 {
			timer.tick(t)
		}
		for i := range 8 {
			if d := timer.tick(t); d > 20*time.Second-loadTimeout {
				t.Fatalf("wait %d of %v with a lease of 20s running", i, d)
			}
		}
	})
	t.Run("while the store fails", func(t *testing.T) {
		f, timer := newPollingEngine(t, newStore(short(1, 10*time.Second)))
		timer.next(t)
		f.store.set(func(s *fakeStore) { s.fail = errors.New("down") })
		for i := range 12 {
			// 5 s are left for retries; the back-off stays below.
			if d := timer.tick(t); d > 10*time.Second-loadTimeout || d < 50*time.Millisecond {
				t.Fatalf("retry %d waits %v", i+1, d)
			}
		}
		// The lease ran out: the back-off alone sets the pace, up to the
		// interval, and the poller does not spin.
		f.clock.Advance(10 * time.Second)
		var d time.Duration
		for range 12 {
			d = timer.tick(t)
		}
		if d < poll/2 || d > poll {
			t.Fatalf("wait of %v after the lease ran out", d)
		}
	})
}

// A Refresh by the caller can move the end of a lease while the poller is
// already waiting. The poller then plans its wait again; it does not load
// by itself, and the wait it had planned is given up.
func TestCallerRefreshReschedulesThePoller(t *testing.T) {
	inRange := func(d, limit time.Duration) bool { return d >= limit*9/10 && d <= limit }
	t.Run("shorter lease", func(t *testing.T) {
		f, timer := newPollingEngine(t, newStore(piiV1()))
		if d := timer.next(t); !inRange(d, poll) {
			t.Fatalf("first wait of %v", d)
		}
		st := piiV1()
		st.Revision, st.Lease = 2, 10*time.Second
		f.store.put(st)
		refresh(t, f.e)
		d := timer.next(t) // without firing the first wait
		if !inRange(d, 10*time.Second-loadTimeout) {
			t.Fatalf("wait of %v after the caller's refresh shortened the lease", d)
		}
		if f.store.Calls() != 2 {
			t.Fatalf("%d store calls, want the initial one and the caller's", f.store.Calls())
		}
		f.clock.Advance(d)
		timer.tick(t)
		f.clock.Advance(10*time.Second - loadTimeout)
		mustEncrypt(t, f.e, email, "v")
	})
	t.Run("partial answer", func(t *testing.T) {
		pii, audit := piiV1(), state("audit", 1, row("audit", "audit1", 1, true))
		store := newStore(pii, audit)
		clock, timer := newClock(), newTimer()
		e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii", "audit"},
			LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll,
		}, clock.Now, timer.wait)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = e.Close() }()
		timer.next(t)
		pii.Revision, pii.Lease = 2, 10*time.Second
		store.put(pii)
		store.set(func(s *fakeStore) { s.omit = map[string]bool{"audit": true} })
		wantIs(t, e.Refresh(ctx), managed.ErrStoreUnavailable)
		if d := timer.next(t); !inRange(d, 10*time.Second-loadTimeout) {
			t.Fatalf("wait of %v after a partial refresh shortened one lease", d)
		}
	})
	t.Run("a refresh that loads nothing", func(t *testing.T) {
		// A call that ends on its own context applied nothing: the poller
		// keeps its plan, so such calls cannot keep it from polling.
		f, timer := newPollingEngine(t, newStore(piiV1()))
		timer.next(t)
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		wantIs(t, f.e.Refresh(canceled), context.Canceled)
		select {
		case d := <-timer.asked:
			t.Fatalf("the poller planned a new wait of %v", d)
		case <-time.After(20 * time.Millisecond):
		}
		timer.tick(t)
		if f.store.Calls() != 2 {
			t.Fatalf("%d store calls", f.store.Calls())
		}
	})
	t.Run("a refresh the store fails", func(t *testing.T) {
		// No lease changed: the pending poll stays where it was, and it
		// reaches the store once that has recovered. An answer that
		// confirms no key set counts the same.
		for name, breakStore := range map[string]func(s *fakeStore){
			"error":          func(s *fakeStore) { s.fail = errors.New("down") },
			"nothing in it":  func(s *fakeStore) { s.omit = map[string]bool{"pii": true} },
			"invalid answer": func(s *fakeStore) { st := s.states["pii"]; st.Revision = 0; s.states["pii"] = st },
		} {
			f, timer := newPollingEngine(t, newStore(piiV2(5)))
			timer.next(t)
			good := piiV2(5)
			f.store.set(breakStore)
			wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
			f.store.set(func(s *fakeStore) { s.fail, s.omit = nil, nil })
			f.store.put(good)
			select {
			case d := <-timer.asked:
				t.Fatalf("%s: the poller planned a new wait of %v", name, d)
			case <-time.After(20 * time.Millisecond):
			}
			calls := f.store.Calls()
			if d := timer.tick(t); !inRange(d, poll) {
				t.Fatalf("%s: wait of %v after the poll", name, d)
			}
			if f.store.Calls() != calls+1 {
				t.Fatalf("%s: the original poll did not reach the store", name)
			}
		}
	})
	t.Run("many refreshes", func(t *testing.T) {
		// Each one makes the poller plan again; none makes it load.
		f, timer := newPollingEngine(t, newStore(piiV1()))
		timer.next(t)
		for range 50 {
			refresh(t, f.e)
			if d := timer.next(t); !inRange(d, poll) {
				t.Fatalf("wait of %v", d)
			}
		}
		if f.store.Calls() != 51 {
			t.Fatalf("%d store calls", f.store.Calls())
		}
		// The poller still polls.
		timer.tick(t)
		if f.store.Calls() != 52 {
			t.Fatalf("%d store calls after a poll", f.store.Calls())
		}
	})
}
