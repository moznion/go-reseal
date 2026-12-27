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
