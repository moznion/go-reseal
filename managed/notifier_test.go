package managed_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// fakeNotifier hands the Engine's changed function to the test.
type fakeNotifier struct {
	mu      sync.Mutex
	changed func()
	calls   int
	ready   chan struct{} // receives once per Listen
	// behave, when set, replaces the default Listen, which blocks until
	// its context ends.
	behave func(ctx context.Context, call int, changed func()) error
}

func newNotifier() *fakeNotifier { return &fakeNotifier{ready: make(chan struct{}, 100)} }

func (n *fakeNotifier) Listen(ctx context.Context, changed func()) error {
	n.mu.Lock()
	n.changed = changed
	n.calls++
	call, behave := n.calls, n.behave
	n.mu.Unlock()
	n.ready <- struct{}{}
	if behave != nil {
		return behave(ctx, call, changed)
	}
	<-ctx.Done()
	return ctx.Err()
}

// notify sends one notification through the function of the latest Listen.
func (n *fakeNotifier) notify(t testing.TB) {
	t.Helper()
	n.mu.Lock()
	changed := n.changed
	n.mu.Unlock()
	if changed == nil {
		t.Fatal("the Engine is not listening")
	}
	changed()
}

func (n *fakeNotifier) listens() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.calls
}

func (n *fakeNotifier) waitListening(t testing.TB) {
	t.Helper()
	select {
	case <-n.ready:
	case <-time.After(10 * time.Second):
		t.Fatal("the Engine did not call Listen")
	}
}

func newNotifiedEngine(t testing.TB, store *fakeStore, n managed.KeyNotifier) (fixture, *fakeTimer) {
	t.Helper()
	return newNotifiedEngineWithInterval(t, store, n, poll)
}

func newNotifiedEngineWithInterval(t testing.TB, store *fakeStore, n managed.KeyNotifier, interval time.Duration) (fixture, *fakeTimer) {
	t.Helper()
	clock := newClock()
	timer := newTimer()
	slots := newCounter(map[string]int{"k1": 1000, "k2": 1000})
	e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: slots.Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: interval, Notifier: n,
	}, clock.Now, timer.wait)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return fixture{e: e, store: store, clock: clock, slots: slots}, timer
}

func isNotifyDelay(d time.Duration) bool {
	return d >= 50*time.Millisecond && d <= 100*time.Millisecond
}

func isPollWait(d time.Duration) bool { return d >= poll*9/10 && d <= poll }

func TestNotifierNeedsPolling(t *testing.T) {
	store := newStore(piiV1())
	n := newNotifier()
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout, Notifier: n,
	})
	if !errors.Is(err, managed.ErrInvalidConfig) || e != nil {
		t.Fatalf("got %v", err)
	}
	if n.listens() != 0 || store.Calls() != 0 {
		t.Fatalf("%d listens, %d store calls for an invalid configuration", n.listens(), store.Calls())
	}
}

// A notification makes the poller refresh after a short delay instead of at
// the end of its wait, and the switch it finds is applied.
func TestNotificationRefreshesEarly(t *testing.T) {
	n := newNotifier()
	f, timer := newNotifiedEngine(t, newStore(piiV1()), n)
	n.waitListening(t)
	if d := timer.next(t); !isPollWait(d) {
		t.Fatalf("first wait of %v", d)
	}
	f.store.put(piiV2(2))
	n.notify(t)
	if d := timer.next(t); !isNotifyDelay(d) { // without firing the poll wait
		t.Fatalf("delay of %v after a notification", d)
	}
	if got, _ := f.e.Status("pii"); got.Revision != 1 || f.store.Calls() != 1 {
		t.Fatalf("%+v, %d store calls before the delay ended", got, f.store.Calls())
	}
	if d := timer.tick(t); !isPollWait(d) {
		t.Fatalf("wait of %v after the notified refresh", d)
	}
	got, _ := f.e.Status("pii")
	if got.Revision != 2 || got.CurrentVersion != 2 || f.store.Calls() != 2 {
		t.Fatalf("%+v, %d store calls after the notified refresh", got, f.store.Calls())
	}
	if !got.LeaseUntil.Equal(f.clock.Now().Add(lease)) {
		t.Fatalf("lease until %v", got.LeaseUntil)
	}
	if generationOf(mustEncrypt(t, f.e, email, "v")) != 2 {
		t.Fatal("did not switch")
	}
}

// Notifications that arrive before the Refresh they asked for count as one.
func TestNotificationsAreCoalesced(t *testing.T) {
	n := newNotifier()
	f, timer := newNotifiedEngine(t, newStore(piiV1()), n)
	n.waitListening(t)
	timer.next(t)
	for range 50 {
		n.notify(t)
	}
	if d := timer.next(t); !isNotifyDelay(d) {
		t.Fatalf("delay of %v", d)
	}
	for range 50 {
		n.notify(t) // during the delay
	}
	if d := timer.tick(t); !isPollWait(d) {
		t.Fatalf("wait of %v: the notifications of the delay asked for a second refresh", d)
	}
	if f.store.Calls() != 2 {
		t.Fatalf("%d store calls for 100 notifications", f.store.Calls())
	}
	// A notification right after that Refresh is answered again, but
	// only a second after it: whoever sends notifications does not make
	// the Engine load as fast as the store answers.
	n.notify(t)
	if d := timer.next(t); d != time.Second {
		t.Fatalf("delay of %v right after a notified refresh, want 1s", d)
	}
	timer.tick(t)
	if f.store.Calls() != 3 {
		t.Fatalf("%d store calls", f.store.Calls())
	}
	// After that second, the short delay applies again.
	f.clock.Advance(time.Second)
	n.notify(t)
	if d := timer.next(t); !isNotifyDelay(d) {
		t.Fatalf("delay of %v a second after a notified refresh", d)
	}
	timer.tick(t)
	if f.store.Calls() != 4 {
		t.Fatalf("%d store calls", f.store.Calls())
	}
}

// A notification is a reason to ask the store and nothing else: when the
// store does not answer, no state changes and no lease is extended, however
// many notifications arrive. The failed Refresh is retried with the
// poller's back-off.
func TestNotificationGrantsNothing(t *testing.T) {
	n := newNotifier()
	f, timer := newNotifiedEngine(t, newStore(piiV1()), n)
	n.waitListening(t)
	timer.next(t)
	before, _ := f.e.Status("pii")
	f.store.set(func(s *fakeStore) { s.fail = errors.New("down") })
	var planned time.Duration
	for i := range 20 {
		n.notify(t)
		// The first notification finds no failure and is answered after
		// the short delay. The later ones arrive during the back-off of
		// a failed Refresh and do not cut it short: the poller waits for
		// all of what it had planned.
		switch d := timer.next(t); {
		case i == 0 && !isNotifyDelay(d):
			t.Fatalf("round %d: delay of %v", i, d)
		case i > 0 && d != planned:
			t.Fatalf("round %d: wait of %v after a notification, the back-off was %v", i, d, planned)
		}
		f.clock.Advance(lease / 20)
		planned = timer.tick(t)
		if planned > poll {
			t.Fatalf("round %d: wait of %v after a failed refresh", i, planned)
		}
		if got := f.store.Calls(); got != i+2 {
			t.Fatalf("round %d: %d store calls", i, got)
		}
		got, _ := f.e.Status("pii")
		if got.Revision != before.Revision || !got.LeaseUntil.Equal(before.LeaseUntil) {
			t.Fatalf("round %d: %+v, was %+v", i, got, before)
		}
	}
	// The lease has run out although notifications kept arriving.
	_, err := f.e.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, managed.ErrLeaseExpired)
	if f.slots.Used("k1") != 0 {
		t.Fatal("a slot was consumed")
	}
}

// While the Refresh for a notification is put off by the back-off of a
// failing store, a caller's Refresh that succeeds changes the leases. The
// poller plans again: its Refresh starts in time for the lease that ends
// first now. Notifications that arrive meanwhile cause no Load.
func TestCallerRefreshDuringTheBackoffOfANotification(t *testing.T) {
	n := newNotifier()
	f, timer := newNotifiedEngine(t, newStore(piiV1()), n)
	n.waitListening(t)
	timer.next(t)
	f.store.set(func(s *fakeStore) { s.fail = errors.New("down") })
	// The store fails until the back-off is longer than the lease below.
	const short = 10 * time.Second
	planned := timer.tick(t)
	for i := 0; planned < 2*short; i++ {
		if i == 30 {
			t.Fatalf("the back-off stays at %v", planned)
		}
		planned = timer.tick(t)
	}
	n.notify(t)
	if d := timer.next(t); d != planned {
		t.Fatalf("wait of %v after a notification, the back-off was %v", d, planned)
	}

	// The store is back, with a lease that ends before the back-off.
	st := piiV1()
	st.Revision, st.Lease = 2, short
	f.store.set(func(s *fakeStore) { s.fail = nil })
	f.store.put(st)
	refresh(t, f.e)
	status, _ := f.e.Status("pii")
	if until := f.clock.Now().Add(short); status.Revision != 2 || !status.LeaseUntil.Equal(until) {
		t.Fatalf("%+v, want a lease until %v", status, until)
	}
	calls := f.store.Calls()

	// The poller plans again: a Load that starts after this wait and takes
	// its whole timeout still ends before the lease.
	d := timer.next(t)
	if d > short-loadTimeout || d < (short-loadTimeout)*9/10 {
		t.Fatalf("wait of %v, want 90%% to 100%% of %v", d, short-loadTimeout)
	}
	// Notifications during that wait neither end it nor add a Load.
	for range 5 {
		n.notify(t)
	}
	f.clock.Advance(d)
	timer.tick(t)
	if got := f.store.Calls(); got != calls+1 {
		t.Fatalf("%d store calls after the caller's Refresh, want 1", got-calls)
	}
	status, _ = f.e.Status("pii")
	if until := f.clock.Now().Add(short); !status.LeaseUntil.Equal(until) {
		t.Fatalf("lease until %v, want the renewed one until %v", status.LeaseUntil, until)
	}
	// Past the end of the lease the caller's Refresh started.
	f.clock.Advance(short - d)
	mustEncrypt(t, f.e, email, "v")
}

// A state the Engine would refuse from a poll is refused after a
// notification too.
func TestNotificationDoesNotBypassTheRevisionRules(t *testing.T) {
	n := newNotifier()
	f, timer := newNotifiedEngine(t, newStore(piiV2(5)), n)
	n.waitListening(t)
	timer.next(t)
	before, _ := f.e.Status("pii")
	f.store.put(piiV1()) // revision 1: older than the applied one
	f.clock.Advance(time.Second)
	n.notify(t)
	timer.next(t)
	timer.tick(t)
	got, _ := f.e.Status("pii")
	if got.Revision != 5 || got.CurrentVersion != 2 || !got.LeaseUntil.Equal(before.LeaseUntil) {
		t.Fatalf("%+v after a notification for an older state, was %+v", got, before)
	}
}

// Without notifications, and with a Notifier that never subscribes, polling
// goes on as without a Notifier.
func TestPollingContinuesWithoutNotifications(t *testing.T) {
	for name, behave := range map[string]func(ctx context.Context, call int, changed func()) error{
		"silent": nil,
		"stopped for good": func(ctx context.Context, call int, changed func()) error {
			if call == 1 {
				return errors.New("no connection")
			}
			<-ctx.Done()
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNotifier()
			n.behave = behave
			clock := newClock()
			store := newStore(piiV1())
			var polls atomic.Int32
			// The poller's waits end at once and are counted; the wait
			// of the listener after a failed Listen ends at once too.
			wait := func(ctx context.Context, d time.Duration) bool {
				if d >= poll*9/10 {
					if polls.Add(1) > 20 {
						<-ctx.Done()
						return false
					}
					clock.Advance(d)
				}
				return ctx.Err() == nil
			}
			e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
				NoMinRevisions: true, Unbound: reseal.AllowUnbound,
				Store: store, Keys: engineKeys, Consume: newCounter(map[string]int{"k1": 10}).Consume, KeyNames: []string{"pii"},
				LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll, Notifier: n,
			}, clock.Now, wait)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = e.Close() }()
			deadline := time.Now().Add(10 * time.Second)
			for store.Calls() < 21 {
				if time.Now().After(deadline) {
					t.Fatalf("%d store calls", store.Calls())
				}
				time.Sleep(time.Millisecond)
			}
			// Twenty poll intervals later the Engine still works.
			mustEncrypt(t, e, email, "v")
		})
	}
}

// A Listen that returns or panics is called again, after a wait that grows
// while it fails before it has subscribed and starts over once it has
// delivered a notification.
func TestListenIsCalledAgain(t *testing.T) {
	n := newNotifier()
	clock := newClock()
	pollerWaits := make(chan struct{})
	n.behave = func(ctx context.Context, call int, changed func()) error {
		switch call {
		case 1, 2, 3:
			return errors.New("no connection")
		case 4:
			panic("boom")
		case 5:
			// The poller has planned its Refresh and waits. With the
			// poll interval that passes now, that Refresh is due when
			// the notification arrives, whatever the scheduler does:
			// the poller adds no delay of its own to the waits below.
			<-pollerWaits
			clock.Advance(poll)
			changed() // subscribed
			return errors.New("connection lost after a poll interval")
		case 6:
			return errors.New("no connection")
		}
		<-ctx.Done()
		return ctx.Err()
	}
	var (
		mu       sync.Mutex
		waits    []time.Duration
		pollerIn sync.Once
	)
	store := newStore(piiV1())
	wait := func(ctx context.Context, d time.Duration) bool {
		if d >= poll*9/10 {
			// The poller's wait for its next turn ends only with a
			// notification or with Close.
			pollerIn.Do(func() { close(pollerWaits) })
			<-ctx.Done()
			return false
		}
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		return ctx.Err() == nil
	}
	e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll, Notifier: n,
	}, clock.Now, wait)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	// Six waits of the listener. The poller does not wait after the
	// notification of the fifth call: the poll interval that passed
	// during that call made its Refresh due.
	deadline := time.Now().Add(10 * time.Second)
	for n.listens() < 7 || len(waitsOf(&mu, &waits)) < 6 || store.Calls() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("%d calls of Listen, waits %v", n.listens(), waitsOf(&mu, &waits))
		}
		time.Sleep(time.Millisecond)
	}
	got := waitsOf(&mu, &waits)
	if len(got) != 6 {
		t.Fatalf("waits %v", got)
	}
	if store.Calls() != 2 {
		t.Fatalf("%d store calls, want the initial one and one for the notification", store.Calls())
	}
	// The listener waits between half and all of 100, 200, 400 and 800 ms,
	// then from the start again, because the fifth call had subscribed
	// and held for a poll interval:
	// 100 and 200 ms.
	for i, limit := range []time.Duration{100, 200, 400, 800, 100, 200} {
		limit *= time.Millisecond
		if got[i] < limit/2 || got[i] > limit {
			t.Errorf("wait %d of %v, want %v to %v (all: %v)", i, got[i], limit/2, limit, got)
		}
	}
}

func waitsOf(mu *sync.Mutex, waits *[]time.Duration) []time.Duration {
	mu.Lock()
	defer mu.Unlock()
	return append([]time.Duration(nil), *waits...)
}

// A subscription that is lost right after it began, again and again, does
// not start the back-off over: every Listen notifies once, so the Engine
// would otherwise call its store about ten times a second.
func TestFlappingListenBacksOff(t *testing.T) {
	const flaps = 8
	n := newNotifier()
	n.behave = func(ctx context.Context, call int, changed func()) error {
		if call <= flaps {
			changed()
			return errors.New("connection lost")
		}
		<-ctx.Done()
		return ctx.Err()
	}
	var (
		mu    sync.Mutex
		waits []time.Duration
	)
	wait := func(ctx context.Context, d time.Duration) bool {
		if d >= poll*9/10 {
			<-ctx.Done()
			return false
		}
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		return ctx.Err() == nil
	}
	e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: newStore(piiV1()), Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll, Notifier: n,
	}, newClock().Now, wait)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	deadline := time.Now().Add(10 * time.Second)
	for n.listens() <= flaps {
		if time.Now().After(deadline) {
			t.Fatalf("%d calls of Listen, waits %v", n.listens(), waitsOf(&mu, &waits))
		}
		time.Sleep(time.Millisecond)
	}
	// The poller's delays are at most 100 ms. The listener's waits grow:
	// the eighth is between 6.4 and 12.8 s.
	got := waitsOf(&mu, &waits)
	if longest := slices.Max(got); longest < 6400*time.Millisecond {
		t.Fatalf("the longest wait is %v: %v", longest, got)
	}
}

// The wait before the next Listen never exceeds the poll interval.
func TestListenBackoffIsCappedByThePollInterval(t *testing.T) {
	n := newNotifier()
	n.behave = func(ctx context.Context, call int, changed func()) error {
		if call <= 12 {
			return errors.New("no connection")
		}
		<-ctx.Done()
		return nil
	}
	const shortPoll = time.Second
	var longest atomic.Int64
	wait := func(ctx context.Context, d time.Duration) bool {
		if n.listens() > 12 {
			<-ctx.Done()
			return false
		}
		if d > time.Duration(longest.Load()) {
			longest.Store(int64(d))
		}
		return ctx.Err() == nil
	}
	e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: newStore(piiV1()), Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: 500 * time.Millisecond, PollInterval: shortPoll, Notifier: n,
	}, newClock().Now, wait)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	deadline := time.Now().Add(10 * time.Second)
	for n.listens() < 13 {
		if time.Now().After(deadline) {
			t.Fatalf("%d calls of Listen", n.listens())
		}
		time.Sleep(time.Millisecond)
	}
	if got := time.Duration(longest.Load()); got > shortPoll {
		t.Fatalf("a wait of %v with a poll interval of %v", got, shortPoll)
	}
}

// Close ends Listen through its context and waits for it; a notification
// after Close does nothing.
func TestCloseStopsTheNotifier(t *testing.T) {
	n := newNotifier()
	returned := make(chan struct{})
	n.behave = func(ctx context.Context, call int, changed func()) error {
		<-ctx.Done()
		time.Sleep(20 * time.Millisecond)
		close(returned)
		return ctx.Err()
	}
	f, timer := newNotifiedEngine(t, newStore(piiV1()), n)
	n.waitListening(t)
	timer.next(t)
	if err := f.e.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-returned:
	default:
		t.Fatal("Close returned before Listen had")
	}
	for range 3 {
		n.notify(t) // more than the buffer holds: never blocks
	}
	if n.listens() != 1 || f.store.Calls() != 1 {
		t.Fatalf("%d listens, %d store calls", n.listens(), f.store.Calls())
	}
	wantIs(t, f.e.Refresh(ctx), managed.ErrClosed)
}

// Close during the delay after a notification ends the poller without a
// Refresh.
func TestCloseDuringTheNotificationDelay(t *testing.T) {
	n := newNotifier()
	f, timer := newNotifiedEngine(t, newStore(piiV1()), n)
	n.waitListening(t)
	timer.next(t)
	n.notify(t)
	timer.next(t)
	if err := f.e.Close(); err != nil {
		t.Fatal(err)
	}
	if f.store.Calls() != 1 {
		t.Fatalf("%d store calls", f.store.Calls())
	}
}

// Notifications from many goroutines while callers refresh and encrypt:
// for the race detector, and the Engine ends up on the latest state.
func TestNotificationsConcurrently(t *testing.T) {
	n := newNotifier()
	store := newStore(piiV1())
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: newCounter(map[string]int{"k1": 100000, "k2": 100000}).Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll, Notifier: n,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	n.waitListening(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				n.notify(t)
				mustEncrypt(t, e, email, "v")
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			_ = e.Refresh(ctx)
		}
	}()
	wg.Wait()
	store.put(piiV2(2))
	n.notify(t)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if got, _ := e.Status("pii"); got.Revision == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the notification did not lead to a refresh; the poll interval is 30 s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Close ends the listener also when the wait that is ending reports that
// its time was up: the Notifier is not called after Close.
func TestListenIsNotCalledAfterClose(t *testing.T) {
	n := newNotifier()
	n.behave = func(ctx context.Context, call int, changed func()) error {
		<-ctx.Done()
		return ctx.Err()
	}
	// The wait of the listener claims that its time was up, whatever the
	// context says; the poller's waits end with the context.
	wait := func(ctx context.Context, d time.Duration) bool {
		if d >= poll*9/10 {
			<-ctx.Done()
			return false
		}
		return true
	}
	e, err := managed.NewEngineWithTimer(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: newStore(piiV1()), Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout, PollInterval: poll, Notifier: n,
	}, newClock().Now, wait)
	if err != nil {
		t.Fatal(err)
	}
	n.waitListening(t)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = e.Close()
	}()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return")
	}
	if n.listens() != 1 {
		t.Fatalf("%d calls of Listen", n.listens())
	}
}

// A notification brings the next Refresh forward and never puts it off: the
// delay after it ends at the latest when the wait that was planned would
// have ended.
func TestNotificationKeepsThePollDeadline(t *testing.T) {
	t.Run("poll interval below the delay", func(t *testing.T) {
		const short = 20 * time.Millisecond
		n := newNotifier()
		f, timer := newNotifiedEngineWithInterval(t, newStore(piiV1()), n, short)
		n.waitListening(t)
		for range 20 {
			planned := timer.next(t)
			if planned < short*9/10 || planned > short {
				t.Fatalf("planned wait of %v", planned)
			}
			n.notify(t)
			if d := timer.next(t); d <= 0 || d > planned {
				t.Fatalf("delay of %v after a notification; the poll was planned in %v", d, planned)
			}
			// The next planned wait is read at the top of the loop;
			// by then the Refresh has ended.
			timer.fire <- struct{}{}
		}
		timer.next(t)
		if f.store.Calls() != 21 {
			t.Fatalf("%d store calls, want the initial one and one per round", f.store.Calls())
		}
	})
	t.Run("shortly before the planned poll", func(t *testing.T) {
		n := newNotifier()
		f, timer := newNotifiedEngine(t, newStore(piiV1()), n)
		n.waitListening(t)
		planned := timer.next(t)
		const left = 3 * time.Millisecond
		f.clock.Advance(planned - left)
		for range 50 {
			n.notify(t)
		}
		if d := timer.next(t); d != left {
			t.Fatalf("delay of %v with %v left until the planned poll", d, left)
		}
		for range 50 {
			n.notify(t) // during the delay
		}
		f.clock.Advance(left)
		if d := timer.tick(t); !isPollWait(d) {
			t.Fatalf("wait of %v after the refresh: the burst asked for a second one", d)
		}
		if f.store.Calls() != 2 {
			t.Fatalf("%d store calls for the burst", f.store.Calls())
		}
		got, _ := f.e.Status("pii")
		if !got.LeaseUntil.Equal(f.clock.Now().Add(lease)) {
			t.Fatalf("lease until %v, want one lease from the refresh at the planned time", got.LeaseUntil)
		}
	})
	t.Run("after the planned poll was due", func(t *testing.T) {
		for name, late := range map[string]time.Duration{"just due": 0, "overdue": time.Second} {
			n := newNotifier()
			f, timer := newNotifiedEngine(t, newStore(piiV1()), n)
			n.waitListening(t)
			planned := timer.next(t)
			f.clock.Advance(planned + late)
			n.notify(t)
			// No delay: the next wait the poller asks for is the one
			// after its Refresh.
			if d := timer.next(t); !isPollWait(d) {
				t.Fatalf("%s: wait of %v, want the refresh at once", name, d)
			}
			if f.store.Calls() != 2 {
				t.Fatalf("%s: %d store calls", name, f.store.Calls())
			}
		}
	})
	t.Run("early in the planned wait", func(t *testing.T) {
		n := newNotifier()
		_, timer := newNotifiedEngine(t, newStore(piiV1()), n)
		n.waitListening(t)
		timer.next(t)
		n.notify(t)
		if d := timer.next(t); !isNotifyDelay(d) {
			t.Fatalf("delay of %v", d)
		}
	})
}
