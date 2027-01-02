package awskms_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/moznion/go-reseal/contrib/awskms"
)

// An answer of KMS that arrives after the cache period of its request is
// not used and not kept, and holds back no later request.
func TestLateAnswerIsNotUsed(t *testing.T) {
	for name, wait := range map[string]time.Duration{"at the end": time.Minute, "after the end": 2 * time.Minute} {
		x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = time.Minute }, "k1")
		x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
		type result struct {
			key [32]byte
			err error
		}
		done := make(chan result, 1)
		go func() {
			key, err := x.p.Resolve(context.Background(), "k1")
			done <- result{key, err}
		}()
		<-x.kms.entered
		x.clock.add(wait)
		close(x.kms.release)
		r := <-done
		unavailable(t, name, r.key, r.err)
		if n := x.p.ResidentKeys(); n != 0 {
			t.Fatalf("%s: %d keys in memory", name, n)
		}
		x.mu.Lock()
		causes := x.causes
		x.mu.Unlock()
		if len(causes) != 1 || !strings.Contains(causes[0].Error(), "after the period of the key") {
			t.Fatalf("%s: causes %v", name, causes)
		}
		// The next caller asks at once and receives the key.
		x.kms.set(func() { x.kms.entered, x.kms.release = nil, nil })
		if key, err := x.p.Resolve(context.Background(), "k1"); err != nil || key != x.key("k1") {
			t.Fatalf("%s: after the late answer: %v", name, err)
		}
	}
}

// An answer just inside the period is used until the period ends.
func TestAnswerWithinThePeriodIsUsed(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = time.Minute }, "k1")
	x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { _, err := x.p.Resolve(context.Background(), "k1"); done <- err }()
	<-x.kms.entered
	x.clock.add(time.Minute - time.Nanosecond)
	close(x.kms.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Without a cache the period is UseWithin: an answer within it is used, a
// later one is not, and the key of neither is kept.
func TestLateAnswerWithoutACache(t *testing.T) {
	for _, c := range []struct {
		within, took time.Duration
		late         bool
	}{
		{0, awskms.DefaultUseWithin - time.Millisecond, false},
		{0, awskms.DefaultUseWithin, true},
		{time.Minute, time.Minute - time.Millisecond, false},
		{time.Minute, time.Minute, true},
		{time.Minute, time.Hour, true},
	} {
		x := newFixture(t, func(cfg *awskms.Config) { cfg.CacheDuration, cfg.UseWithin = -1, c.within }, "k1")
		x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() { _, err := x.p.Resolve(context.Background(), "k1"); done <- err }()
		<-x.kms.entered
		x.clock.add(c.took)
		close(x.kms.release)
		select {
		case <-x.kms.entered:
			t.Fatalf("UseWithin %v, answer after %v: a second request", c.within, c.took)
		case err := <-done:
			if errors.Is(err, awskms.ErrUnavailable) != c.late || (err != nil) != c.late {
				t.Fatalf("UseWithin %v, answer after %v: %v", c.within, c.took, err)
			}
		}
		if n := x.p.HeldKeys(); n != 0 {
			t.Fatalf("%d keys in memory without a cache", n)
		}
		// A late answer holds back no later request.
		x.kms.set(func() { x.kms.entered, x.kms.release = nil, nil })
		if _, err := x.p.Resolve(context.Background(), "k1"); err != nil {
			t.Fatalf("UseWithin %v: the next request: %v", c.within, err)
		}
	}
	if _, err := awskms.NewProvider(awskms.Config{Client: &fakeKMS{}, KMSKeyID: "k", Wrapped: func(context.Context, string) ([]byte, error) { return nil, nil }, UseWithin: -1}); !errors.Is(err, awskms.ErrInvalidArgument) {
		t.Fatalf("a negative UseWithin: %v", err)
	}
}

// With a cache the cache period alone counts: a shorter UseWithin neither
// refuses an answer that took longer nor ends the period of a cached key.
func TestUseWithinIsNotReadWithACache(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) { c.CacheDuration, c.UseWithin = time.Hour, time.Second }, "k1")
	x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { _, err := x.p.Resolve(context.Background(), "k1"); done <- err }()
	<-x.kms.entered
	x.clock.add(time.Minute)
	close(x.kms.release)
	if err := <-done; err != nil {
		t.Fatalf("an answer within the cache period: %v", err)
	}
	x.kms.set(func() { x.kms.entered, x.kms.release = nil, nil })
	x.clock.add(59*time.Minute - time.Nanosecond)
	if key, err := x.p.Resolve(context.Background(), "k1"); err != nil || key != x.key("k1") {
		t.Fatalf("at the end of the cache period: %v", err)
	}
	if n := x.kms.calls(); n != 1 {
		t.Fatalf("%d requests within the cache period, want 1", n)
	}
}

// A caller that waited for a request whose answer came too late asks KMS
// itself.
func TestWaitingCallerAsksAgainAfterALateAnswer(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = time.Minute }, "k1")
	x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
	ctx := context.Background()
	first := make(chan error, 1)
	go func() { _, err := x.p.Resolve(ctx, "k1"); first <- err }()
	<-x.kms.entered
	waiting := make(chan struct{}, 8) // Done is read again by the request it makes itself
	second := make(chan error, 1)
	go func() {
		key, err := x.p.Resolve(waitSpy{ctx, waiting}, "k1")
		if err == nil && key != x.key("k1") {
			err = errors.New("another key")
		}
		second <- err
	}()
	<-waiting
	x.clock.add(2 * time.Minute)
	close(x.kms.release)
	if err := <-first; !errors.Is(err, awskms.ErrUnavailable) {
		t.Fatalf("the caller of the late request: %v", err)
	}
	<-x.kms.entered // the request of the caller that waited
	if err := <-second; err != nil {
		t.Fatalf("the caller that waited: %v", err)
	}
	if n := x.kms.calls(); n != 2 {
		t.Fatalf("%d requests, want 2", n)
	}
}

// A caller that receives the key after its period does not use it, neither
// the one that started the request nor one that joined it: it asks KMS
// again. The period ends between the reading of the clock that accepted the
// answer and the one of the caller.
func TestWaitingCallerAsksAgainAfterThePeriod(t *testing.T) {
	for name, tune := range map[string]func(*awskms.Config){
		"with a cache":    func(c *awskms.Config) { c.CacheDuration = time.Minute },
		"without a cache": func(c *awskms.Config) { c.CacheDuration, c.UseWithin = -1, time.Minute },
	} {
		for who, alone := range map[string]bool{"the caller that started the request": true, "the caller that joined": false} {
			x := newFixture(t, tune, "k1")
			entered, release := make(chan struct{}), make(chan struct{})
			x.kms.entered, x.kms.release = entered, release
			starting, leave := context.WithCancel(context.Background())
			defer leave()
			type result struct {
				key [32]byte
				err error
			}
			first, second := make(chan result, 1), make(chan result, 1)
			go func() { key, err := x.p.Resolve(starting, "k1"); first <- result{key, err} }()
			<-entered
			asked := first
			if !alone {
				waiting := make(chan struct{}, 8)
				go func() {
					key, err := x.p.Resolve(waitSpy{context.Background(), waiting}, "k1")
					second <- result{key, err}
				}()
				<-waiting
				leave()
				<-first
				asked = second
			}
			x.kms.set(func() { x.kms.entered, x.kms.release = nil, nil })
			// The next reading accepts the answer in time; the period
			// ends before the one after it.
			x.clock.jumpBefore(2, 2*time.Minute)
			close(release)
			if r := <-asked; r.err != nil || r.key != x.key("k1") {
				t.Fatalf("%s, %s: %v", name, who, r.err)
			}
			if n := x.kms.calls(); n != 2 {
				t.Fatalf("%s, %s: %d requests, want 2: a key was used after its period", name, who, n)
			}
		}
	}
}

// A key whose period ended leaves the memory without another Resolve: when
// the keys are counted, and when the scheduled sweep runs.
func TestExpiredKeyLeavesTheMemory(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = time.Minute }, "k1", "k2")
	var delays []time.Duration
	var sweeps []func()
	x.p.SetAfter(func(d time.Duration, f func()) { delays, sweeps = append(delays, d), append(sweeps, f) })
	ctx := context.Background()
	if _, err := x.p.Resolve(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	x.clock.add(30 * time.Second)
	if _, err := x.p.Resolve(ctx, "k2"); err != nil {
		t.Fatal(err)
	}
	if len(sweeps) != 1 || delays[0] != time.Minute {
		t.Fatalf("scheduled sweeps: %v", delays)
	}
	if n := x.p.ResidentKeys(); n != 2 {
		t.Fatalf("%d keys in memory, want 2", n)
	}
	x.clock.add(30 * time.Second)
	sweeps[0]()
	if n, entries := x.p.ResidentKeys(), x.p.Entries(); n != 1 || entries != 1 {
		t.Fatalf("after the first sweep: %d keys, %d entries, want 1 and 1", n, entries)
	}
	// The key that is left has a sweep at the end of its own period, of
	// which half is over.
	if len(sweeps) != 2 || delays[1] != 30*time.Second {
		t.Fatalf("scheduled sweeps: %v, want a second one after 30s", delays)
	}
	x.clock.add(30 * time.Second)
	sweeps[1]()
	// ResidentKeys, unlike HeldKeys, erases nothing itself.
	if n, entries := x.p.ResidentKeys(), x.p.Entries(); n != 0 || entries != 0 {
		t.Fatalf("after the periods: %d keys, %d entries", n, entries)
	}
	if n := x.p.HeldKeys(); n != 0 {
		t.Fatalf("HeldKeys counts %d keys after their period", n)
	}
	if len(sweeps) != 2 {
		t.Fatal("a sweep is scheduled although no key is held")
	}
}

// The period of a key begins with its request, so the sweep comes that much
// earlier when KMS took its time; a key whose period ends before the
// scheduled sweep gets a sweep of its own.
func TestSweepCountsTheWaitForKMS(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = time.Minute }, "k1", "k2")
	var delays []time.Duration
	var sweeps []func()
	x.p.SetAfter(func(d time.Duration, f func()) { delays, sweeps = append(delays, d), append(sweeps, f) })
	ctx := context.Background()
	// k1 is asked for at 0s and answered at 40s; k2 is asked for and
	// answered at 10s.
	gate := make(chan struct{})
	x.kms.entered, x.kms.release = make(chan struct{}), gate
	first := make(chan error, 1)
	go func() {
		_, err := x.p.Resolve(ctx, "k1")
		first <- err
	}()
	<-x.kms.entered
	x.clock.add(10 * time.Second)
	x.kms.set(func() { x.kms.entered, x.kms.release = nil, nil })
	if _, err := x.p.Resolve(ctx, "k2"); err != nil {
		t.Fatal(err)
	}
	if len(delays) != 1 || delays[0] != time.Minute {
		t.Fatalf("scheduled sweeps: %v, want one after 1m", delays)
	}
	x.clock.add(30 * time.Second)
	close(gate)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	// The period of k1 ends at 60s, before the sweep at 70s.
	if len(delays) != 2 || delays[1] != 20*time.Second {
		t.Fatalf("scheduled sweeps: %v, want a second one after 20s", delays)
	}
	x.clock.add(20 * time.Second)
	sweeps[1]()
	if n := x.p.ResidentKeys(); n != 1 {
		t.Fatalf("at the end of the first period: %d keys in memory, want 1", n)
	}
	x.clock.add(10 * time.Second)
	sweeps[0]()
	if n, entries := x.p.ResidentKeys(), x.p.Entries(); n != 0 || entries != 0 {
		t.Fatalf("after the periods: %d keys, %d entries", n, entries)
	}
}

// A Resolve of one real key erases the expired keys of the others.
func TestResolveErasesExpiredKeys(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = time.Minute }, "k1", "k2")
	ctx := context.Background()
	if _, err := x.p.Resolve(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	x.clock.add(time.Minute)
	if _, err := x.p.Resolve(ctx, "k2"); err != nil {
		t.Fatal(err)
	}
	if n, entries := x.p.ResidentKeys(), x.p.Entries(); n != 1 || entries != 1 {
		t.Fatalf("%d keys, %d entries, want 1 and 1", n, entries)
	}
}

// A real key that failed is forgotten when its hold is over.
func TestFailedKeyIsForgotten(t *testing.T) {
	x := newFixture(t, nil, "k1")
	ctx := context.Background()
	for _, id := range []string{"a", "b", "c"} {
		if _, err := x.p.Resolve(ctx, id); !errors.Is(err, awskms.ErrUnavailable) {
			t.Fatal(err)
		}
	}
	if n := x.p.Entries(); n != 3 {
		t.Fatalf("%d entries during the hold, want 3", n)
	}
	x.clock.add(awskms.FailureHold)
	if _, err := x.p.Resolve(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	if n := x.p.Entries(); n != 1 {
		t.Fatalf("%d entries after the hold, want 1", n)
	}
}

// The Provider holds no more keys than MaxKeys: the key whose period ends
// first makes room.
func TestMaxKeys(t *testing.T) {
	if _, err := awskms.NewProvider(awskms.Config{Client: &fakeKMS{}, KMSKeyID: kmsKey, Wrapped: func(context.Context, string) ([]byte, error) { return nil, nil }, MaxKeys: -1}); !errors.Is(err, awskms.ErrInvalidArgument) {
		t.Fatalf("negative MaxKeys: %v", err)
	}
	x := newFixture(t, func(c *awskms.Config) { c.MaxKeys = 2 }, "k1", "k2", "k3")
	ctx := context.Background()
	for _, id := range []string{"k1", "k2", "k3"} {
		if _, err := x.p.Resolve(ctx, id); err != nil {
			t.Fatal(err)
		}
		x.clock.add(time.Second)
	}
	if n := x.p.ResidentKeys(); n != 2 {
		t.Fatalf("%d keys in memory, want 2", n)
	}
	before := x.kms.calls()
	for _, id := range []string{"k2", "k3"} {
		if _, err := x.p.Resolve(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if got := x.kms.calls() - before; got != 0 {
		t.Fatalf("%d requests for the keys that were kept", got)
	}
	if key, err := x.p.Resolve(ctx, "k1"); err != nil || key != x.key("k1") || x.kms.calls()-before != 1 {
		t.Fatalf("the key that made room: %v, %d requests", err, x.kms.calls()-before)
	}
	if n := x.p.ResidentKeys(); n != 2 {
		t.Fatalf("%d keys in memory, want 2", n)
	}
}

// Forget erases one key and leaves the others.
func TestForget(t *testing.T) {
	x := newFixture(t, nil, "k1", "k2")
	ctx := context.Background()
	for _, id := range []string{"k1", "k2"} {
		if _, err := x.p.Resolve(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	x.p.Forget("k1")
	x.p.Forget("unknown")
	if n, entries := x.p.ResidentKeys(), x.p.Entries(); n != 1 || entries != 1 {
		t.Fatalf("%d keys, %d entries, want 1 and 1", n, entries)
	}
	before := x.kms.calls()
	if _, err := x.p.Resolve(ctx, "k2"); err != nil || x.kms.calls() != before {
		t.Fatalf("the other key: %v, %d requests", err, x.kms.calls()-before)
	}
	if _, err := x.p.Resolve(ctx, "k1"); err != nil || x.kms.calls() != before+1 {
		t.Fatalf("the forgotten key: %v, %d requests", err, x.kms.calls()-before)
	}
	// It also ends the hold of a failure.
	if _, err := x.p.Resolve(ctx, "k9"); !errors.Is(err, awskms.ErrUnavailable) {
		t.Fatal(err)
	}
	reads := x.reads()
	x.p.Forget("k9")
	if _, err := x.p.Resolve(ctx, "k9"); !errors.Is(err, awskms.ErrUnavailable) || x.reads() != reads+1 {
		t.Fatalf("after Forget of a failed key: %v, %d reads", err, x.reads()-reads)
	}
}

// The key of a request that was in flight when Purge or Forget ran is not
// used: its caller, and one that waited for it, ask KMS again, and fail when
// KMS no longer allows the key.
func TestOvertakenRequestIsNotUsed(t *testing.T) {
	for name, erase := range map[string]func(x *fixture){
		"Purge":  func(x *fixture) { x.p.Purge() },
		"Forget": func(x *fixture) { x.p.Forget("k1") },
	} {
		for _, disabled := range []bool{false, true} {
			for _, cache := range []time.Duration{time.Minute, -1} {
				x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = cache }, "k1")
				entered, release := make(chan struct{}), make(chan struct{})
				x.kms.entered, x.kms.release = entered, release
				ctx := context.Background()
				type result struct {
					key [32]byte
					err error
				}
				done := make(chan result, 2)
				resolve := func(ctx context.Context) {
					key, err := x.p.Resolve(ctx, "k1")
					done <- result{key, err}
				}
				go resolve(ctx)
				<-entered
				waiting := make(chan struct{}, 8)
				go resolve(waitSpy{ctx, waiting})
				<-waiting
				erase(x)
				x.kms.set(func() {
					x.kms.entered, x.kms.release = nil, nil
					if disabled {
						x.kms.failFrom = 2
					}
				})
				close(release)
				for range 2 {
					r := <-done
					if disabled {
						unavailable(t, name, r.key, r.err)
					} else if r.err != nil || r.key != x.key("k1") {
						t.Fatalf("%s: %v", name, r.err)
					}
				}
				if n := x.kms.calls(); n < 2 {
					t.Fatalf("%s: %d requests: the key from before was used", name, n)
				}
				if n := x.p.ResidentKeys(); disabled && n != 0 {
					t.Fatalf("%s: %d keys in memory", name, n)
				}
			}
		}
	}
}

// The caller of a request that was in flight when Forget ran receives the
// key of a second request.
func TestForgetCoversARequestInFlight(t *testing.T) {
	x := newFixture(t, nil, "k1")
	ctx := context.Background()
	x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { _, err := x.p.Resolve(ctx, "k1"); done <- err }()
	<-x.kms.entered
	x.p.Forget("k1")
	close(x.kms.release)
	select {
	case <-x.kms.entered: // the second request
	case err := <-done:
		t.Fatalf("the caller got the key from before Forget: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := x.p.ResidentKeys(); n != 1 {
		t.Fatalf("%d keys in memory after the second request", n)
	}
	if _, err := x.p.Resolve(ctx, "k1"); err != nil || x.kms.calls() != 2 {
		t.Fatalf("after Forget: %v, %d requests, want 2", err, x.kms.calls())
	}
}
