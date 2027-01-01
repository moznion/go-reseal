package awskms_test

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/moznion/go-reseal/contrib/awskms"
)

// The tests of this file run in a synctest bubble where they need time to
// pass: time stands still there while a goroutine runs, and moves on at once
// when all of them wait.

// liveFixture is a fixture on the clock of the bubble.
func liveFixture(t *testing.T, tune func(*awskms.Config), keyIDs ...string) *fixture {
	t.Helper()
	x := newFixture(t, tune, keyIDs...)
	x.p.SetClock(time.Now)
	return x
}

// resolveFor asks for k1 on a context that ends after patience.
func (x *fixture) resolveFor(patience time.Duration) ([32]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	return x.p.Resolve(ctx, "k1")
}

// Callers that are less patient than KMS is slow obtain the key all the
// same: the request of the first one goes on and fills the cache.
func TestSlowKMSFillsTheCacheForImpatientCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := liveFixture(t, nil, "k1")
		x.kms.release = make(chan struct{})
		time.AfterFunc(3*time.Second, func() { close(x.kms.release) })
		for i := range 2 {
			if key, err := x.resolveFor(time.Second); !errors.Is(err, context.DeadlineExceeded) || key != ([32]byte{}) {
				t.Fatalf("caller %d: %v", i, err)
			}
		}
		for range 2 {
			if key, err := x.resolveFor(2 * time.Second); err != nil || key != x.key("k1") {
				t.Fatalf("a caller after the answer: %v", err)
			}
		}
		if n := x.kms.calls(); n != 1 {
			t.Fatalf("%d requests, want 1", n)
		}
		if len(x.causes) != 0 {
			t.Fatalf("callers that gave up were reported as failures: %v", x.causes)
		}
	})
}

// During an outage in which KMS does not answer, callers that give up first
// do not keep the failure from being noticed: OnError receives it, and the
// hold begins.
func TestOutageIsNoticedWithImpatientCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := liveFixture(t, nil, "k1")
		x.kms.release = make(chan struct{})
		began := time.Now()
		for len(x.causesSoFar()) == 0 {
			if time.Since(began) > time.Minute {
				t.Fatalf("no failure after a minute and %d requests", x.kms.calls())
			}
			if _, err := x.resolveFor(300 * time.Millisecond); err == nil {
				t.Fatal("a key without an answer")
			}
		}
		requests := x.kms.calls()
		key, err := x.resolveFor(300 * time.Millisecond)
		unavailable(t, "during the hold", key, err)
		if requests != 1 || x.kms.calls() != 1 {
			t.Fatalf("%d requests, %d after the hold began, want 1", requests, x.kms.calls())
		}
	})
}

func (x *fixture) causesSoFar() []error {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.causes
}

// abandon starts a request for k1 whose only caller gives up while KMS holds
// the request back. It returns the channel that lets KMS answer and the one
// that is closed when the request is over.
func abandon(t *testing.T, x *fixture) (release chan struct{}, over <-chan struct{}) {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	x.kms.set(func() { x.kms.entered, x.kms.release = entered, release })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := x.p.Resolve(ctx, "k1"); done <- err }()
	<-entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("the caller that gave up: %v", err)
	}
	x.kms.set(func() { x.kms.entered, x.kms.release = nil, nil })
	if over = x.p.InFlight("k1"); over == nil {
		t.Fatal("the request ended with its caller")
	}
	return release, over
}

// The key of a request that nobody waits for any more answers the next
// caller from memory, and its failure holds the next caller back.
func TestAbandonedRequestLeavesItsResult(t *testing.T) {
	x := newFixture(t, nil, "k1")
	release, over := abandon(t, x)
	close(release)
	<-over
	if key, err := x.p.Resolve(context.Background(), "k1"); err != nil || key != x.key("k1") || x.kms.calls() != 1 || len(x.causes) != 0 {
		t.Fatalf("%v, %d requests, causes %v", err, x.kms.calls(), x.causes)
	}

	y := newFixture(t, nil, "k1")
	release, over = abandon(t, y)
	y.kms.set(func() { y.kms.fail = errors.New("DisabledException: " + detail) })
	close(release)
	<-over
	key, err := y.p.Resolve(context.Background(), "k1")
	unavailable(t, "after the failure", key, err)
	if y.kms.calls() != 1 || len(y.causes) != 1 {
		t.Fatalf("%d requests, causes %v", y.kms.calls(), y.causes)
	}
}

// Purge and Forget reach a request that nobody waits for: it leaves neither
// its key nor the hold of its failure.
func TestAbandonedRequestIsOvertaken(t *testing.T) {
	for name, erase := range map[string]func(x *fixture){
		"Purge":  func(x *fixture) { x.p.Purge() },
		"Forget": func(x *fixture) { x.p.Forget("k1") },
	} {
		for _, fail := range []bool{false, true} {
			x := newFixture(t, nil, "k1")
			release, over := abandon(t, x)
			erase(x)
			if fail {
				x.kms.set(func() { x.kms.fail = errors.New("ThrottlingException") })
			}
			// This caller joins after the erasure and waits for a
			// request of its own.
			waiting := make(chan struct{}, 8)
			joined := make(chan error, 1)
			if !fail {
				go func() { _, err := x.p.Resolve(waitSpy{context.Background(), waiting}, "k1"); joined <- err }()
				<-waiting
			}
			close(release)
			<-over
			if fail {
				if n := x.p.ResidentKeys(); n != 0 {
					t.Fatalf("%s: %d keys in memory", name, n)
				}
				x.kms.set(func() { x.kms.fail = nil })
			} else if err := <-joined; err != nil {
				t.Fatalf("%s: the caller after the erasure: %v", name, err)
			}
			if key, err := x.p.Resolve(context.Background(), "k1"); err != nil || key != x.key("k1") || x.kms.calls() != 2 {
				t.Fatalf("%s, failure %v: %v, %d requests, want 2", name, fail, err, x.kms.calls())
			}
		}
	}
}

// Without a cache the key of a request is in memory only for the callers
// that wait for it, and erased when the last one has it.
func TestRequestKeepsNoKeyWithoutACache(t *testing.T) {
	off := func(c *awskms.Config) { c.CacheDuration = -1 }
	x := newFixture(t, off, "k1")
	release, over := abandon(t, x)
	shared := x.p.SharedKey("k1")
	close(release)
	<-over
	if shared() != ([32]byte{}) || x.p.ResidentKeys() != 0 {
		t.Fatal("a request nobody waited for kept its key")
	}
	if key, err := x.p.Resolve(context.Background(), "k1"); err != nil || key != x.key("k1") || x.kms.calls() != 2 {
		t.Fatalf("%v, %d requests, want 2", err, x.kms.calls())
	}

	y := newFixture(t, off, "k1")
	y.kms.entered, y.kms.release = make(chan struct{}), make(chan struct{})
	done := make(chan error, 3)
	resolve := func(ctx context.Context) {
		key, err := y.p.Resolve(ctx, "k1")
		if err == nil && key != y.key("k1") {
			err = errors.New("another key")
		}
		done <- err
	}
	go resolve(context.Background())
	<-y.kms.entered
	waiting := make(chan struct{})
	for range 2 {
		go resolve(waitSpy{context.Background(), waiting})
		<-waiting
	}
	shared = y.p.SharedKey("k1")
	close(y.kms.release)
	for range 3 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if shared() != ([32]byte{}) {
		t.Fatal("the request kept its key after its callers had it")
	}
}

type traceKey struct{}

// The context of a request has the values of the caller's context, and an
// end of its own.
func TestRequestContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got context.Context
		x := liveFixture(t, func(c *awskms.Config) {
			inner := c.Wrapped
			c.Wrapped = func(ctx context.Context, id string) ([]byte, error) { got = ctx; return inner(ctx, id) }
		}, "k1")
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), traceKey{}, "trace"), time.Second)
		defer cancel()
		if _, err := x.p.Resolve(ctx, "k1"); err != nil {
			t.Fatal(err)
		}
		if got.Value(traceKey{}) != "trace" {
			t.Fatal("the request lost the values of the caller's context")
		}
		if end, ok := got.Deadline(); !ok || !end.Equal(time.Now().Add(awskms.DefaultRequestTimeout)) {
			t.Fatalf("the request ends at %v (%v)", end, ok)
		}
	})
}

// A request that takes too long fails for everybody who waits, is reported
// once and starts the hold. It never takes longer than the period.
func TestRequestTimeout(t *testing.T) {
	for name, c := range map[string]struct {
		cache, within, timeout, want time.Duration
	}{
		"default":                          {0, 0, 0, awskms.DefaultRequestTimeout},
		"configured":                       {0, 0, 3 * time.Second, 3 * time.Second},
		"longer than the default":          {0, 0, time.Minute, time.Minute},
		"a shorter cache period":           {2 * time.Second, 0, 0, 2 * time.Second},
		"without a cache":                  {-1, 0, time.Minute, awskms.DefaultUseWithin},
		"a shorter UseWithin":              {-1, 4 * time.Second, 0, 4 * time.Second},
		"UseWithin is unused with a cache": {0, time.Second, 0, awskms.DefaultRequestTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				x := liveFixture(t, func(cfg *awskms.Config) {
					cfg.CacheDuration, cfg.UseWithin, cfg.RequestTimeout = c.cache, c.within, c.timeout
				}, "k1")
				x.kms.release = make(chan struct{})
				began := time.Now()
				const callers = 3
				errs := make(chan error, callers)
				for range callers {
					go func() { _, err := x.p.Resolve(context.Background(), "k1"); errs <- err }()
				}
				for range callers {
					unavailable(t, "no answer", [32]byte{}, <-errs)
				}
				if took := time.Since(began); took != c.want {
					t.Fatalf("the request took %v, want %v", took, c.want)
				}
				key, err := x.p.Resolve(context.Background(), "k1")
				unavailable(t, "during the hold", key, err)
				if x.kms.calls() != 1 || len(x.causes) != 1 || !strings.Contains(x.causes[0].Error(), "time limit") || !errors.Is(x.causes[0], context.DeadlineExceeded) {
					t.Fatalf("%d requests, causes %v", x.kms.calls(), x.causes)
				}
				close(x.kms.release)
				time.Sleep(awskms.FailureHold)
				if key, err := x.p.Resolve(context.Background(), "k1"); err != nil || key != x.key("k1") {
					t.Fatalf("after the hold: %v", err)
				}
			})
		})
	}
}

// deaf is a client that does not notice the end of its context.
type deaf struct{ *fakeKMS }

func (d deaf) Decrypt(ctx context.Context, in *kms.DecryptInput, opts ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	return d.fakeKMS.Decrypt(context.WithoutCancel(ctx), in, opts...)
}

// A client that ignores its context holds no caller beyond the caller's own
// context, and no second request begins meanwhile. Its answer is used.
func TestClientThatIgnoresItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := liveFixture(t, func(c *awskms.Config) { c.Client = deaf{c.Client.(*fakeKMS)} }, "k1")
		x.kms.release = make(chan struct{})
		began := time.Now()
		for range 30 {
			if _, err := x.resolveFor(time.Second); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
		}
		if took := time.Since(began); took != 30*time.Second || x.kms.calls() != 1 {
			t.Fatalf("%v for 30 callers of a second each, %d requests", took, x.kms.calls())
		}
		close(x.kms.release)
		if key, err := x.resolveFor(time.Second); err != nil || key != x.key("k1") || x.kms.calls() != 1 {
			t.Fatalf("the answer within the period: %v, %d requests", err, x.kms.calls())
		}
	})
}

// A Wrapped or a client that panics, or ends its goroutine, fails the
// request for every caller. OnError learns where, without the value of the
// panic, and the real key can be asked for again.
func TestPanicDoesNotBlockTheKey(t *testing.T) {
	t.Setenv("GODEBUG", "panicnil=1") // recover returns nil for panic(nil)
	for name, tc := range map[string]struct {
		end    func()
		causes []string
	}{
		"panic":         {func() { panic("wrapped failed: " + detail) }, []string{"panicked", "type string", "TestPanicDoesNotBlockTheKey", "detached_test.go:"}},
		"runtime error": {func() { var none []int; _ = none[len(detail)] }, []string{"panicked", "boundsError", "TestPanicDoesNotBlockTheKey"}},
		"nil":           {func() { panic(nil) }, []string{"panicked", "TestPanicDoesNotBlockTheKey"}}, //nolint:govet // what is tested
		"Goexit":        {runtime.Goexit, []string{"runtime.Goexit"}},
	} {
		for _, abandoned := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				var broken atomic.Bool
				broken.Store(true)
				release := make(chan struct{})
				x := liveFixture(t, func(c *awskms.Config) {
					inner := c.Wrapped
					c.Wrapped = func(ctx context.Context, id string) ([]byte, error) {
						if broken.Load() {
							<-release
							tc.end()
						}
						return inner(ctx, id)
					}
				}, "k1")
				patience := time.Hour
				if abandoned {
					patience = time.Second
				}
				errs := make(chan error, 2)
				for range 2 {
					go func() { _, err := x.resolveFor(patience); errs <- err }()
				}
				time.Sleep(2 * time.Second)
				close(release)
				for range 2 {
					if err := <-errs; abandoned != errors.Is(err, context.DeadlineExceeded) || abandoned == errors.Is(err, awskms.ErrUnavailable) {
						t.Fatalf("%s: %v", name, err)
					}
				}
				synctest.Wait()
				broken.Store(false)
				key, err := x.p.Resolve(context.Background(), "k1")
				unavailable(t, "during the hold", key, err)
				if len(x.causes) != 1 || strings.Contains(x.causes[0].Error(), detail) {
					t.Fatalf("%s: causes %v", name, x.causes)
				}
				for _, part := range tc.causes {
					if !strings.Contains(x.causes[0].Error(), part) {
						t.Errorf("%s: the cause lacks %q: %v", name, part, x.causes[0])
					}
				}
				time.Sleep(awskms.FailureHold)
				if key, err := x.p.Resolve(context.Background(), "k1"); err != nil || key != x.key("k1") {
					t.Fatalf("%s: after the hold: %v", name, err)
				}
			})
		}
	}
}

// OnError may use the Provider, and the callers receive their error also
// when it panics or ends its goroutine.
func TestOnErrorRunsOutsideTheLock(t *testing.T) {
	for name, end := range map[string]func(){"returns": func() {}, "panics": func() { panic(detail) }, "exits": runtime.Goexit} {
		var x *fixture
		var inner error
		x = newFixture(t, func(c *awskms.Config) {
			c.OnError = func(id string, _ error) {
				x.p.HeldKeys()
				_, inner = x.p.Resolve(context.Background(), id)
				end()
			}
		}, "k1")
		x.kms.fail = errors.New("ThrottlingException")
		key, err := x.p.Resolve(context.Background(), "k1")
		unavailable(t, name, key, err)
		if !errors.Is(inner, awskms.ErrUnavailable) || x.kms.calls() != 1 {
			t.Fatalf("%s: a Resolve in OnError: %v, %d requests", name, inner, x.kms.calls())
		}
	}
}

// claiming is an error of a client that claims to be every other error.
type claiming struct{ asked *atomic.Int32 }

func (claiming) Error() string { return "AccessDeniedException" }

func (c claiming) Is(error) bool {
	c.asked.Add(1)
	return true
}

// The error of a client does not decide what its failure means, and its
// methods do not run while the request is settled, where a panic would end
// the process.
func TestForeignErrorIsAFailure(t *testing.T) {
	x := newFixture(t, nil, "k1")
	var asked atomic.Int32
	x.kms.fail = claiming{&asked}
	key, err := x.resolveFor(time.Second)
	unavailable(t, "the first caller", key, err)
	key, err = x.resolveFor(time.Second)
	unavailable(t, "during the hold", key, err)
	if n := x.kms.calls(); n != 1 || len(x.causes) != 1 || asked.Load() != 0 {
		t.Fatalf("%d requests, causes %v, %d calls of Is", n, x.causes, asked.Load())
	}
}

// A caller looks at the clock last: after it, nothing that can block comes
// before the key is returned, so that the key is within its period then.
func TestCallerChecksThePeriodLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := liveFixture(t, nil, "k1")
		x.kms.release = make(chan struct{})
		var waiting atomic.Pointer[func() (int, bool)]
		var seen []int
		x.p.SetClock(func() time.Time {
			if count := waiting.Load(); count != nil {
				if n, ok := (*count)(); ok {
					seen = append(seen, n)
				}
			}
			return time.Now()
		})
		done := make(chan error, 1)
		go func() { _, err := x.p.Resolve(context.Background(), "k1"); done <- err }()
		synctest.Wait()
		count := x.p.Waiting("k1")
		waiting.Store(&count)
		close(x.kms.release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(seen) != 1 || seen[0] != 0 {
			t.Fatalf("callers that still had to leave at the last look at the clock: %v", seen)
		}
	})
}

// slow is a client whose answers for one KMS key take a while.
type slow struct {
	*fakeKMS
	key  string
	wait time.Duration
}

func (s slow) Decrypt(ctx context.Context, in *kms.DecryptInput, opts ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	if *in.KeyId == s.key {
		select {
		case <-time.After(s.wait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.fakeKMS.Decrypt(ctx, in, opts...)
}

// The KMS keys share the time of a request without parts of their own: one
// that is slow is not cut off for the ones after it.
func TestSlowKMSKeyIsNotCutOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const wait = awskms.DefaultRequestTimeout - time.Second
		x := liveFixture(t, func(c *awskms.Config) {
			c.PreviousKMSKeyIDs = []string{"alias/a", "alias/b"}
			c.Client = slow{c.Client.(*fakeKMS), kmsKey, wait}
		}, "k1")
		began := time.Now()
		key, err := x.p.Resolve(context.Background(), "k1")
		if err != nil || key != x.key("k1") {
			t.Fatalf("the slow KMS key unwraps the key: %v, causes %v", err, x.causes)
		}
		if took, n := time.Since(began), x.kms.calls(); took != wait || n != 1 {
			t.Fatalf("%v, %d requests", took, n)
		}
	})
}

// explosive is an error whose text cannot be read.
type explosive struct{}

func (explosive) Error() string { panic(detail) }

// A panic in the Error method of an error of Wrapped or the client is
// reported like any other: fmt would put its value into the cause.
func TestPanicOfAnErrorHidesItsValue(t *testing.T) {
	for _, name := range []string{"Wrapped", "client"} {
		x := newFixture(t, func(c *awskms.Config) {
			if name == "Wrapped" {
				c.Wrapped = func(context.Context, string) ([]byte, error) { return nil, explosive{} }
			}
		}, "k1")
		x.kms.fail = explosive{}
		key, err := x.p.Resolve(context.Background(), "k1")
		unavailable(t, name, key, err)
		if len(x.causes) != 1 {
			t.Fatalf("%s: %d causes", name, len(x.causes))
		}
		if text := x.causes[0].Error(); strings.Contains(text, detail) || !strings.Contains(text, "panicked") {
			t.Errorf("%s: the cause is %q", name, text)
		}
	}
}

// Nobody reads the error of a KMS key when a later one unwraps the key, so an
// error whose text cannot be read does not end the search.
func TestPanicOfAnErrorDoesNotEndTheSearch(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) {
		c.KMSKeyID, c.PreviousKMSKeyIDs = newKMSKey, []string{kmsKey}
	}, "k1")
	x.kms.failKey = map[string]error{newKMSKey: explosive{}}
	key, err := x.p.Resolve(context.Background(), "k1")
	if err != nil || key != x.key("k1") {
		t.Fatalf("the previous KMS key unwraps the key: %v, causes %v", err, x.causes)
	}
}

// When every KMS key fails, OnError receives the errors of all of them, also
// when the text of one cannot be read.
func TestPanicOfAnErrorKeepsTheOthers(t *testing.T) {
	refused := errors.New("AccessDeniedException")
	for _, broken := range []string{newKMSKey, kmsKey} {
		x := newFixture(t, func(c *awskms.Config) {
			c.KMSKeyID, c.PreviousKMSKeyIDs = newKMSKey, []string{kmsKey}
		}, "k1")
		x.kms.failKey = map[string]error{newKMSKey: refused, kmsKey: refused}
		x.kms.failKey[broken] = explosive{}
		key, err := x.p.Resolve(context.Background(), "k1")
		unavailable(t, broken, key, err)
		if len(x.causes) != 1 {
			t.Fatalf("%s: %d causes", broken, len(x.causes))
		}
		text := x.causes[0].Error()
		for _, want := range []string{"AccessDeniedException", "explosive", "panicked", "detached_test.go:"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q is missing in %q", broken, want, text)
			}
		}
		if strings.Contains(text, detail) || !errors.Is(x.causes[0], refused) {
			t.Errorf("%s: the cause is %q", broken, text)
		}
	}
}

// fickle is an error that can be read once.
type fickle struct{ reads *atomic.Int32 }

func (f fickle) Error() string {
	if f.reads.Add(1) > 1 {
		panic(detail)
	}
	return "first read"
}

// formatted is an error with a format of its own.
type formatted struct{}

func (formatted) Error() string              { return "first read" }
func (formatted) Format(_ fmt.State, _ rune) { panic(detail) }

// The text of an error of Wrapped or the client is read once, by its Error
// method, and the error stays within reach of errors.Is.
func TestTextOfAnErrorIsReadOnce(t *testing.T) {
	for name, failure := range map[string]error{"fickle": fickle{new(atomic.Int32)}, "formatted": formatted{}} {
		for _, wrapped := range []bool{true, false} {
			if f, ok := failure.(fickle); ok {
				f.reads.Store(0)
			}
			x := newFixture(t, func(c *awskms.Config) {
				if wrapped {
					c.Wrapped = func(context.Context, string) ([]byte, error) { return nil, failure }
				}
			}, "k1")
			x.kms.fail = failure
			key, err := x.p.Resolve(context.Background(), "k1")
			unavailable(t, name, key, err)
			if len(x.causes) != 1 {
				t.Fatalf("%s: %d causes", name, len(x.causes))
			}
			if text := fmt.Sprint(x.causes[0]); !strings.HasSuffix(text, ": first read") || !errors.Is(x.causes[0], failure) {
				t.Errorf("%s: the cause is %q", name, text)
			}
		}
	}
}

// The time of a request counts from where the period of its key does, also
// when its goroutine starts late.
func TestRequestTimeCountsFromThePeriod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var end time.Time
		x := liveFixture(t, func(c *awskms.Config) {
			inner := c.Wrapped
			c.Wrapped = func(ctx context.Context, id string) ([]byte, error) {
				end, _ = ctx.Deadline()
				return inner(ctx, id)
			}
		}, "k1")
		const delay = 3 * time.Second
		began := time.Now()
		var looks atomic.Int32
		x.p.SetClock(func() time.Time {
			if looks.Add(1) == 1 {
				return began
			}
			return time.Now().Add(delay)
		})
		if _, err := x.p.Resolve(context.Background(), "k1"); err != nil {
			t.Fatal(err)
		}
		if got := end.Sub(began); got != awskms.DefaultRequestTimeout-delay {
			t.Fatalf("a request that started %v late may take another %v", delay, got)
		}
	})
}

// A caller whose context ends before its request begins, for example while it
// waits for the lock of the Provider, starts none.
func TestEndedContextStartsNoRequest(t *testing.T) {
	x := newFixture(t, nil, "k1")
	ctx, cancel := context.WithCancel(context.Background())
	x.p.SetClock(func() time.Time { cancel(); return x.clock.Now() }) // read under the lock
	if _, err := x.p.Resolve(ctx, "k1"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if x.p.Pending("k1") || x.p.Entries() != 0 || x.reads() != 0 || x.kms.calls() != 0 {
		t.Fatalf("a request began: %d entries, %d reads, %d calls of KMS", x.p.Entries(), x.reads(), x.kms.calls())
	}
}
