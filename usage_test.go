package colseal_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-colseal"
)

// The Nth request succeeds, the N+1st is refused, and slots are never
// returned: a refused or failed request does not make room for another.
func TestBudgetBoundary(t *testing.T) {
	ctx := context.Background()
	const n = 5
	keys := keysOf(map[string]byte{"k1": 1})
	budget := budgetOf(map[string]int{"k1": n})
	e := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1))
	var last []byte
	for i := range n {
		ct, err := e.Encrypt(ctx, emailScope, []byte("v"))
		if err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
		last = ct
	}
	for range 3 {
		out, err := e.Encrypt(ctx, emailScope, []byte("v"))
		wantErr(t, err, colseal.ErrUsageDenied)
		if out != nil {
			t.Fatal("partial result")
		}
		out, err = e.Reencrypt(ctx, emailScope, last)
		wantErr(t, err, colseal.ErrUsageDenied)
		if out != nil {
			t.Fatal("partial result")
		}
	}
	if got := budget.Consumed("k1"); got != n {
		t.Fatalf("consumed %d, want %d", got, n)
	}
	if got := budget.Calls(); got != n+6 {
		t.Fatalf("Consume calls %d, want %d", got, n+6)
	}
	// Decryption needs no budget.
	_, err := e.Decrypt(ctx, emailScope, last)
	noErr(t, err)
	_, err = e.NeedsRotation(ctx, emailScope, last)
	noErr(t, err)
	if got := budget.Calls(); got != n+6 {
		t.Fatalf("Consume calls %d after reads, want %d", got, n+6)
	}
}

// Consume is called exactly once per seal, with the real key ID.
func TestConsumeOncePerSeal(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var got []string
	consume := func(_ context.Context, keyID string) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, keyID)
		return nil
	}
	e, err := colseal.NewStaticWithClock(colseal.StaticConfig{
		Metadata: []colseal.KeyMetadata{ro("pii", "k1", 1), rw("pii", "real-key-2", 2)},
		Keys:     keysOf(map[string]byte{"k1": 1, "real-key-2": 2}),
		Consume:  consume,
	}, newClock().Now)
	noErr(t, err)
	ct, err := e.Encrypt(ctx, emailScope, nil)
	noErr(t, err)
	_, err = e.Reencrypt(ctx, emailScope, ct)
	noErr(t, err)
	_, err = e.Decrypt(ctx, emailScope, ct)
	noErr(t, err)
	if strings.Join(got, ",") != "real-key-2,real-key-2" {
		t.Fatalf("Consume calls %v", got)
	}
}

// Provider errors may carry secrets: they are neither wrapped nor quoted.
func TestProviderErrorsAreNotExposed(t *testing.T) {
	ctx := context.Background()
	secret := errors.New("TOP-SECRET-KEY-MATERIAL")
	keys := keysOf(map[string]byte{"k1": 1})
	budget := budgetOf(map[string]int{"k1": 10})
	failing := func(context.Context, string) error { return secret }
	e, err := colseal.NewStaticWithClock(colseal.StaticConfig{
		Metadata: []colseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: keys, Consume: failing,
	}, newClock().Now)
	noErr(t, err)
	check := func(err, want error) {
		t.Helper()
		wantErr(t, err, want)
		if errors.Is(err, secret) || strings.Contains(err.Error(), "SECRET") {
			t.Fatalf("provider error leaked: %v", err)
		}
	}
	out, err := e.Encrypt(ctx, emailScope, []byte("v"))
	check(err, colseal.ErrUsageDenied)
	if out != nil {
		t.Fatal("partial result")
	}

	ok := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1))
	ct, err := ok.Encrypt(ctx, emailScope, []byte("v"))
	noErr(t, err)
	before := budget.Calls()
	keys.err = secret
	out, err = ok.Encrypt(ctx, emailScope, []byte("v"))
	check(err, colseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	out, err = ok.Decrypt(ctx, emailScope, ct)
	check(err, colseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	out, err = ok.Reencrypt(ctx, emailScope, ct)
	check(err, colseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	if budget.Calls() != before {
		t.Fatal("a key failure consumed budget")
	}
	// A key missing from the provider fails the operation, not the Engine.
	keys.err = nil
	missing := mustEngine(t, newClock(), keysOf(nil), budget, rw("pii", "k1", 1))
	_, err = missing.Encrypt(ctx, emailScope, []byte("v"))
	wantErr(t, err, colseal.ErrKeyUnavailable)
	_, err = missing.Decrypt(ctx, emailScope, ct)
	wantErr(t, err, colseal.ErrKeyUnavailable)
	if budget.Calls() != before {
		t.Fatal("a missing key consumed budget")
	}
}

// Just before the deadline encryption works; at and after it, it is refused.
// Decryption keeps working, also in a process restarted after the deadline.
func TestEncryptionDeadline(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	keys := keysOf(map[string]byte{"k1": 1})
	budget := budgetOf(map[string]int{"k1": 100})
	e := mustEngine(t, clock, keys, budget, rw("pii", "k1", 1))

	clock.Set(expiry.Add(-time.Nanosecond))
	ct, err := e.Encrypt(ctx, emailScope, []byte("before"))
	noErr(t, err)
	_, err = e.Reencrypt(ctx, emailScope, ct)
	noErr(t, err)
	consumed, calls := budget.Consumed("k1"), budget.Calls()

	restarted := func() *colseal.Engine { return mustEngine(t, clock, keys, budget, rw("pii", "k1", 1)) }
	for _, now := range []time.Time{expiry, expiry.Add(time.Nanosecond), expiry.AddDate(10, 0, 0)} {
		clock.Set(now)
		for _, eng := range []*colseal.Engine{e, restarted()} {
			out, err := eng.Encrypt(ctx, emailScope, []byte("after"))
			wantErr(t, err, colseal.ErrEncryptionExpired)
			if out != nil {
				t.Fatal("partial result")
			}
			keyCallsBefore := keys.TotalCalls()
			out, err = eng.Reencrypt(ctx, emailScope, ct)
			wantErr(t, err, colseal.ErrEncryptionExpired)
			if out != nil {
				t.Fatal("partial result")
			}
			if keys.TotalCalls() != keyCallsBefore+1 {
				t.Fatal("Reencrypt should resolve the key once, for authentication only")
			}
			pt, err := eng.Decrypt(ctx, emailScope, ct)
			noErr(t, err)
			if string(pt) != "before" {
				t.Fatalf("got %q", pt)
			}
			need, err := eng.NeedsRotation(ctx, emailScope, ct)
			noErr(t, err)
			if need {
				t.Fatal("NeedsRotation ignores the deadline")
			}
			c, err := eng.For(emailScope)
			noErr(t, err)
			_, err = c.Encrypt(ctx, nil)
			wantErr(t, err, colseal.ErrEncryptionExpired)
		}
	}
	if budget.Consumed("k1") != consumed || budget.Calls() != calls {
		t.Fatal("expired requests reached the budget")
	}

	// Restart with the real clock and a deadline long past: reads continue.
	past, err := colseal.NewStatic(colseal.StaticConfig{
		Metadata: []colseal.KeyMetadata{{KeyName: "pii", KeyID: "k1", Version: 1, CanEncrypt: true, CanDecrypt: true, ExpiresAt: time.Unix(1, 0)}},
		Keys:     keys, Consume: budget.Consume,
	})
	noErr(t, err)
	pt, err := past.Decrypt(ctx, emailScope, ct)
	noErr(t, err)
	if string(pt) != "before" {
		t.Fatalf("got %q", pt)
	}
	_, err = past.Encrypt(ctx, emailScope, nil)
	wantErr(t, err, colseal.ErrEncryptionExpired)
}

// The deadline passes while Consume or Resolve waits. After Consume the slot
// stays spent; after Resolve no slot is requested.
func TestDeadlinePassesWhileWaiting(t *testing.T) {
	ctx := context.Background()
	t.Run("in Consume", func(t *testing.T) {
		clock := newClock()
		keys := keysOf(map[string]byte{"k1": 1})
		budget := budgetOf(map[string]int{"k1": 2})
		e := mustEngine(t, clock, keys, budget, rw("pii", "k1", 1))
		ct, err := e.Encrypt(ctx, emailScope, []byte("v"))
		noErr(t, err)
		clock.Set(expiry.Add(-time.Nanosecond))
		budget.hook = func() { clock.Set(expiry) }
		out, err := e.Reencrypt(ctx, emailScope, ct)
		wantErr(t, err, colseal.ErrEncryptionExpired)
		if out != nil {
			t.Fatal("partial result")
		}
		if budget.Consumed("k1") != 2 {
			t.Fatalf("consumed %d, want 2: the slot is not returned", budget.Consumed("k1"))
		}
	})
	t.Run("in Resolve", func(t *testing.T) {
		clock := newClock()
		keys := keysOf(map[string]byte{"k1": 1})
		budget := budgetOf(map[string]int{"k1": 2})
		e := mustEngine(t, clock, keys, budget, rw("pii", "k1", 1))
		keys.hook = func() { clock.Set(expiry) }
		out, err := e.Encrypt(ctx, emailScope, []byte("v"))
		wantErr(t, err, colseal.ErrEncryptionExpired)
		if out != nil || budget.Calls() != 0 {
			t.Fatal("expired request reached the budget")
		}
	})
}

// flipCtx is a context whose state the test switches at a chosen moment.
type flipCtx struct {
	context.Context
	mu  sync.Mutex
	err error
}

func (c *flipCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *flipCtx) set(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
}

func TestContext(t *testing.T) {
	keys := keysOf(map[string]byte{"k1": 1})
	budget := budgetOf(map[string]int{"k1": 100})
	e := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1))
	ct, err := e.Encrypt(context.Background(), emailScope, []byte("v"))
	noErr(t, err)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancel2 := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer cancel2()

	for want, ctx := range map[error]context.Context{context.Canceled: canceled, context.DeadlineExceeded: expired} {
		calls, keyCalls := budget.Calls(), keys.TotalCalls()
		out, err := e.Encrypt(ctx, emailScope, []byte("v"))
		wantErr(t, err, want)
		if out != nil {
			t.Fatal("partial result")
		}
		for _, op := range decryptOps(e) {
			out, err := op.run(ctx, ct)
			wantErr(t, err, want)
			if out != nil {
				t.Fatalf("%s: partial result", op.name)
			}
		}
		if budget.Calls() != calls || keys.TotalCalls() != keyCalls {
			t.Fatal("an ended context reached the key provider or the budget")
		}
	}

	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		// The context ends while Consume waits: the slot stays spent.
		ctx := &flipCtx{Context: context.Background()}
		consumed := budget.Consumed("k1")
		budget.hook = func() { ctx.set(want) }
		out, err := e.Encrypt(ctx, emailScope, []byte("v"))
		wantErr(t, err, want)
		if out != nil {
			t.Fatal("partial result")
		}
		if budget.Consumed("k1") != consumed+1 {
			t.Fatal("the slot consumed before cancellation must not be returned")
		}
		budget.hook = nil

		// The context ends while Resolve waits: nothing is consumed.
		ctx = &flipCtx{Context: context.Background()}
		calls := budget.Calls()
		keys.hook = func() { ctx.set(want) }
		out, err = e.Encrypt(ctx, emailScope, []byte("v"))
		wantErr(t, err, want)
		if out != nil {
			t.Fatal("partial result")
		}
		for _, providerErr := range []error{nil, errors.New("interrupted: SECRET")} {
			ctx = &flipCtx{Context: context.Background()}
			keys.err = providerErr
			out, err = e.Decrypt(ctx, emailScope, ct)
			wantErr(t, err, want)
			if out != nil || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("partial result or leaked provider error: %v", err)
			}
			ctx = &flipCtx{Context: context.Background()}
			out, err = e.Reencrypt(ctx, emailScope, ct)
			wantErr(t, err, want)
			if out != nil {
				t.Fatal("partial result")
			}
		}
		keys.err = nil
		if budget.Calls() != calls {
			t.Fatal("cancellation during Resolve reached the budget")
		}
		keys.hook = nil
	}

	// Consume itself reports the cancellation.
	ctx := &flipCtx{Context: context.Background()}
	refusing, err := colseal.NewStaticWithClock(colseal.StaticConfig{
		Metadata: []colseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: keys,
		Consume: func(context.Context, string) error {
			ctx.set(context.Canceled)
			return errors.New("interrupted: SECRET")
		},
	}, newClock().Now)
	noErr(t, err)
	_, err = refusing.Encrypt(ctx, emailScope, nil)
	wantErr(t, err, context.Canceled)
	if strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("provider error leaked: %v", err)
	}
}

// Scopes, key sets and Engines that use the same real key draw on one budget.
func TestSharedRealKeyBudget(t *testing.T) {
	ctx := context.Background()
	const n = 7
	clock := newClock()
	keys := keysOf(map[string]byte{"shared": 1, "k2": 2})
	budget := budgetOf(map[string]int{"shared": n, "k2": 100})
	e := mustEngine(t, clock, keys, budget, rw("pii", "shared", 1), rw("billing", "shared", 4))
	// A replaced ledger: the same real key stays current under a later
	// deployment, next to a new key set.
	replaced := mustEngine(t, clock, keys, budget, rw("pii", "shared", 1), rw("audit", "k2", 1))

	writers := []func() error{
		func() error { _, err := e.Encrypt(ctx, emailScope, nil); return err },
		func() error {
			_, err := e.Encrypt(ctx, colseal.Scope{ID: "account.phone.v1", KeyName: "pii"}, nil)
			return err
		},
		func() error {
			_, err := e.Encrypt(ctx, colseal.Scope{ID: "invoice.address.v1", KeyName: "billing"}, nil)
			return err
		},
		func() error { _, err := replaced.Encrypt(ctx, emailScope, nil); return err },
	}
	ok := 0
	for i := range 3 * n {
		err := writers[i%len(writers)]()
		if err == nil {
			ok++
			continue
		}
		wantErr(t, err, colseal.ErrUsageDenied)
	}
	if ok != n || budget.Consumed("shared") != n {
		t.Fatalf("succeeded %d, consumed %d, want %d", ok, budget.Consumed("shared"), n)
	}
	// Another real key is unaffected.
	_, err := replaced.Encrypt(ctx, colseal.Scope{ID: "log.actor.v1", KeyName: "audit"}, nil)
	noErr(t, err)
	if budget.Consumed("k2") != 1 {
		t.Fatalf("consumed k2=%d, want 1", budget.Consumed("k2"))
	}
}

// Many writers race for the last slots: successes equal the allotment.
func TestConcurrentLastSlot(t *testing.T) {
	ctx := context.Background()
	for _, slots := range []int{1, 3} {
		const workers = 64
		keys := keysOf(map[string]byte{"k1": 1})
		budget := budgetOf(map[string]int{"k1": slots})
		e := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1), rw("pii2", "k1", 1))
		bound, err := e.For(colseal.Scope{ID: "account.email.v1", KeyName: "pii2"})
		noErr(t, err)
		seed, err := mustEngine(t, newClock(), keys, budgetOf(map[string]int{"k1": 1}), rw("pii", "k1", 1)).Encrypt(ctx, emailScope, []byte("seed"))
		noErr(t, err)

		start := make(chan struct{})
		results := make(chan error, workers)
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				var out []byte
				var err error
				switch i % 3 {
				case 0:
					out, err = e.Encrypt(ctx, emailScope, []byte("v"))
				case 1:
					out, err = bound.Encrypt(ctx, []byte("v"))
				default:
					out, err = e.Reencrypt(ctx, emailScope, seed)
				}
				if (err == nil) == (out == nil) {
					err = errors.New("result and error disagree")
				}
				results <- err
			}()
		}
		close(start)
		wg.Wait()
		close(results)
		ok := 0
		for err := range results {
			if err == nil {
				ok++
				continue
			}
			wantErr(t, err, colseal.ErrUsageDenied)
		}
		if ok != slots || budget.Consumed("k1") != slots || budget.Calls() != workers {
			t.Fatalf("slots %d: succeeded %d, consumed %d, calls %d", slots, ok, budget.Consumed("k1"), budget.Calls())
		}
	}
}

// Concurrent use of one Engine and one Cipher, for the race detector.
func TestConcurrentUse(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	budget := budgetOf(map[string]int{"k2": 1 << 20})
	e := mustEngine(t, newClock(), keys, budget, ro("pii", "k1", 1), rw("pii", "k2", 2))
	c, err := e.For(emailScope)
	noErr(t, err)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for w := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pt := []byte{byte(w), 1, 2, 3}
			for range 50 {
				ct, err := c.Encrypt(ctx, pt)
				if err != nil {
					errs <- err
					return
				}
				ct, err = e.Reencrypt(ctx, emailScope, ct)
				if err != nil {
					errs <- err
					return
				}
				got, err := e.Decrypt(ctx, emailScope, ct)
				if err != nil || string(got) != string(pt) {
					errs <- errors.New("round trip failed")
					return
				}
				if _, err := c.NeedsRotation(ctx, ct); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if budget.Consumed("k2") != 16*50*2 {
		t.Fatalf("consumed %d, want %d", budget.Consumed("k2"), 16*50*2)
	}
}
