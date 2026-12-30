package reseal_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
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
		wantErr(t, err, reseal.ErrUsageDenied)
		if out != nil {
			t.Fatal("partial result")
		}
		out, err = e.Reencrypt(ctx, emailScope, last)
		wantErr(t, err, reseal.ErrUsageDenied)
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

// Consume is called exactly once per seal, with the real key ID and the limit
// the ledger declares for it.
func TestConsumeOncePerSeal(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var got []string
	consume := func(_ context.Context, req reseal.UsageRequest) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, fmt.Sprintf("%s/%d", req.KeyID, req.MaxEncryptions))
		return nil
	}
	current := rw("pii", "real-key-2", 2)
	current.MaxEncryptions = 12345
	e, err := reseal.NewStaticWithClock(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), current},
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
	if strings.Join(got, ",") != "real-key-2/12345,real-key-2/12345" {
		t.Fatalf("Consume calls %v", got)
	}
}

// Provider errors may carry secrets: they are neither wrapped nor quoted.
func TestProviderErrorsAreNotExposed(t *testing.T) {
	ctx := context.Background()
	secret := errors.New("TOP-SECRET-KEY-MATERIAL")
	keys := keysOf(map[string]byte{"k1": 1})
	budget := budgetOf(map[string]int{"k1": 10})
	failing := func(context.Context, reseal.UsageRequest) error { return secret }
	e, err := reseal.NewStaticWithClock(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: keys, Consume: failing,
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
	check(err, reseal.ErrUsageDenied)
	if out != nil {
		t.Fatal("partial result")
	}

	ok := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1))
	ct, err := ok.Encrypt(ctx, emailScope, []byte("v"))
	noErr(t, err)
	before := budget.Calls()
	keys.err = secret
	out, err = ok.Encrypt(ctx, emailScope, []byte("v"))
	check(err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	out, err = ok.Decrypt(ctx, emailScope, ct)
	check(err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	out, err = ok.Reencrypt(ctx, emailScope, ct)
	check(err, reseal.ErrKeyUnavailable)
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
	wantErr(t, err, reseal.ErrKeyUnavailable)
	_, err = missing.Decrypt(ctx, emailScope, ct)
	wantErr(t, err, reseal.ErrKeyUnavailable)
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

	restarted := func() *reseal.Engine { return mustEngine(t, clock, keys, budget, rw("pii", "k1", 1)) }
	for _, now := range []time.Time{expiry, expiry.Add(time.Nanosecond), expiry.AddDate(10, 0, 0)} {
		clock.Set(now)
		for _, eng := range []*reseal.Engine{e, restarted()} {
			out, err := eng.Encrypt(ctx, emailScope, []byte("after"))
			wantErr(t, err, reseal.ErrEncryptionExpired)
			if out != nil {
				t.Fatal("partial result")
			}
			keyCallsBefore := keys.TotalCalls()
			out, err = eng.Reencrypt(ctx, emailScope, ct)
			wantErr(t, err, reseal.ErrEncryptionExpired)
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
			wantErr(t, err, reseal.ErrEncryptionExpired)
		}
	}
	if budget.Consumed("k1") != consumed || budget.Calls() != calls {
		t.Fatal("expired requests reached the budget")
	}

	// Restart with the real clock and a deadline long past: reads continue.
	past, err := reseal.NewStatic(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{{KeyName: "pii", KeyID: "k1", Version: 1, CanEncrypt: true, CanDecrypt: true, ExpiresAt: time.Unix(1, 0), MaxEncryptions: 1}},
		Keys:     keys, Consume: budget.Consume,
	})
	noErr(t, err)
	pt, err := past.Decrypt(ctx, emailScope, ct)
	noErr(t, err)
	if string(pt) != "before" {
		t.Fatalf("got %q", pt)
	}
	_, err = past.Encrypt(ctx, emailScope, nil)
	wantErr(t, err, reseal.ErrEncryptionExpired)
}

// A deadline built with time.Now().Add carries a monotonic clock reading. The
// Engine keeps the wall-clock instant only, like a deadline read from
// configuration, and leaves the caller's value alone.
func TestDeadlineIsWallClock(t *testing.T) {
	withMonotonic := time.Now().Add(time.Hour)
	// Time.String prints " m=" only for a value with a monotonic reading.
	monotonic := func(v time.Time) bool { return strings.Contains(v.String(), " m=") }
	if !monotonic(withMonotonic) {
		t.Skip("the clock of this platform has no monotonic reading")
	}
	row := rw("pii", "k1", 1)
	row.ExpiresAt = withMonotonic
	rows := []reseal.KeyMetadata{row}
	e, err := reseal.NewStatic(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: rows, Keys: keysOf(map[string]byte{"k1": 1}), Consume: budgetOf(map[string]int{"k1": 1}).Consume,
	})
	noErr(t, err)
	stored := reseal.StoredExpiresAt(e, "pii", 1)
	if monotonic(stored) || !stored.Equal(withMonotonic) {
		t.Fatalf("stored deadline %v, want the wall-clock instant of %v", stored, withMonotonic)
	}
	if !monotonic(rows[0].ExpiresAt) {
		t.Fatal("NewStatic changed the caller's ledger")
	}
	// The same instant read from configuration gives the same stored value.
	fromConfig, err := time.Parse(time.RFC3339Nano, withMonotonic.Format(time.RFC3339Nano))
	noErr(t, err)
	row.ExpiresAt = fromConfig
	e2, err := reseal.NewStatic(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{row}, Keys: keysOf(map[string]byte{"k1": 1}), Consume: budgetOf(nil).Consume,
	})
	noErr(t, err)
	if !reseal.StoredExpiresAt(e2, "pii", 1).Equal(stored) {
		t.Fatal("deadlines of the same instant differ")
	}
	_, err = e.Encrypt(context.Background(), emailScope, nil)
	noErr(t, err)
}

// A migration loop that receives the result in its own variable keeps the
// stored value and writes nothing when Reencrypt fails for any reason.
func TestMigrationKeepsSourceOnFailure(t *testing.T) {
	bg := context.Background()
	clock := newClock()
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	budget := budgetOf(map[string]int{"k1": 1, "k2": 1})
	source, err := mustEngine(t, clock, keys, budget, rw("pii", "k1", 1)).Encrypt(bg, emailScope, []byte("alice"))
	noErr(t, err)
	e := mustEngine(t, clock, keys, budget, ro("pii", "k1", 1), rw("pii", "k2", 2))

	store := map[string][]byte{"row": bytes.Clone(source)}
	writes := 0
	migrate := func(ctx context.Context) error {
		stored := store["row"]
		need, err := e.NeedsRotation(ctx, emailScope, stored)
		if err != nil || !need {
			return err
		}
		candidate, err := e.Reencrypt(ctx, emailScope, stored)
		if err != nil {
			if candidate != nil {
				t.Fatal("partial result")
			}
			return err
		}
		store["row"] = candidate
		writes++
		return nil
	}
	intact := func() {
		t.Helper()
		if writes != 0 || !bytes.Equal(store["row"], source) {
			t.Fatal("a failed migration changed the store")
		}
		pt, err := e.Decrypt(bg, emailScope, store["row"])
		noErr(t, err)
		if string(pt) != "alice" {
			t.Fatalf("got %q", pt)
		}
	}

	// Usage refused: the only slot of the new key is spent elsewhere.
	_, err = e.Encrypt(bg, emailScope, nil)
	noErr(t, err)
	wantErr(t, migrate(bg), reseal.ErrUsageDenied)
	intact()

	// Context ended.
	canceled, cancel := context.WithCancel(bg)
	cancel()
	wantErr(t, migrate(canceled), context.Canceled)
	intact()

	// Deadline reached.
	clock.Set(expiry)
	wantErr(t, migrate(bg), reseal.ErrEncryptionExpired)
	intact()
	clock.Set(t0)

	// Authentication failed: the damaged record is kept for inspection.
	store["row"][len(store["row"])-1] ^= 1
	damaged := bytes.Clone(store["row"])
	wantErr(t, migrate(bg), reseal.ErrAuthenticationFailed)
	if writes != 0 || !bytes.Equal(store["row"], damaged) {
		t.Fatal("a failed migration changed the store")
	}
	store["row"] = bytes.Clone(source)

	// With a slot available the same loop migrates and writes once.
	budget.mu.Lock()
	budget.remaining["k2"] = 1
	budget.mu.Unlock()
	noErr(t, migrate(bg))
	if writes != 1 || generationOf(store["row"]) != 2 {
		t.Fatalf("writes %d, generation %d", writes, generationOf(store["row"]))
	}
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
		wantErr(t, err, reseal.ErrEncryptionExpired)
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
		wantErr(t, err, reseal.ErrEncryptionExpired)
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
	refusing, err := reseal.NewStaticWithClock(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: keys,
		Consume: func(context.Context, reseal.UsageRequest) error {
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
			_, err := e.Encrypt(ctx, reseal.Scope{ID: "account.phone.v1", KeyName: "pii"}, nil)
			return err
		},
		func() error {
			_, err := e.Encrypt(ctx, reseal.Scope{ID: "invoice.address.v1", KeyName: "billing"}, nil)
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
		wantErr(t, err, reseal.ErrUsageDenied)
	}
	if ok != n || budget.Consumed("shared") != n {
		t.Fatalf("succeeded %d, consumed %d, want %d", ok, budget.Consumed("shared"), n)
	}
	// Another real key is unaffected.
	_, err := replaced.Encrypt(ctx, reseal.Scope{ID: "log.actor.v1", KeyName: "audit"}, nil)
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
		bound, err := e.For(reseal.Scope{ID: "account.email.v1", KeyName: "pii2"})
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
			wantErr(t, err, reseal.ErrUsageDenied)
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

// zeroKeys is a KeyProvider with the mistake of returning no error for a key
// it does not have.
type zeroKeys struct{}

func (zeroKeys) Resolve(context.Context, string) ([32]byte, error) { return [32]byte{}, nil }

// A provider that returns the key of 32 zero bytes without an error does not
// get a value sealed under it.
func TestZeroKeyIsRefused(t *testing.T) {
	ctx := context.Background()
	e, err := reseal.NewStaticWithClock(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: zeroKeys{},
		Consume: func(context.Context, reseal.UsageRequest) error { return nil },
	}, newClock().Now)
	noErr(t, err)
	out, err := e.Encrypt(ctx, emailScope, []byte("v"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	// Reencrypt opens with the old key and seals with the zero one.
	keys := keysOf(map[string]byte{"k1": 1, "k2": 0})
	budget := budgetOf(map[string]int{"k1": 10, "k2": 10})
	ct, err := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1)).Encrypt(ctx, emailScope, []byte("v"))
	noErr(t, err)
	before := budget.Calls()
	out, err = mustEngine(t, newClock(), keys, budget, ro("pii", "k1", 1), rw("pii", "k2", 2)).Reencrypt(ctx, emailScope, ct)
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if out != nil || budget.Calls() != before {
		t.Fatal("partial result, or a slot was spent")
	}
}
