package reseal_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
)

// Provider errors may carry secrets: they are neither wrapped nor quoted.
func TestProviderErrorsAreNotExposed(t *testing.T) {
	ctx := context.Background()
	secret := errors.New("TOP-SECRET-KEY-MATERIAL")
	keys := keysOf(map[string]byte{"k1": 1})
	check := func(err, want error) {
		t.Helper()
		wantErr(t, err, want)
		if errors.Is(err, secret) || strings.Contains(err.Error(), "SECRET") {
			t.Fatalf("provider error leaked: %v", err)
		}
	}
	ok := mustEngine(t, newClock(), keys, rw("pii", "k1", 1))
	ct, err := unboundtest.Encrypt(ctx, ok, emailScope, []byte("v"))
	noErr(t, err)
	keys.err = secret
	out, err := unboundtest.Encrypt(ctx, ok, emailScope, []byte("v"))
	check(err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	out, err = unboundtest.Decrypt(ctx, ok, emailScope, ct)
	check(err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	out, err = unboundtest.Reencrypt(ctx, ok, emailScope, ct)
	check(err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	// A key missing from the provider fails the operation, not the Engine.
	keys.err = nil
	missing := mustEngine(t, newClock(), keysOf(nil), rw("pii", "k1", 1))
	_, err = unboundtest.Encrypt(ctx, missing, emailScope, []byte("v"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	_, err = unboundtest.Decrypt(ctx, missing, emailScope, ct)
	wantErr(t, err, reseal.ErrKeyUnavailable)
}

// Just before the deadline encryption works; at and after it, it is refused.
// Decryption keeps working, also in a process restarted after the deadline.
func TestEncryptionDeadline(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	keys := keysOf(map[string]byte{"k1": 1})
	e := mustEngine(t, clock, keys, rw("pii", "k1", 1))

	clock.Set(expiry.Add(-time.Nanosecond))
	ct, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("before"))
	noErr(t, err)
	_, err = unboundtest.Reencrypt(ctx, e, emailScope, ct)
	noErr(t, err)

	restarted := func() *reseal.Engine { return mustEngine(t, clock, keys, rw("pii", "k1", 1)) }
	for _, now := range []time.Time{expiry, expiry.Add(time.Nanosecond), expiry.AddDate(10, 0, 0)} {
		clock.Set(now)
		for _, eng := range []*reseal.Engine{e, restarted()} {
			before := keys.TotalCalls()
			out, err := unboundtest.Encrypt(ctx, eng, emailScope, []byte("after"))
			wantErr(t, err, reseal.ErrEncryptionExpired)
			if keys.TotalCalls() != before {
				t.Fatal("an expired request reached the key provider")
			}
			if out != nil {
				t.Fatal("partial result")
			}
			keyCallsBefore := keys.TotalCalls()
			out, err = unboundtest.Reencrypt(ctx, eng, emailScope, ct)
			wantErr(t, err, reseal.ErrEncryptionExpired)
			if out != nil {
				t.Fatal("partial result")
			}
			if keys.TotalCalls() != keyCallsBefore+1 {
				t.Fatal("Reencrypt should resolve the key once, for authentication only")
			}
			pt, err := unboundtest.Decrypt(ctx, eng, emailScope, ct)
			noErr(t, err)
			if string(pt) != "before" {
				t.Fatalf("got %q", pt)
			}
			need, err := unboundtest.NeedsRotation(ctx, eng, emailScope, ct)
			noErr(t, err)
			if need {
				t.Fatal("NeedsRotation ignores the deadline")
			}
			c, err := eng.ForUnbound(emailScope)
			noErr(t, err)
			_, err = c.Encrypt(ctx, nil)
			wantErr(t, err, reseal.ErrEncryptionExpired)
		}
	}

	// Restart with the real clock and a deadline long past: reads continue.
	past, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{{KeyName: "pii", KeyID: "k1", Version: 1, Status: reseal.KeyCurrent, ExpiresAt: time.Unix(1, 0)}},
		Keys:     keys,
	})
	noErr(t, err)
	pt, err := unboundtest.Decrypt(ctx, past, emailScope, ct)
	noErr(t, err)
	if string(pt) != "before" {
		t.Fatalf("got %q", pt)
	}
	_, err = unboundtest.Encrypt(ctx, past, emailScope, nil)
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
		Metadata: rows, Keys: keysOf(map[string]byte{"k1": 1}),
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
		Metadata: []reseal.KeyMetadata{row}, Keys: keysOf(map[string]byte{"k1": 1}),
	})
	noErr(t, err)
	if !reseal.StoredExpiresAt(e2, "pii", 1).Equal(stored) {
		t.Fatal("deadlines of the same instant differ")
	}
	_, err = unboundtest.Encrypt(context.Background(), e, emailScope, nil)
	noErr(t, err)
}

// A migration loop that receives the result in its own variable keeps the
// stored value and writes nothing when Reencrypt fails for any reason.
func TestMigrationKeepsSourceOnFailure(t *testing.T) {
	bg := context.Background()
	clock := newClock()
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	source, err := unboundtest.Encrypt(bg, mustEngine(t, clock, keys, rw("pii", "k1", 1)), emailScope, []byte("alice"))
	noErr(t, err)
	e := mustEngine(t, clock, keys, ro("pii", "k1", 1), rw("pii", "k2", 2))

	store := map[string][]byte{"row": bytes.Clone(source)}
	writes := 0
	migrate := func(ctx context.Context) error {
		stored := store["row"]
		need, err := unboundtest.NeedsRotation(ctx, e, emailScope, stored)
		if err != nil || !need {
			return err
		}
		candidate, err := unboundtest.Reencrypt(ctx, e, emailScope, stored)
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
		pt, err := unboundtest.Decrypt(bg, e, emailScope, store["row"])
		noErr(t, err)
		if string(pt) != "alice" {
			t.Fatalf("got %q", pt)
		}
	}

	// The new key is not available.
	keys.mu.Lock()
	k2 := keys.keys["k2"]
	delete(keys.keys, "k2")
	keys.mu.Unlock()
	wantErr(t, migrate(bg), reseal.ErrKeyUnavailable)
	intact()
	keys.mu.Lock()
	keys.keys["k2"] = k2
	keys.mu.Unlock()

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

	// With nothing in the way the same loop migrates and writes once.
	noErr(t, migrate(bg))
	if writes != 1 || generationOf(store["row"]) != 2 {
		t.Fatalf("writes %d, generation %d", writes, generationOf(store["row"]))
	}
}

// The deadline passes while Resolve waits: the check before the seal
// refuses, also when Reencrypt resolved the key to open the value in time.
func TestDeadlinePassesWhileWaiting(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	keys := keysOf(map[string]byte{"k1": 1})
	e := mustEngine(t, clock, keys, rw("pii", "k1", 1))
	ct, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("v"))
	noErr(t, err)
	for name, tc := range map[string]struct {
		resolve int // the call of Resolve during which the deadline passes
		run     func() ([]byte, error)
	}{
		"Encrypt":   {1, func() ([]byte, error) { return unboundtest.Encrypt(ctx, e, emailScope, []byte("v")) }},
		"Reencrypt": {2, func() ([]byte, error) { return unboundtest.Reencrypt(ctx, e, emailScope, ct) }},
	} {
		clock.Set(expiry.Add(-time.Nanosecond))
		calls := 0
		keys.hook = func() {
			if calls++; calls == tc.resolve {
				clock.Set(expiry)
			}
		}
		out, err := tc.run()
		wantErr(t, err, reseal.ErrEncryptionExpired)
		if out != nil || calls != tc.resolve {
			t.Fatalf("%s: partial result, or %d keys resolved", name, calls)
		}
	}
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
	e := mustEngine(t, newClock(), keys, rw("pii", "k1", 1))
	ct, err := unboundtest.Encrypt(context.Background(), e, emailScope, []byte("v"))
	noErr(t, err)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancel2 := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer cancel2()

	for want, ctx := range map[error]context.Context{context.Canceled: canceled, context.DeadlineExceeded: expired} {
		keyCalls := keys.TotalCalls()
		out, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("v"))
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
		if keys.TotalCalls() != keyCalls {
			t.Fatal("an ended context reached the key provider")
		}
	}

	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		// The context ends while Resolve waits.
		ctx := &flipCtx{Context: context.Background()}
		keys.hook = func() { ctx.set(want) }
		out, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("v"))
		wantErr(t, err, want)
		if out != nil {
			t.Fatal("partial result")
		}
		for _, providerErr := range []error{nil, errors.New("interrupted: SECRET")} {
			ctx = &flipCtx{Context: context.Background()}
			keys.err = providerErr
			out, err = unboundtest.Decrypt(ctx, e, emailScope, ct)
			wantErr(t, err, want)
			if out != nil || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("partial result or leaked provider error: %v", err)
			}
			ctx = &flipCtx{Context: context.Background()}
			out, err = unboundtest.Reencrypt(ctx, e, emailScope, ct)
			wantErr(t, err, want)
			if out != nil {
				t.Fatal("partial result")
			}
		}
		keys.err = nil
		keys.hook = nil
	}
}

// Concurrent use of one Engine and one Cipher, for the race detector.
func TestConcurrentUse(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	e := mustEngine(t, newClock(), keys, ro("pii", "k1", 1), rw("pii", "k2", 2))
	c, err := e.ForUnbound(emailScope)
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
				ct, err = unboundtest.Reencrypt(ctx, e, emailScope, ct)
				if err != nil {
					errs <- err
					return
				}
				got, err := unboundtest.Decrypt(ctx, e, emailScope, ct)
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
		Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: zeroKeys{},
	}, newClock().Now)
	noErr(t, err)
	out, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("v"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	// Reencrypt opens with the old key and seals with the zero one.
	keys := keysOf(map[string]byte{"k1": 1, "k2": 0})
	ct, err := unboundtest.Encrypt(ctx, mustEngine(t, newClock(), keys, rw("pii", "k1", 1)), emailScope, []byte("v"))
	noErr(t, err)
	out, err = unboundtest.Reencrypt(ctx, mustEngine(t, newClock(), keys, ro("pii", "k1", 1), rw("pii", "k2", 2)), emailScope, ct)
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
}

// A value that somebody made under the key of 32 zero bytes does not open when
// the provider returns that key without an error.
func TestZeroKeyOpensNothing(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"missing": 0, "k2": 2})
	e := mustEngine(t, newClock(), keys, ro("pii", "missing", 1), rw("pii", "k2", 2))
	unbound, err := e.ForUnbound(emailScope)
	noErr(t, err)
	bound, err := e.For(emailScope, "tenant", "user")
	noErr(t, err)
	record := []reseal.Identifier{reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-42")}
	forged, forgedBound := unhex(t, zeroKeyCiphertextHex), unhex(t, zeroKeyBoundCiphertextHex)
	for name, open := range map[string]func() ([]byte, error){
		"Decrypt, unbound":   func() ([]byte, error) { return unbound.Decrypt(ctx, forged) },
		"Reencrypt, unbound": func() ([]byte, error) { return unbound.Reencrypt(ctx, forged) },
		"Decrypt, bound":     func() ([]byte, error) { return bound.Decrypt(ctx, forgedBound, record...) },
		"Reencrypt, bound":   func() ([]byte, error) { return bound.Reencrypt(ctx, forgedBound, record...) },
	} {
		t.Run(name, func(t *testing.T) {
			out, err := open()
			wantErr(t, err, reseal.ErrKeyUnavailable)
			if out != nil {
				t.Fatalf("got %x", out)
			}
		})
	}
	if keys.Calls("k2") != 0 {
		t.Fatal("Reencrypt resolved the sealing key")
	}
}
