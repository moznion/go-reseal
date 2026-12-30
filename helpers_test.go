package reseal_test

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
)

var (
	t0         = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	expiry     = t0.Add(time.Hour)
	emailScope = reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
)

// fakeClock is a manually advanced clock. Tests never sleep.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: t0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// fill returns a test-only key whose 32 bytes are all b.
func fill(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b
	}
	return k
}

// testKeys is a test-only KeyProvider that records its calls.
type testKeys struct {
	mu    sync.Mutex
	keys  map[string][32]byte
	calls map[string]int
	err   error
	hook  func()
}

func keysOf(m map[string]byte) *testKeys {
	k := &testKeys{keys: map[string][32]byte{}, calls: map[string]int{}}
	for id, b := range m {
		k.keys[id] = fill(b)
	}
	return k
}

func (k *testKeys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls[keyID]++
	if k.hook != nil {
		k.hook()
	}
	if k.err != nil {
		return [32]byte{}, k.err
	}
	key, ok := k.keys[keyID]
	if !ok {
		return [32]byte{}, errors.New("test: key not found")
	}
	return key, nil
}

func (k *testKeys) Calls(keyID string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls[keyID]
}

func (k *testKeys) TotalCalls() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, c := range k.calls {
		n += c
	}
	return n
}

// testBudget is a test-only finite allotment per real key ID. It records the
// number of Consume calls and of granted slots.
type testBudget struct {
	mu        sync.Mutex
	remaining map[string]int
	consumed  map[string]int
	calls     int
	hook      func()
}

func budgetOf(m map[string]int) *testBudget {
	b := &testBudget{remaining: map[string]int{}, consumed: map[string]int{}}
	for id, n := range m {
		b.remaining[id] = n
	}
	return b
}

func (b *testBudget) Consume(ctx context.Context, req reseal.UsageRequest) error {
	keyID := req.KeyID
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if req.MaxEncryptions == 0 {
		return errors.New("test: request without a declared limit")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.remaining[keyID] <= 0 {
		return errors.New("test: budget exhausted")
	}
	b.remaining[keyID]--
	b.consumed[keyID]++
	if b.hook != nil {
		b.hook()
	}
	return nil
}

func (b *testBudget) Consumed(keyID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.consumed[keyID]
}

func (b *testBudget) Calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

func rw(name, keyID string, version uint32) reseal.KeyMetadata {
	return reseal.KeyMetadata{KeyName: name, KeyID: keyID, Version: version, CanEncrypt: true, CanDecrypt: true, ExpiresAt: expiry, MaxEncryptions: 1 << 32}
}

func ro(name, keyID string, version uint32) reseal.KeyMetadata {
	return reseal.KeyMetadata{KeyName: name, KeyID: keyID, Version: version, CanDecrypt: true}
}

func mustEngine(t testing.TB, clock *fakeClock, keys reseal.KeyProvider, budget *testBudget, rows ...reseal.KeyMetadata) *reseal.Engine {
	t.Helper()
	cfg := reseal.StaticConfig{Unbound: reseal.AllowUnbound, Metadata: rows, Keys: keys}
	if budget != nil {
		cfg.Consume = budget.Consume
	}
	e, err := reseal.NewStaticWithClock(cfg, clock.Now)
	if err != nil {
		t.Fatalf("NewStatic: %v", err)
	}
	return e
}

var errorClasses = []error{
	reseal.ErrInvalidConfig, reseal.ErrInvalidScope, reseal.ErrInvalidFormat,
	reseal.ErrInvalidLength, reseal.ErrKeyUnavailable, reseal.ErrEncryptionExpired,
	reseal.ErrAuthenticationFailed, reseal.ErrUsageDenied,
	context.Canceled, context.DeadlineExceeded,
}

// classOf returns the single error class err belongs to.
func classOf(t testing.TB, err error) error {
	t.Helper()
	var found []error
	for _, c := range errorClasses {
		if errors.Is(err, c) {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("error %v matches %d classes, want exactly 1", err, len(found))
	}
	return found[0]
}

func wantErr(t testing.TB, err, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want %v", want)
	}
	if got := classOf(t, err); got != want {
		t.Fatalf("got error %v, want class %v", err, want)
	}
}

func noErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func generationOf(ciphertext []byte) uint32 { return binary.BigEndian.Uint32(ciphertext[1:5]) }
