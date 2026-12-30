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

// identities is a test-only KeyIdentityStore that several Engines share,
// as processes share a table.
type identities struct {
	mu     sync.Mutex
	prints map[string][32]byte
	owners map[[32]byte]string
	calls  []string
	fail   error
	panics bool
	wait   bool // Claim waits for the end of its context
	late   bool // Claim confirms, but only after the end of its context
}

func newIdentities() *identities {
	return &identities{prints: map[string][32]byte{}, owners: map[[32]byte]string{}}
}

func (s *identities) Claim(ctx context.Context, keyID string, print [32]byte) error {
	s.mu.Lock()
	s.calls = append(s.calls, keyID)
	fail, panics, wait, late := s.fail, s.panics, s.wait, s.late
	s.mu.Unlock()
	if panics {
		panic("test-only panic")
	}
	if wait {
		<-ctx.Done()
		return ctx.Err()
	}
	if fail != nil {
		return fail
	}
	if late {
		<-ctx.Done()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if known, ok := s.prints[keyID]; ok {
		if known != print {
			return managed.ErrKeyIdentityConflict
		}
		return nil
	}
	if owner, ok := s.owners[print]; ok && owner != keyID {
		return managed.ErrKeyIdentityConflict
	}
	s.prints[keyID], s.owners[print] = print, keyID
	return nil
}

func (s *identities) set(change func(*identities)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

func (s *identities) claimed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// identityEngine is an Engine of its own on a shared store of identities,
// with the key set at generation 1 (real key ID k1) or 2 (k2).
func identityEngine(t *testing.T, ids managed.KeyIdentityStore, keys *mapKeys, generation uint64, timeout ...time.Duration) (*managed.Engine, *counter) {
	t.Helper()
	bound := loadTimeout
	if len(timeout) == 1 {
		bound = timeout[0]
	}
	state := piiV1()
	if generation == 2 {
		state = piiV2(2)
	}
	slots := newCounter(map[string]int{"k1": 100, "k2": 100})
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: newStore(state), Keys: keys, Consume: slots.Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: bound, Identities: ids,
	}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e, slots
}

// Two processes share a store of identities. The second does not seal
// with the key of the first under another real key ID, and not with
// another key under the real key ID of the first: neither process could
// see that alone.
func TestIdentitiesAreSharedBetweenProcesses(t *testing.T) {
	ids := newIdentities()
	first, _ := identityEngine(t, ids, &mapKeys{keys: map[string][32]byte{"k1": {1}}}, 1)
	v := mustEncrypt(t, first, email, "alice")

	// Another process is given the same key as k2.
	shared, slots := identityEngine(t, ids, &mapKeys{keys: map[string][32]byte{"k1": {1}, "k2": {1}}}, 2)
	_, err := shared.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if slots.Used("k2") != 0 {
		t.Fatalf("%d slots of the refused real key ID", slots.Used("k2"))
	}
	// What was sealed stays readable: the store is asked for sealing only.
	mustDecrypt(t, shared, email, v, "alice")

	// Another process is given another key as k1.
	replaced, _ := identityEngine(t, ids, &mapKeys{keys: map[string][32]byte{"k1": {9}}}, 1)
	_, err = replaced.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)

	// A process with the same pair seals, also after a restart.
	for range 2 {
		same, _ := identityEngine(t, ids, &mapKeys{keys: map[string][32]byte{"k1": {1}}}, 1)
		mustDecrypt(t, same, email, mustEncrypt(t, same, email, "bob"), "bob")
	}
	// The first one is not disturbed.
	mustEncrypt(t, first, email, "carol")
}

// Without a store each of the two processes seals: the case the store is
// for.
func TestWithoutAStoreProcessesDoNotSeeEachOther(t *testing.T) {
	first, _ := identityEngine(t, nil, &mapKeys{keys: map[string][32]byte{"k1": {1}}}, 1)
	mustEncrypt(t, first, email, "alice")
	second, _ := identityEngine(t, nil, &mapKeys{keys: map[string][32]byte{"k1": {1}, "k2": {1}}}, 2)
	mustEncrypt(t, second, email, "bob")
}

// The store is asked once per real key ID and Engine, and not for a value
// that is only opened.
func TestTheStoreIsAskedOncePerRealKey(t *testing.T) {
	ids := newIdentities()
	keys := &mapKeys{keys: map[string][32]byte{"k1": {1}, "k2": {2}}}
	e, _ := identityEngine(t, ids, keys, 1)
	var values [][]byte
	for range 5 {
		values = append(values, mustEncrypt(t, e, email, "alice"))
	}
	for _, v := range values {
		mustDecrypt(t, e, email, v, "alice")
	}
	if got := ids.claimed(); len(got) != 1 || got[0] != "k1" {
		t.Fatalf("asked for %v, want k1 once", got)
	}
	reader, _ := identityEngine(t, ids, keys, 2)
	mustDecrypt(t, reader, email, values[0], "alice")
	if got := ids.claimed(); len(got) != 1 {
		t.Fatalf("a Decrypt asked the store: %v", got)
	}
	mustEncrypt(t, reader, email, "bob")
	if got := ids.claimed(); len(got) != 2 || got[1] != "k2" {
		t.Fatalf("asked for %v, want k1 and k2", got)
	}
}

// A store that fails, panics or does not answer confirms nothing: the
// Engine does not seal, records nothing, and asks again with the next
// call.
func TestAStoreThatDoesNotConfirm(t *testing.T) {
	for name, broken := range map[string]func(*identities){
		"error":    func(s *identities) { s.fail = errors.New("test-only: connection lost to 10.0.0.1") },
		"conflict": func(s *identities) { s.fail = managed.ErrKeyIdentityConflict },
		"panic":    func(s *identities) { s.panics = true },
		"timeout":  func(s *identities) { s.wait = true },
		// A store that does not end with its context and then confirms:
		// the answer came after LoadTimeout and is not used.
		"late": func(s *identities) { s.late = true },
	} {
		ids := newIdentities()
		ids.set(broken)
		// One question is bounded by LoadTimeout.
		e, slots := identityEngine(t, ids, &mapKeys{keys: map[string][32]byte{"k1": {1}}}, 1, 30*time.Millisecond)
		for range 2 {
			out, err := e.Encrypt(ctx, email, []byte("v"))
			if !errors.Is(err, reseal.ErrKeyUnavailable) || out != nil {
				t.Fatalf("%s: got %x, %v, want ErrKeyUnavailable", name, out, err)
			}
			// What the store said stays with the store.
			if msg := err.Error(); msg != reseal.ErrKeyUnavailable.Error()+": the identity of the real key is not confirmed" {
				t.Fatalf("%s: %q", name, msg)
			}
		}
		if got := ids.claimed(); len(got) != 2 {
			t.Fatalf("%s: asked %d times, want 2", name, len(got))
		}
		if slots.Used("k1") != 0 {
			t.Fatalf("%s: %d slots used", name, slots.Used("k1"))
		}
		// When the store answers again, the Engine seals.
		ids.set(func(s *identities) { s.fail, s.panics, s.wait, s.late = nil, false, false, false })
		mustEncrypt(t, e, email, "alice")
	}
}

// The caller's context ends the question to the store, and its error is
// the caller's.
func TestClaimEndsWithTheCallersContext(t *testing.T) {
	ids := newIdentities()
	ids.set(func(s *identities) { s.wait = true })
	e, _ := identityEngine(t, ids, &mapKeys{keys: map[string][32]byte{"k1": {1}}}, 1)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err := e.Encrypt(cctx, email, []byte("v"))
	wantIs(t, err, context.Canceled)
}

// A contradiction the Engine sees itself is refused without a question to
// the store, and leaves no record there.
func TestALocalContradictionDoesNotReachTheStore(t *testing.T) {
	ids := newIdentities()
	keys := &mapKeys{keys: map[string][32]byte{"k1": {1}}}
	e, _ := identityEngine(t, ids, keys, 1)
	mustEncrypt(t, e, email, "alice")
	keys.set("k1", [32]byte{7})
	_, err := e.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if got := ids.claimed(); len(got) != 1 {
		t.Fatalf("asked %d times, want 1", len(got))
	}
}
