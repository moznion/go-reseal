package managed_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
	"github.com/moznion/go-reseal/managed"
)

// mapKeys is a test-only KeyProvider whose keys the test replaces.
type mapKeys struct {
	mu     sync.Mutex
	keys   map[string][32]byte
	during func() // runs inside Resolve, before it answers
}

func (k *mapKeys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	if k.during != nil {
		k.during()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.keys[keyID], nil
}

func (k *mapKeys) set(keyID string, key [32]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys[keyID] = key
}

// engineWith returns an Engine for the key set "pii" of store.
func engineWith(t *testing.T, store *fakeStore, keys *mapKeys, clock *fakeClock) *managed.Engine {
	t.Helper()
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: keys, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// An Engine does not seal with another key than the one a real key ID sealed
// with before, also after the key set switched to that ID. The same key under
// two real key IDs is not refused.
func TestRealKeysKeepTheirIdentity(t *testing.T) {
	keys := &mapKeys{keys: map[string][32]byte{"k1": {1}, "k2": {1}}}
	store := newStore(piiV1())
	e := engineWith(t, store, keys, newClock())
	v1 := mustEncrypt(t, e, email, "alice")

	// Generation 2 names another real key ID with the same key.
	store.put(piiV2(2))
	refresh(t, e)
	v2 := mustEncrypt(t, e, email, "bob")
	mustDecrypt(t, e, email, v1, "alice")

	// With another key afterwards that ID does not seal.
	keys.set("k2", [32]byte{3})
	_, err := unboundtest.Encrypt(ctx, e, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	_, err = unboundtest.Reencrypt(ctx, e, email, v1)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	keys.set("k2", [32]byte{1})
	mustDecrypt(t, e, email, v2, "bob")
	mustEncrypt(t, e, email, "carol")
}

// A key that came while the permission to seal ended sealed nothing, so the
// real key ID is not tied to it. A key that sealed is remembered.
func TestKeyOfARefusedSealIsNotRemembered(t *testing.T) {
	right, wrong := [32]byte{1}, [32]byte{9}
	untilDeadline := farFuture.Sub(newClock().Now())
	extended := row("pii", "k1", 1, true)
	extended.ExpiresAt = farFuture.Add(time.Hour)
	for name, tc := range map[string]struct {
		during  func(t *testing.T, e *managed.Engine, store *fakeStore, clock *fakeClock)
		want    error
		restore managed.KeySetState // allows sealing again
	}{
		"lease ended": {
			func(_ *testing.T, _ *managed.Engine, _ *fakeStore, clock *fakeClock) { clock.Advance(lease) },
			managed.ErrLeaseExpired, piiV1(),
		},
		"deadline ended": {
			func(t *testing.T, e *managed.Engine, _ *fakeStore, clock *fakeClock) {
				clock.Advance(untilDeadline)
				refresh(t, e)
			},
			reseal.ErrEncryptionExpired, state("pii", 2, extended),
		},
		"revoked": {
			func(t *testing.T, e *managed.Engine, store *fakeStore, _ *fakeClock) {
				store.put(state("pii", 2, row("pii", "k1", 1, false)))
				refresh(t, e)
			},
			reseal.ErrKeyUnavailable, state("pii", 3, row("pii", "k1", 1, true)),
		},
	} {
		t.Run(name, func(t *testing.T) {
			keys := &mapKeys{keys: map[string][32]byte{"k1": wrong}}
			store, clock := newStore(piiV1()), newClock()
			e := engineWith(t, store, keys, clock)
			keys.during = func() { tc.during(t, e, store, clock) }
			_, err := unboundtest.Encrypt(ctx, e, email, []byte("v"))
			wantIs(t, err, tc.want)

			keys.during = nil
			keys.set("k1", right)
			store.put(tc.restore)
			refresh(t, e)
			mustEncrypt(t, e, email, "v")

			keys.set("k1", wrong)
			_, err = unboundtest.Encrypt(ctx, e, email, []byte("v"))
			wantIs(t, err, reseal.ErrKeyUnavailable)
		})
	}
}

// When the state is replaced while another key comes, Encrypt starts over,
// and the key of the first attempt does not stand in the way of the second.
func TestKeyOfAnAbandonedAttemptIsNotRemembered(t *testing.T) {
	keys := &mapKeys{keys: map[string][32]byte{"k1": {9}}}
	store := newStore(piiV1())
	e := engineWith(t, store, keys, newClock())
	attempts := 0
	keys.during = func() {
		attempts++
		if attempts == 1 {
			store.put(state("pii", 2, row("pii", "k1", 1, true)))
			refresh(t, e)
			return
		}
		keys.set("k1", [32]byte{1})
	}
	mustEncrypt(t, e, email, "v")
	if attempts != 2 {
		t.Fatalf("%d attempts, want 2", attempts)
	}
}

// When the key differs and the lease ended too, the error names the lease.
func TestEndedLeaseComesBeforeAnotherKey(t *testing.T) {
	keys := &mapKeys{keys: map[string][32]byte{"k1": {1}}}
	clock := newClock()
	e := engineWith(t, newStore(piiV1()), keys, clock)
	mustEncrypt(t, e, email, "v")
	keys.set("k1", [32]byte{9})
	keys.during = func() { clock.Advance(lease) }
	_, err := unboundtest.Encrypt(ctx, e, email, []byte("v"))
	wantIs(t, err, managed.ErrLeaseExpired)
}
