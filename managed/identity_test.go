package managed_test

import (
	"context"
	"sync"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// mapKeys is a test-only KeyProvider whose keys the test replaces.
type mapKeys struct {
	mu   sync.Mutex
	keys map[string][32]byte
}

func (k *mapKeys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.keys[keyID], nil
}

func (k *mapKeys) set(keyID string, key [32]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys[keyID] = key
}

// An Engine does not seal with a key that it sealed with under another real
// key ID, also when the key set switches to that ID later, and not with
// another key than the one a real key ID sealed with before.
func TestRealKeysKeepTheirIdentity(t *testing.T) {
	keys := &mapKeys{keys: map[string][32]byte{"k1": {1}, "k2": {1}}}
	store := newStore(piiV1())
	slots := newCounter(map[string]int{"k1": 10, "k2": 10})
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: keys, Consume: slots.Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	v1 := mustEncrypt(t, e, email, "alice")

	// Generation 2 names another real key ID with the same key.
	store.put(piiV2(2))
	refresh(t, e)
	_, err = e.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	_, err = e.Reencrypt(ctx, email, v1)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if slots.Used("k2") != 0 {
		t.Fatalf("%d slots of the refused real key ID", slots.Used("k2"))
	}
	mustDecrypt(t, e, email, v1, "alice")

	// With a key of its own it seals; with another key afterwards it does
	// not.
	keys.set("k2", [32]byte{2})
	v2 := mustEncrypt(t, e, email, "bob")
	keys.set("k2", [32]byte{3})
	_, err = e.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	keys.set("k2", [32]byte{2})
	mustDecrypt(t, e, email, v2, "bob")
	mustEncrypt(t, e, email, "carol")
}
