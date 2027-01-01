package managed_test

import (
	"context"
	"sync"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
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

// An Engine does not seal with another key than the one a real key ID sealed
// with before, also after the key set switched to that ID. The same key under
// two real key IDs is not refused.
func TestRealKeysKeepTheirIdentity(t *testing.T) {
	keys := &mapKeys{keys: map[string][32]byte{"k1": {1}, "k2": {1}}}
	store := newStore(piiV1())
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: keys, KeyNames: []string{"pii"},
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
	v2 := mustEncrypt(t, e, email, "bob")
	mustDecrypt(t, e, email, v1, "alice")

	// With another key afterwards that ID does not seal.
	keys.set("k2", [32]byte{3})
	_, err = unboundtest.Encrypt(ctx, e, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	_, err = unboundtest.Reencrypt(ctx, e, email, v1)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	keys.set("k2", [32]byte{1})
	mustDecrypt(t, e, email, v2, "bob")
	mustEncrypt(t, e, email, "carol")
}
