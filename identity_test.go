package reseal_test

import (
	"context"
	"sync"
	"testing"

	"github.com/moznion/go-reseal"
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
// key ID.
func TestOneKeyUnderTwoRealKeyIDs(t *testing.T) {
	ctx := context.Background()
	keys := &mapKeys{keys: map[string][32]byte{"k1": fill(1), "k2": fill(1), "k3": fill(3)}}
	e := mustEngine(t, newClock(), keys, rw("pii", "k1", 1), rw("logs", "k2", 1), rw("other", "k3", 1))
	pii, logs, other := reseal.Scope{ID: "a", KeyName: "pii"}, reseal.Scope{ID: "a", KeyName: "logs"}, reseal.Scope{ID: "a", KeyName: "other"}

	out, err := encryptOn(ctx, e, pii, []byte("v"))
	noErr(t, err)
	_, err = encryptOn(ctx, e, logs, []byte("v"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	// The others work.
	_, err = encryptOn(ctx, e, other, []byte("v"))
	noErr(t, err)
	_, err = encryptOn(ctx, e, pii, []byte("v"))
	noErr(t, err)
	// Reading is not checked: a value of the first ID opens.
	if pt, err := decryptOn(ctx, e, pii, out); err != nil || string(pt) != "v" {
		t.Fatalf("%q, %v", pt, err)
	}
	// With a key of its own the second ID seals.
	keys.set("k2", fill(2))
	_, err = encryptOn(ctx, e, logs, []byte("v"))
	noErr(t, err)
}

// An Engine does not seal with another key than the one a real key ID
// sealed with before: the generation would hold values of two keys.
func TestRealKeyIDWithAnotherKey(t *testing.T) {
	ctx := context.Background()
	keys := &mapKeys{keys: map[string][32]byte{"k1": fill(1)}}
	e := mustEngine(t, newClock(), keys, rw("pii", "k1", 1))
	scope := reseal.Scope{ID: "a", KeyName: "pii"}
	out, err := encryptOn(ctx, e, scope, []byte("v"))
	noErr(t, err)
	keys.set("k1", fill(9))
	_, err = encryptOn(ctx, e, scope, []byte("v"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	_, err = reencryptOn(ctx, e, scope, out)
	if err == nil {
		t.Fatal("Reencrypt sealed with a replaced key")
	}
	keys.set("k1", fill(1))
	_, err = encryptOn(ctx, e, scope, []byte("v"))
	noErr(t, err)
}
