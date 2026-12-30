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

// The limit is counted per real key ID. An Engine does not seal with a key
// that it sealed with under another real key ID: the two IDs would have a
// count each for the one key.
func TestOneKeyUnderTwoRealKeyIDs(t *testing.T) {
	ctx := context.Background()
	keys := &mapKeys{keys: map[string][32]byte{"k1": fill(1), "k2": fill(1), "k3": fill(3)}}
	budget := budgetOf(map[string]int{"k1": 10, "k2": 10, "k3": 10})
	e := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1), rw("logs", "k2", 1), rw("other", "k3", 1))
	pii, logs, other := reseal.Scope{ID: "a", KeyName: "pii"}, reseal.Scope{ID: "a", KeyName: "logs"}, reseal.Scope{ID: "a", KeyName: "other"}

	out, err := e.Encrypt(ctx, pii, []byte("v"))
	noErr(t, err)
	_, err = e.Encrypt(ctx, logs, []byte("v"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	// Nothing of the refused key set was spent, and the others work.
	if budget.Consumed("k2") != 0 {
		t.Fatalf("%d slots of the refused real key ID", budget.Consumed("k2"))
	}
	_, err = e.Encrypt(ctx, other, []byte("v"))
	noErr(t, err)
	_, err = e.Encrypt(ctx, pii, []byte("v"))
	noErr(t, err)
	// Reading needs no count: a value of the first ID opens.
	if pt, err := e.Decrypt(ctx, pii, out); err != nil || string(pt) != "v" {
		t.Fatalf("%q, %v", pt, err)
	}
	// With a key of its own the second ID seals.
	keys.set("k2", fill(2))
	_, err = e.Encrypt(ctx, logs, []byte("v"))
	noErr(t, err)
}

// An Engine does not seal with another key than the one a real key ID
// sealed with before: the generation would hold values of two keys.
func TestRealKeyIDWithAnotherKey(t *testing.T) {
	ctx := context.Background()
	keys := &mapKeys{keys: map[string][32]byte{"k1": fill(1)}}
	budget := budgetOf(map[string]int{"k1": 10})
	e := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1))
	scope := reseal.Scope{ID: "a", KeyName: "pii"}
	out, err := e.Encrypt(ctx, scope, []byte("v"))
	noErr(t, err)
	keys.set("k1", fill(9))
	_, err = e.Encrypt(ctx, scope, []byte("v"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	_, err = e.Reencrypt(ctx, scope, out)
	if err == nil {
		t.Fatal("Reencrypt sealed with a replaced key")
	}
	if budget.Consumed("k1") != 1 {
		t.Fatalf("%d slots, want the 1 of the first value", budget.Consumed("k1"))
	}
	keys.set("k1", fill(1))
	_, err = e.Encrypt(ctx, scope, []byte("v"))
	noErr(t, err)
}
