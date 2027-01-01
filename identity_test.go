package reseal_test

import (
	"context"
	"sync"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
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

// An Engine seals with one key under two real key IDs, and the values of the
// two key sets stay apart.
func TestOneKeyUnderTwoRealKeyIDs(t *testing.T) {
	ctx := context.Background()
	keys := &mapKeys{keys: map[string][32]byte{"k1": fill(1), "k2": fill(1)}}
	e := mustEngine(t, newClock(), keys, rw("pii", "k1", 1), rw("logs", "k2", 1))
	pii, logs := reseal.Scope{ID: "a", KeyName: "pii"}, reseal.Scope{ID: "a", KeyName: "logs"}

	for _, tt := range []struct{ scope, other reseal.Scope }{{pii, logs}, {logs, pii}} {
		out, err := unboundtest.Encrypt(ctx, e, tt.scope, []byte("v"))
		noErr(t, err)
		if pt, err := unboundtest.Decrypt(ctx, e, tt.scope, out); err != nil || string(pt) != "v" {
			t.Fatalf("%s: %q, %v", tt.scope.KeyName, pt, err)
		}
		_, err = unboundtest.Decrypt(ctx, e, tt.other, out)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
}

// An Engine does not seal with another key than the one a real key ID
// came with at an earlier encryption: the generation would hold values of two keys.
func TestRealKeyIDWithAnotherKey(t *testing.T) {
	ctx := context.Background()
	keys := &mapKeys{keys: map[string][32]byte{"k1": fill(1)}}
	e := mustEngine(t, newClock(), keys, rw("pii", "k1", 1))
	scope := reseal.Scope{ID: "a", KeyName: "pii"}
	out, err := unboundtest.Encrypt(ctx, e, scope, []byte("v"))
	noErr(t, err)
	keys.set("k1", fill(9))
	_, err = unboundtest.Encrypt(ctx, e, scope, []byte("v"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	_, err = unboundtest.Reencrypt(ctx, e, scope, out)
	if err == nil {
		t.Fatal("Reencrypt sealed with a replaced key")
	}
	keys.set("k1", fill(1))
	_, err = unboundtest.Encrypt(ctx, e, scope, []byte("v"))
	noErr(t, err)
}
