package integration_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/sqlite"
	"github.com/moznion/go-reseal/managed"
)

// Fails to compile when the two modules drift apart.
var _ managed.UsageAllocator = (*sqlite.Allocator)(nil)

// keys is a test-only KeyProvider.
type keys map[string][32]byte

func (k keys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	key, ok := k[keyID]
	if !ok {
		return [32]byte{}, errors.New("unknown key")
	}
	return key, nil
}

// Two processes, each with a pool, an Allocator and a budget of its own,
// encrypt with the same real key through one usage file. Together they
// encrypt exactly as often as the key allows, and an Engine whose ledger
// declares another limit never encrypts.
func TestEnginesShareTheLimitThroughSQLite(t *testing.T) {
	path := setUp(t)
	const limit = 57
	admin := open(t, path, "rw")
	addKey(t, admin, "k", limit)

	engine := func(declared uint64, block uint64) *reseal.Engine {
		db := open(t, path, "rw")
		db.SetMaxOpenConns(2)
		b, err := managed.NewUsageBudget(managed.UsageBudgetConfig{
			Allocator: newAllocator(t, db, path), BlockSize: block, AllocateTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		e, err := reseal.NewStatic(reseal.StaticConfig{
			Metadata: []reseal.KeyMetadata{{
				KeyName: "pii", KeyID: "k", Version: 1, CanEncrypt: true, CanDecrypt: true,
				ExpiresAt: time.Now().Add(time.Hour), MaxEncryptions: declared,
			}},
			Keys: keys{"k": {1}}, Consume: b.Consume,
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}

	if _, err := engine(56, 5).Encrypt(ctx, scope, []byte("v")); !errors.Is(err, reseal.ErrUsageDenied) {
		t.Fatalf("an Engine with another limit: %v", err)
	}
	if allocated(t, admin, "k") != 0 {
		t.Fatalf("recorded %d after a refused limit, want 0", allocated(t, admin, "k"))
	}

	var mu sync.Mutex
	sealed := 0
	var wg sync.WaitGroup
	for _, e := range []*reseal.Engine{engine(limit, 5), engine(limit, 8)} {
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					ct, err := e.Encrypt(ctx, scope, []byte("v"))
					if err != nil {
						if !errors.Is(err, reseal.ErrUsageDenied) {
							t.Errorf("unexpected error: %v", err)
						}
						return
					}
					if _, err := e.Decrypt(ctx, scope, ct); err != nil {
						t.Errorf("decrypt: %v", err)
						return
					}
					mu.Lock()
					sealed++
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	if sealed != limit || allocated(t, admin, "k") != limit {
		t.Fatalf("sealed %d, recorded %d, limit %d", sealed, allocated(t, admin, "k"), limit)
	}
}
