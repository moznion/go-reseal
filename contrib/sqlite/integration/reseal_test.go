package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/sqlite"
	"github.com/moznion/go-reseal/managed"
)

// Fails to compile when the two modules drift apart.
var (
	_ managed.UsageAllocator   = (*sqlite.Allocator)(nil)
	_ managed.KeyMetadataStore = (*sqlite.KeyStore)(nil)
)

func newBudget(t *testing.T, a managed.UsageAllocator, block uint64) *managed.UsageBudget {
	t.Helper()
	b, err := managed.NewUsageBudget(managed.UsageBudgetConfig{
		Allocator: a, BlockSize: block, AllocateTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

// managementFile creates one file with the usage record and the key set
// tables, and returns a pool on it and its path.
func managementFile(t *testing.T) (*sql.DB, string) {
	t.Helper()
	path := setUp(t)
	db := open(t, path, "rw")
	for _, statement := range sqlite.KeySetSchema {
		exec(t, db, statement)
	}
	return db, path
}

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
			Unbound: reseal.AllowUnbound,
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

// A managed.Engine whose key sets, usage record and switches all live in
// SQLite: it starts from the tables, follows a switch and a revocation
// the administrator commits, and refuses a remapped generation.
func TestManagedEngineOnSQLite(t *testing.T) {
	db, path := managementFile(t)
	exec := func(query string, args ...any) {
		t.Helper()
		exec(t, db, query, args...)
	}
	expires := time.Now().Add(time.Hour).UnixMicro()
	exec("INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k1', 3), ('k2', 100)")
	exec("INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	exec("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', true, ?, 3)", expires)

	store, err := sqlite.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	a := newAllocator(t, db, path)
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: keys{"k1": {1}, "k2": {2}}, Consume: newBudget(t, a, 2).Consume,
		KeyNames: []string{"pii"}, LeaseDuration: time.Minute, LoadTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	generation := func(ct []byte) uint32 {
		return uint32(ct[2])<<24 | uint32(ct[3])<<16 | uint32(ct[4])<<8 | uint32(ct[5])
	}

	// The limit of the table holds through the Engine: 3 values, not 4.
	var old []byte
	for i := range 3 {
		if old, err = e.Encrypt(ctx, scope, []byte("old")); err != nil || generation(old) != 1 {
			t.Fatalf("value %d: %v", i+1, err)
		}
	}
	if _, err := e.Encrypt(ctx, scope, []byte("v")); !errors.Is(err, reseal.ErrUsageDenied) {
		t.Fatalf("a fourth value of a key limited to 3: %v", err)
	}

	// The administrator switches to generation 2 in one transaction.
	before, _ := e.Status("pii")
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT INTO encryption_key_versions (key_name, version, key_id, max_encryptions) VALUES ('pii', 2, 'k2', 100)",
		"UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = 1",
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec("UPDATE encryption_key_versions SET can_encrypt = true, expires_at = ? WHERE key_name = 'pii' AND version = 2", expires); err != nil {
		t.Fatal(err)
	}
	// Not committed yet: a refresh confirms the old state.
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Status("pii"); got.Revision != before.Revision || got.CurrentVersion != 1 {
		t.Fatalf("an uncommitted switch was applied: %+v", got)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Status("pii"); got.Revision <= before.Revision || got.CurrentVersion != 2 {
		t.Fatalf("after the switch: %+v", got)
	}
	ct, err := e.Encrypt(ctx, scope, []byte("new"))
	if err != nil || generation(ct) != 2 {
		t.Fatalf("after the switch: %v", err)
	}
	if rotate, err := e.NeedsRotation(ctx, scope, old); err != nil || !rotate {
		t.Fatalf("old value: %v, %v", rotate, err)
	}
	moved, err := e.Reencrypt(ctx, scope, old)
	if err != nil || generation(moved) != 2 {
		t.Fatalf("reencrypt: %v", err)
	}
	if pt, err := e.Decrypt(ctx, scope, moved); err != nil || string(pt) != "old" {
		t.Fatalf("decrypt: %q, %v", pt, err)
	}

	// Revocation of writing: reading goes on.
	exec("UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = 2")
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Encrypt(ctx, scope, []byte("v")); !errors.Is(err, reseal.ErrKeyUnavailable) {
		t.Fatalf("after the revocation: %v", err)
	}
	if pt, err := e.Decrypt(ctx, scope, ct); err != nil || string(pt) != "new" {
		t.Fatalf("decrypt after the revocation: %q, %v", pt, err)
	}

	// The schema refuses another real key for a generation the Engine knows.
	if _, err := db.Exec("UPDATE encryption_key_versions SET key_id = 'k9' WHERE key_name = 'pii' AND version = 1"); err == nil {
		t.Fatal("the database accepted another real key for generation 1")
	}
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Status("pii"); got.Conflict {
		t.Fatalf("%+v", got)
	}
}

// The Engine's own polling follows a switch in SQLite without a call of
// Refresh, and Close ends it.
func TestPollingOnSQLite(t *testing.T) {
	db, path := managementFile(t)
	expires := time.Now().Add(time.Hour).UnixMicro()
	for _, q := range []string{
		"INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k1', 10), ('k2', 10)",
		"INSERT INTO encryption_key_sets (key_name) VALUES ('pii')",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', true, ?, 10), ('pii', 2, 'k2', false, ?, 10)", expires, expires); err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	a := newAllocator(t, db, path)
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: keys{"k1": {1}, "k2": {2}}, Consume: newBudget(t, a, 2).Consume,
		KeyNames: []string{"pii"}, LeaseDuration: time.Minute, LoadTimeout: 10 * time.Second,
		PollInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = 1",
		"UPDATE encryption_key_versions SET can_encrypt = true WHERE key_name = 'pii' AND version = 2",
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if got, _ := e.Status("pii"); got.CurrentVersion == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the switch did not reach the Engine by polling")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ct, err := e.Encrypt(ctx, reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, []byte("v"))
	if err != nil || ct[5] != 2 {
		t.Fatalf("after the switch: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Encrypt(ctx, reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, []byte("v")); !errors.Is(err, managed.ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}
}

// A managed.Engine on key sets of SQLite whose current generation is of
// scheme 2 without a limit: it seals with XAES-256-GCM and takes no usage
// slot, and a value of the generation of scheme 1 is moved over.
func TestManagedEngineSealsWithScheme2(t *testing.T) {
	db, _ := managementFile(t)
	run := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	expires := time.Now().Add(time.Hour).UnixMicro()
	run("INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	run("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', true, ?, 5)", expires)

	store, err := sqlite.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		slots = map[string]int{}
	)
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: keys{"k1": {1}, "x2": {2}},
		Consume: func(_ context.Context, req reseal.UsageRequest) error {
			mu.Lock()
			defer mu.Unlock()
			slots[req.KeyID]++
			return nil
		},
		KeyNames: []string{"pii"}, LeaseDuration: time.Minute, LoadTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	old, err := e.Encrypt(ctx, scope, []byte("alice"))
	if err != nil || old[1] != 1 || len(old) != len("alice")+34 {
		t.Fatalf("scheme 1: %x, %v", old, err)
	}

	// The administrator adds a generation of scheme 2 and makes it the
	// current one, in one transaction.
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, scheme) VALUES ('pii', 2, 'x2', true, ?, 2)", expires); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Status("pii"); got.CurrentVersion != 2 {
		t.Fatalf("after the switch: %+v", got)
	}
	for range 3 {
		ct, err := e.Encrypt(ctx, scope, []byte("bob"))
		if err != nil || ct[1] != 2 || ct[5] != 2 || len(ct) != len("bob")+46 {
			t.Fatalf("scheme 2: %x, %v", ct, err)
		}
		if pt, err := e.Decrypt(ctx, scope, ct); err != nil || string(pt) != "bob" {
			t.Fatalf("%q, %v", pt, err)
		}
	}
	moved, err := e.Reencrypt(ctx, scope, old)
	if err != nil || moved[1] != 2 || moved[5] != 2 {
		t.Fatalf("reencrypt: %x, %v", moved, err)
	}
	if pt, err := e.Decrypt(ctx, scope, moved); err != nil || string(pt) != "alice" {
		t.Fatalf("%q, %v", pt, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if slots["k1"] != 1 || slots["x2"] != 0 {
		t.Fatalf("usage slots: %v", slots)
	}
}
