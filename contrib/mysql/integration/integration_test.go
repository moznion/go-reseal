package integration_test

import (
	"context"
	"database/sql"
	sqldriver "database/sql/driver"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	driver "github.com/go-sql-driver/mysql"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/mysql"
	"github.com/moznion/go-reseal/managed"
)

// Fails to compile when the two modules drift apart.
var (
	_ managed.UsageAllocator   = (*mysql.Allocator)(nil)
	_ managed.KeyMetadataStore = (*mysql.KeyStore)(nil)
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

// failing is a database whose connections fail with an error that carries a
// marker, as a driver error can carry a host name or a password.
type failing struct {
	err   error
	calls atomic.Int64
}

func (f *failing) Connect(context.Context) (sqldriver.Conn, error) {
	f.calls.Add(1)
	return nil, f.err
}
func (f *failing) Driver() sqldriver.Driver { return nil }

// The Allocator reports the driver's error to its direct caller; the
// UsageBudget and the Engine do not pass it on.
func TestDriverErrorStopsAtTheBudget(t *testing.T) {
	const marker = "SECRET-host-and-password"
	cause := errors.New("dial tcp: " + marker)
	connector := &failing{err: cause}
	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()
	a, err := mysql.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Allocate(context.Background(), "k", 100, 10); !errors.Is(err, cause) {
		t.Fatalf("the allocator's own error should keep the cause for the operator: %v", err)
	}
	// reached runs f and reports whether the driver was called meanwhile:
	// an error produced without the driver would prove nothing here.
	reached := func(f func()) bool {
		before := connector.calls.Load()
		f()
		return connector.calls.Load() > before
	}

	b := newBudget(t, a, 10)
	exposed := func(err error) bool {
		return errors.Is(err, cause) || strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), marker)
	}
	if !reached(func() {
		err = b.Consume(context.Background(), reseal.UsageRequest{KeyID: "k", MaxEncryptions: 100})
	}) {
		t.Fatal("Consume did not reach the driver")
	}
	if !errors.Is(err, managed.ErrUsageUnavailable) || exposed(err) {
		t.Fatalf("budget error: %#v", err)
	}

	// The Engine gets a budget of its own: the one above is backing off
	// after its failure and would refuse without calling the driver.
	engineBudget := newBudget(t, a, 10)

	e, err := reseal.NewStatic(reseal.StaticConfig{
		Unbound: reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{{
			KeyName: "pii", KeyID: "k", Version: 1, CanEncrypt: true, CanDecrypt: true,
			ExpiresAt: time.Now().Add(time.Hour), MaxEncryptions: 100,
		}},
		Keys: keys{"k": {1}}, Consume: engineBudget.Consume,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reached(func() {
		_, err = e.Encrypt(context.Background(), reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, []byte("v"))
	}) {
		t.Fatal("Encrypt did not reach the driver")
	}
	if !errors.Is(err, reseal.ErrUsageDenied) || exposed(err) {
		t.Fatalf("engine error: %#v", err)
	}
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

// openDB connects to the MySQL server named by RESEAL_TEST_MYSQL_DSN and
// creates the table in a database of its own. Without the variable the test
// is skipped, unless RESEAL_REQUIRE_MYSQL is set (as in CI).
func openDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("RESEAL_TEST_MYSQL_DSN")
	if dsn == "" {
		if os.Getenv("RESEAL_REQUIRE_MYSQL") != "" {
			t.Fatal("RESEAL_TEST_MYSQL_DSN is not set")
		}
		t.Skip("RESEAL_TEST_MYSQL_DSN is not set")
	}
	admin, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("reseal_integration_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE " + name)
		_ = admin.Close()
	})
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = name
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, statement := range append(append([]string{}, mysql.Schema...), mysql.KeySetSchema...) {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// Two processes, each with a budget of its own, encrypt with the same real
// key through one table. Together they encrypt exactly as often as the key
// allows, and an Engine whose ledger declares another limit never encrypts.
func TestEnginesShareTheLimitThroughMySQL(t *testing.T) {
	db := openDB(t)
	db.SetMaxOpenConns(4)
	const limit = 57
	if _, err := db.Exec("INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', ?)", limit); err != nil {
		t.Fatal(err)
	}
	a, err := mysql.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	engine := func(declared uint64, block uint64) *reseal.Engine {
		e, err := reseal.NewStatic(reseal.StaticConfig{
			Unbound: reseal.AllowUnbound,
			Metadata: []reseal.KeyMetadata{{
				KeyName: "pii", KeyID: "k", Version: 1, CanEncrypt: true, CanDecrypt: true,
				ExpiresAt: time.Now().Add(time.Hour), MaxEncryptions: declared,
			}},
			Keys: keys{"k": {1}}, Consume: newBudget(t, a, block).Consume,
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	ctx := context.Background()
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}

	if _, err := engine(56, 5).Encrypt(ctx, scope, []byte("v")); !errors.Is(err, reseal.ErrUsageDenied) {
		t.Fatalf("an Engine with another limit: %v", err)
	}
	var recorded int64
	if err := db.QueryRow("SELECT allocated FROM encryption_key_usage WHERE key_id = 'k'").Scan(&recorded); err != nil || recorded != 0 {
		t.Fatalf("recorded %d, %v after a refused limit, want 0", recorded, err)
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
	if err := db.QueryRow("SELECT allocated FROM encryption_key_usage WHERE key_id = 'k'").Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	// Each budget may end with slots it could not use only if the other
	// took the rest; with both running to exhaustion every slot is used.
	if sealed > limit || recorded != limit {
		t.Fatalf("sealed %d, recorded %d, limit %d", sealed, recorded, limit)
	}
	if sealed != limit {
		t.Fatalf("sealed %d, want %d: no slot is left in memory when both run dry", sealed, limit)
	}
}

// A managed.Engine whose key sets, usage record and switches all live in
// MySQL: it starts from the tables, follows a switch and a revocation
// the administrator commits, and refuses a remapped generation.
func TestManagedEngineOnMySQL(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	expires := time.Now().Add(time.Hour)
	exec("INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k1', 3), ('k2', 100)")
	exec("INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	exec("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', true, ?, 3)", expires)

	store, err := mysql.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	a, err := mysql.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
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

// The Engine's own polling follows a switch in MySQL without a call of
// Refresh, and Close ends it.
func TestPollingOnMySQL(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	expires := time.Now().Add(time.Hour)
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
	store, err := mysql.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	a, err := mysql.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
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

// A managed.Engine on key sets of MySQL whose current generation is of
// scheme 2 without a limit: it seals with XAES-256-GCM and takes no usage
// slot, and a value of the generation of scheme 1 is moved over.
func TestManagedEngineSealsWithScheme2(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	run := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	expires := time.Now().Add(time.Hour)
	run("INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	run("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', true, ?, 5)", expires)

	store, err := mysql.NewKeyStore(db)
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
