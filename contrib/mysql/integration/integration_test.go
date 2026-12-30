package integration_test

import (
	"context"
	"database/sql"
	sqldriver "database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	driver "github.com/go-sql-driver/mysql"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/mysql"
	"github.com/moznion/go-reseal/managed"
)

// Fails to compile when the two modules drift apart.
var _ managed.KeyMetadataStore = (*mysql.KeyStore)(nil)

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

// The KeyStore reports the driver's error to its direct caller; the Engine
// does not pass it on.
func TestDriverErrorStopsAtTheEngine(t *testing.T) {
	const marker = "SECRET-host-and-password"
	cause := errors.New("dial tcp: " + marker)
	connector := &failing{err: cause}
	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()
	store, err := mysql.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(context.Background(), []string{"pii"}); !errors.Is(err, cause) {
		t.Fatalf("the store's own error should keep the cause for the operator: %v", err)
	}
	before := connector.calls.Load()
	_, err = managed.NewEngine(context.Background(), managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: keys{"k": {1}}, KeyNames: []string{"pii"},
		LeaseDuration: time.Minute, LoadTimeout: 10 * time.Second,
	})
	// An error produced without the driver would prove nothing here.
	if connector.calls.Load() == before {
		t.Fatal("NewEngine did not reach the driver")
	}
	if !errors.Is(err, managed.ErrStoreUnavailable) || errors.Is(err, cause) || strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), marker) {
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
// creates the tables in a database of its own. Without the variable the test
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
	for _, statement := range mysql.KeySetSchema {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// A managed.Engine whose key sets and switches live in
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
	exec("INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	exec("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at) VALUES ('pii', 1, 'k1', true, ?)", expires)

	store, err := mysql.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: keys{"k1": {1}, "k2": {2}},
		KeyNames: []string{"pii"}, LeaseDuration: time.Minute, LoadTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	generation := func(ct []byte) uint32 {
		return binary.BigEndian.Uint32(ct[1:5])
	}

	old, err := e.Encrypt(ctx, scope, []byte("old"))
	if err != nil || generation(old) != 1 {
		t.Fatalf("before the switch: %v", err)
	}

	// The administrator switches to generation 2 in one transaction.
	before, _ := e.Status("pii")
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 2, 'k2')",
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
		"INSERT INTO encryption_key_sets (key_name) VALUES ('pii')",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at) VALUES ('pii', 1, 'k1', true, ?), ('pii', 2, 'k2', false, ?)", expires, expires); err != nil {
		t.Fatal(err)
	}
	store, err := mysql.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: keys{"k1": {1}, "k2": {2}},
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
	if err != nil || ct[4] != 2 {
		t.Fatalf("after the switch: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Encrypt(ctx, reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, []byte("v")); !errors.Is(err, managed.ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}
}
