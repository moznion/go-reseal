package integration_test

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/sqlite"
	"github.com/moznion/go-reseal/managed"
)

// Fails to compile when the two modules drift apart.
var _ managed.KeyMetadataStore = (*sqlite.KeyStore)(nil)

// keys is a test-only KeyProvider.
type keys map[string][32]byte

func (k keys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	key, ok := k[keyID]
	if !ok {
		return [32]byte{}, errors.New("unknown key")
	}
	return key, nil
}

// A managed.Engine whose key sets and switches live in
// SQLite: it starts from the tables, follows a switch and a revocation
// the administrator commits, and refuses a remapped generation.
func TestManagedEngineOnSQLite(t *testing.T) {
	db := openKeyDB(t)
	exec := func(query string, args ...any) {
		t.Helper()
		exec(t, db, query, args...)
	}
	expires := time.Now().Add(time.Hour).UnixMicro()
	exec("INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	exec("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at) VALUES ('pii', 1, 'k1', true, ?)", expires)

	store, err := sqlite.NewKeyStore(db)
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

// The Engine's own polling follows a switch in SQLite without a call of
// Refresh, and Close ends it.
func TestPollingOnSQLite(t *testing.T) {
	db := openKeyDB(t)
	expires := time.Now().Add(time.Hour).UnixMicro()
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
	store, err := sqlite.NewKeyStore(db)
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
