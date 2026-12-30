package integration_test

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/postgres"
	"github.com/moznion/go-reseal/contrib/postgres/pgxnotifier"
	"github.com/moznion/go-reseal/managed"
)

var _ managed.KeyNotifier = (*pgxnotifier.Notifier)(nil)

// An Engine that polls every 30 minutes follows a switch within seconds
// when the PostgreSQL notifier is set, also after the server has ended the
// notifier's connection.
func TestNotifierOnPostgres(t *testing.T) {
	db := openKeyDB(t)
	ctx := context.Background()
	expires := time.Now().Add(time.Hour)
	for _, q := range []string{
		postgres.NotifySchema,
		"INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k1', 10), ('k2', 10), ('k3', 10)",
		"INSERT INTO encryption_key_sets (key_name) VALUES ('pii')",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', true, $1, 10), ('pii', 2, 'k2', false, $1, 10), ('pii', 3, 'k3', false, $1, 10)", expires); err != nil {
		t.Fatal(err)
	}
	store, err := postgres.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	a, err := postgres.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	var connects, pid atomic.Uint32
	notifier, err := pgxnotifier.New(pgxnotifier.Config{Connect: func(ctx context.Context) (*pgx.Conn, error) {
		conn, err := pgx.Connect(ctx, os.Getenv("RESEAL_TEST_POSTGRES_DSN"))
		if err == nil {
			pid.Store(conn.PgConn().PID())
			connects.Add(1)
		}
		return conn, err
	}})
	if err != nil {
		t.Fatal(err)
	}
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: keys{"k1": {1}, "k2": {2}, "k3": {3}}, Consume: newBudget(t, a, 2).Consume,
		KeyNames: []string{"pii"}, LeaseDuration: time.Hour, LoadTimeout: 10 * time.Second,
		PollInterval: 30 * time.Minute, Notifier: notifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()

	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	switchTo := func(from, to int) {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec("UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = $1", from); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec("UPDATE encryption_key_versions SET can_encrypt = true WHERE key_name = 'pii' AND version = $1", to); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	current := func(version uint32) func() bool {
		return func() bool {
			got, _ := e.Status("pii")
			return got.CurrentVersion == version
		}
	}
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}

	waitFor("the notifier did not connect", func() bool { return connects.Load() == 1 })
	switchTo(1, 2)
	waitFor("the switch did not reach the Engine; it polls every 30 minutes", current(2))
	if ct, err := e.Encrypt(ctx, scope, []byte("v")); err != nil || ct[5] != 2 {
		t.Fatalf("after the switch: %v", err)
	}

	// The server ends the notifier's connection: the Engine subscribes
	// again, and the next switch arrives as well.
	if _, err := db.Exec("SELECT pg_terminate_backend($1)", pid.Load()); err != nil {
		t.Fatal(err)
	}
	waitFor("the notifier did not connect again", func() bool { return connects.Load() == 2 })
	switchTo(2, 3)
	waitFor("the switch after the reconnect did not reach the Engine", current(3))
	if ct, err := e.Encrypt(ctx, scope, []byte("v")); err != nil || ct[5] != 3 {
		t.Fatalf("after the second switch: %v", err)
	}

	// Close ends the notifier's connection.
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	var open int
	if err := db.QueryRow("SELECT count(*) FROM pg_stat_activity WHERE pid = $1", pid.Load()).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 0 {
		t.Fatal("the notifier's connection is open after Close")
	}
}
