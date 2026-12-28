package pgxnotifier_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/moznion/go-reseal/contrib/postgres"
	"github.com/moznion/go-reseal/contrib/postgres/pgxnotifier"
)

// dsn returns the PostgreSQL named by RESEAL_TEST_POSTGRES_DSN. Without the
// variable the test is skipped, unless RESEAL_REQUIRE_POSTGRES is set (as in
// CI).
func dsn(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("RESEAL_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("RESEAL_REQUIRE_POSTGRES") != "" {
			t.Fatal("RESEAL_TEST_POSTGRES_DSN is not set")
		}
		t.Skip("RESEAL_TEST_POSTGRES_DSN is not set")
	}
	return dsn
}

// openNotifyDB creates the key set tables with the notification trigger in
// a schema of their own.
func openNotifyDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := dsn(t)
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("reseal_notify_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		_ = admin.Close()
	})
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	db, err := sql.Open("pgx", dsn+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	exec(t, db, postgres.KeySetSchema)
	exec(t, db, postgres.NotifySchema)
	return db
}

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// listener runs one Listen of a Notifier and counts its notifications.
type listener struct {
	t      *testing.T
	count  atomic.Int64
	cancel context.CancelFunc
	done   chan struct{} // closed when Listen has returned
	err    error         // what Listen returned

	mu    sync.Mutex
	conns []*pgx.Conn
}

// listen starts a Notifier on the test database and waits until it has
// subscribed.
func listen(t *testing.T, tune func(*pgxnotifier.Notifier)) *listener {
	t.Helper()
	l := &listener{t: t, done: make(chan struct{})}
	n, err := pgxnotifier.New(pgxnotifier.Config{Connect: func(ctx context.Context) (*pgx.Conn, error) {
		conn, err := pgx.Connect(ctx, os.Getenv("RESEAL_TEST_POSTGRES_DSN"))
		if err == nil {
			l.mu.Lock()
			l.conns = append(l.conns, conn)
			l.mu.Unlock()
		}
		return conn, err
	}})
	if err != nil {
		t.Fatal(err)
	}
	if tune != nil {
		tune(n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	go func() {
		defer close(l.done)
		l.err = n.Listen(ctx, func() { l.count.Add(1) })
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-l.done:
		case <-time.After(10 * time.Second):
		}
	})
	l.want(1, "subscribing")
	return l
}

func (l *listener) conn() *pgx.Conn {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.conns[len(l.conns)-1]
}

// want waits until the count is n, and fails when it is not or goes beyond.
func (l *listener) want(n int64, after string) {
	l.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for l.count.Load() < n {
		if time.Now().After(deadline) {
			l.t.Fatalf("after %s: %d notifications, want %d", after, l.count.Load(), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
	l.quiet(n, after)
}

// quiet checks that no notification beyond n arrives.
func (l *listener) quiet(n int64, after string) {
	l.t.Helper()
	time.Sleep(150 * time.Millisecond)
	if got := l.count.Load(); got != n {
		l.t.Fatalf("after %s: %d notifications, want %d", after, got, n)
	}
}

func TestNotifierArguments(t *testing.T) {
	n, err := pgxnotifier.New(pgxnotifier.Config{})
	if !errors.Is(err, pgxnotifier.ErrInvalidArgument) || n != nil {
		t.Fatalf("got %v", err)
	}
}

// Every committed change of the key set tables is announced, once per
// statement that touches the key sets; what is not committed is not.
func TestNotifierOnPostgres(t *testing.T) {
	db := openNotifyDB(t)
	l := listen(t, nil)

	exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	l.want(2, "a new key set")
	exec(t, db, "INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 1, 'k1')")
	l.want(3, "a new generation")
	exec(t, db, "UPDATE encryption_key_versions SET can_encrypt = true, expires_at = now() + interval '1 hour', max_encryptions = 10 WHERE key_name = 'pii' AND version = 1")
	l.want(4, "a changed generation")
	exec(t, db, "UPDATE encryption_key_sets SET lease_seconds = 30 WHERE key_name = 'pii'")
	l.want(5, "a changed lease")

	// A transaction announces nothing before it commits, and its
	// notifications arrive as one.
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 2, 'k2')",
		"UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = 1",
		"UPDATE encryption_key_versions SET can_encrypt = true, expires_at = now() + interval '1 hour', max_encryptions = 10 WHERE key_name = 'pii' AND version = 2",
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	l.quiet(5, "an open transaction")
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	l.want(6, "the commit of a switch")

	// A transaction that is rolled back announces nothing.
	tx, err = db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("UPDATE encryption_key_versions SET can_decrypt = false WHERE key_name = 'pii' AND version = 1"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	l.quiet(6, "a rollback")

	// A statement the schema refuses announces nothing.
	if _, err := db.Exec("DELETE FROM encryption_key_versions WHERE key_name = 'pii'"); err == nil {
		t.Fatal("the delete was accepted")
	}
	l.quiet(6, "a refused statement")

	// The notification carries no payload.
	conn, err := pgx.Connect(context.Background(), os.Getenv("RESEAL_TEST_POSTGRES_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(context.Background(), "LISTEN "+postgres.NotifyChannel); err != nil {
		t.Fatal(err)
	}
	exec(t, db, "UPDATE encryption_key_sets SET lease_seconds = 31 WHERE key_name = 'pii'")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := conn.WaitForNotification(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if postgres.NotifyChannel != "reseal_key_sets" || got.Channel != postgres.NotifyChannel || got.Payload != "" {
		t.Fatalf("notification %+v", got)
	}
}

// Listen ends with its context and closes its connection.
func TestNotifierStopsWithItsContext(t *testing.T) {
	openNotifyDB(t)
	l := listen(t, nil)
	conn := l.conn()
	l.cancel()
	select {
	case <-l.done:
		if !errors.Is(l.err, context.Canceled) {
			t.Fatalf("got %v", l.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Listen did not return")
	}
	if !conn.IsClosed() {
		t.Fatal("the connection is open")
	}
}

// A connection the server ends makes Listen return, so that the Engine
// subscribes again.
func TestNotifierReportsALostConnection(t *testing.T) {
	db := openNotifyDB(t)
	l := listen(t, nil)
	conn := l.conn()
	exec(t, db, "SELECT pg_terminate_backend($1)", conn.PgConn().PID())
	select {
	case <-l.done:
		if err := l.err; err == nil || errors.Is(err, context.Canceled) || !strings.HasPrefix(err.Error(), "reseal/pgxnotifier: wait for a notification: ") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Listen did not return")
	}
	if !conn.IsClosed() {
		t.Fatal("the connection is open")
	}
	if l.count.Load() != 1 {
		t.Fatalf("%d notifications", l.count.Load())
	}
}

// While nothing arrives the Notifier checks its connection and goes on
// listening on the same one.
func TestNotifierChecksItsConnection(t *testing.T) {
	db := openNotifyDB(t)
	l := listen(t, func(n *pgxnotifier.Notifier) { n.SetCheckInterval(20 * time.Millisecond) })
	conn := l.conn()
	pid := conn.PgConn().PID()
	time.Sleep(300 * time.Millisecond) // several checks
	select {
	case <-l.done:
		t.Fatalf("Listen returned %v", l.err)
	default:
	}
	exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	l.want(2, "checks of the connection")
	exec(t, db, "UPDATE encryption_key_sets SET lease_seconds = 30 WHERE key_name = 'pii'")
	l.want(3, "more checks")
	l.mu.Lock()
	opened := len(l.conns)
	l.mu.Unlock()
	if opened != 1 {
		t.Fatalf("%d connections opened", opened)
	}
	// The last thing the connection was asked is the check.
	var last string
	if err := db.QueryRow("SELECT query FROM pg_stat_activity WHERE pid = $1", pid).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if last != "-- ping" {
		t.Fatalf("the last statement of the connection is %q", last)
	}
	// The connection that was checked is the one that is closed at the end.
	l.cancel()
	<-l.done
	if !conn.IsClosed() {
		t.Fatal("the connection is open")
	}
}

// Listen fails without a notification when it cannot connect or subscribe.
func TestNotifierThatCannotSubscribe(t *testing.T) {
	down := errors.New("down")
	for name, connect := range map[string]func(ctx context.Context) (*pgx.Conn, error){
		"error":         func(context.Context) (*pgx.Conn, error) { return nil, down },
		"no connection": func(context.Context) (*pgx.Conn, error) { return nil, nil },
	} {
		n, err := pgxnotifier.New(pgxnotifier.Config{Connect: connect})
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		err = n.Listen(context.Background(), func() { calls++ })
		if err == nil || calls != 0 || !strings.HasPrefix(err.Error(), "reseal/pgxnotifier: connect to listen: ") {
			t.Errorf("%s: %v, %d notifications", name, err, calls)
		}
		if name == "error" && !errors.Is(err, down) {
			t.Errorf("%s: %v does not wrap the cause", name, err)
		}
	}

	// A connection that is closed already cannot subscribe.
	dsn := os.Getenv("RESEAL_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("RESEAL_REQUIRE_POSTGRES") != "" {
			t.Fatal("RESEAL_TEST_POSTGRES_DSN is not set")
		}
		t.Skip("RESEAL_TEST_POSTGRES_DSN is not set")
	}
	n, err := pgxnotifier.New(pgxnotifier.Config{Connect: func(ctx context.Context) (*pgx.Conn, error) {
		conn, err := pgx.Connect(ctx, dsn)
		if err == nil {
			_ = conn.Close(ctx)
		}
		return conn, err
	}})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	err = n.Listen(context.Background(), func() { calls++ })
	if err == nil || calls != 0 || !strings.HasPrefix(err.Error(), "reseal/pgxnotifier: listen: ") {
		t.Fatalf("%v, %d notifications", err, calls)
	}

	// A context that has ended is reported as such.
	n, err = pgxnotifier.New(pgxnotifier.Config{Connect: func(ctx context.Context) (*pgx.Conn, error) {
		return pgx.Connect(context.Background(), dsn)
	}})
	if err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if err := n.Listen(ended, func() { calls++ }); !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatalf("%v, %d notifications", err, calls)
	}
}
