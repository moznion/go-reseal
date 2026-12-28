package postgres_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/postgres"
	"github.com/moznion/go-reseal/managed"
)

func openKeyDB(t *testing.T) *sql.DB {
	t.Helper()
	db := openDB(t)
	if _, err := db.Exec(postgres.KeySetSchema); err != nil {
		t.Fatal(err)
	}
	return db
}

func newKeyStore(t *testing.T, db *sql.DB) *postgres.KeyStore {
	t.Helper()
	s, err := postgres.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// refused runs a statement the schema must refuse.
func refused(t *testing.T, db *sql.DB, why, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err == nil {
		t.Errorf("%s: the database accepted %s", why, query)
	}
}

func load(t *testing.T, s *postgres.KeyStore, names ...string) []managed.KeySetState {
	t.Helper()
	states, err := s.Load(context.Background(), names)
	if err != nil {
		t.Fatal(err)
	}
	return states
}

func one(t *testing.T, s *postgres.KeyStore, name string) managed.KeySetState {
	t.Helper()
	states := load(t, s, name)
	if len(states) != 1 {
		t.Fatalf("%d states for %q", len(states), name)
	}
	return states[0]
}

var expiry = time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)

const (
	addSet     = "INSERT INTO encryption_key_sets (key_name) VALUES ($1)"
	addVersion = "INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, can_decrypt, expires_at, max_encryptions) VALUES ($1, $2, $3, $4, $5, $6, $7)"
)

// sameStates compares states with times compared as instants.
func sameStates(a, b []managed.KeySetState) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].KeyName != b[i].KeyName || a[i].Revision != b[i].Revision || a[i].Lease != b[i].Lease || len(a[i].Versions) != len(b[i].Versions) {
			return false
		}
		for j, x := range a[i].Versions {
			y := b[i].Versions[j]
			if !x.ExpiresAt.Equal(y.ExpiresAt) {
				return false
			}
			x.ExpiresAt, y.ExpiresAt = time.Time{}, time.Time{}
			if x != y {
				return false
			}
		}
	}
	return true
}

func TestKeyStoreArguments(t *testing.T) {
	if s, err := postgres.NewKeyStore(nil); !errors.Is(err, postgres.ErrInvalidArgument) || s != nil {
		t.Fatalf("got %v", err)
	}
	fake := &fakeDB{}
	s := newKeyStore(t, sql.OpenDB(fake))
	for name, keyNames := range map[string][]string{
		"empty name":    {"pii", ""},
		"invalid UTF-8": {"pii\xff"},
		"NUL":           {"pi\x00i"},
	} {
		states, err := s.Load(context.Background(), keyNames)
		if !errors.Is(err, postgres.ErrInvalidArgument) || states != nil {
			t.Errorf("%s: %v, %v", name, states, err)
		}
	}
	if states, err := s.Load(context.Background(), nil); err != nil || states != nil {
		t.Errorf("no names: %v, %v", states, err)
	}
	if fake.queries.Load() != 0 {
		t.Fatalf("%d queries for arguments that need none", fake.queries.Load())
	}
}

// Load returns the rows as the administrator wrote them.
func TestKeyStoreLoad(t *testing.T) {
	db := openKeyDB(t)
	s := newKeyStore(t, db)
	odd := `a"b\c,'d {e} é`
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k1", false, true, nil, 1000)
	exec(t, db, addVersion, "pii", 2, "k2", true, true, expiry, 4294967296)
	exec(t, db, addVersion, "pii", 3, "k3", false, false, nil, nil)
	exec(t, db, "INSERT INTO encryption_key_sets (key_name, lease_seconds) VALUES ($1, 45)", odd)
	exec(t, db, addVersion, odd, 4294967295, "k1", true, true, expiry, 1)
	exec(t, db, addSet, "empty")
	exec(t, db, addSet, "unasked")

	got := load(t, s, "pii", "missing", odd, "empty", "pii")
	want := []managed.KeySetState{
		{KeyName: odd, Revision: 2, Lease: 45 * time.Second, Versions: []reseal.KeyMetadata{
			{KeyName: odd, KeyID: "k1", Version: 4294967295, CanEncrypt: true, CanDecrypt: true, ExpiresAt: expiry, MaxEncryptions: 1},
		}},
		{KeyName: "empty", Revision: 1},
		{KeyName: "pii", Revision: 4, Versions: []reseal.KeyMetadata{
			{KeyName: "pii", KeyID: "k1", Version: 1, CanDecrypt: true, MaxEncryptions: 1000},
			{KeyName: "pii", KeyID: "k2", Version: 2, CanEncrypt: true, CanDecrypt: true, ExpiresAt: expiry, MaxEncryptions: 1 << 32},
			{KeyName: "pii", KeyID: "k3", Version: 3},
		}},
	}
	byName := map[string]managed.KeySetState{}
	for _, st := range got {
		byName[st.KeyName] = st
	}
	if len(got) != len(want) {
		t.Fatalf("%d states: %+v", len(got), got)
	}
	for _, w := range want {
		if g, ok := byName[w.KeyName]; !ok || !sameStates([]managed.KeySetState{g}, []managed.KeySetState{w}) {
			t.Errorf("%q:\n got %+v\nwant %+v", w.KeyName, g, w)
		}
	}
	if got := load(t, s, "missing"); len(got) != 0 {
		t.Fatalf("unknown key set: %+v", got)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Load(canceled, []string{"pii"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}

// Every change of a key set's rows increases its revision; a statement that
// changes nothing does not.
func TestRevisionFollowsEveryChange(t *testing.T) {
	db := openKeyDB(t)
	s := newKeyStore(t, db)
	exec(t, db, addSet, "pii")
	exec(t, db, addSet, "other")
	exec(t, db, addVersion, "other", 1, "o1", true, true, expiry, 10)
	other := one(t, s, "other")

	last := one(t, s, "pii").Revision
	step := func(changes bool, query string, args ...any) {
		t.Helper()
		exec(t, db, query, args...)
		now := one(t, s, "pii").Revision
		if changes && now <= last {
			t.Errorf("%s: revision stayed at %d", query, now)
		}
		if !changes && now != last {
			t.Errorf("%s: revision moved from %d to %d", query, last, now)
		}
		last = now
	}
	step(true, addVersion, "pii", 1, "k1", true, true, expiry, 10)
	step(true, addVersion, "pii", 2, "k2", false, true, nil, 10)
	step(true, "UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = 1")
	step(true, "UPDATE encryption_key_versions SET can_encrypt = true, expires_at = $1 WHERE key_name = 'pii' AND version = 2", expiry)
	step(true, "UPDATE encryption_key_versions SET can_decrypt = false WHERE key_name = 'pii' AND version = 1")
	step(true, "UPDATE encryption_key_versions SET expires_at = $1 WHERE key_name = 'pii' AND version = 2", expiry.Add(time.Hour))
	step(true, "UPDATE encryption_key_versions SET max_encryptions = 20 WHERE key_name = 'pii' AND version = 2")
	step(true, "UPDATE encryption_key_sets SET lease_seconds = 30 WHERE key_name = 'pii'")
	step(true, "UPDATE encryption_key_sets SET lease_seconds = NULL WHERE key_name = 'pii'")
	step(true, "UPDATE encryption_key_sets SET revision = revision + 5 WHERE key_name = 'pii'")
	step(false, "UPDATE encryption_key_versions SET can_decrypt = false WHERE key_name = 'pii' AND version = 1")
	step(false, "UPDATE encryption_key_versions SET max_encryptions = 20 WHERE key_name = 'pii' AND version = 2")
	step(false, "UPDATE encryption_key_sets SET lease_seconds = NULL WHERE key_name = 'pii'")
	step(false, "UPDATE encryption_key_versions SET can_decrypt = true WHERE key_name = 'pii' AND version = 99")

	// An INSERT that is skipped because the generation exists writes no
	// row, so a retry of the administrator's job leaves the revision alone.
	const skip = " ON CONFLICT DO NOTHING"
	step(false, addVersion+skip, "pii", 2, "k2", false, true, nil, 10)        // same generation
	step(false, addVersion+skip, "pii", 1, "other-key", false, true, nil, 10) // same number
	step(false, addVersion+skip, "pii", 9, "k1", false, true, nil, 10)        // same real key
	step(true, addVersion+skip, "pii", 3, "k3", false, true, nil, 10)         // a new one is written
	step(false, addVersion+skip, "pii", 3, "k3", false, true, nil, 10)
	const upsert = " ON CONFLICT (key_name, version) DO UPDATE SET max_encryptions = EXCLUDED.max_encryptions"
	step(false, addVersion+upsert, "pii", 3, "k3", false, true, nil, 10)
	step(true, addVersion+upsert, "pii", 3, "k3", false, true, nil, 11)
	// One statement, two rows: only the new one counts.
	before := last
	step(true, "INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 3, 'k3'), ('pii', 4, 'k4') ON CONFLICT DO NOTHING")
	if last != before+1 {
		t.Errorf("revision moved from %d to %d for one new row", before, last)
	}
	// The administrator's compare-and-swap on a revision read before a
	// skipped INSERT still succeeds.
	exec(t, db, addVersion+skip, "pii", 4, "k4", false, true, nil, 10)
	res, err := db.Exec("UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = 'pii' AND revision = $1", int64(last))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("compare-and-swap on revision %d updated %d rows", last, n)
	}
	step(true, "SELECT 1")

	// A transaction that is rolled back leaves the revision alone.
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("UPDATE encryption_key_versions SET can_decrypt = true WHERE key_name = 'pii' AND version = 1"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	step(false, "SELECT 1")

	if now := one(t, s, "other"); !sameStates([]managed.KeySetState{now}, []managed.KeySetState{other}) {
		t.Fatalf("another key set changed: %+v", now)
	}
}

// What the schema refuses, and that a refused statement changes nothing.
func TestSchemaRefuses(t *testing.T) {
	db := openKeyDB(t)
	s := newKeyStore(t, db)
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k1", false, true, nil, 10)
	exec(t, db, addVersion, "pii", 2, "k2", true, true, expiry, 10)
	exec(t, db, addSet, "empty")
	before := load(t, s, "pii", "empty")

	refused(t, db, "revision going back", "UPDATE encryption_key_sets SET revision = revision - 1 WHERE key_name = 'pii'")
	refused(t, db, "revision 0", "INSERT INTO encryption_key_sets (key_name, revision) VALUES ('zero', 0)")
	refused(t, db, "renamed key set", "UPDATE encryption_key_sets SET key_name = 'renamed' WHERE key_name = 'empty'")
	refused(t, db, "deleted key set", "DELETE FROM encryption_key_sets WHERE key_name = 'empty'")
	refused(t, db, "empty key set name", addSet, "")
	refused(t, db, "lease of 0", "UPDATE encryption_key_sets SET lease_seconds = 0 WHERE key_name = 'pii'")
	refused(t, db, "truncated key sets", "TRUNCATE encryption_key_sets CASCADE")
	refused(t, db, "truncated generations", "TRUNCATE encryption_key_versions")

	refused(t, db, "another real key for a generation", "UPDATE encryption_key_versions SET key_id = 'k9' WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "renumbered generation", "UPDATE encryption_key_versions SET version = 9 WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "generation moved to another key set", "UPDATE encryption_key_versions SET key_name = 'empty' WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "deleted generation", "DELETE FROM encryption_key_versions WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "two current generations", "UPDATE encryption_key_versions SET can_encrypt = true, expires_at = $1 WHERE key_name = 'pii' AND version = 1", expiry)
	refused(t, db, "current generation without decryption", "UPDATE encryption_key_versions SET can_decrypt = false WHERE key_name = 'pii' AND version = 2")
	refused(t, db, "current generation without deadline", "UPDATE encryption_key_versions SET expires_at = NULL WHERE key_name = 'pii' AND version = 2")
	refused(t, db, "current generation without limit", "UPDATE encryption_key_versions SET max_encryptions = NULL WHERE key_name = 'pii' AND version = 2")
	refused(t, db, "infinite deadline", "UPDATE encryption_key_versions SET expires_at = 'infinity' WHERE key_name = 'pii' AND version = 2")
	refused(t, db, "infinitely early deadline", "UPDATE encryption_key_versions SET expires_at = '-infinity' WHERE key_name = 'pii' AND version = 2")
	refused(t, db, "infinite deadline of a generation that does not encrypt", "UPDATE encryption_key_versions SET expires_at = 'infinity' WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "new generation with an infinite deadline", "INSERT INTO encryption_key_versions (key_name, version, key_id, expires_at) VALUES ('pii', 3, 'k3', '-infinity')")
	refused(t, db, "generation 0", addVersion, "pii", 0, "k0", false, true, nil, 10)
	refused(t, db, "generation 2^32", addVersion, "pii", int64(1)<<32, "k0", false, true, nil, 10)
	refused(t, db, "generation number reused", addVersion, "pii", 1, "k0", false, true, nil, 10)
	refused(t, db, "real key reused in the key set", addVersion, "pii", 3, "k1", false, true, nil, 10)
	refused(t, db, "empty real key", addVersion, "pii", 3, "", false, true, nil, 10)
	refused(t, db, "limit of 0", addVersion, "pii", 3, "k3", false, true, nil, 0)
	refused(t, db, "limit above 2^32", addVersion, "pii", 3, "k3", false, true, nil, int64(1)<<32+1)
	refused(t, db, "generation of an unknown key set", addVersion, "nope", 1, "k1", false, true, nil, 10)

	if after := load(t, s, "pii", "empty"); !sameStates(after, before) {
		t.Fatalf("a refused statement changed the state:\n%+v\n%+v", before, after)
	}
}

// The update the schema's comment describes: it changes a key set only when
// its revision is the expected one.
func TestExpectedRevision(t *testing.T) {
	db := openKeyDB(t)
	s := newKeyStore(t, db)
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k1", true, true, expiry, 10)
	exec(t, db, addVersion, "pii", 2, "k2", false, true, nil, 10)
	seen := one(t, s, "pii").Revision

	switchTo := func(expected uint64, from, to int) (bool, error) {
		tx, err := db.Begin()
		if err != nil {
			return false, err
		}
		defer func() { _ = tx.Rollback() }()
		res, err := tx.Exec("UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = 'pii' AND revision = $1", int64(expected))
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return false, nil
		}
		if _, err := tx.Exec("UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = $1", from); err != nil {
			return false, err
		}
		if _, err := tx.Exec("UPDATE encryption_key_versions SET can_encrypt = true, expires_at = $2 WHERE key_name = 'pii' AND version = $1", to, expiry); err != nil {
			return false, err
		}
		return true, tx.Commit()
	}
	// Two administrators act on the same revision: one of them wins.
	var wg sync.WaitGroup
	var won atomic.Int64
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := switchTo(seen, 1, 2)
			if err != nil {
				t.Error(err)
			}
			if ok {
				won.Add(1)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d switches succeeded", won.Load())
	}
	st := one(t, s, "pii")
	if st.Revision <= seen || !st.Versions[1].CanEncrypt || st.Versions[0].CanEncrypt {
		t.Fatalf("%+v", st)
	}
	if ok, err := switchTo(seen, 2, 1); err != nil || ok {
		t.Fatalf("a switch on an outdated revision: %v, %v", ok, err)
	}
}

// Readers during switches: every answer is one committed state. A revision
// always comes with the same content, never goes back for a reader, and a
// state never has two current generations or none.
func TestLoadReadsOneSnapshot(t *testing.T) {
	db := openKeyDB(t)
	db.SetMaxOpenConns(8)
	s := newKeyStore(t, db)
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k1", true, true, expiry, 10)
	exec(t, db, addVersion, "pii", 2, "k2", false, true, expiry, 10)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	content := map[uint64]uint32{} // revision -> current generation
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var last uint64
			for {
				select {
				case <-stop:
					return
				default:
				}
				states, err := s.Load(context.Background(), []string{"pii"})
				if err != nil || len(states) != 1 {
					t.Errorf("%v, %v", states, err)
					return
				}
				st := states[0]
				var current []uint32
				for _, v := range st.Versions {
					if v.CanEncrypt {
						current = append(current, v.Version)
					}
				}
				if len(current) != 1 || len(st.Versions) != 2 {
					t.Errorf("revision %d: current generations %v of %d", st.Revision, current, len(st.Versions))
					return
				}
				if st.Revision < last {
					t.Errorf("revision went back from %d to %d", last, st.Revision)
					return
				}
				last = st.Revision
				mu.Lock()
				if seen, ok := content[st.Revision]; ok && seen != current[0] {
					t.Errorf("revision %d with generation %d and %d", st.Revision, seen, current[0])
				}
				content[st.Revision] = current[0]
				mu.Unlock()
			}
		}()
	}
	for i := range 150 {
		from, to := 1+i%2, 2-i%2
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
	close(stop)
	wg.Wait()
	if len(content) < 2 {
		t.Fatalf("the readers saw %d revisions", len(content))
	}
}

// Random statements of an administrator, checked after each one: the
// revision never goes back; it increases exactly when what Load returns
// changed; and every state the store returns is one the Engine accepts.
func TestRandomAdministration(t *testing.T) {
	db := openKeyDB(t)
	s := newKeyStore(t, db)
	exec(t, db, addSet, "pii")
	rng := rand.New(rand.NewPCG(1, 2))
	previous := one(t, s, "pii")
	var accepted, refusedCount int
	for i := range 400 {
		version := 1 + rng.IntN(4)
		var query string
		var args []any
		switch rng.IntN(9) {
		case 0:
			query, args = addVersion, []any{"pii", version, fmt.Sprintf("k%d", 1+rng.IntN(5)), rng.IntN(4) == 0, rng.IntN(4) != 0, expiry, 10}
		case 1:
			query, args = "UPDATE encryption_key_versions SET can_encrypt = $2 WHERE key_name = 'pii' AND version = $1", []any{version, rng.IntN(2) == 0}
		case 2:
			query, args = "UPDATE encryption_key_versions SET can_decrypt = $2 WHERE key_name = 'pii' AND version = $1", []any{version, rng.IntN(2) == 0}
		case 3:
			query, args = "UPDATE encryption_key_versions SET expires_at = $2 WHERE key_name = 'pii' AND version = $1", []any{version, []any{nil, expiry, expiry.Add(time.Hour)}[rng.IntN(3)]}
		case 4:
			query, args = "UPDATE encryption_key_versions SET max_encryptions = $2 WHERE key_name = 'pii' AND version = $1", []any{version, []any{nil, 10, 20}[rng.IntN(3)]}
		case 5:
			query, args = "UPDATE encryption_key_sets SET lease_seconds = $1 WHERE key_name = 'pii'", []any{[]any{nil, 30, 60}[rng.IntN(3)]}
		case 6:
			query, args = "UPDATE encryption_key_versions SET key_id = $2 WHERE key_name = 'pii' AND version = $1", []any{version, fmt.Sprintf("k%d", 1+rng.IntN(5))}
		case 7:
			query, args = "DELETE FROM encryption_key_versions WHERE key_name = 'pii' AND version = $1", []any{version}
		case 8:
			query, args = "UPDATE encryption_key_sets SET revision = revision + $1 WHERE key_name = 'pii'", []any{rng.IntN(5) - 2}
		}
		_, err := db.Exec(query, args...)
		if err == nil {
			accepted++
		} else {
			refusedCount++
		}
		now := one(t, s, "pii")
		same := now
		same.Revision = previous.Revision
		changed := !sameStates([]managed.KeySetState{same}, []managed.KeySetState{previous})
		switch {
		case now.Revision < previous.Revision:
			t.Fatalf("step %d, %s %v: revision went back from %d to %d", i, query, args, previous.Revision, now.Revision)
		case changed && now.Revision == previous.Revision:
			t.Fatalf("step %d, %s %v: content changed at revision %d", i, query, args, now.Revision)
		case err != nil && (changed || now.Revision != previous.Revision):
			t.Fatalf("step %d, %s %v: a refused statement changed the state", i, query, args)
		}
		// A generation keeps its real key, and none disappears.
		for _, old := range previous.Versions {
			found := false
			for _, v := range now.Versions {
				found = found || (v.Version == old.Version && v.KeyID == old.KeyID)
			}
			if !found {
				t.Fatalf("step %d, %s %v: generation %d lost its real key", i, query, args, old.Version)
			}
		}
		if !acceptedByEngine(t, s) {
			t.Fatalf("step %d, %s %v: the Engine refuses %+v", i, query, args, now)
		}
		previous = now
	}
	if accepted < 50 || refusedCount < 50 {
		t.Fatalf("%d accepted and %d refused statements: the test is one-sided", accepted, refusedCount)
	}
}

// acceptedByEngine reports whether a new Engine accepts the store's state
// of "pii".
func acceptedByEngine(t *testing.T, s *postgres.KeyStore) bool {
	t.Helper()
	e, err := managed.NewEngine(context.Background(), managed.EngineConfig{
		Store: s, Keys: noKeys{}, KeyNames: []string{"pii"},
		Consume:       func(context.Context, reseal.UsageRequest) error { return errors.New("unused") },
		LeaseDuration: time.Hour, LoadTimeout: time.Minute,
	})
	if err != nil {
		return false
	}
	_, ok := e.Status("pii")
	return ok
}

type noKeys struct{}

func (noKeys) Resolve(context.Context, string) ([32]byte, error) {
	return [32]byte{}, errors.New("unused")
}

// --- a database that answers with prepared rows ---

// fakeDB answers every query with rows, or fails with err.
type fakeDB struct {
	rows    [][]driver.Value
	err     error
	rowsErr error
	queries atomic.Int64
	lastArg atomic.Value
}

func (f *fakeDB) Connect(context.Context) (driver.Conn, error) { return &fakeConn{f}, nil }
func (f *fakeDB) Driver() driver.Driver                        { return nil }

type fakeConn struct{ db *fakeDB }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error) {
	return nil, errors.New("the store must not open a transaction")
}
func (c *fakeConn) QueryContext(_ context.Context, _ string, args []driver.NamedValue) (driver.Rows, error) {
	c.db.queries.Add(1)
	if len(args) == 1 {
		c.db.lastArg.Store(args[0].Value)
	}
	if c.db.err != nil {
		return nil, c.db.err
	}
	return &fakeRows{rows: c.db.rows, err: c.db.rowsErr}, nil
}

type fakeRows struct {
	rows [][]driver.Value
	err  error
}

func (r *fakeRows) Columns() []string {
	return []string{"recovery", "key_name", "revision", "lease_seconds", "version", "key_id", "can_encrypt", "can_decrypt", "expires_at", "max_encryptions"}
}
func (r *fakeRows) Close() error { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		if r.err != nil {
			return r.err
		}
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

func row(recovery bool, name string, revision int64, lease any, version any, keyID any, enc, dec any, expires any, limit any) []driver.Value {
	return []driver.Value{recovery, name, revision, lease, version, keyID, enc, dec, expires, limit}
}

func good(name string, version int64) []driver.Value {
	return row(false, name, 7, nil, version, fmt.Sprintf("k%d", version), false, true, nil, int64(10))
}

// An answer from a database in recovery confirms nothing.
func TestStandbyIsRefused(t *testing.T) {
	fake := &fakeDB{rows: [][]driver.Value{good("a", 1), row(true, "pii", 7, nil, int64(1), "k1", true, true, expiry, int64(10))}}
	states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "pii"})
	if !errors.Is(err, postgres.ErrNotPrimary) || states != nil {
		t.Fatalf("%v, %v", states, err)
	}
}

// The names reach the database as one JSON array, whatever they contain.
func TestNamesAreSentAsJSON(t *testing.T) {
	fake := &fakeDB{}
	if _, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{`a"b`, "c,d", "é\\"}); err != nil {
		t.Fatal(err)
	}
	if got := fake.lastArg.Load(); got != `["a\"b","c,d","é\\"]` {
		t.Fatalf("argument %q", got)
	}
}

// A key set whose rows hold values outside the schema's ranges is left out;
// the others are returned.
func TestOutOfRangeRowsAreLeftOut(t *testing.T) {
	for name, bad := range map[string][]driver.Value{
		"revision 0":        row(false, "bad", 0, nil, int64(1), "k1", false, true, nil, int64(10)),
		"negative revision": row(false, "bad", -1, nil, int64(1), "k1", false, true, nil, int64(10)),
		"lease 0":           row(false, "bad", 7, int64(0), int64(1), "k1", false, true, nil, int64(10)),
		"lease too long":    row(false, "bad", 7, int64(9223372037), int64(1), "k1", false, true, nil, int64(10)),
		"generation 0":      row(false, "bad", 7, nil, int64(0), "k1", false, true, nil, int64(10)),
		"generation 2^32":   row(false, "bad", 7, nil, int64(1)<<32, "k1", false, true, nil, int64(10)),
		"no real key":       row(false, "bad", 7, nil, int64(1), nil, false, true, nil, int64(10)),
		"no permission":     row(false, "bad", 7, nil, int64(1), "k1", nil, true, nil, int64(10)),
		"no read flag":      row(false, "bad", 7, nil, int64(1), "k1", false, nil, nil, int64(10)),
		"limit 0":           row(false, "bad", 7, nil, int64(1), "k1", false, true, nil, int64(0)),
		"limit above 2^32":  row(false, "bad", 7, nil, int64(1), "k1", false, true, nil, int64(1)<<32+1),
	} {
		// The bad row is the second of three of its key set, between two
		// other key sets.
		fake := &fakeDB{rows: [][]driver.Value{good("a", 1), good("bad", 5), bad, good("bad", 6), good("c", 1), good("c", 2)}}
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "bad", "c"})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var names []string
		for _, st := range states {
			names = append(names, fmt.Sprintf("%s/%d", st.KeyName, len(st.Versions)))
		}
		if !reflect.DeepEqual(names, []string{"a/1", "c/2"}) {
			t.Errorf("%s: %v", name, names)
		}
	}
	// The limits themselves are accepted.
	fake := &fakeDB{rows: [][]driver.Value{row(false, "ok", 1, int64(9223372036), int64(4294967295), "k", true, true, expiry, int64(1)<<32)}}
	states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"ok"})
	if err != nil || len(states) != 1 || states[0].Lease != 9223372036*time.Second || states[0].Versions[0].Version != 4294967295 || states[0].Versions[0].MaxEncryptions != 1<<32 {
		t.Fatalf("%+v, %v", states, err)
	}
}

// Errors of the driver are returned to the direct caller, wrapped, without
// a partial answer.
func TestDriverErrors(t *testing.T) {
	cause := errors.New("driver: connection lost")
	for name, fake := range map[string]*fakeDB{
		"query":    {err: cause},
		"rows":     {rows: [][]driver.Value{good("a", 1)}, rowsErr: cause},
		"bad type": {rows: [][]driver.Value{row(false, "a", 7, nil, "not a number", "k1", false, true, nil, int64(10))}},
	} {
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a"})
		if err == nil || states != nil || !strings.HasPrefix(err.Error(), "reseal/postgres: load key sets: ") {
			t.Errorf("%s: %v, %v", name, states, err)
		}
		if name != "bad type" && !errors.Is(err, cause) {
			t.Errorf("%s: the cause is lost: %v", name, err)
		}
	}
}

// A writer whose search path leads to another schema with key set tables
// still increases the revision of the key set it wrote to.
func TestRevisionFollowsTheWrittenSchema(t *testing.T) {
	ctx := context.Background()
	db := openKeyDB(t)
	exec(t, db, addSet, "pii")
	var own string
	if err := db.QueryRow("SELECT current_schema()").Scan(&own); err != nil {
		t.Fatal(err)
	}
	other := own + "_other"
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+other+" CASCADE")
		_ = conn.Close()
	})
	for _, statement := range []string{
		"CREATE SCHEMA " + other,
		"SET search_path TO " + other,
		postgres.KeySetSchema,
		"INSERT INTO encryption_key_sets (key_name) VALUES ('pii')",
		"INSERT INTO " + own + ".encryption_key_versions (key_name, version, key_id, can_encrypt, can_decrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', true, true, '2031-02-03T04:05:06Z', 100)",
	} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%.60s: %v", statement, err)
		}
	}
	for schema, want := range map[string]int64{own: 2, other: 1} {
		var revision int64
		if err := conn.QueryRowContext(ctx, "SELECT revision FROM "+schema+".encryption_key_sets WHERE key_name = 'pii'").Scan(&revision); err != nil {
			t.Fatal(err)
		}
		if revision != want {
			t.Errorf("schema %s: revision %d, want %d", schema, revision, want)
		}
	}
}
