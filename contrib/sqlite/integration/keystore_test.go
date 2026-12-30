package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/sqlite"
	"github.com/moznion/go-reseal/managed"
)

// openKeyDB creates a file with the key set tables and returns a pool on it.
func openKeyDB(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "encryption_keys.db")
	db := open(t, path, "rwc")
	for _, statement := range sqlite.KeySetSchema {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	return db
}

func newKeyStore(t *testing.T, db *sql.DB) *sqlite.KeyStore {
	t.Helper()
	s, err := sqlite.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// run executes a statement written with numbered parameters, which may
// appear in any order, as MySQL's positional ones.
func run(x interface {
	Exec(string, ...any) (sql.Result, error)
}, query string, args ...any) (sql.Result, error) {
	var ordered []any
	var b strings.Builder
	for i := 0; i < len(query); i++ {
		if query[i] != '$' {
			b.WriteByte(query[i])
			continue
		}
		n := 0
		for i+1 < len(query) && query[i+1] >= '0' && query[i+1] <= '9' {
			i++
			n = n*10 + int(query[i]-'0')
		}
		ordered = append(ordered, args[n-1])
		b.WriteByte('?')
	}
	if ordered == nil {
		ordered = append(ordered, args...)
	}
	// A deadline is stored as microseconds since 1970.
	for i, a := range ordered {
		if at, ok := a.(time.Time); ok {
			ordered[i] = at.UnixMicro()
		}
	}
	return x.Exec(b.String(), ordered...)
}

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := run(db, query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// refused runs a statement the schema must refuse.
func refused(t *testing.T, db *sql.DB, why, query string, args ...any) {
	t.Helper()
	if _, err := run(db, query, args...); err == nil {
		t.Errorf("%s: the database accepted %s", why, query)
	}
}

func load(t *testing.T, s *sqlite.KeyStore, names ...string) []managed.KeySetState {
	t.Helper()
	states, err := s.Load(context.Background(), names)
	if err != nil {
		t.Fatal(err)
	}
	return states
}

func one(t *testing.T, s *sqlite.KeyStore, name string) managed.KeySetState {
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
	// addSchemeVersion is addVersion with the scheme of the generation.
	addSchemeVersion = "INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, can_decrypt, expires_at, max_encryptions, scheme) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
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
			{KeyName: odd, KeyID: "k1", Version: 4294967295, Scheme: reseal.SchemeAES256GCM, CanEncrypt: true, CanDecrypt: true, ExpiresAt: expiry, MaxEncryptions: 1},
		}},
		{KeyName: "empty", Revision: 1},
		{KeyName: "pii", Revision: 4, Versions: []reseal.KeyMetadata{
			{KeyName: "pii", KeyID: "k1", Version: 1, Scheme: reseal.SchemeAES256GCM, CanDecrypt: true, MaxEncryptions: 1000},
			{KeyName: "pii", KeyID: "k2", Version: 2, Scheme: reseal.SchemeAES256GCM, CanEncrypt: true, CanDecrypt: true, ExpiresAt: expiry, MaxEncryptions: 1 << 32},
			{KeyName: "pii", KeyID: "k3", Version: 3, Scheme: reseal.SchemeAES256GCM},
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
	ignore := strings.Replace(addVersion, "INSERT", "INSERT OR IGNORE", 1)
	step(false, ignore, "pii", 2, "k2", false, true, nil, 10) // same generation
	step(true, ignore, "pii", 3, "k3", false, true, nil, 10)  // a new one is written
	step(false, ignore, "pii", 3, "k3", false, true, nil, 10)
	const upsert = " ON CONFLICT (key_name, version) DO UPDATE SET max_encryptions = excluded.max_encryptions"
	step(false, addVersion+upsert, "pii", 3, "k3", false, true, nil, 10)
	step(true, addVersion+upsert, "pii", 3, "k3", false, true, nil, 11)
	// One statement, two rows: only the new one counts.
	before := last
	step(true, "INSERT OR IGNORE INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 3, 'k3'), ('pii', 4, 'k4')")
	if last != before+1 {
		t.Errorf("revision moved from %d to %d for one new row", before, last)
	}
	// A row that is put in the place of a generation, with the same real
	// key, is a change like any other.
	replace := strings.Replace(addVersion, "INSERT", "INSERT OR REPLACE", 1)
	step(true, replace, "pii", 4, "k4", false, true, nil, 77)
	step(true, replace, "pii", 4, "k4", false, false, nil, 77)
	if got := one(t, s, "pii"); len(got.Versions) != 4 || got.Versions[3].KeyID != "k4" || got.Versions[3].MaxEncryptions != 77 || got.Versions[3].CanDecrypt {
		t.Fatalf("after the replacement: %+v", got)
	}
	// The administrator's compare-and-swap on a revision read before a
	// skipped INSERT still succeeds.
	exec(t, db, ignore, "pii", 4, "k4", false, true, nil, 10)
	res, err := run(db, "UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = 'pii' AND revision = $1", int64(last))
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
	if _, err := run(tx, "UPDATE encryption_key_versions SET can_decrypt = true WHERE key_name = 'pii' AND version = 1"); err != nil {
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
	refused(t, db, "all key sets deleted", "DELETE FROM encryption_key_sets")
	refused(t, db, "all generations deleted", "DELETE FROM encryption_key_versions")
	refused(t, db, "flag of 2", "UPDATE encryption_key_versions SET can_decrypt = 2 WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "text as a revision", "UPDATE encryption_key_sets SET revision = 'next' WHERE key_name = 'pii'")
	refused(t, db, "text as a deadline", "UPDATE encryption_key_versions SET expires_at = '2031-01-01' WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "blob as a key set name", "INSERT INTO encryption_key_sets (key_name) VALUES (x'70')")
	// Whatever the settings of the connection, a row is not put in the
	// place of a key set, and a generation gets no other real key.
	for _, pragmas := range [][]string{nil, {"PRAGMA foreign_keys = ON", "PRAGMA recursive_triggers = ON"}, {"PRAGMA foreign_keys = OFF", "PRAGMA recursive_triggers = OFF"}} {
		conn, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pragmas {
			if _, err := conn.ExecContext(context.Background(), p); err != nil {
				t.Fatal(err)
			}
		}
		for why, stmt := range map[string]string{
			"replaced key set":                         "INSERT OR REPLACE INTO encryption_key_sets (key_name) VALUES ('pii')",
			"replaced key set without generations":     "INSERT OR REPLACE INTO encryption_key_sets (key_name) VALUES ('empty')",
			"key set inserted again":                   "INSERT OR IGNORE INTO encryption_key_sets (key_name, revision) VALUES ('empty', 1)",
			"generation replaced with another key":     "INSERT OR REPLACE INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 1, 'k9')",
			"real key moved to another generation":     "INSERT OR REPLACE INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 9, 'k1')",
			"generation ignored with another key":      "INSERT OR IGNORE INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 1, 'k9')",
			"generation of an unknown key set":         "INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('nope', 1, 'k1')",
			"generation moved by update or replace":    "UPDATE OR REPLACE encryption_key_versions SET version = 2 WHERE key_name = 'pii' AND version = 1",
			"current generation replaced by a new one": "INSERT OR REPLACE INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 8, 'k8', 1, 1, 10)",
			"current generation replaced by an update": "UPDATE OR REPLACE encryption_key_versions SET can_encrypt = 1, expires_at = 1, max_encryptions = 10 WHERE key_name = 'pii' AND version <> (SELECT version FROM encryption_key_versions WHERE key_name = 'pii' AND can_encrypt = 1)",
			"deleted generation":                       "DELETE FROM encryption_key_versions WHERE key_name = 'pii' AND version = 1",
			"deleted key set":                          "DELETE FROM encryption_key_sets WHERE key_name = 'empty'",
			"revision going back by update or replace": "UPDATE OR REPLACE encryption_key_sets SET revision = 1 WHERE key_name = 'pii'",
		} {
			if _, err := conn.ExecContext(context.Background(), stmt); err == nil {
				t.Errorf("%s with %v: the database accepted %s", why, pragmas, stmt)
			}
		}
		_ = conn.Close()
	}

	refused(t, db, "another real key for a generation", "UPDATE encryption_key_versions SET key_id = 'k9' WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "renumbered generation", "UPDATE encryption_key_versions SET version = 9 WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "generation moved to another key set", "UPDATE encryption_key_versions SET key_name = 'empty' WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "deleted generation", "DELETE FROM encryption_key_versions WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "two current generations", "UPDATE encryption_key_versions SET can_encrypt = true, expires_at = $1 WHERE key_name = 'pii' AND version = 1", expiry)
	refused(t, db, "current generation without decryption", "UPDATE encryption_key_versions SET can_decrypt = false WHERE key_name = 'pii' AND version = 2")
	refused(t, db, "current generation without deadline", "UPDATE encryption_key_versions SET expires_at = NULL WHERE key_name = 'pii' AND version = 2")
	refused(t, db, "current generation without limit", "UPDATE encryption_key_versions SET max_encryptions = NULL WHERE key_name = 'pii' AND version = 2")
	refused(t, db, "another scheme for a generation", "UPDATE encryption_key_versions SET scheme = 2 WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "another scheme for the current generation", "UPDATE encryption_key_versions SET scheme = 2 WHERE key_name = 'pii' AND version = 2")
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
		res, err := run(tx, "UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = 'pii' AND revision = $1", int64(expected))
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return false, nil
		}
		if _, err := run(tx, "UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = $1", from); err != nil {
			return false, err
		}
		if _, err := run(tx, "UPDATE encryption_key_versions SET can_encrypt = true, expires_at = $2 WHERE key_name = 'pii' AND version = $1", to, expiry); err != nil {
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
		if _, err := run(tx, "UPDATE encryption_key_versions SET can_encrypt = false WHERE key_name = 'pii' AND version = $1", from); err != nil {
			t.Fatal(err)
		}
		if _, err := run(tx, "UPDATE encryption_key_versions SET can_encrypt = true WHERE key_name = 'pii' AND version = $1", to); err != nil {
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
		_, err := run(db, query, args...)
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
func acceptedByEngine(t *testing.T, s *sqlite.KeyStore) bool {
	t.Helper()
	e, err := managed.NewEngine(context.Background(), managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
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

// A statement with OR REPLACE deletes the rows it conflicts with. No such
// statement removes the current generation, whatever the settings of the
// connection.
func TestReplaceDoesNotDeleteTheCurrentGeneration(t *testing.T) {
	const addCurrent = "INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 9, 'k9', 1, 1, 10)"
	for _, pragma := range []string{"PRAGMA recursive_triggers = OFF", "PRAGMA recursive_triggers = ON"} {
		db := openKeyDB(t)
		db.SetMaxOpenConns(1)
		s := newKeyStore(t, db)
		exec(t, db, pragma)
		exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
		exec(t, db, "INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', 1, 1, 10)")
		exec(t, db, "INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 2, 'k2')")
		before := one(t, s, "pii")
		for _, stmt := range []string{
			"INSERT OR REPLACE " + addCurrent,
			"REPLACE " + addCurrent,
			"INSERT " + addCurrent,
			"UPDATE OR REPLACE encryption_key_versions SET can_encrypt = 1, expires_at = 1, max_encryptions = 10 WHERE key_name = 'pii' AND version = 2",
			"UPDATE encryption_key_versions SET can_encrypt = 1, expires_at = 1, max_encryptions = 10 WHERE key_name = 'pii' AND version = 2",
		} {
			if _, err := db.Exec(stmt); err == nil {
				t.Errorf("%s: the database accepted %s", pragma, stmt)
			}
			if got := one(t, s, "pii"); !sameStates([]managed.KeySetState{got}, []managed.KeySetState{before}) {
				t.Fatalf("%s: after %s: %+v, was %+v", pragma, stmt, got, before)
			}
		}
		// The current generation itself can be written again, with the
		// same real key. With recursive_triggers the DELETE trigger
		// refuses the replacement.
		_, err := db.Exec("INSERT OR REPLACE INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', 1, 1, 12)")
		got := one(t, s, "pii")
		if strings.HasSuffix(pragma, "OFF") {
			if err != nil || len(got.Versions) != 2 || !got.Versions[0].CanEncrypt || got.Versions[0].MaxEncryptions != 12 || got.Revision <= before.Revision {
				t.Fatalf("%s: the current generation written again: %v, %+v", pragma, err, got)
			}
		} else if err == nil || !sameStates([]managed.KeySetState{got}, []managed.KeySetState{before}) {
			t.Fatalf("%s: the current generation written again: %v, %+v", pragma, err, got)
		}

		// The switch itself still works: the old generation first.
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for _, stmt := range []string{
			"UPDATE encryption_key_versions SET can_encrypt = 0 WHERE key_name = 'pii' AND version = 1",
			"UPDATE encryption_key_versions SET can_encrypt = 1, expires_at = 1, max_encryptions = 10 WHERE key_name = 'pii' AND version = 2",
		} {
			if _, err := tx.Exec(stmt); err != nil {
				t.Fatalf("%s: %s: %v", pragma, stmt, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		// A change of the current generation that keeps it the current one.
		exec(t, db, "UPDATE encryption_key_versions SET max_encryptions = 11 WHERE key_name = 'pii' AND version = 2")
		got = one(t, s, "pii")
		if len(got.Versions) != 2 || got.Versions[0].CanEncrypt || !got.Versions[1].CanEncrypt || got.Versions[1].MaxEncryptions != 11 {
			t.Fatalf("%s: after the switch: %+v", pragma, got)
		}
	}
}

// Temporary tables with the names of the key set tables do not stand in
// for them.
func TestTemporaryTablesDoNotShadowTheKeySets(t *testing.T) {
	db := openKeyDB(t)
	db.SetMaxOpenConns(1)
	s := newKeyStore(t, db)
	exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	exec(t, db, "INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 1, 'k1')")
	before := one(t, s, "pii")
	exec(t, db, "CREATE TEMP TABLE encryption_key_sets (key_name TEXT, revision INTEGER, lease_seconds INTEGER)")
	exec(t, db, "CREATE TEMP TABLE encryption_key_versions (key_name TEXT, version INTEGER, key_id TEXT, can_encrypt INTEGER, can_decrypt INTEGER, expires_at INTEGER, max_encryptions INTEGER, scheme INTEGER)")
	exec(t, db, "INSERT INTO temp.encryption_key_sets VALUES ('pii', 99, NULL), ('other', 1, NULL)")
	exec(t, db, "INSERT INTO temp.encryption_key_versions VALUES ('pii', 7, 'k7', 0, 1, NULL, NULL, 1)")
	if got := load(t, s, "pii", "other"); !sameStates(got, []managed.KeySetState{before}) {
		t.Fatalf("got %+v, want %+v", got, before)
	}
}

// A temporary table with the name of the table-valued function of the
// read_uncommitted setting does not answer for the connection: the store
// reads the setting itself and refuses the connection.
func TestTemporaryTableDoesNotHideReadUncommitted(t *testing.T) {
	db := openKeyDB(t)
	db.SetMaxOpenConns(1) // the temporary table and the setting belong to this connection
	s := newKeyStore(t, db)
	exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	exec(t, db, "INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 1, 'k1')")
	before := one(t, s, "pii")
	exec(t, db, "CREATE TEMP TABLE pragma_read_uncommitted (read_uncommitted INTEGER)")
	exec(t, db, "INSERT INTO temp.pragma_read_uncommitted VALUES (0)")
	// The temporary table alone changes nothing.
	if got := one(t, s, "pii"); !sameStates([]managed.KeySetState{got}, []managed.KeySetState{before}) {
		t.Fatalf("with the temporary table: %+v, want %+v", got, before)
	}
	exec(t, db, "PRAGMA read_uncommitted = 1")
	// The table does answer a query for the setting with zero.
	var shown int
	if err := db.QueryRow("SELECT read_uncommitted FROM pragma_read_uncommitted").Scan(&shown); err != nil || shown != 0 {
		t.Fatalf("the temporary table shows %d, %v", shown, err)
	}
	if states, err := s.Load(context.Background(), []string{"pii"}); !errors.Is(err, sqlite.ErrReadUncommitted) || states != nil {
		t.Fatalf("with read_uncommitted on behind the temporary table: %v, %v", states, err)
	}
	exec(t, db, "PRAGMA read_uncommitted = 0")
	if got := one(t, s, "pii"); !sameStates([]managed.KeySetState{got}, []managed.KeySetState{before}) {
		t.Fatalf("with read_uncommitted off: %+v, want %+v", got, before)
	}
}

// The tables have no rowid. With one, a statement with OR REPLACE that
// names the rowid of another row deletes that row, of whatever key set,
// without a DELETE trigger and without a new revision.
func TestNoRowIDToConflictOn(t *testing.T) {
	for _, pragma := range []string{"PRAGMA recursive_triggers = OFF", "PRAGMA recursive_triggers = ON"} {
		db := openKeyDB(t)
		db.SetMaxOpenConns(1)
		s := newKeyStore(t, db)
		exec(t, db, pragma)
		exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii'), ('other')")
		exec(t, db, "INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 1, 'k1')")
		before := load(t, s, "pii", "other")
		if len(before) != 2 || len(before[1].Versions) != 1 {
			t.Fatalf("%s: %+v", pragma, before)
		}
		for _, table := range []string{"encryption_key_sets", "encryption_key_versions"} {
			var id int64
			for _, column := range []string{"rowid", "oid", "_rowid_"} {
				if err := db.QueryRow("SELECT " + column + " FROM " + table + " LIMIT 1").Scan(&id); err == nil {
					t.Errorf("%s: %s has a %s", pragma, table, column)
				}
			}
		}
		for _, stmt := range []string{
			"INSERT OR REPLACE INTO encryption_key_versions (rowid, key_name, version, key_id) VALUES (1, 'other', 2, 'k2')",
			"INSERT OR REPLACE INTO encryption_key_versions (oid, key_name, version, key_id) VALUES (1, 'other', 2, 'k2')",
			"UPDATE OR REPLACE encryption_key_versions SET rowid = 1 WHERE key_name = 'pii'",
			"INSERT OR REPLACE INTO encryption_key_sets (rowid, key_name) VALUES (1, 'third')",
			"INSERT OR REPLACE INTO encryption_key_sets (rowid, key_name) VALUES (2, 'third')",
			"UPDATE OR REPLACE encryption_key_sets SET rowid = 1",
		} {
			if _, err := db.Exec(stmt); err == nil {
				t.Errorf("%s: the database accepted %s", pragma, stmt)
			}
			if after := load(t, s, "pii", "other", "third"); !sameStates(after, before) {
				t.Fatalf("%s: after %s:\n%+v\n%+v", pragma, stmt, after, before)
			}
		}
		// Rows of other key sets do not get in each other's way.
		exec(t, db, "INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('other', 1, 'k1')")
		after := load(t, s, "pii", "other")
		if len(after) != 2 || len(after[0].Versions) != 1 || len(after[1].Versions) != 1 || after[1].Revision != before[1].Revision {
			t.Fatalf("%s: %+v", pragma, after)
		}
	}
}

// In shared-cache mode a connection with read_uncommitted on reads a switch
// that another connection of the process has not committed. The store
// refuses such a connection; after the roll-back the committed state is
// read as before.
func TestReadUncommittedIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "encryption_keys.db")
	shared := func(pragmas ...string) *sql.DB {
		t.Helper()
		dsn := "file:" + path + "?cache=shared&_pragma=busy_timeout(5000)"
		for _, p := range pragmas {
			dsn += "&_pragma=" + p
		}
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin := shared()
	for _, statement := range sqlite.KeySetSchema {
		exec(t, admin, statement)
	}
	exec(t, admin, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	exec(t, admin, "INSERT INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 1, 'k1', 1, 1, 10)")
	exec(t, admin, "INSERT INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 2, 'k2')")
	committed := one(t, newKeyStore(t, admin), "pii")

	dirty := shared("read_uncommitted(1)")
	tx, err := admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		"UPDATE encryption_key_versions SET can_encrypt = 0 WHERE key_name = 'pii' AND version = 1",
		"UPDATE encryption_key_versions SET can_encrypt = 1, expires_at = 1, max_encryptions = 10 WHERE key_name = 'pii' AND version = 2",
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// The connection does see the open switch.
	var revision uint64
	if err := dirty.QueryRow("SELECT revision FROM encryption_key_sets WHERE key_name = 'pii'").Scan(&revision); err != nil || revision <= committed.Revision {
		t.Fatalf("the connection read revision %d, %v; the committed one is %d", revision, err, committed.Revision)
	}
	if states, err := newKeyStore(t, dirty).Load(context.Background(), []string{"pii"}); !errors.Is(err, sqlite.ErrReadUncommitted) || states != nil {
		t.Fatalf("with read_uncommitted during the open switch: %v, %v", states, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := one(t, newKeyStore(t, shared()), "pii"); !sameStates([]managed.KeySetState{got}, []managed.KeySetState{committed}) {
		t.Fatalf("after the roll-back: %+v, want %+v", got, committed)
	}
	if states, err := newKeyStore(t, dirty).Load(context.Background(), []string{"pii"}); !errors.Is(err, sqlite.ErrReadUncommitted) || states != nil {
		t.Fatalf("with read_uncommitted after the roll-back: %v, %v", states, err)
	}
	// The setting is the connection's: turned off, the connection is
	// accepted.
	exec(t, dirty, "PRAGMA read_uncommitted = 0")
	if got := one(t, newKeyStore(t, dirty), "pii"); !sameStates([]managed.KeySetState{got}, []managed.KeySetState{committed}) {
		t.Fatalf("with read_uncommitted off: %+v", got)
	}
}

// A generation names its scheme. One of scheme 2 can be the current one
// without a limit, one of scheme 1 cannot, and the scheme of a generation
// never changes.
func TestSchemeOfAGeneration(t *testing.T) {
	db := openKeyDB(t)
	s := newKeyStore(t, db)
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k1", false, true, nil, 10)
	exec(t, db, addSchemeVersion, "pii", 2, "x2", true, true, expiry, nil, 2)
	exec(t, db, addSchemeVersion, "pii", 3, "x3", false, true, nil, 500, 2)
	got := one(t, s, "pii")
	if len(got.Versions) != 3 {
		t.Fatalf("%+v", got)
	}
	v1, v2, v3 := got.Versions[0], got.Versions[1], got.Versions[2]
	if v1.Scheme != reseal.SchemeAES256GCM || v1.MaxEncryptions != 10 ||
		v2.Scheme != reseal.SchemeXAES256GCM || !v2.CanEncrypt || v2.MaxEncryptions != 0 || !v2.ExpiresAt.Equal(expiry) ||
		v3.Scheme != reseal.SchemeXAES256GCM || v3.MaxEncryptions != 500 {
		t.Fatalf("%+v", got.Versions)
	}

	refused(t, db, "scheme 2 changed to 1", "UPDATE encryption_key_versions SET scheme = 1 WHERE key_name = 'pii' AND version = 3")
	refused(t, db, "scheme 1 changed to 2", "UPDATE encryption_key_versions SET scheme = 2 WHERE key_name = 'pii' AND version = 1")
	// OR REPLACE would delete the generation and write it with another scheme.
	refused(t, db, "generation replaced with another scheme", "INSERT OR REPLACE INTO encryption_key_versions (key_name, version, key_id, max_encryptions, scheme) VALUES ('pii', 3, 'x3', 500, 1)")
	exec(t, db, addSet, "audit")
	refused(t, db, "current generation of scheme 1 without limit", addSchemeVersion, "audit", 1, "k9", true, true, expiry, nil, 1)
	refused(t, db, "current generation of scheme 2 without deadline", addSchemeVersion, "audit", 1, "k9", true, true, nil, nil, 2)
	refused(t, db, "scheme 0", addSchemeVersion, "audit", 1, "k9", false, true, nil, 10, 0)
	refused(t, db, "scheme 3", addSchemeVersion, "audit", 1, "k9", false, true, nil, 10, 3)
	refused(t, db, "no scheme", addSchemeVersion, "audit", 1, "k9", false, true, nil, 10, nil)
	if after := load(t, s, "pii", "audit"); len(after) != 2 || len(after[0].Versions) != 0 || after[1].Revision != got.Revision {
		t.Fatalf("a refused statement changed the tables: %+v", after)
	}

	// A current generation of scheme 2 may declare a limit all the same.
	exec(t, db, "UPDATE encryption_key_versions SET max_encryptions = 7 WHERE key_name = 'pii' AND version = 2")
	if after := one(t, s, "pii"); after.Versions[1].MaxEncryptions != 7 || after.Versions[1].Scheme != reseal.SchemeXAES256GCM || after.Revision <= got.Revision {
		t.Fatalf("%+v", after)
	}
}
