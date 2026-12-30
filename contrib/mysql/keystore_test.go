package mysql_test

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
	"github.com/moznion/go-reseal/contrib/mysql"
	"github.com/moznion/go-reseal/managed"
)

func openKeyDB(t *testing.T) *sql.DB {
	t.Helper()
	db := openDB(t)
	for _, statement := range mysql.KeySetSchema {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	return db
}

func newKeyStore(t *testing.T, db *sql.DB) *mysql.KeyStore {
	t.Helper()
	s, err := mysql.NewKeyStore(db)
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
		ordered = args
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

func load(t *testing.T, s *mysql.KeyStore, names ...string) []managed.KeySetState {
	t.Helper()
	states, err := s.Load(context.Background(), names)
	if err != nil {
		t.Fatal(err)
	}
	return states
}

func one(t *testing.T, s *mysql.KeyStore, name string) managed.KeySetState {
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

func TestKeyStoreArguments(t *testing.T) {
	if s, err := mysql.NewKeyStore(nil); !errors.Is(err, mysql.ErrInvalidArgument) || s != nil {
		t.Fatalf("got %v", err)
	}
	fake := &fakeDB{}
	s := newKeyStore(t, sql.OpenDB(fake))
	for name, keyNames := range map[string][]string{
		"empty name":    {"pii", ""},
		"invalid UTF-8": {"pii\xff"},
		"256 bytes":     {strings.Repeat("n", 256)},
	} {
		states, err := s.Load(context.Background(), keyNames)
		if !errors.Is(err, mysql.ErrInvalidArgument) || states != nil {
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
	ignore := strings.Replace(addVersion, "INSERT", "INSERT IGNORE", 1)
	step(false, ignore, "pii", 2, "k2", false, true, nil, 10)        // same generation
	step(false, ignore, "pii", 1, "other-key", false, true, nil, 10) // same number
	step(false, ignore, "pii", 9, "k1", false, true, nil, 10)        // same real key
	step(true, ignore, "pii", 3, "k3", false, true, nil, 10)         // a new one is written
	step(false, ignore, "pii", 3, "k3", false, true, nil, 10)
	const upsert = " ON DUPLICATE KEY UPDATE max_encryptions = VALUES(max_encryptions)"
	step(false, addVersion+upsert, "pii", 3, "k3", false, true, nil, 10)
	step(true, addVersion+upsert, "pii", 3, "k3", false, true, nil, 11)
	// One statement, two rows: only the new one counts.
	before := last
	step(true, "INSERT IGNORE INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 3, 'k3'), ('pii', 4, 'k4')")
	if last != before+1 {
		t.Errorf("revision moved from %d to %d for one new row", before, last)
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
	refused(t, db, "truncated key sets", "TRUNCATE encryption_key_sets")
	refused(t, db, "replaced key set", "REPLACE INTO encryption_key_sets (key_name) VALUES ('pii')")
	refused(t, db, "key set name of 256 bytes", addSet, strings.Repeat("n", 256))
	refused(t, db, "replaced generation", "REPLACE INTO encryption_key_versions (key_name, version, key_id) VALUES ('pii', 1, 'k1')")
	// REPLACE deletes the row it conflicts with: here the current generation.
	refused(t, db, "current generation replaced by a new one", "REPLACE INTO encryption_key_versions (key_name, version, key_id, can_encrypt, expires_at, max_encryptions) VALUES ('pii', 8, 'k8', 1, '2031-01-01', 10)")
	refused(t, db, "second current generation", "UPDATE encryption_key_versions SET can_encrypt = 1, expires_at = '2031-01-01', max_encryptions = 10 WHERE key_name = 'pii' AND version = 1")
	refused(t, db, "flag of 2", "UPDATE encryption_key_versions SET can_decrypt = 2 WHERE key_name = 'pii' AND version = 1")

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
func acceptedByEngine(t *testing.T, s *mysql.KeyStore) bool {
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

// A server that is read-only, as a replica is configured, is refused; so is
// a connection that does not autocommit, whose reads could come from an old
// snapshot.
func TestReadOnlyServerAndNoAutocommitOnMySQL(t *testing.T) {
	db := openKeyDB(t)
	s := newKeyStore(t, db)
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k1", true, true, expiry, 10)

	manual := connect(t, map[string]string{"autocommit": "0"})
	if states, err := newKeyStore(t, manual).Load(context.Background(), []string{"pii"}); !errors.Is(err, mysql.ErrNoAutocommit) || states != nil {
		t.Fatalf("without autocommit: %v, %v", states, err)
	}

	for _, variable := range []string{"read_only", "super_read_only"} {
		exec(t, db, "SET GLOBAL "+variable+" = ON")
		states, err := s.Load(context.Background(), []string{"pii"})
		// OFF for super_read_only leaves read_only on; clear both.
		exec(t, db, "SET GLOBAL super_read_only = OFF")
		exec(t, db, "SET GLOBAL read_only = OFF")
		if !errors.Is(err, mysql.ErrNotPrimary) || states != nil {
			t.Fatalf("%s: %v, %v", variable, states, err)
		}
	}
	if got := one(t, s, "pii"); got.Revision != 2 || len(got.Versions) != 1 {
		t.Fatalf("%+v", got)
	}
}

// A connection with READ UNCOMMITTED would show the Engine a switch the
// administrator has not committed. The store refuses it; the levels that
// read committed data see the state before the switch, and the committed
// one after the roll-back.
func TestReadUncommittedIsRefusedOnMySQL(t *testing.T) {
	db := openKeyDB(t)
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k1", true, true, expiry, 10)
	exec(t, db, addVersion, "pii", 2, "k2", false, true, expiry, 10)
	committed := one(t, newKeyStore(t, db), "pii")

	dirty := connect(t, map[string]string{"transaction_isolation": "'READ-UNCOMMITTED'"})
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		"UPDATE encryption_key_versions SET can_encrypt = 0 WHERE key_name = 'pii' AND version = 1",
		"UPDATE encryption_key_versions SET can_encrypt = 1 WHERE key_name = 'pii' AND version = 2",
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
	if states, err := newKeyStore(t, dirty).Load(context.Background(), []string{"pii"}); !errors.Is(err, mysql.ErrReadUncommitted) || states != nil {
		t.Fatalf("with READ UNCOMMITTED: %v, %v", states, err)
	}
	for _, level := range []string{"READ-COMMITTED", "REPEATABLE-READ", "SERIALIZABLE"} {
		reader := connect(t, map[string]string{"transaction_isolation": "'" + level + "'", "innodb_lock_wait_timeout": "1"})
		states, err := newKeyStore(t, reader).Load(context.Background(), []string{"pii"})
		if level == "SERIALIZABLE" {
			// Its read waits for the administrator's locks and gives
			// up; it shows nothing uncommitted.
			if err == nil && !sameStates(states, []managed.KeySetState{committed}) {
				t.Fatalf("%s: %+v", level, states)
			}
			continue
		}
		if err != nil || !sameStates(states, []managed.KeySetState{committed}) {
			t.Fatalf("%s during the open switch: %+v, %v", level, states, err)
		}
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	for _, level := range []string{"READ-COMMITTED", "REPEATABLE-READ", "SERIALIZABLE"} {
		reader := connect(t, map[string]string{"transaction_isolation": "'" + level + "'"})
		if got := one(t, newKeyStore(t, reader), "pii"); !sameStates([]managed.KeySetState{got}, []managed.KeySetState{committed}) {
			t.Fatalf("%s after the roll-back: %+v, want %+v", level, got, committed)
		}
	}
	if states, err := newKeyStore(t, dirty).Load(context.Background(), []string{"pii"}); !errors.Is(err, mysql.ErrReadUncommitted) || states != nil {
		t.Fatalf("with READ UNCOMMITTED after the roll-back: %v, %v", states, err)
	}
}

// --- a database that answers with prepared rows ---

// fakeDB answers every query with rows, or fails with err.
type fakeDB struct {
	rows              [][]driver.Value
	err               error
	rowsErr           error
	queries           atomic.Int64
	begins, rollbacks atomic.Int64
	last              atomic.Value // the last query's text and arguments
	ddl               string       // what SHOW CREATE TABLE answers; empty for a permanent InnoDB table
}

type query struct {
	text string
	args []driver.Value
}

func (f *fakeDB) Connect(context.Context) (driver.Conn, error) { return &fakeConn{f}, nil }
func (f *fakeDB) Driver() driver.Driver                        { return nil }

type fakeConn struct{ db *fakeDB }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error) {
	return nil, errors.New("the store must name the isolation level of its transaction")
}

// The store reads in a read-only READ COMMITTED transaction of its own.
func (c *fakeConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if sql.IsolationLevel(opts.Isolation) != sql.LevelReadCommitted || !opts.ReadOnly {
		return nil, errors.New("unexpected transaction options")
	}
	c.db.begins.Add(1)
	return fakeTx{c.db}, nil
}

type fakeTx struct{ db *fakeDB }

func (fakeTx) Commit() error { return errors.New("the store must not commit") }
func (t fakeTx) Rollback() error {
	t.db.rollbacks.Add(1)
	return nil
}
func (c *fakeConn) QueryContext(_ context.Context, text string, args []driver.NamedValue) (driver.Rows, error) {
	if rows, ok := describe(text, c.db.ddl); ok {
		return rows, nil
	}
	c.db.queries.Add(1)
	q := query{text: text}
	for _, a := range args {
		q.args = append(q.args, a.Value)
	}
	c.db.last.Store(q)
	if c.db.err != nil {
		return nil, c.db.err
	}
	return &fakeRows{rows: c.db.rows, err: c.db.rowsErr}, nil
}

type fakeRows struct {
	rows [][]driver.Value
	err  error
}

func (r *fakeRows) Columns() []string { return make([]string, 13) }
func (r *fakeRows) Close() error      { return nil }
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

// row is one row of the store's query, from a writable server with
// autocommit on and the default isolation level.
func row(name string, revision int64, lease any, version any, keyID any, enc, dec any, expires any, limit any) []driver.Value {
	if id, ok := keyID.(string); ok {
		keyID = []byte(id)
	}
	return []driver.Value{int64(0), int64(1), []byte("REPEATABLE-READ"), []byte(name), revision, lease, version, keyID, enc, dec, expires, limit, schemeFor(version)}
}

// schemeFor is the scheme column of a row: scheme 1 for a generation, NULL
// for a key set without one.
func schemeFor(version any) any {
	if version == nil {
		return nil
	}
	return int64(1)
}

// withScheme returns r with another value in the scheme column.
func withScheme(r []driver.Value, scheme any) []driver.Value {
	r = append([]driver.Value(nil), r...)
	r[len(r)-1] = scheme
	return r
}

func good(name string, version int64) []driver.Value {
	return row(name, 7, nil, version, fmt.Sprintf("k%d", version), int64(0), int64(1), nil, int64(10))
}

// An answer from a read-only server, as a replica is, confirms nothing;
// neither does one from a connection that may read an old snapshot.
func TestReadOnlyServerAndOpenSnapshotAreRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		readOnly, autocommit int64
		isolation            string
		want                 error
	}{
		"read-only":        {1, 1, "REPEATABLE-READ", mysql.ErrNotPrimary},
		"no autocommit":    {0, 0, "REPEATABLE-READ", mysql.ErrNoAutocommit},
		"both":             {1, 0, "REPEATABLE-READ", mysql.ErrNotPrimary},
		"read uncommitted": {0, 1, "READ-UNCOMMITTED", mysql.ErrReadUncommitted},
		"unknown level":    {0, 1, "SNAPSHOT", mysql.ErrReadUncommitted},
		"no level":         {0, 1, "", mysql.ErrReadUncommitted},
		"all three":        {1, 0, "READ-UNCOMMITTED", mysql.ErrNotPrimary},
	} {
		last := good("pii", 1)
		last[0], last[1], last[2] = tc.readOnly, tc.autocommit, []byte(tc.isolation)
		fake := &fakeDB{rows: [][]driver.Value{good("a", 1), last}}
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "pii"})
		if !errors.Is(err, tc.want) || states != nil {
			t.Errorf("%s: %v, %v", name, states, err)
		}
	}
}

// The names reach the database as bytes, one placeholder each, whatever
// they contain; the statement itself never carries them.
func TestNamesAreSentAsBytes(t *testing.T) {
	fake := &fakeDB{}
	names := []string{`a"b`, "c,d')", "é\\", "x\x00y"}
	if _, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), names); err != nil {
		t.Fatal(err)
	}
	q := fake.last.Load().(query)
	if len(q.args) != len(names) || !strings.Contains(q.text, "IN (?, ?, ?, ?)") {
		t.Fatalf("%d arguments, statement %q", len(q.args), q.text)
	}
	for i, name := range names {
		if got, ok := q.args[i].([]byte); !ok || string(got) != name {
			t.Errorf("argument %d is %#v", i, q.args[i])
		}
		if strings.Contains(q.text, name) {
			t.Errorf("the statement carries the name %q", name)
		}
	}
}

// A key set whose rows hold values outside the schema's ranges is left out;
// the others are returned.
func TestOutOfRangeRowsAreLeftOut(t *testing.T) {
	no, yes := int64(0), int64(1)
	for name, bad := range map[string][]driver.Value{
		"revision 0":        row("bad", 0, nil, int64(1), "k1", no, yes, nil, int64(10)),
		"negative revision": row("bad", -1, nil, int64(1), "k1", no, yes, nil, int64(10)),
		"lease 0":           row("bad", 7, int64(0), int64(1), "k1", no, yes, nil, int64(10)),
		"lease too long":    row("bad", 7, int64(9223372037), int64(1), "k1", no, yes, nil, int64(10)),
		"generation 0":      row("bad", 7, nil, int64(0), "k1", no, yes, nil, int64(10)),
		"generation 2^32":   row("bad", 7, nil, int64(1)<<32, "k1", no, yes, nil, int64(10)),
		"no real key":       row("bad", 7, nil, int64(1), nil, no, yes, nil, int64(10)),
		"empty real key":    row("bad", 7, nil, int64(1), "", no, yes, nil, int64(10)),
		"no permission":     row("bad", 7, nil, int64(1), "k1", nil, yes, nil, int64(10)),
		"no read flag":      row("bad", 7, nil, int64(1), "k1", no, nil, nil, int64(10)),
		"write flag of 2":   row("bad", 7, nil, int64(1), "k1", int64(2), yes, nil, int64(10)),
		"read flag of -1":   row("bad", 7, nil, int64(1), "k1", no, int64(-1), nil, int64(10)),
		"limit 0":           row("bad", 7, nil, int64(1), "k1", no, yes, nil, int64(0)),
		"limit above 2^32":  row("bad", 7, nil, int64(1), "k1", no, yes, nil, int64(1)<<32+1),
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
	// A name that is no text is left out as well.
	fake := &fakeDB{rows: [][]driver.Value{good("a", 1), good("\xff", 1)}}
	if states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a"}); err != nil || len(states) != 1 || states[0].KeyName != "a" {
		t.Fatalf("%+v, %v", states, err)
	}
	// The limits themselves are accepted, and the deadline is an instant
	// in UTC with microseconds.
	fake = &fakeDB{rows: [][]driver.Value{row("ok", 1, int64(9223372036), int64(4294967295), "k", yes, yes, expiry.UnixMicro()+7, int64(1)<<32)}}
	states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"ok"})
	if err != nil || len(states) != 1 || states[0].Lease != 9223372036*time.Second {
		t.Fatalf("%+v, %v", states, err)
	}
	v := states[0].Versions[0]
	if v.Version != 4294967295 || v.MaxEncryptions != 1<<32 || !v.CanEncrypt || !v.CanDecrypt || v.KeyID != "k" ||
		!v.ExpiresAt.Equal(expiry.Add(7*time.Microsecond)) || v.ExpiresAt.Location() != time.UTC {
		t.Fatalf("%+v", v)
	}
}

// Errors of the driver are returned to the direct caller, wrapped, without
// a partial answer.
func TestDriverErrors(t *testing.T) {
	cause := errors.New("driver: connection lost")
	for name, fake := range map[string]*fakeDB{
		"query":    {err: cause},
		"rows":     {rows: [][]driver.Value{good("a", 1)}, rowsErr: cause},
		"bad type": {rows: [][]driver.Value{row("a", 7, nil, "not a number", "k1", int64(0), int64(1), nil, int64(10))}},
	} {
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a"})
		if err == nil || states != nil || !strings.HasPrefix(err.Error(), "reseal/mysql: load key sets: ") {
			t.Errorf("%s: %v, %v", name, states, err)
		}
		if name != "bad type" && !errors.Is(err, cause) {
			t.Errorf("%s: the cause is lost: %v", name, err)
		}
	}
}

// The store's pool was used for something else, and the connection came
// back with an isolation level for its next transaction only, which the
// session's setting does not show. The store names the level of its own
// transaction, so its read does not see the administrator's open switch.
func TestPendingIsolationLevelDoesNotReachTheRead(t *testing.T) {
	db := openKeyDB(t)
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k1", true, true, expiry, 10)
	exec(t, db, addVersion, "pii", 2, "k2", false, true, expiry, 10)
	committed := one(t, newKeyStore(t, db), "pii")

	shared := connect(t, nil)
	shared.SetMaxOpenConns(1)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		"UPDATE encryption_key_versions SET can_encrypt = 0 WHERE key_name = 'pii' AND version = 1",
		"UPDATE encryption_key_versions SET can_encrypt = 1 WHERE key_name = 'pii' AND version = 2",
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(t, shared, "SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED")
	states, err := newKeyStore(t, shared).Load(context.Background(), []string{"pii"})
	if err != nil || !sameStates(states, []managed.KeySetState{committed}) {
		t.Fatalf("got %+v, %v, want the committed state %+v", states, err, committed)
	}
}

// A transaction that somebody left open on a connection of the store's pool
// has a snapshot of its own. The store does not read from it: the Load on
// that connection fails.
func TestOpenTransactionOnTheConnectionFailsTheLoad(t *testing.T) {
	db := openKeyDB(t)
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k1", true, true, expiry, 10)

	shared := connect(t, nil)
	shared.SetMaxOpenConns(1)
	exec(t, shared, "START TRANSACTION WITH CONSISTENT SNAPSHOT")
	exec(t, db, "UPDATE encryption_key_versions SET can_decrypt = 0, can_encrypt = 0 WHERE key_name = 'pii' AND version = 1")
	current := one(t, newKeyStore(t, db), "pii")

	states, err := newKeyStore(t, shared).Load(context.Background(), []string{"pii"})
	if err == nil && !sameStates(states, []managed.KeySetState{current}) {
		t.Fatalf("read the old snapshot: %+v, want %+v or an error", states, current)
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

// The scheme of a generation is read from its column. A generation of
// scheme 2 may be the current one without a limit. A scheme the library
// does not know leaves the key set out.
func TestSchemeColumn(t *testing.T) {
	fake := &fakeDB{rows: [][]driver.Value{good("a", 1), withScheme(row("x", 1, nil, int64(1), "k", int64(1), int64(1), expiry.UnixMicro(), nil), int64(2))}}
	states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "x"})
	if err != nil || len(states) != 2 || len(states[0].Versions) != 1 || len(states[1].Versions) != 1 {
		t.Fatalf("%+v, %v", states, err)
	}
	if v := states[0].Versions[0]; v.Scheme != 1 {
		t.Errorf("scheme %d, want 1", v.Scheme)
	}
	if v := states[1].Versions[0]; v.Scheme != 2 || v.MaxEncryptions != 0 || !v.CanEncrypt {
		t.Errorf("%+v", v)
	}
	for name, scheme := range map[string]any{"scheme 0": int64(0), "scheme 3": int64(3), "scheme -1": int64(-1), "scheme 257": int64(257), "no scheme": nil} {
		fake := &fakeDB{rows: [][]driver.Value{good("a", 1), good("bad", 5), withScheme(good("bad", 6), scheme), good("c", 1)}}
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "bad", "c"})
		if err != nil || len(states) != 2 || states[0].KeyName != "a" || states[1].KeyName != "c" {
			t.Errorf("%s: %+v, %v", name, states, err)
		}
	}
}
