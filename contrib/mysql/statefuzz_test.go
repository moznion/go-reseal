package mysql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	driver "github.com/go-sql-driver/mysql"

	"github.com/moznion/go-reseal/contrib/mysql"
)

// fuzzWorld is what the runs of one process share: a database of their own
// and the pools on it. The fuzzing engine runs many inputs in one process
// and several processes at once; a database and new connections per input
// would use up the ports of the host.
type fuzzWorld struct {
	root  *sql.DB
	name  string
	admin *sql.DB
	pools [2]*sql.DB
	guard string // the statement that creates the trigger on updates
	runs  int
}

var shared *fuzzWorld

func world(t *testing.T) *fuzzWorld {
	t.Helper()
	if shared != nil {
		return shared
	}
	dsn := os.Getenv("RESEAL_TEST_MYSQL_DSN")
	if dsn == "" {
		if os.Getenv("RESEAL_REQUIRE_MYSQL") != "" {
			t.Fatal("RESEAL_TEST_MYSQL_DSN is not set")
		}
		t.Skip("RESEAL_TEST_MYSQL_DSN is not set")
	}
	w := &fuzzWorld{name: fmt.Sprintf("reseal_fuzz_%d_%d", os.Getpid(), time.Now().UnixNano())}
	open := func(dsn string) *sql.DB {
		db, err := sql.Open("mysql", dsn)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	w.root = open(dsn)
	if _, err := w.root.Exec("CREATE DATABASE " + w.name); err != nil {
		t.Fatal(err)
	}
	shared = w
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = w.name
	on := cfg.FormatDSN()
	w.admin, w.pools[0], w.pools[1] = open(on), open(on), open(on)
	for _, statement := range mysql.Schema {
		if _, err := w.admin.Exec(statement); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(statement, "TRIGGER encryption_key_usage_guard_update ") {
			w.guard = statement
		}
	}
	if w.guard == "" {
		t.Fatal("the schema has no trigger that guards updates")
	}
	return w
}

// TestMain drops the database of the fuzz target when the process ends.
func TestMain(m *testing.M) {
	code := m.Run()
	if w := shared; w != nil {
		_, _ = w.root.Exec("DROP DATABASE " + w.name)
	}
	os.Exit(code)
}

// FuzzAllocatorStates reads its input as a list of steps, two bytes each,
// and drives two processes that share one usage table on MySQL:
// requests for slots of two real keys, requests that declare another limit,
// a key that is disabled, restarts, and a record that is set back to older
// values, as a restore or a fail-over that lost commits leaves it.
//
// Before every request it says what the Allocator must answer, and checks
// the answer and the record against that: a grant is what was asked for or
// what the limit leaves, and is recorded; nothing else changes the record;
// a process that saw more committed than the record shows receives
// ErrRecordWentBack for that real key until it ends, also once the record
// has caught up; and while nothing was set back, the slots handed out are the
// record, which stays within the limit.
//
// The record is set back with the guarding trigger dropped for the
// moment.
func FuzzAllocatorStates(f *testing.F) {
	f.Add([]byte{0, 0x13, 0, 0x94, 0, 0x13, 0, 0x13})                      // both processes, up to the limit
	f.Add([]byte{3, 0, 0, 0x12, 2, 0, 0, 0x12, 0, 0x92})                   // the record goes back: one process saw more, the other did not
	f.Add([]byte{0, 0x11, 3, 0, 0, 0x91, 2, 0, 4, 0, 0, 0x11})             // a restart after the record went back
	f.Add([]byte{1, 0x11, 5, 0, 0, 0x11, 5, 0, 0, 0x11})                   // another limit, a disabled key
	f.Add([]byte{0, 0x52, 3, 0, 0, 0x52, 2, 0, 0, 0x52, 0, 0xd4, 0, 0x52}) // the record catches up after a process found it behind
	f.Fuzz(func(t *testing.T, steps []byte) {
		w := world(t)
		admin := w.admin
		// Real keys of this run alone: the runs of a process share the
		// table.
		w.runs++
		ka, kb := fmt.Sprintf("a%d", w.runs), fmt.Sprintf("b%d", w.runs)
		limits := map[string]int64{ka: 9, kb: 30}
		for key, limit := range limits {
			addKey(t, admin, key, limit)
		}
		enabled := map[string]bool{ka: true, kb: true}

		type process struct {
			db   *sql.DB
			a    *mysql.Allocator
			seen map[string]int64 // the highest record its own commits left
			back map[string]bool  // it found the record behind that
		}
		var procs [2]*process
		boot := func(i int) {
			// The pool stays: what a process loses with its end is what the
			// Allocator remembers.
			db := w.pools[i]
			a, err := mysql.NewAllocator(db)
			if err != nil {
				t.Fatal(err)
			}
			procs[i] = &process{db: db, a: a, seen: map[string]int64{}, back: map[string]bool{}}
		}
		boot(0)
		boot(1)

		var copied map[string]int64
		restored := false
		handed := map[string]int64{}

		for i := 0; i+1 < len(steps) && i < 80; i += 2 {
			op, detail := steps[i]%6, steps[i+1]
			key := ka
			if detail&0x40 != 0 {
				key = kb
			}
			p := procs[detail>>7]
			size := int64(detail&0x0f) + 1
			switch op {
			case 0, 1: // a request, with the recorded limit or another one
				declared := limits[key]
				if op == 1 {
					declared++
				}
				before := allocated(t, admin, key)
				left := limits[key] - before
				n, err := p.a.Allocate(context.Background(), key, uint64(declared), uint64(size))
				after := allocated(t, admin, key)
				switch {
				case p.back[key] || before < p.seen[key]:
					p.back[key] = true
					if !errors.Is(err, mysql.ErrRecordWentBack) || after != before {
						t.Fatalf("%s: record %d, the process saw %d: %d, %v; record now %d", key, before, p.seen[key], n, err, after)
					}
				case !enabled[key] || declared != limits[key] || left == 0:
					if !errors.Is(err, mysql.ErrNotGranted) || after != before {
						t.Fatalf("%s: nothing to grant: %d, %v; record %d, then %d", key, n, err, before, after)
					}
				default:
					want := min(size, left)
					if err != nil || int64(n) != want || after != before+want {
						t.Fatalf("%s: asked for %d of %d left: %d, %v; record %d, then %d", key, size, left, n, err, before, after)
					}
					p.seen[key] = after
					handed[key] += want
				}
			case 2: // the record is set back to the last copy
				if copied == nil {
					continue
				}
				restored = true
				if _, err := admin.Exec("DROP TRIGGER encryption_key_usage_guard_update"); err != nil {
					t.Fatal(err)
				}
				for key, n := range copied {
					if _, err := admin.Exec("UPDATE encryption_key_usage SET allocated = ? WHERE key_id = ? AND allocated > ?", n, []byte(key), n); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := admin.Exec(w.guard); err != nil {
					t.Fatal(err)
				}
			case 3: // a copy of the record is taken
				copied = map[string]int64{}
				for key := range limits {
					copied[key] = allocated(t, admin, key)
				}
			case 4: // a process starts again
				boot(int(detail >> 7))
			case 5: // the administrator disables the key, or enables it again
				enabled[key] = !enabled[key]
				if _, err := admin.Exec("UPDATE encryption_key_usage SET enabled = ? WHERE key_id = ?", enabled[key], []byte(key)); err != nil {
					t.Fatal(err)
				}
			}
			for key, limit := range limits {
				record := allocated(t, admin, key)
				if record > limit || (!restored && handed[key] != record) {
					t.Fatalf("%s: %d handed out, %d recorded, the limit is %d", key, handed[key], record, limit)
				}
			}
		}
	})
}
