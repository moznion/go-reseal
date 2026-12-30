package integration_test

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moznion/go-reseal/contrib/sqlite"
)

// FuzzAllocatorStates reads its input as a list of steps, two bytes each,
// and drives two processes that share one usage file on a real SQLite:
// requests for slots of two real keys, requests that declare another limit,
// a key that is disabled, restarts, a record that is set back to older
// values, and a file that is replaced by an older copy, as by a restore.
//
// Before every request it says what the Allocator must answer, and checks
// the answer and the record against that: a grant is what was asked for or
// what the limit leaves, and is recorded; nothing else changes the record;
// a process that saw more committed than the record shows receives
// ErrRecordWentBack for that real key until it ends, also once the record
// has caught up; a process whose file was replaced receives ErrUnusableFile
// until it starts again; and while nothing was set back, the slots handed
// out are the record, which stays within the limit.
//
// The record is set back with the guarding trigger dropped for the moment,
// which stands for a restore that every open connection notices. Writing
// over the file in place while connections are open is not among the
// steps: SQLite does not support it.
func FuzzAllocatorStates(f *testing.F) {
	f.Add([]byte{0, 0x13, 0, 0x94, 0, 0x13, 0, 0x13})                      // both processes, up to the limit
	f.Add([]byte{3, 0, 0, 0x12, 2, 0, 0, 0x12, 0, 0x92})                   // the record goes back: one process saw more, the other did not
	f.Add([]byte{0, 0x12, 3, 0, 0, 0x12, 2, 1, 0, 0x12, 4, 0, 0, 0x12})    // the file is replaced, and the process starts again
	f.Add([]byte{0, 0x11, 3, 0, 0, 0x91, 2, 0, 4, 0, 0, 0x11})             // a restart after the record went back
	f.Add([]byte{1, 0x11, 5, 0, 0, 0x11, 5, 0, 0, 0x11})                   // another limit, a disabled key
	f.Add([]byte{0, 0x52, 3, 0, 0, 0x52, 2, 0, 0, 0x52, 0, 0xd4, 0, 0x52}) // the record catches up after a process found it behind
	f.Fuzz(func(t *testing.T, steps []byte) {
		// A directory per run: the fuzzing engine runs many inputs in one
		// test.
		dir, err := os.MkdirTemp("", "reseal-usage-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		path := filepath.Join(dir, "encryption_usage.db")
		admin := open(t, path, "rwc")
		for _, statement := range sqlite.Schema {
			exec(t, admin, statement)
		}
		limits := map[string]int64{"a": 9, "b": 30}
		for key, limit := range limits {
			addKey(t, admin, key, limit)
		}
		enabled := map[string]bool{"a": true, "b": true}

		type process struct {
			db   *sql.DB
			a    *sqlite.Allocator
			seen map[string]int64 // the highest record its own commits left
			back map[string]bool  // it found the record behind that
			gone bool             // its file was replaced
		}
		var procs [2]*process
		boot := func(i int) {
			if procs[i] != nil {
				_ = procs[i].db.Close()
			}
			db := open(t, path, "rw")
			procs[i] = &process{db: db, a: newAllocator(t, db, path), seen: map[string]int64{}, back: map[string]bool{}}
		}
		boot(0)
		boot(1)

		var snapshot []byte
		var copied map[string]int64
		restored := false
		var guard string
		for _, statement := range sqlite.Schema {
			if strings.Contains(statement, "TRIGGER encryption_key_usage_guard_update ") {
				guard = statement
			}
		}
		if guard == "" {
			t.Fatal("the schema has no trigger that guards updates")
		}
		handed := map[string]int64{}

		for i := 0; i+1 < len(steps) && i < 80; i += 2 {
			op, detail := steps[i]%6, steps[i+1]
			key := "a"
			if detail&0x40 != 0 {
				key = "b"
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
				n, err := p.a.Allocate(ctx, key, uint64(declared), uint64(size))
				after := allocated(t, admin, key)
				switch {
				case p.gone && !p.back[key]:
					if !errors.Is(err, sqlite.ErrUnusableFile) || after != before {
						t.Fatalf("%s: the file was replaced: %d, %v; record %d, then %d", key, n, err, before, after)
					}
				case p.back[key] || before < p.seen[key]:
					p.back[key] = true
					if !errors.Is(err, sqlite.ErrRecordWentBack) || after != before {
						t.Fatalf("%s: record %d, the process saw %d: %d, %v; record now %d", key, before, p.seen[key], n, err, after)
					}
				case !enabled[key] || declared != limits[key] || left == 0:
					if !errors.Is(err, sqlite.ErrNotGranted) || after != before {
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
				if snapshot == nil {
					continue
				}
				restored = true
				if detail&1 == 0 {
					// The values go back; the file stays.
					exec(t, admin, "DROP TRIGGER encryption_key_usage_guard_update")
					for key, n := range copied {
						exec(t, admin, "UPDATE encryption_key_usage SET allocated = ? WHERE key_id = ? AND allocated > ?", n, key, n)
					}
					exec(t, admin, guard)
					continue
				}
				// The copy takes the place of the file.
				other := path + ".restored"
				if err := os.WriteFile(other, snapshot, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(other, path); err != nil {
					t.Fatal(err)
				}
				_ = admin.Close()
				admin = open(t, path, "rw")
				for _, p := range procs {
					p.gone = true
				}
				// The administrator's setting is part of the file.
				for key := range limits {
					var on bool
					if err := admin.QueryRow("SELECT enabled FROM encryption_key_usage WHERE key_id = ?", key).Scan(&on); err != nil {
						t.Fatal(err)
					}
					enabled[key] = on
				}
			case 3: // a copy of the file is taken
				var err error
				if snapshot, err = os.ReadFile(path); err != nil {
					t.Fatal(err)
				}
				copied = map[string]int64{}
				for key := range limits {
					copied[key] = allocated(t, admin, key)
				}
			case 4: // a process starts again
				boot(int(detail >> 7))
			case 5: // the administrator disables the key, or enables it again
				enabled[key] = !enabled[key]
				exec(t, admin, "UPDATE encryption_key_usage SET enabled = ? WHERE key_id = ?", enabled[key], key)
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
