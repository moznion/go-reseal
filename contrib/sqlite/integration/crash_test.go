package integration_test

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"os"
	osexec "os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/moznion/go-reseal/contrib/sqlite"
)

const crashLimit = 1 << 30

// TestMain turns the test binary into a writer when the variable names a
// usage file: a process that allocates until it is killed and reports
// every slot it was granted on its standard output, one line per grant,
// after Allocate returned.
func TestMain(m *testing.M) {
	if path := os.Getenv("RESEAL_TEST_CRASH_WRITER"); path != "" {
		os.Exit(crashWriter(path))
	}
	os.Exit(m.Run())
}

func crashWriter(path string) int {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	a, err := sqlite.NewAllocator(context.Background(), sqlite.Config{DB: db, Path: path})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for size := uint64(1); ; size = size%5 + 1 {
		n, err := a.Allocate(context.Background(), "k", crashLimit, size)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(n)
	}
}

// Writers are killed without warning while they allocate, twenty times,
// two at a time. A slot a writer reported is in the record when the file
// is opened again: the record never shows fewer slots than were handed
// out. A transaction the kill interrupted is rolled back or complete.
func TestGrantsSurviveAKilledWriter(t *testing.T) {
	path := setUp(t)
	db := open(t, path, "rw")
	addKey(t, db, "k", crashLimit)
	_ = db.Close()

	var reported int64
	for round := range 20 {
		type writer struct {
			cmd   *osexec.Cmd
			lines chan int64
		}
		var writers []writer
		for range 2 {
			cmd := osexec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), "RESEAL_TEST_CRASH_WRITER="+path)
			cmd.Stderr = os.Stderr
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			lines := make(chan int64)
			go func() {
				defer close(lines)
				scanner := bufio.NewScanner(out)
				for scanner.Scan() {
					n, err := strconv.ParseInt(scanner.Text(), 10, 64)
					if err != nil {
						return
					}
					lines <- n
				}
			}()
			writers = append(writers, writer{cmd, lines})
		}
		// Let both make progress, then kill them at a moment that moves
		// from round to round.
		timer := time.After(time.Duration(20+round*7) * time.Millisecond)
		grants := 0
	running:
		for {
			select {
			case n := <-writers[0].lines:
				reported, grants = reported+n, grants+1
			case n := <-writers[1].lines:
				reported, grants = reported+n, grants+1
			case <-timer:
				if grants >= 4 {
					break running
				}
				timer = time.After(10 * time.Millisecond)
			}
		}
		for _, w := range writers {
			_ = w.cmd.Process.Kill()
		}
		// What a writer reported before it died counts as well.
		for _, w := range writers {
			for n := range w.lines {
				reported += n
			}
			_ = w.cmd.Wait()
		}

		check := open(t, path, "rw")
		got := allocated(t, check, "k")
		var integrity string
		if err := check.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
			t.Fatalf("round %d: integrity check: %q, %v", round, integrity, err)
		}
		_ = check.Close()
		if got < reported {
			t.Fatalf("round %d: the record shows %d slots, %d were handed out", round, got, reported)
		}
	}
	if reported == 0 {
		t.Fatal("no slot was handed out")
	}

	// The record is usable after the kills.
	db = open(t, path, "rw")
	before := allocated(t, db, "k")
	a := newAllocator(t, db, path)
	if n, err := a.Allocate(context.Background(), "k", crashLimit, 3); err != nil || n != 3 {
		t.Fatalf("got %d, %v", n, err)
	}
	if got := allocated(t, db, "k"); got != before+3 {
		t.Fatalf("recorded %d, want %d", got, before+3)
	}
	t.Logf("%d slots handed out by killed writers, %d recorded", reported, before)
}
