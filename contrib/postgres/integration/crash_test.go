package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	osexec "os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moznion/go-reseal/contrib/postgres"
)

// crashCommands returns the shell commands that kill the database server
// without warning and start it again, from RESEAL_TEST_POSTGRES_CRASH and
// RESEAL_TEST_POSTGRES_START. The test is skipped without them: it needs a server it
// may kill.
func crashCommands(t *testing.T) (crash, start string) {
	t.Helper()
	crash, start = os.Getenv("RESEAL_TEST_POSTGRES_CRASH"), os.Getenv("RESEAL_TEST_POSTGRES_START")
	if crash == "" || start == "" {
		t.Skip("RESEAL_TEST_POSTGRES_CRASH and RESEAL_TEST_POSTGRES_START are not set")
	}
	return crash, start
}

func shell(t *testing.T, command string) {
	t.Helper()
	if out, err := osexec.Command("sh", "-c", command).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", command, err, out)
	}
}

// awaitServer waits until the server answers again after its recovery.
func awaitServer(t *testing.T, db *sql.DB) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		var one int
		err := db.QueryRowContext(ctx, "SELECT 1").Scan(&one)
		cancel()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server did not come back: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// The server is killed, without a shutdown, while four processes allocate,
// and started again; three times. A slot that Allocate handed out is in
// the record after every recovery: the record never shows fewer slots than
// were handed out, which would let them be handed out a second time. A
// request that the crash interrupted fails, and at most loses slots.
func TestGrantsSurviveACrashOfTheServer(t *testing.T) {
	crash, start := crashCommands(t)
	db := openDB(t)
	const limit = 1 << 30
	addKey(t, db, "k", limit)

	var (
		granted  atomic.Int64 // slots Allocate returned
		failures atomic.Int64
		wentBack atomic.Int64
		stop     = make(chan struct{})
		wg       sync.WaitGroup
	)
	for i := range 4 {
		// A pool and an Allocator of its own, as a process has.
		a := newAllocator(t, connect(t, os.Getenv("RESEAL_TEST_POSTGRES_DSN"), os.Getenv("RESEAL_TEST_SCHEMA")))
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				n, err := a.Allocate(ctx, "k", limit, uint64(1+i))
				cancel()
				switch {
				case err == nil:
					granted.Add(int64(n))
				case errors.Is(err, postgres.ErrRecordWentBack):
					wentBack.Add(1)
					return
				default:
					failures.Add(1)
					time.Sleep(5 * time.Millisecond)
				}
			}
		}()
	}

	for round := range 3 {
		before := granted.Load()
		for deadline := time.Now().Add(30 * time.Second); granted.Load() < before+50; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				close(stop)
				wg.Wait()
				t.Fatalf("round %d: only %d slots were granted", round, granted.Load()-before)
			}
		}
		shell(t, crash)
		// What was handed out up to here must be on disk. Requests that
		// run into the crash fail and are not counted.
		time.Sleep(300 * time.Millisecond)
		atCrash := granted.Load()
		shell(t, start)
		awaitServer(t, db)
		if got := allocated(t, db, "k"); got < atCrash {
			close(stop)
			wg.Wait()
			t.Fatalf("round %d: the record shows %d slots after the recovery, %d were handed out", round, got, atCrash)
		}
	}
	close(stop)
	wg.Wait()

	recorded := allocated(t, db, "k")
	t.Logf("%d slots handed out, %d recorded, %d requests failed", granted.Load(), recorded, failures.Load())
	if recorded < granted.Load() || recorded > limit {
		t.Fatalf("the record shows %d slots, %d were handed out", recorded, granted.Load())
	}
	if wentBack.Load() != 0 {
		t.Fatal("an Allocator saw the record go back")
	}
	if failures.Load() == 0 {
		t.Fatal("no request met the crash")
	}
}
