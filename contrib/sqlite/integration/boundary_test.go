package integration_test

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/moznion/go-reseal/contrib/sqlite"
)

// The highest limit a real key can have is 2^32. A record one slot below
// it grants exactly that slot, however many are asked for, and nothing
// after it; the record cannot be set above the limit.
func TestLastSlotBelowTheHighestLimit(t *testing.T) {
	path := setUp(t)
	db := open(t, path, "rw")
	a := newAllocator(t, db, path)
	if _, err := db.Exec("INSERT INTO encryption_key_usage (key_id, allocated, max_encryptions) VALUES ('top', 4294967295, 4294967296)"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if n, err := a.Allocate(ctx, "top", 1<<32, math.MaxInt64); err != nil || n != 1 {
		t.Fatalf("got %d, %v, want the 1 that is left", n, err)
	}
	for _, size := range []uint64{1, 2, math.MaxInt64} {
		if n, err := a.Allocate(ctx, "top", 1<<32, size); !errors.Is(err, sqlite.ErrNotGranted) || n != 0 {
			t.Fatalf("size %d: got %d, %v, want ErrNotGranted", size, n, err)
		}
	}
	if got := allocated(t, db, "top"); got != 1<<32 {
		t.Fatalf("recorded %d, want 2^32", got)
	}
	for _, statement := range []string{
		"UPDATE encryption_key_usage SET allocated = 4294967297 WHERE key_id = 'top'",
		"UPDATE encryption_key_usage SET allocated = allocated + 1 WHERE key_id = 'top'",
		"INSERT INTO encryption_key_usage (key_id, allocated, max_encryptions) VALUES ('over', 4294967297, 4294967296)",
		"INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('over', 4294967297)",
		"INSERT INTO encryption_key_usage (key_id, allocated, max_encryptions) VALUES ('under', -1, 1)",
		"INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('none', 0)",
	} {
		if _, err := db.Exec(statement); err == nil {
			t.Errorf("accepted: %s", statement)
		}
	}
}
