package sealed_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/internal/sealed"
)

func unavailable(t *testing.T, what string, err error) {
	t.Helper()
	var e *sealed.Error
	if !errors.As(err, &e) || e.Class != sealed.KeyUnavailable {
		t.Fatalf("%s: %v, want an error of the class KeyUnavailable", what, err)
	}
}

// A real key ID keeps its key and a key keeps its real key ID.
func TestKeyRegistry(t *testing.T) {
	var r sealed.KeyRegistry
	a, b, c := [32]byte{1}, [32]byte{2}, [32]byte{3}
	for range 2 {
		if err := r.Check("k1", &a); err != nil {
			t.Fatal(err)
		}
		if err := r.Check("k2", &b); err != nil {
			t.Fatal(err)
		}
	}
	unavailable(t, "another key for k1", r.Check("k1", &b))
	unavailable(t, "another key for k1, unknown so far", r.Check("k1", &c))
	unavailable(t, "the key of k1 for a new ID", r.Check("k3", &a))
	// What was refused is not recorded.
	if err := r.Check("k3", &c); err != nil {
		t.Fatalf("k3 after a refusal: %v", err)
	}
	if err := r.Check("k1", &a); err != nil {
		t.Fatalf("k1 after refusals: %v", err)
	}
	// Keys that differ in one bit are different keys.
	d := a
	d[31] ^= 1
	if err := r.Check("k4", &d); err != nil {
		t.Fatal(err)
	}
}

// Under concurrent use one of two IDs with the same key wins, and stays
// the only one.
func TestKeyRegistryConcurrently(t *testing.T) {
	for range 200 {
		var r sealed.KeyRegistry
		key := [32]byte{7}
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = r.Check([]string{"k1", "k2"}[i%2], &key)
			}()
		}
		wg.Wait()
		ok := map[int]int{}
		for i, err := range errs {
			if err == nil {
				ok[i%2]++
			}
		}
		if (ok[0] != 4 || ok[1] != 0) && (ok[0] != 0 || ok[1] != 4) {
			t.Fatalf("accepted %v", ok)
		}
	}
}
