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

// A real key ID keeps its key; two real key IDs may have the same one.
func TestKeyRegistry(t *testing.T) {
	var r sealed.KeyRegistry
	a, b := [32]byte{1}, [32]byte{2}
	for range 2 {
		for id, key := range map[string]*[32]byte{"k1": &a, "k2": &b, "k3": &a} {
			if err := r.Check(id, sealed.FingerprintOf(key)); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
		}
	}
	unavailable(t, "the key of k2 for k1", r.Check("k1", sealed.FingerprintOf(&b)))
	// Keys that differ in one bit are different keys.
	c := a
	c[31] ^= 1
	unavailable(t, "an unknown key for k1", r.Check("k1", sealed.FingerprintOf(&c)))
	// What was refused is not recorded.
	if err := r.Check("k1", sealed.FingerprintOf(&a)); err != nil {
		t.Fatalf("k1 after refusals: %v", err)
	}
}

// Under concurrent use one of two keys for the same ID wins, and stays the
// only one.
func TestKeyRegistryConcurrently(t *testing.T) {
	for range 200 {
		var r sealed.KeyRegistry
		keys := [2][32]byte{{7}, {8}}
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = r.Check("k1", sealed.FingerprintOf(&keys[i%2]))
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
