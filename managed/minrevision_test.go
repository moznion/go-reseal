package managed_test

import (
	"errors"
	"testing"

	"github.com/moznion/go-reseal/managed"
)

// An Engine that is told the lowest Revision to accept refuses a store that
// was set back before the process started.
func TestMinRevisions(t *testing.T) {
	start := func(store *fakeStore, min map[string]uint64) (*managed.Engine, error) {
		return managed.NewEngineWithClock(ctx, managed.EngineConfig{
			Store: store, Keys: engineKeys, Consume: newCounter(map[string]int{"k1": 10, "k2": 10}).Consume,
			KeyNames: []string{"pii"}, MinRevisions: min,
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		}, newClock().Now)
	}
	// The store holds revision 4; the process saw 5 before it restarted.
	store := newStore(piiV2(4))
	if e, err := start(store, map[string]uint64{"pii": 5}); !errors.Is(err, managed.ErrStoreUnavailable) || e != nil {
		t.Fatalf("a store below the lowest Revision: %v", err)
	}
	for _, min := range []map[string]uint64{nil, {"pii": 0}, {"pii": 4}, {"pii": 3}} {
		e, err := start(store, min)
		if err != nil {
			t.Fatalf("%v: %v", min, err)
		}
		mustEncrypt(t, e, email, "v")
		_ = e.Close()
	}
	if _, err := start(store, map[string]uint64{"other": 1}); !errors.Is(err, managed.ErrInvalidConfig) {
		t.Fatalf("an unknown key set: %v", err)
	}

	// A Revision at the lowest one is applied, and later ones follow as usual.
	e, err := start(store, map[string]uint64{"pii": 4})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	store.put(state("pii", 5, row("pii", "k1", 1, false), row("pii", "k2", 2, true)))
	refresh(t, e)
	if got, _ := e.Status("pii"); got.Revision != 5 {
		t.Fatalf("%+v", got)
	}
	// The caller's map is not kept.
	min := map[string]uint64{"pii": 9}
	e2, err := start(newStore(piiV2(9)), min)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e2.Close() }()
	min["pii"] = 100
	if err := e2.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = e2.Encrypt(ctx, email, []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
}
