package managed_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// revocableKeys is a test-only RevocableKeyProvider: the nth key it returns
// is usable as answers[n] says, and as the last answer after that.
type revocableKeys struct {
	answers   []bool
	revocable atomic.Int64 // calls of ResolveRevocable
	asked     atomic.Int64 // calls of usable
	plain     atomic.Int64 // calls of Resolve
}

func (k *revocableKeys) Resolve(ctx context.Context, keyID string) ([32]byte, error) {
	k.plain.Add(1)
	return engineKeys.Resolve(ctx, keyID)
}

func (k *revocableKeys) ResolveRevocable(ctx context.Context, keyID string) ([32]byte, func() bool, error) {
	key, err := engineKeys.Resolve(ctx, keyID)
	if err != nil {
		return key, nil, err
	}
	answer := k.answers[min(int(k.revocable.Add(1))-1, len(k.answers)-1)]
	return key, func() bool { k.asked.Add(1); return answer }, nil
}

// The Engine asks a RevocableKeyProvider immediately before the seal
// whether the key is still usable, after the usage slot was taken, and
// starts over when it is not.
func TestRevocableKeyIsCheckedBeforeTheSeal(t *testing.T) {
	for name, tc := range map[string]struct {
		answers         []bool
		resolves, slots int
		want            error
	}{
		"usable":               {[]bool{true}, 1, 1, nil},
		"withdrawn once":       {[]bool{false, true}, 2, 2, nil},
		"withdrawn twice":      {[]bool{false, false, true}, 3, 3, nil},
		"withdrawn every time": {[]bool{false}, 3, 3, reseal.ErrKeyUnavailable},
	} {
		keys := &revocableKeys{answers: tc.answers}
		slots := newCounter(map[string]int{"k1": 10})
		slots.before = func(reseal.UsageRequest) {
			if keys.asked.Load() != int64(slots.Used("k1")) {
				t.Errorf("%s: usable was asked %d times before slot %d", name, keys.asked.Load(), slots.Used("k1")+1)
			}
		}
		e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: newStore(piiV1()), Keys: keys, Consume: slots.Consume, KeyNames: []string{"pii"},
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		}, newClock().Now)
		if err != nil {
			t.Fatal(err)
		}
		out, err := e.Encrypt(ctx, email, []byte("v"))
		if tc.want == nil {
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			mustDecrypt(t, e, email, out, "v")
			if keys.plain.Load() != 1 {
				t.Fatalf("%s: Decrypt resolved %d keys with Resolve", name, keys.plain.Load())
			}
		} else {
			wantIs(t, err, tc.want)
			if out != nil {
				t.Fatalf("%s: a result with an error", name)
			}
		}
		if int(keys.revocable.Load()) != tc.resolves || int(keys.asked.Load()) != tc.resolves || slots.Used("k1") != tc.slots {
			t.Fatalf("%s: %d keys resolved, usable asked %d times, %d slots", name, keys.revocable.Load(), keys.asked.Load(), slots.Used("k1"))
		}
		_ = e.Close()
	}
}

// A generation without a limit takes no slot, and its key is checked all
// the same.
func TestRevocableKeyWithoutALimit(t *testing.T) {
	keys := &revocableKeys{answers: []bool{false}}
	noLimit := row("pii", "k1", 1, true)
	noLimit.MaxEncryptions = 0
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: newStore(state("pii", 1, noLimit)), Keys: keys,
		Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	_, err = e.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if keys.asked.Load() != 3 {
		t.Fatalf("usable asked %d times", keys.asked.Load())
	}
}
