package reseal_test

import (
	"context"
	"testing"

	"github.com/moznion/go-reseal"
)

// revocableKeys is a test-only RevocableKeyProvider: the nth key it returns
// is usable as answers[n] says, and as the last answer after that.
type revocableKeys struct {
	*testKeys
	answers   []bool
	revocable int // calls of ResolveRevocable
	asked     int // calls of usable
}

func (k *revocableKeys) ResolveRevocable(ctx context.Context, keyID string) ([32]byte, func() bool, error) {
	key, err := k.Resolve(ctx, keyID)
	if err != nil {
		return key, nil, err
	}
	answer := k.answers[min(k.revocable, len(k.answers)-1)]
	k.revocable++
	return key, func() bool { k.asked++; return answer }, nil
}

// The Engine asks a RevocableKeyProvider immediately before the seal
// whether the key is still usable, and seals only when it is.
func TestRevocableKeyIsCheckedBeforeTheSeal(t *testing.T) {
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	for name, tc := range map[string]struct {
		answers         []bool
		resolves, slots int
		want            error
	}{
		"usable":               {[]bool{true}, 1, 1, nil},
		"withdrawn once":       {[]bool{false, true}, 2, 2, nil},
		"withdrawn every time": {[]bool{false}, 2, 2, reseal.ErrKeyUnavailable},
	} {
		keys := &revocableKeys{testKeys: keysOf(map[string]byte{"k1": 1}), answers: tc.answers}
		budget := budgetOf(map[string]int{"k1": 10})
		e := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1))
		// usable is asked after Consume returned.
		budget.hook = func() {
			if keys.asked != budget.consumed["k1"]-1 {
				t.Errorf("%s: usable was asked %d times when slot %d was granted", name, keys.asked, budget.consumed["k1"])
			}
		}
		out, err := e.Encrypt(context.Background(), scope, []byte("v"))
		if tc.want == nil {
			noErr(t, err)
			pt, err := e.Decrypt(context.Background(), scope, out)
			if err != nil || string(pt) != "v" {
				t.Fatalf("%s: %q, %v", name, pt, err)
			}
		} else {
			wantErr(t, err, tc.want)
			if out != nil {
				t.Fatalf("%s: a result with an error", name)
			}
		}
		if keys.revocable != tc.resolves || keys.asked != tc.resolves || budget.Consumed("k1") != tc.slots {
			t.Fatalf("%s: %d keys resolved, usable asked %d times, %d slots", name, keys.revocable, keys.asked, budget.Consumed("k1"))
		}
	}
}

// Reencrypt checks the key it seals with in the same way; opening a value
// asks for no permission beyond Resolve.
func TestRevocableKeyOnReencryptAndDecrypt(t *testing.T) {
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	keys := &revocableKeys{testKeys: keysOf(map[string]byte{"k1": 1}), answers: []bool{true, false}}
	e := mustEngine(t, newClock(), keys, budgetOf(map[string]int{"k1": 10}), rw("pii", "k1", 1))
	out, err := e.Encrypt(context.Background(), scope, []byte("v"))
	noErr(t, err)
	if _, err := e.Decrypt(context.Background(), scope, out); err != nil || keys.revocable != 1 {
		t.Fatalf("Decrypt: %v, %d revocable resolves", err, keys.revocable)
	}
	_, err = e.Reencrypt(context.Background(), scope, out)
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if keys.revocable != 3 || keys.asked != 3 {
		t.Fatalf("%d revocable resolves, usable asked %d times", keys.revocable, keys.asked)
	}
}
