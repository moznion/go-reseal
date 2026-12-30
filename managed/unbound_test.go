package managed_test

import (
	"errors"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// By default a managed Engine refuses a Scope that is bound to no record;
// the two other policies allow it for reading, or for everything.
func TestUnboundScopes(t *testing.T) {
	record, err := email.BoundTo("user-1")
	if err != nil {
		t.Fatal(err)
	}
	build := func(policy reseal.UnboundScopes) (*managed.Engine, *counter, error) {
		slots := newCounter(map[string]int{"k1": 100})
		e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
			Store: newStore(piiV1()), Keys: engineKeys, Consume: slots.Consume, KeyNames: []string{"pii"},
			MinRevisions: map[string]uint64{"pii": 1}, Unbound: policy,
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		}, newClock().Now)
		if err == nil {
			t.Cleanup(func() { _ = e.Close() })
		}
		return e, slots, err
	}
	writer, _, err := build(reseal.AllowUnbound)
	if err != nil {
		t.Fatal(err)
	}
	old := mustEncrypt(t, writer, email, "v")
	for policy, allowed := range map[reseal.UnboundScopes]struct{ read, seal bool }{
		reseal.RefuseUnbound:  {false, false},
		reseal.DecryptUnbound: {true, false},
		reseal.AllowUnbound:   {true, true},
	} {
		e, slots, err := build(policy)
		if err != nil {
			t.Fatal(err)
		}
		check := func(what string, ok bool, err error) {
			t.Helper()
			if ok && err != nil || !ok && !errors.Is(err, reseal.ErrInvalidScope) {
				t.Errorf("policy %d, %s: %v", policy, what, err)
			}
		}
		_, err = e.Decrypt(ctx, email, old)
		check("Decrypt", allowed.read, err)
		_, err = e.NeedsRotation(ctx, email, old)
		check("NeedsRotation", allowed.read, err)
		_, err = e.For(email)
		check("For", allowed.read, err)
		out, err := e.Encrypt(ctx, email, []byte("v"))
		check("Encrypt", allowed.seal, err)
		again, err := e.Reencrypt(ctx, email, old)
		check("Reencrypt", allowed.seal, err)
		if !allowed.seal && (out != nil || again != nil || slots.Used("k1") != 0) {
			t.Errorf("policy %d: a refused call returned a value or took %d slots", policy, slots.Used("k1"))
		}
		// A bound Scope works under every policy.
		mustDecrypt(t, e, record, mustEncrypt(t, e, record, "v"), "v")
	}
	for _, policy := range []reseal.UnboundScopes{-1, 3} {
		if e, _, err := build(policy); !errors.Is(err, managed.ErrInvalidConfig) || e != nil {
			t.Errorf("policy %d: %v", policy, err)
		}
	}
}
