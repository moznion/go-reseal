package reseal_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/moznion/go-reseal"
)

// Bound tells the IDs BoundTo builds from every other ID.
func TestBound(t *testing.T) {
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	for _, parts := range [][]string{{"u1"}, {"t", "u"}, {"", "u"}, {"t", ""}, {"a,b:c"}, {"3:x,"}, {strings.Repeat("x", 1000)}, {"日本語", ""}} {
		s, err := purpose.BoundTo(parts...)
		if err != nil {
			t.Fatal(err)
		}
		if !s.Bound() {
			t.Errorf("BoundTo(%q) is not bound: %q", parts, s.ID)
		}
	}
	const prefix = "reseal/bound/v1:"
	for _, id := range []string{
		"", "account.email.v1", "account.email.v1/user-1", prefix,
		prefix + "16:account.email.v1,",    // a purpose without a part
		prefix + "0:,2:u1,",                // an empty purpose
		prefix + "16:account.email.v1,0:,", // parts that are all empty
		prefix + "16:account.email.v1,0:,0:,",
		prefix + "16:account.email.v1,2:u1",   // no comma at the end
		prefix + "16:account.email.v1,3:u1,",  // a length beyond the end
		prefix + "16:account.email.v1,1:u1,",  // a length that is too short
		prefix + "16:account.email.v1,02:u1,", // a length BoundTo does not write
		prefix + "16:account.email.v1,+2:u1,",
		prefix + "16:account.email.v1,-1:,",
		prefix + "16:account.email.v1,:u1,",
		prefix + "16:account.email.v1,2:u1,x",
		prefix + "16:account.email.v1,2:u1X3:abc,", // no comma after a part
		prefix + "16:account.email.v1,99999999999999999999:u1,",
		"x" + prefix + "16:account.email.v1,2:u1,",
	} {
		if (reseal.Scope{ID: id, KeyName: "pii"}).Bound() {
			t.Errorf("%q counts as bound", id)
		}
	}
}

// By default an Engine refuses a Scope that is bound to no record; the two
// other policies allow it for reading, or for everything.
func TestUnboundScopes(t *testing.T) {
	ctx := context.Background()
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	record, err := purpose.BoundTo("user-1")
	if err != nil {
		t.Fatal(err)
	}
	build := func(policy reseal.UnboundScopes) *reseal.Engine {
		t.Helper()
		e, err := reseal.NewStatic(reseal.StaticConfig{
			Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: keysOf(map[string]byte{"k1": 1}),
			Consume: budgetOf(map[string]int{"k1": 100}).Consume, Unbound: policy,
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	// A purpose alone, and an ID with the form of BoundTo whose parts are
	// all empty, as an identifier that was never set would give: neither
	// names a record. Values stored under them stay readable under the two
	// other policies.
	for _, purpose := range []reseal.Scope{purpose, {ID: "reseal/bound/v1:16:account.email.v1,0:,", KeyName: "pii"}} {
		old, err := build(reseal.AllowUnbound).Encrypt(ctx, purpose, []byte("v"))
		if err != nil {
			t.Fatal(err)
		}
		for policy, allowed := range map[reseal.UnboundScopes]struct{ read, seal bool }{
			reseal.RefuseUnbound:  {false, false},
			reseal.DecryptUnbound: {true, false},
			reseal.AllowUnbound:   {true, true},
		} {
			e := build(policy)
			check := func(what string, ok bool, err error) {
				t.Helper()
				if ok && err != nil || !ok && !errors.Is(err, reseal.ErrInvalidScope) {
					t.Errorf("policy %d, %s: %v", policy, what, err)
				}
			}
			_, err := e.Decrypt(ctx, purpose, old)
			check("Decrypt", allowed.read, err)
			_, err = e.NeedsRotation(ctx, purpose, old)
			check("NeedsRotation", allowed.read, err)
			_, err = e.For(purpose)
			check("For", allowed.read, err)
			out, err := e.Encrypt(ctx, purpose, []byte("v"))
			check("Encrypt", allowed.seal, err)
			if !allowed.seal && out != nil {
				t.Errorf("policy %d: Encrypt returned a value", policy)
			}
			out, err = e.Reencrypt(ctx, purpose, old)
			check("Reencrypt", allowed.seal, err)
			if !allowed.seal && out != nil {
				t.Errorf("policy %d: Reencrypt returned a value", policy)
			}
			if c, err := e.For(purpose); err == nil {
				_, err = c.Encrypt(ctx, []byte("v"))
				check("Cipher.Encrypt", allowed.seal, err)
			}
			// A bound Scope works under every policy.
			ct, err := e.Encrypt(ctx, record, []byte("v"))
			if err != nil {
				t.Fatalf("policy %d: %v", policy, err)
			}
			if _, err := e.Decrypt(ctx, record, ct); err != nil {
				t.Fatalf("policy %d: %v", policy, err)
			}
			if _, err := e.Reencrypt(ctx, record, ct); err != nil {
				t.Fatalf("policy %d: %v", policy, err)
			}
		}
	}
	// A refused Encrypt takes no usage slot.
	slots := budgetOf(map[string]int{"k1": 1})
	e, err := reseal.NewStatic(reseal.StaticConfig{Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: keysOf(map[string]byte{"k1": 1}), Consume: slots.Consume})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Encrypt(ctx, purpose, []byte("v")); !errors.Is(err, reseal.ErrInvalidScope) {
		t.Fatal(err)
	}
	if _, err := e.Encrypt(ctx, record, []byte("v")); err != nil {
		t.Fatalf("the refused call took the slot: %v", err)
	}
	for _, policy := range []reseal.UnboundScopes{-1, 3} {
		if _, err := reseal.NewStatic(reseal.StaticConfig{Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: keysOf(map[string]byte{"k1": 1}), Consume: slots.Consume, Unbound: policy}); !errors.Is(err, reseal.ErrInvalidConfig) {
			t.Errorf("policy %d: %v", policy, err)
		}
	}
}
