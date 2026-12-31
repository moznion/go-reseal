package managed_test

import (
	"errors"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// userRecord returns the identifiers of a record that is made up of a
// "tenant" and a "user".
func userRecord(tenant, user string) []reseal.Identifier {
	return []reseal.Identifier{reseal.ID("tenant", tenant), reseal.ID("user", user)}
}

// A Cipher binds every value to its record, as the one of the core does, and
// follows the state of its Engine.
func TestCipherBindsToTheRecord(t *testing.T) {
	store := newStore(piiV1())
	f := newEngine(t, store, "pii")
	for _, names := range [][]string{nil, {""}, {"user", "user"}} {
		if c, err := f.e.For(email, names...); !errors.Is(err, reseal.ErrInvalidScope) || c != nil {
			t.Errorf("%q: %v", names, err)
		}
	}
	if c, err := f.e.For(reseal.Scope{ID: "x", KeyName: "unknown"}, "user"); !errors.Is(err, reseal.ErrInvalidScope) || c != nil {
		t.Errorf("another key set: %v", err)
	}
	c, err := f.e.For(email, "tenant", "user")
	if err != nil {
		t.Fatal(err)
	}
	ct, err := c.Encrypt(ctx, []byte("v"), reseal.ID("tenant", "tenant-1"), reseal.ID("user", "alice"))
	if err != nil {
		t.Fatal(err)
	}
	scope, err := email.BoundTo("tenant-1", "alice")
	if err != nil {
		t.Fatal(err)
	}
	mustDecrypt(t, f.e, scope, ct, "v")
	if pt, err := c.Decrypt(ctx, mustEncrypt(t, f.e, scope, "w"), reseal.ID("tenant", "tenant-1"), reseal.ID("user", "alice")); err != nil || string(pt) != "w" {
		t.Fatalf("%q, %v", pt, err)
	}
	reversed := []reseal.Identifier{reseal.ID("user", "alice"), reseal.ID("tenant", "tenant-1")}
	if pt, err := c.Decrypt(ctx, ct, reversed...); err != nil || string(pt) != "v" {
		t.Fatalf("in another order: %q, %v", pt, err)
	}
	for _, tc := range []struct {
		record []reseal.Identifier
		want   error
	}{
		{nil, reseal.ErrInvalidScope},
		{userRecord("tenant-1", "")[:1], reseal.ErrInvalidScope},
		{append(userRecord("tenant-1", "alice"), reseal.ID("x", "x")), reseal.ErrInvalidScope},
		{[]reseal.Identifier{reseal.ID("tenant", "tenant-1"), reseal.ID("x", "alice")}, reseal.ErrInvalidScope},
		{[]reseal.Identifier{reseal.ID("user", "alice"), reseal.ID("user", "alice")}, reseal.ErrInvalidScope},
		{userRecord("", ""), reseal.ErrInvalidScope},
		{userRecord("tenant-1", "bob"), reseal.ErrAuthenticationFailed},
		{userRecord("alice", "tenant-1"), reseal.ErrAuthenticationFailed},
	} {
		if pt, err := c.Decrypt(ctx, ct, tc.record...); !errors.Is(err, tc.want) || pt != nil {
			t.Errorf("Decrypt for %q: %v", tc.record, err)
		}
		if out, err := c.Reencrypt(ctx, ct, tc.record...); !errors.Is(err, tc.want) || out != nil {
			t.Errorf("Reencrypt for %q: %v", tc.record, err)
		}
		if out, err := c.Encrypt(ctx, nil, tc.record...); tc.want == reseal.ErrInvalidScope && (!errors.Is(err, tc.want) || out != nil) {
			t.Errorf("Encrypt for %q: %v", tc.record, err)
		}
	}

	// The same Cipher seals with the next generation after a switch.
	store.put(piiV2(2))
	refresh(t, f.e)
	if rotate, err := c.NeedsRotation(ctx, ct); err != nil || !rotate {
		t.Fatalf("%v, %v", rotate, err)
	}
	moved, err := c.Reencrypt(ctx, ct, reseal.ID("tenant", "tenant-1"), reseal.ID("user", "alice"))
	if err != nil || generationOf(moved) != 2 {
		t.Fatalf("generation %d, %v", generationOf(moved), err)
	}
	if pt, err := c.Decrypt(ctx, moved, reseal.ID("tenant", "tenant-1"), reseal.ID("user", "alice")); err != nil || string(pt) != "v" {
		t.Fatalf("%q, %v", pt, err)
	}

	// Nothing works after Close, and that is what every call reports, also
	// one whose record would be refused.
	if err := f.e.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = f.e.For(email, "tenant", "user")
	wantIs(t, err, managed.ErrClosed)
	_, err = f.e.For(email)
	wantIs(t, err, managed.ErrClosed)
	_, err = c.NeedsRotation(ctx, moved)
	wantIs(t, err, managed.ErrClosed)
	for _, record := range [][]reseal.Identifier{
		userRecord("tenant-1", "alice"), nil, userRecord("tenant-1", "")[:1], userRecord("", ""), userRecord("tenant-1", "\xff"),
	} {
		_, encErr := c.Encrypt(ctx, []byte("v"), record...)
		_, decErr := c.Decrypt(ctx, moved, record...)
		_, reErr := c.Reencrypt(ctx, moved, record...)
		for op, err := range map[string]error{"Encrypt": encErr, "Decrypt": decErr, "Reencrypt": reErr} {
			if !errors.Is(err, managed.ErrClosed) {
				t.Errorf("%s for %q after Close: %v", op, record, err)
			}
		}
	}
}
