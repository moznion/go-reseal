package reseal_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
)

// userRecord returns the identifiers of a record that is made up of a
// "tenant" and a "user".
func userRecord(tenant, user string) []reseal.Identifier {
	return []reseal.Identifier{reseal.ID("tenant", tenant), reseal.ID("user", user)}
}

// For needs a purpose in the ledger and the names of what makes up a record.
func TestForNamesTheRecord(t *testing.T) {
	e, keys := v1Engine(t)
	for name, tc := range map[string]struct {
		purpose reseal.Scope
		names   []string
	}{
		"no name":         {emailScope, nil},
		"an empty name":   {emailScope, []string{"tenant", ""}},
		"a repeated name": {emailScope, []string{"user", "tenant", "user"}},
		"no ID":           {reseal.Scope{KeyName: "pii"}, []string{"user"}},
		"another key set": {reseal.Scope{ID: "x", KeyName: "unknown"}, []string{"user"}},
	} {
		c, err := e.For(tc.purpose, tc.names...)
		if c != nil {
			t.Errorf("%s: For returned a Cipher", name)
		}
		wantErr(t, err, reseal.ErrInvalidScope)
	}
	_, err := e.For(emailScope, "tenant", "user")
	noErr(t, err)
	if keys.TotalCalls() != 0 {
		t.Fatal("For resolved a key")
	}
}

// A Cipher seals under the Scope that BoundTo builds from the identifiers,
// and the names have no part in it.
func TestCipherBindsToTheRecord(t *testing.T) {
	ctx := context.Background()
	e, _ := v1Engine(t)
	names := []string{"tenant", "user"}
	c, err := e.For(emailScope, names...)
	noErr(t, err)
	renamed, err := e.For(emailScope, "organization", "member")
	noErr(t, err)
	names[0], names[1] = "changed", "changed"

	alice := userRecord("tenant-1", "alice")
	reversed := []reseal.Identifier{alice[1], alice[0]}
	scope, err := emailScope.BoundTo("tenant-1", "alice")
	noErr(t, err)
	open := func(what string, ct []byte) {
		t.Helper()
		for name, decrypt := range map[string]func() ([]byte, error){
			"the Cipher":    func() ([]byte, error) { return c.Decrypt(ctx, ct, alice...) },
			"another order": func() ([]byte, error) { return c.Decrypt(ctx, ct, reversed...) },
			"other names": func() ([]byte, error) {
				return renamed.Decrypt(ctx, ct, reseal.ID("organization", "tenant-1"), reseal.ID("member", "alice"))
			},
			"the Scope directly": func() ([]byte, error) { return unboundtest.Decrypt(ctx, e, scope, ct) },
		} {
			if pt, err := decrypt(); err != nil || string(pt) != "v" {
				t.Fatalf("%s, read with %s: %q, %v", what, name, pt, err)
			}
		}
		// No other record and no Scope without a record reads or moves it.
		for _, other := range [][]reseal.Identifier{
			userRecord("tenant-1", "bob"), userRecord("tenant-2", "alice"), userRecord("alice", "tenant-1"), userRecord("tenant-1", ""),
		} {
			pt, err := c.Decrypt(ctx, ct, other...)
			wantErr(t, err, reseal.ErrAuthenticationFailed)
			out, rerr := c.Reencrypt(ctx, ct, other...)
			wantErr(t, rerr, reseal.ErrAuthenticationFailed)
			if pt != nil || out != nil {
				t.Fatal("partial result")
			}
		}
		_, err := unboundtest.Decrypt(ctx, e, emailScope, ct)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
	ct, err := c.Encrypt(ctx, []byte("v"), alice...)
	noErr(t, err)
	open("Encrypt", ct)
	again, err := c.Reencrypt(ctx, ct, alice...)
	noErr(t, err)
	open("Reencrypt", again)
	ct, err = c.Encrypt(ctx, []byte("v"), reversed...)
	noErr(t, err)
	open("Encrypt in another order", ct)
	again, err = c.Reencrypt(ctx, ct, reversed...)
	noErr(t, err)
	open("Reencrypt in another order", again)
	direct, err := unboundtest.Encrypt(ctx, e, scope, []byte("v"))
	noErr(t, err)
	open("a bound Scope", direct)
	if !slices.Equal(alice, userRecord("tenant-1", "alice")) || !slices.Equal(reversed, []reseal.Identifier{alice[1], alice[0]}) {
		t.Fatal("the identifiers were changed")
	}

	// A value without a record does not open as the value of one.
	unbound, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("v"))
	noErr(t, err)
	_, err = c.Decrypt(ctx, unbound, alice...)
	wantErr(t, err, reseal.ErrAuthenticationFailed)

	// The generation needs no record.
	need, err := c.NeedsRotation(ctx, ct)
	noErr(t, err)
	if need {
		t.Fatal("a value of the current generation needs no rotation")
	}
}

// A call whose identifiers do not fit fails before a key is asked for, and
// its error names what is expected and quotes no identifier.
func TestCipherRefusesAnotherRecord(t *testing.T) {
	ctx := context.Background()
	e, keys := v1Engine(t)
	c, err := e.For(emailScope, "tenant", "user")
	noErr(t, err)
	ct, err := c.Encrypt(ctx, []byte("v"), userRecord("secret-1", "secret-2")...)
	noErr(t, err)
	before := keys.TotalCalls()
	for name, tc := range map[string]struct {
		record []reseal.Identifier
		names  bool // the names are wrong
	}{
		"none":          {nil, true},
		"one missing":   {userRecord("secret-1", "")[:1], true},
		"one too many":  {append(userRecord("secret-1", "secret-2"), reseal.ID("secret-3", "secret-3")), true},
		"unknown name":  {[]reseal.Identifier{reseal.ID("tenant", "secret-1"), reseal.ID("secret-2", "user")}, true},
		"repeated name": {[]reseal.Identifier{reseal.ID("user", "secret-1"), reseal.ID("user", "secret-2")}, true},
		"all empty":     {userRecord("", ""), false},
		"invalid UTF-8": {userRecord("secret-1", "secret-\xff"), false},
		"too long":      {userRecord("secret-1", strings.Repeat("secret-", 10000)), false},
	} {
		for op, run := range map[string]func() ([]byte, error){
			"Encrypt":   func() ([]byte, error) { return c.Encrypt(ctx, []byte("v"), tc.record...) },
			"Decrypt":   func() ([]byte, error) { return c.Decrypt(ctx, ct, tc.record...) },
			"Reencrypt": func() ([]byte, error) { return c.Reencrypt(ctx, ct, tc.record...) },
		} {
			out, err := run()
			wantErr(t, err, reseal.ErrInvalidScope)
			if out != nil {
				t.Errorf("%s, %s: partial result", name, op)
			}
			if strings.Contains(err.Error(), "secret-") || tc.names != strings.Contains(err.Error(), "tenant, user") {
				t.Errorf("%s, %s: %v", name, op, err)
			}
		}
	}
	if keys.TotalCalls() != before {
		t.Fatal("a refused call reached the key provider")
	}
}
