package reseal_test

import (
	"context"
	"strings"
	"testing"

	"github.com/moznion/go-reseal"
)

func TestBoundToEncoding(t *testing.T) {
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	got, err := purpose.BoundTo("tenant-7", "", "ユーザー")
	noErr(t, err)
	want := reseal.Scope{ID: "reseal/bound/v1:16:account.email.v1,8:tenant-7,0:,12:ユーザー,", KeyName: "pii"}
	if got != want {
		t.Fatalf("got %q, want %q", got.ID, want.ID)
	}
	for name, call := range map[string]func() (reseal.Scope, error){
		"no part":            func() (reseal.Scope, error) { return purpose.BoundTo() },
		"an empty part":      func() (reseal.Scope, error) { return purpose.BoundTo("") },
		"only empty parts":   func() (reseal.Scope, error) { return purpose.BoundTo("", "") },
		"empty ID":           func() (reseal.Scope, error) { return reseal.Scope{KeyName: "pii"}.BoundTo("a") },
		"invalid UTF-8 ID":   func() (reseal.Scope, error) { return reseal.Scope{ID: "\xff", KeyName: "pii"}.BoundTo("a") },
		"invalid UTF-8 part": func() (reseal.Scope, error) { return purpose.BoundTo("a", "\xff") },
		"too long":           func() (reseal.Scope, error) { return purpose.BoundTo(strings.Repeat("a", 65535)) },
		"too long by a byte": func() (reseal.Scope, error) {
			return reseal.Scope{ID: "p", KeyName: "pii"}.BoundTo(strings.Repeat("a", 65535-len("reseal/bound/v1:1:p,65508:,")+1))
		},
	} {
		scope, err := call()
		wantErr(t, err, reseal.ErrInvalidScope)
		if scope != (reseal.Scope{}) {
			t.Errorf("%s: a scope with an error", name)
		}
	}
	// The longest ID that fits.
	longest, err := reseal.Scope{ID: "p", KeyName: "pii"}.BoundTo(strings.Repeat("a", 65535-len("reseal/bound/v1:1:p,65508:,")))
	if err != nil || len(longest.ID) != 65535 {
		t.Fatalf("%d bytes, %v", len(longest.ID), err)
	}
}

// Different purposes or lists of parts never give the same ID, also when
// their concatenations are equal.
func TestBoundToIsInjective(t *testing.T) {
	lists := [][]string{
		{"p", "ab", "c"}, {"p", "a", "bc"}, {"p", "abc"}, {"p", "a", "b", "c"}, {"pa", "b", "c"},
		{"p", "ab,1:c"}, {"p", "ab", ""}, {"p", "", "ab"}, {"p", "ab"}, {"p", "2:ab"}, {"p", "1:a,1:b"},
		{"p,2:ab", "c"}, {"p", "a\x00b"}, {"p", "a", "\x00b"},
	}
	seen := map[string]int{}
	for i, list := range lists {
		scope, err := reseal.Scope{ID: list[0], KeyName: "pii"}.BoundTo(list[1:]...)
		noErr(t, err)
		if j, dup := seen[scope.ID]; dup {
			t.Fatalf("lists %q and %q give the same ID %q", lists[j], list, scope.ID)
		}
		seen[scope.ID] = i
	}
}

// A value that is bound to a record opens for that record alone.
func TestBoundValueDoesNotMoveToAnotherRecord(t *testing.T) {
	ctx := context.Background()
	e := mustEngine(t, newClock(), keysOf(map[string]byte{"k1": 1}), budgetOf(map[string]int{"k1": 10}), rw("pii", "k1", 1))
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	alice, err := purpose.BoundTo("tenant-1", "alice")
	noErr(t, err)
	stored, err := e.Encrypt(ctx, alice, []byte("alice@example.com"))
	noErr(t, err)
	if pt, err := e.Decrypt(ctx, alice, stored); err != nil || string(pt) != "alice@example.com" {
		t.Fatalf("%q, %v", pt, err)
	}
	for _, parts := range map[string][]string{
		"another record":         {"tenant-1", "bob"},
		"another tenant":         {"tenant-2", "alice"},
		"parts joined":           {"tenant-1alice"},
		"parts split elsewhere":  {"tenant-", "1alice"},
		"parts in another order": {"alice", "tenant-1"},
	} {
		other, err := purpose.BoundTo(parts...)
		noErr(t, err)
		_, err = e.Decrypt(ctx, other, stored)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
	// Nor under the purpose without a binding, or a hand-made ID.
	_, err = e.Decrypt(ctx, purpose, stored)
	wantErr(t, err, reseal.ErrAuthenticationFailed)
	_, err = e.Decrypt(ctx, reseal.Scope{ID: "account.email.v1/tenant-1/alice", KeyName: "pii"}, stored)
	wantErr(t, err, reseal.ErrAuthenticationFailed)
	// The Cipher of a bound Scope does the same.
	c, err := e.For(alice)
	noErr(t, err)
	if pt, err := c.Decrypt(ctx, stored); err != nil || string(pt) != "alice@example.com" {
		t.Fatalf("%q, %v", pt, err)
	}
}
