package reseal_test

import (
	"context"
	"strconv"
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

// boundReference is the encoding of BoundTo written the plain way: every
// field as its length, a colon, its bytes and a comma.
func boundReference(purpose string, parts []string) string {
	id := "reseal/bound/v1:"
	for _, field := range append([]string{purpose}, parts...) {
		id += strconv.Itoa(len(field)) + ":" + field + ","
	}
	return id
}

// BoundTo gives the reference encoding for lists of every shape up to the
// limit, the longest ID that fits included, and refuses the list that is
// one byte longer.
func TestBoundToMatchesTheReferenceUpToTheLimit(t *testing.T) {
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	lists := [][]string{
		{"a"}, {"", "a"}, {"a", ""}, {"", "", "x", ""}, {"tenant-7", "", "ユーザー"},
		{strings.Repeat("a", 9)}, {strings.Repeat("a", 10)}, {strings.Repeat("a", 99)}, {strings.Repeat("a", 100)},
		{strings.Repeat("a", 9999), strings.Repeat("b", 10000)},
	}
	// Many short parts, and three long ones, that end exactly at the limit.
	const limit = 65535
	many := make([]string, 0, 13000)
	for size := len(boundReference(purpose.ID, nil)); limit-size >= len("1:x,")+len("0:,"); size += len("1:x,") {
		many = append(many, "x")
	}
	for size := len(boundReference(purpose.ID, many)); size < limit; size += len("0:,") {
		many = append(many, "")
	}
	if len(boundReference(purpose.ID, many)) == limit {
		lists = append(lists, many)
	}
	base := len(boundReference(purpose.ID, []string{"", "", ""})) + 3*4 // three lengths of five digits
	long := []string{strings.Repeat("a", 20000), strings.Repeat("b", 20000), strings.Repeat("c", limit-base-40000)}
	lists = append(lists, long)
	if got := len(boundReference(purpose.ID, long)); got != limit {
		t.Fatalf("the long list has %d bytes, want %d", got, limit)
	}
	for _, parts := range lists {
		got, err := purpose.BoundTo(parts...)
		noErr(t, err)
		if want := boundReference(purpose.ID, parts); got.ID != want || got.KeyName != "pii" {
			t.Fatalf("%d parts: got %.80q, want %.80q", len(parts), got.ID, want)
		}
		if !got.Bound() {
			t.Fatalf("%d parts: the result is not bound", len(parts))
		}
	}
	// One byte beyond the limit, in the last part and in a part before it.
	for name, parts := range map[string][]string{
		"the last part":   {long[0], long[1], long[2] + "c"},
		"the first part":  {long[0] + "a", long[1], long[2]},
		"one more part":   append(append([]string{}, long...), ""),
		"a part of 65536": {strings.Repeat("a", 65536)},
	} {
		scope, err := purpose.BoundTo(parts...)
		wantErr(t, err, reseal.ErrInvalidScope)
		if scope != (reseal.Scope{}) {
			t.Errorf("%s: a scope with an error", name)
		}
	}
}

// oversized is a list of parts far beyond the limit: 4096 parts of 1 KiB.
func oversized() []string {
	parts := make([]string, 4096)
	for i := range parts {
		parts[i] = strings.Repeat("p", 1024)
	}
	return parts
}

// A list that is refused costs the error and nothing that grows with the
// list, and a list that is accepted one buffer of the size of its ID.
func TestBoundToAllocations(t *testing.T) {
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	for name, parts := range map[string][]string{
		"too long":       oversized(),
		"all empty":      make([]string, 4096),
		"invalid UTF-8":  {strings.Repeat("a", 60000), "\xff"},
		"one huge part":  {strings.Repeat("a", 1<<20)},
		"too long late":  append(make([]string, 30000), "a"),
		"too long early": append([]string{strings.Repeat("a", 70000)}, oversized()...),
	} {
		small := testing.AllocsPerRun(20, func() { _, _ = purpose.BoundTo("\xff") })
		got := testing.AllocsPerRun(20, func() {
			if _, err := purpose.BoundTo(parts...); err == nil {
				t.Fatalf("%s: accepted", name)
			}
		})
		// The error of a short list that is refused costs as much.
		if got > small {
			t.Errorf("%s: %v allocations, a short list that is refused takes %v", name, got, small)
		}
	}
	parts := []string{strings.Repeat("a", 20000), "", strings.Repeat("b", 20000)}
	if got := testing.AllocsPerRun(20, func() {
		if _, err := purpose.BoundTo(parts...); err != nil {
			t.Fatal(err)
		}
	}); got != 1 {
		t.Errorf("an accepted list takes %v allocations, want 1", got)
	}
}

func BenchmarkBoundToOversized(b *testing.B) {
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	parts := oversized()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := purpose.BoundTo(parts...); err == nil {
			b.Fatal("accepted")
		}
	}
}

func BenchmarkBoundTo(b *testing.B) {
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := purpose.BoundTo("tenant-7", "user-123456"); err != nil {
			b.Fatal(err)
		}
	}
}
