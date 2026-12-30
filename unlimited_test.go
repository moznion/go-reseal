package reseal_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/moznion/go-reseal"
)

// unlimited is a current generation without a limit of encryptions.
func unlimited(name, keyID string, version uint32) reseal.KeyMetadata {
	m := rw(name, keyID, version)
	m.MaxEncryptions = 0
	return m
}

// A generation without a limit takes no usage slot: its ledger needs no
// Consume at all.
func TestSealsWithoutUsageSlots(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"x1": 1})
	e := mustEngine(t, newClock(), keys, nil, unlimited("pii", "x1", 1))
	for _, plaintext := range [][]byte{nil, []byte("alice"), bytes.Repeat([]byte{7}, 1<<20)} {
		ct, err := e.Encrypt(ctx, emailScope, plaintext)
		noErr(t, err)
		if len(ct) != len(plaintext)+45 || ct[0] != 1 || generationOf(ct) != 1 {
			t.Fatalf("%d bytes for %d, header %x", len(ct), len(plaintext), ct[:5])
		}
		pt, err := e.Decrypt(ctx, emailScope, ct)
		noErr(t, err)
		if !bytes.Equal(pt, plaintext) {
			t.Fatal("another plaintext")
		}
		_, err = e.Decrypt(ctx, reseal.Scope{ID: "other", KeyName: "pii"}, ct)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
	_, err := e.Encrypt(ctx, emailScope, make([]byte, 1<<20+1))
	wantErr(t, err, reseal.ErrInvalidLength)
}

// Reencrypt moves a value to a current generation without a limit, and the
// source of slots is not asked.
func TestReencryptWithoutUsageSlots(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1, "x2": 2})
	budget := budgetOf(map[string]int{"k1": 10})
	old := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1))
	e := mustEngine(t, newClock(), keys, budget, ro("pii", "k1", 1), unlimited("pii", "x2", 2))
	v1, err := old.Encrypt(ctx, emailScope, []byte("alice"))
	noErr(t, err)
	before := budget.Calls()
	v2, err := e.Reencrypt(ctx, emailScope, v1)
	noErr(t, err)
	if generationOf(v2) != 2 || budget.Calls() != before {
		t.Fatalf("header %x, %d Consume calls", v2[:5], budget.Calls()-before)
	}
	pt, err := e.Decrypt(ctx, emailScope, v2)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("plaintext %q", pt)
	}
}
