package colseal_test

import (
	"context"
	"testing"
	"time"

	"github.com/moznion/go-colseal"
)

// These two types are what a consuming code generator declares on its side.
// Neither module imports the other; only application wiring sees both.
type genCipher interface {
	Encrypt(context.Context, []byte) ([]byte, error)
	Decrypt(context.Context, []byte) ([]byte, error)
}

type genBindCipher func(id, keyName string) (genCipher, error)

var _ genCipher = (*colseal.Cipher)(nil)

func bind(e *colseal.Engine) genBindCipher {
	if e == nil {
		return nil
	}
	return func(id, keyName string) (genCipher, error) {
		c, err := e.For(colseal.Scope{ID: id, KeyName: keyName})
		if err != nil {
			return nil, err
		}
		return c, nil
	}
}

func TestConsumerContract(t *testing.T) {
	ctx := context.Background()
	if bind(nil) != nil {
		t.Fatal("bind(nil) must be nil")
	}
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	budget := budgetOf(map[string]int{"k1": 100, "k2": 100})
	cfg := func(rows ...colseal.KeyMetadata) *colseal.Engine {
		e, err := colseal.NewStatic(colseal.StaticConfig{Metadata: rows, Keys: keys, Consume: budget.Consume})
		noErr(t, err)
		return e
	}
	live := func(m colseal.KeyMetadata) colseal.KeyMetadata {
		m.ExpiresAt = time.Now().Add(24 * time.Hour)
		return m
	}
	e := cfg(live(rw("pii", "k1", 1)), live(rw("billing", "k2", 1)))
	b := bind(e)

	email, err := b("account.email.v1", "pii")
	noErr(t, err)

	// Direct API to bound API.
	direct, err := e.Encrypt(ctx, emailScope, []byte("alice"))
	noErr(t, err)
	pt, err := email.Decrypt(ctx, direct)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("got %q", pt)
	}
	// Bound API to direct API.
	bound, err := email.Encrypt(ctx, []byte("bob"))
	noErr(t, err)
	if len(bound) == 0 {
		t.Fatal("ciphertext must not be empty")
	}
	pt, err = e.Decrypt(ctx, emailScope, bound)
	noErr(t, err)
	if string(pt) != "bob" {
		t.Fatalf("got %q", pt)
	}
	// Empty plaintext is valid and its ciphertext is not empty.
	empty, err := email.Encrypt(ctx, nil)
	noErr(t, err)
	pt, err = email.Decrypt(ctx, empty)
	noErr(t, err)
	if len(empty) == 0 || pt == nil || len(pt) != 0 {
		t.Fatal("empty plaintext must round-trip to an empty, non-nil slice")
	}

	// Another ID or another key set fails.
	phone, err := b("account.phone.v1", "pii")
	noErr(t, err)
	_, err = phone.Decrypt(ctx, bound)
	wantErr(t, err, colseal.ErrAuthenticationFailed)
	billing, err := b("account.email.v1", "billing")
	noErr(t, err)
	_, err = billing.Decrypt(ctx, bound)
	wantErr(t, err, colseal.ErrAuthenticationFailed)
	_, err = b("account.email.v1", "unknown")
	wantErr(t, err, colseal.ErrInvalidScope)
	_, err = b("", "pii")
	wantErr(t, err, colseal.ErrInvalidScope)

	// Generation switch: rebuild the Engine and the binding. A value written
	// by the old binding is read while both keys are held, re-encrypted, and
	// then read without the old key.
	keys.keys["k3"] = fill(3)
	budget.remaining["k3"] = 10
	next := cfg(ro("pii", "k1", 1), live(rw("pii", "k3", 2)))
	nextEmail, err := next.For(emailScope)
	noErr(t, err)
	pt, err = nextEmail.Decrypt(ctx, bound)
	noErr(t, err)
	if string(pt) != "bob" {
		t.Fatalf("got %q", pt)
	}
	moved, err := nextEmail.Reencrypt(ctx, bound)
	noErr(t, err)
	final, err := bind(cfg(live(rw("pii", "k3", 2))))("account.email.v1", "pii")
	noErr(t, err)
	pt, err = final.Decrypt(ctx, moved)
	noErr(t, err)
	if string(pt) != "bob" {
		t.Fatalf("got %q", pt)
	}
	// The binding made before the switch still refers to the old Engine.
	old, err := email.Encrypt(ctx, []byte("late"))
	noErr(t, err)
	if generationOf(old) != 1 {
		t.Fatalf("generation %d, want 1", generationOf(old))
	}
}
