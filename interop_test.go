package reseal_test

import (
	"context"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
)

// These two types are what a consuming code generator declares on its side.
// Neither module imports the other; only application wiring sees both.
type genCipher interface {
	Encrypt(ctx context.Context, plaintext []byte, record ...struct{ Name, Value string }) ([]byte, error)
	Decrypt(ctx context.Context, ciphertext []byte, record ...struct{ Name, Value string }) ([]byte, error)
}

type genBindCipher func(id, keyName string, record ...string) (genCipher, error)

var _ genCipher = (*reseal.Cipher)(nil)

func bind(e *reseal.Engine) genBindCipher {
	if e == nil {
		return nil
	}
	return func(id, keyName string, record ...string) (genCipher, error) {
		c, err := e.For(reseal.Scope{ID: id, KeyName: keyName}, record...)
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
	cfg := func(rows ...reseal.KeyMetadata) *reseal.Engine {
		e, err := reseal.NewStatic(reseal.StaticConfig{Metadata: rows, Keys: keys})
		noErr(t, err)
		return e
	}
	live := func(m reseal.KeyMetadata) reseal.KeyMetadata {
		m.ExpiresAt = time.Now().Add(24 * time.Hour)
		return m
	}
	e := cfg(live(rw("pii", "k1", 1)), live(rw("billing", "k2", 1)))
	b := bind(e)

	email, err := b("account.email.v1", "pii", "user")
	noErr(t, err)

	// From a Scope that BoundTo built to the Cipher of the consumer.
	record, err := emailScope.BoundTo("user-42")
	noErr(t, err)
	direct, err := unboundtest.Encrypt(ctx, e, record, []byte("alice"))
	noErr(t, err)
	pt, err := email.Decrypt(ctx, direct, reseal.ID("user", "user-42"))
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("got %q", pt)
	}
	// And back.
	bound, err := email.Encrypt(ctx, []byte("bob"), reseal.ID("user", "user-42"))
	noErr(t, err)
	if len(bound) == 0 {
		t.Fatal("ciphertext must not be empty")
	}
	pt, err = unboundtest.Decrypt(ctx, e, record, bound)
	noErr(t, err)
	if string(pt) != "bob" {
		t.Fatalf("got %q", pt)
	}
	// Empty plaintext is valid and its ciphertext is not empty.
	empty, err := email.Encrypt(ctx, nil, reseal.ID("user", "user-42"))
	noErr(t, err)
	pt, err = email.Decrypt(ctx, empty, reseal.ID("user", "user-42"))
	noErr(t, err)
	if len(empty) == 0 || pt == nil || len(pt) != 0 {
		t.Fatal("empty plaintext must round-trip to an empty, non-nil slice")
	}

	// Another ID or another key set fails.
	phone, err := b("account.phone.v1", "pii", "user")
	noErr(t, err)
	_, err = phone.Decrypt(ctx, bound, reseal.ID("user", "user-42"))
	wantErr(t, err, reseal.ErrAuthenticationFailed)
	billing, err := b("account.email.v1", "billing", "user")
	noErr(t, err)
	_, err = billing.Decrypt(ctx, bound, reseal.ID("user", "user-42"))
	wantErr(t, err, reseal.ErrAuthenticationFailed)
	_, err = b("account.email.v1", "unknown", "user")
	wantErr(t, err, reseal.ErrInvalidScope)
	_, err = b("", "pii", "user")
	wantErr(t, err, reseal.ErrInvalidScope)

	// Generation switch: rebuild the Engine and the binding. A value written
	// by the old binding is read while both keys are held, re-encrypted, and
	// then read without the old key.
	keys.keys["k3"] = fill(3)
	next := cfg(ro("pii", "k1", 1), live(rw("pii", "k3", 2)))
	nextEmail, err := next.For(emailScope, "user")
	noErr(t, err)
	pt, err = nextEmail.Decrypt(ctx, bound, reseal.ID("user", "user-42"))
	noErr(t, err)
	if string(pt) != "bob" {
		t.Fatalf("got %q", pt)
	}
	moved, err := nextEmail.Reencrypt(ctx, bound, reseal.ID("user", "user-42"))
	noErr(t, err)
	final, err := bind(cfg(live(rw("pii", "k3", 2))))("account.email.v1", "pii", "user")
	noErr(t, err)
	pt, err = final.Decrypt(ctx, moved, reseal.ID("user", "user-42"))
	noErr(t, err)
	if string(pt) != "bob" {
		t.Fatalf("got %q", pt)
	}
	// The binding made before the switch still refers to the old Engine.
	old, err := email.Encrypt(ctx, []byte("late"), reseal.ID("user", "user-42"))
	noErr(t, err)
	if generationOf(old) != 1 {
		t.Fatalf("generation %d, want 1", generationOf(old))
	}
}
