package reseal_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/moznion/go-reseal"
)

// exampleKeys is a test-only KeyProvider. In production, load key material
// from a secret manager at start-up.
type exampleKeys map[string][32]byte

func (k exampleKeys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	key, ok := k[keyID]
	if !ok {
		return [32]byte{}, errors.New("unknown key ID")
	}
	return key, nil
}

// exampleBudget returns a test-only Consume that grants n slots per key ID
// held in memory. It is not a production implementation: in production the
// operator records a finite, non-reusable allotment per real key in a durable
// ledger before start-up and hands it to exactly one process, once. A counter
// that comes back after a restart breaks the 2^32 limit.
func exampleBudget(n int64, keyIDs ...string) func(context.Context, reseal.UsageRequest) error {
	remaining := map[string]*atomic.Int64{}
	for _, id := range keyIDs {
		remaining[id] = new(atomic.Int64)
		remaining[id].Store(n)
	}
	return func(_ context.Context, req reseal.UsageRequest) error {
		r, ok := remaining[req.KeyID]
		// The allotment must fit the limit the ledger declares for the key.
		if !ok || uint64(n) > req.MaxEncryptions || r.Add(-1) < 0 {
			return errors.New("no usage slot left")
		}
		return nil
	}
}

// The smallest configuration: one key set with one generation.
func Example() {
	ctx := context.Background()
	engine, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{{
			KeyName: "pii", KeyID: "pii-key-001", Version: 1,
			CanEncrypt: true, CanDecrypt: true,
			ExpiresAt:      time.Now().Add(90 * 24 * time.Hour),
			MaxEncryptions: 1_000_000_000,
		}},
		Keys:    exampleKeys{"pii-key-001": {1, 2, 3}}, // test-only key
		Consume: exampleBudget(1000, "pii-key-001"),    // test-only budget
	})
	if err != nil {
		panic(err)
	}

	email, err := engine.For(reseal.Scope{ID: "account.email.v1", KeyName: "pii"})
	if err != nil {
		panic(err)
	}
	ciphertext, err := email.Encrypt(ctx, []byte("alice@example.com"))
	if err != nil {
		panic(err)
	}
	plaintext, err := email.Decrypt(ctx, ciphertext)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", plaintext)

	// Another Scope cannot read the value.
	phone, _ := engine.For(reseal.Scope{ID: "account.phone.v1", KeyName: "pii"})
	_, err = phone.Decrypt(ctx, ciphertext)
	fmt.Println(errors.Is(err, reseal.ErrAuthenticationFailed))
	// Output:
	// alice@example.com
	// true
}

// Switching the encryption key and retiring the old one.
func Example_rotation() {
	ctx := context.Background()
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	keys := exampleKeys{"pii-key-001": {1}, "pii-key-002": {2}} // test-only keys
	consume := exampleBudget(1000, "pii-key-001", "pii-key-002")
	deadline := time.Now().Add(90 * 24 * time.Hour)
	build := func(rows ...reseal.KeyMetadata) *reseal.Engine {
		e, err := reseal.NewStatic(reseal.StaticConfig{Metadata: rows, Keys: keys, Consume: consume})
		if err != nil {
			panic(err)
		}
		return e
	}
	generation := func(ciphertext []byte) uint32 { return binary.BigEndian.Uint32(ciphertext[2:6]) }

	// 1. Generation 1 is current.
	before := build(
		reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-001", Version: 1, CanEncrypt: true, CanDecrypt: true, ExpiresAt: deadline, MaxEncryptions: 1_000_000_000},
	)
	stored, err := before.Encrypt(ctx, scope, []byte("alice@example.com"))
	if err != nil {
		panic(err)
	}
	fmt.Println("written with generation", generation(stored))

	// 2. Deploy generation 2 as decrypt-only to every reader first. Then stop
	//    the old writers, drain their work, and rebuild the Engine with
	//    generation 2 as current. Generation 1 stays decrypt-only.
	after := build(
		reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-001", Version: 1, CanDecrypt: true},
		reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-002", Version: 2, CanEncrypt: true, CanDecrypt: true, ExpiresAt: deadline, MaxEncryptions: 1_000_000_000},
	)

	// 3. Migrate: the application scans its store, and for each candidate
	//    re-encrypts into a separate variable. Only on success does it write
	//    the result back, with its own conflict check.
	need, err := after.NeedsRotation(ctx, scope, stored)
	if err != nil {
		panic(err)
	}
	if need {
		candidate, err := after.Reencrypt(ctx, scope, stored)
		if err != nil {
			panic(err) // stored is still intact
		}
		stored = candidate // stands for a compare-and-swap in the store
	}
	fmt.Println("migrated to generation", generation(stored))

	// 4. Only after every stored value, backup and replica no longer needs
	//    generation 1 may the ledger drop it.
	final := build(
		reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-002", Version: 2, CanEncrypt: true, CanDecrypt: true, ExpiresAt: deadline, MaxEncryptions: 1_000_000_000},
	)
	plaintext, err := final.Decrypt(ctx, scope, stored)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", plaintext)
	// Output:
	// written with generation 1
	// migrated to generation 2
	// alice@example.com
}

// A failed re-encryption returns nil. Keep the result in its own variable so
// that the stored value survives, and do not write anything back.
func Example_migrationFailure() {
	ctx := context.Background()
	scope := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	keys := exampleKeys{"pii-key-001": {1}, "pii-key-002": {2}} // test-only keys
	deadline := time.Now().Add(90 * 24 * time.Hour)
	old := reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-001", Version: 1, CanEncrypt: true, CanDecrypt: true, ExpiresAt: deadline, MaxEncryptions: 1}
	writer, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{old}, Keys: keys, Consume: exampleBudget(1, "pii-key-001"),
	})
	if err != nil {
		panic(err)
	}
	stored, err := writer.Encrypt(ctx, scope, []byte("alice@example.com"))
	if err != nil {
		panic(err)
	}

	// The new key has no usage slot left (test-only budget of 0).
	old.CanEncrypt = false
	migrator, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{
			old,
			{KeyName: "pii", KeyID: "pii-key-002", Version: 2, CanEncrypt: true, CanDecrypt: true, ExpiresAt: deadline, MaxEncryptions: 1},
		},
		Keys: keys, Consume: exampleBudget(0, "pii-key-002"),
	})
	if err != nil {
		panic(err)
	}

	writes := 0
	migrate := func(stored []byte) error {
		candidate, err := migrator.Reencrypt(ctx, scope, stored)
		if err != nil {
			return err // candidate is nil: nothing to write
		}
		_ = candidate
		writes++ // stands for a compare-and-swap in the store
		return nil
	}

	err = migrate(stored)
	fmt.Println("usage denied:", errors.Is(err, reseal.ErrUsageDenied))

	damaged := append([]byte(nil), stored...)
	damaged[len(damaged)-1] ^= 1
	err = migrate(damaged)
	fmt.Println("authentication failed:", errors.Is(err, reseal.ErrAuthenticationFailed))

	plaintext, err := migrator.Decrypt(ctx, scope, stored)
	if err != nil {
		panic(err)
	}
	fmt.Printf("writes: %d, stored value still reads: %s\n", writes, plaintext)
	// Output:
	// usage denied: true
	// authentication failed: true
	// writes: 0, stored value still reads: alice@example.com
}

// A Scope.ID that contains the identifier of the record binds a stored
// value to that record: copied to another record, it does not decrypt.
func Example_recordBinding() {
	ctx := context.Background()
	engine, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{{
			KeyName: "pii", KeyID: "pii-key-001", Version: 1,
			CanEncrypt: true, CanDecrypt: true,
			ExpiresAt:      time.Now().Add(90 * 24 * time.Hour),
			MaxEncryptions: 1_000_000_000,
		}},
		Keys:    exampleKeys{"pii-key-001": {1, 2, 3}}, // test-only key
		Consume: exampleBudget(1000, "pii-key-001"),    // test-only budget
	})
	if err != nil {
		panic(err)
	}
	emailOf := func(userID string) reseal.Scope {
		return reseal.Scope{ID: "account.email.v1/" + userID, KeyName: "pii"}
	}

	stored, err := engine.Encrypt(ctx, emailOf("user-1"), []byte("alice@example.com"))
	if err != nil {
		panic(err)
	}
	plaintext, err := engine.Decrypt(ctx, emailOf("user-1"), stored)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", plaintext)

	_, err = engine.Decrypt(ctx, emailOf("user-2"), stored)
	fmt.Println(errors.Is(err, reseal.ErrAuthenticationFailed))

	// Output:
	// alice@example.com
	// true
}
