package reseal_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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

// The smallest configuration: one key set with one generation.
func Example() {
	ctx := context.Background()
	engine, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{{
			KeyName: "pii", KeyID: "pii-key-001", Version: 1,
			Status:    reseal.KeyCurrent,
			ExpiresAt: time.Now().Add(90 * 24 * time.Hour),
		}},
		Keys: exampleKeys{"pii-key-001": {1, 2, 3}}, // test-only key
	})
	if err != nil {
		panic(err)
	}

	// One Cipher per purpose. A record of it is a user of a tenant here.
	email, err := engine.For(reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, "tenant", "user")
	if err != nil {
		panic(err)
	}
	ciphertext, err := email.Encrypt(ctx, []byte("alice@example.com"), reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-42"))
	if err != nil {
		panic(err)
	}
	plaintext, err := email.Decrypt(ctx, ciphertext, reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-42"))
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", plaintext)

	// Another purpose cannot read the value, and neither can another
	// record of the same purpose.
	phone, err := engine.For(reseal.Scope{ID: "account.phone.v1", KeyName: "pii"}, "tenant", "user")
	if err != nil {
		panic(err)
	}
	_, err = phone.Decrypt(ctx, ciphertext, reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-42"))
	fmt.Println(errors.Is(err, reseal.ErrAuthenticationFailed))
	_, err = email.Decrypt(ctx, ciphertext, reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-43"))
	fmt.Println(errors.Is(err, reseal.ErrAuthenticationFailed))

	// A call that leaves out a part of the record is refused.
	_, err = email.Encrypt(ctx, []byte("alice@example.com"), reseal.ID("user", "user-42"))
	fmt.Println(errors.Is(err, reseal.ErrInvalidScope))
	// Output:
	// alice@example.com
	// true
	// true
	// true
}

// Switching the encryption key and retiring the old one.
func Example_rotation() {
	ctx := context.Background()
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	keys := exampleKeys{"pii-key-001": {1}, "pii-key-002": {2}} // test-only keys
	deadline := time.Now().Add(90 * 24 * time.Hour)
	build := func(rows ...reseal.KeyMetadata) *reseal.Cipher {
		e, err := reseal.NewStatic(reseal.StaticConfig{Metadata: rows, Keys: keys})
		if err != nil {
			panic(err)
		}
		c, err := e.For(purpose, "user")
		if err != nil {
			panic(err)
		}
		return c
	}
	generation := func(ciphertext []byte) uint32 { return binary.BigEndian.Uint32(ciphertext[1:5]) }

	// 1. Generation 1 is current.
	before := build(
		reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-001", Version: 1, Status: reseal.KeyCurrent, ExpiresAt: deadline},
	)
	stored, err := before.Encrypt(ctx, []byte("alice@example.com"), reseal.ID("user", "user-42"))
	if err != nil {
		panic(err)
	}
	fmt.Println("written with generation", generation(stored))

	// 2. Deploy generation 2 as decrypt-only to every reader first. Then stop
	//    the old writers, drain their work, and rebuild the Engine with
	//    generation 2 as current. Generation 1 stays decrypt-only.
	after := build(
		reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-001", Version: 1, Status: reseal.KeyDecryptOnly},
		reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-002", Version: 2, Status: reseal.KeyCurrent, ExpiresAt: deadline},
	)

	// 3. Migrate: the application scans its store, and for each candidate
	//    re-encrypts into a separate variable. Only on success does it write
	//    the result back, with its own conflict check.
	need, err := after.NeedsRotation(ctx, stored)
	if err != nil {
		panic(err)
	}
	if need {
		candidate, err := after.Reencrypt(ctx, stored, reseal.ID("user", "user-42"))
		if err != nil {
			panic(err) // stored is still intact
		}
		stored = candidate // stands for a compare-and-swap in the store
	}
	fmt.Println("migrated to generation", generation(stored))

	// 4. Only after every stored value, backup and replica no longer needs
	//    generation 1 may the ledger drop it.
	final := build(
		reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-002", Version: 2, Status: reseal.KeyCurrent, ExpiresAt: deadline},
	)
	plaintext, err := final.Decrypt(ctx, stored, reseal.ID("user", "user-42"))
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
	purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
	keys := exampleKeys{"pii-key-001": {1}, "pii-key-002": {2}} // test-only keys
	deadline := time.Now().Add(90 * 24 * time.Hour)
	old := reseal.KeyMetadata{KeyName: "pii", KeyID: "pii-key-001", Version: 1, Status: reseal.KeyCurrent, ExpiresAt: deadline}
	writerEngine, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{old}, Keys: keys,
	})
	if err != nil {
		panic(err)
	}
	writer, err := writerEngine.For(purpose, "user")
	if err != nil {
		panic(err)
	}
	stored, err := writer.Encrypt(ctx, []byte("alice@example.com"), reseal.ID("user", "user-42"))
	if err != nil {
		panic(err)
	}

	// The encryption deadline of the new key has passed.
	old.Status = reseal.KeyDecryptOnly
	migratorEngine, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{
			old,
			{KeyName: "pii", KeyID: "pii-key-002", Version: 2, Status: reseal.KeyCurrent, ExpiresAt: time.Now().Add(-time.Hour)},
		},
		Keys: keys,
	})
	if err != nil {
		panic(err)
	}
	migrator, err := migratorEngine.For(purpose, "user")
	if err != nil {
		panic(err)
	}

	writes := 0
	migrate := func(stored []byte) error {
		candidate, err := migrator.Reencrypt(ctx, stored, reseal.ID("user", "user-42"))
		if err != nil {
			return err // candidate is nil: nothing to write
		}
		_ = candidate
		writes++ // stands for a compare-and-swap in the store
		return nil
	}

	err = migrate(stored)
	fmt.Println("deadline reached:", errors.Is(err, reseal.ErrEncryptionExpired))

	damaged := append([]byte(nil), stored...)
	damaged[len(damaged)-1] ^= 1
	err = migrate(damaged)
	fmt.Println("authentication failed:", errors.Is(err, reseal.ErrAuthenticationFailed))

	plaintext, err := migrator.Decrypt(ctx, stored, reseal.ID("user", "user-42"))
	if err != nil {
		panic(err)
	}
	fmt.Printf("writes: %d, stored value still reads: %s\n", writes, plaintext)
	// Output:
	// deadline reached: true
	// authentication failed: true
	// writes: 0, stored value still reads: alice@example.com
}

// A value is bound to its record: copied to another record, it does not
// decrypt. A value that belongs to no record needs a Cipher of its own.
func Example_binding() {
	ctx := context.Background()
	engine, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{{
			KeyName: "pii", KeyID: "pii-key-001", Version: 1,
			Status:    reseal.KeyCurrent,
			ExpiresAt: time.Now().Add(90 * 24 * time.Hour),
		}},
		Keys: exampleKeys{"pii-key-001": {1, 2, 3}}, // test-only key
	})
	if err != nil {
		panic(err)
	}
	email, err := engine.For(reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, "user")
	if err != nil {
		panic(err)
	}
	stored, err := email.Encrypt(ctx, []byte("alice@example.com"), reseal.ID("user", "user-1"))
	if err != nil {
		panic(err)
	}
	plaintext, err := email.Decrypt(ctx, stored, reseal.ID("user", "user-1"))
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", plaintext)
	_, err = email.Decrypt(ctx, stored, reseal.ID("user", "user-2"))
	fmt.Println("copied to another record:", errors.Is(err, reseal.ErrAuthenticationFailed))
	_, err = email.Encrypt(ctx, []byte("alice@example.com"), reseal.ID("user", ""))
	fmt.Println("an identifier that was never set is refused:", errors.Is(err, reseal.ErrInvalidScope))

	// A signing secret of the whole service belongs to no record.
	secret, err := engine.ForUnbound(reseal.Scope{ID: "service.webhook-secret.v1", KeyName: "pii"})
	if err != nil {
		panic(err)
	}
	stored, err = secret.Encrypt(ctx, []byte("test-only secret"))
	if err != nil {
		panic(err)
	}
	plaintext, err = secret.Decrypt(ctx, stored)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s\n", plaintext)
	// Output:
	// alice@example.com
	// copied to another record: true
	// an identifier that was never set is refused: true
	// test-only secret
}
