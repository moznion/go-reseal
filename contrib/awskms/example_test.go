package awskms_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/awskms"
)

// An Engine whose real key is wrapped by KMS. The example runs on a
// stand-in for KMS with a test-only key; in a program, Client is a
// *kms.Client of the AWS SDK.
func Example() {
	ctx := context.Background()
	client := &fakeKMS{}
	const kmsKeyID = "alias/reseal-test"

	// The administrator creates the real key once and stores its wrapped
	// key, here in a map.
	wrapped, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{
		Client: client, KMSKeyID: kmsKeyID, KeyID: "pii-key-001",
	})
	if err != nil {
		panic(err)
	}
	store := map[string][]byte{"pii-key-001": wrapped}

	// Every process resolves the real key through KMS.
	keys, err := awskms.NewProvider(awskms.Config{
		Client: client, KMSKeyID: kmsKeyID,
		Wrapped: func(_ context.Context, keyID string) ([]byte, error) {
			w, ok := store[keyID]
			if !ok {
				return nil, errors.New("unknown real key")
			}
			return w, nil
		},
	})
	if err != nil {
		panic(err)
	}
	engine, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{{
			KeyName: "pii", KeyID: "pii-key-001", Version: 1,
			CanEncrypt: true, CanDecrypt: true,
			ExpiresAt:      time.Now().Add(90 * 24 * time.Hour),
			MaxEncryptions: 1_000_000_000,
		}},
		Keys: keys,
		// A test-only budget of two slots; see the reseal package for
		// what a real one guarantees.
		Consume: testBudget(2),
	})
	if err != nil {
		panic(err)
	}
	scope, err := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}.BoundTo("user-42")
	if err != nil {
		panic(err)
	}
	email, err := engine.For(scope)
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
	fmt.Printf("%s, %d request to KMS\n", plaintext, client.calls())
	// Output:
	// alice@example.com, 1 request to KMS
}

// testBudget grants n slots, held in memory. It is not a production
// implementation: the count comes back after a restart.
func testBudget(n int) func(context.Context, reseal.UsageRequest) error {
	remaining := make(chan struct{}, n)
	for range n {
		remaining <- struct{}{}
	}
	return func(context.Context, reseal.UsageRequest) error {
		select {
		case <-remaining:
			return nil
		default:
			return errors.New("no usage slot left")
		}
	}
}
