package awskms_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/moznion/go-reseal/contrib/awskms"
)

// The tests in this file call a KMS endpoint through the client of the AWS
// SDK. They run when RESEAL_TEST_KMS_ENDPOINT names one, and are meant for
// an emulator of KMS: they create KMS keys, send test-only credentials and
// never the credentials of the environment.
//
// The other tests of the package run on fakeKMS, which answers as this
// package expects KMS to answer. These tests check those expectations
// against an implementation the package does not own.

// kmsClient returns a client for the endpoint under test.
func kmsClient(t *testing.T) *kms.Client {
	t.Helper()
	endpoint := os.Getenv("RESEAL_TEST_KMS_ENDPOINT")
	if endpoint == "" {
		t.Skip("RESEAL_TEST_KMS_ENDPOINT is not set")
	}
	return kms.New(kms.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(endpoint),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
	})
}

func createKMSKey(t *testing.T, client *kms.Client) string {
	t.Helper()
	out, err := client.CreateKey(context.Background(), &kms.CreateKeyInput{})
	if err != nil {
		t.Fatal(err)
	}
	return aws.ToString(out.KeyMetadata.KeyId)
}

// kmsStore is where the test keeps wrapped keys.
type kmsStore map[string][]byte

func (s kmsStore) provider(t *testing.T, client awskms.Decrypter, tune func(*awskms.Config), kmsKeyID string, previous ...string) *awskms.Provider {
	t.Helper()
	cfg := awskms.Config{
		Client: client, KMSKeyID: kmsKeyID, PreviousKMSKeyIDs: previous,
		Context: map[string]string{"env": "test"},
		// Every Resolve asks KMS.
		CacheDuration: -1,
		Wrapped: func(_ context.Context, keyID string) ([]byte, error) {
			w, ok := s[keyID]
			if !ok {
				return nil, errors.New("no such row")
			}
			return bytes.Clone(w), nil
		},
		OnError: func(_ string, cause error) { t.Logf("cause: %v", cause) },
	}
	if tune != nil {
		tune(&cfg)
	}
	p, err := awskms.NewProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// refused checks that Resolve failed with ErrUnavailable and that the error
// carries nothing of what KMS answered.
func refused(t *testing.T, what string, p *awskms.Provider, keyID string) {
	t.Helper()
	key, err := p.Resolve(context.Background(), keyID)
	if !errors.Is(err, awskms.ErrUnavailable) || key != ([32]byte{}) {
		t.Fatalf("%s: got a key: %v, error: %v", what, key != [32]byte{}, err)
	}
	if strings.Contains(err.Error(), "Exception") || strings.Contains(err.Error(), "RequestID") || errors.Unwrap(errors.Unwrap(err)) != nil {
		t.Fatalf("%s: the error shows its cause: %v", what, err)
	}
	// The next check is not about the hold of this failure: move the
	// Provider's clock past it.
	later := &clock{now: time.Now().Add(2 * awskms.FailureHold)}
	p.SetClock(later.Now)
}

func TestKMSEndpoint(t *testing.T) {
	client := kmsClient(t)
	ctx := context.Background()
	first, second := createKMSKey(t, client), createKMSKey(t, client)
	store := kmsStore{}
	for _, id := range []string{"k1", "k2"} {
		w, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{Client: client, KMSKeyID: first, KeyID: id, Context: map[string]string{"env": "test"}})
		if err != nil {
			t.Fatal(err)
		}
		store[id] = w
	}
	p := store.provider(t, client, nil, first)
	resolve := func(what string, p *awskms.Provider, id string) [32]byte {
		t.Helper()
		key, err := p.Resolve(ctx, id)
		if err != nil || key == ([32]byte{}) {
			t.Fatalf("%s: %v", what, err)
		}
		return key
	}
	k1, k2 := resolve("k1", p, "k1"), resolve("k2", p, "k2")
	if k1 == k2 {
		t.Fatal("two real keys are the same")
	}
	if again := resolve("k1 again", p, "k1"); again != k1 {
		t.Fatal("the same wrapped key gave another real key")
	}

	t.Run("a wrapped key is bound to its real key ID", func(t *testing.T) {
		swapped := kmsStore{"k1": store["k2"], "k2": store["k1"]}
		refused(t, "the wrapped key of another real key", swapped.provider(t, client, nil, first), "k1")
	})
	t.Run("a wrapped key is bound to the pairs of the context", func(t *testing.T) {
		refused(t, "other pairs", store.provider(t, client, func(c *awskms.Config) { c.Context = map[string]string{"env": "prod"} }, first), "k1")
		refused(t, "no pairs", store.provider(t, client, func(c *awskms.Config) { c.Context = nil }, first), "k1")
		refused(t, "one more pair", store.provider(t, client, func(c *awskms.Config) { c.Context = map[string]string{"env": "test", "x": "y"} }, first), "k1")
	})
	t.Run("an altered wrapped key is refused", func(t *testing.T) {
		altered := bytes.Clone(store["k1"])
		altered[len(altered)-1] ^= 1
		refused(t, "the last byte", kmsStore{"k1": altered}.provider(t, client, nil, first), "k1")
		refused(t, "half of it", kmsStore{"k1": store["k1"][:len(store["k1"])/2]}.provider(t, client, nil, first), "k1")
	})
	t.Run("only the KMS keys of the configuration are asked", func(t *testing.T) {
		refused(t, "another KMS key", store.provider(t, client, nil, second), "k1")
		if got := resolve("as a previous KMS key", store.provider(t, client, nil, second, first), "k1"); got != k1 {
			t.Fatal("another real key through the previous KMS key")
		}
	})
	t.Run("a key moves to another KMS key", func(t *testing.T) {
		moved, err := awskms.RewrapKey(ctx, awskms.RewrapConfig{Client: client, KMSKeyID: first, NewKMSKeyID: second, KeyID: "k1", Context: map[string]string{"env": "test"}}, store["k1"])
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(moved, store["k1"]) {
			t.Fatal("the wrapped key did not change")
		}
		after := kmsStore{"k1": moved}
		if got := resolve("under the new KMS key", after.provider(t, client, nil, second), "k1"); got != k1 {
			t.Fatal("the real key changed when it was wrapped again")
		}
		if got := resolve("with the old one as previous", after.provider(t, client, nil, second, first), "k1"); got != k1 {
			t.Fatal("the real key changed when it was wrapped again")
		}
		refused(t, "the old KMS key alone", after.provider(t, client, nil, first), "k1")
		// The old wrapped key stays readable while both are configured.
		if got := resolve("the old wrapped key", store.provider(t, client, nil, second, first), "k1"); got != k1 {
			t.Fatal("another real key from the old wrapped key")
		}
		for what, cfg := range map[string]awskms.RewrapConfig{
			"another real key ID": {Client: client, KMSKeyID: first, NewKMSKeyID: second, KeyID: "k2", Context: map[string]string{"env": "test"}},
			"other pairs":         {Client: client, KMSKeyID: first, NewKMSKeyID: second, KeyID: "k1"},
			"another source key":  {Client: client, KMSKeyID: second, NewKMSKeyID: second, KeyID: "k1", Context: map[string]string{"env": "test"}},
		} {
			if w, err := awskms.RewrapKey(ctx, cfg, store["k1"]); err == nil || w != nil {
				t.Fatalf("%s: wrapped again: %v", what, err)
			}
		}
	})
	t.Run("a key is wrapped again under the same KMS key", func(t *testing.T) {
		again, err := awskms.RewrapKey(ctx, awskms.RewrapConfig{Client: client, KMSKeyID: first, NewKMSKeyID: first, KeyID: "k2", Context: map[string]string{"env": "test"}}, store["k2"])
		if err != nil {
			t.Fatal(err)
		}
		if got := resolve("wrapped again", kmsStore{"k2": again}.provider(t, client, nil, first), "k2"); got != k2 {
			t.Fatal("the real key changed when it was wrapped again")
		}
	})
	t.Run("a disabled KMS key stops its real keys", func(t *testing.T) {
		if _, err := client.DisableKey(ctx, &kms.DisableKeyInput{KeyId: aws.String(first)}); err != nil {
			t.Fatal(err)
		}
		refused(t, "disabled", p, "k1")
		if _, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{Client: client, KMSKeyID: first, KeyID: "k3"}); err == nil {
			t.Fatal("a disabled KMS key wrapped a new real key")
		}
		if _, err := client.EnableKey(ctx, &kms.EnableKeyInput{KeyId: aws.String(first)}); err != nil {
			t.Fatal(err)
		}
		if got := resolve("enabled again", p, "k1"); got != k1 {
			t.Fatal("another real key after the KMS key was enabled again")
		}
	})
	t.Run("an unknown KMS key", func(t *testing.T) {
		const unknown = "00000000-0000-0000-0000-000000000000"
		refused(t, "resolve", store.provider(t, client, nil, unknown), "k1")
		if _, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{Client: client, KMSKeyID: unknown, KeyID: "k3"}); err == nil {
			t.Fatal("an unknown KMS key wrapped a new real key")
		}
	})
}
