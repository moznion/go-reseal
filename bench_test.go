package reseal_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
)

// memoryKeys is a KeyProvider that answers from memory without a lock, so
// that the parallel benchmarks measure the Engine and not the provider.
type memoryKeys map[string][32]byte

func (k memoryKeys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	key, ok := k[keyID]
	if !ok {
		return [32]byte{}, errors.New("test: key not found")
	}
	return key, nil
}

// benchCipher returns a Cipher of an Engine with the real clock: the clock
// of the other tests takes a lock on every read.
func benchCipher(b *testing.B) *reseal.Cipher {
	b.Helper()
	row := rw(emailScope.KeyName, "k1", 1)
	row.ExpiresAt = time.Now().Add(24 * time.Hour)
	e, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{row},
		Keys:     memoryKeys{"k1": fill(1)},
	})
	noErr(b, err)
	c, err := e.For(emailScope, "tenant", "user")
	noErr(b, err)
	return c
}

// benchSizes are the plaintext lengths that are measured, up to the longest
// one that can be sealed.
var benchSizes = []int{32, 1 << 10, 64 << 10, 1 << 20}

func BenchmarkEncrypt(b *testing.B) {
	ctx := context.Background()
	c := benchCipher(b)
	for _, size := range benchSizes {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			plaintext := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.Encrypt(ctx, plaintext, reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-123456")); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkDecrypt(b *testing.B) {
	ctx := context.Background()
	c := benchCipher(b)
	for _, size := range benchSizes {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			stored, err := c.Encrypt(ctx, make([]byte, size), reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-123456"))
			noErr(b, err)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.Decrypt(ctx, stored, reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-123456")); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The parallel benchmarks use a short value: the longer the value, the more
// AES-GCM hides the cost of the steps that every call repeats.

func BenchmarkEncryptParallel(b *testing.B) {
	ctx := context.Background()
	c := benchCipher(b)
	plaintext := make([]byte, 32)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := c.Encrypt(ctx, plaintext, reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-123456")); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func BenchmarkDecryptParallel(b *testing.B) {
	ctx := context.Background()
	c := benchCipher(b)
	stored, err := c.Encrypt(ctx, make([]byte, 32), reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-123456"))
	noErr(b, err)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := c.Decrypt(ctx, stored, reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-123456")); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
