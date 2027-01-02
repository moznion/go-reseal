// Package unboundtest runs single operations under a given Scope, for the
// tests of every package with an Engine.
package unboundtest

import (
	"context"

	"github.com/moznion/go-reseal"
)

// operations are the calls of an UnboundCipher.
type operations interface {
	Encrypt(ctx context.Context, plaintext []byte) ([]byte, error)
	Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error)
	NeedsRotation(ctx context.Context, ciphertext []byte) (bool, error)
	Reencrypt(ctx context.Context, ciphertext []byte) ([]byte, error)
}

// unbinder is an Engine whose UnboundCipher is C.
type unbinder[C operations] interface {
	ForUnbound(scope reseal.Scope) (C, error)
}

// Encrypt encrypts with e under exactly the given Scope.
func Encrypt[C operations](ctx context.Context, e unbinder[C], scope reseal.Scope, plaintext []byte) ([]byte, error) {
	c, err := e.ForUnbound(scope)
	if err != nil {
		return nil, err
	}
	return c.Encrypt(ctx, plaintext)
}

// Decrypt decrypts with e under exactly the given Scope.
func Decrypt[C operations](ctx context.Context, e unbinder[C], scope reseal.Scope, ciphertext []byte) ([]byte, error) {
	c, err := e.ForUnbound(scope)
	if err != nil {
		return nil, err
	}
	return c.Decrypt(ctx, ciphertext)
}

// NeedsRotation checks the generation of a value with e under exactly the given Scope.
func NeedsRotation[C operations](ctx context.Context, e unbinder[C], scope reseal.Scope, ciphertext []byte) (bool, error) {
	c, err := e.ForUnbound(scope)
	if err != nil {
		return false, err
	}
	return c.NeedsRotation(ctx, ciphertext)
}

// Reencrypt re-encrypts with e under exactly the given Scope.
func Reencrypt[C operations](ctx context.Context, e unbinder[C], scope reseal.Scope, ciphertext []byte) ([]byte, error) {
	c, err := e.ForUnbound(scope)
	if err != nil {
		return nil, err
	}
	return c.Reencrypt(ctx, ciphertext)
}
