package integration_test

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

// encryptOn, decryptOn, needsRotationOn and reencryptOn run one operation of
// e under exactly the given Scope.
func encryptOn[C operations](ctx context.Context, e unbinder[C], scope reseal.Scope, plaintext []byte) ([]byte, error) {
	c, err := e.ForUnbound(scope)
	if err != nil {
		return nil, err
	}
	return c.Encrypt(ctx, plaintext)
}

func decryptOn[C operations](ctx context.Context, e unbinder[C], scope reseal.Scope, ciphertext []byte) ([]byte, error) {
	c, err := e.ForUnbound(scope)
	if err != nil {
		return nil, err
	}
	return c.Decrypt(ctx, ciphertext)
}

func needsRotationOn[C operations](ctx context.Context, e unbinder[C], scope reseal.Scope, ciphertext []byte) (bool, error) {
	c, err := e.ForUnbound(scope)
	if err != nil {
		return false, err
	}
	return c.NeedsRotation(ctx, ciphertext)
}

func reencryptOn[C operations](ctx context.Context, e unbinder[C], scope reseal.Scope, ciphertext []byte) ([]byte, error) {
	c, err := e.ForUnbound(scope)
	if err != nil {
		return nil, err
	}
	return c.Reencrypt(ctx, ciphertext)
}
