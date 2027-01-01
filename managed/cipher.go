package managed

import (
	"context"
	"fmt"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/record"
)

// Cipher encrypts and decrypts the values of one purpose, each bound to its
// record, as reseal.Cipher does. Create it with Engine.For, once per
// purpose, and keep it. It follows the state changes of its Engine.
type Cipher struct {
	engine  *Engine
	purpose reseal.Scope
	names   record.Names
}

// For returns a Cipher for the values of purpose. names are the names of the
// identifiers that make up a record of it, as for reseal.Engine.For. It
// fails with reseal.ErrInvalidScope as that does, also when the Engine does
// not serve the key set, and with ErrClosed after Close.
func (e *Engine) For(purpose reseal.Scope, names ...string) (*Cipher, error) {
	if _, err := e.lookup(purpose); err != nil {
		return nil, err
	}
	n, err := record.New(names)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", reseal.ErrInvalidScope, err)
	}
	return &Cipher{engine: e, purpose: purpose, names: n}, nil
}

// bind returns the Scope of the record with the given identifiers. After
// Close it fails with ErrClosed, whatever the identifiers are; lookup checks
// again, because Close can come in between.
func (c *Cipher) bind(ids []reseal.Identifier) (reseal.Scope, error) {
	if c.engine.closed.Load() {
		return reseal.Scope{}, ErrClosed
	}
	values, err := c.names.Arrange(ids)
	if err != nil {
		return reseal.Scope{}, fmt.Errorf("%w: %v", reseal.ErrInvalidScope, err)
	}
	return c.purpose.BoundTo(values...)
}

// Encrypt seals plaintext for the record with the current generation of the
// key set, as reseal.Cipher.Encrypt does.
//
// When a Refresh replaces the state while Encrypt waits for the key, Encrypt
// starts over with the new state, also when the previous key could not be
// resolved. When that happens three times in one call, it fails with
// reseal.ErrKeyUnavailable.
//
// Errors: those of reseal.Cipher.Encrypt, ErrLeaseExpired and ErrClosed.
func (c *Cipher) Encrypt(ctx context.Context, plaintext []byte, record ...reseal.Identifier) ([]byte, error) {
	scope, err := c.bind(record)
	if err != nil {
		return nil, err
	}
	return c.engine.encrypt(ctx, scope, plaintext)
}

// Decrypt authenticates ciphertext for the record and returns the plaintext,
// as reseal.Cipher.Decrypt does. It works after the encryption deadline of
// the key, but not after the lease has run out.
//
// Errors: those of reseal.Cipher.Decrypt, ErrLeaseExpired and ErrClosed.
func (c *Cipher) Decrypt(ctx context.Context, ciphertext []byte, record ...reseal.Identifier) ([]byte, error) {
	scope, err := c.bind(record)
	if err != nil {
		return nil, err
	}
	return c.engine.decrypt(ctx, scope, ciphertext)
}

// NeedsRotation reports whether ciphertext names a readable generation other
// than the current one, as reseal.Cipher.NeedsRotation does: a candidate
// check on the unauthenticated header, which takes no record.
//
// Errors: those of reseal.Cipher.NeedsRotation, ErrLeaseExpired and
// ErrClosed.
func (c *Cipher) NeedsRotation(ctx context.Context, ciphertext []byte) (bool, error) {
	return c.engine.needsRotation(ctx, c.purpose, ciphertext)
}

// Reencrypt authenticates ciphertext for the record and seals its plaintext
// again with the current generation, as reseal.Cipher.Reencrypt does.
//
// Errors: those of Decrypt and Encrypt.
func (c *Cipher) Reencrypt(ctx context.Context, ciphertext []byte, record ...reseal.Identifier) ([]byte, error) {
	scope, err := c.bind(record)
	if err != nil {
		return nil, err
	}
	return c.engine.reencrypt(ctx, scope, ciphertext)
}

// UnboundCipher encrypts and decrypts values that are bound to no record, as
// reseal.UnboundCipher does. Create it with Engine.ForUnbound. It follows
// the state changes of its Engine.
type UnboundCipher struct {
	engine *Engine
	scope  reseal.Scope
}

// ForUnbound returns an UnboundCipher that uses scope as it is, for values
// that belong to no record; see reseal.Engine.ForUnbound. It fails with
// reseal.ErrInvalidScope when the ID or KeyName is malformed or the Engine
// does not serve the key set, and with ErrClosed after Close.
func (e *Engine) ForUnbound(scope reseal.Scope) (*UnboundCipher, error) {
	if _, err := e.lookup(scope); err != nil {
		return nil, err
	}
	return &UnboundCipher{engine: e, scope: scope}, nil
}

// Encrypt is Cipher.Encrypt without a record.
func (c *UnboundCipher) Encrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	return c.engine.encrypt(ctx, c.scope, plaintext)
}

// Decrypt is Cipher.Decrypt without a record.
func (c *UnboundCipher) Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	return c.engine.decrypt(ctx, c.scope, ciphertext)
}

// NeedsRotation is Cipher.NeedsRotation.
func (c *UnboundCipher) NeedsRotation(ctx context.Context, ciphertext []byte) (bool, error) {
	return c.engine.needsRotation(ctx, c.scope, ciphertext)
}

// Reencrypt is Cipher.Reencrypt without a record.
func (c *UnboundCipher) Reencrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	return c.engine.reencrypt(ctx, c.scope, ciphertext)
}
