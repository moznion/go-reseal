package reseal

import (
	"context"

	"github.com/moznion/go-reseal/internal/record"
)

// Cipher encrypts and decrypts the values of one purpose, each bound to its
// record. Create it with Engine.For, once per purpose, and keep it.
//
// Each operation that reads or writes a value takes the identifiers of its
// record, one for each name given to Engine.For, in any order. A value
// decrypts only with the identifiers it was encrypted with; see
// Scope.BoundTo for what the value of an identifier may be. A call that
// leaves out a name, repeats one or has an unknown one, or whose identifiers
// are all empty, fails with ErrInvalidScope. A value given under the name of
// another identifier cannot be noticed.
//
// A Cipher keeps referring to the Engine it came from; after a generation
// switch, build new Ciphers from the new Engine.
type Cipher struct {
	engine  *Engine
	purpose Scope
	names   record.Names
}

// Identifier is one of the identifiers that make up a record: the name it has
// in Engine.For, and its value for this record. Build it with ID.
//
// It is an alias of an unnamed type, so that a package can declare an
// interface that Cipher implements without importing this one.
type Identifier = struct{ Name, Value string }

// ID returns the Identifier with the given name and value.
func ID(name, value string) Identifier { return Identifier{Name: name, Value: value} }

// For returns a Cipher for the values of purpose. names are the names of the
// identifiers that make up a record of it, at least one:
//
//	email, err := engine.For(reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, "tenant", "user")
//	stored, err := email.Encrypt(ctx, plaintext, reseal.ID("tenant", tenantID), reseal.ID("user", userID))
//
// The names fix which identifiers every call takes and appear in its errors.
// Their order here, not the one of a call, is the order in which the values
// are bound. Never reorder, add or remove names once values are stored:
// after a reordering every call is still accepted, but Decrypt fails with
// ErrAuthenticationFailed for the values stored before. The names are not
// part of the stored value: a name can be changed, here and in every call at
// the same time.
//
// It fails with ErrInvalidScope when the ID or KeyName of purpose is
// malformed or the KeyName is not in the ledger, and when names is empty,
// holds an empty name or repeats one. It resolves no keys.
func (e *Engine) For(purpose Scope, names ...string) (*Cipher, error) {
	if _, err := e.lookup(purpose); err != nil {
		return nil, err
	}
	n, err := record.New(names)
	if err != nil {
		return nil, errorf(ErrInvalidScope, "%v", err)
	}
	return &Cipher{engine: e, purpose: purpose, names: n}, nil
}

// bind returns the Scope of the record with the given identifiers.
func (c *Cipher) bind(ids []Identifier) (Scope, error) {
	values, err := c.names.Arrange(ids)
	if err != nil {
		return Scope{}, errorf(ErrInvalidScope, "%v", err)
	}
	return c.purpose.BoundTo(values...)
}

// Encrypt seals plaintext for the record with the current generation of the
// key set and a fresh random nonce. The result is never empty.
//
// It checks the encryption deadline before it resolves the key and again
// immediately before sealing, because the KeyProvider may wait.
//
// Errors: ErrInvalidScope, ErrInvalidLength (plaintext above 1 MiB),
// ErrKeyUnavailable (read-only key set, or the KeyProvider failed, returned a
// key of 32 zero bytes or another key than the KeyID came with at an
// earlier encryption), ErrEncryptionExpired, context.Canceled and
// context.DeadlineExceeded.
func (c *Cipher) Encrypt(ctx context.Context, plaintext []byte, record ...Identifier) ([]byte, error) {
	scope, err := c.bind(record)
	if err != nil {
		return nil, err
	}
	return c.engine.encrypt(ctx, scope, plaintext)
}

// Decrypt authenticates ciphertext for the record and returns the plaintext.
//
// The generation in the unauthenticated header only selects the ledger row.
// Decrypt uses the key of that row alone and never falls back to another key
// or to treating the input as plaintext. It works after the encryption
// deadline as long as the row allows decryption.
//
// Errors: ErrInvalidScope, ErrInvalidLength, ErrInvalidFormat,
// ErrKeyUnavailable (unknown generation, decryption not allowed, or the
// KeyProvider failed or returned a key of 32 zero bytes),
// ErrAuthenticationFailed, context.Canceled and
// context.DeadlineExceeded.
func (c *Cipher) Decrypt(ctx context.Context, ciphertext []byte, record ...Identifier) ([]byte, error) {
	scope, err := c.bind(record)
	if err != nil {
		return nil, err
	}
	return c.engine.decrypt(ctx, scope, ciphertext)
}

// NeedsRotation reports whether ciphertext names a readable generation other
// than the current one of the key set.
//
// It is a candidate check on the unauthenticated header: it does not resolve
// keys or authenticate, and it ignores the encryption deadline. It takes no
// record, because it could not tell whether the value belongs to it. A false
// result does not prove the value is genuine.
//
// Errors: ErrInvalidLength, ErrInvalidFormat, ErrKeyUnavailable (unknown
// generation, decryption not allowed or read-only key set), context.Canceled
// and context.DeadlineExceeded.
func (c *Cipher) NeedsRotation(ctx context.Context, ciphertext []byte) (bool, error) {
	return c.engine.needsRotation(ctx, c.purpose, ciphertext)
}

// Reencrypt authenticates ciphertext for the record and seals its plaintext
// again, for the same record, with the current generation and a fresh nonce.
//
// The input is always authenticated first, also when it already names the
// current generation. Select candidates with NeedsRotation first. A caller
// that planned a migration to a fixed generation compares bytes [1:5] of
// the result with it before storing.
//
// Errors: those of Decrypt and Encrypt.
func (c *Cipher) Reencrypt(ctx context.Context, ciphertext []byte, record ...Identifier) ([]byte, error) {
	scope, err := c.bind(record)
	if err != nil {
		return nil, err
	}
	return c.engine.reencrypt(ctx, scope, ciphertext)
}

// UnboundCipher encrypts and decrypts values that are bound to no record.
// Create it with Engine.ForUnbound.
//
// Whoever can write the storage can copy one of its values to any other
// place that is read with the same Scope, and it decrypts there. Use it only
// for values that belong to no record; Cipher is for all others.
type UnboundCipher struct {
	engine *Engine
	scope  Scope
}

// ForUnbound returns an UnboundCipher that uses scope as it is, for values
// that belong to no record.
//
// It fails with ErrInvalidScope when the ID or KeyName is malformed or the
// KeyName is not in the ledger. It resolves no keys.
func (e *Engine) ForUnbound(scope Scope) (*UnboundCipher, error) {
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
