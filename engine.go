package reseal

import (
	"context"

	"github.com/moznion/go-reseal/internal/sealed"
)

// For binds scope to the Engine and returns a Cipher that offers the same
// four operations without a Scope argument.
//
// It fails with ErrInvalidScope when the ID or KeyName is malformed or the
// KeyName is not in the ledger. It resolves no keys. The Cipher keeps scope
// by value and keeps using this Engine.
func (e *Engine) For(scope Scope) (*Cipher, error) {
	if _, err := e.lookup(scope, false); err != nil {
		return nil, err
	}
	return &Cipher{engine: e, scope: scope}, nil
}

// Encrypt seals plaintext under scope with the current generation of its key
// set and a fresh random nonce. The result is never empty.
//
// It checks the encryption deadline before it resolves the key and again
// immediately before sealing, because the KeyProvider may wait.
//
// Errors: ErrInvalidScope, ErrInvalidLength (plaintext above 1 MiB),
// ErrKeyUnavailable (read-only key set or KeyProvider failure),
// ErrEncryptionExpired, context.Canceled and context.DeadlineExceeded.
func (e *Engine) Encrypt(ctx context.Context, scope Scope, plaintext []byte) ([]byte, error) {
	set, err := e.lookup(scope, true)
	if err != nil {
		return nil, err
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if len(plaintext) > maxPlaintextSize {
		return nil, errorf(ErrInvalidLength, "plaintext is longer than %d bytes", maxPlaintextSize)
	}
	return e.seal(ctx, scope, set, plaintext)
}

// Decrypt authenticates ciphertext under scope and returns the plaintext.
//
// The generation in the unauthenticated header only selects the ledger row.
// Decrypt uses the key of that row alone and never falls back to another key
// or to treating the input as plaintext. It works after the encryption
// deadline as long as the row allows decryption.
//
// Errors: ErrInvalidScope, ErrInvalidLength, ErrInvalidFormat,
// ErrKeyUnavailable (unknown generation, decryption not allowed or
// KeyProvider failure), ErrAuthenticationFailed, context.Canceled and
// context.DeadlineExceeded.
func (e *Engine) Decrypt(ctx context.Context, scope Scope, ciphertext []byte) ([]byte, error) {
	set, err := e.lookup(scope, false)
	if err != nil {
		return nil, err
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	return e.open(ctx, scope, set, ciphertext)
}

// NeedsRotation reports whether ciphertext names a readable generation other
// than the current one of scope's key set.
//
// It is a candidate check on the unauthenticated header: it does not resolve
// keys or authenticate, and it ignores the encryption deadline. A false
// result does not prove the value is genuine.
//
// Errors: ErrInvalidScope, ErrInvalidLength, ErrInvalidFormat,
// ErrKeyUnavailable (unknown generation, decryption not allowed or read-only
// key set), context.Canceled and context.DeadlineExceeded.
func (e *Engine) NeedsRotation(ctx context.Context, scope Scope, ciphertext []byte) (bool, error) {
	set, err := e.lookup(scope, false)
	if err != nil {
		return false, err
	}
	if err := contextError(ctx); err != nil {
		return false, err
	}
	generation, err := parseHeader(ciphertext)
	if err != nil {
		return false, err
	}
	if _, err := set.readable(generation); err != nil {
		return false, err
	}
	current, err := set.writable()
	if err != nil {
		return false, err
	}
	return generation != current.Version, nil
}

// Reencrypt authenticates ciphertext under scope and seals its plaintext
// again with the current generation and a fresh nonce.
//
// The input is always authenticated first, also when it already names the
// current generation. Select candidates with NeedsRotation first. A caller
// that planned a migration to a fixed generation compares bytes [1:5] of
// the result with it before storing.
//
// Errors: those of Decrypt and Encrypt.
func (e *Engine) Reencrypt(ctx context.Context, scope Scope, ciphertext []byte) ([]byte, error) {
	set, err := e.lookup(scope, true)
	if err != nil {
		return nil, err
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	plaintext, err := e.open(ctx, scope, set, ciphertext)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)
	return e.seal(ctx, scope, set, plaintext)
}

// lookup returns the key set of scope; sealing says whether the operation
// encrypts.
func (e *Engine) lookup(scope Scope, sealing bool) (*keySet, error) {
	if !validName(scope.ID) {
		return nil, errorf(ErrInvalidScope, "ID must be 1 to %d bytes of valid UTF-8", maxNameSize)
	}
	if !e.unbound.Allows(scope, sealing) {
		return nil, errorf(ErrInvalidScope, "the scope is not bound to a record: build it with BoundTo")
	}
	if !validName(scope.KeyName) {
		return nil, errorf(ErrInvalidScope, "key name must be 1 to %d bytes of valid UTF-8", maxNameSize)
	}
	set, ok := e.sets[scope.KeyName]
	if !ok {
		return nil, errorf(ErrInvalidScope, "key name is not in the ledger")
	}
	return set, nil
}

// aead resolves the key and builds the AEAD, for sealing new values or for
// opening only. It re-checks ctx because Resolve may wait.
func (e *Engine) aead(ctx context.Context, meta KeyMetadata, sealing bool) (*sealed.AEAD, error) {
	key, err := e.keys.Resolve(ctx, meta.KeyID)
	defer clear(key[:])
	if cerr := contextError(ctx); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, errorf(ErrKeyUnavailable, "key provider failed")
	}
	build := sealed.NewAEAD
	if sealing {
		build = sealed.NewSealingAEAD
	}
	aead, err := build(&key)
	if err != nil {
		return nil, classified(err)
	}
	if sealing {
		// A real key ID seals with one key only, and a key under one
		// real key ID only.
		if err := e.identity.Check(meta.KeyID, &key); err != nil {
			return nil, classified(err)
		}
	}
	return aead, nil
}

func (e *Engine) writeAllowed(ctx context.Context, meta KeyMetadata) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if !e.now().Before(meta.ExpiresAt) {
		return errorf(ErrEncryptionExpired, "generation %d", meta.Version)
	}
	return nil
}

func (e *Engine) seal(ctx context.Context, scope Scope, set *keySet, plaintext []byte) ([]byte, error) {
	meta, err := set.writable()
	if err != nil {
		return nil, err
	}
	if err := e.writeAllowed(ctx, meta); err != nil {
		return nil, err
	}
	aead, err := e.aead(ctx, meta, true)
	if err != nil {
		return nil, err
	}
	// Resolve may have waited: check again immediately before the seal.
	if err := e.writeAllowed(ctx, meta); err != nil {
		return nil, err
	}
	out, err := sealed.Seal(aead, scope.ID, scope.KeyName, meta.Version, plaintext)
	return out, classified(err)
}

func (e *Engine) open(ctx context.Context, scope Scope, set *keySet, ciphertext []byte) ([]byte, error) {
	generation, err := parseHeader(ciphertext)
	if err != nil {
		return nil, err
	}
	meta, err := set.readable(generation)
	if err != nil {
		return nil, err
	}
	aead, err := e.aead(ctx, meta, false)
	if err != nil {
		return nil, err
	}
	plaintext, err := sealed.Open(aead, scope.ID, scope.KeyName, ciphertext)
	return plaintext, classified(err)
}
