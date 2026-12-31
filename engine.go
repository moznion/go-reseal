package reseal

import (
	"context"

	"github.com/moznion/go-reseal/internal/sealed"
)

// encrypt is Cipher.Encrypt and UnboundCipher.Encrypt once the Scope is known.
func (e *Engine) encrypt(ctx context.Context, scope Scope, plaintext []byte) ([]byte, error) {
	set, err := e.lookup(scope)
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

// decrypt is Cipher.Decrypt and UnboundCipher.Decrypt once the Scope is known.
func (e *Engine) decrypt(ctx context.Context, scope Scope, ciphertext []byte) ([]byte, error) {
	set, err := e.lookup(scope)
	if err != nil {
		return nil, err
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	return e.open(ctx, scope, set, ciphertext)
}

// needsRotation is Cipher.NeedsRotation and UnboundCipher.NeedsRotation once the Scope is known.
func (e *Engine) needsRotation(ctx context.Context, scope Scope, ciphertext []byte) (bool, error) {
	set, err := e.lookup(scope)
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

// reencrypt is Cipher.Reencrypt and UnboundCipher.Reencrypt once the Scope is known.
func (e *Engine) reencrypt(ctx context.Context, scope Scope, ciphertext []byte) ([]byte, error) {
	set, err := e.lookup(scope)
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

// lookup returns the key set of scope.
func (e *Engine) lookup(scope Scope) (*keySet, error) {
	if !validName(scope.ID) {
		return nil, errorf(ErrInvalidScope, "ID must be 1 to %d bytes of valid UTF-8", maxNameSize)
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
		// A real key ID seals with one key only: a generation that
		// holds values of two keys loses those of the wrong one.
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
