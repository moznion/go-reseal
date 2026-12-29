package reseal

import (
	"context"
	"crypto/cipher"

	"github.com/moznion/go-reseal/internal/sealed"
)

// For binds scope to the Engine and returns a Cipher that offers the same
// four operations without a Scope argument.
//
// It fails with ErrInvalidScope when the ID or KeyName is malformed or the
// KeyName is not in the ledger. It neither resolves keys nor consumes usage
// slots. The Cipher keeps scope by value and keeps using this Engine.
func (e *Engine) For(scope Scope) (*Cipher, error) {
	if _, err := e.lookup(scope); err != nil {
		return nil, err
	}
	return &Cipher{engine: e, scope: scope}, nil
}

// Encrypt seals plaintext under scope with the current generation of its key
// set and a fresh random nonce. The result is never empty.
//
// It consumes one usage slot of the real key immediately before sealing. The
// slot is not given back when the deadline or ctx ends while Consume waits.
//
// Errors: ErrInvalidScope, ErrInvalidLength (plaintext above 1 MiB),
// ErrKeyUnavailable (read-only key set or KeyProvider failure),
// ErrEncryptionExpired, ErrUsageDenied, context.Canceled and
// context.DeadlineExceeded.
func (e *Engine) Encrypt(ctx context.Context, scope Scope, plaintext []byte) ([]byte, error) {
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

// Decrypt authenticates ciphertext under scope and returns the plaintext.
//
// The generation in the unauthenticated header only selects the ledger row.
// Decrypt uses the key of that row alone and never falls back to another key
// or to treating the input as plaintext. It works after the encryption
// deadline as long as the row allows decryption, and consumes no usage slot.
//
// Errors: ErrInvalidScope, ErrInvalidLength, ErrInvalidFormat,
// ErrKeyUnavailable (unknown generation, decryption not allowed or
// KeyProvider failure), ErrAuthenticationFailed, context.Canceled and
// context.DeadlineExceeded.
func (e *Engine) Decrypt(ctx context.Context, scope Scope, ciphertext []byte) ([]byte, error) {
	set, err := e.lookup(scope)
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
// keys, authenticate or consume usage slots, and it ignores the encryption
// deadline. A false result does not prove the value is genuine.
//
// Errors: ErrInvalidScope, ErrInvalidLength, ErrInvalidFormat,
// ErrKeyUnavailable (unknown generation, decryption not allowed or read-only
// key set), context.Canceled and context.DeadlineExceeded.
func (e *Engine) NeedsRotation(ctx context.Context, scope Scope, ciphertext []byte) (bool, error) {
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
	meta, err := set.readable(generation)
	if err != nil {
		return false, err
	}
	if scheme := sealed.SchemeOf(ciphertext); scheme != byte(meta.Scheme) {
		return false, errorf(ErrInvalidFormat, "scheme ID 0x%02x is not the scheme of generation %d", scheme, generation)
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
// current generation, and a failed authentication consumes no usage slot.
// Every successful call consumes one slot, so select candidates with
// NeedsRotation first. A caller that planned a migration to a fixed
// generation compares bytes [2:6] of the result with it before storing.
//
// Errors: those of Decrypt and Encrypt.
func (e *Engine) Reencrypt(ctx context.Context, scope Scope, ciphertext []byte) ([]byte, error) {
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

// aead resolves the key and builds the scheme 0x01 AEAD, for sealing new
// values or for opening only. It re-checks ctx because Resolve may wait.
func (e *Engine) aead(ctx context.Context, meta KeyMetadata, sealing bool) (cipher.AEAD, error) {
	scheme := byte(meta.Scheme)
	key, err := e.keys.Resolve(ctx, meta.KeyID)
	defer clear(key[:])
	if cerr := contextError(ctx); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, errorf(ErrKeyUnavailable, "key provider failed")
	}
	build := sealed.NewAEADOf
	if sealing {
		build = sealed.NewSealingAEAD
	}
	aead, err := build(scheme, &key)
	if err != nil {
		return nil, classified(err)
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
	// Resolve may have waited: check again before spending a slot.
	if err := e.writeAllowed(ctx, meta); err != nil {
		return nil, err
	}
	// Only a generation of scheme 0x02 has no limit, and then no slot.
	if meta.MaxEncryptions != 0 {
		if err := e.consume(ctx, UsageRequest{KeyID: meta.KeyID, MaxEncryptions: meta.MaxEncryptions}); err != nil {
			if cerr := contextError(ctx); cerr != nil {
				return nil, cerr
			}
			return nil, errorf(ErrUsageDenied, "generation %d", meta.Version)
		}
	}
	// Consume may have waited: the slot is spent, but sealing is refused.
	if err := e.writeAllowed(ctx, meta); err != nil {
		return nil, err
	}
	return sealed.Seal(aead, scope.ID, scope.KeyName, meta.Version, plaintext), nil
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
	// A real key is used with one scheme. The comparison comes before the
	// key is resolved: a value that names another scheme costs no request.
	if scheme := sealed.SchemeOf(ciphertext); scheme != byte(meta.Scheme) {
		return nil, errorf(ErrInvalidFormat, "scheme ID 0x%02x is not the scheme of generation %d", scheme, generation)
	}
	aead, err := e.aead(ctx, meta, false)
	if err != nil {
		return nil, err
	}
	plaintext, err := sealed.Open(aead, scope.ID, scope.KeyName, ciphertext)
	return plaintext, classified(err)
}
