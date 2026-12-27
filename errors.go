package colseal

import (
	"context"
	"errors"
	"fmt"
)

// Error classes. Every error returned by this package matches exactly one of
// these sentinels, [context.Canceled] or [context.DeadlineExceeded] with
// [errors.Is]. Errors returned by a [KeyProvider] or by StaticConfig.Consume
// are never wrapped or quoted, because they may carry secrets.
var (
	// ErrInvalidConfig reports a StaticConfig rejected by NewStatic.
	ErrInvalidConfig = errors.New("colseal: invalid configuration")
	// ErrInvalidScope reports a Scope whose ID or KeyName is malformed, or
	// whose KeyName is not in the ledger.
	ErrInvalidScope = errors.New("colseal: invalid scope")
	// ErrInvalidFormat reports a ciphertext with an unknown format version,
	// an unknown scheme ID or the reserved generation 0.
	ErrInvalidFormat = errors.New("colseal: invalid ciphertext format")
	// ErrInvalidLength reports a plaintext above the size limit or a
	// ciphertext whose length is impossible for its scheme.
	ErrInvalidLength = errors.New("colseal: invalid length")
	// ErrKeyUnavailable reports that no usable key exists for the operation:
	// the key set has no encryption key, the generation is unknown or not
	// allowed to decrypt, or the KeyProvider failed.
	ErrKeyUnavailable = errors.New("colseal: key unavailable")
	// ErrEncryptionExpired reports that the encryption deadline of the
	// current key has been reached. Decryption is not affected.
	ErrEncryptionExpired = errors.New("colseal: encryption deadline reached")
	// ErrAuthenticationFailed reports a ciphertext that does not authenticate
	// under the given Scope and the key of the generation it names.
	ErrAuthenticationFailed = errors.New("colseal: authentication failed")
	// ErrUsageDenied reports that StaticConfig.Consume refused a usage slot.
	ErrUsageDenied = errors.New("colseal: usage denied")
)

func errorf(class error, format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{class}, args...)...)
}

// contextError maps the state of ctx to one of the two standard sentinels,
// so that nothing else carried by a custom context reaches the caller.
func contextError(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("colseal: %w", context.DeadlineExceeded)
	}
	return fmt.Errorf("colseal: %w", context.Canceled)
}
