package awskms

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// Generator is the part of the KMS client GenerateKey uses. *kms.Client
// implements it.
type Generator interface {
	GenerateDataKeyWithoutPlaintext(ctx context.Context, in *kms.GenerateDataKeyWithoutPlaintextInput, opts ...func(*kms.Options)) (*kms.GenerateDataKeyWithoutPlaintextOutput, error)
}

// GenerateConfig describes the real key GenerateKey creates.
type GenerateConfig struct {
	// Client calls KMS. Required.
	Client Generator
	// KMSKeyID names the KMS key that wraps the real key. Required.
	KMSKeyID string
	// KeyID is the real key ID the new key is bound to: the KeyID of its
	// entry in the key ledger. Required.
	KeyID string
	// Context holds the additional pairs of the encryption context. A
	// Provider must be configured with the same pairs.
	Context map[string]string
}

// GenerateKey has KMS create a real key of 256 bits and returns its wrapped
// key, for the administrator to store where Config.Wrapped finds it. The
// real key itself does not leave KMS: only a Provider obtains it.
//
// Every call creates another key. Store the wrapped key before the real
// key ID enters a key ledger, and keep it for as long as a value encrypted
// with it must be readable: without it the key is lost.
//
// Unlike Provider.Resolve it wraps the error of KMS, which can contain
// identifiers and request details.
func GenerateKey(ctx context.Context, cfg GenerateConfig) ([]byte, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidArgument)
	}
	if cfg.KMSKeyID == "" {
		return nil, fmt.Errorf("%w: KMS key ID is empty", ErrInvalidArgument)
	}
	if cfg.KeyID == "" || !utf8.ValidString(cfg.KeyID) {
		return nil, fmt.Errorf("%w: invalid real key ID", ErrInvalidArgument)
	}
	if err := checkContext(cfg.Context); err != nil {
		return nil, err
	}
	out, err := cfg.Client.GenerateDataKeyWithoutPlaintext(ctx, &kms.GenerateDataKeyWithoutPlaintextInput{
		KeyId:             aws.String(cfg.KMSKeyID),
		KeySpec:           types.DataKeySpecAes256,
		EncryptionContext: encryptionContext(cfg.KeyID, cfg.Context),
	})
	if err != nil {
		return nil, fmt.Errorf("reseal/awskms: generate a key: %w", err)
	}
	if out == nil || len(out.CiphertextBlob) == 0 {
		return nil, errors.New("reseal/awskms: generate a key: KMS returned no wrapped key")
	}
	wrapped := make([]byte, len(out.CiphertextBlob))
	copy(wrapped, out.CiphertextBlob)
	return wrapped, nil
}

// Rewrapper is the part of the KMS client RewrapKey uses. *kms.Client
// implements it.
type Rewrapper interface {
	ReEncrypt(ctx context.Context, in *kms.ReEncryptInput, opts ...func(*kms.Options)) (*kms.ReEncryptOutput, error)
}

// RewrapConfig describes how RewrapKey wraps a real key again.
type RewrapConfig struct {
	// Client calls KMS. Required.
	Client Rewrapper
	// KMSKeyID names the KMS key that wrapped the key so far. Required.
	KMSKeyID string
	// NewKMSKeyID names the KMS key that wraps the key from now on. It
	// may be KMSKeyID: the key is then wrapped with the current key
	// material of a KMS key that was rotated. Required.
	NewKMSKeyID string
	// KeyID is the real key ID the wrapped key is bound to. Required.
	KeyID string
	// Context holds the additional pairs of the encryption context, the
	// same before and after.
	Context map[string]string
}

// RewrapKey has KMS wrap the real key of a wrapped key under another KMS
// key, or again under the same one, and returns the new wrapped key for the
// administrator to store in place of the old one. The real key stays the
// same and does not leave KMS, so values, generations and usage records
// are not affected.
//
// A Provider reads the new wrapped key when NewKMSKeyID is its KMSKeyID or
// one of its PreviousKMSKeyIDs. Keep the old wrapped key until every
// process reads the new one.
//
// Like GenerateKey it wraps the error of KMS.
func RewrapKey(ctx context.Context, cfg RewrapConfig, wrapped []byte) ([]byte, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidArgument)
	}
	if cfg.KMSKeyID == "" || cfg.NewKMSKeyID == "" {
		return nil, fmt.Errorf("%w: KMS key ID is empty", ErrInvalidArgument)
	}
	if cfg.KeyID == "" || !utf8.ValidString(cfg.KeyID) {
		return nil, fmt.Errorf("%w: invalid real key ID", ErrInvalidArgument)
	}
	if err := checkContext(cfg.Context); err != nil {
		return nil, err
	}
	if len(wrapped) == 0 {
		return nil, fmt.Errorf("%w: the wrapped key is empty", ErrInvalidArgument)
	}
	pairs := encryptionContext(cfg.KeyID, cfg.Context)
	out, err := cfg.Client.ReEncrypt(ctx, &kms.ReEncryptInput{
		CiphertextBlob:                 wrapped,
		SourceKeyId:                    aws.String(cfg.KMSKeyID),
		SourceEncryptionContext:        pairs,
		SourceEncryptionAlgorithm:      types.EncryptionAlgorithmSpecSymmetricDefault,
		DestinationKeyId:               aws.String(cfg.NewKMSKeyID),
		DestinationEncryptionContext:   pairs,
		DestinationEncryptionAlgorithm: types.EncryptionAlgorithmSpecSymmetricDefault,
	})
	if err != nil {
		return nil, fmt.Errorf("reseal/awskms: wrap a key again: %w", err)
	}
	if out == nil || len(out.CiphertextBlob) == 0 {
		return nil, errors.New("reseal/awskms: wrap a key again: KMS returned no wrapped key")
	}
	rewrapped := make([]byte, len(out.CiphertextBlob))
	copy(rewrapped, out.CiphertextBlob)
	return rewrapped, nil
}
