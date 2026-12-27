package reseal

import (
	"context"
	"time"
)

// Scope identifies what a value is used for and which key set protects it.
//
// ID names the purpose (for example "account.email.v1") independently of
// table or column names, so renaming the storage location keeps old values
// readable. KeyName selects the logical key set. Both are 1 to 65535 bytes of
// valid UTF-8 and are compared byte for byte without normalization.
//
// Both fields are authenticated: a value encrypted under one Scope fails to
// decrypt under any other. The trusted application registers the pairs it
// uses; never take them from input data. To change ID or KeyName, decrypt
// with the old Scope and encrypt with the new one.
type Scope struct {
	ID      string
	KeyName string
}

// KeyMetadata is one row of the key ledger: generation Version of the key
// set KeyName is the real key KeyID.
//
// The mapping (KeyName, Version) to KeyID is append-only. Never replace the
// key behind a row or reuse a retired Version. The same key material must
// always use the same KeyID, also under another KeyName, because KeyID is the
// unit of the usage limit.
type KeyMetadata struct {
	// KeyName is the logical key set, 1 to 65535 bytes of valid UTF-8.
	KeyName string
	// KeyID is the immutable, non-empty ID of the real key. It is passed to
	// KeyProvider.Resolve and to StaticConfig.Consume.
	KeyID string
	// Version is the generation stored in the ciphertext header. 0 is
	// reserved.
	Version uint32
	// CanEncrypt marks the current generation of the key set. At most one
	// row per key set may set it, and that row must also set CanDecrypt.
	CanEncrypt bool
	// CanDecrypt allows decrypting values of this generation.
	CanDecrypt bool
	// ExpiresAt is the encryption deadline. It is required when CanEncrypt
	// is set. From this instant on, Encrypt and Reencrypt fail with
	// ErrEncryptionExpired; decryption is not affected.
	ExpiresAt time.Time
	// MaxEncryptions declares the total number of encryptions allowed for
	// the real key KeyID over its whole life, summed over every process,
	// alias and restart. It is required when CanEncrypt is set and must be
	// 1 to 2^32, the limit of AES-GCM with random nonces. Rows that share a
	// KeyID must declare the same value or leave it 0.
	//
	// NewStatic validates the declaration only. The Engine does not count:
	// the supplier of StaticConfig.Consume keeps the slots it grants for the
	// key within this number.
	MaxEncryptions uint64
}

// KeyProvider supplies key material by real key ID.
//
// Resolve must always return the same 32-byte key for the same ID, return an
// error for an unknown ID, and be safe for concurrent use. The Engine calls
// it for every operation that needs a key and does not cache the result.
// Errors it returns are reported as ErrKeyUnavailable without their content.
type KeyProvider interface {
	Resolve(ctx context.Context, keyID string) ([32]byte, error)
}

// StaticConfig is a key ledger injected at start-up.
type StaticConfig struct {
	// Metadata is the ledger. NewStatic copies it.
	Metadata []KeyMetadata
	// Keys resolves the key material of every KeyID in Metadata.
	Keys KeyProvider
	// Consume commits one usage slot of the real key keyID and returns nil,
	// or returns an error without granting a slot. It is required when any
	// row sets CanEncrypt and must be safe for concurrent use.
	//
	// The Engine calls it exactly once immediately before each seal and never
	// gives a slot back, even when the operation fails afterwards. The
	// supplier guarantees that the slots granted for one real key, summed
	// over all processes, aliases and restarts, never exceed the
	// MaxEncryptions declared for it.
	Consume func(ctx context.Context, keyID string) error
}

type keySet struct {
	versions map[uint32]KeyMetadata
	keyIDs   map[string]struct{}
	current  uint32 // 0 when the set is read-only
}

func (s *keySet) readable(generation uint32) (KeyMetadata, error) {
	meta, ok := s.versions[generation]
	if !ok {
		return KeyMetadata{}, errorf(ErrKeyUnavailable, "unknown generation %d", generation)
	}
	if !meta.CanDecrypt {
		return KeyMetadata{}, errorf(ErrKeyUnavailable, "generation %d is not allowed to decrypt", generation)
	}
	return meta, nil
}

func (s *keySet) writable() (KeyMetadata, error) {
	if s.current == 0 {
		return KeyMetadata{}, errorf(ErrKeyUnavailable, "key set has no encryption key")
	}
	return s.versions[s.current], nil
}

// Engine converts values with a fixed key ledger. Build one with NewStatic.
//
// An Engine never changes after construction. To switch the encryption
// generation, build a new Engine and new Ciphers from the new ledger.
type Engine struct {
	sets    map[string]*keySet
	keys    KeyProvider
	consume func(ctx context.Context, keyID string) error
	now     func() time.Time
}

// NewStatic validates and copies the ledger of cfg and returns an Engine.
//
// It fails with ErrInvalidConfig when the ledger is empty, Keys is nil, a
// KeyName is malformed, a KeyID is empty, a Version is 0, a (KeyName,
// Version) pair or a KeyID repeats within a key set, or a key set has more
// than one CanEncrypt row. A CanEncrypt row additionally requires
// CanDecrypt, a non-zero ExpiresAt, a MaxEncryptions of at least 1 and a
// non-nil Consume. MaxEncryptions above 2^32, or different non-zero values
// for the same KeyID, are rejected on any row.
//
// A key set without a CanEncrypt row is read-only: Encrypt and Reencrypt fail
// with ErrKeyUnavailable. An ExpiresAt in the past is accepted so that a
// process can restart and keep decrypting after the deadline.
//
// NewStatic neither resolves keys nor consumes usage slots. It cannot verify
// the ledger against earlier deployments; the operator checks that no Version
// was reused and no key was replaced.
func NewStatic(cfg StaticConfig) (*Engine, error) {
	return newStatic(cfg, time.Now)
}

func newStatic(cfg StaticConfig, now func() time.Time) (*Engine, error) {
	if len(cfg.Metadata) == 0 {
		return nil, errorf(ErrInvalidConfig, "metadata is empty")
	}
	if cfg.Keys == nil {
		return nil, errorf(ErrInvalidConfig, "keys is nil")
	}
	sets := make(map[string]*keySet)
	declared := make(map[string]uint64) // KeyID to its non-zero MaxEncryptions
	for i, meta := range cfg.Metadata {
		if !validName(meta.KeyName) {
			return nil, errorf(ErrInvalidConfig, "metadata[%d]: key name must be 1 to %d bytes of valid UTF-8", i, maxNameSize)
		}
		if meta.KeyID == "" {
			return nil, errorf(ErrInvalidConfig, "metadata[%d]: key ID is empty", i)
		}
		if meta.Version == 0 {
			return nil, errorf(ErrInvalidConfig, "metadata[%d]: version 0 is reserved", i)
		}
		set := sets[meta.KeyName]
		if set == nil {
			set = &keySet{versions: make(map[uint32]KeyMetadata), keyIDs: make(map[string]struct{})}
			sets[meta.KeyName] = set
		}
		if _, dup := set.versions[meta.Version]; dup {
			return nil, errorf(ErrInvalidConfig, "metadata[%d]: duplicate version %d in its key set", i, meta.Version)
		}
		if _, dup := set.keyIDs[meta.KeyID]; dup {
			return nil, errorf(ErrInvalidConfig, "metadata[%d]: key ID is already used by another version of its key set", i)
		}
		if meta.MaxEncryptions > maxEncryptionsPerKey {
			return nil, errorf(ErrInvalidConfig, "metadata[%d]: max encryptions exceeds 2^32", i)
		}
		if meta.MaxEncryptions != 0 {
			if other, ok := declared[meta.KeyID]; ok && other != meta.MaxEncryptions {
				return nil, errorf(ErrInvalidConfig, "metadata[%d]: max encryptions differs from another row of the same key ID", i)
			}
			declared[meta.KeyID] = meta.MaxEncryptions
		}
		if meta.CanEncrypt {
			switch {
			case !meta.CanDecrypt:
				return nil, errorf(ErrInvalidConfig, "metadata[%d]: an encryption key must also be allowed to decrypt", i)
			case meta.ExpiresAt.IsZero():
				return nil, errorf(ErrInvalidConfig, "metadata[%d]: an encryption key requires an encryption deadline", i)
			case meta.MaxEncryptions == 0:
				return nil, errorf(ErrInvalidConfig, "metadata[%d]: an encryption key requires max encryptions", i)
			case cfg.Consume == nil:
				return nil, errorf(ErrInvalidConfig, "metadata[%d]: an encryption key requires consume", i)
			case set.current != 0:
				return nil, errorf(ErrInvalidConfig, "metadata[%d]: its key set has more than one encryption key", i)
			}
			set.current = meta.Version
		}
		set.versions[meta.Version] = meta
		set.keyIDs[meta.KeyID] = struct{}{}
	}
	return &Engine{sets: sets, keys: cfg.Keys, consume: cfg.Consume, now: now}, nil
}
