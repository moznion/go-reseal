package reseal

import (
	"github.com/moznion/go-reseal/internal/sealed"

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
// unit of the usage limit: under two KeyIDs one key would have two counts,
// and would seal more values than either allows.
//
// An Engine checks this for the keys it seals with, for as long as it
// lives: Encrypt and Reencrypt fail with ErrKeyUnavailable when the
// KeyProvider returns a key that sealed under another KeyID before, or
// another key than the KeyID sealed with before. The check does not reach
// other Engines, other processes or earlier runs, so the rule stays the
// operator's to keep. Generate every real key as 32 bytes from a
// cryptographic random source, which makes two equal keys an error of the
// configuration and not a matter of chance.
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
	//
	// The deadline is an absolute wall-clock instant. NewStatic drops a
	// monotonic clock reading, so a value from time.Now().Add behaves like
	// one loaded from configuration. The deadline is checked for the last
	// time immediately before sealing: it had not been reached at that
	// check, while the seal itself and the caller's write come after it. A
	// wall clock that is set back is not detected.
	ExpiresAt time.Time
	// MaxEncryptions declares the total number of encryptions allowed for
	// the real key KeyID over its whole life, summed over every process,
	// alias and restart, at most 2^32. It may be 0: the 192-bit nonces of
	// the format need no limit, and the Engine then calls Consume for no
	// encryption of the generation. Rows that share a KeyID must declare
	// the same value. A row with CanEncrypt that leaves it 0 declares that
	// the key has no limit; a row without CanEncrypt that leaves it 0
	// declares nothing.
	//
	// NewStatic compares the rows of one ledger only: the same rule holds
	// between separate ledgers that use the key, and the operator keeps it.
	// NewStatic validates the declaration and the Engine passes it to
	// StaticConfig.Consume in every UsageRequest. The Engine does not count:
	// the supplier of Consume keeps the slots it grants for the key within
	// this number.
	MaxEncryptions uint64
}

// KeyProvider supplies key material by real key ID.
//
// Resolve must always return the same 32-byte key for the same ID, return an
// error for an unknown ID, and be safe for concurrent use. Nothing is
// encrypted under a key of 32 zero bytes: it is what a provider returns
// when it reports no error for a key it did not find, and Encrypt and
// Reencrypt fail with ErrKeyUnavailable. The Engine calls
// it for every operation that needs a key and does not cache the result.
// Errors it returns are reported as ErrKeyUnavailable without their content.
//
// Decrypt and Reencrypt call Resolve before the stored value is
// authenticated: whoever can submit stored values with the generation of an
// existing key causes one call each. A provider that asks a remote service
// should cache, so that such values do not become requests to it.
type KeyProvider interface {
	Resolve(ctx context.Context, keyID string) ([32]byte, error)
}

// RevocableKeyProvider is a KeyProvider whose permission to use a key can
// end: one that keeps a key for a limited time after a key management
// service allowed it. An Engine uses ResolveRevocable instead of Resolve
// when its KeyProvider implements this interface.
//
// Encrypt and Reencrypt wait between resolving the key and sealing, for as
// long as Consume takes. They call usable immediately before the seal, with
// the last check of the encryption deadline, and seal only when it reports
// true. When it reports false they start over, with a new key and a new
// usage slot, and fail with ErrKeyUnavailable when the keys of all attempts
// lapse that way: an Engine of NewStatic makes two attempts, one of the
// managed package three. Decrypt opens the value right after the key was resolved
// and does not call usable.
type RevocableKeyProvider interface {
	KeyProvider
	// ResolveRevocable returns the key as Resolve does, and a function
	// that reports whether the provider still allows the use of the key it
	// returned. The function must not block, must be safe for concurrent
	// use, and never reports true again after it reported false.
	ResolveRevocable(ctx context.Context, keyID string) (key [32]byte, usable func() bool, err error)
}

// StaticConfig is a key ledger injected at start-up.
type StaticConfig struct {
	// Metadata is the ledger. NewStatic copies it.
	Metadata []KeyMetadata
	// Keys resolves the key material of every KeyID in Metadata.
	Keys KeyProvider
	// Consume commits one usage slot of the real key req.KeyID and returns
	// nil, or returns an error without granting a slot. It is required when
	// a row with CanEncrypt declares MaxEncryptions, and must be safe for
	// concurrent use. A ledger whose rows with CanEncrypt all leave
	// MaxEncryptions 0 may omit it.
	//
	// The Engine calls it exactly once immediately before each seal of a
	// generation that declares MaxEncryptions. It does not call it for a
	// generation without a limit, also when Consume is set, so Consume is no
	// hook that sees every write. The Engine never gives a slot back, even
	// when the operation fails afterwards. The supplier guarantees that the
	// slots granted for one real key, summed over all processes, aliases and
	// restarts, never exceed req.MaxEncryptions.
	Consume func(ctx context.Context, req UsageRequest) error
	// Unbound says what the Engine does with a Scope that Scope.BoundTo
	// did not build. The zero value, RefuseUnbound, refuses it: every
	// value is then bound to its record.
	Unbound UnboundScopes
}

// UsageRequest asks for one usage slot of a real key.
type UsageRequest struct {
	// KeyID is the real key that is about to seal one value.
	KeyID string
	// MaxEncryptions is the limit the ledger declares for KeyID. The
	// supplier of Consume compares it with the limit of its own durable
	// ledger and refuses the slot when they disagree or when granting it
	// would exceed the limit. The Engine does not count.
	MaxEncryptions uint64
}

type keySet struct {
	versions map[uint32]KeyMetadata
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
	sets   map[string]*keySet
	keys   KeyProvider
	revoke RevocableKeyProvider // keys, when it implements the interface
	// identity holds which key each real key ID sealed with.
	identity sealed.KeyRegistry
	consume  func(ctx context.Context, req UsageRequest) error
	now      func() time.Time
	unbound  UnboundScopes
}

// NewStatic validates and copies the ledger of cfg and returns an Engine.
//
// It fails with ErrInvalidConfig when the ledger is empty, Keys is nil, a
// KeyName is malformed, a KeyID is empty, a Version is 0, a (KeyName,
// Version) pair or a KeyID repeats within a key set, or a key set has more
// than one CanEncrypt row. A CanEncrypt row additionally requires
// CanDecrypt and a non-zero ExpiresAt, and one with a MaxEncryptions
// requires a non-nil Consume. MaxEncryptions above 2^32, or different
// non-zero values for the same KeyID, are rejected on any row.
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
	if !cfg.Unbound.Valid() {
		return nil, errorf(ErrInvalidConfig, "unknown policy for unbound scopes")
	}
	sets := make(map[string]*keySet)
	declared := make(map[string]uint64) // KeyID to the MaxEncryptions its rows declare
	type setKey struct{ keyName, keyID string }
	usedKeyIDs := make(map[setKey]struct{}) // key IDs already used in a key set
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
			set = &keySet{versions: make(map[uint32]KeyMetadata)}
			sets[meta.KeyName] = set
		}
		if _, dup := set.versions[meta.Version]; dup {
			return nil, errorf(ErrInvalidConfig, "metadata[%d]: duplicate version %d in its key set", i, meta.Version)
		}
		if _, dup := usedKeyIDs[setKey{meta.KeyName, meta.KeyID}]; dup {
			return nil, errorf(ErrInvalidConfig, "metadata[%d]: key ID is already used by another version of its key set", i)
		}
		if meta.MaxEncryptions > maxEncryptionsPerKey {
			return nil, errorf(ErrInvalidConfig, "metadata[%d]: max encryptions exceeds 2^32", i)
		}
		// A row that may encrypt declares its limit also when that is 0,
		// none: next to a limited row it would seal past the limit.
		if meta.MaxEncryptions != 0 || meta.CanEncrypt {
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
			case meta.MaxEncryptions != 0 && cfg.Consume == nil:
				return nil, errorf(ErrInvalidConfig, "metadata[%d]: an encryption key requires consume", i)
			case set.current != 0:
				return nil, errorf(ErrInvalidConfig, "metadata[%d]: its key set has more than one encryption key", i)
			}
			set.current = meta.Version
		}
		// Round(0) drops the monotonic clock reading: the deadline is a
		// wall-clock instant however the caller built it.
		meta.ExpiresAt = meta.ExpiresAt.Round(0)
		set.versions[meta.Version] = meta
		usedKeyIDs[setKey{meta.KeyName, meta.KeyID}] = struct{}{}
	}
	revoke, _ := cfg.Keys.(RevocableKeyProvider)
	return &Engine{sets: sets, keys: cfg.Keys, revoke: revoke, consume: cfg.Consume, now: now, unbound: cfg.Unbound}, nil
}
