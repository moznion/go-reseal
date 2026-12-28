// Package awskms provides a reseal.KeyProvider whose real keys are wrapped
// by AWS KMS. It is a separate module so that the reseal core stays free of
// the AWS SDK.
//
// A real key is 32 random bytes that KMS generated and encrypted under a
// KMS key. Only the encrypted form, the wrapped key, is stored: next to the
// key sets, in a file or in a parameter store. A [Provider] reads the
// wrapped key of a real key ID, has KMS decrypt it, and keeps the result in
// memory for a limited time, so that an Engine calls KMS once per real key
// and cache period and not once per value. The stored format of reseal and
// every limit of an Engine are the same as with any other KeyProvider.
//
// # What KMS checks
//
// Every wrapped key is bound to its real key ID: [GenerateKey] and the
// Provider send the encryption context "reseal:key_id" with that ID, plus
// the pairs of Config.Context. KMS refuses a wrapped key that is presented
// for another real key ID or with other pairs. The Provider names the KMS
// key in every request, so a wrapped key of another KMS key is refused
// too. The encryption context is not secret: it appears in AWS CloudTrail.
//
// # Changing the KMS key
//
// The real keys do not change when the KMS key does, so no value is
// encrypted again. Automatic and on-demand rotation of a KMS key keep its
// ID and its earlier key material: wrapped keys stay readable and nothing
// has to be done. To move to another KMS key, start every process with the
// new one as Config.KMSKeyID and the old one in Config.PreviousKMSKeyIDs,
// replace every wrapped key by the result of [RewrapKey], and remove the
// old KMS key from the configuration after that.
//
// # Taking the keys away
//
// Disabling the KMS key, or removing the permission kms:Decrypt, stops
// every process within Config.CacheDuration after AWS applies the change
// everywhere: a cached key is not used beyond that time. While
// Config.PreviousKMSKeyIDs names a KMS key, that one has to be disabled
// too. Until then a process encrypts and decrypts with the
// key it holds; where that is too long, revoke the key in the key set
// store as well.
//
// # Permissions
//
// The permissions on the KMS key decide who can obtain and who can plant a
// real key. A process needs kms:Decrypt and nothing else. Whoever may call
// kms:GenerateDataKey or kms:Encrypt and write the place of the wrapped
// keys can store a real key they know, and whoever may call kms:ReEncrypt
// can bind an existing real key to another real key ID: give these, and
// write access to the wrapped keys, to the administrator only. The key
// policy can limit a principal to the real keys it serves with a condition
// on kms:EncryptionContext:reseal:key_id.
//
// The response of kms:Decrypt contains the real key. Do not log response
// bodies of the KMS client (aws.LogResponseWithBody): the log would hold
// every real key.
//
// # Keeping the keys
//
// A value is readable only while both the wrapped key and the KMS key
// exist. Back the wrapped keys up with the data they protect; a backup of
// wrapped keys is of no use to a reader without the KMS key. Deleting the
// KMS key, after the waiting period KMS imposes, makes every wrapped key
// under it unreadable for good, and no backup of wrapped keys brings them
// back: to take the keys away, disable the KMS key, and schedule its
// deletion only when no value under it has to be read again. Test the
// restore of wrapped keys together with that of the data.
//
// # Errors
//
// Resolve reports every failure as [ErrUnavailable], or as the error of the
// context when that ended. The errors of KMS and of Config.Wrapped are not
// wrapped, because they can contain identifiers and request details;
// Config.OnError receives them.
package awskms

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/moznion/go-reseal"
)

// Error classes of this package, for use with [errors.Is].
var (
	// ErrInvalidArgument reports a configuration or an argument that the
	// package refuses.
	ErrInvalidArgument = errors.New("reseal/awskms: invalid argument")
	// ErrUnavailable reports that a real key could not be obtained: its
	// wrapped key could not be read, KMS refused or failed, or the result
	// was not a key of 32 bytes.
	ErrUnavailable = errors.New("reseal/awskms: key unavailable")
)

// ContextKeyID is the name of the encryption context pair that binds a
// wrapped key to its real key ID.
const ContextKeyID = "reseal:key_id"

const (
	// DefaultCacheDuration is how long a Provider uses a key without
	// asking KMS again when Config.CacheDuration is zero.
	DefaultCacheDuration = 5 * time.Minute
	// failureHold is how long a Provider answers for a real key from its
	// last failure, so that an outage does not turn every operation into
	// a request to KMS.
	failureHold = time.Second
	keySize     = 32
)

// Decrypter is the part of the KMS client a Provider uses. *kms.Client
// implements it.
type Decrypter interface {
	Decrypt(ctx context.Context, in *kms.DecryptInput, opts ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// Config configures a Provider.
type Config struct {
	// Client calls KMS. Required.
	Client Decrypter
	// KMSKeyID names the KMS key that wrapped the real keys: a key ID, a
	// key ARN, an alias name or an alias ARN. KMS refuses a wrapped key
	// of another KMS key; an alias that is pointed at another KMS key
	// therefore makes the keys wrapped so far unavailable. Required.
	KMSKeyID string
	// PreviousKMSKeyIDs names KMS keys whose wrapped keys are accepted as
	// well, while the wrapped keys are moved to KMSKeyID with RewrapKey.
	// When KMS does not unwrap a key with KMSKeyID, for whatever reason,
	// the Provider asks with each of them in turn; OnError receives the
	// answers of all when none unwraps it. Empty outside of such a move.
	PreviousKMSKeyIDs []string
	// Wrapped returns the wrapped key of a real key ID, as GenerateKey
	// returned it. The Provider calls it before each request to KMS and
	// does not keep the result. Required.
	Wrapped func(ctx context.Context, keyID string) ([]byte, error)
	// Context holds pairs that are added to the encryption context of
	// every request, for example the environment. They must be the pairs
	// GenerateKey was called with, and must not use the name
	// ContextKeyID. The values are not secret.
	Context map[string]string
	// CacheDuration is how long a key is used without asking KMS again.
	// Zero means DefaultCacheDuration. A negative value turns the cache
	// off: every Resolve calls Wrapped and KMS, or shares the result of a
	// request that is in flight for the same real key.
	CacheDuration time.Duration
	// OnError, when set, receives the cause of every failed attempt to
	// obtain a key. The cause can contain identifiers and request
	// details of AWS: treat it as sensitive. It is called from the
	// goroutine of a Resolve and must not block.
	OnError func(keyID string, cause error)
}

// Provider resolves real keys that AWS KMS wrapped. It implements
// reseal.KeyProvider and is safe for concurrent use.
type Provider struct {
	client    Decrypter
	kmsKeyIDs []string // KMSKeyID, then the previous ones
	wrapped   func(ctx context.Context, keyID string) ([]byte, error)
	context   map[string]string
	cache     time.Duration
	onError   func(string, error)
	now       func() time.Time
	wall      func(time.Time) time.Time // the wall clock reading of an instant

	mu      sync.Mutex
	entries map[string]*entry
	purges  uint64 // how often Purge ran
}

var _ reseal.KeyProvider = (*Provider)(nil)

// entry is what the Provider knows about one real key ID.
type entry struct {
	key       [keySize]byte
	until     time.Time // the key is used before this time, and
	untilWall time.Time // before this one on the wall clock
	failedAt  time.Time // the last failure, zero after a success
	hasKey    bool
	pending   *request // the request in flight
}

// request is one request for a real key. Its result is written before done
// is closed and read only after that.
type request struct {
	done    chan struct{}
	outcome int
	key     [keySize]byte
	purges  uint64 // how often Purge had run when the request began
}

const (
	abandoned = iota // the caller's context ended
	succeeded
	failed
)

// NewProvider returns a Provider. It calls neither Wrapped nor KMS; the
// first Resolve of a real key does.
func NewProvider(cfg Config) (*Provider, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidArgument)
	}
	if cfg.KMSKeyID == "" {
		return nil, fmt.Errorf("%w: KMS key ID is empty", ErrInvalidArgument)
	}
	kmsKeyIDs := []string{cfg.KMSKeyID}
	for _, previous := range cfg.PreviousKMSKeyIDs {
		if previous == "" || slices.Contains(kmsKeyIDs, previous) {
			return nil, fmt.Errorf("%w: a previous KMS key ID is empty or named twice", ErrInvalidArgument)
		}
		kmsKeyIDs = append(kmsKeyIDs, previous)
	}
	if cfg.Wrapped == nil {
		return nil, fmt.Errorf("%w: wrapped is nil", ErrInvalidArgument)
	}
	if err := checkContext(cfg.Context); err != nil {
		return nil, err
	}
	cache := cfg.CacheDuration
	if cache == 0 {
		cache = DefaultCacheDuration
	}
	pairs := make(map[string]string, len(cfg.Context))
	for name, value := range cfg.Context {
		pairs[name] = value
	}
	return &Provider{
		client: cfg.Client, kmsKeyIDs: kmsKeyIDs, wrapped: cfg.Wrapped,
		context: pairs, cache: cache, onError: cfg.OnError,
		now: time.Now, wall: func(t time.Time) time.Time { return t.Round(0) }, entries: make(map[string]*entry),
	}, nil
}

// Resolve returns the real key of keyID. It answers from memory while the
// key is within its cache period, and otherwise reads the wrapped key and
// asks KMS. Callers that ask for the same real key while a request is in
// flight wait for it and share its result, with or without a cache; after
// a Purge they wait for it and make their own. For a second after a failure
// it fails without a request.
//
// It fails with [ErrUnavailable], or with the error of ctx when ctx ended.
func (p *Provider) Resolve(ctx context.Context, keyID string) ([keySize]byte, error) {
	if keyID == "" || !utf8.ValidString(keyID) {
		return [keySize]byte{}, fmt.Errorf("%w: invalid real key ID", ErrUnavailable)
	}
	for {
		if err := ctx.Err(); err != nil {
			return [keySize]byte{}, err
		}
		p.mu.Lock()
		e := p.entries[keyID]
		if e == nil {
			e = &entry{}
			p.entries[keyID] = e
		}
		now := p.now()
		if e.hasKey && p.within(now, e) {
			key := e.key
			p.mu.Unlock()
			return key, nil
		}
		if r := e.pending; r != nil {
			// A request from before a purge is not this caller's:
			// the caller waits until it is over and asks again.
			purged := r.purges != p.purges
			p.mu.Unlock()
			select {
			case <-r.done:
			case <-ctx.Done():
				return [keySize]byte{}, ctx.Err()
			}
			if purged {
				continue
			}
			switch r.outcome {
			case succeeded:
				return r.key, nil
			case failed:
				return [keySize]byte{}, fmt.Errorf("%w: the key could not be unwrapped", ErrUnavailable)
			}
			// Its caller gave up: ask again.
			continue
		}
		if !e.failedAt.IsZero() && now.Sub(e.failedAt) >= 0 && now.Sub(e.failedAt) < failureHold {
			p.mu.Unlock()
			return [keySize]byte{}, fmt.Errorf("%w: the last attempt failed", ErrUnavailable)
		}
		r := &request{done: make(chan struct{}), purges: p.purges}
		e.pending = r
		p.mu.Unlock()
		return p.lead(ctx, keyID, e, r, now)
	}
}

// lead makes the request r for keyID and settles it: it records the result
// for the callers that wait and, when the key was unwrapped, for the cache.
// now is the time before the request. A request that began before a purge
// leaves nothing behind for the callers after it: neither its key nor the
// hold of its failure.
func (p *Provider) lead(ctx context.Context, keyID string, e *entry, r *request, now time.Time) ([keySize]byte, error) {
	settled := false
	defer func() {
		if settled {
			return
		}
		// Wrapped or the client panicked. The request is over for
		// everybody: without this the real key would wait for it
		// until the process ends. The panic goes on to the caller.
		p.mu.Lock()
		e.pending = nil
		clear(e.key[:])
		e.hasKey = false
		if p.purges == r.purges {
			e.failedAt = p.now()
		}
		r.outcome = failed
		p.mu.Unlock()
		close(r.done)
	}()
	key, cause := p.unwrap(ctx, keyID)

	p.mu.Lock()
	e.pending = nil
	clear(e.key[:])
	e.hasKey = false
	switch {
	case cause == nil:
		r.key, r.outcome = key, succeeded
		if p.purges == r.purges {
			e.failedAt = time.Time{}
			if p.cache > 0 {
				e.key, e.hasKey = key, true
			}
			// The period counts from before the request: KMS
			// allowed the key at some time after that.
			e.until, e.untilWall = now.Add(p.cache), p.wall(now).Add(p.cache)
		}
	case ctx.Err() != nil:
		// The caller gave up; that says nothing about the key.
		// Whoever waits asks again.
		r.outcome = abandoned
	default:
		r.outcome = failed
		if p.purges == r.purges {
			e.failedAt = p.now()
		}
	}
	p.mu.Unlock()
	settled = true
	close(r.done)

	if cause == nil {
		return key, nil
	}
	clear(key[:])
	if err := ctx.Err(); err != nil {
		return [keySize]byte{}, err
	}
	if p.onError != nil {
		p.onError(keyID, cause)
	}
	return [keySize]byte{}, fmt.Errorf("%w: the key could not be unwrapped", ErrUnavailable)
}

// unwrap reads the wrapped key and has KMS decrypt it.
func (p *Provider) unwrap(ctx context.Context, keyID string) ([keySize]byte, error) {
	var key [keySize]byte
	wrapped, err := p.wrapped(ctx, keyID)
	if err != nil {
		return key, fmt.Errorf("read the wrapped key: %w", err)
	}
	if len(wrapped) == 0 {
		return key, errors.New("read the wrapped key: it is empty")
	}
	// Each KMS key of the configuration is asked until one unwraps the
	// key. Whatever a KMS key answers instead, the next one may be the
	// one that wrapped the key, so only the caller's context ends the
	// search.
	var out *kms.DecryptOutput
	var failures []error
	for _, kmsKeyID := range p.kmsKeyIDs {
		out, err = p.client.Decrypt(ctx, &kms.DecryptInput{
			CiphertextBlob:      wrapped,
			KeyId:               aws.String(kmsKeyID),
			EncryptionContext:   encryptionContext(keyID, p.context),
			EncryptionAlgorithm: types.EncryptionAlgorithmSpecSymmetricDefault,
		})
		if err == nil {
			break
		}
		failures = append(failures, err)
		if ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return key, fmt.Errorf("decrypt: %w", errors.Join(failures...))
	}
	if out == nil {
		return key, errors.New("decrypt: no output")
	}
	defer clear(out.Plaintext)
	if len(out.Plaintext) != keySize {
		return key, fmt.Errorf("decrypt: the result has %d bytes, a key has %d", len(out.Plaintext), keySize)
	}
	copy(key[:], out.Plaintext)
	return key, nil
}

// within reports whether now is inside the cache period of e on the
// monotonic clock and on the wall clock. The monotonic clock does not see a wall clock that was
// set back; the wall clock sees the time a suspended host was away, which
// the monotonic clock of some systems does not count.
func (p *Provider) within(now time.Time, e *entry) bool {
	return now.Before(e.until) && p.wall(now).Before(e.untilWall)
}

// Purge erases the keys in the Provider's cache and ends the hold of an
// earlier failure; a Resolve that begins after Purge returned asks KMS
// again. A request that is in flight is not stopped:
// the callers that were already waiting for it still receive its key, but
// the cache does not keep it, and a Resolve that begins after the purge
// waits until that request is over and then makes its own. Keys that
// Resolve returned earlier are the callers' and are not reached.
//
// For a second after a failed request that began after the purge, Resolve
// fails without a request, as at any other time.
func (p *Provider) Purge() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.purges++
	for _, e := range p.entries {
		clear(e.key[:])
		e.hasKey = false
		// Nor does a failure from before the purge hold back the
		// request after it.
		e.failedAt = time.Time{}
	}
}

// checkContext refuses pairs that would replace or blur the binding to the
// real key ID.
func checkContext(pairs map[string]string) error {
	for name, value := range pairs {
		if name == "" || !utf8.ValidString(name) || !utf8.ValidString(value) {
			return fmt.Errorf("%w: invalid encryption context", ErrInvalidArgument)
		}
		if name == ContextKeyID {
			return fmt.Errorf("%w: the encryption context must not set %s", ErrInvalidArgument, ContextKeyID)
		}
	}
	return nil
}

// encryptionContext returns the pairs sent with a request for keyID.
func encryptionContext(keyID string, pairs map[string]string) map[string]string {
	all := make(map[string]string, len(pairs)+1)
	for name, value := range pairs {
		all[name] = value
	}
	all[ContextKeyID] = keyID
	return all
}
