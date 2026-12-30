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
// The period of a key counts from before the request to KMS. An answer
// that arrives after the period is not used: Resolve fails, and the callers
// that waited for the request ask again. A Provider without a cache keeps
// no key, and its period is Config.UseWithin, 10 seconds by default: it
// refuses an answer that took longer in the same way.
//
// An encryption waits for its usage slot between resolving the key and
// sealing. The Provider implements reseal.RevocableKeyProvider, so an
// Engine asks it immediately before the seal whether the period of the key
// has ended, and starts over with a new request to KMS when it has. The
// time between that question and the seal, and the caller's write of the
// value, are not bounded. This holds without a cache too: an encryption
// that waited longer than Config.UseWithin asks KMS again before it seals.
//
// # Keys in memory
//
// The Provider erases a key from its memory when the cache period of the
// key ends, also when nobody asks for the key again, and holds at most
// Config.MaxKeys keys. [Provider.Forget] erases the key of a real key that
// was retired, and [Provider.Purge] all of them. This covers the copies the
// Provider keeps. The copies that Resolve returned belong to the callers,
// and Go does not promise that memory which held a key is overwritten when
// it is freed: a process that held a key can still contain it.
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
	// DefaultUseWithin is how long a Provider without a cache lets a key
	// be used after it asked KMS for it, when Config.UseWithin is zero.
	DefaultUseWithin = 10 * time.Second
	// DefaultMaxKeys is how many real keys a Provider keeps in memory when
	// Config.MaxKeys is zero.
	DefaultMaxKeys = 1024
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
	// UseWithin is, with the cache off, how long a key is used after the
	// request to KMS for it began: an answer that takes longer fails the
	// call, and an encryption that waits longer for its usage slot asks
	// KMS again before it seals. Zero means DefaultUseWithin. With a
	// cache the cache period is that time, and UseWithin is not used.
	UseWithin time.Duration
	// MaxKeys is how many real keys the Provider keeps in memory at most.
	// Zero means DefaultMaxKeys. When a further key arrives, the key whose
	// cache period ends first is erased; it is requested again when it is
	// needed. Set it above the number of real keys the process uses.
	MaxKeys int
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
	use       time.Duration // how long a key is used: cache, or UseWithin without one
	onError   func(string, error)
	now       func() time.Time
	wall      func(time.Time) time.Time // the wall clock reading of an instant

	maxKeys int
	after   func(time.Duration, func()) // runs a function later

	mu      sync.Mutex
	entries map[string]*entry
	purges  uint64    // how often Purge ran
	forgets uint64    // how often Forget ran
	sweepAt time.Time // the earliest scheduled sweep, zero without one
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
	dropped bool // Forget ran for the real key after the request began
	period
}

// period is the time a key that Resolve returned may be used.
type period struct {
	// The key is used before these times, as in an entry.
	until, untilWall time.Time
	// How often Purge and Forget had run when the key was requested, or
	// taken from the cache.
	purges, forgets uint64
}

const (
	abandoned = iota // the caller's context ended
	succeeded
	failed
	late // KMS answered after the cache period
)

// errLate is the cause OnError receives for an answer that came too late.
var errLate = errors.New("decrypt: the answer arrived after the cache period of the request")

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
	maxKeys := cfg.MaxKeys
	switch {
	case maxKeys < 0:
		return nil, fmt.Errorf("%w: the number of keys in memory is negative", ErrInvalidArgument)
	case maxKeys == 0:
		maxKeys = DefaultMaxKeys
	}
	cache := cfg.CacheDuration
	if cache == 0 {
		cache = DefaultCacheDuration
	}
	use := cache
	switch {
	case cfg.UseWithin < 0:
		return nil, fmt.Errorf("%w: the time to use a key within is negative", ErrInvalidArgument)
	case cache > 0:
	case cfg.UseWithin == 0:
		use = DefaultUseWithin
	default:
		use = cfg.UseWithin
	}
	pairs := make(map[string]string, len(cfg.Context))
	for name, value := range cfg.Context {
		pairs[name] = value
	}
	return &Provider{
		client: cfg.Client, kmsKeyIDs: kmsKeyIDs, wrapped: cfg.Wrapped,
		context: pairs, cache: cache, use: use, onError: cfg.OnError, maxKeys: maxKeys,
		after: func(d time.Duration, f func()) { time.AfterFunc(d, f) },
		now:   time.Now, wall: func(t time.Time) time.Time { return t.Round(0) }, entries: make(map[string]*entry),
	}, nil
}

// Resolve returns the real key of keyID. It answers from memory while the
// key is within its cache period, and otherwise reads the wrapped key and
// asks KMS. Callers that ask for the same real key while a request is in
// flight wait for it and share its result, with or without a cache; after
// a Purge or a Forget they wait for it and make their own. For a second
// after a failure it fails without a request.
//
// A key it returns is within its period at that time, the cache period or,
// without a cache, Config.UseWithin: an answer of KMS that took longer
// than the period fails the call, and a caller that waited for such a
// request, or received its key after the period, asks again.
//
// It fails with [ErrUnavailable], or with the error of ctx when ctx ended.
func (p *Provider) Resolve(ctx context.Context, keyID string) ([keySize]byte, error) {
	key, _, err := p.resolve(ctx, keyID)
	return key, err
}

var _ reseal.RevocableKeyProvider = (*Provider)(nil)

// ResolveRevocable returns the real key as Resolve does, and a function
// that reports whether the Provider would still use that key: the cache
// period of the key has not ended, and neither Purge nor Forget ran since
// the key was requested. An Engine asks it immediately before it seals a
// value, so that an encryption that waited for its usage slot beyond the
// period is not sealed with the key from before the wait.
//
// Without a cache the period is Config.UseWithin, counted from the request
// to KMS.
func (p *Provider) ResolveRevocable(ctx context.Context, keyID string) ([keySize]byte, func() bool, error) {
	key, of, err := p.resolve(ctx, keyID)
	if err != nil {
		return key, nil, err
	}
	return key, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.purges != of.purges || p.forgets != of.forgets {
			return false
		}
		return p.within(p.now(), of.until, of.untilWall)
	}, nil
}

func (p *Provider) resolve(ctx context.Context, keyID string) ([keySize]byte, period, error) {
	fail := func(err error) ([keySize]byte, period, error) { return [keySize]byte{}, period{}, err }
	if keyID == "" || !utf8.ValidString(keyID) {
		return fail(fmt.Errorf("%w: invalid real key ID", ErrUnavailable))
	}
	for {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		p.mu.Lock()
		now := p.now()
		e := p.entries[keyID]
		if e != nil && e.hasKey && p.within(now, e.until, e.untilWall) {
			key, of := e.key, period{e.until, e.untilWall, p.purges, p.forgets}
			p.mu.Unlock()
			return key, of, nil
		}
		// What is asked for is not in memory: the time to drop what
		// nobody may use any more.
		p.sweep(now)
		if e = p.entries[keyID]; e == nil {
			e = &entry{}
			p.entries[keyID] = e
		}
		if r := e.pending; r != nil {
			// A request from before a purge is not this caller's:
			// the caller waits until it is over and asks again.
			purged := r.purges != p.purges || r.dropped
			p.mu.Unlock()
			select {
			case <-r.done:
			case <-ctx.Done():
				return fail(ctx.Err())
			}
			if purged {
				continue
			}
			switch r.outcome {
			case succeeded:
				// The period of the key may have ended while this
				// caller was on its way here.
				if !p.within(p.now(), r.until, r.untilWall) {
					continue
				}
				return r.key, r.period, nil
			case failed:
				return fail(fmt.Errorf("%w: the key could not be unwrapped", ErrUnavailable))
			}
			// Its caller gave up, or the answer came too late: ask
			// again.
			continue
		}
		if !e.failedAt.IsZero() && now.Sub(e.failedAt) >= 0 && now.Sub(e.failedAt) < failureHold {
			p.mu.Unlock()
			return fail(fmt.Errorf("%w: the last attempt failed", ErrUnavailable))
		}
		r := &request{done: make(chan struct{}), period: period{purges: p.purges, forgets: p.forgets}}
		e.pending = r
		p.mu.Unlock()
		key, err := p.lead(ctx, keyID, e, r, now)
		if err != nil {
			return fail(err)
		}
		// The result of r is written; only this goroutine did.
		return key, r.period, nil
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
		if p.purges == r.purges && !r.dropped {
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
	// The period counts from before the request: KMS allowed the key at
	// some time after that.
	until, untilWall := now.Add(p.use), p.wall(now).Add(p.use)
	if cause == nil && !p.within(p.now(), until, untilWall) {
		// Nothing says that KMS still allows the key.
		cause = errLate
	}
	current := p.purges == r.purges && !r.dropped
	switch {
	case cause == nil:
		r.key, r.outcome = key, succeeded
		r.until, r.untilWall = until, untilWall
		if current {
			e.failedAt = time.Time{}
			e.until, e.untilWall = until, untilWall
			if p.cache > 0 {
				p.makeRoom(e)
				e.key, e.hasKey = key, true
				p.sweepLater()
			}
		}
	case errors.Is(cause, errLate):
		// The request says nothing about the key either: whoever waits
		// asks again, and so does the next caller, without a hold.
		r.outcome = late
	case ctx.Err() != nil:
		// The caller gave up; that says nothing about the key.
		// Whoever waits asks again.
		r.outcome = abandoned
	default:
		r.outcome = failed
		if current {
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
	if err := ctx.Err(); err != nil && !errors.Is(cause, errLate) {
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

// within reports whether now is before both ends of a cache period: until on the
// monotonic clock and untilWall on the wall clock. The monotonic clock does not see a wall clock that was
// set back; the wall clock sees the time a suspended host was away, which
// the monotonic clock of some systems does not count.
func (p *Provider) within(now, until, untilWall time.Time) bool {
	return now.Before(until) && p.wall(now).Before(untilWall)
}

// sweep erases the keys whose cache period ended and forgets the real keys
// the Provider knows nothing about any more. The caller holds p.mu.
func (p *Provider) sweep(now time.Time) {
	for keyID, e := range p.entries {
		if e.hasKey && !p.within(now, e.until, e.untilWall) {
			clear(e.key[:])
			e.hasKey = false
		}
		held := !e.failedAt.IsZero() && now.Sub(e.failedAt) >= 0 && now.Sub(e.failedAt) < failureHold
		if !e.hasKey && e.pending == nil && !held {
			delete(p.entries, keyID)
		}
	}
}

// sweepLater schedules a sweep for the instant the first cache period of a
// held key ends, so that a key nobody asks for again does not stay in memory
// beyond its period. A period begins with the request to KMS, so the time
// the answer took is not added to it. The caller holds p.mu.
func (p *Provider) sweepLater() {
	now := p.now()
	held := false
	var wait time.Duration
	for _, e := range p.entries {
		if !e.hasKey {
			continue
		}
		// The end that comes first on either clock, as in within.
		left := min(e.until.Sub(now), e.untilWall.Sub(p.wall(now)))
		if !held || left < wait {
			held, wait = true, left
		}
	}
	if !held {
		return
	}
	wait = max(wait, 0)
	at := now.Add(wait)
	// A sweep that is scheduled for no later instant erases this key in
	// time; an earlier end gets a sweep of its own.
	if !p.sweepAt.IsZero() && !at.Before(p.sweepAt) {
		return
	}
	p.sweepAt = at
	p.after(wait, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		now := p.now()
		if !now.Before(p.sweepAt) {
			p.sweepAt = time.Time{}
		}
		p.sweep(now)
		p.sweepLater()
	})
}

// makeRoom erases keys, the one whose period ends first before the others,
// until the key of e fits within the limit. The caller holds p.mu.
func (p *Provider) makeRoom(e *entry) {
	for {
		held := 0
		var first *entry
		for _, other := range p.entries {
			if other == e || !other.hasKey {
				continue
			}
			held++
			if first == nil || other.until.Before(first.until) {
				first = other
			}
		}
		if held < p.maxKeys {
			return
		}
		clear(first.key[:])
		first.hasKey = false
	}
}

// HeldKeys reports how many real keys are in the Provider's memory. It
// erases the keys whose cache period ended before it counts.
func (p *Provider) HeldKeys() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweep(p.now())
	n := 0
	for _, e := range p.entries {
		if e.hasKey {
			n++
		}
	}
	return n
}

// Forget erases the key of one real key from the Provider's cache and ends
// the hold of an earlier failure, as Purge does for all of them: call it
// when a real key is retired. The Provider asks KMS again if the key is
// resolved afterwards.
func (p *Provider) Forget(keyID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.forgets++
	e := p.entries[keyID]
	if e == nil {
		return
	}
	clear(e.key[:])
	e.hasKey = false
	if e.pending != nil {
		e.pending.dropped = true
		return
	}
	delete(p.entries, keyID)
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
	for keyID, e := range p.entries {
		clear(e.key[:])
		e.hasKey = false
		// Nor does a failure from before the purge hold back the
		// request after it.
		e.failedAt = time.Time{}
		if e.pending == nil {
			delete(p.entries, keyID)
		}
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
