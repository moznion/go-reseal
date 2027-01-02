// Package awskms provides a reseal.KeyProvider whose real keys are wrapped
// by AWS KMS. It is a separate module so that the reseal core stays free of
// the AWS SDK.
//
// A real key is 32 random bytes that KMS generated and encrypted under a
// KMS key. Only the encrypted form, the wrapped key, is stored: next to the
// key sets, in a file or in a parameter store. A [Provider] reads the
// wrapped key of a real key ID, has KMS decrypt it, and keeps the result in
// memory for a limited time, so that an Engine calls KMS once per real key
// and cache period and not once per value. The stored format of reseal
// is the same as with any other KeyProvider.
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
// everywhere: a cached key is not handed out beyond that time. While
// Config.PreviousKMSKeyIDs names a KMS key, that one has to be disabled
// too. Until then a process encrypts and decrypts with the
// key it holds; where that is too long, disable the key in the key set
// store as well, in every key set that names it.
//
// The period of a key counts from before the request to KMS. The context of
// the request ends with the period at the latest, which fails the request
// for all its callers. An answer that still arrives after the period is not
// used: the call that started the request fails, and the callers that joined
// it ask again. A Provider without a cache keeps no key, and its period is
// Config.UseWithin, 10 seconds by default.
//
// Resolve decides whether a key may be used at the time it returns it. The
// time from there to the seal, and the caller's write of the value, are not
// bounded: an encryption that is held up there, for example because its
// process or host is suspended, seals with the key it was given, also after
// the period ended. An Engine makes no request to another system in between.
//
// # Requests
//
// The callers that need the same real key at the same time share one
// request: one call of Config.Wrapped and the calls of KMS that follow it.
// The request belongs to none of them. It runs in a goroutine of its own, and
// its context ends after Config.RequestTimeout, 10 seconds by default, or at
// the end of the key's period when that is earlier. A caller whose context ends
// returns at once, and the request goes on: its key serves the callers that
// still wait and the cache, and its failure is reported and held like any
// other.
//
// The context of a request carries the values of the context of the caller
// that started it, for example for tracing, but neither its cancellation
// nor its deadline. Config.Wrapped can therefore run after that Resolve
// returned, and must not use a value that is valid only until then, such as
// a database transaction. The request and the client read these values from the
// context that was passed to Resolve, so it must not be an object that is
// reset and used again after the call, as those of some web frameworks are:
// pass a context that stays as it is.
//
// Config.Client and Config.Wrapped have to return when their context ends.
// As long as one does not, the request stays in flight: the callers wait
// for it until their own contexts end, and no second request for the real
// key begins. Its answer is used if it still arrives within the period.
//
// A call that hangs holds up all callers of its real key until
// Config.RequestTimeout, and the hold of the failure follows. It also leaves
// no time to ask the KMS keys in Config.PreviousKMSKeyIDs. Give the HTTP client
// of Config.Client a timeout so short that the attempts of the AWS SDK, three
// by default for each KMS key, and the pauses between them take less than
// Config.RequestTimeout for all KMS keys and Config.Wrapped together: the SDK
// then ends such a call and tries again within the same request, and the
// Provider goes on to the next KMS key.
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
//
// A panic in Config.Wrapped or in the client is a failure of the request
// like any other: it reaches no caller and does not end the process.
// Config.OnError receives the place of the panic and the type of its value,
// but not the value, which could contain a key. Set Config.OnError, because
// without it nothing tells a panic from another failure.
package awskms

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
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
	// DefaultUseWithin is how long after its request a Provider without a
	// cache uses an answer of KMS, when Config.UseWithin is zero.
	DefaultUseWithin = 10 * time.Second
	// DefaultRequestTimeout is how long one request for a real key may take
	// when Config.RequestTimeout is zero.
	DefaultRequestTimeout = 10 * time.Second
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
	// Client calls KMS. Give its HTTP client a timeout: without one, a call
	// that hangs holds up all callers of its real key until RequestTimeout,
	// see "Requests" in the package comment. Required.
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
	// does not keep the result. Its context is that of the request, not of
	// a caller: see "Requests" in the package comment. A result of more than
	// 6144 bytes, the limit of KMS, fails the request without a call of KMS.
	// Wrapped itself has to bound what it reads into memory. Required.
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
	// UseWithin is, with the cache off, how long after the request to KMS
	// began its answer is used: one that takes longer fails the call. Zero
	// means DefaultUseWithin. With a cache the cache period is that time,
	// and UseWithin is not used.
	UseWithin time.Duration
	// RequestTimeout is how long one request for a real key may take: the
	// call of Wrapped and the calls of KMS for all KMS keys together,
	// including the retries of the client. The KMS keys are asked one
	// after the other, and one that hangs leaves no time for the next: see
	// "Requests" in the package comment. The context of the request
	// ends then, and a request that returns an error for it has failed; an
	// answer that still arrives within the period of the key is used. Zero
	// means DefaultRequestTimeout. A request never gets longer
	// than the period of its key, CacheDuration or, with the cache off,
	// UseWithin, because a later answer is not used.
	RequestTimeout time.Duration
	// MaxKeys is how many real keys the Provider keeps in memory at most.
	// Zero means DefaultMaxKeys. When a further key arrives, the key whose
	// cache period ends first is erased; it is requested again when it is
	// needed. Set it above the number of real keys the process uses.
	MaxKeys int
	// OnError, when set, receives the cause of every failed attempt to
	// obtain a key. The cause can contain identifiers and request
	// details of AWS: treat it as sensitive. It is called once per failed
	// request, from the goroutine of the request, also when no caller
	// waits any more; a caller that gives up is not a failure. The callers
	// of the request receive their error after it returned, so it must not
	// block. It can be called several times at once, for different real
	// keys and for the same one. A panic in it is recovered and not
	// reported.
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
	timeout   time.Duration // how long a request may take, at most use
	onError   func(string, error)
	now       func() time.Time
	wall      func(time.Time) time.Time // the wall clock reading of an instant

	maxKeys int
	after   func(time.Duration, func()) // runs a function later

	mu      sync.Mutex
	entries map[string]*entry
	purges  uint64    // how often Purge ran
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

// request is one request for a real key. outcome, until and untilWall are
// written before done is closed and read only after that. Provider.mu guards
// key, waiting and dropped.
type request struct {
	done    chan struct{}
	outcome int
	key     [keySize]byte // only while a caller waits
	waiting int           // the callers that wait
	purges  uint64        // how often Purge had run when the request began
	dropped bool          // Forget ran for the real key after the request began
	// The key is used before these times, as in an entry.
	until, untilWall time.Time
}

const (
	failed = iota
	succeeded
	late   // the answer came after the period
	unused // Purge or Forget overtook the answer
)

// errLate is the cause OnError receives for an answer that came too late.
var errLate = errors.New("decrypt: the answer arrived after the period of the key")

// errOvertaken reports inside the package that Purge or Forget ran while the
// request was in flight: its key is not used, and the callers ask again.
var errOvertaken = errors.New("decrypt: the key was erased while it was requested")

// errExited is the cause OnError receives when Wrapped or the client ended
// the goroutine of the request with runtime.Goexit.
var errExited = errors.New("the request ended without a result: runtime.Goexit was called")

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
	timeout := cfg.RequestTimeout
	switch {
	case timeout < 0:
		return nil, fmt.Errorf("%w: the request timeout is negative", ErrInvalidArgument)
	case timeout == 0:
		timeout = DefaultRequestTimeout
	}
	pairs := make(map[string]string, len(cfg.Context))
	for name, value := range cfg.Context {
		pairs[name] = value
	}
	return &Provider{
		client: cfg.Client, kmsKeyIDs: kmsKeyIDs, wrapped: cfg.Wrapped,
		context: pairs, cache: cache, use: use, timeout: min(timeout, use), onError: cfg.OnError, maxKeys: maxKeys,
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
// When ctx ends, Resolve returns at once. The request it started or waited
// for goes on without it, for at most Config.RequestTimeout.
//
// A key it returns is within its period at that time, the cache period or,
// without a cache, Config.UseWithin. The context of a request ends at
// its time limit, which is never longer than the period, and a request that
// returns an error for it fails for all its callers. When the client ignores
// that limit, its answer is used within the period. After the period, the call
// that started the request fails, and a caller that joined it asks again. So
// does a caller that received a key after the period, and every caller whose
// request unwrapped the key after a Purge or a Forget of the real key. When
// such a request fails, the callers that waited for it before the Purge or
// the Forget fail with it.
//
// The request can read the values of ctx after Resolve returned, so ctx must not
// be an object that is reset and used again: see "Requests" in the package
// comment.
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
		key, again, err := p.resolveOnce(ctx, keyID)
		if !again {
			return key, err
		}
	}
}

// resolveOnce answers from memory, or waits for the request in flight, which
// it starts when there is none. It reports again, without a key and an error,
// when what it waited for is not to be used and the caller has to ask again.
func (p *Provider) resolveOnce(ctx context.Context, keyID string) (key [keySize]byte, again bool, err error) {
	p.mu.Lock()
	now := p.now()
	e := p.entries[keyID]
	if e != nil && e.hasKey && p.within(now, e.until, e.untilWall) {
		key = e.key
		p.mu.Unlock()
		return key, false, nil
	}
	// What is asked for is not in memory: the time to drop what
	// nobody may use any more.
	p.sweep(now)
	// The context may have ended on the way here, and a request would go on
	// without it.
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return [keySize]byte{}, false, err
	}
	if e = p.entries[keyID]; e == nil {
		e = &entry{}
		p.entries[keyID] = e
	}
	r, started := e.pending, false
	if r == nil {
		if !e.failedAt.IsZero() && now.Sub(e.failedAt) >= 0 && now.Sub(e.failedAt) < failureHold {
			p.mu.Unlock()
			return [keySize]byte{}, false, fmt.Errorf("%w: the last attempt failed", ErrUnavailable)
		}
		r, started = &request{done: make(chan struct{}), purges: p.purges}, true
		e.pending = r
		go p.run(context.WithoutCancel(ctx), keyID, e, r, now)
	}
	// A request from before a purge is not this caller's: the caller
	// waits until it is over and asks again.
	purged := r.purges != p.purges || r.dropped
	r.waiting++
	p.mu.Unlock()
	return p.wait(ctx, r, started, purged)
}

// wait waits for the request r and shares its result. It reports again, as
// resolveOnce does, when the result is not this caller's to use; started
// says that this caller started the request, and purged that its result is
// known not to be used before it is over.
func (p *Provider) wait(ctx context.Context, r *request, started, purged bool) (key [keySize]byte, again bool, err error) {
	select {
	case <-r.done:
	case <-ctx.Done():
		p.leave(r)
		return [keySize]byte{}, false, ctx.Err()
	}
	shared := p.leave(r)
	defer clear(shared[:])
	if purged {
		return [keySize]byte{}, true, nil
	}
	// A late answer fails the caller that started the request, so that no
	// caller asks without end while KMS is slow.
	if r.outcome == failed || r.outcome == late && started {
		return [keySize]byte{}, false, fmt.Errorf("%w: the key could not be unwrapped", ErrUnavailable)
	}
	if r.outcome == succeeded {
		// The period of the key may have ended while this
		// caller was on its way here. Nothing that can block
		// comes between this and the return.
		if !p.within(p.now(), r.until, r.untilWall) {
			return [keySize]byte{}, true, nil
		}
		return shared, false, nil
	}
	return [keySize]byte{}, true, nil
}

// leave ends the wait of one caller for r and returns the key that r holds
// for the callers, if it has one. The last one erases it there.
func (p *Provider) leave(r *request) (key [keySize]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key = r.key
	r.waiting--
	if r.waiting == 0 {
		clear(r.key[:])
	}
	return key
}

// run makes the request r for keyID in a goroutine of its own and settles
// it, whatever Wrapped and the client do. ctx does not end with the context
// of a caller. now is the time before the request.
func (p *Provider) run(ctx context.Context, keyID string, e *entry, r *request, now time.Time) {
	defer close(r.done)
	// The period of the key has begun before this goroutine did.
	ctx, cancel := context.WithTimeout(ctx, p.timeout-p.now().Sub(now))
	defer cancel()
	var key [keySize]byte
	cause := errExited
	// Deferred, because runtime.Goexit runs nothing else.
	defer func() {
		if failure := p.settle(e, r, now, &key, cause); failure != nil {
			p.report(keyID, failure)
		}
	}()
	key, cause = p.ask(ctx, keyID)
}

// settle records the result of r for the callers that wait and, when the key
// was unwrapped, for the cache, and erases key. cause is nil when the key was
// unwrapped. It returns the failure to report, if there is one. A request
// that began before a purge leaves nothing behind for the callers after it:
// neither its key nor the hold of its failure.
func (p *Provider) settle(e *entry, r *request, now time.Time, key *[keySize]byte, cause error) (failure error) {
	defer clear(key[:])
	p.mu.Lock()
	defer p.mu.Unlock()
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
	if cause == nil && !current {
		cause = errOvertaken
	}
	// Compared as they are: the methods of an error of Wrapped or the client
	// are not called here, where nothing recovers their panic.
	switch cause {
	case nil:
		r.outcome, r.until, r.untilWall = succeeded, until, untilWall
		if r.waiting > 0 {
			r.key = *key
		}
		e.failedAt = time.Time{}
		e.until, e.untilWall = until, untilWall
		if p.cache > 0 {
			p.makeRoom(e)
			e.key, e.hasKey = *key, true
			p.sweepLater()
		}
		return nil
	case errOvertaken:
		r.outcome = unused
		return nil
	case errLate:
		// The request says nothing about the key: the next caller asks
		// again, without a hold.
		r.outcome = late
	default:
		r.outcome = failed
		if current {
			e.failedAt = p.now()
		}
	}
	return cause
}

// report passes the cause of a failure to OnError. The request is settled by
// then, and a panic of OnError changes nothing about it.
func (p *Provider) report(keyID string, cause error) {
	if p.onError == nil {
		return
	}
	defer func() { _ = recover() }()
	p.onError(keyID, cause)
}

// ask obtains the key of keyID like unwrap, and turns a panic and the end of
// the request's time into a cause.
func (p *Provider) ask(ctx context.Context, keyID string) (key [keySize]byte, cause error) {
	returned := false
	defer func() {
		if returned {
			return
		}
		// With GODEBUG=panicnil=1 the value of a panic can be nil, so it
		// does not tell whether there was one. After a runtime.Goexit
		// nobody receives this cause.
		v := recover()
		clear(key[:])
		// The value, and the arguments in a stack trace, could
		// contain the key.
		cause = fmt.Errorf("the request panicked with a value of type %T in %s", v, panicSite())
	}()
	key, cause = p.unwrap(ctx, keyID)
	if cause != nil && ctx.Err() != nil {
		cause = fmt.Errorf("the request reached its time limit: %w", cause)
	}
	returned = true
	return key, cause
}

// panicSite names the function that panicked. It is called from the deferred
// function that recovered the panic.
func panicSite() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	panicking := false
	for {
		f, more := frames.Next()
		switch {
		case strings.HasPrefix(f.Function, "runtime."):
			panicking = true
		case panicking:
			return fmt.Sprintf("%s (%s:%d)", f.Function, f.File, f.Line)
		}
		if !more {
			return "an unknown function"
		}
	}
}

// foreign is an error of Wrapped or the client with the text it had when it
// was received.
type foreign struct {
	text string
	err  error
}

func (f foreign) Error() string { return f.text }
func (f foreign) Unwrap() error { return f.err }

// readable reads the text of err, an error of Wrapped or the client, once. A
// panic there takes the place of the text, without its value, and the errors of
// other KMS keys are kept. fmt, which would recover the panic and put the value
// into the text, gets the text only.
func readable(err error) (read error) {
	returned := false
	defer func() {
		if returned {
			return
		}
		value := recover()
		read = foreign{fmt.Sprintf("an error of type %T panicked with a value of type %T in %s", err, value, panicSite()), err}
	}()
	read = foreign{err.Error(), err}
	returned = true
	return read
}

// search asks each KMS key of the configuration until one unwraps the key.
// Whatever a KMS key answers instead, the next one may be the one that
// wrapped the key, so only the end of the request's time ends the search.
func (p *Provider) search(ctx context.Context, keyID string, wrapped []byte) (*kms.DecryptOutput, error) {
	var failures []error
	for _, kmsKeyID := range p.kmsKeyIDs {
		out, err := p.client.Decrypt(ctx, &kms.DecryptInput{
			CiphertextBlob:      wrapped,
			KeyId:               aws.String(kmsKeyID),
			EncryptionContext:   encryptionContext(keyID, p.context),
			EncryptionAlgorithm: types.EncryptionAlgorithmSpecSymmetricDefault,
		})
		if err == nil {
			return out, nil
		}
		failures = append(failures, readable(err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(failures...)
}

// maxWrappedBytes is the largest ciphertext that Decrypt of KMS accepts.
const maxWrappedBytes = 6144

// unwrap reads the wrapped key and has KMS decrypt it.
func (p *Provider) unwrap(ctx context.Context, keyID string) ([keySize]byte, error) {
	var key [keySize]byte
	wrapped, err := p.wrapped(ctx, keyID)
	if err != nil {
		return key, fmt.Errorf("read the wrapped key: %w", readable(err))
	}
	if len(wrapped) == 0 {
		return key, errors.New("read the wrapped key: it is empty")
	}
	// Every request to KMS would hold another copy of it.
	if len(wrapped) > maxWrappedBytes {
		return key, fmt.Errorf("read the wrapped key: it has %d bytes, KMS accepts %d", len(wrapped), maxWrappedBytes)
	}
	out, err := p.search(ctx, keyID, wrapped)
	if err != nil {
		return key, fmt.Errorf("decrypt: %w", err)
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
// resolved afterwards, also for the callers of a request in flight.
func (p *Provider) Forget(keyID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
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
// again. A request that is in flight is not stopped, but nobody receives its
// key: the callers that wait for it, and a Resolve that begins after the
// purge, wait until it is over and then ask KMS again. When it fails, the
// callers from before the purge fail with it. Keys that Resolve
// returned earlier are the callers' and are not reached.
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
