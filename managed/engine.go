package managed

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/sealed"
)

// Error classes of the managed Engine, in addition to those of the core.
var (
	// ErrLeaseExpired reports that the permission to use a key set was not
	// confirmed by the metadata store recently enough. Encryption and
	// decryption stop until a Refresh succeeds.
	ErrLeaseExpired = errors.New("managed: key lease expired")
	// ErrStoreUnavailable reports that the metadata store did not confirm
	// the state of every key set: it failed, timed out, or returned a state
	// that was missing, invalid, older than one already seen, or in conflict
	// with it.
	ErrStoreUnavailable = errors.New("managed: key metadata store unavailable")
)

// KeySetState is the state of one key set as the metadata store holds it.
type KeySetState struct {
	// KeyName is the key set.
	KeyName string
	// Revision identifies this state. The store increases it with every
	// change of the rows below — a switch of the current generation, a
	// change of a permission, a revocation, a roll-back — and never lets it
	// go back, also across restarts and restores. The first Revision is at
	// least 1. A Revision leaves room for those that follow: after the
	// highest value a uint64 holds, the state of the key set cannot
	// change any more.
	Revision uint64
	// Versions are the generations of the key set, under the rules of
	// reseal.NewStatic: at most one row sets CanEncrypt and is the current
	// generation; a set without one is read-only. A later Revision contains
	// every generation of the earlier ones, each with the same KeyID;
	// a retired generation stays as a row without permissions. A real key
	// has one limit: rows of the same KeyID in different key sets declare
	// the same MaxEncryptions. A row with CanEncrypt that leaves it 0
	// declares that the key has no limit; one without CanEncrypt that
	// leaves it 0 declares nothing.
	//
	// The limit of a real key never changes, also not to none or from none:
	// another limit needs a new real key. An Engine refuses a state that
	// changes a limit it applied before. It keeps the limits in memory, so
	// a new Engine takes the first state it reads as given: whoever
	// maintains the store preserves the limit across restarts.
	Versions []reseal.KeyMetadata
	// Lease, when positive, shortens the lease of this state below
	// EngineConfig.LeaseDuration. It never lengthens it.
	Lease time.Duration
}

// KeyMetadataStore reads the state of key sets from the place where the
// administrator maintains it.
//
// Load returns the states of the named key sets as one consistent, current
// read of that place — not from a cache, a lagging replica or an earlier
// snapshot. It may leave out a key set it cannot confirm; the Engine then
// keeps that set's state without extending its lease. Load must return when
// ctx ends and be safe for concurrent use. Its errors may carry details of
// the store; the Engine never passes them on.
type KeyMetadataStore interface {
	Load(ctx context.Context, keyNames []string) ([]KeySetState, error)
}

// EngineConfig configures an Engine.
type EngineConfig struct {
	// Store holds the state of the key sets. Required.
	Store KeyMetadataStore
	// Keys resolves the key material of every real key. Required.
	Keys reseal.KeyProvider
	// Consume commits one usage slot of a real key, as in
	// reseal.StaticConfig: it is called only for generations that declare
	// MaxEncryptions. Required also when no key set declares one now,
	// because a later state can. UsageBudget.Consume fits.
	Consume func(ctx context.Context, req reseal.UsageRequest) error
	// KeyNames are the key sets the Engine serves. Required, without
	// duplicates.
	KeyNames []string
	// LeaseDuration is how long a state may be used after the Load that
	// confirmed it was started. Required.
	LeaseDuration time.Duration
	// LoadTimeout bounds one call of Store.Load. Required, and shorter
	// than LeaseDuration.
	LoadTimeout time.Duration
	// PollInterval, when positive, makes the Engine call Refresh in the
	// background about this often. It must be shorter than LeaseDuration.
	// With 0 the caller calls Refresh.
	PollInterval time.Duration
	// MinRevisions holds, for key sets of KeyNames, the lowest Revision
	// the Engine accepts. A lower one is refused like one below a Revision
	// the Engine has seen: NewEngine fails with ErrStoreUnavailable, and a
	// later Refresh confirms nothing.
	//
	// An Engine remembers the Revisions it has seen only while it runs, so
	// a process that starts after the store was restored to an older state
	// would accept that state. To prevent it, keep the Revision that
	// Status reports in a place the restore does not set back, and pass it
	// here at the next start. Required for every key set of KeyNames, with
	// 1 for a key set that has never been read, unless NoMinRevisions is
	// set.
	MinRevisions map[string]uint64
	// Notifier, when set, makes the background polling refresh soon after
	// the state of a key set changed instead of at its next turn. It
	// requires a PollInterval. Optional.
	Notifier KeyNotifier
	// NoMinRevisions states that the Engine accepts every Revision from 1
	// on at its start, so that a store that was restored to an older state
	// is not noticed by a process that starts afterwards. MinRevisions
	// must then be empty.
	NoMinRevisions bool
	// Unbound says what the Engine does with a Scope that
	// reseal.Scope.BoundTo did not build. The zero value,
	// reseal.RefuseUnbound, refuses it: every value is then bound to its
	// record.
	Unbound reseal.UnboundScopes
	// Identities, when set, is asked before a real key ID seals for the
	// first time in this Engine; see [KeyIdentityStore]. One call is
	// bounded by LoadTimeout. Optional.
	Identities KeyIdentityStore
}

// KeyIdentityStore records, for every process that shares it and beyond
// their restarts, which key each real key ID seals with.
//
// The limit of encryptions is counted per real key ID. A key that is
// handed out under two real key IDs has two counts, and seals more values
// than either allows. An Engine notices that for the keys it has sealed
// with itself. With a KeyIdentityStore it also notices a key that another
// process, or an earlier run of this one, sealed with under another real
// key ID, and a real key ID that came with another key there.
//
// The store never sees a key. It sees a fingerprint: HMAC-SHA-256 with the
// real key as the HMAC key over a fixed label. Whoever reads the store
// learns which real key IDs share a key and can test a guess of a key
// against its fingerprint, which is of no use against a key of 256 random
// bits. Keep the store where the usage record is kept, and give only the
// components that hold keys access to it.
type KeyIdentityStore interface {
	// Claim records that keyID has the fingerprint, and succeeds when it
	// is recorded so already. It fails with [ErrKeyIdentityConflict] when
	// keyID is recorded with another fingerprint, or the fingerprint with
	// another real key ID, and records nothing then. A record is never
	// changed or deleted. When Claim fails for any reason, the Engine does
	// not seal with the key.
	Claim(ctx context.Context, keyID string, fingerprint [32]byte) error
}

// ErrKeyIdentityConflict is what a [KeyIdentityStore] reports when a real
// key ID is recorded with another key, or a key with another real key ID.
var ErrKeyIdentityConflict = errors.New("reseal/managed: the real key ID or the key is recorded with another one")

// KeyNotifier tells an Engine that the state of key sets may have changed,
// so that the Engine asks its store before the next poll is due. PostgreSQL
// LISTEN and Redis Pub/Sub are typical sources.
//
// A notification carries nothing: it grants no permission, applies no state
// and extends no lease. All it does is make the Engine call its store, and
// the answer of the store is handled like that of any other Refresh. The
// Engine therefore needs no notification to be correct: when notifications
// arrive twice, late or never, polling and the leases work as without a
// Notifier.
type KeyNotifier interface {
	// Listen subscribes and calls changed for every notification until
	// ctx ends. It also calls changed once every time it has subscribed,
	// because changes made before that moment were not announced. It
	// returns when ctx has ended or when it lost its subscription; the
	// Engine then calls it again, after a wait that grows from 100 ms to
	// at most the poll interval. The wait starts from 100 ms again after
	// a Listen that subscribed and held for a poll interval. The Engine
	// does not read the returned error.
	//
	// changed never blocks and may be called from any goroutine, also
	// after Listen has returned.
	Listen(ctx context.Context, changed func()) error
}

// Engine converts values with key sets whose state it reads from a
// KeyMetadataStore. It offers the operations of reseal.Engine and produces
// and reads the same stored format.
//
// Two limits apply to every key: the usage slots say how often it may still
// encrypt, and the lease says until when the state read from the store may
// be used at all. The lease runs from the start of the Load that confirmed
// the state. Only Refresh extends it; when it has run out, encryption and
// decryption fail with ErrLeaseExpired, whatever slots are left.
//
// The Engine applies a state with a higher Revision as soon as a Refresh
// returns it: from then on no value is sealed under the previous state. It
// never applies a lower Revision.
//
// With a PollInterval the Engine refreshes in the background: each wait is
// between 90% and 100% of the interval, so that processes started together
// spread out, and after a failed Refresh it tries again sooner, backing off
// from 100 ms up to the interval. When a lease is shorter than the interval
// leaves room for — the store can shorten it — the Engine refreshes earlier,
// LoadTimeout before the lease ends; a Refresh by the caller makes it plan
// its wait again. Polling extends nothing by itself; a
// process that cannot reach the store still stops when its lease has run
// out. Call Close to stop the background work.
//
// With a Notifier the poller also refreshes 50 to 100 ms after a
// notification. The delay spreads the processes that were notified
// together, and notifications that arrive during it lead to one Refresh.
// A notification never puts a Refresh off: the delay ends at the latest
// when the wait that was planned before the notification would have ended.
// Notifications bring a Refresh forward at most once per second, so that
// whoever may send them cannot make the Engine load without pause.
// After a failed Refresh, notifications do not bring the next one forward:
// it starts when the back-off ends.
//
// All methods are safe for concurrent use.
type Engine struct {
	cfg  EngineConfig
	now  func() time.Time
	sets map[string]*keySet
	// identity holds which key each real key ID sealed with.
	identity sealed.KeyRegistry

	// limits holds the MaxEncryptions that the applied states ever declared
	// for a real key, 0 for none. A key keeps it for the life of the
	// Engine. Only the holder of refreshing uses it.
	limits map[string]uint64

	// refreshing holds one token: the Refresh that has it runs, the others
	// wait and can give up when their context ends.
	refreshing chan struct{}

	// Background polling and shutdown.
	ctx       context.Context
	cancel    context.CancelFunc
	wait      func(ctx context.Context, d time.Duration) bool
	wake      chan struct{} // a caller's Refresh ended
	notified  chan struct{} // the Notifier reported a change
	polling   sync.WaitGroup
	closed    atomic.Bool
	closeOnce sync.Once
}

// keySet is the local state of one key set.
type keySet struct {
	name string

	// mu orders sealing against state changes: a seal holds the read side
	// from its last check to the end of the local seal, and Refresh takes
	// the write side to replace the state. No I/O happens under it.
	mu         sync.RWMutex
	state      *setState // nil only before the first Load
	leaseUntil time.Time
	// highest is the highest Revision the store ever returned for the key
	// set in a valid state, applied or refused. Nothing below it is
	// accepted.
	highest uint64
	// floor is the lowest Revision the configuration accepts.
	floor uint64
	// conflict is set when the store returned a state that contradicts the
	// applied one: the same Revision with other content, or a higher
	// Revision that drops a known generation or maps it to another real
	// key. Writing stops until a Revision above highest arrives without a
	// contradiction.
	conflict bool
}

// setState is one validated KeySetState. It is never modified.
type setState struct {
	revision uint64
	versions map[uint32]reseal.KeyMetadata
	current  uint32 // 0 when the set is read-only
	lease    time.Duration
}

// NewEngine validates cfg, loads the state of every key set from the store
// and returns an Engine. It fails with ErrInvalidConfig for a malformed
// configuration and with ErrStoreUnavailable when the store does not confirm
// a valid state for every key set. It neither resolves keys nor consumes
// usage slots. ctx bounds this first load only.
func NewEngine(ctx context.Context, cfg EngineConfig) (*Engine, error) {
	return newEngine(ctx, cfg, time.Now, waitFor)
}

// waitFor waits for d and reports true, or reports false when ctx ends first.
func waitFor(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func newEngine(ctx context.Context, cfg EngineConfig, now func() time.Time, wait func(context.Context, time.Duration) bool) (*Engine, error) {
	e, err := prepareEngine(cfg, now, wait)
	if err != nil {
		return nil, err
	}
	if _, err := e.refresh(ctx); err != nil {
		return nil, err
	}
	e.start()
	return e, nil
}

// prepareEngine validates cfg and returns an Engine that has read no state
// and runs no background work yet.
func prepareEngine(cfg EngineConfig, now func() time.Time, wait func(context.Context, time.Duration) bool) (*Engine, error) {
	switch {
	case cfg.Store == nil:
		return nil, fmt.Errorf("%w: store is nil", ErrInvalidConfig)
	case cfg.Keys == nil:
		return nil, fmt.Errorf("%w: keys is nil", ErrInvalidConfig)
	case cfg.Consume == nil:
		return nil, fmt.Errorf("%w: consume is nil", ErrInvalidConfig)
	case len(cfg.KeyNames) == 0:
		return nil, fmt.Errorf("%w: no key names", ErrInvalidConfig)
	case cfg.LeaseDuration <= 0:
		return nil, fmt.Errorf("%w: lease duration must be positive", ErrInvalidConfig)
	case cfg.LoadTimeout <= 0 || cfg.LoadTimeout >= cfg.LeaseDuration:
		return nil, fmt.Errorf("%w: load timeout must be positive and shorter than the lease duration", ErrInvalidConfig)
	case cfg.PollInterval < 0 || cfg.PollInterval >= cfg.LeaseDuration:
		return nil, fmt.Errorf("%w: poll interval must be shorter than the lease duration and not negative", ErrInvalidConfig)
	case cfg.NoMinRevisions && len(cfg.MinRevisions) > 0:
		return nil, fmt.Errorf("%w: min revisions are given together with no min revisions", ErrInvalidConfig)
	case !cfg.Unbound.Valid():
		return nil, fmt.Errorf("%w: unknown policy for unbound scopes", ErrInvalidConfig)
	case cfg.Notifier != nil && cfg.PollInterval == 0:
		return nil, fmt.Errorf("%w: a notifier requires a poll interval", ErrInvalidConfig)
	}
	e := &Engine{cfg: cfg, now: now, wait: wait, sets: make(map[string]*keySet, len(cfg.KeyNames)), limits: make(map[string]uint64), refreshing: make(chan struct{}, 1), wake: make(chan struct{}, 1), notified: make(chan struct{}, 1)}
	e.cfg.KeyNames = append([]string(nil), cfg.KeyNames...)
	for i, name := range e.cfg.KeyNames {
		if !sealed.ValidName(name) {
			return nil, fmt.Errorf("%w: key names[%d] must be 1 to %d bytes of valid UTF-8", ErrInvalidConfig, i, sealed.MaxNameSize)
		}
		if _, dup := e.sets[name]; dup {
			return nil, fmt.Errorf("%w: key names[%d] is a duplicate", ErrInvalidConfig, i)
		}
		floor, anchored := cfg.MinRevisions[name]
		switch {
		case cfg.NoMinRevisions:
		case !anchored:
			return nil, fmt.Errorf("%w: min revisions has no entry for key names[%d]: pass the Revision of Status from the last run, or 1 for a key set that was never read", ErrInvalidConfig, i)
		case floor == 0:
			return nil, fmt.Errorf("%w: the min revision of key names[%d] is 0: Revisions begin at 1", ErrInvalidConfig, i)
		}
		e.sets[name] = &keySet{name: name, floor: floor}
	}
	for name := range cfg.MinRevisions {
		if _, ok := e.sets[name]; !ok {
			return nil, fmt.Errorf("%w: min revisions names a key set that is not in key names", ErrInvalidConfig)
		}
	}
	// The Engine keeps no reference to the caller's map.
	e.cfg.MinRevisions = nil
	return e, nil
}

// start begins the background work. It runs on a context of its own: it
// must outlive the ctx of the first load and end with Close.
func (e *Engine) start() {
	e.ctx, e.cancel = context.WithCancel(context.Background())
	if e.cfg.PollInterval > 0 {
		e.polling.Add(1)
		go e.poll()
	}
	if e.cfg.Notifier != nil {
		e.polling.Add(1)
		go e.listen()
	}
}

// notify is the changed function of the Notifier: it asks the poller for a
// Refresh. Requests that the poller has not taken up yet count as one.
func (e *Engine) notify() {
	select {
	case e.notified <- struct{}{}:
	default:
	}
}

// listen keeps the Notifier subscribed until Close. A Listen that returns
// is called again after a back-off. The back-off starts over once a Listen
// has reported a notification, which it does when it has subscribed, and
// has then held for a poll interval: a subscription that is lost again and
// again right after it began would otherwise cause a Load each time.
func (e *Engine) listen() {
	defer e.polling.Done()
	failures := 0
	for {
		start := e.now()
		if e.listenOnce() && e.now().Sub(start) >= e.cfg.PollInterval {
			failures = 0
		}
		// Checked on its own: a wait that ends together with Close may
		// report either, and the Notifier is not called after Close.
		if e.ctx.Err() != nil {
			return
		}
		if !e.wait(e.ctx, min(backoff(failures), e.cfg.PollInterval)) {
			return
		}
		failures++
	}
}

// listenOnce calls the Notifier once and reports whether it delivered a
// notification. A panic of the Notifier counts as a lost subscription.
func (e *Engine) listenOnce() (delivered bool) {
	var seen atomic.Bool
	defer func() {
		_ = recover()
		delivered = seen.Load()
	}()
	_ = e.cfg.Notifier.Listen(e.ctx, func() {
		seen.Store(true)
		e.notify()
	})
	return
}

// notifyDelay is how long the poller waits between a notification and its
// Refresh: 50 to 100 ms.
func notifyDelay() time.Duration {
	return notifyDelayMax/2 + rand.N(notifyDelayMax/2+1)
}

const notifyDelayMax = 100 * time.Millisecond

// notifyInterval is the shortest time between two Refreshes that
// notifications brought forward. It bounds the load a stream of
// notifications puts on the store.
const notifyInterval = time.Second

// poll refreshes until Close. After a success it waits for 90% to 100% of
// the poll interval; after a failure it waits for a back-off that grows
// with consecutive failures and never exceeds the poll interval. Neither
// wait runs past the point where the next Load must start to renew the
// lease that ends first.
func (e *Engine) poll() {
	defer e.polling.Done()
	failures := 0
	// notifiedAt is when the last Refresh that a notification brought
	// forward started.
	var notifiedAt time.Time
	for {
		byNotification := false
		d := e.cfg.PollInterval - rand.N(e.cfg.PollInterval/10+1)
		if failures > 0 {
			d = min(backoff(failures-1), e.cfg.PollInterval)
		}
		if limit, ok := e.renewWithin(); ok {
			d = min(d, limit-rand.N(limit/10+1))
		}
		// The Refresh that is planned now starts no later than this,
		// whatever arrives meanwhile.
		deadline := e.now().Add(d)
		switch e.waitOrWake(d, true) {
		case waitClosed:
			return
		case waitWoken:
			// A Refresh of a caller changed the leases: plan again.
			continue
		case waitNotified:
			// A notification brings the Refresh forward and never puts
			// it off: the delay ends with the planned wait at the
			// latest. Notifications that arrive during the delay are
			// answered by the Refresh that follows it.
			delay := notifyDelay()
			// Whoever may send on the notifier's channel must not make
			// the Engine load as fast as the store answers: notifications
			// bring a Refresh forward once per notifyInterval.
			if since := e.now().Sub(notifiedAt); !notifiedAt.IsZero() && since < notifyInterval {
				delay = max(delay, notifyInterval-since)
			}
			delay = min(delay, deadline.Sub(e.now()))
			byNotification = delay < deadline.Sub(e.now())
			if failures > 0 {
				// The store is failing: a notification does not cut the
				// back-off short, or a stream of them would keep up the
				// load that the back-off is there to take away.
				delay = deadline.Sub(e.now())
			}
			// The Refresh starts at this time. A caller's Refresh that
			// changes the leases meanwhile can bring it forward, so
			// that it still starts in time for the lease that ends
			// first; notifications that arrive meanwhile change nothing.
			at := e.now().Add(delay)
			for at.After(e.now()) {
				woken := e.waitOrWake(at.Sub(e.now()), false)
				if woken == waitClosed {
					return
				}
				if woken != waitWoken {
					break
				}
				if limit, ok := e.renewWithin(); ok {
					if renew := e.now().Add(limit - rand.N(limit/10+1)); renew.Before(at) {
						at = renew
					}
				}
			}
			select {
			case <-e.notified:
			default:
			}
		}
		if byNotification {
			notifiedAt = e.now()
		}
		if _, err := e.refresh(e.ctx); err != nil {
			failures++
		} else {
			failures = 0
		}
	}
}

const (
	waitElapsed = iota
	waitWoken
	waitNotified
	waitClosed
)

// waitOrWake waits for d, until a caller's Refresh wakes the poller, until
// a notification when the caller listens for notifications, or until Close.
func (e *Engine) waitOrWake(d time.Duration, notifications bool) int {
	ctx, cancel := context.WithCancel(e.ctx)
	woken, notified, stop, done := false, false, make(chan struct{}), make(chan struct{})
	changes := e.notified
	if !notifications {
		// A nil channel is never ready: a notification stays where it
		// is, for the Refresh that follows.
		changes = nil
	}
	go func() {
		defer close(done)
		select {
		case <-changes:
			notified = true
			cancel()
		case <-e.wake:
			woken = true
			cancel()
		case <-stop:
		}
	}()
	elapsed := e.wait(ctx, d)
	close(stop)
	<-done
	cancel()
	switch {
	case e.ctx.Err() != nil:
		return waitClosed
	case elapsed:
		// A wake-up or a notification that came with the end of the wait
		// needs no second step: the poller refreshes now.
		return waitElapsed
	case notified:
		return waitNotified
	case woken:
		return waitWoken
	}
	return waitClosed
}

// minRenewWait keeps the poller from spinning when a lease is about as
// short as a Load takes.
const minRenewWait = 100 * time.Millisecond

// renewWithin returns how long the poller may wait at most so that the next
// Load can renew the lease that ends first: until LoadTimeout before its
// end, so that a Load that takes its whole timeout still ends in time.
// When less than LoadTimeout is left, it is half of what is left. Neither
// is below minRenewWait. It reports false when no lease is running; the
// back-off then sets the pace.
func (e *Engine) renewWithin() (time.Duration, bool) {
	now := e.now()
	var left time.Duration
	for _, set := range e.sets {
		set.mu.RLock()
		d := set.leaseUntil.Sub(now)
		running := set.state != nil && set.fresh(now)
		set.mu.RUnlock()
		if running && (left == 0 || d < left) {
			left = d
		}
	}
	if left <= 0 {
		return 0, false
	}
	if budget := left - e.cfg.LoadTimeout; budget > 0 {
		return max(budget, minRenewWait), true
	}
	return max(left/2, minRenewWait), true
}

// Close stops the background polling, ends the Notifier's Listen through
// its context, and waits for both and for a Load in flight to end.
// Afterwards every operation and Refresh fail with ErrClosed. A call that is
// waiting for a key or a usage slot fails with ErrClosed when its wait ends:
// it returns no plaintext and spends no further slot. A call that already
// has its key and its slot may still complete after Close returned. Every
// call of Close
// waits for the same shutdown. Close does not close the store, the key
// provider or the supplier of Consume.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.closed.Store(true)
		e.cancel()
		e.polling.Wait()
		// A Refresh of a caller that is in flight ends before Close returns.
		e.refreshing <- struct{}{}
		<-e.refreshing
	})
	return nil
}

// Refresh loads the state of all key sets from the store once and applies
// what it returns:
//
//   - a state with a higher Revision replaces the local one, and its lease
//     starts;
//   - the same Revision with the same content extends the lease;
//   - a Revision below the highest one seen, an invalid state and a missing
//     key set change nothing and extend nothing;
//   - neither does a state that would leave the key sets with different
//     limits for one real key: against another state of this answer, or
//     against the state that stays applied for a key set whose answer is
//     missing, outdated or refused;
//   - nor does a state that changes the limit this Engine applied for a real
//     key before, to another one, to none or from none. A row that only
//     decrypts may leave the limit out; the key keeps it. Another limit
//     needs a new real key;
//   - a state that contradicts the applied one — the same Revision with
//     other content, or a higher Revision in which a generation the Engine
//     knows is missing or names another real key — is not applied and stops
//     encryption for the key set until a still higher Revision arrives
//     without a contradiction. A generation keeps its real key for good and
//     never leaves its key set: to retire it, the administrator clears its
//     permissions. Otherwise values of one generation could need different
//     keys.
//
// A lease runs from the moment Refresh started the Load, so a slow answer
// does not lengthen it. A state whose lease has already run out when the
// answer is applied still replaces an older one, but does not count as
// confirmed.
//
// Refresh returns nil when every key set was confirmed, ErrStoreUnavailable
// otherwise, and the context's error when ctx ended. Each key set is handled
// on its own: those that were confirmed are updated and extended also when
// Refresh returns an error for another. Calls are serialized, also with the
// background polling; a call that waits for another one returns when its
// ctx ends.
func (e *Engine) Refresh(ctx context.Context) error {
	renewed, err := e.refresh(ctx)
	// A lease changed, maybe of only some key sets: a poller plans its wait
	// again. A call that renewed no lease — the store failed, or the call
	// ended first — leaves the poller's plan alone, so that it cannot put
	// off the next poll.
	if renewed {
		select {
		case e.wake <- struct{}{}:
		default:
		}
	}
	return err
}

// refresh is Refresh; it also reports whether it renewed the lease of at
// least one key set.
func (e *Engine) refresh(ctx context.Context) (renewed bool, err error) {
	select {
	case e.refreshing <- struct{}{}:
	case <-ctx.Done():
		return false, contextError(ctx)
	}
	defer func() { <-e.refreshing }()
	if e.closed.Load() {
		return false, ErrClosed
	}
	if err := contextError(ctx); err != nil {
		return false, err
	}
	start := e.now()
	states, ok := e.load(ctx)
	if err := contextError(ctx); err != nil {
		return false, err
	}
	if e.closed.Load() {
		return false, ErrClosed
	}
	if !ok {
		return false, fmt.Errorf("%w: load failed", ErrStoreUnavailable)
	}
	// A key set that appears twice is not confirmed: which one is right is
	// unknown.
	seen := make(map[string]int, len(states))
	for _, st := range states {
		seen[st.KeyName]++
	}
	answered := make(map[*keySet]*setState, len(states))
	for i := range states {
		set := e.sets[states[i].KeyName]
		if set == nil || seen[states[i].KeyName] != 1 {
			continue
		}
		if next, ok := validate(&states[i]); ok {
			answered[set] = next
		}
	}
	disputed := e.disputedSets(answered)
	confirmed := 0
	for set, next := range answered {
		// A state that would bring two limits for one real key into
		// effect is not confirmed: which limit is right is unknown.
		if disputed[set] {
			continue
		}
		if set.apply(next, start, e.now, e.cfg.LeaseDuration) {
			confirmed++
		}
		e.keepLimits(set)
	}
	if confirmed != len(e.sets) {
		return confirmed > 0, fmt.Errorf("%w: %d of %d key sets confirmed", ErrStoreUnavailable, confirmed, len(e.sets))
	}
	return true, nil
}

// declaresLimit reports whether a row says what the limit of its real key
// is. A row that may encrypt does also when MaxEncryptions is 0, none; any
// other row without a limit says nothing.
func declaresLimit(meta reseal.KeyMetadata) bool {
	return meta.MaxEncryptions != 0 || meta.CanEncrypt
}

// keepLimits records the limits that the applied state of set declares.
func (e *Engine) keepLimits(set *keySet) {
	set.mu.RLock()
	st := set.state
	set.mu.RUnlock()
	if st == nil {
		return
	}
	for _, meta := range st.versions {
		if declaresLimit(meta) {
			e.limits[meta.KeyID] = meta.MaxEncryptions
		}
	}
}

// disputedSets returns the key sets whose answered state must not take
// effect, because the key sets would then declare more than one limit for a
// real key, or another one than before.
//
// What counts is the state each key set would hold after this Refresh: the
// answered state where it would be applied or extended, and the applied
// state everywhere else, also for an answer that is outdated or
// contradicts. Leaving an answer out brings the applied state of its key
// set back into the comparison, where it can dispute another answer; the
// comparison is therefore repeated until no answer is left out anymore. A
// key set whose state was part of a dispute in any round is not confirmed.
//
// Refresh calls are serialized, so the applied states do not change
// meanwhile.
func (e *Engine) disputedSets(answered map[*keySet]*setState) map[*keySet]bool {
	effective := make(map[*keySet]*setState, len(answered))
	for set, next := range answered {
		set.mu.RLock()
		verdict := set.judge(next)
		set.mu.RUnlock()
		if verdict == answerReplaces || verdict == answerSame {
			effective[set] = next
		}
	}
	var disputed map[*keySet]bool
	for {
		keys := e.disputedKeys(effective)
		if len(keys) == 0 {
			return disputed
		}
		more := false
		for set, next := range effective {
			if next.names(keys) {
				if disputed == nil {
					disputed = make(map[*keySet]bool)
				}
				disputed[set] = true
				delete(effective, set)
				more = true
			}
		}
		if !more {
			// Only applied states dispute each other. Refresh never
			// leaves them so.
			return disputed
		}
	}
}

// disputedKeys returns the real keys for which the key sets declare more
// than one limit, as reseal.NewStatic refuses them in one ledger, or another
// limit than an applied state declared before. It reads the given state of a
// key set, or the applied one where none is given.
func (e *Engine) disputedKeys(answered map[*keySet]*setState) map[string]struct{} {
	declared := make(map[string]uint64)
	var disputed map[string]struct{}
	for _, set := range e.sets {
		st := answered[set]
		if st == nil {
			set.mu.RLock()
			st = set.state
			set.mu.RUnlock()
		}
		if st == nil {
			continue
		}
		for _, meta := range st.versions {
			if !declaresLimit(meta) {
				continue
			}
			other, ok := declared[meta.KeyID]
			if !ok {
				other, ok = e.limits[meta.KeyID]
			}
			if ok && other != meta.MaxEncryptions {
				if disputed == nil {
					disputed = make(map[string]struct{})
				}
				disputed[meta.KeyID] = struct{}{}
			}
			declared[meta.KeyID] = meta.MaxEncryptions
		}
	}
	return disputed
}

// names reports whether st has a generation of one of the real keys.
func (st *setState) names(keyIDs map[string]struct{}) bool {
	for _, meta := range st.versions {
		if _, ok := keyIDs[meta.KeyID]; ok {
			return true
		}
	}
	return false
}

// load calls the store once. It reports false when the store failed,
// panicked or answered after the timeout.
func (e *Engine) load(ctx context.Context) (states []KeySetState, ok bool) {
	defer func() {
		if recover() != nil {
			states, ok = nil, false
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, e.cfg.LoadTimeout)
	defer cancel()
	if e.ctx != nil {
		// Close ends a Load in flight.
		stop := context.AfterFunc(e.ctx, cancel)
		defer stop()
	}
	states, err := e.cfg.Store.Load(ctx, append([]string(nil), e.cfg.KeyNames...))
	if err != nil || ctx.Err() != nil {
		return nil, false
	}
	return states, true
}

// What an answered state is to a key set.
const (
	// answerOutdated: below the highest Revision seen. That is also the
	// applied Revision once a higher one was refused: an older answer
	// must not clear that conflict.
	answerOutdated = iota
	// answerReplaces: a higher Revision without a contradiction.
	answerReplaces
	// answerSame: the applied state again.
	answerSame
	// answerContradicts: a higher Revision that breaks the history of the
	// applied state, or the highest Revision with other content than the
	// applied state or after it was refused.
	answerContradicts
)

// judge says what next is to the key set. The caller holds mu.
func (s *keySet) judge(next *setState) int {
	switch {
	case next.revision < s.highest || next.revision < s.floor:
		return answerOutdated
	case next.revision > s.highest:
		if s.state != nil && next.contradicts(s.state) {
			return answerContradicts
		}
		return answerReplaces
	case s.conflict || !next.equal(s.state):
		return answerContradicts
	}
	return answerSame
}

// apply handles one validated state read by a Load that started at start.
// It reports whether the state confirmed the key set. It reads now once it
// holds the lock, so that time spent waiting for the lock counts against
// the lease.
func (s *keySet) apply(next *setState, start time.Time, now func() time.Time, leaseDuration time.Duration) bool {
	lease := leaseDuration
	if next.lease > 0 && next.lease < lease {
		lease = next.lease
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch s.judge(next) {
	case answerOutdated:
		return false
	case answerContradicts:
		s.highest = max(s.highest, next.revision)
		s.conflict = true
		return false
	case answerReplaces:
		// From here on nothing is sealed under the previous state: seals
		// hold the read side of mu from their last check on.
		s.highest = next.revision
		s.state = next
		s.conflict = false
	}
	s.leaseUntil = start.Add(lease)
	// A slow Load can use up the whole lease. The state is in place, but
	// the key set is not confirmed.
	return s.fresh(now())
}

// contradicts reports whether st breaks the history of prev: a generation
// that prev knows is missing in st or names another real key there. A
// generation that could disappear could come back with another key, and the
// Engine would not notice.
func (st *setState) contradicts(prev *setState) bool {
	for version, old := range prev.versions {
		if meta, ok := st.versions[version]; !ok || meta.KeyID != old.KeyID {
			return true
		}
	}
	return false
}

// validate checks a state under the rules of reseal.NewStatic for one key
// set and copies it.
func validate(in *KeySetState) (*setState, bool) {
	if in.Revision == 0 || in.Lease < 0 {
		return nil, false
	}
	st := &setState{revision: in.Revision, versions: make(map[uint32]reseal.KeyMetadata, len(in.Versions)), lease: in.Lease}
	keyIDs := make(map[string]struct{}, len(in.Versions))
	for _, meta := range in.Versions {
		if meta.KeyName != in.KeyName || meta.KeyID == "" || meta.Version == 0 || meta.MaxEncryptions > sealed.MaxEncryptionsPerKey {
			return nil, false
		}
		if _, dup := st.versions[meta.Version]; dup {
			return nil, false
		}
		if _, dup := keyIDs[meta.KeyID]; dup {
			return nil, false
		}
		if meta.CanEncrypt {
			if !meta.CanDecrypt || meta.ExpiresAt.IsZero() || st.current != 0 {
				return nil, false
			}
			st.current = meta.Version
		}
		// The deadline is a wall-clock instant, as in the core.
		meta.ExpiresAt = meta.ExpiresAt.Round(0)
		st.versions[meta.Version] = meta
		keyIDs[meta.KeyID] = struct{}{}
	}
	return st, true
}

func (st *setState) equal(other *setState) bool {
	if st.revision != other.revision || st.current != other.current || st.lease != other.lease || len(st.versions) != len(other.versions) {
		return false
	}
	for version, a := range st.versions {
		b, ok := other.versions[version]
		if !ok || a.KeyID != b.KeyID || a.CanEncrypt != b.CanEncrypt || a.CanDecrypt != b.CanDecrypt ||
			a.MaxEncryptions != b.MaxEncryptions || !a.ExpiresAt.Equal(b.ExpiresAt) {
			return false
		}
	}
	return true
}

// fresh reports whether the lease is still running. The caller holds mu.
//
// It compares the monotonic clock readings, which a change of the wall clock
// does not move, and also the wall-clock readings, so that time a suspended
// machine did not count on its monotonic clock still ends the lease.
func (s *keySet) fresh(now time.Time) bool {
	return now.Before(s.leaseUntil) && now.Round(0).Before(s.leaseUntil.Round(0))
}

var errStateChanged = errors.New("managed: state changed")

// writable returns the state and the current row for sealing at now, or
// the reason why sealing is not allowed. With a non-nil want it fails with
// errStateChanged unless want is still the state. The caller holds mu.
func (s *keySet) writable(now time.Time, want *setState) (*setState, reseal.KeyMetadata, error) {
	if want != nil && s.state != want {
		return nil, reseal.KeyMetadata{}, errStateChanged
	}
	switch {
	case !s.fresh(now):
		return nil, reseal.KeyMetadata{}, fmt.Errorf("%w: key set state not confirmed in time", ErrLeaseExpired)
	case s.conflict:
		return nil, reseal.KeyMetadata{}, fmt.Errorf("%w: the store returned a state that contradicts the applied one", reseal.ErrKeyUnavailable)
	case s.state.current == 0:
		return nil, reseal.KeyMetadata{}, fmt.Errorf("%w: key set has no encryption key", reseal.ErrKeyUnavailable)
	}
	meta := s.state.versions[s.state.current]
	if !now.Before(meta.ExpiresAt) {
		return nil, reseal.KeyMetadata{}, fmt.Errorf("%w: generation %d", reseal.ErrEncryptionExpired, meta.Version)
	}
	return s.state, meta, nil
}

// readable returns the row of generation for opening at now. The caller
// holds mu.
func (s *keySet) readable(now time.Time, generation uint32) (reseal.KeyMetadata, error) {
	if !s.fresh(now) {
		return reseal.KeyMetadata{}, fmt.Errorf("%w: key set state not confirmed in time", ErrLeaseExpired)
	}
	meta, ok := s.state.versions[generation]
	if !ok {
		return reseal.KeyMetadata{}, fmt.Errorf("%w: unknown generation %d", reseal.ErrKeyUnavailable, generation)
	}
	if !meta.CanDecrypt {
		return reseal.KeyMetadata{}, fmt.Errorf("%w: generation %d is not allowed to decrypt", reseal.ErrKeyUnavailable, generation)
	}
	return meta, nil
}

// KeySetStatus describes the local state of a key set, for monitoring.
type KeySetStatus struct {
	// Revision is the Revision of the applied state.
	Revision uint64
	// CurrentVersion is the generation used for encryption, or 0 when the
	// key set is read-only.
	CurrentVersion uint32
	// LeaseUntil is when the lease of the applied state ends unless a
	// Refresh extends it.
	LeaseUntil time.Time
	// Conflict reports that the store returned a state that contradicts
	// the applied one, and that encryption is stopped.
	Conflict bool
}

// Status returns the local state of the key set keyName. It reports false
// for a key set the Engine does not serve.
func (e *Engine) Status(keyName string) (KeySetStatus, bool) {
	set := e.sets[keyName]
	if set == nil {
		return KeySetStatus{}, false
	}
	set.mu.RLock()
	defer set.mu.RUnlock()
	return KeySetStatus{
		Revision: set.state.revision, CurrentVersion: set.state.current,
		LeaseUntil: set.leaseUntil, Conflict: set.conflict,
	}, true
}

// For binds scope to the Engine and returns a Cipher that offers the same
// four operations without a Scope argument. It fails with
// reseal.ErrInvalidScope when the ID or KeyName is malformed or the Engine
// does not serve the key set, and with ErrClosed after Close.
func (e *Engine) For(scope reseal.Scope) (*Cipher, error) {
	if _, err := e.lookup(scope, false); err != nil {
		return nil, err
	}
	return &Cipher{engine: e, scope: scope}, nil
}

// Encrypt seals plaintext under scope with the current generation of its key
// set, as reseal.Engine.Encrypt does. It consumes one usage slot immediately
// before sealing.
//
// When a Refresh replaces the state while Encrypt waits for the key or for a
// slot, Encrypt starts over with the new state, also when the previous key
// could not be resolved or had no slot left; a slot already taken for the
// previous key stays spent.
//
// Errors: those of reseal.Engine.Encrypt, and ErrLeaseExpired.
func (e *Engine) Encrypt(ctx context.Context, scope reseal.Scope, plaintext []byte) ([]byte, error) {
	set, err := e.lookup(scope, true)
	if err != nil {
		return nil, err
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if len(plaintext) > sealed.MaxPlaintextSize {
		return nil, fmt.Errorf("%w: plaintext is longer than %d bytes", reseal.ErrInvalidLength, sealed.MaxPlaintextSize)
	}
	return e.seal(ctx, scope, set, plaintext)
}

// Decrypt authenticates ciphertext under scope and returns the plaintext, as
// reseal.Engine.Decrypt does. It consumes no usage slot and works after the
// encryption deadline of the key, but not after the lease has run out.
//
// Errors: those of reseal.Engine.Decrypt, and ErrLeaseExpired.
func (e *Engine) Decrypt(ctx context.Context, scope reseal.Scope, ciphertext []byte) ([]byte, error) {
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
// than the current one, as reseal.Engine.NeedsRotation does: a candidate
// check on the unauthenticated header.
//
// Errors: those of reseal.Engine.NeedsRotation, and ErrLeaseExpired.
func (e *Engine) NeedsRotation(ctx context.Context, scope reseal.Scope, ciphertext []byte) (bool, error) {
	set, err := e.lookup(scope, false)
	if err != nil {
		return false, err
	}
	if err := contextError(ctx); err != nil {
		return false, err
	}
	generation, err := sealed.ParseHeader(ciphertext)
	if err != nil {
		return false, classified(err)
	}
	set.mu.RLock()
	defer set.mu.RUnlock()
	if _, err := set.readable(e.now(), generation); err != nil {
		return false, err
	}
	if set.state.current == 0 {
		return false, fmt.Errorf("%w: key set has no encryption key", reseal.ErrKeyUnavailable)
	}
	return generation != set.state.current, nil
}

// Reencrypt authenticates ciphertext under scope and seals its plaintext
// again with the current generation, as reseal.Engine.Reencrypt does.
//
// Errors: those of Decrypt and Encrypt.
func (e *Engine) Reencrypt(ctx context.Context, scope reseal.Scope, ciphertext []byte) ([]byte, error) {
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
func (e *Engine) lookup(scope reseal.Scope, sealing bool) (*keySet, error) {
	if e.closed.Load() {
		return nil, ErrClosed
	}
	if !sealed.ValidName(scope.ID) {
		return nil, fmt.Errorf("%w: ID must be 1 to %d bytes of valid UTF-8", reseal.ErrInvalidScope, sealed.MaxNameSize)
	}
	if !e.cfg.Unbound.Allows(scope, sealing) {
		return nil, fmt.Errorf("%w: the scope is not bound to a record: build it with BoundTo", reseal.ErrInvalidScope)
	}
	if !sealed.ValidName(scope.KeyName) {
		return nil, fmt.Errorf("%w: key name must be 1 to %d bytes of valid UTF-8", reseal.ErrInvalidScope, sealed.MaxNameSize)
	}
	set, ok := e.sets[scope.KeyName]
	if !ok {
		return nil, fmt.Errorf("%w: key name is not served by this engine", reseal.ErrInvalidScope)
	}
	return set, nil
}

// aead resolves the key and builds the AEAD, for sealing new values or for
// opening only. It re-checks ctx because Resolve may wait.
//
// usable reports whether the provider still allows the key; it is nil when
// the provider sets no end to that.
func (e *Engine) aead(ctx context.Context, meta reseal.KeyMetadata, sealing bool) (aead *sealed.AEAD, usable func() bool, err error) {
	var key [32]byte
	if revoke, ok := e.cfg.Keys.(reseal.RevocableKeyProvider); ok && sealing {
		key, usable, err = revoke.ResolveRevocable(ctx, meta.KeyID)
	} else {
		key, err = e.cfg.Keys.Resolve(ctx, meta.KeyID)
	}
	defer clear(key[:])
	if cerr := contextError(ctx); cerr != nil {
		return nil, nil, cerr
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: key provider failed", reseal.ErrKeyUnavailable)
	}
	build := sealed.NewAEAD
	if sealing {
		build = sealed.NewSealingAEAD
	}
	aead, err = build(&key)
	if err != nil {
		return nil, nil, classified(err)
	}
	if sealing {
		// One count of encryptions per real key ID is one count per
		// key only while every ID has a key of its own.
		if err := e.identify(ctx, meta.KeyID, &key); err != nil {
			return nil, nil, err
		}
	}
	return aead, usable, nil
}

// identify checks that keyID seals with the key it sealed with before, and
// no other real key ID with it: in this Engine, and in the store of
// identities when one is configured. The store is asked once per real key
// ID, before the pair is recorded here; a pair it refuses, or cannot
// confirm, is not recorded and is asked for again by the next call.
func (e *Engine) identify(ctx context.Context, keyID string, key *[32]byte) error {
	print := sealed.Fingerprint(key)
	known, err := e.identity.Known(keyID, print)
	if err != nil {
		return classified(err)
	}
	if known {
		return nil
	}
	// A contradiction this Engine can see needs no question to the store.
	if e.cfg.Identities != nil {
		claim, cancel := context.WithTimeout(ctx, e.cfg.LoadTimeout)
		err := e.claim(claim, keyID, print)
		// A store that does not end with its context may confirm after
		// LoadTimeout; such an answer is not used.
		late := claim.Err() != nil
		cancel()
		if cerr := contextError(ctx); cerr != nil {
			return cerr
		}
		if err != nil || late {
			return fmt.Errorf("%w: the identity of the real key is not confirmed", reseal.ErrKeyUnavailable)
		}
	}
	return classified(e.identity.Record(keyID, print))
}

// claim calls the store of identities; a panic of the store is a failure.
func (e *Engine) claim(ctx context.Context, keyID string, print [32]byte) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("the store of identities panicked")
		}
	}()
	return e.cfg.Identities.Claim(ctx, keyID, print)
}

// sealAttempts bounds how often one call starts over because the state was
// replaced, or the key provider's permission for the key ended, while it
// waited. Both are rare; hitting the bound means the store is switching
// continuously or the provider keeps withdrawing the key.
const sealAttempts = 3

// errKeyLapsed reports inside the package that the provider no longer
// allowed the key when the value was about to be sealed.
var errKeyLapsed = errors.New("reseal/managed: the key is no longer usable")

func (e *Engine) seal(ctx context.Context, scope reseal.Scope, set *keySet, plaintext []byte) ([]byte, error) {
	lapsed := false
	for range sealAttempts {
		out, err := e.sealOnce(ctx, scope, set, plaintext)
		if lapsed = errors.Is(err, errKeyLapsed); !lapsed && !errors.Is(err, errStateChanged) {
			return out, err
		}
	}
	if lapsed {
		return nil, fmt.Errorf("%w: the key provider withdrew the key before the seal", reseal.ErrKeyUnavailable)
	}
	return nil, fmt.Errorf("%w: the key set state kept changing", reseal.ErrKeyUnavailable)
}

// check is writable under the read lock, plus the state of ctx.
func (e *Engine) check(ctx context.Context, set *keySet, want *setState) (*setState, reseal.KeyMetadata, error) {
	if e.closed.Load() {
		return nil, reseal.KeyMetadata{}, ErrClosed
	}
	if err := contextError(ctx); err != nil {
		return nil, reseal.KeyMetadata{}, err
	}
	set.mu.RLock()
	defer set.mu.RUnlock()
	return set.writable(e.now(), want)
}

func (e *Engine) sealOnce(ctx context.Context, scope reseal.Scope, set *keySet, plaintext []byte) ([]byte, error) {
	state, meta, err := e.check(ctx, set, nil)
	if err != nil {
		return nil, err
	}
	aead, usable, err := e.aead(ctx, meta, true)
	if err != nil {
		// Resolve may have waited, and Close may have ended it.
		if e.closed.Load() {
			return nil, ErrClosed
		}
		// A failure of a key that was replaced meanwhile says nothing about
		// the new one: start over.
		if contextError(ctx) == nil && e.replaced(set, state) {
			return nil, errStateChanged
		}
		return nil, err
	}
	// Resolve may have waited: check again before spending a slot.
	if _, _, err := e.check(ctx, set, state); err != nil {
		return nil, err
	}
	// A generation without a limit takes no slot.
	if meta.MaxEncryptions != 0 {
		if err := e.cfg.Consume(ctx, reseal.UsageRequest{KeyID: meta.KeyID, MaxEncryptions: meta.MaxEncryptions}); err != nil {
			if e.closed.Load() {
				return nil, ErrClosed
			}
			if cerr := contextError(ctx); cerr != nil {
				return nil, cerr
			}
			// Likewise for a slot of a key that was replaced meanwhile.
			if e.replaced(set, state) {
				return nil, errStateChanged
			}
			return nil, fmt.Errorf("%w: generation %d", reseal.ErrUsageDenied, meta.Version)
		}
	}
	// Consume may have waited: the slot is spent. Under the read lock the
	// state cannot be replaced, so the last check and the seal belong to
	// the same state.
	if e.closed.Load() {
		return nil, ErrClosed
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	set.mu.RLock()
	defer set.mu.RUnlock()
	if e.closed.Load() {
		return nil, ErrClosed
	}
	if _, _, err := set.writable(e.now(), state); err != nil {
		return nil, err
	}
	// Likewise for the provider's permission to use the key: the slot is
	// spent, and the call starts over with a new key and a new slot.
	if usable != nil && !usable() {
		return nil, errKeyLapsed
	}
	out, err := sealed.Seal(aead, scope.ID, scope.KeyName, meta.Version, plaintext)
	return out, classified(err)
}

// replaced reports whether state is no longer the state of set.
func (e *Engine) replaced(set *keySet, state *setState) bool {
	set.mu.RLock()
	defer set.mu.RUnlock()
	return set.state != state
}

func (e *Engine) open(ctx context.Context, scope reseal.Scope, set *keySet, ciphertext []byte) ([]byte, error) {
	generation, err := sealed.ParseHeader(ciphertext)
	if err != nil {
		return nil, classified(err)
	}
	readable := func() (reseal.KeyMetadata, error) {
		if e.closed.Load() {
			return reseal.KeyMetadata{}, ErrClosed
		}
		set.mu.RLock()
		defer set.mu.RUnlock()
		return set.readable(e.now(), generation)
	}
	meta, err := readable()
	if err != nil {
		return nil, err
	}
	aead, _, err := e.aead(ctx, meta, false)
	if err != nil {
		if e.closed.Load() {
			return nil, ErrClosed
		}
		return nil, err
	}
	// Resolve may have waited: the Engine must still be open and the
	// permission must still hold, for the same real key.
	again, err := readable()
	if err != nil {
		return nil, err
	}
	if again.KeyID != meta.KeyID {
		return nil, fmt.Errorf("%w: generation %d changed its key", reseal.ErrKeyUnavailable, generation)
	}
	plaintext, err := sealed.Open(aead, scope.ID, scope.KeyName, ciphertext)
	return plaintext, classified(err)
}

// classified turns an error of internal/sealed into one of the core's
// classes, with the text the core uses.
func classified(err error) error {
	if err == nil {
		return nil
	}
	var e *sealed.Error
	if !errors.As(err, &e) {
		// Not reachable: internal/sealed returns no other error type. Fail
		// closed without quoting the unknown error.
		return fmt.Errorf("%w: unclassified failure", reseal.ErrInvalidFormat)
	}
	class := reseal.ErrInvalidFormat
	switch e.Class {
	case sealed.InvalidLength:
		class = reseal.ErrInvalidLength
	case sealed.KeyUnavailable:
		class = reseal.ErrKeyUnavailable
	case sealed.AuthenticationFailed:
		class = reseal.ErrAuthenticationFailed
	}
	return fmt.Errorf("%w: %s", class, e.Detail)
}

// contextError maps the state of ctx to one of the two standard sentinels,
// so that nothing else carried by a custom context reaches the caller.
func contextError(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("managed: %w", context.DeadlineExceeded)
	}
	return fmt.Errorf("managed: %w", context.Canceled)
}

// Cipher is an Engine bound to one Scope. Create it with Engine.For. It
// follows the state changes of its Engine.
type Cipher struct {
	engine *Engine
	scope  reseal.Scope
}

// Encrypt is Engine.Encrypt with the bound Scope.
func (c *Cipher) Encrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	return c.engine.Encrypt(ctx, c.scope, plaintext)
}

// Decrypt is Engine.Decrypt with the bound Scope.
func (c *Cipher) Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	return c.engine.Decrypt(ctx, c.scope, ciphertext)
}

// NeedsRotation is Engine.NeedsRotation with the bound Scope.
func (c *Cipher) NeedsRotation(ctx context.Context, ciphertext []byte) (bool, error) {
	return c.engine.NeedsRotation(ctx, c.scope, ciphertext)
}

// Reencrypt is Engine.Reencrypt with the bound Scope.
func (c *Cipher) Reencrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	return c.engine.Reencrypt(ctx, c.scope, ciphertext)
}
