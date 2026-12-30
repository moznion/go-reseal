package managed

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/sealed"
)

// ErrInvalidState reports a RotationState that cannot describe a real key.
var ErrInvalidState = errors.New("managed: invalid rotation state")

// RotationPolicy says how long and how often one real key of a key set may
// be used for encryption, and how early its replacement must be prepared.
//
// A policy only judges. It neither switches a generation nor stops a
// writer: the key administrator's job calls [RotationPolicy.Evaluate],
// prepares and publishes the next generation, and the Engines enforce the
// deadline and the limit of each generation on every encryption whatever a
// policy says.
type RotationPolicy struct {
	// MaxAge is how long a real key may be used for encryption, counted
	// from the instant it was first enabled for writing. Required.
	MaxAge time.Duration
	// Scheme is the scheme the generations of the policy seal with. 0
	// stands for reseal.SchemeAES256GCM.
	Scheme reseal.Scheme
	// MaxEncryptions is how many usage slots of a real key may be handed
	// out, 1 to 2^32. Required, except with reseal.SchemeXAES256GCM: there
	// 0 declares no limit, and only the age of a key decides.
	MaxEncryptions uint64
	// PrepareWithin is how long it takes to bring the next generation into
	// use: creating the key, distributing it to every reader, verifying,
	// retrying. Preparation is due when the deadline or the expected
	// exhaustion is this close. Required, and shorter than MaxAge.
	PrepareWithin time.Duration
	// TargetGenerations is how many generations of the key set should stay
	// in production. More than that asks for migration of old values; it
	// never holds back a new generation. Required.
	TargetGenerations int
}

// RotationState is what the administrator's records say about the real key
// that is the current generation of a key set.
type RotationState struct {
	// ActivatedAt is the instant the real key was first enabled for
	// writing. It does not move with a restart or a roll-back.
	ActivatedAt time.Time
	// Allocated is the number of usage slots handed out so far by the
	// allocator, for all writers and aliases of the real key together.
	// Slots handed out and never used count. A policy without a limit does
	// not read it.
	Allocated uint64
	// PeakRate is the highest number of slots per second the allocator is
	// expected to hand out. Use the allocation rate, not the rate of
	// encryptions: blocks lost at restarts are gone too. 0 leaves the
	// usage out of the forecast.
	PeakRate float64
	// Generations is the number of generations of the key set in
	// production, the current one included.
	Generations int
	// Now is the instant of the evaluation.
	Now time.Time
}

// RotationAction is what a RotationDecision asks for.
type RotationAction int

const (
	// RotationContinue: nothing is due.
	RotationContinue RotationAction = iota
	// RotationPrepare: bring the next generation into use now; the current
	// one can still be written with.
	RotationPrepare
	// RotationStop: the current generation has nothing left to give out;
	// switch at once. What still happens to a write depends on the reason.
	// At the deadline (RotationAgeReached) every Engine refuses to encrypt.
	// At exhaustion (RotationUsageReached) the allocator hands out no more
	// slots, but a writer still encrypts with the slots it reserved before,
	// as long as the key and the lease are valid. The decision revokes
	// nothing: slots already handed out stay usable until they are spent,
	// the writer restarts or the deadline comes.
	RotationStop
)

func (a RotationAction) String() string {
	switch a {
	case RotationContinue:
		return "continue"
	case RotationPrepare:
		return "prepare"
	case RotationStop:
		return "stop"
	}
	return fmt.Sprintf("RotationAction(%d)", int(a))
}

// RotationReason is one cause of a decision.
type RotationReason int

const (
	// RotationAgeReached: the deadline of the real key has come.
	RotationAgeReached RotationReason = iota + 1
	// RotationUsageReached: every usage slot of the real key was handed
	// out. Writers may still hold slots they have not spent.
	RotationUsageReached
	// RotationAgeNear: the deadline is within PrepareWithin.
	RotationAgeNear
	// RotationUsageNear: at PeakRate the slots run out within PrepareWithin.
	RotationUsageNear
)

func (r RotationReason) String() string {
	switch r {
	case RotationAgeReached:
		return "age reached"
	case RotationUsageReached:
		return "usage reached"
	case RotationAgeNear:
		return "age near"
	case RotationUsageNear:
		return "usage near"
	}
	return fmt.Sprintf("RotationReason(%d)", int(r))
}

// RotationDecision is the result of an evaluation.
type RotationDecision struct {
	// Action is the most urgent thing that is due.
	Action RotationAction
	// Reasons are the causes of Action, in the order of the constants. A
	// decision to continue has none.
	Reasons []RotationReason
	// ExpiresAt is the deadline of the real key: ActivatedAt plus MaxAge.
	ExpiresAt time.Time
	// RemainingSlots is how many usage slots can still be handed out. Under
	// a policy without a limit it is the largest uint64.
	RemainingSlots uint64
	// ExhaustedIn is how long the remaining slots last at PeakRate. It is 0
	// when no slot remains, whatever the rate, and the longest duration
	// when slots remain and PeakRate is 0: the time is then unknown. Under
	// a policy without a limit it is the longest duration.
	ExhaustedIn time.Duration
	// MigrationDue reports more generations in production than the target:
	// old values should be re-encrypted. It does not change Action.
	MigrationDue bool
}

const longest = time.Duration(math.MaxInt64)

// scheme is the scheme of the policy's generations.
func (p RotationPolicy) scheme() reseal.Scheme {
	if p.Scheme == 0 {
		return reseal.SchemeAES256GCM
	}
	return p.Scheme
}

// unlimited reports a policy that declares no limit of encryptions.
func (p RotationPolicy) unlimited() bool {
	return p.MaxEncryptions == 0 && p.scheme() == reseal.SchemeXAES256GCM
}

// Validate reports whether the policy is usable, with ErrInvalidConfig.
func (p RotationPolicy) Validate() error {
	switch {
	case p.MaxAge <= 0:
		return fmt.Errorf("%w: max age must be positive", ErrInvalidConfig)
	case !sealed.ValidScheme(byte(p.scheme())):
		return fmt.Errorf("%w: unknown scheme %d", ErrInvalidConfig, p.Scheme)
	case p.MaxEncryptions > sealed.MaxEncryptionsPerKey:
		return fmt.Errorf("%w: max encryptions must be 1 to 2^32", ErrInvalidConfig)
	case p.MaxEncryptions == 0 && !p.unlimited():
		return fmt.Errorf("%w: max encryptions must be 1 to 2^32; only scheme 0x02 needs no limit", ErrInvalidConfig)
	case p.PrepareWithin <= 0 || p.PrepareWithin >= p.MaxAge:
		return fmt.Errorf("%w: prepare within must be positive and shorter than max age", ErrInvalidConfig)
	case p.TargetGenerations < 1:
		return fmt.Errorf("%w: target generations must be positive", ErrInvalidConfig)
	}
	return nil
}

// Evaluate judges the current real key of a key set.
//
// Under a policy without a limit only the deadline is judged: the usage
// gives no reason, and Allocated and PeakRate are not read.
//
// The key has nothing left to give out (RotationStop) from the instant of
// its deadline on and once every usage slot was handed out. From the
// deadline on the Engines refuse to encrypt; after the last slot was handed
// out, writers still spend the slots they hold. Its replacement is due (RotationPrepare) when the deadline is within
// PrepareWithin, or when the remaining slots would be handed out within
// PrepareWithin at PeakRate. The forecast only says when to start; it never
// replaces the limits the Engines enforce.
//
// Evaluate fails with ErrInvalidConfig for an unusable policy and with
// ErrInvalidState for a state that cannot be true: no activation instant,
// an evaluation before the activation, more slots handed out than the
// policy allows, a rate that is negative or not a number, or no generation.
// A state like that means the records and the policy disagree; treat the
// key as not usable until that is resolved.
func (p RotationPolicy) Evaluate(s RotationState) (RotationDecision, error) {
	if err := p.Validate(); err != nil {
		return RotationDecision{}, err
	}
	switch {
	case s.ActivatedAt.IsZero() || s.Now.IsZero():
		return RotationDecision{}, fmt.Errorf("%w: activation and evaluation instants are required", ErrInvalidState)
	case s.Now.Before(s.ActivatedAt):
		return RotationDecision{}, fmt.Errorf("%w: evaluated before the activation", ErrInvalidState)
	case !p.unlimited() && s.Allocated > p.MaxEncryptions:
		return RotationDecision{}, fmt.Errorf("%w: more slots handed out than the policy allows", ErrInvalidState)
	case !p.unlimited() && (math.IsNaN(s.PeakRate) || s.PeakRate < 0):
		return RotationDecision{}, fmt.Errorf("%w: peak rate must be 0 or more", ErrInvalidState)
	case s.Generations < 1:
		return RotationDecision{}, fmt.Errorf("%w: at least the current generation is in production", ErrInvalidState)
	}

	d := RotationDecision{
		// A deadline is a wall-clock instant, as in the ledger.
		ExpiresAt:    s.ActivatedAt.Round(0).Add(p.MaxAge),
		MigrationDue: s.Generations > p.TargetGenerations,
	}
	if p.unlimited() {
		d.RemainingSlots, d.ExhaustedIn = math.MaxUint64, longest
	} else if d.RemainingSlots = p.MaxEncryptions - s.Allocated; d.RemainingSlots > 0 {
		// Unknown without a rate. With one, rounded down, so that the
		// forecast is never later than the rate says; a result beyond the
		// longest duration stays the longest.
		d.ExhaustedIn = longest
		if seconds := float64(d.RemainingSlots) / s.PeakRate; s.PeakRate > 0 && seconds < longest.Seconds() {
			d.ExhaustedIn = time.Duration(seconds * float64(time.Second))
		}
	}
	left := d.ExpiresAt.Sub(s.Now.Round(0))

	if left <= 0 {
		d.Reasons = append(d.Reasons, RotationAgeReached)
	}
	if d.RemainingSlots == 0 {
		d.Reasons = append(d.Reasons, RotationUsageReached)
	}
	if len(d.Reasons) > 0 {
		d.Action = RotationStop
		return d, nil
	}
	if left <= p.PrepareWithin {
		d.Reasons = append(d.Reasons, RotationAgeNear)
	}
	if d.ExhaustedIn <= p.PrepareWithin {
		d.Reasons = append(d.Reasons, RotationUsageNear)
	}
	if len(d.Reasons) > 0 {
		d.Action = RotationPrepare
	}
	return d, nil
}

// Generation returns the ledger row of a new current generation under the
// policy: it seals with the policy's scheme and may encrypt and decrypt,
// until activatedAt plus MaxAge and at most MaxEncryptions times, or
// without a limit when the policy declares none. The administrator records activatedAt once and
// uses the same instant for every later evaluation.
func (p RotationPolicy) Generation(keyName, keyID string, version uint32, activatedAt time.Time) (reseal.KeyMetadata, error) {
	if err := p.Validate(); err != nil {
		return reseal.KeyMetadata{}, err
	}
	if !sealed.ValidName(keyName) || keyID == "" || version == 0 || activatedAt.IsZero() {
		return reseal.KeyMetadata{}, fmt.Errorf("%w: key name, key ID, generation and activation instant are required", ErrInvalidState)
	}
	return reseal.KeyMetadata{
		KeyName:        keyName,
		KeyID:          keyID,
		Version:        version,
		Scheme:         p.scheme(),
		CanEncrypt:     true,
		CanDecrypt:     true,
		ExpiresAt:      activatedAt.Round(0).Add(p.MaxAge),
		MaxEncryptions: p.MaxEncryptions,
	}, nil
}
