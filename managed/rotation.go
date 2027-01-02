package managed

import (
	"errors"
	"fmt"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/sealed"
)

// ErrInvalidState reports records that cannot describe a real key.
var ErrInvalidState = errors.New("managed: invalid rotation state")

// RotationPolicy says how long one real key of a key set may be used for
// encryption, and how early its replacement must be prepared.
//
// A policy only judges. It neither switches a generation nor stops a
// writer: the key administrator's job calls [RotationPolicy.Evaluate],
// prepares and publishes the next generation, and the Engines enforce the
// deadline of each generation on every encryption whatever a policy says.
type RotationPolicy struct {
	// MaxAge is how long a real key may be used for encryption, counted
	// from the instant it was first enabled for writing. Required.
	MaxAge time.Duration
	// PrepareWithin is how long it takes to bring the next generation into
	// use: creating the key, distributing it to every reader, verifying,
	// retrying. Preparation is due when the deadline is this close.
	// Required, and shorter than MaxAge.
	PrepareWithin time.Duration
	// TargetGenerations is how many generations of the key set should stay
	// in production. More than that asks for migration of old values; it
	// never holds back a new generation. Required.
	TargetGenerations int
}

// RotationAction is what a RotationDecision asks for.
type RotationAction int

const (
	// RotationContinue: nothing is due.
	RotationContinue RotationAction = iota
	// RotationPrepare: the deadline is within PrepareWithin. Bring the next
	// generation into use now; the current one can still be written with.
	RotationPrepare
	// RotationStop: the deadline of the policy has come. Switch at once.
	// An Engine refuses to encrypt from the ExpiresAt of the ledger row on,
	// which is this deadline when Generation made the row with the same
	// policy: a lower MaxAge does not change the rows that exist.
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

// RotationDecision is the result of an evaluation.
type RotationDecision struct {
	// Action is what is due.
	Action RotationAction
	// ExpiresAt is the deadline of the real key: its activation plus MaxAge.
	ExpiresAt time.Time
	// MigrationDue reports more generations in production than the target:
	// old values should be re-encrypted. It does not change Action.
	MigrationDue bool
}

// Validate reports whether the policy is usable, with ErrInvalidConfig.
func (p RotationPolicy) Validate() error {
	switch {
	case p.MaxAge <= 0:
		return fmt.Errorf("%w: max age must be positive", ErrInvalidConfig)
	case p.PrepareWithin <= 0 || p.PrepareWithin >= p.MaxAge:
		return fmt.Errorf("%w: prepare within must be positive and shorter than max age", ErrInvalidConfig)
	case p.TargetGenerations < 1:
		return fmt.Errorf("%w: target generations must be positive", ErrInvalidConfig)
	}
	return nil
}

// Evaluate judges the current real key of a key set at the instant now.
//
// activatedAt is the instant the real key was first enabled for writing; it
// does not move with a restart or a roll-back. generations is the number of
// generations of the key set in production, the current one included.
//
// Evaluate fails with ErrInvalidConfig for an unusable policy and with
// ErrInvalidState for records that cannot be true: a missing instant, an
// evaluation before the activation, or no generation. Treat the key as not
// usable until the records are corrected.
func (p RotationPolicy) Evaluate(activatedAt, now time.Time, generations int) (RotationDecision, error) {
	if err := p.Validate(); err != nil {
		return RotationDecision{}, err
	}
	// Activation, deadline and evaluation are wall-clock instants, as in the
	// ledger: a monotonic clock reading decides nothing here.
	activatedAt, now = activatedAt.Round(0), now.Round(0)
	switch {
	case activatedAt.IsZero() || now.IsZero():
		return RotationDecision{}, fmt.Errorf("%w: activation and evaluation instants are required", ErrInvalidState)
	case now.Before(activatedAt):
		return RotationDecision{}, fmt.Errorf("%w: evaluated before the activation", ErrInvalidState)
	case generations < 1:
		return RotationDecision{}, fmt.Errorf("%w: at least the current generation is in production", ErrInvalidState)
	}
	d := RotationDecision{
		ExpiresAt:    activatedAt.Add(p.MaxAge),
		MigrationDue: generations > p.TargetGenerations,
	}
	switch left := d.ExpiresAt.Sub(now); {
	case left <= 0:
		d.Action = RotationStop
	case left <= p.PrepareWithin:
		d.Action = RotationPrepare
	}
	return d, nil
}

// Generation returns the ledger row of a new current generation under the
// policy: it may encrypt until activatedAt plus MaxAge, and decrypt. The
// administrator records activatedAt once and uses the same instant for
// every later evaluation.
func (p RotationPolicy) Generation(keyName, keyID string, version uint32, activatedAt time.Time) (reseal.KeyMetadata, error) {
	if err := p.Validate(); err != nil {
		return reseal.KeyMetadata{}, err
	}
	if !sealed.ValidName(keyName) || keyID == "" || version == 0 || activatedAt.IsZero() {
		return reseal.KeyMetadata{}, fmt.Errorf("%w: key name, key ID, generation and activation instant are required", ErrInvalidState)
	}
	return reseal.KeyMetadata{
		KeyName:   keyName,
		KeyID:     keyID,
		Version:   version,
		Status:    reseal.KeyCurrent,
		ExpiresAt: activatedAt.Round(0).Add(p.MaxAge),
	}, nil
}
