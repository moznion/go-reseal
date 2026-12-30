// Package managed adds optional operational machinery on top of the reseal
// core. It depends only on the standard library and on the core package; the
// core never imports it.
//
// # Engine
//
// [Engine] offers the operations of reseal.Engine on key sets whose state it
// reads from a [KeyMetadataStore]. The administrator switches the current
// generation, changes permissions or revokes a key by publishing a state
// with a higher Revision; every Engine applies it with its next
// [Engine.Refresh], without a restart.
//
// A state may be used for the lease duration after the start of the Refresh
// that confirmed it, and no longer: a process that cannot reach the store
// stops encrypting and decrypting when its lease has run out. A revocation
// therefore reaches every process within one lease duration at the latest,
// provided its clock runs; an immediate stop needs a block outside this
// package.
//
// An Engine remembers the Revisions it has seen only while it runs.
// EngineConfig.MinRevisions therefore names, for every key set, the lowest
// Revision the Engine accepts at its start, so that a store that was
// restored to an older state is refused; EngineConfig.NoMinRevisions gives
// that check up. Like reseal.Engine, an Engine refuses a Scope that
// reseal.Scope.BoundTo did not build unless EngineConfig.Unbound allows it.
//
// # Rotation policy
//
// [RotationPolicy] judges when the current real key of a key set needs a
// successor: from its deadline on, or once the number of encryptions the
// administrator plans for a key is reached. The next generation is due when
// either is closer than the time the switch takes. The administrator's job
// evaluates the policy with its own records and publishes the next
// generation through the store. A policy may leave the number out; then only
// the deadline is judged. The policy never switches or stops anything
// itself: an Engine refuses to encrypt from the deadline of a generation on,
// whatever the policy says, and counts no encryptions.
package managed
