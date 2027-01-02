// Package managed adds optional operational machinery on top of the reseal
// core. It depends only on the standard library and on the core package; the
// core never imports it.
//
// # Engine
//
// [Engine] builds the Ciphers of reseal.Engine on key sets whose state it
// reads from a [KeyMetadataStore]. The administrator switches the current
// generation, changes permissions or revokes a key by publishing a state
// with a higher Revision; every Engine applies it with its next
// [Engine.Refresh], without a restart.
//
// A state may be used for the lease duration after the start of the Refresh
// that confirmed it, and no longer: a process that cannot reach the store
// stops encrypting and decrypting when its lease has run out. A revocation
// therefore reaches every process within one lease duration at the latest,
// provided its clock runs and the store does not answer with an earlier
// state; an immediate stop needs a block outside this package.
//
// An Engine remembers the Revisions it has seen only while it runs.
// EngineConfig.MinRevisions therefore names, for every key set, the lowest
// Revision the Engine accepts at its start, so that a store that was
// restored to an older state is refused; EngineConfig.NoMinRevisions gives
// that check up.
//
// Like the one of reseal, a [Cipher] binds every value to its record, and an
// [UnboundCipher] serves values that belong to no record.
//
// # Rotation policy
//
// [RotationPolicy] judges when the current real key of a key set needs a
// successor. The key is used up at its deadline, and preparation of the next
// generation is due when the time remaining until the deadline is at most
// PrepareWithin, the time the switch takes. The administrator's job
// evaluates the policy with its own records and publishes the next
// generation through the store. The policy never switches or stops anything
// itself: an Engine refuses to encrypt from the deadline of a generation on,
// whatever the policy says.
package managed
