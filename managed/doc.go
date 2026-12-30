// Package managed adds optional operational machinery on top of the reseal
// core. It depends only on the standard library and on the core package; the
// core never imports it.
//
// # Usage budget
//
// [UsageBudget] supplies reseal.StaticConfig.Consume for processes that share
// real keys. It takes usage slots from a [UsageAllocator] in blocks, keeps
// them in memory per real key and hands them out one by one:
//
//	budget, err := managed.NewUsageBudget(managed.UsageBudgetConfig{
//		Allocator:         allocator, // durable, shared by every writer
//		BlockSize:         10000,
//		PrefetchThreshold: 0.1,
//		AllocateTimeout:   5 * time.Second,
//	})
//	engine, err := reseal.NewStatic(reseal.StaticConfig{
//		Metadata: ledger, Keys: keys, Consume: budget.Consume,
//	})
//
// The allocator is the single durable source of slots for a real key. It
// records every block in full when it grants it, and nothing is ever given
// back: slots left in memory when the process ends are lost. This keeps
//
//	encryptions performed <= slots granted and recorded <= MaxEncryptions
//
// for every real key across processes, aliases and restarts, provided that
// every writer of the key uses the same allocator and that the allocator's
// record is durable and never rolled back.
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
// successor: it has nothing left to give out from its deadline on and once
// every usage slot was handed out, and the next generation is due when
// either is closer than the time the switch takes. From the deadline on the
// Engines refuse to encrypt. After the last slot was handed out the
// allocator grants no more, but writers still spend the slots they
// reserved; the judgement revokes none of them. The administrator's job
// evaluates it with its own records and publishes the next generation
// through the store. A policy of scheme 0x02 may declare no limit; then
// only the deadline is judged. The policy never switches or stops anything itself,
// and the Engines enforce the limits of each generation whatever it says.
package managed
