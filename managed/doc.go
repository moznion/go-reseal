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
package managed
