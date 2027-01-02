# Key sets from a metadata store

This document describes the package `managed`: an Engine that reads the
state of its key sets from a store and follows it while the process runs. The
ledger of a `reseal.Engine` never changes, so switching the generation or
revoking a key needs a new deployment of every process. `managed.Engine`
applies both to running processes, and bounds the time for which a process
that cannot reach the store goes on.

## Overview

```mermaid
flowchart LR
    admin[Key administrator] -->|publishes a Revision| store[(KeyMetadataStore)]
    store -->|Refresh, about every PollInterval| engine[managed.Engine]
    provider[KeyProvider] -->|real key, per operation| engine
    app[Application] -->|Encrypt, Decrypt, NeedsRotation, Reencrypt| cipher[Cipher]
    cipher --> engine
```

`managed.Engine` builds the same Ciphers as `reseal.Engine`, on key sets
whose state it reads from a `managed.KeyMetadataStore`, so that a switch of
the current generation needs no restart:

```go
engine, err := managed.NewEngine(ctx, managed.EngineConfig{
	Store:         store, // where the administrator maintains the key sets
	Keys:          keys,
	KeyNames:      []string{"pii"},
	LeaseDuration: 120 * time.Second,
	LoadTimeout:   5 * time.Second,
	PollInterval:  30 * time.Second,
	// The Revision each key set had reached in the last run, or 1 for a
	// key set that was never read; see "Revisions across restarts".
	MinRevisions: map[string]uint64{"pii": lastRevision},
})
if err != nil {
	return err
}
defer engine.Close()
```

- A change reaches a process with its next `Refresh`.
- A Cipher follows the state of its Engine: keep it across a switch.
- Every answer of the store grants a lease. Without a new answer the key
  set stops when the lease ends.

`contrib/postgres` provides a store on PostgreSQL: see
[postgresql.md](postgresql.md).

## How a state is applied

- The store returns, per key set, a `Revision` and the rows of the ledger.
  The administrator increases the `Revision` with every change, including
  a rollback and a revocation, and never lets it go back.
- `Refresh` applies a higher `Revision` at once: from then on nothing is
  sealed under the previous state, also by calls that were waiting for a
  key. When the state is replaced while `Encrypt` or the sealing half of
  `Reencrypt` waits for a key, it starts over with the new state; when that
  happens three times in one call, it fails with `reseal.ErrKeyUnavailable`.
  A lower `Revision` is never applied.
- Each state has a lease of `LeaseDuration`, counted from the start of the
  `Refresh` that confirmed it. When no `Refresh` succeeds in that time,
  `Encrypt`, `Decrypt`, `NeedsRotation` and `Reencrypt` fail with
  `managed.ErrLeaseExpired`. A failed, late or outdated answer extends
  nothing.
- An answer that leaves out a key set extends the lease of the key sets it
  contains and of no other; `Refresh` then returns an error.
- A state that contradicts the applied one is not applied, and encryption
  for that key set stops (`reseal.ErrKeyUnavailable`) until a still higher `Revision` arrives without a
  contradiction. That is the applied `Revision` with other content, or a
  higher `Revision` in which a known generation is missing or names
  another real key. A generation keeps its real key and stays in its key
  set; to retire it, set its status to `KeyDisabled`.
- A state whose lease has already run out when the answer arrives — a slow
  store, or a short lease set by the administrator — is not a confirmation:
  `Refresh` and `NewEngine` return `managed.ErrStoreUnavailable`. A higher
  `Revision` without a contradiction is still applied, so nothing more is
  sealed under the previous state. This holds only for an answer within
  `LoadTimeout`: a later one is discarded and applies nothing, so the
  previous state can be used until its lease ends.
- With a `PollInterval` the Engine calls `Refresh` in the background. Each
  wait is 90% to 100% of the interval, so that processes started together do
  not all ask at once. After a failure it tries again sooner: it takes a
  random time between half and all of a delay that is 100 ms at first and
  doubles with every further failure up to 30 seconds, and waits for that
  time or for the interval, whichever is shorter. When a lease is shorter
  than that — the store can shorten it — the Engine refreshes `LoadTimeout`
  before the lease ends, also when a `Refresh` by the caller shortened it
  meanwhile. Keep `LoadTimeout` well below the lease: when it is almost as
  long, the Engine asks the store about every 100 ms. With `PollInterval` 0
  the caller calls `Refresh`.
- `Close` stops background polling, ends a load in flight and makes every
  later operation and `Refresh` fail with `managed.ErrClosed`; a call that
  is waiting for a key fails the same way when its wait ends. `Close` does
  not close the store or the `KeyProvider`.
- A switch reaches a process with its next successful `Refresh`. Until
  then it keeps sealing with the previous generation, for at most the rest
  of its lease. A revocation that must take effect at once needs a block
  outside the library, for example in the database.
- `Status` reports the applied `Revision`, the current generation, the end of
  the lease and whether the store contradicted the applied state, for
  monitoring.
- Encrypting and decrypting never call the store. The stored format is the
  one of the core: values written by either Engine are read by the other.

## Revisions across restarts

An Engine remembers the Revisions it has seen only while it runs. A process
that starts after the store was restored to an older state would accept
that state, with the generations and permissions of that time.
`NewEngine` therefore requires in `MinRevisions`, for every key set of
`KeyNames`, the lowest Revision the Engine accepts:

- Keep the Revision that `Status` reports in a place a restore of the store
  does not set back, and pass it at the next start. A store below it is
  refused: `NewEngine` fails with `managed.ErrStoreUnavailable`.
- Pass 1 for a key set that no process has read yet.
- `NoMinRevisions: true` accepts every Revision at the start and gives the
  check up. `NewEngine` fails with `managed.ErrInvalidConfig` when a key set has no
  entry and `NoMinRevisions` is not set, and when both are given.

## A store of your own

`managed` ships no store. For another database or service, implement
`managed.KeyMetadataStore`, one method: `Load` returns the state of the
named key sets from one consistent read of the place where it is maintained,
not from a cache or a lagging replica, and leaves out a key set that does
not exist. It returns when its context ends and is safe for concurrent use.
The place has to increase the `Revision` with every change of a key set,
never lower it, and never give a generation another real key. A generation
that was returned once stays in every later state: to retire it, keep its
row and set its status to `KeyDisabled`. The Engine refuses an answer that
breaks this, and stops encryption when a generation is missing or has
another real key.

## Rotation policy

`managed.RotationPolicy` tells the key administrator's job when the current
real key of a key set needs a successor. It only judges: the job creates
the key, distributes it and publishes the new generation through the store.

```go
policy := managed.RotationPolicy{
	MaxAge:            90 * 24 * time.Hour,
	PrepareWithin:     7 * 24 * time.Hour, // what the switch takes
	TargetGenerations: 3,
}
// activatedAt: when the key was first enabled for writing; it never moves.
// 4: the generations in production, the current one included.
decision, err := policy.Evaluate(activatedAt, time.Now(), 4)
```

- `RotationStop`: the deadline of the policy has come; switch at once. An
  Engine refuses to encrypt from the `ExpiresAt` of the ledger row on. A
  lower `MaxAge` does not change the rows that exist: set their `ExpiresAt`
  too.
- `RotationPrepare`: the deadline is within `PrepareWithin`; bring the next
  generation into use now.
- `MigrationDue` reports more generations than the target. It asks for
  re-encryption of old values and never holds back a new generation.
- `policy.Generation` returns the ledger row of a new generation with the
  policy's deadline.
- Records that cannot be true, such as a real key enabled in the future,
  fail with `managed.ErrInvalidState`: treat the key as not usable until the
  records are corrected.
