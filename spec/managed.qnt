// -*- mode: Bluespec; -*-

// Model of the managed Engine and the UsageBudget together, for one key set
// that two processes write with two real keys.
//
// spec/lease.qnt checks the Engine with its store and spec/budget.qnt the
// UsageBudget of one process with its allocator. This model joins them and
// adds a second process, to check what neither does alone: that the usage
// limit of a real key holds over all processes, and that a value is sealed
// with the real key whose slot was taken, also when the key set is switched
// to the other real key while a writer waits.
//
// The administrator publishes Revisions; each names the real key of the
// current generation and may revoke the permission to encrypt. Every
// process refreshes on its own: it notes the start, reads the store later,
// possibly an older Revision, and applies what is not below its applied
// Revision, with a lease that runs from the start. A process can crash and
// start again with an empty memory.
//
// A writer checks the applied state, waits for a slot of that state's real
// key, takes it, and seals only if the state it checked is still the
// applied one, still allows encryption and still has a lease. When the
// state was replaced, it starts over with the new one: the slot it took
// stays spent and it takes another, of the new state's real key.
//
// A real key in UNLIMITED is one of scheme 0x02 whose generation declares
// no limit: a writer takes no slot for it and no process asks the allocator
// for one.
//
// Each process keeps slots per real key and asks the one allocator for a
// block when it has none. The allocator records a block before it answers,
// in one step, up to the limit of the key. An answer can be lost.
//
// The module checks, for every real key and over both processes, that
//   - the slots taken plus the slots in memory never exceed what the
//     allocator recorded, and the record never exceeds the limit,
//   - every seal uses the real key of the slot its writer holds, so that no
//     more values are sealed with a real key than slots of it were taken;
//     a seal with a real key without a limit holds no slot, also when the
//     writer took one for the real key the key set had before,
//   - no slot of a real key without a limit is ever recorded, kept in
//     memory or taken,
//   - no value is sealed under a state other than the applied one, under a
//     state that does not allow encryption, or LEASE or more after the
//     refresh that confirmed the applied state began to read the store.
//
// With RECHECK = false the writer seals without its last check; with
// KEEP_SLOT = true a writer that starts over keeps the slot it took for
// the previous real key; with ATOMIC = false the allocator adds a block to
// the record it read when the request was sent, so that two processes
// overwrite each other; with FROM_START = false a lease runs from the
// answer of the store and not from the start of the refresh. Each variant
// violates one of the properties above.
module managed {
  const LEASE: int
  const MAX_TIME: int
  const MAX_REVISION: int
  const LIMIT: int
  const BLOCK: int
  const RECHECK: bool
  const KEEP_SLOT: bool
  const ATOMIC: bool
  const FROM_START: bool
  // The real keys of scheme 0x02 whose generations declare no limit.
  const UNLIMITED: Set[int]

  pure val PROCS = Set(1, 2)
  pure val KEYS = Set(1, 2)

  var now: int
  // The store: its Revision, and for every Revision whether it allows
  // encryption and which real key is the current one.
  var storeRevision: int
  var writable: int -> bool
  var keyOf: int -> int
  // The Engine of each process.
  var applied: int -> int       // applied Revision; 0 before the first refresh
  var leaseUntil: int -> int
  var confirmedAt: int -> int   // when the refresh that confirmed the applied state began
  var refreshing: int -> bool
  var refreshStart: int -> int  // 0 while no refresh is in flight
  // The writer of each process.
  var writer: int -> str        // "idle", "wantSlot" or "ready": it holds its slot or needs none
  var checked: int -> int       // Revision the writer checked
  var slotKey: int -> int       // real key of the slot the writer holds; 0 for none
  // The UsageBudget of each process.
  var remaining: (int, int) -> int   // slots in memory, by process and real key
  var request: int -> str       // "none", "sent" or "recorded"
  var requestKey: int -> int    // 0 while no request is in flight
  var grant: int -> int
  var snapshot: int -> int      // the record when the request was sent; 0 once it was recorded
  // The allocator: its durable record per real key.
  var allocated: int -> int
  // Totals over all lives of both processes, per real key.
  var taken: int -> int
  var sealedSecond: bool        // a value was sealed with the second real key
  // What went wrong, if anything.
  var sealedStale: bool
  var sealedRevoked: bool
  var sealedLate: bool
  var sealedWithOtherSlot: bool

  pure def least(a: int, b: int): int = if (a < b) a else b

  action init = all {
    now' = 0,
    storeRevision' = 1,
    writable' = Map(1 -> true),
    keyOf' = Map(1 -> 1),
    applied' = PROCS.mapBy(_ => 0),
    leaseUntil' = PROCS.mapBy(_ => 0),
    confirmedAt' = PROCS.mapBy(_ => 0),
    refreshing' = PROCS.mapBy(_ => false),
    refreshStart' = PROCS.mapBy(_ => 0),
    writer' = PROCS.mapBy(_ => "idle"),
    checked' = PROCS.mapBy(_ => 0),
    slotKey' = PROCS.mapBy(_ => 0),
    remaining' = tuples(PROCS, KEYS).mapBy(_ => 0),
    request' = PROCS.mapBy(_ => "none"),
    requestKey' = PROCS.mapBy(_ => 0),
    grant' = PROCS.mapBy(_ => 0),
    snapshot' = PROCS.mapBy(_ => 0),
    allocated' = KEYS.mapBy(_ => 0),
    taken' = KEYS.mapBy(_ => 0),
    sealedSecond' = false,
    sealedStale' = false,
    sealedRevoked' = false,
    sealedLate' = false,
    sealedWithOtherSlot' = false,
  }

  action keepStore = all {
    storeRevision' = storeRevision,
    writable' = writable,
    keyOf' = keyOf,
  }

  action keepEngine = all {
    applied' = applied,
    leaseUntil' = leaseUntil,
    confirmedAt' = confirmedAt,
    refreshing' = refreshing,
    refreshStart' = refreshStart,
  }

  action keepWriter = all {
    writer' = writer,
    checked' = checked,
    slotKey' = slotKey,
  }

  action keepBudget = all {
    remaining' = remaining,
    request' = request,
    requestKey' = requestKey,
    grant' = grant,
    snapshot' = snapshot,
  }

  action keepCounts = all {
    taken' = taken,
    sealedSecond' = sealedSecond,
  }

  action keepFlags = all {
    sealedStale' = sealedStale,
    sealedRevoked' = sealedRevoked,
    sealedLate' = sealedLate,
    sealedWithOtherSlot' = sealedWithOtherSlot,
  }

  action tick = all {
    now < MAX_TIME,
    now' = now + 1,
    allocated' = allocated,
    keepStore, keepEngine, keepWriter, keepBudget, keepCounts, keepFlags,
  }

  // The administrator publishes a new Revision: it keeps or switches the
  // real key, with or without the permission to encrypt.
  action administer = {
    nondet allow = oneOf(Set(true, false))
    nondet key = oneOf(KEYS)
    all {
      storeRevision < MAX_REVISION,
      storeRevision' = storeRevision + 1,
      writable' = writable.put(storeRevision + 1, allow),
      keyOf' = keyOf.put(storeRevision + 1, key),
      now' = now,
      allocated' = allocated,
      keepEngine, keepWriter, keepBudget, keepCounts, keepFlags,
    }
  }

  // A refresh starts.
  action start(p: int): bool = all {
    not(refreshing.get(p)),
    refreshing' = refreshing.set(p, true),
    refreshStart' = refreshStart.set(p, now),
    applied' = applied,
    leaseUntil' = leaseUntil,
    confirmedAt' = confirmedAt,
    now' = now,
    allocated' = allocated,
    keepStore, keepWriter, keepBudget, keepCounts, keepFlags,
  }

  // The store is read, the current Revision or an older one, and the
  // answer is applied unless it is below the applied Revision.
  action answer(p: int): bool = {
    nondet revision = oneOf(1.to(storeRevision))
    val accept = revision >= applied.get(p)
    all {
      refreshing.get(p),
      refreshing' = refreshing.set(p, false),
      refreshStart' = refreshStart.set(p, 0),
      applied' = if (accept) applied.set(p, revision) else applied,
      leaseUntil' = if (accept) leaseUntil.set(p, (if (FROM_START) refreshStart.get(p) else now) + LEASE) else leaseUntil,
      // The reference for sealedLate is kept apart from leaseUntil: the
      // store may have changed at any time after the refresh began.
      confirmedAt' = if (accept) confirmedAt.set(p, refreshStart.get(p)) else confirmedAt,
      now' = now,
      allocated' = allocated,
      keepStore, keepWriter, keepBudget, keepCounts, keepFlags,
    }
  }

  // The refresh fails or times out.
  action fails(p: int): bool = all {
    refreshing.get(p),
    refreshing' = refreshing.set(p, false),
    refreshStart' = refreshStart.set(p, 0),
    applied' = applied,
    leaseUntil' = leaseUntil,
    confirmedAt' = confirmedAt,
    now' = now,
    allocated' = allocated,
    keepStore, keepWriter, keepBudget, keepCounts, keepFlags,
  }

  def usable(p: int): bool = and {
    applied.get(p) > 0,
    writable.get(applied.get(p)),
    now < leaseUntil.get(p),
  }

  // The state the writer checked is still the applied one and may be used.
  def stillGood(p: int): bool = usable(p) and checked.get(p) == applied.get(p)

  // The real key of the state the writer checked.
  def wanted(p: int): int = keyOf.get(checked.get(p))

  // What a writer does next for the real key of a Revision: it waits for a
  // slot, or is ready at once when the key has no limit.
  def phaseFor(revision: int): str = if (UNLIMITED.contains(keyOf.get(revision))) "ready" else "wantSlot"

  // The writer checks the applied state and starts to wait for a slot,
  // unless the real key needs none.
  action begin(p: int): bool = all {
    writer.get(p) == "idle",
    usable(p),
    writer' = writer.set(p, phaseFor(applied.get(p))),
    checked' = checked.set(p, applied.get(p)),
    slotKey' = slotKey,
    now' = now,
    allocated' = allocated,
    keepStore, keepEngine, keepBudget, keepCounts, keepFlags,
  }

  // The writer takes one slot of the real key it wants from memory.
  action take(p: int): bool = {
    val key = wanted(p)
    all {
      writer.get(p) == "wantSlot",
      remaining.get((p, key)) > 0,
      remaining' = remaining.set((p, key), remaining.get((p, key)) - 1),
      taken' = taken.set(key, taken.get(key) + 1),
      sealedSecond' = sealedSecond,
      writer' = writer.set(p, "ready"),
      slotKey' = slotKey.set(p, key),
      checked' = checked,
      request' = request,
      requestKey' = requestKey,
      grant' = grant,
      snapshot' = snapshot,
      now' = now,
      allocated' = allocated,
      keepStore, keepEngine, keepFlags,
    }
  }

  // The state was replaced while the writer waited: it starts over with
  // the new one. A slot it took stays spent.
  action startOver(p: int): bool = all {
    writer.get(p) != "idle",
    checked.get(p) != applied.get(p),
    usable(p),
    checked' = checked.set(p, applied.get(p)),
    writer' = if (KEEP_SLOT) writer else writer.set(p, phaseFor(applied.get(p))),
    slotKey' = if (KEEP_SLOT) slotKey else slotKey.set(p, 0),
    now' = now,
    allocated' = allocated,
    keepStore, keepEngine, keepBudget, keepCounts, keepFlags,
  }

  // The writer gives up: its check failed. A slot it took stays spent.
  action giveUp(p: int): bool = all {
    writer.get(p) != "idle",
    not(stillGood(p)),
    writer' = writer.set(p, "idle"),
    checked' = checked.set(p, 0),
    slotKey' = slotKey.set(p, 0),
    now' = now,
    allocated' = allocated,
    keepStore, keepEngine, keepBudget, keepCounts, keepFlags,
  }

  // The writer seals one value with the real key of the state it checked.
  action seal(p: int): bool = {
    val key = wanted(p)
    all {
      writer.get(p) == "ready",
      RECHECK implies stillGood(p),
      sealedSecond' = (sealedSecond or key == 2),
      taken' = taken,
      sealedStale' = (sealedStale or checked.get(p) != applied.get(p)),
      sealedRevoked' = (sealedRevoked or not(writable.get(checked.get(p)))),
      sealedLate' = (sealedLate or now >= confirmedAt.get(p) + LEASE),
      sealedWithOtherSlot' = (sealedWithOtherSlot or slotKey.get(p) != (if (UNLIMITED.contains(key)) 0 else key)),
      writer' = writer.set(p, "idle"),
      checked' = checked.set(p, 0),
      slotKey' = slotKey.set(p, 0),
      now' = now,
      allocated' = allocated,
      keepStore, keepEngine, keepBudget,
    }
  }

  // The process asks for a block of the real key its writer waits for,
  // with at most one request in flight.
  action send(p: int): bool = {
    val key = wanted(p)
    all {
      writer.get(p) == "wantSlot",
      request.get(p) == "none",
      remaining.get((p, key)) == 0,
      request' = request.set(p, "sent"),
      requestKey' = requestKey.set(p, key),
      snapshot' = snapshot.set(p, allocated.get(key)),
      remaining' = remaining,
      grant' = grant,
      now' = now,
      allocated' = allocated,
      keepStore, keepEngine, keepWriter, keepCounts, keepFlags,
    }
  }

  // The allocator records a whole block, or what is left of the limit.
  action record(p: int): bool = {
    val key = requestKey.get(p)
    val base = if (ATOMIC) allocated.get(key) else snapshot.get(p)
    val n = least(BLOCK, LIMIT - base)
    all {
      request.get(p) == "sent",
      n > 0,
      allocated' = allocated.set(key, base + n),
      grant' = grant.set(p, n),
      request' = request.set(p, "recorded"),
      requestKey' = requestKey,
      snapshot' = snapshot.set(p, 0),
      remaining' = remaining,
      now' = now,
      keepStore, keepEngine, keepWriter, keepCounts, keepFlags,
    }
  }

  // The allocator refuses or fails without recording.
  action refuse(p: int): bool = all {
    request.get(p) == "sent",
    request' = request.set(p, "none"),
    requestKey' = requestKey.set(p, 0),
    grant' = grant,
    snapshot' = snapshot.set(p, 0),
    remaining' = remaining,
    now' = now,
    allocated' = allocated,
    keepStore, keepEngine, keepWriter, keepCounts, keepFlags,
  }

  // The answer arrives: the block is added to the slots of its real key.
  action deliver(p: int): bool = {
    val key = requestKey.get(p)
    all {
      request.get(p) == "recorded",
      remaining' = remaining.set((p, key), remaining.get((p, key)) + grant.get(p)),
      request' = request.set(p, "none"),
      grant' = grant.set(p, 0),
      requestKey' = requestKey.set(p, 0),
      snapshot' = snapshot.set(p, 0),
      now' = now,
      allocated' = allocated,
      keepStore, keepEngine, keepWriter, keepCounts, keepFlags,
    }
  }

  // The answer is lost: the block stays recorded and is never used.
  action lose(p: int): bool = all {
    request.get(p) == "recorded",
    request' = request.set(p, "none"),
    grant' = grant.set(p, 0),
    requestKey' = requestKey.set(p, 0),
    snapshot' = snapshot.set(p, 0),
    remaining' = remaining,
    now' = now,
    allocated' = allocated,
    keepStore, keepEngine, keepWriter, keepCounts, keepFlags,
  }

  // The process ends and a new one starts with an empty memory. The record
  // of the allocator and the values already sealed stay.
  action crash(p: int): bool = all {
    applied' = applied.set(p, 0),
    leaseUntil' = leaseUntil.set(p, 0),
    confirmedAt' = confirmedAt.set(p, 0),
    refreshing' = refreshing.set(p, false),
    refreshStart' = refreshStart.set(p, 0),
    writer' = writer.set(p, "idle"),
    checked' = checked.set(p, 0),
    slotKey' = slotKey.set(p, 0),
    remaining' = remaining.keys().mapBy(pk => if (pk._1 == p) 0 else remaining.get(pk)),
    request' = request.set(p, "none"),
    requestKey' = requestKey.set(p, 0),
    grant' = grant.set(p, 0),
    snapshot' = snapshot.set(p, 0),
    now' = now,
    allocated' = allocated,
    keepStore, keepCounts, keepFlags,
  }

  action step = {
    nondet p = oneOf(PROCS)
    any {
      tick,
      administer,
      start(p),
      answer(p),
      fails(p),
      begin(p),
      take(p),
      startOver(p),
      giveUp(p),
      seal(p),
      send(p),
      record(p),
      refuse(p),
      deliver(p),
      lose(p),
      crash(p),
    }
  }

  def inMemory(key: int): int = PROCS.fold(0, (sum, p) => sum + remaining.get((p, key)))

  // Over both processes, the slots taken and the slots in memory never
  // exceed what the allocator recorded.
  val withinRecord = KEYS.forall(key => taken.get(key) + inMemory(key) <= allocated.get(key))

  // The record of a real key never exceeds its limit.
  val withinLimit = KEYS.forall(key => allocated.get(key) <= LIMIT)

  // Every seal uses the real key of the slot its writer holds. A writer
  // gives its slot up with the seal, so no more values are sealed with a
  // real key than slots of it were taken. A seal with a real key without a
  // limit holds no slot.
  val sealsHaveSlots = not(sealedWithOtherSlot)

  // No slot of a real key without a limit exists anywhere.
  val noSlotWithoutLimit = UNLIMITED.forall(key => allocated.get(key) == 0 and taken.get(key) == 0 and inMemory(key) == 0)

  // No value is sealed under a state other than the applied one, under one
  // that does not allow encryption, or LEASE or more after the refresh
  // that confirmed the applied state began to read the store.
  val sealsUseTheAppliedState = not(sealedStale) and not(sealedRevoked) and not(sealedLate)

  // Not a property of the system: the checker must find a run that
  // violates it, which shows that the model reaches a seal with the second
  // real key and that the properties above are not empty.
  val neverSealsWithTheSecondKey = not(sealedSecond)

  val safety = and {
    withinRecord,
    withinLimit,
    sealsHaveSlots,
    noSlotWithoutLimit,
    sealsUseTheAppliedState,
  }
}

// The size a model checker explores in full: every state that two
// processes, two Revisions, two real keys and a limit of two can reach.
module managedMVP {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set()).*
}

// A larger size for random simulation: longer leases, a roll-back to the
// first real key, and blocks that do not divide the limit.
module managedLarge {
  import managed(LEASE = 2, MAX_TIME = 4, MAX_REVISION = 3, LIMIT = 3, BLOCK = 2, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set()).*
}

// Deliberately broken variant: the writer does not check again before it
// seals. Expected to violate sealsUseTheAppliedState.
module managedWithoutRecheck {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = false, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set()).*
}

// Deliberately broken variant: a writer that starts over with another real
// key keeps the slot it took for the previous one. Expected to violate
// sealsHaveSlots.
module managedKeepsSlot {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = true, ATOMIC = true, FROM_START = true, UNLIMITED = Set()).*
}

// Deliberately broken variant: the allocator adds a block to the record it
// read when the request was sent. Expected to violate withinRecord.
module managedLostUpdate {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = false, FROM_START = true, UNLIMITED = Set()).*
}

// Deliberately broken variant: a lease runs from the answer of the store.
// Expected to violate sealsUseTheAppliedState: a value is sealed LEASE or
// more after the refresh began.
module managedLeaseFromAnswer {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = false, UNLIMITED = Set()).*
}

// The second real key is one of scheme 0x02 without a limit: the key set
// switches between a real key with slots and one without, in both
// directions. The size a model checker explores in full.
module managedMixed {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(2)).*
}

// The larger size for random simulation, with the first real key without a
// limit: the key set starts without slots and can roll back to that.
module managedMixedLarge {
  import managed(LEASE = 2, MAX_TIME = 4, MAX_REVISION = 3, LIMIT = 3, BLOCK = 2, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(1)).*
}

// Deliberately broken variant: the writer does not check again before it
// seals with a real key without a limit. Expected to violate
// sealsUseTheAppliedState.
module managedMixedWithoutRecheck {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = false, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(1, 2)).*
}

// Deliberately broken variant: a writer that starts over with the real key
// without a limit keeps the slot it took for the previous one. Expected to
// violate sealsHaveSlots.
module managedMixedKeepsSlot {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = true, ATOMIC = true, FROM_START = true, UNLIMITED = Set(2)).*
}
