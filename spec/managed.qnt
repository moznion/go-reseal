// -*- mode: Bluespec; -*-

// Model of the managed Engine and the UsageBudget together: processes that
// write key sets with two real keys, on one store, one allocator and one
// provider of real keys.
//
// spec/lease.qnt checks the Engine with its store, spec/budget.qnt the
// UsageBudget of one process with its allocator, and spec/keyperiod.qnt the
// period of a real key. This model joins them, to check what none does
// alone: that the usage limit of a real key holds over all processes and
// key sets, and that a value is sealed with the real key whose slot was
// taken, also when the key set is switched to the other real key while a
// writer waits.
//
// The administrator publishes Revisions of each key set; each names the
// real key of the current generation and may revoke the permission to
// encrypt. Every process refreshes on its own: it notes the start, reads
// the store later, for each key set the current Revision, an older one or
// none, and applies what is not below its applied Revision, with a lease
// that runs from the start. A process can crash and start again with an
// empty memory.
//
// A writer checks the applied state of a key set, resolves the real key,
// waits for a slot of that key, takes it, and seals only if the state it
// checked is still the applied one, still allows encryption and still has
// a lease. When the state was replaced, it starts over with the new one:
// the slot it took stays spent and it takes another, of the new state's
// real key.
//
// A real key in UNLIMITED is one of scheme 0x02 whose generation declares
// no limit: a writer takes no slot for it and no process asks the allocator
// for one.
//
// Each process keeps slots per real key and asks the one allocator for a
// block when it has none. The allocator records a block before it answers,
// in one step, up to the limit of the key. An answer can be lost.
//
// What the environment may do beyond that is chosen by constants, so that
// each assumption is checked on its own:
//
//   - SETS: the key sets. The key sets share the real keys, and with them
//     the slots.
//   - PERIOD > 0: a process uses a real key for PERIOD after the provider
//     gave it out, and the administrator can withdraw a real key; the
//     provider then gives it out no more. A writer asks before the seal
//     whether the period of its key ended (CHECK_KEY).
//   - RESTORE: the record of the allocator is set back once, as by a
//     restore of the database or a fail-over that lost commits. A process
//     remembers the highest record it saw committed for a real key and
//     asks for nothing more once the record shows less (WATERMARK).
//   - SET_BACK: the wall clock of a host is set back. A lease ends on the
//     monotonic clock and on the wall clock, whichever comes first
//     (BOTH_CLOCKS).
//   - CRASH: a process can crash and start again.
//
// The module checks, for every real key and over all processes, that
//   - while the record was not set back, the slots taken plus the slots in
//     memory never exceed what the allocator recorded, and the record
//     never exceeds the limit,
//   - no more slots of a real key are taken than its limit allows
//     (usedWithinLimit). After the record was set back this holds only for
//     one process that does not start again: the variants with two
//     processes, with a restart and without the watermark violate it,
//     which shows what the watermark does not cover,
//   - every seal uses the real key of the slot its writer holds, so that no
//     more values are sealed with a real key than slots of it were taken;
//     a seal with a real key without a limit holds no slot, also when the
//     writer took one for the real key the key set had before,
//   - no slot of a real key without a limit is ever recorded, kept in
//     memory or taken,
//   - no value is sealed under a state other than the applied one, under a
//     state that does not allow encryption, or LEASE or more after the
//     refresh that confirmed the applied state began to read the store,
//   - no value is sealed with a real key PERIOD or more after the key was
//     withdrawn,
//   - a process whose watermark found the record set back records nothing
//     more for that real key.
//
// With RECHECK = false the writer seals without its last check; with
// KEEP_SLOT = true a writer that starts over keeps the slot it took for
// the previous real key; with ATOMIC = false the allocator adds a block to
// the record it read when the request was sent, so that two processes
// overwrite each other; with FROM_START = false a lease runs from the
// answer of the store and not from the start of the refresh; with
// CHECK_KEY = false the writer does not ask about its key before the seal;
// with BOTH_CLOCKS = false a lease ends on the wall clock alone. Each
// variant violates one of the properties above.
//
// Not modelled: the encryption deadline of a generation, which is a wall
// clock instant and follows a wall clock that is set back; a store whose
// Revisions go back; and an answer of the provider that arrives late,
// which spec/keyperiod.qnt covers.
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
  // The processes and the key sets.
  const PROCS: Set[int]
  const SETS: Set[int]
  const CRASH: bool
  // How long a real key is used after the provider gave it out; 0 for a
  // provider whose keys have no period and are never withdrawn.
  const PERIOD: int
  const CHECK_KEY: bool
  const RESTORE: bool
  const WATERMARK: bool
  const SET_BACK: bool
  const BOTH_CLOCKS: bool

  pure val KEYS = Set(1, 2)

  var now: int
  // The store: for every key set its Revision, and for every Revision
  // whether it allows encryption and which real key is the current one.
  var storeRevision: int -> int
  var writable: (int, int) -> bool
  var keyOf: (int, int) -> int
  // The Engine of each process, by process and key set.
  var applied: (int, int) -> int       // applied Revision; 0 before the first refresh
  var leaseUntil: (int, int) -> int    // on the monotonic clock
  var leaseWall: (int, int) -> int     // on the wall clock of the host
  var confirmedAt: (int, int) -> int   // when the refresh that confirmed the applied state began
  var refreshing: int -> bool
  var refreshStart: int -> int  // 0 while no refresh is in flight
  var refreshSkew: int -> int   // the skew of the wall clock when the refresh began
  // The wall clock of each host: how far it is from the time that passed.
  var skew: int -> int
  // The writer of each process.
  var writer: int -> str        // "idle", "wantSlot" or "ready": it holds its slot or needs none
  var wset: int -> int          // the key set it writes; 0 while idle
  var checked: int -> int       // Revision the writer checked
  var slotKey: int -> int       // real key of the slot the writer holds; 0 for none
  var keyAt: int -> int         // when the provider gave out the key the writer uses
  // The provider: when each process was last given each real key (-1 for
  // never), and when a real key was withdrawn (-1 while it is allowed).
  var cachedAt: (int, int) -> int
  var withdrawnAt: int -> int
  // The UsageBudget of each process.
  var remaining: (int, int) -> int   // slots in memory, by process and real key
  var request: int -> str       // "none", "sent" or "recorded"
  var requestKey: int -> int    // 0 while no request is in flight
  var grant: int -> int
  var snapshot: int -> int      // the record when the request was sent; 0 once it was recorded
  var recordedTotal: int -> int // the record after the request was recorded
  var seen: (int, int) -> int   // the highest record the process saw committed, by process and real key
  var back: (int, int) -> bool  // the process found the record of the real key set back
  // The allocator: its durable record per real key, and how often it was
  // set back.
  var allocated: int -> int
  var restores: int
  // Totals over all lives of all processes, per real key.
  var taken: int -> int
  var sealedSecond: bool        // a value was sealed with the second real key
  var sealedSecondSet: bool     // a value was sealed in a key set other than the first
  // What went wrong, if anything.
  var sealedStale: bool
  var sealedRevoked: bool
  var sealedLate: bool
  var sealedWithOtherSlot: bool
  var sealedWithdrawn: bool
  var grantedAfterBack: bool

  pure def least(a: int, b: int): int = if (a < b) a else b
  pure def most(a: int, b: int): int = if (a > b) a else b

  action init = all {
    now' = 0,
    storeRevision' = SETS.mapBy(_ => 1),
    writable' = tuples(SETS, Set(1)).mapBy(_ => true),
    keyOf' = tuples(SETS, Set(1)).mapBy(_ => 1),
    applied' = tuples(PROCS, SETS).mapBy(_ => 0),
    leaseUntil' = tuples(PROCS, SETS).mapBy(_ => 0),
    leaseWall' = tuples(PROCS, SETS).mapBy(_ => 0),
    confirmedAt' = tuples(PROCS, SETS).mapBy(_ => 0),
    refreshing' = PROCS.mapBy(_ => false),
    refreshStart' = PROCS.mapBy(_ => 0),
    refreshSkew' = PROCS.mapBy(_ => 0),
    skew' = PROCS.mapBy(_ => 0),
    writer' = PROCS.mapBy(_ => "idle"),
    wset' = PROCS.mapBy(_ => 0),
    checked' = PROCS.mapBy(_ => 0),
    slotKey' = PROCS.mapBy(_ => 0),
    keyAt' = PROCS.mapBy(_ => 0),
    cachedAt' = tuples(PROCS, KEYS).mapBy(_ => -1),
    withdrawnAt' = KEYS.mapBy(_ => -1),
    remaining' = tuples(PROCS, KEYS).mapBy(_ => 0),
    request' = PROCS.mapBy(_ => "none"),
    requestKey' = PROCS.mapBy(_ => 0),
    grant' = PROCS.mapBy(_ => 0),
    snapshot' = PROCS.mapBy(_ => 0),
    recordedTotal' = PROCS.mapBy(_ => 0),
    seen' = tuples(PROCS, KEYS).mapBy(_ => 0),
    back' = tuples(PROCS, KEYS).mapBy(_ => false),
    allocated' = KEYS.mapBy(_ => 0),
    restores' = 0,
    taken' = KEYS.mapBy(_ => 0),
    sealedSecond' = false,
    sealedSecondSet' = false,
    sealedStale' = false,
    sealedRevoked' = false,
    sealedLate' = false,
    sealedWithOtherSlot' = false,
    sealedWithdrawn' = false,
    grantedAfterBack' = false,
  }

  action keepStore = all {
    storeRevision' = storeRevision,
    writable' = writable,
    keyOf' = keyOf,
  }

  action keepEngine = all {
    applied' = applied,
    leaseUntil' = leaseUntil,
    leaseWall' = leaseWall,
    confirmedAt' = confirmedAt,
    refreshing' = refreshing,
    refreshStart' = refreshStart,
    refreshSkew' = refreshSkew,
  }

  action keepWriter = all {
    writer' = writer,
    wset' = wset,
    checked' = checked,
    slotKey' = slotKey,
    keyAt' = keyAt,
  }

  action keepKeys = all {
    cachedAt' = cachedAt,
    withdrawnAt' = withdrawnAt,
  }

  action keepBudget = all {
    remaining' = remaining,
    request' = request,
    requestKey' = requestKey,
    grant' = grant,
    snapshot' = snapshot,
    recordedTotal' = recordedTotal,
    seen' = seen,
    back' = back,
  }

  // The time, the wall clocks and the record of the allocator.
  action keepWorld = all {
    now' = now,
    skew' = skew,
    allocated' = allocated,
    restores' = restores,
  }

  action keepCounts = all {
    taken' = taken,
    sealedSecond' = sealedSecond,
    sealedSecondSet' = sealedSecondSet,
  }

  action keepFlags = all {
    sealedStale' = sealedStale,
    sealedRevoked' = sealedRevoked,
    sealedLate' = sealedLate,
    sealedWithOtherSlot' = sealedWithOtherSlot,
    sealedWithdrawn' = sealedWithdrawn,
    grantedAfterBack' = grantedAfterBack,
  }

  action tick = all {
    now < MAX_TIME,
    now' = now + 1,
    skew' = skew,
    allocated' = allocated,
    restores' = restores,
    keepStore, keepEngine, keepWriter, keepKeys, keepBudget, keepCounts, keepFlags,
  }

  // The wall clock of a host is set back by one unit of time, once.
  action setBack(p: int): bool = all {
    SET_BACK,
    skew.get(p) == 0,
    skew' = skew.set(p, -1),
    now' = now,
    allocated' = allocated,
    restores' = restores,
    keepStore, keepEngine, keepWriter, keepKeys, keepBudget, keepCounts, keepFlags,
  }

  // The administrator publishes a new Revision of a key set: it keeps or
  // switches the real key, with or without the permission to encrypt.
  action administer = {
    nondet s = oneOf(SETS)
    nondet allow = oneOf(Set(true, false))
    nondet key = oneOf(KEYS)
    val following = storeRevision.get(s) + 1
    all {
      storeRevision.get(s) < MAX_REVISION,
      storeRevision' = storeRevision.set(s, following),
      writable' = writable.put((s, following), allow),
      keyOf' = keyOf.put((s, following), key),
      keepWorld, keepEngine, keepWriter, keepKeys, keepBudget, keepCounts, keepFlags,
    }
  }

  // The administrator withdraws a real key: the provider gives it out no
  // more.
  action withdraw = {
    nondet key = oneOf(KEYS)
    all {
      PERIOD > 0,
      withdrawnAt.get(key) < 0,
      withdrawnAt' = withdrawnAt.set(key, now),
      cachedAt' = cachedAt,
      keepWorld, keepStore, keepEngine, keepWriter, keepBudget, keepCounts, keepFlags,
    }
  }

  // The record of the allocator is set back to an older value.
  action restore = {
    nondet key = oneOf(KEYS)
    nondet value = oneOf(0.to(LIMIT))
    all {
      RESTORE,
      restores == 0,
      value < allocated.get(key),
      allocated' = allocated.set(key, value),
      restores' = 1,
      now' = now,
      skew' = skew,
      keepStore, keepEngine, keepWriter, keepKeys, keepBudget, keepCounts, keepFlags,
    }
  }

  // A refresh starts.
  action start(p: int): bool = all {
    not(refreshing.get(p)),
    refreshing' = refreshing.set(p, true),
    refreshStart' = refreshStart.set(p, now),
    refreshSkew' = refreshSkew.set(p, skew.get(p)),
    applied' = applied,
    leaseUntil' = leaseUntil,
    leaseWall' = leaseWall,
    confirmedAt' = confirmedAt,
    keepWorld, keepStore, keepWriter, keepKeys, keepBudget, keepCounts, keepFlags,
  }

  // The store is read: for every key set the current Revision, an older
  // one, or none (0). An answer is applied unless it is below the applied
  // Revision; a key set that is left out keeps its state and its lease.
  action answer(p: int): bool = {
    nondet read = SETS.setOfMaps(0.to(MAX_REVISION)).oneOf()
    def accept(s: int): bool = read.get(s) > 0 and read.get(s) >= applied.get((p, s))
    val from = if (FROM_START) refreshStart.get(p) else now
    val fromWall = if (FROM_START) refreshStart.get(p) + refreshSkew.get(p) else now + skew.get(p)
    all {
      refreshing.get(p),
      SETS.forall(s => read.get(s) <= storeRevision.get(s)),
      refreshing' = refreshing.set(p, false),
      refreshStart' = refreshStart.set(p, 0),
      refreshSkew' = refreshSkew.set(p, 0),
      applied' = applied.keys().mapBy(ps => if (ps._1 == p and accept(ps._2)) read.get(ps._2) else applied.get(ps)),
      leaseUntil' = leaseUntil.keys().mapBy(ps => if (ps._1 == p and accept(ps._2)) from + LEASE else leaseUntil.get(ps)),
      leaseWall' = leaseWall.keys().mapBy(ps => if (ps._1 == p and accept(ps._2)) fromWall + LEASE else leaseWall.get(ps)),
      // The reference for sealedLate is kept apart from leaseUntil: the
      // store may have changed at any time after the refresh began.
      confirmedAt' = confirmedAt.keys().mapBy(ps => if (ps._1 == p and accept(ps._2)) refreshStart.get(p) else confirmedAt.get(ps)),
      keepWorld, keepStore, keepWriter, keepKeys, keepBudget, keepCounts, keepFlags,
    }
  }

  // The refresh fails or times out.
  action fails(p: int): bool = all {
    refreshing.get(p),
    refreshing' = refreshing.set(p, false),
    refreshStart' = refreshStart.set(p, 0),
    refreshSkew' = refreshSkew.set(p, 0),
    applied' = applied,
    leaseUntil' = leaseUntil,
    leaseWall' = leaseWall,
    confirmedAt' = confirmedAt,
    keepWorld, keepStore, keepWriter, keepKeys, keepBudget, keepCounts, keepFlags,
  }

  // The lease of the applied state of a key set has not ended: on the
  // monotonic clock and on the wall clock, or on the wall clock alone.
  def leased(p: int, s: int): bool = {
    val wall = now + skew.get(p) < leaseWall.get((p, s))
    if (BOTH_CLOCKS) now < leaseUntil.get((p, s)) and wall else wall
  }

  def usable(p: int, s: int): bool = and {
    applied.get((p, s)) > 0,
    writable.get((s, applied.get((p, s)))),
    leased(p, s),
  }

  // The state the writer checked is still the applied one and may be used.
  def stillGood(p: int): bool = usable(p, wset.get(p)) and checked.get(p) == applied.get((p, wset.get(p)))

  // The real key of the state the writer checked.
  def wanted(p: int): int = keyOf.get((wset.get(p), checked.get(p)))

  // What a writer does next for a real key: it waits for a slot, or is
  // ready at once when the key has no limit.
  def phaseFor(key: int): str = if (UNLIMITED.contains(key)) "ready" else "wantSlot"

  // The process holds the real key within its period.
  def cached(p: int, key: int): bool = cachedAt.get((p, key)) >= 0 and now < cachedAt.get((p, key)) + PERIOD

  // The provider gives the process the real key: from the process's memory
  // within the period, and otherwise only while the key is not withdrawn.
  def resolves(p: int, key: int): bool = PERIOD == 0 or cached(p, key) or withdrawnAt.get(key) < 0

  // When the key the process is given now was given out.
  def givenAt(p: int, key: int): int = if (PERIOD == 0) 0 else if (cached(p, key)) cachedAt.get((p, key)) else now

  // The period of the key the writer uses has ended.
  def lapsed(p: int): bool = PERIOD > 0 and now >= keyAt.get(p) + PERIOD

  // The writer checks the applied state of a key set, resolves the real
  // key and starts to wait for a slot, unless the real key needs none.
  action begin(p: int): bool = {
    nondet s = oneOf(SETS)
    val key = keyOf.get((s, applied.get((p, s))))
    all {
      writer.get(p) == "idle",
      usable(p, s),
      resolves(p, key),
      writer' = writer.set(p, phaseFor(key)),
      wset' = wset.set(p, s),
      checked' = checked.set(p, applied.get((p, s))),
      slotKey' = slotKey,
      keyAt' = keyAt.set(p, givenAt(p, key)),
      cachedAt' = if (PERIOD == 0) cachedAt else cachedAt.set((p, key), givenAt(p, key)),
      withdrawnAt' = withdrawnAt,
      keepWorld, keepStore, keepEngine, keepBudget, keepCounts, keepFlags,
    }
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
      sealedSecondSet' = sealedSecondSet,
      writer' = writer.set(p, "ready"),
      slotKey' = slotKey.set(p, key),
      wset' = wset,
      checked' = checked,
      keyAt' = keyAt,
      request' = request,
      requestKey' = requestKey,
      grant' = grant,
      snapshot' = snapshot,
      recordedTotal' = recordedTotal,
      seen' = seen,
      back' = back,
      keepWorld, keepStore, keepEngine, keepKeys, keepFlags,
    }
  }

  // The state was replaced while the writer waited: it starts over with
  // the new one and its real key. A slot it took stays spent.
  action startOver(p: int): bool = {
    val s = wset.get(p)
    val key = keyOf.get((s, applied.get((p, s))))
    all {
      writer.get(p) != "idle",
      checked.get(p) != applied.get((p, s)),
      usable(p, s),
      resolves(p, key),
      checked' = checked.set(p, applied.get((p, s))),
      writer' = if (KEEP_SLOT) writer else writer.set(p, phaseFor(key)),
      slotKey' = if (KEEP_SLOT) slotKey else slotKey.set(p, 0),
      wset' = wset,
      keyAt' = keyAt.set(p, givenAt(p, key)),
      cachedAt' = if (PERIOD == 0) cachedAt else cachedAt.set((p, key), givenAt(p, key)),
      withdrawnAt' = withdrawnAt,
      keepWorld, keepStore, keepEngine, keepBudget, keepCounts, keepFlags,
    }
  }

  // The writer gives up: its check failed, or the period of its key ended.
  // A slot it took stays spent. The code starts over after a key whose
  // period ended; here that is giving up and beginning again.
  action giveUp(p: int): bool = all {
    writer.get(p) != "idle",
    not(stillGood(p)) or (CHECK_KEY and lapsed(p)),
    writer' = writer.set(p, "idle"),
    wset' = wset.set(p, 0),
    checked' = checked.set(p, 0),
    slotKey' = slotKey.set(p, 0),
    keyAt' = keyAt.set(p, 0),
    keepWorld, keepStore, keepEngine, keepKeys, keepBudget, keepCounts, keepFlags,
  }

  // The writer seals one value with the real key of the state it checked.
  action seal(p: int): bool = {
    val s = wset.get(p)
    val key = wanted(p)
    all {
      writer.get(p) == "ready",
      RECHECK implies stillGood(p),
      CHECK_KEY implies not(lapsed(p)),
      sealedSecond' = (sealedSecond or key == 2),
      sealedSecondSet' = (sealedSecondSet or s != 1),
      taken' = taken,
      sealedStale' = (sealedStale or checked.get(p) != applied.get((p, s))),
      sealedRevoked' = (sealedRevoked or not(writable.get((s, checked.get(p))))),
      sealedLate' = (sealedLate or now >= confirmedAt.get((p, s)) + LEASE),
      sealedWithOtherSlot' = (sealedWithOtherSlot or slotKey.get(p) != (if (UNLIMITED.contains(key)) 0 else key)),
      sealedWithdrawn' = (sealedWithdrawn or (PERIOD > 0 and withdrawnAt.get(key) >= 0 and now >= withdrawnAt.get(key) + PERIOD)),
      grantedAfterBack' = grantedAfterBack,
      writer' = writer.set(p, "idle"),
      wset' = wset.set(p, 0),
      checked' = checked.set(p, 0),
      slotKey' = slotKey.set(p, 0),
      keyAt' = keyAt.set(p, 0),
      keepWorld, keepStore, keepEngine, keepKeys, keepBudget,
    }
  }

  // The process asks for a block of the real key its writer waits for,
  // with at most one request in flight, unless it found the record of that
  // key set back.
  action send(p: int): bool = {
    val key = wanted(p)
    all {
      writer.get(p) == "wantSlot",
      request.get(p) == "none",
      remaining.get((p, key)) == 0,
      not(WATERMARK and back.get((p, key))),
      request' = request.set(p, "sent"),
      requestKey' = requestKey.set(p, key),
      snapshot' = snapshot.set(p, allocated.get(key)),
      remaining' = remaining,
      grant' = grant,
      recordedTotal' = recordedTotal,
      seen' = seen,
      back' = back,
      keepWorld, keepStore, keepEngine, keepWriter, keepKeys, keepCounts, keepFlags,
    }
  }

  // The record shows less than the process saw committed for the real key.
  def wentBack(p: int, key: int): bool = WATERMARK and allocated.get(key) < seen.get((p, key))

  // The allocator records a whole block, or what is left of the limit.
  action record(p: int): bool = {
    val key = requestKey.get(p)
    val base = if (ATOMIC) allocated.get(key) else snapshot.get(p)
    val n = least(BLOCK, LIMIT - base)
    all {
      request.get(p) == "sent",
      not(wentBack(p, key)),
      n > 0,
      allocated' = allocated.set(key, base + n),
      grant' = grant.set(p, n),
      request' = request.set(p, "recorded"),
      requestKey' = requestKey,
      snapshot' = snapshot.set(p, 0),
      recordedTotal' = if (WATERMARK) recordedTotal.set(p, base + n) else recordedTotal,
      remaining' = remaining,
      seen' = seen,
      back' = back,
      grantedAfterBack' = (grantedAfterBack or back.get((p, key))),
      sealedStale' = sealedStale,
      sealedRevoked' = sealedRevoked,
      sealedLate' = sealedLate,
      sealedWithOtherSlot' = sealedWithOtherSlot,
      sealedWithdrawn' = sealedWithdrawn,
      now' = now,
      skew' = skew,
      restores' = restores,
      keepStore, keepEngine, keepWriter, keepKeys, keepCounts,
    }
  }

  // The process reads the record under the lock of the row and finds it
  // below its watermark: nothing is recorded, and nothing more is asked
  // for the real key.
  action detect(p: int): bool = {
    val key = requestKey.get(p)
    all {
      request.get(p) == "sent",
      wentBack(p, key),
      back' = back.set((p, key), true),
      request' = request.set(p, "none"),
      requestKey' = requestKey.set(p, 0),
      snapshot' = snapshot.set(p, 0),
      grant' = grant,
      recordedTotal' = recordedTotal,
      remaining' = remaining,
      seen' = seen,
      keepWorld, keepStore, keepEngine, keepWriter, keepKeys, keepCounts, keepFlags,
    }
  }

  // The allocator refuses or fails without recording.
  action refuse(p: int): bool = all {
    request.get(p) == "sent",
    request' = request.set(p, "none"),
    requestKey' = requestKey.set(p, 0),
    grant' = grant,
    snapshot' = snapshot.set(p, 0),
    recordedTotal' = recordedTotal,
    remaining' = remaining,
    seen' = seen,
    back' = back,
    keepWorld, keepStore, keepEngine, keepWriter, keepKeys, keepCounts, keepFlags,
  }

  // The answer arrives: the block is added to the slots of its real key,
  // and the process knows what its commit left in the record.
  action deliver(p: int): bool = {
    val key = requestKey.get(p)
    all {
      request.get(p) == "recorded",
      remaining' = remaining.set((p, key), remaining.get((p, key)) + grant.get(p)),
      seen' = if (WATERMARK) seen.set((p, key), most(seen.get((p, key)), recordedTotal.get(p))) else seen,
      request' = request.set(p, "none"),
      grant' = grant.set(p, 0),
      requestKey' = requestKey.set(p, 0),
      snapshot' = snapshot.set(p, 0),
      recordedTotal' = recordedTotal.set(p, 0),
      back' = back,
      keepWorld, keepStore, keepEngine, keepWriter, keepKeys, keepCounts, keepFlags,
    }
  }

  // The answer is lost: the block stays recorded and is never used.
  action lose(p: int): bool = all {
    request.get(p) == "recorded",
    request' = request.set(p, "none"),
    grant' = grant.set(p, 0),
    requestKey' = requestKey.set(p, 0),
    snapshot' = snapshot.set(p, 0),
    recordedTotal' = recordedTotal.set(p, 0),
    remaining' = remaining,
    seen' = seen,
    back' = back,
    keepWorld, keepStore, keepEngine, keepWriter, keepKeys, keepCounts, keepFlags,
  }

  // The process ends and a new one starts with an empty memory. The record
  // of the allocator, the clock of the host and the values already sealed
  // stay.
  action crash(p: int): bool = all {
    CRASH,
    applied' = applied.keys().mapBy(ps => if (ps._1 == p) 0 else applied.get(ps)),
    leaseUntil' = leaseUntil.keys().mapBy(ps => if (ps._1 == p) 0 else leaseUntil.get(ps)),
    leaseWall' = leaseWall.keys().mapBy(ps => if (ps._1 == p) 0 else leaseWall.get(ps)),
    confirmedAt' = confirmedAt.keys().mapBy(ps => if (ps._1 == p) 0 else confirmedAt.get(ps)),
    refreshing' = refreshing.set(p, false),
    refreshStart' = refreshStart.set(p, 0),
    refreshSkew' = refreshSkew.set(p, 0),
    writer' = writer.set(p, "idle"),
    wset' = wset.set(p, 0),
    checked' = checked.set(p, 0),
    slotKey' = slotKey.set(p, 0),
    keyAt' = keyAt.set(p, 0),
    cachedAt' = cachedAt.keys().mapBy(pk => if (pk._1 == p) -1 else cachedAt.get(pk)),
    withdrawnAt' = withdrawnAt,
    remaining' = remaining.keys().mapBy(pk => if (pk._1 == p) 0 else remaining.get(pk)),
    request' = request.set(p, "none"),
    requestKey' = requestKey.set(p, 0),
    grant' = grant.set(p, 0),
    snapshot' = snapshot.set(p, 0),
    recordedTotal' = recordedTotal.set(p, 0),
    seen' = seen.keys().mapBy(pk => if (pk._1 == p) 0 else seen.get(pk)),
    back' = back.keys().mapBy(pk => if (pk._1 == p) false else back.get(pk)),
    keepWorld, keepStore, keepCounts, keepFlags,
  }

  action step = {
    nondet p = oneOf(PROCS)
    any {
      tick,
      administer,
      withdraw,
      restore,
      setBack(p),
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
      detect(p),
      refuse(p),
      deliver(p),
      lose(p),
      crash(p),
    }
  }

  // Every run of walk is a run of step. It takes the steps that are always
  // possible, and those that undo what a process reached, less often, so
  // that the runs written for the model-based tests reach seals and
  // start-overs.
  action walk = {
    nondet p = oneOf(PROCS)
    nondet dice = oneOf(0.to(29))
    any {
      start(p),
      answer(p),
      begin(p),
      take(p),
      startOver(p),
      seal(p),
      send(p),
      record(p),
      deliver(p),
      all { dice < 4, tick },
      all { dice < 4, administer },
      all { dice < 3, fails(p) },
      all { dice < 3, refuse(p) },
      all { dice < 3, lose(p) },
      all { dice < 3, giveUp(p) },
      all { dice == 0, crash(p) },
    }
  }

  def inMemory(key: int): int = PROCS.fold(0, (sum, p) => sum + remaining.get((p, key)))

  // Over all processes, the slots taken and the slots in memory never
  // exceed what the allocator recorded, while the record was not set back.
  val withinRecord = restores > 0 or KEYS.forall(key => taken.get(key) + inMemory(key) <= allocated.get(key))

  // The record of a real key never exceeds its limit.
  val withinLimit = KEYS.forall(key => allocated.get(key) <= LIMIT)

  // No more slots of a real key are taken than its limit allows. While the
  // record was not set back this follows from the two properties above.
  // After that it holds only where the watermark covers every slot that
  // was handed out: one process that does not start again.
  val usedWithinLimit = KEYS.forall(key => taken.get(key) <= LIMIT)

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

  // No value is sealed with a real key PERIOD or more after it was
  // withdrawn.
  val keysWithinPeriod = not(sealedWithdrawn)

  // A process that found the record of a real key set back records nothing
  // more for it.
  val noGrantAfterBack = not(grantedAfterBack)

  // Not properties of the system: the checker must find runs that violate
  // them, which shows that the model reaches a seal with the second real
  // key, a seal in the second key set and a process that found the record
  // set back, and that the properties above are not empty.
  val neverSealsWithTheSecondKey = not(sealedSecond)
  val neverSealsInTheSecondSet = not(sealedSecondSet)
  val neverFindsTheRecordSetBack = tuples(PROCS, KEYS).forall(pk => not(back.get(pk)))

  val safety = and {
    withinRecord,
    withinLimit,
    usedWithinLimit,
    sealsHaveSlots,
    noSlotWithoutLimit,
    sealsUseTheAppliedState,
    keysWithinPeriod,
    noGrantAfterBack,
  }
}

// The size a model checker explores in full: every state that two
// processes, two Revisions, two real keys and a limit of two can reach.
module managedMVP {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// A larger size for random simulation: longer leases, a roll-back to the
// first real key, and blocks that do not divide the limit.
module managedLarge {
  import managed(LEASE = 2, MAX_TIME = 4, MAX_REVISION = 3, LIMIT = 3, BLOCK = 2, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: the writer does not check again before it
// seals. Expected to violate sealsUseTheAppliedState.
module managedWithoutRecheck {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = false, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: a writer that starts over with another real
// key keeps the slot it took for the previous one. Expected to violate
// sealsHaveSlots.
module managedKeepsSlot {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = true, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: the allocator adds a block to the record it
// read when the request was sent. Expected to violate withinRecord.
module managedLostUpdate {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = false, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: a lease runs from the answer of the store.
// Expected to violate sealsUseTheAppliedState: a value is sealed LEASE or
// more after the refresh began.
module managedLeaseFromAnswer {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = false, UNLIMITED = Set(), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// The second real key is one of scheme 0x02 without a limit: the key set
// switches between a real key with slots and one without, in both
// directions. The size a model checker explores in full.
module managedMixed {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(2), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// The larger size for random simulation, with the first real key without a
// limit: the key set starts without slots and can roll back to that.
module managedMixedLarge {
  import managed(LEASE = 2, MAX_TIME = 4, MAX_REVISION = 3, LIMIT = 3, BLOCK = 2, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(1), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: the writer does not check again before it
// seals with a real key without a limit. Expected to violate
// sealsUseTheAppliedState.
module managedMixedWithoutRecheck {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = false, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(1, 2), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: a writer that starts over with the real key
// without a limit keeps the slot it took for the previous one. Expected to
// violate sealsHaveSlots.
module managedMixedKeepsSlot {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = true, ATOMIC = true, FROM_START = true, UNLIMITED = Set(2), PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Two key sets that share the real keys, and with them the slots, written
// by one process: every state it can reach.
module managedTwoSets {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1), SETS = Set(1, 2), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Two key sets and two processes, for random simulation.
module managedTwoSetsLarge {
  import managed(LEASE = 2, MAX_TIME = 4, MAX_REVISION = 2, LIMIT = 3, BLOCK = 2, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1, 2), SETS = Set(1, 2), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Real keys with a period of one unit of time, which the administrator can
// withdraw, for one process: every state it can reach.
module managedKeyPeriod {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1), SETS = Set(1), CRASH = true, PERIOD = 1, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: the writer does not ask before the seal
// whether the period of its key ended. Expected to violate
// keysWithinPeriod.
module managedKeyPeriodWithoutCheck {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1), SETS = Set(1), CRASH = true, PERIOD = 1, CHECK_KEY = false, RESTORE = false, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// The wall clock of a host can be set back, for one process: every state
// it can reach. A lease ends on both clocks.
module managedClock {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = true, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: a lease ends on the wall clock alone.
// Expected to violate sealsUseTheAppliedState: after the clock was set
// back a value is sealed LEASE or more after the refresh began.
module managedWallClockOnly {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = true, BOTH_CLOCKS = false).*
}

// The record of the allocator is set back, for one process that does not
// start again and keeps a watermark: the limit of a real key still holds.
module managedRestore {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1), SETS = Set(1), CRASH = false, PERIOD = 0, CHECK_KEY = true, RESTORE = true, WATERMARK = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// What the watermark is for: without it, expected to violate
// usedWithinLimit.
module managedRestoreWithoutWatermark {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1), SETS = Set(1), CRASH = false, PERIOD = 0, CHECK_KEY = true, RESTORE = true, WATERMARK = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// What the watermark does not cover: a process that starts again has seen
// nothing. Expected to violate usedWithinLimit.
module managedRestoreWithRestart {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, RESTORE = true, WATERMARK = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// What the watermark does not cover: the slots another process was handed.
// Expected to violate usedWithinLimit. Its other properties hold.
module managedRestoreTwoProcesses {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, LIMIT = 2, BLOCK = 1, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(), PROCS = Set(1, 2), SETS = Set(1), CRASH = false, PERIOD = 0, CHECK_KEY = true, RESTORE = true, WATERMARK = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Everything at once, for random simulation: two key sets, real keys with
// a period, a wall clock that is set back, restarts, and one key without a
// limit. The record is not set back, so that every property holds.
module managedEverything {
  import managed(LEASE = 2, MAX_TIME = 4, MAX_REVISION = 3, LIMIT = 3, BLOCK = 2, RECHECK = true, KEEP_SLOT = false, ATOMIC = true, FROM_START = true, UNLIMITED = Set(2), PROCS = Set(1, 2), SETS = Set(1, 2), CRASH = true, PERIOD = 2, CHECK_KEY = true, RESTORE = false, WATERMARK = false, SET_BACK = true, BOTH_CLOCKS = true).*
}
