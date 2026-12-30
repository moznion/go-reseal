// -*- mode: Bluespec; -*-

// Model of several managed Engines: processes that write key sets with two
// real keys, on one store and one provider of real keys.
//
// spec/lease.qnt checks the Engine of one process with its store, and
// spec/keyperiod.qnt the period of a real key. This model joins them, to
// check what neither does alone: that a value is sealed with the real key of
// the applied state, also when the key set is switched to the other real key
// while a writer waits, for several processes and key sets.
//
// The administrator publishes Revisions of each key set; each names the
// real key of the current generation and may revoke the permission to
// encrypt. Every process refreshes on its own: it notes the start, reads
// the store later, for each key set the current Revision, an older one or
// none, and applies what is not below its applied Revision, with a lease
// that runs from the start. A process can crash and start again with an
// empty memory.
//
// A writer checks the applied state of a key set, waits for the provider to
// give out its real key, and seals only if the state it checked is still
// the applied one, still allows encryption and still has a lease. When the
// state was replaced, it starts over with the new one and its real key.
//
// What the environment may do beyond that is chosen by constants, so that
// each assumption can be checked on its own:
//
//   - SETS: the key sets. The key sets share the real keys.
//   - PERIOD > 0: a process uses a real key for PERIOD after the provider
//     gave it out, and the administrator can withdraw a real key; the
//     provider then gives it out no more. A writer asks before the seal
//     whether the period of its key ended (CHECK_KEY).
//   - SET_BACK: the wall clock of a host is set back. A lease ends on the
//     monotonic clock and on the wall clock, whichever comes first
//     (BOTH_CLOCKS).
//   - CRASH: a process can crash and start again.
//
// The module checks, for every real key and over all processes, that
//   - every seal uses the real key that the state the writer checked names,
//   - no value is sealed under a state other than the applied one, under a
//     state that does not allow encryption, or LEASE or more after the
//     refresh that confirmed the applied state began to read the store,
//   - no value is sealed with a real key PERIOD or more after the key was
//     withdrawn.
//
// With RECHECK = false the writer seals without its last check; with
// KEEP_KEY = true a writer that starts over keeps the real key it was given
// for the previous state; with FROM_START = false a lease runs from the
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
  const RECHECK: bool
  const KEEP_KEY: bool
  const FROM_START: bool
  // The processes and the key sets.
  const PROCS: Set[int]
  const SETS: Set[int]
  const CRASH: bool
  // How long a real key is used after the provider gave it out; 0 for a
  // provider whose keys have no period and are never withdrawn.
  const PERIOD: int
  const CHECK_KEY: bool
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
  var writer: int -> str        // "idle", "wantKey" or "ready": it holds its real key
  var wset: int -> int          // the key set it writes; 0 while idle
  var checked: int -> int       // Revision the writer checked
  var heldKey: int -> int       // real key the writer was given; 0 for none
  var keyAt: int -> int         // when the provider gave out the key the writer uses
  // The provider: when each process was last given each real key (-1 for
  // never), and when a real key was withdrawn (-1 while it is allowed).
  var cachedAt: (int, int) -> int
  var withdrawnAt: int -> int
  // What happened, over all lives of all processes.
  var sealedSecond: bool        // a value was sealed with the second real key
  var sealedSecondSet: bool     // a value was sealed in a key set other than the first
  // What went wrong, if anything.
  var sealedStale: bool
  var sealedRevoked: bool
  var sealedLate: bool
  var sealedWithOtherKey: bool
  var sealedWithdrawn: bool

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
    heldKey' = PROCS.mapBy(_ => 0),
    keyAt' = PROCS.mapBy(_ => 0),
    cachedAt' = tuples(PROCS, KEYS).mapBy(_ => -1),
    withdrawnAt' = KEYS.mapBy(_ => -1),
    sealedSecond' = false,
    sealedSecondSet' = false,
    sealedStale' = false,
    sealedRevoked' = false,
    sealedLate' = false,
    sealedWithOtherKey' = false,
    sealedWithdrawn' = false,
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
    heldKey' = heldKey,
    keyAt' = keyAt,
  }

  action keepKeys = all {
    cachedAt' = cachedAt,
    withdrawnAt' = withdrawnAt,
  }

  // The time and the wall clocks.
  action keepWorld = all {
    now' = now,
    skew' = skew,
  }

  action keepCounts = all {
    sealedSecond' = sealedSecond,
    sealedSecondSet' = sealedSecondSet,
  }

  action keepFlags = all {
    sealedStale' = sealedStale,
    sealedRevoked' = sealedRevoked,
    sealedLate' = sealedLate,
    sealedWithOtherKey' = sealedWithOtherKey,
    sealedWithdrawn' = sealedWithdrawn,
  }

  action tick = all {
    now < MAX_TIME,
    now' = now + 1,
    skew' = skew,
    keepStore, keepEngine, keepWriter, keepKeys, keepCounts, keepFlags,
  }

  // The wall clock of a host is set back by one unit of time, once.
  action setBack(p: int): bool = all {
    SET_BACK,
    skew.get(p) == 0,
    skew' = skew.set(p, -1),
    now' = now,
    keepStore, keepEngine, keepWriter, keepKeys, keepCounts, keepFlags,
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
      keepWorld, keepEngine, keepWriter, keepKeys, keepCounts, keepFlags,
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
      keepWorld, keepStore, keepEngine, keepWriter, keepCounts, keepFlags,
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
    keepWorld, keepStore, keepWriter, keepKeys, keepCounts, keepFlags,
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
      keepWorld, keepStore, keepWriter, keepKeys, keepCounts, keepFlags,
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
    keepWorld, keepStore, keepWriter, keepKeys, keepCounts, keepFlags,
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

  // The process holds the real key within its period.
  def cached(p: int, key: int): bool = cachedAt.get((p, key)) >= 0 and now < cachedAt.get((p, key)) + PERIOD

  // The provider gives the process the real key: from the process's memory
  // within the period, and otherwise only while the key is not withdrawn.
  def resolves(p: int, key: int): bool = PERIOD == 0 or cached(p, key) or withdrawnAt.get(key) < 0

  // When the key the process is given now was given out.
  def givenAt(p: int, key: int): int = if (PERIOD == 0) 0 else if (cached(p, key)) cachedAt.get((p, key)) else now

  // The period of the key the writer uses has ended.
  def lapsed(p: int): bool = PERIOD > 0 and now >= keyAt.get(p) + PERIOD

  // The writer checks the applied state of a key set and starts to wait
  // for its real key.
  action begin(p: int): bool = {
    nondet s = oneOf(SETS)
    all {
      writer.get(p) == "idle",
      usable(p, s),
      writer' = writer.set(p, "wantKey"),
      wset' = wset.set(p, s),
      checked' = checked.set(p, applied.get((p, s))),
      heldKey' = heldKey,
      keyAt' = keyAt,
      keepWorld, keepStore, keepEngine, keepKeys, keepCounts, keepFlags,
    }
  }

  // The provider gives the writer the real key it wants.
  action resolve(p: int): bool = {
    val key = wanted(p)
    all {
      writer.get(p) == "wantKey",
      resolves(p, key),
      writer' = writer.set(p, "ready"),
      heldKey' = heldKey.set(p, key),
      keyAt' = keyAt.set(p, givenAt(p, key)),
      cachedAt' = if (PERIOD == 0) cachedAt else cachedAt.set((p, key), givenAt(p, key)),
      withdrawnAt' = withdrawnAt,
      wset' = wset,
      checked' = checked,
      keepWorld, keepStore, keepEngine, keepCounts, keepFlags,
    }
  }

  // The state was replaced while the writer waited: it starts over with
  // the new one and waits for its real key.
  action startOver(p: int): bool = {
    val s = wset.get(p)
    all {
      writer.get(p) != "idle",
      checked.get(p) != applied.get((p, s)),
      usable(p, s),
      checked' = checked.set(p, applied.get((p, s))),
      writer' = if (KEEP_KEY) writer else writer.set(p, "wantKey"),
      heldKey' = if (KEEP_KEY) heldKey else heldKey.set(p, 0),
      keyAt' = if (KEEP_KEY) keyAt else keyAt.set(p, 0),
      wset' = wset,
      keepWorld, keepStore, keepEngine, keepKeys, keepCounts, keepFlags,
    }
  }

  // The writer gives up: its check failed, the provider gives out its key
  // no more, or the period of its key ended. The code starts over after a
  // key whose period ended; here that is giving up and beginning again.
  action giveUp(p: int): bool = all {
    writer.get(p) != "idle",
    or {
      not(stillGood(p)),
      writer.get(p) == "wantKey" and not(resolves(p, wanted(p))),
      writer.get(p) == "ready" and CHECK_KEY and lapsed(p),
    },
    writer' = writer.set(p, "idle"),
    wset' = wset.set(p, 0),
    checked' = checked.set(p, 0),
    heldKey' = heldKey.set(p, 0),
    keyAt' = keyAt.set(p, 0),
    keepWorld, keepStore, keepEngine, keepKeys, keepCounts, keepFlags,
  }

  // The writer seals one value with the real key it was given.
  action seal(p: int): bool = {
    val s = wset.get(p)
    val key = heldKey.get(p)
    all {
      writer.get(p) == "ready",
      RECHECK implies stillGood(p),
      CHECK_KEY implies not(lapsed(p)),
      sealedSecond' = (sealedSecond or key == 2),
      sealedSecondSet' = (sealedSecondSet or s != 1),
      sealedStale' = (sealedStale or checked.get(p) != applied.get((p, s))),
      sealedRevoked' = (sealedRevoked or not(writable.get((s, checked.get(p))))),
      sealedLate' = (sealedLate or now >= confirmedAt.get((p, s)) + LEASE),
      sealedWithOtherKey' = (sealedWithOtherKey or key != wanted(p)),
      sealedWithdrawn' = (sealedWithdrawn or (PERIOD > 0 and withdrawnAt.get(key) >= 0 and now >= withdrawnAt.get(key) + PERIOD)),
      writer' = writer.set(p, "idle"),
      wset' = wset.set(p, 0),
      checked' = checked.set(p, 0),
      heldKey' = heldKey.set(p, 0),
      keyAt' = keyAt.set(p, 0),
      keepWorld, keepStore, keepEngine, keepKeys,
    }
  }

  // The process ends and a new one starts with an empty memory. The clock
  // of the host and the values already sealed stay.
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
    heldKey' = heldKey.set(p, 0),
    keyAt' = keyAt.set(p, 0),
    cachedAt' = cachedAt.keys().mapBy(pk => if (pk._1 == p) -1 else cachedAt.get(pk)),
    withdrawnAt' = withdrawnAt,
    keepWorld, keepStore, keepCounts, keepFlags,
  }

  action step = {
    nondet p = oneOf(PROCS)
    any {
      tick,
      administer,
      withdraw,
      setBack(p),
      start(p),
      answer(p),
      fails(p),
      begin(p),
      resolve(p),
      startOver(p),
      giveUp(p),
      seal(p),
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
      resolve(p),
      startOver(p),
      seal(p),
      all { dice < 4, tick },
      all { dice < 4, administer },
      all { dice < 3, fails(p) },
      all { dice < 3, giveUp(p) },
      all { dice == 0, crash(p) },
    }
  }

  // Every seal uses the real key that the state the writer checked names.
  val sealsUseTheKeyOfTheState = not(sealedWithOtherKey)

  // No value is sealed under a state other than the applied one, under one
  // that does not allow encryption, or LEASE or more after the refresh
  // that confirmed the applied state began to read the store.
  val sealsUseTheAppliedState = not(sealedStale) and not(sealedRevoked) and not(sealedLate)

  // No value is sealed with a real key PERIOD or more after it was
  // withdrawn.
  val keysWithinPeriod = not(sealedWithdrawn)

  // Not properties of the system: the checker must find runs that violate
  // them, which shows that the model reaches a seal with the second real
  // key and a seal in the second key set, and that the properties above are
  // not empty.
  val neverSealsWithTheSecondKey = not(sealedSecond)
  val neverSealsInTheSecondSet = not(sealedSecondSet)

  val safety = and {
    sealsUseTheKeyOfTheState,
    sealsUseTheAppliedState,
    keysWithinPeriod,
  }
}

// The size a model checker explores in full: every state that two
// processes, two Revisions and two real keys can reach.
module managedMVP {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, RECHECK = true, KEEP_KEY = false, FROM_START = true, PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// A larger size for random simulation: longer leases and a roll-back to the
// first real key.
module managedLarge {
  import managed(LEASE = 2, MAX_TIME = 4, MAX_REVISION = 3, RECHECK = true, KEEP_KEY = false, FROM_START = true, PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: the writer does not check again before it
// seals. Expected to violate sealsUseTheAppliedState.
module managedWithoutRecheck {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, RECHECK = false, KEEP_KEY = false, FROM_START = true, PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: a writer that starts over with another real
// key keeps the one it was given for the previous state. Expected to violate
// sealsUseTheKeyOfTheState.
module managedKeepsKey {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, RECHECK = true, KEEP_KEY = true, FROM_START = true, PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: a lease runs from the answer of the store.
// Expected to violate sealsUseTheAppliedState: a value is sealed LEASE or
// more after the refresh began.
module managedLeaseFromAnswer {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, RECHECK = true, KEEP_KEY = false, FROM_START = false, PROCS = Set(1, 2), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Two key sets that share the real keys, written by one process: every state it can reach.
module managedTwoSets {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, RECHECK = true, KEEP_KEY = false, FROM_START = true, PROCS = Set(1), SETS = Set(1, 2), CRASH = true, PERIOD = 0, CHECK_KEY = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Two key sets and two processes, for random simulation.
module managedTwoSetsLarge {
  import managed(LEASE = 2, MAX_TIME = 4, MAX_REVISION = 2, RECHECK = true, KEEP_KEY = false, FROM_START = true, PROCS = Set(1, 2), SETS = Set(1, 2), CRASH = true, PERIOD = 0, CHECK_KEY = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Real keys with a period of one unit of time, which the administrator can
// withdraw, for one process: every state it can reach.
module managedKeyPeriod {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, RECHECK = true, KEEP_KEY = false, FROM_START = true, PROCS = Set(1), SETS = Set(1), CRASH = true, PERIOD = 1, CHECK_KEY = true, SET_BACK = false, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: the writer does not ask before the seal
// whether the period of its key ended. Expected to violate
// keysWithinPeriod.
module managedKeyPeriodWithoutCheck {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, RECHECK = true, KEEP_KEY = false, FROM_START = true, PROCS = Set(1), SETS = Set(1), CRASH = true, PERIOD = 1, CHECK_KEY = false, SET_BACK = false, BOTH_CLOCKS = true).*
}

// The wall clock of a host can be set back, for one process: every state
// it can reach. A lease ends on both clocks.
module managedClock {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, RECHECK = true, KEEP_KEY = false, FROM_START = true, PROCS = Set(1), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, SET_BACK = true, BOTH_CLOCKS = true).*
}

// Deliberately broken variant: a lease ends on the wall clock alone.
// Expected to violate sealsUseTheAppliedState: after the clock was set
// back a value is sealed LEASE or more after the refresh began.
module managedWallClockOnly {
  import managed(LEASE = 1, MAX_TIME = 2, MAX_REVISION = 2, RECHECK = true, KEEP_KEY = false, FROM_START = true, PROCS = Set(1), SETS = Set(1), CRASH = true, PERIOD = 0, CHECK_KEY = true, SET_BACK = true, BOTH_CLOCKS = false).*
}

// Everything at once, for random simulation: two key sets, real keys with
// a period, a wall clock that is set back, and restarts.
module managedEverything {
  import managed(LEASE = 2, MAX_TIME = 4, MAX_REVISION = 3, RECHECK = true, KEEP_KEY = false, FROM_START = true, PROCS = Set(1, 2), SETS = Set(1, 2), CRASH = true, PERIOD = 2, CHECK_KEY = true, SET_BACK = true, BOTH_CLOCKS = true).*
}
