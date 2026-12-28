// -*- mode: Bluespec; -*-

// Model of the managed Engine for one key set: the metadata store, the
// refresh that reads it, the lease, and one writer.
//
// The administrator raises the Revision of the store and may revoke the
// permission to encrypt. A refresh notes its start time, reads the store at
// some later moment — possibly an older Revision, as a lagging replica would
// return — and answers later still, or fails. The Engine applies a higher
// Revision, extends the lease for the same one, and ignores a lower one. The
// lease runs from the start of the refresh.
//
// The writer checks the applied state, waits (for the key and for its usage
// slot), and seals only if the state it checked is still the applied one,
// still allows encryption and still has a lease.
//
// A Revision of the store can be off the history of the key set, as a state
// that maps a known generation to another real key is. Such a Revision and
// any other one contradict each other. The Engine does not apply a Revision
// that contradicts the applied one, stops encryption, and remembers the
// highest Revision it has seen: only a Revision above that one, without a
// contradiction, resumes. The first state an Engine reads has nothing to
// contradict and is applied as it is: an Engine that starts cannot tell
// whether it is off the history.
//
// The store can also answer with altered content for a Revision, as a
// second writer of the store or a damaged replica would. Altered content is
// off the history as well. When the Engine reads the applied Revision with
// other content than the applied one, it cannot tell which is right: it
// stops encryption until a higher Revision arrives without a contradiction.
//
// The module checks that no value is sealed
//   - under a state other than the applied one,
//   - under a state that does not allow encryption,
//   - LEASE or more after the store was last read for the applied state,
//   - while a Revision above the applied one is known to contradict it, or
//     after the applied Revision was read with other content,
// that a contradicting Revision is never applied, and that the applied
// Revision never goes back.
//
// With RECHECK = false the writer seals with the state it checked before it
// waited; with FROM_START = false the lease runs from the answer of the
// refresh; with IGNORE_OLDER = false a lower Revision is applied; with
// REMEMBER = false an answer at or below a refused Revision clears the
// conflict. Each variant violates one of the properties above.
module lease {
  const LEASE: int
  const MAX_TIME: int
  const MAX_REVISION: int
  const RECHECK: bool
  const FROM_START: bool
  const IGNORE_OLDER: bool
  const REMEMBER: bool

  var now: int
  // The store: its Revision, and for every Revision whether it allows
  // encryption.
  var storeRevision: int
  var writable: int -> bool
  var contradicts: int -> bool   // the Revision is off the history of the key set
  // The refresh in flight.
  var refresh: str        // "none", "sent" or "read"
  var refreshStart: int
  var readRevision: int
  var readAltered: bool   // the answer carries altered content
  var readAt: int
  // The Engine.
  var applied: int        // applied Revision; 0 before the first refresh
  var leaseUntil: int
  var confirmedAt: int    // when the store was read for the applied state
  var appliedAltered: bool // the applied state is altered content
  var highest: int        // highest Revision seen, applied or refused
  var conflict: bool      // a contradicting state was seen and not resolved
  // What the Engine has seen, whatever its conflict flag says.
  var refusedHighest: bool // the highest Revision seen was refused
  var tampered: bool       // the applied Revision was read with other content
  // The writer.
  var writer: str         // "idle" or "waiting"
  var checked: int        // Revision the writer checked
  // What went wrong, if anything.
  var sealedStale: bool
  var sealedRevoked: bool
  var sealedLate: bool
  var wentBack: bool
  var appliedBad: bool
  var sealedInConflict: bool

  action init = all {
    contradicts' = Map(1 -> false),
    readAltered' = false,
    appliedAltered' = false,
    refusedHighest' = false,
    tampered' = false,
    highest' = 0,
    conflict' = false,
    appliedBad' = false,
    sealedInConflict' = false,
    now' = 0,
    storeRevision' = 1,
    writable' = Map(1 -> true),
    refresh' = "none",
    refreshStart' = 0,
    readRevision' = 0,
    readAt' = 0,
    applied' = 0,
    leaseUntil' = 0,
    confirmedAt' = 0,
    writer' = "idle",
    checked' = 0,
    sealedStale' = false,
    sealedRevoked' = false,
    sealedLate' = false,
    wentBack' = false,
  }

  action keepStore = all {
    storeRevision' = storeRevision,
    writable' = writable,
    contradicts' = contradicts,
  }

  action keepRefresh = all {
    refresh' = refresh,
    refreshStart' = refreshStart,
    readRevision' = readRevision,
    readAltered' = readAltered,
    readAt' = readAt,
  }

  action keepEngine = all {
    appliedAltered' = appliedAltered,
    refusedHighest' = refusedHighest,
    tampered' = tampered,
    applied' = applied,
    leaseUntil' = leaseUntil,
    confirmedAt' = confirmedAt,
    highest' = highest,
    conflict' = conflict,
  }

  action keepWriter = all {
    writer' = writer,
    checked' = checked,
  }

  action keepFlags = all {
    sealedStale' = sealedStale,
    sealedRevoked' = sealedRevoked,
    sealedLate' = sealedLate,
    wentBack' = wentBack,
    appliedBad' = appliedBad,
    sealedInConflict' = sealedInConflict,
  }

  action tick = all {
    now < MAX_TIME,
    now' = now + 1,
    keepStore, keepRefresh, keepEngine, keepWriter, keepFlags,
  }

  // The administrator publishes a new Revision, with or without the
  // permission to encrypt.
  action administer = all {
    storeRevision < MAX_REVISION,
    nondet allow = oneOf(Set(true, false))
    nondet bad = oneOf(Set(true, false))
    all {
      storeRevision' = storeRevision + 1,
      writable' = writable.put(storeRevision + 1, allow),
      contradicts' = contradicts.put(storeRevision + 1, bad),
    },
    now' = now,
    keepRefresh, keepEngine, keepWriter, keepFlags,
  }

  action send = all {
    refresh == "none",
    refresh' = "sent",
    refreshStart' = now,
    readRevision' = readRevision,
    readAltered' = readAltered,
    readAt' = readAt,
    now' = now,
    keepStore, keepEngine, keepWriter, keepFlags,
  }

  // The store is read: the current Revision, or an older one, with its
  // content or with altered content.
  action read = all {
    refresh == "sent",
    nondet revision = oneOf(1.to(storeRevision))
    nondet altered = oneOf(Set(false, true))
    all {
      readRevision' = revision,
      readAltered' = altered,
    },
    readAt' = now,
    refresh' = "read",
    refreshStart' = refreshStart,
    now' = now,
    keepStore, keepEngine, keepWriter, keepFlags,
  }

  // The answer arrives and is applied.
  action answer = all {
    refresh == "read",
    val until = if (FROM_START) refreshStart + LEASE else now + LEASE
    // The answer is the applied state again.
    val sameContent = readRevision == applied and readAltered == appliedAltered
    val offRead = contradicts.get(readRevision) or readAltered
    val offApplied = contradicts.get(applied) or appliedAltered
    // The answer contradicts the applied state: it is the applied Revision
    // with other content, or one of the two is off the history. Before the
    // first state is applied, nothing contradicts.
    val bad = applied > 0 and not(sameContent) and (readRevision == applied or offRead or offApplied)
    // The floor below which nothing is accepted.
    val floor = if (REMEMBER) highest else applied
    val newer = readRevision > floor
    val same = readRevision == floor and sameContent and (not(conflict) or not(REMEMBER))
    // The applied Revision, with other content, and nothing above it.
    val otherContent = bad and readRevision == applied and readRevision == highest
    val accept = ((newer or same) and not(bad)) or (not(IGNORE_OLDER) and not(bad))
    all {
      applied' = if (accept) readRevision else applied,
      appliedAltered' = if (accept) readAltered else appliedAltered,
      refusedHighest' = if (readRevision > highest) bad
                        else if (accept and readRevision >= highest) false
                        else refusedHighest,
      tampered' = if (accept and readRevision > applied) false else (tampered or otherContent),
      leaseUntil' = if (accept) until else leaseUntil,
      confirmedAt' = if (accept) readAt else confirmedAt,
      highest' = if (readRevision > highest) readRevision else highest,
      conflict' = if (accept) false else (conflict or (bad and readRevision > applied) or otherContent),
      wentBack' = (wentBack or (accept and readRevision < applied)),
      appliedBad' = (appliedBad or (accept and bad)),
    },
    refresh' = "none",
    refreshStart' = refreshStart,
    readRevision' = readRevision,
    readAltered' = readAltered,
    readAt' = readAt,
    now' = now,
    keepStore, keepWriter,
    sealedStale' = sealedStale,
    sealedRevoked' = sealedRevoked,
    sealedLate' = sealedLate,
    sealedInConflict' = sealedInConflict,
  }

  // The refresh fails or times out, before or after the store was read.
  action lose = all {
    refresh != "none",
    refresh' = "none",
    refreshStart' = refreshStart,
    readRevision' = readRevision,
    readAltered' = readAltered,
    readAt' = readAt,
    now' = now,
    keepStore, keepEngine, keepWriter, keepFlags,
  }

  // A Revision above the applied one is known to contradict it, or the
  // applied Revision was read with other content. These are facts about
  // what the Engine has seen, independent of its conflict flag.
  val refusedAbove = (highest > applied and refusedHighest) or tampered

  val usable = and {
    applied > 0,
    not(conflict),
    writable.get(applied),
    now < leaseUntil,
  }

  // The writer checks the applied state and starts to wait.
  action check = all {
    writer == "idle",
    usable,
    writer' = "waiting",
    checked' = applied,
    now' = now,
    keepStore, keepRefresh, keepEngine, keepFlags,
  }

  // The writer gives up: its last check failed.
  action abort = all {
    writer == "waiting",
    RECHECK,
    not(usable and checked == applied),
    writer' = "idle",
    checked' = 0,
    now' = now,
    keepStore, keepRefresh, keepEngine, keepFlags,
  }

  // The writer seals one value.
  action seal = all {
    writer == "waiting",
    RECHECK implies (usable and checked == applied),
    sealedStale' = (sealedStale or checked != applied),
    sealedRevoked' = (sealedRevoked or not(writable.get(checked))),
    sealedLate' = (sealedLate or now >= confirmedAt + LEASE),
    sealedInConflict' = (sealedInConflict or refusedAbove),
    wentBack' = wentBack,
    appliedBad' = appliedBad,
    writer' = "idle",
    checked' = 0,
    now' = now,
    keepStore, keepRefresh, keepEngine,
  }

  action step = any {
    tick,
    administer,
    send,
    read,
    answer,
    lose,
    check,
    abort,
    seal,
  }

  // No value is sealed under a state other than the applied one, or under
  // one that does not allow encryption.
  val sealsUseTheAppliedState = not(sealedStale) and not(sealedRevoked)

  // No value is sealed LEASE or more after the store was read for the
  // applied state.
  val sealsWithinTheLease = not(sealedLate)

  // The lease never promises more than LEASE after that read.
  val leaseIsBounded = applied > 0 implies leaseUntil <= confirmedAt + LEASE

  // The applied Revision never goes back, so a revoked state is not used
  // again once a later one was applied.
  val revisionNeverGoesBack = not(wentBack)

  // A contradicting Revision is never applied, and nothing is sealed while
  // the highest Revision seen is a refused one.
  val contradictionsStop = not(appliedBad) and not(sealedInConflict)

  val safety = and {
    contradictionsStop,
    sealsUseTheAppliedState,
    sealsWithinTheLease,
    leaseIsBounded,
    revisionNeverGoesBack,
  }
}

module leaseMVP {
  import lease(LEASE = 3, MAX_TIME = 8, MAX_REVISION = 3, RECHECK = true, FROM_START = true, IGNORE_OLDER = true, REMEMBER = true).*
}

// Deliberately broken variant: the writer does not check again after
// waiting. Expected to violate sealsUseTheAppliedState.
module leaseWithoutRecheck {
  import lease(LEASE = 3, MAX_TIME = 8, MAX_REVISION = 3, RECHECK = false, FROM_START = true, IGNORE_OLDER = true, REMEMBER = true).*
}

// Deliberately broken variant: the lease runs from the answer of the
// refresh. Expected to violate leaseIsBounded and sealsWithinTheLease.
module leaseFromAnswer {
  import lease(LEASE = 3, MAX_TIME = 8, MAX_REVISION = 3, RECHECK = true, FROM_START = false, IGNORE_OLDER = true, REMEMBER = true).*
}

// Deliberately broken variant: a lower Revision is applied. Expected to
// violate revisionNeverGoesBack.
module leaseAppliesOlder {
  import lease(LEASE = 3, MAX_TIME = 8, MAX_REVISION = 3, RECHECK = true, FROM_START = true, IGNORE_OLDER = false, REMEMBER = true).*
}

// Deliberately broken variant: the Engine does not remember a refused
// Revision, so an answer at the applied Revision clears the conflict.
// Expected to violate contradictionsStop.
module leaseForgetsRefusal {
  import lease(LEASE = 3, MAX_TIME = 8, MAX_REVISION = 3, RECHECK = true, FROM_START = true, IGNORE_OLDER = true, REMEMBER = false).*
}
