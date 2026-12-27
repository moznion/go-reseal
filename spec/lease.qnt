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
// The module checks that no value is sealed
//   - under a state other than the applied one,
//   - under a state that does not allow encryption,
//   - LEASE or more after the store was last read for the applied state,
// and that the applied Revision never goes back.
//
// With RECHECK = false the writer seals with the state it checked before it
// waited; with FROM_START = false the lease runs from the answer of the
// refresh; with IGNORE_OLDER = false a lower Revision is applied. Each
// variant violates one of the properties above.
module lease {
  const LEASE: int
  const MAX_TIME: int
  const MAX_REVISION: int
  const RECHECK: bool
  const FROM_START: bool
  const IGNORE_OLDER: bool

  var now: int
  // The store: its Revision, and for every Revision whether it allows
  // encryption.
  var storeRevision: int
  var writable: int -> bool
  // The refresh in flight.
  var refresh: str        // "none", "sent" or "read"
  var refreshStart: int
  var readRevision: int
  var readAt: int
  // The Engine.
  var applied: int        // applied Revision; 0 before the first refresh
  var leaseUntil: int
  var confirmedAt: int    // when the store was read for the applied state
  // The writer.
  var writer: str         // "idle" or "waiting"
  var checked: int        // Revision the writer checked
  // What went wrong, if anything.
  var sealedStale: bool
  var sealedRevoked: bool
  var sealedLate: bool
  var wentBack: bool

  action init = all {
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
  }

  action keepRefresh = all {
    refresh' = refresh,
    refreshStart' = refreshStart,
    readRevision' = readRevision,
    readAt' = readAt,
  }

  action keepEngine = all {
    applied' = applied,
    leaseUntil' = leaseUntil,
    confirmedAt' = confirmedAt,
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
    all {
      storeRevision' = storeRevision + 1,
      writable' = writable.put(storeRevision + 1, allow),
    },
    now' = now,
    keepRefresh, keepEngine, keepWriter, keepFlags,
  }

  action send = all {
    refresh == "none",
    refresh' = "sent",
    refreshStart' = now,
    readRevision' = readRevision,
    readAt' = readAt,
    now' = now,
    keepStore, keepEngine, keepWriter, keepFlags,
  }

  // The store is read: the current Revision, or an older one.
  action read = all {
    refresh == "sent",
    nondet revision = oneOf(1.to(storeRevision))
    readRevision' = revision,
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
    val accept = readRevision >= applied or not(IGNORE_OLDER)
    all {
      applied' = if (accept) readRevision else applied,
      leaseUntil' = if (accept) until else leaseUntil,
      confirmedAt' = if (accept) readAt else confirmedAt,
      wentBack' = (wentBack or (accept and readRevision < applied)),
    },
    refresh' = "none",
    refreshStart' = refreshStart,
    readRevision' = readRevision,
    readAt' = readAt,
    now' = now,
    keepStore, keepWriter,
    sealedStale' = sealedStale,
    sealedRevoked' = sealedRevoked,
    sealedLate' = sealedLate,
  }

  // The refresh fails or times out, before or after the store was read.
  action lose = all {
    refresh != "none",
    refresh' = "none",
    refreshStart' = refreshStart,
    readRevision' = readRevision,
    readAt' = readAt,
    now' = now,
    keepStore, keepEngine, keepWriter, keepFlags,
  }

  val usable = and {
    applied > 0,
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
    wentBack' = wentBack,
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

  val safety = and {
    sealsUseTheAppliedState,
    sealsWithinTheLease,
    leaseIsBounded,
    revisionNeverGoesBack,
  }
}

module leaseMVP {
  import lease(LEASE = 3, MAX_TIME = 8, MAX_REVISION = 3, RECHECK = true, FROM_START = true, IGNORE_OLDER = true).*
}

// Deliberately broken variant: the writer does not check again after
// waiting. Expected to violate sealsUseTheAppliedState.
module leaseWithoutRecheck {
  import lease(LEASE = 3, MAX_TIME = 8, MAX_REVISION = 3, RECHECK = false, FROM_START = true, IGNORE_OLDER = true).*
}

// Deliberately broken variant: the lease runs from the answer of the
// refresh. Expected to violate leaseIsBounded and sealsWithinTheLease.
module leaseFromAnswer {
  import lease(LEASE = 3, MAX_TIME = 8, MAX_REVISION = 3, RECHECK = true, FROM_START = false, IGNORE_OLDER = true).*
}

// Deliberately broken variant: a lower Revision is applied. Expected to
// violate revisionNeverGoesBack.
module leaseAppliesOlder {
  import lease(LEASE = 3, MAX_TIME = 8, MAX_REVISION = 3, RECHECK = true, FROM_START = true, IGNORE_OLDER = false).*
}
