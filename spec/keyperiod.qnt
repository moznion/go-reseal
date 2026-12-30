// -*- mode: Bluespec; -*-

// Model of the time for which writers use a real key that a key management
// service allowed, as a reseal.RevocableKeyProvider with a cache period
// gives it out.
//
// A writer asks the service for the key. The service answers while it
// allows the key; the period of the key counts from the time of the
// request, and an answer that arrives after the period is not used. The
// writer then waits for its usage slot, for any length of time, and seals
// after the last check. The administrator withdraws the key at some time;
// from then on the service answers no request.
//
// The module checks that no value is sealed PERIOD or more after the key
// was withdrawn. With RECHECK = false the writer does not ask before the
// seal whether the period of its key ended, and the property is violated,
// which shows that the check is necessary.
//
// The action finish treats the last check and the seal as one atomic step,
// as the model of the seal path does: the guarantee is that the period had
// not ended at the last check.
module keyperiod {
  const WRITERS: Set[str]
  const PERIOD: int
  const HORIZON: int
  const RECHECK: bool

  var now: int
  var withdrawnAt: int     // -1 while the service allows the key
  var phase: str -> str
  var askedAt: str -> int  // when the writer's request began
  // Whether a value was sealed, and whether one was sealed too late: 0 or
  // 1, so that the model has finitely many states.
  var seals: int
  var lateSeals: int

  action init = all {
    now' = 0,
    withdrawnAt' = -1,
    phase' = WRITERS.mapBy(w => "idle"),
    askedAt' = WRITERS.mapBy(w => 0),
    seals' = 0,
    lateSeals' = 0,
  }

  action tick = all {
    now < HORIZON,
    now' = now + 1,
    withdrawnAt' = withdrawnAt,
    phase' = phase,
    askedAt' = askedAt,
    seals' = seals,
    lateSeals' = lateSeals,
  }

  // The administrator disables the key of the service.
  action withdraw = all {
    withdrawnAt < 0,
    withdrawnAt' = now,
    now' = now,
    phase' = phase,
    askedAt' = askedAt,
    seals' = seals,
    lateSeals' = lateSeals,
  }

  action move(w: str, source: str, target: str): bool = all {
    phase.get(w) == source,
    phase' = phase.set(w, target),
    now' = now,
    withdrawnAt' = withdrawnAt,
    seals' = seals,
    lateSeals' = lateSeals,
  }

  // The request to the service begins.
  action ask(w: str): bool = all {
    move(w, "idle", "asking"),
    askedAt' = askedAt.set(w, now),
  }

  // The service answers, or refuses. An answer after the period of the
  // request is not used.
  action answer(w: str): bool = all {
    if (withdrawnAt < 0 and now < askedAt.get(w) + PERIOD) move(w, "asking", "waiting") else move(w, "asking", "idle"),
    askedAt' = askedAt,
  }

  // The usage slot arrives.
  action slot(w: str): bool = all {
    move(w, "waiting", "ready"),
    askedAt' = askedAt,
  }

  // The last check, then the seal. A writer whose key is beyond its period
  // starts over.
  action finish(w: str): bool = all {
    phase.get(w) == "ready",
    if (not(RECHECK) or now < askedAt.get(w) + PERIOD) all {
      seals' = 1,
      lateSeals' = if (withdrawnAt >= 0 and now >= withdrawnAt + PERIOD) 1 else lateSeals,
    } else all {
      seals' = seals,
      lateSeals' = lateSeals,
    },
    phase' = phase.set(w, "idle"),
    now' = now,
    withdrawnAt' = withdrawnAt,
    askedAt' = askedAt,
  }

  action step = any {
    tick,
    withdraw,
    {
      nondet w = WRITERS.oneOf()
      any { ask(w), answer(w), slot(w), finish(w) }
    },
  }

  // The key is not used PERIOD or more after it was withdrawn.
  val noSealAfterThePeriod = lateSeals == 0

  // Not a property of the system: the checker must find a run that
  // violates it, which shows that the model seals after the key was
  // withdrawn, within the period, and that the property above is not empty.
  val noSealAfterWithdrawal = withdrawnAt < 0 or seals == 0

  val safety = noSealAfterThePeriod
}

module keyperiodMVP {
  import keyperiod(WRITERS = Set("api", "worker"), PERIOD = 2, HORIZON = 5, RECHECK = true).*
}

// Deliberately broken variant: expected to violate noSealAfterThePeriod.
module keyperiodWithoutRecheck {
  import keyperiod(WRITERS = Set("api", "worker"), PERIOD = 2, HORIZON = 5, RECHECK = false).*
}
