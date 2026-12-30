// -*- mode: Bluespec; -*-

// Model of the time for which a provider of real keys gives out a real key
// that a key management service allowed, as the Provider of contrib/awskms
// does.
//
// A caller asks the provider for the key. While the provider holds the key
// within its period, it answers from memory. Otherwise it sends a request to
// the service, which allows it unless the administrator withdrew the key.
// The answer arrives later, after any length of time. The period of the key
// counts from the time of the request, and an answer that arrives after the
// period is not given out.
//
// The module checks that the key is not given out PERIOD or more after it
// was withdrawn. With CHECK_ANSWER = false the provider gives out an answer
// whenever it arrives, and with FROM_REQUEST = false the period counts from
// the arrival; each variant violates the property.
//
// What a caller does with the key it was given is not modelled: the time to
// the seal is not bounded.
module keyperiod {
  const CALLERS: Set[str]
  const PERIOD: int
  const HORIZON: int
  const CHECK_ANSWER: bool
  const FROM_REQUEST: bool

  var now: int
  var withdrawnAt: int     // -1 while the service allows the key
  // "idle", "asking" the service, or "allowed": the answer is on its way
  var phase: str -> str
  var askedAt: str -> int  // when the caller's request began
  var heldSince: int       // when the period of the key in memory began; -1 without one
  // Whether the key was given out, after it was withdrawn, and too late: 0
  // or 1, so that the model has finitely many states.
  var given: int
  var givenAfter: int
  var givenLate: int

  action init = all {
    now' = 0,
    withdrawnAt' = -1,
    phase' = CALLERS.mapBy(_ => "idle"),
    askedAt' = CALLERS.mapBy(_ => 0),
    heldSince' = -1,
    given' = 0,
    givenAfter' = 0,
    givenLate' = 0,
  }

  action keepGiven = all {
    given' = given,
    givenAfter' = givenAfter,
    givenLate' = givenLate,
  }

  // The provider gives the key to a caller.
  action give = all {
    given' = 1,
    givenAfter' = if (withdrawnAt >= 0) 1 else givenAfter,
    givenLate' = if (withdrawnAt >= 0 and now >= withdrawnAt + PERIOD) 1 else givenLate,
  }

  action tick = all {
    now < HORIZON,
    now' = now + 1,
    withdrawnAt' = withdrawnAt,
    phase' = phase,
    askedAt' = askedAt,
    heldSince' = heldSince,
    keepGiven,
  }

  // The administrator disables the key of the service.
  action withdraw = all {
    withdrawnAt < 0,
    withdrawnAt' = now,
    now' = now,
    phase' = phase,
    askedAt' = askedAt,
    heldSince' = heldSince,
    keepGiven,
  }

  val held = heldSince >= 0 and now < heldSince + PERIOD

  // The provider answers from memory.
  action fromMemory(c: str): bool = all {
    phase.get(c) == "idle",
    held,
    give,
    now' = now,
    withdrawnAt' = withdrawnAt,
    phase' = phase,
    askedAt' = askedAt,
    heldSince' = heldSince,
  }

  // The request to the service begins.
  action ask(c: str): bool = all {
    phase.get(c) == "idle",
    not(held),
    phase' = phase.set(c, "asking"),
    askedAt' = askedAt.set(c, now),
    now' = now,
    withdrawnAt' = withdrawnAt,
    heldSince' = heldSince,
    keepGiven,
  }

  // The service allows the request, or refuses it.
  action decide(c: str): bool = all {
    phase.get(c) == "asking",
    phase' = phase.set(c, if (withdrawnAt < 0) "allowed" else "idle"),
    askedAt' = askedAt,
    now' = now,
    withdrawnAt' = withdrawnAt,
    heldSince' = heldSince,
    keepGiven,
  }

  // The answer arrives. Within the period the caller receives the key, and
  // the provider keeps it.
  action arrive(c: str): bool = all {
    phase.get(c) == "allowed",
    if (not(CHECK_ANSWER) or now < askedAt.get(c) + PERIOD) all {
      give,
      heldSince' = if (FROM_REQUEST) askedAt.get(c) else now,
    } else all {
      keepGiven,
      heldSince' = heldSince,
    },
    phase' = phase.set(c, "idle"),
    askedAt' = askedAt,
    now' = now,
    withdrawnAt' = withdrawnAt,
  }

  action step = any {
    tick,
    withdraw,
    {
      nondet c = CALLERS.oneOf()
      any { fromMemory(c), ask(c), decide(c), arrive(c) }
    },
  }

  // The key is not given out PERIOD or more after it was withdrawn.
  val notGivenAfterThePeriod = givenLate == 0

  // Not a property of the system: the checker must find a run that
  // violates it, which shows that the model gives out the key after it was
  // withdrawn, within the period, and that the property above is not empty.
  val notGivenAfterWithdrawal = givenAfter == 0

  val safety = notGivenAfterThePeriod
}

module keyperiodMVP {
  import keyperiod(CALLERS = Set("api", "worker"), PERIOD = 2, HORIZON = 5, CHECK_ANSWER = true, FROM_REQUEST = true).*
}

// Deliberately broken variant: an answer that arrives after the period is
// given out. Expected to violate notGivenAfterThePeriod.
module keyperiodLateAnswer {
  import keyperiod(CALLERS = Set("api", "worker"), PERIOD = 2, HORIZON = 5, CHECK_ANSWER = false, FROM_REQUEST = true).*
}

// Deliberately broken variant: the period counts from the arrival of the
// answer. Expected to violate notGivenAfterThePeriod.
module keyperiodFromAnswer {
  import keyperiod(CALLERS = Set("api", "worker"), PERIOD = 2, HORIZON = 5, CHECK_ANSWER = true, FROM_REQUEST = false).*
}
