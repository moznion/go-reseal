// -*- mode: Bluespec; -*-

// Model of the seal path of one real key that several writers share.
//
// Each writer runs the steps of Engine.seal: check the deadline, resolve the
// key, check again, seal. Time advances and writers give up (cancellation,
// crash) between any two steps.
//
// The module checks that no value passes the last deadline check at or after
// the deadline. With RECHECK = false the last deadline check is skipped and
// the property is violated, which shows that the check is necessary.
//
// The action finish treats the last deadline check and the seal as one atomic
// step. In the Go code the process can be paused between them, so the
// guarantee is the one the model states: the deadline had not been reached at
// the last check. Neither the model nor the code bounds the time at which the
// seal completes or the value is stored.
module seal {
  const WRITERS: Set[str]
  const DEADLINE: int
  const RECHECK: bool

  var now: int
  var phase: str -> str
  // Whether a value was sealed, and whether one was sealed too late: 0 or
  // 1, so that the model has finitely many states.
  var seals: int
  var lateSeals: int

  action init = all {
    now' = 0,
    phase' = WRITERS.mapBy(w => "idle"),
    seals' = 0,
    lateSeals' = 0,
  }

  // Time passes.
  action tick = all {
    now <= DEADLINE,
    now' = now + 1,
    phase' = phase,
    seals' = seals,
    lateSeals' = lateSeals,
  }

  action move(w: str, source: str, target: str): bool = all {
    phase.get(w) == source,
    phase' = phase.set(w, target),
    now' = now,
    seals' = seals,
    lateSeals' = lateSeals,
  }

  // First deadline check. The writer then waits for the key.
  action start(w: str): bool = all {
    now < DEADLINE,
    move(w, "idle", "resolving"),
  }

  // The provider gives out the key.
  action resolve(w: str): bool = move(w, "resolving", "ready")

  // Second deadline check, then the seal.
  action finish(w: str): bool = all {
    phase.get(w) == "ready",
    if (not(RECHECK) or now < DEADLINE) all {
      seals' = 1,
      lateSeals' = if (now < DEADLINE) lateSeals else 1,
    } else all {
      seals' = seals,
      lateSeals' = lateSeals,
    },
    phase' = phase.set(w, "idle"),
    now' = now,
  }

  // Cancellation, a key that is not given out, or a crash, at any point.
  action abandon(w: str): bool = all {
    phase.get(w) != "idle",
    phase' = phase.set(w, "idle"),
    now' = now,
    seals' = seals,
    lateSeals' = lateSeals,
  }

  action writerStep = {
    nondet w = WRITERS.oneOf()
    any {
      start(w),
      resolve(w),
      finish(w),
      abandon(w),
    }
  }

  action step = any {
    tick,
    writerStep,
  }

  val noLateSeal = lateSeals == 0

  // Not a property of the system: the checker must find a run that
  // violates it, which shows that the model seals and that the property
  // above is not empty.
  val neverSeals = seals == 0

  val safety = noLateSeal
}

module sealMVP {
  import seal(WRITERS = Set("api", "worker", "batch"), DEADLINE = 3, RECHECK = true).*
}

// Deliberately broken variant: expected to violate noLateSeal.
module sealWithoutRecheck {
  import seal(WRITERS = Set("api", "worker", "batch"), DEADLINE = 3, RECHECK = false).*
}
