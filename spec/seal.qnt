// -*- mode: Bluespec; -*-

// Model of the seal path of one real key that several writers share.
//
// Each writer runs the steps of Engine.seal: check the deadline, resolve the
// key, check again, consume one slot, check again, seal. Time advances and
// writers give up (cancellation, crash) between any two steps.
//
// With LIMITED = false the real key is one of scheme 0x02 whose generation
// declares no limit: a writer does not call Consume and goes from the second
// deadline check straight to the third.
//
// The module checks that the number of seals never exceeds the slots granted,
// that granted slots never exceed the allotment and never come back, and that
// no value passes the last deadline check at or after the deadline. Without a
// limit it checks that no slot is ever granted; the number of seals is then
// not bounded. With RECHECK = false the last deadline check is skipped and
// the last property is violated, which shows that the check is necessary.
//
// The action finish treats the last deadline check and the seal as one atomic
// step. In the Go code the process can be paused between them, so the
// guarantee is the one the model states: the deadline had not been reached at
// the last check. Neither the model nor the code bounds the time at which the
// seal completes or the value is stored.
module seal {
  const WRITERS: Set[str]
  const ALLOTMENT: int
  const DEADLINE: int
  const RECHECK: bool
  const LIMITED: bool

  var now: int
  var remaining: int
  var granted: int
  var seals: int
  var lateSeals: int
  var phase: str -> str

  action init = all {
    now' = 0,
    remaining' = ALLOTMENT,
    granted' = 0,
    seals' = 0,
    lateSeals' = 0,
    phase' = WRITERS.mapBy(w => "idle"),
  }

  // Time passes.
  action tick = all {
    now <= DEADLINE,
    now' = now + 1,
    remaining' = remaining,
    granted' = granted,
    seals' = seals,
    lateSeals' = lateSeals,
    phase' = phase,
  }

  action move(w: str, source: str, target: str): bool = all {
    phase.get(w) == source,
    phase' = phase.set(w, target),
    now' = now,
    remaining' = remaining,
    granted' = granted,
    seals' = seals,
    lateSeals' = lateSeals,
  }

  // First deadline check, then the key is resolved (may wait).
  action start(w: str): bool = all {
    now < DEADLINE,
    move(w, "idle", "resolved"),
  }

  // Second deadline check, just before Consume is called. Without a limit
  // there is no Consume: the writer is ready for the third check.
  action recheck(w: str): bool =
    if (now < DEADLINE) move(w, "resolved", if (LIMITED) "consuming" else "ready") else move(w, "resolved", "idle")

  // Consume grants one slot atomically, or refuses.
  action consume(w: str): bool = all {
    phase.get(w) == "consuming",
    if (remaining > 0) all {
      remaining' = remaining - 1,
      granted' = granted + 1,
      phase' = phase.set(w, "ready"),
    } else all {
      remaining' = remaining,
      granted' = granted,
      phase' = phase.set(w, "idle"),
    },
    now' = now,
    seals' = seals,
    lateSeals' = lateSeals,
  }

  // Third deadline check, then seal. A slot that was taken is spent either
  // way.
  action finish(w: str): bool = all {
    phase.get(w) == "ready",
    if (not(RECHECK) or now < DEADLINE) all {
      seals' = seals + 1,
      lateSeals' = if (now < DEADLINE) lateSeals else lateSeals + 1,
    } else all {
      seals' = seals,
      lateSeals' = lateSeals,
    },
    phase' = phase.set(w, "idle"),
    now' = now,
    remaining' = remaining,
    granted' = granted,
  }

  // Cancellation or crash at any point. Nothing is given back.
  action abandon(w: str): bool = all {
    phase.get(w) != "idle",
    phase' = phase.set(w, "idle"),
    now' = now,
    remaining' = remaining,
    granted' = granted,
    seals' = seals,
    lateSeals' = lateSeals,
  }

  action writerStep = {
    nondet w = WRITERS.oneOf()
    any {
      start(w),
      recheck(w),
      consume(w),
      finish(w),
      abandon(w),
    }
  }

  action step = any {
    tick,
    writerStep,
  }

  val budgetHolds = and {
    LIMITED implies seals <= granted,
    granted <= ALLOTMENT,
    remaining >= 0,
    granted + remaining == ALLOTMENT,
  }

  val noLateSeal = lateSeals == 0

  // Without a limit no slot is granted.
  val noSlotWithoutLimit = LIMITED or (granted == 0 and remaining == ALLOTMENT)

  // Not a property of the system: without a limit the checker must find a
  // run that violates it, which shows that the model seals more values
  // than the allotment holds and that the properties above are not empty.
  val sealsWithinAllotment = seals <= ALLOTMENT

  val safety = budgetHolds and noLateSeal and noSlotWithoutLimit
}

module sealMVP {
  import seal(WRITERS = Set("api", "worker", "batch"), ALLOTMENT = 2, DEADLINE = 3, RECHECK = true, LIMITED = true).*
}

// Deliberately broken variant: expected to violate noLateSeal.
module sealWithoutRecheck {
  import seal(WRITERS = Set("api", "worker", "batch"), ALLOTMENT = 2, DEADLINE = 3, RECHECK = false, LIMITED = true).*
}

// A real key of scheme 0x02 without a limit. Expected to violate
// sealsWithinAllotment, which is no property of the system.
module sealUnlimited {
  import seal(WRITERS = Set("api", "worker", "batch"), ALLOTMENT = 2, DEADLINE = 3, RECHECK = true, LIMITED = false).*
}

// Deliberately broken variant without a limit: expected to violate
// noLateSeal.
module sealUnlimitedWithoutRecheck {
  import seal(WRITERS = Set("api", "worker", "batch"), ALLOTMENT = 2, DEADLINE = 3, RECHECK = false, LIMITED = false).*
}
