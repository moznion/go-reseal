// -*- mode: Bluespec; -*-

// Model of managed.UsageBudget for one real key in one process, together with
// the durable allocator it draws on.
//
// The process asks the allocator for a block when its slots run low, with at
// most one request in flight. The allocator records a block in full before it
// answers. The answer can be lost, the process can crash and restart with an
// empty memory, and the key can be retired while a request is in flight.
//
// Callers declare a limit for the key: LIMIT, which is the one the allocator
// has on record, or OTHER, as a second Engine with a different ledger would.
// The allocator grants only to a request that declares LIMIT, the process
// binds the key to the limit of its first grant, and from then on only
// callers that declare the bound limit take slots or start a request.
//
// The module checks that the slots used plus the slots in memory never exceed
// what the allocator recorded, that the record never exceeds the limit, that
// a retired key holds no slots, and that a caller declaring OTHER neither
// obtains a block nor spends a slot in memory. With DUPLICATE = true an
// answer can be applied twice, which violates the first property: it shows
// why a response must be added exactly once. With BIND = false the process
// does not compare the declared limit before it hands out a slot in memory,
// which violates the last property.
module budget {
  const LIMIT: int
  const BLOCK: int
  const LOW: int
  const DUPLICATE: bool
  const OTHER: int    // a declared limit that differs from LIMIT
  const BIND: bool    // the process compares the declared limit with the bound one

  var allocated: int  // durable record of the allocator
  var used: int       // seals performed over all lives of the process
  var remaining: int  // slots in the memory of the running process
  var request: str    // "none", "sent" or "recorded"
  var grant: int      // size of the block recorded for the request in flight
  var replay: int     // size of an answer that can be applied a second time
  var retired: bool
  var declared: int   // limit declared by the caller that acts next
  var bound: int      // limit validated with the first grant; 0 before it
  var asked: int      // limit declared by the request in flight
  var misuse: bool    // a caller declaring OTHER got a block or spent a slot

  action init = all {
    declared' = LIMIT,
    bound' = 0,
    asked' = 0,
    misuse' = false,
    allocated' = 0,
    used' = 0,
    remaining' = 0,
    request' = "none",
    grant' = 0,
    replay' = 0,
    retired' = false,
  }

  // One slot is taken from memory and one value is sealed.
  action consume = all {
    remaining > 0,
    not(BIND) or declared == bound,
    misuse' = (misuse or declared != LIMIT),
    declared' = declared,
    bound' = bound,
    asked' = asked,
    remaining' = remaining - 1,
    used' = used + 1,
    allocated' = allocated,
    request' = request,
    grant' = grant,
    replay' = replay,
    retired' = retired,
  }

  // A request starts only when none is in flight and the slots are low.
  action send = all {
    request == "none",
    not(retired),
    remaining <= LOW,
    bound == 0 or bound == declared,
    asked' = declared,
    declared' = declared,
    bound' = bound,
    misuse' = misuse,
    request' = "sent",
    allocated' = allocated,
    used' = used,
    remaining' = remaining,
    grant' = grant,
    replay' = replay,
    retired' = retired,
  }

  // The allocator records a whole block, or what is left of the limit, for a
  // request that declares the limit on record.
  action record = all {
    request == "sent",
    asked == LIMIT,
    allocated < LIMIT,
    declared' = declared,
    bound' = bound,
    asked' = asked,
    misuse' = misuse,
    val n = if (LIMIT - allocated < BLOCK) LIMIT - allocated else BLOCK
    all {
      allocated' = allocated + n,
      grant' = n,
    },
    request' = "recorded",
    used' = used,
    remaining' = remaining,
    replay' = replay,
    retired' = retired,
  }

  // The allocator refuses or fails without recording.
  action refuse = all {
    request == "sent",
    declared' = declared,
    bound' = bound,
    asked' = asked,
    misuse' = misuse,
    request' = "none",
    allocated' = allocated,
    used' = used,
    remaining' = remaining,
    grant' = grant,
    replay' = replay,
    retired' = retired,
  }

  // The answer arrives. A retired key discards it. Otherwise the key is bound
  // to the limit the allocator accepted.
  action deliver = all {
    request == "recorded",
    bound' = if (retired) bound else asked,
    misuse' = (misuse or (not(retired) and asked != LIMIT)),
    declared' = declared,
    asked' = asked,
    remaining' = if (retired) remaining else remaining + grant,
    replay' = if (DUPLICATE and not(retired)) grant else replay,
    request' = "none",
    grant' = 0,
    allocated' = allocated,
    used' = used,
    retired' = retired,
  }

  // The answer is lost: the block stays recorded and is never used.
  action lose = all {
    request == "recorded",
    declared' = declared,
    bound' = bound,
    asked' = asked,
    misuse' = misuse,
    request' = "none",
    grant' = 0,
    allocated' = allocated,
    used' = used,
    remaining' = remaining,
    replay' = replay,
    retired' = retired,
  }

  // Only in the broken variant: the same answer is applied again.
  action applyAgain = all {
    replay > 0,
    not(retired),
    declared' = declared,
    bound' = bound,
    asked' = asked,
    misuse' = misuse,
    remaining' = remaining + replay,
    replay' = 0,
    allocated' = allocated,
    used' = used,
    request' = request,
    grant' = grant,
    retired' = retired,
  }

  // The key is retired in this process. Slots in memory are dropped.
  action retire = all {
    not(retired),
    declared' = declared,
    bound' = bound,
    asked' = asked,
    misuse' = misuse,
    retired' = true,
    remaining' = 0,
    allocated' = allocated,
    used' = used,
    request' = request,
    grant' = grant,
    replay' = replay,
  }

  // The process ends and a new one starts with an empty memory. The record
  // of the allocator and the values already sealed stay.
  action restart = all {
    remaining' = 0,
    request' = "none",
    grant' = 0,
    replay' = 0,
    retired' = false,
    allocated' = allocated,
    used' = used,
    bound' = 0,
    asked' = 0,
    declared' = declared,
    misuse' = misuse,
  }

  // The next caller declares the other limit.
  action redeclare = all {
    declared' = if (declared == LIMIT) OTHER else LIMIT,
    bound' = bound,
    asked' = asked,
    misuse' = misuse,
    allocated' = allocated,
    used' = used,
    remaining' = remaining,
    request' = request,
    grant' = grant,
    replay' = replay,
    retired' = retired,
  }

  action step = any {
    redeclare,
    consume,
    send,
    record,
    refuse,
    deliver,
    lose,
    applyAgain,
    retire,
    restart,
  }

  // The steps of step, for writing traces. A restart, a retirement and
  // another declared limit are possible in every state and would crowd out
  // the other steps in a random run, so they are taken less often here.
  // Every run of walk is a run of step.
  action walk = {
    nondet dice = oneOf(0.to(19))
    any {
      consume,
      send,
      record,
      refuse,
      deliver,
      lose,
      applyAgain,
      all { dice < 4, redeclare },
      all { dice == 0, retire },
      all { dice == 1, restart },
    }
  }

  val withinRecord = used + remaining <= allocated

  val withinLimit = and {
    allocated <= LIMIT,
    used >= 0,
    remaining >= 0,
  }

  val retiredHoldsNothing = retired implies remaining == 0

  // The process is bound to nothing or to the limit on record, and no caller
  // that declared another limit got a block or spent a slot.
  val limitsAgree = and {
    bound == 0 or bound == LIMIT,
    not(misuse),
  }

  val safety = withinRecord and withinLimit and retiredHoldsNothing and limitsAgree
}

module budgetMVP {
  import budget(LIMIT = 5, BLOCK = 2, LOW = 1, DUPLICATE = false, OTHER = 3, BIND = true).*
}

// Deliberately broken variant: expected to violate withinRecord.
module budgetWithDuplicate {
  import budget(LIMIT = 5, BLOCK = 2, LOW = 1, DUPLICATE = true, OTHER = 3, BIND = true).*
}

// Deliberately broken variant: slots in memory are handed out without
// comparing the declared limit. Expected to violate limitsAgree.
module budgetWithoutBinding {
  import budget(LIMIT = 5, BLOCK = 2, LOW = 1, DUPLICATE = false, OTHER = 3, BIND = false).*
}
