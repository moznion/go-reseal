// -*- mode: Bluespec; -*-

// Model of managed.UsageBudget for one real key in one process, together with
// the durable allocator it draws on.
//
// The process asks the allocator for a block when its slots run low, with at
// most one request in flight. The allocator records a block in full before it
// answers. The answer can be lost, the process can crash and restart with an
// empty memory, and the key can be retired while a request is in flight.
//
// The module checks that the slots used plus the slots in memory never exceed
// what the allocator recorded, that the record never exceeds the limit, and
// that a retired key holds no slots. With DUPLICATE = true an answer can be
// applied twice, which violates the first property: it shows why a response
// must be added exactly once.
module budget {
  const LIMIT: int
  const BLOCK: int
  const LOW: int
  const DUPLICATE: bool

  var allocated: int  // durable record of the allocator
  var used: int       // seals performed over all lives of the process
  var remaining: int  // slots in the memory of the running process
  var request: str    // "none", "sent" or "recorded"
  var grant: int      // size of the block recorded for the request in flight
  var replay: int     // size of an answer that can be applied a second time
  var retired: bool

  action init = all {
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
    request' = "sent",
    allocated' = allocated,
    used' = used,
    remaining' = remaining,
    grant' = grant,
    replay' = replay,
    retired' = retired,
  }

  // The allocator records a whole block, or what is left of the limit.
  action record = all {
    request == "sent",
    allocated < LIMIT,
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
    request' = "none",
    allocated' = allocated,
    used' = used,
    remaining' = remaining,
    grant' = grant,
    replay' = replay,
    retired' = retired,
  }

  // The answer arrives. A retired key discards it.
  action deliver = all {
    request == "recorded",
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
  }

  action step = any {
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

  val withinRecord = used + remaining <= allocated

  val withinLimit = and {
    allocated <= LIMIT,
    used >= 0,
    remaining >= 0,
  }

  val retiredHoldsNothing = retired implies remaining == 0

  val safety = withinRecord and withinLimit and retiredHoldsNothing
}

module budgetMVP {
  import budget(LIMIT = 5, BLOCK = 2, LOW = 1, DUPLICATE = false).*
}

// Deliberately broken variant: expected to violate withinRecord.
module budgetWithDuplicate {
  import budget(LIMIT = 5, BLOCK = 2, LOW = 1, DUPLICATE = true).*
}
