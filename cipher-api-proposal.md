# Proposal: one way to call the four operations

This document compares ways to remove the duplicated API of `Engine` and
`Cipher`, in the core and in `managed`. Nothing of it is implemented. It is
to be deleted once a decision is made.

## The problem

Each of `Encrypt`, `Decrypt`, `NeedsRotation` and `Reencrypt` exists four
times: on `reseal.Engine` with a `Scope`, on `reseal.Cipher` without one,
and the same pair in `managed`. The `Cipher` methods only pass the bound
`Scope` on, about 40 lines in all, so the cost is not the code. It is that a
reader has to learn two ways to do one thing, and that neither fits the
default of the library:

- An Engine refuses a `Scope` that is not bound to a record, so a `Scope`
  is different for every record. A `Cipher` holds one `Scope`, and
  therefore serves one record. Building one per record gains nothing over
  the Engine method.
- With the Engine methods, every call site names the purpose, the key set
  and the record. A call that names the wrong purpose compiles; on
  `Encrypt` it succeeds.

Today a call takes two steps, each with an error:

```go
scope, err := purpose.BoundTo(tenantID, userID)
stored, err := engine.Encrypt(ctx, scope, plaintext)
```

Every option keeps the stored format, the encoding of `BoundTo`, the
authenticated data, and the refusal of unbound values by default.

## Option A: a Cipher per purpose, the record at the call

```go
email, err := engine.For(reseal.Scope{ID: "account.email.v1", KeyName: "pii"}) // once, at start

stored, err := email.Encrypt(ctx, plaintext, tenantID, userID)
plaintext, err := email.Decrypt(ctx, stored, tenantID, userID)
```

The four operations of `Engine` become private. `For` takes the purpose and
fails at start when the key set is unknown. Each call builds the bound
`Scope` from the parts, as `BoundTo` does.

Values that belong to no record need their own way in, for example
`engine.ForUnbound(scope)`, whose operations take no record. It would
replace `UnboundScopes` in the configuration.

| For | Against |
|---|---|
| The purpose is written once, so a call site cannot mix up purposes or key sets. | The parts are plain strings: a wrong order or a wrong number compiles. On `Encrypt` it succeeds, and the value is found unreadable only later. `BoundTo` has the same weakness. |
| One step and one error per call. | A call without a part compiles and fails at run time. |
| A `Cipher` lives as long as the Engine and is easy to inject. | Code that receives a ready `Scope` has to pass the purpose and the parts instead. |
| The switch between unbound and bound values shows in the code, not in the configuration. | With `ForUnbound`, a review of the configuration no longer shows whether unbound values are possible; it takes a search for the call. |
| | Largest change: every test that calls an Engine directly, about 110 calls, changes. |

The number of parts can be fixed to catch most mistakes: `For(purpose,
"tenant", "user")` names the parts, and a call with another number of them
fails. It does not catch a wrong order.

## Option B: keep the Cipher as it is, hide the Engine operations

```go
c, err := engine.For(boundScope) // for every record
stored, err := c.Encrypt(ctx, plaintext)
```

| For | Against |
|---|---|
| Smallest change of meaning; signatures of `Cipher` stay. | Three steps per record: `BoundTo`, `For`, the operation. |
| `Scope` stays the single concept for purpose and record. | The `Cipher` is created and dropped for every record, which its form does not suggest. |
| | A call site can still name the wrong purpose. |

## Option C: remove the Cipher, keep the Engine operations

```go
stored, err := engine.Encrypt(ctx, boundScope, plaintext)
```

| For | Against |
|---|---|
| Least code and fewest types: `For` and both `Cipher` types go away. | A call site can still name the wrong purpose. |
| No test of the Engine changes. | Every component that encrypts holds the whole Engine and can use every key set in it. |
| Already how a caller works with bound records today. | An unknown key set shows at the first call, not at start. |

## The pair in `managed`

Each option applies to `managed` in the same way. Whether the two `Cipher`
types of A or B become one is a separate choice:

| Choice | For | Against |
|---|---|---|
| Two types with the same methods | No new dependency between the packages. The documentation of each type states its own errors, such as `ErrLeaseExpired`. | About 20 lines of delegation twice. Moving an application to `managed` changes the type in its signatures, unless it declares an interface of its own. |
| One type `reseal.Cipher` for both | An application moves to `managed` by changing how the Engine is built. | `managed` must be able to build a `reseal.Cipher` around its own Engine. That takes an exported constructor in the core that no user should call, or a type in `internal` that both packages alias, whose documentation is hard to find. |

## Recommendation

Option A, with named parts and two `Cipher` types.

- It is the only option in which a call site cannot choose the wrong
  purpose or key set, and it needs the fewest steps for the default case, a
  value that is bound to its record.
- Named parts turn a missing or an extra identifier into an error of the
  first call instead of an unreadable value.
- Two types keep the core free of an entry point for `managed`. The
  delegation is small once the Engine operations are private.

Option C is the choice when the smallest API matters more than the
protection of the call sites.

## To decide

1. Option A, B or C.
2. For A: named parts, or any number of parts per call.
3. For A: `ForUnbound`, or `UnboundScopes` in the configuration as today.
4. For A and B: two `Cipher` types, or one.
