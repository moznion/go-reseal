# The WebAssembly module

This document specifies the WebAssembly module of `reseal`: what it does,
what the program that embeds it has to do, and its interface. The module lets
a program in another language than Go read and write the values of
[FORMAT.md](../FORMAT.md) without an implementation of its own of the
encoding, the record binding and XAES-256-GCM.

## Overview

```text
 host program (any language with a WASI runtime)
+--------------------------------------------------------------+
| ledger, deadlines, real keys          stored values          |
|        |                                   ^                 |
|        v  key, scope, record, value        |  result, status |
|  +--------------------------------------------------------+  |
|  | reseal.wasm: record binding, AAD, header, XAES-256-GCM |  |
|  +--------------------------------------------------------+  |
|        ^  random_get: the nonces                             |
+--------------------------------------------------------------+
```

The module converts one value at a time. It keeps the result until the host
clears it or makes the next request, and nothing else.
It is the Go implementation of this repository, compiled for WASI preview 1.
It is no second implementation: a mistake in the Go code is in the module
too.

Each release of the root module has the file `go-reseal-<version>.wasm`; see
[SECURITY.md](../SECURITY.md#releases) for how to verify it. Pass
`go-reseal-<version>.wasm.licenses.txt` on together with the module: it has
the licenses of `reseal` and of the Go code in the module. To build it:

```sh
wasm/build.sh reseal.wasm
```

## What the host program has to do

An `Engine` of the Go library decides which key is used and when. The module
does not: it seals and opens with the key it is given.

- **Select the key.** To decrypt, read the generation with
  `reseal_generation`, look up the real key of the key set and the
  generation, and refuse a generation that may not be read. Never try
  another key. To encrypt, use the current generation and its key. A value
  sealed with the wrong generation or key cannot be read later.
- **Stop at the deadline.** Do not encrypt after the encryption deadline of
  the key. [operations.md](operations.md) describes these rules.
- **Supply random bytes.** The module takes every nonce from the WASI
  function `random_get`. It has to be the cryptographic random number
  generator of the system. **A runtime can return a fixed sequence unless
  it is configured otherwise.** wazero does: set `WithRandSource` to
  `rand.Reader` of `crypto/rand`. With a fixed sequence every call still
  succeeds, but nonces repeat: whoever reads the values learns how their
  plaintexts differ and can forge values. The module cannot notice this.
  Check it with the runtime and the configuration of the deployment: create
  two instances, in two processes, and encrypt one value with each. If bytes
  `[5:29]` of the two stored values are equal, do not use this
  configuration.
- **Keep the key on trusted machines.** The key passes through the memory of
  the module. A module in a browser hands the key to the user.
- **Replace the module when Go fixes a vulnerability.** The module holds the
  standard library of the Go release that built it. An update of Go on the
  machine does not change it.
- **Keep untrusted parties from measuring the time.** WebAssembly has no AES
  instructions. The module uses AES in software with tables, whose time
  depends on the key and the data. Do not use the module where an attacker
  can measure it precisely, for example from another process on the same
  processor.

The module overwrites its request and its result, but not every copy that the
Go runtime made of a key. Software AES also makes it slower than the Go
library, by about 100 times for a value of 1 MiB.

## Calling the module

1. Instantiate the module with the WASI preview 1 functions. It imports
   nothing else and needs no files, arguments or environment variables. Pass
   it none: the Go runtime in the module reads `GODEBUG`. The FIPS 140 modes
   of Go do not exist for WebAssembly, and the module stops at its start with
   `GODEBUG=fips140=on` or `fips140=only`.
2. Call `_initialize` once. The module is a reactor: it has no `_start`.
3. Check that `reseal_abi_version` returns `1`.

Then for every operation:

1. `reseal_request(size)` returns the address of a buffer of `size` bytes.
2. Write the request there.
3. Call the operation. It returns a status.
4. Copy `reseal_result_size()` bytes from the address `reseal_result()`: the
   output for status 0, otherwise a text in UTF-8 that describes the error.
5. `reseal_clear()` overwrites the result.

A call can grow the memory of the module. Hosts whose view of the memory
becomes invalid then, such as JavaScript, get a new view after every call.

An instance serves one operation at a time, from step 1 to step 5. Use one
instance per thread. After a trap, discard the instance.

[`wasm/reseal.mjs`](../wasm/reseal.mjs) is a complete wrapper for Node.js and
the example for other languages:

```js
const reseal = await Reseal.load(await readFile("reseal.wasm"));
const scope = { key, keyName: "pii", purpose: "account.email.v1", record: [tenantId, userId] };
const stored = reseal.encrypt(scope, generation, "alice@example.com");
const plaintext = reseal.decrypt(scope, stored);
```

## Functions

All parameters and results are `i32`. Addresses, sizes and generations are
unsigned: a host with signed integers converts them.

| Function | Request | Output |
|---|---|---|
| `reseal_abi_version()` | | Returns the version of this interface |
| `reseal_request(size)` | | Returns the address of the buffer, `0` when `size` is 0 or above 2 MiB. Discards the previous request and result |
| `reseal_encrypt(generation)` | Fields | The stored value |
| `reseal_decrypt()` | Fields | The plaintext |
| `reseal_encrypt_unbound(generation)` | Fields without identifiers | The stored value |
| `reseal_decrypt_unbound()` | Fields without identifiers | The plaintext |
| `reseal_generation()` | The stored value alone | The generation in the header, uint32 big endian. It is not authenticated |
| `reseal_result()` | | Returns the address of the result, `0` when it is empty |
| `reseal_result_size()` | | Returns the size of the result in bytes |
| `reseal_clear()` | | Overwrites the request and the result |

An operation overwrites its request, also when it fails. The next operation
needs a new one.

`reseal_encrypt` and `reseal_decrypt` need the identifiers of the record, as
`Engine.For` does. Values that belong to no record have functions of their
own, as `Engine.ForUnbound`, so that a list that is empty by mistake is an
error.

### Fields

Each field is its length in bytes, uint32 big endian, followed by its bytes:

| Order | Field | Content |
|---|---|---|
| 1 | Key | The 32 bytes of the real key, not their hexadecimal or Base64 text |
| 2 | Key name | `Scope.KeyName`, UTF-8 |
| 3 | Purpose | The ID of the purpose, UTF-8, not a bound ID |
| 4 | Value | The plaintext or the stored value |
| 5 and later | Identifiers of the record | UTF-8, one field each |

The identifiers have no names here. They are bound in the order of the
request, which has to be the order of the names in `Engine.For` when a Go
program uses the same values.

### Status

| Status | Meaning |
|---|---|
| 0 | Success |
| 1 | Missing or malformed request, a key that is not 32 bytes long, or encryption with generation 0 |
| 2 | A key name, purpose or record that is malformed or missing, or identifiers for an unbound value |
| 3 | A stored value with an unknown format version or generation 0 |
| 4 | A plaintext above 1 MiB, or a stored value of an impossible length |
| 5 | The key cannot be used: encryption with a key of 32 zero bytes |
| 6 | The value does not authenticate under this key, scope and record |

The text of an error holds no key, plaintext or identifier. Decide by the
status; the text can change.

The version of the interface changes when a function, a field or a status
changes in a way that breaks a host. It is independent of the format version
of the stored values.
