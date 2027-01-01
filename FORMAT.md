# reseal stored format v1

This document is the reference for the bytes `reseal` stores. It defines the
header, the payload, the additional authenticated data, the encoding that
binds a value to its record and the length limits, and it gives fixed test
vectors. Other documents summarize it; when they differ, this document
applies.

## Layout

```text
 0        1                    5                            29
+--------+--------------------+----------------------------+-------------------------+
| format | key generation     | nonce                      | ciphertext, 16-byte tag |
| 0x01   | uint32, big endian | 24 random bytes            |                         |
+--------+--------------------+----------------------------+-------------------------+
```

| Bytes | Content | Rule |
|---|---|---|
| `[0:1]` | Format version | `0x01` |
| `[1:5]` | Key generation | Unsigned 32-bit, big endian. `0` is reserved |
| `[5:29]` | Nonce | 192 random bits per value |
| `[29:len-16]` | Ciphertext | Same length as the plaintext |
| `[len-16:]` | Authentication tag | 16 bytes |

Maintenance jobs can select rotation candidates by the generation in
`[1:5]`. The header is not authenticated until the value is decrypted. The
generation is visible to anyone who can read the store.

A decoder rejects an unknown format version, generation `0` and an
impossible length. It never treats a rejected value as plaintext and never
tries another key.

## Encryption

- The scheme is XAES-256-GCM as [C2SP](https://c2sp.org/XAES-256-GCM)
  specifies it, with a 32-byte key: a key for the value is derived from the
  key and the nonce bytes `[0:12]` with AES-CMAC in counter mode (NIST SP
  800-108r1), and the value is sealed with AES-256-GCM under the derived key
  and the nonce bytes `[12:24]`.
- A plaintext is 0 to 1,048,576 bytes (1 MiB). A whole value is therefore 45
  to 1,048,621 bytes.
- The number of values under one key needs no limit from the format: with
  random 192-bit nonces, 2^80 values have a collision probability of 2^-32.

## Format version

The format version determines everything that follows it: the header, the
scheme and the additional authenticated data. The header has no identifier
of the scheme. Another scheme is introduced as a new format version.

A change that makes existing values unreadable requires a new format version,
a period during which the old decoder is kept, and a migration procedure.

## Additional authenticated data

The AAD is the concatenation of:

| Order | Field | Encoding |
|---|---|---|
| 1 | Prefix | The 9 ASCII bytes `reseal/v1` |
| 2 | Length of `Scope.ID` | uint16, big endian, in bytes |
| 3 | `Scope.ID` | UTF-8 bytes |
| 4 | Length of `Scope.KeyName` | uint16, big endian, in bytes |
| 5 | `Scope.KeyName` | UTF-8 bytes |
| 6 | Header | The 5 header bytes exactly as stored |

- `Scope.ID` and `Scope.KeyName` are each 1 to 65,535 bytes of valid UTF-8.
  They are compared byte for byte: no normalization, no terminating NUL.
- Everything except the header comes from trusted configuration.
- The prefix is a protocol constant of format v1.
- The real key ID is not part of the AAD.

The length prefixes make the encoding injective: two different
(`Scope.ID`, `Scope.KeyName`, header) triples never produce the same AAD.

## Record binding

A value that belongs to a record is bound to it through `Scope.ID`. The
`Scope.ID` in the AAD is then not the ID of the purpose but a bound ID, built
from the purpose and the identifiers of the record. `Engine.For` and
`Scope.BoundTo` build it. A value of `Engine.ForUnbound` has the ID it was
given, unchanged.

```text
bound ID = "reseal/bound/v1:" field(purpose) field(identifier 1) ... field(identifier n)
field(x) = length of x ":" x ","
```

| Part | Encoding |
|---|---|
| Prefix | The 16 ASCII bytes `reseal/bound/v1:` |
| Length | The number of UTF-8 bytes of `x`, not of characters, in ASCII decimal digits without sign or leading zeros. `0` for an empty `x` |
| `:` | The byte `0x3a` |
| `x` | The UTF-8 bytes as they are: nothing is escaped or normalized |
| `,` | The byte `0x2c`, after every field, also the last one |

- The first field is the ID of the purpose, 1 byte or longer. The
  identifiers follow in the order of the names given to `Engine.For`, which
  is not necessarily the order of the call.
- There is at least one identifier. An identifier can be empty, but not all
  of them.
- The purpose and every identifier are valid UTF-8. The identifiers are
  strings: a number or a UUID is bound as the exact text the writer passed.
- The whole bound ID is at most 65,535 bytes.
- The names given to `Engine.For` are not part of the bound ID.
- `Scope.KeyName` is not changed. It enters the AAD as its own field.

An encoder rejects input that breaks one of these rules. The bound ID is
then used as `Scope.ID` in the AAD like any other.

The length of each field makes the encoding injective: two different lists
of purpose and identifiers never produce the same bound ID. The ID of a
purpose must not begin with `reseal/bound/v1:`, because an unbound value
could then have the ID of a bound one. The library does not check this.

The stored value holds neither the bound ID nor a sign that it is bound.
The reader has to know the purpose, the identifiers and their order.

## Test vectors

### AAD and ciphertext

Expected AAD for `Scope{ID: "account.email.v1", KeyName: "pii"}` (hex):

| Generation | Header | AAD |
|---|---|---|
| 1 | `0100000001` | `72657365616c2f763100106163636f756e742e656d61696c2e763100037069690100000001` |
| 256 | `0100000100` | `72657365616c2f763100106163636f756e742e656d61696c2e763100037069690100000100` |
| 0x01020304 | `0101020304` | `72657365616c2f763100106163636f756e742e656d61696c2e763100037069690101020304` |
| 0xFFFFFFFF | `01ffffffff` | `72657365616c2f763100106163636f756e742e656d61696c2e7631000370696901ffffffff` |

A ciphertext of the plaintext `616c696365` under that Scope, generation 1, a
test-only key of 32 zero bytes and the nonce
`101316191c1f2225282b2e3134373a3d404346494c4f5255`:

```text
0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336228f1d86866f22c2446229d9383ccb1d95
```

### Record binding

Bound IDs, as UTF-8 text:

| Purpose | Identifiers | Bound ID |
|---|---|---|
| `account.email.v1` | `tenant-7`, `user-42` | `reseal/bound/v1:16:account.email.v1,8:tenant-7,7:user-42,` |
| `account.email.v1` | `tenant-7`, empty, `ユーザー` | `reseal/bound/v1:16:account.email.v1,8:tenant-7,0:,12:ユーザー,` |
| `顧客.住所.v1` | `東京` | `reseal/bound/v1:16:顧客.住所.v1,6:東京,` |

The first row with `KeyName: "pii"`, generation 1, and the key, nonce and
plaintext of the ciphertext above. The bound ID is 57 bytes (`0039`).

AAD (hex):

```text
72657365616c2f7631003972657365616c2f626f756e642f76313a31363a6163636f756e742e656d61696c2e76312c383a74656e616e742d372c373a757365722d34322c00037069690100000001
```

Stored value (hex):

```text
0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336226200cfbc49fbce9d642bffe3715166aa
```

### Vector file

[`testdata/v1_vectors.json`](testdata/v1_vectors.json) holds these and
further ciphertexts with their nonces, including the generations above, a
Scope with multi-byte UTF-8, and records whose identifiers hold `:`, `,` or
a NUL byte or have lengths of one to three digits. `id` is always the
`Scope.ID` in the AAD. A vector with a record also has `purpose` and
`record`, from which `id` is built.

The vectors were produced with Ruby's OpenSSL binding
([`testdata/gen_vectors.rb`](testdata/gen_vectors.rb)), independently of the
Go implementation; the generator first checks itself against the test vectors
of the C2SP document. From the first release on, the vectors are not
generated again. New encryptions use a fresh random nonce and are not
expected to match these bytes.

Two vectors, the ciphertexts written out above, have the test-only key of 32
zero bytes. The Engines and the WebAssembly module refuse this key for
encryption and decryption, because a faulty key source returns it in place of
a key. Every release must keep decrypting all other vectors through them. The
implementation of the format below them, which the tests call directly, must
keep decrypting all vectors, including these two. To check another
implementation with these two, call its decoder below the place where it
refuses the key.
