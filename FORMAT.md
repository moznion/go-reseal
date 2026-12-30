# reseal stored format v1

This document is the reference for the bytes `reseal` stores. It defines the
header, the payloads of the schemes `0x01` and `0x02`, the additional
authenticated data and the length limits, and it names the fixed test vectors. Other documents summarize
it; when they differ, this document applies.

A change that makes existing values unreadable requires a new format version,
a period during which the old decoder is kept, and a migration procedure.

## Layout

```text
 0        1        2                    6
+--------+--------+--------------------+----------------------------------+
| format | scheme | key generation     | scheme-specific payload          |
| 0x01   | scheme | uint32, big endian |                                  |
+--------+--------+--------------------+----------------------------------+
```

| Bytes | Content | Rule |
|---|---|---|
| `[0:1]` | Format version | `0x01` |
| `[1:2]` | Scheme ID | `0x01` = local AES-256-GCM, `0x02` = local XAES-256-GCM |
| `[2:6]` | Key generation | Unsigned 32-bit, big endian. `0` is reserved |
| `[6:]` | Payload | Defined by the scheme |

The position and length of the key generation stay the same for every scheme
and payload, so maintenance jobs can select rotation candidates from
`[2:6]`. The header is not authenticated until the value is decrypted. The
generation and the scheme are visible to anyone who can read the store.

A decoder rejects an unknown format version, an unknown scheme ID, generation
`0` and a length that is impossible for the scheme. It never treats a
rejected value as plaintext and never tries another key.

The ledger names one scheme per generation, and one scheme per real key. A
decoder rejects a value whose scheme ID is not the scheme of the generation
it names, before it uses the key: the key of one scheme is never used with
the other.

## Scheme 0x01: local AES-256-GCM

| Payload bytes | Content |
|---|---|
| `[0:12]` | Nonce, 96 random bits per value |
| `[12:len-16]` | Ciphertext, same length as the plaintext |
| `[len-16:]` | Authentication tag, 16 bytes |

- The key is 32 bytes. The payload is the output of Go's
  `cipher.NewGCMWithRandomNonce` with an empty nonce argument, which equals
  standard AES-256-GCM with the 12-byte nonce prepended.
- A plaintext is 0 to 1,048,576 bytes (1 MiB). A whole value is therefore 34
  to 1,048,610 bytes.
- One key seals at most 2^32 values in total.

## Scheme 0x02: local XAES-256-GCM

| Payload bytes | Content |
|---|---|
| `[0:24]` | Nonce, 192 random bits per value |
| `[24:len-16]` | Ciphertext, same length as the plaintext |
| `[len-16:]` | Authentication tag, 16 bytes |

- The key is 32 bytes. The payload is the nonce followed by the output of
  XAES-256-GCM as [C2SP](https://c2sp.org/XAES-256-GCM) specifies it: a key
  for the value is derived from the key and the nonce bytes `[0:12]` with
  AES-CMAC in counter mode (NIST SP 800-108r1), and the value is sealed with
  AES-256-GCM under the derived key and the nonce bytes `[12:24]`.
- A plaintext is 0 to 1,048,576 bytes (1 MiB). A whole value is therefore 46
  to 1,048,622 bytes.
- The number of values under one key needs no limit from the format: with
  random 192-bit nonces, 2^80 values have a collision probability of 2^-32.
- The additional authenticated data is the same as for scheme `0x01`; the
  header in it carries the scheme ID `0x02`.

A ciphertext of the plaintext `616c696365` under
`Scope{ID: "account.email.v1", KeyName: "pii"}`, generation 1, a test-only
key of 32 zero bytes and the nonce
`101316191c1f2225282b2e3134373a3d404346494c4f5255`:

```text
010200000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a33622b68eba6caf10f0f610144c2ab75f9325
```

[`testdata/v1_scheme02_vectors.json`](testdata/v1_scheme02_vectors.json)
holds this and further ciphertexts with their nonces. They were produced
with `filippo.io/xaes256gcm`, independently of the implementation in this
module. Every release must keep decrypting them.

## Additional authenticated data

The AAD is the concatenation of:

| Order | Field | Encoding |
|---|---|---|
| 1 | Prefix | The 9 ASCII bytes `reseal/v1` |
| 2 | Length of `Scope.ID` | uint16, big endian, in bytes |
| 3 | `Scope.ID` | UTF-8 bytes |
| 4 | Length of `Scope.KeyName` | uint16, big endian, in bytes |
| 5 | `Scope.KeyName` | UTF-8 bytes |
| 6 | Header | The 6 header bytes exactly as stored |

- `Scope.ID` and `Scope.KeyName` are each 1 to 65,535 bytes of valid UTF-8.
  They are compared byte for byte: no normalization, no terminating NUL.
- Everything except the header comes from trusted configuration.
- The prefix is a protocol constant of format v1.
- The real key ID is not part of the AAD.

The length prefixes make the encoding injective: two different
(`Scope.ID`, `Scope.KeyName`, header) triples never produce the same AAD.

## Test vectors

Expected AAD for `Scope{ID: "account.email.v1", KeyName: "pii"}` (hex):

| Generation | Header | AAD |
|---|---|---|
| 1 | `010100000001` | `72657365616c2f763100106163636f756e742e656d61696c2e76310003706969010100000001` |
| 256 | `010100000100` | `72657365616c2f763100106163636f756e742e656d61696c2e76310003706969010100000100` |
| 0x01020304 | `010101020304` | `72657365616c2f763100106163636f756e742e656d61696c2e76310003706969010101020304` |
| 0xFFFFFFFF | `0101ffffffff` | `72657365616c2f763100106163636f756e742e656d61696c2e763100037069690101ffffffff` |

A ciphertext of the plaintext `616c696365` under that Scope, generation 1 and
a test-only key of 32 zero bytes:

```text
010100000001d3c31af365ab8c1f8ce3cd946f6b70685b0690f887c2a9fccc8312d33f92d47c72
```

[`testdata/v1_vectors.json`](testdata/v1_vectors.json) holds this and further
ciphertexts, including the generations above and a Scope with multi-byte
UTF-8. They were produced with Ruby's OpenSSL binding
([`testdata/gen_vectors.rb`](testdata/gen_vectors.rb)), independently of the
Go implementation. Every release must keep decrypting them. New encryptions
use a fresh random nonce and are not expected to match these bytes.
