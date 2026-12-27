# reseal stored format v1

This document is the reference for the bytes `reseal` stores. It defines the
header, the scheme `0x01` payload, the additional authenticated data and the
length limits, and it names the fixed test vectors. Other documents summarize
it; when they differ, this document applies.

A change that makes existing values unreadable requires a new format version,
a period during which the old decoder is kept, and a migration procedure.

## Layout

```text
 0        1        2                    6
+--------+--------+--------------------+----------------------------------+
| format | scheme | key generation     | scheme-specific payload          |
| 0x01   | 0x01   | uint32, big endian |                                  |
+--------+--------+--------------------+----------------------------------+
```

| Bytes | Content | Rule |
|---|---|---|
| `[0:1]` | Format version | `0x01` |
| `[1:2]` | Scheme ID | `0x01` = local AES-256-GCM |
| `[2:6]` | Key generation | Unsigned 32-bit, big endian. `0` is reserved |
| `[6:]` | Payload | Defined by the scheme |

The position and length of the key generation stay the same for every scheme
and payload, so maintenance jobs can select rotation candidates from
`[2:6]`. The header is not authenticated until the value is decrypted. The
generation and the scheme are visible to anyone who can read the store.

A decoder rejects an unknown format version, an unknown scheme ID, generation
`0` and a length that is impossible for the scheme. It never treats a
rejected value as plaintext and never tries another key.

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
