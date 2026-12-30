# reseal stored format v1

This document is the reference for the bytes `reseal` stores. It defines the
header, the payload, the additional authenticated data and the length
limits, and it names the fixed test vectors. Other documents summarize
it; when they differ, this document applies.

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

## Test vectors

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

[`testdata/v1_vectors.json`](testdata/v1_vectors.json) holds this and further
ciphertexts with their nonces, including the generations above and a Scope
with multi-byte UTF-8. They were produced with Ruby's OpenSSL binding
([`testdata/gen_vectors.rb`](testdata/gen_vectors.rb)), independently of the
Go implementation; the generator first checks itself against the test vectors
of the C2SP document. From the first release on, the vectors are not
generated again, and every release must keep decrypting them. New encryptions
use a fresh random nonce and are not expected to match these bytes.
